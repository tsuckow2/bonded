//! Per-transport loss + liveness store (4.121 slice 4, server Step 1).
//!
//! Each connection task owns one transport and is the only writer for
//! that transport's entry; the session router (later slices: the
//! redundancy policy) reads the store through the shared
//! [`SessionContext`]. Nothing here changes the wire protocol.
//!
//! Two signals live in one store because they share a key (the
//! transport id) and a reader:
//!
//! * **Downlink retransmit rate** — the latest cumulative counters
//!   from `transport.wire_stats()`, refreshed whenever the task
//!   answers a session heartbeat PING (piggybacked on the PONG
//!   handling, so no new timer runs in any receive loop). QUIC
//!   counters come from quinn; TCP counters from slice 1's
//!   `TCP_INFO` read. The rate is retransmitted / first
//!   transmissions, mirroring the client grade tracker (slice 2):
//!   a path is one transport kind, so at most one counter pair is
//!   `Some`; if both are `Some`, QUIC wins. The cumulative rate is
//!   diagnostics only since 4.122 slice 2: the redundancy policy
//!   reads the 10 s rolling windowed rate instead (see
//!   [`TransportLossStore::windowed_rate_at`]), because a leg with
//!   heavy early loss can never dilute a cumulative rate below the
//!   OFF threshold — 148 ON lines, 0 OFF lines in the 4.121 bench.
//!   Each refresh also feeds its counter delta into the window, so
//!   the window holds one delta per heartbeat refresh (5-10 s
//!   active, 60 s idle): effectively "loss over the last heartbeat
//!   interval(s)", coarser than the client's per-second buckets.
//! * **Uplink liveness** — heartbeat PING arrivals per transport.
//!   The server's receive loop sees `FLAG_PING` directly, so this
//!   counts arrivals against the expected cadence instead of
//!   inferring loss from frame-sequence gaps (refuted during
//!   scoping: the session sequence space is shared across
//!   transports and the frame header carries no leg tag). This is a
//!   coarse dead/lossy-leg detector, not a rate: e.g. 0 PINGs in
//!   60 s on a leg that should ping every 5-10 s means dead.
//!
//! Cadence caveat, stated openly: the expected PING rate depends on
//! the client's heartbeat state, which the server does not know.
//! Active legs ping every 5-10 s; idle legs ping the active path
//! every 60 s and standby paths not at all (and the server reaps a
//! silent WSS transport after 90 s anyway). So a "0 in 60 s" verdict
//! is only meaningful for a leg the caller knows should be pinging
//! — [`TransportLossStore::ping_liveness`] takes the expected count
//! as a parameter instead of baking in a cadence.

use std::collections::{HashMap, VecDeque};
use std::sync::RwLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bonded_core::grade::MIN_LOSS_SENT_PACKETS;
use bonded_core::loss_window::LossWindow;
use bonded_core::transport::{Transport, WireStats};

/// How long PING arrival instants are retained per transport. Covers
/// a full idle-cadence cycle (60 s) plus the 90 s server reap slack,
/// so a liveness query over any window up to 120 s sees real history.
pub const PING_HISTORY: Duration = Duration::from_secs(120);

/// Coarse uplink-liveness verdict for one transport over a window,
/// given how many heartbeat PINGs a healthy leg should have sent in
/// that window. The caller supplies `expected`: the store records
/// arrivals, it does not know the client's heartbeat cadence.
//
// Read side for the 4.121 redundancy-policy slice (the router is the
// reader); no production reader yet, so the dead-code lint is
// silenced here rather than on the whole module.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PingLiveness {
    /// At least half the expected PINGs arrived.
    Alive,
    /// Some PINGs arrived, but fewer than half of expected — the leg
    /// is lossy or the client is backing off.
    Degraded,
    /// No PING arrived in the window at all.
    Dead,
}

/// Latest per-transport downlink loss + uplink liveness.
#[derive(Debug, Clone)]
pub struct TransportLoss {
    /// Cumulative TCP retransmitted data segments (`tcpi_total_retrans`).
    pub tcp_retrans_segments: Option<u64>,
    /// Cumulative TCP data segments sent (`tcpi_data_segs_out`,
    /// includes retransmissions — the rate denominator subtracts).
    pub tcp_data_segments: Option<u64>,
    /// Cumulative QUIC packets lost (quinn `path.lost_packets`).
    pub quic_lost_packets: Option<u64>,
    /// Cumulative QUIC packets sent (quinn `path.sent_packets`).
    pub quic_sent_packets: Option<u64>,
    /// Latest downlink retransmit rate as a fraction 0..1, or `None`
    /// while no transport on this leg reports loss counters.
    /// Cumulative, so diagnostics only since 4.122 slice 2 — the
    /// redundancy policy reads [`TransportLossStore::windowed_rate_at`].
    pub retransmit_rate: Option<f64>,
    /// Rolling 10 s window of per-refresh retransmit deltas
    /// (4.122 slice 2), fed by [`TransportLossStore::record_wire_stats`].
    /// Read at read time, never stored as a rate: the stored
    /// cumulative rate above goes stale as buckets age out.
    pub window: LossWindow,
    /// Baseline cumulative counters for the window deltas: the
    /// pair [`retransmit_rate_for`] selects from the last refresh
    /// (QUIC wins if both pairs are present). One pair per
    /// transport, since a transport is one kind. `None` before the
    /// first measured refresh, or while the counters are unmeasured.
    pub prev_counters: Option<(u64, u64)>,
    /// Cumulative heartbeat PINGs seen on this transport.
    pub ping_count: u64,
    /// When the last heartbeat PING arrived on this transport.
    pub last_ping_at: Option<Instant>,
    /// Arrival instants of recent PINGs, pruned to [`PING_HISTORY`].
    ping_arrivals: VecDeque<Instant>,
    /// When the loss counters were last refreshed from `wire_stats`.
    pub last_updated: Option<Instant>,
}

impl Default for TransportLoss {
    fn default() -> Self {
        Self {
            tcp_retrans_segments: None,
            tcp_data_segments: None,
            quic_lost_packets: None,
            quic_sent_packets: None,
            retransmit_rate: None,
            window: LossWindow::default(),
            prev_counters: None,
            ping_count: 0,
            last_ping_at: None,
            ping_arrivals: VecDeque::new(),
            last_updated: None,
        }
    }
}

impl TransportLoss {
    /// Windowed retransmit rate (fraction 0–1) over the last
    /// [`LossWindow::WINDOW_SECS`], or `None` while the window
    /// holds fewer than [`MIN_LOSS_SENT_PACKETS`] first
    /// transmissions (the same 100-packet gate the client grade
    /// tracker applies) or no first transmissions at all. Computed
    /// at read time from a clone of the window — the stored
    /// cumulative rate goes stale as buckets age out, and read-time
    /// computation is cheap (at most 10 buckets). The gate lives
    /// here, in the accessor, not in the core type.
    fn windowed_rate_at(&self, now_secs: u64) -> Option<f64> {
        let (retrans, segs) = self.window.clone().totals(now_secs);
        let first = segs.checked_sub(retrans)?;
        if first < MIN_LOSS_SENT_PACKETS {
            return None;
        }
        Some(retrans as f64 / first as f64)
    }

    /// PING arrivals within `window` of `now`, oldest pruned.
    /// Pure over the stored instants, so tests can pass a fake `now`.
    // Read side for the 4.121 redundancy-policy slice; see PingLiveness.
    #[allow(dead_code)]
    fn pings_in_last_at(&self, window: Duration, now: Instant) -> usize {
        let cutoff = now.checked_sub(window).unwrap_or(now);
        self.ping_arrivals
            .iter()
            .filter(|&&at| at >= cutoff)
            .count()
    }
}

/// Downlink retransmit rate as a fraction 0..1 from one `wire_stats`
/// snapshot, or `None` while unmeasured. QUIC wins when both counter
/// pairs are present (same preference as the client grade tracker,
/// slice 2 — mixing would double-count one leg's loss). A TCP
/// denominator of zero (no first transmissions yet, or every segment
/// so far a retransmit) yields no rate, never 0 or infinity.
pub fn retransmit_rate_for(stats: &WireStats) -> Option<f64> {
    if let (Some(lost), Some(sent)) = (stats.quic_lost_packets, stats.quic_sent_packets) {
        if sent == 0 {
            return None;
        }
        return Some(lost as f64 / sent as f64);
    }
    if let (Some(retrans), Some(segs)) = (stats.tcp_retrans_segments, stats.tcp_data_segments) {
        let first = segs.saturating_sub(retrans);
        if first == 0 {
            return None;
        }
        return Some(retrans as f64 / first as f64);
    }
    None
}

/// The cumulative counter pair [`retransmit_rate_for`] selects from
/// one `wire_stats` snapshot — the pair the window deltas are
/// computed against. QUIC wins when both pairs are present (same
/// preference as the rate: mixing would double-count one leg's
/// loss). `None` while neither pair is fully measured.
fn selected_counters(stats: &WireStats) -> Option<(u64, u64)> {
    if let (Some(lost), Some(sent)) = (stats.quic_lost_packets, stats.quic_sent_packets) {
        return Some((lost, sent));
    }
    if let (Some(retrans), Some(segs)) = (stats.tcp_retrans_segments, stats.tcp_data_segments) {
        return Some((retrans, segs));
    }
    None
}

/// Unix time in whole seconds (wall clock, for the window's
/// per-second buckets — same shape as the FFI's `unix_now_secs`).
fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Shared per-transport loss store, keyed by transport id. One store
/// per session, owned by the [`SessionContext`]; connection tasks
/// write their own transport's entry, the router reads.
#[derive(Debug, Default)]
pub struct TransportLossStore {
    inner: RwLock<HashMap<u64, TransportLoss>>,
}

impl TransportLossStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Refresh one transport's downlink counters from a `wire_stats`
    /// snapshot. The first refresh for a transport logs at info so a
    /// deploy can confirm the store is being populated from the
    /// server log.
    pub fn record_wire_stats(&self, transport_id: u64, stats: &WireStats) {
        self.record_wire_stats_at(transport_id, stats, unix_now_secs());
    }

    /// `record_wire_stats` with an injectable clock (tests).
    /// The cumulative counters and `retransmit_rate` keep updating
    /// as before (diagnostics); the refresh also feeds its counter
    /// delta into the transport's 10 s rolling window, mirroring
    /// the FFI's `record_tcp_counters` (4.121 slice 3) exactly: the
    /// first refresh only baselines (no delta known yet); a counter
    /// reset (a re-dialed transport restarts from zero) saturates
    /// to a zero delta and re-baselines, never a negative one;
    /// unmeasured counters clear the baseline, so a later
    /// measurement cannot delta against a stale base. A tick with
    /// no traffic records nothing (`LossWindow::record` drops
    /// all-zero deltas). The delta is stamped with `now_secs`.
    pub fn record_wire_stats_at(&self, transport_id: u64, stats: &WireStats, now_secs: u64) {
        let rate = retransmit_rate_for(stats);
        let current = selected_counters(stats);
        let mut guard = self.inner.write().expect("loss store lock poisoned");
        let entry = guard.entry(transport_id).or_default();
        let first_record = entry.last_updated.is_none();
        entry.tcp_retrans_segments = stats.tcp_retrans_segments;
        entry.tcp_data_segments = stats.tcp_data_segments;
        entry.quic_lost_packets = stats.quic_lost_packets;
        entry.quic_sent_packets = stats.quic_sent_packets;
        entry.retransmit_rate = rate;
        entry.last_updated = Some(Instant::now());
        match (entry.prev_counters, current) {
            (Some((prev_retrans, prev_segs)), Some((retrans, segs))) => {
                entry.window.record(
                    now_secs,
                    retrans.saturating_sub(prev_retrans),
                    segs.saturating_sub(prev_segs),
                );
                entry.prev_counters = Some((retrans, segs));
            }
            (None, Some(current)) => {
                entry.prev_counters = Some(current);
            }
            (_, None) => {
                entry.prev_counters = None;
            }
        }
        if first_record {
            // The windowed rate is read here for the log schema, not
            // because it is informative yet: the first refresh only
            // baselines, so the window is necessarily empty and this
            // reads None. The window fills from the second refresh
            // on; a deploy confirms that through the windowed-rate
            // accessor (the slice-3 bench), not this one line.
            let windowed_rate = entry.windowed_rate_at(now_secs);
            tracing::info!(
                transport_id,
                retransmit_rate = ?rate,
                windowed_rate = ?windowed_rate,
                tcp_retrans_segments = ?stats.tcp_retrans_segments,
                tcp_data_segments = ?stats.tcp_data_segments,
                quic_lost_packets = ?stats.quic_lost_packets,
                quic_sent_packets = ?stats.quic_sent_packets,
                "transport loss store populated"
            );
        }
    }

    /// Record one heartbeat PING arrival on a transport.
    pub fn note_ping(&self, transport_id: u64) {
        self.note_ping_at(transport_id, Instant::now());
    }

    /// `note_ping` with an injectable clock (tests).
    pub fn note_ping_at(&self, transport_id: u64, now: Instant) {
        let mut guard = self.inner.write().expect("loss store lock poisoned");
        let entry = guard.entry(transport_id).or_default();
        entry.ping_count += 1;
        entry.last_ping_at = Some(now);
        entry.ping_arrivals.push_back(now);
        let cutoff = now.checked_sub(PING_HISTORY).unwrap_or(now);
        while entry.ping_arrivals.front().is_some_and(|&at| at < cutoff) {
            entry.ping_arrivals.pop_front();
        }
    }

    /// Copy of one transport's latest loss + liveness, if recorded.
    // Read side for the 4.121 redundancy-policy slice; see PingLiveness.
    #[allow(dead_code)]
    pub fn snapshot(&self, transport_id: u64) -> Option<TransportLoss> {
        self.inner
            .read()
            .expect("loss store lock poisoned")
            .get(&transport_id)
            .cloned()
    }

    /// Windowed retransmit rate (fraction 0–1) for a transport
    /// over the last 10 s, or `None` while the window holds fewer
    /// than 100 first transmissions or the transport is unknown.
    /// The read side for the 4.122 slice-3 router policy switch;
    /// no production reader yet, so the dead-code lint is silenced
    /// here rather than on the whole module.
    #[allow(dead_code)]
    pub fn windowed_rate(&self, transport_id: u64) -> Option<f64> {
        self.windowed_rate_at(transport_id, unix_now_secs())
    }

    /// `windowed_rate` with an injectable clock (tests). Computed
    /// at read time from a clone of the entry's window (pruned by
    /// `now_secs`), never stored — the stored cumulative rate goes
    /// stale as buckets age out. Cadence note: the window is fed
    /// once per heartbeat refresh (5-10 s active, 60 s idle), so it
    /// typically holds 1–2 refresh deltas — effectively "loss over
    /// the last heartbeat interval(s)", coarser than the client's
    /// per-second buckets.
    // Read side for the 4.122 slice-3 router policy switch; see
    // windowed_rate.
    #[allow(dead_code)]
    pub fn windowed_rate_at(&self, transport_id: u64, now_secs: u64) -> Option<f64> {
        self.inner
            .read()
            .expect("loss store lock poisoned")
            .get(&transport_id)
            .and_then(|entry| entry.windowed_rate_at(now_secs))
    }

    /// PING arrivals on a transport within `window` of now.
    // Read side for the 4.121 redundancy-policy slice; see PingLiveness.
    #[allow(dead_code)]
    pub fn pings_in_last(&self, transport_id: u64, window: Duration) -> usize {
        self.pings_in_last_at(transport_id, window, Instant::now())
    }

    /// `pings_in_last` with an injectable clock (tests).
    // Read side for the 4.121 redundancy-policy slice; see PingLiveness.
    #[allow(dead_code)]
    pub fn pings_in_last_at(&self, transport_id: u64, window: Duration, now: Instant) -> usize {
        self.inner
            .read()
            .expect("loss store lock poisoned")
            .get(&transport_id)
            .map(|entry| entry.pings_in_last_at(window, now))
            .unwrap_or(0)
    }

    /// Coarse uplink-liveness verdict for one transport over `window`,
    /// given how many PINGs a healthy leg should have sent in that
    /// window. `expected == 0` (the caller expects no PINGs, e.g. an
    /// idle standby leg) is always [`PingLiveness::Alive`].
    // Read side for the 4.121 redundancy-policy slice; see PingLiveness.
    #[allow(dead_code)]
    pub fn ping_liveness(
        &self,
        transport_id: u64,
        window: Duration,
        expected: u32,
    ) -> PingLiveness {
        if expected == 0 {
            return PingLiveness::Alive;
        }
        let seen = self.pings_in_last(transport_id, window) as u32;
        if seen == 0 {
            PingLiveness::Dead
        } else if seen * 2 < expected {
            PingLiveness::Degraded
        } else {
            PingLiveness::Alive
        }
    }

    /// Drop one transport's entry, e.g. when its connection task tears
    /// the transport down. A stale entry would otherwise keep
    /// reporting a dead leg's last rate as if it were live.
    pub fn remove(&self, transport_id: u64) {
        self.inner
            .write()
            .expect("loss store lock poisoned")
            .remove(&transport_id);
    }

    // Read side for the 4.121 redundancy-policy slice; see PingLiveness.
    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.inner.read().expect("loss store lock poisoned").len()
    }

    // Read side for the 4.121 redundancy-policy slice; see PingLiveness.
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// One heartbeat-PING arrival on a connection task's transport:
/// count the PING in the session's loss store and refresh the
/// downlink counters from `wire_stats()`. Call sites are the
/// answerable-PING branches of the NaiveTCP, QUIC and WSS receive
/// loops (including the initial binding PING), so the refresh
/// cadence follows the client's heartbeat: 5-10 s active, 60 s
/// idle on the active path. No wire change.
pub fn note_heartbeat_ping(
    store: &TransportLossStore,
    transport_id: u64,
    transport: &impl Transport,
) {
    store.note_ping(transport_id);
    if let Some(stats) = transport.wire_stats() {
        store.record_wire_stats(transport_id, &stats);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bonded_core::transport::NaiveTcpTransport;
    use std::sync::Arc;

    fn tcp_stats(retrans: u64, segs: u64) -> WireStats {
        WireStats {
            tx_bytes: Some(0),
            rx_bytes: Some(0),
            ping_frames_tx: 0,
            quic_lost_packets: None,
            quic_lost_bytes: None,
            quic_sent_packets: None,
            tcp_retrans_segments: Some(retrans),
            tcp_data_segments: Some(segs),
        }
    }

    fn quic_stats(lost: u64, sent: u64) -> WireStats {
        WireStats {
            tx_bytes: Some(0),
            rx_bytes: Some(0),
            ping_frames_tx: 0,
            quic_lost_packets: Some(lost),
            quic_lost_bytes: Some(0),
            quic_sent_packets: Some(sent),
            tcp_retrans_segments: None,
            tcp_data_segments: None,
        }
    }

    #[test]
    fn tcp_rate_is_retrans_over_first_transmissions() {
        // 110 retrans / (11000 - 110) first-sent = 1.01%, the same
        // shape as the slice-2 client grade test (110/10890).
        assert_eq!(
            retransmit_rate_for(&tcp_stats(110, 11_000)),
            Some(110.0 / 10_890.0)
        );
        assert_eq!(retransmit_rate_for(&tcp_stats(0, 500)), Some(0.0));
    }

    #[test]
    fn degenerate_tcp_counters_yield_no_rate() {
        // No first transmissions yet (or every segment a retransmit):
        // no rate, never 0 or infinity.
        assert_eq!(retransmit_rate_for(&tcp_stats(0, 0)), None);
        assert_eq!(retransmit_rate_for(&tcp_stats(50, 50)), None);
    }

    #[test]
    fn quic_wins_when_both_counter_pairs_present() {
        let mut stats = quic_stats(10, 1000);
        stats.tcp_retrans_segments = Some(500);
        stats.tcp_data_segments = Some(1000);
        assert_eq!(retransmit_rate_for(&stats), Some(0.01));
    }

    #[test]
    fn unmeasured_wire_stats_yield_no_rate() {
        let stats = WireStats {
            tx_bytes: None,
            rx_bytes: None,
            ping_frames_tx: 0,
            quic_lost_packets: None,
            quic_lost_bytes: None,
            quic_sent_packets: None,
            tcp_retrans_segments: None,
            tcp_data_segments: None,
        };
        assert_eq!(retransmit_rate_for(&stats), None);
        // QUIC sent but lost unmeasured: still no rate.
        let mut partial = quic_stats(0, 100);
        partial.quic_lost_packets = None;
        assert_eq!(retransmit_rate_for(&partial), None);
    }

    #[test]
    fn record_wire_stats_stores_counters_and_rate() {
        let store = TransportLossStore::new();
        store.record_wire_stats(7, &tcp_stats(25, 1025));
        let snap = store.snapshot(7).expect("entry recorded");
        assert_eq!(snap.tcp_retrans_segments, Some(25));
        assert_eq!(snap.tcp_data_segments, Some(1025));
        assert_eq!(snap.quic_lost_packets, None);
        assert_eq!(snap.retransmit_rate, Some(25.0 / 1000.0));
        assert!(snap.last_updated.is_some());
        assert!(store.snapshot(8).is_none());
    }

    fn unmeasured_stats() -> WireStats {
        WireStats {
            tx_bytes: None,
            rx_bytes: None,
            ping_frames_tx: 0,
            quic_lost_packets: None,
            quic_lost_bytes: None,
            quic_sent_packets: None,
            tcp_retrans_segments: None,
            tcp_data_segments: None,
        }
    }

    #[test]
    fn record_wire_stats_feeds_window_deltas() {
        let store = TransportLossStore::new();
        // First refresh only baselines: the window is empty, so no
        // windowed rate yet (the cumulative rate is still stored).
        store.record_wire_stats_at(7, &tcp_stats(100, 10_000), 1_000);
        assert_eq!(store.windowed_rate_at(7, 1_000), None);
        assert_eq!(
            store.snapshot(7).expect("entry recorded").retransmit_rate,
            Some(100.0 / 9_900.0)
        );
        // Second refresh deltas (10 retrans / 1010 sent -> 1000
        // first transmissions) into the window.
        store.record_wire_stats_at(7, &tcp_stats(110, 11_010), 1_005);
        assert_eq!(store.windowed_rate_at(7, 1_005), Some(10.0 / 1000.0));
        // Cumulative keeps updating as before (diagnostics).
        assert_eq!(
            store.snapshot(7).expect("entry recorded").retransmit_rate,
            Some(110.0 / 10_900.0)
        );
    }

    #[test]
    fn quic_counters_feed_window_and_win_over_tcp() {
        let store = TransportLossStore::new();
        store.record_wire_stats_at(7, &quic_stats(50, 5_000), 1_000);
        store.record_wire_stats_at(7, &quic_stats(60, 6_000), 1_005);
        assert_eq!(store.windowed_rate_at(7, 1_005), Some(10.0 / 990.0));
        // Both pairs present: QUIC wins, so the next delta is
        // against the QUIC baseline, not the TCP counters.
        let mut both = quic_stats(70, 7_000);
        both.tcp_retrans_segments = Some(500);
        both.tcp_data_segments = Some(1_000);
        store.record_wire_stats_at(7, &both, 1_010);
        assert_eq!(store.windowed_rate_at(7, 1_010), Some(20.0 / 1_980.0));
    }

    #[test]
    fn counter_reset_saturates_and_rebaselines() {
        let store = TransportLossStore::new();
        store.record_wire_stats_at(7, &tcp_stats(100, 10_000), 1_000);
        store.record_wire_stats_at(7, &tcp_stats(110, 11_000), 1_005);
        assert_eq!(store.windowed_rate_at(7, 1_005), Some(10.0 / 990.0));
        // Re-dial restarts the counters from zero: the delta
        // saturates to (0, 0) — nothing recorded, never negative —
        // and the baseline moves to the reset counters.
        store.record_wire_stats_at(7, &tcp_stats(0, 0), 1_010);
        assert_eq!(store.windowed_rate_at(7, 1_010), Some(10.0 / 990.0));
        // The next refresh deltas against the re-baselined (0, 0),
        // not the pre-reset (110, 11000) — which would saturate to
        // a zero delta and leave the windowed rate None once the
        // 1005 bucket ages out at t=1015.
        store.record_wire_stats_at(7, &tcp_stats(20, 1_020), 1_015);
        assert_eq!(store.windowed_rate_at(7, 1_015), Some(20.0 / 1000.0));
    }

    #[test]
    fn unmeasured_clears_baseline() {
        let store = TransportLossStore::new();
        store.record_wire_stats_at(7, &tcp_stats(100, 10_000), 1_000);
        // Unmeasured refresh: no rate, and the baseline is cleared.
        store.record_wire_stats_at(7, &unmeasured_stats(), 1_005);
        assert_eq!(
            store.snapshot(7).expect("entry recorded").retransmit_rate,
            None
        );
        assert_eq!(store.windowed_rate_at(7, 1_005), None);
        // The next measurement only baselines — it cannot delta
        // against the stale (100, 10000) base.
        store.record_wire_stats_at(7, &tcp_stats(0, 500), 1_010);
        assert_eq!(store.windowed_rate_at(7, 1_010), None);
        // And the refresh after that deltas against the new base:
        // (10, 1000) -> 10/990. Against the stale base the delta
        // would have saturated to (0, 0) and the rate stayed None.
        store.record_wire_stats_at(7, &tcp_stats(10, 1_500), 1_015);
        assert_eq!(store.windowed_rate_at(7, 1_015), Some(10.0 / 990.0));
    }

    #[test]
    fn windowed_rate_at_with_injected_time() {
        let store = TransportLossStore::new();
        store.record_wire_stats_at(7, &tcp_stats(0, 0), 1_000);
        store.record_wire_stats_at(7, &tcp_stats(50, 5_050), 1_001);
        assert_eq!(store.windowed_rate_at(7, 1_001), Some(50.0 / 5_000.0));
        // Still inside the 10 s window at t=1006...
        assert_eq!(store.windowed_rate_at(7, 1_006), Some(50.0 / 5_000.0));
        // ...but the bucket is exactly 10 s old at t=1011, so the
        // window is empty and the rate is None again.
        assert_eq!(store.windowed_rate_at(7, 1_011), None);
        // Unknown transport: no window at all.
        assert_eq!(store.windowed_rate_at(99, 1_001), None);
    }

    #[test]
    fn windowed_diverges_from_cumulative_after_clean_recent_window() {
        // The 4.121 bench shape: heavy early loss, then clean
        // traffic. The cumulative rate can never dilute below the
        // OFF threshold; the windowed rate can.
        let store = TransportLossStore::new();
        store.record_wire_stats_at(7, &tcp_stats(1_000, 10_000), 1_000);
        store.record_wire_stats_at(7, &tcp_stats(1_100, 11_000), 1_005);
        assert!((store.windowed_rate_at(7, 1_005).unwrap() - 100.0 / 900.0).abs() < 1e-9);
        // Clean traffic dilutes the window but barely moves the
        // cumulative rate.
        store.record_wire_stats_at(7, &tcp_stats(1_100, 12_000), 1_010);
        assert!((store.windowed_rate_at(7, 1_010).unwrap() - 100.0 / 1_900.0).abs() < 1e-9);
        // Once the lossy bucket ages out, the window reads clean
        // while the cumulative rate is still above the 5% ON band.
        store.record_wire_stats_at(7, &tcp_stats(1_100, 13_000), 1_016);
        let snap = store.snapshot(7).expect("entry recorded");
        let cumulative = snap.retransmit_rate.expect("cumulative rate stored");
        assert!(cumulative >= 0.05, "cumulative {cumulative} stays >= 5%");
        let windowed = store.windowed_rate_at(7, 1_016).expect("windowed rate gated in");
        assert!(windowed < 0.01, "windowed {windowed} drops below 1%");
        assert_eq!(windowed, 0.0);
    }

    #[test]
    fn minimum_sample_gate() {
        let store = TransportLossStore::new();
        store.record_wire_stats_at(7, &tcp_stats(0, 0), 1_000);
        // 50 first transmissions in the window: below the 100
        // gate, so no windowed rate — even though the core window
        // itself would read 1/50 and the cumulative rate is stored.
        store.record_wire_stats_at(7, &tcp_stats(1, 51), 1_001);
        assert_eq!(store.windowed_rate_at(7, 1_001), None);
        assert_eq!(
            store.snapshot(7).expect("entry recorded").retransmit_rate,
            Some(1.0 / 50.0)
        );
        // Exactly 100 first transmissions: the gate opens.
        store.record_wire_stats_at(7, &tcp_stats(1, 101), 1_002);
        assert_eq!(store.windowed_rate_at(7, 1_002), Some(1.0 / 100.0));
    }

    #[test]
    fn remove_drops_window_and_baseline() {
        let store = TransportLossStore::new();
        store.record_wire_stats_at(7, &tcp_stats(100, 10_000), 1_000);
        store.record_wire_stats_at(7, &tcp_stats(110, 11_000), 1_005);
        assert_eq!(store.windowed_rate_at(7, 1_005), Some(10.0 / 990.0));
        store.remove(7);
        assert!(store.snapshot(7).is_none());
        assert_eq!(store.windowed_rate_at(7, 1_005), None);
        // A later transport reusing the id starts from a fresh
        // baseline: the next delta is (1, 200) -> 1/199, not a
        // delta against the removed (110, 11000) base (which would
        // read ~891/8309).
        store.record_wire_stats_at(7, &tcp_stats(1_000, 20_000), 1_010);
        store.record_wire_stats_at(7, &tcp_stats(1_001, 20_200), 1_015);
        let rate = store.windowed_rate_at(7, 1_015).expect("windowed rate");
        assert!((rate - 1.0 / 199.0).abs() < 1e-9, "rate {rate} is 1/199");
    }

    #[test]
    fn ping_and_loss_signals_stay_independent() {
        let store = TransportLossStore::new();
        let t0 = Instant::now();
        store.note_ping_at(3, t0);
        store.record_wire_stats_at(3, &tcp_stats(100, 10_000), 1_000);
        store.record_wire_stats_at(3, &tcp_stats(110, 11_010), 1_005);
        assert_eq!(store.snapshot(3).expect("entry recorded").ping_count, 1);
        assert_eq!(store.pings_in_last_at(3, Duration::from_secs(60), t0), 1);
        assert_eq!(store.windowed_rate_at(3, 1_005), Some(10.0 / 1000.0));
        // A ping-only transport has no windowed rate.
        store.note_ping_at(4, t0);
        assert_eq!(store.windowed_rate_at(4, 1_005), None);
        assert_eq!(store.pings_in_last_at(4, Duration::from_secs(60), t0), 1);
    }

    #[test]
    fn ping_arrivals_counted_in_window_only() {
        let store = TransportLossStore::new();
        let t0 = Instant::now();
        // 6 PINGs, one every 10 s: at t0+50 s the window holds all 6,
        // at t0+70 s the first has aged out of a 60 s window.
        for i in 0..6 {
            store.note_ping_at(42, t0 + Duration::from_secs(i * 10));
        }
        assert_eq!(
            store.pings_in_last_at(42, Duration::from_secs(60), t0 + Duration::from_secs(50)),
            6
        );
        assert_eq!(
            store.pings_in_last_at(42, Duration::from_secs(60), t0 + Duration::from_secs(70)),
            5
        );
        assert_eq!(store.snapshot(42).expect("entry recorded").ping_count, 6);
        assert_eq!(store.pings_in_last_at(99, Duration::from_secs(60), t0), 0);
    }

    #[test]
    fn ping_liveness_dead_degraded_alive() {
        let store = TransportLossStore::new();
        let t0 = Instant::now();
        // Unknown transport: 0 arrivals -> Dead when PINGs expected.
        assert_eq!(
            store.ping_liveness(1, Duration::from_secs(60), 6),
            PingLiveness::Dead
        );
        // 2 of 6 expected in the window -> Degraded.
        for i in 0..2 {
            store.note_ping_at(2, t0 + Duration::from_secs(i * 10));
        }
        assert_eq!(
            store.ping_liveness(2, Duration::from_secs(60), 6),
            PingLiveness::Degraded
        );
        // 6 of 6 -> Alive; and expecting nothing is always Alive
        // (an idle standby leg is silent by design, not dead).
        for i in 0..6 {
            store.note_ping_at(3, t0 + Duration::from_secs(i * 10));
        }
        assert_eq!(
            store.ping_liveness(3, Duration::from_secs(60), 6),
            PingLiveness::Alive
        );
        assert_eq!(
            store.ping_liveness(1, Duration::from_secs(60), 0),
            PingLiveness::Alive
        );
    }

    #[test]
    fn remove_drops_entry() {
        let store = TransportLossStore::new();
        store.note_ping(5);
        assert_eq!(store.len(), 1);
        store.remove(5);
        assert!(store.is_empty());
        assert!(store.snapshot(5).is_none());
        store.remove(5); // idempotent
    }

    #[test]
    fn shared_store_written_from_a_task_read_from_the_router_side() {
        // The store is the router's read side: a connection task owns
        // one transport id and writes through a cloned Arc while the
        // session side reads the same store.
        let store = Arc::new(TransportLossStore::new());
        let writer = store.clone();
        let handle = std::thread::spawn(move || {
            writer.note_ping(9);
            writer.record_wire_stats(9, &tcp_stats(10, 1010));
        });
        handle.join().expect("writer task joins");
        let snap = store.snapshot(9).expect("entry written by the task");
        assert_eq!(snap.ping_count, 1);
        assert_eq!(snap.retransmit_rate, Some(10.0 / 1000.0));
    }

    #[tokio::test]
    async fn note_heartbeat_ping_records_ping_and_live_tcp_counters() {
        // End-to-end through the real helper on a loopback TCP pair:
        // the PING is counted and the TCP_INFO counters come back live
        // (data_segs_out > 0 after traffic, retrans 0 on loopback).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener binds");
        let addr = listener.local_addr().expect("listener addr");
        let accept = tokio::spawn(async move { listener.accept().await.expect("accept").0 });
        let client = tokio::net::TcpStream::connect(addr)
            .await
            .expect("loopback connect");
        let _server_side = accept.await.expect("accept joins");
        let mut transport = NaiveTcpTransport::from_stream(client);
        // Push a little traffic so data_segs_out is nonzero.
        transport
            .send(bonded_core::session::SessionFrame {
                header: bonded_core::session::SessionHeader {
                    connection_id: 0,
                    sequence: 1,
                    flags: 0,
                },
                payload: bytes::Bytes::from_static(b"heartbeat-ping-test"),
            })
            .await
            .expect("send frame to loopback peer");
        let store = TransportLossStore::new();
        note_heartbeat_ping(&store, 11, &transport);
        let snap = store.snapshot(11).expect("entry recorded");
        assert_eq!(snap.ping_count, 1);
        assert!(snap.last_ping_at.is_some());
        assert_eq!(snap.tcp_retrans_segments, Some(0));
        assert!(snap.tcp_data_segments.is_some_and(|segs| segs > 0));
        assert_eq!(snap.retransmit_rate, Some(0.0));
    }
}
