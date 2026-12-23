//! Rolling-window retransmit rate for one leg (4.122 slice 1).
//!
//! The server's redundancy policy keys off a cumulative loss rate, so a
//! leg with heavy early loss can never dilute below the OFF threshold
//! (<1% sustained 30 s) — 148 ON lines, 0 OFF lines in the 4.121 bench.
//! The fix is a 10 s rolling windowed rate on the server, and this is
//! the shared type for it: one [`LossWindow`] per leg, fed with
//! per-tick (retransmitted, sent) segment deltas.
//!
//! The shape is the FFI's `RetransmitWindow` (`crates/bonded-ffi/src/lib.rs`,
//! 4.121 slice 3) with the per-path dimension removed: per-second
//! buckets, explicit timestamps, pure `record` / `rate`, prune on
//! read/write, `reset()` on structural change. The FFI window is now a
//! thin per-path wrapper over `Vec<LossWindow>` with identical
//! behavior; the server's `transport_loss.rs` (slice 2) holds one
//! `LossWindow` per transport.
//!
//! Rate is retransmitted / first transmissions over the window
//! (`segs - retrans`, because `tcpi_data_segs_out` includes
//! retransmissions — see the `WireStats` doc comment in
//! [`crate::transport`]), as a fraction 0–1, NOT an integer percent:
//! the grade/adaptive thresholds live at 0.1%/2%/5%/10%.
//! `None` while the window holds no first transmissions (idle, or an
//! all-retransmit window) — never 0 or infinity.
//!
//! QUIC legs feed the same window since 4.131 (the server's window
//! already did since 4.122): [`selected_counters`] picks the QUIC
//! (lost, sent) pair, and the rate is lost / (sent - lost).
//! Denominator semantics: quinn's `sent_packets` counts every
//! packet built on the path (quinn-proto packet builder increments
//! it per packet, retransmissions included — a retransmitted frame
//! rides a new packet), and `lost_packets` counts packets declared
//! lost, whose data quinn retransmits. So `sent - lost` is the
//! first-transmissions equivalent, exactly mirroring TCP's
//! `data_segs_out - total_retrans` (approximate in the same way:
//! ACK-only/probe packets inflate `sent` slightly, coalesced
//! retransmissions deflate the lost≈retransmitted identity — both
//! second-order). The cumulative QUIC rate elsewhere stays
//! lost / sent; the windowed rate is the one the redundancy
//! thresholds (5% on / 1% off) were calibrated against on TCP, and
//! client and server windows now compute it identically.
//!
//! No minimum-sample gate lives here: the server's accessor applies
//! its own gate (None while < 100 first transmissions), and the
//! client's `recent_loss_rate` / `retransRate10s` keep their
//! existing gate — `None` only while the window holds no first
//! transmissions. Adding the server's 100-packet gate client-side
//! would blank the UI token on light traffic and change TCP
//! behavior; 4.131 deliberately does not.
//!
//! Std-only: no FFI/JNI deps, so the server, the client, and the
//! Android native target all share the one implementation.
//! Time-injection discipline like the FFI windows: `record` / `rate`
//! take the current second explicitly, so the unit tests run on a
//! deterministic clock. The live call sites pass whole seconds since
//! the Unix epoch (`SystemTime`), exactly like the FFI's
//! `unix_now_secs()`.

use std::collections::VecDeque;

use crate::transport::WireStats;

/// The cumulative (retransmitted-or-lost, sent) counter pair one
/// transport's window deltas are computed against (4.131: the one
/// shared selection, previously open-coded in the server's
/// `transport_loss`, the FFI's TCP-only feed, and the CLI window).
/// A path is one transport kind, so at most one pair is `Some`; if
/// both are `Some`, QUIC wins (the same preference as the grade
/// tracker and the cumulative loss signal — mixing the two would
/// double-count one leg's loss). `None` while neither pair is
/// fully measured (WireGuard: unmeasured by design).
///
/// Feed deltas of the returned pair into [`LossWindow::record`] as
/// (retrans_delta, segs_delta): for TCP that is (retransmitted
/// segments, data segments sent); for QUIC (lost packets, sent
/// packets). Either way the window rate is retransmitted-or-lost
/// over first transmissions (`sent - retransmitted-or-lost`) —
/// see the module doc for the QUIC denominator semantics.
pub fn selected_counters(stats: &WireStats) -> Option<(u64, u64)> {
    if let (Some(lost), Some(sent)) = (stats.quic_lost_packets, stats.quic_sent_packets) {
        return Some((lost, sent));
    }
    if let (Some(retrans), Some(segs)) = (stats.tcp_retrans_segments, stats.tcp_data_segments) {
        return Some((retrans, segs));
    }
    None
}

/// One second's worth of retransmit deltas for the window:
/// (retransmitted segments, data segments sent) in that second.
#[derive(Clone, Debug, Default)]
struct LossBucket {
    second: u64,
    retrans: u64,
    segs: u64,
}

/// Retransmit rate for one leg over a rolling window: retransmitted
/// segments over first transmissions in the last 10 s.
#[derive(Clone, Debug, Default)]
pub struct LossWindow {
    buckets: VecDeque<LossBucket>,
}

impl LossWindow {
    /// Rolling window length, in seconds (4.122 slice 1; same
    /// 10 s as the FFI's `RetransmitWindow` it replaces).
    pub const WINDOW_SECS: u64 = 10;

    /// Record one tick's deltas. A tick with no traffic (both
    /// deltas zero) records nothing.
    pub fn record(&mut self, now_secs: u64, retrans_delta: u64, segs_delta: u64) {
        if retrans_delta == 0 && segs_delta == 0 {
            return;
        }
        self.prune(now_secs);
        // Buckets are appended in non-decreasing time order; a
        // record stamped older than the last bucket (clock step)
        // still lands in its own new bucket — the sums below are
        // order-independent, so attribution stays correct.
        let needs_new = match self.buckets.back() {
            Some(bucket) => bucket.second != now_secs,
            None => true,
        };
        if needs_new {
            self.buckets.push_back(LossBucket {
                second: now_secs,
                retrans: 0,
                segs: 0,
            });
        }
        let bucket = self
            .buckets
            .back_mut()
            .expect("loss bucket just pushed");
        bucket.retrans = bucket.retrans.saturating_add(retrans_delta);
        bucket.segs = bucket.segs.saturating_add(segs_delta);
    }

    /// Retransmit rate (fraction 0–1) over the window, or `None`
    /// while the window holds no first transmissions (idle, or an
    /// all-retransmit window). A window with traffic but no
    /// retransmits reads `Some(0.0)`. Prunes stale buckets first,
    /// so this is fresh at every call.
    pub fn rate(&mut self, now_secs: u64) -> Option<f64> {
        let (retrans, segs) = self.totals(now_secs);
        let first = segs.checked_sub(retrans)?;
        if first > 0 {
            Some(retrans as f64 / first as f64)
        } else {
            None
        }
    }

    /// (retransmitted, sent) segment sums over the window, after
    /// pruning stale buckets. The server accessor (4.122 slice 2)
    /// derives the first-transmission count from these sums and
    /// applies its own minimum-sample gate there; the gate itself
    /// does not live here, so the client's `recent_loss_rate`
    /// keeps its current behavior.
    pub fn totals(&mut self, now_secs: u64) -> (u64, u64) {
        self.prune(now_secs);
        let mut retrans: u64 = 0;
        let mut segs: u64 = 0;
        for bucket in &self.buckets {
            retrans = retrans.saturating_add(bucket.retrans);
            segs = segs.saturating_add(bucket.segs);
        }
        (retrans, segs)
    }

    /// Drop all recorded deltas (structural change: leg re-dial,
    /// retire, or add — the old window belongs to the old
    /// transport set).
    pub fn reset(&mut self) {
        self.buckets.clear();
    }

    /// Drop buckets at least [`Self::WINDOW_SECS`] old: a bucket
    /// stamped `second` covers `[second, second + 1)` and leaves
    /// the window once `now_secs - second >= WINDOW_SECS`.
    fn prune(&mut self, now_secs: u64) {
        while let Some(bucket) = self.buckets.front() {
            if now_secs.saturating_sub(bucket.second) < Self::WINDOW_SECS {
                break;
            }
            self.buckets.pop_front();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::LossWindow;

    #[test]
    fn loss_window_empty_is_none() {
        let mut window = LossWindow::default();
        assert_eq!(window.rate(1_000), None);
    }

    #[test]
    fn loss_window_zero_traffic_tick_records_nothing() {
        let mut window = LossWindow::default();
        window.record(1_000, 0, 0);
        assert_eq!(window.rate(1_000), None);
    }

    #[test]
    fn loss_window_known_deltas_give_expected_rate() {
        let mut window = LossWindow::default();
        // 25 retransmitted of 1025 sent -> 25 first transmissions
        // short of 1025, rate 25/1000 (the FFI's 25/1025 case).
        window.record(1_000, 25, 1_025);
        assert!((window.rate(1_000).unwrap() - 0.025).abs() < 1e-9);
        // Traffic, no retransmits -> exactly 0.
        let mut clean = LossWindow::default();
        clean.record(1_000, 0, 500);
        assert_eq!(clean.rate(1_000), Some(0.0));
        // A second tick in the same window adds to the sums:
        // 50 retransmitted of 2050 sent -> 50/2000.
        window.record(1_001, 25, 1_025);
        assert!((window.rate(1_001).unwrap() - 50.0 / 2000.0).abs() < 1e-9);
    }

    #[test]
    fn loss_window_all_retransmit_is_none() {
        let mut window = LossWindow::default();
        // Every segment in the window was a retransmission: no
        // first transmissions, so no rate — never 0 or infinity.
        window.record(1_000, 5, 5);
        assert_eq!(window.rate(1_000), None);
    }

    #[test]
    fn loss_window_prunes_buckets_older_than_10s() {
        let mut window = LossWindow::default();
        window.record(1_000, 10, 1_010);
        window.record(1_005, 10, 1_010);
        // At t=1009 both seconds are inside the 10 s window:
        // 20 retransmitted of 2020 sent -> 20/2000.
        assert!((window.rate(1_009).unwrap() - 20.0 / 2000.0).abs() < 1e-9);
        // At t=1010 the t=1000 bucket is exactly 10 s old and
        // leaves the window; the t=1005 bucket stays.
        assert!((window.rate(1_010).unwrap() - 10.0 / 1000.0).abs() < 1e-9);
        // At t=1015 the t=1005 bucket is 10 s old too: the
        // window is empty and the rate is None again.
        assert_eq!(window.rate(1_015), None);
    }

    #[test]
    fn loss_window_reset_clears() {
        let mut window = LossWindow::default();
        window.record(1_000, 25, 1_025);
        assert!((window.rate(1_000).unwrap() - 0.025).abs() < 1e-9);
        window.reset();
        assert_eq!(window.rate(1_000), None);
    }

    #[test]
    fn loss_window_older_stamp_lands_in_its_own_bucket() {
        let mut window = LossWindow::default();
        window.record(1_005, 10, 1_010);
        // Clock step: a record stamped older than the last bucket
        // still lands in its own new bucket — the sums are
        // order-independent, so attribution stays correct.
        window.record(1_000, 10, 1_010);
        assert!((window.rate(1_005).unwrap() - 20.0 / 2000.0).abs() < 1e-9);
        // Prune only walks from the front, so the older bucket
        // appended behind the fresh front lingers until the front
        // ages out: at t=1010 it is still counted (20/2000), and
        // at t=1015 the front (1005) is 10 s old, so both buckets
        // leave and the rate is None again.
        assert!((window.rate(1_010).unwrap() - 20.0 / 2000.0).abs() < 1e-9);
        assert_eq!(window.rate(1_015), None);
    }

    #[test]
    fn selected_counters_quic_wins_and_unmeasured_is_none() {
        use super::selected_counters;
        use crate::transport::WireStats;
        // QUIC leg: (lost, sent).
        let quic = WireStats {
            quic_lost_packets: Some(3),
            quic_sent_packets: Some(103),
            ..Default::default()
        };
        assert_eq!(selected_counters(&quic), Some((3, 103)));
        // TCP leg: (retransmitted, data segments sent).
        let tcp = WireStats {
            tcp_retrans_segments: Some(3),
            tcp_data_segments: Some(103),
            ..Default::default()
        };
        assert_eq!(selected_counters(&tcp), Some((3, 103)));
        // Both pairs present: QUIC wins, never mixed.
        let both = WireStats {
            quic_lost_packets: Some(3),
            quic_sent_packets: Some(103),
            tcp_retrans_segments: Some(50),
            tcp_data_segments: Some(100),
            ..Default::default()
        };
        assert_eq!(selected_counters(&both), Some((3, 103)));
        // WireGuard / unmeasured: no pair, no window feed.
        assert_eq!(selected_counters(&WireStats::default()), None);
        // Half a pair is not a measurement.
        let half = WireStats {
            quic_lost_packets: Some(3),
            ..Default::default()
        };
        assert_eq!(selected_counters(&half), None);
    }

    #[test]
    fn loss_window_quic_deltas_give_lost_over_first_transmissions() {
        // 4.131 denominator: 25 lost of 1025 sent packets (sent
        // includes the retransmission packets) -> 25 first
        // transmissions short of 1025, rate 25/1000 — NOT 25/1025,
        // the cumulative lost/sent definition.
        let mut window = LossWindow::default();
        window.record(1_000, 25, 1_025);
        assert!((window.rate(1_000).unwrap() - 0.025).abs() < 1e-9);
        // Gate: a window whose sent delta is all lost packets
        // holds no first transmissions -> None, never infinity.
        // (The client gate is first>0 only; the server accessor
        // adds its 100-first-transmissions gate on top.)
        let mut degenerate = LossWindow::default();
        degenerate.record(1_000, 5, 5);
        assert_eq!(degenerate.rate(1_000), None);
        // Clean QUIC leg with traffic reads exactly 0.
        let mut clean = LossWindow::default();
        clean.record(1_000, 0, 500);
        assert_eq!(clean.rate(1_000), Some(0.0));
    }

    #[test]
    fn loss_window_rate_is_retrans_over_first_transmissions() {
        let mut window = LossWindow::default();
        // 100 retransmitted of 1100 sent: first transmissions
        // are 1000, so the rate is 100/1000 — NOT 100/1100.
        window.record(1_000, 100, 1_100);
        assert!((window.rate(1_000).unwrap() - 0.1).abs() < 1e-9);
    }
}
