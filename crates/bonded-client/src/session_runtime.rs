//! Session runtime (4.117 slices 4–6): one owner for the per-session
//! decisions the FFI worker loop used to implement inline — the
//! supervisor state, the heartbeat / idle logic, the battery-saver
//! (standby ping + cellular parking), and the adaptive pinning —
//! and, since slice 5, the worker loop itself
//! ([`SessionRuntime::run`]); and, since slice 6, the shared
//! session entry point both platform surfaces call
//! ([`SessionHandle`] + [`SessionStartConfig`]): one handle, one
//! control enum ([`PathControl`]). The FFI is thin translation
//! over this entry point plus the snapshot JSON — it owns no
//! runtime state of its own.
//!
//! The loop polls transports, publishes snapshots through a
//! [`SessionLoopSink`], and drives the supervisor; it calls
//! [`SessionRuntime::tick`] on every heartbeat tick instead of
//! computing the cadence, the idle state, the parking set, and the
//! standby-ping decision itself, and it routes supervisor
//! notifications (path lost, path-set change, server-address
//! refresh) and adaptive pinning through the runtime. The runtime
//! owns the [`PathSupervisorState`] the supervisor task dials from
//! (shared with the task — the task is its sole mutator) and the
//! [`AdaptiveFlowTable`] the pin points consult, so a stop followed
//! by a restart constructs a fresh runtime and no supervisor,
//! heartbeat, parking, or flow state can leak across sessions.
//!
//! The runtime takes [`PlatformHooks`] (slice 3's seam) at
//! construction. Slice 4's decisions are pure computations over
//! time and state — `tick` makes no platform calls by design —
//! and the loop (`run`, slice 5) dials, protects, resolves, and
//! writes to TUN through the hooks. Tests construct the runtime
//! with [`FakePlatformHooks`] and drive `run` with a
//! [`FakeSessionSink`] (test-only, in the test module below).
//!
//! # Tick order (the contract)
//!
//! The named risk of this slice is a tick-ordering difference
//! changing re-dial timing. `tick` reproduces, step for step, the
//! order the FFI worker loop's heartbeat arm evaluated these
//! decisions before this slice (grounded on the loop at
//! `crates/bonded-ffi/src/lib.rs`, heartbeat arm), and
//! [`TickOutcome::steps`] records the steps in that order so tests
//! pin it:
//!
//! 1. **Heartbeat cadence** — count whether this tick saw traffic
//!    (`last_traffic` advanced since the previous tick), then
//!    [`next_heartbeat_idle`] (4.65 traffic hysteresis, 4.73
//!    screen-off + battery-saver force-idle, 4.77 Doze
//!    force-idle). A flip changes the period (10 s active / 60 s
//!    idle); the loop recreates its interval from the outcome.
//! 2. **Churn-aware idle** — [`is_idle`] (60 s, traffic +
//!    transport-change). This is the idle state peer pacing and
//!    battery-saver parking read — NOT the heartbeat cadence from
//!    step 1, which is traffic-only.
//! 3. **Peer pacing** — `!display_interactive && idle_now`.
//! 4. **Battery saver** — re-evaluate cellular parking and the
//!    supervisor-suppression set from the step-2 idle state
//!    (4.61/4.64). A suppression diff is sent to the supervisor
//!    here, before any ping is sent, exactly as the loop did.
//! 5. **Transport-set change** — when the transport count differs
//!    from the previous tick, clear the standby-ping failure map
//!    and reset the standby timer to due-now (a changed set is
//!    pinged in full on this tick). The loop updates its own
//!    `last_transport_change` from
//!    [`TickOutcome::transport_set_changed`], at the same point
//!    in the arm the old code set it.
//! 6. **Standby ping** — ping standbys only when active AND the
//!    60 s standby cadence is due ([`standby_ping_due`], 4.74).
//!    While idle only the active path is pinged; standbys go
//!    silent and the server may reap them (they are re-pinged,
//!    evicted if dead, then re-dialed by the supervisor when
//!    traffic resumes).
//!
//! The supervisor's own re-dial schedule is NOT evaluated in
//! `tick`: the supervisor task wakes on its own sleep (from
//! [`PathSupervisorState::next_wakeup`]) and dials due paths
//! there. `tick` never dials and never touches the supervisor
//! schedule except through step 4's park/unpark delivery —
//! parking a path suppresses its re-dials, unparking one makes it
//! due at once, and the task picks that up on its next wakeup.
//! The ping sends themselves, the dead-standby retirement, and the
//! wire-counter refresh stay in the worker loop for this slice;
//! the runtime only owns the decisions behind them
//! ([`SessionRuntime::note_ping_result`] /
//! [`SessionRuntime::standby_dead`]).

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bonded_core::adaptive::{AdaptiveDecisionCounts, AdaptiveFlowTable, AdaptivePin};
use bonded_core::config::{ClientConfig, SocketNetworkBindFn, SocketProtectFn};
use bonded_core::dns_observed::ObservedAddition;
use bonded_core::heartbeat::{
    is_idle, next_heartbeat_idle, pong_silence_timeout, standby_ping_due, IDLE_INTERVAL,
    STANDBY_PING_INTERVAL,
};
use bonded_core::inner_tcp::{InnerDirection, InnerTcpRates, InnerTcpTracker};
use bonded_core::loss_window::{selected_counters, LossWindow};
use bonded_core::session::{
    decode_observed_network, SessionFrame, SessionHeader, SessionState, FLAG_MULTIPATH_RECV,
    FLAG_NETWORK_NAME, FLAG_PATH_RETIRE, FLAG_PING, FLAG_PONG, FLAG_REDUNDANT, FLAG_SESSION_EPOCH,
};
use bonded_core::traffic_mode::{PathSignal, TrafficModeEngine};
use bonded_core::transport::WireStats;
use bytes::Bytes;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::diagnostics::DiagnosticsControl;
use crate::path_supervisor::{
    spawn_path_supervisor, PathIndexMap, PathSupervisorState, PathsUpdate, RedialOutcome,
};
use crate::log_aggregate::LogAggregator;
use crate::peer_listener::PeerShareRelayStats;
use crate::peer_runtime;
use bonded_core::peer_share::PeerShareDialBackNotification;
use crate::platform::PlatformHooks;
use crate::{establish_transport_paths_with_observer, recv_batch, ClientTransport};

/// Whole seconds since the Unix epoch (the loss/inner-TCP
/// windows' clock), 0 if the system clock is before the epoch.
fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Attempt-ritual observer lines demoted to DEBUG (4.138): the
/// dial is starting / a loser was superseded. Outcomes
/// (established, failed, bound) stay INFO — a hang still leaves
/// the failure line when the dial times out, and the re-dial
/// schedule lines carry the cadence.
fn is_attempt_ritual(message: &str) -> bool {
    message.starts_with("transport attempt path_index=")
        || message.starts_with("transport attempt superseded")
        || (message.starts_with("path ") && message.contains(" re-dial attempt "))
}

/// Heartbeat interval while active (10 s). Was a local const in
/// the FFI worker loop; the idle interval is
/// [`IDLE_INTERVAL`] (60 s) from `bonded_core::heartbeat`.
pub const HEARTBEAT_ACTIVE_INTERVAL: Duration = Duration::from_secs(10);

/// A heartbeat pong slower than this logs at INFO immediately
/// (4.126). Routine ping/pong lines are DEBUG — they flooded the
/// diagnostics ring and evicted failure events — so RTT
/// visibility comes from this slow-pong line plus the periodic
/// [`SESSION_SUMMARY_INTERVAL`] summary. 1 s is ~5x a healthy
/// cellular RTT and well under the degraded-leg RTTs seen
/// 2026-12-18 (up to 2.18 s), so degradation is visible without
/// per-pong spam.
pub const SLOW_PONG_RTT_MS: u64 = 1000;

/// Cadence of the INFO session summary (4.126): transports,
/// active index, pong count + RTT min/avg/max over the window,
/// outbound/inbound user packet+byte deltas, and (4.131) each
/// leg's windowed loss rate (`lost10s=`). One line per
/// 5 minutes replaces ~90 ping/pong lines and, unlike them,
/// shows whether user traffic is actually flowing in each
/// direction — the 2026-12-18 episode (heartbeat alive, user
/// traffic blackholed) was undiagnosable for lack of exactly
/// this.
pub const SESSION_SUMMARY_INTERVAL: Duration = Duration::from_secs(300);

/// Data-plane blackhole watchdog (4.126): outbound user traffic
/// flowing with zero inbound user traffic for this long, while
/// heartbeat pongs still arrive, means the control plane is
/// alive but the data plane is blackholed (2026-12-18: Wi-Fi
/// path removed 21:51, cellular pongs continued q10 s at
/// 56-258 ms, no user traffic passed, Tom disconnected manually
/// ~5 min later; a fresh session recovered in ~1 s). The worker
/// fails the session so the platform layer restarts it — the
/// recovery Tom performed by hand. 60 s with at least
/// [`DATA_PLANE_MIN_OUTBOUND_PKTS`] outbound packets is far
/// outside any healthy pattern: even a pure upload draws TCP
/// ACKs inbound, and DNS/UDP exchanges draw replies.
pub const DATA_PLANE_BLACKHOLE_AFTER: Duration = Duration::from_secs(60);
/// Minimum outbound user packets since the last inbound user
/// packet before the watchdog can fire (see
/// [`DATA_PLANE_BLACKHOLE_AFTER`]): a handful of background
/// packets into a quiet period must not restart the session.
pub const DATA_PLANE_MIN_OUTBOUND_PKTS: u64 = 20;
/// The watchdog only fires while pongs are fresh (control plane
/// proven alive); with no pongs either, pong-silence eviction is
/// the mechanism that applies.
pub const DATA_PLANE_PONG_FRESH_WITHIN: Duration = Duration::from_secs(30);

/// Windowed pong RTT + user-traffic counters for the periodic
/// session summary (4.126). Pure: the worker feeds events and
/// drains the window on [`SESSION_SUMMARY_INTERVAL`].
#[derive(Default)]
pub struct SessionSummaryWindow {
    pongs: u64,
    rtt_min_ms: Option<u64>,
    rtt_max_ms: u64,
    rtt_sum_ms: u64,
    rtt_count: u64,
    outbound_pkts: u64,
    outbound_bytes: u64,
    inbound_pkts: u64,
    inbound_bytes: u64,
    /// Per-leg counters by transport vec index (4.127; loss
    /// window 4.131). The aggregate line alone cannot show
    /// WHICH leg carried (or blackholed) the traffic — the
    /// 2026-12-18 episode's missing evidence. Shifted on
    /// transport removal like every index-keyed state, so a
    /// leg's counters and loss window keep naming the same leg.
    legs: Vec<SummaryLeg>,
    /// Latest inner-TCP rates (4.132), refreshed by the worker
    /// on each heartbeat tick from its tracker; rendered as the
    /// line's `inner_tcp=[...]` field. Aggregate only — no
    /// per-flow data ever reaches the summary.
    inner_tcp: InnerTcpRates,
    /// Adaptive decision counts for the window (4.138), drained
    /// from the flow table by the worker at summary time.
    adaptive: AdaptiveDecisionCounts,
}

/// One leg's session-summary state: user packet/byte counters
/// over the summary window plus the rolling 10 s loss window
/// behind the leg's `lost10s=` field (4.131), fed from the same
/// counter deltas (QUIC lost/sent or TCP retrans/sent, shared
/// selection) as the snapshot's `retransRate10s`.
#[derive(Default)]
struct SummaryLeg {
    outbound_pkts: u64,
    outbound_bytes: u64,
    inbound_pkts: u64,
    inbound_bytes: u64,
    loss: LossWindow,
    /// Baseline cumulative loss counters for the window deltas;
    /// `None` before the first measured tick or while unmeasured
    /// (WireGuard). Reset with the summary window on drain: the
    /// first tick after a drain only baselines, and the 5-minute
    /// cadence leaves plenty of ticks before the next drain.
    prev_loss: Option<(u64, u64)>,
}

impl SessionSummaryWindow {
    pub fn note_pong(&mut self, rtt_ms: Option<u64>) {
        self.pongs += 1;
        if let Some(rtt) = rtt_ms {
            self.rtt_min_ms = Some(self.rtt_min_ms.map_or(rtt, |min| min.min(rtt)));
            self.rtt_max_ms = self.rtt_max_ms.max(rtt);
            self.rtt_sum_ms += rtt;
            self.rtt_count += 1;
        }
    }

    pub fn note_outbound(&mut self, packet_len: u64, sent_indices: &[usize]) {
        self.outbound_pkts += 1;
        self.outbound_bytes += packet_len;
        for index in sent_indices {
            if *index >= self.legs.len() {
                self.legs.resize_with(index + 1, SummaryLeg::default);
            }
            self.legs[*index].outbound_pkts += 1;
            self.legs[*index].outbound_bytes += packet_len;
        }
    }

    pub fn note_inbound(&mut self, packet_len: u64, index: usize) {
        self.inbound_pkts += 1;
        self.inbound_bytes += packet_len;
        if index >= self.legs.len() {
            self.legs.resize_with(index + 1, SummaryLeg::default);
        }
        self.legs[index].inbound_pkts += 1;
        self.legs[index].inbound_bytes += packet_len;
    }

    /// A transport was removed at `removed`: shift per-leg
    /// counters so they keep naming the same leg (4.127).
    pub fn on_transport_removed(&mut self, removed: usize) {
        if removed < self.legs.len() {
            self.legs.remove(removed);
        }
    }

    /// Feed one heartbeat tick's per-leg wire stats into the
    /// legs' loss windows (4.131), in transport vec order. The
    /// worker calls this on the same tick that refreshes the
    /// snapshot's wire stats, so the summary's `lost10s=` is the
    /// same windowed rate the UI token shows. Baseline/reset/
    /// unmeasured semantics match every other window feed: first
    /// measured tick baselines, a counter reset saturates and
    /// re-baselines, unmeasured clears the baseline. Legs are
    /// sized to the transport set so an idle leg still appears
    /// in the line (with `lost10s=none` while unmeasured).
    pub fn note_wire_stats(&mut self, now_secs: u64, wire_stats: &[Option<WireStats>]) {
        if self.legs.len() < wire_stats.len() {
            self.legs.resize_with(wire_stats.len(), SummaryLeg::default);
        }
        for (index, stats) in wire_stats.iter().enumerate() {
            let current = stats.as_ref().and_then(selected_counters);
            let leg = &mut self.legs[index];
            match (leg.prev_loss, current) {
                (Some((prev_retrans, prev_segs)), Some((retrans, segs))) => {
                    leg.loss.record(
                        now_secs,
                        retrans.saturating_sub(prev_retrans),
                        segs.saturating_sub(prev_segs),
                    );
                    leg.prev_loss = Some((retrans, segs));
                }
                (None, Some(current)) => {
                    leg.prev_loss = Some(current);
                }
                (_, None) => {
                    leg.prev_loss = None;
                }
            }
        }
    }

    /// Record the latest inner-TCP rates for the next drain
    /// (4.132). The tracker itself lives in the worker (flow
    /// state must survive summary drains); only the four
    /// aggregate rates cross into the window.
    pub fn note_inner_tcp(&mut self, rates: InnerTcpRates) {
        self.inner_tcp = rates;
    }

    /// Record adaptive decision counts drained from the flow
    /// table for the next summary line (4.138).
    pub fn note_adaptive(&mut self, counts: AdaptiveDecisionCounts) {
        self.adaptive = counts;
    }

    /// Render the summary line and reset the window. Per-leg
    /// fields are `out=<pkts>/<bytes>,in=<pkts>/<bytes>,lost10s=
    /// <x.x%|none>` (4.131): `none` while the leg's 10 s window
    /// holds no first transmissions (idle or WireGuard), never a
    /// fabricated 0.0%.
    pub fn drain_line(&mut self, transports: usize, active_index: usize, now_secs: u64) -> String {
        let (rtt_min, rtt_avg, rtt_max) = match self.rtt_min_ms {
            Some(min) if self.pongs > 0 => (
                min,
                self.rtt_sum_ms / self.rtt_count.max(1),
                self.rtt_max_ms,
            ),
            _ => (0, 0, 0),
        };
        let legs = self
            .legs
            .iter_mut()
            .enumerate()
            .map(|(index, leg)| {
                let lost = leg
                    .loss
                    .rate(now_secs)
                    .map(|rate| format!("{:.1}%", rate * 100.0))
                    .unwrap_or_else(|| "none".to_owned());
                format!(
                    "{index}:out={}/{},in={}/{},lost10s={lost}",
                    leg.outbound_pkts, leg.outbound_bytes, leg.inbound_pkts, leg.inbound_bytes
                )
            })
            .collect::<Vec<_>>()
            .join(";");
        let pct = |rate: Option<f64>| {
            rate.map(|rate| format!("{:.1}%", rate * 100.0))
                .unwrap_or_else(|| "none".to_owned())
        };
        let inner_tcp = format!(
            "out_retrans={},in_retrans={},out_dup_ack={},in_dup_ack={}",
            pct(self.inner_tcp.outbound_retransmit),
            pct(self.inner_tcp.inbound_retransmit),
            pct(self.inner_tcp.outbound_dup_ack),
            pct(self.inner_tcp.inbound_dup_ack),
        );
        let line = format!(
            "session summary: transports={} active={} pongs={} rtt_min_ms={} rtt_avg_ms={} rtt_max_ms={} outbound_pkts={} outbound_bytes={} inbound_pkts={} inbound_bytes={} legs=[{}] inner_tcp=[{}] adaptive=[move={},spread={},dup_through={},dup_degraded={},stall_dup={},stall_ms_max={},latency_degrade={}]",
            transports,
            active_index,
            self.pongs,
            rtt_min,
            rtt_avg,
            rtt_max,
            self.outbound_pkts,
            self.outbound_bytes,
            self.inbound_pkts,
            self.inbound_bytes,
            legs,
            inner_tcp,
            self.adaptive.move_to,
            self.adaptive.promote_to_spread,
            self.adaptive.duplicate_through,
            self.adaptive.duplicate_while_degraded,
            self.adaptive.stall_dup,
            self.adaptive.stall_ms_max,
            self.adaptive.latency_degrade,
        );
        *self = Self::default();
        line
    }
}

/// Data-plane blackhole watchdog state (4.126). Pure: the worker
/// feeds outbound/inbound user packets and pongs, and asks
/// [`Self::blackholed`] on each heartbeat tick.
pub struct DataPlaneWatchdog {
    last_inbound_user: Instant,
    outbound_since_inbound: u64,
    last_pong: Option<Instant>,
}

impl DataPlaneWatchdog {
    pub fn new(now: Instant) -> Self {
        Self {
            last_inbound_user: now,
            outbound_since_inbound: 0,
            last_pong: None,
        }
    }

    pub fn note_outbound_user(&mut self) {
        self.outbound_since_inbound += 1;
    }

    pub fn note_inbound_user(&mut self, now: Instant) {
        self.last_inbound_user = now;
        self.outbound_since_inbound = 0;
    }

    pub fn note_pong(&mut self, now: Instant) {
        self.last_pong = Some(now);
    }

    /// True when user traffic is being sent, none has come back
    /// for [`DATA_PLANE_BLACKHOLE_AFTER`], and pongs prove the
    /// control plane is alive — the data plane is blackholed
    /// and only a session restart recovers it.
    pub fn blackholed(&self, now: Instant) -> bool {
        self.outbound_since_inbound >= DATA_PLANE_MIN_OUTBOUND_PKTS
            && now.duration_since(self.last_inbound_user) >= DATA_PLANE_BLACKHOLE_AFTER
            && self
                .last_pong
                .map(|pong| now.duration_since(pong) <= DATA_PLANE_PONG_FRESH_WITHIN)
                .unwrap_or(false)
    }

    /// Seconds since the last inbound user packet (for the
    /// watchdog's log line).
    pub fn inbound_silence_secs(&self, now: Instant) -> u64 {
        now.duration_since(self.last_inbound_user).as_secs()
    }

    pub fn outbound_since_inbound(&self) -> u64 {
        self.outbound_since_inbound
    }
}

/// Desired battery-saver auto-pause set for one evaluation tick.
/// Auto-pause parks cellular paths only while ALL of these hold:
/// battery saver is on, the session is idle (the same 60 s definition
/// as the adaptive heartbeat), and a non-cellular path is live. Any
/// other state clears the set, so a traffic burst or Wi-Fi loss
/// resumes cellular immediately. Auto-pause is separate from the debug
/// pause set: the send predicate treats a path as paused if either set
/// contains it, and toggling one never touches the other.
///
/// What auto-pause does NOT do: it stops data spreading and (with the
/// idle heartbeat policy) session heartbeats on the parked path, but
/// the cellular QUIC connection's 60 s keepalive PINGs continue —
/// quinn fixes keepalive at connect time and offers no runtime toggle
/// per connection. Full radio sleep would need tearing the cellular
/// transport down and re-dialing on demand, which is a larger
/// supervisor change with failover risk; that step is deliberately
/// not taken here.
///
/// Moved verbatim from the FFI worker loop (4.117 slice 4).
pub fn compute_auto_paused(
    battery_saver: bool,
    idle: bool,
    non_cellular_up: bool,
    cellular_live: &HashSet<usize>,
) -> HashSet<usize> {
    if battery_saver && idle && non_cellular_up {
        cellular_live.clone()
    } else {
        HashSet::new()
    }
}

/// Path indexes whose desired bind address is a cellular address.
/// Moved verbatim from the FFI worker loop (4.117 slice 4).
pub fn cellular_path_indexes(
    desired: &HashMap<usize, String>,
    cellular_bind_addresses: &HashSet<String>,
) -> HashSet<usize> {
    desired
        .iter()
        .filter(|(_, address)| cellular_bind_addresses.contains(*address))
        .map(|(index, _)| *index)
        .collect()
}

/// Desired battery-saver auto-pause set for the CURRENT live path set.
/// Pure: the heartbeat tick and the path-loss sites share this so a
/// lost path re-evaluates parking the same way a tick does. When no
/// non-cellular path is live, `compute_auto_paused` returns empty for
/// any idle value, so a lost Wi-Fi path clears parking even if the
/// session was idle a moment ago.
///
/// Moved verbatim from the FFI worker loop (4.117 slice 4).
pub fn desired_auto_paused(
    battery_saver: bool,
    idle: bool,
    live_indexes: &[usize],
    desired_addresses: &HashMap<usize, String>,
    cellular_bind_addresses: &HashSet<String>,
) -> HashSet<usize> {
    let cellular_live: HashSet<usize> = live_indexes
        .iter()
        .copied()
        .filter(|index| {
            desired_addresses
                .get(index)
                .map(|address| cellular_bind_addresses.contains(address))
                .unwrap_or(false)
        })
        .collect();
    let non_cellular_up = live_indexes.iter().any(|index| !cellular_live.contains(index));
    compute_auto_paused(battery_saver, idle, non_cellular_up, &cellular_live)
}

/// Desired battery-saver supervisor-suppression set (4.64): every
/// cellular path index — live or dead — while the park condition
/// holds (battery saver + idle + a non-cellular path up). Pure.
/// This is deliberately NOT the live auto-pause set: a *dead*
/// cellular path is not in the live set, so the supervisor would
/// keep re-dialing it on its 60 s schedule while the saver parked
/// it. Suppression is computed from the condition, not the live
/// set, so the dead path is suppressed exactly when a live one
/// would be parked.
///
/// Moved verbatim from the FFI worker loop (4.117 slice 4).
pub fn desired_suppressed_paths(
    battery_saver: bool,
    idle: bool,
    live_indexes: &[usize],
    desired_addresses: &HashMap<usize, String>,
    cellular_bind_addresses: &HashSet<String>,
) -> HashSet<usize> {
    let cellular_all = cellular_path_indexes(desired_addresses, cellular_bind_addresses);
    let non_cellular_up = live_indexes.iter().any(|index| !cellular_all.contains(index));
    compute_auto_paused(battery_saver, idle, non_cellular_up, &cellular_all)
}

/// A cloneable handle that can abort a [`SessionRuntime`]'s
/// supervisor task from outside the worker loop (4.117 slice 5).
///
/// The cancel token alone cannot stop a supervisor mid-dial (a dial
/// deadline is 30 s), so [`SessionRuntime::shutdown`] aborts the
/// task — and `stop_android_session` must be able to do the same
/// from the stopping thread, before it joins the worker. The handle
/// shares the task cell with the runtime: `shutdown()` (here) only
/// aborts, while the runtime's own `shutdown()` takes the task out
/// of the cell and keeps it as the stopped task, so the two paths
/// cannot double-abort or lose the finished check. Aborting is
/// idempotent, and a handle with no task installed (no supervisor
/// spawned yet — e.g. a stop during establishment) is a no-op.
#[derive(Clone, Default)]
pub struct RuntimeShutdownHandle {
    task: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
}

impl RuntimeShutdownHandle {
    /// Abort the supervisor task, if one is installed. No-op when
    /// no supervisor was ever spawned.
    pub fn shutdown(&self) {
        if let Ok(guard) = self.task.lock() {
            if let Some(task) = guard.as_ref() {
                task.abort();
            }
        }
    }

    /// Whether the supervisor task has finished (true when no task
    /// was ever installed).
    pub fn is_finished(&self) -> bool {
        match self.task.lock() {
            Ok(guard) => guard
                .as_ref()
                .map(|task| task.is_finished())
                .unwrap_or(true),
            Err(_) => false,
        }
    }

    fn is_present(&self) -> bool {
        self.task
            .lock()
            .map(|guard| guard.is_some())
            .unwrap_or(false)
    }

    fn install(&self, task: tokio::task::JoinHandle<()>) {
        if let Ok(mut guard) = self.task.lock() {
            *guard = Some(task);
        }
    }

    fn take(&self) -> Option<tokio::task::JoinHandle<()>> {
        self.task.lock().ok().and_then(|mut guard| guard.take())
    }
}

/// One decision step of [`SessionRuntime::tick`], in evaluation
/// order. The [`TickOutcome::steps`] log exists so tests pin the
/// tick order (see the module docs): a reordering that changed
/// re-dial timing fails the order test instead of shipping
/// silently.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TickStep {
    /// Step 1: the heartbeat cadence decision (4.65/4.73/4.77).
    HeartbeatCadence { idle: bool, period_changed: bool },
    /// Step 2: the churn-aware idle state (`is_idle`).
    Idle { idle_now: bool },
    /// Step 3: the peer-pacing flag from the display + idle state.
    PeerPacing { idle: bool },
    /// Step 4: the battery-saver parking / suppression evaluation.
    BatterySaver {
        parked: Vec<usize>,
        unparked: Vec<usize>,
    },
    /// Step 5: the transport-set change check.
    TransportSet { changed: bool },
    /// Step 6: the standby-ping due decision (4.74).
    StandbyPing { ping_standbys: bool },
}

/// Inputs [`SessionRuntime::tick`] reads from the worker loop.
/// `last_traffic` / `last_transport_change` stay loop-owned: the
/// outbound / inbound / loss arms update them, and the tick only
/// reads them — the runtime owns the *derived* state (cadence,
/// traffic-tick count, standby timer, parking sets), not the
/// clocks.
pub struct TickInput<'a> {
    /// The tick's time (the loop's `Instant::now()`).
    pub now: Instant,
    /// Last user traffic (outbound or inbound) the loop observed.
    pub last_traffic: Instant,
    /// Last transport-set change the loop observed.
    pub last_transport_change: Instant,
    /// Direct path indexes currently live in the loop's map.
    pub live_path_indexes: &'a [usize],
    /// Current transport count (direct + peer-relay).
    pub transport_count: usize,
}

/// What [`SessionRuntime::tick`] decided. The loop executes the
/// effects — recreating its heartbeat interval, storing the peer
/// pacing flag, sending the pings — from these values, in the same
/// order the old inline code executed them.
#[derive(Clone, Debug)]
pub struct TickOutcome {
    /// The heartbeat cadence after this tick (step 1).
    pub heartbeat_idle: bool,
    /// The heartbeat period for that cadence (10 s / 60 s).
    pub heartbeat_period: Duration,
    /// Whether the cadence flipped on this tick (the loop
    /// recreates its interval only then).
    pub heartbeat_period_changed: bool,
    /// The churn-aware idle state (step 2).
    pub idle_now: bool,
    /// The peer-pacing flag (step 3).
    pub peer_pacing_idle: bool,
    /// Whether standbys are pinged on this tick (step 6).
    pub ping_standbys: bool,
    /// Whether the transport set changed since the previous tick
    /// (step 5): the loop sets its `last_transport_change` to the
    /// tick time when this is true.
    pub transport_set_changed: bool,
    /// Paths newly suppressed for the supervisor on this tick
    /// (step 4).
    pub parked: Vec<usize>,
    /// Paths newly unsuppressed on this tick (step 4).
    pub unparked: Vec<usize>,
    /// The auto-pause set after this tick (the loop syncs the
    /// snapshot's paused flags from it).
    pub auto_paused: HashSet<usize>,
    /// The decision steps, in evaluation order (the tick-order
    /// contract).
    pub steps: Vec<TickStep>,
}

/// What [`SessionRuntime::reevaluate_parking`] changed. The
/// supervisor-suppression diff is already sent to the supervisor
/// task by the call; the loop only has to sync the snapshot's
/// paused flags when `auto_paused_changed` is true (exactly as
/// the old `reevaluate_auto_paused` did).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParkingOutcome {
    /// Paths newly suppressed for the supervisor.
    pub parked: Vec<usize>,
    /// Paths newly unsuppressed for the supervisor.
    pub unparked: Vec<usize>,
    /// Whether the live auto-pause set changed.
    pub auto_paused_changed: bool,
}

/// The per-session runtime (4.117 slice 4).
///
/// Owns the supervisor state, the heartbeat / idle logic, the
/// battery-saver (standby ping + cellular parking), and the
/// adaptive pinning for one session. Constructed fresh per session
/// start, so no decision state survives a stop / restart — a new
/// runtime means a fresh supervisor schedule (no backoff carried
/// over), a fresh heartbeat cadence, empty parking sets, and an
/// empty flow table.
///
/// The supervisor task (spawned by [`SessionRuntime::spawn_supervisor`])
/// is the sole mutator of the shared supervisor state; the runtime
/// reads it through [`SessionRuntime::supervisor_due_paths`] /
/// [`SessionRuntime::supervisor_next_wakeup`] and notifies it
/// through the channels ([`SessionRuntime::note_path_lost`],
/// [`SessionRuntime::apply_paths_update`],
/// [`SessionRuntime::refresh_server_address`]).
pub struct SessionRuntime<H: PlatformHooks> {
    /// Platform hooks (slice 3 seam); held for the slice-5 loop
    /// move. Slice 4's decisions are pure and make no platform
    /// calls — see the module docs.
    hooks: Arc<H>,
    /// The runtime's clone of the session config: battery saver,
    /// cellular bind addresses, and the server dial target (kept
    /// current by [`SessionRuntime::refresh_server_address`]).
    /// The worker loop keeps its own clone for the same values.
    config: ClientConfig,
    /// Requested direct-path count (the supervisor's dial scope).
    requested_paths: usize,
    /// The worker's cancel token, watched by the supervisor task.
    cancel_token: CancellationToken,
    /// The path-set address map, shared with the worker loop and
    /// the supervisor task (which reads it at dial time).
    path_addresses: Arc<RwLock<HashMap<usize, String>>>,
    /// Where the supervisor task reports re-dial outcomes; the
    /// worker loop owns the receiver.
    redial_outcome_tx: mpsc::UnboundedSender<RedialOutcome>,
    /// Log sink for the supervisor task (`alog_info!` on Android).
    supervisor_log: Arc<dyn Fn(String) + Send + Sync>,
    /// Profiler counter the supervisor task increments per
    /// re-dial attempt (the FFI passes its session wakeup
    /// counter's field, so the snapshot still reads it live).
    redial_attempts: Arc<AtomicU64>,
    /// Supervisor channels, owned by the runtime. The receivers
    /// are held until [`SessionRuntime::spawn_supervisor`] takes
    /// them; sends before any supervisor exists buffer
    /// harmlessly, exactly as the loop's channels did.
    supervisor_lost_tx: mpsc::UnboundedSender<usize>,
    supervisor_lost_rx: Option<mpsc::UnboundedReceiver<usize>>,
    supervisor_paths_tx: mpsc::UnboundedSender<PathsUpdate>,
    supervisor_paths_rx: Option<mpsc::UnboundedReceiver<PathsUpdate>>,
    /// The live supervisor task, if spawned. Shared with the
    /// [`RuntimeShutdownHandle`] [`SessionRuntime::shutdown_handle`]
    /// returns, so the stopping thread can abort it (see that
    /// type): the task cell is the runtime's, and the handle is
    /// just a second key to it.
    supervisor_task: RuntimeShutdownHandle,
    /// The supervisor task after [`SessionRuntime::shutdown`]
    /// aborted it (kept so tests can assert it finished).
    stopped_supervisor_task: Option<tokio::task::JoinHandle<()>>,
    /// The supervisor state, shared with the task. `None` until
    /// the supervisor is spawned.
    supervisor_state: Option<Arc<Mutex<PathSupervisorState>>>,
    /// Heartbeat cadence state (steps 1/6): whether the heartbeat
    /// is on its idle cadence, the traffic-tick hysteresis count,
    /// the previous tick's time, the last standby ping, the
    /// transport count at the previous tick, and the consecutive
    /// standby-ping failures per transport vec index.
    heartbeat_idle: bool,
    heartbeat_traffic_ticks: u32,
    prev_heartbeat_tick: Instant,
    last_standby_ping: Instant,
    last_transport_count: usize,
    standby_ping_failures: HashMap<usize, u8>,
    /// Battery-saver sets (step 4): the live auto-pause set and
    /// the supervisor-suppression set.
    auto_paused_paths: HashSet<usize>,
    suppressed_paths: HashSet<usize>,
    /// Cellular bind addresses (from the session config; updated
    /// live by [`SessionRuntime::set_cellular_bind_addresses`]
    /// when a path-set change roams the cellular address).
    cellular_bind_addresses: HashSet<String>,
    /// Display / Doze mirrors, pushed by the platform layer
    /// (defaults match the loop's: screen on, not dozing).
    display_interactive: bool,
    device_idle_mode: bool,
    /// Traffic-mode engine for this session (4.51, 4.117 slice
    /// 6): the rule table the UI handed over at session start,
    /// replaceable live via [`PathControl::TrafficRules`]. Owned
    /// per session by the runtime — the FFI process-global engine
    /// this replaces could outlive a session and be read by the
    /// next one before its start table was installed. The loop
    /// reads it for every packet's pin decision; the sink no
    /// longer provides it.
    traffic_mode_engine: TrafficModeEngine,
    /// Adaptive pinning: the per-flow table and the session's
    /// monotonic clock for `decide`'s `now_ms`.
    adaptive_flows: AdaptiveFlowTable,
    adaptive_epoch: Instant,
}

impl<H: PlatformHooks> SessionRuntime<H> {
    /// Build a runtime for one session. `now` is the session's
    /// clock base: the previous-heartbeat-tick time, the
    /// standby-ping seed (due on the first active tick, as
    /// before), and the adaptive epoch. `initial_transport_count`
    /// is the transport count at construction — the first tick
    /// must not mistake the session-start set for a change.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        hooks: Arc<H>,
        config: ClientConfig,
        requested_paths: usize,
        cancel_token: CancellationToken,
        path_addresses: Arc<RwLock<HashMap<usize, String>>>,
        redial_outcome_tx: mpsc::UnboundedSender<RedialOutcome>,
        supervisor_log: Arc<dyn Fn(String) + Send + Sync>,
        redial_attempts: Arc<AtomicU64>,
        initial_transport_count: usize,
        now: Instant,
    ) -> Self {
        let cellular_bind_addresses = config
            .client
            .cellular_bind_addresses
            .iter()
            .cloned()
            .collect();
        let (supervisor_lost_tx, supervisor_lost_rx) = mpsc::unbounded_channel();
        let (supervisor_paths_tx, supervisor_paths_rx) = mpsc::unbounded_channel();
        Self {
            hooks,
            config,
            requested_paths,
            cancel_token,
            path_addresses,
            redial_outcome_tx,
            supervisor_log,
            redial_attempts,
            supervisor_lost_tx,
            supervisor_lost_rx: Some(supervisor_lost_rx),
            supervisor_paths_tx,
            supervisor_paths_rx: Some(supervisor_paths_rx),
            supervisor_task: RuntimeShutdownHandle::default(),
            stopped_supervisor_task: None,
            supervisor_state: None,
            heartbeat_idle: false,
            heartbeat_traffic_ticks: 0,
            prev_heartbeat_tick: now,
            last_standby_ping: now - STANDBY_PING_INTERVAL,
            last_transport_count: initial_transport_count,
            standby_ping_failures: HashMap::new(),
            auto_paused_paths: HashSet::new(),
            suppressed_paths: HashSet::new(),
            cellular_bind_addresses,
            display_interactive: true,
            device_idle_mode: false,
            traffic_mode_engine: TrafficModeEngine::default(),
            adaptive_flows: AdaptiveFlowTable::new(),
            adaptive_epoch: now,
        }
    }

    /// The platform hooks this runtime was built with (slice 3
    /// seam; slice 5's loop move calls them).
    pub fn hooks(&self) -> &Arc<H> {
        &self.hooks
    }

    /// The live auto-pause set (battery saver). The loop reads it
    /// for the send predicate and the snapshot's paused flags.
    pub fn auto_paused_paths(&self) -> &HashSet<usize> {
        &self.auto_paused_paths
    }

    /// Whether the heartbeat is on its idle cadence.
    pub fn heartbeat_idle(&self) -> bool {
        self.heartbeat_idle
    }

    /// The heartbeat tick: evaluate the six decision steps in the
    /// contract order (see the module docs) and return what the
    /// loop must execute. The tick never dials and never touches
    /// the supervisor schedule except through step 4's park /
    /// unpark delivery.
    pub fn tick(&mut self, input: TickInput<'_>) -> TickOutcome {
        let now = input.now;
        // 1. Heartbeat cadence (4.65): traffic-only idle with
        // hysteresis, decoupled from transport churn. A tick
        // counts as "traffic" when last_traffic advanced since
        // the previous tick; any quiet tick resets the count, so
        // a lone background packet cannot re-arm the 10 s
        // all-paths heartbeat.
        let traffic_this_tick = input.last_traffic > self.prev_heartbeat_tick;
        self.prev_heartbeat_tick = now;
        if traffic_this_tick {
            self.heartbeat_traffic_ticks += 1;
        } else {
            self.heartbeat_traffic_ticks = 0;
        }
        let heartbeat_idle_now = next_heartbeat_idle(
            self.heartbeat_idle,
            input.last_traffic,
            self.heartbeat_traffic_ticks,
            now,
            // 4.73: screen off + battery saver forces the idle
            // cadence regardless of background traffic.
            !self.display_interactive && self.config.client.battery_saver,
            // 4.77: Doze is the direct version of the same signal.
            self.device_idle_mode,
        );
        let heartbeat_period_changed = heartbeat_idle_now != self.heartbeat_idle;
        if heartbeat_period_changed {
            self.heartbeat_idle = heartbeat_idle_now;
        }
        let heartbeat_period = if self.heartbeat_idle {
            IDLE_INTERVAL
        } else {
            HEARTBEAT_ACTIVE_INTERVAL
        };
        // 2. Churn-aware idle (60 s, traffic + transport change):
        // the idle state peer pacing and battery-saver parking
        // read. Only the heartbeat cadence above uses the
        // decoupled traffic-only gate.
        let idle_now = is_idle(
            input.last_traffic,
            input.last_transport_change,
            now,
        );
        // 3. Peer-share idle pacing (4.58).
        let peer_pacing_idle = !self.display_interactive && idle_now;
        // 4. Battery saver: re-evaluate cellular parking and the
        // supervisor-suppression set from the step-2 idle state.
        // A suppression diff is sent to the supervisor here,
        // before any ping is sent.
        let parking = self.reevaluate_parking(idle_now, input.live_path_indexes);
        // 5. Transport-set change: a changed set is pinged in
        // full on this tick, so clear the standby failure map and
        // reset the standby timer to due-now. The loop updates
        // its own last_transport_change from the flag.
        let transport_set_changed = input.transport_count != self.last_transport_count;
        if transport_set_changed {
            self.standby_ping_failures.clear();
            self.last_transport_count = input.transport_count;
            self.last_standby_ping = now - STANDBY_PING_INTERVAL;
        }
        // 6. Standby ping (4.74): standbys are pinged only when
        // active AND their 60 s cadence is due. The timer resets
        // here so the cadence is measured from the last standby
        // ping, not from session start — idle stretches (where
        // standbys are not pinged at all) do not shift it.
        let ping_standbys = !self.heartbeat_idle && standby_ping_due(self.last_standby_ping, now);
        if ping_standbys {
            self.last_standby_ping = now;
        }
        TickOutcome {
            heartbeat_idle: self.heartbeat_idle,
            heartbeat_period,
            heartbeat_period_changed,
            idle_now,
            peer_pacing_idle,
            ping_standbys,
            transport_set_changed,
            parked: parking.parked.clone(),
            unparked: parking.unparked.clone(),
            auto_paused: self.auto_paused_paths.clone(),
            steps: vec![
                TickStep::HeartbeatCadence {
                    idle: self.heartbeat_idle,
                    period_changed: heartbeat_period_changed,
                },
                TickStep::Idle { idle_now },
                TickStep::PeerPacing {
                    idle: peer_pacing_idle,
                },
                TickStep::BatterySaver {
                    parked: parking.parked,
                    unparked: parking.unparked,
                },
                TickStep::TransportSet {
                    changed: transport_set_changed,
                },
                TickStep::StandbyPing { ping_standbys },
            ],
        }
    }

    /// Re-evaluate battery-saver cellular parking from the
    /// CURRENT live path set and apply it — exactly as the
    /// heartbeat tick does, but callable immediately. Called
    /// when the live path set changes (a transport is lost), so
    /// a lost non-cellular path resumes cellular at once instead
    /// of waiting up to 60 s for the next tick. A path loss is
    /// itself a transport change, so callers pass `idle`
    /// computed after updating `last_transport_change`; the
    /// recompute then clears parking. The parking rule itself is
    /// unchanged (see [`compute_auto_paused`]). No-op when
    /// battery saver is off.
    ///
    /// Also re-evaluates the supervisor-suppression set (4.64)
    /// and sends its diff to the supervisor: a newly parked
    /// cellular path stops being re-dialed, and a newly
    /// unparked one is due at once. The suppressed set is
    /// computed from the same condition, so parking and
    /// suppression flip together; the diff is sent only when
    /// the set actually changes. The diff is sorted by path
    /// index so the delivery order is deterministic.
    pub fn reevaluate_parking(
        &mut self,
        idle: bool,
        live_indexes: &[usize],
    ) -> ParkingOutcome {
        let mut outcome = ParkingOutcome::default();
        if !self.config.client.battery_saver {
            return outcome;
        }
        let desired = self
            .path_addresses
            .read()
            .expect("path address map lock poisoned");
        let desired_auto = desired_auto_paused(
            true,
            idle,
            live_indexes,
            &desired,
            &self.cellular_bind_addresses,
        );
        if desired_auto != self.auto_paused_paths {
            if desired_auto.is_empty() {
                tracing::info!("battery saver resumed cellular paths");
            } else {
                tracing::info!(
                    "battery saver parked cellular paths {:?} (idle, non-cellular path up)",
                    desired_auto
                );
            }
            outcome.auto_paused_changed = true;
            self.auto_paused_paths = desired_auto;
        }
        let desired_suppressed = desired_suppressed_paths(
            true,
            idle,
            live_indexes,
            &desired,
            &self.cellular_bind_addresses,
        );
        if desired_suppressed != self.suppressed_paths {
            let mut parked: Vec<usize> = desired_suppressed
                .difference(&self.suppressed_paths)
                .copied()
                .collect();
            let mut unparked: Vec<usize> = self
                .suppressed_paths
                .difference(&desired_suppressed)
                .copied()
                .collect();
            parked.sort_unstable();
            unparked.sort_unstable();
            if !parked.is_empty() {
                tracing::info!(
                    "battery saver suppressed supervisor re-dial for cellular paths {:?}",
                    parked
                );
            }
            if !unparked.is_empty() {
                tracing::info!(
                    "battery saver resumed supervisor re-dial for cellular paths {:?}",
                    unparked
                );
            }
            self.suppressed_paths = desired_suppressed;
            outcome.parked = parked.clone();
            outcome.unparked = unparked.clone();
            let _ = self.supervisor_paths_tx.send(PathsUpdate {
                added: Vec::new(),
                removed: Vec::new(),
                parked,
                unparked,
                server_resolved_address: None,
            });
        }
        outcome
    }

    /// A traffic burst resumes parked cellular paths immediately
    /// so the burst can spread; re-parking happens on a later
    /// tick once the session is idle again. Only the live
    /// auto-pause set is cleared — the suppression set is left
    /// for the next tick's re-evaluation, exactly as the loop
    /// did. Returns whether anything was cleared.
    pub fn clear_auto_paused_on_traffic_burst(&mut self) -> bool {
        if self.auto_paused_paths.is_empty() {
            return false;
        }
        self.auto_paused_paths.clear();
        true
    }

    /// Record one heartbeat ping's result, by transport vec
    /// index. A sent ping clears the path's consecutive-failure
    /// count; a failed ping on a standby increments it. (The
    /// active path's failures drive failover directly and are
    /// never counted here.)
    pub fn note_ping_result(&mut self, vec_index: usize, sent: bool, is_active: bool) {
        if sent {
            self.standby_ping_failures.remove(&vec_index);
        } else if !is_active {
            *self.standby_ping_failures.entry(vec_index).or_default() += 1;
        }
    }

    /// Whether a standby has failed two consecutive standby
    /// pings and is dead: evict it so the snapshot stops
    /// counting it and failover never promotes a corpse. (Two
    /// standby pings span 120 s at the 60 s standby cadence
    /// (4.74).)
    pub fn standby_dead(&self, vec_index: usize) -> bool {
        self.standby_ping_failures
            .get(&vec_index)
            .copied()
            .unwrap_or(0)
            >= 2
    }

    /// Display interactivity from the platform layer (4.58):
    /// the flag flips now, not on the next heartbeat tick, so a
    /// screen-on restores full discovery cadence immediately.
    /// Returns the peer-pacing flag for the new display state
    /// (`!interactive && is_idle(...)`), as the control arm
    /// stored it.
    pub fn set_display_interactive(
        &mut self,
        interactive: bool,
        now: Instant,
        last_traffic: Instant,
        last_transport_change: Instant,
    ) -> bool {
        self.display_interactive = interactive;
        !interactive && is_idle(last_traffic, last_transport_change, now)
    }

    /// Device idle mode (Doze) from the platform layer (4.77):
    /// the flag flips now, so the next heartbeat tick sees it
    /// immediately. The shared flag the diagnostics uploader
    /// and the peer runtime read stays loop-owned.
    pub fn set_device_idle_mode(&mut self, idle: bool) {
        self.device_idle_mode = idle;
    }

    /// Replace the session's traffic-mode engine from the JSON
    /// the UI hands over (4.51, 4.117 slice 6): session start /
    /// live update via [`PathControl::TrafficRules`]. Malformed
    /// JSON falls back to the default engine instead of breaking
    /// the session — the same rule the FFI global applied — so
    /// there is no failure to report.
    pub fn set_traffic_mode_engine(&mut self, rules_json: &str) {
        let mut engine = TrafficModeEngine::from_json_or_default(rules_json);
        // DNS-observed IPs (4.125) survive a live rule update for
        // domain rules that are still present unchanged; a removed
        // or retargeted rule's learned state is dropped.
        engine.carry_observed_from(&self.traffic_mode_engine);
        self.traffic_mode_engine = engine;
    }

    /// Snapshot the session's traffic-mode engine for one
    /// packet's pin decision. Cloned so the loop never holds a
    /// borrow across the pin; rule updates are rare and the
    /// table is small.
    pub fn traffic_mode_engine(&self) -> TrafficModeEngine {
        self.traffic_mode_engine.clone()
    }

    /// Pin one outbound packet through the adaptive table
    /// (4.100): the single entry point the pin points use, so
    /// the runtime owns the per-flow state and a restart starts
    /// with an empty table. `signals` are the live per-path
    /// signals (grades, RTT, loss); the session clock is the
    /// runtime's adaptive epoch.
    pub fn pin_for_packet(
        &mut self,
        engine: &TrafficModeEngine,
        packet: &[u8],
        count: usize,
        active_index: usize,
        signals: &[PathSignal],
    ) -> AdaptivePin {
        self.adaptive_flows.pin_for_packet(
            engine,
            packet,
            count,
            active_index,
            signals,
            self.adaptive_epoch.elapsed().as_millis() as u64,
        )
    }

    /// A transport was removed from the worker's transport vec
    /// at `removed` (4.127): remap the adaptive table's
    /// index-keyed flow pins so they keep naming the same leg
    /// (see `AdaptiveFlowTable::on_transport_removed`). The
    /// worker calls this at every transport-vec removal,
    /// alongside its `active_index` adjustment.
    /// Drain adaptive decision counts for the session summary
    /// (4.138).
    pub fn drain_adaptive_counts(&mut self) -> AdaptiveDecisionCounts {
        self.adaptive_flows.drain_decision_counts()
    }

    pub fn note_transport_removed(&mut self, removed: usize) {
        let dropped = self.adaptive_flows.on_transport_removed(removed);
        if dropped > 0 {
            tracing::info!(
                "Worker: transport[{}] removed; dropped {} adaptive flow pin(s) placed on it",
                removed,
                dropped
            );
        }
    }

    /// Count an inbound (return-path) packet toward its flow's
    /// cumulative bytes (4.101), so a download's inbound stream
    /// drives its bulk classification. Only a flow the table
    /// already tracks is counted.
    ///
    /// Also the DNS-observation feed (4.125): when the rule table
    /// has a domain rule, an inbound UDP-from-port-53 DNS response
    /// is parsed to learn IPs for those rules (exact names and
    /// their CNAME aliases only — see
    /// [`bonded_core::dns_observed`]); with no domain rule the
    /// packet is never parsed. Each newly learned address is
    /// logged at INFO (domain, IP, TTL) so the learning is
    /// verifiable from diagnostics, and returned for tests.
    /// Non-matching query names are never retained or logged.
    pub fn note_inbound(&mut self, packet: &[u8]) -> Vec<ObservedAddition> {
        let now_ms = self.adaptive_epoch.elapsed().as_millis() as u64;
        self.adaptive_flows.note_inbound(packet, now_ms);
        let additions = self.traffic_mode_engine.observe_dns_packet(packet, now_ms);
        for addition in &additions {
            tracing::info!(
                "dns-observed: domain={} ip={} ttl={}s",
                addition.domain,
                addition.ip,
                addition.ttl_secs
            );
        }
        additions
    }
}

impl<H: PlatformHooks> SessionRuntime<H> {
    /// Spawn the path supervisor for this session. `desired_paths`
    /// is every direct path the session wants; `initially_present`
    /// is the subset currently established. Missing paths become
    /// due after the supervisor's initial delay; the suppression
    /// set at spawn time is the runtime's current set (empty at
    /// session start — the session is not idle yet — the worker's
    /// current set for a mid-session spawn while battery saver
    /// already parks cellular). Returns false when a supervisor
    /// is already running for this runtime (the loop guards the
    /// mid-session spawn on [`SessionRuntime::supervisor_present`]).
    pub fn spawn_supervisor(
        &mut self,
        desired_paths: Vec<usize>,
        initially_present: Vec<usize>,
        session_id: u32,
    ) -> bool {
        if self.supervisor_task.is_present() {
            return false;
        }
        let Some(lost_rx) = self.supervisor_lost_rx.take() else {
            return false;
        };
        let Some(paths_rx) = self.supervisor_paths_rx.take() else {
            return false;
        };
        let state = Arc::new(Mutex::new(PathSupervisorState::new(
            &desired_paths,
            &initially_present,
            &self.suppressed_paths.iter().copied().collect::<Vec<_>>(),
            Instant::now(),
        )));
        if state
            .lock()
            .expect("supervisor state lock poisoned")
            .next_wakeup()
            .is_some()
        {
            (self.supervisor_log)(format!(
                "supervisor active: {} of {} direct paths present",
                initially_present.len(),
                desired_paths.len()
            ));
        }
        self.supervisor_state = Some(Arc::clone(&state));
        let task = spawn_path_supervisor(
            self.config.clone(),
            self.requested_paths,
            state,
            session_id,
            self.cancel_token.clone(),
            lost_rx,
            paths_rx,
            Arc::clone(&self.path_addresses),
            self.redial_outcome_tx.clone(),
            Arc::clone(&self.supervisor_log),
            Arc::clone(&self.redial_attempts),
        );
        self.supervisor_task.install(task);
        true
    }

    /// Whether a supervisor task is running for this runtime.
    pub fn supervisor_present(&self) -> bool {
        self.supervisor_task.is_present()
    }

    /// The supervisor state this runtime owns, shared with the
    /// supervisor task. `None` until the supervisor is spawned.
    /// The task is the state's sole mutator; readers lock it
    /// briefly (see [`SessionRuntime::supervisor_due_paths`]).
    pub fn supervisor_state(&self) -> Option<Arc<Mutex<PathSupervisorState>>> {
        self.supervisor_state.clone()
    }

    /// Paths whose re-dial is due at `now`, in path order
    /// (parked paths never due). Empty when no supervisor is
    /// spawned.
    pub fn supervisor_due_paths(&self, now: Instant) -> Vec<usize> {
        self.supervisor_state
            .as_ref()
            .map(|state| {
                state
                    .lock()
                    .expect("supervisor state lock poisoned")
                    .due_paths(now)
            })
            .unwrap_or_default()
    }

    /// The earliest moment any missing path becomes due, or
    /// `None` when nothing is missing (or no supervisor is
    /// spawned).
    pub fn supervisor_next_wakeup(&self) -> Option<Instant> {
        self.supervisor_state.as_ref().and_then(|state| {
            state
                .lock()
                .expect("supervisor state lock poisoned")
                .next_wakeup()
        })
    }

    /// Record that a path's transport is gone. Fire-and-forget:
    /// the supervisor task applies it (a duplicate notice for
    /// an already-missing path does not reset its backoff).
    /// When no supervisor exists yet the notice buffers in the
    /// channel, exactly as the loop's channel did.
    pub fn note_path_lost(&self, path: usize) {
        let _ = self.supervisor_lost_tx.send(path);
    }

    /// Forward a path-set change to the supervisor: interfaces
    /// that appeared (dial them) and interfaces that vanished
    /// (stop dialing them), plus the battery-saver park /
    /// unpark sets. A park-only update is not a network change:
    /// it does not reset bind-timeout cooldowns.
    pub fn apply_paths_update(&self, update: PathsUpdate) {
        let _ = self.supervisor_paths_tx.send(update);
    }

    /// A fresh pre-resolved server address (4.116): the DNS
    /// record moved under a dead tunnel. The runtime's config
    /// copy is updated and the address is forwarded to the
    /// supervisor, which makes every missing path due at once
    /// so the next re-dial targets the new IP. The caller
    /// validates (well-formed, differs from the current target)
    /// before calling, as the worker does.
    pub fn refresh_server_address(&mut self, address: String) {
        self.config.client.server_resolved_address = address.clone();
        let _ = self.supervisor_paths_tx.send(PathsUpdate {
            added: Vec::new(),
            removed: Vec::new(),
            parked: Vec::new(),
            unparked: Vec::new(),
            server_resolved_address: Some(address),
        });
    }

    /// Replace the cellular bind-address set (a roam can move
    /// the cellular address, and battery saver must keep
    /// parking the right path). Takes effect on the next
    /// parking evaluation.
    pub fn set_cellular_bind_addresses(&mut self, addresses: HashSet<String>) {
        self.cellular_bind_addresses = addresses;
    }

    /// Tear the runtime's supervisor down: abort its task (the
    /// worker's cancel token alone cannot stop a task
    /// mid-dial — its dial has a 30 s deadline — so a restart
    /// that only cancelled would leave the old supervisor
    /// dialing alongside the new one). Called by the worker
    /// loop once, after its main loop exits, on every exit
    /// path; the worker thread is then joined before a new
    /// session starts, so no re-dial from a stopped session
    /// can run after its replacement. A fresh runtime starts
    /// with no supervisor at all.
    ///
    /// The stopping thread can abort the same task earlier
    /// through [`SessionRuntime::shutdown_handle`]; that abort
    /// and this one share the task cell, so whichever runs
    /// first aborts and whichever runs second takes an
    /// already-aborted task (a no-op) into the stopped slot.
    pub fn shutdown(&mut self) {
        if let Some(task) = self.supervisor_task.take() {
            task.abort();
            self.stopped_supervisor_task = Some(task);
        }
    }

    /// A handle that can abort this runtime's supervisor task
    /// from outside the worker loop (4.117 slice 5): the
    /// stopping thread calls [`RuntimeShutdownHandle::shutdown`]
    /// on it, then joins the worker, whose own `shutdown()`
    /// above still runs on loop exit. `None`'s worth of task
    /// (no supervisor spawned yet) aborts as a no-op.
    pub fn shutdown_handle(&self) -> RuntimeShutdownHandle {
        self.supervisor_task.clone()
    }

    /// Whether the supervisor task stopped after
    /// [`SessionRuntime::shutdown`] (true when no supervisor
    /// was ever spawned, so a never-started runtime reads as
    /// cleanly stopped).
    pub fn supervisor_task_finished(&self) -> bool {
        match &self.stopped_supervisor_task {
            Some(task) => task.is_finished(),
            None => !self.supervisor_task.is_present(),
        }
    }
}

/// Debug controls for one direct path, sent from the app (long-press on
/// a path row) to the worker loop. Moved verbatim from
/// `bonded-ffi` (4.117 slice 5): the loop consumes it, so it lives
/// with the loop now; the FFI and the desktop C-ABI only translate
/// into it.
#[derive(Debug, Clone)]
pub enum PathControl {
    /// Pause (`paused = true`) or resume a path. A paused path stays
    /// in the transport set — heartbeats, session binding and inbound
    /// traffic are untouched — but outbound flow assignment treats it
    /// as a last resort (see [`demote_paused_paths`]), so it
    /// carries ~no traffic while a healthy path exists.
    Pause { path_index: usize, paused: bool },
    /// Tear a path's transport down and let the path supervisor
    /// re-dial it in place (multi-path sessions). On a single-path
    /// session there is no supervisor, so emptying the transport set
    /// errors the session and the platform layer restarts it.
    Reset { path_index: usize },
    /// A fresh pre-resolved server address (4.116): the DNS record
    /// moved under a dead tunnel and the platform layer re-resolved
    /// it outside the tunnel. The worker swaps its own config copy
    /// and forwards the address to the path supervisor (which holds
    /// a second config clone) so the next re-dial targets the new
    /// IP. An address identical to the live one, or one that does
    /// not parse as an "ip:port" socket address, is ignored — a bad
    /// value here would break every dial, and the platform layer
    /// already dedupes; the worker check is defense in depth.
    RefreshServerAddress { address: String },
    /// A network path-set change (an interface appeared or
    /// vanished): surgically add/remove direct paths WITHOUT
    /// restarting the session, so surviving transports (e.g. the
    /// cellular QUIC connection when Wi-Fi dies) are never
    /// recreated. Removed paths are closed, retired server-side
    /// over a surviving frame transport, and forgotten by the
    /// supervisor; added paths are dialed by the supervisor (which
    /// is spawned mid-session if the session started single-path).
    /// Diffing is by bind address (see [`diff_path_addresses`]):
    /// unbound paths are never removed by a path-set change, and a
    /// path's paused flag is kept across its removal (pause is a
    /// per-index debugging intent, and the index is reused when
    /// the interface returns).
    PathsChanged {
        bind_addresses: Vec<String>,
        cellular_bind_addresses: Vec<String>,
    },
    /// Display interactivity (screen on/off) from the platform
    /// layer (4.58): the worker combines it with the traffic idle
    /// state into the peer-runtime pacing flag. No path is touched;
    /// this only paces the peer-share browse/advertise loops.
    /// `interactive = true` means the screen is on.
    DisplayInteractive { interactive: bool },
    /// Device idle mode (Doze) from the platform layer (4.77):
    /// `PowerManager.isDeviceIdleMode()`. The worker combines it
    /// with the heartbeat idle gate (Doze forces the idle cadence,
    /// like the 4.73 screen-off + battery-saver proxy) and shares
    /// it with the diagnostics uploader (uploads deferred while
    /// dozing) and the peer runtime (advertising paused, relay
    /// attempts deferred while dozing). No path is touched.
    /// `idle = true` means the device is dozing.
    DeviceIdleMode { idle: bool },
    /// A new traffic-rules table (JSON) from the platform layer
    /// (4.51), replacing the session's traffic-mode engine live
    /// without restarting the session. This is the one control
    /// message slice 6 had to ADD to the enum: every other
    /// surface operation already had a variant, but the traffic
    /// rules used to mutate an FFI process-global engine
    /// (`TRAFFIC_MODE_ENGINE`) the sink read behind the loop's
    /// back. The engine is per-session state now, owned by the
    /// runtime (see [`SessionRuntime::set_traffic_mode_engine`]);
    /// a malformed table falls back to the default engine, so
    /// there is no failure to report and the send always
    /// succeeds when a session is running.
    TrafficRules { rules_json: String },
}

/// The seam between the session worker loop ([`SessionRuntime::run`])
/// and the FFI-owned session state (4.117 slice 5).
///
/// The loop needs to mutate the session snapshot (structure,
/// counters, pong-derived names, grades), queue inbound packets the
/// TUN sink could not take, read the per-path pin signals, and spawn
/// the diagnostics uploader — and all of that state lives in
/// `bonded-ffi` next to the snapshot JSON serialisation, which this
/// slice does NOT move. So the loop calls these methods and the FFI
/// implements them over its `AndroidSessionSnapshot` /
/// `SessionGrades` / inbound queue, using the helpers that already
/// lived there (`publish_path_stats`, `sync_transport_snapshot`,
/// `path_signals`, …) unchanged.
/// (4.117 slice 6 narrowed the seam by one method: the traffic-mode
/// engine used to be read from the sink — behind it sat an FFI
/// process-global — and is now owned per session by the runtime
/// itself, installed at start and replaced live by
/// [`PathControl::TrafficRules`].)
///
/// The trait is deliberately wide and shallow: one method per
/// snapshot operation the loop performed, so the move is a
/// mechanical relocation of the loop body with no behaviour change.
/// A later slice may narrow it (e.g. when the snapshot state itself
/// moves into the client, most of these collapse into direct field
/// writes) — until then, every method here is a verbatim move of
/// one `update_snapshot` / helper call from the FFI worker loop.
///
/// All methods are synchronous: the loop never holds the snapshot
/// lock across an await, exactly as before.
pub trait SessionLoopSink: Send + Sync {
    /// Refresh the snapshot's per-path structure (which transports
    /// exist, their path indexes and kinds, which is active) after
    /// a transport-set change. Counters survive the refresh. The
    /// desired bind address per path index travels with the
    /// publish so each snapshot row carries its own bind address
    /// (the label key): the UI joins the row to its network by
    /// address, never by vec position, so a late-added path is
    /// labelled by its own address even when the platform's
    /// priority-sorted summary list orders it differently.
    fn publish_path_stats(
        &self,
        transports: &[ClientTransport],
        path_index_of: &[Option<usize>],
        active_index: usize,
        bind_addresses: &HashMap<usize, String>,
    );
    /// Refresh the session-level transport counts / active transport
    /// name.
    fn sync_transport_snapshot(&self, transports: &[ClientTransport], active_index: usize);
    /// Refresh the snapshot's paused flags from the debug-pause set
    /// and the battery-saver auto-pause set (display truth is the OR).
    fn sync_paused_flags(
        &self,
        paused_paths: &HashSet<usize>,
        auto_paused_paths: &HashSet<usize>,
    );
    /// Refresh per-path socket byte counters from the live transports
    /// (the heartbeat tick's wire-stats refresh).
    fn refresh_wire_stats(&self, transports: &[ClientTransport]);
    /// Record a server-identity failure (possible interception) for
    /// the app to surface, attributed to the path whose connection
    /// presented the bad credentials (`None` for the pre-session
    /// identity gate).
    fn record_interception(&self, path_index: Option<usize>, detail: String);
    /// Record a server-identity failure only when none is recorded
    /// yet: the establishment-failure arm uses this so an
    /// unattributed record never overwrites a per-path marker the
    /// establish observer already recorded.
    fn record_interception_if_absent(&self, path_index: Option<usize>, detail: String);
    /// Mark the session connected (with the connect timestamp) and
    /// clear any previous error.
    fn set_connected(&self, connected_at_ms: u64);
    /// Fail the session with an error message.
    fn set_error(&self, message: String);
    /// A heartbeat PONG arrived on transport `index`: apply its
    /// server-observed address and network names (clearing stale
    /// names when the observed IP changed, 4.109) and its RTT, when
    /// present. A pong carrying no observed address or no RTT leaves
    /// the stored values alone.
    fn note_pong(
        &self,
        index: usize,
        observed: Option<SocketAddr>,
        asn_org: Option<String>,
        ptr_hostname: Option<String>,
        rtt_ms: Option<u64>,
    );
    /// Count one sent outbound user packet (once at the session
    /// level; each path that carried a copy is credited its own
    /// bytes).
    fn note_outbound_sent(&self, packet_len: u64, sent_indices: &[usize]);
    /// Count one received inbound user packet on transport `index`.
    fn note_inbound_received(&self, index: usize, payload_len: u64);
    /// Publish the latest aggregate inner-TCP rates (4.132) for
    /// the snapshot. Default no-op: only the Android snapshot
    /// surfaces them; the summary line carries them everywhere
    /// the worker runs.
    fn note_inner_tcp(&self, _rates: InnerTcpRates) {}
    /// The server-observed address of a direct path's snapshot row,
    /// for the retire frames a path-set change sends (`None` when
    /// the path has no row or no observed address yet).
    fn server_seen_address(&self, path_index: usize) -> Option<String>;
    /// Per-transport pin signals for one packet's pin decision
    /// (4.52): RTT from the last heartbeat pong, QUIC loss rate
    /// from the cumulative counters, and the session's live grade
    /// by vec index. A list shorter than the transport set pads
    /// with the all-unknown signal.
    fn path_signals(&self, count: usize) -> Vec<PathSignal>;
    /// Queue an inbound packet the TUN sink could not take (the
    /// platform layer drains the queue).
    fn queue_inbound(&self, payload: Vec<u8>);
    /// One heartbeat PING was sent (battery-profiler wakeup
    /// accounting).
    fn note_heartbeat_ping(&self);
    /// The shared counter the supervisor task increments per re-dial
    /// attempt (battery-profiler wakeup accounting, read live at
    /// snapshot serialisation). The runtime takes it at
    /// construction; the FFI returns its session wakeup counter's
    /// field, so the snapshot still reads it live.
    fn supervisor_redial_attempts(&self) -> Arc<AtomicU64>;
    /// The peer-share runtime registered an upstream relay session
    /// (accepted-peer count).
    fn note_peer_registered(&self);
    /// A peer-share relay loop terminated (accepted-peer count).
    fn note_relay_loop_terminated(&self);
    /// The peer-share runtime failed to start; the session continues
    /// without it.
    fn note_peer_share_error(&self, message: String);
    /// Hand the peer-share runtime's live relay counters to the
    /// snapshot.
    fn set_relay_stats(&self, stats: Arc<PeerShareRelayStats>);
    /// Set one path's debug-paused flag in the snapshot.
    fn set_path_paused(&self, path_index: usize, paused: bool);
    /// Spawn the periodic diagnostics uploader for this session
    /// (Android only; a no-op elsewhere or when uploads are
    /// disabled). Called once, inside the worker's async context,
    /// with the session's shared Doze flag.
    fn spawn_diagnostics_uploader(
        &self,
        config: &ClientConfig,
        dozing: Arc<AtomicBool>,
        control: Arc<DiagnosticsControl>,
    );
}

/// The transport kind name for one session transport, for the
/// snapshot's per-path rows and the worker's log lines. Moved
/// verbatim from `bonded-ffi` (4.117 slice 5): a pure mapping over
/// [`ClientTransport`], not snapshot serialisation.
pub fn client_transport_kind(transport: &ClientTransport) -> &'static str {
    match transport {
        ClientTransport::NaiveTcp(_) => "NaiveTCP",
        ClientTransport::WebSocket(_) => "WebSocketTLS",
        ClientTransport::Quic(_) => "QUIC",
        ClientTransport::PeerRelay { .. } => "PeerRelay",
        ClientTransport::WireGuard(_) => "WireGuard",
    }
}

/// Whether an error text represents a server-identity verification
/// failure: the error chain carries the `server-identity-mismatch`
/// marker, or the text is the canonical user-surfaced identity error.
/// Moved verbatim from `bonded-ffi` (4.117 slice 5).
pub fn is_identity_failure_text(text: &str) -> bool {
    text.contains("server-identity-mismatch")
        || text.contains("Server identity verification failed")
}

/// Whether an existing peer-relay leg is superseded by a newly arrived
/// leg for the same peer (4.110): same peer, and the existing leg's
/// introduction expires strictly before the new leg's. The provider's
/// RelayPathClaims lets a newer introduction take over a path, so the
/// consumer must replace the old leg, not add alongside it. Same-expiry
/// legs (the forward + reversed pair from one mutual introduction,
/// which share expires_at server-side) are NOT superseded — the
/// complementary direction is kept. Moved verbatim from `bonded-ffi`
/// (4.117 slice 5).
pub fn peer_relay_superseded(
    old_peer: &str,
    old_expires: u64,
    new_peer: &str,
    new_expires: u64,
) -> bool {
    old_peer == new_peer && old_expires < new_expires
}

/// Diff a path-set change against the worker's desired-path map
/// (`path_index -> bind address`). Returns `(removed, added)`:
/// indexes whose address vanished, and `(index, address)` pairs for
/// addresses that appeared, assigned the lowest index used by
/// neither the desired map (after removals) nor any live transport
/// (so a returning interface reuses its old index when it is free,
/// keeping pause flags and snapshot rows stable). Addresses already
/// desired are untouched even if their position in the new list
/// moved; duplicates in the new list are ignored after the first
/// occurrence. Unbound paths (no map entry) are never removed by a
/// diff — they have no address to match on. Moved verbatim from
/// `bonded-ffi` (4.117 slice 5).
pub fn diff_path_addresses(
    current: &HashMap<usize, String>,
    used_indexes: &HashSet<usize>,
    new_list: &[String],
) -> (Vec<usize>, Vec<(usize, String)>) {
    let new_set: HashSet<&str> = new_list.iter().map(String::as_str).collect();
    let mut removed: Vec<usize> = current
        .iter()
        .filter(|(_, address)| !new_set.contains(address.as_str()))
        .map(|(index, _)| *index)
        .collect();
    removed.sort_unstable();
    let removed_set: HashSet<usize> = removed.iter().copied().collect();
    let mut used: HashSet<usize> = used_indexes.difference(&removed_set).copied().collect();
    let mut seen: HashSet<&str> = current.values().map(String::as_str).collect();
    let mut added = Vec::new();
    for address in new_list {
        if seen.insert(address.as_str()) {
            let mut index = 0;
            while used.contains(&index) {
                index += 1;
            }
            used.insert(index);
            added.push((index, address.clone()));
        }
    }
    (removed, added)
}

/// Validate a refreshed server address (4.116) against the live
/// session's current one. Returns the address to apply when it is a
/// well-formed "ip:port" socket address (IPv4 or bracketed IPv6)
/// that differs from the current dial target; `None` when it is
/// malformed (a bad value would break every dial — the session keeps
/// the frozen address instead) or identical to the current one (no
/// churn: the supervisor's backoff state is evidence about the live
/// target, not about a target that never changed). Pure, so the
/// platform layer's equality rule and the worker's defense-in-depth
/// check share one definition and one test. Moved verbatim from
/// `bonded-ffi` (4.117 slice 5).
pub fn validate_refresh_address(address: &str, current: &str) -> Option<String> {
    let trimmed = address.trim();
    if trimmed.is_empty() || trimmed == current.trim() {
        return None;
    }
    trimmed.parse::<SocketAddr>().ok()?;
    Some(trimmed.to_owned())
}

/// Demote paused paths to the end of an already mode-ordered
/// candidate list (4.51), preserving the mode's order within each
/// group. The traffic-mode engine owns the ordering now (hash
/// rotation for the default mode, per-mode orders in 4.52–4.54); this
/// only applies the pause discipline on top. When every candidate is
/// paused the mode order covers all of them, so pausing everything
/// degrades to the mode's behavior instead of blackholing the session.
/// Moved verbatim from `bonded-ffi` (4.117 slice 5).
pub fn demote_paused_paths(
    candidates: Vec<usize>,
    is_paused: impl Fn(usize) -> bool,
) -> Vec<usize> {
    let (mut healthy, mut paused): (Vec<usize>, Vec<usize>) =
        candidates.into_iter().partition(|&index| !is_paused(index));
    healthy.append(&mut paused);
    healthy
}

/// The fan-out set for a redundant flow (4.54): the healthy prefix
/// of a demoted candidate list. `demote_paused_paths` is a stable
/// partition — healthy first, paused last — so taking the prefix up
/// to the first paused entry is exactly "every live transport".
/// Paused paths (debug pause and battery-saver auto-pause alike)
/// never receive a duplicate. When every candidate is paused the
/// set is empty, and the caller falls back to the ordinary try-list
/// so the packet still goes out once on a paused path instead of
/// being dropped. With one transport the set is just it, so the
/// single-transport degenerate case sends exactly one copy.
/// Moved verbatim from `bonded-ffi` (4.117 slice 5).
pub fn redundant_fan_out_targets(
    candidates: &[usize],
    is_paused: impl Fn(usize) -> bool,
) -> Vec<usize> {
    candidates
        .iter()
        .copied()
        .take_while(|&index| !is_paused(index))
        .collect()
}

/// Per-vec-index path-index slots from the worker's path map, in the
/// shape [`SessionLoopSink::publish_path_stats`] expects. Moved
/// verbatim from `bonded-ffi` (4.117 slice 5).
pub fn path_index_slots(map: &PathIndexMap, len: usize) -> Vec<Option<usize>> {
    (0..len).map(|index| map.path_of(index)).collect()
}

/// Close every transport, giving each `close_timeout` to finish.
/// Moved verbatim from `bonded-ffi` (4.117 slice 5), with the
/// timeout as a parameter instead of the FFI's const.
pub async fn close_client_transports(
    transports: &mut Vec<ClientTransport>,
    close_timeout: Duration,
) {
    for transport in transports.iter_mut() {
        let _ = tokio::time::timeout(close_timeout, transport.close()).await;
    }
}

/// Inputs to [`SessionRuntime::run`]: everything the worker loop
/// needs that the FFI owns at session start. The FFI builds this in
/// `start_android_session` (config, channels, cancel token, hooks,
/// sink) and the worker thread moves it into `run`.
pub struct SessionRunParams<H: PlatformHooks> {
    /// Platform hooks (slice 3 seam): the TUN sink, protect/bind,
    /// DNS. The runtime is also constructed with these.
    pub hooks: Arc<H>,
    /// The session config (mutable copy: the refresh arm swaps its
    /// dial target; the runtime holds its own clone).
    pub config: ClientConfig,
    /// Requested direct-path count (clamped to >= 1 by `run`).
    pub requested_paths: usize,
    /// The session's cancel token: `run` selects on it in
    /// establishment, discovery, and the main loop.
    pub cancel_token: CancellationToken,
    /// The snapshot sink (see [`SessionLoopSink`]).
    pub sink: Arc<dyn SessionLoopSink>,
    /// Outbound packets from the TUN reader.
    pub outbound_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    /// [`PathControl`] messages from the platform layer.
    pub path_control_rx: mpsc::UnboundedReceiver<PathControl>,
    /// Where `run` publishes the runtime's [`RuntimeShutdownHandle`]
    /// once the runtime exists, so the stopping thread can abort
    /// the supervisor task before joining the worker.
    pub shutdown_slot: Arc<Mutex<Option<RuntimeShutdownHandle>>>,
    /// Outer establishment timeout (30 s on Android).
    pub establish_timeout: Duration,
    /// Per-transport close timeout (100 ms on Android).
    pub transport_close_timeout: Duration,
    /// The session's traffic-mode rule table (JSON, 4.51): the
    /// runtime installs it as its engine right after
    /// construction, before any packet is pinned, so no packet
    /// is ever pinned under a stale or empty engine. Live
    /// updates arrive as [`PathControl::TrafficRules`].
    pub traffic_rules_json: String,
    /// Transports already established by the caller (test seam):
    /// when `Some`, `run` skips establishment and uses these.
    /// Production passes `None`.
    pub pre_established: Option<Vec<(usize, ClientTransport)>>,
}

/// Outcome of the session-binding discovery exchange
/// ([`discover_session`]).
enum DiscoveryOutcome {
    /// Bound: the transports that answered, their path indexes, and
    /// the session id from the binding PONG.
    Bound {
        transports: Vec<ClientTransport>,
        candidate_paths: Vec<usize>,
        session_id: u32,
    },
    /// Failed: the sink already carries the error and the transports
    /// are closed (or were never bound).
    Failed,
}

/// Complete server-side session binding on every path with an
/// initial PING/PONG discovery exchange, mirroring the Linux packet
/// loop. The server binds the session to the first frame it receives
/// after authentication (`resolve_session_binding`) and answers the
/// ping with a PONG carrying the authoritative session id, which the
/// caller adopts. Without this exchange the session sent nothing
/// until the heartbeat, and any teardown inside that window closed
/// the transports before the server ever saw a frame.
///
/// Extracted from the FFI worker loop verbatim (4.117 slice 5) so
/// [`SessionRuntime::run`] can select it against the cancel token:
/// a stop during discovery used to be ignored until the main loop
/// started (the same hole as establishment — see `run`).
async fn discover_session(
    mut transports: Vec<ClientTransport>,
    mut candidate_paths: Vec<usize>,
    dial_back_tx: &Option<mpsc::UnboundedSender<PeerShareDialBackNotification>>,
    sink: &Arc<dyn SessionLoopSink>,
    close_timeout: Duration,
) -> DiscoveryOutcome {
    let mut session_id: u32 = 0;
    let mut path_index = 0_usize;
    // Discovery timing (4.61): elapsed times below let a client log
    // be correlated with the server log to tell "ping never sent"
    // (send error) from "ping lost / server never answered" (client
    // timeout, no server-side bind) from "pong lost" (server bound
    // the session, client timed out anyway).
    let discovery_start = Instant::now();
    // Worker epoch: one value for this worker's whole life, carried
    // on every session-start binding PING so the server can retire
    // transports left by a previous worker (see FLAG_SESSION_EPOCH).
    // Supervisor re-dials never carry it (same worker, same epoch).
    let session_epoch: u64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    while path_index < transports.len() {
        let kind = client_transport_kind(&transports[path_index]);
        let ping = SessionFrame {
            header: SessionHeader {
                connection_id: 0,
                sequence: 0,
                flags: FLAG_PING | FLAG_MULTIPATH_RECV | FLAG_SESSION_EPOCH,
            },
            payload: Bytes::copy_from_slice(&session_epoch.to_be_bytes()),
        };
        if let Err(err) = transports[path_index].send(ping).await {
            tracing::warn!(
                "Worker: discovery path {} ({}) PING send failed ({}ms into discovery): {}",
                path_index,
                kind,
                discovery_start.elapsed().as_millis(),
                err
            );
            transports.remove(path_index);
            candidate_paths.remove(path_index);
            continue;
        }
        let ping_sent_at = Instant::now();
        tracing::info!(
            "Worker: discovery path {} ({}) sent session PING ({}ms into discovery)",
            path_index,
            kind,
            discovery_start.elapsed().as_millis()
        );
        match tokio::time::timeout(Duration::from_secs(10), transports[path_index].recv()).await {
            Ok(Ok(frame)) if frame.header.flags & FLAG_PONG != 0 => {
                session_id = frame.header.connection_id;
                tracing::info!(
                    "Worker: path {} ({}) bound to session {} (PONG {}ms after PING)",
                    path_index,
                    kind,
                    session_id,
                    ping_sent_at.elapsed().as_millis()
                );
                path_index += 1;
            }
            Ok(Ok(frame)) => {
                // A dial-back notification can arrive while binding
                // (the session is registered at auth, before the
                // binding PONG): forward it to the dial-back handler
                // and re-send the binding ping instead of failing
                // session start on a non-PONG frame (4.57).
                if peer_runtime::forward_dial_back_frame(&frame, dial_back_tx) {
                    continue;
                }
                let message = format!(
                    "expected session announcement pong on path {path_index} ({}), got a frame with flags={} ({}ms after PING)",
                    kind,
                    frame.header.flags,
                    ping_sent_at.elapsed().as_millis()
                );
                tracing::error!("Worker: {}", message);
                sink.set_error(message);
                close_client_transports(&mut transports, close_timeout).await;
                return DiscoveryOutcome::Failed;
            }
            Ok(Err(err)) => {
                tracing::warn!(
                    "Worker: discovery path {} ({}) recv failed ({}ms after PING): {}",
                    path_index,
                    kind,
                    ping_sent_at.elapsed().as_millis(),
                    err
                );
                transports.remove(path_index);
                candidate_paths.remove(path_index);
            }
            Err(_) => {
                tracing::warn!(
                    "Worker: discovery path {} ({}) epoch PING timed out ({}ms after PING); retrying as plain PING",
                    path_index,
                    kind,
                    ping_sent_at.elapsed().as_millis()
                );
                // Old servers drop non-empty PINGs without a PONG, so
                // an epoch binding times out against them. Retry once
                // as a plain PING before giving up on the path; a new
                // server answers the epoch PING, so this costs nothing
                // there (a late epoch PONG also satisfies the retry
                // below, since only FLAG_PONG is checked).
                let plain_ping = SessionFrame {
                    header: SessionHeader {
                        connection_id: 0,
                        sequence: 0,
                        flags: FLAG_PING | FLAG_MULTIPATH_RECV,
                    },
                    payload: Bytes::new(),
                };
                let retried = match transports[path_index].send(plain_ping).await {
                    Ok(()) => {
                        let retry_sent_at = Instant::now();
                        match tokio::time::timeout(
                            Duration::from_secs(10),
                            transports[path_index].recv(),
                        )
                        .await
                        {
                            Ok(Ok(frame)) if frame.header.flags & FLAG_PONG != 0 => {
                                session_id = frame.header.connection_id;
                                tracing::info!(
                                    "Worker: path {} ({}) bound to session {} (plain retry, PONG {}ms after retry PING)",
                                    path_index,
                                    kind,
                                    session_id,
                                    retry_sent_at.elapsed().as_millis()
                                );
                                path_index += 1;
                                true
                            }
                            _ => false,
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            "Worker: discovery path {} ({}) plain-retry PING send failed ({}ms since epoch PING): {}",
                            path_index,
                            kind,
                            ping_sent_at.elapsed().as_millis(),
                            err
                        );
                        false
                    }
                };
                if !retried {
                    tracing::warn!(
                        "Worker: path {} ({}) timed out during session discovery ({}ms since epoch PING)",
                        path_index,
                        kind,
                        ping_sent_at.elapsed().as_millis()
                    );
                    transports.remove(path_index);
                    candidate_paths.remove(path_index);
                }
            }
        }
    }
    if transports.is_empty() {
        let message = "all transport paths failed session discovery".to_owned();
        tracing::error!("Worker: {}", message);
        sink.set_error(message);
        return DiscoveryOutcome::Failed;
    }
    DiscoveryOutcome::Bound {
        transports,
        candidate_paths,
        session_id,
    }
}

impl<H: PlatformHooks> SessionRuntime<H> {
    /// The session worker loop (4.117 slice 5): the FFI's
    /// `start_android_session` worker thread, moved here verbatim.
    ///
    /// Establishes the transport paths, completes session binding
    /// (discovery), starts the peer-share runtime, then runs the
    /// main `select!` loop — polling transports, publishing
    /// snapshots, driving the supervisor — until the session is
    /// cancelled, errors, or its channels close. The FFI keeps only
    /// the thread spawn, the snapshot JSON serialisation, and the
    /// JNI entry points; everything the loop touches in the FFI
    /// goes through [`SessionLoopSink`], and platform operations go
    /// through [`PlatformHooks`].
    ///
    /// # Cancellation (the stop/start-during-connect hole)
    ///
    /// The old loop never consulted the cancel token during
    /// establishment or discovery, and `stop_android_session`
    /// abandoned the worker after 250 ms — so a stop/start during
    /// connect ran two workers concurrently (whole-codebase review
    /// finding). `run` selects on the token in BOTH phases, and
    /// the main loop has the cancel arm, so a stop exits the worker
    /// promptly from every phase; `stop` then joins the worker
    /// thread (no abandon) and the next start cannot spawn until
    /// the old worker is gone. The supervisor is aborted twice
    /// over: by the stopping thread through the
    /// [`RuntimeShutdownHandle`] published below, and by
    /// [`SessionRuntime::shutdown`] on loop exit.
    ///
    /// # Teardown order (reproduced, not redesigned)
    ///
    /// Every loop exit is a `break` to the shutdown call below
    /// (discovery / establishment failures `return` before the
    /// loop — no supervisor exists yet there, so there is nothing
    /// to shut down); `shutdown()` aborts the supervisor task
    /// first, then `run` returns and its locals drop (peer-share
    /// runtime, transports) in reverse declaration order. The
    /// panic path relies on the tokio runtime drop, as before.
    pub async fn run(params: SessionRunParams<H>) {
        let SessionRunParams {
            hooks,
            mut config,
            requested_paths,
            cancel_token,
            sink,
            mut outbound_rx,
            mut path_control_rx,
            shutdown_slot,
            establish_timeout,
            transport_close_timeout,
            traffic_rules_json,
            pre_established,
        } = params;
        // Doze flag (4.77), shared with the diagnostics uploader
        // (uploads deferred while dozing) and the peer runtime
        // (advertising paused, relay attempts deferred while
        // dozing). The worker owns it and flips it from
        // `PathControl::DeviceIdleMode`; created here, ahead of
        // the uploader spawn, so both consumers can share it.
        // Created even when diagnostics uploads are disabled — the
        // peer runtime still needs it.
        let device_idle_mode_flag = Arc::new(AtomicBool::new(false));
        // Diagnostics control (4.137): screen-on cadence + manual
        // upload, fed from the same DisplayInteractive signal as
        // peer pacing. Deactivated when this worker exits so a
        // manual press can never upload under a dead session.
        let diagnostics_control = DiagnosticsControl::new();
        // Deactivate on every exit path (establish failure,
        // shutdown, error): the detached uploader task then exits
        // and manual requests fail fast instead of uploading
        // under a dead session.
        struct DeactivateDiagnosticsOnDrop(Arc<DiagnosticsControl>);
        impl Drop for DeactivateDiagnosticsOnDrop {
            fn drop(&mut self) {
                self.0.deactivate();
            }
        }
        let _diagnostics_guard =
            DeactivateDiagnosticsOnDrop(Arc::clone(&diagnostics_control));
        // Periodic diagnostics upload (Android only; the sink is a
        // no-op elsewhere or when uploads are disabled): silent on
        // success by design; only failures surface as warnings.
        sink.spawn_diagnostics_uploader(
            &config,
            Arc::clone(&device_idle_mode_flag),
            Arc::clone(&diagnostics_control),
        );
        tracing::info!("Worker: establishing transport paths");
        // Bench instrumentation (quic-probe-diag): the WAN-session
        // dials observably never invoked the network-bind callback
        // while LAN-session dials did. Record, per establishment
        // cycle, whether this worker's config actually carries the
        // callbacks — distinguishing "config lost them" from "the
        // dial path skipped them".
        tracing::info!(
            "Worker: establish config callbacks protect={} network_bind={}",
            config.socket_protect.is_some(),
            config.socket_network_bind.is_some()
        );
        let requested_paths = requested_paths.max(1);
        // Desired direct paths, by durable path index: the bind
        // address for every path this session wants, whether or
        // not it established (a path missing at start is still
        // desired — the supervisor dials it). This map is the
        // path-set change's source of truth, shared with the
        // supervisor (which reads it at dial time, since the
        // session-start config is frozen) and with the peer-share
        // runtime (which reads it to claim one relay upstream per
        // live provider path). Paths with no config entry are
        // unbound (default-network dials) and have no entry here;
        // they are never removed by a path-set diff. Created here,
        // ahead of establishment, so every `publish_path_stats`
        // — including the first — can carry each row's own bind
        // address (the label key; see the trait method's doc).
        let path_addresses: Arc<RwLock<HashMap<usize, String>>> =
            Arc::new(RwLock::new(
                (0..requested_paths)
                    .filter_map(|path_index| {
                        config
                            .client
                            .path_bind_addresses
                            .get(path_index)
                            .map(|address| (path_index, address.clone()))
                    })
                    .collect(),
            ));
        // Path indexes of the transports establishment returns, in
        // lockstep with `transports` below: establishment now yields
        // whatever subset of the requested paths connected (a dead
        // path no longer vetoes the session), and the supervisor
        // needs the true indexes to re-dial the missing ones.
        let session_path_indexes: Vec<usize>;
        let transports = match match pre_established {
            Some(transports) => Ok(transports),
            None => {
                let sink_for_observer = Arc::clone(&sink);
                let worker_log_aggregator =
                    std::sync::Arc::new(std::sync::Mutex::new(LogAggregator::new()));
                let attempt = tokio::time::timeout(
                    establish_timeout,
                    establish_transport_paths_with_observer(
                        &config,
                        requested_paths,
                        move |message| {
                            // 4.138: same aggregation/demotion as
                            // the supervisor log; interception
                            // parsing below runs on every message
                            // regardless of suppression.
                            if is_attempt_ritual(&message) {
                                tracing::debug!("Worker: {message}");
                            } else {
                                for line in worker_log_aggregator
                                    .lock()
                                    .expect("log aggregator lock poisoned")
                                    .push(message.clone())
                                {
                                    tracing::info!("Worker: {line}");
                                }
                            }
                            // The client emits a machine-readable
                            // marker when a path's attempt fails
                            // server-identity verification; record
                            // it for the app to surface as an
                            // interception warning attributed to
                            // that path.
                            if let Some(rest) = message
                                .strip_prefix("server-identity-mismatch path_index=")
                            {
                                if let Some((index, detail)) = rest.split_once(" detail=") {
                                    if let Ok(path_index) = index.parse::<usize>() {
                                        sink_for_observer.record_interception(
                                            Some(path_index),
                                            detail.to_owned(),
                                        );
                                    }
                                }
                            }
                        },
                    ),
                );
                tokio::select! {
                    // The establish future completes (or its outer
                    // timeout fires).
                    result = attempt => match result {
                        Ok(result) => result,
                        Err(_) => Err(anyhow::anyhow!(
                            "timed out after {}s while establishing transport paths",
                            establish_timeout.as_secs()
                        )),
                    },
                    // Stopped while connecting: dropping the
                    // establish future ends the in-flight dials
                    // with the runtime; the snapshot already reads
                    // "stopped" (set by the stop call), so nothing
                    // is recorded here.
                    _ = cancel_token.cancelled() => {
                        tracing::info!(
                            "Worker: cancellation requested during establishment"
                        );
                        return;
                    }
                }
            }
        } {
            Ok(established) => {
                session_path_indexes =
                    established.iter().map(|(path_index, _)| *path_index).collect();
                tracing::info!(
                    "Transport paths established: count={} path_indexes={:?}",
                    established.len(),
                    session_path_indexes
                );
                let transports: Vec<ClientTransport> =
                    established.into_iter().map(|(_, transport)| transport).collect();
                for (index, transport) in transports.iter().enumerate() {
                    let kind = client_transport_kind(transport);
                    tracing::info!("  transport[{}] = {}", index, kind);
                }
                let now_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                sink.sync_transport_snapshot(&transports, 0);
                sink.publish_path_stats(
                    &transports,
                    &session_path_indexes
                        .iter()
                        .map(|index| Some(*index))
                        .collect::<Vec<_>>(),
                    0,
                    &path_addresses.read().expect("path address map lock poisoned"),
                );
                sink.set_connected(now_ms);
                transports
            }
            Err(err) => {
                tracing::error!("Failed to establish transport paths: {}", err);
                // Establishment returns Err only for a server-identity
                // failure. If no per-path marker was recorded (the
                // pre-session identity gate failed, before any path
                // existed), record it unattributed so the app still
                // surfaces the warning.
                if is_identity_failure_text(&format!("{err:#}")) {
                    sink.record_interception_if_absent(None, format!("{err:#}"));
                }
                sink.set_error(err.to_string());
                return;
            }
        };
        let (peer_transport_tx, mut peer_transport_rx) =
            tokio::sync::mpsc::unbounded_channel();
        let _peer_transport_hold = peer_transport_tx.clone();
        // Peer-share idle pacing (4.58): the browse loop and the
        // advertise watcher slow down while the session is idle
        // with the screen off. The worker owns the flag and
        // refreshes it from the traffic idle state (heartbeat
        // tick) and the display state the platform layer pushes
        // (`PathControl::DisplayInteractive`); the peer runtime
        // only reads it. Created here, ahead of the peer runtime
        // start, so the runtime can share it.
        let peer_pacing_idle = Arc::new(AtomicBool::new(false));
        // Display / Doze state (4.58/4.77) is owned by the session
        // runtime (constructed below): the platform layer re-pushes
        // the current state at session start, and the runtime's
        // mirrors default to screen-on / not-dozing, as the loop's
        // locals did. The shared `device_idle_mode_flag` still
        // feeds the diagnostics uploader and the peer runtime.
        let _peer_share_runtime = if config.client.peer_share_enabled {
            let peer_sink = Arc::clone(&sink);
            let peer_logger = Arc::new(move |message: String| {
                tracing::info!("PeerShare: {}", message);
                if message == "registered upstream relay session" {
                    peer_sink.note_peer_registered();
                } else if message.starts_with("relay loop terminated:") {
                    peer_sink.note_relay_loop_terminated();
                }
            });
            match peer_runtime::start_peer_share_runtime(
                &config,
                peer_transport_tx,
                Some(peer_logger),
                Some(peer_runtime::ProviderPathSource::Live(path_addresses.clone())),
                Some(peer_pacing_idle.clone()),
                Some(device_idle_mode_flag.clone()),
            )
            .await
            {
                Ok(runtime) => {
                    // Hand the runtime's live relay counters to the
                    // snapshot so the app can show what others used
                    // through this phone's paths.
                    let relay_stats = runtime.relay_stats();
                    sink.set_relay_stats(relay_stats);
                    Some(runtime)
                }
                Err(err) => {
                    // Peer-share is an enhancement, not the session itself:
                    // degrade to a direct-paths-only session instead of
                    // tearing down transports that already connected.
                    tracing::error!(
                        "Peer-share runtime failed to start; continuing without peer-share: {}",
                        err
                    );
                    sink.note_peer_share_error(err.to_string());
                    None
                }
            }
        } else {
            None
        };
        // Dial-back notifications (4.57): the session worker
        // intercepts FLAG_PEER_DIAL_BACK frames on this session's
        // transports and forwards them to the peer runtime's
        // dial-back handler, which dials the consumer back. None
        // when peer-share is off or the runtime is consumer-only
        // (no handler exists).
        let dial_back_tx = _peer_share_runtime
            .as_ref()
            .and_then(|runtime| runtime.dial_back_tx());
        // Path index of each transports[i], in lockstep: session
        // start establishes an arbitrary subset of the requested
        // paths (their true indexes, from establishment), and every
        // removal below removes from both vectors.
        let mut candidate_paths: Vec<usize> = session_path_indexes;
        if candidate_paths.len() != transports.len() {
            // Defensive: establishment's contract is one index per
            // transport; never let a drift here corrupt the map.
            candidate_paths = (0..transports.len()).collect();
        }
        // Session binding (discovery), cancel-aware: a stop here
        // used to be ignored until the main loop started, so the
        // worker kept binding a session that was already stopped.
        // Dropping the discovery future drops its transports (the
        // sockets close on drop and the server reaps the idle
        // transports); the snapshot already reads "stopped".
        let (mut transports, candidate_paths, session_id) = tokio::select! {
            outcome = discover_session(
                transports,
                candidate_paths,
                &dial_back_tx,
                &sink,
                transport_close_timeout,
            ) => match outcome {
                DiscoveryOutcome::Bound {
                    transports,
                    candidate_paths,
                    session_id,
                } => (transports, candidate_paths, session_id),
                DiscoveryOutcome::Failed => return,
            },
            _ = cancel_token.cancelled() => {
                tracing::info!("Worker: cancellation requested during discovery");
                return;
            }
        };
        sink.sync_transport_snapshot(&transports, 0);
        sink.publish_path_stats(
            &transports,
            &candidate_paths
                .iter()
                .map(|index| Some(*index))
                .collect::<Vec<_>>(),
            0,
            &path_addresses.read().expect("path address map lock poisoned"),
        );
        // F4: give every direct path a durable identity and an
        // owner. candidate_paths[i] is the path index of
        // transports[i]; the map keeps that association across the
        // worker loop's inserts/removals, and the supervisor
        // re-dials any path that is missing now or lost later.
        let mut path_index_map = PathIndexMap::new();
        for (vec_index, path_index) in candidate_paths.iter().enumerate() {
            path_index_map.insert(vec_index, *path_index);
        }
        // Debug-paused direct paths, by durable path index (not
        // vec index, which shifts on insert/remove). Paused paths
        // stay connected; only outbound assignment deprioritizes
        // them (see demote_paused_paths).
        let mut paused_paths: HashSet<usize> = HashSet::new();
        // Session runtime (4.117 slice 4): one owner for the
        // supervisor, the heartbeat / idle logic, the
        // battery-saver (standby ping + cellular parking), and
        // the adaptive pinning. Constructed fresh per session
        // start, so no decision state survives a stop /
        // restart. It owns the supervisor channels (sends
        // before any supervisor exists buffer harmlessly),
        // the heartbeat state, the parking sets, and the
        // adaptive flow table; the loop below calls
        // `runtime.tick` on every heartbeat tick and routes
        // supervisor notifications and pinning through it.
        // The supervisor is spawned for multi-path sessions;
        // a session that starts single-path grows one in the
        // PathsChanged arm.
        let (redial_outcome_tx, mut redial_outcome_rx) =
            tokio::sync::mpsc::unbounded_channel::<RedialOutcome>();
        // 4.138: aggregate repeated failure lines (first full,
        // repeats counted) and demote attempt/superseded ritual
        // to DEBUG (out of the diagnostics ring). Established /
        // bound / failure-first-occurrence stay INFO.
        let supervisor_log: Arc<dyn Fn(String) + Send + Sync> = {
            let aggregator = std::sync::Mutex::new(LogAggregator::new());
            Arc::new(move |message: String| {
                if is_attempt_ritual(&message) {
                    tracing::debug!("PathSupervisor: {message}");
                    return;
                }
                let lines = aggregator
                    .lock()
                    .expect("log aggregator lock poisoned")
                    .push(message);
                for line in lines {
                    tracing::info!("PathSupervisor: {line}");
                }
            })
        };
        let mut runtime = SessionRuntime::new(
            Arc::clone(&hooks),
            config.clone(),
            requested_paths,
            cancel_token.clone(),
            path_addresses.clone(),
            redial_outcome_tx.clone(),
            supervisor_log,
            sink.supervisor_redial_attempts(),
            transports.len(),
            Instant::now(),
        );
        // Traffic modes (4.51, 4.117 slice 6): install the rule
        // table the UI handed over before the loop starts pinning,
        // so no packet is ever pinned under a stale or empty
        // engine. The runtime owns the engine from here on; live
        // updates arrive as PathControl::TrafficRules.
        runtime.set_traffic_mode_engine(&traffic_rules_json);
        // Publish the shutdown handle so the stopping thread can
        // abort the supervisor task before joining this worker.
        if let Ok(mut slot) = shutdown_slot.lock() {
            *slot = Some(runtime.shutdown_handle());
        }
        if requested_paths >= 2 {
            runtime.spawn_supervisor(
                (0..requested_paths).collect(),
                candidate_paths.clone(),
                session_id,
            );
        }
        let mut active_index = 0_usize;
        let mut session = SessionState::new(session_id);
        let mut ping_sequence = 0u64;
        let mut last_ping_sent_ms: Option<u64> = None;
        // Adaptive heartbeat (battery): 10 s while traffic flows,
        // 60 s on the active path only while idle — see
        // bonded_core::heartbeat for the policy. While active,
        // standby paths are pinged at the 60 s standby cadence
        // (4.74), not every tick. While idle, the heartbeat goes
        // idle when the screen is off AND battery saver is on,
        // regardless of background traffic (4.73). The 10 s active
        // cadence is kept deliberately: the server reaps any
        // transport it receives nothing on for 90 s, so a 60 s
        // cadence leaves 30 s of slack and a single
        // doze/scheduler stall kills every idle standby path
        // (measured 2026-10-18: median direct-transport lifetime
        // 276 s in production logs). While idle that risk is
        // accepted for the active path too, and standby paths are
        // allowed to be reaped — they are re-pinged (and evicted
        // if dead, then re-dialed by the supervisor) when traffic
        // resumes. A fresh interval's first tick fires immediately,
        // so it is consumed below and on every mode flip.
        let mut heartbeat = tokio::time::interval(HEARTBEAT_ACTIVE_INTERVAL);
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_traffic = Instant::now();
        let mut last_transport_change = Instant::now();
        // 4.126 logging/recovery state: the periodic session
        // summary window, the data-plane blackhole watchdog, and
        // per-transport last-pong times for pong-silence eviction
        // (the Android worker previously had no silence eviction
        // at all — only standby ping *send* failures — so a
        // blackholed active path whose sends still succeeded was
        // never retired; the Linux loop has had this since the
        // pong-silence policy landed). Vec-index keyed, reseeded
        // whenever the transport count changes (indices shift).
        let mut summary_window = SessionSummaryWindow::default();
        // Inner-TCP retransmit/dup-ACK tracker (4.132): fed
        // every user packet both directions below, read on the
        // heartbeat tick for the snapshot + summary. Per-session
        // state; dropping the worker resets it.
        let mut inner_tcp = InnerTcpTracker::new();
        let mut last_summary = Instant::now();
        let mut data_plane = DataPlaneWatchdog::new(Instant::now());
        let mut last_pong_by_index: HashMap<usize, Instant> = (0..transports.len())
            .map(|index| (index, Instant::now()))
            .collect();
        let mut last_pong_transport_count = transports.len();
        // Consume the immediate first tick so the first ping fires after 10s, not instantly.
        heartbeat.tick().await;

        loop {
            tokio::select! {
                _ = cancel_token.cancelled() => {
                    tracing::info!("Worker: cancellation requested");
                    close_client_transports(&mut transports, transport_close_timeout).await;
                    break;
                }
                control = path_control_rx.recv() => {
                    match control {
                        Some(PathControl::Pause { path_index, paused }) => {
                            if paused {
                                paused_paths.insert(path_index);
                            } else {
                                paused_paths.remove(&path_index);
                            }
                            sink.set_path_paused(path_index, paused);
                            tracing::info!(
                                "Worker: path {} {}",
                                path_index,
                                if paused { "paused" } else { "resumed" }
                            );
                        }
                        Some(PathControl::DisplayInteractive { interactive }) => {
                            // Peer-share idle pacing (4.58): the
                            // flag flips now, not on the next
                            // heartbeat tick, so a screen-on
                            // restores full discovery cadence
                            // immediately. The runtime owns the
                            // display mirror and computes the
                            // pacing flag from it.
                            let pacing_idle = runtime.set_display_interactive(
                                interactive,
                                Instant::now(),
                                last_traffic,
                                last_transport_change,
                            );
                            peer_pacing_idle.store(pacing_idle, Ordering::Relaxed);
                            diagnostics_control
                                .set_display_interactive(interactive);
                            tracing::debug!(
                                "Worker: display interactive={interactive}"
                            );
                        }
                        Some(PathControl::DeviceIdleMode { idle }) => {
                            // Doze (4.77): the flag flips now, so
                            // the next heartbeat tick, the next
                            // diagnostics period, and the next
                            // peer-runtime poll all see it
                            // immediately — a wake restores full
                            // cadence without waiting out a
                            // period. The heartbeat gate reads
                            // the runtime's mirror; the uploader and
                            // the peer runtime read the shared
                            // flag.
                            runtime.set_device_idle_mode(idle);
                            device_idle_mode_flag
                                .store(idle, Ordering::Relaxed);
                            tracing::debug!("Worker: device idle mode={idle}");
                        }
                        Some(PathControl::TrafficRules { rules_json }) => {
                            // Live traffic-rules update (4.51,
                            // 4.117 slice 6): replace the
                            // session's engine; the next packet
                            // pins under the new table. A
                            // malformed table falls back to the
                            // default engine inside
                            // `set_traffic_mode_engine`, so there
                            // is no failure to report.
                            runtime.set_traffic_mode_engine(&rules_json);
                            tracing::info!(
                                "Worker: traffic rules updated"
                            );
                        }
                        Some(PathControl::Reset { path_index }) => {
                            if let Some(vec_index) =
                                path_index_map.vec_index_of(path_index)
                            {
                                paused_paths.remove(&path_index);
                                last_transport_change = Instant::now();
                                let mut transport =
                                    transports.remove(vec_index);
                                    runtime.note_transport_removed(vec_index);
                                    summary_window.on_transport_removed(vec_index);
                                let _ = transport.close().await;
                                path_index_map.on_remove(vec_index);
                                if vec_index < active_index {
                                    active_index -= 1;
                                } else if vec_index == active_index
                                    && active_index >= transports.len()
                                {
                                    active_index = 0;
                                }
                                // Battery saver (4.61): a path was
                                // reset — re-evaluate parking
                                // immediately on path loss. The
                                // runtime owns the parking sets;
                                // the snapshot's paused flags are
                                // synced only when the live
                                // auto-pause set changes, as
                                // before.
                                if runtime
                                    .reevaluate_parking(
                                        is_idle(
                                            last_traffic,
                                            last_transport_change,
                                            Instant::now(),
                                        ),
                                        &path_index_map.path_indexes(),
                                    )
                                    .auto_paused_changed
                                {
                                    sink.sync_paused_flags(
                                        &paused_paths,
                                        runtime.auto_paused_paths(),
                                    );
                                }
                                sink.sync_transport_snapshot(
                                    &transports,
                                    active_index,
                                );
                                sink.publish_path_stats(
                                    &transports,
                                    &path_index_slots(
                                        &path_index_map,
                                        transports.len(),
                                    ),
                                    active_index,
                                    &path_addresses.read().expect("path address map lock poisoned"),
                                );
                                tracing::info!(
                                    "Worker: path {} reset by debug control",
                                    path_index
                                );
                                if transports.is_empty() {
                                    // No supervisor on a single-path
                                    // session: nothing will re-dial,
                                    // so fail the session and let the
                                    // platform layer restart it.
                                    sink.set_error(format!(
                                        "path {path_index} reset with no other transport; restarting session"
                                    ));
                                    break;
                                }
                                let _ = runtime.note_path_lost(path_index);
                            } else {
                                tracing::warn!(
                                    "Worker: reset for unknown path {}",
                                    path_index
                                );
                            }
                        }
                        Some(PathControl::RefreshServerAddress { address }) => {
                            // DNS refresh (4.116): the platform
                            // layer re-resolved the server
                            // hostname outside the dead tunnel.
                            // Swap this worker's dial target and
                            // forward the address to the path
                            // supervisor, which holds a second
                            // config clone and makes every
                            // missing path due at once — the next
                            // re-dial targets the new IP. A
                            // malformed or unchanged address is
                            // ignored (see
                            // validate_refresh_address). With no
                            // supervisor (single-path session)
                            // there is nothing to forward to: the
                            // worker config still updates, and
                            // the platform layer has already
                            // persisted the fresh address, so the
                            // next session (re)start dials it.
                            match validate_refresh_address(
                                &address,
                                &config.client.server_resolved_address,
                            ) {
                                Some(fresh) => {
                                    tracing::info!(
                                        "Worker: server address refreshed {} -> {}",
                                        config.client.server_resolved_address,
                                        fresh
                                    );
                                    config.client.server_resolved_address =
                                        fresh.clone();
                                    runtime.refresh_server_address(fresh);
                                }
                                None => {
                                    tracing::info!(
                                        "Worker: ignoring refresh to {:?} (malformed or unchanged; current {})",
                                        address,
                                        config.client.server_resolved_address
                                    );
                                }
                            }
                        }
                        Some(PathControl::PathsChanged {
                            bind_addresses,
                            cellular_bind_addresses: new_cellular,
                        }) => {
                            // The cellular set rides with the path
                            // set: a roam can move the cellular
                            // address, and battery saver must keep
                            // parking the right path.
                            runtime.set_cellular_bind_addresses(
                                new_cellular.into_iter().collect(),
                            );
                            // Surgical path-set update: surviving
                            // transports are never touched (no
                            // session restart, no re-dial of
                            // healthy paths). Only remove what
                            // vanished and queue what appeared.
                            let live_indexes: HashSet<usize> =
                                path_index_map.path_indexes().into_iter().collect();
                            let (removed, added) = {
                                let desired = path_addresses
                                    .read()
                                    .expect("path address map lock poisoned");
                                diff_path_addresses(
                                    &desired,
                                    &live_indexes,
                                    &bind_addresses,
                                )
                            };
                            if removed.is_empty() && added.is_empty() {
                                tracing::info!(
                                    "Worker: path-set change is a no-op"
                                );
                            } else {
                                tracing::info!(
                                    "Worker: path-set change removed={:?} added={:?} bind_addresses={:?}",
                                    removed, added, bind_addresses
                                );
                                // Capture each removed path's
                                // server-observed address before
                                // its transport (and snapshot
                                // row) goes away, for the retire
                                // frames below.
                                let mut retire_observed: Vec<String> = Vec::new();
                                for path_index in &removed {
                                    if let Some(vec_index) =
                                        path_index_map.vec_index_of(*path_index)
                                    {
                                        if let Some(observed) =
                                            sink.server_seen_address(*path_index)
                                        {
                                            retire_observed.push(observed);
                                        }
                                        let mut transport =
                                            transports.remove(vec_index);
                                            runtime.note_transport_removed(vec_index);
                                            summary_window.on_transport_removed(vec_index);
                                        let _ = transport.close().await;
                                        path_index_map.on_remove(vec_index);
                                        // A removal is a transport
                                        // change (see is_idle).
                                        last_transport_change = Instant::now();
                                        if vec_index < active_index {
                                            active_index -= 1;
                                        } else if vec_index == active_index
                                            && active_index >= transports.len()
                                        {
                                            active_index = 0;
                                        }
                                    }
                                }
                                {
                                    let mut desired = path_addresses
                                        .write()
                                        .expect("path address map lock poisoned");
                                    for path_index in &removed {
                                        desired.remove(path_index);
                                    }
                                    for (path_index, address) in &added {
                                        desired.insert(*path_index, address.clone());
                                    }
                                }
                                // Battery saver (4.61): paths were
                                // removed — re-evaluate parking
                                // immediately on path loss, now
                                // that the address map reflects
                                // the removals.
                                if !removed.is_empty()
                                    && runtime
                                        .reevaluate_parking(
                                            is_idle(
                                                last_traffic,
                                                last_transport_change,
                                                Instant::now(),
                                            ),
                                            &path_index_map.path_indexes(),
                                        )
                                        .auto_paused_changed
                                {
                                    sink.sync_paused_flags(
                                        &paused_paths,
                                        runtime.auto_paused_paths(),
                                    );
                                }
                                let added_indexes: Vec<usize> = added
                                    .iter()
                                    .map(|(index, _)| *index)
                                    .collect();
                                if runtime.supervisor_present() {
                                    runtime.apply_paths_update(PathsUpdate {
                                        added: added_indexes,
                                        removed: removed.clone(),
                                        parked: Vec::new(),
                                        unparked: Vec::new(),
                                        server_resolved_address: None,
                                    });
                                } else if !added_indexes.is_empty() {
                                    // The session started
                                    // single-path and just grew:
                                    // give it a supervisor so
                                    // the new paths get dialed.
                                    // Desired = every direct
                                    // path now wanted (map keys
                                    // plus unbound live paths);
                                    // present = the live ones.
                                    // The update below makes
                                    // the added paths due now
                                    // (instead of the 5 s
                                    // missing-at-start delay).
                                    let desired: Vec<usize> = {
                                        let map = path_addresses
                                            .read()
                                            .expect("path address map lock poisoned");
                                        let mut d: Vec<usize> =
                                            map.keys().copied().collect();
                                        for p in path_index_map.path_indexes() {
                                            if !d.contains(&p) {
                                                d.push(p);
                                            }
                                        }
                                        d
                                    };
                                    let present =
                                        path_index_map.path_indexes();
                                    if desired.len() >= 2
                                        && runtime.spawn_supervisor(
                                            desired, present, session_id,
                                        )
                                    {
                                        runtime.apply_paths_update(PathsUpdate {
                                            added: added_indexes,
                                            removed: removed.clone(),
                                            parked: Vec::new(),
                                            unparked: Vec::new(),
                                            server_resolved_address: None,
                                        });
                                    }
                                }
                                // Retire the dead paths
                                // server-side, batched over the
                                // first surviving frame
                                // transport (QUIC/WSS — a
                                // WireGuard transport carries no
                                // session frames, and peer
                                // relays have no path index).
                                // Best effort with a short cap:
                                // if no frame transport survives
                                // (or the send stalls), the
                                // server-side idle timeout is
                                // still the backstop.
                                if !retire_observed.is_empty() {
                                    if let Some((_, survivor)) = transports
                                        .iter_mut()
                                        .enumerate()
                                        .find(|(vec_index, transport)| {
                                            path_index_map
                                                .path_of(*vec_index)
                                                .is_some()
                                                && client_transport_kind(transport)
                                                    != "WireGuard"
                                        })
                                    {
                                        for observed in retire_observed {
                                            let retire = SessionFrame {
                                                header: SessionHeader {
                                                    connection_id: session_id,
                                                    sequence: 0,
                                                    flags: FLAG_PATH_RETIRE,
                                                },
                                                payload: Bytes::from(
                                                    observed.into_bytes(),
                                                ),
                                            };
                                            let _ = tokio::time::timeout(
                                                Duration::from_millis(500),
                                                survivor.send(retire),
                                            )
                                            .await;
                                        }
                                    }
                                }
                                sink.sync_transport_snapshot(
                                    &transports,
                                    active_index,
                                );
                                sink.publish_path_stats(
                                    &transports,
                                    &path_index_slots(
                                        &path_index_map,
                                        transports.len(),
                                    ),
                                    active_index,
                                    &path_addresses.read().expect("path address map lock poisoned"),
                                );
                                if path_index_map.path_indexes().is_empty() {
                                    // No direct path left: nothing
                                    // will re-dial (and an idle
                                    // session is reaped server-side
                                    // anyway), so fail the session
                                    // and let the platform layer
                                    // restart it when an interface
                                    // returns.
                                    sink.set_error(
                                        "all direct paths removed by path-set change; restarting session"
                                            .to_owned(),
                                    );
                                    break;
                                }
                            }
                        }
                        None => {}
                    }
                }
                peer_transport = peer_transport_rx.recv() => {
                    if let Some(transport) = peer_transport {
                        let kind = client_transport_kind(&transport);
                        // 4.110: a newer leg for the same peer
                        // supersedes older legs on the same
                        // provider path — the provider's
                        // RelayPathClaims lets a newer
                        // introduction take over a path, so the
                        // consumer must REPLACE the old leg, not
                        // add alongside it. Retire any existing
                        // peer-relay transport for this peer whose
                        // introduction expires strictly before the
                        // new leg's. Same-expiry legs (the
                        // forward + reversed pair from one mutual
                        // introduction, which share expires_at
                        // server-side) are kept. The active
                        // transport is never retired here, same
                        // rule as the expiry retire check — it is
                        // picked up once it stops being active.
                        if let Some((new_peer, new_expires)) =
                            transport.peer_relay_key().map(|(p, e)| (p.to_owned(), e))
                        {
                            let mut idx = transports.len();
                            let mut retired = 0usize;
                            while idx > 0 {
                                idx -= 1;
                                if idx == active_index {
                                    continue;
                                }
                                if let Some((old_peer, old_expires)) =
                                    transports[idx].peer_relay_key()
                                {
                                    if peer_relay_superseded(
                                        old_peer,
                                        old_expires,
                                        &new_peer,
                                        new_expires,
                                    ) {
                                        let mut old = transports.remove(idx);
                                        runtime.note_transport_removed(idx);
                                        summary_window.on_transport_removed(idx);
                                        if idx < active_index {
                                            active_index -= 1;
                                        }
                                        let _ = tokio::time::timeout(
                                            transport_close_timeout,
                                            old.close(),
                                        )
                                        .await;
                                        retired += 1;
                                    }
                                }
                            }
                            if retired > 0 {
                                tracing::info!(
                                    "Worker: retired {} superseded peer-relay transport(s) for peer={}",
                                    retired,
                                    new_peer
                                );
                            }
                        }
                        transports.push(transport);
                        sink.sync_transport_snapshot(&transports, active_index);
                        sink.publish_path_stats(
                            &transports,
                            &path_index_slots(&path_index_map, transports.len()),
                            active_index,
                            &path_addresses.read().expect("path address map lock poisoned"),
                        );
                        tracing::info!(
                            "Worker: added peer-share transport kind={} total={}",
                            kind,
                            transports.len()
                        );
                    }
                }
                redial_outcome = redial_outcome_rx.recv() => {
                    match redial_outcome {
                        Some(RedialOutcome::Bound { path_index, transport, bind_address }) => {
                            let current_address = path_addresses
                                .read()
                                .expect("path address map lock poisoned")
                                .get(&path_index)
                                .cloned();
                            if path_index_map.contains_path(path_index) {
                                // Raced with another restore of the
                                // same path; keep the one already in
                                // the vec and drop the duplicate.
                                let mut duplicate = transport;
                                let _ = duplicate.close().await;
                                tracing::warn!(
                                    "Worker: path {} already present; closed duplicate re-dial",
                                    path_index
                                );
                            } else if current_address.as_deref()
                                != bind_address.as_deref()
                            {
                                // Stale re-dial: its path was
                                // removed, or re-addressed, by a
                                // path-set change while the dial
                                // was in flight (an unbound path
                                // has None on both sides and
                                // passes). Drop it, and tell the
                                // supervisor it is lost after
                                // all — otherwise the supervisor
                                // keeps it marked Present (it
                                // noted the Bound) and never
                                // re-dials the current address.
                                let mut stale = transport;
                                let _ = stale.close().await;
                                tracing::warn!(
                                    "Worker: path {} re-dial went stale (current {:?}, dialed {:?}); closed",
                                    path_index, current_address, bind_address
                                );
                                let _ = runtime.note_path_lost(path_index);
                            } else {
                                transports.push(transport);
                                path_index_map
                                    .insert(transports.len() - 1, path_index);
                                sink.sync_transport_snapshot(
                                    &transports,
                                    active_index,
                                );
                                sink.publish_path_stats(
                                    &transports,
                                    &path_index_slots(
                                        &path_index_map,
                                        transports.len(),
                                    ),
                                    active_index,
                                    &path_addresses.read().expect("path address map lock poisoned"),
                                );
                                tracing::info!(
                                    "Worker: path {} restored by supervisor total={}",
                                    path_index,
                                    transports.len()
                                );
                            }
                        }
                        Some(RedialOutcome::SessionDead { reason, path_index }) => {
                            tracing::error!(
                                "Worker: path supervisor reports the session is dead: {}",
                                reason
                            );
                            if is_identity_failure_text(&reason) {
                                sink.record_interception(
                                    path_index,
                                    reason.clone(),
                                );
                            }
                            sink.set_error(reason);
                            close_client_transports(&mut transports, transport_close_timeout).await;
                            break;
                        }
                        None => {}
                    }
                }
                maybe_packet = outbound_rx.recv() => {
                    match maybe_packet {
                        Some(packet) => {
                            if packet.is_empty() && cancel_token.is_cancelled() {
                                tracing::info!("Worker: stop signal received");
                                break;
                            }

                            // Battery saver: a traffic burst resumes
                            // parked cellular paths immediately so
                            // the burst can spread; re-parking
                            // happens on a later tick once the
                            // session is idle again.
                            if runtime.clear_auto_paused_on_traffic_burst() {
                                sink.sync_paused_flags(
                                    &paused_paths,
                                    runtime.auto_paused_paths(),
                                );
                                tracing::info!(
                                    "Worker: battery saver resumed cellular paths on traffic burst"
                                );
                            }

                            let packet_len = packet.len() as u64;
                            // Inner-TCP tracking (4.132): the
                            // packet as the phone's stack sent
                            // it, before any leg choice — a
                            // retransmit here is the phone
                            // resending, whatever leg carries it.
                            inner_tcp.observe(
                                &packet,
                                InnerDirection::Outbound,
                                unix_now_secs(),
                            );
                            // Multipath spreading: pin this packet's
                            // flow to a transport by hash, so every
                            // path carries real traffic instead of
                            // only the active one. Transports are
                            // treated equally here — direct and
                            // peer-relay alike — so future load
                            // balancing and failover changes inherit
                            // that equality instead of re-adding a
                            // direct-only filter.
                            //
                            // Traffic modes (4.51): the engine
                            // resolves the mode for this packet's
                            // destination IP and orders the try-list;
                            // with the default engine that order is
                            // exactly the hash rotation above, so a
                            // session with no rules behaves as
                            // before. Candidates are the mode-ordered
                            // transports, then the active transport
                            // as a last resort. With a single
                            // transport this reduces to exactly the
                            // pre-multipath behavior. (Ordered before
                            // the frame is built: building the frame
                            // moves the packet.)
                            //
                            // Signals (4.52): the live per-path
                            // signals — heartbeat RTT, QUIC loss,
                            // and the session's core-computed
                            // grades (4.117 slice 2: fed from the
                            // snapshot stream into the session's
                            // grade store) — so best-transport and
                            // lowest-latency have something to rank
                            // on. The default mode ignores them.
                            //
                            // Adaptive (4.100): when the resolved
                            // mode is adaptive, the pin comes from
                            // the per-flow table instead of the
                            // engine's stateless order — one call
                            // covers both, so this pin point and
                            // the Linux client loop cannot drift.
                            // The table feeds the flow's cumulative
                            // bytes (this packet's length joins
                            // them), the live signals above, and
                            // the session clock, and applies the
                            // decision: stay keeps the current leg
                            // first, a move re-pins, a bulk
                            // promotion orders the spread legs
                            // first, and a handover duplicates
                            // (then `duplicate` is true and the
                            // fan-out below runs, with the
                            // redundant flag so the server fans
                            // the return traffic out the same
                            // way) — as does sustained duplication
                            // while the home leg stays lossy. A
                            // flow pinned by a rule to another mode
                            // never reaches the table — the
                            // engine's order stands.
                            let engine = runtime.traffic_mode_engine();
                            let pin = runtime.pin_for_packet(
                                &engine,
                                &packet,
                                transports.len(),
                                active_index,
                                &sink.path_signals(transports.len()),
                            );
                            // Redundant (4.54): a flow in this mode
                            // is NOT pinned — its packet is fanned
                            // out to every live transport, and the
                            // frame carries FLAG_REDUNDANT so the
                            // server fans the return traffic out
                            // the same way (the server has no rule
                            // table; the flag is the signaling).
                            // An adaptive handover duplicates the
                            // same way, on its two legs — as does
                            // sustained duplication while the home
                            // leg stays lossy.
                            // Non-redundant flows keep the
                            // try-list discipline below.
                            let redundant = pin.duplicate;
                            let frame_flags = if redundant { FLAG_REDUNDANT } else { 0 };
                            let ordered = pin.candidates;
                            let frame = session
                                .create_outbound_frame(Bytes::from(packet), frame_flags);
                            // Paused paths go last in the try-list:
                            // they stay connected, but a healthy path
                            // is always tried first. (Relays never
                            // report paused: pause is per path index
                            // and relays have none.) Battery-saver
                            // auto-pause counts exactly like a debug
                            // pause here. Demotion preserves the
                            // mode's order within each group.
                            //
                            // The pause predicate is scoped to this
                            // block: the send loops below mutate
                            // `path_index_map`, so the closure must
                            // be dropped before they run.
                            let (candidates, fan_out) = {
                                let is_paused = |vec_index: usize| {
                                    path_index_map
                                        .path_of(vec_index)
                                        .map(|path| {
                                            paused_paths.contains(&path)
                                                || runtime
                                                    .auto_paused_paths()
                                                    .contains(&path)
                                        })
                                        .unwrap_or(false)
                                };
                                let mut candidates =
                                    demote_paused_paths(ordered, &is_paused);
                                if candidates.is_empty() {
                                    candidates.push(active_index);
                                } else if !candidates.contains(&active_index) {
                                    candidates.push(active_index);
                                }
                                // Redundant fan-out set: the healthy
                                // prefix of the demoted list — every
                                // live transport, no paused path.
                                // Empty when every transport is
                                // paused: then the fan-out is off
                                // and the ordinary try-list runs,
                                // so the packet still goes out once
                                // on a paused path instead of being
                                // dropped.
                                let fan_out = if redundant {
                                    let targets = redundant_fan_out_targets(
                                        &candidates,
                                        &is_paused,
                                    );
                                    if targets.is_empty() {
                                        None
                                    } else {
                                        Some(targets)
                                    }
                                } else {
                                    None
                                };
                                (candidates, fan_out)
                            };
                            let mut sent = false;
                            let mut sent_indices: Vec<usize> = Vec::new();
                            let mut fatal_error: Option<String> = None;
                            if let Some(targets) = fan_out {
                                // Redundant fan-out: one copy on
                                // every live transport. A failed
                                // target is removed and the fan-out
                                // continues on the rest — unlike
                                // the try-list, a success does NOT
                                // stop the loop. Targets are
                                // ascending (redundant order is
                                // index order, demotion is a stable
                                // partition), so each removal shifts
                                // every later target down by exactly
                                // one; `shift` tracks that instead
                                // of re-queuing.
                                let mut shift = 0usize;
                                for orig in targets {
                                    let index = orig - shift;
                                    match transports[index].send(frame.clone()).await {
                                        Ok(()) => {
                                            sent = true;
                                            sent_indices.push(index);
                                        }
                                        Err(err) => {
                                            tracing::warn!(
                                                "Worker: redundant send on transport[{}] failed: {}",
                                                index, err
                                            );
                                            if transports.len() == 1 {
                                                fatal_error = Some(err.to_string());
                                                break;
                                            }
                                            if let Some(lost_path) =
                                                path_index_map.path_of(index)
                                            {
                                                let _ = runtime.note_path_lost(lost_path);
                                            }
                                            last_transport_change = Instant::now();
                                            transports.remove(index);
                                            runtime.note_transport_removed(index);
                                            summary_window.on_transport_removed(index);
                                            path_index_map.on_remove(index);
                                            if index < active_index {
                                                active_index -= 1;
                                            } else if index == active_index
                                                && active_index >= transports.len()
                                            {
                                                active_index = 0;
                                            }
                                            shift += 1;
                                            // Battery saver (4.61):
                                            // re-evaluate parking
                                            // immediately on path
                                            // loss.
                                            if runtime
                                                .reevaluate_parking(
                                                    is_idle(
                                                        last_traffic,
                                                        last_transport_change,
                                                        Instant::now(),
                                                    ),
                                                    &path_index_map.path_indexes(),
                                                )
                                                .auto_paused_changed
                                            {
                                                sink.sync_paused_flags(
                                                    &paused_paths,
                                                    runtime.auto_paused_paths(),
                                                );
                                            }
                                            sink.sync_transport_snapshot(
                                                &transports,
                                                active_index,
                                            );
                                            sink.publish_path_stats(
                                                &transports,
                                                &path_index_slots(
                                                    &path_index_map,
                                                    transports.len(),
                                                ),
                                                active_index,
                                                &path_addresses.read().expect("path address map lock poisoned"),
                                            );
                                        }
                                    }
                                }
                            } else {
                                let mut send_queue: std::collections::VecDeque<usize> =
                                    candidates.into();
                                while let Some(index) = send_queue.pop_front() {
                                    match transports[index].send(frame.clone()).await {
                                        Ok(()) => {
                                            sent = true;
                                            sent_indices.push(index);
                                            break;
                                        }
                                        Err(err) => {
                                            tracing::warn!(
                                                "Worker: send on transport[{}] failed: {}",
                                                index, err
                                            );
                                            if transports.len() == 1 {
                                                fatal_error = Some(err.to_string());
                                                break;
                                            }
                                            if let Some(lost_path) =
                                                path_index_map.path_of(index)
                                            {
                                                let _ = runtime.note_path_lost(lost_path);
                                            }
                                            last_transport_change = Instant::now();
                                            transports.remove(index);
                                            runtime.note_transport_removed(index);
                                            summary_window.on_transport_removed(index);
                                            path_index_map.on_remove(index);
                                            if index < active_index {
                                                active_index -= 1;
                                            } else if index == active_index
                                                && active_index >= transports.len()
                                            {
                                                active_index = 0;
                                            }
                                            // Battery saver (4.61):
                                            // re-evaluate parking
                                            // immediately on path
                                            // loss.
                                            if runtime
                                                .reevaluate_parking(
                                                    is_idle(
                                                        last_traffic,
                                                        last_transport_change,
                                                        Instant::now(),
                                                    ),
                                                    &path_index_map.path_indexes(),
                                                )
                                                .auto_paused_changed
                                            {
                                                sink.sync_paused_flags(
                                                    &paused_paths,
                                                    runtime.auto_paused_paths(),
                                                );
                                            }
                                            // The removal shifts every
                                            // queued candidate above the
                                            // removed index down by one.
                                            for queued in send_queue.iter_mut() {
                                                if *queued > index {
                                                    *queued -= 1;
                                                }
                                            }
                                            sink.sync_transport_snapshot(
                                                &transports,
                                                active_index,
                                            );
                                            sink.publish_path_stats(
                                                &transports,
                                                &path_index_slots(
                                                    &path_index_map,
                                                    transports.len(),
                                                ),
                                                active_index,
                                                &path_addresses.read().expect("path address map lock poisoned"),
                                            );
                                        }
                                    }
                                }
                            }
                            if let Some(message) = fatal_error {
                                tracing::error!(
                                    "Worker: only one transport available, cannot failover"
                                );
                                sink.set_error(message);
                                break;
                            }
                            if sent {
                                // Outbound user traffic resets the idle clock.
                                last_traffic = Instant::now();
                                summary_window.note_outbound(packet_len, &sent_indices);
                                data_plane.note_outbound_user();
                                sink.note_outbound_sent(packet_len, &sent_indices);
                            } else {
                                // Every candidate failed but other
                                // transports remain: drop the frame
                                // (the inner IP protocols tolerate
                                // loss) and let the supervisor restore
                                // the direct paths.
                                tracing::warn!(
                                    "Worker: dropped outbound frame after all send candidates failed"
                                );
                            }
                        }
                        None => {
                            tracing::info!("Worker: outbound channel closed");
                            break;
                        }
                    }
                }
                recv_events = recv_batch(&mut transports) => {
                    // Receive on EVERY transport (multipath): downlink
                    // flows may arrive on any path now that the server
                    // spreads them per-flow for clients that advertise
                    // FLAG_MULTIPATH_RECV. Data/pong frames are handled
                    // first since they change no structure; recv errors
                    // are handled afterwards in DESCENDING index order
                    // so each removal leaves the remaining error
                    // indices valid.
                    let mut errors: Vec<(usize, anyhow::Error)> = Vec::new();
                    for (index, result) in recv_events {
                        match result {
                            Ok(frame) => {
                                // Dial-back notifications (4.57)
                                // are control frames for the peer
                                // runtime, not TUN data: intercept
                                // them BEFORE the PONG check and
                                // the TUN write so they never
                                // reach the kernel as a non-IP
                                // packet (4.56).
                                if peer_runtime::forward_dial_back_frame(&frame, &dial_back_tx)
                                {
                                    continue;
                                }
                                // Handle heartbeat pong — don't feed it to the session reorder buffer.
                                if frame.header.flags & FLAG_PONG != 0 {
                                    // Newer servers stamp the pong
                                    // payload with the source address
                                    // they see for this path's
                                    // connection: record it as the
                                    // path's public egress address.
                                    // The extended format (4.107)
                                    // also carries the network name
                                    // for that address (ASN org +
                                    // PTR hostname); the extended
                                    // decoder accepts plain
                                    // address-only payloads too, so
                                    // old servers behave exactly as
                                    // before. A name the pong
                                    // carries overwrites the stored
                                    // one on a peer leg (the pong
                                    // is the live per-leg value —
                                    // there is no introduction seed
                                    // since 4.113); a pong that
                                    // carries no name leaves the
                                    // stored one alone.
                                    let (observed, asn_org, ptr_hostname) =
                                        decode_observed_network(&frame.payload);
                                    let now_ms = SystemTime::now()
                                        .duration_since(UNIX_EPOCH)
                                        .map(|d| d.as_millis() as u64)
                                        .unwrap_or(0);
                                    let rtt_ms = last_ping_sent_ms
                                        .map(|sent| now_ms.saturating_sub(sent));
                                    // 4.126: routine pongs log at
                                    // DEBUG (the Android subscriber
                                    // is INFO+, so they leave the
                                    // diagnostics ring entirely);
                                    // RTT visibility is the slow-
                                    // pong INFO line plus the
                                    // periodic session summary.
                                    match rtt_ms {
                                        Some(rtt) if rtt >= SLOW_PONG_RTT_MS => {
                                            tracing::info!(
                                                "Heartbeat pong slow: seq={} rtt={}ms path_index={}",
                                                frame.header.sequence, rtt, index
                                            );
                                        }
                                        Some(rtt) => {
                                            tracing::debug!(
                                                "Heartbeat pong received: seq={} rtt={}ms",
                                                frame.header.sequence, rtt
                                            );
                                        }
                                        None => {
                                            tracing::debug!(
                                                "Heartbeat pong received: seq={}",
                                                frame.header.sequence
                                            );
                                        }
                                    }
                                    summary_window.note_pong(rtt_ms);
                                    data_plane.note_pong(Instant::now());
                                    last_pong_by_index
                                        .insert(index, Instant::now());
                                    sink.note_pong(
                                        index, observed, asn_org, ptr_hostname, rtt_ms,
                                    );
                                    continue;
                                }

                                // Deliver the response payload immediately without reordering.
                                // At the raw-IP VPN layer the Android kernel handles its own
                                // TCP reordering; forcing in-order delivery here causes inbound
                                // to stall whenever the server drops a response (e.g. UDP timeout).
                                if !frame.payload.is_empty() {
                                    // Inbound user traffic resets the idle clock.
                                    last_traffic = Instant::now();
                                    let payload = frame.payload.to_vec();
                                    // Adaptive (4.101): count the
                                    // return-path packet toward
                                    // its flow's cumulative
                                    // bytes, so a download's
                                    // inbound stream drives its
                                    // bulk classification (its
                                    // outbound ACKs alone never
                                    // would). Counted once,
                                    // whichever delivery route
                                    // below takes it; only a
                                    // flow the table already
                                    // tracks is counted.
                                    runtime.note_inbound(&payload);
                                    // Inner-TCP tracking (4.132):
                                    // inbound segments are the
                                    // server smoltcp stack's
                                    // transmissions to the phone.
                                    inner_tcp.observe(
                                        &payload,
                                        InnerDirection::Inbound,
                                        unix_now_secs(),
                                    );
                                    let payload_len = payload.len() as u64;
                                    let delivered_to_tun = hooks
                                        .write_to_tun(&payload)
                                        .await
                                        .is_ok();
                                    if !delivered_to_tun {
                                        sink.queue_inbound(payload);
                                    }
                                    summary_window.note_inbound(payload_len, index);
                                    data_plane.note_inbound_user(Instant::now());
                                    sink.note_inbound_received(index, payload_len);
                                }
                            }
                            Err(err) => errors.push((index, err)),
                        }
                    }
                    errors.sort_by_key(|(index, _)| std::cmp::Reverse(*index));
                    let mut session_failed = false;
                    for (index, err) in errors {
                        tracing::warn!("Worker: recv on transport[{}] failed: {}", index, err);
                        if transports.len() == 1 {
                            tracing::error!("Worker: only one transport, cannot failover");
                            sink.set_error(err.to_string());
                            session_failed = true;
                            break;
                        }

                        if let Some(lost_path) =
                            path_index_map.path_of(index)
                        {
                            let _ = runtime.note_path_lost(lost_path);
                        }
                        let was_active = index == active_index;
                        last_transport_change = Instant::now();
                        transports.remove(index);
                        runtime.note_transport_removed(index);
                        summary_window.on_transport_removed(index);
                        path_index_map.on_remove(index);
                        if index < active_index {
                            active_index -= 1;
                        } else if was_active && active_index >= transports.len() {
                            active_index = 0;
                        }
                        // Battery saver (4.61): a path was lost —
                        // re-evaluate parking immediately so a
                        // lost non-cellular path resumes cellular
                        // now instead of at the next tick.
                        if runtime
                            .reevaluate_parking(
                                is_idle(
                                    last_traffic,
                                    last_transport_change,
                                    Instant::now(),
                                ),
                                &path_index_map.path_indexes(),
                            )
                            .auto_paused_changed
                        {
                            sink.sync_paused_flags(
                                &paused_paths,
                                runtime.auto_paused_paths(),
                            );
                        }
                        sink.sync_transport_snapshot(&transports, active_index);
                        sink.publish_path_stats(
                            &transports,
                            &path_index_slots(&path_index_map, transports.len()),
                            active_index,
                            &path_addresses.read().expect("path address map lock poisoned"),
                        );
                        if was_active {
                            tracing::warn!("Worker: failover from recv error on transport[{}] to transport[{}]", index, active_index);
                        }
                    }
                    if session_failed {
                        break;
                    }
                }
                _ = heartbeat.tick() => {
                    // Heartbeat tick (4.117 slice 4): every
                    // decision on this tick — the heartbeat
                    // cadence (4.65 traffic hysteresis, 4.73
                    // screen-off + battery-saver force-idle,
                    // 4.77 Doze force-idle), the churn-aware
                    // idle (60 s, traffic + transport change),
                    // peer-share pacing (4.58), battery-saver
                    // parking (4.61/4.64), the transport-set
                    // change, and the standby-ping cadence
                    // (4.74) — is made by the session runtime in
                    // exactly this order (see
                    // SessionRuntime::tick for the contract, and
                    // its tick-order test). The loop below applies
                    // the outcome: it recreates its interval when
                    // the period flips, stores the pacing flag,
                    // syncs the snapshot's paused flags, and
                    // sends the pings the outcome asks for. The
                    // supervisor's own re-dial schedule is NOT
                    // evaluated here — the supervisor task wakes
                    // on its own sleep and dials due paths there.
                    let now = Instant::now();
                    let outcome = runtime.tick(TickInput {
                        now,
                        last_traffic,
                        last_transport_change,
                        live_path_indexes: &path_index_map.path_indexes(),
                        transport_count: transports.len(),
                    });
                    // Adaptive cadence: flip the interval when the
                    // idle state changes, consuming the fresh
                    // interval's immediate tick so a full period
                    // passes before the next ping.
                    if outcome.heartbeat_period_changed {
                        heartbeat = tokio::time::interval(outcome.heartbeat_period);
                        heartbeat.set_missed_tick_behavior(
                            tokio::time::MissedTickBehavior::Delay,
                        );
                        heartbeat.tick().await;
                        tracing::debug!(
                            "Worker: heartbeat cadence changed idle={} period_secs={}",
                            outcome.heartbeat_idle,
                            outcome.heartbeat_period.as_secs()
                        );
                    }
                    // Peer-share idle pacing (4.58): refreshed on
                    // every tick so the flag tracks the traffic
                    // idle state as well as display changes
                    // (which flip it immediately in the control
                    // arm above).
                    peer_pacing_idle.store(outcome.peer_pacing_idle, Ordering::Relaxed);
                    // Battery saver: the tick re-evaluated
                    // cellular parking. Sync flags every tick: a
                    // structural republish between ticks can
                    // restore a stale flag, and this is one cheap
                    // pass over a handful of rows.
                    if config.client.battery_saver {
                        sink.sync_paused_flags(
                            &paused_paths,
                            runtime.auto_paused_paths(),
                        );
                    }
                    // Overhead diagnostic: refresh per-path socket
                    // byte counters from the live transports.
                    // Publish only runs on structural changes, so
                    // without this the snapshot's wire bytes would
                    // go stale between republishes. Rows are in
                    // transport-vec order, matching `transports`.
                    sink.refresh_wire_stats(&transports);
                    // 4.131: feed the summary legs' loss windows
                    // from the same live counters, so the 5-minute
                    // summary line carries each leg's lost10s=.
                    summary_window.note_wire_stats(
                        unix_now_secs(),
                        &transports
                            .iter()
                            .map(|transport| transport.wire_stats())
                            .collect::<Vec<_>>(),
                    );
                    // 4.132: publish inner-TCP rates to the
                    // snapshot and the summary window on the
                    // same tick. Rates are 10 s windowed, so
                    // tick cadence (10 s active / 60 s idle)
                    // only bounds freshness, like lost10s.
                    let inner_rates = inner_tcp.rates(unix_now_secs());
                    summary_window.note_inner_tcp(inner_rates);
                    sink.note_inner_tcp(inner_rates);
                    let now_ms = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_millis() as u64)
                        .unwrap_or(0);
                    let ping = SessionFrame {
                        header: SessionHeader {
                            connection_id: 0,
                            sequence: ping_sequence,
                            // FLAG_NETWORK_NAME (4.107): ask the
                            // server for the extended PONG
                            // carrying this path's network name
                            // (ASN org + PTR) alongside the
                            // observed address. Old servers ignore
                            // the unknown bit and answer plain.
                            flags: FLAG_PING
                                | FLAG_MULTIPATH_RECV
                                | FLAG_NETWORK_NAME,
                        },
                        payload: Bytes::new(),
                    };
                    // 4.126: DEBUG, like the pong — routine
                    // heartbeat lines flooded the diagnostics
                    // ring and evicted failure events.
                    tracing::debug!("Sending heartbeat ping seq={}", ping_sequence);
                    // While active, ping the active path every tick
                    // and each standby at the 60 s standby cadence
                    // (4.74), not every path every tick: the old
                    // all-paths-every-tick heartbeat multiplied the
                    // wakeup rate by the transport count (overnight
                    // 2026-11-11/12: ~6 paths x 360 ticks/h =
                    // 2,128 pings/h). 60 s stays under the server's
                    // 90 s reap, so a live standby is never reaped
                    // for going quiet between standby pings. While
                    // idle, ping only the active path (see
                    // bonded_core::heartbeat): standby paths go
                    // silent and the server reaps them after 90s;
                    // they are re-pinged — and evicted if dead,
                    // then re-dialed by the supervisor — when
                    // traffic resumes and the fast cadence restarts.
                    // A changed transport set is pinged in full
                    // on this tick (the runtime reset its standby
                    // timer to due-now) so a newly added standby
                    // proves itself promptly instead of waiting
                    // out a 60 s standby cadence. The loop's own
                    // churn clock moves here, at the same point
                    // the old count-change block sat — after the
                    // wire counters, before the ping sends — so
                    // the churn-aware idle gate sees the change
                    // on the next tick, as before.
                    if outcome.transport_set_changed {
                        last_transport_change = Instant::now();
                    }
                    // Standbys are pinged on this tick only when
                    // active AND their 60 s cadence is due (the
                    // runtime owns the timer; idle stretches do
                    // not shift it).
                    let ping_standbys = outcome.ping_standbys;
                    let mut any_sent = false;
                    for (path_index, transport) in transports.iter_mut().enumerate() {
                        if path_index != active_index && !ping_standbys {
                            continue;
                        }
                        match transport.send(ping.clone()).await {
                            Ok(()) => {
                                any_sent = true;
                                // Wakeup accounting (battery
                                // profiler): one heartbeat PING per
                                // pinged path per tick.
                                sink.note_heartbeat_ping();
                                runtime.note_ping_result(
                                    path_index,
                                    true,
                                    path_index == active_index,
                                );
                            }
                            Err(err) => {
                                tracing::warn!(
                                    "Heartbeat ping send failed on path {}: {}",
                                    path_index,
                                    err
                                );
                                // Standby transports only: the
                                // active path's failures drive
                                // failover directly. Relay legs count
                                // here exactly like direct standbys
                                // (their expiry/closed-connection
                                // retirement below still applies).
                                // The runtime ignores active-path
                                // failures itself; the call is
                                // unconditional so the decision
                                // lives in one place.
                                runtime.note_ping_result(
                                    path_index,
                                    false,
                                    path_index == active_index,
                                );
                            }
                        }
                    }
                    if any_sent {
                        last_ping_sent_ms = Some(now_ms);
                        ping_sequence = ping_sequence.wrapping_add(1);
                    }
                    // Retire peer-relay transports that are not
                    // carrying traffic and can no longer recover: the
                    // relay's introduction has expired (the provider
                    // can never re-register it), or its QUIC
                    // connection to the provider has closed. The
                    // worker only recv()s the active path, so neither
                    // condition surfaces here on its own — sends keep
                    // succeeding into a dead connection's buffers
                    // while the provider's re-registered upstreams
                    // starve at the server. Closing the transport
                    // fires the relay's close notifier, which lets
                    // the peer runtime un-mark the peer and
                    // re-discover it. (Observed 2026-10-17: an expired
                    // dead relay lingered ~15 minutes overnight; a
                    // closed-leg relay churned provider upstreams
                    // every 30 s until its introduction expired.)
                    let now_secs = now_ms / 1000;
                    let mut retired_any = false;
                    let mut index = transports.len();
                    while index > 0 {
                        index -= 1;
                        if index == active_index {
                            continue;
                        }
                        let expired = transports[index].peer_relay_expired(now_secs);
                        let connection_closed =
                            transports[index].peer_relay_connection_closed();
                        // A standby whose heartbeat ping has
                        // failed on two consecutive standby pings
                        // is dead: evict it so the snapshot stops
                        // counting it and failover never promotes a
                        // corpse. (Two standby pings span 120 s at
                        // the 60 s standby cadence (4.74), not 20 s
                        // as under the old every-tick pinging.)
                        // (The server reaps silently, so an un-evicted
                        // zombie otherwise lingers indefinitely; the
                        // removal below also notifies the F4 path
                        // supervisor for direct paths, which re-dials
                        // the path in place, and closes a relay leg
                        // so the peer runtime re-discovers it.)
                        let standby_dead = runtime.standby_dead(index);
                        if !expired && !connection_closed && !standby_dead {
                            continue;
                        }
                        if let Some(lost_path) = path_index_map.path_of(index) {
                            let _ = runtime.note_path_lost(lost_path);
                        }
                        last_transport_change = Instant::now();
                        let mut expired_transport = transports.remove(index);
                        runtime.note_transport_removed(index);
                        summary_window.on_transport_removed(index);
                        path_index_map.on_remove(index);
                        if index < active_index {
                            active_index -= 1;
                        }
                        if standby_dead && !expired && !connection_closed {
                            tracing::warn!(
                                "Worker: retiring dead standby transport (was index {}, consecutive ping failures)",
                                index
                            );
                        } else {
                            tracing::info!(
                                "Worker: retiring peer-relay transport (was index {}, expired={}, connection_closed={})",
                                index,
                                expired,
                                connection_closed
                            );
                        }
                        let _ = tokio::time::timeout(
                            transport_close_timeout,
                            expired_transport.close(),
                        )
                        .await;
                        retired_any = true;
                    }
                    if retired_any {
                        sink.sync_transport_snapshot(&transports, active_index);
                        sink.publish_path_stats(
                            &transports,
                            &path_index_slots(&path_index_map, transports.len()),
                            active_index,
                            &path_addresses.read().expect("path address map lock poisoned"),
                        );
                        // Battery saver (4.61): transports were
                        // retired — re-evaluate parking immediately
                        // on path loss.
                        if runtime
                            .reevaluate_parking(
                                is_idle(
                                    last_traffic,
                                    last_transport_change,
                                    Instant::now(),
                                ),
                                &path_index_map.path_indexes(),
                            )
                            .auto_paused_changed
                        {
                            sink.sync_paused_flags(
                                &paused_paths,
                                runtime.auto_paused_paths(),
                            );
                        }
                    }
                    // 4.126 pong-silence eviction: a transport
                    // whose PONGs have stopped for three ping
                    // intervals is blackholed even if its sends
                    // still succeed (the Linux loop's policy;
                    // this worker previously only evicted
                    // standbys on ping *send* failures, so a
                    // silently dead active path was never
                    // retired). The active path is judged
                    // against its own cadence (30 s active /
                    // 180 s idle); standbys against the 60 s
                    // standby cadence (180 s) and only while the
                    // heartbeat is active — idle standbys are
                    // silent by design and the server reaps
                    // them. Reseed on transport-count change
                    // (vec indices shift) and when leaving the
                    // idle cadence (standbys were not pinged).
                    if transports.len() != last_pong_transport_count
                        || outcome.heartbeat_period_changed
                    {
                        last_pong_by_index = (0..transports.len())
                            .map(|index| (index, Instant::now()))
                            .collect();
                        last_pong_transport_count = transports.len();
                    }
                    let mut silent: Vec<usize> = Vec::new();
                    for index in 0..transports.len() {
                        let timeout = if index == active_index {
                            pong_silence_timeout(outcome.heartbeat_period)
                        } else if outcome.heartbeat_idle {
                            continue;
                        } else {
                            pong_silence_timeout(STANDBY_PING_INTERVAL)
                        };
                        let is_silent = last_pong_by_index
                            .get(&index)
                            .map(|pong| now.duration_since(*pong) > timeout)
                            .unwrap_or(false);
                        if is_silent {
                            tracing::warn!(
                                "Worker: heartbeat timeout: no PONG on transport[{}] for {}s, dropping blackholed path",
                                index,
                                timeout.as_secs()
                            );
                            silent.push(index);
                        }
                    }
                    // Descending order: removals leave lower
                    // indices valid.
                    silent.sort_unstable_by(|a, b| b.cmp(a));
                    let mut evicted_any = false;
                    let mut session_dead = false;
                    for index in silent {
                        if transports.len() == 1 {
                            tracing::error!(
                                "Worker: only one transport and it is pong-silent, cannot failover"
                            );
                            sink.set_error(
                                "heartbeat timeout: no PONG from the only transport; restarting session"
                                    .to_owned(),
                            );
                            session_dead = true;
                            break;
                        }
                        if let Some(lost_path) = path_index_map.path_of(index) {
                            let _ = runtime.note_path_lost(lost_path);
                        }
                        last_transport_change = Instant::now();
                        let mut dead_transport = transports.remove(index);
                        runtime.note_transport_removed(index);
                        summary_window.on_transport_removed(index);
                        path_index_map.on_remove(index);
                        if index < active_index {
                            active_index -= 1;
                        } else if index == active_index
                            && active_index >= transports.len()
                        {
                            active_index = 0;
                        }
                        let _ = tokio::time::timeout(
                            transport_close_timeout,
                            dead_transport.close(),
                        )
                        .await;
                        evicted_any = true;
                    }
                    if session_dead {
                        break;
                    }
                    if evicted_any {
                        sink.sync_transport_snapshot(&transports, active_index);
                        sink.publish_path_stats(
                            &transports,
                            &path_index_slots(&path_index_map, transports.len()),
                            active_index,
                            &path_addresses.read().expect("path address map lock poisoned"),
                        );
                        if runtime
                            .reevaluate_parking(
                                is_idle(
                                    last_traffic,
                                    last_transport_change,
                                    Instant::now(),
                                ),
                                &path_index_map.path_indexes(),
                            )
                            .auto_paused_changed
                        {
                            sink.sync_paused_flags(
                                &paused_paths,
                                runtime.auto_paused_paths(),
                            );
                        }
                    }
                    // 4.126 data-plane blackhole watchdog:
                    // pongs alive but no inbound user traffic
                    // while outbound flows — fail the session so
                    // the platform layer restarts it (the
                    // recovery that worked by hand 2026-12-18).
                    if data_plane.blackholed(now) {
                        tracing::error!(
                            "Worker: data plane blackholed: {} outbound packets, no inbound user traffic for {}s, heartbeat pongs alive; restarting session",
                            data_plane.outbound_since_inbound(),
                            data_plane.inbound_silence_secs(now)
                        );
                        sink.set_error(
                            "data plane blackholed (outbound flowing, no inbound, heartbeat alive); restarting session"
                                .to_owned(),
                        );
                        break;
                    }
                    // 4.126 periodic session summary (INFO).
                    if now.duration_since(last_summary) >= SESSION_SUMMARY_INTERVAL {
                        last_summary = now;
                        summary_window.note_adaptive(runtime.drain_adaptive_counts());
                        tracing::info!(
                            "{}",
                            summary_window.drain_line(
                                transports.len(),
                                active_index,
                                SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map(|d| d.as_secs())
                                    .unwrap_or(0),
                            )
                        );
                    }
                }
            }
        }
        // Session runtime (4.117 slice 4): stop the supervisor
        // task. The cancel token alone cannot stop it mid-dial
        // (a dial deadline is 15 s), so shutdown() aborts the
        // task; the worker thread is joined before a new session
        // starts, so no old supervisor can dial alongside the
        // new session's. Every loop exit is a `break` to here
        // (discovery returns are before the loop); the panic
        // path relies on the tokio runtime drop, as before.
        runtime.shutdown();
        tracing::info!("Worker thread: exiting main loop");
    }
}

/// Outer establishment timeout for a session start (30 s — was
/// `ANDROID_PATH_ESTABLISH_TIMEOUT` in the FFI, Android and
/// desktop alike: with two paths and a bind-aware attempt first,
/// path 0 can take close to 16 s before the inner layer reports a
/// failure, so the outer wrapper never races the inner per-attempt
/// timeouts).
pub const DEFAULT_ESTABLISH_TIMEOUT: Duration = Duration::from_secs(30);

/// Per-transport close timeout (100 ms — was
/// `ANDROID_TRANSPORT_CLOSE_TIMEOUT` in the FFI).
pub const DEFAULT_TRANSPORT_CLOSE_TIMEOUT: Duration = Duration::from_millis(100);

/// Install the rustls crypto provider (ring) once. Moved verbatim
/// from `bonded-ffi` (4.117 slice 6): a session opens TLS
/// connections (QUIC / WSS transports), so the provider must be
/// installed before the worker spawns — on desktop there is no
/// `JNI_OnLoad` to do it. Called by [`SessionHandle::start`] and
/// by the pairing entry points, which dial on their own. Public
/// because the FFI also calls it from `JNI_OnLoad`, to install the
/// provider at library load time (before any session or pairing
/// call).
pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Move WireGuard to the front of the transport preference list for
/// battery saver (it is the cheapest transport per byte: kernel
/// crypto, no TLS/QUIC framing). No-op when WireGuard is absent or
/// already first; the remaining order is unchanged. Moved verbatim
/// from `bonded-ffi` (4.117 slice 6): it is session-start config
/// assembly, applied to the effective list whether it came from
/// the server record or the default.
pub(crate) fn prefer_wireguard_first(protocols: &mut Vec<String>) {
    if let Some(position) = protocols
        .iter()
        .position(|protocol| protocol.eq_ignore_ascii_case("wireguard"))
    {
        let wireguard = protocols.remove(position);
        protocols.insert(0, wireguard);
    }
}

/// Typed session-start parameters — the shared entry point's start
/// contract (4.117 slice 6).
///
/// Both platform surfaces translate their wire format into this
/// one struct (JNI: eighteen scalar args; C-ABI: one JSON object)
/// and the client owns all config assembly from here on: the base
/// client config, the protocol list, battery-saver ordering,
/// peer-share normalisation, and the socket callbacks. The FFI
/// translates wire formats into this struct; it decides nothing.
pub struct SessionStartConfig {
    /// Server address as configured ("host:port" or a hostname).
    pub server_address: String,
    /// Pre-resolved server address ("ip:port", "" = resolve).
    pub resolved_server_address: String,
    /// Base64 server identity public key.
    pub server_public_key: String,
    /// Device model reported in the auth hello (4.119 slice 2):
    /// the Android device name (`Settings.Global.DEVICE_NAME`,
    /// `Build.MODEL` fallback) supplied by the platform layer at
    /// session start. Empty (the default) means the caller has no
    /// platform name, and [`SessionStartConfig::base_client_config`]
    /// falls back to the historical `"android-client"` label.
    pub device_model: String,
    /// Preferred protocols, in order (already split from the
    /// platform's CSV / JSON form; empty = the default list
    /// `h3,wireguard,wss`).
    pub protocols: Vec<String>,
    /// Requested direct-path count (clamped to >= 1).
    pub requested_paths: usize,
    /// Direct-path bind addresses.
    pub bind_addresses: Vec<String>,
    /// Cellular bind addresses.
    pub cellular_bind_addresses: Vec<String>,
    /// Peer sharing enabled (provide uplinks to peers).
    pub peer_share_enabled: bool,
    /// Bind address for the peer listener (None = any).
    pub peer_share_bind_address: Option<String>,
    /// IP to advertise to peers (None = auto).
    pub peer_share_advertise_ip: Option<String>,
    /// Max peer-share consumers.
    pub peer_share_max_consumers: u32,
    /// Peer-share relay bandwidth cap in kbps (0 = unlimited).
    pub peer_share_relay_bandwidth_kbps: u64,
    /// Periodic diagnostics upload enabled.
    pub diagnostics_upload_enabled: bool,
    /// Diagnostics upload period in seconds.
    pub diagnostics_upload_period_secs: u64,
    /// Writable dir for keys/state.
    pub storage_dir: PathBuf,
    /// Battery saver on.
    pub battery_saver: bool,
    /// The traffic-mode rule table (JSON) the UI handed over at
    /// session start; the runtime installs it before pinning.
    pub traffic_rules_json: String,
    /// Platform socket callbacks (Android `VpnService.protect` /
    /// bindSocket, installed by the FFI; `None` on desktop).
    /// Carried here so the client config the transports dial
    /// with has them, and the platform hooks the FFI builds from
    /// the same closures agree with it.
    pub socket_protect: Option<SocketProtectFn>,
    pub socket_network_bind: Option<SocketNetworkBindFn>,
    /// Outer establishment timeout.
    pub establish_timeout: Duration,
    /// Per-transport close timeout.
    pub transport_close_timeout: Duration,
}

impl Default for SessionStartConfig {
    fn default() -> Self {
        Self {
            server_address: String::new(),
            resolved_server_address: String::new(),
            server_public_key: String::new(),
            device_model: "android-client".to_owned(),
            protocols: Vec::new(),
            requested_paths: 1,
            bind_addresses: Vec::new(),
            cellular_bind_addresses: Vec::new(),
            peer_share_enabled: false,
            peer_share_bind_address: None,
            peer_share_advertise_ip: None,
            peer_share_max_consumers: 1,
            peer_share_relay_bandwidth_kbps: 0,
            diagnostics_upload_enabled: false,
            diagnostics_upload_period_secs: 900,
            storage_dir: PathBuf::new(),
            battery_saver: false,
            traffic_rules_json: "{}".to_owned(),
            socket_protect: None,
            socket_network_bind: None,
            establish_timeout: DEFAULT_ESTABLISH_TIMEOUT,
            transport_close_timeout: DEFAULT_TRANSPORT_CLOSE_TIMEOUT,
        }
    }
}

impl SessionStartConfig {
    /// The base [`ClientConfig`] for a storage dir + server
    /// identity: device name, server addresses/key, the default
    /// protocol list, and the device key paths. The session start
    /// builds on this ([`SessionStartConfig::into_client_config`]);
    /// the pairing entry points use it directly (they dial
    /// without a session). Moved verbatim from `bonded-ffi`'s
    /// `android_client_config` (4.117 slice 6) — except the device
    /// name, which is now the supplied model (4.119 slice 2):
    /// the platform's Android device name on the session path,
    /// the historical `"android-client"` label when the caller
    /// passes a blank model. The pairing entry points take the
    /// same model from their callers (4.119 slice 2b): the JNI
    /// layer passes the Android device name, the desktop C-ABI
    /// passes blank. The name is no longer local-only: the
    /// client sends it as `device_model` in the auth hello on
    /// every (re)connect, and the server records it per device
    /// key (slice 1).
    pub fn base_client_config(
        server_address: &str,
        resolved_server_address: &str,
        server_public_key: &str,
        storage_dir: &Path,
        device_model: &str,
    ) -> ClientConfig {
        let mut config = ClientConfig::default();
        config.client.device_name = if device_model.trim().is_empty() {
            "android-client".to_owned()
        } else {
            device_model.to_owned()
        };
        config.client.server_public_address = server_address.to_owned();
        config.client.server_websocket_address = server_address.to_owned();
        config.client.server_resolved_address = resolved_server_address.to_owned();
        config.client.server_public_key = server_public_key.to_owned();
        config.client.preferred_protocols =
            vec!["h3".to_owned(), "wireguard".to_owned(), "wss".to_owned()];
        config.client.allow_insecure_debug_transports = false;
        config.client.private_key_path = storage_dir
            .join("bonded-device-key.pem")
            .display()
            .to_string();
        config.client.public_key_path = storage_dir
            .join("bonded-device-key.pub")
            .display()
            .to_string();
        config
    }

    /// Assemble the full session [`ClientConfig`] from this start
    /// config. Moved verbatim from `bonded-ffi`'s
    /// `start_android_session` config block (4.117 slice 6):
    /// protocol gating, battery-saver ordering, bind addresses,
    /// peer-share settings, and the socket callbacks.
    pub fn into_client_config(self) -> ClientConfig {
        let mut config = Self::base_client_config(
            &self.server_address,
            &self.resolved_server_address,
            &self.server_public_key,
            &self.storage_dir,
            &self.device_model,
        );
        if !self.protocols.is_empty() {
            config.client.allow_insecure_debug_transports = self
                .protocols
                .iter()
                .any(|protocol| protocol.eq_ignore_ascii_case("naive_tcp"));
            config.client.preferred_protocols = self.protocols;
        }
        // Battery saver: WireGuard first (cheapest transport per
        // byte), applied to the effective list whether it came
        // from the server record or the default. When off, the
        // order is untouched.
        config.client.battery_saver = self.battery_saver;
        config.client.cellular_bind_addresses = self.cellular_bind_addresses;
        if self.battery_saver {
            prefer_wireguard_first(&mut config.client.preferred_protocols);
        }
        if !self.bind_addresses.is_empty() {
            config.client.path_bind_addresses = self.bind_addresses;
        }
        config.client.peer_share_enabled = self.peer_share_enabled;
        config.client.peer_share_max_consumers = self.peer_share_max_consumers.max(1);
        config.client.peer_share_relay_bandwidth_kbps = self.peer_share_relay_bandwidth_kbps;
        config.client.diagnostics_upload_enabled = self.diagnostics_upload_enabled;
        config.client.diagnostics_upload_period_secs = self.diagnostics_upload_period_secs;
        if let Some(bind_address) = self.peer_share_bind_address {
            config.client.peer_share_bind_address = bind_address;
        }
        if let Some(advertise_ip) = self.peer_share_advertise_ip {
            config.client.peer_share_advertise_ip = advertise_ip;
        }
        config.socket_protect = self.socket_protect;
        config.socket_network_bind = self.socket_network_bind;
        config
    }
}

/// One live session: the shared entry point both platform surfaces
/// call (4.117 slice 6) — one handle, one control enum
/// ([`PathControl`]).
///
/// The FFI keeps the process's current-session slot and the
/// snapshot the UI reads; this handle owns the worker thread, its
/// channels, and the cancel token. Starting a session is
/// [`SessionHandle::start`]; every live control is
/// [`SessionHandle::send_control`]; stopping is
/// [`SessionHandle::stop`], which joins the worker — the
/// stop/start-during-connect double-worker hole stays closed
/// because a new start cannot return until the old worker is
/// gone (the FFI stops the current session first, as before).
pub struct SessionHandle {
    outbound_tx: mpsc::UnboundedSender<Vec<u8>>,
    path_control_tx: mpsc::UnboundedSender<PathControl>,
    cancel_token: CancellationToken,
    /// The running session's supervisor shutdown handle,
    /// published by [`SessionRuntime::run`] once the runtime
    /// exists (4.117 slice 5). `stop` aborts the supervisor
    /// through it before joining the worker, so no re-dial from
    /// the stopped session can run after its replacement starts.
    /// `None` until the worker publishes it (a stop before then
    /// only cancels the token — the worker never got far enough
    /// to spawn a supervisor).
    shutdown_slot: Arc<Mutex<Option<RuntimeShutdownHandle>>>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl SessionHandle {
    /// Start a session: the shared entry point. Builds the
    /// session config from `start`, wires the channels, and
    /// spawns the worker thread running [`SessionRuntime::run`].
    /// The worker owns its tokio runtime and reports a
    /// runtime-build failure or a panic through the sink's
    /// `set_error` (the snapshot reads "error", as the FFI's
    /// worker did before this slice). Returns an error only
    /// when the worker thread itself cannot be spawned — the
    /// caller (FFI) records that on the snapshot.
    pub fn start<H: PlatformHooks + 'static>(
        hooks: Arc<H>,
        sink: Arc<dyn SessionLoopSink>,
        start: SessionStartConfig,
    ) -> anyhow::Result<Self> {
        // A session opens TLS connections (QUIC / WSS
        // transports), so make sure the crypto provider is
        // installed before the worker spawns — on desktop there
        // is no JNI_OnLoad to do it.
        ensure_crypto_provider();
        let traffic_rules_json = start.traffic_rules_json.clone();
        let establish_timeout = start.establish_timeout;
        let transport_close_timeout = start.transport_close_timeout;
        let requested_paths = start.requested_paths.max(1);
        let config = start.into_client_config();

        let (outbound_tx, outbound_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (path_control_tx, path_control_rx) = mpsc::unbounded_channel::<PathControl>();
        let cancel_token = CancellationToken::new();
        let shutdown_slot = Arc::new(Mutex::new(None));

        let params = SessionRunParams {
            hooks,
            config,
            requested_paths,
            cancel_token: cancel_token.clone(),
            sink: Arc::clone(&sink),
            outbound_rx,
            path_control_rx,
            shutdown_slot: Arc::clone(&shutdown_slot),
            establish_timeout,
            transport_close_timeout,
            traffic_rules_json,
            pre_established: None,
        };

        // The worker thread is named so a lifecycle test (and a
        // debugger) can tell a live session worker from any other
        // thread: after `stop` returns, no thread by this name may
        // remain — that is the observable proof the old worker is
        // gone and the next start cannot run two workers at once.
        // (13 chars, so Linux's 15-char /proc comm limit keeps it
        // whole.)
        let sink_for_errors = Arc::clone(&sink);
        let worker = std::thread::Builder::new()
            .name("bonded-worker".to_owned())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(err) => {
                        tracing::error!("Failed to create tokio runtime: {}", err);
                        sink_for_errors.set_error(format!(
                            "failed to create tokio runtime: {err}"
                        ));
                        return;
                    }
                };

                // The session worker loop (4.117 slice 5): the
                // whole loop — establishment, discovery, the main
                // select, teardown — lives in
                // `SessionRuntime::run`. This thread only owns the
                // tokio runtime and the panic translation, as
                // before.
                let catch_result =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        runtime.block_on(SessionRuntime::run(params));
                    }));
                if let Err(panic_val) = catch_result {
                    let msg = panic_val
                        .downcast_ref::<String>()
                        .map(String::as_str)
                        .or_else(|| panic_val.downcast_ref::<&str>().copied())
                        .unwrap_or("(non-string panic payload)");
                    tracing::error!("Worker panicked: {}", msg);
                    sink_for_errors.set_error(format!("worker panicked: {msg}"));
                }
            });
        let worker = match worker {
            Ok(worker) => worker,
            Err(err) => {
                tracing::error!("Failed to spawn session worker thread: {}", err);
                return Err(anyhow::anyhow!(
                    "failed to spawn session worker thread: {err}"
                ));
            }
        };

        Ok(Self {
            outbound_tx,
            path_control_tx,
            cancel_token,
            shutdown_slot,
            worker: Some(worker),
        })
    }

    /// Send one control message to the running session worker.
    /// Shared by the JNI wrappers and the desktop C-ABI through
    /// the FFI slot: both are thin translation layers over this.
    /// Returns false when no worker is running (the caller
    /// re-pushes the current state at session start).
    pub fn send_control(&self, control: PathControl) -> bool {
        self.path_control_tx.send(control).is_ok()
    }

    /// Queue one outbound packet (as read from the platform
    /// tunnel) for the worker. Returns false when the worker is
    /// gone (or its channel is closed) — the caller records the
    /// session error.
    pub fn queue_outbound(&self, packet: Vec<u8>) -> bool {
        self.outbound_tx.send(packet).is_ok()
    }

    /// Stop the session (4.117 slice 5): cancel the token (the
    /// worker selects on it in establishment, discovery and the
    /// main loop, so it exits promptly from every phase), wake
    /// the loop with an empty outbound packet if it is parked on
    /// the outbound channel, abort the supervisor through the
    /// shutdown handle the worker published, then JOIN the worker
    /// — no timeout, no abandon. The old 250 ms abandon-and-leak
    /// let a stop/start during connect run two workers
    /// concurrently (whole-codebase review finding): the next
    /// start stops the current session first, so it cannot spawn
    /// until the old worker is gone. Idempotent: stopping an
    /// already-stopped handle is a no-op. The snapshot's
    /// "stopped" marking stays with the FFI (it owns the
    /// snapshot); this only stops the worker.
    pub fn stop(&mut self) {
        self.cancel_token.cancel();
        let _ = self.outbound_tx.send(Vec::new());
        // Abort the supervisor before joining the worker: the
        // supervisor task outlives the loop's select (a dial
        // deadline is 30 s), so the token alone cannot stop it,
        // and a re-dial from the stopped session must never run
        // after its replacement starts. No supervisor was ever
        // spawned (stop before the runtime existed) — a no-op.
        if let Ok(slot) = self.shutdown_slot.lock() {
            if let Some(shutdown) = slot.as_ref() {
                shutdown.shutdown();
            }
        }
        if let Some(worker) = self.worker.take() {
            // Join with no timeout: the worker exits promptly on
            // the cancelled token from every phase, and abandoning
            // it here would resurrect the double-worker hole.
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;
    use crate::platform::{FakePlatformHooks, HookCall};
    use bonded_core::traffic_mode::{PathSignal, TrafficMode};
    use bonded_core::transport::{NaiveTcpTransport, Transport};
    use tokio::net::{TcpListener, TcpStream};

    fn t0() -> Instant {
        Instant::now()
    }

    fn test_config() -> ClientConfig {
        let mut config = ClientConfig::default();
        config.client.server_resolved_address = "10.0.0.1:443".to_owned();
        config.client.battery_saver = true;
        config.client.cellular_bind_addresses = vec!["192.0.0.4".to_owned()];
        config.client.path_bind_addresses =
            vec!["192.168.1.250".to_owned(), "192.0.0.4".to_owned()];
        config
    }

    fn test_path_addresses() -> Arc<RwLock<HashMap<usize, String>>> {
        Arc::new(RwLock::new(
            [
                (0, "192.168.1.250".to_owned()),
                (1, "192.0.0.4".to_owned()),
            ]
            .into_iter()
            .collect(),
        ))
    }

    fn test_runtime_with_log(
        now: Instant,
        log: Arc<dyn Fn(String) + Send + Sync>,
    ) -> SessionRuntime<FakePlatformHooks> {
        let (_outcome_tx, _outcome_rx) = mpsc::unbounded_channel();
        SessionRuntime::new(
            Arc::new(FakePlatformHooks::default()),
            test_config(),
            2,
            CancellationToken::new(),
            test_path_addresses(),
            _outcome_tx,
            log,
            Arc::new(AtomicU64::new(0)),
            2,
            now,
        )
    }

    fn test_runtime(now: Instant) -> SessionRuntime<FakePlatformHooks> {
        test_runtime_with_log(now, Arc::new(|_| {}))
    }

    fn tick_input<'a>(
        now: Instant,
        last_traffic: Instant,
        last_transport_change: Instant,
        live: &'a [usize],
        count: usize,
    ) -> TickInput<'a> {
        TickInput {
            now,
            last_traffic,
            last_transport_change,
            live_path_indexes: live,
            transport_count: count,
        }
    }

    /// Poll `check` until it holds (channel delivery is fast,
    /// but the supervisor task runs on another task), up to
    /// ~1 s. Returns the last value.
    async fn poll_until<F: Fn() -> bool>(check: F) -> bool {
        for _ in 0..100 {
            if check() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        check()
    }

    // Moved verbatim from the FFI worker-loop tests (4.117 slice 4):
    // the battery-saver pure functions moved with the runtime.

    #[test]
    fn auto_pause_parks_cellular_only_when_idle_with_non_cellular_up() {
        let cellular: HashSet<usize> = [1].into_iter().collect();
        assert_eq!(
            compute_auto_paused(true, true, true, &cellular),
            cellular,
            "idle + wifi up parks cellular"
        );
        assert!(
            compute_auto_paused(true, false, true, &cellular).is_empty(),
            "traffic burst resumes cellular"
        );
        assert!(
            compute_auto_paused(true, true, false, &cellular).is_empty(),
            "wifi loss resumes cellular"
        );
        assert!(
            compute_auto_paused(false, true, true, &cellular).is_empty(),
            "battery saver off never parks"
        );
    }

    #[test]
    fn path_loss_clears_auto_pause_without_heartbeat_tick() {
        // 4.61 (a): the worker re-evaluates parking on path loss, not
        // just on heartbeat ticks. Given battery saver on, a parked
        // cellular path, and a live Wi-Fi path, losing the Wi-Fi path
        // clears the auto-pause set — even while the session is still
        // idle, because `compute_auto_paused` returns empty whenever
        // no non-cellular path is live, for any idle value. No
        // heartbeat tick (and no idle flip) is involved.
        let desired: HashMap<usize, String> = [
            (0, "192.168.1.250".to_owned()),
            (1, "192.0.0.4".to_owned()),
        ]
        .into_iter()
        .collect();
        let cellular: HashSet<String> = ["192.0.0.4".to_owned()].into_iter().collect();
        // Before the loss: idle, Wi-Fi up — cellular is parked.
        let parked = desired_auto_paused(true, true, &[0, 1], &desired, &cellular);
        assert_eq!(
            parked,
            [1].into_iter().collect::<HashSet<usize>>(),
            "idle + wifi up parks cellular path 1"
        );
        // The Wi-Fi path is lost; only cellular remains live. The
        // recompute clears parking even though the session is still
        // idle — no non-cellular path is left to justify parking.
        let cleared = desired_auto_paused(true, true, &[1], &desired, &cellular);
        assert!(
            cleared.is_empty(),
            "losing wifi must clear parking without a tick: got {cleared:?}"
        );
        // Losing the cellular path instead leaves nothing to park.
        let no_cellular = desired_auto_paused(true, true, &[0], &desired, &cellular);
        assert!(
            no_cellular.is_empty(),
            "no live cellular path means nothing to park: got {no_cellular:?}"
        );
        // A non-cellular path still up keeps parking while idle.
        let still_parked = desired_auto_paused(true, true, &[0, 1], &desired, &cellular);
        assert_eq!(
            still_parked,
            [1].into_iter().collect::<HashSet<usize>>(),
            "wifi still up keeps cellular parked"
        );
    }

    #[test]
    fn suppressed_paths_cover_dead_cellular_paths_while_parked() {
        // 4.64: the suppression set is computed from the park
        // condition, NOT the live auto-pause set. A dead cellular
        // path (not in the live set) is suppressed exactly when a
        // live one would be parked — otherwise the supervisor keeps
        // re-dialing it every 60 s while the saver parked it.
        let desired: HashMap<usize, String> = [
            (0, "192.168.1.250".to_owned()),
            (1, "192.0.0.4".to_owned()),
        ]
        .into_iter()
        .collect();
        let cellular: HashSet<String> = ["192.0.0.4".to_owned()].into_iter().collect();
        let suppressed: HashSet<usize> = [1].into_iter().collect();
        // Idle, Wi-Fi up, cellular DEAD (only path 0 live): the
        // live auto-pause set is empty (nothing live to park) but
        // suppression still covers the dead cellular path 1.
        assert_eq!(
            desired_suppressed_paths(true, true, &[0], &desired, &cellular),
            suppressed,
            "dead cellular path is suppressed while wifi is up and idle"
        );
        assert!(
            desired_auto_paused(true, true, &[0], &desired, &cellular).is_empty(),
            "the live set is empty for a dead path — suppression is not the live set"
        );
        // Same condition with cellular live: both sets agree.
        assert_eq!(
            desired_suppressed_paths(true, true, &[0, 1], &desired, &cellular),
            suppressed
        );
        // Traffic burst clears suppression (park condition lifts).
        assert!(
            desired_suppressed_paths(true, false, &[0], &desired, &cellular).is_empty(),
            "traffic burst resumes re-dial"
        );
        // Wi-Fi loss clears suppression (no non-cellular path up).
        assert!(
            desired_suppressed_paths(true, true, &[1], &desired, &cellular).is_empty(),
            "losing wifi resumes re-dial of cellular"
        );
        // Battery saver off: nothing suppressed.
        assert!(
            desired_suppressed_paths(false, true, &[0], &desired, &cellular).is_empty(),
            "battery saver off never suppresses"
        );
    }

    #[test]
    fn cellular_path_indexes_match_on_bind_address() {
        let desired: HashMap<usize, String> = [
            (0, "192.168.1.250".to_owned()),
            (1, "192.0.0.4".to_owned()),
        ]
        .into_iter()
        .collect();
        let cellular: HashSet<String> = ["192.0.0.4".to_owned()].into_iter().collect();
        assert_eq!(
            cellular_path_indexes(&desired, &cellular),
            [1].into_iter().collect::<HashSet<usize>>()
        );
        assert!(
            cellular_path_indexes(&desired, &HashSet::new()).is_empty(),
            "no cellular addresses means no cellular path"
        );
    }

    // Runtime-level tick tests: the tick-order contract.

    #[test]
    fn tick_order_is_heartbeat_then_idle_then_pacing_then_battery_then_transport_then_standby() {
        // One tick that exercises every step: screen off + saver
        // on + 200 s quiet, two live paths (Wi-Fi 0, cellular 1).
        let now = t0();
        let mut runtime = test_runtime(now);
        runtime.set_display_interactive(false, now, now, now);
        let live = [0, 1];
        let outcome = runtime.tick(tick_input(now + Duration::from_secs(200), now, now, &live, 2));
        // Heartbeat first: screen-off + saver forces the idle
        // cadence even though the traffic gate alone would also
        // fire — and because the heartbeat went idle BEFORE the
        // standby step, standbys are NOT pinged even though
        // their 60 s cadence is due (the seeded timer is long
        // past). That ordering is the re-dial-timing risk this
        // test pins: a standby-first order would have pinged.
        assert_eq!(
            outcome.steps,
            vec![
                TickStep::HeartbeatCadence {
                    idle: true,
                    period_changed: true,
                },
                TickStep::Idle { idle_now: true },
                TickStep::PeerPacing { idle: true },
                TickStep::BatterySaver {
                    parked: vec![1],
                    unparked: vec![],
                },
                TickStep::TransportSet { changed: false },
                TickStep::StandbyPing {
                    ping_standbys: false,
                },
            ],
            "the tick steps must run in the documented order"
        );
        assert!(outcome.heartbeat_idle);
        assert_eq!(outcome.heartbeat_period, Duration::from_secs(60));
        assert!(outcome.heartbeat_period_changed);
        assert!(outcome.idle_now);
        assert!(outcome.peer_pacing_idle);
        assert!(!outcome.ping_standbys, "idle tick never pings standbys");
        assert_eq!(outcome.parked, vec![1]);
        assert!(outcome.unparked.is_empty());
        assert_eq!(
            outcome.auto_paused,
            [1].into_iter().collect::<HashSet<usize>>()
        );
    }

    #[test]
    fn heartbeat_cadence_flips_idle_after_180s_quiet_and_back_on_sustained_traffic() {
        // 4.65: the heartbeat goes idle only after 180 s of no
        // traffic (not the 60 s churn idle), and comes back only
        // after two consecutive ticks with traffic.
        let now = t0();
        let mut runtime = test_runtime(now);
        let live = [0, 1];
        // 61 s quiet: churn-idle fires, heartbeat stays active.
        let first = runtime.tick(tick_input(
            now + Duration::from_secs(61),
            now,
            now,
            &live,
            2,
        ));
        assert!(!first.heartbeat_idle, "60 s quiet is not idle for the heartbeat");
        assert!(first.idle_now, "60 s quiet IS idle for parking/pacing");
        assert_eq!(first.heartbeat_period, HEARTBEAT_ACTIVE_INTERVAL);
        // 180 s quiet: the heartbeat goes idle.
        let second = runtime.tick(tick_input(
            now + Duration::from_secs(180),
            now,
            now,
            &live,
            2,
        ));
        assert!(second.heartbeat_idle);
        assert!(second.heartbeat_period_changed);
        assert_eq!(second.heartbeat_period, Duration::from_secs(60));
        // One tick with traffic: still idle (hysteresis needs 2).
        let third = runtime.tick(tick_input(
            now + Duration::from_secs(181),
            now + Duration::from_secs(181),
            now,
            &live,
            2,
        ));
        assert!(third.heartbeat_idle, "one traffic tick keeps the heartbeat idle");
        assert!(!third.heartbeat_period_changed);
        // A second consecutive tick with traffic: active again.
        let fourth = runtime.tick(tick_input(
            now + Duration::from_secs(182),
            now + Duration::from_secs(182),
            now,
            &live,
            2,
        ));
        assert!(!fourth.heartbeat_idle);
        assert!(fourth.heartbeat_period_changed);
        assert_eq!(fourth.heartbeat_period, HEARTBEAT_ACTIVE_INTERVAL);
    }

    #[test]
    fn standby_ping_due_only_while_active_and_every_sixty_seconds() {
        // 4.74: while active, standbys are pinged every 60 s, not
        // every 10 s tick; while idle, never.
        let now = t0();
        let mut runtime = test_runtime(now);
        let live = [0, 1];
        // First active tick (10 s in): the seeded timer is due.
        let first = runtime.tick(tick_input(
            now + Duration::from_secs(10),
            now + Duration::from_secs(10),
            now,
            &live,
            2,
        ));
        assert!(!first.heartbeat_idle);
        assert!(first.ping_standbys, "first active tick pings every path");
        // 10 s later: not due yet.
        let second = runtime.tick(tick_input(
            now + Duration::from_secs(20),
            now + Duration::from_secs(20),
            now,
            &live,
            2,
        ));
        assert!(!second.ping_standbys, "standbys are not pinged every tick");
        // 60 s after the first standby ping: due again.
        let third = runtime.tick(tick_input(
            now + Duration::from_secs(70),
            now + Duration::from_secs(70),
            now,
            &live,
            2,
        ));
        assert!(third.ping_standbys, "standbys are due 60 s after the last standby ping");
        // Idle stretch: 200 s quiet flips the heartbeat idle, and
        // the standby timer is NOT reset by idle ticks (the
        // cadence is measured from the last standby ping).
        let idle = runtime.tick(tick_input(
            now + Duration::from_secs(300),
            now + Duration::from_secs(70),
            now,
            &live,
            2,
        ));
        assert!(idle.heartbeat_idle);
        assert!(!idle.ping_standbys, "idle ticks never ping standbys");
        // Traffic resumes: one traffic tick is not enough to
        // re-arm the active cadence (hysteresis needs two), so
        // the first resume tick still does not ping standbys.
        let resume_one = runtime.tick(tick_input(
            now + Duration::from_secs(301),
            now + Duration::from_secs(301),
            now,
            &live,
            2,
        ));
        assert!(resume_one.heartbeat_idle, "one traffic tick keeps the heartbeat idle");
        assert!(!resume_one.ping_standbys);
        // The second consecutive traffic tick re-arms the active
        // cadence, and standbys are pinged at once (the timer
        // kept running through the idle stretch) — it does not
        // wait out a fresh 60 s.
        let resumed = runtime.tick(tick_input(
            now + Duration::from_secs(302),
            now + Duration::from_secs(302),
            now,
            &live,
            2,
        ));
        assert!(!resumed.heartbeat_idle, "two traffic ticks re-arm the active cadence");
        assert!(
            resumed.ping_standbys,
            "resuming pings standbys at once after the idle stretch"
        );
    }

    #[test]
    fn transport_count_change_resets_standby_timer_and_clears_failures() {
        let now = t0();
        let mut runtime = test_runtime(now);
        // A standby ping failure on path 1, then the transport
        // set shrinks: the failure map is cleared and the
        // standby timer resets to due-now, so the changed set is
        // pinged in full on this tick.
        runtime.note_ping_result(1, false, false);
        assert!(!runtime.standby_dead(1), "one failure is not dead yet");
        let tick = runtime.tick(tick_input(
            now + Duration::from_secs(10),
            now + Duration::from_secs(10),
            now,
            &[0],
            1,
        ));
        assert!(tick.transport_set_changed);
        assert!(tick.ping_standbys, "a changed set is pinged in full");
        // The cleared failure map means the next failure starts
        // from zero again, not from the pre-change count.
        runtime.note_ping_result(0, false, false);
        assert!(!runtime.standby_dead(0));
    }

    #[test]
    fn standby_dead_after_two_consecutive_failures_and_clears_on_success() {
        let now = t0();
        let mut runtime = test_runtime(now);
        // The active path's failures never count (failover
        // handles the active path directly).
        runtime.note_ping_result(0, false, true);
        runtime.note_ping_result(0, false, true);
        assert!(!runtime.standby_dead(0));
        // A standby: one failure is not dead, two are.
        runtime.note_ping_result(1, false, false);
        assert!(!runtime.standby_dead(1));
        runtime.note_ping_result(1, false, false);
        assert!(runtime.standby_dead(1));
        // A sent ping clears the count.
        runtime.note_ping_result(1, true, false);
        assert!(!runtime.standby_dead(1));
    }

    #[test]
    fn traffic_burst_clears_auto_pause_and_tick_reparks_when_idle() {
        let now = t0();
        let mut runtime = test_runtime(now);
        runtime.set_display_interactive(false, now, now, now);
        let live = [0, 1];
        // Idle tick parks cellular.
        let parked = runtime.tick(tick_input(now + Duration::from_secs(200), now, now, &live, 2));
        assert_eq!(parked.parked, vec![1]);
        assert!(runtime.auto_paused_paths().contains(&1));
        // A traffic burst clears the live auto-pause set at once
        // (the suppression set is left for the next tick).
        assert!(runtime.clear_auto_paused_on_traffic_burst());
        assert!(runtime.auto_paused_paths().is_empty());
        assert!(!runtime.clear_auto_paused_on_traffic_burst(), "second clear is a no-op");
        // Still idle on the next tick: re-parked.
        let reparked = runtime.tick(tick_input(
            now + Duration::from_secs(210),
            now,
            now,
            &live,
            2,
        ));
        assert!(reparked.parked.is_empty(), "suppression never lifted, so no new park diff");
        assert!(runtime.auto_paused_paths().contains(&1));
    }

    #[test]
    fn reevaluation_on_path_loss_clears_parking_without_a_tick() {
        // 4.61: losing Wi-Fi resumes cellular immediately, via
        // the runtime's path-loss re-evaluation — no heartbeat
        // tick involved.
        let now = t0();
        let mut runtime = test_runtime(now);
        let live = [0, 1];
        let parked = runtime.reevaluate_parking(true, &live);
        assert_eq!(parked.parked, vec![1]);
        // Wi-Fi (path 0) is lost; only cellular remains live.
        let cleared = runtime.reevaluate_parking(true, &[1]);
        assert_eq!(cleared.unparked, vec![1]);
        assert!(cleared.auto_paused_changed);
        assert!(runtime.auto_paused_paths().is_empty());
    }

    #[test]
    fn parking_is_a_noop_when_battery_saver_is_off() {
        let now = t0();
        let mut runtime = test_runtime(now);
        runtime.config.client.battery_saver = false;
        let outcome = runtime.reevaluate_parking(true, &[0, 1]);
        assert!(outcome.parked.is_empty());
        assert!(outcome.unparked.is_empty());
        assert!(!outcome.auto_paused_changed);
        // And the tick does not park either, even when idle.
        runtime.set_display_interactive(false, now, now, now);
        let tick = runtime.tick(tick_input(
            now + Duration::from_secs(200),
            now,
            now,
            &[0, 1],
            2,
        ));
        assert!(tick.parked.is_empty());
        assert!(runtime.auto_paused_paths().is_empty());
    }

    // Supervisor-state tests through the runtime.

    #[tokio::test]
    async fn tick_never_touches_the_supervisor_schedule() {
        // The tick evaluates heartbeat / parking / standby only:
        // repeated ticks must not dial, must not change due
        // paths, and must not move the next wakeup. Only the
        // supervisor task dials, on its own wakeup.
        let now = t0();
        let mut runtime = test_runtime(now);
        assert!(runtime.spawn_supervisor(vec![0, 1], vec![0, 1], 7));
        assert!(runtime.supervisor_next_wakeup().is_none());
        let live = [0, 1];
        for secs in [10, 20, 70, 200] {
            let _ = runtime.tick(tick_input(
                now + Duration::from_secs(secs),
                now + Duration::from_secs(secs),
                now,
                &live,
                2,
            ));
            assert!(
                runtime.supervisor_due_paths(now + Duration::from_secs(secs)).is_empty(),
                "tick at +{secs}s must not make any path due"
            );
            assert_eq!(runtime.supervisor_next_wakeup(), None);
        }
        runtime.shutdown();
    }

    #[tokio::test]
    async fn supervisor_backoff_progression_through_the_runtime() {
        // 10 -> 20 -> 40 -> 60 s, capped at 60 s — read through
        // the runtime-owned state. (The state is mutated
        // directly here, as the task would on its wakeup; the
        // channel path that feeds the task is covered by
        // `lost_path_reaches_the_supervisor_through_the_runtime_channel`.)
        let now = t0();
        let mut runtime = test_runtime(now);
        assert!(runtime.spawn_supervisor(vec![0], vec![0], 7));
        let state = runtime.supervisor_state().expect("supervisor state");
        let mut at = now + Duration::from_secs(3);
        {
            let mut state = state.lock().expect("supervisor state lock poisoned");
            state.note_lost(0, now);
        }
        assert_eq!(runtime.supervisor_due_paths(now + Duration::from_secs(3)), vec![0]);
        for expected in [10_u64, 20, 40, 60, 60] {
            let delay = {
                let mut state = state.lock().expect("supervisor state lock poisoned");
                state.note_attempt_failed(0, at)
            };
            assert_eq!(delay, Duration::from_secs(expected));
            at += delay;
            assert_eq!(runtime.supervisor_next_wakeup(), Some(at));
        }
        runtime.shutdown();
    }

    #[tokio::test]
    async fn lost_path_reaches_the_supervisor_through_the_runtime_channel() {
        // The runtime's note_path_lost reaches the supervisor
        // task, which applies it to the shared state. Since
        // 4.126 the first re-dial is due immediately, so the
        // task dials at once; the test config's dial fails and
        // the path backs off (10 s), so assert due-ness 30 s
        // out rather than racing the dial itself.
        let now = t0();
        let mut runtime = test_runtime(now);
        assert!(runtime.spawn_supervisor(vec![0, 1], vec![0, 1], 7));
        runtime.note_path_lost(1);
        assert!(
            poll_until(|| runtime
                .supervisor_due_paths(Instant::now() + Duration::from_secs(30))
                == vec![1])
            .await,
            "the lost path must reach the supervisor and be scheduled"
        );
        runtime.shutdown();
        // Abort needs the runtime to poll the task once more
        // before it reads as finished; poll for it.
        assert!(
            poll_until(|| runtime.supervisor_task_finished()).await,
            "the stopped supervisor task must finish"
        );
    }

    #[tokio::test]
    async fn parked_path_resumes_via_tick() {
        // Battery-saver parking travels tick -> runtime ->
        // supervisor task -> shared state, and unparking clears
        // the suppression. The observed signal here is the
        // park FLAG flipping in the shared state (stable: a
        // re-dial never re-parks a path); the consequence — an
        // unparked missing path is due at once — is pinned by
        // the moved `PathSupervisorState` unit test
        // `unparked_path_is_due_at_once_with_count_reset`, since
        // asserting due-ness through the live task would race
        // the task's own dial (a fast dial failure re-backs the
        // path off before a poll can see it due). Path 1 is
        // missing from spawn (due in 5 s real time), so the
        // sequence lands, and the runtime shuts down, well
        // inside that window.
        let now = t0();
        let mut runtime = test_runtime(now);
        assert!(runtime.spawn_supervisor(vec![0, 1], vec![0], 7));
        runtime.set_display_interactive(false, now, now, now);
        let live = [0, 1];
        // Idle tick parks cellular path 1: it is no longer due.
        let parked = runtime.tick(tick_input(now + Duration::from_secs(200), now, now, &live, 2));
        assert_eq!(parked.parked, vec![1]);
        assert!(
            poll_until(|| {
                runtime
                    .supervisor_state()
                    .map(|state| state
                        .lock()
                        .expect("supervisor state lock poisoned")
                        .is_parked(1))
                    .unwrap_or(false)
            })
            .await,
            "the supervisor task must have applied the park"
        );
        assert!(runtime
            .supervisor_due_paths(Instant::now() + Duration::from_secs(3600))
            .is_empty());
        // Traffic resumes: the next tick unparks it.
        runtime.set_display_interactive(
            true,
            now + Duration::from_secs(210),
            now + Duration::from_secs(210),
            now,
        );
        let unparked = runtime.tick(tick_input(
            now + Duration::from_secs(210),
            now + Duration::from_secs(210),
            now,
            &live,
            2,
        ));
        assert_eq!(unparked.unparked, vec![1]);
        assert!(
            poll_until(|| {
                runtime
                    .supervisor_state()
                    .map(|state| !state
                        .lock()
                        .expect("supervisor state lock poisoned")
                        .is_parked(1))
                    .unwrap_or(false)
            })
            .await,
            "the supervisor task must have applied the unpark"
        );
        runtime.shutdown();
        assert!(
            poll_until(|| runtime.supervisor_task_finished()).await,
            "the stopped supervisor task must finish"
        );
    }

    #[tokio::test]
    async fn server_address_change_resets_missing_paths_via_the_runtime() {
        // 4.116: a refreshed server address reaches the
        // supervisor task, which applies it to the shared state
        // (every missing path due at once, failure counts reset
        // — pinned by the moved `PathSupervisorState` unit test
        // `server_address_change_makes_backed_off_paths_due_at_once`).
        // The observed signal here is the task's own log line
        // (stable: it is emitted when the refresh is applied,
        // before any dial); asserting due-ness through the live
        // task would race the task's own dial, whose fast
        // failure re-backs the path off. A repeat of the same
        // address logs nothing: the task dedupes it.
        let now = t0();
        let lines: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let lines_clone = Arc::clone(&lines);
        let log: Arc<dyn Fn(String) + Send + Sync> =
            Arc::new(move |message| lines_clone.lock().unwrap().push(message));
        let mut runtime = test_runtime_with_log(now, log);
        assert!(runtime.spawn_supervisor(vec![0, 1], vec![0], 7));
        let state = runtime.supervisor_state().expect("supervisor state");
        // Path 1 is missing; fail it twice (10 s, then 20 s
        // backoff) so it is not due for a while.
        {
            let mut state = state.lock().expect("supervisor state lock poisoned");
            let at = now + Duration::from_secs(5);
            state.note_attempt_failed(1, at);
            state.note_attempt_failed(1, at + Duration::from_secs(10));
        }
        assert!(runtime.supervisor_due_paths(now + Duration::from_secs(20)).is_empty());
        runtime.refresh_server_address("10.0.0.2:443".to_owned());
        assert!(
            poll_until(|| lines
                .lock()
                .unwrap()
                .iter()
                .any(|line| line
                    .contains("server address refreshed 10.0.0.1:443 -> 10.0.0.2:443")))
            .await,
            "the supervisor task must have applied the address refresh"
        );
        // Repeating the same address is a no-op: no second log
        // line, so the refresh was deduped in the task.
        runtime.refresh_server_address("10.0.0.2:443".to_owned());
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            lines
                .lock()
                .unwrap()
                .iter()
                .filter(|line| line.contains("server address refreshed"))
                .count(),
            1,
            "a repeated refresh must not be applied twice"
        );
        runtime.shutdown();
        assert!(
            poll_until(|| runtime.supervisor_task_finished()).await,
            "the stopped supervisor task must finish"
        );
    }

    #[tokio::test]
    async fn stop_then_restart_produces_a_clean_runtime() {
        // Stop / restart: the old supervisor is aborted before
        // its first due dial can fire (no double dial), and the
        // new runtime starts with a fresh supervisor schedule
        // (no backoff, no parked paths, nothing due).
        let now = t0();
        let redial_attempts = Arc::new(AtomicU64::new(0));
        let (_outcome_tx, _outcome_rx) = mpsc::unbounded_channel();
        let make_runtime = |now: Instant| {
            SessionRuntime::new(
                Arc::new(FakePlatformHooks::default()),
                test_config(),
                2,
                CancellationToken::new(),
                test_path_addresses(),
                _outcome_tx.clone(),
                Arc::new(|_| {}),
                Arc::clone(&redial_attempts),
                2,
                now,
            )
        };
        // Runtime A: path 1 missing from spawn (due in 5 s real
        // time). A second spawn is refused while one runs.
        let mut runtime_a = make_runtime(now);
        assert!(runtime_a.spawn_supervisor(vec![0, 1], vec![0], 7));
        assert!(!runtime_a.spawn_supervisor(vec![0, 1], vec![0], 7));
        assert!(runtime_a.supervisor_present());
        // Stop before the due time: the task must finish
        // promptly, and must never dial afterwards.
        runtime_a.shutdown();
        assert!(!runtime_a.supervisor_present());
        assert!(
            poll_until(|| runtime_a.supervisor_task_finished()).await,
            "the stopped supervisor task must finish"
        );
        // Runtime B (the restart): same desired / present sets,
        // fresh state — nothing due, no wakeup, nothing parked.
        let mut runtime_b = make_runtime(now);
        assert!(runtime_b.spawn_supervisor(vec![0, 1], vec![0, 1], 7));
        assert!(runtime_b.supervisor_due_paths(now).is_empty());
        assert_eq!(runtime_b.supervisor_next_wakeup(), None);
        let parked = runtime_b
            .supervisor_state()
            .map(|state| {
                state
                    .lock()
                    .expect("supervisor state lock poisoned")
                    .is_parked(1)
            })
            .unwrap_or(true);
        assert!(!parked, "a restarted runtime starts unparked");
        runtime_b.shutdown();
        // Past A's 5 s due time: A never dialed (its task was
        // aborted on stop), and B had nothing due — the shared
        // profiler counter stays at zero, so no double dial.
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert_eq!(
            redial_attempts.load(Ordering::Relaxed),
            0,
            "no re-dial from the stopped session may fire after its restart"
        );
    }

    // Adaptive pinning through the runtime.

    fn udp_packet_between(
        src: [u8; 4],
        src_port: u16,
        dst: [u8; 4],
        dst_port: u16,
        len: usize,
    ) -> Vec<u8> {
        let mut packet = vec![0u8; len.max(28)];
        packet[0] = 0x45; // version 4, IHL 20
        packet[9] = 17; // UDP
        packet[12..16].copy_from_slice(&src);
        packet[16..20].copy_from_slice(&dst);
        packet[20..22].copy_from_slice(&src_port.to_be_bytes());
        packet[22..24].copy_from_slice(&dst_port.to_be_bytes());
        packet
    }

    fn adaptive_engine() -> TrafficModeEngine {
        TrafficModeEngine {
            default_mode: TrafficMode::Adaptive,
            rules: vec![],
            ..Default::default()
        }
    }

    fn signal(grade: Option<u8>, rtt_ms: Option<u64>, loss_rate: Option<f64>) -> PathSignal {
        PathSignal {
            grade,
            rtt_ms,
            loss_rate,
            recent_loss_rate: None,
            paused: false,
        }
    }

    /// A signal with a windowed (last-10 s) recent loss rate
    /// (4.121 slice 5): the home leg's recent loss is what the
    /// sustained-duplication policy reads.
    fn signal_recent(
        grade: Option<u8>,
        rtt_ms: Option<u64>,
        loss_rate: Option<f64>,
        recent_loss_rate: Option<f64>,
    ) -> PathSignal {
        PathSignal {
            grade,
            rtt_ms,
            loss_rate,
            recent_loss_rate,
            paused: false,
        }
    }

    #[test]
    fn adaptive_handover_duplicates_through_the_runtime() {
        // A flow placed on healthy leg 0 degrades (grade 90 ->
        // 60) while leg 1 holds at 80: the runtime's table
        // duplicates through the handover (candidates [0, 1],
        // duplicate = true). A non-adaptive engine never
        // consults the table.
        let now = t0();
        let mut runtime = test_runtime(now);
        let engine = adaptive_engine();
        let packet = udp_packet_between([192, 0, 2, 1], 1234, [192, 0, 2, 2], 443, 64);
        let healthy = vec![
            signal(Some(90), Some(20), Some(0.01)),
            signal(Some(80), Some(40), Some(0.02)),
        ];
        let first = runtime.pin_for_packet(&engine, &packet, 2, 0, &healthy);
        assert_eq!(first.candidates, vec![0, 1]);
        assert!(!first.duplicate);
        let degraded = vec![
            signal(Some(60), Some(200), Some(0.05)),
            signal(Some(80), Some(40), Some(0.02)),
        ];
        let handover = runtime.pin_for_packet(&engine, &packet, 2, 0, &degraded);
        assert_eq!(handover.candidates, vec![0, 1]);
        assert!(
            handover.duplicate,
            "a 30-point grade collapse must duplicate through the handover, got {handover:?}"
        );
    }

    #[test]
    fn adaptive_sustained_duplication_duplicates_through_the_runtime() {
        // A flow placed on healthy leg 0 turns lossy on its recent
        // (last-10 s) rate (6%) while its cumulative rate (1%) and
        // grade (90) stay healthy — below the handover band, so no
        // move: after two pin calls the runtime duplicates the
        // flow on [0, 1] (duplicate = true, so the send loop sets
        // FLAG_REDUNDANT), and keeps duplicating while the leg
        // stays lossy. A small flow: sustained duplication is not
        // bulk-only.
        let now = t0();
        let mut runtime = test_runtime(now);
        let engine = adaptive_engine();
        let packet = udp_packet_between([192, 0, 2, 1], 1234, [192, 0, 2, 2], 443, 64);
        let lossy = vec![
            signal_recent(Some(90), Some(20), Some(0.01), Some(0.06)),
            signal_recent(Some(80), Some(40), Some(0.02), Some(0.01)),
        ];
        let first = runtime.pin_for_packet(&engine, &packet, 2, 0, &lossy);
        assert_eq!(first.candidates, vec![0, 1]);
        assert!(!first.duplicate);
        let duplicating = runtime.pin_for_packet(&engine, &packet, 2, 0, &lossy);
        assert_eq!(duplicating.candidates, vec![0, 1]);
        assert!(
            duplicating.duplicate,
            "6% recent loss must sustain-duplicate, got {duplicating:?}"
        );
        // Still lossy on the next call: keeps duplicating.
        let still = runtime.pin_for_packet(&engine, &packet, 2, 0, &lossy);
        assert_eq!(still.candidates, vec![0, 1]);
        assert!(still.duplicate);
    }

    #[test]
    fn adaptive_state_does_not_leak_across_a_restart() {
        // The same packet, the same degraded signals — but on a
        // FRESH runtime the flow is created with the degraded
        // baseline, so there is no drop to react to and no
        // handover: the placement stays single. A restarted
        // session never inherits the old session's flow table.
        let now = t0();
        let mut runtime = test_runtime(now);
        let engine = adaptive_engine();
        let packet = udp_packet_between([192, 0, 2, 1], 1234, [192, 0, 2, 2], 443, 64);
        let degraded = vec![
            signal(Some(60), Some(200), Some(0.05)),
            signal(Some(80), Some(40), Some(0.02)),
        ];
        let pin = runtime.pin_for_packet(&engine, &packet, 2, 0, &degraded);
        assert!(!pin.duplicate, "a fresh flow is baselined on the degraded leg");
        assert_eq!(pin.candidates, vec![1, 0], "the fresh flow starts on the best leg");
    }

    #[test]
    fn non_adaptive_engine_never_consults_the_flow_table() {
        let now = t0();
        let mut runtime = test_runtime(now);
        let engine = TrafficModeEngine::default();
        let packet = udp_packet_between([192, 0, 2, 1], 1234, [192, 0, 2, 2], 443, 64);
        let signals = vec![
            signal(Some(90), Some(20), Some(0.01)),
            signal(Some(80), Some(40), Some(0.02)),
        ];
        let pin = runtime.pin_for_packet(&engine, &packet, 2, 0, &signals);
        assert!(!pin.duplicate);
        // The default engine's order is hash rotation, so the
        // passthrough contract is equality with the engine's
        // own order for this packet — not a fixed list.
        assert_eq!(
            pin.candidates,
            engine.order_for_packet(&packet, 2, 0, &signals)
        );
    }


    // DNS-observed IPs through the runtime (4.125).

    /// Inbound DNS response packet: listen.mixlr.com -> 203.0.113.7
    /// (TTL 30), UDP source port 53.
    fn dns_response_for_mixlr() -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&0x1234u16.to_be_bytes());
        msg.extend_from_slice(&0x8180u16.to_be_bytes()); // response
        msg.extend_from_slice(&1u16.to_be_bytes()); // qd
        msg.extend_from_slice(&1u16.to_be_bytes()); // an
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        for label in ["listen", "mixlr", "com"] {
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
        msg.push(0);
        msg.extend_from_slice(&1u16.to_be_bytes()); // A
        msg.extend_from_slice(&1u16.to_be_bytes()); // IN
        msg.extend_from_slice(&[0xc0, 0x0c]); // name pointer
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&30u32.to_be_bytes()); // TTL
        msg.extend_from_slice(&4u16.to_be_bytes());
        msg.extend_from_slice(&[203, 0, 113, 7]);
        let mut packet = udp_packet_between([8, 8, 8, 8], 53, [10, 8, 0, 2], 51000, 28);
        packet[2..4].copy_from_slice(&((28 + msg.len()) as u16).to_be_bytes());
        packet[24..26].copy_from_slice(&((8 + msg.len()) as u16).to_be_bytes());
        packet.extend_from_slice(&msg);
        packet
    }

    #[test]
    fn dns_observed_ip_pins_redundant_through_the_runtime() {
        // The mixlr shape: a redundant domain rule whose stored
        // resolved IP is stale; the stream's fresh IP only matches
        // once the DNS response carrying it has been observed.
        let now = t0();
        let mut runtime = test_runtime(now);
        runtime.set_traffic_mode_engine(
            r#"{"defaultMode":"default","rules":[{"id":"mixlr","kind":"domain","target":"listen.mixlr.com","resolvedIps":["203.0.113.1"],"mode":"redundant"}]}"#,
        );
        let outbound = udp_packet_between([10, 8, 0, 2], 51001, [203, 0, 113, 7], 443, 64);
        let signals = vec![
            signal(Some(90), Some(20), Some(0.01)),
            signal(Some(80), Some(40), Some(0.02)),
        ];
        // Before observation: the fresh IP matches nothing.
        let engine = runtime.traffic_mode_engine();
        let pin = runtime.pin_for_packet(&engine, &outbound, 2, 0, &signals);
        assert!(!pin.duplicate, "stale stored IPs must not match the fresh IP");
        // The DNS response arrives inbound (the loop's feed).
        let additions = runtime.note_inbound(&dns_response_for_mixlr());
        assert_eq!(additions.len(), 1);
        assert_eq!(additions[0].domain, "listen.mixlr.com");
        assert_eq!(additions[0].ip.to_string(), "203.0.113.7");
        assert_eq!(additions[0].ttl_secs, 30);
        // The next outbound flow to the observed IP is redundant:
        // duplicate on both legs, FLAG_REDUNDANT in the loop.
        let engine = runtime.traffic_mode_engine();
        let pin = runtime.pin_for_packet(&engine, &outbound, 2, 0, &signals);
        assert!(pin.duplicate, "observed IP must pin redundant, got {pin:?}");
        assert_eq!(pin.candidates, vec![0, 1]);
        // A live rule update with the same rule keeps the learned
        // IP (no un-matching mid-stream).
        runtime.set_traffic_mode_engine(
            r#"{"defaultMode":"default","rules":[{"id":"mixlr","kind":"domain","target":"listen.mixlr.com","resolvedIps":["203.0.113.2"],"mode":"redundant"}]}"#,
        );
        let engine = runtime.traffic_mode_engine();
        let pin = runtime.pin_for_packet(&engine, &outbound, 2, 0, &signals);
        assert!(pin.duplicate, "observed IP must survive a same-rule update");
    }

    #[test]
    fn no_domain_rules_no_observation_no_behavior_change() {
        // With no domain rule the inbound DNS packet is never
        // parsed and nothing is retained; pinning is unchanged.
        let now = t0();
        let mut runtime = test_runtime(now);
        runtime.set_traffic_mode_engine(r#"{"defaultMode":"default","rules":[]}"#);
        assert!(runtime.note_inbound(&dns_response_for_mixlr()).is_empty());
        assert!(runtime.traffic_mode_engine().observed.is_empty());
        let outbound = udp_packet_between([10, 8, 0, 2], 51001, [203, 0, 113, 7], 443, 64);
        let signals = vec![
            signal(Some(90), Some(20), Some(0.01)),
            signal(Some(80), Some(40), Some(0.02)),
        ];
        let engine = runtime.traffic_mode_engine();
        let pin = runtime.pin_for_packet(&engine, &outbound, 2, 0, &signals);
        assert!(!pin.duplicate);
        assert_eq!(
            pin.candidates,
            engine.order_for_packet(&outbound, 2, 0, &signals)
        );
    }

    // Loop helpers moved verbatim from the FFI worker (4.117 slice 5),
    // with their tests.

    #[test]
    fn refresh_address_accepts_a_different_well_formed_socket_address() {
        assert_eq!(
            validate_refresh_address("75.164.64.252:443", "75.164.73.150:443"),
            Some("75.164.64.252:443".to_owned())
        );
        // Bracketed IPv6 with a port is a valid dial target too.
        assert_eq!(
            validate_refresh_address("[2001:db8::1]:443", "75.164.73.150:443"),
            Some("[2001:db8::1]:443".to_owned())
        );
        // Surrounding whitespace is trimmed, not rejected: the
        // platform layer passes the string through as built.
        assert_eq!(
            validate_refresh_address("  75.164.64.252:443  ", "75.164.73.150:443"),
            Some("75.164.64.252:443".to_owned())
        );
    }

    #[test]
    fn refresh_address_rejects_malformed_values() {
        let current = "75.164.73.150:443";
        // A hostname is not a dial target: the whole point of the
        // refresh is a pre-resolved IP, and handing the worker a
        // hostname would re-introduce the TUN DNS deadlock.
        assert_eq!(validate_refresh_address("charter.codingwell.net:443", current), None);
        // No port, no address, empty, and a bare IP without a port
        // all fail the SocketAddr parse.
        assert_eq!(validate_refresh_address("75.164.64.252", current), None);
        assert_eq!(validate_refresh_address(":443", current), None);
        assert_eq!(validate_refresh_address("", current), None);
        assert_eq!(validate_refresh_address("   ", current), None);
        // An out-of-range port and a non-numeric port fail too.
        assert_eq!(validate_refresh_address("75.164.64.252:99999", current), None);
        assert_eq!(validate_refresh_address("75.164.64.252:443x", current), None);
    }

    #[test]
    fn refresh_address_is_a_no_op_when_unchanged() {
        // Same address, with or without whitespace, changes
        // nothing: no churn in the supervisor's backoff state.
        assert_eq!(
            validate_refresh_address("75.164.73.150:443", "75.164.73.150:443"),
            None
        );
        assert_eq!(
            validate_refresh_address("  75.164.73.150:443 ", "75.164.73.150:443"),
            None
        );
    }

    #[test]
    fn peer_relay_superseded_replaces_older_leg_same_peer_only() {
        // A newer introduction for the same peer supersedes the
        // older leg (the provider's claim let the newer generation
        // take over the path): the consumer replaces, not adds.
        assert!(peer_relay_superseded("peer-a", 1_000, "peer-a", 1_300));
        // Same expiry = the forward + reversed pair from one mutual
        // introduction: complementary, NOT superseded.
        assert!(!peer_relay_superseded("peer-a", 1_000, "peer-a", 1_000));
        // A new leg never supersedes a newer old leg.
        assert!(!peer_relay_superseded("peer-a", 1_300, "peer-a", 1_000));
        // A different peer's leg is never superseded.
        assert!(!peer_relay_superseded("peer-a", 1_000, "peer-b", 1_300));
    }

    #[test]
    fn path_diff_removes_vanished_and_reuses_freed_indexes() {
        use std::collections::{HashMap, HashSet};
        let current: HashMap<usize, String> = [
            (0, "192.168.1.250".to_owned()),
            (1, "192.0.0.4".to_owned()),
        ]
        .into_iter()
        .collect();
        let used: HashSet<usize> = [0, 1].into_iter().collect();
        // Wi-Fi dies: only cellular remains. Nothing added.
        let (removed, added) = diff_path_addresses(
            &current,
            &used,
            &["192.0.0.4".to_owned()],
        );
        assert_eq!(removed, vec![0]);
        assert!(added.is_empty());
        // Wi-Fi returns on the same address: it reuses index 0.
        let (removed, added) = diff_path_addresses(
            &current,
            &used,
            &["192.168.1.250".to_owned(), "192.0.0.4".to_owned()],
        );
        assert!(removed.is_empty());
        assert!(added.is_empty());
        // Wi-Fi returns on a NEW address (DHCP change): the old
        // index is freed by the removal and reused for the new one.
        let (removed, added) = diff_path_addresses(
            &current,
            &used,
            &["192.168.1.99".to_owned(), "192.0.0.4".to_owned()],
        );
        assert_eq!(removed, vec![0]);
        assert_eq!(added, vec![(0, "192.168.1.99".to_owned())]);
    }

    #[test]
    fn path_diff_late_wifi_add_gets_next_index_and_keeps_its_address() {
        use std::collections::{HashMap, HashSet};
        // Regression 3 (v419): a session that starts cellular-only
        // and gains Wi-Fi late must label the new row Wi-Fi. The
        // diff assigns the late path the next free index (1, not
        // 0), and the desired-address map carries the Wi-Fi
        // address at that index — so the snapshot row's own bind
        // address, not its vec position, is the label key. A
        // priority-sorted summary list puts Wi-Fi first ("wifi:…"
        // at position 0), which is exactly the join that used to
        // cross the labels.
        let current: HashMap<usize, String> =
            [(0, "192.0.0.4".to_owned())].into_iter().collect();
        let used: HashSet<usize> = [0].into_iter().collect();
        let (removed, added) = diff_path_addresses(
            &current,
            &used,
            &["192.0.0.4".to_owned(), "192.168.1.140".to_owned()],
        );
        assert!(removed.is_empty());
        assert_eq!(added, vec![(1, "192.168.1.140".to_owned())]);
        // The publish-time lookup for the late path's index
        // resolves to the Wi-Fi address, even though the
        // priority-sorted summary list orders Wi-Fi first.
        let desired: HashMap<usize, String> = current
            .into_iter()
            .chain(added)
            .collect();
        assert_eq!(
            desired.get(&1).map(String::as_str),
            Some("192.168.1.140"),
            "index 1 must resolve to the Wi-Fi bind address"
        );
        assert_eq!(
            desired.get(&0).map(String::as_str),
            Some("192.0.0.4"),
            "index 0 must stay the cellular bind address"
        );
    }

    #[test]
    fn path_diff_ignores_order_and_duplicates() {
        use std::collections::{HashMap, HashSet};
        let current: HashMap<usize, String> =
            [(0, "10.0.0.1".to_owned())].into_iter().collect();
        let used: HashSet<usize> = [0].into_iter().collect();
        // Reordered list with a duplicate: no change, no second path.
        let (removed, added) = diff_path_addresses(
            &current,
            &used,
            &["10.0.0.1".to_owned(), "10.0.0.1".to_owned()],
        );
        assert!(removed.is_empty());
        assert!(added.is_empty());
        // A genuinely new address takes the next free index (1),
        // since 0 is live.
        let (removed, added) = diff_path_addresses(
            &current,
            &used,
            &["10.0.0.1".to_owned(), "10.0.0.2".to_owned()],
        );
        assert!(removed.is_empty());
        assert_eq!(added, vec![(1, "10.0.0.2".to_owned())]);
    }

    /// The default engine's order for `count` transports under `flow`
    /// (hash rotation), the input `demote_paused_paths` works on.
    fn default_engine_order(flow: u64, count: usize) -> Vec<usize> {
        bonded_core::traffic_mode::TrafficModeEngine::default().order_candidates(
            bonded_core::traffic_mode::TrafficMode::Default,
            flow,
            count,
            0,
            &[],
        )
    }

    #[test]
    fn paused_paths_go_last_regardless_of_hash_pick() {
        // Mode order [rotated 0, 1, 2] with 2 paused: no hash pick may
        // put 2 first, and the healthy pair keeps the mode's order.
        for flow in 0..64u64 {
            let ordered = demote_paused_paths(default_engine_order(flow, 3), |i| i == 2);
            assert_eq!(
                *ordered.last().unwrap(),
                2,
                "paused path must be last for flow {flow}"
            );
            let healthy: Vec<usize> = default_engine_order(flow, 3)
                .into_iter()
                .filter(|&i| i != 2)
                .collect();
            assert_eq!(&ordered[..2], &healthy, "healthy order kept for flow {flow}");
        }
    }

    #[test]
    fn all_paused_keeps_todays_rotation() {
        for flow in 0..16u64 {
            let ordered = demote_paused_paths(default_engine_order(flow, 3), |_| true);
            let mut expected = vec![0, 1, 2];
            expected.rotate_left(flow as usize % 3);
            assert_eq!(ordered, expected, "all-paused must rotate like today");
        }
    }

    #[test]
    fn no_paused_is_identity_rotation() {
        for flow in 0..16u64 {
            let ordered = demote_paused_paths(default_engine_order(flow, 2), |_| false);
            let mut expected = vec![0, 1];
            expected.rotate_left(flow as usize % 2);
            assert_eq!(ordered, expected);
        }
        assert!(demote_paused_paths(vec![], |_| false).is_empty());
    }

    #[test]
    fn redundant_fan_out_covers_healthy_prefix_only() {
        // Three transports, none paused: the fan-out is all of them.
        assert_eq!(
            redundant_fan_out_targets(&[0, 1, 2], |_| false),
            vec![0, 1, 2]
        );
        // Transport 1 paused (after demotion it sits last): the
        // fan-out is the healthy prefix [0, 2], never the paused one.
        let demoted = demote_paused_paths(vec![0, 1, 2], |i| i == 1);
        assert_eq!(demoted, vec![0, 2, 1]);
        assert_eq!(
            redundant_fan_out_targets(&demoted, |i| i == 1),
            vec![0, 2]
        );
        // A paused transport first in the demoted list cannot happen
        // (demotion is a stable partition), but the helper only ever
        // takes the prefix up to the first paused entry, so a
        // paused-first list fans out to nothing.
        assert!(redundant_fan_out_targets(&[1, 0, 2], |i| i == 1).is_empty());
        // All paused: empty — the caller falls back to the try-list
        // instead of dropping the packet.
        assert!(redundant_fan_out_targets(&[0, 1, 2], |_| true).is_empty());
        // Single transport: exactly one copy — the degenerate case.
        assert_eq!(redundant_fan_out_targets(&[0], |_| false), vec![0]);
        // Empty list: empty.
        assert!(redundant_fan_out_targets(&[], |_| false).is_empty());
    }

    // `SessionRuntime::run` tests (4.117 slice 5): the worker loop
    // with fake transports (pre-established loopback TCP pairs),
    // a fake sink, fake hooks, and a paused tokio clock for the
    // heartbeat cadence. The loop's std-Instant decisions (idle,
    // standby cadence) run on real time, which barely advances in
    // these tests — so the heartbeat stays on its active cadence
    // throughout, and the standby timer (seeded due-now) makes the
    // first tick ping every transport.

    /// One recorded sink call, in call order.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum SinkCall {
        PublishPathStats { count: usize, active: usize },
        SyncTransport { count: usize, active: usize },
        SyncPausedFlags,
        RefreshWireStats { count: usize },
        RecordInterception { path: Option<usize> },
        RecordInterceptionIfAbsent { path: Option<usize> },
        SetConnected,
        SetError(String),
        NotePong { index: usize, rtt_ms: Option<u64> },
        NoteOutboundSent { len: u64, indices: Vec<usize> },
        NoteInboundReceived { index: usize, len: u64 },
        ServerSeenAddress { path: usize },
        PathSignals { count: usize },
        QueueInbound { len: usize },
        NoteHeartbeatPing,
        NotePeerRegistered,
        NoteRelayLoopTerminated,
        NotePeerShareError(String),
        SetRelayStats,
        SetPathPaused { path: usize, paused: bool },
        SpawnDiagnostics,
    }

    /// Test sink: records every call in order; answers pin signals
    /// with the all-unknown signal.
    struct FakeSessionSink {
        calls: Mutex<Vec<SinkCall>>,
        redial_attempts: Arc<AtomicU64>,
    }

    impl Default for FakeSessionSink {
        fn default() -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                redial_attempts: Arc::new(AtomicU64::new(0)),
            }
        }
    }

    impl FakeSessionSink {
        fn calls(&self) -> Vec<SinkCall> {
            self.calls
                .lock()
                .expect("fake sink call log poisoned")
                .clone()
        }

        fn record(&self, call: SinkCall) {
            self.calls
                .lock()
                .expect("fake sink call log poisoned")
                .push(call);
        }

        fn heartbeat_pings(&self) -> usize {
            self.calls()
                .iter()
                .filter(|call| matches!(call, SinkCall::NoteHeartbeatPing))
                .count()
        }

        fn position(&self, wanted: &SinkCall) -> Option<usize> {
            self.calls().iter().position(|call| call == wanted)
        }
    }

    impl SessionLoopSink for FakeSessionSink {
        fn publish_path_stats(
            &self,
            transports: &[ClientTransport],
            _path_index_of: &[Option<usize>],
            active_index: usize,
            _bind_addresses: &HashMap<usize, String>,
        ) {
            self.record(SinkCall::PublishPathStats {
                count: transports.len(),
                active: active_index,
            });
        }

        fn sync_transport_snapshot(
            &self,
            transports: &[ClientTransport],
            active_index: usize,
        ) {
            self.record(SinkCall::SyncTransport {
                count: transports.len(),
                active: active_index,
            });
        }

        fn sync_paused_flags(
            &self,
            _paused_paths: &HashSet<usize>,
            _auto_paused_paths: &HashSet<usize>,
        ) {
            self.record(SinkCall::SyncPausedFlags);
        }

        fn refresh_wire_stats(&self, transports: &[ClientTransport]) {
            self.record(SinkCall::RefreshWireStats {
                count: transports.len(),
            });
        }

        fn record_interception(&self, path_index: Option<usize>, _detail: String) {
            self.record(SinkCall::RecordInterception { path: path_index });
        }

        fn record_interception_if_absent(&self, path_index: Option<usize>, _detail: String) {
            self.record(SinkCall::RecordInterceptionIfAbsent { path: path_index });
        }

        fn set_connected(&self, _connected_at_ms: u64) {
            self.record(SinkCall::SetConnected);
        }

        fn set_error(&self, message: String) {
            self.record(SinkCall::SetError(message));
        }

        fn note_pong(
            &self,
            index: usize,
            _observed: Option<SocketAddr>,
            _asn_org: Option<String>,
            _ptr_hostname: Option<String>,
            rtt_ms: Option<u64>,
        ) {
            self.record(SinkCall::NotePong { index, rtt_ms });
        }

        fn note_outbound_sent(&self, packet_len: u64, sent_indices: &[usize]) {
            self.record(SinkCall::NoteOutboundSent {
                len: packet_len,
                indices: sent_indices.to_vec(),
            });
        }

        fn note_inbound_received(&self, index: usize, payload_len: u64) {
            self.record(SinkCall::NoteInboundReceived {
                index,
                len: payload_len,
            });
        }

        fn server_seen_address(&self, path_index: usize) -> Option<String> {
            self.record(SinkCall::ServerSeenAddress { path: path_index });
            None
        }

        fn path_signals(&self, count: usize) -> Vec<PathSignal> {
            self.record(SinkCall::PathSignals { count });
            vec![
                PathSignal {
                    grade: None,
                    rtt_ms: None,
                    loss_rate: None,
                    recent_loss_rate: None,
                    paused: false,
                };
                count
            ]
        }

        fn queue_inbound(&self, payload: Vec<u8>) {
            self.record(SinkCall::QueueInbound {
                len: payload.len(),
            });
        }

        fn note_heartbeat_ping(&self) {
            self.record(SinkCall::NoteHeartbeatPing);
        }

        fn note_peer_registered(&self) {
            self.record(SinkCall::NotePeerRegistered);
        }

        fn note_relay_loop_terminated(&self) {
            self.record(SinkCall::NoteRelayLoopTerminated);
        }

        fn note_peer_share_error(&self, message: String) {
            self.record(SinkCall::NotePeerShareError(message));
        }

        fn set_relay_stats(&self, _stats: Arc<PeerShareRelayStats>) {
            self.record(SinkCall::SetRelayStats);
        }

        fn set_path_paused(&self, path_index: usize, paused: bool) {
            self.record(SinkCall::SetPathPaused {
                path: path_index,
                paused,
            });
        }

        fn spawn_diagnostics_uploader(
            &self,
            _config: &ClientConfig,
            _dozing: Arc<AtomicBool>,
            _control: Arc<DiagnosticsControl>,
        ) {
            self.record(SinkCall::SpawnDiagnostics);
        }

        fn supervisor_redial_attempts(&self) -> Arc<AtomicU64> {
            Arc::clone(&self.redial_attempts)
        }
    }

    /// The far end of a pre-established test transport: answers
    /// PINGs with PONGs (session id 3) and echoes data frames back,
    /// until the client closes.
    async fn run_test_peer(stream: TcpStream) {
        let mut transport = NaiveTcpTransport::from_stream(stream);
        loop {
            match transport.recv().await {
                Ok(frame) if frame.header.flags & FLAG_PING != 0 => {
                    let pong = SessionFrame {
                        header: SessionHeader {
                            connection_id: 3,
                            sequence: frame.header.sequence,
                            flags: FLAG_PONG,
                        },
                        payload: Bytes::new(),
                    };
                    if transport.send(pong).await.is_err() {
                        break;
                    }
                }
                Ok(frame) if !frame.payload.is_empty() => {
                    if transport.send(frame).await.is_err() {
                        break;
                    }
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
    }

    /// One end of a pre-established test transport pair: the client
    /// side becomes a [`ClientTransport`], the server side is the
    /// accepted socket for the caller to drive.
    async fn test_transport_pair() -> (ClientTransport, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should resolve");
        let accept = tokio::spawn(async move {
            listener
                .accept()
                .await
                .expect("accept should succeed")
                .0
        });
        let stream = TcpStream::connect(addr).await.expect("connect should succeed");
        let server_stream = accept.await.expect("accept task should join");
        (
            ClientTransport::NaiveTcp(NaiveTcpTransport::from_stream(stream)),
            server_stream,
        )
    }

    /// A running `run` under test, with its channels and handles.
    struct RunningSession {
        sink: Arc<FakeSessionSink>,
        hooks: Arc<FakePlatformHooks>,
        outbound_tx: mpsc::UnboundedSender<Vec<u8>>,
        control_tx: mpsc::UnboundedSender<PathControl>,
        cancel_token: CancellationToken,
        shutdown_slot: Arc<Mutex<Option<RuntimeShutdownHandle>>>,
        task: tokio::task::JoinHandle<()>,
    }

    /// Start `run` with pre-established transports, peer-share off,
    /// battery saver off. The caller drives the far ends.
    async fn start_test_run(
        transports: Vec<(usize, ClientTransport)>,
        requested_paths: usize,
        config: ClientConfig,
    ) -> RunningSession {
        let sink = Arc::new(FakeSessionSink::default());
        let hooks = Arc::new(FakePlatformHooks::default());
        let (outbound_tx, outbound_rx) = mpsc::unbounded_channel();
        let (control_tx, control_rx) = mpsc::unbounded_channel();
        let cancel_token = CancellationToken::new();
        let shutdown_slot = Arc::new(Mutex::new(None));
        let task = tokio::spawn(SessionRuntime::run(SessionRunParams {
            hooks: Arc::clone(&hooks),
            config,
            requested_paths,
            cancel_token: cancel_token.clone(),
            sink: Arc::clone(&sink) as Arc<dyn SessionLoopSink>,
            outbound_rx,
            path_control_rx: control_rx,
            shutdown_slot: Arc::clone(&shutdown_slot),
            establish_timeout: Duration::from_secs(30),
            transport_close_timeout: Duration::from_millis(100),
            traffic_rules_json: "{}".to_owned(),
            pre_established: Some(transports),
        }));
        RunningSession {
            sink,
            hooks,
            outbound_tx,
            control_tx,
            cancel_token,
            shutdown_slot,
            task,
        }
    }

    fn run_test_config() -> ClientConfig {
        let mut config = ClientConfig::default();
        // A closed loopback port: any supervisor re-dial that ever
        // fires fails fast (connection refused) instead of hanging
        // on an unreachable address.
        config.client.server_resolved_address = "127.0.0.1:9".to_owned();
        config.client.peer_share_enabled = false;
        config.client.battery_saver = false;
        config
    }

    /// Poll `check` until it holds, advancing the paused clock in
    /// 10 ms steps (a real sleep never fires under `start_paused`).
    /// Returns the last value.
    async fn poll_until_advance<F: Fn() -> bool>(check: F) -> bool {
        for _ in 0..100 {
            if check() {
                return true;
            }
            tokio::time::advance(Duration::from_millis(10)).await;
        }
        check()
    }

    #[tokio::test(start_paused = true)]
    async fn run_binds_and_exchanges_packets_in_poll_order() {
        // One pre-established transport: discovery binds (PONG
        // with session id 3), then an outbound packet flows out
        // and its echo comes back through the TUN sink — in that
        // order, through the sink's call log.
        let (transport, server_stream) = test_transport_pair().await;
        tokio::spawn(run_test_peer(server_stream));
        let session = start_test_run(vec![(0, transport)], 1, run_test_config()).await;
        // Poll order: the establish publish comes before the
        // connected mark, which comes before the post-discovery
        // publish; and no heartbeat has fired yet (the first tick
        // is 10 s out, and under a second of paused time has
        // passed). Wait for the post-discovery publish, not just
        // the connected mark — discovery runs after it.
        assert!(
            poll_until_advance(|| {
                session
                    .sink
                    .calls()
                    .iter()
                    .filter(|call| matches!(call, SinkCall::PublishPathStats { .. }))
                    .count()
                    == 2
                    && session
                        .sink
                        .calls()
                        .contains(&SinkCall::SetConnected)
            })
            .await,
            "run must publish at establish and after discovery, got {:?}",
            session.sink.calls()
        );
        let calls = session.sink.calls();
        let publishes: Vec<usize> = calls
            .iter()
            .enumerate()
            .filter(|(_, call)| matches!(call, SinkCall::PublishPathStats { .. }))
            .map(|(index, _)| index)
            .collect();
        let connected = calls
            .iter()
            .position(|call| matches!(call, SinkCall::SetConnected))
            .expect("a connected mark");
        assert_eq!(publishes.len(), 2, "establish + post-discovery publishes");
        assert!(
            publishes[0] < connected,
            "establish publish must precede connected"
        );
        assert!(
            connected < publishes[1],
            "post-discovery publish must follow connected"
        );
        assert_eq!(
            session.sink.heartbeat_pings(),
            0,
            "no heartbeat before the first 10 s tick"
        );

        // One outbound packet: out through the transport, echoed
        // by the peer, delivered to the TUN sink.
        let packet = udp_packet_between([192, 0, 2, 1], 1234, [192, 0, 2, 2], 443, 64);
        session
            .outbound_tx
            .send(packet.clone())
            .expect("outbound channel should be open");
        assert!(
            poll_until_advance(|| session.hooks.calls().contains(&HookCall::TunWrite(packet.clone())))
            .await,
            "the echoed packet must reach the TUN sink, hooks saw {:?}", session.hooks.calls()
        );
        let out_pos = session
            .sink
            .position(&SinkCall::NoteOutboundSent {
                len: 64,
                indices: vec![0],
            })
            .expect("an outbound-sent record");
        let in_pos = session
            .sink
            .position(&SinkCall::NoteInboundReceived {
                index: 0,
                len: 64,
            })
            .expect("an inbound-received record");
        assert!(
            out_pos < in_pos,
            "the packet must be counted sent before its echo is counted received"
        );

        session.cancel_token.cancel();
        session.task.await.expect("run must exit on shutdown");
    }

    /// Advance the paused clock until `check` holds (or the budget
    /// is exhausted), yielding after each 100 ms step so the run
    /// task processes fired timers. Generous on purpose: a tick's
    /// phase depends on exactly when the loop started, so a tight
    /// window is a flaky test, not a precise assertion.
    async fn advance_until<F: Fn() -> bool>(check: F, budget: Duration) -> bool {
        let steps = budget.as_millis() / 100;
        for _ in 0..steps {
            if check() {
                return true;
            }
            tokio::time::advance(Duration::from_millis(100)).await;
            tokio::task::yield_now().await;
        }
        check()
    }

    #[tokio::test(start_paused = true)]
    async fn run_heartbeat_pings_on_the_active_cadence() {
        // The first tick fires 10 s in (the immediate tick is
        // consumed at loop start), then one ping per tick on the
        // active path; each ping's PONG is recorded with an RTT.
        let (transport, server_stream) = test_transport_pair().await;
        tokio::spawn(run_test_peer(server_stream));
        let session = start_test_run(vec![(0, transport)], 1, run_test_config()).await;
        assert!(
            poll_until_advance(|| session
                .sink
                .calls()
                .contains(&SinkCall::SetConnected))
            .await,
            "run must reach connected"
        );
        // The loop's first tick is consumed at loop start, so no
        // ping fires at t=0. Wait for the post-discovery publish
        // first (discovery is done, the loop is about to start),
        // then yield repeatedly WITHOUT advancing the clock: an
        // unconsumed immediate tick would have fired by now.
        // (A paused-clock test that only advances time cannot see
        // this: the FFI end-to-end tests caught the missing
        // consume instead, via a t=0 ping reaching the server.)
        assert!(
            poll_until_advance(|| session
                .sink
                .calls()
                .iter()
                .filter(|call| matches!(call, SinkCall::PublishPathStats { .. }))
                .count()
                == 2)
            .await,
            "run must publish after discovery"
        );
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            session.sink.heartbeat_pings(),
            0,
            "no immediate t=0 ping: the first tick must be consumed"
        );
        tokio::time::advance(Duration::from_secs(9)).await;
        assert_eq!(
            session.sink.heartbeat_pings(),
            0,
            "no ping before the first 10 s tick"
        );
        assert!(
            advance_until(|| session.sink.heartbeat_pings() == 1, Duration::from_secs(5)).await,
            "the first tick must ping once"
        );
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(
            advance_until(|| session.sink.heartbeat_pings() == 2, Duration::from_secs(5)).await,
            "the second tick must ping once more"
        );
        assert!(
            session
                .sink
                .calls()
                .iter()
                .any(|call| matches!(call, SinkCall::NotePong { rtt_ms: Some(_), .. })),
            "a heartbeat PONG must have been recorded with an RTT"
        );

        session.cancel_token.cancel();
        session.task.await.expect("run must exit on shutdown");
    }

    #[tokio::test(start_paused = true)]
    async fn run_exits_on_shutdown_and_stops_pinging() {
        let (transport, server_stream) = test_transport_pair().await;
        tokio::spawn(run_test_peer(server_stream));
        let session = start_test_run(vec![(0, transport)], 1, run_test_config()).await;
        assert!(
            poll_until_advance(|| session
                .sink
                .calls()
                .contains(&SinkCall::SetConnected))
            .await,
            "run must reach connected"
        );
        // One tick fires (at the 10 s active cadence — the
        // immediate tick is consumed at loop start, so this takes
        // the full period), then the shutdown lands: the run task
        // must finish, and no further tick ever fires.
        assert!(
            advance_until(|| session.sink.heartbeat_pings() == 1, Duration::from_secs(15)).await,
            "one heartbeat tick must have fired before shutdown"
        );
        session.cancel_token.cancel();
        session.task.await.expect("run must exit on shutdown");
        let pings_at_shutdown = session.sink.heartbeat_pings();
        tokio::time::advance(Duration::from_secs(30)).await;
        // Let any straggler task run out the advance.
        tokio::task::yield_now().await;
        assert_eq!(
            session.sink.heartbeat_pings(),
            pings_at_shutdown,
            "no heartbeat may fire after shutdown"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn run_teardown_aborts_the_supervisor_before_a_restart_can_dial() {
        // Two requested paths, only path 0 present: the supervisor
        // has path 1 due 5 s after spawn. Cancel before then,
        // join the run, then advance well past the due time: the
        // supervisor must be dead (its task finished, zero re-dial
        // attempts), so no re-dial from the stopped session can
        // run after its replacement.
        let (transport, server_stream) = test_transport_pair().await;
        tokio::spawn(run_test_peer(server_stream));
        let session = start_test_run(vec![(0, transport)], 2, run_test_config()).await;
        assert!(
            poll_until_advance(|| session
                .sink
                .calls()
                .contains(&SinkCall::SetConnected))
            .await,
            "run must reach connected"
        );
        assert!(
            poll_until_advance(|| session
                .shutdown_slot
                .lock()
                .expect("shutdown slot lock poisoned")
                .is_some())
            .await,
            "run must publish its shutdown handle once the runtime exists"
        );
        session.cancel_token.cancel();
        session.task.await.expect("run must exit on shutdown");
        let handle = session
            .shutdown_slot
            .lock()
            .expect("shutdown slot lock poisoned")
            .clone()
            .expect("shutdown handle must have been published");
        tokio::time::advance(Duration::from_secs(30)).await;
        assert!(
            poll_until_advance(|| handle.is_finished()).await,
            "the stopped supervisor task must finish"
        );
        assert_eq!(
            session
                .sink
                .redial_attempts
                .load(Ordering::Relaxed),
            0,
            "no re-dial from the stopped session may fire after its shutdown"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn run_pause_control_reaches_the_sink_and_the_loop_survives_it() {
        let (transport, server_stream) = test_transport_pair().await;
        tokio::spawn(run_test_peer(server_stream));
        let session = start_test_run(vec![(0, transport)], 1, run_test_config()).await;
        assert!(
            poll_until_advance(|| session
                .sink
                .calls()
                .contains(&SinkCall::SetConnected))
            .await,
            "run must reach connected"
        );
        session
            .control_tx
            .send(PathControl::Pause {
                path_index: 0,
                paused: true,
            })
            .expect("control channel should be open");
        assert!(
            poll_until_advance(|| session.sink.calls().contains(&SinkCall::SetPathPaused {
                path: 0,
                paused: true,
            }))
            .await,
            "the pause must reach the sink"
        );
        session
            .control_tx
            .send(PathControl::Pause {
                path_index: 0,
                paused: false,
            })
            .expect("control channel should be open");
        assert!(
            poll_until_advance(|| session.sink.calls().contains(&SinkCall::SetPathPaused {
                path: 0,
                paused: false,
            }))
            .await,
            "the resume must reach the sink"
        );
        // The loop is still alive after the controls: a packet
        // still flows.
        let packet = udp_packet_between([192, 0, 2, 1], 1234, [192, 0, 2, 2], 443, 64);
        session
            .outbound_tx
            .send(packet.clone())
            .expect("outbound channel should be open");
        assert!(
            poll_until_advance(|| session.hooks.calls().contains(&HookCall::TunWrite(packet.clone())))
            .await,
            "a packet must still flow after the pause/resume controls"
        );

        session.cancel_token.cancel();
        session.task.await.expect("run must exit on shutdown");
    }

    #[tokio::test(start_paused = true)]
    async fn run_discovery_failure_errors_the_session() {
        // The peer accepts but never answers: the epoch PING
        // times out (10 s), the plain retry times out (10 s),
        // the path is dropped, and the session errors instead of
        // hanging in discovery.
        let (transport, server_stream) = test_transport_pair().await;
        // Hold the far end silent: never read, never answer.
        tokio::spawn(async move {
            let _held = server_stream;
            std::future::pending::<()>().await;
        });
        let session = start_test_run(vec![(0, transport)], 1, run_test_config()).await;
        assert!(
            poll_until_advance(|| session
                .sink
                .calls()
                .contains(&SinkCall::SetConnected))
            .await,
            "run must reach connected"
        );
        // Advance the paused clock in steps, yielding after each
        // one so the run task processes the fired timers. (A
        // single 25 s advance right after spawn would jump the
        // whole 25 s before the run task has armed its first
        // 10 s discovery timeout, pushing both timeouts past the
        // advanced clock.) Discovery needs 10 s (epoch timeout)
        // + 10 s (plain retry) after the PING is sent.
        let mut finished = false;
        for _ in 0..20 {
            tokio::time::advance(Duration::from_secs(5)).await;
            tokio::task::yield_now().await;
            if session.task.is_finished() {
                finished = true;
                break;
            }
        }
        assert!(
            finished,
            "run must exit after the discovery timeouts, sink saw {:?}",
            session.sink.calls()
        );
        assert!(
            session.sink.calls().contains(&SinkCall::SetError(
                "all transport paths failed session discovery".to_owned()
            )),
            "the session must error when every path fails discovery, got {:?}",
            session.sink.calls()
        );
    }

    // Slice 6 — the shared entry point: config assembly, the
    // runtime-owned traffic engine, the TrafficRules control
    // through `run`, and the SessionHandle lifecycle.

    #[test]
    fn session_start_config_assembles_the_client_config() {
        let start = SessionStartConfig {
            server_address: "example.com:8443".to_owned(),
            resolved_server_address: "192.0.2.1:8443".to_owned(),
            server_public_key: "server-pub".to_owned(),
            protocols: vec!["naive_tcp".to_owned(), "wss".to_owned()],
            requested_paths: 2,
            bind_addresses: vec!["192.0.2.10".to_owned()],
            cellular_bind_addresses: vec!["192.0.2.20".to_owned()],
            peer_share_enabled: true,
            peer_share_bind_address: Some("192.0.2.10".to_owned()),
            peer_share_advertise_ip: Some("192.0.2.30".to_owned()),
            peer_share_max_consumers: 3,
            peer_share_relay_bandwidth_kbps: 100,
            diagnostics_upload_enabled: true,
            diagnostics_upload_period_secs: 60,
            storage_dir: PathBuf::from("/tmp/bonded-test"),
            battery_saver: false,
            traffic_rules_json: "{}".to_owned(),
            socket_protect: None,
            socket_network_bind: None,
            ..Default::default()
        };
        let config = start.into_client_config();
        assert_eq!(config.client.device_name, "android-client");
        assert_eq!(config.client.server_public_address, "example.com:8443");
        assert_eq!(config.client.server_websocket_address, "example.com:8443");
        assert_eq!(config.client.server_resolved_address, "192.0.2.1:8443");
        assert_eq!(config.client.server_public_key, "server-pub");
        assert_eq!(
            config.client.preferred_protocols,
            vec!["naive_tcp", "wss"]
        );
        assert!(config.client.allow_insecure_debug_transports);
        assert_eq!(
            config.client.path_bind_addresses,
            vec!["192.0.2.10"]
        );
        assert_eq!(
            config.client.cellular_bind_addresses,
            vec!["192.0.2.20"]
        );
        assert!(config.client.peer_share_enabled);
        assert_eq!(config.client.peer_share_bind_address, "192.0.2.10");
        assert_eq!(config.client.peer_share_advertise_ip, "192.0.2.30");
        assert_eq!(config.client.peer_share_max_consumers, 3);
        assert_eq!(config.client.peer_share_relay_bandwidth_kbps, 100);
        assert!(config.client.diagnostics_upload_enabled);
        assert_eq!(config.client.diagnostics_upload_period_secs, 60);
        assert_eq!(
            config.client.private_key_path,
            "/tmp/bonded-test/bonded-device-key.pem"
        );
        assert_eq!(
            config.client.public_key_path,
            "/tmp/bonded-test/bonded-device-key.pub"
        );
        assert!(!config.client.battery_saver);
        assert!(config.socket_protect.is_none());
        assert!(config.socket_network_bind.is_none());
    }

    #[test]
    fn session_start_config_carries_device_model_into_client_config() {
        // A supplied model becomes the client device name, which
        // the hello reports (4.119 slice 2).
        let start = SessionStartConfig {
            device_model: "Pixel 7a".to_owned(),
            ..Default::default()
        };
        assert_eq!(
            start.into_client_config().client.device_name,
            "Pixel 7a"
        );
        // No model: the historical label stands, as before.
        assert_eq!(
            SessionStartConfig::default().device_model,
            "android-client"
        );
        assert_eq!(
            SessionStartConfig::default()
                .into_client_config()
                .client
                .device_name,
            "android-client"
        );
        // A blank model falls back to the label too (pairing
        // callers pass nothing).
        let start = SessionStartConfig {
            device_model: "   ".to_owned(),
            ..Default::default()
        };
        assert_eq!(
            start.into_client_config().client.device_name,
            "android-client"
        );
    }

    #[test]
    fn session_start_config_battery_saver_moves_wireguard_first() {
        let start = SessionStartConfig {
            protocols: vec!["wss".to_owned(), "wireguard".to_owned(), "h3".to_owned()],
            battery_saver: true,
            ..Default::default()
        };
        assert_eq!(
            start.into_client_config().client.preferred_protocols,
            vec!["wireguard", "wss", "h3"]
        );
        // Off: the order is untouched.
        let start = SessionStartConfig {
            protocols: vec!["wss".to_owned(), "wireguard".to_owned()],
            battery_saver: false,
            ..Default::default()
        };
        assert_eq!(
            start.into_client_config().client.preferred_protocols,
            vec!["wss", "wireguard"]
        );
        // Empty protocols: the default list, wireguard moved first.
        let start = SessionStartConfig {
            battery_saver: true,
            ..Default::default()
        };
        assert_eq!(
            start.into_client_config().client.preferred_protocols,
            vec!["wireguard", "h3", "wss"]
        );
    }

    #[test]
    fn session_start_config_clamps_consumer_count() {
        let start = SessionStartConfig {
            peer_share_max_consumers: 0,
            ..Default::default()
        };
        assert_eq!(
            start.into_client_config().client.peer_share_max_consumers,
            1
        );
    }

    #[test]
    fn prefer_wireguard_first_moves_wireguard_to_front() {
        let mut protocols = vec!["wss".to_owned(), "wireguard".to_owned(), "h3".to_owned()];
        prefer_wireguard_first(&mut protocols);
        assert_eq!(protocols, vec!["wireguard", "wss", "h3"]);
    }

    #[test]
    fn prefer_wireguard_first_is_noop_without_wireguard_or_when_first() {
        let mut no_wireguard = vec!["wss".to_owned(), "h3".to_owned()];
        prefer_wireguard_first(&mut no_wireguard);
        assert_eq!(no_wireguard, vec!["wss", "h3"]);
        let mut already_first = vec!["wireguard".to_owned(), "wss".to_owned()];
        prefer_wireguard_first(&mut already_first);
        assert_eq!(already_first, vec!["wireguard", "wss"]);
    }

    #[test]
    fn runtime_traffic_engine_round_trips_and_falls_back_on_malformed_json() {
        let mut runtime = test_runtime(t0());
        // Default engine at construction.
        assert_eq!(
            runtime.traffic_mode_engine(),
            bonded_core::traffic_mode::TrafficModeEngine::default()
        );
        runtime.set_traffic_mode_engine(
            r#"{"defaultMode":"redundant","rules":[]}"#,
        );
        assert_eq!(
            runtime.traffic_mode_engine().default_mode,
            TrafficMode::Redundant
        );
        // Malformed JSON falls back to the default engine, never
        // an error — the same rule the FFI global applied.
        runtime.set_traffic_mode_engine("{not json");
        assert_eq!(
            runtime.traffic_mode_engine(),
            bonded_core::traffic_mode::TrafficModeEngine::default()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn run_traffic_rules_control_fans_out_and_falls_back() {
        // Two pre-established transports, both peers echoing: a
        // redundant rule for the packet's destination must fan
        // the packet out to both, and a malformed replacement
        // table must drop it back to a single pin — the
        // PathControl::TrafficRules arm applying the new engine
        // live, through the same channel the JNI and C-ABI
        // surfaces feed.
        let (transport0, server_stream0) = test_transport_pair().await;
        let (transport1, server_stream1) = test_transport_pair().await;
        tokio::spawn(run_test_peer(server_stream0));
        tokio::spawn(run_test_peer(server_stream1));
        let session =
            start_test_run(vec![(0, transport0), (1, transport1)], 2, run_test_config())
                .await;
        assert!(
            poll_until_advance(|| session
                .sink
                .calls()
                .contains(&SinkCall::SetConnected))
            .await,
            "run must reach connected"
        );
        let packet = udp_packet_between([192, 0, 2, 1], 1234, [192, 0, 2, 2], 443, 64);
        // Baseline (default engine): one pin, one transport.
        session
            .outbound_tx
            .send(packet.clone())
            .expect("outbound channel should be open");
        assert!(
            poll_until_advance(|| {
                session.sink.calls().iter().any(|call| matches!(
                    call,
                    SinkCall::NoteOutboundSent { indices, .. } if indices.len() == 1
                ))
            })
            .await,
            "the default engine must pin to one transport, got {:?}",
            session.sink.calls()
        );
        // Live rule: 192.0.2.2 is redundant.
        session
            .control_tx
            .send(PathControl::TrafficRules {
                rules_json: r#"{"defaultMode":"default","rules":[{"id":"r","kind":"ip","target":"192.0.2.2","resolvedIps":[],"mode":"redundant"}]}"#.to_owned(),
            })
            .expect("control channel should be open");
        // Let the run task apply the control before the packet
        // is queued (the send wakes the select; yielding lets
        // it run). The poll below retries the packet, so a
        // lost race only costs a retry, never the test.
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        let mut fanned_out = false;
        for _ in 0..5 {
            session
                .outbound_tx
                .send(packet.clone())
                .expect("outbound channel should be open");
            if poll_until_advance(|| {
                session.sink.calls().iter().any(|call| matches!(
                    call,
                    SinkCall::NoteOutboundSent { indices, .. } if indices == &[0, 1]
                ))
            })
            .await
            {
                fanned_out = true;
                break;
            }
        }
        assert!(
            fanned_out,
            "the redundant rule must fan the packet out to both transports, got {:?}",
            session.sink.calls()
        );
        // Malformed replacement table: back to the default
        // engine, back to a single pin (a fresh flow, so no
        // per-flow state from the redundant send can carry).
        session
            .control_tx
            .send(PathControl::TrafficRules {
                rules_json: "{not json".to_owned(),
            })
            .expect("control channel should be open");
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        let before = session.sink.calls().len();
        let other_flow = udp_packet_between([192, 0, 2, 1], 4321, [192, 0, 2, 2], 443, 64);
        session
            .outbound_tx
            .send(other_flow)
            .expect("outbound channel should be open");
        assert!(
            poll_until_advance(|| {
                session.sink.calls()[before..].iter().any(|call| matches!(
                    call,
                    SinkCall::NoteOutboundSent { indices, .. } if indices.len() == 1
                ))
            })
            .await,
            "a malformed table must fall back to a single pin, got {:?}",
            session.sink.calls()
        );
        assert!(
            !session.sink.calls()[before..].iter().any(|call| matches!(
                call,
                SinkCall::NoteOutboundSent { indices, .. } if indices.len() == 2
            )),
            "no packet after the malformed table may fan out, got {:?}",
            session.sink.calls()
        );

        session.cancel_token.cancel();
        session.task.await.expect("run must exit on shutdown");
    }

    #[test]
    fn session_handle_start_stop_against_an_unreachable_server() {
        // The handle owns the worker thread: start against a
        // closed loopback port (establishment fails fast), watch
        // the sink report the error, then stop joins the worker
        // and the control/outbound channels close — a second
        // stop is a no-op and a restart works.
        let sink = Arc::new(FakeSessionSink::default());
        let hooks = Arc::new(FakePlatformHooks::default());
        let start = SessionStartConfig {
            server_address: "127.0.0.1:9".to_owned(),
            resolved_server_address: "127.0.0.1:9".to_owned(),
            server_public_key: "server-pub".to_owned(),
            protocols: vec!["naive_tcp".to_owned()],
            requested_paths: 1,
            storage_dir: std::env::temp_dir().join("bonded-handle-test"),
            ..Default::default()
        };
        let mut handle = SessionHandle::start(
            Arc::clone(&hooks),
            Arc::clone(&sink) as Arc<dyn SessionLoopSink>,
            start,
        )
        .expect("session handle should start");
        let errored = (0..100).any(|_| {
            std::thread::sleep(Duration::from_millis(50));
            sink.calls()
                .iter()
                .any(|call| matches!(call, SinkCall::SetError(_)))
        });
        assert!(
            errored,
            "the worker must report the failed establishment, got {:?}",
            sink.calls()
        );
        handle.stop();
        // The worker is gone: control and outbound sends fail.
        assert!(
            !handle.send_control(PathControl::Pause {
                path_index: 0,
                paused: true,
            }),
            "control send must fail after stop"
        );
        assert!(
            !handle.queue_outbound(vec![0u8; 8]),
            "outbound queue must fail after stop"
        );
        // Double stop is a no-op, not a hang.
        handle.stop();
        // A restart works after the stop.
        let start = SessionStartConfig {
            server_address: "127.0.0.1:9".to_owned(),
            resolved_server_address: "127.0.0.1:9".to_owned(),
            server_public_key: "server-pub".to_owned(),
            protocols: vec!["naive_tcp".to_owned()],
            requested_paths: 1,
            storage_dir: std::env::temp_dir().join("bonded-handle-test"),
            ..Default::default()
        };
        let mut handle2 = SessionHandle::start(
            Arc::clone(&hooks),
            Arc::clone(&sink) as Arc<dyn SessionLoopSink>,
            start,
        )
        .expect("a restart must start");
        handle2.stop();
    }
    #[test]
    fn data_plane_watchdog_fires_only_on_sustained_outbound_without_inbound() {
        // 4.126 episode shape: pongs alive, outbound flowing, no
        // inbound user traffic for 60 s+.
        let now = t0();
        let mut watchdog = DataPlaneWatchdog::new(now);
        for _ in 0..DATA_PLANE_MIN_OUTBOUND_PKTS {
            watchdog.note_outbound_user();
        }
        watchdog.note_pong(now + Duration::from_secs(55));
        assert!(
            !watchdog.blackholed(now + Duration::from_secs(59)),
            "59 s of inbound silence is not yet a blackhole"
        );
        assert!(watchdog.blackholed(now + Duration::from_secs(61)));
        // An inbound packet clears it entirely.
        watchdog.note_inbound_user(now + Duration::from_secs(61));
        assert!(!watchdog.blackholed(now + Duration::from_secs(122)));
        assert_eq!(watchdog.outbound_since_inbound(), 0);
    }

    #[test]
    fn data_plane_watchdog_needs_outbound_volume_and_fresh_pongs() {
        let now = t0();
        // Too few outbound packets: a quiet period with a few
        // background packets must not restart the session.
        let mut quiet = DataPlaneWatchdog::new(now);
        for _ in 0..(DATA_PLANE_MIN_OUTBOUND_PKTS - 1) {
            quiet.note_outbound_user();
        }
        quiet.note_pong(now + Duration::from_secs(119));
        assert!(!quiet.blackholed(now + Duration::from_secs(120)));
        // No fresh pong: pong-silence eviction owns that failure,
        // the watchdog stays out of it.
        let mut no_pong = DataPlaneWatchdog::new(now);
        for _ in 0..DATA_PLANE_MIN_OUTBOUND_PKTS {
            no_pong.note_outbound_user();
        }
        assert!(!no_pong.blackholed(now + Duration::from_secs(120)));
        no_pong.note_pong(now);
        assert!(
            !no_pong.blackholed(now + Duration::from_secs(120)),
            "a 120 s-old pong is not fresh"
        );
    }

    #[test]
    fn session_summary_window_drains_and_resets() {
        let mut window = SessionSummaryWindow::default();
        window.note_pong(Some(50));
        window.note_pong(Some(150));
        window.note_pong(None);
        window.note_outbound(1000, &[0]);
        window.note_outbound(500, &[1]);
        window.note_inbound(2000, 1);
        let line = window.drain_line(2, 1, 1_000);
        assert_eq!(
            line,
            "session summary: transports=2 active=1 pongs=3 rtt_min_ms=50 rtt_avg_ms=100 rtt_max_ms=150 outbound_pkts=2 outbound_bytes=1500 inbound_pkts=1 inbound_bytes=2000 legs=[0:out=1/1000,in=0/0,lost10s=none;1:out=1/500,in=1/2000,lost10s=none] inner_tcp=[out_retrans=none,in_retrans=none,out_dup_ack=none,in_dup_ack=none] adaptive=[move=0,spread=0,dup_through=0,dup_degraded=0,stall_dup=0,stall_ms_max=0,latency_degrade=0]"
        );
        // Per-leg counters shift on transport removal (4.127):
        // leg 1's counters keep naming the same leg at index 0.
        window.note_outbound(700, &[1]);
        window.on_transport_removed(0);
        let line = window.drain_line(1, 0, 1_000);
        assert!(
            line.contains("legs=[0:out=1/700,in=0/0,lost10s=none]"),
            "{line}"
        );
        // The window reset: a second drain is all zeros.
        let line = window.drain_line(1, 0, 1_000);
        assert!(line.contains("pongs=0"), "{line}");
        assert!(line.contains("outbound_pkts=0"), "{line}");
        assert!(line.contains("inbound_pkts=0"), "{line}");
    }

    #[test]
    fn session_summary_carries_inner_tcp_rates() {
        // 4.132: aggregate inner-TCP rates render in the line,
        // none while unmeasured, percent with one decimal.
        let mut window = SessionSummaryWindow::default();
        window.note_inner_tcp(InnerTcpRates {
            outbound_retransmit: Some(0.025),
            inbound_retransmit: Some(0.0),
            outbound_dup_ack: None,
            inbound_dup_ack: Some(0.1),
        });
        let line = window.drain_line(1, 0, 1_000);
        assert!(
            line.contains(
                "inner_tcp=[out_retrans=2.5%,in_retrans=0.0%,out_dup_ack=none,in_dup_ack=10.0%]"
            ),
            "{line}"
        );
        // Drain resets to none.
        let line = window.drain_line(1, 0, 1_000);
        assert!(line.contains("out_retrans=none"), "{line}");
    }

    #[test]
    fn session_summary_legs_carry_windowed_loss() {
        // 4.131: each leg's lost10s= is the rolling 10 s windowed
        // rate from the same counter deltas as retransRate10s —
        // QUIC lost/sent here, TCP retrans/sent on the other leg,
        // none for an unmeasured (WireGuard) leg.
        use bonded_core::transport::WireStats;
        let quic = |lost: u64, sent: u64| {
            Some(WireStats {
                quic_lost_packets: Some(lost),
                quic_sent_packets: Some(sent),
                ..Default::default()
            })
        };
        let tcp = |retrans: u64, segs: u64| {
            Some(WireStats {
                tcp_retrans_segments: Some(retrans),
                tcp_data_segments: Some(segs),
                ..Default::default()
            })
        };
        let mut window = SessionSummaryWindow::default();
        // Tick 1 baselines both measured legs.
        window.note_wire_stats(1_000, &[quic(100, 10_000), tcp(0, 0), None]);
        // Tick 2: QUIC delta (10, 1010) -> 1.0%; TCP delta
        // (25, 1025) -> 2.5%; WireGuard stays unmeasured.
        window.note_wire_stats(1_005, &[quic(110, 11_010), tcp(25, 1_025), None]);
        window.note_outbound(1000, &[0]);
        let line = window.drain_line(3, 0, 1_005);
        assert!(
            line.contains(
                "legs=[0:out=1/1000,in=0/0,lost10s=1.0%;1:out=0/0,in=0/0,lost10s=2.5%;2:out=0/0,in=0/0,lost10s=none]"
            ),
            "{line}"
        );
        // The loss window shifts with its leg on removal (4.127):
        // after removing leg 0, the TCP leg's rate names index 0.
        window.note_wire_stats(1_006, &[quic(110, 11_010), tcp(25, 1_025), None]);
        window.note_wire_stats(1_007, &[quic(110, 11_010), tcp(50, 2_050), None]);
        window.on_transport_removed(0);
        let line = window.drain_line(2, 0, 1_007);
        assert!(line.contains("0:out=0/0,in=0/0,lost10s=2.5%"), "{line}");
        // Stale window: 10 s after the last delta the rate is
        // none again, never a stale percent.
        window.note_wire_stats(1_008, &[tcp(50, 2_050), None]);
        window.note_wire_stats(1_009, &[tcp(75, 3_075), None]);
        let line = window.drain_line(2, 0, 1_020);
        assert!(line.contains("lost10s=none"), "{line}");
    }
}
