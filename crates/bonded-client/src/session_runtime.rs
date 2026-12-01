//! Session runtime (4.117 slice 4): one owner for the per-session
//! decisions the FFI worker loop used to implement inline — the
//! supervisor state, the heartbeat / idle logic, the battery-saver
//! (standby ping + cellular parking), and the adaptive pinning.
//!
//! The worker loop stays where it is (moving it is slice 5); it
//! calls [`SessionRuntime::tick`] on every heartbeat tick instead
//! of computing the cadence, the idle state, the parking set, and
//! the standby-ping decision itself, and it routes supervisor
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
//! and the hooks are held for the worker-loop move in slice 5,
//! which will dial, protect, resolve, and write to TUN through
//! them. Tests construct the runtime with [`FakePlatformHooks`].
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
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use bonded_core::adaptive::{AdaptiveFlowTable, AdaptivePin};
use bonded_core::config::ClientConfig;
use bonded_core::heartbeat::{
    is_idle, next_heartbeat_idle, standby_ping_due, IDLE_INTERVAL, STANDBY_PING_INTERVAL,
};
use bonded_core::traffic_mode::{PathSignal, TrafficModeEngine};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::path_supervisor::{
    spawn_path_supervisor, PathSupervisorState, PathsUpdate, RedialOutcome,
};
use crate::platform::PlatformHooks;

/// Heartbeat interval while active (10 s). Was a local const in
/// the FFI worker loop; the idle interval is
/// [`IDLE_INTERVAL`] (60 s) from `bonded_core::heartbeat`.
pub const HEARTBEAT_ACTIVE_INTERVAL: Duration = Duration::from_secs(10);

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
    /// The live supervisor task, if spawned.
    supervisor_task: Option<tokio::task::JoinHandle<()>>,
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
            supervisor_task: None,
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

    /// Count an inbound (return-path) packet toward its flow's
    /// cumulative bytes (4.101), so a download's inbound stream
    /// drives its bulk classification. Only a flow the table
    /// already tracks is counted.
    pub fn note_inbound(&mut self, packet: &[u8]) {
        self.adaptive_flows.note_inbound(
            packet,
            self.adaptive_epoch.elapsed().as_millis() as u64,
        );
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
        if self.supervisor_task.is_some() {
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
        self.supervisor_task = Some(task);
        true
    }

    /// Whether a supervisor task is running for this runtime.
    pub fn supervisor_present(&self) -> bool {
        self.supervisor_task.is_some()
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
    pub fn shutdown(&mut self) {
        if let Some(task) = self.supervisor_task.take() {
            task.abort();
            self.stopped_supervisor_task = Some(task);
        }
    }

    /// Whether the supervisor task stopped after
    /// [`SessionRuntime::shutdown`] (true when no supervisor
    /// was ever spawned, so a never-started runtime reads as
    /// cleanly stopped).
    pub fn supervisor_task_finished(&self) -> bool {
        match &self.stopped_supervisor_task {
            Some(task) => task.is_finished(),
            None => self.supervisor_task.is_none(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;
    use crate::platform::FakePlatformHooks;
    use bonded_core::traffic_mode::{PathSignal, TrafficMode};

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
        // task, which applies it to the shared state: the path
        // becomes due after the 3 s first-retry delay — and no
        // dial happens before that (shutdown aborts the task
        // while it is still sleeping).
        let now = t0();
        let mut runtime = test_runtime(now);
        assert!(runtime.spawn_supervisor(vec![0, 1], vec![0, 1], 7));
        runtime.note_path_lost(1);
        assert!(
            poll_until(|| !runtime
                .supervisor_due_paths(Instant::now() + Duration::from_secs(4))
                .is_empty())
            .await,
            "the lost path must become due after the first-retry delay"
        );
        assert_eq!(
            runtime.supervisor_due_paths(Instant::now() + Duration::from_secs(4)),
            vec![1]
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
        }
    }

    fn signal(grade: Option<u8>, rtt_ms: Option<u64>, loss_rate: Option<f64>) -> PathSignal {
        PathSignal {
            grade,
            rtt_ms,
            loss_rate,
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
}
