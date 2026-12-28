#[cfg(test)]
use bonded_client::establish_naive_tcp_session;
use bonded_client::platform::CallbackPlatformHooks;
/// The worker loop's control channel carries the client's
/// [`PathControl`] (moved there verbatim in 4.117 slice 5): the
/// FFI and the desktop C-ABI only translate into it.
pub(crate) use bonded_client::session_runtime::PathControl;
use bonded_client::session_runtime::{
    client_transport_kind, SessionHandle, SessionLoopSink, SessionStartConfig,
};
use bonded_client::{peer_listener::PeerShareRelayStats, ClientTransport};
use bonded_core::config::ClientConfig;
use bonded_core::config::SocketNetworkBindFn;
use bonded_core::config::SocketProtectFn;
use bonded_core::inner_tcp::InnerTcpRates;
use bonded_core::loss_window::{selected_counters, LossWindow};
use bonded_core::session::SessionFrame;
use std::collections::{HashMap, VecDeque};
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::os::fd::FromRawFd;
use std::path::PathBuf;
use std::slice;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

mod desktop;

// ── JVM / VPN-service globals (Android only) ────────────────────────────────

/// The JavaVM singleton stored once in JNI_OnLoad so threads can attach later.
#[cfg(target_os = "android")]
static ANDROID_JVM: OnceLock<jni::JavaVM> = OnceLock::new();

/// A global reference to the currently active BondedVpnService instance, used
/// to call `protect(fd)` on session sockets before they connect.
#[cfg(target_os = "android")]
static ANDROID_VPN_SERVICE: Mutex<Option<jni::objects::GlobalRef>> = Mutex::new(None);

/// A duplicated TUN fd owned by native code for direct inbound packet writes.
/// Unix-only: on Windows there is no raw TUN fd and inbound packets always
/// go through the queue (see `tun_writer_slot`).
#[cfg(unix)]
static TUN_WRITER: OnceLock<Mutex<Option<File>>> = OnceLock::new();

static LAST_NATIVE_ERROR: Mutex<Option<String>> = Mutex::new(None);

/// The live session's diagnostics control (4.137), registered by
/// the sink when it spawns the uploader. Weak: the worker and
/// uploader own the strong refs, and the worker deactivates the
/// control on exit, so a manual press after session stop fails
/// fast instead of uploading under a dead session.
static DIAGNOSTICS_CONTROL: Mutex<
    Option<std::sync::Weak<bonded_client::diagnostics::DiagnosticsControl>>,
> = Mutex::new(None);

/// Manual diagnostics upload outcome codes (4.137), shared by the
/// JNI and desktop C surfaces.
pub(crate) const DIAG_UPLOAD_UPLOADED: i32 = 0;
pub(crate) const DIAG_UPLOAD_NOTHING: i32 = 1;
pub(crate) const DIAG_UPLOAD_UNAVAILABLE: i32 = 2;
pub(crate) const DIAG_UPLOAD_FAILED: i32 = 3;
pub(crate) const DIAG_UPLOAD_TIMEOUT: i32 = 4;

/// Request a manual diagnostics upload and block for its outcome
/// (bounded). Callers must not be on a UI thread — the Android
/// side spawns a thread for this. Force-sent past the hash gate
/// by the uploader; see `DiagnosticsControl`.
pub(crate) fn upload_diagnostics_now_blocking() -> i32 {
    use bonded_client::diagnostics::ManualUploadOutcome;
    let control = DIAGNOSTICS_CONTROL
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|weak| weak.upgrade());
    let Some(control) = control else {
        return DIAG_UPLOAD_UNAVAILABLE;
    };
    let rx = control.request_manual_upload();
    match rx.recv_timeout(std::time::Duration::from_secs(30)) {
        Ok(ManualUploadOutcome::Uploaded) => DIAG_UPLOAD_UPLOADED,
        Ok(ManualUploadOutcome::NothingToUpload) => DIAG_UPLOAD_NOTHING,
        Ok(ManualUploadOutcome::Unavailable) => DIAG_UPLOAD_UNAVAILABLE,
        Ok(ManualUploadOutcome::Failed(_)) => DIAG_UPLOAD_FAILED,
        Err(_) => DIAG_UPLOAD_TIMEOUT,
    }
}

/// Per-session grade ownership (4.117 slice 2).
///
/// Grades live on the session handle ([`AndroidSessionHandle::grades`]),
/// never in a process global: two concurrent sessions can never share
/// grades, and a new session starts ungraded. The core grade function
/// (`bonded_core::grade::PathGradeTracker`, slice 1) is the single
/// producer — Dart stopped pushing grades (the `set_path_grades`
/// push path and the slice-1 dual-run comparison are gone with it),
/// and the UI reads grades from the snapshot JSON instead.
///
/// Keys are path identities, not vec positions (the vec-position
/// confusion that put the wrong leg's grade on a renewed leg, v371):
/// direct paths by supervisor path index (stable across re-dial —
/// the supervisor re-dials in place and the index is reused when the
/// interface returns), peer-relay legs by the stable per-leg id
/// (4.114, `ClientTransport::peer_leg_id`) — a renewed leg gets a
/// NEW id, so it starts ungraded instead of inheriting the old
/// leg's grade. The 4.86 exploration prior (insufficient data
/// grades 99) is preserved exactly: it lives in the core tracker.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum GradeKey {
    /// Direct path, keyed by supervisor path index.
    Direct(usize),
    /// Peer-relay leg, keyed by its stable per-leg id (4.114).
    PeerRelay(u64),
}

/// Identity key for one path stat's grade tracker, or `None` when
/// the stat carries neither a path index nor a leg id (never
/// happens for a live transport: direct paths always have an
/// index, peer relays always have a leg id).
fn grade_key_for_stat(stat: &AndroidPathStat) -> Option<GradeKey> {
    match (stat.path_index, stat.leg_id) {
        (Some(index), _) => Some(GradeKey::Direct(index)),
        (None, Some(leg_id)) => Some(GradeKey::PeerRelay(leg_id)),
        (None, None) => None,
    }
}

/// One session's grade trackers: one [`PathGradeTracker`] per path
/// identity, fed from the snapshot stream on the poll tick (see
/// [`get_session_snapshot_json`]). A fresh store is created per
/// session start, so no grade state carries across sessions.
/// Not `#[cfg(android)]`-gated: the session tests exercise it on
/// Linux too.
#[derive(Default)]
struct SessionGrades {
    trackers: std::collections::HashMap<GradeKey, bonded_core::grade::PathGradeTracker>,
    last_poll: Option<Instant>,
    last_connected_at_ms: u64,
}

impl SessionGrades {
    fn new() -> Self {
        Self::default()
    }

    /// Feed one snapshot into the per-path trackers. Only
    /// connected snapshots are graded — Dart's tracker ignored the
    /// rest too. The interval is the time since the previous
    /// snapshot fetch (the home-screen poll cadence, ~1 s),
    /// matching the cadence the core function was validated
    /// against in slice 1.
    fn feed(&mut self, snapshot: &AndroidSessionSnapshot) {
        let now = Instant::now();
        let dt_ms = match self.last_poll {
            Some(prev) => now.saturating_duration_since(prev).as_millis() as u64,
            None => 0,
        };
        self.last_poll = Some(now);
        self.feed_with_dt(snapshot, dt_ms);
    }

    /// [`feed`] with an explicit interval (tests: deterministic
    /// 1 s cadence without sleeping between snapshots).
    fn feed_with_dt(&mut self, snapshot: &AndroidSessionSnapshot, dt_ms: u64) {
        if snapshot.state != "connected" {
            return;
        }
        if snapshot.connected_at_ms != self.last_connected_at_ms {
            self.trackers.clear();
            self.last_connected_at_ms = snapshot.connected_at_ms;
        }
        let keys: Vec<Option<GradeKey>> = snapshot
            .path_stats
            .iter()
            .map(grade_key_for_stat)
            .collect();
        let present: std::collections::HashSet<GradeKey> =
            keys.iter().flatten().copied().collect();
        for (key, tracker) in self.trackers.iter_mut() {
            if !present.contains(key) {
                tracker.mark_absent();
            }
        }
        for (key, stat) in keys.iter().zip(snapshot.path_stats.iter()) {
            let Some(key) = key else {
                continue;
            };
            let tracker = self.trackers.entry(*key).or_default();
            tracker.record(&bonded_core::grade::PathSample {
                dt_ms,
                rtt_ms: stat.last_rtt_ms,
                active: stat.active,
                quic_ping_frames: stat.quic_ping_frames,
                quic_lost_packets: stat.quic_lost_packets,
                quic_sent_packets: stat.quic_sent_packets,
                tcp_retrans_segments: stat.tcp_retrans_segments,
                tcp_data_segments: stat.tcp_data_segments,
                inbound_bytes: stat.inbound_bytes,
                outbound_bytes: stat.outbound_bytes,
            });
        }
    }

    /// The grade for one path stat's identity, or `None` when the
    /// path has no samples yet (a leg that just appeared — a
    /// renewed leg included — has no grade until its first fed
    /// sample; it never inherits another leg's grade).
    fn grade_for_stat(&self, stat: &AndroidPathStat) -> Option<bonded_core::grade::Grade> {
        let key = grade_key_for_stat(stat)?;
        self.trackers.get(&key).and_then(|tracker| tracker.grade())
    }

    /// Grades in snapshot path order, for serialization
    /// ([`snapshot_json`]) and the packet path ([`path_signals`]).
    fn grades_in_order(
        &self,
        path_stats: &[AndroidPathStat],
    ) -> Vec<Option<bonded_core::grade::Grade>> {
        path_stats
            .iter()
            .map(|stat| self.grade_for_stat(stat))
            .collect()
    }

    /// Grade totals in snapshot path order, for the packet path.
    fn totals_in_order(&self, path_stats: &[AndroidPathStat]) -> Vec<Option<u8>> {
        self.grades_in_order(path_stats)
            .iter()
            .map(|grade| grade.map(|grade| grade.total))
            .collect()
    }
}

/// Unix time in whole seconds (wall clock, for the send-share
/// window's per-second buckets).
fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// One second's worth of outbound bytes for the send-share window:
/// per-path bytes by transport vec index, plus the session total —
/// each user packet counted ONCE, even when redundant copies went
/// out on several paths (the same once-per-packet rule as the
/// session counters in [`AndroidSessionSink::note_outbound_sent`]).
#[derive(Clone, Debug, Default)]
struct SendShareBucket {
    second: u64,
    per_path: Vec<u64>,
    session: u64,
}

/// Per-path send share over a rolling window (4.120): outbound
/// BYTES per path as a percentage of the session's outbound bytes
/// in the same window, denominator counting each user packet once.
/// Outbound only. Redundant reads ~100% on every leg,
/// BestTransport ~100% on the winner and ~0% elsewhere, spreads
/// split, shares sum to ~100% in non-redundant modes.
///
/// Pure time-injected state: `record`/`shares` take the current
/// second explicitly, so the unit tests run on a deterministic
/// clock. The live call sites pass [`unix_now_secs`].
/// `record` prunes on write and `shares` prunes on read, so the
/// deque holds at most one bucket per second inside the window
/// and shares decay within [`Self::WINDOW_SECS`] of traffic
/// stopping.
#[derive(Clone, Debug, Default)]
struct SendShareWindow {
    buckets: VecDeque<SendShareBucket>,
}

impl SendShareWindow {
    /// Rolling window length, in seconds (4.120).
    const WINDOW_SECS: u64 = 10;

    /// Record one user packet of `packet_len` bytes, carried by
    /// the paths in `sent_indices` (only paths whose `send()`
    /// succeeded — a lossy leg's failed sends never reach here,
    /// so its share falls). A packet nobody carried
    /// (`sent_indices` empty) contributes nothing: it was not
    /// sent, so it belongs in neither the per-path nor the
    /// session total, and the shares keep summing to ~100%.
    fn record(&mut self, now_secs: u64, packet_len: u64, sent_indices: &[usize]) {
        if sent_indices.is_empty() {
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
            self.buckets.push_back(SendShareBucket {
                second: now_secs,
                per_path: Vec::new(),
                session: 0,
            });
        }
        let bucket = self
            .buckets
            .back_mut()
            .expect("send-share bucket just pushed");
        for index in sent_indices {
            if *index >= bucket.per_path.len() {
                bucket.per_path.resize(*index + 1, 0);
            }
            bucket.per_path[*index] =
                bucket.per_path[*index].saturating_add(packet_len);
        }
        bucket.session = bucket.session.saturating_add(packet_len);
    }

    /// Integer percents 0–100 in transport vec-index order, or
    /// `None` per path when the window's session total is 0
    /// (idle: no traffic inside the window). A path with no bytes
    /// in the window reads `Some(0)`. Prunes stale buckets first,
    /// so this is fresh at every call.
    fn shares(&mut self, now_secs: u64, count: usize) -> Vec<Option<u8>> {
        self.prune(now_secs);
        let mut per_path = vec![0u64; count];
        let mut session: u64 = 0;
        for bucket in &self.buckets {
            session = session.saturating_add(bucket.session);
            for (index, bytes) in bucket.per_path.iter().enumerate() {
                if index < count {
                    per_path[index] = per_path[index].saturating_add(*bytes);
                }
            }
        }
        if session == 0 {
            return vec![None; count];
        }
        // Per-path bytes never exceed the session total (each
        // packet contributes once to the session and once per
        // carrying path), so the quotient is at most 100.
        per_path
            .iter()
            .map(|bytes| Some((bytes.saturating_mul(100) / session) as u8))
            .collect()
    }

    /// Drop all recorded bytes (structural change: leg re-dial,
    /// retire, or add — the old window's per-index attribution
    /// belongs to the old transport set).
    fn reset(&mut self) {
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

/// Per-path retransmit/loss rate over a rolling window (4.121
/// slice 3, core type since 4.122 slice 1; QUIC legs feed it since
/// 4.131): retransmitted-or-lost over first transmissions in the
/// last 10 s, per path — TCP retransmitted segments over
/// `data_segs_out - total_retrans`, QUIC lost packets over
/// `sent_packets - lost_packets` (both sent counters include
/// retransmissions; see `bonded_core::loss_window`). WireGuard
/// legs never record, so they read `None`, never a fabricated 0.
///
/// Thin per-path wrapper over [`LossWindow`]: one core window per
/// transport vec index. All window math (per-second buckets,
/// pruning, the retrans/first-transmissions rate, `None` while a
/// window holds no first transmissions) lives in the core type, so
/// the server's `transport_loss.rs` shares the identical
/// implementation; this wrapper only fans `record` / `rates` out
/// across the per-path windows and keeps the same public behavior
/// the 4.121 tests pinned. Pure time-injected state like
/// [`SendShareWindow`]: `record` / `rates` take the current second
/// explicitly, so the unit tests run on a deterministic clock.
/// `record` prunes on write and `rates` prunes on read, so rates
/// decay within [`LossWindow::WINDOW_SECS`] of traffic stopping.
///
/// A tick's deltas always satisfy retransmitted <= sent (every
/// retransmission is also a data segment sent; first transmissions
/// only add to sent), so the summed denominator never underflows
/// — a zero first-transmission sum means the window holds no first
/// transmissions for that path, and the rate is `None`.
#[derive(Clone, Debug, Default)]
struct RetransmitWindow {
    windows: Vec<LossWindow>,
}

impl RetransmitWindow {
    /// Record one tick's TCP deltas for the path at vec `index`.
    /// A tick with no traffic (both deltas zero) records nothing.
    fn record(&mut self, now_secs: u64, index: usize, retrans_delta: u64, segs_delta: u64) {
        if retrans_delta == 0 && segs_delta == 0 {
            return;
        }
        if index >= self.windows.len() {
            self.windows.resize_with(index + 1, LossWindow::default);
        }
        self.windows[index].record(now_secs, retrans_delta, segs_delta);
    }

    /// Per-path retransmit rates (fraction 0–1, NOT integer
    /// percent: the grade/adaptive thresholds live at 0.1%/2%/5%/
    /// 10%) in transport vec-index order, or `None` per path while
    /// the window holds no first transmissions for it (idle, or a
    /// leg that cannot observe TCP retransmits). A path with
    /// traffic but no retransmits in the window reads `Some(0.0)`.
    /// Prunes stale buckets first, so this is fresh at every call.
    fn rates(&mut self, now_secs: u64, count: usize) -> Vec<Option<f64>> {
        (0..count)
            .map(|index| {
                self.windows
                    .get_mut(index)
                    .and_then(|window| window.rate(now_secs))
            })
            .collect()
    }

    /// Drop all recorded deltas (structural change: leg re-dial,
    /// retire, or add — the old window's per-index attribution
    /// belongs to the old transport set).
    fn reset(&mut self) {
        self.windows.clear();
    }
}

/// Build the per-transport signals for one packet's pin decision
/// (4.52): RTT from the last heartbeat pong (0 = none measured yet),
/// the transport loss rate from the cumulative counters — QUIC
/// lost/sent, or TCP retransmissions over first transmissions
/// (`tcp_data_segments - tcp_retrans_segments`, because
/// `tcpi_data_segs_out` includes retransmissions); none while the
/// denominator is zero, or for transports that cannot observe loss —
/// and the session's live grade by vec index (fed from the snapshot
/// stream into the session's [`SessionGrades`]; see [`path_signals`]
/// call sites). A path is one transport kind, so at most one counter
/// pair is `Some`; if both are `Some`, QUIC wins (the same
/// preference as the core grade tracker — its lost/sent counters
/// are the direct measurement, and mixing the two would
/// double-count). Cumulative (lost/sent since connection start) —
/// keep it that way for step 1. The snapshot's `path_stats` are in
/// transport vec-index order (see `publish_path_stats`), so index
/// `i` is transport `i`; a snapshot shorter than the transport set
/// pads with the all-unknown signal.
///
/// The windowed recent loss (4.121 slice 5) comes from the
/// snapshot's retransmit window at `now_secs` — the same
/// `retransRate10s` the snapshot JSON carries — so the adaptive
/// sustained-duplication policy reads the last 10 s, not the
/// cumulative rate. Since 4.131 QUIC legs feed the window too, so
/// sustained duplication can now trigger on (and exit from) QUIC
/// legs — intended: they are the common case and were previously
/// blind to the policy. WireGuard legs still read `None`, never a
/// fabricated 0. The pause flag comes from
/// the snapshot's per-path `paused` (debug pause or battery-saver
/// auto-pause), so the policy never picks a paused leg as a
/// duplicate target.
fn path_signals(
    snapshot: &Arc<Mutex<AndroidSessionSnapshot>>,
    grades: &[Option<u8>],
    count: usize,
    now_secs: u64,
) -> Vec<bonded_core::traffic_mode::PathSignal> {
    use bonded_core::traffic_mode::PathSignal;
    let mut snapshot = snapshot
        .lock()
        .expect("android session snapshot lock poisoned");
    let recent = snapshot.retransmit.rates(now_secs, count);
    (0..count)
        .map(|index| {
            let stat = snapshot.path_stats.get(index);
            PathSignal {
                rtt_ms: stat.and_then(|stat| {
                    if stat.last_rtt_ms > 0 {
                        Some(stat.last_rtt_ms)
                    } else {
                        None
                    }
                }),
                loss_rate: stat.and_then(|stat| {
                    match (stat.quic_lost_packets, stat.quic_sent_packets) {
                        (Some(lost), Some(sent)) if sent > 0 => {
                            Some(lost as f64 / sent as f64)
                        }
                        _ => match (stat.tcp_retrans_segments, stat.tcp_data_segments) {
                            (Some(retrans), Some(data)) => {
                                let first = data.checked_sub(retrans)?;
                                if first > 0 {
                                    Some(retrans as f64 / first as f64)
                                } else {
                                    None
                                }
                            }
                            _ => None,
                        },
                    }
                }),
                grade: grades.get(index).copied().flatten(),
                recent_loss_rate: recent.get(index).and_then(|rate| *rate),
                paused: stat.map(|stat| stat.paused).unwrap_or(false),
            }
        })
        .collect()
}

/// Called by the JVM when the native library is first loaded.  We grab the
/// JavaVM here so we can attach arbitrary threads later.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn JNI_OnLoad(vm: jni::JavaVM, _: *mut std::ffi::c_void) -> jni::sys::jint {
    let _ = ANDROID_JVM.set(vm);

    // Install the rustls crypto provider (ring) once at library load time.
    bonded_client::session_runtime::ensure_crypto_provider();

    // Install a panic hook that writes the panic message to Android logcat so
    // panics in Rust worker threads are visible without a debugger.
    std::panic::set_hook(Box::new(|info| {
        let msg = if let Some(s) = info.payload().downcast_ref::<String>() {
            format!("PANIC at {:?}: {}", info.location(), s)
        } else if let Some(s) = info.payload().downcast_ref::<&str>() {
            format!("PANIC at {:?}: {}", info.location(), s)
        } else {
            format!("PANIC at {:?}: (non-string payload)", info.location())
        };
        // alog is not yet in scope here; call the C function directly.
        use std::ffi::CString;
        extern "C" {
            fn __android_log_write(
                prio: libc::c_int,
                tag: *const libc::c_char,
                text: *const libc::c_char,
            ) -> libc::c_int;
        }
        if let (Ok(tag), Ok(text)) = (CString::new("BondedFFI"), CString::new(msg)) {
            unsafe {
                __android_log_write(6, tag.as_ptr(), text.as_ptr());
            }
        }
    }));

    // Bridge tracing (bonded-client's info!/warn!) to logcat. Without a
    // subscriber the client crate's events were silently discarded on
    // Android (4.87's h3 observer logging was invisible until this).
    #[cfg(target_os = "android")]
    let _ = tracing::subscriber::set_global_default(LogcatSubscriber);

    jni::sys::JNI_VERSION_1_6
}

/// Write a log line directly to Android's logcat via `__android_log_write`.
/// This works from any thread, including native threads that are not attached
/// to the JVM, so it is the right tool for Rust worker-thread diagnostics.
///
/// Priority constants (from <android/log.h>):
///   2 = VERBOSE, 3 = DEBUG, 4 = INFO, 5 = WARN, 6 = ERROR
#[cfg(target_os = "android")]
fn alog(priority: i32, msg: &str) {
    use std::ffi::CString;
    extern "C" {
        fn __android_log_write(
            prio: libc::c_int,
            tag: *const libc::c_char,
            text: *const libc::c_char,
        ) -> libc::c_int;
    }
    if let (Ok(tag), Ok(text)) = (CString::new("BondedFFI"), CString::new(msg)) {
        // SAFETY: valid null-terminated C strings passed to a standard Android API.
        unsafe {
            __android_log_write(priority, tag.as_ptr(), text.as_ptr());
        }
    }
    log_ring_append(priority, msg);
}

/// Bridge `tracing` events (used by `bonded-client` and friends) to Android
/// logcat. Without a subscriber installed, `tracing::info!/warn!` on Android
/// hit the default no-op dispatcher and were invisible — the FFI's own
/// `alog_*` macros were the only Rust lines reaching logcat, which is why
/// 4.87's h3 observer logging (added in `bonded-client`) produced zero
/// lines on device even though the code ran. Installed once in `JNI_OnLoad`.
/// Events below INFO (DEBUG/TRACE, e.g. quinn internals) are dropped.
#[cfg(target_os = "android")]
struct LogcatSubscriber;

#[cfg(target_os = "android")]
impl tracing::Subscriber for LogcatSubscriber {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= tracing::Level::INFO
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        tracing::span::Id::from_u64(
            NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        )
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(
        &self,
        _span: &tracing::span::Id,
        _follows: &tracing::span::Id,
    ) {
    }

    fn event(&self, event: &tracing::Event<'_>) {
        let meta = event.metadata();
        let prio = match *meta.level() {
            tracing::Level::ERROR => 6,
            tracing::Level::WARN => 5,
            tracing::Level::INFO => 4,
            tracing::Level::DEBUG => 3,
            tracing::Level::TRACE => 2,
        };
        struct Visitor {
            message: String,
            fields: String,
        }
        impl tracing::field::Visit for Visitor {
            fn record_debug(
                &mut self,
                field: &tracing::field::Field,
                value: &dyn std::fmt::Debug,
            ) {
                if field.name() == "message" {
                    self.message = format!("{value:?}");
                } else {
                    self.fields
                        .push_str(&format!(" {}={value:?}", field.name()));
                }
            }
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                self.fields.push_str(&format!(" {}={value}", field.name()));
            }
            fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
                self.fields.push_str(&format!(" {}={value}", field.name()));
            }
            fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
                self.fields.push_str(&format!(" {}={value}", field.name()));
            }
            fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
                self.fields.push_str(&format!(" {}={value}", field.name()));
            }
        }
        let mut visitor = Visitor {
            message: String::new(),
            fields: String::new(),
        };
        event.record(&mut visitor);
        // 4.138: quinn_udp repeats the identical sendmsg/GSO
        // warning per socket (13x in one upload); once per
        // process carries the information.
        if meta.target().starts_with("quinn_udp")
            && visitor.message.contains("sendmsg")
        {
            static SEEN: std::sync::atomic::AtomicBool =
                std::sync::atomic::AtomicBool::new(false);
            if SEEN.swap(true, std::sync::atomic::Ordering::Relaxed) {
                return;
            }
        }
        alog(
            prio,
            &format!("{}: {}{}", meta.target(), visitor.message, visitor.fields),
        );
    }

    fn enter(&self, _span: &tracing::span::Id) {}
    fn exit(&self, _span: &tracing::span::Id) {}
}

/// On-device diagnostic log ring. When diagnostics upload is enabled,
/// `alog` tees every line into a bounded file in app storage so the
/// periodic uploader has something durable to send (logcat alone is a
/// rotating buffer that loses exactly the evidence that matters).
#[cfg(target_os = "android")]
struct LogRing {
    path: std::path::PathBuf,
    lock: std::sync::Mutex<()>,
}

#[cfg(target_os = "android")]
static LOG_RING: std::sync::OnceLock<LogRing> = std::sync::OnceLock::new();

#[cfg(target_os = "android")]
const LOG_RING_MAX_BYTES: u64 = 2 * 1024 * 1024;
#[cfg(target_os = "android")]
const LOG_RING_KEEP_BYTES: usize = 1024 * 1024;

#[cfg(target_os = "android")]
fn init_log_ring(storage_dir: &str) {
    let path = std::path::Path::new(storage_dir)
        .join("diagnostics")
        .join("client.log");
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    // The path is identical across sessions; a second set() just fails.
    let _ = LOG_RING.set(LogRing {
        path,
        lock: std::sync::Mutex::new(()),
    });
}

#[cfg(target_os = "android")]
fn log_ring_append(priority: i32, msg: &str) {
    // 4.138: DEBUG and below stay in logcat only — the ring is
    // the diagnostics evidence store and DEBUG ritual lines
    // evicted failures from it.
    if priority < 4 {
        return;
    }
    let Some(ring) = LOG_RING.get() else {
        return;
    };
    let Ok(_guard) = ring.lock.lock() else {
        return;
    };
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let line = format!("{now_ms} {priority} {msg}\n");
    use std::io::Write as _;
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&ring.path)
    {
        let _ = file.write_all(line.as_bytes());
    }
    if std::fs::metadata(&ring.path)
        .map(|meta| meta.len())
        .unwrap_or(0)
        > LOG_RING_MAX_BYTES
    {
        rotate_log_ring(&ring.path);
    }
}

/// Trim the ring to its newest [`LOG_RING_KEEP_BYTES`], starting at a
/// line boundary, via a temp file + rename.
#[cfg(target_os = "android")]
fn rotate_log_ring(path: &std::path::Path) {
    let Ok(contents) = std::fs::read(path) else {
        return;
    };
    if contents.len() <= LOG_RING_KEEP_BYTES {
        return;
    }
    let mut start = contents.len() - LOG_RING_KEEP_BYTES;
    while start < contents.len() && contents[start] != b'\n' {
        start += 1;
    }
    let tail = &contents[start.min(contents.len())..];
    let tmp_path = path.with_extension("log.tmp");
    if std::fs::write(&tmp_path, tail).is_ok() {
        let _ = std::fs::rename(&tmp_path, path);
    }
}

/// Current ring contents for the diagnostics uploader.
#[cfg(target_os = "android")]
fn log_ring_read() -> Option<String> {
    let ring = LOG_RING.get()?;
    let contents = std::fs::read_to_string(&ring.path).ok()?;
    if contents.is_empty() {
        None
    } else {
        Some(contents)
    }
}

/// Convenience macros that route to `alog` on Android and `eprintln!` elsewhere.
#[cfg(target_os = "android")]
macro_rules! alog_info  { ($($arg:tt)*) => { alog(4, &format!($($arg)*)); } }
#[cfg(target_os = "android")]
#[allow(unused_macros)]
macro_rules! alog_debug { ($($arg:tt)*) => { alog(3, &format!($($arg)*)); } }
#[cfg(target_os = "android")]
macro_rules! alog_warn  { ($($arg:tt)*) => { alog(5, &format!($($arg)*)); } }
#[cfg(target_os = "android")]
macro_rules! alog_error { ($($arg:tt)*) => { alog(6, &format!($($arg)*)); } }
#[cfg(not(target_os = "android"))]
#[allow(unused_macros)]
macro_rules! alog_info  { ($($arg:tt)*) => { eprintln!("[bonded-ffi] {}", format!($($arg)*)); } }
#[cfg(not(target_os = "android"))]
#[allow(unused_macros)]
macro_rules! alog_debug { ($($arg:tt)*) => { eprintln!("[bonded-ffi] DEBUG: {}", format!($($arg)*)); } }
#[cfg(not(target_os = "android"))]
#[allow(unused_macros)]
macro_rules! alog_warn  { ($($arg:tt)*) => { eprintln!("[bonded-ffi] WARN: {}", format!($($arg)*)); } }
#[cfg(not(target_os = "android"))]
#[allow(unused_macros)]
macro_rules! alog_error { ($($arg:tt)*) => { eprintln!("[bonded-ffi] ERROR: {}", format!($($arg)*)); } }


/// Ask the stored VpnService to protect `fd` so the socket bypasses the VPN.
#[cfg(target_os = "android")]
fn protect_fd(fd: i32) -> bool {
    let Some(jvm) = ANDROID_JVM.get() else {
        return false;
    };
    let mut guard = match jvm.attach_current_thread_as_daemon() {
        Ok(g) => g,
        Err(_) => return false,
    };
    let service = match ANDROID_VPN_SERVICE.lock() {
        Ok(lock) => match lock.as_ref() {
            Some(r) => r.clone(),
            None => return false,
        },
        Err(_) => return false,
    };
    let call_args = [jni::objects::JValue::Int(fd)];

    let wrapper_result = guard
        .call_method(&service, "protectSocketForNative", "(I)Z", &call_args)
        .ok()
        .and_then(|v| v.z().ok());

    let result = if let Some(value) = wrapper_result {
        value
    } else {
        // Missing wrapper method throws NoSuchMethodError into JNI; clear it before fallback.
        if guard.exception_check().unwrap_or(false) {
            let _ = guard.exception_clear();
        }
        // Fallback for older app binaries that don't expose the wrapper method yet.
        guard
            .call_method(&service, "protect", "(I)Z", &call_args)
            .ok()
            .and_then(|v| v.z().ok())
            .unwrap_or(false)
    };
    // 4.138: success is ritual (DEBUG, out of ring); failure
    // stays INFO.
    if result {
        alog_debug!("protect_fd(fd={fd}) -> {result}");
    } else {
        alog_info!("protect_fd(fd={fd}) -> {result}");
    }
    result
}

#[cfg(target_os = "android")]
fn bind_socket_to_network(fd: i32, bind_address: &str) -> bool {
    let Some(jvm) = ANDROID_JVM.get() else {
        return false;
    };
    let mut guard = match jvm.attach_current_thread_as_daemon() {
        Ok(g) => g,
        Err(_) => return false,
    };
    let service = match ANDROID_VPN_SERVICE.lock() {
        Ok(lock) => match lock.as_ref() {
            Some(r) => r.clone(),
            None => return false,
        },
        Err(_) => return false,
    };
    let bind_address_text = bind_address.to_owned();
    let bind_address_java = match guard.new_string(bind_address) {
        Ok(value) => value,
        Err(_) => return false,
    };
    let bind_address_object = jni::objects::JObject::from(bind_address_java);
    let call_args = [
        jni::objects::JValue::Int(fd),
        jni::objects::JValue::Object(&bind_address_object),
    ];

    let result = guard
        .call_method(
            &service,
            "bindSocketToNetworkForNative",
            "(ILjava/lang/String;)Z",
            &call_args,
        )
        .ok()
        .and_then(|v| v.z().ok())
        .unwrap_or(false);
    if result {
        alog_debug!("bind_socket_to_network(fd={fd}, bind_address={bind_address_text}) -> {result}");
    } else {
        alog_info!("bind_socket_to_network(fd={fd}, bind_address={bind_address_text}) -> {result}");
    }
    result
}

#[cfg(unix)]
fn tun_writer_slot() -> &'static Mutex<Option<File>> {
    TUN_WRITER.get_or_init(|| Mutex::new(None))
}

#[cfg(unix)]
fn set_tun_fd(fd: i32) -> bool {
    let mut guard = match tun_writer_slot().lock() {
        Ok(lock) => lock,
        Err(_) => return false,
    };

    if fd < 0 {
        *guard = None;
        alog_info!("Cleared native TUN writer fd");
        return true;
    }

    // Duplicate the Java-owned fd so native can own and close its copy safely.
    let dup_fd = unsafe { libc::dup(fd) };
    if dup_fd < 0 {
        alog_error!("Failed to dup TUN fd={fd}");
        return false;
    }

    // Safety: dup() returns a fresh owned fd on success.
    let file = unsafe { File::from_raw_fd(dup_fd) };
    *guard = Some(file);
    alog_info!("Set native TUN writer fd from source fd={fd}");
    true
}

#[cfg(unix)]
fn write_inbound_packet_to_tun(payload: &[u8]) -> bool {
    let mut guard = match tun_writer_slot().lock() {
        Ok(lock) => lock,
        Err(_) => return false,
    };
    let Some(file) = guard.as_mut() else {
        return false;
    };

    match file.write_all(payload) {
        Ok(()) => true,
        Err(err) => {
            alog_warn!("TUN write failed: {err}");
            false
        }
    }
}

/// The FFI's half of one session (4.117 slice 6): the client-owned
/// [`SessionHandle`] (worker thread, channels, cancel token) plus
/// the snapshot state the FFI owns and the UI reads — the
/// [`AndroidSessionSnapshot`], the per-session [`SessionGrades`],
/// and the inbound queue the platform layer drains. The worker
/// lifecycle lives in the client handle now; this struct only pairs
/// it with its snapshot.
struct AndroidSessionHandle {
    session: SessionHandle,
    snapshot: Arc<Mutex<AndroidSessionSnapshot>>,
    grades: Arc<Mutex<SessionGrades>>,
    inbound_queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
}

/// The FFI's [`SessionLoopSink`] (4.117 slice 5): the snapshot side
/// of the moved worker loop.
///
/// [`SessionRuntime::run`] drives the session; every snapshot
/// mutation the old `start_session` worker performed inline
/// goes through this sink, which applies it to the session's
/// [`AndroidSessionSnapshot`] / [`SessionGrades`] / inbound queue
/// with the existing FFI helpers unchanged — the snapshot JSON
/// serialisation stays in the FFI, and the runtime stays free of
/// JSON. Each method is a verbatim move of one `update_snapshot` /
/// helper call from the old loop body, so the snapshot behaves
/// exactly as before; only the call site moved.
///
/// The sink also carries the diagnostics-uploader context (the app
/// version code) the trait method cannot take: the uploader is
/// Android-only and disabled elsewhere, so the non-Android
/// implementation is a no-op.
struct AndroidSessionSink {
    snapshot: Arc<Mutex<AndroidSessionSnapshot>>,
    grades: Arc<Mutex<SessionGrades>>,
    inbound_queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
    wakeup_stats: Arc<SessionWakeupStats>,
    /// The app version code for the diagnostics uploader's client
    /// string (Android only; the uploader is a no-op elsewhere).
    #[cfg(target_os = "android")]
    diagnostics_client_build: String,
}

impl SessionLoopSink for AndroidSessionSink {
    fn publish_path_stats(
        &self,
        transports: &[ClientTransport],
        path_index_of: &[Option<usize>],
        active_index: usize,
        bind_addresses: &HashMap<usize, String>,
    ) {
        publish_path_stats(
            &self.snapshot,
            transports,
            path_index_of,
            active_index,
            bind_addresses,
        );
    }

    fn sync_transport_snapshot(
        &self,
        transports: &[ClientTransport],
        active_index: usize,
    ) {
        sync_transport_snapshot(&self.snapshot, transports, active_index);
    }

    fn sync_paused_flags(
        &self,
        paused_paths: &std::collections::HashSet<usize>,
        auto_paused_paths: &std::collections::HashSet<usize>,
    ) {
        sync_paused_snapshot_flags(&self.snapshot, paused_paths, auto_paused_paths);
    }

    fn refresh_wire_stats(&self, transports: &[ClientTransport]) {
        // Overhead diagnostic (see the old heartbeat tick):
        // refresh per-path socket byte counters from the live
        // transports. Publish only runs on structural changes, so
        // without this the snapshot's wire bytes would go stale
        // between republishes. Rows are in transport-vec order,
        // matching `transports`.
        let now_secs = unix_now_secs();
        update_snapshot(&self.snapshot, |session_snapshot| {
            for (index, transport) in transports.iter().enumerate() {
                let wire = transport.wire_stats();
                if let Some(stat) = session_snapshot.path_stats.get_mut(index) {
                    stat.wire_tx_bytes = wire.and_then(|stats| stats.tx_bytes);
                    stat.wire_rx_bytes = wire.and_then(|stats| stats.rx_bytes);
                    stat.quic_ping_frames = wire.map(|stats| stats.ping_frames_tx);
                    stat.quic_lost_packets = wire.and_then(|stats| stats.quic_lost_packets);
                    stat.quic_lost_bytes = wire.and_then(|stats| stats.quic_lost_bytes);
                    stat.quic_sent_packets = wire.and_then(|stats| stats.quic_sent_packets);
                    stat.tcp_retrans_segments = wire.and_then(|stats| stats.tcp_retrans_segments);
                    stat.tcp_data_segments = wire.and_then(|stats| stats.tcp_data_segments);
                }
                // Retransmit window (4.121 slice 3; QUIC since
                // 4.131): delta this path's cumulative loss
                // counters into the current second's bucket, so
                // `snapshot_json` can report a rolling 10 s
                // retransmit/loss rate per path. The shared
                // selection picks QUIC lost/sent or TCP
                // retrans/sent (QUIC wins if both); WireGuard
                // reads `None` and never feeds the window.
                let current = wire.and_then(|stats| selected_counters(&stats));
                session_snapshot.record_loss_counters(index, now_secs, current);
            }
        });
    }

    fn record_interception(&self, path_index: Option<usize>, detail: String) {
        record_interception(&self.snapshot, path_index, detail);
    }

    fn note_inner_tcp(&self, rates: InnerTcpRates) {
        update_snapshot(&self.snapshot, |session_snapshot| {
            session_snapshot.inner_tcp = rates;
        });
    }

    fn record_interception_if_absent(&self, path_index: Option<usize>, detail: String) {
        let already_recorded = self
            .snapshot
            .lock()
            .expect("android session snapshot lock poisoned")
            .interception
            .is_some();
        if !already_recorded {
            record_interception(&self.snapshot, path_index, detail);
        }
    }

    fn set_connected(&self, connected_at_ms: u64) {
        update_snapshot(&self.snapshot, |session_snapshot| {
            session_snapshot.state = "connected".to_owned();
            session_snapshot.connected_at_ms = connected_at_ms;
            session_snapshot.last_error = None;
        });
    }

    fn set_error(&self, message: String) {
        update_snapshot(&self.snapshot, |session_snapshot| {
            session_snapshot.state = "error".to_owned();
            session_snapshot.last_error = Some(message);
        });
    }

    fn note_pong(
        &self,
        index: usize,
        observed: Option<std::net::SocketAddr>,
        asn_org: Option<String>,
        ptr_hostname: Option<String>,
        rtt_ms: Option<u64>,
    ) {
        // The heartbeat PONG handler, verbatim: a newer server
        // stamps the pong payload with the source address it sees
        // for this path's connection, plus (4.107) the network name
        // for that address (ASN org + PTR hostname).
        if let Some(observed) = observed {
            let observed_ip = observed.ip();
            let observed = observed.to_string();
            update_snapshot(&self.snapshot, |session_snapshot| {
                if let Some(stat) = session_snapshot.path_stats.get_mut(index) {
                    // Network names (4.109): the ASN org and PTR
                    // hostname on a row must describe the SAME IP.
                    // A named pong (carrying an ASN and/or a PTR)
                    // is the live pair for its observed address:
                    // when the observed IP changed since the names
                    // were set, the old names belong to the old IP,
                    // so clear both before applying the pong's
                    // names. A pong carrying no name at all (plain
                    // pong, old server) leaves the stored names
                    // alone (there is no introduction seed since
                    // 4.113).
                    if asn_org.is_some() || ptr_hostname.is_some() {
                        if observed_ip_changed(stat.server_seen_address.as_deref(), observed_ip)
                        {
                            stat.network_asn_org = None;
                            stat.network_ptr_hostname = None;
                        }
                    }
                    if stat.server_seen_address.as_deref() != Some(observed.as_str()) {
                        stat.server_seen_address = Some(observed);
                    }
                    if let Some(asn_org) = &asn_org {
                        if stat.network_asn_org.as_deref() != Some(asn_org.as_str()) {
                            stat.network_asn_org = Some(asn_org.clone());
                        }
                    }
                    if let Some(ptr_hostname) = &ptr_hostname {
                        if stat.network_ptr_hostname.as_deref() != Some(ptr_hostname.as_str())
                        {
                            stat.network_ptr_hostname = Some(ptr_hostname.clone());
                        }
                    }
                }
            });
        }
        if let Some(rtt) = rtt_ms {
            // 4.126: no log line here — the worker already logs
            // the pong (now at DEBUG, with slow pongs and a
            // periodic summary at INFO), and this duplicate plain
            // line escaped the diagnostics noise filter and
            // flooded the log ring (866 of 1509 retained lines in
            // one 2026-12-18 upload). The snapshot RTT below is
            // the live value the UI reads.
            // Every path is pinged on the same tick, so the
            // transport this pong arrived on owns this RTT.
            update_snapshot(&self.snapshot, |session_snapshot| {
                if let Some(stat) = session_snapshot.path_stats.get_mut(index) {
                    stat.last_rtt_ms = rtt;
                }
            });
        }
    }

    fn note_outbound_sent(&self, packet_len: u64, sent_indices: &[usize]) {
        // Send share (4.120): the window is fed the same
        // once-per-packet / per-carrying-path attribution as the
        // counters below, stamped with the live clock; only
        // `sent_indices` are fed, so a failed send is never
        // recorded (see `SendShareWindow::record`).
        let now_secs = unix_now_secs();
        update_snapshot(&self.snapshot, |session_snapshot| {
            session_snapshot.outbound_packets =
                session_snapshot.outbound_packets.saturating_add(1);
            session_snapshot.outbound_bytes =
                session_snapshot.outbound_bytes.saturating_add(packet_len);
            session_snapshot
                .send_share
                .record(now_secs, packet_len, sent_indices);
            // Session-level counters count the user packet once;
            // each path that carried a copy is credited its own
            // bytes, so a redundant packet shows once at the
            // session level and N times across the paths.
            for index in sent_indices {
                if let Some(stat) = session_snapshot.path_stats.get_mut(*index) {
                    stat.outbound_bytes = stat.outbound_bytes.saturating_add(packet_len);
                }
            }
        });
    }

    fn note_inbound_received(&self, index: usize, payload_len: u64) {
        update_snapshot(&self.snapshot, |session_snapshot| {
            session_snapshot.inbound_packets =
                session_snapshot.inbound_packets.saturating_add(1);
            session_snapshot.inbound_bytes =
                session_snapshot.inbound_bytes.saturating_add(payload_len);
            if let Some(stat) = session_snapshot.path_stats.get_mut(index) {
                stat.inbound_bytes = stat.inbound_bytes.saturating_add(payload_len);
            }
        });
    }

    fn server_seen_address(&self, path_index: usize) -> Option<String> {
        self.snapshot
            .lock()
            .expect("android session snapshot lock poisoned")
            .path_stats
            .iter()
            .find(|stat| stat.path_index == Some(path_index))
            .and_then(|stat| stat.server_seen_address.clone())
    }

    fn path_signals(&self, count: usize) -> Vec<bonded_core::traffic_mode::PathSignal> {
        // Grade totals for one packet's pin decision, from the
        // session's grade store (no locks held into the pin call:
        // the snapshot guard is dropped before the store is read).
        let grade_totals = {
            let stats = self
                .snapshot
                .lock()
                .expect("android session snapshot lock poisoned")
                .path_stats
                .clone();
            self.grades
                .lock()
                .map(|store| store.totals_in_order(&stats))
                .unwrap_or_default()
        };
        path_signals(&self.snapshot, &grade_totals, count, unix_now_secs())
    }

    fn queue_inbound(&self, payload: Vec<u8>) {
        self.inbound_queue
            .lock()
            .expect("android inbound queue lock poisoned")
            .push_back(payload);
    }

    fn note_heartbeat_ping(&self) {
        // Wakeup accounting (battery profiler): one heartbeat PING
        // per pinged path per tick.
        self.wakeup_stats
            .heartbeat_pings_sent
            .fetch_add(1, Ordering::Relaxed);
    }

    fn note_peer_registered(&self) {
        update_snapshot(&self.snapshot, |session_snapshot| {
            session_snapshot.accepted_peer_relay_count =
                session_snapshot.accepted_peer_relay_count.saturating_add(1);
            session_snapshot.peer_relay_count = session_snapshot
                .peer_relay_count
                .max(session_snapshot.accepted_peer_relay_count);
        });
    }

    fn note_relay_loop_terminated(&self) {
        update_snapshot(&self.snapshot, |session_snapshot| {
            session_snapshot.accepted_peer_relay_count =
                session_snapshot.accepted_peer_relay_count.saturating_sub(1);
            session_snapshot.peer_relay_count = session_snapshot
                .peer_relay_count
                .max(session_snapshot.accepted_peer_relay_count);
        });
    }

    fn note_peer_share_error(&self, message: String) {
        update_snapshot(&self.snapshot, |session_snapshot| {
            session_snapshot.peer_share_error = Some(message);
        });
    }

    fn set_relay_stats(&self, stats: Arc<PeerShareRelayStats>) {
        update_snapshot(&self.snapshot, |session_snapshot| {
            session_snapshot.relay_stats = stats;
        });
    }

    fn set_path_paused(&self, path_index: usize, paused: bool) {
        update_snapshot(&self.snapshot, |session_snapshot| {
            for stat in session_snapshot.path_stats.iter_mut() {
                if stat.path_index == Some(path_index) {
                    stat.paused = paused;
                }
            }
        });
    }

    fn spawn_diagnostics_uploader(
        &self,
        config: &ClientConfig,
        dozing: Arc<AtomicBool>,
        control: Arc<bonded_client::diagnostics::DiagnosticsControl>,
    ) {
        // Periodic diagnostics upload (Android only): silent on
        // success by design; only failures surface as warnings
        // (and those warnings themselves land in the ring for the
        // next upload). The task is detached — dropping its
        // JoinHandle does not cancel it.
        #[cfg(target_os = "android")]
        if config.client.diagnostics_upload_enabled {
            let _ = bonded_client::diagnostics::spawn_diagnostics_uploader(
                config.clone(),
                self.diagnostics_client_build.clone(),
                std::sync::Arc::new(|| log_ring_read()),
                std::sync::Arc::new(|message: String| {
                    alog_warn!("{message}");
                }),
                Some(dozing),
                Arc::clone(&control),
            );
            *DIAGNOSTICS_CONTROL.lock().unwrap() =
                Some(Arc::downgrade(&control));
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = (config, dozing, control);
        }
    }

    fn supervisor_redial_attempts(&self) -> Arc<std::sync::atomic::AtomicU64> {
        Arc::clone(&self.wakeup_stats.supervisor_redial_attempts)
    }
}

/// Session-level wakeup counters for the battery profiler, in the
/// same style as [`PeerShareRelayStats`]: shared atomics read live
/// at snapshot serialization, never copied on a tick. Only the
/// counters the Android worker itself produces live here: heartbeat
/// PINGs sent by the worker's heartbeat loop (one per pinged path
/// per tick). QUIC keepalive PINGs are per-path and come from quinn
/// via `WireStats::ping_frames_tx`; relay task counts live on
/// [`PeerShareRelayStats`]. A fresh instance is created per session
/// start, so the counters are per-session like the relayed bytes.
/// Not cfg-gated (unlike the Android snapshot machinery around it):
/// the path supervisor — compiled on every target — increments the
/// re-dial counter, so the type must exist on all targets.
#[derive(Debug, Default)]
pub(crate) struct SessionWakeupStats {
    /// Session heartbeat PING frames sent (all paths, all ticks).
    /// Shared as `Arc`s so the path supervisor (now in
    /// `bonded-client`, 4.117 slice 4) can increment the re-dial
    /// counter directly while the snapshot reads it live.
    pub heartbeat_pings_sent: Arc<std::sync::atomic::AtomicU64>,
    /// Path-supervisor re-dial attempts (one per due path per
    /// supervisor wakeup). Incremented by the supervisor task, read
    /// live at snapshot serialization like the heartbeat count, so
    /// the profiler can attribute the re-dial loop's share of the
    /// wakeups (battery investigation §5(b)/§9).
    pub supervisor_redial_attempts: Arc<std::sync::atomic::AtomicU64>,
}

#[derive(Clone, Debug)]
struct AndroidSessionSnapshot {
    state: String,
    server_address: String,
    active_transport: String,
    transport_count: u32,
    peer_relay_count: u32,
    accepted_peer_relay_count: u32,
    outbound_packets: u64,
    inbound_packets: u64,
    outbound_bytes: u64,
    inbound_bytes: u64,
    /// Aggregate bytes relayed for others by this session's provider
    /// legs, read live from the peer-share runtime (up = consumer ->
    /// server, down = server -> consumer). A shared atomic pair, not a
    /// copied counter, so the JSON always reflects the current totals.
    /// Zero when peer-share never provided (consumer-only or disabled).
    relay_stats: Arc<PeerShareRelayStats>,
    /// Session-level wakeup counters (heartbeat PINGs sent by the
    /// worker), read live like `relay_stats`. Created per session
    /// start; the worker holds a second clone and increments it.
    wakeup_stats: Arc<SessionWakeupStats>,
    /// Unix timestamp in milliseconds when the session reached "connected".
    connected_at_ms: u64,
    last_error: Option<String>,
    /// Set when the peer-share runtime failed to start. The session itself
    /// keeps running without peer-share; this is informational, not fatal.
    peer_share_error: Option<String>,
    /// Per-transport stats in transport-vec order, for the app's main
    /// screen (per-path rows + graphs). Structure (which paths exist,
    /// their kinds, which is active) is refreshed by
    /// [`publish_path_stats`] wherever the transport set changes;
    /// counters are incremented in place by transport-vec index.
    path_stats: Vec<AndroidPathStat>,
    /// Rolling per-path send-share window (4.120): outbound bytes
    /// per path over the last 10 s, fed by `note_outbound_sent`
    /// and reset by [`publish_path_stats`] on structural change.
    /// Read at serialization time by [`snapshot_json`].
    send_share: SendShareWindow,
    /// Rolling per-path retransmit/loss window (4.121 slice 3;
    /// thin wrapper over the core `LossWindow` since 4.122
    /// slice 1; QUIC legs feed it since 4.131): per-second
    /// (retransmitted-or-lost, sent) deltas over the last 10 s,
    /// fed by `refresh_wire_stats` via
    /// [`AndroidSessionSnapshot::record_loss_counters`] and reset
    /// by [`publish_path_stats`] on structural change. Read at
    /// serialization time by [`snapshot_json`].
    retransmit: RetransmitWindow,
    /// Previous cumulative loss counters per transport vec index,
    /// for the deltas `refresh_wire_stats` feeds into
    /// `retransmit`. `None` per index while unmeasured (WireGuard
    /// legs never populate) or before the first tick; cleared by
    /// [`publish_path_stats`] with the window, so a structural
    /// change cannot delta a new leg against an old leg's base.
    prev_loss: Vec<Option<(u64, u64)>>,
    /// The most recent server-identity failure (possible interception)
    /// seen while establishing or re-dialing this session, if any. The
    /// app surfaces it as a dedicated warning naming the connection
    /// that presented the unverifiable credentials.
    interception: Option<InterceptionRecord>,
    /// Aggregate inner-TCP rates (4.132): retransmit and
    /// dup-ACK fractions over the rolling 10 s window, both
    /// directions, published by the worker on each heartbeat
    /// tick. `None` per rate while its window holds no
    /// denominator events. Aggregate only — no per-flow data.
    inner_tcp: InnerTcpRates,
}

impl AndroidSessionSnapshot {
    /// Feed one path's cumulative loss counters for this tick into
    /// the retransmit window (4.121 slice 3; QUIC counters since
    /// 4.131, selected by
    /// `bonded_core::loss_window::selected_counters`). Called by
    /// `refresh_wire_stats` once per worker tick per path, with the
    /// live counters (`None` while the transport cannot measure
    /// them — WireGuard — or the kernel does not expose them).
    /// The first tick for a path only baselines (no delta
    /// known yet); a counter reset (a re-dialed path restarts from
    /// zero) saturates to a zero delta and re-baselines, never a
    /// negative one; a path whose counters go unmeasured clears its
    /// baseline, so a later measurement cannot delta against a
    /// stale base. A tick with no traffic records nothing.
    fn record_loss_counters(&mut self, index: usize, now_secs: u64, current: Option<(u64, u64)>) {
        if index >= self.prev_loss.len() {
            self.prev_loss.resize(index + 1, None);
        }
        match (self.prev_loss[index], current) {
            (Some((prev_retrans, prev_segs)), Some((retrans, segs))) => {
                self.retransmit.record(
                    now_secs,
                    index,
                    retrans.saturating_sub(prev_retrans),
                    segs.saturating_sub(prev_segs),
                );
                self.prev_loss[index] = Some((retrans, segs));
            }
            (None, Some(current)) => {
                self.prev_loss[index] = Some(current);
            }
            (_, None) => {
                self.prev_loss[index] = None;
            }
        }
    }
}

/// A server-identity verification failure attributed to a connection.
#[derive(Clone, Debug)]
struct InterceptionRecord {
    /// Path whose connection presented the bad credentials; `None` when
    /// the failure came from the pre-session identity gate, which runs
    /// before any path exists.
    path_index: Option<usize>,
    detail: String,
    at_ms: u64,
}

/// Stats for one session transport, in transport-vec order.
#[derive(Clone, Debug, Default)]
struct AndroidPathStat {
    /// Supervisor path index of this transport; `None` for peer relays,
    /// which have no path index.
    path_index: Option<usize>,
    /// Desired local bind address for this path, from the worker's
    /// desired-address map keyed by path index (regression 3):
    /// the row's own label key. The UI joins the row to its
    /// network by this address, never by vec position — the
    /// platform's summary list is sorted by transport priority,
    /// so a late-added path's summary sits at a different
    /// position than its path index. `None` for peer relays (no
    /// path index) and for unbound paths (default-network dials,
    /// no map entry); the UI falls back to the index join there.
    bind_address: Option<String>,
    kind: String,
    active: bool,
    /// Debug-paused via long-press (see [`PathControl`]): still
    /// connected, but outbound assignment treats it as last resort.
    paused: bool,
    outbound_bytes: u64,
    inbound_bytes: u64,
    /// Socket bytes for the overhead diagnostic (see
    /// [`bonded_core::transport::WireStats`]). `None` when the
    /// transport cannot observe them (WebSocketTls). Read live from
    /// the transport at publish time and refreshed on every worker
    /// tick; never carried across a transport replacement, so a
    /// re-dialed path restarts from zero.
    wire_tx_bytes: Option<u64>,
    wire_rx_bytes: Option<u64>,
    /// QUIC PING frames sent on this path's connection (quinn
    /// `frame_tx.ping`, cumulative): the 60 s keepalive PINGs are
    /// the transport's steady wakeup source. `None` when the
    /// transport cannot observe them (same rule as the wire bytes).
    /// Read live from the transport like the wire bytes.
    quic_ping_frames: Option<u64>,
    /// QUIC packets lost / bytes lost / packets sent on this path's
    /// connection (quinn `path.lost_packets` / `path.lost_bytes` /
    /// `path.sent_packets`, cumulative). `None` when the transport
    /// cannot observe loss — only QUIC counts it (a lost QUIC packet
    /// is retransmitted by quinn, so `lost_packets` is effectively
    /// the retransmit count). Loss rate = lost / sent; no rate while
    /// sent is zero. Read live from the transport like the wire
    /// bytes; a re-dialed path restarts from zero.
    quic_lost_packets: Option<u64>,
    quic_lost_bytes: Option<u64>,
    quic_sent_packets: Option<u64>,
    /// TCP retransmitted data segments / data segments sent on
    /// this path's connection (TCP_INFO `tcpi_total_retrans` /
    /// `tcpi_data_segs_out`), cumulative. `None` where the
    /// transport has no TCP socket to read (QUIC, WireGuard) or
    /// the kernel does not expose the counters. Feeds the core
    /// grade tracker and the packet-path loss signal (4.121
    /// slice 2): the loss denominator is first transmissions,
    /// `tcp_data_segments - tcp_retrans_segments`, because
    /// `tcpi_data_segs_out` includes retransmissions. Read live
    /// from the transport like the wire bytes; a re-dialed path
    /// restarts from zero. Carried in the Dart snapshot JSON as
    /// `tcpRetransSegments` / `tcpDataSegments` (4.121 slice 3),
    /// alongside the windowed `retransRate10s`.
    tcp_retrans_segments: Option<u64>,
    tcp_data_segments: Option<u64>,
    /// Most recent heartbeat RTT in ms (0 = none measured yet). All
    /// paths are pinged on the same tick, so a pong's arrival transport
    /// identifies the path its RTT belongs to.
    last_rtt_ms: u64,
    /// Source address the server reports for this path's connection in
    /// its heartbeat pongs ("IP:port" exactly as the server sees it):
    /// the path's public egress address. `None` until a stamped pong
    /// arrives — servers older than the pong stamp never send one.
    server_seen_address: Option<String>,
    /// Network name the server resolved for this path's public
    /// egress address (4.107): the ASN org name, e.g. `"GOOGLE -
    /// Google LLC"`. `None` until a stamped extended pong arrives,
    /// or when the server holds no ASN name for the address.
    /// Peer-relay legs are NOT seeded from the introduction
    /// (4.113): the introduction's provider name is not a
    /// per-leg value (and is the acceptor's own name on a mutual
    /// leg), so a peer leg's name comes only from a pong on
    /// that leg; until then it is `None` and the UI falls back
    /// to the public IP.
    network_asn_org: Option<String>,
    /// PTR hostname the server resolved for this path's public
    /// egress address (4.107), same source and same absent rule as
    /// `network_asn_org`. Shown as the secondary detail when it
    /// differs from the ASN org.
    network_ptr_hostname: Option<String>,
    /// Provider device key for peer-relay transports; `None` for
    /// direct transports. The peer-connections list groups legs by
    /// this id (several legs share one peer id when the provider has
    /// several paths).
    peer_id: Option<String>,
    /// Stable per-leg identity for a peer relay (4.114), from
    /// `ClientTransport::peer_leg_id`; `None` for direct transports.
    /// Exported in the Dart snapshot JSON as `peerLegId` since
    /// 4.131 (the loss-history graph keys peer series by it).
    /// `publish_path_stats` matches the NAME prior (network
    /// names + server_seen_address) by this id, so a renewed leg
    /// (new id) starts nameless instead of inheriting the other
    /// leg's PONG-derived name from the vec position it happens
    /// to land on.
    leg_id: Option<u64>,
    /// Friendly device name of the provider for peer-relay
    /// transports (4.106), from the server-signed introduction;
    /// `None` for direct transports and when the server's charter
    /// holds no name — the UI falls back to the short peer id.
    peer_device_name: Option<String>,
}

static ANDROID_SESSION: OnceLock<Mutex<Option<AndroidSessionHandle>>> = OnceLock::new();

const BONDED_FFI_OK: i32 = 0;
const BONDED_FFI_ERR_NULL_POINTER: i32 = 1;
const BONDED_FFI_ERR_DECODE: i32 = 2;

#[repr(C)]
pub struct BondedFrameMetadata {
    pub connection_id: u32,
    pub sequence: u64,
    pub flags: u32,
    pub payload_len: usize,
}

fn decode_frame_metadata(raw: &[u8]) -> Result<BondedFrameMetadata, i32> {
    let frame = SessionFrame::decode(raw).map_err(|_| BONDED_FFI_ERR_DECODE)?;
    Ok(BondedFrameMetadata {
        connection_id: frame.header.connection_id,
        sequence: frame.header.sequence,
        flags: frame.header.flags,
        payload_len: frame.payload.len(),
    })
}

fn android_session_slot() -> &'static Mutex<Option<AndroidSessionHandle>> {
    ANDROID_SESSION.get_or_init(|| Mutex::new(None))
}

fn normalize_optional_string(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn parse_protocol_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|protocol| !protocol.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn parse_bind_address_list(raw: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(raw)
        .unwrap_or_default()
        .into_iter()
        .map(|address| address.trim().to_owned())
        .filter(|address| !address.is_empty())
        .collect()
}

fn escape_json(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

/// Serialize one path's grade (4.117 slice 2) for the snapshot
/// JSON. The sub-scores and the measurements behind them ride
/// along so the UI's grade detail view stays explainable without
/// computing grades itself. Scores are JSON numbers or `null`
/// when the component has no data yet — never a fabricated 0.
fn grade_json(grade: &bonded_core::grade::Grade) -> String {
    fn score(value: Option<f64>) -> String {
        value
            .map(|score| score.to_string())
            .unwrap_or_else(|| "null".to_owned())
    }
    fn bucket(value: Option<usize>) -> String {
        value
            .map(|bucket| bucket.to_string())
            .unwrap_or_else(|| "null".to_owned())
    }
    format!(
        "{{\"total\":{},\"letter\":\"{}\",\"latencyScore\":{},\"stabilityScore\":{},\"lossScore\":{},\"bandwidthScore\":{},\"isPrior\":{},\"sampledMs\":{},\"sampleCount\":{},\"rttBucket\":{},\"flapEvents\":{},\"lostPackets\":{},\"sentPackets\":{},\"activeWindows\":{},\"saturatedWindows\":{}}}",
        grade.total,
        grade.letter,
        score(grade.latency_score),
        score(grade.stability_score),
        score(grade.loss_score),
        score(grade.bandwidth_score),
        grade.is_prior,
        grade.sampled_ms,
        grade.sample_count,
        bucket(grade.rtt_bucket),
        grade.flap_events,
        grade.lost_total,
        grade.sent_total,
        grade.active_intervals,
        grade.saturated_intervals,
    )
}

/// Serialize an optional rate fraction for the snapshot JSON:
/// the number, or `null` while unmeasured — never a fabricated 0.
fn rate_json(rate: Option<f64>) -> String {
    rate.map(|rate| rate.to_string())
        .unwrap_or_else(|| "null".to_owned())
}

fn snapshot_json(
    snapshot: &mut AndroidSessionSnapshot,
    grades: &[Option<bonded_core::grade::Grade>],
) -> String {
    let last_error = snapshot
        .last_error
        .as_ref()
        .map(|value| format!("\"{}\"", escape_json(value)))
        .unwrap_or_else(|| "null".to_owned());
    let peer_share_error = snapshot
        .peer_share_error
        .as_ref()
        .map(|value| format!("\"{}\"", escape_json(value)))
        .unwrap_or_else(|| "null".to_owned());
    let interception = snapshot
        .interception
        .as_ref()
        .map(|record| {
            let path_index = record
                .path_index
                .map(|index| index.to_string())
                .unwrap_or_else(|| "null".to_owned());
            format!(
                "{{\"pathIndex\":{},\"detail\":\"{}\",\"atMs\":{}}}",
                path_index,
                escape_json(&record.detail),
                record.at_ms,
            )
        })
        .unwrap_or_else(|| "null".to_owned());
    let paths = {
        // Per-path send share (4.120): integer percents of the
        // session's outbound bytes over the rolling 10 s window,
        // computed fresh at serialization time (pruning by now),
        // so the value is fresh on every UI poll and decays
        // within 10 s of traffic stopping; `null` per path while
        // the window total is zero. New field — existing fields
        // are untouched.
        let sent_share = snapshot
            .send_share
            .shares(unix_now_secs(), snapshot.path_stats.len());
        // Per-path retransmit/loss rate (4.121 slice 3; QUIC
        // since 4.131): a JSON
        // fraction 0–1 over the rolling 10 s window, computed
        // fresh at serialization time like the send share — NOT an
        // integer percent, because the grade/adaptive thresholds
        // live at 0.1%/2%/5%/10% and an int percent cannot show
        // them. `null` per path while the window holds no first
        // transmissions for it.
        let retrans_rates = snapshot
            .retransmit
            .rates(unix_now_secs(), snapshot.path_stats.len());
        snapshot
        .path_stats
        .iter()
        .enumerate()
        .map(|(index, stat)| {
            let path_index = stat
                .path_index
                .map(|index| index.to_string())
                .unwrap_or_else(|| "null".to_owned());
            let server_seen = stat
                .server_seen_address
                .as_ref()
                .map(|addr| format!("\"{}\"", escape_json(addr)))
                .unwrap_or_else(|| "null".to_owned());
            // The row's own bind address (regression 3): the UI's
            // label key. Null for peer relays and unbound paths.
            let bind_address = stat
                .bind_address
                .as_ref()
                .map(|addr| format!("\"{}\"", escape_json(addr)))
                .unwrap_or_else(|| "null".to_owned());
            let network_asn_org = stat
                .network_asn_org
                .as_ref()
                .map(|name| format!("\"{}\"", escape_json(name)))
                .unwrap_or_else(|| "null".to_owned());
            let network_ptr = stat
                .network_ptr_hostname
                .as_ref()
                .map(|name| format!("\"{}\"", escape_json(name)))
                .unwrap_or_else(|| "null".to_owned());
            let peer_id = stat
                .peer_id
                .as_ref()
                .map(|id| format!("\"{}\"", escape_json(id)))
                .unwrap_or_else(|| "null".to_owned());
            // Stable peer-leg identity (4.131): the Dart
            // loss-history graph keys peer series by it, so a
            // renewed leg never inherits its predecessor's
            // samples. Null for direct transports.
            let peer_leg_id = stat
                .leg_id
                .map(|id| id.to_string())
                .unwrap_or_else(|| "null".to_owned());
            let peer_device_name = stat
                .peer_device_name
                .as_ref()
                .map(|name| format!("\"{}\"", escape_json(name)))
                .unwrap_or_else(|| "null".to_owned());
            let wire_tx = stat
                .wire_tx_bytes
                .map(|bytes| bytes.to_string())
                .unwrap_or_else(|| "null".to_owned());
            let wire_rx = stat
                .wire_rx_bytes
                .map(|bytes| bytes.to_string())
                .unwrap_or_else(|| "null".to_owned());
            let quic_ping_frames = stat
                .quic_ping_frames
                .map(|frames| frames.to_string())
                .unwrap_or_else(|| "null".to_owned());
            let quic_lost_packets = stat
                .quic_lost_packets
                .map(|packets| packets.to_string())
                .unwrap_or_else(|| "null".to_owned());
            let quic_lost_bytes = stat
                .quic_lost_bytes
                .map(|bytes| bytes.to_string())
                .unwrap_or_else(|| "null".to_owned());
            let quic_sent_packets = stat
                .quic_sent_packets
                .map(|packets| packets.to_string())
                .unwrap_or_else(|| "null".to_owned());
            // The session's core-computed grade for this path
            // (4.117 slice 2), or `null` when the path has no
            // samples yet. New field — existing fields are
            // untouched. A grade list shorter than the path list
            // (a caller that did not feed) reads as ungraded.
            let grade = grades
                .get(index)
                .and_then(|grade| grade.as_ref())
                .map(grade_json)
                .unwrap_or_else(|| "null".to_owned());
            // Per-path send share (4.120), from the window
            // computed above: an integer percent, or `null`
            // while the window total is zero.
            let sent_share_json = sent_share
                .get(index)
                .copied()
                .flatten()
                .map(|share| share.to_string())
                .unwrap_or_else(|| "null".to_owned());
            // TCP retransmit counters + windowed rate (4.121 slice
            // 3; the window also carries QUIC loss since 4.131):
            // the counters are cumulative, `null` when
            // unmeasured; the rate is the fraction from the window
            // computed above, `null` while it holds no first
            // transmissions for this path.
            let tcp_retrans_segments = stat
                .tcp_retrans_segments
                .map(|segments| segments.to_string())
                .unwrap_or_else(|| "null".to_owned());
            let tcp_data_segments = stat
                .tcp_data_segments
                .map(|segments| segments.to_string())
                .unwrap_or_else(|| "null".to_owned());
            let retrans_rate_json = retrans_rates
                .get(index)
                .copied()
                .flatten()
                .map(|rate| rate.to_string())
                .unwrap_or_else(|| "null".to_owned());
            format!(
                "{{\"pathIndex\":{},\"kind\":\"{}\",\"active\":{},\"paused\":{},\"outboundBytes\":{},\"inboundBytes\":{},\"wireTxBytes\":{},\"wireRxBytes\":{},\"quicPingFrames\":{},\"quicLostPackets\":{},\"quicLostBytes\":{},\"quicSentPackets\":{},\"tcpRetransSegments\":{},\"tcpDataSegments\":{},\"retransRate10s\":{},\"lastRttMs\":{},\"serverSeenAddress\":{},\"bindAddress\":{},\"networkAsnOrg\":{},\"networkPtr\":{},\"peerId\":{},\"peerLegId\":{},\"peerDeviceName\":{},\"grade\":{},\"sentShare10s\":{}}}",
                path_index,
                escape_json(&stat.kind),
                stat.active,
                stat.paused,
                stat.outbound_bytes,
                stat.inbound_bytes,
                wire_tx,
                wire_rx,
                quic_ping_frames,
                quic_lost_packets,
                quic_lost_bytes,
                quic_sent_packets,
                tcp_retrans_segments,
                tcp_data_segments,
                retrans_rate_json,
                stat.last_rtt_ms,
                server_seen,
                bind_address,
                network_asn_org,
                network_ptr,
                peer_id,
                peer_leg_id,
                peer_device_name,
                grade,
                sent_share_json,
            )
        })
        .collect::<Vec<_>>()
        .join(",")
    };

    // Peers this device is currently providing for (4.91): one
    // entry per served consumer with its relayed byte totals, so
    // the app can show one row per peer on the Paths card instead
    // of only the aggregate "Relayed for others" totals. Empty
    // when peer-share never provided. The device name (4.106) is
    // the consumer's charter name, null when the server holds
    // none — the UI falls back to the short peer id.
    let relayed_peers = snapshot
        .relay_stats
        .relayed_peers_snapshot()
        .iter()
        .map(|(peer_id, device_name, up_bytes, down_bytes)| {
            let device_name = device_name
                .as_ref()
                .map(|name| format!("\"{}\"", escape_json(name)))
                .unwrap_or_else(|| "null".to_owned());
            format!(
                "{{\"peerId\":\"{}\",\"deviceName\":{},\"upBytes\":{},\"downBytes\":{}}}",
                escape_json(peer_id),
                device_name,
                up_bytes,
                down_bytes,
            )
        })
        .collect::<Vec<_>>()
        .join(",");

    format!(
        "{{\"state\":\"{}\",\"serverAddress\":\"{}\",\"activeTransport\":\"{}\",\"transportCount\":{},\"peerRelayCount\":{},\"outboundPackets\":{},\"inboundPackets\":{},\"outboundBytes\":{},\"inboundBytes\":{},\"relayedUpBytes\":{},\"relayedDownBytes\":{},\"relayedPeers\":[{}],\"heartbeatPingsSent\":{},\"supervisorRedialAttempts\":{},\"relayTasksStarted\":{},\"relayTasksEnded\":{},\"connectedAtMs\":{},\"lastError\":{},\"peerShareError\":{},\"interception\":{},\"innerOutRetransRate10s\":{},\"innerInRetransRate10s\":{},\"innerOutDupAckRate10s\":{},\"innerInDupAckRate10s\":{},\"paths\":[{}]}}",
        escape_json(&snapshot.state),
        escape_json(&snapshot.server_address),
        escape_json(&snapshot.active_transport),
        snapshot.transport_count,
        snapshot.peer_relay_count,
        snapshot.outbound_packets,
        snapshot.inbound_packets,
        snapshot.outbound_bytes,
        snapshot.inbound_bytes,
        snapshot
            .relay_stats
            .relayed_up_bytes
            .load(Ordering::Relaxed),
        snapshot
            .relay_stats
            .relayed_down_bytes
            .load(Ordering::Relaxed),
        relayed_peers,
        snapshot
            .wakeup_stats
            .heartbeat_pings_sent
            .load(Ordering::Relaxed),
        snapshot
            .wakeup_stats
            .supervisor_redial_attempts
            .load(Ordering::Relaxed),
        snapshot
            .relay_stats
            .relay_tasks_started
            .load(Ordering::Relaxed),
        snapshot
            .relay_stats
            .relay_tasks_ended
            .load(Ordering::Relaxed),
        snapshot.connected_at_ms,
        last_error,
        peer_share_error,
        interception,
        rate_json(snapshot.inner_tcp.outbound_retransmit),
        rate_json(snapshot.inner_tcp.inbound_retransmit),
        rate_json(snapshot.inner_tcp.outbound_dup_ack),
        rate_json(snapshot.inner_tcp.inbound_dup_ack),
        paths,
    )
}

fn update_snapshot(
    snapshot: &Arc<Mutex<AndroidSessionSnapshot>>,
    update: impl FnOnce(&mut AndroidSessionSnapshot),
) {
    let mut guard = snapshot
        .lock()
        .expect("android session snapshot lock poisoned");
    update(&mut guard);
}

/// Send one control message to the running session worker. Shared by
/// the JNI wrappers and the desktop C-ABI: both are thin translation
/// layers over the shared entry point
/// ([`SessionHandle::send_control`]). Returns false when no session
/// is running (the caller re-pushes the current state at session
/// start).
fn send_path_control(control: PathControl) -> bool {
    android_session_slot()
        .lock()
        .expect("android session slot lock poisoned")
        .as_ref()
        .map(|handle| handle.session.send_control(control))
        .unwrap_or(false)
}

fn sync_transport_snapshot(
    snapshot: &Arc<Mutex<AndroidSessionSnapshot>>,
    transports: &[ClientTransport],
    active_index: usize,
) {
    let active_transport = transports
        .get(active_index)
        .map(client_transport_kind)
        .unwrap_or("Unknown")
        .to_owned();
    // Count distinct peers, not legs: during a renewal overlap one peer
    // briefly holds two legs, which must not read as two relays.
    let peer_relay_count = {
        let mut peer_ids = std::collections::HashSet::new();
        let mut unscoped = 0u32;
        for transport in transports {
            if let ClientTransport::PeerRelay { peer_id, .. } = transport {
                if peer_id.is_empty() {
                    unscoped += 1;
                } else {
                    peer_ids.insert(peer_id.as_str());
                }
            }
        }
        peer_ids.len() as u32 + unscoped
    };
    update_snapshot(snapshot, |session_snapshot| {
        session_snapshot.active_transport = active_transport;
        session_snapshot.transport_count = transports.len() as u32;
        session_snapshot.peer_relay_count =
            peer_relay_count.max(session_snapshot.accepted_peer_relay_count);
    });
}

/// Record a server-identity failure (possible interception) in the
/// session snapshot for the app to surface, attributed to the path
/// whose connection presented the bad credentials (`None` for the
/// pre-session identity gate).
fn record_interception(
    snapshot: &Arc<Mutex<AndroidSessionSnapshot>>,
    path_index: Option<usize>,
    detail: String,
) {
    let at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    alog_error!(
        "Server identity failure recorded for surfacing: path_index={:?} detail={}",
        path_index,
        detail
    );
    update_snapshot(snapshot, |session_snapshot| {
        session_snapshot.interception = Some(InterceptionRecord {
            path_index,
            detail,
            at_ms,
        });
    });
}

/// Refresh the snapshot's paused flags from the debug-pause set and
/// the battery-saver auto-pause set. Display truth is the OR: a path
/// shows paused if either mechanism parked it. (Long-press toggles
/// only the debug set; an auto-paused row keeps showing paused until
/// the next tick evaluation clears it.)
fn sync_paused_snapshot_flags(
    snapshot: &Arc<Mutex<AndroidSessionSnapshot>>,
    paused_paths: &std::collections::HashSet<usize>,
    auto_paused_paths: &std::collections::HashSet<usize>,
) {
    update_snapshot(snapshot, |session_snapshot| {
        for stat in session_snapshot.path_stats.iter_mut() {
            if let Some(path_index) = stat.path_index {
                stat.paused = paused_paths.contains(&path_index)
                    || auto_paused_paths.contains(&path_index);
            }
        }
    });
}



/// Pick the network-name pair for a republished path (4.109):
/// the prior pair and the introduction claim are each a pair
/// resolved for one IP, so they are taken as a unit — never mix
/// the prior's ASN with the claim's PTR (or vice versa), which
/// would show two names for different addresses on one row.
fn pick_network_names(
    prior_asn_org: Option<String>,
    prior_ptr: Option<String>,
    claim_asn_org: Option<String>,
    claim_ptr: Option<String>,
) -> (Option<String>, Option<String>) {
    if prior_asn_org.is_some() || prior_ptr.is_some() {
        (prior_asn_org, prior_ptr)
    } else {
        (claim_asn_org, claim_ptr)
    }
}

/// Whether a named pong's observed IP differs from the IP the
/// stored network names were resolved for (4.109): the stored
/// names belong to the stored observed address, so when the
/// pong's observed IP differs, the stored pair is stale and must
/// be cleared before the pong's names are applied. No stored
/// address (first pong) or an unparseable one counts as changed.
/// A plain pong (no names) never reaches this — it leaves the
/// stored pong-derived names alone (there is no introduction
/// seed since 4.113).
fn observed_ip_changed(
    stored_seen_address: Option<&str>,
    observed_ip: std::net::IpAddr,
) -> bool {
    stored_seen_address
        .and_then(|s| s.parse::<std::net::SocketAddr>().ok())
        .map(|old| old.ip() != observed_ip)
        .unwrap_or(true)
}

/// Select the prior stat a leg's network names (and
/// `server_seen_address`) are carried from (4.114). Peer legs are
/// matched by their stable `leg_id` — never by vec position, which
/// is what handed a renewed Wi-Fi leg the old cellular leg's
/// T-Mobile name on the v371 bench run. Direct legs are matched by
/// path index (stable). The `(None, None)` fallback is only for a
/// stat shape that carries neither, which no current transport
/// produces.
fn name_prior<'a>(
    previous: &'a [AndroidPathStat],
    path_index: Option<usize>,
    leg_id: Option<u64>,
    index: usize,
) -> Option<&'a AndroidPathStat> {
    match (path_index, leg_id) {
        (_, Some(leg_id)) => previous.iter().find(|stat| stat.leg_id == Some(leg_id)),
        (Some(path_index), None) => previous
            .iter()
            .find(|stat| stat.path_index == Some(path_index)),
        (None, None) => previous.get(index),
    }
}

/// Refresh the snapshot's per-path structure (which transports exist,
/// their path indexes and kinds, which is active) after a transport-set
/// change. Counters survive the refresh: direct paths are matched by
/// path index (a re-dialed path keeps its totals), peer relays by vec
/// position. Between refreshes the worker increments counters in place
/// by vec index — safe because every structural change republishes
/// before any further counter update, all within the one worker task.
fn publish_path_stats(
    snapshot: &Arc<Mutex<AndroidSessionSnapshot>>,
    transports: &[ClientTransport],
    path_index_of: &[Option<usize>],
    active_index: usize,
    bind_addresses: &HashMap<usize, String>,
) {
    update_snapshot(snapshot, |session_snapshot| {
        // Send share (4.120): the transport set changed (leg
        // re-dial, retire, or add) — the old window's per-index
        // attribution belongs to the old set, so reset it rather
        // than carry stale bytes onto the new legs. Publish only
        // runs on structural changes, never on the heartbeat tick,
        // so this cannot wipe a live window mid-flow. The
        // retransmit window (4.121 slice 3) resets with it, and
        // its per-path counter baselines clear too, so the next
        // tick cannot delta a new leg against an old leg's base.
        session_snapshot.send_share.reset();
        session_snapshot.retransmit.reset();
        session_snapshot.prev_loss.clear();
        let previous = std::mem::take(&mut session_snapshot.path_stats);
        session_snapshot.path_stats = transports
            .iter()
            .enumerate()
            .map(|(index, transport)| {
                let path_index = path_index_of.get(index).copied().flatten();
                let leg_id = transport.peer_leg_id();
                // Counters keep the existing matching (direct legs
                // by path index, peer relays by vec position): a
                // re-dialed path keeps its totals.
                let prior = match path_index {
                    Some(path_index) => previous
                        .iter()
                        .find(|stat| stat.path_index == Some(path_index)),
                    None => previous.get(index),
                };
                // Network names (4.114): the NAME prior is matched
                // by leg identity, NOT by vec position. A peer leg
                // matched by vec position inherits the prior stat
                // of whatever leg previously held that position —
                // on a renewal the new Wi-Fi leg can land on the
                // old cellular leg's position and inherit its
                // PONG-derived T-Mobile name (and its
                // server_seen_address), and the name then sticks:
                // the Wi-Fi leg's PONGs carry no name, and the
                // PONG handler's 4.109 clear only fires on a NAMED
                // pong, so a nameless pong leaves the inherited
                // name alone. Matching by leg_id, a renewed leg
                // (new id) has no prior and starts nameless, and
                // the same leg republished keeps its PONG-derived
                // name. Direct legs have no leg_id and keep the
                // path-index match (stable). The server_seen_address
                // travels with the name — it is the address the
                // name was resolved for.
                let name_prior = name_prior(&previous, path_index, leg_id, index);
                let wire = transport.wire_stats();
                // Network names (4.107): a pong-derived name
                // survives republishes — the pong is the live
                // per-leg value. A peer leg has NO introduction
                // seed (4.113): the introduction carries ONE
                // provider name for both legs, resolved from the
                // provider's last-seen IP, and on a mutual
                // (reversed) leg that name is the acceptor's OWN
                // name (roles swap, 4.93) — so the seed is not a
                // per-leg value and must never be displayed (it
                // put T-Mobile, the acceptor's own cellular, on
                // both of the 7a's peer legs, and the provider's
                // cellular carrier on a Wi-Fi peer leg whose
                // PONGs carry no name to correct it). A leg with
                // no pong-derived name yet shows none; the UI
                // falls back to the public IP. Direct paths
                // carry only pong-derived names.
                let prior_network_asn_org =
                    name_prior.and_then(|stat| stat.network_asn_org.clone());
                let prior_network_ptr =
                    name_prior.and_then(|stat| stat.network_ptr_hostname.clone());
                // Network names (4.109): the pair is taken as a
                // unit — a prior pair (both fields from the same
                // pong) is never filled out with the other half
                // from the introduction, which was resolved for
                // the mint IP and may describe a different
                // address than the live leg. The claim is always
                // None now (4.113: no introduction seed).
                let (network_asn_org, network_ptr_hostname) =
                    pick_network_names(
                        prior_network_asn_org,
                        prior_network_ptr,
                        None,
                        None,
                    );
                AndroidPathStat {
                    path_index,
                    // The row's own bind address (regression 3):
                    // looked up by path index in the worker's
                    // desired-address map, so a late-added path
                    // carries the address it was dialed on even
                    // when its vec position differs from the
                    // platform's priority-sorted summary order.
                    // Peer relays (no path index) and unbound
                    // paths (no map entry) carry None.
                    bind_address: path_index
                        .and_then(|index| bind_addresses.get(&index).cloned()),
                    kind: client_transport_kind(transport).to_owned(),
                    active: index == active_index,
                    paused: prior.map(|stat| stat.paused).unwrap_or(false),
                    outbound_bytes: prior.map(|stat| stat.outbound_bytes).unwrap_or(0),
                    inbound_bytes: prior.map(|stat| stat.inbound_bytes).unwrap_or(0),
                    wire_tx_bytes: wire.and_then(|stats| stats.tx_bytes),
                    wire_rx_bytes: wire.and_then(|stats| stats.rx_bytes),
                    // QUIC keepalive PINGs per path (None when the
                    // transport cannot observe them, same rule as
                    // the wire bytes). Cumulative per connection;
                    // a re-dialed path restarts from zero, like the
                    // wire bytes.
                    quic_ping_frames: wire.map(|stats| stats.ping_frames_tx),
                    // QUIC loss per path (None when the transport
                    // cannot observe it — only QUIC counts loss).
                    quic_lost_packets: wire.and_then(|stats| stats.quic_lost_packets),
                    quic_lost_bytes: wire.and_then(|stats| stats.quic_lost_bytes),
                    quic_sent_packets: wire.and_then(|stats| stats.quic_sent_packets),
                    // TCP retransmits per path (None when the
                    // transport has no TCP socket — QUIC,
                    // WireGuard — or the kernel hides the
                    // counters). Feeds the grade tracker and the
                    // packet-path loss signal (4.121 slice 2).
                    tcp_retrans_segments: wire.and_then(|stats| stats.tcp_retrans_segments),
                    tcp_data_segments: wire.and_then(|stats| stats.tcp_data_segments),
                    last_rtt_ms: prior.map(|stat| stat.last_rtt_ms).unwrap_or(0),
                    server_seen_address: name_prior
                        .and_then(|stat| stat.server_seen_address.clone()),
                    network_asn_org,
                    network_ptr_hostname,
                    peer_id: match transport {
                        ClientTransport::PeerRelay { peer_id, .. } => {
                            Some(peer_id.clone())
                        }
                        _ => None,
                    },
                    leg_id,
                    peer_device_name: match transport {
                        ClientTransport::PeerRelay {
                            peer_device_name, ..
                        } => peer_device_name.clone(),
                        _ => None,
                    },
                }
            })
            .collect();
    });
}

/// Stop the running session (4.117 slice 6): the FFI's thin half
/// is the snapshot's "stopped" marking; the worker stop itself is
/// the shared entry point ([`SessionHandle::stop`]), which cancels,
/// aborts the supervisor, and JOINS the worker — no timeout, no
/// abandon. The old 250 ms abandon-and-leak let a stop/start
/// during connect run two workers concurrently (whole-codebase
/// review finding): the next start calls this first, so it cannot
/// spawn until the old worker is gone.
fn stop_session() {
    let handle = {
        let mut slot = android_session_slot()
            .lock()
            .expect("android session slot lock poisoned");
        slot.take()
    };

    if let Some(mut handle) = handle {
        update_snapshot(&handle.snapshot, |snapshot| {
            snapshot.state = "stopped".to_owned();
            snapshot.last_error = None;
        });
        handle.session.stop();
    }

    // NOTE: the native TUN writer is deliberately NOT cleared here. It is
    // service-lifetime state owned by the Kotlin side's explicit
    // nativeSetTunFd calls (set when the packet-IO loop starts, cleared by
    // stopPacketIoLoop on full VPN shutdown). Clearing it on every session
    // stop wedged session recovery: a restarted session's worker found no
    // TUN writer, queued every inbound frame, and the Kotlin side never
    // drains that queue when the direct-write handoff had succeeded at
    // startup — a healthy-looking session that passed no downlink traffic
    // until a manual VPN toggle (2026-10-18).
}

/// Start a session (4.117 slice 6): the FFI's thin half of the
/// shared entry point. Both surfaces call this with their wire
/// values (JNI: eighteen scalar args; C-ABI: the JSON config
/// unpacked); it only assembles the FFI-owned pieces — the
/// snapshot + grades + inbound queue, the snapshot sink, the
/// platform hooks (socket protect/bind closures + the JNI-owned
/// TUN writer), and the typed [`SessionStartConfig`] — and hands
/// them to [`SessionHandle::start`], which owns the config
/// assembly, the worker thread, and the run loop. Stops any
/// running session first, like before.
fn start_session(
    server_address: &str,
    resolved_server_address: &str,
    server_public_key: &str,
    protocol_csv: &str,
    path_count: usize,
    bind_addresses_json: &str,
    peer_share_enabled: bool,
    peer_share_bind_address: &str,
    peer_share_advertise_ip: &str,
    peer_share_max_consumers: u32,
    peer_share_relay_bandwidth_kbps: u64,
    diagnostics_upload_enabled: bool,
    diagnostics_upload_period_secs: u64,
    app_version_code: u64,
    storage_dir: &str,
    battery_saver: bool,
    cellular_bind_addresses_json: &str,
    traffic_rules_json: &str,
    device_model: &str,
) -> anyhow::Result<()> {
    #[cfg(target_os = "android")]
    if diagnostics_upload_enabled {
        init_log_ring(storage_dir);
    }
    alog_info!(
        "Starting session: server={} resolved={} protocols={} paths={} bind={}",
        server_address,
        resolved_server_address,
        protocol_csv,
        path_count,
        bind_addresses_json
    );

    stop_session();

    // Grades (4.117 slice 2): a new session starts with no grades —
    // the per-session store below is created fresh, so the previous
    // session's grades can never rank this session's paths. The
    // core trackers are the single producer; nothing is pushed.
    let grades = Arc::new(Mutex::new(SessionGrades::new()));

    let inbound_queue = Arc::new(Mutex::new(VecDeque::new()));
    let wakeup_stats = Arc::new(SessionWakeupStats::default());
    let snapshot = Arc::new(Mutex::new(AndroidSessionSnapshot {
        state: "connecting".to_owned(),
        server_address: server_address.to_owned(),
        active_transport: "Connecting".to_owned(),
        transport_count: 0,
        peer_relay_count: 0,
        accepted_peer_relay_count: 0,
        outbound_packets: 0,
        inbound_packets: 0,
        outbound_bytes: 0,
        inbound_bytes: 0,
        relay_stats: Arc::new(PeerShareRelayStats::default()),
        wakeup_stats: Arc::clone(&wakeup_stats),
        connected_at_ms: 0,
        last_error: None,
        peer_share_error: None,
        path_stats: Vec::new(),
        send_share: SendShareWindow::default(),
        retransmit: RetransmitWindow::default(),
        prev_loss: Vec::new(),
        interception: None,
        inner_tcp: InnerTcpRates::default(),
    }));

    // Socket protect/bind closures (Android only): the platform
    // hooks and the client config the transports dial with are
    // built from the same closures, so they agree.
    #[cfg(target_os = "android")]
    let socket_protect = Some(SocketProtectFn(Arc::new(|fd| protect_fd(fd))));
    #[cfg(not(target_os = "android"))]
    let socket_protect: Option<SocketProtectFn> = None;
    #[cfg(target_os = "android")]
    let socket_network_bind = Some(SocketNetworkBindFn(Arc::new(|fd, bind_address| {
        bind_socket_to_network(fd, bind_address)
    })));
    #[cfg(not(target_os = "android"))]
    let socket_network_bind: Option<SocketNetworkBindFn> = None;

    // The typed start config: the client owns all assembly from
    // here on (protocol gating, battery-saver ordering, peer-share
    // normalisation). The path-count clamp mirrors what the old
    // start did (the run loop clamps again).
    let start = SessionStartConfig {
        server_address: server_address.to_owned(),
        resolved_server_address: resolved_server_address.to_owned(),
        server_public_key: server_public_key.to_owned(),
        device_model: device_model.to_owned(),
        protocols: parse_protocol_list(protocol_csv),
        requested_paths: path_count.max(1),
        bind_addresses: parse_bind_address_list(bind_addresses_json),
        cellular_bind_addresses: parse_bind_address_list(cellular_bind_addresses_json),
        peer_share_enabled,
        peer_share_bind_address: normalize_optional_string(peer_share_bind_address),
        peer_share_advertise_ip: normalize_optional_string(peer_share_advertise_ip),
        peer_share_max_consumers,
        peer_share_relay_bandwidth_kbps,
        diagnostics_upload_enabled,
        diagnostics_upload_period_secs,
        storage_dir: PathBuf::from(storage_dir),
        battery_saver,
        traffic_rules_json: traffic_rules_json.to_owned(),
        socket_protect: socket_protect.clone(),
        socket_network_bind: socket_network_bind.clone(),
        ..Default::default()
    };

    // Platform hooks (4.117 slice 3): the session's platform
    // operations — socket protect/bind, TUN writes — go through
    // these, so the worker loop in the client never touches the
    // FFI's globals directly. The TUN writer is the JNI-owned fd:
    // a failed direct write queues the packet, exactly as the old
    // loop's `write_inbound_packet_to_tun` boolean did. The writer
    // slot itself is service-lifetime state (see the NOTE in
    // `stop_session`); attaching it here only hands the current
    // fd to this session's hooks.
    let mut hooks = CallbackPlatformHooks::new(socket_protect, socket_network_bind);
    #[cfg(unix)]
    {
        hooks = hooks.with_tun_writer(Arc::new(|payload: &[u8]| {
            if write_inbound_packet_to_tun(payload) {
                Ok(())
            } else {
                Err(std::io::Error::other("TUN write failed"))
            }
        }));
    }

    // Snapshot sink (4.117 slice 5): the loop's snapshot side.
    // The worker moves this into `SessionRuntime::run`; every
    // snapshot mutation the old loop performed inline goes through
    // it, and the JSON serialisation stays here in the FFI.
    let sink = Arc::new(AndroidSessionSink {
        snapshot: Arc::clone(&snapshot),
        grades: Arc::clone(&grades),
        inbound_queue: Arc::clone(&inbound_queue),
        wakeup_stats: Arc::clone(&wakeup_stats),
        #[cfg(target_os = "android")]
        diagnostics_client_build: app_version_code.to_string(),
    });

    let session = match SessionHandle::start(Arc::new(hooks), sink, start) {
        Ok(session) => session,
        Err(err) => {
            alog_error!("Failed to spawn session worker thread: {}", err);
            update_snapshot(&snapshot, |session_snapshot| {
                session_snapshot.state = "error".to_owned();
                session_snapshot.last_error =
                    Some(format!("failed to spawn session worker thread: {err}"));
            });
            return Err(err);
        }
    };

    let handle = AndroidSessionHandle {
        session,
        snapshot,
        grades,
        inbound_queue,
    };

    let mut slot = android_session_slot()
        .lock()
        .expect("android session slot lock poisoned");
    *slot = Some(handle);
    alog_info!("Session started");
    Ok(())
}

fn get_session_snapshot_json() -> Option<String> {
    android_session_slot()
        .lock()
        .expect("android session slot lock poisoned")
        .as_ref()
        .map(|handle| {
            let mut snapshot = handle
                .snapshot
                .lock()
                .expect("android session snapshot lock poisoned")
                .clone();
            // Per-session grades (4.117 slice 2): feed this snapshot
            // into the session's core trackers, then serialize the
            // grades with it. The core function is the single
            // producer; the UI reads grades from the snapshot.
            let grades = handle
                .grades
                .lock()
                .map(|mut store| {
                    store.feed(&snapshot);
                    store.grades_in_order(&snapshot.path_stats)
                })
                .unwrap_or_default();
            snapshot_json(&mut snapshot, &grades)
        })
}

/// Consecutive channel-closed queue failures (4.138 log
/// aggregation); reset on the next successful queue.
static CHANNEL_CLOSED_COUNT: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

fn queue_outbound_packet(packet: Vec<u8>) -> bool {
    if let Some(handle) = android_session_slot()
        .lock()
        .expect("android session slot lock poisoned")
        .as_ref()
    {
        if handle.session.queue_outbound(packet) {
            CHANNEL_CLOSED_COUNT.store(0, std::sync::atomic::Ordering::Relaxed);
            return true;
        }
        let message = "Failed to queue outbound packet: channel closed";
        update_snapshot(&handle.snapshot, |session_snapshot| {
            // Log before (and instead of) overwriting — helps surface the root cause.
            if let Some(existing) = &session_snapshot.last_error {
                // 4.138: this fires per queued packet while the
                // session is dead (71x in one upload). Log the
                // first, then only at powers of ten.
                let count = CHANNEL_CLOSED_COUNT
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    + 1;
                if count == 1 || matches!(count, 10 | 100 | 1_000 | 10_000 | 100_000) {
                    alog_warn!(
                        "Channel closed; existing last_error={} (×{count})",
                        existing
                    );
                }
            } else {
                alog_error!("{}", message);
                session_snapshot.state = "error".to_owned();
                session_snapshot.last_error = Some(message.to_owned());
            }
            session_snapshot.state = "error".to_owned();
        });
        return false;
    }

    alog_warn!("Cannot queue outbound packet: no active session");
    false
}

/// Drain one inbound packet from the session queue. Used by the JNI
/// wrapper (Android) and the tests; the desktop C-ABI peeks at the
/// queue directly instead (it must not pop a packet that does not
/// fit the caller's buffer), so this is unused on desktop builds.
#[allow(dead_code)]
fn poll_inbound_packet() -> Option<Vec<u8>> {
    let result = android_session_slot()
        .lock()
        .expect("android session slot lock poisoned")
        .as_ref()
        .and_then(|handle| {
            handle
                .inbound_queue
                .lock()
                .expect("android inbound queue lock poisoned")
                .pop_front()
        });

    result
}

#[unsafe(no_mangle)]
pub extern "C" fn bonded_ffi_api_version() -> u32 {
    1
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_bonded_bonded_1app_MainActivity_nativeApiVersion(
    _env: *mut jni_sys::JNIEnv,
    _clazz: jni_sys::jclass,
) -> jni_sys::jint {
    bonded_ffi_api_version() as jni_sys::jint
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
// Parameter order must match `MainActivity.nativeRedeemInviteToken`
// exactly (Kotlin declaration order): JNI resolves by position,
// not by name, so a reordered parameter fails at runtime with no
// compile-time error on either side.
pub extern "system" fn Java_com_bonded_bonded_1app_MainActivity_nativeRedeemInviteToken(
    mut env: jni::JNIEnv,
    _obj: jni::objects::JObject,
    server_address: jni::objects::JString,
    server_public_key: jni::objects::JString,
    invite_token: jni::objects::JString,
    storage_dir: jni::objects::JString,
    device_model: jni::objects::JString,
) -> jni::sys::jboolean {
    let server_address: String = match env.get_string(&server_address) {
        Ok(value) => value.into(),
        Err(_) => return 0,
    };
    let server_public_key: String = match env.get_string(&server_public_key) {
        Ok(value) => value.into(),
        Err(_) => return 0,
    };
    let invite_token: String = match env.get_string(&invite_token) {
        Ok(value) => value.into(),
        Err(_) => return 0,
    };
    let storage_dir: String = match env.get_string(&storage_dir) {
        Ok(value) => value.into(),
        Err(_) => return 0,
    };
    let device_model: String = match env.get_string(&device_model) {
        Ok(value) => value.into(),
        Err(_) => return 0,
    };

    match bonded_client::pairing::redeem_invite_token(
        &server_address,
        &server_public_key,
        &invite_token,
        &storage_dir,
        &device_model,
    ) {
        Ok(()) => {
            if let Ok(mut last_error) = LAST_NATIVE_ERROR.lock() {
                *last_error = None;
            }
            1
        }
        Err(err) => {
            let message = format!(
                "nativeRedeemInviteToken failed: {err}; server_address={server_address}; token_len={}",
                invite_token.len()
            );
            alog_error!("{message}");
            if let Ok(mut last_error) = LAST_NATIVE_ERROR.lock() {
                *last_error = Some(message);
            }
            0
        }
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
// Parameter order must match `MainActivity.nativeMintInvite`
// exactly (Kotlin declaration order): JNI resolves by position,
// not by name, so a reordered parameter fails at runtime with no
// compile-time error on either side.
pub extern "system" fn Java_com_bonded_bonded_1app_MainActivity_nativeMintInvite(
    mut env: jni::JNIEnv,
    _obj: jni::objects::JObject,
    server_address: jni::objects::JString,
    server_public_key: jni::objects::JString,
    storage_dir: jni::objects::JString,
    target_device_key: jni::objects::JString,
    device_model: jni::objects::JString,
) -> jni::sys::jstring {
    let server_address: String = match env.get_string(&server_address) {
        Ok(value) => value.into(),
        Err(_) => return std::ptr::null_mut(),
    };
    let server_public_key: String = match env.get_string(&server_public_key) {
        Ok(value) => value.into(),
        Err(_) => return std::ptr::null_mut(),
    };
    let storage_dir: String = match env.get_string(&storage_dir) {
        Ok(value) => value.into(),
        Err(_) => return std::ptr::null_mut(),
    };
    let target_device_key: String = match env.get_string(&target_device_key) {
        Ok(value) => value.into(),
        Err(_) => return std::ptr::null_mut(),
    };
    let device_model: String = match env.get_string(&device_model) {
        Ok(value) => value.into(),
        Err(_) => return std::ptr::null_mut(),
    };

    match bonded_client::pairing::mint_invite_token(
        &server_address,
        &server_public_key,
        &storage_dir,
        &target_device_key,
        &device_model,
    ) {
        Ok(token) => match env.new_string(token) {
            Ok(jstr) => jstr.into_raw(),
            Err(_) => std::ptr::null_mut(),
        },
        Err(err) => {
            let message = format!(
                "nativeMintInvite failed: {err}; server_address={server_address}"
            );
            alog_error!("{message}");
            if let Ok(mut last_error) = LAST_NATIVE_ERROR.lock() {
                *last_error = Some(message);
            }
            std::ptr::null_mut()
        }
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_bonded_bonded_1app_MainActivity_nativeDevicePublicKey(
    mut env: jni::JNIEnv,
    _obj: jni::objects::JObject,
    storage_dir: jni::objects::JString,
) -> jni::sys::jstring {
    let storage_dir: String = match env.get_string(&storage_dir) {
        Ok(value) => value.into(),
        Err(_) => return std::ptr::null_mut(),
    };

    match bonded_client::pairing::device_public_key(&storage_dir) {
        Ok(key) => match env.new_string(key) {
            Ok(jstr) => jstr.into_raw(),
            Err(_) => std::ptr::null_mut(),
        },
        Err(err) => {
            let message = format!("nativeDevicePublicKey failed: {err}");
            alog_error!("{message}");
            if let Ok(mut last_error) = LAST_NATIVE_ERROR.lock() {
                *last_error = Some(message);
            }
            std::ptr::null_mut()
        }
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_bonded_bonded_1app_MainActivity_nativeLastError(
    env: jni::JNIEnv,
    _obj: jni::objects::JObject,
) -> jni::sys::jstring {
    let message = LAST_NATIVE_ERROR
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
        .unwrap_or_else(|| "unknown native error".to_owned());

    match env.new_string(message) {
        Ok(jstr) => jstr.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
// Parameter order must match `BondedVpnService.nativeStartSession`
// exactly (Kotlin declaration order): JNI resolves by position,
// not by name, so a reordered parameter fails at runtime with no
// compile-time error on either side.
pub extern "system" fn Java_com_bonded_bonded_1app_BondedVpnService_nativeStartSession(
    mut env: jni::JNIEnv,
    obj: jni::objects::JObject,
    server_address: jni::objects::JString,
    resolved_server_address: jni::objects::JString,
    server_public_key: jni::objects::JString,
    protocol_csv: jni::objects::JString,
    path_count: jni::sys::jint,
    bind_addresses_json: jni::objects::JString,
    peer_share_enabled: jni::sys::jboolean,
    peer_share_bind_address: jni::objects::JString,
    peer_share_advertise_ip: jni::objects::JString,
    peer_share_max_consumers: jni::sys::jint,
    peer_share_relay_bandwidth_kbps: jni::sys::jlong,
    storage_dir: jni::objects::JString,
    diagnostics_upload_enabled: jni::sys::jboolean,
    diagnostics_upload_period_secs: jni::sys::jlong,
    app_version_code: jni::sys::jlong,
    battery_saver: jni::sys::jboolean,
    cellular_bind_addresses_json: jni::objects::JString,
    traffic_rules_json: jni::objects::JString,
    device_model: jni::objects::JString,
) -> jni::sys::jboolean {
    // Store global ref to the service so protect_fd can call back into Java.
    if let Ok(global_ref) = env.new_global_ref(&obj) {
        if let Ok(mut guard) = ANDROID_VPN_SERVICE.lock() {
            *guard = Some(global_ref);
        }
    }

    let server_address: String = match env.get_string(&server_address) {
        Ok(value) => value.into(),
        Err(_) => return 0,
    };
    let resolved_server_address: String = match env.get_string(&resolved_server_address) {
        Ok(value) => value.into(),
        Err(_) => return 0,
    };
    let server_public_key: String = match env.get_string(&server_public_key) {
        Ok(value) => value.into(),
        Err(_) => return 0,
    };
    let protocol_csv: String = match env.get_string(&protocol_csv) {
        Ok(value) => value.into(),
        Err(_) => return 0,
    };
    let bind_addresses_json: String = match env.get_string(&bind_addresses_json) {
        Ok(value) => value.into(),
        Err(_) => return 0,
    };
    let peer_share_bind_address: String = match env.get_string(&peer_share_bind_address) {
        Ok(value) => value.into(),
        Err(_) => return 0,
    };
    let peer_share_advertise_ip: String = match env.get_string(&peer_share_advertise_ip) {
        Ok(value) => value.into(),
        Err(_) => return 0,
    };
    let storage_dir: String = match env.get_string(&storage_dir) {
        Ok(value) => value.into(),
        Err(_) => return 0,
    };
    let cellular_bind_addresses_json: String =
        match env.get_string(&cellular_bind_addresses_json) {
            Ok(value) => value.into(),
            Err(_) => return 0,
        };
    let traffic_rules_json: String = match env.get_string(&traffic_rules_json) {
        Ok(value) => value.into(),
        Err(_) => return 0,
    };
    let device_model: String = match env.get_string(&device_model) {
        Ok(value) => value.into(),
        Err(_) => return 0,
    };

    if start_session(
        &server_address,
        &resolved_server_address,
        &server_public_key,
        &protocol_csv,
        path_count.max(1) as usize,
        &bind_addresses_json,
        peer_share_enabled != 0,
        &peer_share_bind_address,
        &peer_share_advertise_ip,
        peer_share_max_consumers.max(1) as u32,
        peer_share_relay_bandwidth_kbps.max(0) as u64,
        diagnostics_upload_enabled != 0,
        diagnostics_upload_period_secs.max(0) as u64,
        app_version_code.max(0) as u64,
        &storage_dir,
        battery_saver != 0,
        &cellular_bind_addresses_json,
        &traffic_rules_json,
        &device_model,
    )
    .is_ok()
    {
        1
    } else {
        0
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_bonded_bonded_1app_BondedVpnService_nativeStopSession(
    _env: jni::JNIEnv,
    _obj: jni::objects::JObject,
) {
    stop_session();
    // Release the VPN service global ref now that the session is stopped.
    if let Ok(mut guard) = ANDROID_VPN_SERVICE.lock() {
        *guard = None;
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_bonded_bonded_1app_BondedVpnService_nativeHandleTunOutbound(
    env: jni::JNIEnv,
    _obj: jni::objects::JObject,
    packet: jni::objects::JByteArray,
    length: jni::sys::jint,
) -> jni::sys::jboolean {
    // The Kotlin side passes its shared 32 KB read buffer with the
    // actual packet length. Copy exactly `length` bytes, not the whole
    // buffer: converting the full array would copy 32 KB per packet
    // even for a 100-byte packet. Lengths outside the array fail in
    // GetByteArrayRegion and drop the packet instead of over-reading.
    if length <= 0 {
        return 0;
    }
    let mut bytes = vec![0u8; length as usize];
    // SAFETY: u8 and i8 share size and alignment, and the slice covers
    // exactly this Vec's allocation, so reinterpreting it for the
    // region copy cannot alias anything else.
    let buf: &mut [i8] = unsafe {
        std::slice::from_raw_parts_mut(
            bytes.as_mut_ptr() as *mut i8,
            bytes.len(),
        )
    };
    if env.get_byte_array_region(&packet, 0, buf).is_ok() {
        return if queue_outbound_packet(bytes) { 1 } else { 0 };
    }

    0
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_bonded_bonded_1app_BondedVpnService_nativeSetTunFd(
    _env: jni::JNIEnv,
    _obj: jni::objects::JObject,
    fd: jni::sys::jint,
) -> jni::sys::jboolean {
    if set_tun_fd(fd as i32) {
        1
    } else {
        0
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_bonded_bonded_1app_BondedVpnService_nativePollTunInbound(
    env: jni::JNIEnv,
    _obj: jni::objects::JObject,
) -> jni::sys::jbyteArray {
    match poll_inbound_packet() {
        Some(packet) => match env.byte_array_from_slice(&packet) {
            Ok(out) => out.into_raw(),
            Err(_) => std::ptr::null_mut(),
        },
        None => std::ptr::null_mut(),
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_bonded_bonded_1app_BondedVpnService_nativeGetSessionSnapshot(
    env: jni::JNIEnv,
    _obj: jni::objects::JObject,
) -> jni::sys::jstring {
    match get_session_snapshot_json() {
        Some(snapshot) => match env.new_string(snapshot) {
            Ok(value) => value.into_raw(),
            Err(_) => std::ptr::null_mut(),
        },
        None => std::ptr::null_mut(),
    }
}

/// Debug path controls (long-press on a path row): pause/resume and
/// reset one direct path. Returns false when no session is running.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_bonded_bonded_1app_BondedVpnService_nativePausePath(
    _env: jni::JNIEnv,
    _obj: jni::objects::JObject,
    path_index: jni::sys::jint,
    paused: jni::sys::jboolean,
) -> jni::sys::jboolean {
    send_path_control(PathControl::Pause {
        path_index: path_index as usize,
        paused: paused != 0,
    }) as jni::sys::jboolean
}

/// Display interactivity (screen on/off) from the platform layer
/// (4.58): feeds `PathControl::DisplayInteractive` to the running
/// worker, which combines it with the traffic idle state into the
/// peer-runtime pacing flag. Returns false when no session is
/// running (the caller re-pushes the current state at session
/// start). A missed update only costs pacing precision, never
/// connectivity.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_bonded_bonded_1app_BondedVpnService_nativeSetDisplayInteractive(
    _env: jni::JNIEnv,
    _obj: jni::objects::JObject,
    interactive: jni::sys::jboolean,
) -> jni::sys::jboolean {
    send_path_control(PathControl::DisplayInteractive {
        interactive: interactive != 0,
    }) as jni::sys::jboolean
}

/// Device idle mode (Doze) from the platform layer (4.77): feeds
/// `PathControl::DeviceIdleMode` to the running worker, which
/// forces the heartbeat idle cadence, defers diagnostics uploads,
/// and pauses peer-share advertising and relay attempts while
/// dozing. Returns false when no session is running (the caller
/// re-pushes the current state at session start). A missed update
/// only costs idle precision, never connectivity.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_bonded_bonded_1app_BondedVpnService_nativeSetDeviceIdleMode(
    _env: jni::JNIEnv,
    _obj: jni::objects::JObject,
    idle: jni::sys::jboolean,
) -> jni::sys::jboolean {
    send_path_control(PathControl::DeviceIdleMode { idle: idle != 0 }) as jni::sys::jboolean
}

/// Manual diagnostics upload (4.137): blocks until the uploader
/// reports an outcome (30 s bound) — the Kotlin caller runs this
/// on a spawned thread, never the platform thread. Returns a
/// DIAG_UPLOAD_* code.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_bonded_bonded_1app_BondedVpnService_nativeUploadDiagnosticsNow(
    _env: jni::JNIEnv,
    _obj: jni::objects::JObject,
) -> jni::sys::jint {
    upload_diagnostics_now_blocking()
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_bonded_bonded_1app_BondedVpnService_nativeResetPath(
    _env: jni::JNIEnv,
    _obj: jni::objects::JObject,
    path_index: jni::sys::jint,
) -> jni::sys::jboolean {
    send_path_control(PathControl::Reset {
        path_index: path_index as usize,
    }) as jni::sys::jboolean
}

/// Server-address refresh (4.116): the platform layer re-resolved
/// the server hostname outside the dead tunnel and hands the live
/// worker the fresh "ip:port" dial target. Feeds
/// `PathControl::RefreshServerAddress` to the running worker, which
/// validates it (malformed or unchanged values are ignored),
/// swaps its own config copy, and forwards it to the path
/// supervisor for an immediate re-dial. Returns false when no
/// session is running — the caller has already persisted the fresh
/// address, so the next session (re)start picks it up anyway.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_bonded_bonded_1app_BondedVpnService_nativeRefreshServerAddress(
    mut env: jni::JNIEnv,
    _obj: jni::objects::JObject,
    resolved_server_address: jni::objects::JString,
) -> jni::sys::jboolean {
    let address: String = match env.get_string(&resolved_server_address) {
        Ok(value) => value.into(),
        Err(_) => return false as jni::sys::jboolean,
    };
    send_path_control(PathControl::RefreshServerAddress { address }) as jni::sys::jboolean
}

/// Platform INFO line into the native log (plan 4.128): the Kotlin
/// captive-portal handler records each attempt (portal host, action,
/// validated/bail reason) so the diagnostics ring — which only tees
/// the native log — carries it into field uploads. The message is
/// length-capped and flattened to one line; callers must never pass
/// page content or credentials.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_bonded_bonded_1app_BondedVpnService_nativeLogInfo(
    mut env: jni::JNIEnv,
    _obj: jni::objects::JObject,
    message: jni::objects::JString,
) {
    let message: String = match env.get_string(&message) {
        Ok(value) => value.into(),
        Err(_) => return,
    };
    let flattened: String = message
        .chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .take(512)
        .collect();
    tracing::info!("{flattened}");
}

/// Delimited diagnostics block into the log ring ONLY — never
/// logcat (plan 4.128 slice 2: redacted captive-portal bail page
/// capture). The upload envelope is a single `log_text` field with
/// no attachment mechanism, so the capture rides the ring; the
/// caller caps it at 32 KiB and this caps again at 40k chars as a
/// backstop. No-op when the ring was never initialized (diagnostics
/// upload off at session start) — the caller's gates already
/// require diagnostics upload enabled for the record.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_bonded_bonded_1app_BondedVpnService_nativeLogDiagnosticsBlock(
    mut env: jni::JNIEnv,
    _obj: jni::objects::JObject,
    message: jni::objects::JString,
) {
    let message: String = match env.get_string(&message) {
        Ok(value) => value.into(),
        Err(_) => return,
    };
    let capped: String = message
        .chars()
        .filter(|c| *c != '\r')
        .take(40_000)
        .collect();
    log_ring_append(4, &capped);
}

/// Network path-set update (an interface appeared or vanished):
/// hands the live worker the current bind-address list so it can
/// add/remove paths surgically instead of restarting the session.
/// Returns false when no session is running (the caller falls back
/// to the stop/start rebind).
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_bonded_bonded_1app_BondedVpnService_nativeUpdatePaths(
    mut env: jni::JNIEnv,
    _obj: jni::objects::JObject,
    bind_addresses_json: jni::objects::JString,
    cellular_bind_addresses_json: jni::objects::JString,
) -> jni::sys::jboolean {
    let bind_addresses_json: String = match env.get_string(&bind_addresses_json) {
        Ok(value) => value.into(),
        Err(_) => return false as jni::sys::jboolean,
    };
    let cellular_bind_addresses_json: String =
        match env.get_string(&cellular_bind_addresses_json) {
            Ok(value) => value.into(),
            Err(_) => return false as jni::sys::jboolean,
        };
    let bind_addresses = parse_bind_address_list(&bind_addresses_json);
    let cellular_bind_addresses =
        parse_bind_address_list(&cellular_bind_addresses_json);
    send_path_control(PathControl::PathsChanged {
        bind_addresses,
        cellular_bind_addresses,
    }) as jni::sys::jboolean
}

/// Live traffic-rules update (4.51): hands the running worker a new
/// rule table (JSON) without restarting the session, as
/// [`PathControl::TrafficRules`] (4.117 slice 6 — the traffic-mode
/// engine is per-session state in the runtime now, not an
/// FFI process-global). The worker picks the new table up on its
/// next packet. Always returns true — a malformed table falls back
/// to the default engine inside the runtime, so there is no failure
/// to report; with no session running the stored table applies on
/// the next connect at the latest.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_bonded_bonded_1app_BondedVpnService_nativeUpdateTrafficRules(
    mut env: jni::JNIEnv,
    _obj: jni::objects::JObject,
    traffic_rules_json: jni::objects::JString,
) -> jni::sys::jboolean {
    let traffic_rules_json: String = match env.get_string(&traffic_rules_json) {
        Ok(value) => value.into(),
        Err(_) => return 0,
    };
    let _ = send_path_control(PathControl::TrafficRules {
        rules_json: traffic_rules_json,
    });
    1
}

/// In-app QUIC handshake probe (diagnostics): dials one production-shaped
/// QUIC session connection using the same protect / network-bind
/// callbacks as a live session, from a dedicated thread + runtime (the
/// FFI's per-session pattern). Backs the Kotlin TEST_QUIC_PROBE
/// broadcast; returns a one-line result string.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_bonded_bonded_1app_NetworkTestReceiver_nativeProbeQuicHandshake(
    mut env: jni::JNIEnv,
    _obj: jni::objects::JObject,
    bind_address: jni::objects::JString,
    host: jni::objects::JString,
    port: jni::sys::jint,
    timeout_ms: jni::sys::jint,
) -> jni::sys::jstring {
    let bind_address: String = match env.get_string(&bind_address) {
        Ok(value) => value.into(),
        Err(_) => String::new(),
    };
    let host: String = match env.get_string(&host) {
        Ok(value) => value.into(),
        Err(_) => String::new(),
    };
    let bind_ip = if bind_address.is_empty() {
        None
    } else {
        match bind_address.parse::<std::net::IpAddr>() {
            Ok(ip) => Some(ip),
            Err(_) => {
                let message = format!("ERR bad bind_address {bind_address}");
                return match env.new_string(message) {
                    Ok(value) => value.into_raw(),
                    Err(_) => std::ptr::null_mut(),
                };
            }
        }
    };
    let socket_protect = SocketProtectFn(Arc::new(|fd| protect_fd(fd)));
    let socket_network_bind = SocketNetworkBindFn(Arc::new(|fd, bind_address| {
        bind_socket_to_network(fd, bind_address)
    }));
    let hooks = bonded_client::platform::CallbackPlatformHooks::new(
        Some(socket_protect),
        Some(socket_network_bind),
    );
    let timeout = std::time::Duration::from_millis(timeout_ms.max(0) as u64);
    let port_u16 = port as u16;
    let handle = std::thread::spawn(move || {
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(err) => return format!("ERR runtime: {err}"),
        };
        runtime.block_on(async move {
            match bonded_client::probe_quic_handshake(
                &hooks,
                bind_ip,
                &host,
                port_u16,
                timeout,
            )
            .await
            {
                Ok(line) => line,
                Err(line) => line,
            }
        })
    });
    let result = handle
        .join()
        .unwrap_or_else(|_| "ERR probe thread panicked".to_string());
    match env.new_string(result) {
        Ok(value) => value.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `raw_ptr` must point to `raw_len` bytes of readable memory.
/// `out_metadata` must point to writable memory for one `BondedFrameMetadata`.
pub unsafe extern "C" fn bonded_ffi_decode_frame_metadata(
    raw_ptr: *const u8,
    raw_len: usize,
    out_metadata: *mut BondedFrameMetadata,
) -> i32 {
    if raw_ptr.is_null() || out_metadata.is_null() {
        return BONDED_FFI_ERR_NULL_POINTER;
    }

    // Safety: caller guarantees `raw_ptr` is valid for `raw_len` bytes.
    let raw = unsafe { slice::from_raw_parts(raw_ptr, raw_len) };
    match decode_frame_metadata(raw) {
        Ok(metadata) => {
            // Safety: caller guarantees `out_metadata` points to writable memory.
            unsafe {
                *out_metadata = metadata;
            }
            BONDED_FFI_OK
        }
        Err(code) => code,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn snapshot_json_carries_wakeup_counters() {
        use super::AndroidPathStat;
        use super::AndroidSessionSnapshot;
        use super::PeerShareRelayStats;
        use super::SessionWakeupStats;
        use std::sync::Arc;

        // A hand-built snapshot: the worker's counters are plain
        // atomics, so this pins the JSON keys without starting a
        // session (the live wiring is covered by the session tests
        // below, which assert the snapshot parses end to end).
        let relay_stats = Arc::new(PeerShareRelayStats::default());
        relay_stats
            .relay_tasks_started
            .fetch_add(2, super::Ordering::Relaxed);
        relay_stats
            .relay_tasks_ended
            .fetch_add(1, super::Ordering::Relaxed);
        let wakeup_stats = Arc::new(SessionWakeupStats::default());
        wakeup_stats
            .heartbeat_pings_sent
            .fetch_add(42, super::Ordering::Relaxed);
        wakeup_stats
            .supervisor_redial_attempts
            .fetch_add(5, super::Ordering::Relaxed);
        let mut snapshot = AndroidSessionSnapshot {
            state: "connected".to_owned(),
            server_address: "example.test:443".to_owned(),
            active_transport: "QUIC".to_owned(),
            transport_count: 2,
            peer_relay_count: 0,
            accepted_peer_relay_count: 0,
            outbound_packets: 10,
            inbound_packets: 9,
            outbound_bytes: 100,
            inbound_bytes: 90,
            relay_stats,
            wakeup_stats,
            connected_at_ms: 1_700_000_000_000,
            last_error: None,
            peer_share_error: None,
            path_stats: vec![
                AndroidPathStat {
                    path_index: Some(0),
                    bind_address: None,
                    kind: "QUIC".to_owned(),
                    active: true,
                    paused: false,
                    outbound_bytes: 100,
                    inbound_bytes: 90,
                    wire_tx_bytes: Some(120),
                    wire_rx_bytes: Some(110),
                    quic_ping_frames: Some(7),
                    quic_lost_packets: Some(3),
                    quic_lost_bytes: Some(3600),
                    quic_sent_packets: Some(100),
                    tcp_retrans_segments: None,
                    tcp_data_segments: None,
                    last_rtt_ms: 12,
                    server_seen_address: None,
                    network_asn_org: None,
                    network_ptr_hostname: None,
                    peer_id: None,
                    leg_id: None,
                    peer_device_name: None,
                },
                AndroidPathStat {
                    path_index: Some(1),
                    bind_address: None,
                    kind: "WebSocketTls".to_owned(),
                    active: false,
                    paused: false,
                    outbound_bytes: 0,
                    inbound_bytes: 0,
                    wire_tx_bytes: None,
                    wire_rx_bytes: None,
                    quic_ping_frames: None,
                    quic_lost_packets: None,
                    quic_lost_bytes: None,
                    quic_sent_packets: None,
                    tcp_retrans_segments: None,
                    tcp_data_segments: None,
                    last_rtt_ms: 0,
                    server_seen_address: None,
                    network_asn_org: None,
                    network_ptr_hostname: None,
                    peer_id: None,
                    leg_id: None,
                    peer_device_name: None,
                },
            ],
            send_share: Default::default(),
            retransmit: Default::default(),
            prev_loss: Vec::new(),
            interception: None,
            inner_tcp: super::InnerTcpRates::default(),
        };
        let json = super::snapshot_json(&mut snapshot, &[]);
        assert!(
            json.contains("\"heartbeatPingsSent\":42"),
            "heartbeat pings missing: {json}"
        );
        assert!(
            json.contains("\"supervisorRedialAttempts\":5"),
            "supervisor re-dial attempts missing: {json}"
        );
        assert!(
            json.contains("\"relayTasksStarted\":2"),
            "relay tasks started missing: {json}"
        );
        assert!(
            json.contains("\"relayTasksEnded\":1"),
            "relay tasks ended missing: {json}"
        );
        assert!(
            json.contains("\"quicPingFrames\":7"),
            "QUIC ping frames missing: {json}"
        );
        assert!(
            json.contains("\"quicPingFrames\":null"),
            "unmeasured QUIC ping frames should be null: {json}"
        );
        assert!(
            json.contains("\"quicLostPackets\":3"),
            "QUIC lost packets missing: {json}"
        );
        assert!(
            json.contains("\"quicLostBytes\":3600"),
            "QUIC lost bytes missing: {json}"
        );
        assert!(
            json.contains("\"quicSentPackets\":100"),
            "QUIC sent packets missing: {json}"
        );
        assert!(
            json.contains("\"quicLostPackets\":null"),
            "unmeasured QUIC lost packets should be null: {json}"
        );
        assert!(
            json.contains("\"quicSentPackets\":null"),
            "unmeasured QUIC sent packets should be null: {json}"
        );
    }

    #[test]
    fn snapshot_json_carries_network_names_and_null_when_unknown() {
        use super::AndroidPathStat;
        use super::AndroidSessionSnapshot;
        use super::PeerShareRelayStats;
        use super::SessionWakeupStats;
        use std::sync::Arc;

        // 4.107: a path with a pong-derived network name serializes
        // both name fields; a path with no name yet serializes
        // explicit nulls, never an invented name.
        let mut snapshot = AndroidSessionSnapshot {
            state: "connected".to_owned(),
            server_address: "example.test:443".to_owned(),
            active_transport: "QUIC".to_owned(),
            transport_count: 2,
            peer_relay_count: 0,
            accepted_peer_relay_count: 0,
            outbound_packets: 10,
            inbound_packets: 9,
            outbound_bytes: 100,
            inbound_bytes: 90,
            relay_stats: Arc::new(PeerShareRelayStats::default()),
            wakeup_stats: Arc::new(SessionWakeupStats::default()),
            connected_at_ms: 1_700_000_000_000,
            last_error: None,
            peer_share_error: None,
            path_stats: vec![
                AndroidPathStat {
                    path_index: Some(0),
                    bind_address: None,
                    kind: "QUIC".to_owned(),
                    active: true,
                    paused: false,
                    outbound_bytes: 100,
                    inbound_bytes: 90,
                    wire_tx_bytes: None,
                    wire_rx_bytes: None,
                    quic_ping_frames: None,
                    quic_lost_packets: None,
                    quic_lost_bytes: None,
                    quic_sent_packets: None,
                    tcp_retrans_segments: None,
                    tcp_data_segments: None,
                    last_rtt_ms: 12,
                    server_seen_address: Some("75.164.76.151:54321".to_owned()),
                    network_asn_org: Some("GOOGLE - Google LLC".to_owned()),
                    network_ptr_hostname: Some("c-75-164-76-151.hsd1.example.net".to_owned()),
                    peer_id: None,
                    leg_id: None,
                    peer_device_name: None,
                },
                AndroidPathStat {
                    path_index: Some(1),
                    bind_address: None,
                    kind: "WebSocketTls".to_owned(),
                    active: false,
                    paused: false,
                    outbound_bytes: 0,
                    inbound_bytes: 0,
                    wire_tx_bytes: None,
                    wire_rx_bytes: None,
                    quic_ping_frames: None,
                    quic_lost_packets: None,
                    quic_lost_bytes: None,
                    quic_sent_packets: None,
                    tcp_retrans_segments: None,
                    tcp_data_segments: None,
                    last_rtt_ms: 0,
                    server_seen_address: None,
                    network_asn_org: None,
                    network_ptr_hostname: None,
                    peer_id: None,
                    leg_id: None,
                    peer_device_name: None,
                },
            ],
            send_share: Default::default(),
            retransmit: Default::default(),
            prev_loss: Vec::new(),
            interception: None,
            inner_tcp: super::InnerTcpRates::default(),
        };
        let json = super::snapshot_json(&mut snapshot, &[]);
        assert!(
            json.contains("\"networkAsnOrg\":\"GOOGLE - Google LLC\""),
            "path should carry its ASN org name: {json}"
        );
        assert!(
            json.contains("\"networkPtr\":\"c-75-164-76-151.hsd1.example.net\""),
            "path should carry its PTR hostname: {json}"
        );
        assert!(
            json.contains("\"networkAsnOrg\":null"),
            "unnamed path should carry an explicit null ASN org: {json}"
        );
        assert!(
            json.contains("\"networkPtr\":null"),
            "unnamed path should carry an explicit null PTR: {json}"
        );
        assert!(
            json.contains("\"serverSeenAddress\":\"75.164.76.151:54321\""),
            "path should still carry its server-seen address: {json}"
        );
    }

    #[test]
    fn snapshot_json_carries_bind_address_and_null_when_unknown() {
        use super::AndroidPathStat;
        use super::AndroidSessionSnapshot;
        use super::PeerShareRelayStats;
        use super::SessionWakeupStats;
        use std::sync::Arc;

        // Regression 3 (v419): each snapshot row carries its own
        // desired bind address — the UI's label key — so a row is
        // labelled by its own address even when the platform's
        // priority-sorted summary list orders it differently (a
        // cellular-only start with Wi-Fi added late: path 1 is
        // Wi-Fi, but summaries[0] is the Wi-Fi summary). A path
        // with no bind address (peer relay, unbound dial) carries
        // an explicit null, never an invented address.
        let mut snapshot = AndroidSessionSnapshot {
            state: "connected".to_owned(),
            server_address: "example.test:443".to_owned(),
            active_transport: "QUIC".to_owned(),
            transport_count: 2,
            peer_relay_count: 0,
            accepted_peer_relay_count: 0,
            outbound_packets: 10,
            inbound_packets: 9,
            outbound_bytes: 100,
            inbound_bytes: 90,
            relay_stats: Arc::new(PeerShareRelayStats::default()),
            wakeup_stats: Arc::new(SessionWakeupStats::default()),
            connected_at_ms: 1_700_000_000_000,
            last_error: None,
            peer_share_error: None,
            path_stats: vec![
                AndroidPathStat {
                    path_index: Some(0),
                    bind_address: Some("192.0.0.4".to_owned()),
                    ..Default::default()
                },
                AndroidPathStat {
                    path_index: Some(1),
                    bind_address: Some("192.168.1.140".to_owned()),
                    ..Default::default()
                },
                AndroidPathStat {
                    path_index: None,
                    bind_address: None,
                    ..Default::default()
                },
            ],
            send_share: Default::default(),
            retransmit: Default::default(),
            prev_loss: Vec::new(),
            interception: None,
            inner_tcp: super::InnerTcpRates::default(),
        };
        let json = super::snapshot_json(&mut snapshot, &[]);
        assert!(
            json.contains("\"bindAddress\":\"192.0.0.4\""),
            "cellular row should carry its bind address: {json}"
        );
        assert!(
            json.contains("\"bindAddress\":\"192.168.1.140\""),
            "late-added Wi-Fi row should carry its bind address: {json}"
        );
        assert!(
            json.contains("\"bindAddress\":null"),
            "address-less row should carry an explicit null bind address: {json}"
        );
    }

    #[test]
    fn snapshot_json_carries_peer_device_names_and_null_when_unknown() {
        use super::AndroidPathStat;
        use super::AndroidSessionSnapshot;
        use super::PeerShareRelayStats;
        use super::SessionWakeupStats;
        use std::sync::Arc;

        // 4.106: a peer-relay path and a served peer with charter
        // names serialize them; a served peer without one serializes
        // an explicit null, never an invented name.
        let relay_stats = Arc::new(PeerShareRelayStats::default());
        relay_stats.counters_for_consumer("consumer-a", Some("Pixel 6a".to_owned()));
        relay_stats.counters_for_consumer("consumer-b", None);
        let mut snapshot = AndroidSessionSnapshot {
            state: "connected".to_owned(),
            server_address: "example.test:443".to_owned(),
            active_transport: "PeerRelay".to_owned(),
            transport_count: 1,
            peer_relay_count: 1,
            accepted_peer_relay_count: 0,
            outbound_packets: 10,
            inbound_packets: 9,
            outbound_bytes: 100,
            inbound_bytes: 90,
            relay_stats,
            wakeup_stats: Arc::new(SessionWakeupStats::default()),
            connected_at_ms: 1_700_000_000_000,
            last_error: None,
            peer_share_error: None,
            path_stats: vec![AndroidPathStat {
                path_index: None,
                bind_address: None,
                kind: "PeerRelay".to_owned(),
                active: true,
                paused: false,
                outbound_bytes: 100,
                inbound_bytes: 90,
                wire_tx_bytes: None,
                wire_rx_bytes: None,
                quic_ping_frames: None,
                quic_lost_packets: None,
                quic_lost_bytes: None,
                quic_sent_packets: None,
                tcp_retrans_segments: None,
                tcp_data_segments: None,
                last_rtt_ms: 12,
                server_seen_address: None,
                network_asn_org: None,
                network_ptr_hostname: None,
                peer_id: Some("provider-key:nonce-1".to_owned()),
                leg_id: None,
                peer_device_name: Some("Pixel 7a".to_owned()),
            }],
            send_share: Default::default(),
            retransmit: Default::default(),
            prev_loss: Vec::new(),
            interception: None,
            inner_tcp: super::InnerTcpRates::default(),
        };
        let json = super::snapshot_json(&mut snapshot, &[]);
        assert!(
            json.contains("\"peerDeviceName\":\"Pixel 7a\""),
            "relay path should carry its provider name: {json}"
        );
        assert!(
            json.contains("\"deviceName\":\"Pixel 6a\""),
            "served peer should carry its consumer name: {json}"
        );
        assert!(
            json.contains("\"deviceName\":null"),
            "unnamed served peer should carry an explicit null: {json}"
        );
        assert!(
            json.contains("\"peerId\":\"provider-key:nonce-1\""),
            "relay path should still carry its peer id: {json}"
        );
    }

    #[test]
    fn peer_leg_with_no_pong_shows_no_name() {
        // 4.113: publish_path_stats always passes None as the
        // claim for a peer leg (the introduction seed is gone —
        // it is not a per-leg value, and on a mutual leg it is
        // the acceptor's own name). So a peer leg with no
        // PONG-derived prior name displays NO name — it must
        // never show the introduction's provider name. The UI
        // falls back to the public IP until the leg's first
        // named PONG arrives.
        use super::pick_network_names;
        let (asn, ptr) = pick_network_names(None, None, None, None);
        assert_eq!(asn, None, "no prior and no seed must show no ASN org");
        assert_eq!(ptr, None, "no prior and no seed must show no PTR");
    }

    #[test]
    fn renewed_peer_leg_does_not_inherit_the_other_legs_name() {
        // 4.114 (the v371 bench finding): the 6a's peer legs via
        // the OnePlus BOTH read "T-Mobile USA, Inc." while the
        // server log shows the 6a relayed via the OnePlus from
        // BOTH 192.168.1.1 (Wi-Fi) and 172.56.203.23 (cellular) —
        // so one leg is a Wi-Fi leg showing the cellular leg's
        // name. The mechanism: publish_path_stats matched the
        // name prior by vec position, so a renewed Wi-Fi leg
        // landing on the old cellular leg's position inherited
        // its PONG-derived T-Mobile name, and the Wi-Fi leg's
        // nameless PONGs never cleared it. The name prior is
        // now matched by leg_id: a renewed leg (new id) has no
        // prior and starts nameless, even when it lands on the
        // position the named leg used to hold.
        use super::{name_prior, AndroidPathStat};
        let previous = vec![
            AndroidPathStat {
                leg_id: Some(1),
                peer_id: Some("YeZMPfbc".to_owned()),
                network_asn_org: None,
                network_ptr_hostname: None,
                server_seen_address: Some("192.168.1.1:43450".to_owned()),
                ..Default::default()
            },
            AndroidPathStat {
                leg_id: Some(2),
                peer_id: Some("YeZMPfbc".to_owned()),
                network_asn_org: Some("T-Mobile USA, Inc.".to_owned()),
                network_ptr_hostname: None,
                server_seen_address: Some("172.56.203.23:34950".to_owned()),
                ..Default::default()
            },
        ];
        // A renewed Wi-Fi leg (new leg_id 3) landing on vec
        // position 1 — the old cellular leg's position — must
        // NOT inherit the T-Mobile name from that position.
        let prior = name_prior(&previous, None, Some(3), 1);
        assert!(
            prior.is_none(),
            "a renewed leg (new leg_id) must have no name prior, not the old leg's T-Mobile"
        );
        // The same cellular leg republished (same leg_id 2)
        // keeps its PONG-derived name.
        let prior = name_prior(&previous, None, Some(2), 1);
        assert_eq!(
            prior.and_then(|stat| stat.network_asn_org.as_deref()),
            Some("T-Mobile USA, Inc."),
            "the same leg republished must keep its PONG-derived name"
        );
        // A direct leg (no leg_id) is still matched by path
        // index, even when it is not at that vec position.
        let direct = vec![AndroidPathStat {
            path_index: Some(0),
            network_asn_org: Some("T-Mobile USA, Inc.".to_owned()),
            ..Default::default()
        }];
        let prior = name_prior(&direct, Some(0), None, 5);
        assert_eq!(
            prior.and_then(|stat| stat.network_asn_org.as_deref()),
            Some("T-Mobile USA, Inc."),
            "a direct leg must be matched by path index"
        );
    }

    #[test]
    fn network_names_are_picked_as_a_pair_not_mixed() {
        // 4.109: the prior pair and the introduction claim are each
        // a pair for one IP. A prior ASN-only pair (a pong carried
        // the ASN for the new IP but no PTR yet) must NOT be filled
        // out with the claim's PTR, which was resolved for the mint
        // IP — mixing them shows two names for different addresses
        // on one row, the mismatch Tom saw.
        // NOTE (4.113): publish_path_stats no longer passes a claim
        // for peer legs (the introduction seed is gone), so the
        // claim branch below is the pair-assembly rule for the
        // helper, not a live seed path — a peer leg with no prior
        // shows no name (see peer_leg_with_no_pong_shows_no_name).
        use super::pick_network_names;
        let (asn, ptr) = pick_network_names(
            Some("AT&T Enterprises, LLC".to_owned()),
            None,
            Some("AT&T Enterprises, LLC".to_owned()),
            Some("old-ptr.example.net".to_owned()),
        );
        assert_eq!(asn.as_deref(), Some("AT&T Enterprises, LLC"));
        assert_eq!(ptr, None, "claim PTR must not fill a prior ASN-only pair");
        // No prior at all: the claim pair seeds the row.
        let (asn, ptr) = pick_network_names(
            None,
            None,
            Some("Google LLC".to_owned()),
            Some("c-1-2-3-4.example.net".to_owned()),
        );
        assert_eq!(asn.as_deref(), Some("Google LLC"));
        assert_eq!(ptr.as_deref(), Some("c-1-2-3-4.example.net"));
        // A prior PTR-only pair likewise keeps its own (absent) ASN.
        let (asn, ptr) = pick_network_names(
            None,
            Some("c-1-2-3-4.example.net".to_owned()),
            Some("Google LLC".to_owned()),
            Some("other.example.net".to_owned()),
        );
        assert_eq!(asn, None, "claim ASN must not fill a prior PTR-only pair");
        assert_eq!(ptr.as_deref(), Some("c-1-2-3-4.example.net"));
    }

    #[test]
    fn observed_ip_change_marks_stored_names_stale() {
        // 4.109: the stored names belong to the stored observed
        // address. A new observed IP means they are stale; the same
        // IP (even a new source port after a re-dial) means they
        // still describe this leg.
        use super::observed_ip_changed;
        let new_ip: std::net::IpAddr = "107.77.214.66".parse().unwrap();
        assert!(
            observed_ip_changed(Some("172.56.200.102:34958"), new_ip),
            "different IP must mark the stored names stale"
        );
        assert!(
            !observed_ip_changed(Some("107.77.214.66:27525"), new_ip),
            "same IP must keep the stored names (port change is a re-dial)"
        );
        assert!(
            observed_ip_changed(None, new_ip),
            "no stored address (first pong) counts as changed"
        );
        assert!(
            observed_ip_changed(Some("not-an-address"), new_ip),
            "an unparseable stored address counts as changed"
        );
    }

    use super::AndroidPathStat;
    use super::AndroidSessionSnapshot;
    use super::PeerShareRelayStats;
    use super::SessionGrades;
    use super::SessionWakeupStats;
    use std::sync::Arc;

    /// Shared builders for the per-session grade tests below: a
    /// path stat carrying only the fields grading reads, and a
    /// connected snapshot holding a list of them.
    fn grade_test_stat(
        path_index: Option<usize>,
        leg_id: Option<u64>,
        peer_id: Option<&str>,
        rtt_ms: u64,
        in_bytes: u64,
    ) -> AndroidPathStat {
        AndroidPathStat {
            path_index,
            bind_address: None,
            kind: if peer_id.is_some() {
                "PeerRelay".to_owned()
            } else {
                "QUIC".to_owned()
            },
            active: true,
            paused: false,
            outbound_bytes: 0,
            inbound_bytes: in_bytes,
            wire_tx_bytes: None,
            wire_rx_bytes: None,
            quic_ping_frames: None,
            quic_lost_packets: None,
            quic_lost_bytes: None,
            quic_sent_packets: None,
            tcp_retrans_segments: None,
            tcp_data_segments: None,
            last_rtt_ms: rtt_ms,
            server_seen_address: None,
            network_asn_org: None,
            network_ptr_hostname: None,
            peer_id: peer_id.map(str::to_owned),
            leg_id,
            peer_device_name: None,
        }
    }

    fn grade_test_snapshot(path_stats: Vec<AndroidPathStat>) -> AndroidSessionSnapshot {
        AndroidSessionSnapshot {
            state: "connected".to_owned(),
            server_address: "example.test:443".to_owned(),
            active_transport: "QUIC".to_owned(),
            transport_count: path_stats.len() as u32,
            peer_relay_count: 0,
            accepted_peer_relay_count: 0,
            outbound_packets: 10,
            inbound_packets: 9,
            outbound_bytes: 100,
            inbound_bytes: 90,
            relay_stats: Arc::new(PeerShareRelayStats::default()),
            wakeup_stats: Arc::new(SessionWakeupStats::default()),
            connected_at_ms: 1_700_000_000_000,
            last_error: None,
            peer_share_error: None,
            path_stats,
            send_share: Default::default(),
            retransmit: Default::default(),
            prev_loss: Vec::new(),
            interception: None,
            inner_tcp: super::InnerTcpRates::default(),
        }
    }

    /// Feed `n` snapshots at a 1 s cadence: sample 0 re-baselines,
    /// the rest count. `make` builds the path list for sample `i`
    /// (cumulative counters must grow with `i`, like the live
    /// stream).
    fn feed_grade_series(
        store: &mut SessionGrades,
        n: usize,
        make: impl Fn(usize) -> Vec<AndroidPathStat>,
    ) {
        for i in 0..n {
            let snapshot = grade_test_snapshot(make(i));
            store.feed_with_dt(&snapshot, if i == 0 { 0 } else { 1_000 });
        }
    }

    #[test]
    fn session_grade_keys_are_path_identities() {
        // 4.117 slice 2: grade trackers are keyed by path identity,
        // not vec position — direct paths by supervisor index, peer
        // legs by the stable per-leg id (4.114). Two legs to one
        // peer must not share one grade state, and a renewed leg
        // (new id) must not share the old leg's.
        use super::{grade_key_for_stat, GradeKey};
        assert_eq!(
            grade_key_for_stat(&grade_test_stat(Some(0), None, None, 0, 0)),
            Some(GradeKey::Direct(0))
        );
        assert_eq!(
            grade_key_for_stat(&grade_test_stat(Some(3), None, None, 0, 0)),
            Some(GradeKey::Direct(3))
        );
        // Two legs to the same peer, different leg ids: different
        // keys — the old ordinal key (`r{peer}:{kind}:{leg}`)
        // would have merged them by position.
        let leg_a = grade_test_stat(None, Some(7), Some("abcdef12"), 0, 0);
        let leg_b = grade_test_stat(None, Some(8), Some("abcdef12"), 0, 0);
        assert_eq!(grade_key_for_stat(&leg_a), Some(GradeKey::PeerRelay(7)));
        assert_ne!(grade_key_for_stat(&leg_a), grade_key_for_stat(&leg_b));
        // The same leg republished keeps its key.
        assert_eq!(
            grade_key_for_stat(&grade_test_stat(None, Some(7), Some("abcdef12"), 0, 0)),
            Some(GradeKey::PeerRelay(7))
        );
        // No identity at all: no key, no grade.
        assert_eq!(
            grade_key_for_stat(&grade_test_stat(None, None, None, 0, 0)),
            None
        );
    }

    #[test]
    fn session_grades_feed_and_signal_build() {
        // A fresh store starts ungraded: no grade for any path
        // until its first fed sample.
        let mut store = SessionGrades::new();
        let stats = vec![
            grade_test_stat(Some(0), None, None, 40, 0),
            grade_test_stat(None, Some(7), Some("abcdef12"), 300, 0),
        ];
        assert_eq!(
            store.grades_in_order(&stats),
            vec![None, None]
        );

        // 12 samples at a 1 s cadence: the direct path (40 ms,
        // bytes moving every interval) earns a measured 100;
        // the peer leg (300 ms, no traffic) stays on the 99 prior.
        feed_grade_series(&mut store, 12, |i| {
            vec![
                grade_test_stat(Some(0), None, None, 40, 1_250_000 * i as u64),
                grade_test_stat(None, Some(7), Some("abcdef12"), 300, 0),
            ]
        });
        let grades = store.grades_in_order(&stats);
        assert_eq!(grades[0].map(|grade| grade.total), Some(100));
        assert!(!grades[0].unwrap().is_prior);
        assert_eq!(grades[1].map(|grade| grade.total), Some(99));
        assert!(grades[1].unwrap().is_prior);
        assert_eq!(grades[1].unwrap().latency_score, Some(50.0));

        // The packet path ranks on the session's grades: build the
        // signals from the same snapshot the store was fed, with
        // QUIC counters on the direct path for the loss signal and
        // TCP retransmit counters on the peer leg (4.121 slice 2:
        // 3 retrans / 103 data segments -> 3 first transmissions
        // lost per 100 sent).
        let mut signal_stats = stats.clone();
        signal_stats[0].quic_lost_packets = Some(3);
        signal_stats[0].quic_sent_packets = Some(100);
        // Both counter pairs on the direct path: QUIC wins — the
        // TCP counters would read 50 retrans / 50 first-sent
        // (100% loss), but the signal stays 3/100.
        signal_stats[0].tcp_retrans_segments = Some(50);
        signal_stats[0].tcp_data_segments = Some(100);
        signal_stats[1].tcp_retrans_segments = Some(3);
        signal_stats[1].tcp_data_segments = Some(103);
        let snapshot = Arc::new(std::sync::Mutex::new(grade_test_snapshot(signal_stats)));
        let totals = store.totals_in_order(
            &snapshot
                .lock()
                .expect("snapshot lock poisoned")
                .path_stats
                .clone(),
        );
        assert_eq!(totals, vec![Some(100), Some(99)]);
        // The retransmit window is empty here, so the recent loss
        // is unknown on both legs (never a fabricated 0) and
        // neither leg is paused.
        let signals = super::path_signals(&snapshot, &totals, 2, 1_700_000_000);
        assert_eq!(signals.len(), 2);
        // Path 0: grade 100 from the session store, RTT 40 ms from
        // the last heartbeat pong, loss 3/100 from the QUIC
        // counters.
        assert_eq!(signals[0].grade, Some(100));
        assert_eq!(signals[0].rtt_ms, Some(40));
        assert_eq!(signals[0].loss_rate, Some(0.03));
        assert_eq!(signals[0].recent_loss_rate, None);
        assert!(!signals[0].paused);
        // Path 1: grade 99 (the prior), RTT 300 ms, loss 3/100
        // from the TCP retransmit counters — unknown QUIC
        // counters, never a fabricated 0.
        assert_eq!(signals[1].grade, Some(99));
        assert_eq!(signals[1].rtt_ms, Some(300));
        assert_eq!(signals[1].loss_rate, Some(0.03));
        assert_eq!(signals[1].recent_loss_rate, None);
        assert!(!signals[1].paused);
        // A snapshot shorter than the transport set pads with the
        // all-unknown signal.
        let padded = super::path_signals(&snapshot, &totals, 3, 1_700_000_000);
        assert_eq!(padded.len(), 3);
        assert_eq!(padded[2].grade, None);
        assert_eq!(padded[2].rtt_ms, None);
        assert_eq!(padded[2].loss_rate, None);
        assert_eq!(padded[2].recent_loss_rate, None);
        assert!(!padded[2].paused);
    }

    #[test]
    fn session_grades_tcp_retransmit_loss() {
        // 4.121 slice 2: the FFI grade feed carries TCP retransmit
        // counters into the core tracker. 12 samples at 40 ms,
        // `data_segs_out` growing 1000 per interval with 10
        // retransmissions each: 110 lost / 10890 first-sent =
        // 1.01% -> loss ~90.8, total (30*100 + 20*90.8)/50 ~ 96.
        let mut store = SessionGrades::new();
        feed_grade_series(&mut store, 12, |i| {
            let mut stat = grade_test_stat(Some(0), None, None, 40, 0);
            stat.tcp_retrans_segments = Some(10 * i as u64);
            stat.tcp_data_segments = Some(1000 * i as u64);
            vec![stat]
        });
        let grade = store
            .grade_for_stat(&grade_test_stat(Some(0), None, None, 40, 0))
            .expect("TCP path should be graded");
        assert!((grade.loss_score.unwrap() - 90.8).abs() < 0.1);
        assert_eq!(grade.total, 96);
        assert!(!grade.is_prior);
        assert_eq!(grade.lost_total, 110);
        assert_eq!(grade.sent_total, 10_890);
        // The same counters through the packet path: the loss
        // signal is the cumulative retransmit rate, 110 / 10890.
        let mut signal_stats = vec![grade_test_stat(Some(0), None, None, 40, 0)];
        signal_stats[0].tcp_retrans_segments = Some(110);
        signal_stats[0].tcp_data_segments = Some(11_000);
        let snapshot = Arc::new(std::sync::Mutex::new(grade_test_snapshot(signal_stats)));
        let signals = super::path_signals(&snapshot, &[Some(96)], 1, 1_700_000_000);
        assert!((signals[0].loss_rate.unwrap() - 110.0 / 10_890.0).abs() < 1e-9);
        // Degenerate TCP counters — every data segment a
        // retransmission — have no denominator: no rate, never a
        // fabricated 0 or an infinity.
        let mut degenerate = vec![grade_test_stat(Some(0), None, None, 40, 0)];
        degenerate[0].tcp_retrans_segments = Some(100);
        degenerate[0].tcp_data_segments = Some(100);
        let snapshot = Arc::new(std::sync::Mutex::new(grade_test_snapshot(degenerate)));
        let signals = super::path_signals(&snapshot, &[Some(96)], 1, 1_700_000_000);
        assert_eq!(signals[0].loss_rate, None);
    }

    #[test]
    fn path_signals_carry_recent_loss_from_the_retransmit_window() {
        // 4.121 slice 5: the windowed recent loss reaches the
        // adaptive signals, fed from the same window the snapshot
        // JSON carries as `retransRate10s` — not from the
        // cumulative counters. A QUIC leg (no TCP window records)
        // reads None, and the pause flag rides along from the
        // snapshot's per-path state.
        let now = 1_700_000_000u64;
        let mut stats = vec![
            grade_test_stat(Some(0), None, None, 40, 0),
            grade_test_stat(None, Some(7), Some("abcdef12"), 300, 0),
        ];
        stats[0].tcp_retrans_segments = Some(110);
        stats[0].tcp_data_segments = Some(11_000);
        stats[0].quic_lost_packets = Some(3);
        stats[0].quic_sent_packets = Some(100);
        // Leg 1 is paused: the policy must see it as paused.
        stats[1].paused = true;
        let mut snapshot = grade_test_snapshot(stats);
        // Tick 1 baselines the TCP counters (no delta known yet);
        // tick 2 deltas the full counters in: 110 retrans / 11000
        // segs -> 110 / 10890 first transmissions.
        snapshot.record_loss_counters(0, now, Some((0, 0)));
        snapshot.record_loss_counters(0, now, Some((110, 11_000)));
        let snapshot = Arc::new(std::sync::Mutex::new(snapshot));
        let signals = super::path_signals(&snapshot, &[Some(96), Some(99)], 2, now);
        // Leg 0: cumulative loss is the QUIC 3/100 (QUIC wins the
        // cumulative pair), but the recent loss is the TCP window's
        // 110/10890 — the two rates measure different windows.
        assert_eq!(signals[0].loss_rate, Some(0.03));
        assert!((signals[0].recent_loss_rate.unwrap() - 110.0 / 10_890.0).abs() < 1e-9);
        assert!(!signals[0].paused);
        // Leg 1: no window records, so no recent rate — and
        // paused, so the policy never picks it as a target.
        assert_eq!(signals[1].recent_loss_rate, None);
        assert!(signals[1].paused);
    }

    #[test]
    fn inner_tcp_rates_serialize_as_fractions_or_null() {
        // 4.132: aggregate inner-TCP rates ride the snapshot as
        // fractions, null while unmeasured — never fabricated 0.
        let mut snapshot = grade_test_snapshot(vec![]);
        let json = super::snapshot_json(&mut snapshot, &[]);
        assert!(json.contains("\"innerOutRetransRate10s\":null"), "{json}");
        assert!(json.contains("\"innerInDupAckRate10s\":null"), "{json}");
        snapshot.inner_tcp = super::InnerTcpRates {
            outbound_retransmit: Some(0.025),
            inbound_retransmit: Some(0.0),
            outbound_dup_ack: None,
            inbound_dup_ack: Some(0.1),
        };
        let json = super::snapshot_json(&mut snapshot, &[]);
        assert!(json.contains("\"innerOutRetransRate10s\":0.025"), "{json}");
        assert!(json.contains("\"innerInRetransRate10s\":0"), "{json}");
        assert!(json.contains("\"innerOutDupAckRate10s\":null"), "{json}");
        assert!(json.contains("\"innerInDupAckRate10s\":0.1"), "{json}");
    }

    #[test]
    fn quic_leg_feeds_retransmit_window_and_recent_loss() {
        // 4.131: a QUIC leg's lost/sent counter deltas feed the
        // same window TCP retransmits feed, so `retransRate10s`
        // and the adaptive `recent_loss_rate` are real on QUIC
        // legs (previously always None — the UI showed
        // "— lost (10s)" forever and sustained duplication could
        // never trigger on the common case).
        let now = super::unix_now_secs();
        let mut stats = vec![
            grade_test_stat(Some(0), None, None, 40, 0),
            grade_test_stat(None, Some(7), Some("abcdef12"), 300, 0),
        ];
        stats[0].quic_lost_packets = Some(110);
        stats[0].quic_sent_packets = Some(11_000);
        let mut snapshot = grade_test_snapshot(stats);
        // Tick 1 baselines (no delta known yet): no rate, never a
        // rate against a zero base.
        snapshot.record_loss_counters(0, now, Some((100, 10_000)));
        assert_eq!(snapshot.retransmit.rates(now, 2), vec![None, None]);
        // Tick 2: delta (10 lost, 1010 sent) -> 10 / (1010 - 10)
        // first transmissions = 1%. Denominator is sent - lost,
        // mirroring TCP's first transmissions (sent includes the
        // retransmission packets), NOT the cumulative lost/sent.
        snapshot.record_loss_counters(0, now, Some((110, 11_010)));
        assert_eq!(
            snapshot.retransmit.rates(now, 2),
            vec![Some(10.0 / 1000.0), None]
        );
        // Counter reset (re-dialed QUIC connection restarts from
        // zero): saturates to a zero delta and re-baselines.
        snapshot.record_loss_counters(0, now, Some((0, 0)));
        assert_eq!(
            snapshot.retransmit.rates(now, 2),
            vec![Some(10.0 / 1000.0), None]
        );
        snapshot.record_loss_counters(0, now, Some((20, 1_020)));
        assert_eq!(
            snapshot.retransmit.rates(now, 2),
            vec![Some(30.0 / 2000.0), None]
        );
        // The snapshot JSON carries the QUIC leg's windowed rate
        // and the peer leg's stable id (4.131 graph keying);
        // the direct leg's peerLegId is null.
        let json = super::snapshot_json(&mut snapshot, &[]);
        assert!(
            json.contains("\"retransRate10s\":0.015"),
            "QUIC windowed rate missing or wrong (30/2000): {json}"
        );
        assert!(
            json.contains("\"peerLegId\":7"),
            "peer leg id missing from snapshot JSON: {json}"
        );
        assert!(
            json.contains("\"peerLegId\":null"),
            "direct leg peerLegId should be null: {json}"
        );
        // The adaptive signal reads the same window: recent loss
        // is real on the QUIC leg now.
        let snapshot = Arc::new(std::sync::Mutex::new(snapshot));
        let signals = super::path_signals(&snapshot, &[Some(96), Some(99)], 2, now);
        assert_eq!(signals[0].recent_loss_rate, Some(30.0 / 2000.0));
        assert_eq!(signals[1].recent_loss_rate, None);
    }

    #[test]
    fn session_grades_isolated_across_sessions() {
        // 4.117 slice 2: grades live on the session handle, so a
        // grade computed on session A must never appear on session
        // B — the two stores are independent by construction (no
        // process global). One store per session, fed the same
        // path identities with different samples.
        let mut session_a = SessionGrades::new();
        let mut session_b = SessionGrades::new();
        let direct = |rtt_ms: u64, bytes: u64| {
            grade_test_stat(Some(0), None, None, rtt_ms, bytes)
        };
        feed_grade_series(&mut session_a, 12, |i| {
            vec![direct(40, 1_250_000 * i as u64)]
        });
        feed_grade_series(&mut session_b, 12, |_i| {
            vec![
                direct(400, 0),
                grade_test_stat(None, Some(7), Some("abcdef12"), 300, 0),
            ]
        });
        // A: healthy direct path, measured 100. B: the same path
        // index, but high RTT and no traffic — the 99 prior, with
        // the honest thin latency (~16.7) underneath.
        let grade_a = session_a
            .grade_for_stat(&direct(40, 0))
            .expect("session A direct path should be graded");
        assert_eq!(grade_a.total, 100);
        assert!(!grade_a.is_prior);
        let grade_b = session_b
            .grade_for_stat(&direct(400, 0))
            .expect("session B direct path should be graded");
        assert_eq!(grade_b.total, 99);
        assert!(grade_b.is_prior);
        assert!(grade_b.latency_score.unwrap() < 17.0);
        // B's peer leg never appears on A.
        let peer = grade_test_stat(None, Some(7), Some("abcdef12"), 300, 0);
        assert!(session_b.grade_for_stat(&peer).is_some());
        assert!(session_a.grade_for_stat(&peer).is_none());
    }

    #[test]
    fn renewed_peer_leg_starts_ungraded() {
        // 4.114 extended to grades (4.117 slice 2): a renewed leg
        // gets a NEW leg id, so it starts ungraded — it never
        // inherits the old leg's grade, even when it lands on the
        // same vec position (the v371 finding: a renewed Wi-Fi leg
        // must not show the cellular leg's grade).
        let mut store = SessionGrades::new();
        let direct = |i: usize| {
            grade_test_stat(Some(0), None, None, 40, 1_250_000 * i as u64)
        };
        let leg = |leg_id: u64, i: usize| {
            grade_test_stat(None, Some(leg_id), Some("abcdef12"), 300, 1_250_000 * i as u64)
        };
        // 12 samples: the old leg (id 7, 300 ms + traffic) earns a
        // measured 70 — latency 50, bandwidth 100 — and the direct
        // path a measured 100.
        feed_grade_series(&mut store, 12, |i| vec![direct(i), leg(7, i)]);
        let old_leg = leg(7, 11);
        let old_grade = store
            .grade_for_stat(&old_leg)
            .expect("old leg should be graded");
        assert_eq!(old_grade.total, 70);
        assert!(!old_grade.is_prior);
        assert_eq!(
            store
                .grade_for_stat(&direct(11))
                .map(|grade| grade.total),
            Some(100)
        );

        // Renewal: leg 7 is replaced by leg 8 on the same vec
        // position. Before its first fed sample it has no grade.
        let new_leg = leg(8, 0);
        assert!(store.grade_for_stat(&new_leg).is_none());
        let renewed = grade_test_snapshot(vec![direct(12), new_leg]);
        store.feed_with_dt(&renewed, 1_000);
        // One sample only re-baselines: the new leg grades the 99
        // prior, not the old leg's measured 70.
        let new_grade = store
            .grade_for_stat(&renewed.path_stats[1])
            .expect("renewed leg should grade after one sample");
        assert_eq!(new_grade.total, 99);
        assert!(new_grade.is_prior);
        // The renewed snapshot's grades carry the new leg's prior
        // and the direct path's unchanged 100 — the old 70 appears
        // nowhere in the live path list.
        assert_eq!(
            store
                .grades_in_order(&renewed.path_stats)
                .iter()
                .map(|grade| grade.map(|grade| grade.total))
                .collect::<Vec<_>>(),
            vec![Some(100), Some(99)]
        );
    }

    #[test]
    fn snapshot_json_carries_per_path_grades() {
        use bonded_core::grade::PathSample;
        // A measured grade from the core function: 12 samples at
        // 40 ms with bytes moving every interval — latency 100,
        // bandwidth 100, total 100.
        let samples: Vec<PathSample> = (0..12)
            .map(|i| PathSample {
                dt_ms: if i == 0 { 0 } else { 1_000 },
                rtt_ms: 40,
                active: true,
                quic_ping_frames: None,
                quic_lost_packets: None,
                quic_sent_packets: None,
                tcp_retrans_segments: None,
                tcp_data_segments: None,
                inbound_bytes: 1_250_000 * i,
                outbound_bytes: 0,
            })
            .collect();
        let grade = bonded_core::grade::grade_path_detailed(&samples)
            .expect("samples should grade");
        assert_eq!(grade.total, 100);
        let mut snapshot = grade_test_snapshot(vec![
            grade_test_stat(Some(0), None, None, 40, 0),
            grade_test_stat(None, Some(7), Some("abcdef12"), 300, 0),
        ]);
        let json = super::snapshot_json(&mut snapshot, &[Some(grade), None]);
        assert!(
            json.contains(
                "\"grade\":{\"total\":100,\"letter\":\"A\",\"latencyScore\":100,\
                \"stabilityScore\":null,\"lossScore\":null,\"bandwidthScore\":100,\
                \"isPrior\":false,\"sampledMs\":11000,\"sampleCount\":11"
            ),
            "grade object missing or wrong: {json}"
        );
        assert!(
            json.contains("\"grade\":null"),
            "ungraded path should carry a null grade: {json}"
        );
        // Existing fields are untouched.
        assert!(
            json.contains("\"peerDeviceName\":null"),
            "existing path fields missing: {json}"
        );
    }

    // ── Send share (4.120) ──────────────────────────────────────────

    #[test]
    fn send_share_window_empty_is_all_none() {
        use super::SendShareWindow;
        let mut window = SendShareWindow::default();
        assert_eq!(window.shares(1_000, 2), vec![None, None]);
    }

    #[test]
    fn send_share_window_single_leg_is_100() {
        use super::SendShareWindow;
        let mut window = SendShareWindow::default();
        window.record(1_000, 500, &[0]);
        assert_eq!(window.shares(1_000, 1), vec![Some(100)]);
    }

    #[test]
    fn send_share_window_two_leg_split() {
        use super::SendShareWindow;
        let mut window = SendShareWindow::default();
        window.record(1_000, 700, &[0]);
        window.record(1_000, 300, &[1]);
        assert_eq!(window.shares(1_000, 2), vec![Some(70), Some(30)]);
    }

    #[test]
    fn send_share_window_redundant_counts_session_once() {
        use super::SendShareWindow;
        let mut window = SendShareWindow::default();
        // One packet, copied on both legs: the session total is
        // 100 (counted once) while each leg carries 100.
        window.record(1_000, 100, &[0, 1]);
        assert_eq!(window.shares(1_000, 2), vec![Some(100), Some(100)]);
        // Mixed: 100 redundant + 100 on leg 0 only -> session
        // 200, leg 0 200, leg 1 100.
        window.record(1_000, 100, &[0]);
        assert_eq!(window.shares(1_000, 2), vec![Some(100), Some(50)]);
    }

    #[test]
    fn send_share_window_failed_send_never_recorded() {
        use super::SendShareWindow;
        let mut window = SendShareWindow::default();
        // A packet nobody carried contributes nothing — neither
        // to the session total nor to any leg.
        window.record(1_000, 500, &[]);
        assert_eq!(window.shares(1_000, 2), vec![None, None]);
        window.record(1_000, 100, &[0]);
        assert_eq!(window.shares(1_000, 2), vec![Some(100), Some(0)]);
        window.record(1_000, 500, &[]);
        assert_eq!(window.shares(1_000, 2), vec![Some(100), Some(0)]);
    }

    #[test]
    fn send_share_window_prunes_buckets_older_than_10s() {
        use super::SendShareWindow;
        let mut window = SendShareWindow::default();
        window.record(1_000, 700, &[0]);
        window.record(1_005, 300, &[1]);
        // At t=1009 both seconds are inside the 10 s window.
        assert_eq!(window.shares(1_009, 2), vec![Some(70), Some(30)]);
        // At t=1010 the t=1000 bucket is exactly 10 s old and
        // leaves the window; the t=1005 bucket stays.
        assert_eq!(window.shares(1_010, 2), vec![Some(0), Some(100)]);
        // At t=1015 the t=1005 bucket is 10 s old too: the
        // window is empty and every share is None again.
        assert_eq!(window.shares(1_015, 2), vec![None, None]);
    }

    #[test]
    fn send_share_window_reset_clears() {
        use super::SendShareWindow;
        let mut window = SendShareWindow::default();
        window.record(1_000, 700, &[0]);
        window.record(1_000, 300, &[1]);
        assert_eq!(window.shares(1_000, 2), vec![Some(70), Some(30)]);
        window.reset();
        assert_eq!(window.shares(1_000, 2), vec![None, None]);
    }

    #[test]
    fn snapshot_json_carries_sent_share_10s() {
        use super::unix_now_secs;
        // Fed with the live clock (the window is stamped in
        // whole seconds and snapshot_json reads it at build
        // time, so a record made now is inside the window).
        let now = unix_now_secs();
        let mut snapshot = grade_test_snapshot(vec![
            grade_test_stat(Some(0), None, None, 40, 0),
            grade_test_stat(None, Some(7), Some("abcdef12"), 300, 0),
        ]);
        snapshot.send_share.record(now, 700, &[0]);
        snapshot.send_share.record(now, 300, &[1]);
        let json = super::snapshot_json(&mut snapshot, &[]);
        assert!(
            json.contains("\"sentShare10s\":70"),
            "leg 0 share missing or wrong: {json}"
        );
        assert!(
            json.contains("\"sentShare10s\":30"),
            "leg 1 share missing or wrong: {json}"
        );
        // Idle: a fresh window serializes explicit nulls, never
        // an invented share.
        let mut idle = grade_test_snapshot(vec![
            grade_test_stat(Some(0), None, None, 40, 0),
            grade_test_stat(None, Some(7), Some("abcdef12"), 300, 0),
        ]);
        let idle_json = super::snapshot_json(&mut idle, &[]);
        assert_eq!(
            idle_json.matches("\"sentShare10s\":null").count(),
            2,
            "idle paths should carry null shares: {idle_json}"
        );
    }

    #[test]
    fn snapshot_json_carries_sent_share_100_on_both_legs_under_sustained_duplication() {
        // 4.121 slice 5 (extends the 4.120 snapshot test): a flow
        // in sustained duplication fans out to its home leg and
        // the healthy alternative, so the send-share window counts
        // the packet once for the session and once per carrying
        // leg — both legs read 100, exactly as for a Redundant
        // fan-out. The pin comes from the real adaptive table, fed
        // with recent-loss signals, not from a hand-built list.
        use bonded_core::adaptive::AdaptiveFlowTable;
        use bonded_core::traffic_mode::{PathSignal, TrafficMode, TrafficModeEngine};
        use super::unix_now_secs;
        let engine = TrafficModeEngine {
            default_mode: TrafficMode::Adaptive,
            rules: vec![],
            ..Default::default()
        };
        let signals = vec![
            PathSignal {
                grade: Some(90),
                rtt_ms: Some(20),
                loss_rate: Some(0.01),
                recent_loss_rate: Some(0.06),
                paused: false,
            },
            PathSignal {
                grade: Some(80),
                rtt_ms: Some(40),
                loss_rate: Some(0.02),
                recent_loss_rate: Some(0.01),
                paused: false,
            },
        ];
        let mut table = AdaptiveFlowTable::new();
        let packet = mp_udp_packet(51000, b"sustained-dup");
        // First packet above ON only counts; the second enters
        // sustained duplication on [0, 1].
        let first = table.pin_for_packet(&engine, &packet, 2, 0, &signals, 1_000);
        assert!(!first.duplicate);
        let pin = table.pin_for_packet(&engine, &packet, 2, 0, &signals, 2_000);
        assert_eq!(pin.candidates, vec![0, 1]);
        assert!(pin.duplicate, "the lossy leg must duplicate, got {pin:?}");

        // The send loop records the packet once per carrying leg
        // (the fan-out's sent_indices) and once for the session.
        let now = unix_now_secs();
        let mut snapshot = grade_test_snapshot(vec![
            grade_test_stat(Some(0), None, None, 40, 0),
            grade_test_stat(None, Some(7), Some("abcdef12"), 300, 0),
        ]);
        snapshot
            .send_share
            .record(now, packet.len() as u64, &pin.candidates);
        let json = super::snapshot_json(&mut snapshot, &[]);
        assert_eq!(
            json.matches("\"sentShare10s\":100").count(),
            2,
            "both duplicated legs must read 100% sent share: {json}"
        );
    }

    // ── Retransmit window (4.121 slice 3; core type since
    // 4.122 slice 1) ──────────────────────────────────────────
    // Single-leg window behavior (empty, all-retransmit,
    // pruning, reset, out-of-order stamps) is tested with the
    // core type in `bonded_core::loss_window`; these tests pin
    // the wrapper's per-path fan-out only.

    #[test]
    fn retransmit_window_empty_is_all_none() {
        use super::RetransmitWindow;
        let mut window = RetransmitWindow::default();
        assert_eq!(window.rates(1_000, 2), vec![None, None]);
    }

    #[test]
    fn retransmit_window_known_deltas_give_expected_rate() {
        use super::RetransmitWindow;
        let mut window = RetransmitWindow::default();
        // Leg 0: 25 retransmitted of 1025 sent -> 25 first
        // transmissions short of 1025, rate 25/1000.
        window.record(1_000, 0, 25, 1_025);
        // Leg 1: traffic, no retransmits -> exactly 0.
        window.record(1_000, 1, 0, 500);
        // Leg 2 never records -> None.
        assert_eq!(
            window.rates(1_000, 3),
            vec![Some(25.0 / 1000.0), Some(0.0), None]
        );
        // A second tick in the same window adds to the sums:
        // leg 0 now 50 retransmitted of 2050 sent -> 50/2000.
        window.record(1_001, 0, 25, 1_025);
        assert_eq!(
            window.rates(1_001, 3),
            vec![Some(50.0 / 2000.0), Some(0.0), None]
        );
    }

    #[test]
    fn retransmit_window_sparse_index_and_reset() {
        use super::RetransmitWindow;
        let mut window = RetransmitWindow::default();
        // Recording only for leg 2 leaves the gap legs (0, 1)
        // with empty windows: they read None, never a
        // fabricated 0.
        window.record(1_000, 2, 25, 1_025);
        assert_eq!(
            window.rates(1_000, 3),
            vec![None, None, Some(25.0 / 1000.0)]
        );
        // A zero-traffic tick for a new leg records nothing.
        window.record(1_000, 0, 0, 0);
        assert_eq!(
            window.rates(1_000, 3),
            vec![None, None, Some(25.0 / 1000.0)]
        );
        window.reset();
        assert_eq!(window.rates(1_000, 3), vec![None, None, None]);
    }

    #[test]
    fn record_loss_counters_baselines_deltas_and_rebaselines() {
        use super::unix_now_secs;
        let now = unix_now_secs();
        let mut snapshot = grade_test_snapshot(vec![
            grade_test_stat(Some(0), None, None, 40, 0),
            grade_test_stat(Some(1), None, None, 40, 0),
        ]);
        // First tick only baselines: no delta known yet, so no
        // rate — never a rate computed against a zero base.
        snapshot.record_loss_counters(0, now, Some((100, 10_000)));
        snapshot.record_loss_counters(1, now, Some((0, 500)));
        assert_eq!(snapshot.retransmit.rates(now, 2), vec![None, None]);
        // Second tick: leg 0 grew by (10, 1010) -> 10 first
        // transmissions short of 1010, rate 10/1000; leg 1 grew
        // by (0, 500) -> 0.
        snapshot.record_loss_counters(0, now, Some((110, 11_010)));
        snapshot.record_loss_counters(1, now, Some((0, 1_000)));
        assert_eq!(
            snapshot.retransmit.rates(now, 2),
            vec![Some(10.0 / 1000.0), Some(0.0)]
        );
        // Counter reset (re-dial restarts from zero): the drop
        // saturates to a zero delta and re-baselines — no
        // negative rate, and the old base cannot leak into the
        // next tick's delta.
        snapshot.record_loss_counters(0, now, Some((0, 0)));
        assert_eq!(
            snapshot.retransmit.rates(now, 2),
            vec![Some(10.0 / 1000.0), Some(0.0)]
        );
        snapshot.record_loss_counters(0, now, Some((20, 1_020)));
        assert_eq!(
            snapshot.retransmit.rates(now, 2),
            vec![Some(30.0 / 2000.0), Some(0.0)]
        );
        // Unmeasured (WireGuard leg, or the kernel stops exposing
        // the counters) clears the baseline: a later measurement
        // baselines again instead of deltas against the stale
        // base.
        snapshot.record_loss_counters(0, now, None);
        snapshot.record_loss_counters(0, now, Some((1_000, 100_000)));
        assert_eq!(
            snapshot.retransmit.rates(now, 2),
            vec![Some(30.0 / 2000.0), Some(0.0)]
        );
        snapshot.record_loss_counters(0, now, Some((1_010, 101_010)));
        assert_eq!(
            snapshot.retransmit.rates(now, 2),
            vec![Some(40.0 / 3000.0), Some(0.0)]
        );
    }

    #[test]
    fn snapshot_json_carries_tcp_retrans_fields() {
        use super::unix_now_secs;
        // Fed with the live clock (the window is stamped in
        // whole seconds and snapshot_json reads it at build
        // time, so a record made now is inside the window).
        let now = unix_now_secs();
        let mut snapshot = grade_test_snapshot(vec![
            grade_test_stat(Some(0), None, None, 40, 0),
            grade_test_stat(None, Some(7), Some("abcdef12"), 300, 0),
        ]);
        snapshot.path_stats[0].tcp_retrans_segments = Some(110);
        snapshot.path_stats[0].tcp_data_segments = Some(11_010);
        snapshot.record_loss_counters(0, now, Some((100, 10_000)));
        snapshot.record_loss_counters(0, now, Some((110, 11_010)));
        let json = super::snapshot_json(&mut snapshot, &[]);
        assert!(
            json.contains("\"tcpRetransSegments\":110"),
            "cumulative retrans count missing or wrong: {json}"
        );
        assert!(
            json.contains("\"tcpDataSegments\":11010"),
            "cumulative data segments missing or wrong: {json}"
        );
        assert!(
            json.contains("\"retransRate10s\":0.01"),
            "windowed retransmit rate missing or wrong (10/1000): {json}"
        );
        // Idle / unmeasured: a fresh window and None counters
        // serialize explicit nulls, never an invented rate.
        let mut idle = grade_test_snapshot(vec![
            grade_test_stat(Some(0), None, None, 40, 0),
            grade_test_stat(None, Some(7), Some("abcdef12"), 300, 0),
        ]);
        let idle_json = super::snapshot_json(&mut idle, &[]);
        assert_eq!(
            idle_json.matches("\"tcpRetransSegments\":null").count(),
            2,
            "idle paths should carry null retrans counts: {idle_json}"
        );
        assert_eq!(
            idle_json.matches("\"tcpDataSegments\":null").count(),
            2,
            "idle paths should carry null data segments: {idle_json}"
        );
        assert_eq!(
            idle_json.matches("\"retransRate10s\":null").count(),
            2,
            "idle paths should carry null retrans rates: {idle_json}"
        );
    }

    #[test]
    fn note_outbound_sent_feeds_only_successful_sends() {
        use super::{AndroidSessionSink, SessionGrades, SessionWakeupStats};
        use bonded_client::session_runtime::SessionLoopSink;
        use std::collections::VecDeque;
        use std::sync::{Arc, Mutex};
        // The sink level: `note_outbound_sent` feeds the window
        // exactly the `sent_indices` it is given, and a
        // send that reached no path (empty indices) records
        // nothing — the session total in the window stays the
        // bytes actually sent, so the shares keep summing to
        // ~100%.
        let snapshot = Arc::new(Mutex::new(grade_test_snapshot(vec![
            grade_test_stat(Some(0), None, None, 40, 0),
            grade_test_stat(Some(1), None, None, 40, 0),
        ])));
        let sink = AndroidSessionSink {
            snapshot: Arc::clone(&snapshot),
            grades: Arc::new(Mutex::new(SessionGrades::new())),
            inbound_queue: Arc::new(Mutex::new(VecDeque::new())),
            wakeup_stats: Arc::new(SessionWakeupStats::default()),
        };
        sink.note_outbound_sent(700, &[0]);
        sink.note_outbound_sent(300, &[1]);
        sink.note_outbound_sent(999, &[]);
        let shares = snapshot
            .lock()
            .expect("snapshot lock poisoned")
            .send_share
            .shares(super::unix_now_secs(), 2);
        assert_eq!(shares, vec![Some(70), Some(30)]);
        // A redundant copy credits both legs but the session
        // total once: 700+300+1000 = 2000 session, leg 0 1700,
        // leg 1 1300.
        sink.note_outbound_sent(1_000, &[0, 1]);
        let shares = snapshot
            .lock()
            .expect("snapshot lock poisoned")
            .send_share
            .shares(super::unix_now_secs(), 2);
        assert_eq!(shares, vec![Some(85), Some(65)]);
    }

    use super::{
        bonded_ffi_api_version, decode_frame_metadata, establish_naive_tcp_session,
        get_session_snapshot_json, poll_inbound_packet, queue_outbound_packet, start_session,
        stop_session,
    };
    use bonded_client::ClientTransport;
    use bonded_client::pairing::complete_pairing_session_binding;
    use bonded_client::session_runtime::SessionStartConfig;
    use bonded_core::auth::{create_auth_challenge, verify_auth_challenge};
    use bonded_core::session::{
        SessionFrame, SessionHeader, FLAG_MULTIPATH_RECV, FLAG_PING, FLAG_PONG,
    };
    use bonded_core::transport::{NaiveTcpTransport, Transport};
    use bytes::Bytes;
    use serde_json::json;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};

    pub(crate) fn temp_dir_path(name: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be valid")
            .as_nanos();
        std::env::temp_dir().join(format!("bonded-ffi-{name}-{stamp}"))
    }

    async fn handshake_server_connection(
        stream: TcpStream,
        expected_public_key: Option<&str>,
        expected_invite_token: &str,
    ) -> (String, TcpStream) {
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);

        let mut hello_line = String::new();
        reader
            .read_line(&mut hello_line)
            .await
            .expect("hello should be readable");
        let hello: serde_json::Value =
            serde_json::from_str(hello_line.trim_end()).expect("hello should parse");
        let public_key = hello["public_key_b64"]
            .as_str()
            .expect("public key should exist")
            .to_owned();
        if let Some(expected) = expected_public_key {
            assert_eq!(public_key, expected);
            assert_eq!(hello["invite_token"].as_str().unwrap_or_default(), "");
        } else {
            assert_eq!(
                hello["invite_token"].as_str().unwrap_or_default(),
                expected_invite_token
            );
        }

        let challenge_b64 = create_auth_challenge();
        let challenge = json!({ "challenge_b64": challenge_b64 });
        write_half
            .write_all(format!("{}\n", challenge).as_bytes())
            .await
            .expect("challenge should be written");

        let mut proof_line = String::new();
        reader
            .read_line(&mut proof_line)
            .await
            .expect("proof should be readable");
        let proof: serde_json::Value =
            serde_json::from_str(proof_line.trim_end()).expect("proof should parse");
        let signature_b64 = proof["signature_b64"]
            .as_str()
            .expect("signature should exist");
        verify_auth_challenge(&public_key, &challenge_b64, signature_b64)
            .expect("signature should verify");

        write_half
            .write_all(b"{\"status\":\"ok\"}\n")
            .await
            .expect("result should be written");

        let stream = reader
            .into_inner()
            .reunite(write_half)
            .expect("stream should reunite");
        (public_key, stream)
    }

    #[test]
    fn ffi_api_version_is_stable() {
        assert_eq!(bonded_ffi_api_version(), 1);
    }

    #[test]
    fn decode_frame_metadata_reads_session_headers() {
        let frame = SessionFrame {
            header: SessionHeader {
                connection_id: 42,
                sequence: 9,
                flags: 7,
            },
            payload: b"hello".to_vec().into(),
        };

        let decoded = decode_frame_metadata(&frame.encode()).expect("decode should succeed");
        assert_eq!(decoded.connection_id, 42);
        assert_eq!(decoded.sequence, 9);
        assert_eq!(decoded.flags, 7);
        assert_eq!(decoded.payload_len, 5);
    }

    #[test]
    fn decode_frame_metadata_rejects_short_buffers() {
        let result = decode_frame_metadata(b"tiny");
        assert!(result.is_err());
    }

    /// The session tests drive a process-global session slot; serialize
    /// them so they cannot interleave workers and snapshots. (The
    /// grade tests no longer need it: since 4.117 slice 2 the grades
    /// live on the session handle, so the per-session grade tests
    /// use local `SessionGrades` stores with nothing shared to race.)
    static SESSION_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    pub(crate) fn session_test_lock() -> std::sync::MutexGuard<'static, ()> {
        SESSION_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[test]
    fn android_session_runtime_can_pair_and_exchange_packets() {
        let _guard = session_test_lock();
        let runtime = tokio::runtime::Runtime::new().expect("runtime should build");
        let storage_dir = temp_dir_path("android-session-runtime");
        fs::create_dir_all(&storage_dir).expect("storage dir should be created");

        let listener = runtime
            .block_on(TcpListener::bind("127.0.0.1:0"))
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should resolve");

        let server_task = runtime.spawn(async move {
            let (pair_stream, _) = listener.accept().await.expect("pair accept should succeed");
            let (public_key, pair_stream) =
                handshake_server_connection(pair_stream, None, "android-invite").await;
            // The redeem flow completes the server's session binding with a
            // PING/PONG exchange after authentication; answer it the way the
            // real server does.
            let mut pair_transport = NaiveTcpTransport::from_stream(pair_stream);
            let ping = pair_transport
                .recv()
                .await
                .expect("pairing ping should arrive");
            assert!(
                ping.header.flags & FLAG_PING != 0,
                "expected PING as the pairing session's first frame"
            );
            pair_transport
                .send(SessionFrame {
                    header: SessionHeader {
                        connection_id: 7,
                        sequence: 0,
                        flags: FLAG_PONG,
                    },
                    payload: Bytes::new(),
                })
                .await
                .expect("pairing pong should send");

            // The session-start identity gate opens a TLS connection
            // to the bootstrap endpoint before any path is
            // established. This plaintext test server cannot serve
            // it, so accept and drop it; the gate fails with EOF and
            // the worker continues with per-path verification. The
            // gate runs over the default route, so it arrives from
            // 127.0.0.1 (not the session's 127.0.0.2 bind address)
            // and must be consumed before the session accept below.
            let (gate_stream, _) = listener
                .accept()
                .await
                .expect("identity gate accept should succeed");
            drop(gate_stream);

            let (session_stream, session_peer_addr) = listener
                .accept()
                .await
                .expect("session accept should succeed");
            assert_eq!(session_peer_addr.ip().to_string(), "127.0.0.2");
            let (_, session_stream) =
                handshake_server_connection(session_stream, Some(&public_key), "").await;
            let mut transport = NaiveTcpTransport::from_stream(session_stream);
            // The session runtime completes server-side session binding with
            // a PING/PONG discovery exchange on each path before any data
            // flows; answer it the way the real server does.
            let discovery_ping = transport
                .recv()
                .await
                .expect("session discovery ping should arrive");
            assert!(
                discovery_ping.header.flags & FLAG_PING != 0,
                "expected PING as the session's first frame"
            );
            transport
                .send(SessionFrame {
                    header: SessionHeader {
                        connection_id: 3,
                        sequence: discovery_ping.header.sequence,
                        flags: FLAG_PONG,
                    },
                    payload: Bytes::new(),
                })
                .await
                .expect("session discovery pong should send");
            let frame = transport.recv().await.expect("session frame should arrive");
            transport.send(frame).await.expect("echo should send");
        });

        // The production redeem entry dials via establish_transport_paths
        // (the configured session protocols, wss first); against this
        // plaintext test server, dial the naive path directly and then run
        // the same pairing session-binding exchange the redeem performs
        // once its transport is up.
        let mut pair_config = SessionStartConfig::base_client_config(
            &addr.to_string(),
            "",
            "server-pub",
            &storage_dir,
            "",
        );
        pair_config.client.invite_token = "android-invite".to_owned();
        runtime
            .block_on(async {
                let pair_stream = establish_naive_tcp_session(&pair_config)
                    .await
                    .expect("pairing connection should establish");
                let mut pair_transport =
                    ClientTransport::NaiveTcp(NaiveTcpTransport::from_stream(pair_stream));
                complete_pairing_session_binding(&mut pair_transport)
                    .await
                    .expect("pairing session binding should complete");
            });

        start_session(
            &addr.to_string(),
            "",
            "server-pub",
            "naive_tcp",
            1,
            "[\"127.0.0.2\"]",
            false,
            "",
            "",
            4,
            0,
            false,
            900,
            0,
            storage_dir.to_string_lossy().as_ref(),
            false,
            "[]",
            "{}",
            "Pixel 7a",
        )
        .expect("android session should start");

        let connected = (0..20).any(|_| {
            std::thread::sleep(Duration::from_millis(100));
            get_session_snapshot_json()
                .map(|snapshot| snapshot.contains("\"state\":\"connected\""))
                .unwrap_or(false)
        });
        assert!(connected, "session should report connected state");

        queue_outbound_packet(b"android-smoke".to_vec());

        let echoed = (0..30)
            .find_map(|_| {
                std::thread::sleep(Duration::from_millis(100));
                poll_inbound_packet()
            })
            .expect("inbound packet should be echoed back");
        assert_eq!(echoed, b"android-smoke");

        stop_session();
        runtime
            .block_on(server_task)
            .expect("server task should join");
        let _ = fs::remove_dir_all(storage_dir);
    }

    /// 4.95: the same pair-and-exchange flow as
    /// `android_session_runtime_can_pair_and_exchange_packets`, driven
    /// entirely through the desktop C-ABI (`bonded_session_start` /
    /// `bonded_session_snapshot` / `bonded_tun_handle_outbound` /
    /// `bonded_tun_poll_inbound` / `bonded_session_stop`). The
    /// pairing itself still uses the internal harness (the production
    /// redeem dials wss, which the plaintext test server cannot
    /// serve). Peer sharing is enabled in the JSON config to prove
    /// the peer-share keys flow through the C boundary, and the
    /// snapshot is asserted to carry the `relayedPeers` array the
    /// desktop shell reads for the Relayed card.
    #[test]
    fn desktop_c_abi_session_lifecycle() {
        use std::ffi::CString;

        use super::desktop::BONDED_ERR_BUFFER_TOO_SMALL;
        use super::desktop::BONDED_OK;
        use super::desktop::bonded_session_snapshot;
        use super::desktop::bonded_session_start;
        use super::desktop::bonded_session_stop;
        use super::desktop::bonded_tun_handle_outbound;
        use super::desktop::bonded_tun_poll_inbound;

        let _guard = session_test_lock();
        let runtime = tokio::runtime::Runtime::new().expect("runtime should build");
        let storage_dir = temp_dir_path("desktop-c-abi-session");
        fs::create_dir_all(&storage_dir).expect("storage dir should be created");

        let listener = runtime
            .block_on(TcpListener::bind("127.0.0.1:0"))
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should resolve");

        let server_task = runtime.spawn(async move {
            let (pair_stream, _) = listener.accept().await.expect("pair accept should succeed");
            let (public_key, pair_stream) =
                handshake_server_connection(pair_stream, None, "android-invite").await;
            let mut pair_transport = NaiveTcpTransport::from_stream(pair_stream);
            let ping = pair_transport
                .recv()
                .await
                .expect("pairing ping should arrive");
            assert!(
                ping.header.flags & FLAG_PING != 0,
                "expected PING as the pairing session's first frame"
            );
            pair_transport
                .send(SessionFrame {
                    header: SessionHeader {
                        connection_id: 7,
                        sequence: 0,
                        flags: FLAG_PONG,
                    },
                    payload: Bytes::new(),
                })
                .await
                .expect("pairing pong should send");

            // The session-start identity gate opens a TLS connection
            // to the bootstrap endpoint before any path is
            // established. This plaintext test server cannot serve
            // it, so accept and drop it; the gate fails with EOF and
            // the worker continues with per-path verification. The
            // gate runs over the default route, so it arrives from
            // 127.0.0.1 (not the session's 127.0.0.2 bind address)
            // and must be consumed before the session accept below.
            let (gate_stream, _) = listener
                .accept()
                .await
                .expect("identity gate accept should succeed");
            drop(gate_stream);

            let (session_stream, session_peer_addr) = listener
                .accept()
                .await
                .expect("session accept should succeed");
            assert_eq!(session_peer_addr.ip().to_string(), "127.0.0.2");
            let (_, session_stream) =
                handshake_server_connection(session_stream, Some(&public_key), "").await;
            let mut transport = NaiveTcpTransport::from_stream(session_stream);
            let discovery_ping = transport
                .recv()
                .await
                .expect("session discovery ping should arrive");
            assert!(
                discovery_ping.header.flags & FLAG_PING != 0,
                "expected PING as the session's first frame"
            );
            transport
                .send(SessionFrame {
                    header: SessionHeader {
                        connection_id: 3,
                        sequence: discovery_ping.header.sequence,
                        flags: FLAG_PONG,
                    },
                    payload: Bytes::new(),
                })
                .await
                .expect("session discovery pong should send");
            let frame = transport.recv().await.expect("session frame should arrive");
            transport.send(frame).await.expect("echo should send");
        });

        let mut pair_config = SessionStartConfig::base_client_config(
            &addr.to_string(),
            "",
            "server-pub",
            &storage_dir,
            "",
        );
        pair_config.client.invite_token = "android-invite".to_owned();
        runtime
            .block_on(async {
                let pair_stream = establish_naive_tcp_session(&pair_config)
                    .await
                    .expect("pairing connection should establish");
                let mut pair_transport =
                    ClientTransport::NaiveTcp(NaiveTcpTransport::from_stream(pair_stream));
                complete_pairing_session_binding(&mut pair_transport)
                    .await
                    .expect("pairing session binding should complete");
            });

        // Start the session through the C-ABI, with peer sharing on.
        let config_json = format!(
            r#"{{
                "serverAddress": "{addr}",
                "resolvedServerAddress": "",
                "serverPublicKey": "server-pub",
                "protocols": "naive_tcp",
                "pathCount": 1,
                "bindAddresses": ["127.0.0.2"],
                "cellularBindAddresses": [],
                "peerShareEnabled": true,
                "peerShareBindAddress": "",
                "peerShareAdvertiseIp": "",
                "peerShareMaxConsumers": 4,
                "peerShareRelayBandwidthKbps": 0,
                "diagnosticsUploadEnabled": false,
                "diagnosticsUploadPeriodSecs": 900,
                "appVersionCode": 0,
                "storageDir": "{}",
                "batterySaver": false,
                "trafficRules": {{}}
            }}"#,
            storage_dir.to_string_lossy(),
        );
        let config_c = CString::new(config_json).expect("config should be a CString");
        assert_eq!(
            bonded_session_start(config_c.as_ptr()),
            BONDED_OK,
            "C-ABI session start should succeed"
        );

        // Wait for connected, reading the snapshot through the C-ABI
        // and asserting the peer-share surface is present.
        let mut snapshot_buf = vec![0u8; 8192];
        let mut snapshot_json = String::new();
        let connected = (0..20).any(|_| {
            std::thread::sleep(Duration::from_millis(100));
            let len = bonded_session_snapshot(
                snapshot_buf.as_mut_ptr() as *mut std::os::raw::c_char,
                snapshot_buf.len(),
            );
            if len > 0 {
                snapshot_json =
                    String::from_utf8(snapshot_buf[..len as usize].to_vec())
                        .expect("snapshot should be UTF-8");
                snapshot_json.contains("\"state\":\"connected\"")
            } else {
                false
            }
        });
        assert!(connected, "C-ABI session should report connected state");
        assert!(
            snapshot_json.contains("\"relayedPeers\""),
            "snapshot should carry relayedPeers: {snapshot_json}"
        );
        assert!(
            snapshot_json.contains("\"paths\""),
            "snapshot should carry paths: {snapshot_json}"
        );

        // A too-small snapshot buffer reports BUFFER_TOO_SMALL and
        // leaves the caller to size up.
        let mut tiny_buf = [0u8; 8];
        assert_eq!(
            bonded_session_snapshot(
                tiny_buf.as_mut_ptr() as *mut std::os::raw::c_char,
                tiny_buf.len(),
            ),
            BONDED_ERR_BUFFER_TOO_SMALL,
            "too-small snapshot buffer should report buffer-too-small"
        );

        // Send a packet through the C-ABI and read the echo back
        // through the C-ABI poll.
        assert_eq!(
            bonded_tun_handle_outbound(b"c-abi-smoke".as_ptr(), 11),
            BONDED_OK,
            "C-ABI outbound should queue"
        );
        let mut packet_buf = vec![0u8; 4096];
        let echoed = (0..30)
            .find_map(|_| {
                std::thread::sleep(Duration::from_millis(100));
                let len = bonded_tun_poll_inbound(packet_buf.as_mut_ptr(), packet_buf.len());
                if len > 0 {
                    Some(packet_buf[..len as usize].to_vec())
                } else {
                    None
                }
            })
            .expect("inbound packet should be echoed back");
        assert_eq!(echoed, b"c-abi-smoke");

        assert_eq!(bonded_session_stop(), BONDED_OK);
        runtime
            .block_on(server_task)
            .expect("server task should join");
        let _ = fs::remove_dir_all(storage_dir);
    }

    /// 4.117 slice 6: every C-ABI control message drives the same
    /// runtime effect the JNI surface drives, through the shared
    /// `SessionHandle` + `PathControl` entry point — pause/resume
    /// flips the snapshot's paused flag, display/idle, traffic
    /// rules (valid and malformed), refresh and paths updates
    /// leave the session connected, and a single-path reset errors
    /// the session (no other transport to fall back to). No
    /// pairing redeem: the session handshake creates the device
    /// keypair, and the harness answers discovery + heartbeat
    /// PINGs with PONGs until the client closes the transport.
    #[test]
    fn c_abi_path_controls_drive_the_same_runtime_effects() {
        use std::ffi::CString;

        use super::desktop::BONDED_ERR_NO_SESSION;
        use super::desktop::BONDED_OK;
        use super::desktop::bonded_device_idle_mode;
        use super::desktop::bonded_display_interactive;
        use super::desktop::bonded_path_pause;
        use super::desktop::bonded_path_reset;
        use super::desktop::bonded_paths_update;
        use super::desktop::bonded_refresh_server_address;
        use super::desktop::bonded_session_snapshot;
        use super::desktop::bonded_session_start;
        use super::desktop::bonded_session_stop;
        use super::desktop::bonded_traffic_rules_update;

        let _guard = session_test_lock();
        let runtime = tokio::runtime::Runtime::new().expect("runtime should build");
        let storage_dir = temp_dir_path("c-abi-path-controls");
        fs::create_dir_all(&storage_dir).expect("storage dir should be created");

        let listener = runtime
            .block_on(TcpListener::bind("127.0.0.1:0"))
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should resolve");

        let server_task = runtime.spawn(async move {
            // Identity gate: accept and drop; the gate fails with
            // EOF and the worker continues with per-path
            // verification (see the lifecycle test above).
            let (gate_stream, _) = listener
                .accept()
                .await
                .expect("identity gate accept should succeed");
            drop(gate_stream);

            let (session_stream, session_peer_addr) = listener
                .accept()
                .await
                .expect("session accept should succeed");
            assert_eq!(session_peer_addr.ip().to_string(), "127.0.0.2");
            let (_, session_stream) =
                handshake_server_connection(session_stream, None, "").await;
            let mut transport = NaiveTcpTransport::from_stream(session_stream);
            let discovery_ping = transport
                .recv()
                .await
                .expect("session discovery ping should arrive");
            assert!(
                discovery_ping.header.flags & FLAG_PING != 0,
                "expected PING as the session's first frame"
            );
            transport
                .send(SessionFrame {
                    header: SessionHeader {
                        connection_id: 3,
                        sequence: discovery_ping.header.sequence,
                        flags: FLAG_PONG,
                    },
                    payload: Bytes::new(),
                })
                .await
                .expect("session discovery pong should send");
            // Answer heartbeat PINGs with PONGs until the client
            // closes the transport (session stop / reset).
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
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        });

        let config_json = format!(
            r#"{{
                "serverAddress": "{addr}",
                "resolvedServerAddress": "",
                "serverPublicKey": "server-pub",
                "protocols": "naive_tcp",
                "pathCount": 1,
                "bindAddresses": ["127.0.0.2"],
                "cellularBindAddresses": [],
                "peerShareEnabled": false,
                "peerShareBindAddress": "",
                "peerShareAdvertiseIp": "",
                "peerShareMaxConsumers": 1,
                "peerShareRelayBandwidthKbps": 0,
                "diagnosticsUploadEnabled": false,
                "diagnosticsUploadPeriodSecs": 900,
                "appVersionCode": 0,
                "storageDir": "{}",
                "batterySaver": false,
                "trafficRules": {{}}
            }}"#,
            storage_dir.to_string_lossy(),
        );
        let config_c = CString::new(config_json).expect("config should be a CString");
        assert_eq!(
            bonded_session_start(config_c.as_ptr()),
            BONDED_OK,
            "C-ABI session start should succeed"
        );

        // Snapshot reader through the C-ABI.
        let mut snapshot_buf = vec![0u8; 8192];
        let read_snapshot = |snapshot_buf: &mut [u8]| -> String {
            let len = bonded_session_snapshot(
                snapshot_buf.as_mut_ptr() as *mut std::os::raw::c_char,
                snapshot_buf.len(),
            );
            assert!(len > 0, "snapshot should be readable");
            String::from_utf8(snapshot_buf[..len as usize].to_vec())
                .expect("snapshot should be UTF-8")
        };
        let wait_for = |snapshot_buf: &mut [u8], needle: &str, what: &str| {
            let found = (0..40).any(|_| {
                std::thread::sleep(Duration::from_millis(100));
                read_snapshot(snapshot_buf).contains(needle)
            });
            assert!(
                found,
                "snapshot should report {what} (looking for {needle})"
            );
        };

        wait_for(&mut snapshot_buf, "\"state\":\"connected\"", "connected");
        let snapshot = read_snapshot(&mut snapshot_buf);
        assert!(
            snapshot.contains("\"paused\":false"),
            "path should start unpaused: {snapshot}"
        );

        // Pause flips the snapshot's paused flag; resume flips it
        // back. This is the same `PathControl::Pause` the JNI
        // `nativePausePath` sends.
        assert_eq!(bonded_path_pause(0, 1), BONDED_OK);
        wait_for(&mut snapshot_buf, "\"paused\":true", "paused");
        assert_eq!(bonded_path_pause(0, 0), BONDED_OK);
        wait_for(&mut snapshot_buf, "\"paused\":false", "resumed");

        // Display interactive + device idle mode are accepted and
        // leave the session connected.
        assert_eq!(bonded_display_interactive(0), BONDED_OK);
        assert_eq!(bonded_display_interactive(1), BONDED_OK);
        assert_eq!(bonded_device_idle_mode(1), BONDED_OK);
        assert_eq!(bonded_device_idle_mode(0), BONDED_OK);
        assert!(
            read_snapshot(&mut snapshot_buf).contains("\"state\":\"connected\""),
            "session should stay connected after display/idle controls"
        );

        // Traffic rules: a valid table and a malformed one are both
        // accepted (malformed falls back to the default engine)
        // and the session stays connected.
        let valid_rules =
            CString::new(r#"{"defaultMode":"redundant","rules":[]}"#)
                .expect("rules should be a CString");
        assert_eq!(
            bonded_traffic_rules_update(valid_rules.as_ptr()),
            BONDED_OK
        );
        let malformed_rules = CString::new("{not json").expect("rules should be a CString");
        assert_eq!(
            bonded_traffic_rules_update(malformed_rules.as_ptr()),
            BONDED_OK
        );
        assert!(
            read_snapshot(&mut snapshot_buf).contains("\"state\":\"connected\""),
            "session should stay connected after traffic-rules updates"
        );

        // Refresh: a different address is accepted, the same one
        // again is ignored as unchanged, a malformed one is
        // ignored — all leave the session connected.
        let fresh_addr =
            CString::new(addr.to_string()).expect("address should be a CString");
        assert_eq!(
            bonded_refresh_server_address(fresh_addr.as_ptr()),
            BONDED_OK
        );
        assert_eq!(
            bonded_refresh_server_address(fresh_addr.as_ptr()),
            BONDED_OK,
            "refreshing to the same address again should still report OK"
        );
        let bad_addr =
            CString::new("not-an-address").expect("address should be a CString");
        assert_eq!(
            bonded_refresh_server_address(bad_addr.as_ptr()),
            BONDED_OK,
            "refreshing to a malformed address should still report OK"
        );
        assert!(
            read_snapshot(&mut snapshot_buf).contains("\"state\":\"connected\""),
            "session should stay connected after refresh attempts"
        );

        // Paths update with the same list is a no-op and leaves
        // the session connected.
        let bind_addrs =
            CString::new("[\"127.0.0.2\"]").expect("addresses should be a CString");
        let cellular_addrs = CString::new("[]").expect("addresses should be a CString");
        assert_eq!(
            bonded_paths_update(bind_addrs.as_ptr(), cellular_addrs.as_ptr()),
            BONDED_OK
        );
        assert!(
            read_snapshot(&mut snapshot_buf).contains("\"state\":\"connected\""),
            "session should stay connected after a same-list paths update"
        );

        // A single-path reset has no other transport to fall back
        // to, so the session errors — the same effect the JNI
        // `nativeResetPath` has.
        assert_eq!(bonded_path_reset(0), BONDED_OK);
        wait_for(&mut snapshot_buf, "\"state\":\"error\"", "error after reset");

        assert_eq!(bonded_session_stop(), BONDED_OK);
        let mut stop_buf = vec![0u8; 8192];
        assert_eq!(
            bonded_session_snapshot(
                stop_buf.as_mut_ptr() as *mut std::os::raw::c_char,
                stop_buf.len(),
            ),
            BONDED_ERR_NO_SESSION,
            "snapshot after stop should report no session"
        );
        runtime
            .block_on(server_task)
            .expect("server task should join");
        let _ = fs::remove_dir_all(storage_dir);
    }

    /// Count threads named `bonded-worker` in this process (Linux
    /// only, via /proc/self/task/*/comm). The worker thread is
    /// named at spawn so a lifecycle test can prove it is gone
    /// after `stop` returns — that is the observable proof the old
    /// worker was joined, not abandoned.
    #[cfg(target_os = "linux")]
    fn session_worker_thread_count() -> usize {
        let mut count = 0;
        if let Ok(tasks) = std::fs::read_dir("/proc/self/task") {
            for task in tasks.flatten() {
                if let Ok(comm) = std::fs::read_to_string(task.path().join("comm")) {
                    if comm.trim() == "bonded-worker" {
                        count += 1;
                    }
                }
            }
        }
        count
    }

    /// 4.117 slice 5: stop before any start is a silent no-op, and
    /// a double stop after a failed start is safe — both return,
    /// the slot is cleared, and no worker thread remains.
    #[test]
    fn stop_before_start_is_a_no_op_and_double_stop_is_safe() {
        let _guard = session_test_lock();
        // No session ever started: stop is a silent no-op and
        // there is no snapshot to read.
        stop_session();
        assert!(
            get_session_snapshot_json().is_none(),
            "no snapshot without a session"
        );

        // Start against a closed port: establishment fails fast
        // and the worker exits on its own with an error state
        // (the handle stays in the slot, so the snapshot is
        // still readable until the stop clears it).
        let storage_dir = temp_dir_path("ffi-lifecycle-failed-start");
        fs::create_dir_all(&storage_dir).expect("storage dir should be created");
        start_session(
            "127.0.0.1:9",
            "",
            "server-pub",
            "naive_tcp",
            1,
            "[]",
            false,
            "",
            "",
            4,
            0,
            false,
            900,
            0,
            storage_dir.to_string_lossy().as_ref(),
            false,
            "[]",
            "{}",
            "",
        )
        .expect("session should start");
        let errored = (0..50).any(|_| {
            std::thread::sleep(Duration::from_millis(100));
            get_session_snapshot_json()
                .map(|snapshot| snapshot.contains("\"state\":\"error\""))
                .unwrap_or(false)
        });
        assert!(errored, "failed session should report error state");

        // Double stop: both return, the second finds no handle,
        // the slot is cleared, and no worker thread remains.
        stop_session();
        stop_session();
        assert!(
            get_session_snapshot_json().is_none(),
            "slot should be cleared after stop"
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            session_worker_thread_count(),
            0,
            "no worker thread may remain after stop"
        );
        let _ = fs::remove_dir_all(storage_dir);
    }

    /// 4.117 slice 5: stopping DURING connect joins the worker —
    /// the stop/start-during-connect double-worker hole is closed.
    /// A silent listener holds the identity gate / discovery PINGs
    /// unanswered, so the worker sits in connect (gate, then the
    /// 10 s discovery timeouts) instead of failing fast; the stop
    /// must return promptly because the worker selects on the
    /// cancel token in every phase and the stop joins it (no 250 ms
    /// abandon). The restart then runs exactly one worker thread.
    #[test]
    fn stop_during_connect_joins_the_worker_and_restart_spawns_one() {
        let _guard = session_test_lock();
        let runtime = tokio::runtime::Runtime::new().expect("runtime should build");
        let storage_dir = temp_dir_path("ffi-lifecycle-stop-during-connect");
        fs::create_dir_all(&storage_dir).expect("storage dir should be created");

        // A listener that accepts and holds every connection
        // silent: the session's identity gate and discovery PINGs
        // go unanswered, so the worker sits in connect.
        let listener = runtime
            .block_on(TcpListener::bind("127.0.0.1:0"))
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should resolve");
        let _server_task = runtime.spawn(async move {
            let mut held = Vec::new();
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => held.push(stream),
                    Err(_) => break,
                }
            }
        });

        let start = || {
            start_session(
                &addr.to_string(),
                "",
                "server-pub",
                "naive_tcp",
                1,
                "[]",
                false,
                "",
                "",
                4,
                0,
                false,
                900,
                0,
                storage_dir.to_string_lossy().as_ref(),
                false,
                "[]",
                "{}",
                "",
            )
            .expect("session should start")
        };

        // First session: stop while it is still connecting.
        start();
        std::thread::sleep(Duration::from_millis(1000));
        assert!(
            get_session_snapshot_json().is_some(),
            "session should exist while connecting"
        );
        let stop_started = std::time::Instant::now();
        stop_session();
        let stop_elapsed = stop_started.elapsed();
        assert!(
            stop_elapsed < Duration::from_secs(10),
            "stop during connect must return promptly, took {stop_elapsed:?}"
        );
        assert!(
            get_session_snapshot_json().is_none(),
            "slot should be cleared after stop"
        );
        #[cfg(target_os = "linux")]
        {
            let gone = (0..20).any(|_| {
                if session_worker_thread_count() == 0 {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(100));
                false
            });
            assert!(gone, "worker thread must be gone after stop returns");
        }

        // Restart: exactly one worker thread while the second
        // session connects — the first worker is gone, not running
        // alongside it.
        start();
        std::thread::sleep(Duration::from_millis(1000));
        #[cfg(target_os = "linux")]
        assert_eq!(
            session_worker_thread_count(),
            1,
            "exactly one worker thread may exist during the restarted session"
        );
        stop_session();
        assert!(
            get_session_snapshot_json().is_none(),
            "slot should be cleared after the second stop"
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            session_worker_thread_count(),
            0,
            "no worker thread may remain after the second stop"
        );
        let _ = fs::remove_dir_all(storage_dir);
    }

    /// F4 proof: when a standby direct path dies silently (the server
    /// drops its connection; no network change for the OS to react
    /// to), the worker must evict it and the path supervisor must
    /// re-dial it in place — same session, same connected-at stamp,
    /// data plane on the surviving path never interrupted.
    #[test]
    fn android_session_supervisor_restores_a_killed_standby_path() {
        let _guard = session_test_lock();
        let runtime = tokio::runtime::Runtime::new().expect("runtime should build");
        let storage_dir = temp_dir_path("android-session-supervisor");
        fs::create_dir_all(&storage_dir).expect("storage dir should be created");

        let listener = runtime
            .block_on(TcpListener::bind("127.0.0.1:0"))
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should resolve");

        let (kill_tx, kill_rx) = tokio::sync::oneshot::channel::<()>();

        let server_task = runtime.spawn(async move {
            // The client establishes both paths (auth handshakes)
            // before its discovery exchange starts, so accept and
            // authenticate both first, then answer discovery pings.
            let (stream0, _) = listener.accept().await.expect("path 0 accept");
            let (public_key, stream0) =
                handshake_server_connection(stream0, None, "").await;
            let (stream1, _) = listener.accept().await.expect("path 1 accept");
            let (_, stream1) =
                handshake_server_connection(stream1, Some(&public_key), "").await;
            let mut transport0 = NaiveTcpTransport::from_stream(stream0);
            let mut transport1 = NaiveTcpTransport::from_stream(stream1);
            for transport in [&mut transport0, &mut transport1] {
                let ping = transport.recv().await.expect("discovery ping");
                assert!(
                    ping.header.flags & FLAG_PING != 0,
                    "expected PING as the session's first frame"
                );
                transport
                    .send(SessionFrame {
                        header: SessionHeader {
                            connection_id: 3,
                            sequence: ping.header.sequence,
                            flags: FLAG_PONG,
                        },
                        payload: Bytes::new(),
                    })
                    .await
                    .expect("discovery pong should send");
            }

            // Active path pump: echo data frames, answer heartbeat
            // pings, for the rest of the test.
            let pump0 = tokio::spawn(async move {
                loop {
                    match transport0.recv().await {
                        Ok(frame) => {
                            if frame.header.flags & FLAG_PING != 0 {
                                let pong = SessionFrame {
                                    header: SessionHeader {
                                        connection_id: 3,
                                        sequence: frame.header.sequence,
                                        flags: FLAG_PONG,
                                    },
                                    payload: Bytes::new(),
                                };
                                if transport0.send(pong).await.is_err() {
                                    break;
                                }
                            } else if !frame.payload.is_empty()
                                && transport0.send(frame).await.is_err()
                            {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });

            // Standby: answer its heartbeat pings and echo data
            // frames (the real server forwards data arriving on ANY
            // transport; since the multipath client spreads flows
            // across both paths, the mock must too) until told to
            // drop the connection — the silent-death case the
            // supervisor exists for.
            tokio::select! {
                _ = kill_rx => {}
                _ = async {
                    loop {
                        match transport1.recv().await {
                            Ok(frame) => {
                                if frame.header.flags & FLAG_PING != 0 {
                                    let pong = SessionFrame {
                                        header: SessionHeader {
                                            connection_id: 3,
                                            sequence: frame.header.sequence,
                                            flags: FLAG_PONG,
                                        },
                                        payload: Bytes::new(),
                                    };
                                    if transport1.send(pong).await.is_err() {
                                        break;
                                    }
                                } else if !frame.payload.is_empty()
                                    && transport1.send(frame).await.is_err()
                                {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                } => {}
            }
            drop(transport1);

            // The supervisor must re-dial path 1: a fresh connection
            // from the same bind, a fresh auth handshake, and a
            // binding ping that gets the SAME session id back.
            let (stream1b, _) = tokio::time::timeout(
                std::time::Duration::from_secs(120),
                listener.accept(),
            )
            .await
            .expect("redial accept should not time out")
            .expect("redial accept should succeed");
            let (_, stream1b) =
                handshake_server_connection(stream1b, Some(&public_key), "").await;
            let mut transport1b = NaiveTcpTransport::from_stream(stream1b);
            let ping = transport1b.recv().await.expect("redial binding ping");
            assert!(
                ping.header.flags & FLAG_PING != 0,
                "expected PING as the re-dialed path's first frame"
            );
            transport1b
                .send(SessionFrame {
                    header: SessionHeader {
                        connection_id: 3,
                        sequence: ping.header.sequence,
                        flags: FLAG_PONG,
                    },
                    payload: Bytes::new(),
                })
                .await
                .expect("redial binding pong should send");
            // Serve the restored path (pongs + data echo, like every
            // other path) until the client goes away.
            loop {
                match transport1b.recv().await {
                    Ok(frame) => {
                        if frame.header.flags & FLAG_PING != 0 {
                            let pong = SessionFrame {
                                header: SessionHeader {
                                    connection_id: 3,
                                    sequence: frame.header.sequence,
                                    flags: FLAG_PONG,
                                },
                                payload: Bytes::new(),
                            };
                            if transport1b.send(pong).await.is_err() {
                                break;
                            }
                        } else if !frame.payload.is_empty()
                            && transport1b.send(frame).await.is_err()
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            drop(pump0);
        });

        start_session(
            &addr.to_string(),
            "",
            "",
            "naive_tcp",
            2,
            "[\"127.0.0.2\",\"127.0.0.3\"]",
            false,
            "",
            "",
            4,
            0,
            false,
            900,
            0,
            storage_dir.to_string_lossy().as_ref(),
            false,
            "[]",
            "{}",
            "",
        )
        .expect("android session should start");

        fn snapshot_connected_at(snapshot: &str) -> Option<u64> {
            snapshot
                .split("\"connectedAtMs\":")
                .nth(1)
                .and_then(|rest| rest.split(',').next())
                .and_then(|value| value.trim().parse::<u64>().ok())
        }

        // Wait for the two-path connected state and remember the
        // session's connected-at stamp: F4 must restore the path
        // WITHOUT the session ever restarting.
        let mut connected_at_ms = None;
        for _ in 0..100 {
            std::thread::sleep(Duration::from_millis(200));
            if let Some(snapshot) = get_session_snapshot_json() {
                if snapshot.contains("\"state\":\"connected\"")
                    && snapshot.contains("\"transportCount\":2")
                {
                    connected_at_ms = snapshot_connected_at(&snapshot);
                    break;
                }
            }
        }
        let connected_at_ms =
            connected_at_ms.expect("session should connect with two transports");

        // Data plane works before the kill.
        queue_outbound_packet(b"f4-before".to_vec());
        let echoed = (0..50)
            .find_map(|_| {
                std::thread::sleep(Duration::from_millis(100));
                poll_inbound_packet()
            })
            .expect("inbound packet should echo before the kill");
        assert_eq!(echoed, b"f4-before");

        // Kill the standby server-side.
        let _ = kill_tx.send(());

        // The worker must evict the dead standby (transport count
        // 2 -> 1) and the supervisor must restore it (1 -> 2), with
        // the session state and connected-at stamp unmoved throughout.
        let mut saw_single_path = false;
        let mut restored = false;
        for _ in 0..300 {
            std::thread::sleep(Duration::from_millis(500));
            if let Some(snapshot) = get_session_snapshot_json() {
                assert!(
                    snapshot.contains("\"state\":\"connected\""),
                    "session must stay connected throughout: {snapshot}"
                );
                assert_eq!(
                    snapshot_connected_at(&snapshot),
                    Some(connected_at_ms),
                    "session must not restart: {snapshot}"
                );
                if snapshot.contains("\"transportCount\":1") {
                    saw_single_path = true;
                }
                if saw_single_path && snapshot.contains("\"transportCount\":2") {
                    restored = true;
                    break;
                }
            }
        }
        assert!(
            saw_single_path,
            "the killed standby should have been evicted"
        );
        assert!(
            restored,
            "the supervisor should have restored the standby in place"
        );

        // Data plane still works after the restore.
        queue_outbound_packet(b"f4-after".to_vec());
        let echoed = (0..50)
            .find_map(|_| {
                std::thread::sleep(Duration::from_millis(100));
                poll_inbound_packet()
            })
            .expect("inbound packet should echo after the restore");
        assert_eq!(echoed, b"f4-after");

        stop_session();
        runtime
            .block_on(server_task)
            .expect("server task should join");
        let _ = fs::remove_dir_all(storage_dir);
    }

    /// Build a raw IPv4/UDP packet (10.8.0.2:<src_port> ->
    /// 203.0.113.7:443) carrying `marker`. Only the header fields feed
    /// the flow hash; checksums are left zero because neither the
    /// worker nor the mock server validates them.
    fn mp_udp_packet(src_port: u16, marker: &[u8]) -> Vec<u8> {
        let total_len = 20 + 8 + marker.len();
        let mut packet = Vec::with_capacity(total_len);
        packet.push(0x45); // IPv4, IHL 20
        packet.push(0);
        packet.extend_from_slice(&(total_len as u16).to_be_bytes());
        packet.extend_from_slice(&[0, 0, 0, 0]); // id + flags/fragment
        packet.push(64); // TTL
        packet.push(17); // UDP
        packet.extend_from_slice(&[0, 0]); // header checksum
        packet.extend_from_slice(&[10, 8, 0, 2]);
        packet.extend_from_slice(&[203, 0, 113, 7]);
        packet.extend_from_slice(&src_port.to_be_bytes());
        packet.extend_from_slice(&443u16.to_be_bytes());
        packet.extend_from_slice(&((8 + marker.len()) as u16).to_be_bytes());
        packet.extend_from_slice(&[0, 0]); // UDP checksum
        packet.extend_from_slice(marker);
        packet
    }

    #[test]
    fn android_session_spreads_flows_across_both_paths() {
        let _guard = session_test_lock();
        let runtime = tokio::runtime::Runtime::new().expect("runtime should build");
        let storage_dir = temp_dir_path("android-session-multipath");
        fs::create_dir_all(&storage_dir).expect("storage dir should be created");

        let listener = runtime
            .block_on(TcpListener::bind("127.0.0.1:0"))
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should resolve");

        // Two flows pinned to different paths by the shared flow hash
        // (candidate order = transports vec order = bind order).
        let (mut port_on_0, mut port_on_1) = (None, None);
        for port in 21000..21100u16 {
            let packet = mp_udp_packet(port, b"x");
            let pick = bonded_core::flow::pick_index(
                bonded_core::flow::flow_hash(&packet),
                2,
            );
            match pick {
                0 => port_on_0 = port_on_0.or(Some(port)),
                _ => port_on_1 = port_on_1.or(Some(port)),
            }
            if port_on_0.is_some() && port_on_1.is_some() {
                break;
            }
        }
        let packet_a = mp_udp_packet(port_on_0.expect("port pinning to path 0"), b"flow-a");
        let packet_b = mp_udp_packet(port_on_1.expect("port pinning to path 1"), b"flow-b");
        let packet_b2 = mp_udp_packet(
            port_on_1.expect("port pinning to path 1"),
            b"flow-b-after-kill",
        );
        let downlink_marker = b"mp-downlink-on-standby".to_vec();

        // Server-side record of which connection each data frame
        // arrived on: (connection index, payload).
        let arrivals: std::sync::Arc<
            std::sync::Mutex<Vec<(usize, Vec<u8>)>>,
        > = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let arrivals_server = arrivals.clone();
        let (kill_tx, kill_rx) = tokio::sync::oneshot::channel::<()>();
        let packet_b_server = packet_b.clone();
        let downlink_server = downlink_marker.clone();

        let server_task = runtime.spawn(async move {
            // The client completes each path's auth handshake before
            // opening the next path, so accept + handshake must
            // interleave per connection (accepting both first would
            // deadlock). Identify the paths afterwards by the client's
            // bind address (127.0.0.2 = path 0, 127.0.0.3 = path 1);
            // both handshakes belong to the same device key, so the
            // streams can be labeled after the fact.
            let (stream_a, peer_a) = listener.accept().await.expect("first accept");
            let (public_key, stream_a) =
                handshake_server_connection(stream_a, None, "").await;
            let (stream_b, _peer_b) = listener.accept().await.expect("second accept");
            let (_, stream_b) =
                handshake_server_connection(stream_b, Some(&public_key), "").await;
            let (stream0, stream1) = if peer_a.ip().to_string() == "127.0.0.3" {
                (stream_b, stream_a)
            } else {
                (stream_a, stream_b)
            };
            let mut transport0 = NaiveTcpTransport::from_stream(stream0);
            let mut transport1 = NaiveTcpTransport::from_stream(stream1);
            for transport in [&mut transport0, &mut transport1] {
                let ping = transport.recv().await.expect("discovery ping");
                assert!(
                    ping.header.flags & FLAG_PING != 0,
                    "expected PING as the session's first frame"
                );
                assert!(
                    ping.header.flags & FLAG_MULTIPATH_RECV != 0,
                    "multipath client must advertise FLAG_MULTIPATH_RECV"
                );
                transport
                    .send(SessionFrame {
                        header: SessionHeader {
                            connection_id: 3,
                            sequence: ping.header.sequence,
                            flags: FLAG_PONG,
                        },
                        payload: Bytes::new(),
                    })
                    .await
                    .expect("discovery pong should send");
            }

            let arrivals0 = arrivals_server.clone();
            let pump0 = tokio::spawn(async move {
                loop {
                    match transport0.recv().await {
                        Ok(frame) => {
                            if frame.header.flags & FLAG_PING != 0 {
                                let pong = SessionFrame {
                                    header: SessionHeader {
                                        connection_id: 3,
                                        sequence: frame.header.sequence,
                                        flags: FLAG_PONG,
                                    },
                                    payload: Bytes::new(),
                                };
                                if transport0.send(pong).await.is_err() {
                                    break;
                                }
                            } else if !frame.payload.is_empty() {
                                arrivals0
                                    .lock()
                                    .expect("arrivals lock")
                                    .push((0, frame.payload.to_vec()));
                                if transport0.send(frame).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
            });

            // Path 1 pump: echoes, and right after echoing flow B it
            // sends an unsolicited downlink packet on this (non-active)
            // path — the client must surface it even though path 1 is
            // not the session's active transport. Ends on kill signal.
            let arrivals1 = arrivals_server.clone();
            let pump1 = async move {
                let mut kill_rx = kill_rx;
                let mut sent_downlink = false;
                loop {
                    tokio::select! {
                        _ = &mut kill_rx => break,
                        recv = transport1.recv() => {
                            match recv {
                                Ok(frame) => {
                                    if frame.header.flags & FLAG_PING != 0 {
                                        let pong = SessionFrame {
                                            header: SessionHeader {
                                                connection_id: 3,
                                                sequence: frame.header.sequence,
                                                flags: FLAG_PONG,
                                            },
                                            payload: Bytes::new(),
                                        };
                                        if transport1.send(pong).await.is_err() {
                                            break;
                                        }
                                    } else if !frame.payload.is_empty() {
                                        let is_flow_b =
                                            frame.payload.as_ref() == packet_b_server.as_slice();
                                        arrivals1
                                            .lock()
                                            .expect("arrivals lock")
                                            .push((1, frame.payload.to_vec()));
                                        if transport1.send(frame).await.is_err() {
                                            break;
                                        }
                                        if is_flow_b && !sent_downlink {
                                            sent_downlink = true;
                                            let downlink = SessionFrame {
                                                header: SessionHeader {
                                                    connection_id: 3,
                                                    sequence: 0,
                                                    flags: 0,
                                                },
                                                payload: Bytes::from(
                                                    downlink_server.clone(),
                                                ),
                                            };
                                            if transport1.send(downlink).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    }
                }
                drop(transport1);
            };

            // Serve path 1 until the kill (a client disconnect ends it
            // early via a recv error instead).
            pump1.await;

            // After the kill, path 0 keeps serving (flow B's re-pinned
            // traffic arrives there) until the client disconnects; the
            // supervisor's re-dial attempts are accepted and handshaked
            // but their binding pings are never ponged, so the restored
            // path never rejoins mid-test.
            let mut pump0 = pump0;
            let accept_loop = async {
                loop {
                    match listener.accept().await {
                        Ok((stream, _)) => {
                            let (_, stream) = handshake_server_connection(
                                stream,
                                Some(&public_key),
                                "",
                            )
                            .await;
                            let mut held = NaiveTcpTransport::from_stream(stream);
                            let _ = held.recv().await; // binding ping, never ponged
                            let _ = held.recv().await; // hold until close
                        }
                        Err(_) => break,
                    }
                }
            };
            tokio::select! {
                _ = &mut pump0 => {}
                _ = accept_loop => {}
            }
        });

        start_session(
            &addr.to_string(),
            "",
            "",
            "naive_tcp",
            2,
            "[\"127.0.0.2\",\"127.0.0.3\"]",
            false,
            "",
            "",
            4,
            0,
            false,
            900,
            0,
            storage_dir.to_string_lossy().as_ref(),
            false,
            "[]",
            "{}",
            "",
        )
        .expect("android session should start");

        // Wait for the two-path connected state.
        let mut connected = false;
        for _ in 0..100 {
            std::thread::sleep(Duration::from_millis(200));
            if let Some(snapshot) = get_session_snapshot_json() {
                if snapshot.contains("\"state\":\"connected\"")
                    && snapshot.contains("\"transportCount\":2")
                {
                    connected = true;
                    break;
                }
            }
        }
        assert!(connected, "session should connect with two transports");

        // Uplink spreading: flow A must arrive on connection 0 and
        // flow B on connection 1 (pre-multipath, both would land on
        // the active connection 0).
        queue_outbound_packet(packet_a.clone());
        queue_outbound_packet(packet_b.clone());
        let mut saw_a = false;
        let mut saw_b = false;
        for _ in 0..100 {
            {
                let log = arrivals.lock().expect("arrivals lock");
                saw_a = log.iter().any(|(c, p)| *c == 0 && p == &packet_a);
                saw_b = log.iter().any(|(c, p)| *c == 1 && p == &packet_b);
            }
            if saw_a && saw_b {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(saw_a, "flow A should arrive on path 0: {arrivals:?}");
        assert!(saw_b, "flow B should arrive on path 1: {arrivals:?}");

        // Both echoes come back (B's returns on path 1), plus the
        // unsolicited downlink packet sent on path 1 — the client
        // receives on every path now.
        let mut received: Vec<Vec<u8>> = Vec::new();
        for _ in 0..100 {
            if received.len() >= 3 {
                break;
            }
            match poll_inbound_packet() {
                Some(packet) => received.push(packet),
                None => std::thread::sleep(Duration::from_millis(100)),
            }
        }
        assert!(
            received.iter().any(|p| p == &packet_a),
            "echo of flow A should arrive: {received:?}"
        );
        assert!(
            received.iter().any(|p| p == &packet_b),
            "echo of flow B (on path 1) should arrive: {received:?}"
        );
        assert!(
            received.iter().any(|p| p == &downlink_marker),
            "unsolicited downlink on path 1 should arrive: {received:?}"
        );

        // Kill path 1 server-side. The worker's receive on it errors
        // immediately, so the path is evicted without waiting for
        // heartbeat timeouts, and flow B re-pins to path 0.
        let _ = kill_tx.send(());
        let mut evicted = false;
        for _ in 0..100 {
            std::thread::sleep(Duration::from_millis(200));
            if let Some(snapshot) = get_session_snapshot_json() {
                assert!(
                    snapshot.contains("\"state\":\"connected\""),
                    "session must stay connected: {snapshot}"
                );
                if snapshot.contains("\"transportCount\":1") {
                    evicted = true;
                    break;
                }
            }
        }
        assert!(evicted, "killed path should be evicted from the worker");

        queue_outbound_packet(packet_b2.clone());
        let mut saw_b2_on_0 = false;
        for _ in 0..100 {
            {
                let log = arrivals.lock().expect("arrivals lock");
                saw_b2_on_0 = log.iter().any(|(c, p)| *c == 0 && p == &packet_b2);
            }
            if saw_b2_on_0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(
            saw_b2_on_0,
            "flow B should re-pin to path 0 after the kill: {arrivals:?}"
        );
        let echoed_b2 = (0..50).find_map(|_| {
            std::thread::sleep(Duration::from_millis(100));
            poll_inbound_packet()
        });
        assert_eq!(
            echoed_b2.as_deref(),
            Some(packet_b2.as_slice()),
            "re-pinned flow B echo should arrive"
        );

        stop_session();
        runtime
            .block_on(server_task)
            .expect("server task should join");
        let _ = fs::remove_dir_all(storage_dir);
    }
}
