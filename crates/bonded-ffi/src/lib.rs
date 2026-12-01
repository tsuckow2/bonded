use bonded_client::{
    establish_transport_paths, establish_transport_paths_with_observer,
    peer_listener::PeerShareRelayStats, peer_runtime, ClientTransport,
};
#[cfg(test)]
use bonded_client::establish_naive_tcp_session;
use bonded_core::config::ClientConfig;
use bonded_core::heartbeat::{
    is_idle, next_heartbeat_idle, standby_ping_due, IDLE_INTERVAL, STANDBY_PING_INTERVAL,
};
#[cfg(target_os = "android")]
use bonded_core::config::SocketNetworkBindFn;
#[cfg(target_os = "android")]
use bonded_core::config::SocketProtectFn;
use bonded_core::session::SessionFrame;
use bonded_core::session::{
    decode_observed_network, SessionHeader, SessionState, FLAG_MULTIPATH_RECV, FLAG_NETWORK_NAME,
    FLAG_PATH_RETIRE, FLAG_PING, FLAG_PONG, FLAG_REDUNDANT, FLAG_SESSION_EPOCH,
};
use bytes::Bytes;
use std::collections::VecDeque;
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
use std::thread::{self, JoinHandle};
use std::time::Duration;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio_util::sync::CancellationToken;

mod desktop;
mod path_supervisor;
use path_supervisor::{
    spawn_path_supervisor, PathIndexMap, PathsUpdate, RedialOutcome,
};

// Per-path connect attempts inside establish_transport_paths each carry an 8s
// timeout.  With two paths and a bind-aware attempt first, path 0 can take close
// to 16s before the inner layer reports a failure.  Give the outer wrapper 30s so
// it never races with the inner per-attempt timeouts and we always surface the
// real error message rather than a generic outer-timeout.
const ANDROID_PATH_ESTABLISH_TIMEOUT: Duration = Duration::from_secs(30);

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

/// Traffic-mode engine for the running session (4.51): the rule table
/// the UI handed over at session start, replaceable live via
/// `nativeUpdateTrafficRules`. Not `#[cfg(android)]`-gated: the
/// session tests exercise it on Linux too.
static TRAFFIC_MODE_ENGINE: std::sync::RwLock<bonded_core::traffic_mode::TrafficModeEngine> =
    std::sync::RwLock::new(bonded_core::traffic_mode::TrafficModeEngine {
        default_mode: bonded_core::traffic_mode::TrafficMode::Default,
        rules: Vec::new(),
    });

/// Snapshot the session's traffic-mode engine for one packet's pin
/// decision. Cloned under a read lock so the worker never holds the
/// lock while ordering; rule updates are rare and the table is small.
fn traffic_mode_engine_snapshot() -> bonded_core::traffic_mode::TrafficModeEngine {
    TRAFFIC_MODE_ENGINE
        .read()
        .map(|guard| guard.clone())
        .unwrap_or_default()
}

/// Replace the session's traffic-mode engine from the JSON the UI
/// hands over (session start / live update). Malformed JSON falls
/// back to the default engine instead of breaking the session.
fn set_traffic_mode_engine(json: &str) {
    let engine = bonded_core::traffic_mode::TrafficModeEngine::from_json_or_default(json);
    if let Ok(mut guard) = TRAFFIC_MODE_ENGINE.write() {
        *guard = engine;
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

/// Build the per-transport signals for one packet's pin decision
/// (4.52): RTT from the last heartbeat pong (0 = none measured yet),
/// QUIC loss rate from the cumulative counters (none while sent is
/// zero, or for transports that cannot observe loss), and the
/// session's live grade by vec index (fed from the snapshot stream
/// into the session's [`SessionGrades`]; see [`path_signals`] call
/// sites). The snapshot's `path_stats` are in transport vec-index
/// order (see `publish_path_stats`), so index `i` is transport `i`;
/// a snapshot shorter than the transport set pads with the
/// all-unknown signal.
fn path_signals(
    snapshot: &Arc<Mutex<AndroidSessionSnapshot>>,
    grades: &[Option<u8>],
    count: usize,
) -> Vec<bonded_core::traffic_mode::PathSignal> {
    use bonded_core::traffic_mode::PathSignal;
    let snapshot = snapshot
        .lock()
        .expect("android session snapshot lock poisoned");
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
                loss_rate: stat.and_then(|stat| match (stat.quic_lost_packets, stat.quic_sent_packets) {
                    (Some(lost), Some(sent)) if sent > 0 => {
                        Some(lost as f64 / sent as f64)
                    }
                    _ => None,
                }),
                grade: grades.get(index).copied().flatten(),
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
    ensure_crypto_provider();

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
macro_rules! alog_warn  { ($($arg:tt)*) => { alog(5, &format!($($arg)*)); } }
#[cfg(target_os = "android")]
macro_rules! alog_error { ($($arg:tt)*) => { alog(6, &format!($($arg)*)); } }
#[cfg(not(target_os = "android"))]
#[allow(unused_macros)]
macro_rules! alog_info  { ($($arg:tt)*) => { eprintln!("[bonded-ffi] {}", format!($($arg)*)); } }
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
    alog_info!("protect_fd(fd={fd}) -> {result}");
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
    alog_info!("bind_socket_to_network(fd={fd}, bind_address={bind_address_text}) -> {result}");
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

struct AndroidSessionHandle {
    outbound_tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    inbound_queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
    snapshot: Arc<Mutex<AndroidSessionSnapshot>>,
    /// Per-session grade store (4.117 slice 2): the core trackers
    /// for this session's paths, owned here so two concurrent
    /// sessions can never share grades. Created fresh per session
    /// start; the worker holds a second clone for the packet path.
    grades: Arc<Mutex<SessionGrades>>,
    path_control_tx: tokio::sync::mpsc::UnboundedSender<PathControl>,
    cancel_token: CancellationToken,
    worker: Option<JoinHandle<()>>,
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
    pub heartbeat_pings_sent: std::sync::atomic::AtomicU64,
    /// Path-supervisor re-dial attempts (one per due path per
    /// supervisor wakeup). Incremented by the supervisor task, read
    /// live at snapshot serialization like the heartbeat count, so
    /// the profiler can attribute the re-dial loop's share of the
    /// wakeups (battery investigation §5(b)/§9).
    pub supervisor_redial_attempts: std::sync::atomic::AtomicU64,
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
    /// The most recent server-identity failure (possible interception)
    /// seen while establishing or re-dialing this session, if any. The
    /// app surfaces it as a dedicated warning naming the connection
    /// that presented the unverifiable credentials.
    interception: Option<InterceptionRecord>,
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
    /// Internal to Rust only — NOT included in the Dart snapshot
    /// JSON. `publish_path_stats` matches the NAME prior (network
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

const ANDROID_STOP_JOIN_TIMEOUT: Duration = Duration::from_millis(250);

const ANDROID_TRANSPORT_CLOSE_TIMEOUT: Duration = Duration::from_millis(100);

async fn close_client_transports(transports: &mut Vec<ClientTransport>) {
    for transport in transports.iter_mut() {
        alog_info!("Worker: closing transport for session stop");
        let close_result =
            tokio::time::timeout(ANDROID_TRANSPORT_CLOSE_TIMEOUT, transport.close()).await;
        if let Err(err) = close_result {
            eprintln!(
                "[bonded-ffi] Timed out closing transport after {:?}: {}",
                ANDROID_TRANSPORT_CLOSE_TIMEOUT, err,
            );
        } else {
            alog_info!("Worker: transport close completed");
        }
    }
    transports.clear();
}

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

fn android_client_config(
    server_address: &str,
    resolved_server_address: &str,
    server_public_key: &str,
    storage_dir: &str,
) -> ClientConfig {
    let mut config = ClientConfig::default();
    let storage_root = PathBuf::from(storage_dir);
    config.client.device_name = "android-client".to_owned();
    config.client.server_public_address = server_address.to_owned();
    config.client.server_websocket_address = server_address.to_owned();
    config.client.server_resolved_address = resolved_server_address.to_owned();
    config.client.server_public_key = server_public_key.to_owned();
    config.client.preferred_protocols =
        vec!["h3".to_owned(), "wireguard".to_owned(), "wss".to_owned()];
    config.client.allow_insecure_debug_transports = false;
    config.client.private_key_path = storage_root
        .join("bonded-device-key.pem")
        .display()
        .to_string();
    config.client.public_key_path = storage_root
        .join("bonded-device-key.pub")
        .display()
        .to_string();
    config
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

fn snapshot_json(
    snapshot: &AndroidSessionSnapshot,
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
    let paths = snapshot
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
            format!(
                "{{\"pathIndex\":{},\"kind\":\"{}\",\"active\":{},\"paused\":{},\"outboundBytes\":{},\"inboundBytes\":{},\"wireTxBytes\":{},\"wireRxBytes\":{},\"quicPingFrames\":{},\"quicLostPackets\":{},\"quicLostBytes\":{},\"quicSentPackets\":{},\"lastRttMs\":{},\"serverSeenAddress\":{},\"networkAsnOrg\":{},\"networkPtr\":{},\"peerId\":{},\"peerDeviceName\":{},\"grade\":{}}}",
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
                stat.last_rtt_ms,
                server_seen,
                network_asn_org,
                network_ptr,
                peer_id,
                peer_device_name,
                grade,
            )
        })
        .collect::<Vec<_>>()
        .join(",");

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
        "{{\"state\":\"{}\",\"serverAddress\":\"{}\",\"activeTransport\":\"{}\",\"transportCount\":{},\"peerRelayCount\":{},\"outboundPackets\":{},\"inboundPackets\":{},\"outboundBytes\":{},\"inboundBytes\":{},\"relayedUpBytes\":{},\"relayedDownBytes\":{},\"relayedPeers\":[{}],\"heartbeatPingsSent\":{},\"supervisorRedialAttempts\":{},\"relayTasksStarted\":{},\"relayTasksEnded\":{},\"connectedAtMs\":{},\"lastError\":{},\"peerShareError\":{},\"interception\":{},\"paths\":[{}]}}",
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

fn client_transport_kind(transport: &ClientTransport) -> &'static str {
    match transport {
        ClientTransport::NaiveTcp(_) => "NaiveTCP",
        ClientTransport::WebSocket(_) => "WebSocketTLS",
        ClientTransport::Quic(_) => "QUIC",
        ClientTransport::PeerRelay { .. } => "PeerRelay",
        ClientTransport::WireGuard(_) => "WireGuard",
    }
}

/// Whether an existing peer-relay leg is superseded by a newly arrived
/// leg for the same peer (4.110): same peer, and the existing leg's
/// introduction expires strictly before the new leg's. The provider's
/// RelayPathClaims lets a newer introduction take over a path, so the
/// consumer must replace the old leg, not add alongside it. Same-expiry
/// legs (the forward + reversed pair from one mutual introduction,
/// which share expires_at server-side) are NOT superseded — the
/// complementary direction is kept.
fn peer_relay_superseded(old_peer: &str, old_expires: u64, new_peer: &str, new_expires: u64) -> bool {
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
/// diff — they have no address to match on.
fn diff_path_addresses(
    current: &std::collections::HashMap<usize, String>,
    used_indexes: &std::collections::HashSet<usize>,
    new_list: &[String],
) -> (Vec<usize>, Vec<(usize, String)>) {
    let new_set: std::collections::HashSet<&str> =
        new_list.iter().map(String::as_str).collect();
    let mut removed: Vec<usize> = current
        .iter()
        .filter(|(_, address)| !new_set.contains(address.as_str()))
        .map(|(index, _)| *index)
        .collect();
    removed.sort_unstable();
    let removed_set: std::collections::HashSet<usize> =
        removed.iter().copied().collect();
    let mut used: std::collections::HashSet<usize> = used_indexes
        .difference(&removed_set)
        .copied()
        .collect();
    let mut seen: std::collections::HashSet<&str> =
        current.values().map(String::as_str).collect();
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

/// Debug controls for one direct path, sent from the app (long-press on
/// a path row) to the worker loop.
enum PathControl {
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
}

/// Send one control message to the running session worker. Shared by
/// the JNI wrappers and the desktop C-ABI: both are thin translation
/// layers over this slot. Returns false when no session is running
/// (the caller re-pushes the current state at session start).
fn send_path_control(control: PathControl) -> bool {
    android_session_slot()
        .lock()
        .expect("android session slot lock poisoned")
        .as_ref()
        .map(|handle| handle.path_control_tx.send(control).is_ok())
        .unwrap_or(false)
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
/// check share one definition and one test.
fn validate_refresh_address(address: &str, current: &str) -> Option<String> {
    let trimmed = address.trim();
    if trimmed.is_empty() || trimmed == current.trim() {
        return None;
    }
    trimmed.parse::<std::net::SocketAddr>().ok()?;
    Some(trimmed.to_owned())
}

/// Demote paused paths to the end of an already mode-ordered
/// candidate list (4.51), preserving the mode's order within each
/// group. The traffic-mode engine owns the ordering now (hash
/// rotation for the default mode, per-mode orders in 4.52–4.54); this
/// only applies the pause discipline on top. When every candidate is
/// paused the mode order covers all of them, so pausing everything
/// degrades to the mode's behavior instead of blackholing the session.
fn demote_paused_paths(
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
fn redundant_fan_out_targets(
    candidates: &[usize],
    is_paused: impl Fn(usize) -> bool,
) -> Vec<usize> {
    candidates
        .iter()
        .copied()
        .take_while(|&index| !is_paused(index))
        .collect()
}

/// Move WireGuard to the front of the transport preference list for
/// battery saver (it is the cheapest transport per byte: kernel
/// crypto, no TLS/QUIC framing). No-op when WireGuard is absent or
/// already first; the remaining order is unchanged.
fn prefer_wireguard_first(protocols: &mut Vec<String>) {
    if let Some(position) = protocols
        .iter()
        .position(|protocol| protocol.eq_ignore_ascii_case("wireguard"))
    {
        let wireguard = protocols.remove(position);
        protocols.insert(0, wireguard);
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
fn compute_auto_paused(
    battery_saver: bool,
    idle: bool,
    non_cellular_up: bool,
    cellular_live: &std::collections::HashSet<usize>,
) -> std::collections::HashSet<usize> {
    if battery_saver && idle && non_cellular_up {
        cellular_live.clone()
    } else {
        std::collections::HashSet::new()
    }
}

/// Path indexes whose desired bind address is a cellular address.
fn cellular_path_indexes(
    desired: &std::collections::HashMap<usize, String>,
    cellular_bind_addresses: &std::collections::HashSet<String>,
) -> std::collections::HashSet<usize> {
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
fn desired_auto_paused(
    battery_saver: bool,
    idle: bool,
    live_indexes: &[usize],
    desired_addresses: &std::collections::HashMap<usize, String>,
    cellular_bind_addresses: &std::collections::HashSet<String>,
) -> std::collections::HashSet<usize> {
    let cellular_live: std::collections::HashSet<usize> = live_indexes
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

/// Poll every transport's `recv()` concurrently and return the frames
/// that complete: the first one awaited, plus whatever else is already
/// buffered (bounded drain, no waiting). Every transport impl's `recv()`
/// is cancel-safe (persistent read buffers / datagram atomicity), so
/// dropping the still-pending futures when the caller's `select!` picks
/// another branch loses nothing.
///
/// Events carry their transport's vec index at poll time. Callers must
/// process removals carefully (errors in descending index order) because
/// removing a transport shifts the indices above it.
async fn recv_batch(
    transports: &mut [ClientTransport],
) -> Vec<(usize, anyhow::Result<SessionFrame>)> {
    use futures_util::future::FutureExt;
    use futures_util::stream::{FuturesUnordered, StreamExt};

    if transports.is_empty() {
        std::future::pending::<()>().await;
        unreachable!("recv_batch resumed with no transports");
    }
    let mut set: FuturesUnordered<_> = transports
        .iter_mut()
        .enumerate()
        .map(|(index, transport)| async move { (index, transport.recv().await) })
        .collect();
    let mut events = Vec::new();
    if let Some(first) = set.next().await {
        events.push(first);
    }
    while events.len() < 64 {
        match set.next().now_or_never() {
            Some(Some(event)) => events.push(event),
            _ => break,
        }
    }
    events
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

/// Whether an error text represents a server-identity verification
/// failure: the error chain carries the `server-identity-mismatch`
/// marker, or the text is the canonical user-surfaced identity error.
fn is_identity_failure_text(text: &str) -> bool {
    text.contains("server-identity-mismatch")
        || text.contains("Server identity verification failed")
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

/// Per-vec-index path-index slots from the worker's path map, in the
/// shape [`publish_path_stats`] expects.
fn path_index_slots(map: &PathIndexMap, len: usize) -> Vec<Option<usize>> {
    (0..len).map(|index| map.path_of(index)).collect()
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

/// Desired battery-saver supervisor-suppression set (4.64): every
/// cellular path index — live or dead — while the park condition
/// holds (battery saver + idle + a non-cellular path up). Pure.
/// This is deliberately NOT the live auto-pause set: a *dead*
/// cellular path is not in the live set, so the supervisor would
/// keep re-dialing it on its 60 s schedule while the saver parked
/// it. Suppression is computed from the condition, not the live
/// set, so the dead path is suppressed exactly when a live one
/// would be parked.
fn desired_suppressed_paths(
    battery_saver: bool,
    idle: bool,
    live_indexes: &[usize],
    desired_addresses: &std::collections::HashMap<usize, String>,
    cellular_bind_addresses: &std::collections::HashSet<String>,
) -> std::collections::HashSet<usize> {
    let cellular_all = cellular_path_indexes(desired_addresses, cellular_bind_addresses);
    let non_cellular_up = live_indexes.iter().any(|index| !cellular_all.contains(index));
    compute_auto_paused(battery_saver, idle, non_cellular_up, &cellular_all)
}

/// Re-evaluate battery-saver cellular parking from the CURRENT live
/// path set and apply it — log and sync the snapshot flags when it
/// changes — exactly as the heartbeat tick does, but immediately.
/// Called when the live path set changes (a transport is lost), so a
/// lost non-cellular path resumes cellular at once instead of waiting
/// up to 60 s for the next tick. A path loss is itself a transport
/// change, so callers pass `idle` computed after updating
/// `last_transport_change`; the recompute then clears parking. The
/// parking rule itself is unchanged (see `compute_auto_paused`).
/// No-op when battery saver is off or the set is unchanged.
///
/// Also re-evaluates the supervisor-suppression set (4.64) and sends
/// its diff to the supervisor: a newly parked cellular path stops
/// being re-dialed, and a newly unparked one is due at once. The
/// suppressed set is computed from the same condition, so parking
/// and suppression flip together; the diff is sent only when the
/// set actually changes.
#[allow(clippy::too_many_arguments)]
fn reevaluate_auto_paused(
    battery_saver: bool,
    idle: bool,
    live_indexes: &[usize],
    desired_addresses: &Arc<std::sync::RwLock<std::collections::HashMap<usize, String>>>,
    cellular_bind_addresses: &std::collections::HashSet<String>,
    auto_paused_paths: &mut std::collections::HashSet<usize>,
    paused_paths: &std::collections::HashSet<usize>,
    snapshot: &Arc<Mutex<AndroidSessionSnapshot>>,
    suppressed_paths: &mut std::collections::HashSet<usize>,
    supervisor_paths_tx: &tokio::sync::mpsc::UnboundedSender<PathsUpdate>,
) {
    if !battery_saver {
        return;
    }
    let desired = desired_addresses
        .read()
        .expect("path address map lock poisoned");
    let desired_auto = desired_auto_paused(
        battery_saver,
        idle,
        live_indexes,
        &desired,
        cellular_bind_addresses,
    );
    if desired_auto != *auto_paused_paths {
        if desired_auto.is_empty() {
            alog_info!("Worker: battery saver resumed cellular paths");
        } else {
            alog_info!(
                "Worker: battery saver parked cellular paths {:?} (idle, non-cellular path up)",
                desired_auto
            );
        }
        *auto_paused_paths = desired_auto;
        sync_paused_snapshot_flags(snapshot, paused_paths, auto_paused_paths);
    }
    let desired_suppressed = desired_suppressed_paths(
        battery_saver,
        idle,
        live_indexes,
        &desired,
        cellular_bind_addresses,
    );
    if desired_suppressed != *suppressed_paths {
        let parked: Vec<usize> = desired_suppressed
            .difference(suppressed_paths)
            .copied()
            .collect();
        let unparked: Vec<usize> = suppressed_paths
            .difference(&desired_suppressed)
            .copied()
            .collect();
        if !parked.is_empty() {
            alog_info!(
                "Worker: battery saver suppressed supervisor re-dial for cellular paths {:?}",
                parked
            );
        }
        if !unparked.is_empty() {
            alog_info!(
                "Worker: battery saver resumed supervisor re-dial for cellular paths {:?}",
                unparked
            );
        }
        *suppressed_paths = desired_suppressed;
        let _ = supervisor_paths_tx.send(PathsUpdate {
            added: Vec::new(),
            removed: Vec::new(),
            parked,
            unparked,
            server_resolved_address: None,
        });
    }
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
) {
    update_snapshot(snapshot, |session_snapshot| {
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
                    kind: client_transport_kind(transport).to_owned(),
                    active: index == active_index,
                    paused: prior.map(|stat| stat.paused).unwrap_or(false),
                    outbound_bytes: prior.map(|stat| stat.outbound_bytes).unwrap_or(0),
                    inbound_bytes: prior.map(|stat| stat.inbound_bytes).unwrap_or(0),
                    wire_tx_bytes: wire.map(|stats| stats.tx_bytes),
                    wire_rx_bytes: wire.map(|stats| stats.rx_bytes),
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

/// Install the rustls crypto provider (ring) once. On Android this
/// is also done in JNI_OnLoad; on desktop there is no load hook, so
/// every entry point that opens a TLS connection ensures it first
/// (4.95 — without this the worker thread panics with "Could not
/// automatically determine the process-level CryptoProvider" the
/// first time it opens a TLS connection). `install_default` is
/// idempotent: it errors if a provider is already installed, which
/// we ignore.
fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn stop_android_session() {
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
        handle.cancel_token.cancel();
        let _ = handle.outbound_tx.send(Vec::new());
        if let Some(worker) = handle.worker.take() {
            let (done_tx, done_rx) = std::sync::mpsc::sync_channel::<()>(1);
            thread::spawn(move || {
                let _ = worker.join();
                let _ = done_tx.send(());
            });

            if done_rx.recv_timeout(ANDROID_STOP_JOIN_TIMEOUT).is_err() {
                alog_warn!(
                    "stop_android_session: worker join timed out after {:?}; continuing teardown",
                    ANDROID_STOP_JOIN_TIMEOUT,
                );
            }
        }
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

fn start_android_session(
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
    _app_version_code: u64,
    storage_dir: &str,
    battery_saver: bool,
    cellular_bind_addresses_json: &str,
    traffic_rules_json: &str,
) -> anyhow::Result<()> {
    // A session opens TLS connections (QUIC / WSS transports), so
    // make sure the crypto provider is installed before the worker
    // spawns — on desktop there is no JNI_OnLoad to do it.
    ensure_crypto_provider();
    #[cfg(target_os = "android")]
    if diagnostics_upload_enabled {
        init_log_ring(storage_dir);
    }
    alog_info!(
        "Starting Android session: server={} resolved={} protocols={} paths={} bind={}",
        server_address,
        resolved_server_address,
        protocol_csv,
        path_count,
        bind_addresses_json
    );

    stop_android_session();

    // Traffic modes (4.51): install the rule table the UI handed over
    // before the worker starts pinning flows, so no packet is ever
    // pinned under a stale or empty engine.
    set_traffic_mode_engine(traffic_rules_json);

    // Grades (4.117 slice 2): a new session starts with no grades —
    // the per-session store below is created fresh, so the previous
    // session's grades can never rank this session's paths. The
    // core trackers are the single producer; nothing is pushed.
    let grades = Arc::new(Mutex::new(SessionGrades::new()));
    let worker_grades = Arc::clone(&grades);

    let (outbound_tx, mut outbound_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let inbound_queue = Arc::new(Mutex::new(VecDeque::new()));
    let worker_inbound_queue = Arc::clone(&inbound_queue);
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
        interception: None,
    }));
    let worker_snapshot = Arc::clone(&snapshot);
    let cancel_token = CancellationToken::new();
    let worker_cancel_token = cancel_token.clone();
    let worker_snapshot_panic = Arc::clone(&snapshot);
    let mut config = android_client_config(
        server_address,
        resolved_server_address,
        server_public_key,
        storage_dir,
    );
    let protocols = parse_protocol_list(protocol_csv);
    let bind_addresses = parse_bind_address_list(bind_addresses_json);
    if !protocols.is_empty() {
        config.client.allow_insecure_debug_transports = protocols
            .iter()
            .any(|protocol| protocol.eq_ignore_ascii_case("naive_tcp"));
        config.client.preferred_protocols = protocols;
    }
    // Battery saver: WireGuard first (cheapest transport per byte),
    // applied to the effective list whether it came from the server
    // record or the default. When off, the order is untouched.
    config.client.battery_saver = battery_saver;
    config.client.cellular_bind_addresses =
        parse_bind_address_list(cellular_bind_addresses_json);
    if battery_saver {
        prefer_wireguard_first(&mut config.client.preferred_protocols);
    }
    if !bind_addresses.is_empty() {
        config.client.path_bind_addresses = bind_addresses;
    }
    config.client.peer_share_enabled = peer_share_enabled;
    config.client.peer_share_max_consumers = peer_share_max_consumers.max(1);
    config.client.peer_share_relay_bandwidth_kbps = peer_share_relay_bandwidth_kbps;
    config.client.diagnostics_upload_enabled = diagnostics_upload_enabled;
    config.client.diagnostics_upload_period_secs = diagnostics_upload_period_secs;
    if let Some(bind_address) = normalize_optional_string(peer_share_bind_address) {
        config.client.peer_share_bind_address = bind_address;
    }
    if let Some(advertise_ip) = normalize_optional_string(peer_share_advertise_ip) {
        config.client.peer_share_advertise_ip = advertise_ip;
    }
    // Wire in the socket protect callback so session sockets bypass the VPN.
    #[cfg(target_os = "android")]
    {
        config.socket_protect = Some(SocketProtectFn(Arc::new(|fd| protect_fd(fd))));
        config.socket_network_bind = Some(SocketNetworkBindFn(Arc::new(|fd, bind_address| {
            bind_socket_to_network(fd, bind_address)
        })));
    }

    let (path_control_tx, mut path_control_rx) =
        tokio::sync::mpsc::unbounded_channel::<PathControl>();
    // The worker thread moves its own clone: the snapshot holds one
    // Arc and the worker increments the other; the JSON reads live.
    let worker_wakeup_stats = Arc::clone(&wakeup_stats);
    let worker = thread::spawn(move || {
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(err) => {
                alog_error!("Failed to create tokio runtime: {}", err);
                update_snapshot(&worker_snapshot, |session_snapshot| {
                    session_snapshot.state = "error".to_owned();
                    session_snapshot.last_error =
                        Some(format!("failed to create tokio runtime: {err}"));
                });
                return;
            }
        };

        let catch_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            runtime.block_on(async move {
            // Doze flag (4.77), shared with the diagnostics
            // uploader (uploads deferred while dozing) and the
            // peer runtime (advertising paused, relay attempts
            // deferred while dozing). The worker owns it and flips
            // it from `PathControl::DeviceIdleMode`; created here,
            // ahead of the uploader spawn, so both consumers can
            // share it. Created even when diagnostics uploads are
            // disabled — the peer runtime still needs it.
            let device_idle_mode_flag = Arc::new(AtomicBool::new(false));
            // Periodic diagnostics upload: silent on success by design;
            // only failures surface here as warnings (and those warnings
            // themselves land in the ring for the next upload).
            #[cfg(target_os = "android")]
            if config.client.diagnostics_upload_enabled {
                // Restored: 4.95 removed this binding as dead, but the
                // Android-only use below still needs it (E0425 on Android).
                let diagnostics_client_build = _app_version_code.to_string();
                let _diagnostics_task = bonded_client::diagnostics::spawn_diagnostics_uploader(
                    config.clone(),
                    diagnostics_client_build.clone(),
                    std::sync::Arc::new(|| log_ring_read()),
                    std::sync::Arc::new(|message: String| {
                        alog_warn!("{message}");
                    }),
                    Some(device_idle_mode_flag.clone()),
                );
            }
            alog_info!("Worker: establishing transport paths");
            // Bench instrumentation (quic-probe-diag): the WAN-session
            // dials observably never invoked the network-bind callback
            // while LAN-session dials did. Record, per establishment
            // cycle, whether this worker's config actually carries the
            // callbacks — distinguishing "config lost them" from
            // "the dial path skipped them".
            alog_info!(
                "Worker: establish config callbacks protect={} network_bind={}",
                config.socket_protect.is_some(),
                config.socket_network_bind.is_some()
            );
            let requested_paths = path_count.max(1);
            // Path indexes of the transports establishment returns, in
            // lockstep with `transports` below: establishment now yields
            // whatever subset of the requested paths connected (a dead
            // path no longer vetoes the session), and the supervisor
            // needs the true indexes to re-dial the missing ones.
            let session_path_indexes: Vec<usize>;
            let mut transports = match tokio::time::timeout(
                ANDROID_PATH_ESTABLISH_TIMEOUT,
                establish_transport_paths_with_observer(&config, requested_paths, |message| {
                    alog_info!("Worker: {message}");
                    // The client emits a machine-readable marker when a
                    // path's attempt fails server-identity verification;
                    // record it for the app to surface as an interception
                    // warning attributed to that path.
                    if let Some(rest) =
                        message.strip_prefix("server-identity-mismatch path_index=")
                    {
                        if let Some((index, detail)) = rest.split_once(" detail=") {
                            if let Ok(path_index) = index.parse::<usize>() {
                                record_interception(
                                    &worker_snapshot,
                                    Some(path_index),
                                    detail.to_owned(),
                                );
                            }
                        }
                    }
                }),
            )
            .await
            {
                Ok(Ok(established)) => {
                    session_path_indexes =
                        established.iter().map(|(path_index, _)| *path_index).collect();
                    alog_info!(
                        "Transport paths established: count={} path_indexes={:?}",
                        established.len(),
                        session_path_indexes
                    );
                    let transports: Vec<ClientTransport> =
                        established.into_iter().map(|(_, transport)| transport).collect();
                    for (index, transport) in transports.iter().enumerate() {
                        let kind = client_transport_kind(transport);
                        alog_info!("  transport[{}] = {}", index, kind);
                    }
                    let now_ms = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_millis() as u64)
                        .unwrap_or(0);
                    sync_transport_snapshot(&worker_snapshot, &transports, 0);
                    publish_path_stats(
                        &worker_snapshot,
                        &transports,
                        &session_path_indexes
                            .iter()
                            .map(|index| Some(*index))
                            .collect::<Vec<_>>(),
                        0,
                    );
                    update_snapshot(&worker_snapshot, |session_snapshot| {
                        session_snapshot.state = "connected".to_owned();
                        session_snapshot.connected_at_ms = now_ms;
                        session_snapshot.last_error = None;
                    });
                    transports
                }
                Ok(Err(err)) => {
                    alog_error!("Failed to establish transport paths: {}", err);
                    // Establishment returns Err only for a server-identity
                    // failure. If no per-path marker was recorded (the
                    // pre-session identity gate failed, before any path
                    // existed), record it unattributed so the app still
                    // surfaces the warning.
                    if is_identity_failure_text(&format!("{err:#}")) {
                        let already_recorded = worker_snapshot
                            .lock()
                            .expect("android session snapshot lock poisoned")
                            .interception
                            .is_some();
                        if !already_recorded {
                            record_interception(
                                &worker_snapshot,
                                None,
                                format!("{err:#}"),
                            );
                        }
                    }
                    update_snapshot(&worker_snapshot, |session_snapshot| {
                        session_snapshot.state = "error".to_owned();
                        session_snapshot.last_error = Some(err.to_string());
                    });
                    return;
                }
                Err(_) => {
                    let message = format!(
                        "timed out after {}s while establishing transport paths",
                        ANDROID_PATH_ESTABLISH_TIMEOUT.as_secs()
                    );
                    alog_error!("{}", message);
                    update_snapshot(&worker_snapshot, |session_snapshot| {
                        session_snapshot.state = "error".to_owned();
                        session_snapshot.last_error = Some(message.clone());
                    });
                    return;
                }
            };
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
            // ahead of the peer runtime start, so the runtime can
            // share it.
            let path_addresses: Arc<
                std::sync::RwLock<std::collections::HashMap<usize, String>>,
            > = Arc::new(std::sync::RwLock::new(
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
            let (peer_transport_tx, mut peer_transport_rx) = tokio::sync::mpsc::unbounded_channel();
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
            let mut display_interactive = true;
            // Doze state (4.77): local mirror of
            // `device_idle_mode_flag` for the heartbeat gate below;
            // the shared flag feeds the diagnostics uploader and
            // the peer runtime. Defaults to false (not dozing) —
            // the platform layer re-pushes the current state at
            // session start.
            let mut device_idle_mode = false;
            let _peer_share_runtime = if config.client.peer_share_enabled {
                let peer_snapshot = Arc::clone(&worker_snapshot);
                let peer_logger = Arc::new(move |message: String| {
                    alog_info!("PeerShare: {}", message);
                    update_snapshot(&peer_snapshot, |session_snapshot| {
                        if message == "registered upstream relay session" {
                            session_snapshot.accepted_peer_relay_count =
                                session_snapshot.accepted_peer_relay_count.saturating_add(1);
                        } else if message.starts_with("relay loop terminated:") {
                            session_snapshot.accepted_peer_relay_count =
                                session_snapshot.accepted_peer_relay_count.saturating_sub(1);
                        }
                        session_snapshot.peer_relay_count = session_snapshot
                            .peer_relay_count
                            .max(session_snapshot.accepted_peer_relay_count);
                    });
                });
                match peer_runtime::start_peer_share_runtime(
                    &config,
                    peer_transport_tx,
                    Some(peer_logger),
                    Some(peer_runtime::ProviderPathSource::Live(path_addresses.clone())),
                    Some(peer_pacing_idle.clone()),
                    Some(device_idle_mode_flag.clone()),
                )
                .await {
                    Ok(runtime) => {
                        // Hand the runtime's live relay counters to the
                        // snapshot so the app can show what others used
                        // through this phone's paths.
                        let relay_stats = runtime.relay_stats();
                        update_snapshot(&worker_snapshot, |session_snapshot| {
                            session_snapshot.relay_stats = relay_stats;
                        });
                        Some(runtime)
                    }
                    Err(err) => {
                        // Peer-share is an enhancement, not the session itself:
                        // degrade to a direct-paths-only session instead of
                        // tearing down transports that already connected.
                        alog_error!(
                            "Peer-share runtime failed to start; continuing without peer-share: {}",
                            err
                        );
                        update_snapshot(&worker_snapshot, |session_snapshot| {
                            session_snapshot.peer_share_error = Some(err.to_string());
                        });
                        None
                    }
                }
            } else {
                None
            };
            // Dial-back notifications (4.57): the session worker
            // intercepts FLAG_PEER_DIAL_BACK frames on this
            // session's transports and forwards them to the peer
            // runtime's dial-back handler, which dials the
            // consumer back. None when peer-share is off or the
            // runtime is consumer-only (no handler exists).
            let dial_back_tx = _peer_share_runtime
                .as_ref()
                .and_then(|runtime| runtime.dial_back_tx());
            // Complete server-side session binding on every path with an
            // initial PING/PONG discovery exchange, mirroring the Linux
            // packet loop. The server binds the session to the first frame
            // it receives after authentication (resolve_session_binding)
            // and answers the ping with a PONG carrying the authoritative
            // session id, which the frame state below adopts. Without this
            // exchange the session sent nothing until the heartbeat,
            // and any teardown inside that window (e.g. the pre-129
            // peer-share failure path) closed the transports before the
            // server ever saw a frame — the server logged "failed to
            // receive initial session frame" and no session ever bound.
            let mut session_id: u32 = 0;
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
            let mut path_index = 0_usize;
            // Discovery timing (4.61): elapsed times below let a
            // client log be correlated with the server log to tell
            // "ping never sent" (send error) from "ping lost / server
            // never answered" (client timeout, no server-side bind)
            // from "pong lost" (server bound the session, client
            // timed out anyway).
            let discovery_start = Instant::now();
            // Worker epoch: one value for this worker's whole life,
            // carried on every session-start binding PING so the
            // server can retire transports left by a previous worker
            // (see FLAG_SESSION_EPOCH). Supervisor re-dials never
            // carry it (same worker, same epoch).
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
                    alog_warn!(
                        "Worker: discovery path {} ({}) PING send failed ({}ms into discovery): {}",
                        path_index, kind, discovery_start.elapsed().as_millis(), err
                    );
                    transports.remove(path_index);
                    candidate_paths.remove(path_index);
                    continue;
                }
                let ping_sent_at = Instant::now();
                alog_info!(
                    "Worker: discovery path {} ({}) sent session PING ({}ms into discovery)",
                    path_index, kind, discovery_start.elapsed().as_millis()
                );
                match tokio::time::timeout(
                    Duration::from_secs(10),
                    transports[path_index].recv(),
                )
                .await
                {
                    Ok(Ok(frame)) if frame.header.flags & FLAG_PONG != 0 => {
                        session_id = frame.header.connection_id;
                        alog_info!(
                            "Worker: path {} ({}) bound to session {} (PONG {}ms after PING)",
                            path_index, kind, session_id, ping_sent_at.elapsed().as_millis()
                        );
                        path_index += 1;
                    }
                    Ok(Ok(frame)) => {
                        // A dial-back notification can arrive while
                        // binding (the session is registered at auth,
                        // before the binding PONG): forward it to the
                        // dial-back handler and re-send the binding
                        // ping instead of failing session start on a
                        // non-PONG frame (4.57).
                        if peer_runtime::forward_dial_back_frame(&frame, &dial_back_tx) {
                            continue;
                        }
                        let message = format!(
                            "expected session announcement pong on path {path_index} ({}), got a frame with flags={} ({}ms after PING)",
                            kind, frame.header.flags, ping_sent_at.elapsed().as_millis()
                        );
                        alog_error!("Worker: {}", message);
                        update_snapshot(&worker_snapshot, |session_snapshot| {
                            session_snapshot.state = "error".to_owned();
                            session_snapshot.last_error = Some(message);
                        });
                        close_client_transports(&mut transports).await;
                        return;
                    }
                    Ok(Err(err)) => {
                        alog_warn!(
                            "Worker: discovery path {} ({}) recv failed ({}ms after PING): {}",
                            path_index, kind, ping_sent_at.elapsed().as_millis(), err
                        );
                        transports.remove(path_index);
                        candidate_paths.remove(path_index);
                    }
                    Err(_) => {
                        alog_warn!(
                            "Worker: discovery path {} ({}) epoch PING timed out ({}ms after PING); retrying as plain PING",
                            path_index, kind, ping_sent_at.elapsed().as_millis()
                        );
                        // Old servers drop non-empty PINGs without a
                        // PONG, so an epoch binding times out against
                        // them. Retry once as a plain PING before
                        // giving up on the path; a new server answers
                        // the epoch PING, so this costs nothing there
                        // (a late epoch PONG also satisfies the retry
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
                                    Ok(Ok(frame))
                                        if frame.header.flags & FLAG_PONG != 0 =>
                                    {
                                        session_id = frame.header.connection_id;
                                        alog_info!(
                                            "Worker: path {} ({}) bound to session {} (plain retry, PONG {}ms after retry PING)",
                                            path_index, kind, session_id, retry_sent_at.elapsed().as_millis()
                                        );
                                        path_index += 1;
                                        true
                                    }
                                    _ => false,
                                }
                            }
                            Err(err) => {
                                alog_warn!(
                                    "Worker: discovery path {} ({}) plain-retry PING send failed ({}ms since epoch PING): {}",
                                    path_index, kind, ping_sent_at.elapsed().as_millis(), err
                                );
                                false
                            }
                        };
                        if !retried {
                            alog_warn!(
                                "Worker: path {} ({}) timed out during session discovery ({}ms since epoch PING)",
                                path_index, kind, ping_sent_at.elapsed().as_millis()
                            );
                            transports.remove(path_index);
                            candidate_paths.remove(path_index);
                        }
                    }
                }
            }
            if transports.is_empty() {
                let message =
                    "all transport paths failed session discovery".to_owned();
                alog_error!("Worker: {}", message);
                update_snapshot(&worker_snapshot, |session_snapshot| {
                    session_snapshot.state = "error".to_owned();
                    session_snapshot.last_error = Some(message);
                });
                return;
            }
            sync_transport_snapshot(&worker_snapshot, &transports, 0);
            publish_path_stats(
                &worker_snapshot,
                &transports,
                &candidate_paths
                    .iter()
                    .map(|index| Some(*index))
                    .collect::<Vec<_>>(),
                0,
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
            let mut paused_paths: std::collections::HashSet<usize> =
                std::collections::HashSet::new();
            // Battery-saver auto-pause (see compute_auto_paused): a
            // separate set from the debug pause above, so toggling one
            // never touches the other. The send predicate treats a path
            // as paused if either set contains it.
            let mut auto_paused_paths: std::collections::HashSet<usize> =
                std::collections::HashSet::new();
            // Battery-saver supervisor suppression (4.64): the
            // cellular path indexes the worker has told the
            // supervisor to stop re-dialing. Unlike the live
            // auto-pause set above, this covers DEAD cellular paths
            // too — a dead path is not in the live set, so it is
            // computed from the park condition, not the live set
            // (see `desired_suppressed_paths`). Starts empty: the
            // session is not idle yet, so nothing is suppressed.
            let mut suppressed_paths: std::collections::HashSet<usize> =
                std::collections::HashSet::new();
            let mut cellular_bind_addresses: std::collections::HashSet<String> =
                config.client.cellular_bind_addresses.iter().cloned().collect();
            let (path_lost_tx, path_lost_rx) =
                tokio::sync::mpsc::unbounded_channel::<usize>();
            let (redial_outcome_tx, mut redial_outcome_rx) =
                tokio::sync::mpsc::unbounded_channel::<RedialOutcome>();
            let (supervisor_paths_tx, supervisor_paths_rx) =
                tokio::sync::mpsc::unbounded_channel::<PathsUpdate>();
            // Receivers are held as Options so a supervisor spawned
            // mid-session (a session that started single-path and
            // grew) can take them; the setup spawn below takes them
            // in the multi-path case. Unsent path updates buffer
            // harmlessly when no supervisor exists yet.
            let mut supervisor_paths_rx = Some(supervisor_paths_rx);
            let mut path_lost_rx = Some(path_lost_rx);
            let supervisor_log: Arc<dyn Fn(String) + Send + Sync> =
                Arc::new(|message: String| {
                    alog_info!("PathSupervisor: {message}");
                });
            let mut supervisor_present = false;
            let _path_supervisor = if requested_paths >= 2 {
                supervisor_present = true;
                Some(spawn_path_supervisor(
                    config.clone(),
                    requested_paths,
                    (0..requested_paths).collect(),
                    candidate_paths.clone(),
                    suppressed_paths.iter().copied().collect(),
                    session_id,
                    worker_cancel_token.clone(),
                    path_lost_rx.take().expect("supervisor lost channel"),
                    supervisor_paths_rx.take().expect("supervisor paths channel"),
                    path_addresses.clone(),
                    redial_outcome_tx.clone(),
                    supervisor_log.clone(),
                    Arc::clone(&wakeup_stats),
                ))
            } else {
                None
            };
            let mut active_index = 0_usize;
            // Adaptive traffic mode (4.100): one AdaptiveFlow per
            // flow, keyed by the direction-independent flow key (so
            // a reply matches the entry its outbound packets
            // created), in the table the pin point below consults
            // for every packet. The epoch is the session's
            // monotonic clock for decide's now_ms; the table itself
            // is created per session, so a flow never carries
            // adaptive state across a restart.
            let mut adaptive_flows = bonded_core::adaptive::AdaptiveFlowTable::new();
            let adaptive_epoch = Instant::now();
            let mut session = SessionState::new(session_id);
            let mut ping_sequence = 0u64;
            let mut last_ping_sent_ms: Option<u64> = None;
            // Consecutive heartbeat ping failures per standby
            // transport index. Indices are only stable while the
            // transport set keeps its size, so the map is cleared
            // whenever the count changes (checked each tick).
            let mut standby_ping_failures: std::collections::HashMap<usize, u8> =
                std::collections::HashMap::new();
            let mut last_transport_count = transports.len();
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
            const HEARTBEAT_ACTIVE_INTERVAL: Duration = Duration::from_secs(10);
            let mut heartbeat = tokio::time::interval(HEARTBEAT_ACTIVE_INTERVAL);
            heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut last_traffic = Instant::now();
            let mut last_transport_change = Instant::now();
            let mut heartbeat_idle = false;
            // Heartbeat hysteresis (4.65): consecutive ticks with
            // user traffic observed, and the previous tick's time.
            // A tick counts when last_traffic advanced since the
            // previous tick; any quiet tick resets the count.
            let mut heartbeat_traffic_ticks: u32 = 0;
            let mut prev_heartbeat_tick = Instant::now();
            // Standby-ping timer (4.74): standbys are pinged every
            // 60 s while active, not every 10 s tick. Seeded in the
            // past so the first active tick pings every path and
            // proves the set early, then every 60 s after.
            let mut last_standby_ping = Instant::now() - STANDBY_PING_INTERVAL;
            // Consume the immediate first tick so the first ping fires after 10s, not instantly.
            heartbeat.tick().await;

            loop {
                tokio::select! {
                    _ = worker_cancel_token.cancelled() => {
                        alog_info!("Worker: cancellation requested");
                        close_client_transports(&mut transports).await;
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
                                update_snapshot(
                                    &worker_snapshot,
                                    |session_snapshot| {
                                        for stat in session_snapshot
                                            .path_stats
                                            .iter_mut()
                                        {
                                            if stat.path_index == Some(path_index) {
                                                stat.paused = paused;
                                            }
                                        }
                                    },
                                );
                                alog_info!(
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
                                // immediately.
                                display_interactive = interactive;
                                let idle_now = is_idle(
                                    last_traffic,
                                    last_transport_change,
                                    Instant::now(),
                                );
                                peer_pacing_idle.store(
                                    !interactive && idle_now,
                                    Ordering::Relaxed,
                                );
                                alog_info!(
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
                                // the local mirror; the uploader and
                                // the peer runtime read the shared
                                // flag.
                                device_idle_mode = idle;
                                device_idle_mode_flag
                                    .store(idle, Ordering::Relaxed);
                                alog_info!("Worker: device idle mode={idle}");
                            }
                            Some(PathControl::Reset { path_index }) => {
                                if let Some(vec_index) =
                                    path_index_map.vec_index_of(path_index)
                                {
                                    paused_paths.remove(&path_index);
                                    last_transport_change = Instant::now();
                                    let mut transport =
                                        transports.remove(vec_index);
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
                                    // immediately on path loss.
                                    reevaluate_auto_paused(
                                        config.client.battery_saver,
                                        is_idle(
                                            last_traffic,
                                            last_transport_change,
                                            Instant::now(),
                                        ),
                                        &path_index_map.path_indexes(),
                                        &path_addresses,
                                        &cellular_bind_addresses,
                                        &mut auto_paused_paths,
                                        &paused_paths,
                                        &worker_snapshot,
                                        &mut suppressed_paths,
                                        &supervisor_paths_tx,
                                    );
                                    sync_transport_snapshot(
                                        &worker_snapshot,
                                        &transports,
                                        active_index,
                                    );
                                    publish_path_stats(
                                        &worker_snapshot,
                                        &transports,
                                        &path_index_slots(
                                            &path_index_map,
                                            transports.len(),
                                        ),
                                        active_index,
                                    );
                                    alog_info!(
                                        "Worker: path {} reset by debug control",
                                        path_index
                                    );
                                    if transports.is_empty() {
                                        // No supervisor on a single-path
                                        // session: nothing will re-dial,
                                        // so fail the session and let the
                                        // platform layer restart it.
                                        update_snapshot(
                                            &worker_snapshot,
                                            |session_snapshot| {
                                                session_snapshot.state =
                                                    "error".to_owned();
                                                session_snapshot.last_error =
                                                    Some(format!(
                                                        "path {path_index} reset with no other transport; restarting session"
                                                    ));
                                            },
                                        );
                                        break;
                                    }
                                    let _ = path_lost_tx.send(path_index);
                                } else {
                                    alog_warn!(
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
                                        alog_info!(
                                            "Worker: server address refreshed {} -> {}",
                                            config.client.server_resolved_address,
                                            fresh
                                        );
                                        config.client.server_resolved_address =
                                            fresh.clone();
                                        let _ = supervisor_paths_tx.send(
                                            PathsUpdate {
                                                added: Vec::new(),
                                                removed: Vec::new(),
                                                parked: Vec::new(),
                                                unparked: Vec::new(),
                                                server_resolved_address: Some(fresh),
                                            },
                                        );
                                    }
                                    None => {
                                        alog_info!(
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
                                cellular_bind_addresses =
                                    new_cellular.into_iter().collect();
                                // Surgical path-set update: surviving
                                // transports are never touched (no
                                // session restart, no re-dial of
                                // healthy paths). Only remove what
                                // vanished and queue what appeared.
                                let live_indexes: std::collections::HashSet<usize> =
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
                                    alog_info!(
                                        "Worker: path-set change is a no-op"
                                    );
                                } else {
                                    alog_info!(
                                        "Worker: path-set change removed={:?} added={:?}",
                                        removed, added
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
                                            let mut observed: Option<String> = None;
                                            update_snapshot(
                                                &worker_snapshot,
                                                |session_snapshot| {
                                                    observed = session_snapshot
                                                        .path_stats
                                                        .iter()
                                                        .find(|stat| {
                                                            stat.path_index
                                                                == Some(*path_index)
                                                        })
                                                        .and_then(|stat| {
                                                            stat.server_seen_address.clone()
                                                        });
                                                },
                                            );
                                            if let Some(observed) = observed {
                                                retire_observed.push(observed);
                                            }
                                            let mut transport =
                                                transports.remove(vec_index);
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
                                    if !removed.is_empty() {
                                        reevaluate_auto_paused(
                                            config.client.battery_saver,
                                            is_idle(
                                                last_traffic,
                                                last_transport_change,
                                                Instant::now(),
                                            ),
                                            &path_index_map.path_indexes(),
                                            &path_addresses,
                                            &cellular_bind_addresses,
                                            &mut auto_paused_paths,
                                            &paused_paths,
                                            &worker_snapshot,
                                            &mut suppressed_paths,
                                            &supervisor_paths_tx,
                                        );
                                    }
                                    let added_indexes: Vec<usize> = added
                                        .iter()
                                        .map(|(index, _)| *index)
                                        .collect();
                                    if supervisor_present {
                                        let _ = supervisor_paths_tx.send(PathsUpdate {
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
                                        if desired.len() >= 2 {
                                            if let (Some(lost_rx), Some(paths_rx)) = (
                                                path_lost_rx.take(),
                                                supervisor_paths_rx.take(),
                                            ) {
                                                spawn_path_supervisor(
                                                    config.clone(),
                                                    requested_paths,
                                                    desired,
                                                    present,
                                                    suppressed_paths.iter().copied().collect(),
                                                    session_id,
                                                    worker_cancel_token.clone(),
                                                    lost_rx,
                                                    paths_rx,
                                                    path_addresses.clone(),
                                                    redial_outcome_tx.clone(),
                                                    supervisor_log.clone(),
                                                    Arc::clone(&wakeup_stats),
                                                );
                                                supervisor_present = true;
                                                let _ = supervisor_paths_tx.send(
                                                    PathsUpdate {
                                                        added: added_indexes,
                                                        removed: removed.clone(),
                                                        parked: Vec::new(),
                                                        unparked: Vec::new(),
                                                        server_resolved_address: None,
                                                    },
                                                );
                                            }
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
                                    sync_transport_snapshot(
                                        &worker_snapshot,
                                        &transports,
                                        active_index,
                                    );
                                    publish_path_stats(
                                        &worker_snapshot,
                                        &transports,
                                        &path_index_slots(
                                            &path_index_map,
                                            transports.len(),
                                        ),
                                        active_index,
                                    );
                                    if path_index_map.path_indexes().is_empty() {
                                        // No direct path left: nothing
                                        // will re-dial (and an idle
                                        // session is reaped server-side
                                        // anyway), so fail the session
                                        // and let the platform layer
                                        // restart it when an interface
                                        // returns.
                                        update_snapshot(
                                            &worker_snapshot,
                                            |session_snapshot| {
                                                session_snapshot.state =
                                                    "error".to_owned();
                                                session_snapshot.last_error =
                                                    Some("all direct paths removed by path-set change; restarting session".to_owned());
                                            },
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
                                            if idx < active_index {
                                                active_index -= 1;
                                            }
                                            let _ = tokio::time::timeout(
                                                ANDROID_TRANSPORT_CLOSE_TIMEOUT,
                                                old.close(),
                                            )
                                            .await;
                                            retired += 1;
                                        }
                                    }
                                }
                                if retired > 0 {
                                    alog_info!(
                                        "Worker: retired {} superseded peer-relay transport(s) for peer={}",
                                        retired,
                                        new_peer
                                    );
                                }
                            }
                            transports.push(transport);
                            sync_transport_snapshot(&worker_snapshot, &transports, active_index);
                            publish_path_stats(
                                &worker_snapshot,
                                &transports,
                                &path_index_slots(&path_index_map, transports.len()),
                                active_index,
                            );
                            alog_info!(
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
                                    alog_warn!(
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
                                    alog_warn!(
                                        "Worker: path {} re-dial went stale (current {:?}, dialed {:?}); closed",
                                        path_index, current_address, bind_address
                                    );
                                    let _ = path_lost_tx.send(path_index);
                                } else {
                                    transports.push(transport);
                                    path_index_map
                                        .insert(transports.len() - 1, path_index);
                                    sync_transport_snapshot(
                                        &worker_snapshot,
                                        &transports,
                                        active_index,
                                    );
                                    publish_path_stats(
                                        &worker_snapshot,
                                        &transports,
                                        &path_index_slots(
                                            &path_index_map,
                                            transports.len(),
                                        ),
                                        active_index,
                                    );
                                    alog_info!(
                                        "Worker: path {} restored by supervisor total={}",
                                        path_index,
                                        transports.len()
                                    );
                                }
                            }
                            Some(RedialOutcome::SessionDead { reason, path_index }) => {
                                alog_error!(
                                    "Worker: path supervisor reports the session is dead: {}",
                                    reason
                                );
                                if is_identity_failure_text(&reason) {
                                    record_interception(
                                        &worker_snapshot,
                                        path_index,
                                        reason.clone(),
                                    );
                                }
                                update_snapshot(&worker_snapshot, |session_snapshot| {
                                    session_snapshot.state = "error".to_owned();
                                    session_snapshot.last_error = Some(reason);
                                });
                                close_client_transports(&mut transports).await;
                                break;
                            }
                            None => {}
                        }
                    }
                    maybe_packet = outbound_rx.recv() => {
                        match maybe_packet {
                            Some(packet) => {
                                if packet.is_empty() && worker_cancel_token.is_cancelled() {
                                    alog_info!("Worker: stop signal received");
                                    break;
                                }

                                // Battery saver: a traffic burst resumes
                                // parked cellular paths immediately so
                                // the burst can spread; re-parking
                                // happens on a later tick once the
                                // session is idle again.
                                if !auto_paused_paths.is_empty() {
                                    auto_paused_paths.clear();
                                    sync_paused_snapshot_flags(
                                        &worker_snapshot,
                                        &paused_paths,
                                        &auto_paused_paths,
                                    );
                                    alog_info!(
                                        "Worker: battery saver resumed cellular paths on traffic burst"
                                    );
                                }

                                let packet_len = packet.len() as u64;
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
                                // way). A flow pinned by a rule to
                                // another mode never reaches the
                                // table — the engine's order stands.
                                let engine = traffic_mode_engine_snapshot();
                                // Grade totals for this packet's pin
                                // decision, from the session's grade
                                // store (no locks held into the pin
                                // call: the snapshot guard is dropped
                                // before the store is read).
                                let grade_totals = {
                                    let stats = worker_snapshot
                                        .lock()
                                        .expect("android session snapshot lock poisoned")
                                        .path_stats
                                        .clone();
                                    worker_grades
                                        .lock()
                                        .map(|store| store.totals_in_order(&stats))
                                        .unwrap_or_default()
                                };
                                let pin = adaptive_flows.pin_for_packet(
                                    &engine,
                                    &packet,
                                    transports.len(),
                                    active_index,
                                    &path_signals(
                                        &worker_snapshot,
                                        &grade_totals,
                                        transports.len(),
                                    ),
                                    adaptive_epoch.elapsed().as_millis() as u64,
                                );
                                // Redundant (4.54): a flow in this mode
                                // is NOT pinned — its packet is fanned
                                // out to every live transport, and the
                                // frame carries FLAG_REDUNDANT so the
                                // server fans the return traffic out
                                // the same way (the server has no rule
                                // table; the flag is the signaling).
                                // An adaptive handover duplicates the
                                // same way, on its two legs.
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
                                                    || auto_paused_paths.contains(&path)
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
                                                alog_warn!(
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
                                                    let _ = path_lost_tx.send(lost_path);
                                                }
                                                last_transport_change = Instant::now();
                                                transports.remove(index);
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
                                                reevaluate_auto_paused(
                                                    config.client.battery_saver,
                                                    is_idle(
                                                        last_traffic,
                                                        last_transport_change,
                                                        Instant::now(),
                                                    ),
                                                    &path_index_map.path_indexes(),
                                                    &path_addresses,
                                                    &cellular_bind_addresses,
                                                    &mut auto_paused_paths,
                                                    &paused_paths,
                                                    &worker_snapshot,
                                                    &mut suppressed_paths,
                                                    &supervisor_paths_tx,
                                                );
                                                sync_transport_snapshot(
                                                    &worker_snapshot,
                                                    &transports,
                                                    active_index,
                                                );
                                                publish_path_stats(
                                                    &worker_snapshot,
                                                    &transports,
                                                    &path_index_slots(
                                                        &path_index_map,
                                                        transports.len(),
                                                    ),
                                                    active_index,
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
                                                alog_warn!(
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
                                                    let _ = path_lost_tx.send(lost_path);
                                                }
                                                last_transport_change = Instant::now();
                                                transports.remove(index);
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
                                                reevaluate_auto_paused(
                                                    config.client.battery_saver,
                                                    is_idle(
                                                        last_traffic,
                                                        last_transport_change,
                                                        Instant::now(),
                                                    ),
                                                    &path_index_map.path_indexes(),
                                                    &path_addresses,
                                                    &cellular_bind_addresses,
                                                    &mut auto_paused_paths,
                                                    &paused_paths,
                                                    &worker_snapshot,
                                                    &mut suppressed_paths,
                                                    &supervisor_paths_tx,
                                                );
                                                // The removal shifts every
                                                // queued candidate above the
                                                // removed index down by one.
                                                for queued in send_queue.iter_mut() {
                                                    if *queued > index {
                                                        *queued -= 1;
                                                    }
                                                }
                                                sync_transport_snapshot(
                                                    &worker_snapshot,
                                                    &transports,
                                                    active_index,
                                                );
                                                publish_path_stats(
                                                    &worker_snapshot,
                                                    &transports,
                                                    &path_index_slots(
                                                        &path_index_map,
                                                        transports.len(),
                                                    ),
                                                    active_index,
                                                );
                                            }
                                        }
                                    }
                                }
                                if let Some(message) = fatal_error {
                                    alog_error!(
                                        "Worker: only one transport available, cannot failover"
                                    );
                                    update_snapshot(&worker_snapshot, |session_snapshot| {
                                        session_snapshot.state = "error".to_owned();
                                        session_snapshot.last_error = Some(message);
                                    });
                                    break;
                                }
                                if sent {
                                    // Outbound user traffic resets the idle clock.
                                    last_traffic = Instant::now();
                                    update_snapshot(&worker_snapshot, |session_snapshot| {
                                        session_snapshot.outbound_packets = session_snapshot.outbound_packets.saturating_add(1);
                                        session_snapshot.outbound_bytes = session_snapshot.outbound_bytes.saturating_add(packet_len);
                                        // Session-level counters count the
                                        // user packet once; each path that
                                        // carried a copy is credited its
                                        // own bytes, so a redundant packet
                                        // shows once at the session level
                                        // and N times across the paths.
                                        for index in &sent_indices {
                                            if let Some(stat) =
                                                session_snapshot.path_stats.get_mut(*index)
                                            {
                                                stat.outbound_bytes =
                                                    stat.outbound_bytes.saturating_add(packet_len);
                                            }
                                        }
                                    });
                                } else {
                                    // Every candidate failed but other
                                    // transports remain: drop the frame
                                    // (the inner IP protocols tolerate
                                    // loss) and let the supervisor restore
                                    // the direct paths.
                                    alog_warn!(
                                        "Worker: dropped outbound frame after all send candidates failed"
                                    );
                                }
                            }
                            None => {
                                alog_info!("Worker: outbound channel closed");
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
                                        if let Some(observed) = observed {
                                            let observed_ip = observed.ip();
                                            let observed = observed.to_string();
                                            update_snapshot(
                                                &worker_snapshot,
                                                |session_snapshot| {
                                                    if let Some(stat) = session_snapshot
                                                        .path_stats
                                                        .get_mut(index)
                                                    {
                                                        // Network names (4.109): the ASN
                                                        // org and PTR hostname on a row
                                                        // must describe the SAME IP. A
                                                        // named pong (carrying an ASN
                                                        // and/or a PTR) is the live pair
                                                        // for its observed address: when
                                                        // the observed IP changed since
                                                        // the names were set, the old
                                                        // names belong to the old IP, so
                                                        // clear both before applying the
                                                        // pong's names. Without the
                                                        // clear, a pong carrying only an
                                                        // ASN (PTR cache miss on the new
                                                        // IP) leaves a stale PTR from the
                                                        // old IP next to the new ASN —
                                                        // the mismatch Tom saw. A pong
                                                        // carrying no name at all (plain
                                                        // pong, old server) leaves the
                                                        // stored names alone (there is
                                                        // no introduction seed since
                                                        // 4.113).
                                                        if asn_org.is_some()
                                                            || ptr_hostname.is_some()
                                                        {
                                                            if observed_ip_changed(
                                                                stat.server_seen_address
                                                                    .as_deref(),
                                                                observed_ip,
                                                            ) {
                                                                stat.network_asn_org = None;
                                                                stat.network_ptr_hostname =
                                                                    None;
                                                            }
                                                        }
                                                        if stat.server_seen_address.as_deref()
                                                            != Some(observed.as_str())
                                                        {
                                                            stat.server_seen_address =
                                                                Some(observed);
                                                        }
                                                        if let Some(asn_org) = &asn_org {
                                                            if stat.network_asn_org.as_deref()
                                                                != Some(asn_org.as_str())
                                                            {
                                                                stat.network_asn_org =
                                                                    Some(asn_org.clone());
                                                            }
                                                        }
                                                        if let Some(ptr_hostname) = &ptr_hostname
                                                        {
                                                            if stat.network_ptr_hostname.as_deref()
                                                                != Some(ptr_hostname.as_str())
                                                            {
                                                                stat.network_ptr_hostname =
                                                                    Some(ptr_hostname.clone());
                                                            }
                                                        }
                                                    }
                                                },
                                            );
                                        }
                                        let now_ms = SystemTime::now()
                                            .duration_since(UNIX_EPOCH)
                                            .map(|d| d.as_millis() as u64)
                                            .unwrap_or(0);
                                        let rtt_ms = last_ping_sent_ms
                                            .map(|sent| now_ms.saturating_sub(sent));
                                        if let Some(rtt) = rtt_ms {
                                            alog_info!(
                                                "Heartbeat pong received: seq={} rtt={}ms",
                                                frame.header.sequence, rtt
                                            );
                                            // Every path is pinged on the
                                            // same tick, so the transport
                                            // this pong arrived on owns
                                            // this RTT.
                                            update_snapshot(&worker_snapshot, |session_snapshot| {
                                                if let Some(stat) =
                                                    session_snapshot.path_stats.get_mut(index)
                                                {
                                                    stat.last_rtt_ms = rtt;
                                                }
                                            });
                                        } else {
                                            alog_info!(
                                                "Heartbeat pong received: seq={}",
                                                frame.header.sequence
                                            );
                                        }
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
                                        adaptive_flows.note_inbound(
                                            &payload,
                                            adaptive_epoch.elapsed().as_millis() as u64,
                                        );
                                        let payload_len = payload.len() as u64;
                                        let delivered_to_tun = {
                                            #[cfg(unix)]
                                            {
                                                write_inbound_packet_to_tun(&payload)
                                            }
                                            #[cfg(not(unix))]
                                            {
                                                false
                                            }
                                        };
                                        if !delivered_to_tun {
                                            worker_inbound_queue
                                                .lock()
                                                .expect("android inbound queue lock poisoned")
                                                .push_back(payload);
                                        }
                                        update_snapshot(&worker_snapshot, |session_snapshot| {
                                            session_snapshot.inbound_packets = session_snapshot.inbound_packets.saturating_add(1);
                                            session_snapshot.inbound_bytes = session_snapshot.inbound_bytes.saturating_add(payload_len);
                                            if let Some(stat) =
                                                session_snapshot.path_stats.get_mut(index)
                                            {
                                                stat.inbound_bytes =
                                                    stat.inbound_bytes.saturating_add(payload_len);
                                            }
                                        });
                                    }
                                }
                                Err(err) => errors.push((index, err)),
                            }
                        }
                        errors.sort_by_key(|(index, _)| std::cmp::Reverse(*index));
                        let mut session_failed = false;
                        for (index, err) in errors {
                            alog_warn!("Worker: recv on transport[{}] failed: {}", index, err);
                            if transports.len() == 1 {
                                alog_error!("Worker: only one transport, cannot failover");
                                update_snapshot(&worker_snapshot, |session_snapshot| {
                                    session_snapshot.state = "error".to_owned();
                                    session_snapshot.last_error = Some(err.to_string());
                                });
                                session_failed = true;
                                break;
                            }

                            if let Some(lost_path) =
                                path_index_map.path_of(index)
                            {
                                let _ = path_lost_tx.send(lost_path);
                            }
                            let was_active = index == active_index;
                            last_transport_change = Instant::now();
                            transports.remove(index);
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
                            reevaluate_auto_paused(
                                config.client.battery_saver,
                                is_idle(
                                    last_traffic,
                                    last_transport_change,
                                    Instant::now(),
                                ),
                                &path_index_map.path_indexes(),
                                &path_addresses,
                                &cellular_bind_addresses,
                                &mut auto_paused_paths,
                                &paused_paths,
                                &worker_snapshot,
                                &mut suppressed_paths,
                                &supervisor_paths_tx,
                            );
                            sync_transport_snapshot(&worker_snapshot, &transports, active_index);
                            publish_path_stats(
                                &worker_snapshot,
                                &transports,
                                &path_index_slots(&path_index_map, transports.len()),
                                active_index,
                            );
                            if was_active {
                                alog_warn!("Worker: failover from recv error on transport[{}] to transport[{}]", index, active_index);
                            }
                        }
                        if session_failed {
                            break;
                        }
                    }
                    _ = heartbeat.tick() => {
                        // Heartbeat cadence (4.65): traffic-only idle
                        // with hysteresis, decoupled from transport
                        // churn. A tick counts as "traffic" when
                        // last_traffic advanced since the previous
                        // tick; any quiet tick resets the count, so
                        // a lone background packet cannot re-arm the
                        // 10 s all-paths heartbeat. The churn-aware
                        // is_idle below still drives peer pacing and
                        // battery-saver parking — only the heartbeat
                        // cadence uses the decoupled gate.
                        let now = Instant::now();
                        let traffic_this_tick = last_traffic > prev_heartbeat_tick;
                        prev_heartbeat_tick = now;
                        if traffic_this_tick {
                            heartbeat_traffic_ticks += 1;
                        } else {
                            heartbeat_traffic_ticks = 0;
                        }
                        let heartbeat_idle_now = next_heartbeat_idle(
                            heartbeat_idle,
                            last_traffic,
                            heartbeat_traffic_ticks,
                            now,
                            // 4.73: screen off + battery saver forces
                            // the idle cadence regardless of background
                            // traffic — the 180 s traffic gate alone
                            // never fires overnight because the phone's
                            // own background traffic resets it. The
                            // screen state arrives via
                            // PathControl::DisplayInteractive (pushed
                            // by BondedVpnService on ACTION_SCREEN_ON /
                            // OFF and at session start); battery saver
                            // is the session config value. The 180 s
                            // traffic rule stays the fallback for the
                            // screen-on (or saver-off) case.
                            !display_interactive && config.client.battery_saver,
                            // 4.77: Doze is the direct version of the
                            // same signal — it forces the idle cadence
                            // regardless of traffic, independently of
                            // the 4.73 proxy. Arrives via
                            // PathControl::DeviceIdleMode (pushed by
                            // BondedVpnService on
                            // ACTION_DEVICE_IDLE_MODE_CHANGED and at
                            // session start).
                            device_idle_mode,
                        );
                        // Adaptive cadence: flip the interval when the
                        // idle state changes, consuming the fresh
                        // interval's immediate tick so a full period
                        // passes before the next ping.
                        let idle_now = is_idle(
                            last_traffic,
                            last_transport_change,
                            now,
                        );
                        if heartbeat_idle_now != heartbeat_idle {
                            heartbeat_idle = heartbeat_idle_now;
                            let period = if heartbeat_idle {
                                IDLE_INTERVAL
                            } else {
                                HEARTBEAT_ACTIVE_INTERVAL
                            };
                            heartbeat = tokio::time::interval(period);
                            heartbeat.set_missed_tick_behavior(
                                tokio::time::MissedTickBehavior::Delay,
                            );
                            heartbeat.tick().await;
                            alog_info!(
                                "Worker: heartbeat cadence changed idle={} period_secs={}",
                                heartbeat_idle,
                                period.as_secs()
                            );
                        }
                        // Peer-share idle pacing (4.58): refresh on
                        // every tick so the flag tracks the traffic
                        // idle state as well as display changes
                        // (which flip it immediately in the control
                        // arm above).
                        peer_pacing_idle.store(
                            !display_interactive && idle_now,
                            Ordering::Relaxed,
                        );
                        // Battery saver: re-evaluate cellular parking
                        // on every tick. Path-loss sites re-evaluate
                        // immediately too (see reevaluate_auto_paused),
                        // so this tick is the periodic backstop, not
                        // the only trigger. Live path indexes come from
                        // the map (direct paths only; relays have no
                        // index).
                        if config.client.battery_saver {
                            reevaluate_auto_paused(
                                true,
                                idle_now,
                                &path_index_map.path_indexes(),
                                &path_addresses,
                                &cellular_bind_addresses,
                                &mut auto_paused_paths,
                                &paused_paths,
                                &worker_snapshot,
                                &mut suppressed_paths,
                                &supervisor_paths_tx,
                            );
                            // Sync flags every tick: a structural
                            // republish between ticks can restore a
                            // stale flag, and this is one cheap pass
                            // over a handful of rows.
                            sync_paused_snapshot_flags(
                                &worker_snapshot,
                                &paused_paths,
                                &auto_paused_paths,
                            );
                        }
                        // Overhead diagnostic: refresh per-path socket
                        // byte counters from the live transports.
                        // Publish only runs on structural changes, so
                        // without this the snapshot's wire bytes would
                        // go stale between republishes. Rows are in
                        // transport-vec order, matching `transports`.
                        update_snapshot(&worker_snapshot, |session_snapshot| {
                            for (index, transport) in transports.iter().enumerate() {
                                if let Some(stat) =
                                    session_snapshot.path_stats.get_mut(index)
                                {
                                    let wire = transport.wire_stats();
                                    stat.wire_tx_bytes =
                                        wire.map(|stats| stats.tx_bytes);
                                    stat.wire_rx_bytes =
                                        wire.map(|stats| stats.rx_bytes);
                                    stat.quic_ping_frames =
                                        wire.map(|stats| stats.ping_frames_tx);
                                    stat.quic_lost_packets =
                                        wire.and_then(|stats| stats.quic_lost_packets);
                                    stat.quic_lost_bytes =
                                        wire.and_then(|stats| stats.quic_lost_bytes);
                                    stat.quic_sent_packets =
                                        wire.and_then(|stats| stats.quic_sent_packets);
                                }
                            }
                        });
                        let now_ms = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_millis() as u64)
                            .unwrap_or(0);
                        let ping = SessionFrame {
                            header: bonded_core::session::SessionHeader {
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
                        alog_info!("Sending heartbeat ping seq={}", ping_sequence);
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
                        if transports.len() != last_transport_count {
                            standby_ping_failures.clear();
                            last_transport_count = transports.len();
                            last_transport_change = Instant::now();
                            // A changed transport set is pinged in
                            // full on this tick so a newly added
                            // standby proves itself promptly instead
                            // of waiting out a 60 s standby cadence.
                            last_standby_ping = now - STANDBY_PING_INTERVAL;
                        }
                        // Standbys are pinged on this tick only when
                        // active AND their 60 s cadence is due. The
                        // timer resets here so the cadence is measured
                        // from the last standby ping, not from session
                        // start — idle stretches (where standbys are
                        // not pinged at all) do not shift it.
                        let ping_standbys =
                            !heartbeat_idle && standby_ping_due(last_standby_ping, now);
                        if ping_standbys {
                            last_standby_ping = now;
                        }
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
                                    worker_wakeup_stats
                                        .heartbeat_pings_sent
                                        .fetch_add(1, Ordering::Relaxed);
                                    standby_ping_failures.remove(&path_index);
                                }
                                Err(err) => {
                                    alog_warn!(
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
                                    if path_index != active_index {
                                        *standby_ping_failures
                                            .entry(path_index)
                                            .or_default() += 1;
                                    }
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
                            let standby_dead = standby_ping_failures
                                .get(&index)
                                .copied()
                                .unwrap_or(0)
                                >= 2;
                            if !expired && !connection_closed && !standby_dead {
                                continue;
                            }
                            if let Some(lost_path) = path_index_map.path_of(index) {
                                let _ = path_lost_tx.send(lost_path);
                            }
                            last_transport_change = Instant::now();
                            let mut expired_transport = transports.remove(index);
                            path_index_map.on_remove(index);
                            if index < active_index {
                                active_index -= 1;
                            }
                            if standby_dead && !expired && !connection_closed {
                                alog_warn!(
                                    "Worker: retiring dead standby transport (was index {}, consecutive ping failures)",
                                    index
                                );
                            } else {
                                alog_info!(
                                    "Worker: retiring peer-relay transport (was index {}, expired={}, connection_closed={})",
                                    index,
                                    expired,
                                    connection_closed
                                );
                            }
                            let _ = tokio::time::timeout(
                                ANDROID_TRANSPORT_CLOSE_TIMEOUT,
                                expired_transport.close(),
                            )
                            .await;
                            retired_any = true;
                        }
                        if retired_any {
                            sync_transport_snapshot(&worker_snapshot, &transports, active_index);
                            publish_path_stats(
                                &worker_snapshot,
                                &transports,
                                &path_index_slots(&path_index_map, transports.len()),
                                active_index,
                            );
                            // Battery saver (4.61): transports were
                            // retired — re-evaluate parking immediately
                            // on path loss.
                            reevaluate_auto_paused(
                                config.client.battery_saver,
                                is_idle(
                                    last_traffic,
                                    last_transport_change,
                                    Instant::now(),
                                ),
                                &path_index_map.path_indexes(),
                                &path_addresses,
                                &cellular_bind_addresses,
                                &mut auto_paused_paths,
                                &paused_paths,
                                &worker_snapshot,
                                &mut suppressed_paths,
                                &supervisor_paths_tx,
                            );
                        }
                    }
                }
            }
            alog_info!("Worker thread: exiting main loop");
        }); // end block_on
        })); // end catch_unwind
        if let Err(panic_val) = catch_result {
            let msg = panic_val
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| panic_val.downcast_ref::<&str>().copied())
                .unwrap_or("(non-string panic payload)");
            alog_error!("Worker panicked: {}", msg);
            update_snapshot(&worker_snapshot_panic, |session_snapshot| {
                session_snapshot.state = "error".to_owned();
                session_snapshot.last_error = Some(format!("worker panicked: {msg}"));
            });
        }
    });

    let handle = AndroidSessionHandle {
        outbound_tx,
        inbound_queue,
        snapshot,
        grades,
        path_control_tx,
        cancel_token,
        worker: Some(worker),
    };

    let mut slot = android_session_slot()
        .lock()
        .expect("android session slot lock poisoned");
    *slot = Some(handle);
    alog_info!("Android session started");
    Ok(())
}

fn get_session_snapshot_json() -> Option<String> {
    android_session_slot()
        .lock()
        .expect("android session slot lock poisoned")
        .as_ref()
        .map(|handle| {
            let snapshot = handle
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
            snapshot_json(&snapshot, &grades)
        })
}

fn queue_outbound_packet(packet: Vec<u8>) -> bool {
    if let Some(handle) = android_session_slot()
        .lock()
        .expect("android session slot lock poisoned")
        .as_ref()
    {
        let result = handle.outbound_tx.send(packet);
        if result.is_err() {
            let message = "Failed to queue outbound packet: channel closed";
            update_snapshot(&handle.snapshot, |session_snapshot| {
                // Log before (and instead of) overwriting — helps surface the root cause.
                if let Some(existing) = &session_snapshot.last_error {
                    alog_warn!("Channel closed; existing last_error={}", existing);
                } else {
                    alog_error!("{}", message);
                    session_snapshot.state = "error".to_owned();
                    session_snapshot.last_error = Some(message.to_owned());
                }
                session_snapshot.state = "error".to_owned();
            });
            return false;
        }

        return true;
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

fn redeem_invite_token(
    server_address: &str,
    server_public_key: &str,
    invite_token: &str,
    storage_dir: &str,
) -> anyhow::Result<()> {
    // Redeem dials the server over TLS (wss first), so make sure the
    // crypto provider is installed — on desktop there is no
    // JNI_OnLoad to do it.
    ensure_crypto_provider();
    let mut config = android_client_config(server_address, "", server_public_key, storage_dir);
    config.client.invite_token = invite_token.to_owned();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    runtime.block_on(async {
        // Dial with the same transport machinery the session runtime uses,
        // honoring the configured protocols (wss first against production
        // servers). This used to open the plaintext naive-TCP handshake
        // unconditionally, which a TLS bootstrap endpoint rejects while
        // handshaking — the server logs a TLS "corrupt message" error and
        // the redeem dies with "unexpected end of file" — so pairing
        // against a production server could never succeed.
        let mut paths = establish_transport_paths(&config, 1).await?;
        let mut transport = paths.remove(0).1;
        complete_pairing_session_binding(&mut transport).await?;
        drop(transport);
        Ok::<(), anyhow::Error>(())
    })
}

/// Mint a bound invite for another device (QR-pairing flow), authenticated
/// by this device's existing pairing with the server. Load-only on the
/// keypair: minting requires a pairing, so a missing key is an error, not
/// a reason to create a fresh (unauthorized) identity.
fn mint_invite_token(
    server_address: &str,
    server_public_key: &str,
    storage_dir: &str,
    target_device_key: &str,
) -> anyhow::Result<String> {
    // Mint dials the server over TLS, so make sure the crypto
    // provider is installed — on desktop there is no JNI_OnLoad
    // to do it.
    ensure_crypto_provider();
    let config = android_client_config(server_address, "", server_public_key, storage_dir);
    let public_key_path = std::path::Path::new(&config.client.public_key_path);
    if !public_key_path.exists() {
        anyhow::bail!("device is not paired to this server (no device key found)");
    }
    let keypair = bonded_client::load_or_create_device_keypair(
        std::path::Path::new(&config.client.private_key_path),
        public_key_path,
    )?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(bonded_client::mint_invite::mint_invite_for_device(
        &config,
        &keypair,
        target_device_key,
    ))
}

/// This device's public key, creating the keypair if this is the first run.
/// The keypair is global per storage dir (not per server), so a TV can
/// display its identity in a pairing QR before it knows any server.
fn device_public_key(storage_dir: &str) -> anyhow::Result<String> {
    let config = android_client_config("", "", "", storage_dir);
    let keypair = bonded_client::load_or_create_device_keypair(
        std::path::Path::new(&config.client.private_key_path),
        std::path::Path::new(&config.client.public_key_path),
    )?;
    Ok(keypair.public_key_b64)
}

/// Complete server-side session binding on an authenticated pairing
/// connection with a PING/PONG discovery exchange. The server binds the
/// session to the first frame it receives after authentication (see
/// resolve_session_binding on the server), so a bare connect + auth +
/// drop leaves it waiting for a frame that never comes and the
/// connection is discarded when the stream closes.
async fn complete_pairing_session_binding(
    transport: &mut ClientTransport,
) -> anyhow::Result<()> {
    transport
        .send(SessionFrame {
            header: SessionHeader {
                connection_id: 0,
                sequence: 0,
                flags: FLAG_PING,
            },
            payload: Bytes::new(),
        })
        .await?;
    let pong = tokio::time::timeout(Duration::from_secs(10), transport.recv())
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "timed out waiting for the server to bind the pairing session"
            )
        })??;
    anyhow::ensure!(
        pong.header.flags & FLAG_PONG != 0,
        "unexpected first frame from server while redeeming invite token: flags={}",
        pong.header.flags
    );
    Ok(())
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
pub extern "system" fn Java_com_bonded_bonded_1app_MainActivity_nativeRedeemInviteToken(
    mut env: jni::JNIEnv,
    _obj: jni::objects::JObject,
    server_address: jni::objects::JString,
    server_public_key: jni::objects::JString,
    invite_token: jni::objects::JString,
    storage_dir: jni::objects::JString,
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

    match redeem_invite_token(
        &server_address,
        &server_public_key,
        &invite_token,
        &storage_dir,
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
pub extern "system" fn Java_com_bonded_bonded_1app_MainActivity_nativeMintInvite(
    mut env: jni::JNIEnv,
    _obj: jni::objects::JObject,
    server_address: jni::objects::JString,
    server_public_key: jni::objects::JString,
    storage_dir: jni::objects::JString,
    target_device_key: jni::objects::JString,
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

    match mint_invite_token(
        &server_address,
        &server_public_key,
        &storage_dir,
        &target_device_key,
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

    match device_public_key(&storage_dir) {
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

    if start_android_session(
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
    stop_android_session();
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
/// rule table (JSON) without restarting the session. The worker picks
/// the snapshot up on its next packet. Always returns true — a
/// malformed table falls back to the default engine inside
/// `set_traffic_mode_engine`, so there is no failure to report; the
/// rules take effect on the next connect at the latest.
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
    set_traffic_mode_engine(&traffic_rules_json);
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
    use super::cellular_path_indexes;
    use super::compute_auto_paused;
    use super::demote_paused_paths;
    use super::desired_auto_paused;
    use super::diff_path_addresses;
    use super::prefer_wireguard_first;
    use super::redundant_fan_out_targets;
    use super::peer_relay_superseded;
    use super::validate_refresh_address;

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
        let snapshot = AndroidSessionSnapshot {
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
                    last_rtt_ms: 0,
                    server_seen_address: None,
                    network_asn_org: None,
                    network_ptr_hostname: None,
                    peer_id: None,
                    leg_id: None,
                    peer_device_name: None,
                },
            ],
            interception: None,
        };
        let json = super::snapshot_json(&snapshot, &[]);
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
        let snapshot = AndroidSessionSnapshot {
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
                    last_rtt_ms: 0,
                    server_seen_address: None,
                    network_asn_org: None,
                    network_ptr_hostname: None,
                    peer_id: None,
                    leg_id: None,
                    peer_device_name: None,
                },
            ],
            interception: None,
        };
        let json = super::snapshot_json(&snapshot, &[]);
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
        let snapshot = AndroidSessionSnapshot {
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
                last_rtt_ms: 12,
                server_seen_address: None,
                network_asn_org: None,
                network_ptr_hostname: None,
                peer_id: Some("provider-key:nonce-1".to_owned()),
                leg_id: None,
                peer_device_name: Some("Pixel 7a".to_owned()),
            }],
            interception: None,
        };
        let json = super::snapshot_json(&snapshot, &[]);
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
            interception: None,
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
        // QUIC counters on the direct path for the loss signal.
        let mut signal_stats = stats.clone();
        signal_stats[0].quic_lost_packets = Some(3);
        signal_stats[0].quic_sent_packets = Some(100);
        let snapshot = Arc::new(std::sync::Mutex::new(grade_test_snapshot(
            signal_stats,
        )));
        let totals = store.totals_in_order(
            &snapshot
                .lock()
                .expect("snapshot lock poisoned")
                .path_stats
                .clone(),
        );
        assert_eq!(totals, vec![Some(100), Some(99)]);
        let signals = super::path_signals(&snapshot, &totals, 2);
        assert_eq!(signals.len(), 2);
        // Path 0: grade 100 from the session store, RTT 40 ms from
        // the last heartbeat pong, loss 3/100 from the QUIC
        // counters.
        assert_eq!(signals[0].grade, Some(100));
        assert_eq!(signals[0].rtt_ms, Some(40));
        assert_eq!(signals[0].loss_rate, Some(0.03));
        // Path 1: grade 99 (the prior), RTT 300 ms, no loss
        // counters — unknown, never a fabricated 0.
        assert_eq!(signals[1].grade, Some(99));
        assert_eq!(signals[1].rtt_ms, Some(300));
        assert_eq!(signals[1].loss_rate, None);
        // A snapshot shorter than the transport set pads with the
        // all-unknown signal.
        let padded = super::path_signals(&snapshot, &totals, 3);
        assert_eq!(padded.len(), 3);
        assert_eq!(padded[2].grade, None);
        assert_eq!(padded[2].rtt_ms, None);
        assert_eq!(padded[2].loss_rate, None);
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
                inbound_bytes: 1_250_000 * i,
                outbound_bytes: 0,
            })
            .collect();
        let grade = bonded_core::grade::grade_path_detailed(&samples)
            .expect("samples should grade");
        assert_eq!(grade.total, 100);
        let snapshot = grade_test_snapshot(vec![
            grade_test_stat(Some(0), None, None, 40, 0),
            grade_test_stat(None, Some(7), Some("abcdef12"), 300, 0),
        ]);
        let json = super::snapshot_json(&snapshot, &[Some(grade), None]);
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

    use super::{
        android_client_config, bonded_ffi_api_version, complete_pairing_session_binding,
        decode_frame_metadata, establish_naive_tcp_session, get_session_snapshot_json,
        poll_inbound_packet, queue_outbound_packet, start_android_session,
        stop_android_session,
    };
    use bonded_client::ClientTransport;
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
        let mut pair_config = android_client_config(
            &addr.to_string(),
            "",
            "server-pub",
            storage_dir.to_string_lossy().as_ref(),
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

        start_android_session(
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

        stop_android_session();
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

        let mut pair_config = android_client_config(
            &addr.to_string(),
            "",
            "server-pub",
            storage_dir.to_string_lossy().as_ref(),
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

        start_android_session(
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

        stop_android_session();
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

        start_android_session(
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

        stop_android_session();
        runtime
            .block_on(server_task)
            .expect("server task should join");
        let _ = fs::remove_dir_all(storage_dir);
    }

    #[test]
    fn prefer_wireguard_first_moves_wireguard_to_front() {
        let mut protocols = vec![
            "h3".to_owned(),
            "wireguard".to_owned(),
            "wss".to_owned(),
        ];
        prefer_wireguard_first(&mut protocols);
        assert_eq!(protocols, vec!["wireguard", "h3", "wss"]);
    }

    #[test]
    fn prefer_wireguard_first_is_noop_without_wireguard_or_when_first() {
        let mut no_wireguard = vec!["h3".to_owned(), "wss".to_owned()];
        prefer_wireguard_first(&mut no_wireguard);
        assert_eq!(no_wireguard, vec!["h3", "wss"]);
        let mut already_first =
            vec!["wireguard".to_owned(), "h3".to_owned()];
        prefer_wireguard_first(&mut already_first);
        assert_eq!(already_first, vec!["wireguard", "h3"]);
    }

    #[test]
    fn auto_pause_parks_cellular_only_when_idle_with_non_cellular_up() {
        use std::collections::HashSet;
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
        use std::collections::{HashMap, HashSet};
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
        use std::collections::{HashMap, HashSet};
        use super::desired_suppressed_paths;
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
        use std::collections::{HashMap, HashSet};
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
}
