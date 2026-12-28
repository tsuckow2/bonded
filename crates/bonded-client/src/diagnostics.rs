//! Periodic diagnostics upload.
//!
//! When `diagnostics_upload_enabled` is set, a background task uploads
//! the client's diagnostic log to the server's
//! `/v1/bootstrap/diagnostics` endpoint on a fixed cadence, signed with
//! the device key. The log contents come from a caller-provided source
//! (the Android FFI layer passes a reader over its on-device log ring
//! file).
//!
//! Contract from the feature's design: routine uploads are SILENT —
//! success produces no log line anywhere. Failures are reported once
//! per attempt through the caller's error sink (which typically logs
//! them, so the failure itself rides the next successful upload).

use std::collections::hash_map::DefaultHasher;
use std::hash::Hasher;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::Notify;
use tokio::time::Instant;

use bonded_core::auth::sign_bytes;
use bonded_core::config::ClientConfig;
use bonded_core::diagnostics::{
    clamp_diagnostics_period_secs, DiagnosticsUploadRequest, MAX_DIAGNOSTICS_LOG_BYTES,
};

use crate::{bootstrap_scheme_candidates, load_or_create_device_keypair, request_bootstrap_json};

/// Supplies the current diagnostic log contents, if any.
pub type DiagnosticsLogSource = Arc<dyn Fn() -> Option<String> + Send + Sync>;

/// Receives one message per failed upload attempt.
pub type DiagnosticsErrorSink = Arc<dyn Fn(String) + Send + Sync>;

/// Delay before the first upload attempt after the task starts, so a
/// freshly started session produces evidence promptly instead of one
/// full period later.
const FIRST_UPLOAD_DELAY_SECS: u64 = 15;

/// Cadence cap while the display is interactive (4.137): someone
/// looking at the phone is usually debugging, and a 900 s wait to
/// see an attempt's outcome is the pain this removes. Screen-off
/// keeps the configured period, which is also the data/retention
/// mitigation: at 60 s a full 512 KiB tail is ~30 MB/h and the
/// server's 192-file prune retains only ~3.2 h, so this cadence
/// must never run unattended.
pub const SCREEN_ON_PERIOD_SECS: u64 = 60;

/// Effective upload period for a configured period and display
/// state (4.137). Pure; unit-tested.
pub fn effective_period_secs(configured_secs: u64, display_interactive: bool) -> u64 {
    if display_interactive {
        configured_secs.min(SCREEN_ON_PERIOD_SECS)
    } else {
        configured_secs
    }
}

/// Whether a screen-on transition should upload promptly instead
/// of waiting out the timer (4.137): yes when no upload has
/// happened yet in this session or the last attempt is at least
/// one screen-on period old. Pure; unit-tested.
pub fn screen_on_prompt_due(secs_since_last_attempt: Option<u64>) -> bool {
    match secs_since_last_attempt {
        None => true,
        Some(elapsed) => elapsed >= SCREEN_ON_PERIOD_SECS,
    }
}

/// Outcome of a manual "upload now" request (4.137), reported to
/// the UI — the one exception to silent-success, because the user
/// explicitly asked. Periodic uploads stay silent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManualUploadOutcome {
    /// The server accepted the log (force-sent even if unchanged).
    Uploaded,
    /// Log was empty or all Tier 1 noise; nothing was sent.
    NothingToUpload,
    /// No live uploader (session stopped / diagnostics off).
    Unavailable,
    /// Upload attempted and failed; carries the error text.
    Failed(String),
}

/// Shared control surface for one session's uploader (4.137):
/// display state in, manual requests in, wakeups out. Created by
/// the session worker, fed from the same
/// `PathControl::DisplayInteractive` signal the peer pacing uses —
/// no parallel screen watcher.
pub struct DiagnosticsControl {
    display_interactive: AtomicBool,
    active: AtomicBool,
    wake: Notify,
    manual: Mutex<Vec<mpsc::Sender<ManualUploadOutcome>>>,
}

impl DiagnosticsControl {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            // Matches SessionRuntime's default; the platform layer
            // pushes the real state at session start.
            display_interactive: AtomicBool::new(true),
            active: AtomicBool::new(true),
            wake: Notify::new(),
            manual: Mutex::new(Vec::new()),
        })
    }

    pub fn display_interactive(&self) -> bool {
        self.display_interactive.load(Ordering::Relaxed)
    }

    /// Record a display transition and wake the uploader so its
    /// timer reacts now, not at the next period boundary.
    pub fn set_display_interactive(&self, interactive: bool) {
        if self
            .display_interactive
            .swap(interactive, Ordering::Relaxed)
            != interactive
        {
            self.wake.notify_one();
        }
    }

    /// Queue a manual upload; the receiver gets exactly one
    /// outcome. Multiple queued requests coalesce into one upload
    /// and all receive its outcome. The caller may block on the
    /// receiver (the FFI does, on a UI-spawned thread, with a
    /// timeout).
    pub fn request_manual_upload(&self) -> mpsc::Receiver<ManualUploadOutcome> {
        let (tx, rx) = mpsc::channel();
        if !self.active.load(Ordering::Relaxed) {
            let _ = tx.send(ManualUploadOutcome::Unavailable);
            return rx;
        }
        self.manual.lock().unwrap().push(tx);
        self.wake.notify_one();
        rx
    }

    /// Session ended: uploader exits, queued manual requests are
    /// answered Unavailable, later requests fail fast.
    pub fn deactivate(&self) {
        self.active.store(false, Ordering::Relaxed);
        self.wake.notify_one();
    }

    fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }

    fn take_manual(&self) -> Vec<mpsc::Sender<ManualUploadOutcome>> {
        std::mem::take(&mut *self.manual.lock().unwrap())
    }

    fn has_manual(&self) -> bool {
        !self.manual.lock().unwrap().is_empty()
    }
}

/// Spawn the periodic uploader. Returns immediately; the task runs
/// until the runtime drops it (session end).
///
/// `dozing` (4.77) is the session worker's Doze flag, shared with
/// the caller: while it is set, uploads are deferred — they are not
/// time-critical, and a dozing device should not spend radio and
/// battery on them (~31 MB/h at the 60 s cadence before the 4.76
/// filter). The log ring is untouched, so the deferred content rides
/// the next upload after wake, subject to the hash dedup and the
/// Tier 1 filter. `None` (a caller with no Doze signal, e.g. the
/// Linux CLI) never defers.
pub fn spawn_diagnostics_uploader(
    config: ClientConfig,
    client_build: String,
    log_source: DiagnosticsLogSource,
    on_error: DiagnosticsErrorSink,
    dozing: Option<Arc<AtomicBool>>,
    control: Arc<DiagnosticsControl>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let keypair = match load_or_create_device_keypair(
            Path::new(&config.client.private_key_path),
            Path::new(&config.client.public_key_path),
        ) {
            Ok(keypair) => keypair,
            Err(err) => {
                on_error(format!(
                    "Diagnostics upload disabled: failed to load device keypair: {err:#}"
                ));
                for tx in control.take_manual() {
                    let _ = tx.send(ManualUploadOutcome::Unavailable);
                }
                return;
            }
        };
        let configured_secs =
            clamp_diagnostics_period_secs(config.client.diagnostics_upload_period_secs);
        let mut uploader = DiagnosticsUploader {
            config,
            keypair,
            client_build,
            last_uploaded_hash: None,
        };
        let dozing = dozing.unwrap_or_default();
        let mut last_attempt: Option<Instant> = None;
        let mut next_due = Instant::now() + Duration::from_secs(FIRST_UPLOAD_DELAY_SECS);
        loop {
            if !control.is_active() {
                for tx in control.take_manual() {
                    let _ = tx.send(ManualUploadOutcome::Unavailable);
                }
                return;
            }
            // Manual requests queued while an upload was in flight
            // (or before the first delay elapsed) run immediately.
            if control.has_manual() {
                let waiters = control.take_manual();
                let outcome = run_manual_upload(&mut uploader, &log_source, &on_error).await;
                last_attempt = Some(Instant::now());
                next_due = last_attempt.unwrap()
                    + Duration::from_secs(effective_period_secs(
                        configured_secs,
                        control.display_interactive(),
                    ));
                for tx in waiters {
                    let _ = tx.send(outcome.clone());
                }
                continue;
            }
            tokio::select! {
                _ = tokio::time::sleep_until(next_due) => {
                    // 4.77: while dozing, skip the attempt entirely
                    // (no network, no hash update); deferred content
                    // rides the next upload after wake. Silent by
                    // design, like a successful upload.
                    if !dozing.load(Ordering::Relaxed) {
                        if let Some(contents) = log_source() {
                            if let Err(err) = uploader
                                .upload(&contents, false)
                                .await
                            {
                                on_error(format!(
                                    "Diagnostics upload failed: {err:#}"
                                ));
                            }
                        }
                        last_attempt = Some(Instant::now());
                    }
                    next_due = Instant::now()
                        + Duration::from_secs(effective_period_secs(
                            configured_secs,
                            control.display_interactive(),
                        ));
                }
                _ = control.wake.notified() => {
                    if !control.is_active() || control.has_manual() {
                        continue;
                    }
                    // Display transition: react now. Screen-on with
                    // a stale last attempt uploads promptly (the
                    // debugging case); otherwise the deadline is
                    // simply last-attempt + effective period, so
                    // screen-off stretches the wait and screen-on
                    // shortens it, with no extra burst either way.
                    let interactive = control.display_interactive();
                    let elapsed = last_attempt
                        .map(|at| at.elapsed().as_secs());
                    if interactive && screen_on_prompt_due(elapsed) {
                        // Never-uploaded sessions keep the short
                        // first-upload delay instead of firing at
                        // session start.
                        if last_attempt.is_some() {
                            next_due = Instant::now();
                        }
                    } else if let Some(at) = last_attempt {
                        next_due = at
                            + Duration::from_secs(effective_period_secs(
                                configured_secs,
                                interactive,
                            ));
                    }
                }
            }
        }
    })
}

/// One manual upload (4.137): force-sent past the hash gate (the
/// user wants a file to land now), through the same filter/cap
/// path, and NOT deferred by Doze — an explicit press wins.
/// Failure still goes through `on_error` so it rides the next
/// upload, in addition to the UI outcome.
async fn run_manual_upload(
    uploader: &mut DiagnosticsUploader,
    log_source: &DiagnosticsLogSource,
    on_error: &DiagnosticsErrorSink,
) -> ManualUploadOutcome {
    let Some(contents) = log_source() else {
        return ManualUploadOutcome::NothingToUpload;
    };
    match uploader.upload(&contents, true).await {
        Ok(UploadOutcome::Uploaded) => ManualUploadOutcome::Uploaded,
        Ok(UploadOutcome::Unchanged) => ManualUploadOutcome::Uploaded,
        Ok(UploadOutcome::Nothing) => ManualUploadOutcome::NothingToUpload,
        Err(err) => {
            on_error(format!("Diagnostics upload failed: {err:#}"));
            ManualUploadOutcome::Failed(format!("{err:#}"))
        }
    }
}

enum UploadOutcome {
    Uploaded,
    /// Hash gate: identical to the last successful upload.
    Unchanged,
    /// Empty or all-noise log; nothing sent.
    Nothing,
}

struct DiagnosticsUploader {
    config: ClientConfig,
    keypair: bonded_core::auth::DeviceKeypair,
    client_build: String,
    last_uploaded_hash: Option<u64>,
}

impl DiagnosticsUploader {
    /// Upload `contents` (tail-capped) unless they are byte-identical
    /// to the last successful upload. `force` (manual request,
    /// 4.137) skips only the hash gate — filter and cap still apply.
    /// A server rejection is an Err (the bootstrap helper errors on
    /// any non-200).
    async fn upload(&mut self, contents: &str, force: bool) -> anyhow::Result<UploadOutcome> {
        if contents.is_empty() {
            return Ok(UploadOutcome::Nothing);
        }
        // Drop Tier 1 noise before the tail cap, so the 512 KiB cap
        // retains relevant history instead of discarding older relevant
        // lines to make room for noise. The local log ring is unchanged;
        // only the upload payload is filtered.
        let filtered = filter_diagnostics_noise(contents);
        if filtered.trim().is_empty() {
            // Nothing but routine noise: nothing worth uploading.
            return Ok(UploadOutcome::Nothing);
        }
        let log_text = tail_cap_log(&filtered);
        let hash = content_hash(log_text.as_bytes());
        if !force && self.last_uploaded_hash == Some(hash) {
            return Ok(UploadOutcome::Unchanged);
        }
        let bootstrap_address = self.config.client.server_public_address.trim();
        if bootstrap_address.is_empty() {
            anyhow::bail!("server_public_address is required for diagnostics upload");
        }
        let mut request = DiagnosticsUploadRequest {
            device_public_key: self.keypair.public_key_b64.clone(),
            client_build: self.client_build.clone(),
            captured_at_unix: now_unix_secs(),
            log_text: log_text.to_owned(),
            signature: String::new(),
        };
        request.signature = sign_bytes(&self.keypair, &request.signed_payload()?)?;
        let request_body = serde_json::to_string(&request)?;
        let mut errors = Vec::new();
        for scheme in bootstrap_scheme_candidates(&self.config) {
            match request_bootstrap_json(
                &self.config,
                scheme,
                bootstrap_address,
                "POST",
                "/v1/bootstrap/diagnostics",
                Some(&request_body),
            )
            .await
            {
                Ok(_) => {
                    self.last_uploaded_hash = Some(hash);
                    return Ok(UploadOutcome::Uploaded);
                }
                Err(err) => errors.push(format!("scheme={scheme:?}: {err:#}")),
            }
        }
        anyhow::bail!(
            "failed to upload diagnostics via {bootstrap_address}: {}",
            errors.join(" | ")
        )
    }
}

/// Drop Tier 1 noise lines from a diagnostic log before upload.
///
/// Tier 1 lines are high-frequency routine successes with no diagnostic
/// value per line: one line per heartbeat ping and pong, and one
/// success line per socket-protect / socket-bind call. A diagnostician
/// needs the ping rate and RTT distribution, not one line per ping;
/// and a success line per fd is pure debug chatter. Only the success
/// variants are dropped — a failed protect/bind (`-> false`) is a real
/// event and is kept. The local log ring is unchanged; only the upload
/// payload is filtered.
fn filter_diagnostics_noise(contents: &str) -> String {
    let mut out = String::with_capacity(contents.len() / 2);
    for line in contents.lines() {
        if is_diagnostics_noise_line(line) {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Whether one log-ring line is Tier 1 noise (see
/// [`filter_diagnostics_noise`]).
///
/// Log-ring lines are `<epoch_ms> <level> <message>`; the match is on
/// the message portion so a timestamp/level prefix can never cause a
/// false positive. A line that does not parse as `<epoch_ms> <level>
/// <message>` is kept (never dropped).
///
/// 4.126: `tracing` lines carry a `<target>: ` prefix inside the
/// message (`bonded_client::session_runtime: Sending heartbeat
/// ping seq=…`), which the original prefix match never saw past —
/// so the filter silently dropped nothing but the plain `alog`
/// protect/bind lines, and heartbeat ping/pong lines flooded both
/// the on-device ring (evicting failure events before upload) and
/// the upload itself (2026-12-18 7a upload: 954 pong + 426 ping
/// lines of 3899). The match now strips an optional target prefix
/// first, and also matches the FFI's plain duplicate pong line
/// (`Heartbeat pong received: rtt=…`, removed at the source in
/// 4.126; old rings still carry it).
fn is_diagnostics_noise_line(line: &str) -> bool {
    let message = strip_tracing_target(log_ring_message(line));
    message.starts_with("Sending heartbeat ping seq=")
        || message.starts_with("Heartbeat pong received: seq=")
        || message.starts_with("Heartbeat pong received: rtt=")
        || (message.starts_with("protect_fd(fd=") && message.trim_end().ends_with("-> true"))
        || (message.starts_with("bind_socket_to_network(fd=")
            && message.trim_end().ends_with("-> true"))
}

/// Strip a `tracing` target prefix (`bonded_client::session_runtime:
/// `, `quinn_udp: `) from a log message, if present. A target is a
/// run of `[A-Za-z0-9_:]` ending in `: ` and containing no spaces;
/// anything else is returned unchanged, so a plain message that
/// merely contains a colon is never mangled into a false match
/// (the noise patterns themselves must still match at the start).
fn strip_tracing_target(message: &str) -> &str {
    match message.split_once(": ") {
        Some((target, rest))
            if !target.is_empty()
                && target
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':') =>
        {
            rest
        }
        _ => message,
    }
}

/// The message portion of a log-ring line (`<epoch_ms> <level>
/// <message>`). Returns the whole line when it has no such prefix.
fn log_ring_message(line: &str) -> &str {
    let mut parts = line.splitn(3, ' ');
    let _epoch_ms = parts.next();
    let _level = parts.next();
    parts.next().unwrap_or(line)
}

/// Keep the newest bytes of the log within the server's size limit,
/// starting at a line boundary where possible.
fn tail_cap_log(contents: &str) -> &str {
    if contents.len() <= MAX_DIAGNOSTICS_LOG_BYTES {
        return contents;
    }
    let mut start = contents.len() - MAX_DIAGNOSTICS_LOG_BYTES;
    while start < contents.len() && !contents.is_char_boundary(start) {
        start += 1;
    }
    match contents[start..].find('\n') {
        Some(newline) => &contents[start + newline + 1..],
        None => &contents[start..],
    }
}

fn content_hash(bytes: &[u8]) -> u64 {
    let mut hasher = DefaultHasher::new();
    hasher.write(bytes);
    hasher.finish()
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_period_caps_at_screen_on_cadence() {
        // 4.137: screen on caps at 60 s, screen off is configured.
        assert_eq!(effective_period_secs(900, true), 60);
        assert_eq!(effective_period_secs(900, false), 900);
        assert_eq!(effective_period_secs(3600, true), 60);
        assert_eq!(effective_period_secs(3600, false), 3600);
        // Configured at/below the cap is unchanged either way.
        assert_eq!(effective_period_secs(60, true), 60);
        assert_eq!(effective_period_secs(60, false), 60);
        assert_eq!(effective_period_secs(30, true), 30);
    }

    #[test]
    fn screen_on_prompt_due_only_when_stale() {
        assert!(screen_on_prompt_due(None));
        assert!(screen_on_prompt_due(Some(60)));
        assert!(screen_on_prompt_due(Some(899)));
        assert!(!screen_on_prompt_due(Some(0)));
        assert!(!screen_on_prompt_due(Some(59)));
    }

    #[test]
    fn manual_request_after_deactivate_is_unavailable() {
        let control = DiagnosticsControl::new();
        control.deactivate();
        let rx = control.request_manual_upload();
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(1)).unwrap(),
            ManualUploadOutcome::Unavailable
        );
    }

    #[test]
    fn manual_requests_coalesce_and_display_transitions_wake() {
        let control = DiagnosticsControl::new();
        let rx1 = control.request_manual_upload();
        let rx2 = control.request_manual_upload();
        assert!(control.has_manual());
        let waiters = control.take_manual();
        assert_eq!(waiters.len(), 2);
        for tx in waiters {
            let _ = tx.send(ManualUploadOutcome::Uploaded);
        }
        assert_eq!(rx1.recv().unwrap(), ManualUploadOutcome::Uploaded);
        assert_eq!(rx2.recv().unwrap(), ManualUploadOutcome::Uploaded);
        // Display state flips are recorded; same-state is a no-op.
        assert!(control.display_interactive());
        control.set_display_interactive(false);
        assert!(!control.display_interactive());
        control.set_display_interactive(true);
        assert!(control.display_interactive());
    }

    #[test]
    fn tail_cap_keeps_short_logs_untouched() {
        assert_eq!(tail_cap_log("a\nb\n"), "a\nb\n");
    }

    #[test]
    fn tail_cap_drops_oldest_lines_and_stays_in_limit() {
        let line = "x".repeat(1024);
        let contents = (0..(MAX_DIAGNOSTICS_LOG_BYTES / 1024 + 10))
            .map(|_| line.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let capped = tail_cap_log(&contents);
        assert!(capped.len() <= MAX_DIAGNOSTICS_LOG_BYTES);
        assert!(
            contents.ends_with(capped),
            "the cap must keep the newest content"
        );
        let dropped = contents.len() - capped.len();
        assert!(dropped > 0, "an oversized log must actually be capped");
        assert_eq!(
            contents.as_bytes()[dropped - 1],
            b'\n',
            "the cap must start at a line boundary when one exists"
        );
    }

    #[test]
    fn content_hash_distinguishes_inputs() {
        assert_ne!(content_hash(b"one"), content_hash(b"two"));
        assert_eq!(content_hash(b"same"), content_hash(b"same"));
    }

    #[test]
    fn diagnostics_noise_filter_drops_tier1_and_keeps_the_rest() {
        let log = [
            "1794483579223 4 Sending heartbeat ping seq=1544",
            "1794483579329 4 Heartbeat pong received: seq=1544 rtt=107ms",
            "1794483579329 4 Heartbeat pong received: seq=1545",
            "1794483594934 4 protect_fd(fd=881) -> true",
            "1794483595316 4 bind_socket_to_network(fd=980, bind_address=172.20.72.101) -> true",
            // Failure variants are real events: kept.
            "1794483594934 4 protect_fd(fd=881) -> false",
            "1794483595316 4 bind_socket_to_network(fd=980, bind_address=172.20.72.101) -> false",
            // Tier 2 / Tier 3 lines: kept.
            "1794483594926 4 PeerShare: dialing back consumer=7ETk path=0",
            "1794483594934 4 Relay dial failed: timeout",
            "1794483594934 4 QUIC accept failed: cert mismatch",
            // Unparseable lines are kept, never dropped.
            "garbage line without a timestamp",
            "1794483594934",
        ]
        .join("\n");
        let filtered = filter_diagnostics_noise(&log);
        // All five Tier 1 lines are gone.
        assert!(!filtered.contains("Sending heartbeat ping"));
        assert!(!filtered.contains("Heartbeat pong received"));
        assert!(!filtered.contains("protect_fd(fd=881) -> true"));
        assert!(!filtered
            .contains("bind_socket_to_network(fd=980, bind_address=172.20.72.101) -> true"));
        // Failure variants and Tier 2/3 lines survive.
        assert!(filtered.contains("protect_fd(fd=881) -> false"));
        assert!(filtered
            .contains("bind_socket_to_network(fd=980, bind_address=172.20.72.101) -> false"));
        assert!(filtered.contains("PeerShare: dialing back"));
        assert!(filtered.contains("Relay dial failed"));
        assert!(filtered.contains("QUIC accept failed"));
        assert!(filtered.contains("garbage line without a timestamp"));
        assert_eq!(filtered.lines().count(), 7);
    }

    #[test]
    fn diagnostics_noise_filter_empty_when_all_noise() {
        let log = "1794483579223 4 Sending heartbeat ping seq=1\n\
                   1794483579329 4 Heartbeat pong received: seq=1 rtt=10ms\n";
        assert!(filter_diagnostics_noise(log).trim().is_empty());
    }

    #[test]
    fn diagnostics_noise_filter_matches_real_upload_lines() {
        // Lines copied verbatim from a real OnePlus diagnostics upload
        // (~/workspace/diag-content/f1.log): the filter must drop the
        // Tier 1 lines and keep a Tier 2 line from the same file.
        let log = "1794483579223 4 Sending heartbeat ping seq=1544\n\
                   1794483579329 4 Heartbeat pong received: seq=1544 rtt=107ms\n\
                   1794483594934 4 protect_fd(fd=881) -> true\n\
                   1794483595316 4 bind_socket_to_network(fd=980, bind_address=172.20.72.101) -> true\n\
                   1794483594926 4 PeerShare: dialing back consumer=7ETkjYV/PfsDew780IuI6ZV57nRaJIHmpdtWuOGMK2o= path=0\n";
        let filtered = filter_diagnostics_noise(log);
        assert_eq!(filtered.lines().count(), 1);
        assert!(filtered.contains("PeerShare: dialing back"));
    }

    #[test]
    fn diagnostics_noise_filter_strips_tracing_target_prefix() {
        // 4.126 regression: real lines from the 2026-12-18 7a
        // upload (1797660423_465.log). The tracing target prefix
        // defeated the original match, so ping/pong lines flooded
        // the ring and the upload; the FFI's plain duplicate pong
        // line (`rtt=` with no `seq=`) was never matched either.
        let log = [
            "1797659488484 4 bonded_client::session_runtime: Sending heartbeat ping seq=88",
            "1797659488595 4 bonded_client::session_runtime: Heartbeat pong received: seq=88 rtt=111ms",
            "1797659488596 4 Heartbeat pong received: rtt=111ms",
            // Recovery-diagnosis events are kept, prefixed or not.
            "1797659483237 4 bonded_client::session_runtime: Worker: path-set change removed=[0] added=[]",
            "1797659484000 4 bonded_client::session_runtime: PathSupervisor: path 1 re-dial failed (dial timed out); next attempt in 10s",
            "1797659485000 4 bonded_client::session_runtime: Heartbeat pong slow: seq=89 rtt=2181ms path_index=1",
            "1797659486000 4 bonded_client::session_runtime: session summary: transports=1 active=0 pongs=30 rtt_min_ms=56 rtt_avg_ms=120 rtt_max_ms=258 outbound_pkts=10 outbound_bytes=5000 inbound_pkts=0 inbound_bytes=0",
            "1797659487000 5 quinn_udp: sendmsg error: Os { code: 5 }",
        ]
        .join("\n");
        let filtered = filter_diagnostics_noise(&log);
        assert!(!filtered.contains("Sending heartbeat ping"));
        assert!(!filtered.contains("Heartbeat pong received"));
        assert!(filtered.contains("path-set change removed=[0]"));
        assert!(filtered.contains("re-dial failed"));
        assert!(filtered.contains("Heartbeat pong slow"));
        assert!(filtered.contains("session summary"));
        assert!(filtered.contains("sendmsg error"));
        assert_eq!(filtered.lines().count(), 5);
    }
}
