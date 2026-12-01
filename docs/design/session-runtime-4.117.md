# Session runtime consolidation (4.117) — design plan

Status: PROPOSAL for Tom's approval. No slice is implemented. Design only.

## 1. Goal

Move the session runtime — the worker loop, heartbeat, battery-saver
(standby ping), pinning, and supervisor — out of the four places it
currently lives (Dart grades, Kotlin dial/restart coordination, FFI
worker loop + supervisor, bonded-client transports) and into one
place: a platform-independent `SessionRuntime` in `bonded-client`,
behind a small platform-hooks trait. Move grading into `bonded-core`
as a pure function over per-path samples, owned per session and
keyed by path identity. Reduce `bonded-ffi` to thin JNI and C-ABI
translation over one shared entry point plus the snapshot JSON, with
Kotlin/Dart/Swift as thin shells.

The end state is one runtime, one grade function, one entry point —
no duplicated loop, config, or decision.

## 2. Non-goals (what does NOT change)

- The wire protocol. No frame, handshake, introduction, or PONG
  format changes. The server is untouched.
- Shipped client behaviour. Every live behaviour the bench currently
  proves must still hold after each slice (see §5): grades, adaptive
  mode, peer relay, DNS refresh, supervisor backoff, battery-saver
  standby, dial-back, name prior.
- The snapshot JSON shape (Dart/Kotlin/Swift parse it). New fields
  may be added; existing fields are not renamed or removed.
- The 4.99 idle-leg grade (a leg with insufficient data grades 99,
  Tom 2026-11-23). The core grade function must reproduce it exactly.
- No Apple Developer account work, no App Store submission, no Play
  upload, no Dell deploy as part of this plan (a Play internal build
  is needed only for bench verification of the final slice, and only
  on Tom's word).

## 3. Where the runtime lives today (grounded on main 34b3e56)

| Piece | Today | Lines / location |
|---|---|---|
| Grade computation | Dart (`grade_scoring.dart`, `transport_grade.dart`); pushed into Rust via `set_path_grades` into the process-global `PATH_GRADES: RwLock<Vec<Option<u8>>>` (FFI lib.rs:106), keyed by vec position | `android/lib/models/grade_scoring.dart`, `android/lib/models/transport_grade.dart`, `android/lib/services/path_grades_service.dart`, `crates/bonded-ffi/src/lib.rs` |
| Worker loop | FFI `start_android_session` spawns the worker thread; the loop polls transports, publishes snapshots (`publish_path_stats`), drives the supervisor | `crates/bonded-ffi/src/lib.rs` (7107 lines), `start_android_session` ~1810, `stop_android_session` ~1768 |
| Supervisor | Pure decision module `PathSupervisorState` (the model to follow — time-injected, boundary-pinned tests) | `crates/bonded-ffi/src/path_supervisor.rs` (1134 lines) |
| Heartbeat / idle / standby | Pure fns in core (`is_idle`, `standby_ping_due`, `next_heartbeat_idle`, `pong_silence_timeout`) but driven from the FFI loop | `crates/bonded-core/src/heartbeat.rs` |
| Adaptive | Pure `AdaptiveFlow::decide` + `AdaptiveFlowTable` in core, fed by per-path signals | `crates/bonded-core/src/adaptive.rs` |
| Transports + peer runtime | `bonded-client` (lib.rs 3673, peer_runtime.rs 5000, peer_listener.rs 2013, client_integration.rs 1436) | `crates/bonded-client/src/` |
| Dial target + restart coordination + DNS refresh trigger | Kotlin `BondedVpnService` (monitor thread, `cachedServerAddress`, `hasEverConnected` latch, `nativeRefreshServerAddress` JNI) | `android/android/app/src/main/kotlin/com/bonded/bonded_app/BondedVpnService.kt`, `DnsRefresh.kt` |
| C-ABI surface (macOS/Windows) | `desktop.rs` (830 lines) + `BondedFFI.swift` / UWP plugin | `crates/bonded-ffi/src/desktop.rs`, `macos/BondedTunnel/BondedFFI.swift` |

The review's diagnosis (2026-11-30/12-01, 7 reviewers): elegance is
LOCAL not global. The best parts are the pure time-injected decision
modules (`PathSupervisorState`, `AdaptiveFlow::decide`,
`DnsRefreshDecider`, the dial-back limiter). The last month's real
bugs were all found on the bench, not by tests — because the runtime
is smeared and the same loop/config/decision is copied N times. The
vec-position identity confusion is still live for counters/grade
keys/labels (4.114 fixed names only).

## 4. Slices (in dependency order)

Each slice is small, vertical, and independently verifiable, and
lands as its own merge to main (revertible by reverting that merge).
No slice changes shipped behaviour; each slice's bench verification
is listed explicitly. Do NOT start the next slice until the current
one's tests are green and its bench check (if any) is done.

### Slice 1 — Grade function in core (pure) + dual-run harness

Move the grade computation out of Dart into `bonded-core` as a pure
function over per-path samples (RTT, loss, bandwidth, uptime), with
the same sub-scores and the same 99-for-idle / 100-for-perfect rules.
Dart keeps computing grades in parallel (dual-run); the FFI compares
the core grade against the Dart grade on every snapshot and logs a
mismatch (never crashes, never overrides). Dart stays authoritative
until the core function is proven equal on recorded snapshots.

- Files: new `crates/bonded-core/src/grade.rs` (pure fn
  `grade_path(samples) -> u8`, plus the sub-score breakdown for the
  explainable grade card); `android/lib/models/grade_scoring.dart`
  (kept as the reference, annotated as the dual-run source);
  `crates/bonded-ffi/src/lib.rs` (comparison log only).
- Tests: core unit tests — boundary cases (idle leg = 99,
  known-perfect = 100, loss/latency/bandwidth sub-score edges,
  insufficient-data handling); a differential test feeding recorded
  snapshot samples through both implementations and asserting
  equality.
- Bench: none (pure function; Dart still authoritative, no behaviour
  change).
- Risk: the core function disagrees with Dart on some sample shape
  (e.g. a leg with one sample vs none). Mitigated by dual-run: a
  mismatch is a log line, not a behaviour change.
- Rollback: revert the merge; Dart grades are untouched and remain
  authoritative throughout.

### Slice 2 — Per-session grade ownership (kill the process-global Vec)

Replace the process-global `PATH_GRADES` Vec (keyed by vec position)
with grades owned per session, keyed by path identity (`leg_id` for
peer relays — already assigned in `peer_relay()` since 4.114 — and
the transport key for direct legs). `set_path_grades` becomes
per-session (takes a session handle); `path_grades_snapshot` reads
from the session, not the global. The core grade function from
slice 1 becomes the single producer; Dart stops pushing grades.

- Files: `crates/bonded-ffi/src/lib.rs` (`PATH_GRADES`,
  `set_path_grades`, `path_grades_snapshot`, `snapshot_json`,
  `AndroidSessionHandle`); `crates/bonded-client/src/lib.rs`
  (`leg_id` as the grade key); `android/lib/services/path_grades_service.dart`
  (stops pushing; reads grades from the snapshot).
- Tests: FFI tests — grade isolation across two concurrent sessions
  (a grade set on session A must never appear on session B); the
  4.114 renewed-leg test extended to grades (a renewed leg starts
  ungraded, never inherits the old leg's grade).
- Bench: peer-pair bench — confirm grades follow the right legs
  across a renewal (the v371 finding must not regress: a renewed
  Wi-Fi leg must not show the cellular leg's grade).
- Risk: a grade keyed by the wrong identity (the same vec-position
  confusion, moved not fixed). Mitigated by the per-session +
  per-leg tests, and by the bench renewal check.
- Rollback: revert the merge; the global Vec and the Dart push are
  restored. (Slice 1's core function stays — it is independent.)

### Slice 3 — Platform-hooks trait

Define a small trait in `bonded-client` (e.g. `PlatformHooks`) with
exactly the platform operations the runtime needs: `protect_fd`,
`bind_to_network`, logging, TUN sink, and DNS resolve (for the
refresh path). Provide a Linux/desktop implementation (the current
behaviour, moved verbatim) and a fake implementation for tests that
records calls. Refactor the existing call sites to use the trait.
No behaviour change — this is the seam the later slices move the
loop across.

- Files: new `crates/bonded-client/src/platform.rs` (trait + Linux
  impl + fake); call sites in `crates/bonded-client/src/lib.rs`,
  `peer_runtime.rs`, `peer_listener.rs`.
- Tests: unit tests with the fake hooks — assert the runtime calls
  `protect_fd` before dialing, `bind_to_network` with the right
  network key, and the TUN sink with the right bytes.
- Bench: none (no behaviour change).
- Risk: a call site missed (a dial that bypasses `protect_fd`).
  Mitigated by the fake-hooks tests and by grepping for direct
  protect/bind calls after the refactor (there must be none outside
  the trait impls).
- Rollback: revert the merge; the call sites go back to direct calls.

### Slice 4 — Move the supervisor + heartbeat + pinning into SessionRuntime

Create `SessionRuntime` in `bonded-client`: a struct that owns the
supervisor state, the heartbeat/idle logic, the battery-saver
(standby ping), and the adaptive pinning, and exposes one tick
method the worker loop calls. `PathSupervisorState` moves from
`crates/bonded-ffi/src/path_supervisor.rs` into the client (its
boundary tests move with it, unchanged). The FFI worker loop calls
`runtime.tick(now)` instead of implementing the decisions inline.
The FFI keeps its copy as a re-export during this slice only, so
existing FFI tests keep passing; the re-export is removed in
slice 7.

- Files: new `crates/bonded-client/src/session_runtime.rs`;
  `crates/bonded-ffi/src/path_supervisor.rs` (moves; re-export kept
  for the transition); `crates/bonded-ffi/src/lib.rs` (worker loop
  calls `tick`); `crates/bonded-core/src/heartbeat.rs` (pure fns,
  called by the runtime, unchanged).
- Tests: the existing `PathSupervisorState` boundary tests (moved
  verbatim); new runtime-level tests — stop/restart/teardown/re-dial
  sequences against a fake clock and fake hooks (the most fragile
  area per the review: session lifecycle coordination).
- Bench: the full peer-pair bench — grades, adaptive, peer relay,
  DNS refresh, supervisor backoff. This is the highest-risk slice:
  the supervisor's backoff and re-dial timing must be identical.
- Risk: a tick-ordering difference (the runtime ticks the supervisor
  before/after the heartbeat where the FFI loop did the opposite),
  changing re-dial timing. Mitigated by the runtime-level sequence
  tests with a fake clock, and by the bench backoff check.
- Rollback: revert the merge; the FFI loop and its supervisor copy
  are restored. (The re-export means the revert is a clean removal.)

### Slice 5 — Move the worker loop into the client

The FFI's `start_android_session` worker thread — the loop that
polls transports, publishes snapshots, and drives the supervisor —
moves into `bonded-client` as `SessionRuntime::run`, driven by the
platform hooks from slice 3. The FFI keeps only the thread spawn,
the snapshot JSON serialisation, and the JNI entry points.
`stop_android_session` becomes a call into the runtime's shutdown.

- Files: `crates/bonded-ffi/src/lib.rs` (worker loop removed;
  `start_android_session` / `stop_android_session` thin);
  `crates/bonded-client/src/session_runtime.rs` (`run` + shutdown).
- Tests: FFI session lifecycle tests (start/stop/restart, double
  stop, stop-before-start); client runtime tests (run loop with
  fake transports + fake clock).
- Bench: session restart + DNS refresh bench (the 4.116 scenario:
  push the dead IP, confirm the session self-recovers on its own
  without a manual restart). Also the battery-saver standby bench
  (idle → standby ping → resume).
- Risk: a shutdown race (the old loop's teardown order vs the
  runtime's) — the most fragile area. Mitigated by the lifecycle
  tests and by the bench restart check.
- Rollback: revert the merge; the FFI worker loop is restored.
  (Slices 3–4 stay — they are independent of where the loop runs.)

### Slice 6 — Thin the FFI to one shared entry point + snapshot JSON

Collapse the JNI surface (`lib.rs` JNI functions) and the C-ABI
surface (`desktop.rs`) onto one shared entry point in
`bonded-client` (one `SessionRuntime` handle, one control enum —
the existing `PathControl` shape, extended if needed). The FFI
becomes thin translation only: JNI ↔ entry point, C-ABI ↔ entry
point. Kotlin/Dart/Swift become thin shells that call it (Kotlin
keeps its `VpnService` plumbing and the DNS refresh trigger, which
is a platform concern, not runtime logic — see the note below).

- Files: `crates/bonded-ffi/src/lib.rs` (JNI thinning),
  `crates/bonded-ffi/src/desktop.rs` (C-ABI thinning),
  `crates/bonded-client/src/session_runtime.rs` (the shared entry
  point); `android/android/app/src/main/kotlin/com/bonded/bonded_app/BondedVpnService.kt`
  (JNI declarations thin); `android/lib/services/` (Dart session
  service thin); `macos/BondedTunnel/BondedFFI.swift` (thin).
- Tests: FFI + Kotlin + Dart + Swift (CI) tests for the entry point
  (each control message through each surface, asserting the same
  runtime effect).
- Bench: full regression bench (every live behaviour in §5).
- Risk: a surface that relied on an FFI-side side effect (e.g. a
  JNI function that also mutated FFI-local state). Mitigated by
  the per-surface entry-point tests and the full bench.
- Rollback: revert the merge; the JNI/C-ABI surfaces are restored.
  (The runtime itself is untouched by the revert.)

Note (DNS refresh stays in Kotlin): the 4.116 refresh trigger and
lookup are platform concerns (protected UDP socket via
`VpnService.protect`, `ConnectivityManager` resolvers) and stay in
Kotlin. What moves is only the *application* of a refreshed address
(the `PathControl::RefreshServerAddress` handler), which already
lives in the runtime. The Kotlin trigger calls the same entry point
it calls today; the decider (`DnsRefreshDecider`) stays pure and
stays where it is.

### Slice 7 — Delete the duplicated loops / config / decisions (cleanup)

Remove what the earlier slices made dead: the Dart grade
computation (`grade_scoring.dart` becomes a thin display formatter
over the snapshot's grades), the Kotlin dial-target/restart
duplication (anything the runtime now owns), the FFI re-export of
`PathSupervisorState`, and any second copy of the loop or config.
No behaviour change — this slice only deletes code that is no
longer called.

- Files: `android/lib/models/grade_scoring.dart`,
  `android/lib/services/path_grades_service.dart`,
  `android/android/app/src/main/kotlin/com/bonded/bonded_app/BondedVpnService.kt`,
  `crates/bonded-ffi/src/path_supervisor.rs` (re-export removed),
  `macos/BondedTunnel/` (Swift thin-shell cleanup).
- Tests: the full suites (core, client, server, FFI, Flutter,
  Kotlin, Swift CI) — nothing should change behaviourally.
- Bench: final full regression bench + a Play internal build from
  the new main run on the bench pair (6a + OnePlus) to confirm the
  shipped client still behaves. (Play upload needs Tom's word.)
- Risk: deleting a copy that was still the live one (a call site
  missed in an earlier slice). Mitigated by the compiler (dead code
  is only deleted after proving no caller) and the full bench.
- Rollback: revert the merge; the deleted copies come back.

## 5. What the bench must still prove (per slice, from the live record)

These are the behaviours the bench currently proves, and the
acceptance bar for the slices that touch them. A slice that touches
one of these must re-prove it on the bench pair (6a + OnePlus)
before the next slice starts.

- Grades: per-path grades track the right leg (4.47 — grades on
  transports, not the session; 4.108 — peer-relay legs get their
  own grades; 4.114 — a renewed leg starts nameless/ungraded).
- Adaptive: bulk flows promote to spread, a dying leg hands over
  (4.99/4.100/4.101; v357 verdict: bulk promotion observed).
- Peer relay: both directions carry traffic, renewal both
  directions, discovery dedup (4.85/4.102); return legs survive a
  session restart (4.112).
- DNS refresh: the 4.116 scenario — dead IP pushed, session
  self-recovers on its own (v379 bench, 2026-11-27).
- Supervisor backoff: re-dial timing 10→60 s, parked paths resume,
  server-address change resets missing paths to due-now (4.116).
- Battery-saver: idle → standby ping → resume (heartbeat.rs).
- Dial-back: one leg per provider path (4.111); the AT&T leg
  re-establishes.
- Name prior: peer-leg names come only from a PONG on that leg
  (4.113); a renewed leg never inherits the other leg's name (4.114).

## 6. End state + acceptance criteria

Done when ALL of these hold:

1. One `SessionRuntime` in `bonded-client` owns the worker loop,
   heartbeat, battery-saver, pinning, and supervisor. No other
   file implements any of those.
2. Grading is a pure function in `bonded-core` over per-path
   samples, owned per session, keyed by path identity
   (`leg_id` / transport key). No process-global grade Vec exists
   anywhere. `grade_scoring.dart` is a display formatter only.
3. `bonded-ffi` is thin JNI + C-ABI translation over one shared
   entry point plus the snapshot JSON. `lib.rs` is a fraction of
   its current 7107 lines; the worker loop, the supervisor, and
   the grade plumbing are gone from it.
4. Kotlin/Dart/Swift are thin shells: platform plumbing (VPN
   service, DNS refresh trigger, UI) only, no runtime decisions.
5. All suites green: core, client (minus the known sandbox-UDP
   baseline), server (minus the known baseline), FFI, Flutter,
   Kotlin, Swift CI.
6. The bench regression (§5) passes on the bench pair from a Play
   internal build of the new main.
7. The plan file records each slice as done with its test + bench
   evidence, per the repo's definition of done.

## 7. Size

7 slices. No hours estimate — the slices are the unit, and each
one is independently shippable and revertible. The riskiest slice
is 4 (supervisor + heartbeat into the runtime); the longest pole
is 5 (worker-loop move) + 6 (FFI thinning) because they touch
every platform surface.

## 8. Open questions (for Tom, not blockers for the plan)

- Adaptive default: still Tom's call (opt-in only until he says
  otherwise). The runtime move does not change the default.
- Should the runtime also own the DNS refresh *application* on
  non-Android platforms (macOS/Windows), or does each platform
  keep its own trigger? The plan keeps the trigger in Kotlin for
  Android and defers the desktop question to slice 6.
- The session-runtime plan does not touch the server, the wire
  protocol, or the 4.105 overhead measurement (still blocked).
