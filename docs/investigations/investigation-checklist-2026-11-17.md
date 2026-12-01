# Bonded checklist — code-investigation findings

Date: 2026-11-17. Repo: `~/workspace/bonded-six-fixes`, HEAD `ced4853` (on top of 4.78 `75bc43f` + `b4d8399`). Read-only investigation; no code was edited, built, installed, or committed.

## 1. mDNS thread leak

**Headline: one `mDNS_daemon` OS thread is spawned per `ServiceDaemon::new()`, so 746–790 threads = 746–790 live daemons. The browser daemon is orphaned on every peer-share runtime teardown: `mdns-sd`'s `ServiceDaemon` has no `Drop` impl, and the teardown drops the tokio runtime without ever polling the drain task that owns the daemon, so `Exit` is never sent and the thread lives until process death. Exactly 1 leaked browser daemon per teardown (per VPN session stop / failed start).**

### Spawn sites

One `mDNS_daemon` OS thread is spawned per `ServiceDaemon::new()` — verified in the vendored `mdns-sd 0.20.0` source (`service_daemon.rs:321–323`, `thread::Builder::new().name("mDNS_daemon")`). There are only two `ServiceDaemon::new()` sites in the whole workspace, both in `crates/bonded-client/src/peer_discovery.rs`:
- `:41` — `PeerShareAdvertiser::start()` (advertiser daemon)
- `:116` — `start_browse_daemon()` (browser daemon), owned by the drain task spawned at `:276` (`tokio::spawn(run_browser_drain(...))`)

Creation call sites (`crates/bonded-client/src/peer_runtime.rs`): advertiser at `:1436` (once per runtime), `:1301` (Doze-wake resume), `:1325` (IP change), `:1341` (restore after failed re-advertise); browser at `:1450` (once per runtime). The per-minute re-query (`requery_browse`, `peer_discovery.rs:130–144`) reuses the same daemon — it is **not** a recreation path.

### Root cause: the browser daemon is orphaned on every peer-share runtime teardown

**a. `mdns-sd`'s `ServiceDaemon` has no `Drop` impl.** Dropping it never stops its thread. The only exit is an explicit `shutdown()`, which queues a `Command::Exit` (`service_daemon.rs:529–533`, processed in the daemon's `try_recv` loop at `~1441`). Worse, `shutdown()` uses `try_send` on a bounded(100) channel — it fails with `Error::Again` if the queue is full — and every call site in our code swallows the error with `let _ =`.

**b. The advertiser escapes this; the browser does not.** `PeerShareAdvertiser` has a `Drop` impl (`peer_discovery.rs:83–98`) that synchronously calls `daemon.shutdown()`. So when the advertise-watcher task future is dropped, the advertiser daemon gets its `Exit` queued and dies. `PeerShareBrowser` has **no `Drop` impl and doesn't even own the daemon** — the daemon is a local of the detached drain task (`run_browser_drain`, `peer_discovery.rs:240–274`). The browser's only shutdown mechanism is dropping `cmd_tx` and hoping the drain task gets polled to run its `Shutdown` arm (`:225–235`, `:271–274`). `PeerShareBrowser::shutdown()` (`:296`) exists but is never called anywhere.

**c. The teardown never gives the drain task that poll.** `PeerShareRuntime::drop` (`peer_runtime.rs:574–580`) only calls `task.abort()` on the watcher/dial-back/browse tasks — abort is asynchronous and un-awaited. The worker runs on a per-session `current_thread` tokio runtime (`crates/bonded-ffi/src/lib.rs:1624–1645`), and between the abort and the runtime being dropped there is **no await**: on cancel, `close_client_transports().await` happens *before* the `break` (`lib.rs:2204–2208`), then the async block ends, locals drop, `block_on` returns, and the runtime is dropped synchronously. Dropping the runtime drops all spawned tasks **unpolled** — the drain task's `daemon` local is dropped with no `Exit` ever sent, and the `cmd_tx` close is never observed by anyone. The thread then lives until process death. The same teardown runs on every early `return` in the worker (e.g. discovery failure, `lib.rs:~1991`) and every session stop.

**Net: exactly 1 leaked browser daemon per peer-share runtime teardown** (per VPN session stop / failed start). The advertiser daemon is not leaked on this path. In-session recreation is not the leak: the watcher always calls `old.shutdown()` before starting a replacement, and the drain task recreates only when the daemon actually died (event channel closed). The order-flap hypothesis for the watcher was also checked — `advertisable_ips_from_pairs` sorts + dedups (`peer_runtime.rs:2855–2856`), so enumeration order can't flap the `desired == current_ips` comparison.

### Fix proposal (in order)

1. **Give the browser daemon a synchronous shutdown on drop (the real fix, `peer_discovery.rs`).** Wrap the daemon in a guard struct whose `Drop` calls `shutdown()`, mirroring what `PeerShareAdvertiser` already does — e.g. `struct DaemonGuard(ServiceDaemon); impl Drop for DaemonGuard { fn drop(&mut self) { let _ = self.0.shutdown(); } }` — and hold the daemon in `run_browser_drain` through that guard (use the same guard inside `PeerShareAdvertiser` to remove the duplication). Then dropping the drain-task future during runtime teardown queues `Exit` synchronously, exactly as the advertiser's `Drop` does today.
2. **Add `Drop` for `PeerShareBrowser`** that sends `BrowserCmd::Shutdown` (cheap, correct for non-teardown drops). Note this alone does *not* fix the teardown race — step 1 is what fixes it.
3. **Belt-and-braces in `PeerShareRuntime` / the FFI worker:** add an async `shutdown()` on the runtime that sends browser `Shutdown`, aborts tasks, then yields/sleeps briefly so the drain task runs, and call it on all worker exit paths (cancel break, early returns) before `block_on` returns. Do this *in addition to*, not instead of, step 1.
4. **Harden `shutdown()` call sites:** stop swallowing the `Result` — log (and retry once after a short delay on `Again`) when `shutdown()` fails, so a stuck daemon becomes visible instead of silent.
5. **Defence in depth in `run_browser_drain`'s `Recreate` arm:** `shutdown()` returns a `Receiver<DaemonStatus>` — await it with a timeout before creating the replacement daemon, so a daemon that refuses to die can't accumulate behind recreations. Add a counter/log at each `ServiceDaemon::new()` so daemon creation is observable.
6. **Regression test:** start/stop a `PeerShareBrowser` plus drop a `current_thread` runtime around it, and assert no `mDNS_daemon` thread remains (enumerate `/proc/self/task` by thread name before/after). Also add a test that aborting/dropping the drain task still exits its daemon — this is the exact path that leaks today.

### Undetermined

- **Whether ~750 teardowns is consistent with the 6a's history.** One leaked browser daemon per teardown implies ~746–790 session stops/failed starts since process start (fewer if the advertiser ever leaks too, which the code says it shouldn't). Confirm by counting `Worker: cancellation requested` / `Android session started` lines in logcat over the same window.
- **Whether the advertiser daemon ever leaks via `shutdown()` returning `Again`** (full 100-deep command queue). No evidence of a queue-filling burst — re-announce is 2 commands/minute — but all call sites swallow the error, so it would be invisible if it happened.
- **How often the Kotlin side restarts the worker** (e.g. on network changes) — that's outside the Rust code scoped, and the grep of `android/` timed out on the size of that tree. It sets the teardown rate, not the mechanism.
- **Whether old workers that miss the 250 ms join timeout in `stop_android_session`** (`lib.rs:646`, `:1470–1486`) ever fail to exit at all. If one did, it would leak both daemons plus tasks, but no stuck path was found in the code (establish has a 30 s timeout, transport close 100 ms each).

## 2. Remove the 4.47 session-grade card

**Headline: Dart-only, 7 files. Zero Rust, Kotlin, server, or snapshot-plumbing involvement** (`rg SessionGrade|session_grade` in `crates/`, `server/`, `android/android/` = 0 hits). The session grade is computed in Dart from the home screen's existing 1 s poll tick; there is no history store — the retained "last session" grade is in-memory only (`_lastSessionGrade`), so no migration or stored data to purge.

**Trap: `android/lib/models/session_grade.dart` cannot just be deleted.** It holds both the session-only code *and* the shared scoring primitives that the per-transport grader (4.50) reuses. Deleting it wholesale breaks `transport_grade.dart` and `transport_grade_detail.dart`.

### Session-grade-only code to delete

- `android/lib/models/session_grade.dart` (437 lines):
  - `SessionGrade` class, L48–86 (fields incl. `availabilityScore/Detail`, `bandwidthScore/Detail`).
  - `availabilityScoreFromShare`, L110 — Availability 20, session-only (no transport equivalent; Loss takes its 20 in 4.50).
  - `bandwidthScoreFromMbps`, L114–115, plus `_bwBounds` / `_bwBoundsMbps` / `_bwMidpoints` / `_bwBandLabel`, L179–189 — the absolute-throughput bands (100 at ≥10 Mbps, 0 at ≤0.1 Mbps). **Not** transport bandwidth (`bandwidthScoreFromSaturatedShare` in `transport_grade.dart`, saturation-based, 100 unless saturated).
  - `SessionGradeTracker`, L207–426 — whole class: `weights` L208–214 (`latency 30 / stability 30 / availability 20 / bandwidth 20`), `minStabilityMs`/`minAvailabilityMs`/`maxIntervalMs`/`maxFlapsPerHour`, `_rttBuckets`, `_bwBuckets`, `_upMs`, `_flapEvents`, `beginSession()` L250, `grade` getter L261, `record()` L320+, `_activeKeys()` L396, `_pingFrames()` L404, `_reset()`.
  - File doc comment L1–46 (the 4.47 rubric) — rewrite to describe only what remains.
- `android/lib/widgets/session_grade_card.dart` (165 lines) — delete the whole file: `SessionGradeCard` L15, its `_letterColor` L~130 (a duplicate of `gradeLetterColor` in `transport_grade_detail.dart` — the transport copy stays), the four `_componentRow` calls incl. `Availability` L98–100, and the "based on N samples… battery is not scored" footer L109–112.
- `android/lib/screens/home_screen.dart` — wiring only:
  - Imports: delete L6 (`models/session_grade.dart`) and L17 (`widgets/session_grade_card.dart`). Keep L8 (`transport_grade.dart`), L18 (`transport_grade_detail.dart`).
  - Fields: delete L65–70 (`_gradeTracker`, `_lastSessionGrade`). Keep `_transportGradeTracker` L72–76; fix its comment L73 ("same snapshot samples as the session grade").
  - `_sampleGraphs()`: delete L174–177 (disconnect branch retaining the final grade), L191–194 (new-session `beginSession` / `prevGrade` retention — keep `_transportGradeTracker.beginSession` L195), L198 (`_gradeTracker.record` — keep L199 transport `record`).
  - Build: delete L689–696 (card insertion after the graphs card), `_showGradeCard` L703–713, `_buildGradeCard()` L715–722.
  - **Keep untouched:** L200–212 `PathGradesService.pushLive(...)` — it pushes *transport* totals to Rust (4.52 best-transport ranking), fed from `_transportGradeTracker.gradeFor(...)`, not the session tracker.

### Shared helpers that must be preserved (used by 4.50)

Move to a new file, e.g. `grade_scoring.dart`, or inline into `transport_grade.dart`:
`WeightedComponent` L92–95; `latencyScoreFromMedianRtt` L102–103; `stabilityScoreFromFlapsPerHour` L106–107; `letterForScore` L118–125; `totalScore` L128–141; `_clamp01` L143; `medianBucketIndex` L151–; `rttBounds`/`rttMidpoints` L167–168; `rttBandLabel` L170–; `bucketIndex` L192–; `formatSampledFor` L429–437.

### Tests — delete, with salvage

- `android/test/session_grade_card_test.dart` (77 lines): delete whole file (2 widget tests, full + sparse grade).
- `android/test/session_grade_test.dart` (362 lines): delete the session-only parts — `availability` test L72–76, `bandwidth` (absolute Mbps) test L78–84, and the whole `SessionGradeTracker` group L134–354. **Salvage and move** the shared-helper tests if the shared file is kept: `latency`/`stability`/`letter` scoring L56–99, `totalScore` rebalancing L100–133, `formatSampledFor` L355–360 (e.g. into a new `grade_scoring_test.dart` or `transport_grade_test.dart`).

### Plan doc

`docs/design/implementation-plan.md` (only doc that mentions 4.47; checked `docs/`, `requirements/`, `AGENTS.md`, `README.md` — no others):
- L360: the 4.47 row — mark removed/superseded (per repo `AGENTS.md`, the plan is the live checkpoint and must be updated; do not silently delete the row).
- L363: the 4.50 row currently says "The 4.47 session-grade card is KEPT as-is; keep-or-remove is a follow-up question" — that question is now answered; update it.
- L567: "Session grade: accumulate in Dart…" decision row — update to removed.
- L570: "Transport grade: reuse 4.47 scoring primitives…" — update the reuse source to the new shared-file name/location.

### What NOT to touch (per-transport grade, 4.50)

- `android/lib/models/transport_grade.dart` — keep entirely (`TransportGrade`, `TransportGradeTracker`, `lossScoreFromRate`, `bandwidthScoreFromSaturatedShare`, weights 30/30/20/20 with **Loss**, not Availability). Only change: import L1 (`session_grade.dart` → new shared file) and doc comments referencing 4.47 (L6, 14, 17, 21, 44, 49, 51, 100). It already owns its own copies of `minStabilityMs`/`maxIntervalMs`/`maxFlapsPerHour`, so deleting the session tracker's copies breaks nothing.
- `android/lib/widgets/transport_grade_detail.dart` — keep (`TransportGradeChip`, `TransportGradeDetail`, `showTransportGradeSheet`, `gradeLetterColor`). Only change: import L3 (`show formatSampledFor` → new location) and the comment L161 ("same bands as the session grade card" — reword).
- `android/lib/models/session_status.dart:116–117` `PathStat.gradeKey` — **keep despite the name**: shared by *both* trackers (used by `transport_grade.dart` and by the session tracker's `_activeKeys`/`_pingFrames`); the transport tracker and `home_screen.dart` L207–209 still need it. Only its comment may need a touch-up.
- `android/lib/services/path_grades_service.dart`, `crates/bonded-ffi/src/lib.rs` `PATH_GRADES`/`nativeUpdatePathGrades` (4.52), `crates/bonded-core/src/traffic_mode.rs` grade-weighted spreading (4.53), Kotlin `BondedVpnService.updatePathGrades` — all per-transport, keep.
- `android/test/transport_grade_test.dart` (366 lines) and `transport_grade_detail_test.dart` — keep untouched.

### What breaks if done naively

Deleting `session_grade.dart` outright (without relocating the shared helpers) breaks compilation in `transport_grade.dart:1,210–212,220,247–256,326` and `transport_grade_detail.dart:3,104`, plus the salvaged tests. Deleting only the card/widget leaves dangling `_gradeTracker`/`_lastSessionGrade`/`_showGradeCard`/`_buildGradeCard` references in `home_screen.dart`. Deleting `gradeKey` breaks the transport tracker. No other breakage found: no Rust/Kotlin/server, persistence, or other-screen references exist.

### Undetermined

- Whether the shared primitives should live in a renamed `session_grade.dart` (e.g. `grade_scoring.dart`) or be inlined into `transport_grade.dart` — a design choice, not dictated by the code; either works, but the import in `transport_grade.dart:1` and `transport_grade_detail.dart:3` and the L570 plan row must match whichever is chosen.
- Whether the L360 plan row should be struck through vs. rewritten as "removed on <date>" — house rule (`AGENTS.md`) only requires the plan be updated, not the exact form.

## 3. Record-selection fix (wrong-record trap)

**Headline: `selectPreferredRecord` ranks only by recency (`pairedAt`); `peerShareEnabled` is never consulted. A UI-selected-record concept already exists (`AppSettingsStore.selectedRecord()`), so the fix reuses it — no new storage needed.**

All Kotlin paths below are under `android/android/app/src/main/kotlin/com/bonded/bonded_app/` unless stated otherwise.

### Exact locations

**`selectPreferredRecord` — `PairedServerStore.kt:73–89`:**
```kotlin
fun selectPreferredRecord(
    records: List<PairedServerRecord>,
    preferredDeviceId: String? = null,
): PairedServerRecord? {
    val exactMatch = preferredDeviceId?.trim()?.takeIf { it.isNotEmpty() }
        ?.let { requestedId -> records.firstOrNull { it.id == requestedId } }
    if (exactMatch != null) return exactMatch
    return records.maxWithOrNull(compareBy<PairedServerRecord> { record ->
        runCatching { Instant.parse(record.pairedAt) }.getOrDefault(Instant.EPOCH)
    })
}
```
No-id fallback is **pure max `pairedAt`** (unparseable dates → `Instant.EPOCH`). `peerShareEnabled` is never consulted. Record shape at `PairedServerStore.kt:9–30` (`peerShareEnabled: Boolean`, L13); parsed from JSON at L183 (`optBoolean("peerShareEnabled", false)`), legacy records default to `false` (L221).

**`PairedServerStore.kt:69–71` — `findById(context, id)`** just delegates to `selectPreferredRecord(loadAll(context), id)`, so an explicit id is an exact match and is safe.

### Callers that resolve a record with NO explicit device_id (the trap surface)

| Caller | Line | Path |
|---|---|---|
| `DebugVpnActivity.kt:204` `resolveFirstPairedDeviceId()` | called from `"connect"` handler L118–135 when no `device_id` extra | bare `DebugVpnActivity connect` |
| `VpnControlReceiver.kt:30` | `VPN_START` broadcast without `device_id` | adb broadcast start |
| `NetworkTestForegroundService.kt:201` `testVpnConnect()` | test harness connect | test only |
| `NetworkTestReceiver.kt:240` `TEST_VPN_CONNECT` | test harness connect | test only |
| `AppSettingsStore.kt:104` `selectedRecord()` fallback | `?: PairedServerStore.selectPreferredRecord(records)` | tile / widget / boot / auto-connect (see below) |

Explicit-id callers (unaffected): `BondedVpnService.kt:340` (`onStartCommand`), `:1146`, `:1623`; `MainActivity.kt:1085`; `MainActivity.kt:347,441` (`startVpnWithPermissionFlow`, deviceId required from Flutter — `startVpnService` L871 / `startBackgroundVpn` L885 error out when `deviceId` is blank).

### Session-start record flow

1. `BondedVpnService.kt:1755` companion `start(context, deviceId, runInBackground)` → intent `EXTRA_DEVICE_ID` → `onStartCommand` L335–345: `activeDeviceId`, then `findById` → `pairedServer`.
2. `BondedVpnService.kt:371` pre-resolves server address; **L394–397**: `if (pairedServer.peerShareEnabled) startPeerDiscoveryWindow()` and `peerShareEnabledForSession = pairedServer.peerShareEnabled` (field declared L209).
3. `BondedVpnService.kt:512` → `startNativeSession(pairedServer, …)` (defined **L1427**). Its log at **L1465–1469** is: `"Starting native session: server=${server.publicAddress}, resolved=$resolvedServerAddr, protocols=$protocolCsv, pathCount=$pathCount, bindAddresses=$bindAddressesJson"` — **no record id, no `peerShareEnabled`, no diagnostics flags**.
4. `nativeStartSession` JNI declaration **L1287–1305** receives, in order, `server.peerShareEnabled` (L1472), `peerShareBindAddress`, `peerShareAdvertiseIp`, `peerShareMaxConsumers`, `peerShareRelayBandwidthKbps`, plus `server.diagnosticsUploadEnabled` / `server.diagnosticsUploadPeriodSecs` (L1478–1479).
5. Rust side: `crates/bonded-ffi/src/lib.rs:3972` JNI entry → `:4041` `peer_share_enabled != 0` → `:1598` `config.client.peer_share_enabled = …` → **`:1831` `let _peer_share_runtime = if config.client.peer_share_enabled { … }`** — the peer runtime is only constructed when the flag is true. So a `false` record means no peer runtime, exactly as the task describes. (Also `crates/bonded-client/src/lib.rs:255`, same gate.)

### Is `peerShareEnabled` logged anywhere at session start?

**No.** A grep for `peerShare` + `Log` in `BondedVpnService.kt` returns nothing. The only nearby visibility:
- `DebugVpnActivity.kt:205–207` logs only `id` + `addr` for the chosen record — the flag is invisible at the exact moment the wrong record is picked.
- `VpnControlReceiver.kt:33–35` logs only the id; NetworkTest callers log only the id.
- `BondedVpnService.kt:1020` puts `peerSharing = peerShareEnabledForSession` into the session snapshot (visible via `status`, not at start).
- The only place the flag is ever logged is at **pair time**: `MainActivity.kt:174` (`"ADB pair succeeded: … peerShareEnabled=$peerShareEnabled"`).

### Root cause, with evidence

`selectPreferredRecord`'s fallback ranks records **only by recency**. Two compounding facts make the wrong record win deterministically on the 6a:
- `PairedServerStore.save()` (L48–56) dedupes only by `id` **or** `publicAddress`, so the local (`192.168.1.100:8080`) and charter records coexist as separate entries.
- `MainActivity.savePairedServer()` (L312–338) stamps `pairedAt = Instant.now()` on **every** save, so whichever server was (re-)paired most recently always outranks the other, regardless of capability.

Per the task context (device state — not verifiable from code), local was paired 2026-10-22 > charter 2026-10-18, so max-`pairedAt` picks local with `peerShareEnabled=false`, and the Rust gate at `bonded-ffi/src/lib.rs:1831` then never starts the peer runtime. The trap is wider than the debug path: `AppSettingsStore.selectedRecord()` falls back to the same function, so the Quick Settings tile, home-screen widget, boot receiver (`BootReceiver.kt:22` → `VpnStarter.startSelected`), and auto-connect all inherit it whenever no UI selection is stored or the stored selection is stale.

### Fix proposal (in order)

**Step 1 — Fix the fallback ranking in `PairedServerStore.kt:73–89`.** After the exact-id match, prefer peer-share-capable records, then recency:
```kotlin
val peerShareCandidates = records.filter { it.peerShareEnabled }
val pool = peerShareCandidates.ifEmpty { records }
return pool.maxWithOrNull(compareBy { runCatching { Instant.parse(it.pairedAt) }.getOrDefault(Instant.EPOCH) })
```
This single change fixes all five no-id callers at once, including the `selectedRecord()` fallback. Keep max-`pairedAt` as the tiebreak *within* the peer-share pool so behaviour is unchanged when only one record has the flag or none does.

**Step 2 — Route the headless starters through the UI selection, `AppSettingsStore.selectedRecord()` (L100–105).** Change `DebugVpnActivity.kt:204` and `VpnControlReceiver.kt:30` (and the two NetworkTest call sites if desired) from `selectPreferredRecord(loadAll(…))` to `AppSettingsStore.selectedRecord(…)`. Priority then becomes: (a) UI-selected record, (b) newest peer-share record (Step 1), (c) newest record. This needs **no new preference** — see below.

**Step 3 — Log the flag at session start.** In `BondedVpnService.startNativeSession`, extend the L1465–1469 log to include `id=${server.id} peerShareEnabled=${server.peerShareEnabled} diagnosticsUploadEnabled=${server.diagnosticsUploadEnabled} diagnosticsUploadPeriodSecs=${server.diagnosticsUploadPeriodSecs}`. Also add `peerShareEnabled` to the `DebugVpnActivity.kt:205` ("Using preferred paired server…") and `VpnControlReceiver.kt:33` logs, so a bare connect shows which record was picked and why peer sharing is off. One-line changes; no behaviour change.

**Step 4 — Tests.** Extend `android/android/app/src/test/java/com/bonded/bonded_app/PairedServerStoreSelectionTest.kt`: its `pairedServer()` helper currently hard-codes `peerShareEnabled = false` (L34) — parameterise it and add: (i) newer non-peer-share record loses to older peer-share record; (ii) newest peer-share record wins among peer-share records; (iii) all-`false` input still falls back to newest (existing test L19–26 covers this shape). `selectedRecord()` needs `Context`/SharedPreferences, so cover Step 2 with a Robolectric test or a manual adb check, not a plain unit test.

**No new storage is needed:** a UI-selected-record concept already exists — `AppSettingsStore.kt:21` `KEY_SELECTED_SERVER_ID = "selected_server_id"`, `selectedServerId()` L32, `setSelectedServerId()` L43, `selectedRecord()` L100–105 ("the record the main screen's dropdown has selected, falling back to the store's preferred record"). It is written from Flutter via `MainActivity.kt:751–756` (`updateAppSettings` → `selectedServerId`) and already drives tile/widget/boot via `VpnStarter.startSelected()` (L136–146) / `toggle()` (L152–165). The fix reuses it; it does not add one.

### Undetermined

- **The 6a's actual stored records** (addresses, `pairedAt` dates, flags) are on-device SharedPreferences state, not in the repo — the mechanism above is confirmed in code, but the specific "local 2026-10-22 beats charter 2026-10-18" facts come from the task context, not from anything read.
- **Whether the Flutter UI's connect actually passes the dropdown-selected id** to `startVpnService`/`startBackgroundVpn` (`MainActivity.kt:871,885`): the Kotlin side requires a non-blank `deviceId` from Dart, but the Dart call site was not in the scope checked, so it was not verified the UI connect path is already selection-correct — only that the tile/widget/boot paths go through `selectedRecord()`.
- **Tie behaviour** if two records share an identical `pairedAt`: `maxWithOrNull` returns one maximal element; which one is not specified by the code and does not matter for this fix.

## 4. Profiler cpu/threadCpu fields

**Headline: `threadCpu` is empty because of Linux 15-char comm truncation. The Kotlin matcher compares full thread names that never appear on device. The `cpu` field code at HEAD looks correct — its live wrongness is not proven from code.**

### Locations

All in `android/android/app/src/main/kotlin/com/bonded/bonded_app/BatteryProfiler.kt` (845 lines), unless noted:

- **ThreadCpuReader** — object at line 299. `TRACKED_THREADS` lines 301–308 (`bonded-vpn-outbound`, `bonded-vpn-inbound`, `bonded-session-monitor`, `bonded-peer-window`); `TOKIO_WORKER_PREFIX`/`LABEL` lines 311–312 (`"tokio-runtime-worker"`); `TICK_MS = 10` line 315; `parseStatCpuMs()` lines 320–330; `readProcessCpuMs()` lines 338–345 (default `File("/proc/self/stat")`); `read()` lines 349–380, matching at lines 363–367.
- **cpu computation** — `BatteryProfileMath.cpuMsPerHour()` lines 181–189; wired in `BatteryProfiler.sample()` lines 570–572 (`processCpuMs = ThreadCpuReader.readProcessCpuMs() ?: Process.getElapsedCpuTime()`), `threadCpuMs = ThreadCpuReader.read()` line 573. `threadCpuMsPerHour()` lines 217–235; `aggregateHour()` lines 253–291 (cpu line 285, threadCpu line 289).
- **JSON emission** — `BatteryAggregatesCodec.encode()` lines 391–414: `"cpu":<cpuMsPerHour>`, `"threadCpu":{...}` (last field). `decodeLine()` lines 455–470 (`"cpu"` line 464, `"threadCpu"` line 468). Live UI map `profileForUi()` lines 733–830: `"cpuMsPerHour"` line 805, `"threadCpuMsPerHour"` line 808, per-aggregate same keys lines 820/824.
- **Call site** — `BondedVpnService.kt`: `sampleBatteryProfile()` ~line 1018, called from the session-monitor thread every tick (~line 960); profiler created in `onCreate()` ~line 299. Service has **no `android:process`** (AndroidManifest.xml line 82), so `/proc/self` is the app process — correct process, that candidate is cleared.
- **Tests** — `android/android/app/src/test/java/com/bonded/bonded_app/BatteryProfilerTest.kt`, esp. `threadCpu_readsTrackedThreadsFromTaskDir` and `threadCpu_parsesStatFieldsAfterParenthesisedComm`.

### Root cause — threadCpu empty: Linux 15-char comm truncation

`ThreadCpuReader.read()` matches the kernel `comm` against the **full** thread names:

```kotlin
// BatteryProfiler.kt:363-367
val label =
        when {
            comm in TRACKED_THREADS -> comm
            comm.startsWith(TOKIO_WORKER_PREFIX) -> TOKIO_WORKER_LABEL
            else -> continue
        }
```

But the kernel truncates every thread name to 15 chars (`TASK_COMM_LEN` 16 incl. NUL) in both `/proc/self/task/<tid>/comm` and the `(comm)` field of `stat`. All four tracked names exceed 15 chars, and the tokio prefix (20 chars) can never be a prefix of a 15-char string either:

| Kotlin name (BondedVpnService.kt:738/825/928, PeerDiscoveryWindow.kt:81) | On-device comm |
|---|---|
| `bonded-vpn-outbound` (20) | `bonded-vpn-outb` |
| `bonded-vpn-inbound` (19) | `bonded-vpn-inbo` |
| `bonded-session-monitor` (23) | `bonded-session-` |
| `bonded-peer-window` (19) | `bonded-peer-win` |
| `tokio-runtime-worker` (20) | `tokio-runtime-w` (prefix check also fails) |

**Evidence from the device, in-repo:** `thread-cpu-291-verdict.log` (live `/proc` dump from the 6a, 2026-11-17) shows exactly `(bonded-vpn-outb)`, `(bonded-peer-win)`, `(bonded-session-)` — and `scripts/thread-cpu-sampler.sh` header states the in-app profiler's "threadCpu field came back empty on the v273 run". v273 (commit `8dcff33`, 2026-11-11) **already contained** the 4.63 fix (`c71997a`), so the empty threadCpu was observed after the intended fix. Every thread hits `else -> continue`, `read()` returns `emptyMap()` on every sample, so `threadCpuMsPerHour()` yields `{}` and the JSONL carries `"threadCpu":{}`.

**Why the tests miss it:** `threadCpu_readsTrackedThreadsFromTaskDir` writes the *full* names (`"bonded-session-monitor\n"`) into fake `comm` files — the kernel truncation is never simulated, so the test passes while the device fails.

**Cleared candidates for threadCpu:** the reader *is* wired in (`sample()` line 573, called every monitor tick); the stat parsing is correct; serialization emits the field (encode/decode round-trip test passes).

### The `cpu` field: code at HEAD looks correct — live wrongness not proven from code

Verified against the live stat lines in `thread-cpu-291-verdict.log`:
- `parseStatCpuMs()` (lines 320–330) splits after the last `')'`, takes fields 11/12 as utime/stime (fields 14/15) — correct; e.g. process line `11646 (nded.bonded_app) … 49 5 …` parses to (49+5)×10 = 540 ms, and utime grows across samples.
- `TICK_MS = 10` (USER_HZ=100) is correct; no ticks-vs-ms confusion.
- The ~3.6M ms/h symptom was the pre-4.63 `Process.getElapsedCpuTime()` bug, which `c71997a` fixed in code (fallback only if `/proc` unreadable, lines 570–572).

So it **cannot** be established from code alone that `cpu` is still wrong on a current build. Remaining code-level suspects are structural, not arithmetic:
- **Aggregates only persist for *closed* hours.** `rollHourIfNeeded()` (lines 698–716) creates an aggregate only when a sample arrives in a new hour, and `persistAggregates()` (lines 718–726) writes only the closed `aggregates` list — the open/current hour is never in `battery-hourly-aggregates.jsonl`, and dies with the process if the hour never closes. A file read mid-session shows stale or no `cpu`.
- **Samples only exist while the session monitor runs and the native snapshot is non-null** (BondedVpnService.kt ~950–960); background idle cadence is 60 s.
- **threadCpu is invisible even where computed:** the Dart model (`android/lib/models/battery_profile.dart`) has no `threadCpuMsPerHour`/`wakeupsBySource` fields — `BatteryProfile.fromMap` and `BatteryHourAggregate.fromMap` never read them, `battery_card.dart` shows only process CPU (line 88), and the CSV export omits them. Worse, the service-not-running branch of `getBatteryProfile()` (BondedVpnService.kt ~1925–1938) omits both keys from aggregate maps entirely (the live branch includes them, lines 823–824). The JSONL file is the only place threadCpu survives, and it lives in internal storage, unreadable on release builds (no run-as).

### Fix proposal (in order)

1. **`BatteryProfiler.kt`, `ThreadCpuReader.read()` (lines 363–367) — the actual fix.** Match on the truncated comm: compare `comm` against `name.take(15)` for each tracked thread, and use a 15-char tokio prefix (`"tokio-runtime-w"`). Keep the *full* names as output-map labels so downstream keys don't change. (Alternative — rename threads at creation to ≤15 chars — is worse: it changes log/dumpsys names everywhere.)
2. **Fix the blind-spot test** (`BatteryProfilerTest.kt`, `threadCpu_readsTrackedThreadsFromTaskDir`): write truncated comms (`bonded-vpn-outb`, `bonded-session-`, `bonded-peer-win`, `tokio-runtime-w`) into the fake task dirs, and assert the map keys are the full labels. Add a parse test with a real truncated stat line from the verdict log.
3. **Make threadCpu visible in Dart:** add `threadCpuMsPerHour` (+ `wakeupsBySource`) fields to `BatteryProfile`/`BatteryHourAggregate` in `android/lib/models/battery_profile.dart`, parse them in both `fromMap`s, show per-thread rates on the battery card, and include them in `toCsv()`. Also add the two missing keys to the not-running branch of `getBatteryProfile()` (BondedVpnService.kt ~1925–1938).
4. **Close the file-staleness gap (cpu):** persist a provisional aggregate for the open hour on each `persistAggregates()` (or at least on service stop), so the JSONL's `cpu` is never a whole hour stale / lost on process death.
5. **Verify on device with a debug build** (run-as readable): confirm `cpuMsPerHour` is real vs `/proc/self/stat` and `threadCpu` is non-empty after fix — this is also the only way to settle whether `cpu` is still wrong live, which the code alone cannot prove.
6. **Check the tokio label on device:** the 2026-11-17 dump contains zero `tokio-runtime*` threads (`grep -c tokio-runtime` = 0), so the tokio aggregate row may match nothing even after the prefix fix — dump `/proc/<pid>/task/*/comm` on a live session and correct `TOKIO_WORKER_PREFIX` to whatever the Rust runtime actually names its workers. (Also note `bonded-vpn-inbound` is normally absent — it only starts as a fallback when native fd handoff fails, BondedVpnService.kt:825 — so an empty row for it is expected, not a bug.)

### Undetermined

- Whether the live `cpu` value on a current (v289/v291) build is actually wrong: the static path is correct, and no in-repo profiler output newer than the v273 observation exists to re-check against. Needs the step-5 live debug-build check.
- What the Rust tokio worker threads are actually named on device (see step 6).

## 5. WG peer-cleanup lag (server side)

**Tree read:** `~/workspace/bonded-six-fixes` at HEAD `ced4853` (includes 4.78 `75bc43f`). The server crate **is** present there (`crates/bonded-server/`). One caveat: the Dell server running during the incident was `bonded-server:sixfixes` build `52b5291` (per `overnight-run-2026-11-11.md`), older than `ced4853`; the mechanism below is from `ced4853` code and could not be diffed against the deployed build.

### Creation and teardown — exact locations

All server WG code is `crates/bonded-server/src/wireguard.rs` unless noted.

**Creation**
- `run_wireguard_server()` — line 503. Owns the two maps, both **local to this loop, with no timer, no `select!`, no reap**: `peer_by_source: HashMap<SocketAddr, String>` (line 517) and `runtimes: HashMap<String, Arc<WireGuardServerPeer>>` (line 518). Pure `recv_from` loop.
- `ensure_peer_runtime()` — line 587. Creates the runtime: `WireGuardPeerRuntime::new(...)` (lines 612–617, boringtun `Tunn` built from the registry's `wg_public_key`), `sessions.register_client(...)` (line 611), spawns the per-peer return-path task (`tokio::spawn`, line 677), inserts into the map (`runtimes.insert`, line 833). It is called for **every** registered peer on **every** datagram from an unknown source (loop, lines 555–573) — probing creates runtimes/sessions for devices that never sent anything.
- Registry/provisioning: `WireGuardPeerRegistry::register_peer_lease()` (lines 132–175) — on re-provision, updates `wg_public_key` and refreshes the 30-day lease (`DEFAULT_WIREGUARD_PEER_LEASE_SECS`, `bonded-core/src/config.rs:12`). Called from the HTTPS bootstrap endpoint (`bootstrap.rs`, `/v1/bootstrap/wireguard/peer`).

**Teardown**
- `cleanup_wireguard_peer()` — lines 921–949. Unregisters the session (`sessions.unregister_client`, lines 935/947) and removes the router transport / forwarder. **It never touches the `runtimes` map** — it has no handle to it, so even after "cleanup" the stale `Arc<WireGuardServerPeer>` stays in the map. The only `runtimes.remove` in the file is the stale-discard branch in `ensure_peer_runtime()` (line 608).
- The per-peer task calls `cleanup_wireguard_peer()` only when its return channels close or `send_frame` fails (lines ~700–830). In proxy mode (`forwarding_mode = "proxy"`, `server.toml:31`, so `tun_bridge` is `None`) the `forward_rx` sender lives in the shared `SessionContext` router — which the peer task itself holds a clone of (`peer.session_ctx`) — so the channel effectively never closes on its own. WG-side self-cleanup is near-dead in proxy mode.
- The **only** live teardown path is the other transports' last-transport teardown: wss loop (`bootstrap.rs:1368`, after the 90 s `SERVER_TRANSPORT_RECV_TIMEOUT` reap at `bootstrap.rs:1269`), QUIC loop (`quic.rs:455`, after quinn's 120 s idle timeout, `quic.rs:88–90`), NaiveTCP loop (`main.rs:977/990`, recv-error only, no timeout). All unregister via `SessionRegistry::unregister_client` (`session_registry.rs:44`; `register_client` at :27, `contains_client` at :52).
- Stated explicitly in `bonded-core/src/heartbeat.rs:109–110`: *"QUIC transports are reaped by quinn's max idle timeout instead, and TCP/WireGuard loops have no recv timeout of their own."* Constants: `SERVER_TRANSPORT_RECV_TIMEOUT` 90 s (:111), `QUIC_MAX_IDLE_TIMEOUT` 120 s (:128), `WG_KEEPALIVE_INTERVAL` 60 s (:138).

### Root cause of the linger

Two independent blockers, both in the stale runtime, and one gating condition:

**(a) Source-address pin.** `WireGuardPeerRuntime::try_accept_datagram()` (lines 415–438): once `peer_addr` is set, any datagram from a different `SocketAddr` returns `Ok(None)` (lines 422–425) **before** boringtun ever sees it. A restart always changes the source: the client binds a fresh ephemeral UDP socket every connect (`"[::]:0"`, `bonded-client/src/lib.rs:1554–1560`) and generates a fresh WG keypair every connect (`lib.rs:1535`). The loop's cached-source branch then just drops the packet and `continue`s (lines 544–548) — it never falls through to re-probe. So a new handshake initiation from the new address is silently discarded forever.

**(b) Stale crypto identity.** Even if the address matched, the old runtime's `Tunn` was built with the **previous** WG public key, while re-provisioning already updated the registry to the new key. The runtime is only recreated when `sessions.contains_client()` is false (`ensure_peer_runtime`, lines 597–609):

```rust
if let Some(existing) = runtimes.get(&peer.device_public_key) {
    if sessions.contains_client(&peer.device_public_key) {
        return Ok(existing.clone());   // stale Tunn + stale peer_addr returned
    }
    // ... discard stale, create fresh
}
```

**(c) The gate is owned by other transports.** The session registration that keeps the stale runtime alive is held by the wss/QUIC/TCP session loops, not by WG. WG itself re-registers the session on runtime creation (line 611) but has no idle timeout and no disconnect event (UDP has none; a client disconnect sends nothing). So after a quick restart the sequence is: old runtime pinned to old addr + old key → new handshake datagrams dropped → client `establish_session()` times out after 5 s (`bonded-core/src/transport.rs:1124,1131`) → session stays registered via any live fallback transport or repeated re-auth attempts → runtime never discarded. This is exactly what the existing test `stale_runtime_is_recreated_after_session_cleanup` (`wireguard.rs:1388`) encodes as the *intended* design — recreation gated on session cleanup — and the bug is that nothing WG-side can trigger that cleanup.

**On the ~9 minutes (20:45–20:54, cleanup logged 04:54:16Z):** no 9-minute timer exists anywhere in the code — the longest built-in reaps are 90 s (wss) and 120 s (QUIC idle); the WG lease is 30 days and irrelevant. The 9 min is therefore consistent with the session staying registered the whole time (live fallback transports and/or repeated reconnect attempts re-registering it — each successful wss/QUIC bind calls `register_client`), with the unblock being the moment the last transport finally went quiet long enough for the 90 s/120 s reap to unregister the session, after which the next WG datagram discarded the stale runtime. Which transport held the session for those 9 minutes **cannot be determined from the code alone** — that needs the Dell server log around 04:45–04:54Z, which was not available.

### Fix proposal (in order)

All in `crates/bonded-server/src/wireguard.rs` unless noted:

1. **Recreate on key change** (smallest targeted fix for the restart case). In `ensure_peer_runtime()` (lines 597–609), also discard the existing runtime when the registry's `wg_public_key` differs from the key the runtime's `Tunn` was built with (store the peer key on `WireGuardServerPeer` at creation). A restart always provisions a fresh keypair, so this heals exactly the reported scenario on the first post-restart datagram.
2. **Accept handshake initiations from a new source.** In `try_accept_datagram()` (lines 422–425), don't hard-reject on address mismatch: let boringtun process the datagram, and adopt the new `peer_addr` when it yields a handshake response (handshake packets aren't subject to data replay protection, so the existing single-pass concern in the loop comment doesn't apply). This fixes the NAT-rebind / same-key-new-port case that (1) doesn't cover.
3. **Bound the linger with an idle reap + make cleanup actually remove the map entry.** Share the `runtimes` map (`Arc<Mutex<HashMap<...>>>`) with the per-peer task so `cleanup_wireguard_peer()` (lines 921–949) removes the entry it cleans up, and add a periodic sweep in `run_wireguard_server()` (needs a `tokio::select!` on an interval — currently a bare `recv_from` loop) that drops runtimes silent for >90 s (matching `SERVER_TRANSPORT_RECV_TIMEOUT`), removing their `peer_by_source` entries and unregistering their session if WG-created. This bounds every linger case, including a client that never reconnects.
4. **(Optional, follow-on)** On last-transport teardown in `bootstrap.rs` / `quic.rs` / `main.rs`, proactively drop that device's WG runtime via the shared map from (3). Only needed if (3)'s sweep cadence is considered too slow; (1)+(2)+(3) already close the incident.
5. **(Minor)** The unknown-source probe loop (lines 555–573) calling `ensure_peer_runtime()` for every registered peer per datagram creates runtimes/sessions for uninvolved devices; probe cheaply (e.g. key-id match) before creating. Not the incident cause, but it amplifies stale-runtime creation.

Regression tests to add alongside: extend the `wireguard.rs` tests (`:1388` pattern) with (i) runtime recreated when the registry key changes while the session is still registered, and (ii) a handshake initiation from a new source address accepted after the old session goes quiet.

### Client discovery-PING fallback when WG fails — status: PARTIAL, the proposed fallback is missing

What exists:
- **Protocol race with fallback at establishment.** `establish_single_transport_path()` (`bonded-client/src/lib.rs:562`) races all configured protocols (default `h3, wireguard, wss`, `bonded-core/src/config.rs:382`) via `race_preferred()` (`lib.rs:487`, 5 s grace, 8 s establish timeout); a WG *establishment* failure lets another protocol win the path.
- **Per-path drop at discovery.** Android worker discovery (`bonded-ffi/src/lib.rs:1936–2080`): the binding PING `send()` drives the lazy WG handshake (5 s timeout, `bonded-core/src/transport.rs:1099–1140`); on send failure the path is removed, on PONG timeout (10 s) it retries once as a plain PING then removes the path. The Linux loop mirrors this (`bonded-client/src/lib.rs:2786,2815`). Surviving paths carry the session; if all fail, the worker errors out ("all transport paths failed session discovery").

What is **missing** — the actual gap behind the proposal:
- The WG race attempt "succeeds" without ever handshaking (`establish_wireguard_session`, `lib.rs:1529`, only binds the socket; handshake is lazy on first `send()` in `transport.rs:1207–1249`). So WG can **win the race and kill the path's wss/QUIC attempts** (they're superseded/dropped by `race_preferred`), and only then fail at discovery — at which point the path is just dropped, not re-dialed on another protocol. There is no "WG discovery failed → re-dial wss/QUIC on the same path" step, no WG handshake retry (single initiation, single 5 s deadline), and no promotion of a standby.
- Where it would go: (a) cheapest — drive the handshake inside the WG race attempt (call `establish_session()` in `establish_wireguard_session`), so a stale-server WG loses the race to wss instead of winning it cheaply; and/or (b) in the discovery loops (`bonded-ffi/src/lib.rs:1942` / `bonded-client/src/lib.rs:2786`), on WG PING-send failure or double PONG timeout, re-establish that `path_index` with the next protocol instead of `transports.remove(path_index)`.

### Undetermined

- Which transport held the 6a's session registered for the full ~9 minutes on 2026-11-11 (needs Dell server logs 04:45–04:54Z; no 9-minute timer exists in code).
- Whether the deployed Dell build `52b5291` matches the `ced4853` code cited above (only `ced4853` was read).
- Whether Dell's live `server.toml` uses `forwarding_mode = "proxy"` — the tree's `server.toml:31` says proxy (so `tun_bridge` is `None` and the proxy-mode analysis applies); the live config was not inspected.
