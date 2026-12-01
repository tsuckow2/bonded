# v289 bench session — started 2026-11-15 ~20:28 PST

## Session start
- 6a (24061JEGR09013): VPN ON via DebugVpnActivity connect, charter device_id 4e1dc3e5-1980-4cda-b3fd-5f2cc46d71bc. Battery 76% at start (USB powered, status 4 NOT_CHARGING, 4.045 V, 32.6 °C). Session 8 on server. WireGuard transport, bound 60 ms after PING.
- OnePlus One (e0c459d9): VPN ON via DebugVpnActivity connect, charter device_id fd65ddb2-8ae6-479d-8a51-61e88f7a3686. Battery 75% at start (USB powered false, status 2 CHARGING at start, 4.113 V, 32.9 °C; later flipped to status 3 DISCHARGING — flaky USB as known). Session 7 on server.
- Both on v289 (universal APK, versionCode 289, release build, upload key).
- 6a hotspot ON (SoftAP tethered, wlan2 2.4 GHz + wlan3 5 GHz); OnePlus on the hotspot (172.20.72.101).
- Server: Dell localhost/bonded-server:idle-gate, health 200, 6 sessions (4 pre-existing + 2 bench).
- Screens OFF on both phones. 7a untouched. Nothing pushed to GitHub, nothing changed on Dell.

## 4.68 live check (listener cert fingerprint)
- The `listener_cert_fingerprint` log line IS in v289 (387810a is an ancestor of afbfccc; peer_runtime.rs:1466, `info!("peer-share runtime started")` with the fingerprint field).
- BUT the fingerprint field does NOT appear in logcat: the "PeerShare: runtime started" line shows only `endpoints` and `nonce`. The Android tracing-to-logcat bridge drops the `listener_cert_fingerprint` field.
- Indirect proof the persisted cert is being served (fingerprint stable): relay legs established in both directions with NO fingerprint-mismatch errors. 6a discovered OnePlus (20:28:49), relay dials succeeded, 2–3 peer-share transports added; server log shows QUIC client authenticated relayed_via_provider=true for session 8. OnePlus accepted relay for consumer 6a (path=0, path=1). If the cert were ephemeral, the dial-back accept would fail with a mismatch.
- Caveat: the fingerprint VALUE itself was not read live (release build, `run-as` unavailable — package not debuggable, so the cert file cannot be read directly). The value can be read from the next diagnostics upload (log ring) or from the mDNS advertisement.

## 4.77 live evidence (Doze)
- OnePlus is DOZING: "PeerShare: dial-back deferred for consumer=7ETkjYV...: device dozing" (20:28:46) and "PeerShare: advertising paused: device dozing" (20:28:50). Both are 4.77 behaviours firing correctly.
- 6a logcat: "Worker: device idle mode=false" at session start (6a not dozing at start).
- 6a heartbeat at 60 s idle cadence: server log shows WireGuard heartbeat PING/PONG for session 8 at 04:28:56 (seq 0), 04:29:56 (seq 1), 04:30:56 (seq 2) — 60 s apart. Fix A idle gate holding.

## 4.75 / 4.76 — to be measured over the run
- 4.75: bind failures/h should be ~0 (was ~30/h). Watch the Dell server log for "failed to receive initial session frame".
- 4.76: OnePlus diagnostics uploads should be ~900 s apart with ~49% smaller payloads. The 900 s period takes effect at this session start (it was set 2026-11-13 21:10, read once per session).
- h3-bootstrap: the "HTTP/3 accept failed / ApplicationClose: 0x0" lines continue (~146/h) — diagnostics uploader pre-request close, as expected.

## Morning read (2026-11-16 ~07:31 PST, ~11 h in)

### Battery
- **6a: 76% → 50% over ~11 h = ~2.2%/h average** (vs ~4.0%/h A+B night, target ~1%/h). Better, but not at target.
- **OnePlus: 75% → 80%** (slow charging on flaky USB; flipped CHARGING → DISCHARGING during the run, level holding).
- **6a trajectory (guard log, PST):** 76 (20:28) → 68 (01:02) → 67 (01:32) → 67 (02:02) → 66 (02:32) → 65 (03:02) → 64 (03:32) → 63 (04:02) → 63 (04:32) → 62 (05:02) → 61 (05:32) → 59 (06:02) → 56 (06:33) → 53 (07:02) → 50 (~07:31). First ~9 h at ~1.6–1.7%/h, then **accelerated to ~6%/h in the last hour** (06:02 → 07:31).
- **Last-hour acceleration is REAL drain, not gauge movement:** voltage fell with level (4045 mV at 76% → 3826 mV at 50%), and temperature rose (32.6 °C → 41.2 °C). Contrast the OnePlus artifact, where voltage ROSE while level fell. The profiler aggregates file is not accessible on the release build (internal storage, no run-as), so no per-hour mah/wakeup breakdown.
- **The acceleration matches the recurring early-morning load** seen in the A+B night (05:00–07:00 showed higher mah in BOTH runs, unexplained). It is not a new failure mode; it is the same window. Heartbeat is NOT the driver (60 s cadence holding, see below); relay activity in the last hour is normal (dial-back pushes ~4 min apart, legs live ~96 s then idle-die — no churn loop).

### Sessions
- Both VPNs still up at read time: 6a tun0 10.8.0.2/32, OnePlus tun0 10.8.0.2/32. Server shows 6 sessions. **6a is now session 9** (was session 8 at start — it re-registered at some point); OnePlus still session 7. 7a (session 4) and 8 Pro (session 5) also on the server (pre-existing).

### 4.75 — PASS (with startup transient)
- **7 bind failures total over ~11 h = ~0.6/h, down from ~30/h.** All 7 in the first ~40 min (1 at 20:28:46, 6 at 21:02–21:06 PST), all QUIC, all for the 6a (172.56.204.169). **Zero in the last ~10 hours.** The sticky per-path selection learned the winner and stopped the race losers. The 7 are a startup transient (like Investigation D's 4 startup-transient failures), not steady-state.

### 4.76 — UNVERIFIED (no uploads to measure)
- **Zero diagnostics uploads from either phone during the run.** OnePlus: newest file Nov 15 20:22 PST (6 min BEFORE session start); 0 files in the run window; 192-file prune cap full. 6a: newest file Nov 9 18:27; 0 files in the run window (the 6a uploaded nothing during the v282 run either).
- **Cause is 4.77 working as designed:** the OnePlus is DOZING (logcat 07:35: "dial-back deferred: device dozing"), and 4.77 skips uploads entirely while dozing. If the OnePlus dozed most of the night, all uploads were deferred. The 900 s period and the Tier 1 filter cannot be verified from the server side without an upload. They can only be measured from a session where the OnePlus is awake long enough to upload (or from the phone's local log ring).

### 4.77 — WORKING
- OnePlus is DOZING (logcat: "dial-back deferred: device dozing" 07:35, "advertising paused: device dozing" at session start). Both 4.77 behaviours firing.
- 6a heartbeat at the **60 s idle cadence**: server log shows WireGuard PING/PONG for session 9 at 60 s intervals (seq 623–630 in the last hour). Fix A idle gate holding.
- 6a is NOT dozing (deviceidle mState=ACTIVE, mCharging=true — USB charging prevents Doze). The 6a relies on the 4.73 screen-off + battery-saver proxy, not Doze.
- The dozing session was NOT reaped (session 7 alive after ~11 h).

### Verdict: STOP
- The 6a is at **50% now** and falling at ~6%/h; the guard will trip on the next 30-min run and turn its VPN off itself. The run is effectively over. The OnePlus is fine at 80%, but the bench is a pair — without the 6a as provider, the session is done.
- **What this run proved:** 4.75 works (bind failures 30/h → 0.6/h, zero in the last 10 h). 4.77 works (OnePlus dozing, advertising paused, dial-back deferred, uploads deferred, session not reaped; 6a at 60 s idle cadence). 4.68 indirect pass stands (relay legs both directions, zero mismatch errors).
- **What it did not prove:** 4.76 (no uploads to measure — Doze deferred them all). The drain: overall ~2.2%/h is better than ~4%/h but above the ~1%/h target, and the early-morning ~6%/h load persists unexplained (same window as the A+B night).
- **Next:** the drain's real cause is still open. The early-morning load (05:30–07:30) is the next thing to chase — it is not heartbeat, not relay churn, and not a gauge artifact.

## Notes
- OnePlus relay rejected once: "no free provider path" (20:28:46) — normal, limited paths.
- Both phones show tun0 inet 10.8.0.2/32 (server-assigned; both sessions carry traffic, no conflict observed).
- Bench battery guard (30-min cron) is active; it will stop + screen-off + VPN-off on a sub-50% crossing.

## vc290 session (2026-11-16 ~20:02 PST, Tom: "Start it")
- 6a on debug vc290 (build-debug-apk.sh, count 170, code identical to v289).
  Started at 77% (NOT_CHARGING), tun0 10.8.0.2/32, session 9, screen OFF.
  OnePlus still on v289, session 7, 75%, VPN ON. Server idle-gate, health OK, 6 sessions.
- Note: the thread-cpu sampler proposal (scripts in bonded-six-fixes/scripts/) is
  still pending Tom's decision — NOT running in this session.
