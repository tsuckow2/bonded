# Overnight run — Fix A (4.73) + Fix B (4.74) proof — 2026-11-13

## Run start

- **Start: 2026-11-13 20:36 PST** (6a VPN up ~20:34, OnePlus VPN up ~20:35)
- Battery gate: **6a 72% — PASS** (above 50%; USB powered, status 4/charging)

## Start point

| Phone | Battery at start | Time |
|---|---|---|
| Pixel 6a (24061JEGR09013) | **72%** | 20:36 PST |
| OnePlus One (e0c459d9) | **100%** | 20:36 PST |

## Builds / server (what the morning read must compare against)

- **6a: versionCode 286** (debug APK built fresh from HEAD `f701860`, count 166;
  same code as Play internal v285 AAB, SHA-256 `8afb99fd…` — f701860 is a
  plan-doc-only commit after the AAB build). APK SHA-256 on Dell:
  `4da896d837361889ac53fa5754bbb906d8f1bd8a1aeb9fcb621703871b7a1262`.
  Re-signed with the upload key (install -r over vc283 succeeded, no
  signature conflict). On-device versionCode verified: 286.
- **OnePlus One: vc265 unchanged** (same as the previous run — comparison is clean).
- **7a untouched** (v269 daily driver — not part of this run).
- **Server: `localhost/bonded-server:idle-gate`** (image e55b5b6ed14c per Phase 1),
  container `container_bonded-server_1`, Up 9 min at run start,
  health `http://127.0.0.1:8081/health` = OK, `http://127.0.0.1:8082/` = 200.

## VPN / device state at start

- **6a VPN: CONNECTED** via DebugVpnActivity, charter record
  `4e1dc3e5-1980-4cda-b3fd-5f2cc46d71bc`, server charter.codingwell.net:443
  (resolved 75.164.73.150:443), bind 192.0.0.4. Native snapshot
  state=connected, lastError=null.
- **OnePlus VPN: CONNECTED** via DebugVpnActivity, charter record
  `fd65ddb2-8ae6-479d-8a51-61e88f7a3686`, server charter.codingwell.net:443,
  bind 172.20.72.101 (hotspot client) + 192.0.0.4. Native snapshot
  state=connected, lastError=null.
- **6a battery saver: ON** — `battery_saver=true` in shared_prefs
  (`bonded_app_settings.xml`); survived the reinstall, no reset needed.
- **6a hotspot CWTesting: ON** — `ap_br_wlan2` TetheredState, 172.20.72.22/24
  (OnePlus bound to 172.20.72.101 through it).
- **Screens: OFF on both** — `mWakefulness=Dozing` on 6a and OnePlus at 20:35.
- **Stay awake: OFF on 6a** — `stay_on_while_plugged_in` = 0 (verified, left off).

## Early live signal (already visible at start)

- 6a logcat at connect: `Heartbeat cadence changed idle=true period_secs=60`
  — Fix A idle gate is engaging. Heartbeat pong seq=0 rtt=71 ms.
- OnePlus heartbeat pongs flowing (seq 1 rtt 212/430 ms, seq 2 rtt 189/554 ms).

## Overnight questions (morning read)

1. Does the 6a heartbeat ping rate drop toward **~60/h** (60 s idle cadence)
   vs **~2,128/h** in the previous (2026-11-11/12) run?
2. Does the 6a drain return toward **~1%/h** vs ~3.9%/h in the previous run?
3. Fix A alone was expected to give ~60/h with screen off + saver on;
   Fix B alone ~660/h; combined ~60/h.

## Morning-read source

- Profiler aggregates on the 6a (run-as):
  `/data/data/com.bonded.bonded_app/files/battery-hourly-aggregates.jsonl`
  — 59 lines at run start; last two pre-run hours show heartbeatPings
  ~2,145/h and ~2,224/h (old vc283 build baseline). **Read only hours
  after the 20:36 PST start.**
- Battery guard: if either phone crosses below 50% the guard turns its
  screen off AND its VPN off itself (wired 2026-11-13 08:06 PST) — do not
  fight it; if it trips, the run ends and the morning read covers the
  partial window. Bench use resumes only on Tom's explicit word.

## Morning read (2026-11-14 ~06:50 PST)

- Run window: 20:36 PST Nov 13 → guard trip 02:32 PST Nov 14 (6a 72% →
  48%, ~4.0%/h over ~6h — partial night, not a full night).
- Heartbeat (live read of battery-hourly-aggregates.jsonl, run-as, hours
  after 20:36 PST): ~60/h in all six run buckets — 61.1 (20:00 partial),
  29.2 (21:00), 60.5, 60.5, 60.0, 60.5. Target ~60/h; prior run ~2,128/h;
  pre-run baseline ~2,145/2,224/h. **Fix A held all night.**
- Wakeups: ~215–244/h vs ~2,343/h prior — ~10x down.
- mAh: full-hour mean ~148.5 (171.3 / 179.3 / 153.2 / 109.7 / 129.0) vs
  ~145.7/h prior — essentially unchanged.
- Relay tasks: 0.0/h all night (vs ~17–19/h prior). Supervisor redials 0.0.
- Drain: ~4.0%/h vs ~3.9%/h prior, target ~1%/h — unchanged.
- Recovery after trip: 48% (02:32) → 52% (03:02) → 75% (06:32).
  VPN-off charging works.
- **Verdict: Fix A worked as designed and the heartbeat was NOT the drain
  driver.** Neither was relay churn (0 tasks, same drain). Next step is a
  different diagnosis, not more heartbeat tuning.
- Confound: OnePlus diagnostics uploads continued at ~64s intervals all
  night (~31 MB/h extra cellular load on the 6a through the hotspot) — the
  900s period change only takes effect at the next OnePlus connect.
- Open: OnePlus 100% at 02:03 PST → 95% at 03:02 → 69% at 03:32, sat
  69–72% since. Unknown whether it lost charger/hub power or something
  drained it after the 6a's VPN stopped.
- Awaiting Tom: ship 4.75 (cd59162, held back so it would not contaminate
  this proof)? Resume bench use on the 6a? Anything about the OnePlus drop?
