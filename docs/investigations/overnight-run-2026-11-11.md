# Overnight measurement run — 2026-11-11/12 (v282 / 4.66–4.72)

Started: 2026-11-11 20:59 PST (04:59 UTC 2026-11-12).
Server: Dell localhost/bonded-server:sixfixes (52b5291). Client: 6a vc283
(debug APK, same code as v282 AAB, upload-key signed).

## Start point
- 6a: 76%, USB powered, status NOT_CHARGING (4). VPN up on WG (session_id=7),
  battery_saver=true, hotspot CWTesting ON (172.20.72.22/24), screen OFF,
  stay_on_while_plugged_in=0, screen_off_timeout 10 s.
- OnePlus One: 100% (FULL). VPN up (vc265, unchanged), on 6a hotspot 172.20.72.101.
- 7a: untouched (on v269 or v282 via Play at user's discretion).

## Notes for the morning read
- 6a was 79% at the 20:20 gate; dropped to 76% by 20:59 during active testing
  (install + restarts + session flapping). Overnight rate is the measurement,
  not the 3%/40 min test-window drop.
- The 6a's session broke 20:45–20:54 (WG handshake timeout after a quick
  restart; see live-test report). Recovered after the server cleaned up the
  stale WG peer runtime at 04:54:16Z. Current session (from 20:55:57) is
  healthy on WG.
- Profiler aggregates: /data/data/com.bonded.bonded_app/files/battery-hourly-aggregates.jsonl
  on the 6a (run-as to read). Compare heartbeatPings/h and drain vs the v273
  run (~1%/h held, then cliff). The 4.72 question: does the heartbeat ping
  rate drop toward ~60/h (60 s idle cadence) vs 360/h (10 s active)?
- Bench battery rule still applies: if either phone drops below 50%, stop
  using it and turn its screen off; never disable the screen timeout.
