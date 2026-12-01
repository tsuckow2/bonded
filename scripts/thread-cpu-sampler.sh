#!/usr/bin/env bash
# External per-thread CPU sampler for the Bonded app on a bench phone.
#
# WHY THIS EXISTS (2026-11-16): the v289 overnight run showed the Bonded app
# burning ~102% of one CPU core continuously (~11.6 h CPU in ~11.35 h wall),
# but the current threads account for only ~9 min — the rest was burned by
# threads that have since exited. The in-app profiler (BatteryProfiler.kt,
# ThreadCpuReader) already reads the same /proc/self/task/<tid>/stat data,
# but its aggregates live in internal storage, unreadable on the release
# build (no run-as), and its threadCpu field came back empty on the v273 run.
# This sampler reads the SAME data from OUTSIDE the app, via adb shell, so
# no new build or install is needed: it works on the v289 already installed.
#
# WHAT IT CAPTURES, every INTERVAL seconds:
#   - /proc/<pid>/task/*/stat for every thread of com.bonded.bonded_app
#     (comm, utime+stime = fields 14+15, 10 ms ticks) — the per-thread CPU
#     ground truth, including short-lived threads that recur across samples
#   - /proc/<pid>/stat (process total, for cross-check against batterystats)
#   - battery level / temperature / status, and whether tun0 is up
#
# USAGE (runs on Dell, where adb sees the bench phones):
#   ./thread-cpu-sampler.sh [--probe] [SERIAL] [INTERVAL_SECS] [OUT_LOG]
# Defaults: SERIAL=24061JEGR09013 (Pixel 6a), INTERVAL=5,
#   OUT_LOG=$HOME/thread-cpu-<serial>-<YYYYMMDD-HHMMSS>.log
# --probe takes ONE sample, prints thread count + top comms, exits 0 if
#   per-thread /proc reads work, 1 if not. ALWAYS probe before a run:
#   whether adb shell can read another app's /proc/<pid>/task is UNVERIFIED
#   (the investigation proved /proc/<pid>/stat reads; task/* is the same
#   interface but was never tried).
#
# LAUNCH (on Dell, detached — this is a long-running poll, not a VM job):
#   setsid nohup ./thread-cpu-sampler.sh 24061JEGR09013 5 > sampler.log 2>&1 < /dev/null &
# Stop with: pkill -f thread-cpu-sampler.sh
# Pull the log back with dssh-rsync / cat, then analyse locally with
# thread-cpu-analyze.py.
#
# COST: one `adb shell` per sample (~5 s cadence). Negligible next to a
# full-core burn; if the phone ever looks adb-bound, raise INTERVAL to 10.

set -u
# NOTE: no `set -e` — a failed sample must not kill a multi-hour run.

PROBE=0
if [ "${1:-}" = "--probe" ]; then PROBE=1; shift; fi

SERIAL="${1:-24061JEGR09013}"
INTERVAL="${2:-5}"
OUT="${3:-$HOME/thread-cpu-${SERIAL}-$(date +%Y%m%d-%H%M%S).log}"
PKG="com.bonded.bonded_app"

if [ -x "$HOME/platform-tools/adb" ]; then ADB="$HOME/platform-tools/adb";
elif command -v adb >/dev/null 2>&1; then ADB="adb";
else echo "adb not found (expected ~/platform-tools/adb)" >&2; exit 1; fi

adb_shell() { "$ADB" -s "$SERIAL" shell "$@" 2>/dev/null; }

echo "# thread-cpu sampler: serial=$SERIAL interval=${INTERVAL}s pkg=$PKG started $(date -Is)" | tee -a "$OUT"

take_sample() {
  local ts epoch pid
  ts="$(date -Is)"; epoch="$(date +%s)"
  pid="$(adb_shell "pidof $PKG" | tr -d '[:space:]')"
  if [ -z "$pid" ]; then
    echo "# SAMPLE $ts $epoch pid=NONE app-not-running" >> "$OUT"
    return 1
  fi
  {
    echo "# SAMPLE $ts $epoch pid=$pid"
    adb_shell "cat /proc/$pid/task/*/stat"
    echo "# PROCSTAT"
    adb_shell "cat /proc/$pid/stat"
    echo "# BATTERY"
    adb_shell "dumpsys battery" | grep -E "level|temperature|status|AC powered|USB powered" | sed 's/^/  /'
    echo "# TUN"
    adb_shell "ls /sys/class/net/ 2>/dev/null" | tr '\n' ' '; echo
  } >> "$OUT"
  return 0
}

if [ "$PROBE" -eq 1 ]; then
  take_sample
  # Report from the sample just written.
  python3 - "$OUT" <<'PYEOF'
import sys, re
path = sys.argv[1]
text = open(path, errors="replace").read()
samples = text.split("# SAMPLE ")
last = samples[-1] if len(samples) > 1 else ""
last = last.split("# PROCSTAT")[0]  # process total is not a thread
threads = re.findall(r"^\d+ \((.+?)\)", last, re.M)
print(f"threads visible: {len(threads)}")
from collections import Counter
print("comms:", dict(Counter(threads).most_common(12)))
print("task-stat readable:", "YES" if threads else "NO — do not start a run; /proc/<pid>/task is not readable via adb shell")
sys.exit(0 if threads else 1)
PYEOF
  exit $?
fi

while true; do
  take_sample || true
  sleep "$INTERVAL"
done
