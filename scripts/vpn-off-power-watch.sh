#!/usr/bin/env bash
# vpn-off-power-watch.sh — capture a clean VPN-off per-app power baseline.
#
# Runs on Dell. Polls tun0; when the VPN stops, it dumps the VPN-on
# batterystats (for reference), resets batterystats, samples battery
# level/temp + top CPU processes for a window, then dumps the VPN-off
# batterystats and writes a per-app power report.
#
# Why: batterystats per-UID "Estimated power use" is cumulative since the
# last reset. Resetting at the VPN stop makes the post-reset dump a clean
# VPN-off window. Comparing it to the VPN-on data isolates whether the
# drain is the Bonded app or another app.
#
# /proc/uid_stat is NOT readable from adb shell, so per-UID CPU time is not
# available directly; the batterystats power estimate (CPU + radio + wifi
# per UID) is the authoritative per-app signal, and the 5-min battery
# samples give the drain rate over time.
#
# Usage:
#   ./vpn-off-power-watch.sh [--probe] [WINDOW_MINUTES] [SERIAL]
# Defaults: WINDOW_MINUTES=120, SERIAL=24061JEGR09013 (Pixel 6a).
#   --probe: check tun0 state + batterystats readability, print them, exit
#     0. Does NOT reset anything. ALWAYS probe before arming a run.
#
# Output (in OUT_DIR, default ~/vpn-off-power/):
#   batterystats-vpn-on-<ts>.txt   full dump before the reset (VPN-on cumulative)
#   batterystats-vpn-off-<ts>.txt  full dump after the window (VPN-off only)
#   power-vpn-off-<ts>.txt         per-UID "Estimated power use" from the VPN-off dump
#   samples-<ts>.log               5-min battery level/voltage/temp + top CPU procs
#   report-<ts>.txt                summary: VPN-off per-app power + drain rate
#
# This script does NOT start or stop the VPN. It only observes. It resets
# batterystats ONLY after tun0 is confirmed gone (VPN stopped), so it never
# wipes the VPN-on stats while a session is running.

set -euo pipefail

ADB="$HOME/platform-tools/adb"
OUT_DIR="${OUT_DIR:-$HOME/vpn-off-power}"
PROBE=0
if [ "${1:-}" = "--probe" ]; then PROBE=1; shift; fi
WINDOW_MINUTES="${1:-120}"
SERIAL="${2:-24061JEGR09013}"

if [ ! -x "$ADB" ]; then echo "adb not found: $ADB" >&2; exit 1; fi
mkdir -p "$OUT_DIR"

ts() { date -u +%Y%m%d-%H%M%S; }

vpn_up() {
  # Returns 0 if tun0 exists (VPN on), 1 if not.
  "$ADB" -s "$SERIAL" shell "ip addr show tun0 2>/dev/null | grep -q 'inet '" 2>/dev/null
}

battery_line() {
  "$ADB" -s "$SERIAL" shell "dumpsys battery | grep -E 'level:|status:|temperature:|voltage:'" 2>/dev/null \
    | tr '\n' ' ' | sed 's/  */ /g'
}

if [ "$PROBE" -eq 1 ]; then
  if vpn_up; then echo "probe: tun0 UP (VPN on)"; else echo "probe: tun0 DOWN (VPN off)"; fi
  echo "probe: battery: $(battery_line)"
  # Confirm batterystats is readable without resetting.
  if "$ADB" -s "$SERIAL" shell "dumpsys batterystats --checkin" 2>/dev/null | head -1 | grep -q .; then
    echo "probe: batterystats readable"
    exit 0
  else
    echo "probe: batterystats NOT readable" >&2; exit 1
  fi
fi

# Wait for the VPN to stop (poll every 5 min). If it's already off, proceed.
echo "$(date -u +%FT%TZ) waiting for VPN to stop (tun0 gone) on $SERIAL..."
while vpn_up; do sleep 300; done
echo "$(date -u +%FT%TZ) VPN stopped (tun0 gone). Capturing baseline."

TS="$(ts)"
# 1. Preserve the VPN-on cumulative stats before resetting.
"$ADB" -s "$SERIAL" shell "dumpsys batterystats" > "$OUT_DIR/batterystats-vpn-on-$TS.txt" 2>/dev/null
echo "$(date -u +%FT%TZ) saved VPN-on batterystats: $OUT_DIR/batterystats-vpn-on-$TS.txt"

# 2. Reset so the post-window dump is a clean VPN-off window.
"$ADB" -s "$SERIAL" shell "dumpsys batterystats --reset" >/dev/null 2>&1
echo "$(date -u +%FT%TZ) batterystats reset. Sampling for ${WINDOW_MINUTES} min."

# 3. Sample battery + top CPU processes every 5 min for the window.
SAMPLES="$OUT_DIR/samples-$TS.log"
END=$(( $(date +%s) + WINDOW_MINUTES * 60 ))
: > "$SAMPLES"
while [ "$(date +%s)" -lt "$END" ]; do
  {
    echo "--- $(date -u +%FT%TZ) ---"
    echo "battery: $(battery_line)"
    echo "top-cpu:"
    "$ADB" -s "$SERIAL" shell "top -n 1 -b 2>/dev/null | head -12 | tail -8" 2>/dev/null || echo "(top unavailable)"
  } >> "$SAMPLES"
  sleep 300
done

# 4. Dump the VPN-off stats and extract per-UID power.
"$ADB" -s "$SERIAL" shell "dumpsys batterystats" > "$OUT_DIR/batterystats-vpn-off-$TS.txt" 2>/dev/null
echo "$(date -u +%FT%TZ) saved VPN-off batterystats: $OUT_DIR/batterystats-vpn-off-$TS.txt"

# Extract the per-UID "Estimated power use" section (from "Estimated power use"
# to the next blank-line-delimited section end). Keep it simple: from the
# header to the first "  UID" block end is hard to delimit, so grab the header
# plus the following 60 lines which cover the top UIDs.
POWER="$OUT_DIR/power-vpn-off-$TS.txt"
awk '/Estimated power use \(mAh\)/{flag=1} flag{print} flag && /^  UID u0a631/{c++} c>0 && /^$/{exit}' \
  "$OUT_DIR/batterystats-vpn-off-$TS.txt" | head -80 > "$POWER" || true

# 5. Summary report.
REPORT="$OUT_DIR/report-$TS.txt"
{
  echo "VPN-off power baseline — $TS (window ${WINDOW_MINUTES} min, serial $SERIAL)"
  echo "VPN stopped at: $TS (UTC)"
  echo ""
  echo "Battery samples (5-min): see $SAMPLES"
  grep -E "^--- |^battery:" "$SAMPLES" | head -40 || true
  echo ""
  echo "Per-UID estimated power use, VPN-off window:"
  cat "$POWER"
  echo ""
  echo "Full dumps:"
  echo "  VPN-on (cumulative, pre-reset): $OUT_DIR/batterystats-vpn-on-$TS.txt"
  echo "  VPN-off (clean window):          $OUT_DIR/batterystats-vpn-off-$TS.txt"
} > "$REPORT"
echo "$(date -u +%FT%TZ) done. Report: $REPORT"
