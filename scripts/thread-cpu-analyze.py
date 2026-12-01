#!/usr/bin/env python3
"""Analyse a thread-cpu-sampler.sh log: which thread burned the CPU?

Usage: thread-cpu-analyze.py <sampler-log> [--window-minutes N]

Reads the raw /proc/<pid>/task/<tid>/stat lines the sampler captured
(utime+stime = fields 14+15 after the parenthesised comm, 10 ms ticks)
and reports, per clock hour (or per --window-minutes window):
  - total process CPU ms/h and % of one core
  - top comm names by CPU ms/h (tokio-runtime-worker threads aggregated,
    matching BatteryProfiler.ThreadCpuReader)
  - thread churn: distinct tids seen per comm, and new tids per window
    (short-lived threads that exit between samples show up as churn)

Also prints battery level / temperature per window from the BATTERY blocks,
so a CPU spike can be lined up against the drain.

Short-lived threads are only visible if they live across a sample or recur
with the same comm: a 5 s cadence catches recurring spawns, not a single
sub-second thread. If the top row is a comm that never appears in a single
sample's thread list for long, raise the cadence (INTERVAL=2) for a focused
run; if the burn is steady, 5 s is plenty.
"""
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone

TICK_MS = 10
TOKIO_PREFIX = "tokio-runtime-worker"


def parse_stat(line):
    """Return (tid, comm, cpu_ms) or None. comm may contain spaces."""
    m = re.match(r"^(\d+) \((.*)\) (.*)$", line.strip())
    if not m:
        return None
    tid, comm, rest = m.groups()
    fields = rest.split()
    # After "(comm)": field 3 is index 0, so utime (14) is index 11,
    # stime (15) is index 12.
    if len(fields) <= 12:
        return None
    try:
        cpu = (int(fields[11]) + int(fields[12])) * TICK_MS
    except ValueError:
        return None
    return int(tid), comm, cpu


def main():
    path = sys.argv[1]
    window_min = 60
    if "--window-minutes" in sys.argv:
        window_min = int(sys.argv[sys.argv.index("--window-minutes") + 1])
    text = open(path, errors="replace").read()
    chunks = text.split("# SAMPLE ")
    samples = []  # (epoch, {tid: (comm, cpu_ms)}, battery_level, temp_c)
    for chunk in chunks[1:]:
        header, _, body = chunk.partition("\n")
        parts = header.split()
        if len(parts) < 2:
            continue
        try:
            epoch = int(parts[1])
        except ValueError:
            continue
        threads = {}
        level = temp = None
        in_procstat = False
        for line in body.splitlines():
            if line.startswith("# PROCSTAT"):
                in_procstat = True  # process total, not a thread — skip it
                continue
            if line.startswith("#"):
                continue
            p = parse_stat(line) if not in_procstat else None
            if p:
                tid, comm, cpu = p
                threads[tid] = (comm, cpu)
            m = re.search(r"level:\s*(\d+)", line)
            if m:
                level = int(m.group(1))
            m = re.search(r"temperature:\s*(\d+)", line)
            if m:
                temp = int(m.group(1)) / 10.0
        samples.append((epoch, threads, level, temp))
    if len(samples) < 2:
        print("fewer than 2 samples — nothing to compare")
        return

    def label(comm):
        return "tokio-runtime-worker" if comm.startswith(TOKIO_PREFIX) else comm

    # Per-window deltas: sum over consecutive samples in the window.
    windows = defaultdict(lambda: defaultdict(int))  # window -> comm -> ms
    proc_total = defaultdict(int)  # window -> ms
    span_s = defaultdict(int)  # window -> seconds actually sampled
    churn = defaultdict(lambda: defaultdict(set))  # window -> comm -> tids
    batt = defaultdict(list)
    seen_tids = set()
    new_tids = defaultdict(lambda: defaultdict(int))
    for (e0, t0, _, _), (e1, t1, lvl, tmp) in zip(samples, samples[1:]):
        w = (e1 // (window_min * 60)) * window_min * 60
        dt_s = e1 - e0
        if dt_s <= 0 or dt_s > 3600:
            continue
        span_s[w] += dt_s
        for tid, (comm, cpu1) in t1.items():
            churn[w][label(comm)].add(tid)
            if tid not in seen_tids:
                new_tids[w][label(comm)] += 1
                seen_tids.add(tid)
            if tid in t0:
                d = cpu1 - t0[tid][1]
                if 0 <= d <= dt_s * 1000 * 4:  # sanity: no >4 cores in one tick
                    windows[w][label(comm)] += d
                    proc_total[w] += d
        if lvl is not None:
            batt[w].append((lvl, tmp))

    for w in sorted(windows):
        start = datetime.fromtimestamp(w, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        total = proc_total[w]
        span = span_s[w] or 1
        # % of one core over the seconds actually sampled, not the whole
        # window — a short test run must not look like a small % of an hour.
        print(f"\n== {start} ({window_min} min)  process CPU {total/1000:.0f}s "
              f"over {span}s sampled = {total/(span*10):.0f}% of one core")
        for comm, ms in sorted(windows[w].items(), key=lambda kv: -kv[1])[:10]:
            tids = len(churn[w][comm])
            new = new_tids[w][comm]
            print(f"   {comm:28s} {ms/1000:9.1f}s  ({ms/total*100:.0f}%)  "
                  f"tids={tids} new={new}")
        if batt[w]:
            lvls = [x[0] for x in batt[w] if x[0] is not None]
            tmps = [x[1] for x in batt[w] if x[1] is not None]
            print(f"   battery {min(lvls)}–{max(lvls)}%  temp "
                  f"{min(tmps):.1f}–{max(tmps):.1f} C" if tmps else f"   battery {min(lvls)}–{max(lvls)}%")


if __name__ == "__main__":
    main()
