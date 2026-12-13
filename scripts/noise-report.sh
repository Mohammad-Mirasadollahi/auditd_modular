#!/bin/sh
# Tuning: report over all hourly noise summaries (run ON the server as root). Read-only.
# Usage: sh scripts/noise-report.sh [top_n]   (default 25)
set -u
export TOPN=${1:-25}
python3 -I - <<'EOF'
import json, os, glob, collections, time
D = "/var/lib/auditd-modular/noise"; N = int(os.environ["TOPN"])
recs = []
for f in sorted(glob.glob(D + "/*.jsonl")):
    for line in open(f):
        try: recs.append(json.loads(line))
        except ValueError: pass
recs.sort(key=lambda r: r["hour_start"])
if not recs:
    print("no summaries yet in", D); raise SystemExit
hours = len(recs); incomplete = [r["hour_utc"] for r in recs if not r["audit"]["complete"]]
print(f"hours summarized: {hours}  ({recs[0]['hour_utc']} .. {recs[-1]['hour_utc']})")
print(f"hours with incomplete log coverage: {len(incomplete)} {incomplete[:5]}")
print(f"rules now: {recs[-1]['rules']}   lost: first={recs[0]['lost_total']} last={recs[-1]['lost_total']}")

# CPU between consecutive runs (same laurel pid only, so restarts do not distort)
cpu = []
for a, b in zip(recs, recs[1:]):
    dt = b["generated"] - a["generated"]; ca, cb = a["cpu_ticks_total"], b["cpu_ticks_total"]
    if dt > 0 and ca["laurel_pid"] == cb["laurel_pid"] and cb["auditd"] >= ca["auditd"]:
        k = ca["clk_tck"] * dt / 100
        cpu.append(((cb["auditd"] - ca["auditd"]) / k, (cb["laurel"] - ca["laurel"]) / k))
if cpu:
    print("CPU % of one core (avg / max): auditd %.2f / %.2f   laurel %.2f / %.2f" % (
        sum(c[0] for c in cpu) / len(cpu), max(c[0] for c in cpu), sum(c[1] for c in cpu) / len(cpu), max(c[1] for c in cpu)))

for part in ("audit", "filtered"):
    ev = [r[part]["events"] for r in recs]
    print(f"\n== {part}.log: events/hour avg {sum(ev)/hours:.0f}  min {min(ev)}  max {max(ev)}  total {sum(ev)}")
    keys = collections.Counter()
    for r in recs: keys.update(r[part]["by_key"])
    print("-- by key (avg per hour):")
    for k, v in keys.most_common(): print(f"  {v/hours:9.1f}  {k}")
    for name, title in (("top", "key | syscall | exe | parent | labels"), ("top_argv", "exe | argv (digits collapsed)"),
                        ("top_paths", "key | exe | directory")):
        c = collections.Counter()
        for r in recs:
            for row in r[part][name]: c[tuple(row[:-1])] += row[-1]
        print(f"-- top {name} ({title}), avg per hour:")
        for k, v in c.most_common(N): print(f"  {v/hours:9.1f}  " + " | ".join(map(str, k))[:220])

# events per hour of day (server local time) for audit.log, to spot daily jobs such as logrotate
byh = collections.defaultdict(list)
for r in recs: byh[time.localtime(r["hour_start"]).tm_hour].append(r["audit"]["events"])
print("\n== audit.log events by local hour of day (avg):")
print("  " + "  ".join(f"{h:02d}:{sum(v)//len(v)}" for h, v in sorted(byh.items())))
EOF
