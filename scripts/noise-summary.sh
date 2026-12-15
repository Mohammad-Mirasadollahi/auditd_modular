#!/bin/sh
# Tuning: hourly noise summary (run ON the server as root, from cron at minute 5).
# Summarizes the PREVIOUS full hour of Laurel output (audit.log + filtered.log, the current file and every rotated generation)
# into one JSON line in /var/lib/auditd-modular/noise/YYYY-MM-DD.jsonl, so the data outlives log rotation
# (local retention can be only hours). Read-only on the logs; nothing is changed in audit or Laurel.
# Usage: sh scripts/noise-summary.sh [hour_start_epoch]   (default: start of the previous hour)
set -u
OUT=/var/lib/auditd-modular/noise
mkdir -p "$OUT"; chmod 700 /var/lib/auditd-modular "$OUT"
END=${1:-$(( $(date +%s) / 3600 * 3600 ))}
[ $# -ge 1 ] && END=$(( $1 + 3600 ))
START=$(( END - 3600 ))
TCK=$(getconf CLK_TCK)
cpu_ticks() { t=0; for p in $(pgrep -x "$1"); do
  set -- $(awk '{print $14, $15}' "/proc/$p/stat" 2>/dev/null); t=$((t + ${1:-0} + ${2:-0})); done; echo "$t"; }
LOST=$(auditctl -s | awk '$1=="lost"{print $2}')
BACKLOG=$(auditctl -s | awk '$1=="backlog"{print $2}')
RULES=$(auditctl -l | grep -c '^-')
export START END TCK LOST BACKLOG RULES
export ACPU=$(cpu_ticks auditd) LCPU=$(cpu_ticks laurel) LPID=$(pgrep -x laurel | head -n1)
DAY=$(date -d "@$START" +%F)

nice -n 19 python3 -I - >> "$OUT/$DAY.jsonl" <<'EOF'
import glob, json, os, re, collections, time
S, E = int(os.environ["START"]), int(os.environ["END"])
TS = re.compile(r'^\{"ID":"(\d+)\.')
TOPN = 60

def files(base):
    # every rotated generation (base.N ... base.1, oldest first), then the current file; the hour is read from all
    # of them, so a log that rotated more than once within the hour is not cut short
    gens = sorted((f for f in glob.glob(base + ".[0-9]*") if f[len(base) + 1:].isdigit()),
                  key=lambda f: -int(f[len(base) + 1:]))
    return [f for f in gens + [base] if os.path.exists(f)]

def scan(base):
    by_key = collections.Counter(); top = collections.Counter(); argv = collections.Counter()
    paths = collections.Counter(); n = 0; oldest = None
    for f in files(base):
        with open(f, "r", errors="replace") as fh:
            for line in fh:
                m = TS.match(line)
                if not m:
                    continue
                t = int(m.group(1))
                if oldest is None or t < oldest:
                    oldest = t
                if t < S or t >= E:
                    continue
                try:
                    d = json.loads(line)
                except ValueError:
                    continue
                s = d.get("SYSCALL") or {}
                key = s.get("key") or "-"
                if isinstance(key, list):
                    key = ",".join(key)
                n += 1
                by_key[key] += 1
                labels = ",".join(sorted(s.get("LABELS") or [])) or "-"
                parent = (s.get("SPAWNED_BY") or {}).get("exe") or "-"
                top[(key, s.get("SYSCALL") or d.get("type", "-"), s.get("exe") or "-", parent, labels)] += 1
                ex = d.get("EXECVE") or {}
                if ex:
                    a = ex.get("ARGV_STR") or " ".join(map(str, ex.get("ARGV") or []))
                    a = re.sub(r"\d{3,}", "N", a)[:160]          # collapse pids/ports/timestamps
                    argv[(s.get("exe") or "-", a)] += 1
                elif key not in ("-", "fork_tracking"):
                    p = [x.get("name") or "" for x in d.get("PATH") or []]
                    if p and p[-1]:
                        name = re.sub(r"\d{3,}", "N", p[-1])
                        paths[(key, s.get("exe") or "-", os.path.dirname(name) or name)] += 1
    return {
        "events": n,
        "complete": oldest is not None and oldest <= S,
        "by_key": dict(by_key.most_common()),
        "top": [list(k) + [v] for k, v in top.most_common(TOPN)],
        "top_argv": [list(k) + [v] for k, v in argv.most_common(TOPN)],
        "top_paths": [list(k) + [v] for k, v in paths.most_common(TOPN)],
    }

rec = {
    "hour_start": S,
    "hour_utc": time.strftime("%Y-%m-%dT%H:00Z", time.gmtime(S)),
    "generated": int(time.time()),
    "rules": int(os.environ["RULES"]),
    "lost_total": int(os.environ["LOST"] or 0),
    "backlog_now": int(os.environ["BACKLOG"] or 0),
    "cpu_ticks_total": {"auditd": int(os.environ["ACPU"]), "laurel": int(os.environ["LCPU"]),
                        "laurel_pid": os.environ.get("LPID", ""), "clk_tck": int(os.environ["TCK"])},
    "audit": scan("/var/log/laurel/audit.log"),
    "filtered": scan("/var/log/laurel/filtered.log"),
}
print(json.dumps(rec, separators=(",", ":")))
EOF
