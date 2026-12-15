#!/bin/sh
# Measure audit pipeline cost over a time window (run ON the server as root).
# Reports: events/s written by Laurel (audit.log, filtered.log; average and the busiest second), bytes/s, CPU % of
# auditd and laurel
# (one core = 100%), max backlog seen, lost delta, and the top keys in the window.
# Usage: sh scripts/measure.sh [seconds]   (default 120)
# Troubleshooting a slow host (CPU per process, top programs, what the config file drops): auditd-modular-capacity --top 60
set -u
WIN=${1:-120}
case "$WIN" in ''|*[!0-9]*|0) echo "usage: sh scripts/measure.sh [seconds]   (a whole number, 1 or more)" >&2; exit 2 ;; esac
L=/var/log/laurel/audit.log; F=/var/log/laurel/filtered.log
TCK=$(getconf CLK_TCK)

cpu_ticks() { # sum utime+stime of all processes with this name
  t=0; for p in $(pgrep -x "$1"); do
    set -- $(awk '{print $14, $15}' "/proc/$p/stat" 2>/dev/null); t=$((t + ${1:-0} + ${2:-0})); done; echo "$t"; }
lines() { [ -f "$1" ] && wc -l < "$1" || echo 0; }
bytes() { [ -f "$1" ] && stat -c %s "$1" || echo 0; }
lost() { auditctl -s | awk '$1=="lost"{print $2}'; }

a0=$(cpu_ticks auditd); l0=$(cpu_ticks laurel)
n0=$(lines "$L"); f0=$(lines "$F"); b0=$(bytes "$L"); fb0=$(bytes "$F"); lost0=$(lost)
maxbl=0; i=0
while [ $i -lt "$WIN" ]; do
  bl=$(auditctl -s | awk '$1=="backlog"{print $2}'); [ "$bl" -gt "$maxbl" ] && maxbl=$bl
  sleep 1; i=$((i + 1))
done
a1=$(cpu_ticks auditd); l1=$(cpu_ticks laurel)
n1=$(lines "$L"); f1=$(lines "$F"); b1=$(bytes "$L"); fb1=$(bytes "$F"); lost1=$(lost)

# handle rotation (counter going backwards) by reporting n/a
d() { [ "$2" -ge "$1" ] && echo $(( $2 - $1 )) || echo "n/a"; }
pct() { awk -v t="$1" -v w="$WIN" -v k="$TCK" 'BEGIN{printf "%.2f", t/k/w*100}'; }

echo "window_s=$WIN rules=$(auditctl -l | grep -vc '^No rules')"
echo "auditd_cpu_pct=$(pct $((a1 - a0))) laurel_cpu_pct=$(pct $((l1 - l0)))"
echo "audit_log_lines=$(d "$n0" "$n1") per_s=$(awk -v n="$(d "$n0" "$n1")" -v w="$WIN" 'BEGIN{printf "%.1f", n/w}') bytes=$(d "$b0" "$b1")"
# Busiest second: events per event-ID timestamp second. Compare with the host's capacity
# (python3 tests/perf/stress.py --capacity, docs/performance.md); keep the peak well below it.
peak=$(tail -n "+$((n0 + 1))" "$L" 2>/dev/null | grep -o '^{"ID":"[0-9]*' | cut -d'"' -f4 | sort | uniq -c | sort -rn | head -n 1)
echo "peak_events_per_s=$(echo "$peak" | awk '{print $1+0}') at $(echo "$peak" | awk '{print $2}' | xargs -r -I{} date -d @{} +%T)"
echo "filtered_log_lines=$(d "$f0" "$f1") bytes=$(d "$fb0" "$fb1")"
echo "backlog_max=$maxbl lost_delta=$((lost1 - lost0))"
echo "top keys in window (audit.log):"
tail -n "+$((n0 + 1))" "$L" 2>/dev/null | grep -o '"key":"[^"]*"' | sort | uniq -c | sort -rn | head -n 8
echo "top exe in window (audit.log):"
tail -n "+$((n0 + 1))" "$L" 2>/dev/null | grep -o '"exe":"[^"]*"' | sort | uniq -c | sort -rn | head -n 8
