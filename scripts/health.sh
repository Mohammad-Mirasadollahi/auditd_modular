#!/bin/sh
# Health check (run ON the server as root): kernel audit status, auditd/Laurel processes, logs, heartbeat.
set -u

echo "== auditctl -s"
auditctl -s
lost=$(auditctl -s | awk '$1=="lost"{print $2}')
backlog=$(auditctl -s | awk '$1=="backlog"{print $2}')
limit=$(auditctl -s | awk '$1=="backlog_limit"{print $2}')
echo "lost=$lost backlog=$backlog/$limit"
[ "${lost:-0}" = "0" ] && echo "OK: no lost events" || echo "FAIL: lost events > 0"

echo "== rules loaded"; auditctl -l | wc -l

echo "== processes"
ps -C auditd,laurel -o pid,user,%cpu,%mem,etime,args --no-headers 2>/dev/null || echo "none"
systemctl status auditd --no-pager 2>/dev/null | sed -n '1,25p'

echo "== Laurel logs"
ls -la /var/log/laurel/ 2>/dev/null || echo "no /var/log/laurel"
if [ -f /var/log/laurel/audit.log ]; then
  echo "lines: $(wc -l < /var/log/laurel/audit.log)"
  # Pattern via file and grep's own events excluded: the audited grep command line would otherwise match.
  pf=$(mktemp); echo 'server-audit-heartbeat' > "$pf"
  echo "last heartbeat:"; grep -F -f "$pf" /var/log/laurel/audit.log | grep -vF '"comm":"grep"' | tail -n 1 | cut -c1-300
  rm -f "$pf"
fi

echo "== AppArmor denials (last 1h)"
journalctl -k --since "-1h" 2>/dev/null | grep -i 'apparmor="DENIED"' | grep -Ei 'audit|laurel' | tail -n 5 || true
