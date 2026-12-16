# shellcheck shell=sh
# Per-host knobs: kernel queue size (--backlog) and auditd's raw log (--raw-log).
# Part of scripts/deploy.sh, sourced by it: uses and sets its variables; not run on its own.
if [ -n "$BACKLOG" ]; then
  echo "== Kernel queue for this host: -b $BACKLOG (01-host-backlog.rules)"
  [ "$BACKLOG" -lt 8192 ] && echo "WARNING: below 8192; bursts will drop records sooner"
  f=/etc/audit/rules.d/01-host-backlog.rules
  [ -f "$f" ] && run cp -p "$f" "$BACKUP/"
  if [ "$APPLY" -eq 1 ]; then
    printf '%s\n' "## 01-host-backlog.rules - written by deploy.sh --backlog (host-specific; overrides 00-base.rules)" \
      "-b $BACKLOG" > "$f"; chmod 0640 "$f"
  else echo "DRY-RUN: write $f with -b $BACKLOG"; fi
fi

if [ -n "$RAWLOG" ]; then
  echo "== auditd raw log: write_logs = $RAWLOG"
  conf=/etc/audit/auditd.conf
  cur=$(awk -F= '{gsub(/ /,"",$1)} $1=="write_logs" {gsub(/ /,"",$2); print $2}' "$conf")
  if [ "$cur" = "$RAWLOG" ]; then echo "unchanged: write_logs = $RAWLOG"
  else
    run cp -p "$conf" "$BACKUP/"
    if grep -qE '^\s*write_logs\s*=' "$conf"; then run sed -i "s|^\s*write_logs\s*=.*|write_logs = $RAWLOG|" "$conf"
    elif [ "$APPLY" -eq 1 ]; then echo "write_logs = $RAWLOG" >> "$conf"; else echo "DRY-RUN: append 'write_logs = $RAWLOG'"; fi
  fi
fi
