# shellcheck shell=sh
# Loading the rules, the skip rule and the integrity baseline.
# Part of scripts/deploy.sh, sourced by it: uses and sets its variables; not run on its own.
echo "== Load"
if [ "$APPLY" -eq 1 ]; then
  load_quiet   # errors shown; auditctl's notes on every -w line and the status lines are not
  # 02-skip-unwatched.rules from the rules just loaded (docs/performance.md, "Skip rule for unwatched syscalls");
  # loaded again only when it changed. The installed copy is what the integrity check runs (--check).
  install -m 0700 "$REPO/scripts/gen-skip-rules.sh" /usr/local/sbin/auditd-modular-skip-rules
  [ -f /etc/audit/rules.d/02-skip-unwatched.rules ] && cp -p /etc/audit/rules.d/02-skip-unwatched.rules "$BACKUP/"
  if [ "$(/usr/local/sbin/auditd-modular-skip-rules --apply)" = changed ]; then
    echo "== Skip rule for unwatched syscalls changed: loading again"
    load_quiet
  fi
  /usr/local/sbin/auditd-modular-skip-rules --check || true
  pkill -HUP -x auditd || true
  sleep 2
  auditctl -s
  if [ -x /usr/local/sbin/auditd-modular-integrity ]; then
    /usr/local/sbin/auditd-modular-integrity --baseline
    systemctl is-enabled --quiet auditd-modular-integrity.timer 2>/dev/null && systemctl start auditd-modular-integrity.timer
    [ "$enabled" = "2" ] && echo "NOTE: locked: after the reboot that loads the new rules, run: auditd-modular-integrity --baseline"
  fi
  echo "Backup: $BACKUP"
else
  echo "DRY-RUN: augenrules --load && pkill -HUP -x auditd"
  echo "DRY-RUN: regenerate 02-skip-unwatched.rules (scripts/gen-skip-rules.sh --apply), load again if it changed"
  if [ -x /usr/local/sbin/auditd-modular-integrity ] || [ "$DO_INTEG" -eq 1 ]; then
    echo "DRY-RUN: auditd-modular-integrity --baseline"
  fi
fi
