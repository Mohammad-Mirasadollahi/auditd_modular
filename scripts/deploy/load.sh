# shellcheck shell=sh
# Loading the rules, the skip rule and the integrity baseline.
# Part of scripts/deploy.sh, sourced by it: uses and sets its variables; not run on its own.
echo "== Load"
if [ "$APPLY" -eq 1 ]; then
  # A rule that does not load, or a skip rule that cannot be made, stops the deploy before the integrity baseline:
  # a baseline of what was loaded would make the integrity check report OK for rules that are missing
  LOADFAIL=0
  load_quiet || LOADFAIL=1   # errors shown; auditctl's notes on every -w line and the status lines are not
  # 02-skip-unwatched.rules from the rules just loaded (docs/performance.md, "Skip rule for unwatched syscalls");
  # loaded again only when it changed. The installed copy is what the integrity check runs (--check).
  install -m 0700 "$REPO/scripts/gen-skip-rules.sh" /usr/local/sbin/auditd-modular-skip-rules
  [ -f /etc/audit/rules.d/02-skip-unwatched.rules ] && cp -p /etc/audit/rules.d/02-skip-unwatched.rules "$BACKUP/"
  sk=$(/usr/local/sbin/auditd-modular-skip-rules --apply) || { echo "ERROR: auditd-modular-skip-rules --apply failed" >&2; LOADFAIL=1; }
  if [ "$sk" = changed ]; then
    # all rules once more: only this load counts. The one before it fails when the old skip file names directories that
    # are gone, as after an engine or Kubernetes was removed
    echo "== Skip rule for unwatched syscalls changed: loading again"
    LOADFAIL=0; load_quiet || LOADFAIL=1
  fi
  /usr/local/sbin/auditd-modular-skip-rules --check || LOADFAIL=1
  pkill -HUP -x auditd || true
  sleep 2
  auditctl -s
  if [ "$LOADFAIL" -eq 1 ]; then
    echo "ERROR: the rules did not load as written (above): no integrity baseline written; fix and run deploy again" >&2
    echo "       (after an engine or Kubernetes was removed, for the files that are gone: sh scripts/deploy.sh --rules none --host-rules --apply)" >&2
    echo "Backup: $BACKUP"
    exit 1
  fi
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
