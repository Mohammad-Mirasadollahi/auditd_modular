# shellcheck shell=sh
# Tests 29-30: module 35, log wipe of our own file under /var/log.
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
# ---- Module 35. Log wipe: our own test file under /var/log, truncated then deleted.
t29() { f="/var/log/$TAG-t29.log"; echo x > "$f"; truncate -s 0 "$f"; rm -f "$f"
        check 29 DET-024 tactic_evasion_log_wipe "$TAG-t29"
        # must NOT be shadowed by the generic delete rule
        pf=$(mktemp); printf '%s\n' "$TAG-t29" > "$pf"
        if new_lines | grep -F -f "$pf" | grep -vF '"comm":"grep"' | grep -qF '"tactic_evasion_file_delete"'; then
          echo "FAIL  #29 /var/log delete also/instead keyed file_delete"; FAIL=$((FAIL + 1)); fi; rm -f "$pf"; }
# Shell redirect wipe (O_TRUNC open) of our own test file under /var/log
t30() { f="/var/log/$TAG-t30.log"; echo x > "$f"; sh -c ": > $f"; rm -f "$f"
        check 30 DET-024 tactic_evasion_log_wipe "$TAG-t30"; }
