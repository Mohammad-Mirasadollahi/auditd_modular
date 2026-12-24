# shellcheck shell=sh
# Test 60: the integrity check (DET-078).
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
# Integrity check (DET-078): a temporary rule must raise ALERT, removing it must return OK (unlocked hosts only). A rule file whose name
# auditctl -m refuses (é) and Laurel cannot read (') must raise one too.
t60() { ic=/usr/local/sbin/auditd-modular-integrity
        [ -x "$ic" ] || { echo "SKIP  #60 integrity check not installed (deploy.sh --integrity)"; return; }
        [ "$(auditctl -s | awk '$1=="enabled"{print $2}')" = "1" ] || { echo "SKIP  #60 rules locked"; return; }
        "$ic" >/dev/null || { echo "SKIP  #60 baseline does not match before the test"; return; }
        k=$(echo "z$TAG" | cut -c1-30)
        auditctl -a always,exit -F arch=b64 -S acct -k "$k"
        "$ic" >/dev/null; auditctl -d always,exit -F arch=b64 -S acct -k "$k"
        nat 60 DET-078 USER 'auditd-modular-integrity ALERT: changed: kernel-rules'
        odd="/etc/audit/rules.d/98-$TAG-it's-é.rules"; echo '# test 60' > "$odd"; "$ic" >/dev/null; rm -f "$odd"
        nat 60 DET-078 USER "auditd-modular-integrity ALERT: changed: file /etc/audit/rules.d/98-$TAG-it\`s-??.rules"
        "$ic" >/dev/null && { echo "PASS  #60 DET-078 OK after removal"; PASS=$((PASS + 1)); } \
          || { echo "FAIL  #60 DET-078 still ALERT after removal"; FAIL=$((FAIL + 1)); }
        nat 60 DET-078 CONFIG_CHANGE "\"key\":\"$k\""; }
