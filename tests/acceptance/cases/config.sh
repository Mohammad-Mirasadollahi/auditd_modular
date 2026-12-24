# shellcheck shell=sh
# Tests 67-68: the config file's directory is watched; test-mode and drop rules in the running enricher, and a file with an error.
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
# DET-007: the config file's directory is watched like the audit and Laurel configuration (docs/config.md section 13)
t67() { f=/etc/auditd-modular/.$TAG-t67; mkdir -p /etc/auditd-modular; touch "$f"; rm -f "$f"
        check 67 DET-007 tactic_evasion_tamper "$TAG-t67"; }

# Config file in the running enricher (docs/config.md): a test-mode rule marks, a drop rule drops (the event is
# still in Laurel's log), other events are untouched. A file with an error is told in the final log, with the ' that such a text has as a `.
# The operator's file is put back afterwards.
t68() { elog=/var/log/auditd-modular/audit.log; tf=/etc/auditd-modular/config.toml; en=/usr/local/sbin/auditd-modular-enrich
        [ -f "$elog" ] && systemctl is-active --quiet auditd-modular-enrich || { echo "SKIP  #68 enricher not running"; return; }
        "$en" --help 2>&1 | grep -q -- --config || { echo "SKIP  #68 the installed enricher has no config file (deploy.sh --enrich)"; return; }
        rm -f "$CAP/CONFIG-test68.json"; bak=$(mktemp); had=no
        [ -f "$tf" ] && { cp -p "$tf" "$bak"; had=yes; }
        tx=$(readlink -f /usr/bin/true)   # the file that runs (events hold the resolved path); not the shell builtin
        { echo 'version = 1'
          for m in mark:test drop:drop; do
            printf '[[exclude]]\nname = "acc-t68-%s"\neventid = [1]\nmode = "%s"\n[exclude.match]\n' "${m%%:*}" "${m#*:}"
            printf '"SYSCALL.exe" = { is = "%s" }\n"EXECVE.ARGV" = { is = "%s-t68%s" }\n' "$tx" "$TAG" "$(echo "${m%%:*}" | cut -c1)"
          done; } > "$tf"
        chown root:_laurel "$tf" 2>/dev/null; chmod 0640 "$tf"
        systemctl reload auditd-modular-enrich; sleep 2
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog")
        /usr/bin/true "$TAG-t68m"; /usr/bin/true "$TAG-t68d"; /usr/bin/true "$TAG-t68k"
        sleep 4
        printf 'version = 1\n[[exclude]]\nname = "%s-t68i"\n[exclude.match]\n"SYSCALL.exe" = { isx = "x" }\n' "$TAG" > "$tf"
        # the signal itself: `systemctl reload` checks the file first and does not send it for this one
        systemctl kill -s HUP auditd-modular-enrich; sleep 2
        if [ "$had" = yes ]; then cp -p "$bak" "$tf"; else rm -f "$tf"; fi
        rm -f "$bak"; systemctl reload auditd-modular-enrich
        newlines "$elog" "$ei" "$es" | pyc python3 -I -c '
import json, sys
tag, cap = sys.argv[1], sys.argv[2]
seen, told = {}, []
for ln in sys.stdin:
    if tag + "-t68" not in ln:
        continue
    e = json.loads(ln)
    if "ALERT config_invalid" in str(e.get("USER", {}).get("msg")):
        told.append((e["EVENT"]["EventID"], str(e["USER"]["msg"])))
    a = (e.get("EXECVE") or {}).get("ARGV") or []
    if len(a) == 2 and a[1].startswith(tag + "-t68"):
        seen[a[1][-1]] = e["EVENT"].get("ConfigTest")
        open(cap, "a").write(ln)
r = [("m" in seen and seen["m"] == "acc-t68-mark", "test mode: event kept and marked EVENT.ConfigTest = acc-t68-mark"),
     ("d" not in seen, "drop: event not in the final log"),
     ("k" in seen and seen["k"] is None, "other event: kept, not marked"),
     (len(told) == 1 and told[0][0] == 143 and "rule `%s-t68i`" % tag in told[0][1], "a file with an error: ALERT config_invalid (EventID 143) names the rule")]
for ok, t in r:
    print(("PASS" if ok else "FAIL") + "  #68 " + t)
sys.exit(sum(1 for ok, _ in r if not ok))' "$TAG" "$CAP/CONFIG-test68.json"
        tally 68 4
        check 68 DET-001 tactic_execution "$TAG-t68d"   # the dropped event is still in Laurel's log
}
