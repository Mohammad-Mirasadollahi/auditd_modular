# shellcheck shell=sh
# Test 61: the enricher adds the parent's command line.
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
# Command-line enricher: the parent's command line must be added to the child's exec event.
#   a) parent is a logged exec (bash -c that forks)      -> SYSCALL.PPID.ARGV
#   b) parent is a forked subshell without exec          -> SYSCALL.PPID.ARGV, ARGV_SOURCE "proc"
#      (the subshell stays 2 s: /proc is read only while it runs, and Laurel may deliver the event late)
#   c) bash execs its last command without forking       -> SYSCALL.SPAWNED_BY.ARGV (the replaced bash)
# The child's own argv (sleep 0.3n) does not contain the marker, so a match can only come from the enrichment.
t61() { elog=/var/log/auditd-modular/audit.log
        [ -f "$elog" ] || { echo "SKIP  #61 enricher not installed (deploy.sh --enrich)"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/ENRICH-test61.json"
        bash -c ": $TAG-t61a; /bin/sleep 0.31; true"
        bash -c ": $TAG-t61b; ( /bin/sleep 0.32; sleep 2; true )"
        bash -c ": $TAG-t61c; /bin/sleep 0.33"
        sleep 4
        newlines "$elog" "$ei" "$es" | python3 -I -c '
import json, sys
tag, cap = sys.argv[1], sys.argv[2]
want = {"0.31": ("a", "PPID", "exec"), "0.32": ("b", "PPID", "proc"), "0.33": ("c", "SPAWNED_BY", "exec")}
found = set()
for ln in sys.stdin:
    if tag not in ln:
        continue
    e = json.loads(ln); a = e.get("EXECVE", {}).get("ARGV", [])
    if a[:1] != ["/bin/sleep"] or len(a) < 2 or a[1] not in want:
        continue
    part, field, src = want[a[1]]; o = e["SYSCALL"].get(field, {})
    if any(tag + "-t61" + part in x for x in o.get("ARGV", [])) and o.get("ARGV_SOURCE", "exec") == src:
        found.add(part); open(cap, "a").write(ln)
for part, field, src in sorted(want.values()):
    print(("PASS" if part in found else "FAIL") + "  #61 enrich " + part + ": " + field + ".ARGV (source " + src + ")")
sys.exit(len(want) - len(found))' "$TAG" "$CAP/ENRICH-test61.json"
        r=$?; PASS=$((PASS + 3 - r)); FAIL=$((FAIL + r)); }
