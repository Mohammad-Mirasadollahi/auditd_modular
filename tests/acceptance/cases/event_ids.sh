# shellcheck shell=sh
# Tests 63-64: EventIDs and DETs of real actions, and process ends.
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
# Event IDs (docs/event-ids.md): real actions must get the EventID and DET the document gives them.
t63() { elog=/var/log/auditd-modular/audit.log
        [ -f "$elog" ] || { echo "SKIP  #63 enricher not installed (deploy.sh --enrich)"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test63.json"
        cf="/etc/cron.d/.$TAG-t63"; ff="/tmp/$TAG-t63.fifo"; sf="/tmp/$TAG-t63.suid"
        bash -c ": $TAG-t63-exec; true"
        echo "# $TAG" > "$cf"; rm -f "$cf"
        mkfifo "$ff"; rm -f "$ff"
        : > "$sf"; chmod 4644 "$sf"; rm -f "$sf"
        python3 -I -c "import socket; s = socket.socket(2, 2); s.connect(('192.0.2.1', 9))  # $TAG-t63-net"
        [ -x /usr/local/sbin/auditd-modular-integrity ] && /usr/local/sbin/auditd-modular-integrity >/dev/null
        sleep 4
        newlines "$elog" "$ei" "$es" | python3 -I -c '
import json, sys
tag, cap = sys.argv[1], sys.argv[2]
# name, text that identifies the event, syscall name(s) (None: an event without SYSCALL), EventID, DET
want = [("exec", tag + "-t63-exec", "execve", 1, "DET-001"),
        ("cron write", ".%s-t63" % tag, "openat", 11, "DET-016"),
        ("cron delete", ".%s-t63" % tag, "unlinkat", 26, "DET-016"),
        ("fifo", tag + "-t63.fifo", "mknodat", 17, "DET-010"),
        ("suid chmod", tag + "-t63.suid", ("chmod", "fchmodat", "fchmodat2"), 103, "DET-069"),
        ("connect", tag + "-t63-net", "connect", 3, "DET-029"),
        ("integrity", "auditd-modular-integrity", None, 140, "DET-078")]
found = {}
for ln in sys.stdin:
    e = json.loads(ln)
    for name, text, sc, eid, det in want:
        if name in found or text not in ln:
            continue
        got = e["SYSCALL"].get("SYSCALL") if isinstance(e.get("SYSCALL"), dict) else None
        if got not in (sc if isinstance(sc, tuple) else (sc,)):
            continue
        ev = e.get("EVENT", {})
        found[name] = ev.get("EventID") == eid and det in ev.get("DET", []) and list(e)[1] == "EVENT"
        if found[name]:
            open(cap, "a").write(ln)
        else:
            print("      got", ev)
fail = 0
for name, text, sc, eid, det in want:
    ok = found.get(name)
    fail += not ok
    print(("PASS" if ok else "FAIL") + "  #63 event id %s: EventID %d, %s%s" % (name, eid, det, "" if name in found else " (event not found)"))
sys.exit(fail)' "$TAG" "$CAP/EVENT-test63.json"
        r=$?; PASS=$((PASS + 7 - r)); FAIL=$((FAIL + r)); }

t64() { elog=/var/log/auditd-modular/audit.log
        [ -f "$elog" ] || { echo "SKIP  #64 enricher not installed (deploy.sh --enrich)"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test64.json"
        bash -c ": $TAG-t64-exit; exit 7"
        bash -c "exec -a $TAG-t64-killed sleep 30" & kp=$!; sleep 1; kill -9 "$kp"; wait "$kp" 2>/dev/null
        sleep 4
        newlines "$elog" "$ei" "$es" | python3 -I -c '
import json, sys
tag, cap = sys.argv[1], sys.argv[2]
execs, ends = {}, []
for ln in sys.stdin:
    e = json.loads(ln)
    sc = e.get("SYSCALL")
    if not isinstance(sc, dict):
        continue
    if sc.get("SYSCALL") in ("execve", "execveat") and tag + "-t64-" in ln:
        execs["exit" if tag + "-t64-exit" in ln else "killed"] = e["ID"]
    elif sc.get("SYSCALL") == "exit_group":
        ends.append((e, ln))
fail = 0
def res(ok, text):
    global fail
    fail += not ok
    print(("PASS" if ok else "FAIL") + "  #64 " + text)
pid_of = lambda e: (e["SYSCALL"].get("PID") or {}).get("EVENT_ID")
end = [(e, ln) for e, ln in ends if execs.get("exit") and pid_of(e) == execs["exit"]]
ok = bool(end) and end[0][0].get("EVENT", {}).get("EventID") == 5 and "DET-079" in end[0][0]["EVENT"].get("DET", []) \
     and end[0][0]["SYSCALL"]["ARGV"][0] == "0x7" and list(end[0][0])[1] == "EVENT"
if ok:
    open(cap, "a").write(end[0][1])
elif end:
    print("      got", end[0][0].get("EVENT"), end[0][0]["SYSCALL"].get("ARGV"))
res(ok, "process end: EventID 5, DET-079, exit status 0x7, PID.EVENT_ID = ID of its exec event" + ("" if end else " (event not found)"))
res("killed" in execs and not [1 for e, _ in ends if pid_of(e) == execs["killed"]],
    "process killed by SIGKILL has no exit_group event (the process watcher reports it, #65)")
sys.exit(fail)' "$TAG" "$CAP/EVENT-test64.json"
        r=$?; PASS=$((PASS + 2 - r)); FAIL=$((FAIL + r)); }
