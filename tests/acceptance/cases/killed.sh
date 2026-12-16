# shellcheck shell=sh
# Test 65: killed processes, victim side (DET-080) and sender side (DET-014).
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
# Killed processes: victim side (process watcher, DET-080) and sender side (DET-014), docs/event-ids.md
t65() { elog=/var/log/auditd-modular/audit.log
        if [ ! -f "$elog" ] || ! systemctl is-active --quiet auditd-modular-procwatch.service; then
          echo "SKIP  #65 enricher or process watcher not installed (deploy.sh --enrich --procwatch)"; return; fi
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test65.json"
        bash -c "exec -a $TAG-t65-kill9 sleep 30" & p1=$!; sleep 0.5; kill -9 "$p1"; wait "$p1" 2>/dev/null
        bash -c "exec -a $TAG-t65-pipe yes" | head -c 1 >/dev/null
        bash -c "exec -a $TAG-t65-svc sleep 30" & p3=$!; sleep 0.5
        systemd-run --quiet --wait --collect /usr/bin/kill -TERM "$p3"; wait "$p3" 2>/dev/null
        old=$(systemctl show -p MainPID --value auditd-modular-procwatch.service)
        systemctl kill -s KILL auditd-modular-procwatch.service; sleep 3
        new=$(systemctl show -p MainPID --value auditd-modular-procwatch.service)
        sleep 2
        newlines "$elog" "$ei" "$es" | python3 -I -c '
import json, re, sys
tag, cap, p1, p3, old, new = sys.argv[1:7]
killed, senders, started, stops = {}, {}, [], []
for ln in sys.stdin:
    e = json.loads(ln)
    ev = e.get("EVENT", {})
    u = e.get("USER")
    msg = u.get("msg") if isinstance(u, dict) else None
    # comm and cmdline: quoted, or hex when they hold a space or another character audit writes in hex
    text = msg
    if isinstance(msg, str):
        for k in ("comm", "cmdline"):
            m = re.search(r" " + k + r"=([0-9A-F]+)(?= |$)", msg)
            if m:
                text += " " + bytes.fromhex(m.group(1)).decode("utf-8", "replace")
    if isinstance(msg, str) and msg.startswith("auditd-modular-procwatch KILLED") and tag + "-t65-" in text:
        name = re.search(tag + r"-t65-(\w+)", text).group(1)
        killed[name] = (ev, dict(re.findall(r"(\w+)=(\S+)", msg.split(" comm=")[0])), ln)
    elif isinstance(msg, str) and msg.startswith("auditd-modular-procwatch INFO started"):
        started.append((ev, u))
    st = e.get("SERVICE_STOP")
    if isinstance(st, dict) and "auditd-modular-procwatch" in json.dumps(st):
        stops.append(ev)
    sc = e.get("SYSCALL")
    if isinstance(sc, dict) and sc.get("key") == "tactic_evasion_kill":
        for o in e.get("OBJ_PID") or []:
            senders[str(o.get("opid"))] = (ev, sc)
fail = 0
def res(ok, text):
    global fail
    fail += not ok
    print(("PASS" if ok else "FAIL") + "  #65 " + text)
def victim(name, sig):
    k = killed.get(name)
    ok = bool(k) and k[0].get("EventID") == 5 and "DET-080" in k[0].get("DET", []) and k[1].get("signal") == sig \
         and k[1].get("info") == "exec"
    if ok:
        open(cap, "a").write(k[2])
    return ok
res(victim("kill9", "9"), "kill -9: EventID 5, DET-080, signal=9, process named")
s = senders.get(p1)
res(bool(s) and s[0].get("EventID") == 112 and "DET-014" in s[0].get("DET", []), "kill -9: sender event 112 names the target (OBJ_PID.opid)")
res(victim("pipe", "13"), "SIGPIPE from the kernel (no kill syscall): EventID 5, signal=13")
res(victim("svc", "15"), "kill from a service (auid unset): victim recorded, signal=15")
s = senders.get(p3)
res(bool(s) and s[1].get("auid") == 4294967295, "kill from a service (auid unset): sender recorded")
# systemctl kill -s KILL uses cgroup.kill (no kill syscall): the stop is recorded by systemd, not by DET-014
res(old != new and new != "0" and any(ev.get("EventID") == 142 for ev, _ in started)
    and any(ev.get("EventID") == 4 for ev in stops),
    "watcher killed (systemctl kill -s KILL): SERVICE_STOP 4, restarted, wrote started (142)")
sys.exit(fail)' "$TAG" "$CAP/EVENT-test65.json" "$p1" "$p3" "$old" "$new"
        r=$?; PASS=$((PASS + 6 - r)); FAIL=$((FAIL + r)); }
