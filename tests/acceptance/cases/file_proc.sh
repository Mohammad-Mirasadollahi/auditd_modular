# shellcheck shell=sh
# Tests 72-74: executable files dropped (EventID 29), process tampering and changed executables (EventID 25).
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
t72() { elog=/var/log/auditd-modular/audit.log
        [ -f "$elog" ] && auditctl -l 2>/dev/null | grep -q tactic_exec_file_drop || { echo "SKIP  #72 enricher or 36-file-drop rules not loaded"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test72.json"
        d=/tmp/acc72-$$; mkdir -p $d
        cat /usr/bin/true > $d/dropped.bin
        cat /usr/bin/true > "$d/a+b%c.bin"
        printf '#!/bin/sh\necho x\n' > $d/dropped.sh
        # ELF relocatable (e_type 1, what a compiler writes) and plain text: not programs
        printf '\177ELF\002\001\001\000\000\000\000\000\000\000\000\000\001\000' > $d/object.o
        printf 'plain text\n' > $d/plain.txt
        # a program written 0.4 s after its open (the enricher reads an empty file again once the event is 1 s old)
        python3 -I -c 'import os, sys, time; fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT, 0o755); time.sleep(0.4); os.write(fd, open("/usr/bin/true", "rb").read()); os.close(fd)' "$d/late.bin"
        sleep 4
        newlines "$elog" "$ei" "$es" | pyc python3 -I -c '
import json, sys
cap = sys.argv[1]; d = sys.argv[2]; got = {}
for ln in sys.stdin:
    if d not in ln:
        continue
    e = json.loads(ln); ev = e.get("EVENT") or {}
    if ev.get("EventID") not in (11, 29):
        continue
    for p in e.get("PATH") or []:
        if p.get("name", "").startswith(d) and p.get("nametype") == "CREATE":
            got[p["name"].rsplit("/", 1)[1]] = ev
            open(cap, "a").write(ln)
g = lambda n: got.get(n) or {}
b, s = g("dropped.bin"), g("dropped.sh")
r = [(b.get("EventID") == 29 and b.get("DET") == ["DET-083"] and (b.get("File") or {}).get("Type") == "ELF",
      "program (ELF) created in /tmp: EventID 29, DET-083, File.Type ELF"),
     (s.get("EventID") == 29 and (s.get("File") or {}).get("Type") == "script", "script with #! created in /tmp: EventID 29, File.Type script"),
     (g("a%2bb%25c.bin").get("EventID") == 29, "program whose name Laurel encodes (+ and %): EventID 29"),
     (g("object.o").get("EventID") == 11 and g("plain.txt").get("EventID") == 11,
      "object file and plain text created in /tmp: stay EventID 11"),
     (g("late.bin").get("EventID") == 29, "program written 0.4 s after its open: EventID 29 (read again)")]
for ok, x in r:
    print(("PASS" if ok else "FAIL") + "  #72 " + x)
sys.exit(sum(1 for ok, _ in r if not ok))' "$CAP/EVENT-test72.json" "$d"
        rm -rf $d; tally 72 5; }

t73() { elog=/var/log/auditd-modular/audit.log
        [ -f "$elog" ] && auditctl -l 2>/dev/null | grep -q tactic_evasion_proc_mem || { echo "SKIP  #73 enricher or 27-process-tamper rules not loaded"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test73.json"
        d=/var/tmp/acc73-$$; mkdir -p $d/busy.d; cp /usr/bin/sleep $d/busy.d/sleep
        $d/busy.d/sleep 20 & B=$!
        sleep 20 & V=$!
        sleep 0.5
        python3 -I -c '
import os, sys
v, d = int(sys.argv[1]), sys.argv[2]
os.close(os.open("/proc/%d/mem" % v, os.O_RDWR))           # another process: opened, nothing written
os.close(os.open("/proc/self/mem", os.O_RDWR))             # itself
with open("/proc/self/oom_score_adj", "w") as f: f.write("0")  # another /proc file: stays 11
try:
    os.open(d + "/busy.d/sleep", os.O_WRONLY)                       # running executable: ETXTBSY
except OSError:
    pass
print(os.getpid())' $V $d > $d/pid
        kill $B $V 2>/dev/null; wait $B $V 2>/dev/null
        sleep 4
        newlines "$elog" "$ei" "$es" | pyc python3 -I -c '
import json, sys
cap, d, v, me = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(open(sys.argv[2] + "/pid").read())
got = []
for ln in sys.stdin:
    if "tactic_evasion_proc_mem" not in ln and "tactic_evasion_exe_busy" not in ln:
        continue
    e = json.loads(ln)
    if (e.get("SYSCALL") or {}).get("pid") != me:
        continue
    got.append(e); open(cap, "a").write(ln)
tam = [(e["EVENT"].get("EventID"), e["EVENT"].get("DET"), e["EVENT"].get("Tamper") or {}) for e in got]
oth = [e for e in got if e["EVENT"].get("EventID") != 25]
r = [(any(i == 25 and t == ["DET-084"] and x.get("TargetProcessId") == v and x.get("Self") is False for i, t, x in tam),
      "/proc/PID/mem of another process opened for writing: EventID 25, DET-084, TargetProcessId"),
     (any(i == 25 and x.get("Path") == "/proc/self/mem" and x.get("Self") is True for i, t, x in tam),
      "/proc/self/mem: EventID 25, Self true"),
     (any(i == 25 and t == ["DET-085"] and x.get("Path") == d + "/busy.d/sleep" for i, t, x in tam),
      "write to a running executable refused (ETXTBSY): EventID 25, DET-085"),
     (any(e["EVENT"].get("EventID") == 11 and "oom_score_adj" in json.dumps(e.get("PATH")) for e in oth),
      "another file under /proc written: stays EventID 11")]
for ok, x in r:
    print(("PASS" if ok else "FAIL") + "  #73 " + x)
sys.exit(sum(1 for ok, _ in r if not ok))' "$CAP/EVENT-test73.json" "$d" "$V"
        rm -rf $d; tally 73 4; }

t74() { elog=/var/log/auditd-modular/audit.log
        [ -f "$elog" ] && systemctl is-active --quiet auditd-modular-procwatch || { echo "SKIP  #74 enricher or process watcher not installed"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test74.json"
        d=/var/tmp/acc74-$$; mkdir -p $d/del $d/rep; chmod 755 $d $d/del $d/rep
        cp /usr/bin/sleep $d/del/sleep; cp /usr/bin/sleep $d/rep/sleep
        # another user's process: reading its exe link needs CAP_SYS_PTRACE
        su -s /bin/sh nobody -c "exec $d/del/sleep 30" & A=$!
        $d/rep/sleep 30 & B=$!
        python3 -I -c '
import os
fd = os.memfd_create("acc74payload", 0)
os.write(fd, open("/usr/bin/bash", "rb").read())   # not coreutils: it refuses to run under another name
os.execve(fd, ["bash", "-c", "read -t 30 x </dev/zero; sleep 30"], {"PATH": "/usr/bin:/bin"})' & C=$!
        # su opens a PAM session first: wait until the program runs before deleting it
        n=0; until pgrep -u nobody -f "$d/del/sleep" >/dev/null || [ $n -ge 50 ]; do sleep 0.2; n=$((n + 1)); done
        sleep 1
        rm $d/del/sleep                                   # deleted while it runs
        cp /usr/bin/sleep $d/rep/new; mv $d/rep/new $d/rep/sleep   # replaced by rename
        sleep 9
        newlines "$elog" "$ei" "$es" | pyc python3 -I -c '
import json, sys
cap, d = sys.argv[1], sys.argv[2]
got = []
for ln in sys.stdin:
    if "auditd-modular-exewatch" not in ln:
        continue
    e = json.loads(ln); m = (e.get("USER") or {}).get("msg") or ""
    if isinstance(m, dict): m = m.get("text", "")
    got.append((e["EVENT"].get("EventID"), e["EVENT"].get("DET"), m)); open(cap, "a").write(ln)
def exe(m):  # the exe= value: "text", or hex when the text has a space or other characters
    v = m.split(" exe=", 1)[1].split()[0]
    return v[1:-1] if v.startswith(chr(34)) else bytes.fromhex(v).decode("latin-1")
has = lambda kind, f: [g for g in got if g[2].split()[1:2] == [kind] and f(exe(g[2]))]
dl, rp = has("DELETED", lambda x: x == d + "/del/sleep"), has("DELETED", lambda x: x == d + "/rep/sleep")
mf = has("MEMFD", lambda x: x.startswith("/memfd:acc74payload"))
r = [(bool(dl) and dl[0][0] == 25 and dl[0][1] == ["DET-086"] and " uid=65534 " in dl[0][2],
      "program deleted while it runs (another user): EventID 25, DET-086"),
     (bool(rp) and rp[0][0] == 25, "program replaced by rename while it runs: EventID 25, DELETED"),
     (bool(mf) and mf[0][0] == 25 and mf[0][1] == ["DET-087"], "program run from a memfd: EventID 25, DET-087"),
     (len(dl) <= 1 and len(rp) <= 1, "reported once per file")]
for ok, x in r:
    print(("PASS" if ok else "FAIL") + "  #74 " + x)
sys.exit(sum(1 for ok, _ in r if not ok))' "$CAP/EVENT-test74.json" "$d"
        kill $A $B $C 2>/dev/null; pkill -u nobody -f "$d/del/sleep" 2>/dev/null; wait $A $B $C 2>/dev/null; rm -rf $d
        tally 74 4; }
