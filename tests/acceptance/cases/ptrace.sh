# shellcheck shell=sh
# Test 76: ptrace writes into another process (DET-089, EventID 8); what is recorded of a tracer (DET-005, DET-008).
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
t76() { elog=/var/log/auditd-modular/audit.log
        [ -f "$elog" ] && systemctl is-active --quiet auditd-modular-enrich || { echo "SKIP  #76 enricher not installed"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test76.json"
        # attach to a child, read its registers and a word of its stack, write both back unchanged, detach
        out=$(python3 -I -c '
import ctypes, os, struct, time
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.restype = ctypes.c_long
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
pid = os.fork()
if pid == 0:
    time.sleep(20); os._exit(0)
assert libc.ptrace(16, pid, None, None) == 0          # PTRACE_ATTACH
os.waitpid(pid, 0)
regs = ctypes.create_string_buffer(27 * 8)            # struct user_regs_struct (x86_64)
assert libc.ptrace(12, pid, None, regs) == 0          # PTRACE_GETREGS
rsp = struct.unpack_from("27Q", regs.raw)[19]
ctypes.set_errno(0); word = libc.ptrace(2, pid, rsp, None)   # PTRACE_PEEKDATA
assert ctypes.get_errno() == 0
assert libc.ptrace(5, pid, rsp, word) == 0            # PTRACE_POKEDATA (the same word)
assert libc.ptrace(13, pid, None, regs) == 0          # PTRACE_SETREGS (the same registers)
assert libc.ptrace(17, pid, None, None) == 0          # PTRACE_DETACH
os.kill(pid, 9); os.waitpid(pid, 0)
print(pid, hex(rsp), os.getpid())') || { echo "FAIL  #76 injection test program failed: its 8 checks count as failed"; FAIL=$((FAIL + 8)); return; }
        strace -f -o /dev/null ls /usr/bin >/dev/null 2>&1
        # the same program in another file: the reads of its tracee's memory are recorded
        copy=/var/tmp/$TAG-t76-copy; cp "$(command -v strace)" "$copy"; "$copy" -o /dev/null /bin/true >/dev/null 2>&1; rm -f "$copy"
        sleep 4
        newlines "$elog" "$ei" "$es" | pyc python3 -I -c '
import json, sys
cap, child, rsp, me = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
mine, st, reads = [], [], {}
for ln in sys.stdin:
    if "\"SYSCALL\":\"process_vm_readv\"" in ln:
        e = json.loads(ln); x = e["SYSCALL"].get("exe"); reads.setdefault(x, []).append(e["EVENT"]["EventID"])
    if "\"SYSCALL\":\"ptrace\"" not in ln:
        continue
    e = json.loads(ln); sc = e["SYSCALL"]
    if sc.get("pid") == me:
        mine.append(e); open(cap, "a").write(ln)
    elif sc.get("exe") == "/usr/bin/strace":
        st.append(e)
req = lambda e: int(e["SYSCALL"]["ARGV"][0], 16)
by = lambda r: [e for e in mine if req(e) == r]
at, pk, sr = by(16), by(5), by(13)
r = [(len(at) == 1 and at[0]["EVENT"]["EventID"] == 10 and at[0]["EVENT"].get("DET") == ["DET-005"],
      "PTRACE_ATTACH: EventID 10, DET-005"),
     (len(pk) == 1 and pk[0]["EVENT"]["EventID"] == 8 and pk[0]["EVENT"].get("DET") == ["DET-089"]
      and pk[0]["EVENT"].get("Injection") == {"Request": "PTRACE_POKEDATA", "TargetProcessId": child, "Address": rsp},
      "PTRACE_POKEDATA: EventID 8, DET-089, request, target and address"),
     (len(sr) == 1 and sr[0]["EVENT"]["EventID"] == 8
      and sr[0]["EVENT"].get("Injection") == {"Request": "PTRACE_SETREGS", "TargetProcessId": child, "Address": None},
      "PTRACE_SETREGS: EventID 8, target"),
     (pk and "T1055.008" in pk[0]["EVENT"].get("MITRE", []), "MITRE T1055.008"),
     (not any(req(e) in (2, 12, 17) for e in mine), "reads and detach not recorded (PEEKDATA, GETREGS, DETACH)"),
     (0 < len(st) <= 4, "strace of a short command: only its attach recorded (%d records)" % len(st)),
     ("/usr/bin/strace" not in reads, "and none of its reads (process_vm_readv)"),
     (set(reads.get(sys.argv[5], [])) == {10}, "a copy of strace: its reads are EventID 10 (%d records)" % len(reads.get(sys.argv[5], [])))]
for ok, x in r:
    print(("PASS" if ok else "FAIL") + "  #76 " + x)
sys.exit(sum(1 for ok, _ in r if not ok))' "$CAP/EVENT-test76.json" $out "$copy"
        tally 76 8; }
