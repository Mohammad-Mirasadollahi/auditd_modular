# shellcheck shell=sh
# Test 78: a kernel module load carries the module's name, file and hash (EventID 6, DET-004, EVENT.Module; IMA).
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
t78() { elog=/var/log/auditd-modular/audit.log; mod=cordic   # lib/math/cordic: no dependencies, no device, no state
        [ -f "$elog" ] && systemctl is-active --quiet auditd-modular-enrich || { echo "SKIP  #78 enricher not installed"; return; }
        grep -qx "audit func=MODULE_CHECK" /etc/ima/ima-policy 2>/dev/null && [ -d /sys/kernel/security/ima ] \
          && [ ! -e /sys/kernel/security/ima/policy ] || { echo "SKIP  #78 IMA policy not loaded (deploy.sh --ima; at the latest after a reboot)"; return; }
        src=$(modinfo -n "$mod" 2>/dev/null) && [ -f "$src" ] || { echo "SKIP  #78 no module $mod"; return; }
        lsmod | awk -v m="$mod" '$1 == m { f = 1 } END { exit !f }' && { echo "SKIP  #78 $mod is loaded already"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test78.json"
        f=/var/tmp/$TAG-t78-$mod.ko${src##*.ko}; cp "$src" "$f"   # a new file (inode): IMA has not audited it yet
        # loaded three times: from a memfd, from the file, from the same file again (IMA audits a file once); unloaded
        # after each. MODULE_INIT_COMPRESSED_FILE (4): the kernel decompresses a .ko.zst/.ko.xz itself
        pid=$(python3 -I -c '
import ctypes, os, subprocess, sys
libc = ctypes.CDLL(None, use_errno=True)
nr = lambda n: int(subprocess.check_output(["ausyscall", "x86_64", n, "--exact"]).split()[0])
f, mod, tag = sys.argv[1], sys.argv[2].encode(), sys.argv[3]
flags = 4 if not f.endswith(".ko") else 0
def load(fd):
    r = libc.syscall(nr("finit_module"), fd, b"", flags)
    if r != 0:
        sys.exit("finit_module: %s" % os.strerror(ctypes.get_errno()))
    os.close(fd)
    if libc.syscall(nr("delete_module"), mod, os.O_NONBLOCK) != 0:
        sys.exit("delete_module: %s" % os.strerror(ctypes.get_errno()))
m = os.memfd_create(tag)
os.write(m, open(f, "rb").read())
load(m)
load(os.open(f, os.O_RDONLY))
load(os.open(f, os.O_RDONLY))
print(os.getpid())' "$f" "$mod" "$TAG-t78")
        sleep 4
        newlines "$elog" "$ei" "$es" | pyc python3 -I -c '
import hashlib, json, sys
cap, f, pid, tag, mod = sys.argv[1], sys.argv[2], int(sys.argv[3] or 0), sys.argv[4], sys.argv[5]
want = "SHA256=" + hashlib.sha256(open(f, "rb").read()).hexdigest()
ev = []
for ln in sys.stdin:
    if "finit_module" not in ln:
        continue
    e = json.loads(ln)
    s = e.get("SYSCALL") or {}
    if s.get("SYSCALL") == "finit_module" and s.get("pid") == pid:
        ev.append(e); open(cap, "a").write(ln)
ev.sort(key=lambda e: int(e["ID"].split(":")[1]))
mo = [(e.get("EVENT") or {}).get("Module") or {} for e in ev]
ok6 = len(ev) == 3 and all((e.get("EVENT") or {}).get("EventID") == 6 and "DET-004" in e["EVENT"].get("DET", []) for e in ev)
r = [(ok6, "three loads: EventID 6, DET-004 (%d events)" % len(ev)),
     (len(mo) > 0 and mo[0].get("Name") == mod and mo[0].get("Hashes") == want
      and mo[0].get("Path") == "memfd:" + tag, "from a memfd: Name, Hashes (SHA256 of the file), Path memfd:<name>"),
     (len(mo) > 1 and mo[1].get("Name") == mod and mo[1].get("Hashes") == want and mo[1].get("Path") == f,
      "from a file: Name, Hashes, Path"),
     (len(mo) > 2 and mo[2].get("Name") == mod and mo[2].get("Hashes") is None and mo[2].get("Path") is None,
      "the same file again: Name, no hash (IMA audits a file once until it changes)"),
     (len(mo) > 1 and (mo[1].get("Signature") or {}).get("Signed") is True and (mo[1]["Signature"].get("Issuer") or "") != ""
      and (mo[1]["Signature"].get("KeyId") or "") != "" and mo[1]["Signature"].get("HashAlgorithm") in ("sha256", "sha384", "sha512"),
      "from a file: Signature {Signed true, Issuer, KeyId, HashAlgorithm} read from the module file"),
     (len(mo) == 3 and mo[0].get("Signature") is None and mo[2].get("Signature") is None,
      "from a memfd, and again with no path: Signature null (no file to read)")]
for ok, what in r:
    print("%s  #78 %s" % ("PASS" if ok else "FAIL", what))
if not ok6:
    print("      events:", [(e["ID"], e.get("EVENT")) for e in ev])
sys.exit(sum(1 for ok, _ in r if not ok))' "$CAP/EVENT-test78.json" "$f" "${pid:-0}" "$TAG-t78" "$mod"
        rm -f "$f"; tally 78 6   # tally sets f
        lsmod | awk -v m="$mod" '$1 == m { f = 1 } END { exit !f }' && modprobe -r "$mod"; }
