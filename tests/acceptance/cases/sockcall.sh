# shellcheck shell=sh
# Test 82: socket and setsockopt of a 32-bit program through socketcall(2) (module 51, rust/src/bin/enrich/sockcall.rs).
# The static 32-bit program of test 79 (tests/acceptance/sys32.c) calls socketcall(2) with an argument block (a:N,N,N):
# a raw packet socket (EventID 126, DET-031), AF_INET raw with SOCK_CLOEXEC (126), AF_ALG as nobody (116, DET-071) and as
# root (no event), a TCP and a UDP socket (no event), setsockopt SO_ATTACH_FILTER (123, DET-064) and SO_REUSEADDR (no event).
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
t82() { elog=/var/log/auditd-modular/audit.log
        [ -f "$elog" ] && systemctl is-active --quiet auditd-modular-enrich || { echo "SKIP  #82 enricher not installed"; return; }
        command -v setpriv >/dev/null || { echo "SKIP  #82 no setpriv"; return; }
        auditctl -l | grep -q auditd_modular_sockcall || { echo "SKIP  #82 module 51 is not loaded (deploy.sh --rules 51 with the enricher)"; return; }
        d=/var/tmp/$TAG-t82; mkdir -p "$d"; R=$d/sys32
        gcc -m32 -static -nostdlib -fno-pie -no-pie -fno-stack-protector -O1 -o "$R" "$REPO/tests/acceptance/sys32.c" 2>/dev/null \
          && "$R" 20 || { echo "SKIP  #82 cannot build or run a 32-bit program (gcc -m32, CONFIG_IA32_EMULATION)"; rm -rf "$d"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test82.json"
        man=$d/manifest; : > "$man"
        # run32 LABEL USER EXPECTED-EVENTID(0 = none) DET: one socketcall, as root or as nobody
        run32() { l=$1 u=$2 e=$3 t=$4; shift 4
                  if [ "$u" = nobody ]; then setpriv --reuid=65534 --regid=65534 --clear-groups "$R" "$@" & else "$R" "$@" & fi
                  p=$!; wait "$p"; echo "$p|$l|$e|$t" >> "$man"; }
        run32 "raw packet socket"        root   126 DET-031 102 1 a:17,3,0
        run32 "raw AF_INET + CLOEXEC"    root   126 DET-031 102 1 a:2,0x80003,1
        run32 "raw AF_INET6"             nobody 126 DET-031 102 1 a:10,3,58
        run32 "AF_ALG as nobody"         nobody 116 DET-071 102 1 a:38,5,0
        run32 "AF_ALG as root"           root   0   - 102 1 a:38,5,0
        run32 "TCP socket"               root   0   - 102 1 a:2,1,0
        run32 "UDP socket flags"         root   0   - 102 1 a:2,0x80002,0
        run32 "netlink raw"              root   0   - 102 1 a:16,3,0
        run32 "setsockopt ATTACH_FILTER" root   123 DET-064 102 14 a:3,1,26,0,0
        run32 "setsockopt REUSEADDR"     root   0   - 102 14 a:3,1,2,0,0
        run32 "setsockopt other level"   root   0   - 102 14 a:3,6,26,0,0
        sleep 3
        newlines "$elog" "$ei" "$es" | pyc python3 -I -c '
import json, sys
cap, man = sys.argv[1], sys.argv[2]
want = {}
for ln in open(man):
    p, l, e, t = ln.rstrip("\n").split("|"); want[int(p)] = (l, int(e), t)
got = {}; stray = []
for ln in sys.stdin:
    if "socketcall" not in ln:
        continue
    e = json.loads(ln); s = e.get("SYSCALL") or {}
    if s.get("SYSCALL") != "socketcall" or s.get("pid") not in want:
        continue
    got[s["pid"]] = e; open(cap, "a").write(ln)
res = []
for p, (l, eid, det) in sorted(want.items()):
    e = got.get(p)
    if eid == 0:
        res.append((e is None, l + ": no event"))
    else:
        ev = (e or {}).get("EVENT") or {}
        res.append((e is not None and ev.get("EventID") == eid and ev.get("DET") == [det] and (e.get("SYSCALL") or {}).get("ARCH") == "i386"
                    and "SOCKETCALL" in e, "%s: EventID %d, %s, i386, SOCKETCALL record" % (l, eid, det)))
for ok, t in res:
    print(("PASS" if ok else "FAIL") + "  #82 " + t)
sys.exit(sum(1 for ok, _ in res if not ok))' "$CAP/EVENT-test82.json" "$man"
        tally 82 11
        rm -rf "$d"; }
