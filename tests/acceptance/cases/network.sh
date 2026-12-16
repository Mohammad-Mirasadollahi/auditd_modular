# shellcheck shell=sh
# Test 66: network events, the trusted list and ways around it.
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
# Network: connect, UDP sendto, 32-bit, the trusted list and ways around it (docs/network.md)
t66() { elog=/var/log/auditd-modular/audit.log; m=/usr/lib/apt/methods/http
        [ -f "$elog" ] || { echo "SKIP  #66 enricher not installed (deploy.sh --enrich)"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test66.json"; d=$(mktemp -d /var/tmp/acc66.XXXXXX); chmod 755 "$d"
        curl -s -m 1 "http://192.0.2.20/$TAG" >/dev/null
        python3 -I -c "import socket; socket.socket(2, 2).sendto(b'$TAG', ('192.0.2.21', 53))"
        python3 -I -c "
import os, socket, time
if os.fork() == 0:  # a forked child that never executes a program: identified through /proc
    time.sleep(0.5); socket.socket(2, 2).sendto(b'$TAG', ('192.0.2.26', 53)); time.sleep(2); os._exit(0)
os.wait()" &
        b32=no
        if command -v as >/dev/null && command -v ld >/dev/null; then
          cat > "$d/c32.s" <<'ASM'
.section .data
sa:   .word 2
      .byte 0, 9, 192, 0, 2, 22
      .long 0, 0
sargs: .long 2, 1, 0
cargs: .long 0, sa, 16
.section .text
.globl _start
_start:
  mov $102, %eax; mov $1, %ebx; mov $sargs, %ecx; int $0x80
  mov %eax, cargs
  mov $102, %eax; mov $3, %ebx; mov $cargs, %ecx; int $0x80
  mov $359, %eax; mov $2, %ebx; mov $1, %ecx; xor %edx, %edx; int $0x80
  mov %eax, %ebx; mov $362, %eax; mov $sa, %ecx; mov $16, %edx; int $0x80
  mov $1, %eax; xor %ebx, %ebx; int $0x80
ASM
          as --32 -o "$d/c32.o" "$d/c32.s" 2>/dev/null && ld -m elf_i386 -o "$d/c32" "$d/c32.o" 2>/dev/null && "$d/c32" && b32=yes
        fi
        trusted=no
        # trusted by a kernel rule (host without the enricher) or by the config file (docs/config.md section 15)
        if [ -x "$m" ] && id _apt >/dev/null 2>&1 && { grep -q "exe=$m " /etc/audit/rules.d/49-network-trusted.rules 2>/dev/null ||
             { grep -q "\"SYSCALL.exe\" = { is = \"$m\" }" /etc/auditd-modular/config.toml 2>/dev/null &&
               grep -q "^-w $m " /etc/audit/rules.d/49-network-trusted.rules 2>/dev/null; }; }; then
          trusted=yes
          acq() { printf '600 URI Acquire\nURI: http://%s/%s\nFilename: /tmp/acc66\n\n' "$1" "$TAG"; }
          acq 192.0.2.23 > "$d/in23"; acq 192.0.2.24 > "$d/in24"; acq 192.0.2.25 > "$d/in25"; chmod 644 "$d"/in*
          systemd-run --quiet --wait --collect -p User=_apt -p StandardInput=file:"$d/in23" timeout 2 "$m" >/dev/null 2>&1
          timeout 2 setpriv --reuid=_apt --regid=nogroup --clear-groups "$m" < "$d/in24" >/dev/null 2>&1
          cp "$m" "$d/http-copy"
          systemd-run --quiet --wait --collect -p User=_apt -p StandardInput=file:"$d/in25" timeout 2 "$d/http-copy" >/dev/null 2>&1
          systemd-run --quiet --wait --collect ln "$m" "$d/http-link"
        fi
        sleep 3; rm -rf "$d"
        newlines "$elog" "$ei" "$es" | python3 -I -c '
import json, sys
cap, b32, trusted = sys.argv[1], sys.argv[2], sys.argv[3]
net, links = {}, []
for ln in sys.stdin:
    e = json.loads(ln)
    sc = e.get("SYSCALL")
    if not isinstance(sc, dict):
        continue
    if sc.get("key") == "tactic_c2_network_out":
        for s in e.get("SOCKADDR") or []:
            a = (s.get("SADDR") or {}).get("addr")
            if a:
                net.setdefault(a, []).append((e.get("EVENT", {}), sc, ln))
    elif sc.get("key") == "tactic_evasion_net_filter" and "http-link" in ln:
        links.append((e.get("EVENT", {}), ln))
fail = 0
def res(ok, text, skip=False):
    global fail
    if skip:
        print("SKIP  #66 " + text); return
    fail += not ok
    print(("PASS" if ok else "FAIL") + "  #66 " + text)
def is3(a, sc_names, arch=None):
    hits = [(ev, sc, ln) for ev, sc, ln in net.get(a, []) if ev.get("EventID") == 3 and "DET-029" in ev.get("DET", [])
            and sc.get("SYSCALL") in sc_names and (arch is None or sc.get("ARCH") == arch)]
    if hits:
        open(cap, "a").write(hits[0][2])
    return bool(hits)
res(is3("192.0.2.20", ("connect",)), "connect from a session: EventID 3, DET-029")
res(is3("192.0.2.21", ("sendto",)), "UDP sendto without connect: EventID 3")
def proc(a):
    for ev, sc, ln in net.get(a, []):
        return ev.get("Process", {}), ev.get("Network", {}), sc
    return {}, {}, {}
p, n, sc = proc("192.0.2.20")
res(p.get("Image") == sc.get("exe") and "192.0.2.20/" in p.get("CommandLine", "") and p.get("CommandLineSource") == "exec"
    and p.get("ProcessGuid") == (sc.get("PID") or {}).get("EVENT_ID") and p.get("ProcessId") == sc.get("pid")
    and p.get("ParentCommandLine") and n.get("Direction") == "outbound" and n.get("DestinationIp") == "192.0.2.20"
    and n.get("DestinationPort") == 80, "EVENT.Process names the process (Image, CommandLine, ProcessGuid, parent), EVENT.Network the address")
p, n, sc = proc("192.0.2.26")
res("192.0.2.26" in p.get("CommandLine", "") and p.get("ProcessId") == sc.get("pid"),
    "forked child without exec: EVENT.Process.CommandLine found (%s)" % p.get("CommandLineSource"))
res(is3("192.0.2.22", ("socketcall",), "i386"), "32-bit program, socketcall connect: EventID 3", b32 != "yes")
res(is3("192.0.2.22", ("connect",), "i386"), "32-bit program, connect: EventID 3", b32 != "yes")
t = trusted != "yes"
res("192.0.2.23" not in net, "trusted program (APT http method) as a service as _apt: filtered", t)
res(is3("192.0.2.24", ("connect",)), "same program from a session (auid set): recorded", t)
res(is3("192.0.2.25", ("connect",)), "copy of the trusted program as a service: recorded", t)
res(bool(links) and links[0][0].get("EventID") == 101 and "DET-081" in links[0][0].get("DET", []),
    "hardlink of the trusted program from a service: EventID 101, DET-081", t)
sys.exit(fail)' "$CAP/EVENT-test66.json" "$b32" "$trusted"
        r=$?; n=4; [ "$b32" = yes ] && n=$((n + 2)); [ "$trusted" = yes ] && n=$((n + 4))
        PASS=$((PASS + n - r)); FAIL=$((FAIL + r)); }
