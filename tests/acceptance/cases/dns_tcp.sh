# shellcheck shell=sh
# Test 84: DNS over TCP port 53 (DET-088, EventID 22, proto=tcp) from the DNS watcher.
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
# A program sends length-prefixed queries over TCP to the local stub resolver: two on one connection (one in one segment, one
# AAAA), and one whose length and message go out in separate segments (not read: documented limit).
t84() { elog=/var/log/auditd-modular/audit.log
        [ -f "$elog" ] && systemctl is-active --quiet auditd-modular-dnswatch || { echo "SKIP  #84 DNS watcher not installed"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test84.json"
        n=$(echo "$TAG" | tr -cd 'a-z0-9')
        python3 -I -c '
import socket, struct, sys, time
n = sys.argv[1]
def q(name, qt, i):
    b = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return struct.pack(">HHHHHH", i, 0x0100, 1, 0, 0, 0) + b + b"\0" + struct.pack(">HH", qt, 1)
s = socket.create_connection(("127.0.0.53", 53)); s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
for name, qt, i in (("t84a-%s.invalid" % n, 1, 0x1111), ("t84b-%s.invalid" % n, 28, 0x2222)):
    m = q(name, qt, i); s.sendall(struct.pack(">H", len(m)) + m); s.recv(4096)
m = q("t84c-%s.invalid" % n, 1, 0x3333)
s.sendall(struct.pack(">H", len(m))); time.sleep(0.4); s.sendall(m); s.recv(4096)   # split: not recorded
time.sleep(1); s.close()' "$n" &
        pp=$!; wait "$pp"; sleep 4
        newlines "$elog" "$ei" "$es" | pyc python3 -I -c '
import json, sys
cap, n, pid = sys.argv[1], sys.argv[2], sys.argv[3]; got = {}
for ln in sys.stdin:
    if "auditd-modular-dnswatch QUERY" not in ln or n not in ln:
        continue
    e = json.loads(ln); m = (e.get("USER") or {}).get("msg") or ""
    if isinstance(m, dict): m = m.get("text", "")
    kv = dict(x.split("=", 1) for x in m.split()[2:] if "=" in x)
    got[kv.get("name", "").strip("\"")[:4]] = (e, kv); open(cap, "a").write(ln)
a, b = got.get("t84a"), got.get("t84b")
r = [(a is not None and a[1].get("proto") == "tcp" and a[1].get("type") == "A" and a[1].get("status") == "NXDOMAIN" and a[1].get("server") == "127.0.0.53"
      and a[0]["EVENT"]["EventID"] == 22, "query over TCP: EventID 22, proto=tcp, type A, answer status NXDOMAIN"),
     (b is not None and b[1].get("proto") == "tcp" and b[1].get("type") == "AAAA", "second query on the same connection: AAAA"),
     (all(x is not None and x[1].get("pid") == pid and x[1].get("owner") != "gone" and "python" in x[1].get("exe", "") for x in (a, b)),
      "the process that sent each query: pid and exe (also when the answer comes before the audit record)"),
     ("t84c" not in got, "a query whose length and message are in separate segments is not recorded (documented limit)")]
for ok, t in r:
    print(("PASS" if ok else "FAIL") + "  #84 " + t)
sys.exit(sum(1 for ok, _ in r if not ok))' "$CAP/EVENT-test84.json" "$n" "$pp"
        tally 84 4; }
