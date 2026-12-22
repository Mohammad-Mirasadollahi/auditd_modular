# shellcheck shell=sh
# Test 75: DNS queries and the process that sent them (DET-088, EventID 22).
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
t75() { elog=/var/log/auditd-modular/audit.log
        [ -f "$elog" ] && systemctl is-active --quiet auditd-modular-dnswatch || { echo "SKIP  #75 enricher or DNS watcher not installed"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test75.json"
        tag=acc75-$$
        # DNS queries sent by hand (stdlib only): one socket, one query, closed at once
        q='
import os, socket, struct, sys
def ask(server, name, qtype, wait):
    m = struct.pack(">HHHHHH", os.getpid() & 0xffff, 0x0100, 1, 0, 0, 0)
    for l in name.split(b"."):
        m += bytes([len(l)]) + l
    m += b"\0" + struct.pack(">HH", qtype, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(wait); s.sendto(m, (server, 53))
    try: s.recv(4096)
    except OSError: pass
    s.close()
ask(sys.argv[1], sys.argv[2].encode("latin-1"), int(sys.argv[3]), float(sys.argv[4]))'
        su -s /bin/sh nobody -c "python3 -I -c '$q' 127.0.0.53 $tag-user.example.com 1 2" >/dev/null 2>&1
        python3 -I -c "$q" 127.0.0.53 "$tag-a b\"q.example.com" 16 2
        python3 -I -c "$q" 127.0.0.1 $tag-silent.example.com 1 0.2   # nothing listens there
        # a packet to port 53 that is no DNS query (no question): recorded as MALFORMED, its first bytes as the name
        python3 -I -c 'import socket, struct, sys; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(struct.pack(">HHHHHH", 4660, 256, 0, 0, 0, 0) + sys.argv[1].encode(), ("127.0.0.1", 53)); s.close()' "$tag-raw"
        getent hosts example.com >/dev/null
        sleep 5
        newlines "$elog" "$ei" "$es" | pyc python3 -I -c '
import json, sys
cap, tag = sys.argv[1], sys.argv[2]
got = []
def val(m, f):  # "text", or hex when the text has a space or other characters
    v = m.split(" " + f + "=", 1)[1].split()[0]
    return v[1:-1] if v.startswith(chr(34)) else bytes.fromhex(v).decode("latin-1")
for ln in sys.stdin:
    if "auditd-modular-dnswatch QUERY" not in ln:
        continue
    e = json.loads(ln); m = (e.get("USER") or {}).get("msg") or ""
    if isinstance(m, dict): m = m.get("text", "")
    # the record itself, not an exec whose command line holds the text (this checker runs while its input is read)
    if not m.startswith("auditd-modular-dnswatch QUERY") and " auditd-modular-dnswatch QUERY" not in m:
        continue
    got.append((e["EVENT"].get("EventID"), e["EVENT"].get("DET"), m))
    if tag in m or "example.com" in m: open(cap, "a").write(ln)
by = lambda n: [g for g in got if val(g[2], "name") == n]
u, w, t = by(tag + "-user.example.com"), by(tag + "-a b" + chr(34) + "q.example.com"), by(tag + "-silent.example.com")
g = [x for x in by("example.com") if val(x[2], "comm") == "getent" and (" type=A " in x[2] or " type=AAAA " in x[2])
     and val(x[2], "results")]  # getent asks for AAAA first and for A only when there is none
r = [(bool(u) and u[0][0] == 22 and u[0][1] == ["DET-088"] and " uid=65534 " in u[0][2] and val(u[0][2], "comm") == "python3"
      and " pid=-1 " not in u[0][2] and " server=127.0.0.53 " in u[0][2],
      "query of another user via the local resolver: EventID 22, DET-088, its process"),
     (bool(g) and " status=NOERROR " in g[0][2] and val(g[0][2], "results") != "" and " pid=-1 " not in g[0][2],
      "getent lookup: answer addresses and the process"),
     (bool(w) and " type=TXT " in w[0][2] and val(w[0][2], "comm") == "python3", "name with a space and a quote: written as hex, read back"),
     (bool(t) and " status=TIMEOUT " in t[0][2] and val(t[0][2], "comm") == "python3", "no answer: status=TIMEOUT with the process"),
     (not any("systemd-resolved" in x[2] for x in got), "the resolver forwarding a query is not recorded"),
     (any(" status=MALFORMED " in x[2] and val(x[2], "name") == tag + "-raw" and val(x[2], "comm") == "python3" for x in got),
      "a packet to port 53 without a question: status=MALFORMED, its bytes as the name, the process")]
for ok, x in r:
    print(("PASS" if ok else "FAIL") + "  #75 " + x)
sys.exit(sum(1 for ok, _ in r if not ok))' "$CAP/EVENT-test75.json" "$tag"
        tally 75 6; }
