# shellcheck shell=sh
# Test 71: inbound connections (DET-082) from the process watcher, with the process that holds the socket.
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
# ---- Inbound connections (DET-082): the process watcher reads the kernel's socket diagnostics once a second.
t71() { elog=/var/log/auditd-modular/audit.log
        [ -f "$elog" ] && systemctl is-active --quiet auditd-modular-procwatch || { echo "SKIP  #71 enricher or process watcher not installed"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test71.json"
        python3 -I -c '
import socket, time
srv = []
# 48733: a dual-stack listener ([::], IPV6_V6ONLY off) with an IPv4 client
for fam, addr, port, to in ((socket.AF_INET, "127.0.0.1", 48731, "127.0.0.1"), (socket.AF_INET6, "::1", 48732, "::1"),
                            (socket.AF_INET6, "::", 48733, "127.0.0.1")):
    s = socket.socket(fam); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if fam == socket.AF_INET6: s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, addr != "::")
    s.bind((addr, port)); s.listen(5); srv.append((s, to, port))
keep = []
for s, to, port in srv:
    c = socket.create_connection((to, port)); a, _ = s.accept(); keep += [c, a]
time.sleep(3.5)   # the watcher looks once a second
' &
        pp=$!; wait "$pp"
        sleep 3
        newlines "$elog" "$ei" "$es" | pyc python3 -I -c '
import json, sys
cap = sys.argv[1]; got = {}
for ln in sys.stdin:
    if "auditd-modular-connwatch" not in ln:
        continue
    e = json.loads(ln); m = (e.get("USER") or {}).get("msg") or ""
    if isinstance(m, dict): m = m.get("text", "")
    kv = dict(x.split("=", 1) for x in m.split()[2:] if "=" in x)
    if kv.get("lport") in ("48731", "48732", "48733"):
        got[kv["lport"]] = (e["EVENT"]["EventID"], e["EVENT"].get("DET"), kv)
        open(cap, "a").write(ln)
r = [("48731" in got and got["48731"][0] == 3 and got["48731"][1] == ["DET-082"] and got["48731"][2]["raddr"] == "127.0.0.1",
      "IPv4 connection to a listening port: EventID 3, DET-082, peer address"),
     ("48732" in got and got["48732"][0] == 3 and got["48732"][2]["raddr"] == "::1", "IPv6 connection: EventID 3, peer ::1"),
     ("48733" in got and got["48733"][2]["raddr"] == "127.0.0.1",
      "IPv4 client of a dual-stack listener: peer written as IPv4 (not ::ffff:127.0.0.1)"),
     (all(v[2]["rport"] not in ("48731", "48732", "48733") for v in got.values()),
      "only the accepted side is recorded (the client socket is on an ephemeral port)"),
     (len(got) == 3 and all(v[2].get("pid") == sys.argv[2] and v[2].get("comm", "").strip("\"").startswith("python")
                            and "python" in v[2].get("exe", "") for v in got.values()),
      "the process that holds the accepted socket: pid, comm and exe in the record")]
for ok, t in r:
    print(("PASS" if ok else "FAIL") + "  #71 " + t)
sys.exit(sum(1 for ok, _ in r if not ok))' "$CAP/EVENT-test71.json" "$pp"
        tally 71 5; }
