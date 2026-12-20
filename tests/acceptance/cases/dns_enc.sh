# shellcheck shell=sh
# Test 83: encrypted DNS (DET-092 port 853, DET-093 public resolver on 443), EventID 3 from a connect.
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
# A program makes non-blocking connects (nothing is sent that matters: the SYN of a connect) to: a documentation address on
# port 853 (DET-092), a public resolver address on 443 (DET-093), the same resolver on 80 and the documentation address on 443 (neither).
t83() { elog=/var/log/auditd-modular/audit.log
        [ -f "$elog" ] && systemctl is-active --quiet auditd-modular-enrich || { echo "SKIP  #83 enricher not installed"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test83.json"
        python3 -I -c '
import socket
for ip, port in (("192.0.2.83", 853), ("1.1.1.1", 443), ("1.1.1.1", 80), ("192.0.2.83", 443)):
    s = socket.socket(); s.setblocking(False)
    try: s.connect((ip, port))
    except OSError: pass
    s.close()' &
        pp=$!; wait "$pp"; sleep 3
        newlines "$elog" "$ei" "$es" | pyc python3 -I -c '
import json, sys
cap, pid = sys.argv[1], int(sys.argv[2]); got = {}
for ln in sys.stdin:
    if "\"connect\"" not in ln:
        continue
    e = json.loads(ln)
    if (e.get("SYSCALL") or {}).get("pid") != pid:
        continue
    n = (e.get("EVENT") or {}).get("Network") or {}
    got[(n.get("DestinationIp"), n.get("DestinationPort"))] = e; open(cap, "a").write(ln)
def det(k):
    e = got.get(k); return None if e is None else (e["EVENT"]["EventID"], e["EVENT"].get("DET"), e["EVENT"].get("MITRE"))
r = [(det(("192.0.2.83", 853)) is not None and "DET-092" in det(("192.0.2.83", 853))[1] and det(("192.0.2.83", 853))[0] == 3
      and "T1071.004" in det(("192.0.2.83", 853))[2], "port 853: EventID 3, DET-092, T1071.004"),
     (det(("1.1.1.1", 443)) is not None and "DET-093" in det(("1.1.1.1", 443))[1], "public resolver on 443: DET-093"),
     (det(("1.1.1.1", 80)) is not None and "DET-093" not in det(("1.1.1.1", 80))[1] and "DET-092" not in det(("1.1.1.1", 80))[1],
      "the same resolver on port 80: neither"),
     (det(("192.0.2.83", 443)) is not None and not {"DET-092", "DET-093"} & set(det(("192.0.2.83", 443))[1]), "another address on 443: neither")]
for ok, t in r:
    print(("PASS" if ok else "FAIL") + "  #83 " + t)
sys.exit(sum(1 for ok, _ in r if not ok))' "$CAP/EVENT-test83.json" "$pp"
        tally 83 4; }
