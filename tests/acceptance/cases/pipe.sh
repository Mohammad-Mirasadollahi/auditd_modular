# shellcheck shell=sh
# Test 77: named pipe opened (DET-090, EventID 18); anonymous pipes reopened by name are left out.
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
t77() { elog=/var/log/auditd-modular/audit.log
        [ -f "$elog" ] && systemctl is-active --quiet auditd-modular-enrich || { echo "SKIP  #77 enricher not installed"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test77.json"
        f=/tmp/$TAG-t77; mkfifo "$f"
        # reader (read-only open: the skip rules' gate must keep it) and writer (O_WRONLY|O_CREAT|O_TRUNC in /tmp:
        # module 25 comes before module 36, so the FIFO keeps the pipe key)
        timeout 10 cat "$f" > /dev/null & rp=$!
        sleep 1; echo x > "$f"; wait "$rp"
        # O_PATH only resolves the name (no end of the pipe is opened): not recorded
        op=$(python3 -I -c 'import os, sys; os.close(os.open(sys.argv[1], os.O_PATH)); print(os.getpid())' "$f")
        rm -f "$f"
        # anonymous pipes reopened by name: /dev/fd/63 (process substitution) and /dev/stdin
        bash -c 'cat <(echo x) > /dev/null; echo x | cat /dev/stdin > /dev/null'
        sleep 4
        newlines "$elog" "$ei" "$es" | pyc python3 -I -c '
import json, sys
cap, f, op = sys.argv[1], sys.argv[2], int(sys.argv[3])
mine, anon = [], []
for ln in sys.stdin:
    if "tactic_execution_pipe_open" not in ln:
        continue
    e = json.loads(ln)
    if (e.get("SYSCALL") or {}).get("key") != "tactic_execution_pipe_open":   # not a USER record naming the key
        continue
    names = [p.get("name", "") for p in e.get("PATH", [])]
    if f in names:
        mine.append(e); open(cap, "a").write(ln)
    elif any(n.startswith(("/dev/fd/", "/proc/", "/dev/std")) for n in names):
        anon.append(e)
opath = [e for e in mine if e["SYSCALL"].get("pid") == op]
mine = [e for e in mine if e["SYSCALL"].get("pid") != op]
flags = lambda e: int(e["SYSCALL"]["ARGV"][1 if e["SYSCALL"]["SYSCALL"] == "open" else 2], 16)
rd = [e for e in mine if flags(e) & 3 == 0]
wr = [e for e in mine if flags(e) & 3 == 1]
ok18 = lambda l: len(l) == 1 and l[0]["EVENT"]["EventID"] == 18 and l[0]["EVENT"].get("DET") == ["DET-090"]
r = [(ok18(rd) and rd[0]["SYSCALL"].get("comm") == "cat", "reader (read-only open): EventID 18, DET-090"),
     (ok18(wr), "writer (O_WRONLY|O_CREAT in /tmp): EventID 18, DET-090, not the file drop rule"),
     (mine and all(e["EVENT"].get("MITRE") == ["T1559"] for e in mine), "MITRE T1559"),
     (not anon, "anonymous pipes reopened through /dev/fd or /dev/stdin not recorded (%d)" % len(anon)),
     (not opath, "an O_PATH open of the FIFO is not recorded (%d)" % len(opath))]
for ok, x in r:
    print(("PASS" if ok else "FAIL") + "  #77 " + x)
sys.exit(sum(1 for ok, _ in r if not ok))' "$CAP/EVENT-test77.json" "$f" "${op:-0}"
        tally 77 5; }
