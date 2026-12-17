# shellcheck shell=sh
# Test 80: a program started by a web service (DET-091, EventID 1).
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
# (a) a service run as www-data (systemd-run: auid unset, like a web server's children) starts a shell;
# (b) the same as root: no DET-091; (c) a program named like a PHP-FPM server (a copy of dash, removed afterwards)
# starts a program: that program carries Laurel's label web_server and has DET-091, the server's own start has not.
t80() { elog=/var/log/auditd-modular/audit.log
        [ -f "$elog" ] && systemctl is-active --quiet auditd-modular-enrich || { echo "SKIP  #80 enricher not installed"; return; }
        id www-data >/dev/null 2>&1 && command -v systemd-run >/dev/null || { echo "SKIP  #80 no www-data user or systemd-run"; return; }
        grep -q "web_server" /etc/laurel/config.toml || { echo "SKIP  #80 Laurel's web_server label is not installed (deploy.sh --laurel)"; return; }
        fake=/usr/sbin/php-fpm9.9; [ -e "$fake" ] && { echo "SKIP  #80 $fake exists"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test80.json"
        systemd-run --quiet --wait --collect -p User=www-data /bin/sh -c ": $TAG-t80a" >/dev/null 2>&1
        systemd-run --quiet --wait --collect /bin/sh -c ": $TAG-t80b" >/dev/null 2>&1
        cp /usr/bin/dash "$fake"; "$fake" -c "/bin/true $TAG-t80c"; rm -f "$fake"
        sleep 2
        newlines "$elog" "$ei" "$es" | pyc python3 -I -c '
import json, sys
cap, tag = sys.argv[1], sys.argv[2]
evs = []
for ln in sys.stdin:
    if tag in ln and "\"EXECVE\"" in ln:
        e = json.loads(ln)
        if tag in (e.get("EXECVE") or {}).get("ARGV_STR", ""):
            evs.append(e)
def pick(t, exe_end):
    return [e for e in evs if tag + t in e["EXECVE"]["ARGV_STR"] and e["SYSCALL"]["exe"].endswith(exe_end)]
def dets(e):
    return e["EVENT"].get("DET", [])
res = []
a = pick("-t80a", "/dash")
res.append(("a: shell of www-data (auid unset)", bool(a) and all("DET-091" in dets(e) and "DET-001" in dets(e) and e["EVENT"]["EventID"] == 1
            and "T1505.003" in e["EVENT"]["MITRE"] and e["SYSCALL"]["AUID"] == "unset" and e["SYSCALL"]["UID"] == "www-data" for e in a)))
b = pick("-t80b", "/dash")
res.append(("b: the same as root: no DET-091", bool(b) and all("DET-091" not in dets(e) for e in b)))
c = [e for e in evs if e["EXECVE"]["ARGV_STR"].startswith("/bin/true ") and tag + "-t80c" in e["EXECVE"]["ARGV_STR"]]
res.append(("c: program started by a PHP-FPM server: label web_server, DET-091", bool(c) and all("web_server" in e["SYSCALL"].get("LABELS", [])
            and "DET-091" in dets(e) for e in c)))
s = pick("-t80c", "/php-fpm9.9")
res.append(("d: the server own start: no DET-091", bool(s) and all("DET-091" not in dets(e) for e in s)))
for e in a + b + c + s:
    open(cap, "a").write(json.dumps(e) + "\n")
bad = 0
for n, ok in res:
    print("%s  #80 %s" % ("PASS" if ok else "FAIL", n)); bad += not ok
sys.exit(bad)' "$CAP/EVENT-test80.json" "$TAG"
        tally 80 4; }
