# shellcheck shell=sh
# Shell history evasion: terminal input with TTY auditing (#85, EventID 134, DET-094/095/096), the history files
# and variables of other programs (#86, DET-060), and the shell watcher's lines while the shell is open (#87).
# Part of tests/acceptance/run.sh.

# An interactive bash on a pseudo-terminal, with TTY auditing turned on for it only (as pam_tty_audit does at login):
# a command typed after a space, history turned off and cleared with builtins, Backspace; then the switch records
t85() { elog=/var/log/auditd-modular/audit.log
        [ -f "$elog" ] && systemctl is-active --quiet auditd-modular-enrich || { echo "SKIP  #85 enricher not installed"; return; }
        command -v bash >/dev/null || { echo "SKIP  #85 no bash"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test85.json"
        hp=$(python3 -I "$REPO/tests/acceptance/tty_session.py" " echo $TAG-t85a" "set +o history" "unset HISTFILE" \
             "history -c" "echo /nonexist-$TAG-t85xy\x7f\x7fz" "true $TAG-t85f") || { echo "FAIL  #85 tty_session.py failed"; FAIL=$((FAIL + 1)); return; }
        sleep 3
        newlines "$elog" "$ei" "$es" | pyc python3 -I -c '
import json, sys
cap, tag, hp = sys.argv[1], sys.argv[2], int(sys.argv[3])
tty, sw = [], []
for ln in sys.stdin:
    if "\"TTY\"" in ln and tag in ln:
        tty.append(json.loads(ln))
    elif "\"tty_set\"" in ln:
        e = json.loads(ln)
        if any(r.get("pid") == hp for r in e.get("CONFIG_CHANGE", [])):
            sw.append(e)
res = []
e = tty[0] if len(tty) == 1 else None
res.append(("one event with the typed lines", e is not None))
ev = e["EVENT"] if e else {}
t = ev.get("Terminal", {})
res.append(("a: EventID 134 TerminalInput, DET-094/095/096, T1690 and T1070.003", ev.get("EventID") == 134
            and ev.get("EventName") == "TerminalInput" and {"DET-094", "DET-095", "DET-096"} <= set(ev.get("DET", []))
            and {"T1690", "T1070.003"} <= set(ev.get("MITRE", []))))
lines = t.get("Lines", [])
res.append(("b: the lines, the space kept and Backspace applied", " echo %s-t85a" % tag in lines
            and "echo /nonexist-%s-t85z" % tag in lines and "history -c" in lines and t.get("Program") == "bash"))
found = {(h["Pattern"], h["Line"]) for h in t.get("HistoryEvasion", [])}
want = {("leading_space", " echo %s-t85a" % tag), ("history_off", "set +o history"),
        ("unset_histfile", "unset HISTFILE"), ("history_clear", "history -c")}
res.append(("c: HistoryEvasion: leading space, set +o history, unset HISTFILE, history -c", want <= found))
res.append(("d: no finding for an ordinary line", not any(tag + "-t85f" in l or "nonexist" in l for _, l in found)))
on = [x for x in sw if any(r.get("new-enabled") == 1 for r in x["CONFIG_CHANGE"])]
off = [x for x in sw if any(r.get("new-enabled") == 0 for r in x["CONFIG_CHANGE"])]
res.append(("e: TTY auditing turned on: DET-094, not the tampering alert DET-078", len(on) == 1
            and on[0]["EVENT"].get("DET") == ["DET-094"] and not on[0]["EVENT"].get("MITRE")))
res.append(("f: turned off: DET-078, T1685.004", len(off) == 1 and "DET-078" in off[0]["EVENT"].get("DET", [])
            and "T1685.004" in off[0]["EVENT"].get("MITRE", [])))
for x in tty + sw:
    open(cap, "a").write(json.dumps(x) + "\n")
bad = 0
for n, ok in res:
    print("%s  #85 %s" % ("PASS" if ok else "FAIL", n)); bad += not ok
sys.exit(bad)' "$CAP/EVENT-test85.json" "$TAG" "$hp"
        tally 85 7; }

# History file of another program (Python's, root's: module 26) linked and the link removed, as #45 does for bash's;
# and a program's history variable in an exec event's ENV (Laurel execve-env)
t86() { h=/root/.python_history; made=0
        [ -e "$h" ] || { : > "$h"; made=1; }
        ln "$h" "/root/.$TAG-t86a"; rm -f "/root/.$TAG-t86a"
        [ "$made" -eq 1 ] && rm -f "$h"
        check 86 DET-060 tactic_evasion_history "$TAG-t86a"
        MYSQL_HISTFILE="/dev/null-$TAG-t86b" /bin/sleep 0.5; check 86 DET-060 tactic_execution "null-$TAG-t86b"; }

# The shell watcher (deploy.sh --tty-audit root): lines of an interactive bash reported while the shell is still open
t87() { elog=/var/log/auditd-modular/audit.log
        systemctl is-active --quiet auditd-modular-shellwatch 2>/dev/null || { echo "SKIP  #87 shell watcher not running (deploy.sh --tty-audit root)"; return; }
        grep -Eq '^USERS=(.*,)?(root|\*)(,.*)?$' /etc/auditd-modular/shellwatch.conf 2>/dev/null || { echo "SKIP  #87 the shell watcher does not watch root"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test87.json"
        python3 -I "$REPO/tests/acceptance/tty_session.py" --no-switch --hold 15 " echo $TAG-t87a" "history -c # $TAG-t87b" \
                "echo $TAG-t87xy\x7f\x7fz" > /dev/null 2>&1 &
        sp=$!
        sleep 5
        open=0; kill -0 "$sp" 2>/dev/null && open=1
        newlines "$elog" "$ei" "$es" | pyc python3 -I -c '
import json, sys
cap, tag, still_open = sys.argv[1], sys.argv[2], sys.argv[3] == "1"
evs = []
for ln in sys.stdin:
    if "auditd-modular-shellwatch LINE" not in ln:
        continue
    e = json.loads(ln)
    u = e.get("USER")
    if isinstance(u, dict) and str(u.get("msg", "")).startswith("auditd-modular-shellwatch LINE"):
        t = e["EVENT"].get("Terminal", {})
        if any(tag in l for l in t.get("Lines", [])):
            evs.append(e)
def by(text):
    return [e for e in evs if text in e["EVENT"]["Terminal"]["Lines"]]
def pats(e):
    return [h["Pattern"] for h in e["EVENT"]["Terminal"].get("HistoryEvasion", [])]
a, b, c = by(" echo %s-t87a" % tag), by("history -c # %s-t87b" % tag), by("echo %s-t87z" % tag)
res = [
    ("a: a line typed after a space, reported while the shell is open: 134, DET-094 and DET-095, T1690", still_open and len(a) == 1
     and a[0]["EVENT"]["EventID"] == 134 and {"DET-094", "DET-095"} <= set(a[0]["EVENT"]["DET"]) and "T1690" in a[0]["EVENT"]["MITRE"]
     and a[0]["EVENT"]["Terminal"]["Source"] == "shellwatch" and pats(a[0]) == ["leading_space"]),
    ("b: history -c: DET-096, T1070.003", len(b) == 1 and "DET-096" in b[0]["EVENT"]["DET"] and "T1070.003" in b[0]["EVENT"]["MITRE"]
     and pats(b[0]) == ["history_clear"]),
    ("c: an ordinary line, Backspace applied by bash: DET-094 only", len(c) == 1 and c[0]["EVENT"]["DET"] == ["DET-094"] and not pats(c[0])),
    ("d: the user and terminal of the shell", bool(a) and a[0]["EVENT"]["Terminal"].get("User") == "root"
     and a[0]["EVENT"]["Terminal"].get("Terminal", "").startswith("pts/")),
]
for e in evs:
    open(cap, "a").write(json.dumps(e) + "\n")
bad = 0
for n, ok in res:
    print("%s  #87 %s" % ("PASS" if ok else "FAIL", n)); bad += not ok
sys.exit(bad)' "$CAP/EVENT-test87.json" "$TAG" "$open"
        tally 87 4
        wait "$sp" 2>/dev/null; }
