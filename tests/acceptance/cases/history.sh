# shellcheck shell=sh
# Shell history evasion: terminal input with TTY auditing (#85, EventID 134, DET-094/095/096), the history files
# and variables of other programs (#86, DET-060), the shell watcher's lines while the shell is open (#87), what
# a shell does with its history (#100) and changes of the files (#101), both without any usual command (EventID 155).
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

# Changes of the history in the shell's memory (EventID 155), each made without the usual text of the command
t100() { elog=/var/log/auditd-modular/audit.log
        systemctl is-active --quiet auditd-modular-shellwatch 2>/dev/null || { echo "SKIP  #100 shell watcher not running (deploy.sh --history)"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test100.json"
        pids=$(python3 -I "$REPO/tests/acceptance/history_session.py" shells "$TAG") || { echo "FAIL  #100 history_session.py failed"; FAIL=$((FAIL + 1)); return; }
        sleep 5
        newlines "$elog" "$ei" "$es" | pyc python3 -I -c '
import json, sys
cap, tag, pids = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
got = {n: [] for n in pids}
for ln in sys.stdin:
    if "auditd-modular-shellwatch HISTORY" not in ln:
        continue
    e = json.loads(ln)
    h = e.get("EVENT", {}).get("History", {})
    for n, p in pids.items():
        if h.get("ProcessId") == p and e["EVENT"]["EventID"] == 155:
            got[n].append((h["Action"], h.get("Reason"), tuple(e["EVENT"].get("DET", [])), tuple(e["EVENT"].get("MITRE", [])), h))
            open(cap, "a").write(json.dumps(e) + "\n")
P, C = (("DET-095",), ("T1690",)), (("DET-096",), ("T1070.003",))
def one(n, action, reason, det, more=lambda h: True):
    return [x[:4] for x in got[n]] == [(action, reason) + det] and more(got[n][0][4])
res = [
    ("a: an ordinary session, a repeated line and !!: nothing", not got["normal"]),
    ("b: PROMPT_COMMAND with history -a, -c, -r: nothing", not got["prompt"]),
    ("c: input of read -e: nothing", not got["read_e"]),
    ("d: a line after a space: NotKept, Filter", one("space", "NotKept", "Filter", P)),
    ("e: history off through a variable: NotKept, HistoryOff, for each line after it; and NotSaved, Exit",
     sorted(x[:4] for x in got["off"]) == [("NotKept", "HistoryOff") + P] * 2 + [("NotSaved", "Exit") + P]),
    ("f: history cleared through a variable: Cleared", one("clear", "Cleared", None, C)),
    ("g: an entry deleted through a variable: EntryDeleted", one("delete", "EntryDeleted", None, C)),
    ("h: HISTFILE unset through a variable: NotSaved, Exit", one("unset", "NotSaved", "Exit", P, lambda h: h["Lines"] == 3)),
    ("i: HISTFILE set by read: SavedElsewhere, /dev/null", one("null", "SavedElsewhere", None, P, lambda h: h["File"] == "/dev/null")),
    ("j: the shell kills itself: NotSaved, Killed", one("kill", "NotSaved", "Killed", P, lambda h: h["Lines"] == 3)),
    ("k: a renamed copy of bash is watched too: NotKept", any(x[:4] == ("NotKept", "Filter") + P for x in got["copy"])),
]
bad = 0
for n, ok in res:
    print("%s  #100 %s" % ("PASS" if ok else "FAIL", n)); bad += not ok
if bad:
    print("      seen: " + json.dumps({n: [x[:3] for x in v] for n, v in got.items()}))
sys.exit(bad)' "$CAP/EVENT-test100.json" "$TAG" "$pids"
        tally 100 11; }

# What a history file loses, whoever did it and however (EventID 155), and the write itself (DET-060)
t101() { elog=/var/log/auditd-modular/audit.log
        systemctl is-active --quiet auditd-modular-shellwatch 2>/dev/null || { echo "SKIP  #101 shell watcher not running (deploy.sh --history)"; return; }
        for f in .zsh_history .mysql_history .psql_history .python_history; do
          [ ! -e "/root/$f" ] && [ ! -L "/root/$f" ] || { echo "SKIP  #101 /root/$f exists"; return; }; done
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test101.json"
        python3 -I "$REPO/tests/acceptance/history_session.py" files "$TAG" > /dev/null || { echo "FAIL  #101 history_session.py failed"; FAIL=$((FAIL + 1)); return; }
        sleep 5
        newlines "$elog" "$ei" "$es" | pyc python3 -I -c '
import json, sys
cap, tag = sys.argv[1], sys.argv[2]
lost, wrote = {}, {}
for ln in sys.stdin:
    if "\"History\"" not in ln:
        continue
    e = json.loads(ln)
    ev = e.get("EVENT", {})
    h = ev.get("History", {})
    f = h.get("File", "").rsplit("/", 1)[-1]
    if not h.get("File", "").startswith("/root/."):
        continue
    if ev.get("EventID") == 155:
        lost.setdefault(f, []).append((h["Action"], h.get("Removed"), ev))
    elif "SYSCALL" in e:
        wrote.setdefault(f, []).append((h["Action"], e["SYSCALL"]["SYSCALL"], ev))
    open(cap, "a").write(json.dumps(e) + "\n")
C = lambda ev: ev.get("DET") == ["DET-096"] and ev.get("MITRE") == ["T1070.003"]
def is1(f, action, removed, by):
    v = [x for x in lost.get(f, []) if x[0] != "SavedElsewhere"]
    return bool(v) and v[0][0] == action and v[0][1] in (removed if isinstance(removed, tuple) else (removed,)) and C(v[0][2]) and by in v[0][2].get("ChangedBy", {}).get("Image", "")
def wr(f, action, call):
    return any(a == action and c == call and "DET-060" in ev.get("DET", []) for a, c, ev in wrote.get(f, []))
py = [x for x in lost.get(".python_history", [])]
res = [
    ("a: a line overwritten through mmap: LinesRemoved 1, and who opened the file", is1(".zsh_history", "LinesRemoved", 1, "python")
     and wr(".zsh_history", "OpenedForWriting", "openat")),
    ("b: emptied with openat2 (perhaps before the lines of the shell above were seen): Emptied", is1(".mysql_history", "Emptied", (20, 23), "python") and wr(".mysql_history", "OpenedForWriting", "openat2")),
    ("c: deleted by a renamed copy of rm: FileDeleted 20, the copy named", is1(".psql_history", "FileDeleted", 20, tag + "-tidy")
     and wr(".psql_history", "Deleted", "unlinkat")),
    ("d: appended by a script: DET-060, nothing lost", wr(".python_history", "Appended", "openat")
     and not any(a in ("LinesRemoved", "LinesInserted", "Emptied") for a, _, _ in py)),
    ("e: replaced by a link to /dev/null: Linked, DET-095", any(a == "Linked" and ev["History"].get("Target") == "/dev/null"
     and ev.get("DET") == ["DET-095"] for a, _, ev in py) and wr(".python_history", "Linked", "symlink")),
    ("f: a bash that saves its lines is left out, its redirection is not", wr(".psql_history", "Appended", "openat")
     and not any(ev["History"].get("Program") == "/usr/bin/bash" for _, _, ev in wrote.get(".mysql_history", []))),
]
bad = 0
for n, ok in res:
    print("%s  #101 %s" % ("PASS" if ok else "FAIL", n)); bad += not ok
if bad:
    print("      seen: " + json.dumps([{f: [x[:2] for x in v] for f, v in d.items()} for d in (lost, wrote)]))
sys.exit(bad)' "$CAP/EVENT-test101.json" "$TAG"
        tally 101 6; }
