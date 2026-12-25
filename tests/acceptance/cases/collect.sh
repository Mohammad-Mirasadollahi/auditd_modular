# shellcheck shell=sh
# Tests 107-110: data gathered on the host (ATT&CK TA0009), DET-135 to DET-155, with programs of our own (tests/acceptance/collect.py)
# and renamed copies of the usual ones. Sourced by tests/acceptance/run.sh (uses its helpers and counters, and corr_start, corr_check
# of correlated.sh); not run on its own. Everything read is made by the test; nothing leaves the host.

coll_start() { # coll_start <N>: sets d (a private directory with a copy of collect.py)
  systemctl is-active --quiet auditd-modular-collectwatch || { echo "SKIP  #$1 collectwatch not installed"; return 1; }
  corr_start "$1" || return 1
  d=$(mktemp -d "/var/tmp/acc$1.XXXXXX"); cp "$REPO/tests/acceptance/collect.py" "$d/collect.py"
}
# a renamed copy of cat: the one of GNU, because the coreutils of Ubuntu 26.04 are one program that goes by its name
coll_cat() { cp "$(command -v gnucat || command -v cat)" "$1"; }
coll() { python3 -I "$d/collect.py" "$1" "$d" ${2:+"$2"}; }
coll_data() { rm -rf "$d/data"; coll data "${1:-}"; [ -z "${2:-}" ] || head -c "$2" /dev/urandom > "$d/data/r"; sleep 1.2; }
COLL='D = "%s"
def cmd(e): return (e["EVENT"].get("Process") or {}).get("CommandLine") or ""
def col(e): return e["EVENT"].get("Collection") or {}
def co(det, *words): return [e for e in evs if det in dets(e) and "collectwatch " in msg(e) and D in cmd(e) + msg(e) + str(col(e)) and all(w in cmd(e) for w in words)]
def mitre(g): return g[0]["EVENT"].get("MITRE", []) if g else []
'
coll_check() { # coll_check <N> <count>: python code from standard input
  # shellcheck disable=SC2059
  { printf "$COLL" "$d"; cat; } > "$CAP/.code"; rm -rf "$d"
  corr_check "$1" "$2" < "$CAP/.code"; rm -f "$CAP/.code"; }

# 107: devices, the terminal of another session, a password prompt, a hook, the display and sound servers
t107() { coll_start 107 || return
  # a device with letter keys, or none on this host
  kb=$(for e in /sys/class/input/event*; do awk '{exit !(length($NF) >= 8)}' "$e/device/capabilities/key" 2>/dev/null && echo "/dev/input/${e##*/}"; done | head -n 1)
  py=$(python3 -I -c 'import os, sys; print(os.path.realpath(sys.executable))')
  coll_cat "$d/kworker"
  for x in /dev/vcs1 /dev/fb0 $kb; do [ -c "$x" ] && coll device "$x"; done
  if [ -n "$kb" ]; then coll node "$kb"; timeout 1 "$py" -I -c 'import sys; open(sys.argv[1], "rb").read(1)' "$kb" "$d/inline"; timeout 1 "$d/kworker" "$kb" > /dev/null; fi
  coll terminal > /dev/null; script -qec "true $d/own" /dev/null < /dev/null > /dev/null
  coll prompt; coll hook "$(command -v bash)"
  coll server .X11-unix/X9 & a=$!; coll server pulse/native & b=$!; wait $a $b
  sleep 6
  coll_check 107 11 <<P
KB, VCS, FB = "$kb", "$(ls /dev/vcs1 2>/dev/null)", "$(ls /dev/fb0 2>/dev/null)"
P1 = lambda g, *t: bool(g) and eid(g[0]) == 160 and mitre(g) == list(t)
g = co("DET-135", "device", KB); report("DET-135 keyboard read by a program of our own", g, not KB or P1(g, "T1056.001"))
g = co("DET-135", " node "); report("DET-135 the same device under another name", g, not KB or P1(g, "T1056.001"))
g = co("DET-135", "/inline"); report("DET-135 inline code", g, not KB or P1(g, "T1056.001"))
g = co("DET-135", "/kworker"); report("DET-135 renamed copy of cat", g, not KB or P1(g, "T1056.001") and g[0]["EVENT"]["Program"]["Path"].endswith("/kworker"))
g = co("DET-136", " device ", "/dev/pts/"); report("DET-136 terminal of another session", g, P1(g, "T1056.001"))
g = co("DET-136", "/own") + co("DET-136", " terminal "); report("DET-136 not for the maker of the terminal", [], not g)
g = co("DET-137", "/dev/vcs1"); h = co("DET-137", "/dev/fb0"); report("DET-137 console text and framebuffer", g + h, (not VCS or P1(g, "T1113")) and (not FB or P1(h, "T1113")))
g = co("DET-140", "X9"); report("DET-140 display server", g, P1(g, "T1056.001", "T1056.002", "T1113", "T1115") and col(g[0])["What"] == "display")
g = co("DET-140", "pulse"); report("DET-140 sound server", g, P1(g, "T1123"))
g = [e for e in evs if "DET-141" in dets(e) and "getpass" in cmd(e)]; report("DET-141 password prompt", g, bool(g) and eid(g[0]) == 161)
g = co("DET-142", " hook "); report("DET-142 uprobe on bash", g, bool(g) and eid(g[0]) == 161 and mitre(g) == ["T1056.004"] and "bash" in col(g[0])["Object"])
P
}

# 108: many files read. A watcher with two named mounts runs in the place of the installed one: this host has no real share or USB disk
coll_own() { systemctl stop auditd-modular-collectwatch
  /usr/local/sbin/auditd-modular-collectwatch --shares "$d/share" --media "$d/media" > "$d/log" & cw=$!
  sleep 2; }
coll_own_end() { sleep 1.5; kill "$cw"; wait "$cw" 2>/dev/null; systemctl start auditd-modular-collectwatch; }
t108() { coll_start 108 || return
  mkdir "$d/share" "$d/media"
  mount -t tmpfs t "$d/share" && mount -t tmpfs t "$d/media" || { umount "$d/share" 2>/dev/null; rm -rf "$d"; echo "SKIP  #108 no mount"; return; }
  coll_own
  coll_cat "$d/kworker"; cp "$(command -v tar)" "$d/sshd"
  coll_data; coll few; coll again; coll same; coll bulk; coll children
  "$d/sshd" cf - -C "$d" data | wc -c > /dev/null   # tar reads nothing when it writes to /dev/null itself
  python3 -I "$d/collect.py" data "$d/share"; echo x > "$d/media/f"; sleep 1.2
  python3 -I "$d/collect.py" bulk "$d/share"; "$d/kworker" "$d/media/f" > /dev/null
  coll_own_end; umount "$d/share" "$d/media"; sleep 6
  coll_check 108 9 <<'P'
ok = lambda g, *t: bool(g) and eid(g[0]) == 162 and mitre(g) == list(t)
g = co("DET-143", " bulk ", D + " "); g = g or [e for e in co("DET-143", " bulk ") if "/share" not in cmd(e)]; report("DET-143 a program of our own", g, ok(g, "T1005", "T1119") and col(g[0])["Files"] >= 300)
g = co("DET-143", " children "); report("DET-143 one process for each file", g, ok(g, "T1005", "T1119") and col(g[0])["By"] == "children")
g = co("DET-143", "/sshd"); report("DET-143 renamed tar into nothing", g, ok(g, "T1005", "T1119"))
report("DET-143 not for 50 files", [], not co("DET-143", " few "))
report("DET-143 not for one file 1000 times", [], not co("DET-143", " again "))
report("DET-143 not for one file in 400 processes", [], not co("DET-143", " same "))
g = co("DET-144", " bulk ", "/share"); report("DET-144 files of a share", g, ok(g, "T1039") and col(g[0])["What"] == "network")
g = co("DET-145", "/kworker"); report("DET-145 one file of a removable disk", g, ok(g, "T1025"))
report("DET-144 not for local files", [], not [e for e in co("DET-144") if "/share" not in str(col(e))])
P
}

# 109: archives, own ciphers, copies
t109() { coll_start 109 || return
  mkdir "$d/share"; mount -t tmpfs t "$d/share" || { rm -rf "$d"; echo "SKIP  #109 no mount"; return; }
  mkdir "$d/media"; coll_own
  cp "$(command -v tar)" "$d/sshd"; cp "$(command -v gzip)" "$d/kworker"
  coll_data 320 200000; tar cf - -C "$d" data | gzip > "$d/a1"; sleep 1.2
  coll_data 320 200000; "$d/sshd" cf - -C "$d" data | "$d/kworker" > "$d/a2"; sleep 1.2
  coll_data; coll library "$d/a3"; sleep 1.2
  coll_data 320; shm=$(mktemp /dev/shm/acc109.XXXXXX); coll cipher "$shm"; sleep 1.2; rm -f "$shm"
  coll_data; coll joined "$d/a5"; sleep 1.2
  coll_data; coll copy "$d/copy"; sleep 1.2
  coll_data; cp -r "$d/data" "$d/share/x"; sleep 1.2
  # from a shell of its own: this one has read files in the minute before
  setsid sh -c 'sleep 1; python3 -I "$1/collect.py" download "$1" "$1/dl"' x "$d"
  coll_own_end; umount "$d/share"; sleep 6
  coll_check 109 8 <<'P'
ar = lambda f: [e for e in co("DET-146") if col(e).get("Object", "").endswith(f)]
def ok(g, fmt, *t): return bool(g) and eid(g[0]) == 163 and col(g[0])["Format"] == fmt and set(t) <= set(mitre(g))
g = ar("/a1"); report("DET-146 tar and gzip", g, ok(g, "gzip", "T1560.001", "T1074.001"))
g = ar("/a2"); report("DET-146 renamed tar and gzip", g, ok(g, "gzip", "T1560.002", "T1074.001"))
g = ar("/a3"); report("DET-146 the library of Python", g, ok(g, "gzip", "T1560.002"))
g = [e for e in co("DET-146", " cipher ")]; report("DET-146 own cipher", g, ok(g, "random", "T1560.003"))
g = ar("/a5"); report("DET-146 own code without a known form", g, ok(g, "joined", "T1074.001"))
g = co("DET-147", " copy "); report("DET-147 copies by a program of our own", g, bool(g) and eid(g[0]) == 163 and mitre(g) == ["T1074.001"])
g = [e for e in co("DET-147") if "/share" in cmd(e)]; report("DET-147 copies on a share", g, bool(g) and mitre(g) == ["T1074.002"])
report("DET-146 not for a download", [], not ar("/dl"))
P
}

# 110: false ARP, a DHCP server, a database client; files of databases, Git servers and mailboxes, mail forwarding, names
t110() { coll_start 110 || return
  coll arp 192.0.2.9; coll arp 127.0.0.1; coll dhcp; coll database 5432
  coll server mysqld.sock & srv=$!
  # the rules of the generator, for directories of the test; first in the list, because the gate of 02-skip-unwatched.rules, made at
  # the deployment, does not know them
  eval "$(sed -n '/^real() {/,/^}/p; /^own() {/,/^}/p' "$REPO/scripts/gen-host-rules.sh")"
  chmod 755 "$d"; mkdir "$d/db" "$d/git"; echo x > "$d/db/t"; echo x > "$d/git/t"; chown -R nobody "$d/db" "$d/git"; chmod 755 "$d/db" "$d/git"
  { own "$d/db" tactic_collection_database; own "$d/git" tactic_collection_repository; } > "$d/rules"
  # shellcheck disable=SC2086
  sed "s/^-a /-A /" "$d/rules" | while read -r r; do auditctl $r; done
  coll_cat "$d/kworker"
  "$d/kworker" "$d/db/t" > /dev/null
  python3 -I -c 'import os, sys; os.setuid(int(sys.argv[2])); open(sys.argv[1]).read()' "$d/git/t" "$(id -u nobody)"
  # the service itself: its own user, no session
  systemd-run -q --wait -p User=nobody "$d/kworker" "$d/db/t" "$d/git/t" > /dev/null 2>&1
  # shellcheck disable=SC2086
  sed 's/^-a /-d /' "$d/rules" | while read -r r; do auditctl $r; done
  m=""; if [ -d /var/mail ] && [ ! -L /var/mail ]; then m="/var/mail/$TAG"; echo x > "$m"; "$d/kworker" "$m" > /dev/null; rm -f "$m"; fi
  fw=""; if [ ! -e /root/.forward ]; then fw=/root/.forward; python3 -I -c 'import sys; open(sys.argv[1], "w").close()' "$fw" "$d"; rm -f "$fw"; fi
  # opened for writing, nothing written
  python3 -I -c 'open("/etc/hosts", "r+").close()' "$d"
  wait "$srv"; sleep 6
  coll_check 110 11 <<P
MAIL, FORWARD = "$m", "$fw"
ok = lambda g, i, *t: bool(g) and eid(g[0]) == i and mitre(g) == list(t)
key = lambda k, w: [e for e in evs if k in dets(e) and w in json.dumps(e)]
g = co("DET-148", " arp "); report("DET-148 ARP reply for another host", g, ok(g, 164, "T1557.002") and col(g[0])["Object"] == "192.0.2.9")
report("DET-148 not for an address of this host", [], not [e for e in co("DET-148") if "addr=127" in msg(e)])
g = co("DET-149", " dhcp "); report("DET-149 DHCP server", g, ok(g, 164, "T1557.003"))
g = co("DET-150", "5432"); report("DET-150 database port", g, ok(g, 165, "T1213.006") and col(g[0])["Port"] == 5432)
g = co("DET-150", "mysqld.sock"); report("DET-150 database socket", g, ok(g, 165, "T1213.006"))
g = key("DET-151", D + "/kworker"); report("DET-151 database file, renamed cat", g, bool(g) and mitre(g) == ["T1213.006"])
g = key("DET-152", D + "/git/t"); report("DET-152 repository file, as the service's user in a session", g, bool(g) and mitre(g) == ["T1213"])
g = [e for k in ("DET-151", "DET-152") for e in key(k, D) if (e.get("SYSCALL") or {}).get("AUID") == "unset"]; report("DET-151 not for the service itself", g[:0], not g)
g = key("DET-153", MAIL) if MAIL else []; report("DET-153 mailbox, renamed cat", g, not MAIL or any("kworker" in json.dumps(e) and "T1114" in mitre([e]) for e in g))
g = key("DET-154", FORWARD) if FORWARD else []; report("DET-154 mail forwarding", g, not FORWARD or "T1114.003" in mitre(g))
g = key("DET-155", "/etc/hosts"); report("DET-155 /etc/hosts opened for writing", g, "T1557" in mitre(g))
P
}
