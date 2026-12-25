# shellcheck shell=sh
# Tests 111-115: what is done to stay unseen (ATT&CK TA0005), DET-156 to DET-182, with a program of our own (tests/acceptance/stealth.c),
# a script of our own (stealth.py) and renamed copies of installed programs. Sourced by tests/acceptance/run.sh (uses its helpers and
# counters, and corr_start, corr_check of correlated.sh, packaged_script, dir_main of discovery.sh, coll_cat of collect.sh); not run on its own.
# Nothing leaves the host.

st_start() { # st_start <N>: sets d (a private directory with the test's program)
  systemctl is-active --quiet auditd-modular-stealthwatch || { echo "SKIP  #$1 stealthwatch not installed"; return 1; }
  command -v cc > /dev/null || { echo "SKIP  #$1 no C compiler"; return 1; }
  corr_start "$1" || return 1
  d=$(mktemp -d "/var/tmp/acc$1.XXXXXX"); chmod 755 "$d"; cp "$REPO/tests/acceptance/stealth.py" "$d/stealth.py"
  cc -O1 -o "$d/tool" "$REPO/tests/acceptance/stealth.c" || { rm -rf "$d"; echo "SKIP  #$1 stealth.c does not compile"; return 1; }
}
st() { way=$1; shift; python3 -I "$d/stealth.py" "$way" "$d" "$@"; }
STL='D = "%s"
def st(e): return e["EVENT"].get("Stealth") or {}
def of(det, *words): return [e for e in evs if det in dets(e) and "stealthwatch " in msg(e) and all(w in json.dumps(st(e)) + msg(e) + json.dumps(e["EVENT"].get("Process") or {}) for w in words)]
def has(g, i, sign, *t): return bool(g) and eid(g[0]) == i and (not sign or sign in st(g[0]).get("Signs", [])) and set(t) <= set(g[0]["EVENT"].get("MITRE", []))
'
st_check() { # st_check <N> <count>: python code from standard input
  # shellcheck disable=SC2059
  { printf "$STL" "$d"; cat; } > "$CAP/.code"; rm -rf "$d"
  corr_check "$1" "$2" < "$CAP/.code"; rm -f "$CAP/.code"; }

# 111: program files: whose content, name and place they have, what they hold, who made them
t111() { st_start 111 || return
  t="$d/tool"; mkdir "$d/bin" "$d/.h" "$d/p"
  gnu=$(command -v gnucat || command -v cat); own=$(basename "$gnu")
  coll_cat "$d/kworker"; cp "$gnu" "$d/$own"; "$d/kworker" /dev/null; "$d/$own" /dev/null; "$gnu" /dev/null
  # the name of an interpreter makes no script of the file that it is given, here one of a package
  mkdir "$d/i"; cp "$gnu" "$d/i/python3"; "$d/i/python3" "$(packaged_script)" > /dev/null
  cp "$t" "$d/p/sshd"; "$d/p/sshd"
  cp "$t" "$d/bin/ls"; PATH="$d/bin:$PATH" "$d/bin/ls" hold 1
  sys="/usr/lib/$TAG"; mkdir "$sys"; cp "$t" "$sys/helper"; "$sys/helper"; rm -rf "$sys"
  rlo=$(printf '%s/invoice\342\200\256fdp.x' "$d"); for f in "$rlo" "$d/notes " "$d/photo.jpg" "$d/.h/x"; do cp "$t" "$f"; "$f"; done
  st variants; for f in bare padded carrier secret upx script; do "$d/$f"; done
  base64 "$t" > "$d/t.b64"; base64 -d "$d/t.b64" > "$d/decoded"; chmod 755 "$d/decoded"; "$d/decoded"
  "$t" drop "$d/dropped" < "$t"; "$d/dropped"; st receive "$d/received"; "$d/received"
  # the same program, hidden in another place after its start; a time stamp of an installed program
  printf 'int main(void){return 7;}' > "$d/m.c"; cc -o "$d/first" "$d/m.c"; "$d/first"; mv "$d/first" "$d/p/second"; "$d/p/second"
  cp "$t" "$d/old"; touch -r /usr/bin/env "$d/old"; "$d/old"
  # through an installed program, and through a renamed copy of it that no package has; the shell itself is no such way
  cp "$t" "$d/plain"; env "$d/plain" hold; cp "$t" "$d/direct"; "$d/direct"
  sleep 6
  st_check 111 23 <<P
OWN, GNU = "$own", "$gnu"
def P1(det, f, sign, *t):
    g = [e for e in of(det, f) if sign in st(e).get("Signs", [])]; report("%s %s" % (det, sign), g, has(g, 166, sign, *t))
P1("DET-157", "/kworker", "renamed_copy", "T1036.003")
P1("DET-157", "/i/python3", "renamed_copy", "T1036.003")
P1("DET-156", D + "/" + OWN, "copy", "T1036.005")
P1("DET-156", "/p/sshd", "installed_name", "T1036.005")
P1("DET-156", "/bin/ls", "first_in_path", "T1574.007")
P1("DET-156", "/helper", "system_directory", "T1036.005")
P1("DET-158", "invoice", "reversed_name", "T1036.002")
P1("DET-158", "notes", "trailing_space", "T1036.006")
P1("DET-158", "photo.jpg", "false_type", "T1036.008")
P1("DET-158", "/.h/x", "hidden_path", "T1564.001")
P1("DET-159", "/bare", "no_sections", "T1027.008")
P1("DET-159", "/padded", "padded", "T1027.001")
P1("DET-159", "/carrier", "embedded", "T1027.009")
P1("DET-159", "/secret", "encrypted_data", "T1027.013")
P1("DET-159", "/upx", "packed", "T1027.002")
P1("DET-159", "/script", "invisible_text", "T1027.018")
P1("DET-160", D + "/decoded", "made_decoded", "T1140")
P1("DET-160", D + "/dropped", "made_dropped", "T1027.009")
P1("DET-160", D + "/received", "made_received", "T1105")
P1("DET-161", "/p/second", "moved_copy", "T1070.010")
P1("DET-022", D + "/old", "borrowed_time", "T1070.006")
P1("DET-162", D + "/plain", "through", "T1218")
bad = [e for e in evs if "stealthwatch PROGRAM" in msg(e) and (st(e).get("File") == GNU or (st(e).get("File") == D + "/direct"))]
report("DET-156 to DET-162 not for an installed program, nor a plain copy of our own", bad, not bad)
P
}

# 112: running processes. Each lives nine seconds; the watcher looks every five
t112() { st_start 112 || return
  t="$d/tool"; "$t" orphan; "$t" ignore 2> /dev/null & "$t" rewrite & "$t" lock "$d/lock" & "$t" memory &
  "$t" quiet 9 &
  # an installed program under the names of others
  # shellcheck disable=SC3044
  bash -c 'exec -a "[kworker/0:1]" bash -c "read -t 9 x < <(sleep 9)" '"$d" &
  cp "$t" "$d/x1"; bash -c 'exec -a sshd "$0" hold 9' "$d/x1" &
  printf 'int amod(void){return 1;}' > "$d/l.c"; cc -shared -fPIC -o "$d/lib.so" "$d/l.c"
  LD_PRELOAD="$d/lib.so" /usr/bin/python3 -I -c 'import time; time.sleep(1)' & LD_PRELOAD="$d/lib.so" "$(command -v gnusleep || command -v sleep)" 9 &
  "$t" delay & dp=$!; sp=$(st sleeper)
  # typed at the prompt of a shell, in a terminal of its own; hangs up after some seconds. HOME: not into root's own history
  { sleep 2; echo 'sleep 640'; sleep 6; } | HOME="$d" timeout 9 script -qec 'bash --norc -i' /dev/null > /dev/null 2>&1 &
  sleep 16; kill $dp $sp 2> /dev/null
  st_check 112 13 <<'P'
P1 = lambda det, f, sign, *t: report("%s %s" % (det, sign), of(det, f, sign), has(of(det, f, sign), 167, sign, *t))
P1("DET-163", D + "/tool orphan", "orphan", "T1036.009")
P1("DET-165", D + "/tool ignore", "ignores_hangup", "T1564.011")
P1("DET-165", D + "/tool ignore", "ignores_stop", "T1564.011")
P1("DET-164", D + "/tool", "arguments_changed", "T1036.011")
P1("DET-164", D, "kernel_thread", "T1036.011")
P1("DET-164", D + "/x1", "other_program", "T1036.005")
P1("DET-166", D + "/lock", "single_instance", "T1480.002")
P1("DET-168", D + "/tool memory", "memory_code", "T1620")
P1("DET-168", D + "/lib.so", "foreign_library", "T1574.006")
g = of("DET-167", D + "/tool delay"); report("DET-167 delay", g, has(g, 167, "delay", "T1678", "T1497.003") and st(g[0])["Seconds"] == 600)
g = of("DET-167", "stealth.py sleeper"); report("DET-167 a script that lets sleep(1) wait", g, has(g, 167, "delay"))
bad = [e for e in evs if "stealthwatch PROCESS" in msg(e) and "/tool quiet" in json.dumps(e["EVENT"])]; report("DET-163 to DET-168 not for a program that only waits", bad, not bad)
ran = [e for e in evs if eid(e) == 1 and argv(e) == "sleep 640"]; bad = [e for e in of("DET-167") if st(e).get("Seconds") in (639, 640, 641)]
report("DET-167 not for a sleep typed in a shell", bad, bool(ran) and not bad)
P
}

# 113: the state of the host. KERNEL_HOOK and HIDDEN_MODULE need a kernel module of our own: unit tests only (docs/stealth-roadmap.md)
t113() { st_start 113 || return
  "$d/tool" hold 14 & hp=$!
  mount -t tmpfs amod "/proc/$hp" && m=1 || m=""
  head -c 1048576 /dev/zero > "$d/.disk"; lo=$(losetup -f --show "$d/.disk" 2> /dev/null)
  st device 10 232; st device 90 0; cp "$(command -v gnudd || command -v dd)" "$d/kworker"
  disk=$(lsblk -dnpo NAME,TYPE | awk '$2 == "disk" && $1 !~ /zram|loop/ { print $1; exit }')
  [ -z "$disk" ] || st disk "$disk"
  sleep 12; [ -z "$m" ] || umount "/proc/$hp"; [ -z "$lo" ] || losetup -d "$lo"
  sleep 5
  st_check 113 5 <<P
M, LO, DISK, PID = "$m", "$lo", "$disk", "$hp"
g = of("DET-170", "PROCESS_COVERED", "target_pid=" + PID); report("DET-170 mount over /proc/PID", g, not M or has(g, 168, "", "T1564.013"))
g = of("DET-170", D + "/.disk"); report("DET-170 file used as a disk", g, not LO or has(g, 168, "", "T1564.005") and st(g[0])["Hidden"] == "yes")
g = of("DET-171", " device "); report("DET-171 virtual machine device under another name", g, has(g, 168, "", "T1564.006"))
g = of("DET-172", "FIRMWARE_OPEN"); report("DET-172 firmware flash device", g, has(g, 168, "", "T1542"))
g = of("DET-172", "DISK_WRITE"); report("DET-172 disk opened for writing", g, not DISK or has(g, 168, "", "T1542.003"))
P
}

# 114: accounts, services, packets. A watcher in a mount namespace of its own sees an account file of the test: that of the host stays
t114() { st_start 114 || return
  sed '$a\' /etc/passwd > "$d/passwd"; mkdir "$d/greeter"
  { echo "toor$$:x:0:0::/root:/usr/sbin/nologin"; echo "rooot:x:61001:61001::/nonexistent:/bin/sh"; echo "helper$$:x:61002:61002::/nonexistent:/bin/sh"; } >> "$d/passwd"
  unit=/run/systemd/system/systemd-journa1d.service
  [ -e "$unit" ] || printf '[Unit]\nDescription=acceptance test\n[Service]\nExecStart=%s/tool\n' "$d" > "$unit"
  nice="/run/systemd/system/$TAG.service"; printf '[Unit]\nDescription=%s\n[Service]\nExecStart=%s/tool\n' "$TAG" "$d" > "$nice"
  systemctl stop auditd-modular-stealthwatch
  # shellcheck disable=SC2016
  unshare -m sh -c 'mount --bind "$1/passwd" /etc/passwd && exec /usr/local/sbin/auditd-modular-stealthwatch' x "$d" > "$d/log" & sw=$!
  sleep 3
  st listen packet & a=$!; st listen raw & b=$!
  st knock 7001,8002,9003 0; st knock "$(seq -s, 20001 20030)" 0
  wait $a $b; kill $sw; wait $sw 2> /dev/null; rm -f "$unit" "$nice"
  systemctl start auditd-modular-stealthwatch; sleep 5
  st_check 114 8 <<P
N, TAGU = "$$", "$TAG"
g = of("DET-173", "toor" + N); report("DET-173 second account with uid 0", g, has(g, 169, "second_root", "T1036.010"))
g = of("DET-173", "rooot"); report("DET-173 account with a name like another", g, has(g, 169, "look_alike", "T1036.010") and st(g[0])["Like"] == "root")
g = of("DET-173", "helper" + N); report("DET-173 not for an ordinary account", g, not g)
g = of("DET-174", "systemd-journa1d"); report("DET-174 service with a name like another", g, has(g, 169, "look_alike", "T1036.004") and st(g[0])["Like"] == "systemd-journald")
g = of("DET-174", TAGU); report("DET-174 not for an ordinary service", g, not g)
g = of("DET-175", "PACKET_LISTENER", " packet"); h = of("DET-175", "PACKET_LISTENER", " raw"); report("DET-175 listeners without a port", g + h, has(g, 170, "", "T1205.002") and has(h, 170, "", "T1205.002"))
g = of("DET-175", "ports=7001,8002,9003"); report("DET-175 knocks, then a connection", g, has(g, 170, "", "T1205.001"))
g = of("DET-175", "20001"); report("DET-175 not for a port scan", g, not g)
P
}

# 115: traces removed, an application changed, logins, a program that traces itself, a security program that crashes
t115() { st_start 115 || return
  c="/etc/cron.d/$TAG"; echo "# $TAG" > "$c"; st remove "$c"
  # the rules of the generator, for files of the test (first in the list, as in test 110)
  eval "$(sed -n '/^conns() {/,/^}/p; /^mailbox() {/,/^}/p' "$REPO/scripts/gen-host-rules.sh")"
  mkdir "$d/mail" "$d/app"; printf 'a\nb\n' > "$d/known_hosts"; echo x > "$d/mail/1"; echo x > "$d/mail/2"; echo x > "$d/app/app.asar"
  { conns "$d/known_hosts" /usr/bin/ssh; mailbox "$d/mail"; echo "-a always,exit -F arch=b64 -F path=$d/app/app.asar -F perm=wa -F exe!=/usr/bin/dpkg -k tactic_evasion_electron"; } > "$d/rules"
  # shellcheck disable=SC2086
  sed 's/^-a /-A /' "$d/rules" | while read -r r; do auditctl $r; done
  st append "$d/known_hosts"; sleep 1; st rewrite "$d/known_hosts"; st remove "$d/mail/1"; : > "$d/mail/2"
  systemd-run -q --wait python3 -I "$d/stealth.py" append "$d" "$d/mail/3" > /dev/null 2>&1
  python3 -I -c 'import sys; open(sys.argv[1], "r+").write("y")' "$d/app/app.asar"
  # shellcheck disable=SC2086
  sed 's/^-a /-d /' "$d/rules" | while read -r r; do auditctl $r; done
  fw=""; [ -d /usr/lib/firmware ] && { fw="/usr/lib/firmware/$TAG"; echo x > "$fw"; rm -f "$fw"; }
  st login; "$d/tool" traced
  # the same by a script, behind an option whose value is a file of a package
  echo 'import ctypes; ctypes.CDLL(None).ptrace(0, 0, None, None)' > "$d/traced.py"; python3 -X /usr/bin/zgrep "$d/traced.py"
  # beside a script of a package (PYTHONPATH), and in a directory that a package has in its list
  mkdir "$d/e"; cp "$d/traced.py" "$d/e/sitecustomize.py"; PYTHONPATH="$d/e" python3 "$(packaged_script)" -e /dev/null "$TAG-115env"
  dir_main "$d/traced.py" "$TAG-115dir"
  # what Java runs: only the arguments and the environment say it. (A program of our own with the name: Java itself has no way to ask for this)
  cp "$d/tool" "$d/java"; : > "$d/x.jar"; (cd "$d" && ./java -Dx=/usr/bin/env -jar x.jar "$TAG-115jar")
  JAVA_TOOL_OPTIONS="-Xmx64m '-javaagent:$d/an agent.jar'" "$d/java" -jar "$d/x.jar" "$TAG-115agent"
  # a second Laurel, waiting for a pipe, ends as after a failed check of its own (abort(3)); SIGSEGV from outside it survives once
  mkfifo "$d/f"; (exec /usr/local/sbin/laurel -c "$d/f") & cp=$!; sleep 1; kill -ABRT $cp; wait $cp 2> /dev/null
  sleep 6
  st_check 115 16 <<P
FW, TAGC = "$fw", "$TAG"
key = lambda k, w: [e for e in evs if k in dets(e) and w in json.dumps(e)]
mit = lambda g, t: bool(g) and t in g[0]["EVENT"].get("MITRE", [])
g = key("DET-176", TAGC); report("DET-176 cron file removed by a program of our own", g, mit(g, "T1070.009") and "DET-016" in dets(g[0]))
g = key("DET-177", D + "/known_hosts"); report("DET-177 list of known hosts rewritten", g, mit(g, "T1070.007"))
bad = [e for e in g if " append " in json.dumps(e)]; report("DET-177 not for a line added", bad, not bad)
g = key("DET-178", D + "/mail/1"); report("DET-178 mail deleted", g, mit(g, "T1070.008"))
g = key("DET-178", D + "/mail/2"); report("DET-178 mailbox emptied", g, mit(g, "T1070.008"))
g = key("DET-178", D + "/mail/3"); report("DET-178 not for a service that delivers", g, not g)
g = key("DET-179", D + "/app"); report("DET-179 code of an Electron application changed", g, mit(g, "T1218.015"))
g = key("DET-172", FW) if FW else []; report("DET-172 firmware file changed", g, not FW or mit(g, "T1542.002"))
lg = lambda a: [e for e in evs if "DET-180" in dets(e) and a in json.dumps(e)]
report("DET-180 root with a password, a service's account", lg("192.0.2.51") + lg("192.0.2.52"), mit(lg("192.0.2.51"), "T1078.001") and mit(lg("192.0.2.52"), "T1078.001") and not lg("192.0.2.53"))
g = key("DET-181", D + "/tool"); report("DET-181 program that traces itself", g, mit(g, "T1622"))
g = key("DET-181", D + "/traced.py"); report("DET-181 script behind -X and a file of a package", g, bool(g) and g[0]["EVENT"]["Program"]["Path"] == D + "/traced.py")
g = key("DET-181", TAGC + "-115env"); report("DET-181 module of PYTHONPATH beside a script of a package", g, bool(g) and g[0]["EVENT"]["Program"].get("Preload") is True)
import os.path
g = key("DET-181", TAGC + "-115dir"); report("DET-181 a directory in the place of the script", g, os.path.exists("/var/tmp/__main__.py") or bool(g) and g[0]["EVENT"]["Program"]["Path"] == "/var/tmp")
for w, beside in (("jar", None), ("agent", True)):
    g = key("DET-181", TAGC + "-115" + w); report("DET-181 Java and its %s" % w, g, bool(g) and g[0]["EVENT"]["Program"]["Path"] == D + "/x.jar" and g[0]["EVENT"]["Program"].get("Preload") is beside)
g = key("DET-182", "/usr/local/sbin/laurel"); report("DET-182 security program crashed", g, mit(g, "T1211"))
P
}
