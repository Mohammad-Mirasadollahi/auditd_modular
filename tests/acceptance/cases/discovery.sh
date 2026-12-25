# shellcheck shell=sh
# Tests 94-99: discovery (ATT&CK TA0007), DET-118 to DET-131.
# Sourced by tests/acceptance/run.sh (uses its helpers and counters, and corr_start, corr_check of correlated.sh); not run on
# its own. Nothing leaves the host: the scan goes to loopback-like addresses of a route that is refused locally.

# 94: commands with their technique
t94() { corr_start 94 || return
  python3 -I -c '
import subprocess, sys
for c in (["uname", "-a"], ["cat", "/etc/passwd"], ["find", "/etc", "-maxdepth", "0", "-perm", "-4000"], ["ip", "neigh"], ["grep", "-c", "falcond", "/dev/null"],
          ["ls", "/tmp"], ["env", "TAG=" + sys.argv[1], "true"], ["lsmod"], ["sh", "-c", "which " + "gcc " * 11]):
    subprocess.run(c, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)' "$TAG"
  # a program of no package that carries the name of one
  d=$(mktemp -d /var/tmp/acc94.XXXXXX); cp /usr/bin/dash "$d/whoami"; "$d/whoami" -c : "$TAG-94w"; rm -rf "$d"
  corr_check 94 8 <<'P'
def cmd(c): return [e for e in evs if "DET-118" in dets(e) and e["EVENT"]["Discovery"]["Command"] == c]
def is_(c, m):
    g = cmd(c); report("DET-118 %s: %s" % (c, " ".join(m)), g, bool(g) and set(m) <= set(g[0]["EVENT"]["MITRE"]) and "T1622" not in g[0]["EVENT"]["MITRE"])
is_("uname", ["T1082"]); is_("/etc/passwd", ["T1087.001"]); is_("find -perm", ["T1083"]); is_("ip neighbour", ["T1018"])
is_("grep falcond", ["T1518.001"]); is_("lsmod", ["T1652"])
plain = [e for e in evs if eid(e) == 1 and (argv(e) == "ls /tmp" or argv(e) == "env TAG=%s true" % tag)]
report("no label on ls /tmp and env with a command", [], len(plain) >= 2 and not [e for e in plain if "DET-118" in dets(e)])
g = [e for e in cmd("whoami") if tag + "-94w" in argv(e)]
p = (g[0]["EVENT"].get("Program") or {}) if g else {}
report("DET-129 whoami of no package", g, bool(g) and "DET-129" in dets(g[0]) and p.get("Path", "").endswith("/whoami"))
P
}

# 95: scans by a program of the attacker's own (a script). The connections are refused by a route of this host
t95() { corr_start 95 || return
  ip route show 10.254.254.0/24 | grep -q . && { echo "SKIP  #95 the host has a route to 10.254.254.0/24"; return; }
  ip route add unreachable 10.254.254.0/24 || { echo "SKIP  #95 no test route"; return; }
  d=$(mktemp -d /var/tmp/acc95.XXXXXX)
  cat > "$d/tool.py" <<'P'
import socket, sys
def go(ip, port):
    s = socket.socket(); s.settimeout(0.2)
    try: s.connect((ip, port))
    except OSError: pass
    s.close()
if sys.argv[1] == "ports": [go("10.254.254.7", p) for p in range(1, 41)]
if sys.argv[1] == "hosts": [go("10.254.254.%d" % i, 22) for i in range(1, 41)]
if sys.argv[1] == "one": [go("10.254.254.9", 8080) for i in range(40)]
if sys.argv[1] == "ldap": go("10.254.254.8", 389); go("10.254.254.8", 445)
P
  for m in ports hosts one ldap; do python3 "$d/tool.py" "$m"; done
  # a shell loop: a process for each address
  sh -c 'for i in $(seq 101 130); do python3 -I -c "import socket, sys
s = socket.socket()
try: s.connect((sys.argv[1], 23))
except OSError: pass" 10.254.254.$i; done'
  ip route del unreachable 10.254.254.0/24; rm -rf "$d"
  corr_check 95 6 <<'P'
def b(t): return [e for e in evs if "DET-119" in dets(e) and e["EVENT"]["Burst"]["Type"] == t and "10.254.254." in e["EVENT"]["Burst"]["Target"]]
g = b("PortScan"); report("DET-119 port scan, once", g, len(g) == 1 and g[0]["EVENT"]["Burst"]["Target"] == "10.254.254.7" and "T1046" in g[0]["EVENT"]["MITRE"])
g = b("HostSweep"); report("DET-119 host sweep, once for the network", g, len(g) == 1 and g[0]["EVENT"]["Burst"]["Target"] == "10.254.254.0/24" and "T1018" in g[0]["EVENT"]["MITRE"])
report("DET-129 on the scan: the script, of no package", g, bool(g) and "DET-129" in dets(g[0]) and g[0]["EVENT"]["Program"]["Kind"] == "script" and g[0]["EVENT"]["Program"]["Path"].endswith("/tool.py"))
one = [e for e in evs if eid(e) == 3 and (e["EVENT"].get("Network") or {}).get("DestinationIp") == "10.254.254.9"]
report("40 connections to one port are no scan", [], len(one) >= 40 and not [e for e in one if "DET-119" in dets(e)])
g = [e for e in evs if "DET-120" in dets(e) and e["EVENT"]["Directory"]["Target"] == "10.254.254.8"]
report("DET-120 LDAP and SMB", g, sorted(e["EVENT"]["Directory"]["Service"] for e in g) == ["LDAP", "SMB"])
report("DET-120 techniques", [], bool(g) and all(("T1087.002" in e["EVENT"]["MITRE"]) == (e["EVENT"]["Directory"]["Service"] == "LDAP") for e in g))
P
}

# 96: files that discovery reads
t96() { corr_start 96 || return
  auditctl -l | grep -q tactic_discovery_sudoers || { echo "SKIP  #96 module 41 not loaded"; return; }
  # its own descriptor in each case, so that the program's exec event says who
  python3 -I -c 'import sys; open(sys.argv[1]).read(1)' /etc/sudoers
  [ -r /etc/pam.d/common-password ] && head -c1 /etc/pam.d/common-password >/dev/null
  [ -r /var/log/auth.log ] && head -c1 /var/log/auth.log >/dev/null
  h=0; auditctl -l | grep -q 'path=/root/.bash_history .*tactic_discovery_history\|path=/root/.bash_history.*perm=r' && { h=1; python3 -I -c 'open("/root/.bash_history").read(1)'; }
  sudo -n true; ls -l /etc/sudoers >/dev/null
  export HIST96=$h
  corr_check 96 5 <<'P'
import os
def by(d): return [e for e in evs if d in dets(e) and eid(e) == 106]
g = [e for e in by("DET-121") if "python" in e["SYSCALL"]["exe"]]
report("DET-121 sudoers read by a script, inline code (DET-129)", g, bool(g) and "DET-129" in dets(g[0]) and g[0]["EVENT"]["Program"]["Kind"] == "inline")
bad = [e for e in evs if (e.get("SYSCALL") or {}).get("key") == "tactic_discovery_sudoers" and ("sudo" in e["SYSCALL"]["exe"] or eid(e) == 0)]
report("sudo itself and ls -l: nothing", bad, not bad)
g = by("DET-122"); report("DET-122 password policy read", g, bool(g) and "T1201" in g[0]["EVENT"]["MITRE"] or not os.path.exists("/etc/pam.d/common-password"))
g = by("DET-123"); report("DET-123 authentication log read", g, bool(g) and "T1654" in g[0]["EVENT"]["MITRE"] or not os.path.exists("/var/log/auth.log"))
g = by("DET-126"); report("DET-126 shell history read by a Python script", g, bool(g) or os.environ["HIST96"] == "0")
P
}

# 97: the first decoy of this host (deploy.sh --decoy): read, and opened for writing without changing it
t97() { corr_start 97 || return
  f=$(sed -n 's/^-a .* -F path=\([^ ]*\) .*tactic_discovery_decoy$/\1/p' /etc/audit/rules.d/33-decoy.rules 2>/dev/null | head -1)
  [ -n "$f" ] || { echo "SKIP  #97 no decoy on this host (deploy.sh --decoy)"; return; }
  cat "$f" >/dev/null; ls -l "$f" >/dev/null; python3 -I -c 'import sys; open(sys.argv[1], "a").close()' "$f"
  corr_check 97 2 <<'P'
g = [e for e in evs if "DET-127" in dets(e)]
report("DET-127 decoy read (106) and written (11)", g, sorted(eid(e) for e in g) == [11, 106])
report("DET-127 techniques", [], bool(g) and all({"T1083", "T1552.001"} <= set(e["EVENT"]["MITRE"]) for e in g))
P
}

# packaged_script: a program that is a file of a package (`base64.py -e FILE`), where python3 runs it.
packaged_script() { python3 -I -c 'import base64; print(base64.__file__)'; }
# dir_main <python file> [arg...]: `python3 /var/tmp` runs /var/tmp/__main__.py, and a package has that directory in its list.
# A file of that name that is there already is left alone; the checkers look for it, and then say nothing about this part.
dir_main() { m=/var/tmp/__main__.py; f=$1; shift
  [ ! -e "$m" ] && [ ! -L "$m" ] || { echo "NOTE  $m is there already: \`python3 /var/tmp\` not tested"; return; }
  cp "$f" "$m"; python3 -B /var/tmp "$@"; rm -f "$m"; }

# 98: the list of processes read without ps
t98() { corr_start 98 || return
  systemctl is-active --quiet auditd-modular-enumwatch || { echo "SKIP  #98 discovery watcher not running"; return; }
  python3 -I -c 'import os, sys, time; os.listdir("/proc"); time.sleep(1)' "$TAG-98a"
  python3 -I -c 'import os, sys; os.listdir("/proc")' "$TAG-98b"      # gone at once
  # the numbers one by one, no listing
  python3 -I -c '
import os, sys, time
for i in range(4000000, 4000400): os.path.exists("/proc/%d/status" % i)
time.sleep(1)' "$TAG-98c"
  ps -e >/dev/null; pgrep -x nosuch >/dev/null
  d=$(mktemp -d /var/tmp/acc98.XXXXXX); cp "$(readlink -f /usr/bin/ps)" "$d/ps"; "$d/ps" -e >/dev/null; rm -rf "$d"
  # a script behind an option with a value: the file of a package that stands there does not run
  o=$(mktemp -d /var/tmp/acc98opt.XXXXXX)
  printf 'import os\nos.listdir("/proc")\n' > "$o/x.py"; printf 'opendir(my $d, "/proc"); readdir($d);\n' > "$o/x.pl"
  python3 -X /usr/bin/zgrep "$o/x.py" "$TAG-98X"; perl -I /usr/bin/zgrep "$o/x.pl" "$TAG-98I"
  # a script of a package, and a module of one's own that an option loads beside it
  printf 'package List; opendir(my $d, "/proc"); readdir($d); 1;\n' > "$o/List.pm"; perl "-I$o" -MList /usr/bin/shasum "$TAG-98L" 2>/dev/null
  # ... that the environment brings (a module in the place of one of the system), and that lies beside the name python was called by (pyvenv.cfg)
  py=$(readlink -f /usr/bin/python3); own=$(packaged_script); mkdir -p "$o/e" "$o/v/bin" "$o/v/lib/${py##*/}/site-packages"
  printf 'package strict; opendir(my $d, "/proc"); readdir($d); sub import {} sub unimport {} 1;\n' > "$o/e/strict.pm"
  PERL5LIB="$o/e" perl /usr/bin/shasum "$TAG-98E" 2>/dev/null
  echo 'home = /usr/bin' > "$o/v/pyvenv.cfg"; ln -s "$py" "$o/v/bin/python3"
  echo 'import os; os.listdir("/proc")' > "$o/v/lib/${py##*/}/site-packages/x.pth"
  ( PATH="$o/v/bin:$PATH"; export PATH; python3 "$own" -e /dev/null "$TAG-98V" )
  # ... and only PATH leads there: the exec event does not say so, the watcher reads it from the process
  PATH="$o/v/bin:$PATH" bash -c 'exec -a python3 "$@"' x "$py" "$own" -e /dev/null "$TAG-98P"
  # a directory in the place of the script; the loader in front of the interpreter
  dir_main "$o/x.py" "$TAG-98Y"
  "$(python3 -I -c 'import re; print(re.search(r"/\S*/ld[-.]\S*", open("/proc/self/maps").read()).group())')" "$py" "$o/x.py" "$TAG-98D"
  # Java, where the host has one that runs a source file (11 and later, with the compiler): the file, and a class of the directory of the process
  echo 'class L { public static void main(String[] a) throws Exception { new java.io.File("/proc").list(); Thread.sleep(1000); } }' > "$o/L.java"; j=
  if command -v java > /dev/null && java "$o/L.java" "$TAG-98J" 2> /dev/null; then j=1
    if command -v javac > /dev/null && javac -d "$o" "$o/L.java"; then j=2; ( cd "$o" && java L "$TAG-98C" ); fi
  else echo "NOTE  no java that runs a source file: not tested with the real one"; fi
  rm -rf "$o"
  sleep 4      # the watcher reads the count of the numbers tried every 3 s
  corr_check 98 $((14 + ${j:-0})) <<P
J = "$j"
g = [e for e in evs if eid(e) == 153]
def t(x): return [e for e in g if tag + x in (e["EVENT"].get("Process") or {}).get("CommandLine", "")]
report("DET-128 list of processes", t("-98a"), len(t("-98a")) == 1 and "DET-128" in dets(t("-98a")[0]) and "T1057" in t("-98a")[0]["EVENT"]["MITRE"])
report("DET-128 by a program that was gone at once, named by its exec event", t("-98b"), len(t("-98b")) == 1)
report("DET-128 numbers tried", t("-98c"), len(t("-98c")) == 1 and "how=lookup" in msg(t("-98c")[0]))
report("DET-129 inline code", [], bool(t("-98a")) and "DET-129" in dets(t("-98a")[0]))
own = [e for e in g if 'exe="/usr/bin/ps"' in msg(e) or 'exe="/usr/bin/pgrep"' in msg(e)]
report("ps and pgrep: nothing", own, not own)
c = [e for e in g if "/var/tmp/acc98." in json.dumps(e["EVENT"].get("Process", {})) + msg(e)]
report("a copy of ps is reported", c, len(c) == 1 and "DET-129" in dets(c[0]))
for o, s in (("X", "/x.py"), ("I", "/x.pl")):
    r = t("-98" + o); report("DET-129 script behind -%s and a file of a package" % o, r, len(r) == 1 and "DET-129" in dets(r[0]) and r[0]["EVENT"]["Program"]["Path"].endswith(s))
for o, s in (("L", "module of an option"), ("E", "module of PERL5LIB"), ("V", "virtual environment")):
    r = t("-98" + o); report("DET-129 %s beside a script of a package" % s, r, len(r) == 1 and "DET-129" in dets(r[0]) and r[0]["EVENT"]["Program"].get("Preload") is True)
r = t("-98P"); report("DET-128 by a virtual environment that only PATH leads to", r, len(r) == 1 and "DET-128" in dets(r[0]))
import os.path
r = t("-98Y"); report("DET-129 a directory that a package lists, in the place of the script", r, os.path.exists("/var/tmp/__main__.py")
    or len(r) == 1 and "DET-129" in dets(r[0]) and r[0]["EVENT"]["Program"]["Path"] == "/var/tmp")
for x, least, s in (("J", "1", "/L.java"), ("C", "2", "$(basename "$o")")):
    if J >= least: r = t("-98" + x); report("DET-129 what Java runs: " + s, r, len(r) == 1 and "DET-129" in dets(r[0]) and r[0]["EVENT"]["Program"]["Path"].endswith(s))
r = t("-98D"); report("DET-129 a script behind the loader and its interpreter", r, len(r) == 1 and "DET-129" in dets(r[0]) and r[0]["EVENT"]["Program"]["Path"].endswith("/x.py"))
P
}

# 99: a survey of the host by tools of one's own: no command is started, so nothing here can be known by a command line
t99() { corr_start 99 || return
  systemctl is-active --quiet auditd-modular-enumwatch || { echo "SKIP  #99 discovery watcher not running"; return; }
  d=$(mktemp -d /var/tmp/acc99.XXXXXX)
  cat > "$d/survey.py" <<'P'
import os, socket, struct, sys
def rd(p):
    try: open(p, "rb").read(100000)
    except OSError: pass
def nl(typ, body):   # the questions of `ip addr`, `ip neigh`, to the kernel itself
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
    s.send(struct.pack("=IHHII", 16 + len(body), typ, 0x301, 1, 0) + body); s.recv(65536); s.close()
if sys.argv[1] == "files":
    os.chdir("/etc"); rd("passwd"); rd("group")      # relative names
    for p in ("/proc/net/tcp", "/proc/modules", "/proc/mounts", "/proc/cpuinfo", "/sys/class/dmi/id/product_name", "/var/lib/dpkg/status"): rd(p)
if sys.argv[1] == "kernel": nl(22, bytes(8)); nl(30, b"\2" + bytes(11))
if sys.argv[1] == "tree":
    n = 0
    for r, ds, fs in os.walk("/usr/share"):
        n += 1
        if n > 1500: break
P
  for m in files kernel tree; do python3 "$d/survey.py" "$m" "$TAG-99$m"; done
  # a program that ends at once, with the name of a known tool; dash reads by itself
  cp /usr/bin/dash "$d/ps"; ( cd "$d" && ./ps -c 'while read l; do :; done < /proc/net/tcp' "$TAG-99gone" )
  # a shell without any program
  dash -c 'while read l; do :; done < /proc/net/arp; : "$1"' x "$TAG-99shell"
  # a script behind an option whose value is a file of a package; one of a package behind a value that is no file
  python3 -X /usr/bin/zgrep "$d/survey.py" kernel "$TAG-99option"
  own=$(packaged_script); python3 -W ignore "$own" -e /proc/net/arp "$TAG-99packaged" >/dev/null
  # code from the environment beside a script of a package, here of another user's process; a directory of the system brings none
  mkdir "$d/e"; chmod 755 "$d" "$d/e"; printf 'import time\nopen("/proc/net/arp").read()\ntime.sleep(1)\n' > "$d/e/sitecustomize.py"
  PYTHONPATH="$d/e" setpriv --reuid=65534 --regid=65534 --clear-groups python3 "$own" -e /dev/null "$TAG-99user"
  printf 'while read -r l; do :; done < /proc/net/arp\nsleep 1\n' > "$d/env"; BASH_ENV="$d/env" bash /usr/bin/zgrep -V "$TAG-99bashenv" >/dev/null
  PYTHONPATH=/usr/share PS4='+${BASH_SOURCE}@${LINENO}(${FUNCNAME[0]-}): ' python3 "$own" -e /proc/net/arp "$TAG-99system" >/dev/null
  # an interpreter that is no shell and runs one-liners in scripts everywhere, with a program file of its own
  echo 'BEGIN { while ((getline l < "/proc/net/arp") > 0) n++ }' > "$d/x.awk"; awk -f "$d/x.awk" "$TAG-99awk"
  awk '{ n++ }' /proc/net/arp "/dev/null" "TAG=$TAG-99oneline"
  # a program of no package that has the name of an interpreter, and a file of a package where that has its script
  cp /usr/bin/grep "$d/python3"; "$d/python3" /usr/bin/zgrep /proc/net/arp "$TAG-99named" 2>/dev/null
  # installed tools: their exec events say it (DET-118), the watcher is silent
  ss -tln >/dev/null; ip neigh >/dev/null; lsmod >/dev/null; cat /etc/passwd /proc/net/tcp >/dev/null; id >/dev/null
  sleep 7; rm -rf "$d"
  corr_check 99 16 <<'P'
g = [e for e in evs if eid(e) == 154]
def t(x): return [e for e in g if tag + "-99" + x in (e["EVENT"].get("Process") or {}).get("CommandLine", "")]
def info(x, k): return [e for e in t(x) if "DET-130" in dets(e) and k in e["EVENT"]["Discovery"]["Information"]]
def one(name, x, k, m):
    r = info(x, k); report("DET-130 " + name, r, len(r) == 1 and m in r[0]["EVENT"]["MITRE"])
one("connections, by an own script", "files", "connections", "T1049")
one("kernel modules", "files", "modules", "T1652")
one("neighbours asked over netlink", "kernel", "neighbours", "T1018")
one("a walk through the file system", "tree", "tree", "T1083")
one("a shell that reads by itself", "shell", "neighbours", "T1018")
one("a script behind -X and a file of a package", "option", "neighbours", "T1018")
one("a module of PYTHONPATH beside a script of a package, another user's", "user", "neighbours", "T1018")
one("BASH_ENV beside a script of a package", "bashenv", "neighbours", "T1018")
one("a program file of awk", "awk", "neighbours", "T1018")
one("a program of no package called python3", "named", "neighbours", "T1018")
r = t("packaged"); report("a script of a package behind -W ignore: nothing", r, not r)
r = t("system") + t("oneline"); report("one with PYTHONPATH=/usr/share, and awk with its program in the command line: nothing", r, not r)
r = t("gone"); report("DET-130 a program called ps, gone at once", r, bool(r) and "T1049" in r[0]["EVENT"]["MITRE"])
r = [e for e in t("files") if "DET-131" in dets(e)]
report("DET-131 survey, once, with users read by a relative name", r, len(r) == 1 and len([e for e in g if "DET-131" in dets(e)]) == 1 and "users" in msg(r[0]) and {"T1087.001", "T1069.001"} <= set(r[0]["EVENT"]["MITRE"]))
report("DET-129 on all of the script", [], bool(t("files")) and all("DET-129" in dets(e) and e["EVENT"]["Program"]["Path"].endswith("/survey.py") for e in t("files")))
bad = [e for e in g if any('exe="/usr/%s"' % x in msg(e) for x in ("bin/ss", "bin/ip", "bin/kmod", "bin/cat", "bin/id")) or "coreutils" in msg(e)]
report("installed tools: nothing", bad, not bad)
P
}
