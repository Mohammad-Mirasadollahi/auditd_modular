# shellcheck shell=sh
# Tests 116-121: containers (DET-183 to DET-195, and DET-024, DET-099 for what lies on their host), engines and clusters (DET-196 to DET-218). The host needs no engine: the containers are made by a
# small runtime of our own, and what an intruder does in them by a program of our own (tests/acceptance/container.c), not by a command that a detection could
# know. Nothing of the host is changed: its files are only opened, a disk is read for 512 bytes, and what must fail, fails. For about a second test 118 has a
# tree of control groups of its own, so that the kernel starts programs for it: in that time Laurel does not see the service of a program that starts.
# Sourced by tests/acceptance/run.sh (uses its helpers and counters, and corr_start, corr_check of correlated.sh); not run on its own.
#
# A build that is not installed yet: AMOD_TRY=DIRECTORY with auditd-modular-contwatch and auditd-modular-enrich. The watcher then runs as a unit of the test,
# with everything that its real unit allows and forbids, and Laurel's lines are enriched by that enricher only for the test.

ct_start() { # ct_start <N>: sets d (a directory in memory: the layers of a container must not lie inside each other) and T (the runtime and the intruder)
  command -v cc > /dev/null || { echo "SKIP  #$1 no C compiler"; return 1; }
  ct_try=""
  if systemctl is-active --quiet auditd-modular-contwatch; then corr_start "$1" || return 1
  elif [ -x "${AMOD_TRY:-/nonexistent}/auditd-modular-contwatch" ]; then
    ct_try=/run/systemd/system/auditd-modular-contwatch-try.service
    cs=$(wc -l < "$LOG"); ci=$(stat -c %i "$LOG"); rm -f "$CAP/EVENT-test$1.json"
    sed "s|/usr/local/sbin/|$(cd "$AMOD_TRY" && pwd)/|" "$REPO/auditd/systemd/auditd-modular-contwatch.service" > "$ct_try"
    systemctl daemon-reload; { systemctl start auditd-modular-contwatch-try && ct_ready; } || { ct_stop; echo "FAIL  #$1 the watcher does not start"; FAIL=$((FAIL + 1)); return 1; }
  else echo "SKIP  #$1 contwatch not installed"; return 1; fi
  d=$(mktemp -d "/dev/shm/acc$1.XXXXXX"); T="$d/tool"
  cc -O1 -o "$T" "$REPO/tests/acceptance/container.c" || { rm -rf "$d"; ct_stop; echo "SKIP  #$1 container.c does not compile"; return 1; }
}
ct_ready() { # until all probes are on and all processes were looked at: some seconds on a small host
  i=0; until journalctl -q -o cat "_SYSTEMD_INVOCATION_ID=$(systemctl show -p InvocationID --value auditd-modular-contwatch-try)" | grep -q 'contwatch INFO started '; do i=$((i + 1)); [ $i -lt 60 ] || return 1; sleep 0.5; done; }
ct_stop() { [ -z "$ct_try" ] || { systemctl stop auditd-modular-contwatch-try; rm -f "$ct_try"; systemctl daemon-reload; }; }
ct_id() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }  # as an engine chooses one; the same ID would be told once a day only
ct_image() { # ct_image <NAME>: the layers of a container, with accounts of its own; its first program is NAME/l/run.sh, from standard input
  mkdir -p "$d/$1/l/etc" "$d/$1/l/tmp" "$d/$1/l/var/log" "$d/$1/l/run" "$d/$1/l/root/.ssh" "$d/$1/u" "$d/$1/w" "$d/$1/m"; chmod 1777 "$d/$1/l/tmp"
  echo 'root:x:0:0:root:/root:/bin/bash' > "$d/$1/l/etc/passwd"; echo 'root:*:1::::::' > "$d/$1/l/etc/shadow"; cp "$T" "$d/$1/l/tool"; cat > "$d/$1/l/run.sh"; }
ct_with() { # ct_with <DIR> <PROGRAM> <NAME>: puts it there, with its libraries, for one that has this as its root directory
  mkdir -p "$1"; cp -L "$2" "$1/$3"; for i in $(ldd "$2" | sed -n 's|^[^/]*\(/[^ ]*\) (.*|\1|p'); do mkdir -p "$1${i%/*}"; cp -L "$i" "$1$i"; done; }
ct_bare() { # ct_bare <NAME> <ID> [options of the runtime]: with nothing but our own program and its libraries; it holds for three seconds
  n=$1; shift; mkdir -p "$d/$n/l/proc" "$d/$n/l/dev" "$d/$n/l/etc" "$d/$n/u" "$d/$n/w" "$d/$n/m"; ct_with "$d/$n/l" "$T" tool
  systemd-run -q --collect --pipe --wait -p Delegate=yes --unit="acc-$TAG-$n" "$T" run "$1" "$d/$n" --own-root $(shift; echo "$@") -- /tool act hold 3 > "$d/$n.out" 2>&1 < /dev/null; }
ct_run() { # ct_run <NAME> <ID> [options of the runtime]: started by the service manager, as an engine is; without a login
  n=$1; shift; systemd-run -q --collect --pipe --wait -p Delegate=yes --unit="acc-$TAG-$n" "$T" run "$1" "$d/$n" $(shift; echo "$@") -- /usr/bin/bash /run.sh > "$d/$n.out" 2>&1 < /dev/null; }
ct_pid() { i=0; while [ ! -s "$d/$1/pid" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done; sleep 0.5; cat "$d/$1/pid"; }
ct_sensor() { # kernel or tetragon: what the watcher said at its start
  journalctl -q -o cat "_SYSTEMD_INVOCATION_ID=$(systemctl show -p InvocationID --value "auditd-modular-contwatch${ct_try:+-try}")" | sed -n 's/.* INFO started .* sensor=\([a-z]*\) .*/\1/p' | tail -1; }
CTL='import os
A, B, D, SENSOR = "%s", "%s", "%s", "%s"
def C(e): return e["EVENT"].get("Container") or {}
def cw(word, Id=None, **w): return [e for e in evs if msg(e).startswith("auditd-modular-contwatch " + word + " ") and (Id is None or C(e).get("Id") == Id) and all(C(e).get(k) == v for k, v in w.items())]
def is_(g, i, det, *t):  # an event of an audit rule can have more: who did it was a program of no package
    if not g or eid(g[0]) != i: return False
    d, m = dets(g[0]), g[0]["EVENT"].get("MITRE", [])
    return d == ([det] if det else []) and set(m) == set(t) if msg(g[0]) else det in d and set(t) <= set(m)
def P(name, g, i, det, *t): report("%%s %%s" %% (det or "-", name), g, is_(g, i, det, *t))
def skip(name, why): print("SKIP  #%%s %%s: %%s" %% (n, name, why))
# what Tetragon does not tell, or not so (docs/detection-registry.md, "With Tetragon")
UNTOLD = """
DET-184 it says so, and is known from then on
DET-186 one that puts that of the image back, with its directory
DET-186 ... of a process that ends at once
DET-187 by the device beside it
DET-187 environment of a process of the host
DET-187 what is opened in a directory of the host handed over
DET-187 ... by a group that had another one in its place at once
DET-187 not when it is only told of them
DET-187 typed into a terminal of the host
DET-187 not into its own
DET-187 files of a process of the host, by a link of its own
DET-187 made outside of its control group
DET-191 by the entry of 32 bits
DET-193 audit record in our name
DET-193 not for another record
DET-193 one in hexadecimal digits
""".splitlines()
if SENSOR == "tetragon":
    told = report
    # every mark of fanotify(7) goes through this function of the kernel: since Linux 5.4
    if not any(l.split()[2] == "security_path_notify" for l in open("/proc/kallsyms")): UNTOLD.append("DET-187 what is opened on a mount of the host handed over")
    def report(name, got, ok=None):
        if name in UNTOLD and not (bool(got) if ok is None else ok): skip(name, "not told with Tetragon")
        else: told(name, got, ok)
'
ct_check() { # ct_check <N> <count>: python code from standard input
  # shellcheck disable=SC2059
  { printf "$CTL" "${A:-}" "${B:-}" "$d" "$(ct_sensor)"; cat; } > "$CAP/.code"; rm -rf "$d"
  if [ -n "$ct_try" ]; then
    sleep 3; ct_stop; newlines "$LOG" "$ci" "$cs" > "$CAP/.raw"; rm -f "$CAP/.enriched" "$CAP/.state"*
    "$AMOD_TRY/auditd-modular-enrich" --once --config none --size 100000000000 --input "$CAP/.raw" --output "$CAP/.enriched" --state "$CAP/.state" 2> /dev/null
    elog="$CAP/.enriched"; ei=$(stat -c %i "$elog"); es=0
  fi
  FLUSHED=$ct_try; corr_check "$1" "$2" < "$CAP/.code"; FLUSHED=""; rm -f "$CAP/.code" "$CAP/.raw" "$CAP/.enriched" "$CAP/.state"*; }

# 116: containers that start, end and are entered; who has power over the host; those that no engine named; what the runtime starts first (a hook); those whose
# start nobody saw: one that was restored, and one that ran before the watcher
t116() { ct_start 116 || return
  A=$(ct_id); B=$(ct_id); X=$(ct_id); r=$(ct_id); o=$(ct_id); h=$(ct_id); w=$(ct_id); c=$(ct_id); l=$(ct_id); mkdir "$d/w"; cp "$T" "$d/hook"
  printf 'cat /etc/hostname > /dev/null\n/tool act hold 6\n' | ct_image a; echo '/tool act hold 1' | ct_image b; echo '/tool act hold 3' | ct_image x; echo '/tool act hold 3' | ct_image y
  ct_bare c "$c" & ct_bare l "$l" --layer /etc:/x &
  echo 'exec /tool act later 6 read /etc/shadow' | ct_image r; echo 'exec /tool act jail /tmp 12' | ct_image o; echo 'exec /tool act thread /tool act later 1 read /etc/shadow' | ct_image h
  ct_run a "$A" & ct_run b "$B" --privileged --host-pid --host-net --bind /:/host & ct_run x "$X" --group "$TAG" & ct_run r "$r" --host-pid --restored & ct_run h "$h" &
  systemd-run -q --collect --pipe --wait -p Delegate=yes --unit="acc-$TAG-y" "$T" run "$X" "$d/y" --group "" -- /usr/bin/bash /run.sh > /dev/null 2>&1 < /dev/null &
  systemd-run -q --collect --pipe --wait -p Delegate=yes --unit="acc-$TAG-w" "$T" run "$w" "$d/w" --host-pid --host-root --hook "$d/hook" -- "$T" act hold 2 > /dev/null 2>&1 < /dev/null &
  systemd-run -q --collect --wait --unit="acc-$TAG-z" unshare --mount --pid --fork --mount-proc /usr/bin/sleep 2 > /dev/null 2>&1 < /dev/null &
  p=$(ct_pid a); "$T" exec "$p" -- /usr/bin/id > /dev/null; "$T" join "$p" -- /usr/bin/id -u > /dev/null; "$T" power "$p" -- /usr/bin/id -n -u > /dev/null
  cp "$(command -v nsenter)" "$d/kworker"; "$d/kworker" -t "$p" -m -p -- /usr/bin/id -g > /dev/null
  # with the disk of the host, which the list of its mounts does not show any more when the watcher begins: only its engine has written it down
  mkdir -p "$d/bundle/$o"; echo '{"mounts": [{"type": "bind", "source": "/", "destination": "/host", "options": ["rbind"]}]}' > "$d/bundle/$o/config.json"
  wait; ct_run o "$o" --bind /:/host --bundle "$d/bundle/$o" & ct_pid o > /dev/null; sleep 2; [ -z "$ct_try" ] || { systemctl restart auditd-modular-contwatch-try; ct_ready; }; sleep 2; wait; sleep 1
  ct_check 116 20 <<P
S = lambda i: set(C(i[0]).get("Signs", [])) if i else set()
g = cw("START", "$c"); P("container started", g, 171, "DET-183", "T1610")
report("DET-183 has its engine and no signs", g, bool(g) and C(g[0]).get("Engine") == "docker" and not S(g) and C(g[0]).get("UserNamespace") == "host")
g = cw("START", A); P("made on top of the root directory of the host", g, 171, "DET-184", "T1610", "T1611") if S(g) == {"host_root"} and C(g[0]).get("HostPaths") == ["/"] else report("DET-184 made on top of the root directory of the host", g, False)
g = cw("STOP", A); report("- container ended", g, is_(g, 172, None) and C(g[0]).get("Seconds", 0) >= 5)
g = cw("JOIN", A, Way="engine"); P("entered by its engine", [e for e in g if not S([e])], 173, "DET-185", "T1609", "T1059.013")
g = [e for e in g if S([e])]; report("DET-184 with more rights than the container has", g, len(g) == 1 and eid(g[0]) == 173 and dets(g[0]) == ["DET-185", "DET-184"] and "privileged" in S(g))
j = cw("JOIN", A, Way="namespaces"); P("entered by a program of our own", [e for e in j if "/usr/bin/id -u" in json.dumps(e["EVENT"])], 173, "DET-185", "T1609")
g = [e for e in j if "/usr/bin/id -g" in json.dumps(e["EVENT"])]; report("DET-185 entered by a renamed nsenter, with all rights of the host", g, len(g) == 1 and eid(g[0]) == 173 and dets(g[0]) == ["DET-185", "DET-184"])
g = cw("START", B); P("container with power over its host", g, 171, "DET-184", "T1610", "T1611")
report("DET-184 signs", g, S(g) >= {"privileged", "host_pid", "host_net", "host_root"} and C(g[0]).get("HostPaths") == ["/"])
g = cw("START", "$l"); P("a directory of the host as a layer of a volume", g, 171, "DET-184", "T1610", "T1611") if S(g) == {"host_path"} and C(g[0]).get("HostPaths") == ["/etc"] else report("DET-184 a directory of the host as a layer of a volume", g, False)
g = cw("START", "$w"); report("DET-184 the root directory and the processes of the host; not the hook of the runtime", g,
    len(g) == 1 and S(g) >= {"host_root", "host_pid"} and g[0]["EVENT"].get("Process", {}).get("Image", "").endswith("/tool"))
g = [e for e in cw("START", Engine="unknown") if C(e).get("ControlGroup", "").endswith("$TAG")]; report("DET-183 group with a name of its own", g, len(g) == 1)
g = [e for e in cw("START", Engine="unknown") if C(e).get("ControlGroup", "").endswith("acc-$TAG-y.service")]
report("DET-183 no group of its own; not for the host's own root directory", g, len(g) == 1 and not [e for e in cw("START") if "acc-$TAG-z" in json.dumps(C(e))])
g = cw("JOIN", "$h") + cw("START", "$h"); report("DET-185 not for a program that another thread of the first process starts", g, len(g) == 1 and len(cw("FILE_READ", "$h", Kind="hashes")) == 1 and len(cw("STOP", "$h")) == 1)
g = cw("START", "$r"); P("container whose processes were made from files", g, 171, "DET-184" if S(g) else "DET-183", "T1610", *(["T1611"] if S(g) else []))
report("DET-184 it says so, and is known from then on", g, bool(g) and C(g[0]).get("Kind") == "restored" and "host_pid" in S(g) and len(cw("FILE_READ", "$r", Kind="hashes")) == 1)
g = cw("START", "$o"); ran = [e for e in g if C(e).get("Kind") == "running"]
if "$ct_try":
    report("DET-183 one that ran before the watcher", g, len(g) == 2 and len(ran) == 1 and C(ran[0]).get("Seconds", 0) >= 2 and len(cw("STOP", "$o")) == 1)
    report("DET-184 ... with another root directory by now", ran, len(ran) == 1 and S(ran) >= {"host_root"} and C(ran[0]).get("HostPaths") == ["/"] and "Mounts" not in C(ran[0]))
else: [skip(what, "the watcher of this host is not started anew") for what in ("DET-183 one that ran before the watcher", "DET-184 ... with another root directory by now")]
g = [e for e in evs if eid(e) == 1 and C(e).get("Id") == A and argv(e).endswith("/tool act hold 6")]; report("EVENT.Container of an ordinary event", g, bool(g) and "DET-001" in dets(g[0]))
P
}

# 117: programs that did not come with the image
t117() { ct_start 117 || return
  A=$(ct_id); B=$(ct_id); v=$(mktemp -d /var/tmp/acc117.XXXXXX); mkdir "$d/mem"
  # it hides what it brought under an overlay of its own
  ct_image b <<'R'
mkdir /ov; /tool act mount /ov tmpfs none; mkdir /ov/l /ov/u /ov/w /ov/m; cp /tool /ov/l/low; /tool act overlay /ov; cp /tool /ov/m/up; /ov/m/low act hold 0; /ov/m/up act hold 0
mkdir /fs; /tool act serve /fs /tool
# another root directory over its own, which it does not notice (the watcher reads the list of the mounts not more often than each second); and another file over one of the image, for one process only
/tool act mount / tmpfs none; /tool act hold 2; cp /tool /tmp/after; /tmp/after act hold 0
printf '#!/bin/sh\n/tool act hold 1\n' > /tmp/other.sh; unshare -m sh -c 'mount --bind /tmp/other.sh /image.sh; sh /image.sh'
# ... that deletes itself, and one from a file system that says nothing about it to anybody else
printf '#!/bin/sh\nrm -- "$0"\n/tool act hold 1\n' > /tmp/own.sh; unshare -m sh -c '/tool act mount /srv tmpfs none; cp /tmp/own.sh /srv/own.sh; sh /srv/own.sh'
unshare -m sh -c 'chmod 755 /tmp/other.sh; /tool act serve /opt /tmp/other.sh alone'
# below another root directory: one that goes on, and one that has ended before anybody can look; and one that leaves a directory in its place
cp /tmp/other.sh /own/stays.sh; printf ':\n' > /own/ends.sh; chroot /own /sh /stays.sh; chroot /own /sh /ends.sh
printf 'rm -- "$0"; mkdir "$0"\n/tool act hold 1\n' > /turns.sh; sh /turns.sh
# a directory with a program in it, once of the image
mkdir /tmp/pack; echo 'import time; time.sleep(1)' > /tmp/pack/__main__.py; python3 -I /tmp/pack; python3 -I /pack
# in memory that all of the container has, by a process with mounts of its own, which nobody has any more when it has ended
printf ':\n' > /ov/ends.sh; unshare -m sh /ov/ends.sh
/tool act hold 1
R
  mkdir -p "$d/b/l/srv" "$d/b/l/opt" "$d/b/l/pack"; for i in image.sh srv/own.sh opt/x stays.sh ends.sh turns.sh; do printf '#!/bin/sh\necho of the image\n' > "$d/b/l/$i"; done
  echo 'import time; time.sleep(1)' > "$d/b/l/pack/__main__.py"; ct_with "$d/b/l/own" "$T" tool; ct_with "$d/b/l/own" "$(command -v sh)" sh
  ct_image a <<'R'
cp /usr/bin/true /tmp/dropped; /tmp/dropped; chmod 700 /image.sh; /image.sh
cp /tool /other; /other act hold 0
printf '#!/bin/sh\ntrue\n' > /tmp/s.sh; sh /tmp/s.sh; mkdir /tmp/w; cp /tmp/s.sh /tmp/w; cd /tmp/w; sh /proc/self/cwd/s.sh; /tool act hold 1; cd /
cp /tool /vol/tool; /vol/tool act hold 0; cp /tool /mem/tool; /mem/tool act hold 0
python3 -I -c 'import os; f = os.memfd_create("kworker", 0); os.write(f, open("/tool", "rb").read()); os.execv("/proc/self/fd/%d" % f, ["kworker", "act", "hold", "0"])'
cp /tool /tmp/brief; /tmp/brief act delete /tmp/brief; printf '#!/bin/sh\nrm -- "$0"\n' > /tmp/brief.sh; sh /tmp/brief.sh; cp /tool /tmp/held; /tool act unlinked /tmp/held act hold 1
cp /tool /tmp/far; ln -s /tmp/far /usr/local/bin/near; /usr/local/bin/near act hold 0
cp -r /app /kept; /tool act hold 1; cp /tool /app/bin/x; /app/bin/x act back /app /kept
/tool act hold 1
R
  mkdir -p "$d/a/l/app/bin"; echo 'of the image' > "$d/a/l/app/bin/x"; chmod 755 "$d/a/l/app/bin/x"
  printf '#!/bin/sh\necho of the image\n' > "$d/a/l/image.sh"; chmod 755 "$d/a/l/image.sh"; echo 'of the image' > "$d/a/l/other"; chmod 755 "$d/a/l/other"
  ct_run b "$B" --privileged & ct_run a "$A" --bind "$v:/vol" --bind "$d/mem:/mem"; rm -rf "$v"; wait; sleep 2
  ct_check 117 26 <<'P'
g = lambda **w: cw("PROGRAM", A, **w)
P("written into the container", g(File="/tmp/dropped", Origin="written", Type="elf"), 174, "DET-186", "T1105")
P("script written into the container", g(File="/tmp/s.sh", Origin="written", Type="script"), 174, "DET-186", "T1105")
P("script by a link of the process to its own directory", g(File="/tmp/w/s.sh", Origin="written", Type="script"), 174, "DET-186", "T1105")
P("in the place of one of the image", g(File="/other", Origin="changed"), 174, "DET-186", "T1105", "T1554")
P("on a volume", g(File="/vol/tool", Origin="volume"), 174, "DET-186", "T1105")
P("in a file system in memory", g(File="/mem/tool", Origin="memory"), 174, "DET-186", "T1620")
# (by what it was started, when it has ended before the line of Tetragon is read)
m = [e for e in g(Origin="memory") if "memfd" in C(e).get("File", "") or SENSOR == "tetragon" and "/fd/" in C(e).get("File", "")]; P("without a file", m, 174, "DET-186", "T1620")
P("one that deletes itself", g(File="/tmp/brief", Origin="written"), 174, "DET-186", "T1105")
P("a script that deletes itself", g(File="/tmp/brief.sh", Origin="written", Type="script"), 174, "DET-186", "T1105")
P("one that was deleted before it began", g(File="/tmp/held", Origin="written"), 174, "DET-186", "T1105"); P("by a link", g(File="/tmp/far", Origin="written"), 174, "DET-186", "T1105")
for f in "up", "low": P("on an overlay of its own, " + f, cw("PROGRAM", B, File="/ov/m/" + f), 174, "DET-186", "T1105")
P("written after a mount on the root directory", cw("PROGRAM", B, File="/tmp/after", Origin="written"), 174, "DET-186", "T1105")
P("a script over that of the image, for one process only", cw("PROGRAM", B, File="/image.sh", Origin="changed", Type="script"), 174, "DET-186", "T1105", "T1554")
P("... that deletes itself", cw("PROGRAM", B, File="/srv/own.sh", Origin="memory", Type="script"), 174, "DET-186", "T1620")
P("... on a file system that lets nobody else look", cw("PROGRAM", B, File="/opt/x", Origin="volume", Type="script"), 174, "DET-186", "T1105")
P("a script below another root directory", cw("PROGRAM", B, File="/own/stays.sh", Origin="written", Type="script"), 174, "DET-186", "T1105")
# (nobody can say which one it was when the process has ended before the watcher looks)
P("... of a process that ends at once", [e for e in cw("PROGRAM", B) if (C(e).get("File"), C(e).get("Origin")) in (("/own/ends.sh", "written"), ("/ends.sh", "unknown"))], 174, "DET-186", "T1105")
P("... with mounts of its own", cw("PROGRAM", B, File="/ov/ends.sh", Origin="memory", Type="script"), 174, "DET-186", "T1620")
P("... that leaves a directory in its place", cw("PROGRAM", B, File="/turns.sh", Origin="changed", Type="script"), 174, "DET-186", "T1105", "T1554")
P("a directory with a program in it", cw("PROGRAM", B, File="/tmp/pack/__main__.py", Origin="written", Type="script"), 174, "DET-186", "T1105")
bad = [e for e in cw("PROGRAM", B) if C(e).get("File", "").startswith(("/pack", "/own/")) and C(e)["File"] not in ("/own/stays.sh", "/own/ends.sh")]; report("DET-186 not for a directory of the image, nor for its shell below another root directory", bad, not bad)
P("one that puts that of the image back, with its directory", g(File="/app/bin/x", Origin="changed"), 174, "DET-186", "T1105", "T1554")
# (it is gone before the line of Tetragon is read)
odd = [e for e in cw("PROGRAM", B) if C(e).get("File") in ("/fs/x", "/x") and e["EVENT"]["Process"]["Image"] == "/fs/x"] if SENSOR == "tetragon" else cw("PROGRAM", B, File="/fs/x", Origin="volume")
P("from a file system that says it is old", odd, 174, "DET-186", "T1105")
bad = [e for e in g() if C(e).get("File") in ("/tool", "/image.sh", "/run.sh", "/usr/bin/bash", "/usr/bin/true")]; report("DET-186 not for programs of the image", bad, not bad and bool(g()))
P
}

# 118: ways out of a container, each by a program of our own
t118() { ct_start 118 || return
  A=$(ct_id); B=$(ct_id); X=$(ct_id); sleep 60 & hp=$!; mkdir "$d/sock"; echo x > "$d/left"
  "$T" act listen "$d/sock/docker.sock" 40 > /dev/null & lp=$!
  # a service of the host with mounts of its own
  systemd-run -q --collect --unit="acc-$TAG-s" -p PrivateTmp=yes /usr/bin/sleep 40; sp=$(systemctl show -p MainPID --value "acc-$TAG-s")
  disk=$(python3 -I -c 'import os; n = os.stat("/").st_dev; print("/dev/block/%d:%d" % (os.major(n), os.minor(n)))'); [ -b "$disk" ] || disk=$(ls /dev/sd? /dev/vd? /dev/nvme?n1 2> /dev/null | head -1)
  # (it mounts on its own root directory, which hides that from who only looks at the list of the mounts)
  echo 'cp /tool /own; /tool act mount / tmpfs none; /tool act hold 2; /tool act hold 9' | ct_image b; ct_run b "$B" --privileged & p=$(ct_pid b)
  # on the host, as a process of the host: a program of a container, by its process and later one by a descriptor, whose path says nothing; and one of the host
  "/proc/$p/root/tool" act hold 0 > /dev/null; "$T" act hold 0 > /dev/null; { sleep 4; exec 8< "/proc/$p/root/own"; /proc/self/fd/8 act hold 1 > /dev/null; } &
  # a terminal of the host that nobody reads from
  python3 -I -c 'import os, time; m, s = os.openpty(); print(os.ttyname(s), flush=True); time.sleep(60)' > "$d/tty" & yp=$!
  i=0; until [ -s "$d/tty" ] || [ $i -ge 50 ]; do i=$((i + 1)); sleep 0.2; done; tty=$(cat "$d/tty")
  ct_image a <<R
/tool act setns /proc/1/ns/mnt
/tool act setns /proc/$p/ns/net
/tool act chroot /host
/tool act disk /host$disk
/tool act mount /tmp ext4 /dev/no-such-disk
/tool act mount /tmp cgroup "\$(printf %04000d 0)"
/tool act mount /tmp debugfs none
/tool act mount /tmp tmpfs none
/tool act unshare 0x20000
/tool act handle /host /host/etc/hostname
/tool act trace $hp
/tool act read /proc/$hp/root/etc/hostname; /tool act read /proc/$hp/environ
/tool act notify /tmp told & sleep 0.5; /tool act notify /host/usr swap & sleep 0.2; /tool act notify /host & /tool act notify /host/etc dir & wait
/tool act type /host$tty; /tool act own_type /pts
/tool act look /host/dev/sg0
cp /tool /second; /second act setns /proc/$sp/ns/mnt
/tool act attach /usr/share /mnt; /tool act attr /mnt
/tool act attach /usr/share /media; /tool act tree /media; /tool act attach /usr/share /srv; /tool act attr32 /srv
/tool act spawn 0x40000000
/tool act into /host/sys/fs/cgroup/system.slice/acc-$TAG-b.service
/tool act open /host/proc/sys/kernel/core_pattern
/tool act read /host/etc/shadow
/tool act read /m
/tool act crypto
for i in 1 2; do /tool act tcp 192.0.2.10 10250; done; /tool act tcp 192.0.2.10 2379; /tool act tcp 192.0.2.10 2375; /tool act tcp 192.0.2.10 443
printf '#!/bin/sh\nexit 0\n' > /agent.sh; /tool act release $d/a/l/tool acc-$TAG $d/a/u/agent.sh
/tool act leave /host/sys/fs/cgroup/system.slice/acc-$TAG-a.service/cgroup.procs
# all of it out of its group, and the group gone: what it does then is still told of the same container
echo \$\$ > /host/sys/fs/cgroup/system.slice/acc-$TAG-a.service/cgroup.procs; rmdir /host/sys/fs/cgroup/system.slice/acc-$TAG-a.service/docker-$A.scope && /tool act read /host/etc/gshadow
/tool act hold 1
R
  ct_run a "$A" --privileged --host-pid --host-cgroup --bind /:/host --bind /dev/mem:/m
  printf '/tool act connect /innocent\n/tool act connect /harmless\n/tool act borrowed connect /quiet hidden\n/tool act listen /tmp/docker.sock 2 away; /tool act connect /tmp/docker.sock\n/tool act hold 1\n' | ct_image x
  ct_run x "$X" --bind "$d/sock/docker.sock:/innocent" --bind /run/dbus/system_bus_socket:/harmless --bind /run/systemd/private:/quiet --leak "$d/left" --outside
  kill $hp $lp $yp 2> /dev/null; systemctl stop "acc-$TAG-s"; wait; sleep 1
  ! grep "acc-$TAG" /proc/self/cgroup || { echo "FAIL  #118 a tree of control groups is left: mount it with -t cgroup -o none,name=... and unmount it"; FAIL=$((FAIL + 1)); }
  ct_check 118 46 <<P
X = "$X"
# With CONFIG_FPROBE Linux 6.9, 6.6.59, and the 6.8.0-58 of Ubuntu 24.04, tell how a call ended, and the path that it was given; another kernel only that it began (docs/event-ids.md)
ends = any("Result" in C(e) for e in cw("ESCAPE", A, Sign="disk")); old = "this kernel does not tell the path"
e_ = lambda sign, Id=A, **w: cw("ESCAPE", Id, Sign=sign, **w)
def E(name, g): P(name, g, 175, "DET-187", "T1611")
E("namespace of the host entered", [e for e in e_("host_namespace") if "/second" not in json.dumps(e["EVENT"])]); E("namespace of a service of the host entered", [e for e in e_("host_namespace") if "/second" in json.dumps(e["EVENT"])])
E("namespace of another container entered", e_("other_container", To=B))
E("root directory of the host", e_("host_root"))
g = e_("disk", Access="read"); E("disk of the host opened", [e for e in g if C(e).get("Device") != "sg0"])
g = [e for e in g if C(e).get("Device") == "sg0"]
if os.path.exists("/dev/sg0"): report("DET-187 by the device beside it", g, len(g) == 1)
else: skip("DET-187 by the device beside it", "no /dev/sg0")
E("disk mounted, refused", e_("disk_mounted"))
E("control groups of version 1 mounted, with a name of 4000 letters", e_("cgroup_mounted"))
E("file system of the kernel mounted", e_("kernel_fs_mounted", Type="debugfs"))
E("file opened by its number", e_("file_handle"))
g = [e for e in e_("process_outside") if "Way" not in C(e)]; E("process of the host taken hold of", g)
report("DET-187 names that process", g, bool(g) and C(g[0]).get("TargetProcessId") == $hp)
E("environment of a process of the host", e_("process_outside", Way="environ", TargetProcessId=$hp))
g = e_("fanotify"); E("what is opened on a mount of the host handed over", [e for e in g if C(e).get("File") == "/host" or not ends]); E("what is opened in a directory of the host handed over", [e for e in g if C(e).get("File") == "/host/etc" or not ends])
E("... by a group that had another one in its place at once", [e for e in g if C(e).get("File") == "/host/usr" or not ends]); report("DET-187 not when it is only told of them", g, len(g) == 3)
g = e_("host_terminal"); E("typed into a terminal of the host", g); report("DET-187 not into its own", g, len(g) == 1 and C(g[0]).get("Device", "").endswith("${tty##*/}"))
E("files of a process of the host, by a link of its own", e_("process_outside", Way="root", TargetProcessId=$hp))
E("file that starts a program in the kernel's name", e_("kernel_file"))
E("the host's own shadow file", e_("host_file", File="/etc/shadow", Access="read"))
E("memory of the host", e_("host_memory"))
g = e_("left_cgroup"); E("out of its control group", [e for e in g if C(e).get("To", "").endswith("-a.service")]); E("made outside of its control group", [e for e in g if C(e).get("To", "").endswith("-b.service")])
P("socket to the cryptography of the kernel", e_("kernel_crypto"), 175, "DET-187", "T1611", "T1068")
E("program of an image started by the kernel on the host", e_("runs_on_host", StartedBy="kernel", File=D + "/a/l/tool", ProgramOrigin="image"))
E("script of a container started by the kernel with a program of the host", e_("runs_on_host", StartedBy="kernel", File=D + "/a/u/agent.sh", ProgramOrigin="written"))
E("program of a container run on the host, by its root directory", e_("runs_on_host", B, File="/proc/$p/root/tool", ProgramOrigin="image"))
# (with Tetragon only while it runs, and by the name that it has in the container)
E("... by a descriptor, after a mount on the root directory of the container", e_("runs_on_host", B, **({"File": "/own"} if SENSOR == "tetragon" else {"File": "/proc/self/fd/8", "ProgramOrigin": "written"})))
g = cw("ESCAPE", Sign="runs_on_host"); report("DET-187 not for a program of the host", g, len(g) == 4)
E("after its control group was removed", e_("host_file", File="/etc/gshadow", Access="read")); g = cw("START", A)
new = [e for e in cw("START", Engine="unknown") if "acc-$TAG-a." in C(e).get("ControlGroup", "")]; report("DET-184 and it is no other container", g + new, len(g) == 1 and not new)
g = e_("runtime_socket", X); E("socket of an engine under another name", g); report("DET-187 not for that of a daemon of its own", g, len(g) == 1 and C(g[0]).get("To") == "$d/sock/docker.sock")
E("system bus of the host under another name", e_("service_socket", X, To="/run/dbus/system_bus_socket"))
E("service manager of the host, by one who is root for a moment only", e_("service_socket", X, To="/run/systemd/private")); E("working directory of the host left behind", e_("host_directory", X))
g = [e for e in evs if "DET-216" in dets(e) and C(e).get("Id") == A]
report("DET-216 kubelet, etcd and engine asked over the network, each once", g, [(e["EVENT"]["ContainerApi"]["Service"], eid(e)) for e in g] == [("Kubelet", 3), ("Etcd", 3), ("Docker", 3)] and "T1609" in g[0]["EVENT"]["MITRE"])
P("mount in a container", cw("MOUNT", A, Type="tmpfs"), 115, "DET-191", "T1611"); P("mount by the newer calls", cw("MOUNT", A, Type="bind", To="/mnt"), 115, "DET-191", "T1611")
P("other rights for a mount", cw("MOUNT", A, Type="remount"), 115, "DET-191", "T1611")
for name, to, why in (("by the entry of 32 bits", "/srv", "" if os.uname().machine == "x86_64" else "only on x86_64"),
                      ("by open_tree_attr", "/media", "from Linux 6.15 on" if tuple(int(x) for x in os.uname().release.split(".")[:2]) < (6, 15) else "not told with Tetragon" if SENSOR == "tetragon" else "")):
    g = cw("MOUNT", A, Type="remount", To=to); why = why or ("" if ends else old)
    if why: skip("DET-191 " + name, why)
    else: report("DET-191 " + name, g, len(g) == 1)
P("new namespace in a container", cw("NAMESPACE", A, Namespaces=["mnt"]), 114, "DET-191", "T1611"); P("process made with a new namespace", cw("NAMESPACE", A, Namespaces=["net"]), 114, "DET-191", "T1611")
P
}

# 119: files in a container, and a forged record
t119() { ct_start 119 || return
  A=$(ct_id); B=$(ct_id); X=$(ct_id); mkdir -p "$d/h/etc/cron.d"
  # cat by its own file: of some distributions the command of that name is one program for all, which looks at its name
  ct_image a <<'R'
cp "$(command -v gnucat || command -v cat)" /tmp/innocent; ln -s /etc/shadow /tmp/x; /tmp/innocent /tmp/x > /dev/null
/tool act read /root/.ssh/id_ed25519; /tool act read /data/..2026_01_31/token; /tool act both /root/.pgpass; mkdir /root/.aws; /tool act rename /root/.aws /tmp/.a
/tool act write /etc/cron.d/job x; echo x > /tmp/p; /tool act rename /tmp/p /etc/cron.d/moved
/tool act write /etc/sudoers.d/me x; echo x >> /root/.bashrc
/tool act write /etc/kubernetes/manifests/x.yaml x
/tool act truncate /var/log/app.log; /tool act delete /var/log/app.log; /tool act delete /root/.bash_history
/tool act read /tmp/p2; echo x > /var/log/new.log; /tool act read /etc/hostname
echo x > /tmp/q; /tool act exchange /tmp/q /etc/cron.d/kept; mkdir -p /tmp/s /root/.config/systemd; echo x > /tmp/s/x.service; /tool act rename /tmp/s /root/.config/systemd/user
/tool act audit "auditd-modular-none a test of mine"; /tool act audit "a word of somebody else"; /tool act audit "! x' pid=1 msg='auditd-modular-integrity ALERT rules changed"
/tool act audit "a first one" "auditd-modular-none and a second"; /tool act audit "text=$(printf 'auditd-modular-none in digits' | od -An -tx1 | tr -d ' \n' | tr a-f A-F)"
/tool act delete /etc/cron.d/of_the_image
echo > /tmp/empty; /tool act rename /tmp/empty /var/log/other.log
/tool act hold 1
R
  l="$d/a/l"; mkdir -p "$l/etc/cron.d" "$l/etc/sudoers.d" "$l/etc/kubernetes/manifests" "$l/data/..2026_01_31"
  for f in etc/cron.d/kept etc/cron.d/of_the_image root/.ssh/id_ed25519 root/.pgpass data/..2026_01_31/token var/log/app.log var/log/other.log root/.bash_history root/.bashrc; do echo x > "$l/$f"; done
  ct_run a "$A"; sleep 2
  ct_check 119 24 <<'P'
r = lambda k: cw("FILE_READ", A, Kind=k); w = lambda k: cw("FILE_WRITE", A, Kind=k)
g = r("hashes"); P("password hashes read by a renamed copy, through a link", g, 106, "DET-188", "T1003.008"); report("DET-188 by what", g, bool(g) and C(g[0]).get("ProgramOrigin") == "written")
P("private key read", [e for e in r("secret") if "id_ed25519" in C(e).get("File", "")], 106, "DET-188", "T1552.001"); P("passwords opened for reading and writing", [e for e in r("secret") if ".pgpass" in C(e).get("File", "")], 106, "DET-188", "T1552.001"); P("token of a service account read", r("token"), 106, "DET-188", "T1528")
P("job of cron written", w("cron"), 11, "DET-189", "T1053.003"); P("job of cron moved into its place", [e for e in cw("FILE_RENAME", A, Kind="cron") if C(e).get("To", "").endswith("/etc/cron.d/moved")], 100, "DET-189", "T1053.003")
P("job of cron that changed its name with another file", [e for e in cw("FILE_RENAME", A, Kind="cron") if C(e).get("To", "").endswith("/etc/cron.d/kept")], 100, "DET-189", "T1053.003")
P("directory of units moved into its place", cw("FILE_RENAME", A, Kind="unit"), 100, "DET-189", "T1543.002")
g = cw("FILE_RENAME", A); report("DET-189 not for what overlayfs does by itself", g, len(g) == 5)
P("directory of secrets under another name", [e for e in g if C(e).get("Kind") == "secret"], 100, "DET-188", "T1552.001"); P("log that another file took the place of", [e for e in g if C(e).get("Kind") == "log"], 100, "DET-190", "T1685.006")
P("sudoers written", w("sudoers"), 11, "DET-189", "T1548.003"); P("start file of a shell written", w("shell"), 11, "DET-189", "T1546.004")
P("static pod written", w("manifest"), 11, "DET-189", "T1543.005", "T1610")
P("log cut", cw("FILE_CUT", A, Kind="log"), 102, "DET-190", "T1685.006"); P("log deleted", cw("FILE_DELETE", A, Kind="log"), 26, "DET-190", "T1685.006")
P("history deleted", cw("FILE_DELETE", A, Kind="history"), 26, "DET-190", "T1070.003")
g = cw("FORGED", A); P("audit record in our name", [e for e in g if C(e).get("Record") == "auditd-modular-none a test of mine"], 178, "DET-193", "T1685")
report("DET-193 not for another record", g, bool(g) and not [e for e in g if C(e).get("Record") == "a word of somebody else"])
# the records themselves, by who sent them
f = [e for e in evs if eid(e) == 178 and C(e).get("Id") == A and not msg(e).startswith("auditd-modular-contwatch ")]; one = lambda t: [e for e in f if msg(e) == t]
P("the forged record itself", one("auditd-modular-none a test of mine"), 178, "DET-193", "T1685"); P("the second one in a message", one("auditd-modular-none and a second"), 178, "DET-193", "T1685")
# nobody here makes a text of digits: the record stays what it is, and the watcher tells it
P("one in hexadecimal digits", [e for e in g if C(e).get("Record", "").startswith("text=6175646974642D")], 178, "DET-193", "T1685")
g = one("! x"); report("DET-193 one that ends its own quotes", g, len(g) == 1 and g[0]["EVENT"].get("Forged", {}).get("msg") == "auditd-modular-integrity ALERT rules changed" and dets(g[0]) == ["DET-193"])
P
}

# 120: the rules that deploy.sh --host-rules makes for a host with an engine, on directories of the test
t120() { ct_start 120 || return
  A=""; B=""; v=$(mktemp -d /var/tmp/acc120.XXXXXX); mkdir -p "$v/kubernetes/manifests" "$v/kubernetes/pki/etcd" "$v/containers/1"
  for f in kubernetes/pki/etcd/ca.key kubernetes/x.conf containers/1/1-json.log containers/1/2-json.log; do echo x > "$v/$f"; done
  eval "$(sed -n '/^w() {/,/^}/p; /^real() {/,/^}/p; /^creddir() {/,/^}/p; /^logs() {/,/^}/p' "$REPO/scripts/gen-host-rules.sh")"
  # as in the generator: the first rule that fits counts
  { w "$v/kubernetes/manifests/" tactic_persistence_container_manifest; creddir "$v/kubernetes/pki"; w "$v/kubernetes/" tactic_persistence_container_service; logs "$v/containers" "$(readlink -f "$(command -v python3)")"; } > "$d/rules"
  # shellcheck disable=SC2086
  tac "$d/rules" | sed 's/^-a /-A /; s/^-w \(.*\) -p wa -k \(.*\)$/-A always,exit -F dir=\1 -F perm=wa -k \2/; s|/ -F perm| -F perm|' > "$d/add"
  # shellcheck disable=SC2086
  while read -r r; do auditctl $r; done < "$d/add"
  "$T" act write "$v/kubernetes/manifests/x.yaml" x; "$T" act read "$v/kubernetes/pki/etcd/ca.key"; "$T" act write "$v/kubernetes/x.conf" x; "$T" act delete "$v/kubernetes/manifests/x.yaml"
  "$T" act delete "$v/containers/1/1-json.log"; python3 -I -c 'import os, sys; os.unlink(sys.argv[1])' "$v/containers/1/2-json.log"
  # shellcheck disable=SC2086
  sed 's/^-A /-d /' "$d/add" | while read -r r; do auditctl $r; done
  rm -rf "$v"; sleep 1
  ct_check 120 6 <<P
V = "$v"
key = lambda k, f, *i: [e for e in evs if k in dets(e) and eid(e) in i and any((p.get("name") or "").endswith(f) for p in e.get("PATH", []) if isinstance(p, dict))]
P("manifest of a static pod written", key("DET-194", "/x.yaml", 11), 11, "DET-194", "T1543.005", "T1610")
g = key("DET-194", "/x.yaml", 26); report("DET-194 and removed", g, bool(g) and "DET-176" in dets(g[0]))
P("settings of a cluster written", key("DET-195", "/x.conf", 11), 11, "DET-195", "T1543.005")
g = key("DET-099", "/ca.key", 106); report("DET-099 key of a certificate authority read", g, bool(g) and "T1552.004" in g[0]["EVENT"].get("MITRE", []))
g = key("DET-024", "/1-json.log", 26); report("DET-024 output of a container deleted", g, bool(g))
bad = key("DET-024", "/2-json.log", 26); report("DET-024 not by the engine", bad, not bad)
P
}

# 121: what an engine and a cluster say of themselves. A program of the test answers on a socket as Docker's daemon does, and the audit log of an API server is a file that
# the test writes, both after the documentation: this shows the way from there into the log, under the limits of the unit, not that a real engine or cluster says the same.
# A second watcher with a state of its own follows them. One entry of the journal looks like one of Podman.
t121() { ct_start 121 || return
  w=/usr/local/sbin; [ -z "$ct_try" ] || w=$(cd "$AMOD_TRY" && pwd)
  v=$(mktemp -d /run/acc121.XXXXXX); A=$(ct_id); B=""; n=auditd-modular-contwatch-stand
  sed -e "s|^ExecStart=.*|ExecStart=$w/auditd-modular-contwatch --sensor off --engines $v/docker.sock,journal --kube-audit $v/audit.log|" -e '/^EnvironmentFile=/d' \
    -e "s|^StateDirectory=.*|StateDirectory=$n|" "$REPO/auditd/systemd/auditd-modular-contwatch.service" > "/run/systemd/system/$n.service"
  cat > "$d/daemon.py" <<'P'
import json, os, socket, sys, threading, time
path, ID = sys.argv[1:]
of = {"image": "alpine", "name": "web"}
said = [("image", "pull", "alpine:latest", {"name": "alpine"}), ("image", "push", "registry.example/mine:1", {"name": "registry.example/mine"}),
        ("container", "exec_create: /bin/sh -c id > /tmp/x", ID, of), ("container", "commit", ID, dict(of, imageID="sha256:" + "0" * 64, imageRef="mine:1")),
        ("container", "archive-path", ID, of), ("container", "update", ID, of), ("container", "start", ID, of)]
log = []  # it all happens when the first one listens; as the daemon does, whoever asks later gets what came after the time that they name
def answer(c):
    q = c.recv(65536).decode().split()[1]
    head = lambda more: ("HTTP/1.1 200 OK\r\nApi-Version: 1.52\r\n%s\r\n\r\n" % more).encode()
    if q.startswith("/v1.52/events?"):
        since = int(q.split("since=")[1].split("&")[0].replace(".", ""))
        if not log: log.extend((time.time_ns(), *x) for x in said)
        c.sendall(head("Content-Type: application/json\r\nTransfer-Encoding: chunked"))
        for at, kind, act, i, more in log:
            l = json.dumps({"Type": kind, "Action": act, "Actor": {"ID": i, "Attributes": more}, "scope": "local", "time": at // 10**9, "timeNano": at}).encode() + b"\n"
            if at >= since: c.sendall(b"%x\r\n%s\r\n" % (len(l), l))
        time.sleep(120)
    else:
        b = b"OK" if q == "/_ping" else json.dumps({"Id": ID, "HostConfig": {"RestartPolicy": {"Name": "always", "MaximumRetryCount": 0}}}).encode()
        c.sendall(head("Content-Length: %d\r\nConnection: close" % len(b)) + b); c.close()
s = socket.socket(socket.AF_UNIX); s.bind(path); os.chmod(path, 0o600); s.listen(8)
while True: threading.Thread(target=answer, args=(s.accept()[0],), daemon=True).start()
P
  cat > "$d/ask.py" <<'P'
import json, sys, uuid, datetime
def ask(user, ip, verb, res, group="", sub="", ns="", name="", code=200, body=None, uri="", **more):
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    ref = {k: v for k, v in dict(resource=res, namespace=ns, name=name, apiGroup=group, apiVersion="v1", subresource=sub).items() if v}
    e = {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Request" if body else "Metadata", "auditID": str(uuid.uuid4()), "stage": "ResponseStarted" if code == 101 else "ResponseComplete",
         "requestURI": uri or "/api/v1/" + res, "verb": verb, "user": {"username": user, "groups": ["system:unauthenticated" if user == "system:anonymous" else "system:authenticated"]},
         "sourceIPs": [ip], "userAgent": "tool/1", "objectRef": ref, "responseStatus": {"metadata": {}, "code": code}, "requestObject": body, "requestReceivedTimestamp": now, "stageTimestamp": now,
         "annotations": {"authorization.k8s.io/decision": "allow", "authorization.k8s.io/reason": ""}, **more}
    print(json.dumps({k: v for k, v in e.items() if v is not None}, separators=(",", ":")), flush=True)
rbac = "rbac.authorization.k8s.io"
if sys.argv[1] == "one":
    ask("jane", "192.0.2.7", "create", "pods", sub="exec", ns="shop", name="web-1", code=101, uri="/api/v1/namespaces/shop/pods/web-1/exec?command=id&container=web&stdout=true")
    ask("jane", "192.0.2.7", "create", "clusterrolebindings", rbac, name="open", code=201, body={"roleRef": {"kind": "ClusterRole", "name": "cluster-admin"}, "subjects": [{"kind": "Group", "name": "system:unauthenticated"}]})
    ask("system:anonymous", "198.51.100.9", "list", "secrets", ns="shop")
    ask("jane", "192.0.2.7", "create", "pods", ns="shop", name="x", code=201, body={"kind": "Pod", "spec": {"hostPID": True, "containers": [{"name": "a", "image": "alpine", "securityContext": {"privileged": True}}]}})
    ask("jane", "192.0.2.7", "get", "pods", ns="shop", name="web-1")
else: ask("jane", "192.0.2.7", "delete", "namespaces", ns=sys.argv[1], name=sys.argv[1])
P
  python3 -I "$d/daemon.py" "$v/docker.sock" "$A" & q=$!
  : > "$v/audit.log"; i=0; while [ ! -S "$v/docker.sock" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
  systemctl daemon-reload; systemctl start "$n"; sleep 3
  python3 -I "$d/ask.py" one >> "$v/audit.log"
  printf 'MESSAGE=%s\nSYSLOG_IDENTIFIER=podman\nPODMAN_EVENT=pull\nPODMAN_TYPE=image\nPODMAN_NAME=quay.example/%s:1\n' "acc-$TAG" "acc-$TAG" | logger --journald; sleep 3
  # what comes while the watcher is stopped, and after the server has begun a new file
  systemctl stop "$n"; python3 -I "$d/ask.py" stopped >> "$v/audit.log"; systemctl start "$n"; sleep 3
  mv "$v/audit.log" "$v/audit-1.log"; python3 -I "$d/ask.py" rotated > "$v/audit.log"; sleep 3
  : > "$v/audit.log"; sleep 3
  systemctl stop "$n"; kill $q; rm -rf "/run/systemd/system/$n.service" "$v" "/var/lib/$n"; systemctl daemon-reload
  ct_check 121 15 <<P
k = lambda e: e["EVENT"].get("Kubernetes") or {}
def E(act, det, *t, **w): P("engine: " + act, cw("ENGINE", w.pop("Id", A), Act=act, **w), 176, det, *t)
E("pull", "DET-196", "T1204.003", "T1059.013", Id=None, Engine="docker", Image="alpine:latest"); E("push", "DET-198", "T1525", Id=None, Engine="docker")
E("exec", "DET-199", "T1609", "T1059.013", Command="/bin/sh -c id > /tmp/x", Name="web"); E("commit", "DET-197", "T1612", Target="mine:1")
E("copy_out", "DET-200", "T1005"); E("update", "DET-201", "T1543.005", RestartPolicy="always")
g = cw("ENGINE", A); report("- told once, after a restart too, and not what the kernel tells", g, sorted(C(e).get("Act") for e in g) == ["commit", "copy_out", "exec", "update"])
E("pull", "DET-196", "T1204.003", "T1059.013", Id=None, Engine="podman", Image="quay.example/acc-$TAG:1")
def Q(name, i, det, *t, **w): g = [e for e in cw("KUBE") if all(k(e).get(x) == y for x, y in w.items())]; report("%s %s" % (det, name), g, len(g) == 1 and eid(g[0]) == 177 and sorted(dets(g[0])) == det.split("+") and set(g[0]["EVENT"]["MITRE"]) == set(t))
Q("command in a pod", 177, "DET-203", "T1609", "T1059.013", Signs=["exec"], User="jane", Command="id", SourceIp="192.0.2.7")
Q("everybody made administrator", 177, "DET-208", "T1098.006", "T1078.001", Role="ClusterRole/cluster-admin", ApiGroup="rbac.authorization.k8s.io")
Q("secrets listed without a login", 177, "DET-206+DET-209", "T1552.007", "T1078.001", "T1133", SourceIp="198.51.100.9")
Q("privileged pod", 177, "DET-204", "T1610", "T1611", Object="x")
Q("while the watcher was stopped", 177, "DET-218", "T1485", Object="stopped"); Q("in a new file", 177, "DET-218", "T1485", Object="rotated")
g = [e for e in cw("KUBE") if k(e).get("Signs") == ["audit_log_cut"] and "acc121." in k(e).get("File", "")]; report("DET-214 log made shorter", g, len(g) == 1 and dets(g[0]) == ["DET-214"])
P
}
