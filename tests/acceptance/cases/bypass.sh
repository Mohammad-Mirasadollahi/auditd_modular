# shellcheck shell=sh
# Tests 102-104: detections found without the usual command (tests/acceptance/bypass.py).
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.

# byp_run <N> <part>: runs the acts, sets pids (one JSON object)
byp_run() {
  corr_start "$1" || return 1
  bd=$(mktemp -d "/var/tmp/acc$1.XXXXXX")
  pids=$(python3 -I "$REPO/tests/acceptance/bypass.py" "$2" "$TAG" "$bd" | python3 -I -c '
import json, sys
o = {}
for ln in sys.stdin: o.update(json.loads(ln))
print(json.dumps(o))')
  rm -rf "$bd"; sleep "$3"
  [ -n "$pids" ] || { echo "FAIL  #$1 bypass.py failed"; FAIL=$((FAIL + 1)); return 1; }
}
BYP='P = json.loads("""%s""")
def of(n): return [e for e in evs if (e.get("SYSCALL") or {}).get("pid") == P.get(n)]
def sysc(n, d, i=None): return [e for e in of(n) if d in dets(e) and (i is None or eid(e) == i)]
def rec(n, text, i=None): return [e for e in evs if text in msg(e) and (" pid=%%s " %% P.get(n)) in msg(e) + " " and (i is None or eid(e) == i)]
'

# 102: system calls that do the same as the usual ones
t102() { byp_run 102 calls 7 || return
  # shellcheck disable=SC2059
  { printf "$BYP" "$pids"; cat; } > "$CAP/.code" <<'P'
report("DET-011 clone with a namespace flag", sysc("clone", "DET-011", 114))
g = rec("clone3", "enumwatch NAMESPACE_CLONE", 114); report("DET-011 clone3 with a namespace flag, not a plain one", g, bool(g) and "namespaces=uts" in msg(g[0]) and "DET-011" in dets(g[0]) and not rec("clone3_plain", "NAMESPACE_CLONE"))
report("DET-069 file created with the setuid bit by open", sysc("suid_open", "DET-069"))
report("DET-069 file created with the setuid bit by openat2, not a plain file", sysc("suid_openat2", "DET-069", 11), bool(sysc("suid_openat2", "DET-069", 11)) and not sysc("plain_openat2", "DET-069"))
report("DET-067 unnamed file by openat2", sysc("tmpfile_openat2", "DET-067", 107))
report("DET-052 setxattrat", sysc("setxattrat", "DET-052", 105))
report("DET-063 FS_IOC_FSSETXATTR", sysc("fssetxattr", "DET-063", 105))
report("DET-063 file_setattr", sysc("file_setattr", "DET-063", 105))
report("DET-083 script written with openat2 in /var/tmp", sysc("drop_openat2", "DET-083", 29))
report("DET-024 log overwritten in place", sysc("log_over", "DET-024", 11))
report("DET-024 log overwritten in place through openat2", sysc("log_openat2", "DET-024", 11))
report("DET-024 not for a line added, or a read by openat2", [], not sysc("log_append", "DET-024") and not of("log_read")[1:] and not sysc("log_read", "DET-024"))
name = lambda n: [e for e in sysc(n, "DET-058") if e["EVENT"]["Sysctl"]["Name"].endswith("ip_default_ttl")]
report("DET-058 kernel parameter written by openat2", name("sysctl_openat2"))
report("DET-058 kernel parameter written by a relative name", name("sysctl_relative"))
report("DET-066 name written to /proc/self/comm, not a read of it", sysc("comm_file", "DET-066", 113), bool(sysc("comm_file", "DET-066", 113)) and not sysc("proc_read", "DET-066"))
report("DET-106 device-mapper device removed by ioctl", sysc("dm_remove", "DET-106", 157))
report("DET-106 btrfs subvolume removed by ioctl", sysc("btrfs_destroy", "DET-106", 157))
P
  corr_check 102 17 < "$CAP/.code"; rm -f "$CAP/.code"; }

# 103: what the watchers see of an own program
t103() { systemctl is-active --quiet auditd-modular-procwatch auditd-modular-enumwatch || { echo "SKIP  #103 watchers not installed"; return; }
  byp_run 103 host 7 || return
  # shellcheck disable=SC2059
  { printf "$BYP" "$(printf '%s' "$pids" | sed 's/\\/\\\\/g')"; cat; } > "$CAP/.code" <<'P'
g = rec("listen", "enumwatch LISTEN_UNBOUND", 125); report("DET-030 listening without a bind", g, bool(g) and "DET-030" in dets(g[0]) and "port=unknown" not in msg(g[0]))
report("DET-114 memory of a process opened by an own program", rec("mem_open", "enumwatch MEMORY_ACCESS", 10))
report("DET-114 memory copied by process_vm_readv", rec("mem_vm", "enumwatch MEMORY_ACCESS", 10))
report("DET-114 not for a program that the reader started", [], not rec("mem_child", "MEMORY_ACCESS"))
g = rec("mem_child_ended", "MEMORY_ACCESS"); report("DET-114 not for 20 of them that have ended", g, not g)
report("DET-114 memory of another's process that has ended", rec("mem_ended", "enumwatch MEMORY_ACCESS", 10))
g = rec("agent", "enumwatch AGENT_CONNECT", 109); report("DET-113 agent of another user through a renamed socket", g, bool(g) and "agent=ssh-agent" in msg(g[0]) and "DET-113" in dets(g[0]))
g = rec("sock_copy", "SOCKET_SHELL", 150); report("DET-097 renamed copy of dash on a connection", g, bool(g) and "kind=shell" in msg(g[0]))
g = rec("pty_shell", "SOCKET_SHELL", 150); report("DET-097 shell behind a pseudo-terminal", g, bool(g) and "via=pty" in msg(g[0]))
g = rec("pipe_shell", "SOCKET_SHELL", 150); report("DET-097 shell behind a pipe of an own program", g, bool(g) and "via=pipe" in msg(g[0]))
report("DET-097 own program with a connection as its input", rec("sock_own", "SOCKET_SHELL", 150))
report("DET-097 not for a pipe without a connection", [], not rec("pipe_quiet", "SOCKET_SHELL"))
o = P["busy_out"]; report("DET-098 busy and connected program, not one that only computes", [], "CPU_NETWORK pid=%s " % P["busy"] in o and "pid=%s " % P["busy_alone"] not in o)
P
  corr_check 103 13 < "$CAP/.code"; rm -f "$CAP/.code"; }

# 104: what the enricher links
t104() { byp_run 104 chain 7 || return
  # shellcheck disable=SC2059
  { printf "$BYP" "$pids"; cat; } > "$CAP/.code" <<'P'
def by(t, d): return [e for e in evs if tag + t in argv(e) + str(e.get("PATH")) and d in dets(e)]
report("DET-077 library loaded by the dynamic loader", by("-ld", "DET-077"))
report("DET-077 a renamed copy of the loader", by("-ldcopy", "DET-077"))
D = [e for e in evs if "DET-107" in dets(e)]
report("DET-107 own downloader piped into a shell", D, any(e["EVENT"]["Download"]["Type"] == "Pipe" for e in D))
report("DET-107 own downloader, file renamed and run", by("-saved", "DET-107"))
report("DET-112 connection to port 22 by an own program", sysc("ssh", "DET-112"))
g = [e for e in evs if eid(e) in (4, 135) and "DET-109" in dets(e) and "falco-" + tag in json.dumps(e)]; report("DET-109 security service stopped over D-Bus", g)
S = [e for e in evs if "DET-115" in dets(e)]
report("DET-115 shell from a program on no list under sudo", S, any(e["SYSCALL"]["exe"].endswith("/dash") for e in S))
report("DET-115 a renamed copy of a shell", S, any(e["SYSCALL"]["exe"].endswith("/helper") for e in S))
g = [e for e in evs if (e["EVENT"].get("Burst") or {}).get("Type") == "MassDelete"]; report("DET-105 many processes delete", g, bool(g) and "DET-105" in dets(g[0]) and g[0]["EVENT"]["Burst"].get("By") == "session")
report("DET-117 hidden name that browsers use, by another program", [e for e in evs if "DET-117" in dets(e) and "/.org.chromium." + tag in json.dumps(e)])
report("DET-100 own program below a database server", by("-server", "DET-100"))
g = [e for e in evs if "DET-099" in dets(e) and e["SYSCALL"]["exe"] == "/usr/bin/ssh" and any(p.get("name") == "/root/.pgpass" for p in e["PATH"])]; report("DET-099 an excluded program on a file that is not its own", g, bool(g) or "cred" not in P)
P
  corr_check 104 12 < "$CAP/.code"; rm -f "$CAP/.code"; }
