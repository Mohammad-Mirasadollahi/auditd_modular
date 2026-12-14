#!/usr/bin/python3 -I
"""Per-module load test for the audit pipeline (run ON the server as root, from an SSH session).

For each scenario, a worker drives the syscalls that one rule module audits, first at a fixed "busy server" rate,
then as fast as one process can. While it runs, the audit pipeline is measured:

  ops/s, us/op             worker throughput; sys_us/op is kernel time per operation, which includes the
                           cost of building audit records in the calling process
  auditd/laurel/enrich/procwatch %   CPU of each daemon over the window plus drain (100% = one core)
  rss                      resident memory of each daemon after the window (MB)
  backlog_max, lost        kernel audit queue (read over netlink, no auditctl exec) and lost-record delta
  events, MB               lines and bytes Laurel wrote
  drain_s                  time from the end of the load until a marker sent after it reaches the end of the
                           pipeline (enricher log if installed, else Laurel's log)

Safety: a guard reads the backlog every 0.1 s and stops the load when it exceeds --guard (default 25% of
backlog_limit). With failure=1 and backlog_wait_time, a full queue makes every audited syscall wait, so the
guard keeps the test far from that point. Load processes are also stopped on Ctrl-C.

Scenarios that use "auid" rules can also run with --noauid: the same worker in a systemd service (auid unset),
where those rules do not match. The difference is the cost of the audit records themselves.

Usage: python3 tests/perf/stress.py [--list] [--rate 100] [--secs 20] [--max-secs 10] [--noauid] [scenario ...]
       python3 tests/perf/stress.py --capacity --secs 15      (this host's sustained events/s: step ramp)
       python3 tests/perf/stress.py --secs 300 mix:exec:50,thread:50,file_churn:50   (concurrent workers, soak)
Sources: audit_status / AUDIT_GET / AUDIT_USER in linux/audit.h
         https://github.com/torvalds/linux/blob/master/include/uapi/linux/audit.h
         auditctl(8) backlog_wait_time, -f https://man7.org/linux/man-pages/man8/auditctl.8.html
"""
import argparse
import ctypes
import json
import re
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

WORK = "/var/tmp/auditd-modular-perf"
LAUREL_LOG = "/var/log/laurel/audit.log"
ENRICH_LOG = "/var/log/auditd-modular/audit.log"
TAG = f"perf{int(time.time())}"
libc = ctypes.CDLL(None, use_errno=True)

# ---------------------------------------------------------------- netlink audit status (no exec of auditctl)
AUDIT_GET, AUDIT_USER = 1000, 1005
NLM_F_REQUEST, NLM_F_ACK = 1, 4


def audit_status():
    """Return dict(enabled, failure, pid, rate_limit, backlog_limit, lost, backlog) from the kernel."""
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 9)  # NETLINK_AUDIT
    try:
        s.send(struct.pack("=LHHLL", 16, AUDIT_GET, NLM_F_REQUEST, 1, 0))
        while True:
            data = s.recv(8192)
            ln, typ = struct.unpack_from("=LH", data)
            if typ == AUDIT_GET:
                f = struct.unpack_from("=7L", data, 16)
                return dict(zip(("mask", "enabled", "failure", "pid", "rate_limit", "backlog_limit", "lost"),
                                f)) | {"backlog": struct.unpack_from("=L", data, 16 + 28)[0]}
    finally:
        s.close()


def audit_marker(text):
    """Send a USER record through the kernel into auditd/Laurel (like auditctl -m, without an exec)."""
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 9)
    try:
        body = text.encode() + b"\0"
        s.send(struct.pack("=LHHLL", 16 + len(body), AUDIT_USER, NLM_F_REQUEST | NLM_F_ACK, 2, 0) + body)
        s.recv(8192)
    finally:
        s.close()


# ---------------------------------------------------------------- workloads (run in the worker process)
def setup_dirs():
    if os.geteuid() == 0:
        os.makedirs(WORK, exist_ok=True)


def w_exec():
    pid = os.posix_spawn("/bin/true", ["/bin/true"], {})
    os.waitpid(pid, 0)


def w_exec_tmp():
    p = f"/tmp/.{TAG}-true"
    if not os.path.exists(p):
        shutil.copy("/bin/true", p)
        os.chmod(p, 0o700)
    pid = os.posix_spawn(p, [p], {})
    os.waitpid(pid, 0)


def w_exec_setuid():
    # nobody runs a setuid-root program: uid != euid = 0 (module 04). --version exits at once.
    pid = os.fork()
    if pid == 0:
        try:
            os.setgid(65534)
            os.setuid(65534)
            fd = os.open("/dev/null", os.O_WRONLY)
            os.dup2(fd, 1)
            os.dup2(fd, 2)
            os.execv("/usr/bin/passwd", ["/usr/bin/passwd", "--version"])
        finally:
            os._exit(127)
    os.waitpid(pid, 0)


def w_fork():
    pid = os.fork()
    if pid == 0:
        os._exit(0)
    os.waitpid(pid, 0)


def w_thread():
    t = threading.Thread(target=lambda: None)
    t.start()
    t.join()


def w_memfd():
    os.close(os.memfd_create("perf"))


_victim = []


def w_kill():
    if not _victim:
        # a child that ignores SIGTERM; SIGTERM with auid set is audited (module 25)
        _victim.append(subprocess.Popen([sys.executable, "-I", "-c",
                                         "import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(3600)"]))
        time.sleep(0.3)
    os.kill(_victim[0].pid, signal.SIGTERM)


def _write(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(fd, b"x")
    os.close(fd)


def w_watch_cron():
    # dot-file: cron ignores names containing '.' (watch on /etc/cron.d, module 30)
    _write(f"/etc/cron.d/.{TAG}")


def w_watch_profile():
    # profile.d sources only *.sh (watch on /etc/profile.d, module 30)
    _write(f"/etc/profile.d/.{TAG}")


def w_watch_systemd():
    # not a unit name, ignored by systemd (watch on /etc/systemd/system, module 30)
    _write(f"/etc/systemd/system/.{TAG}")


def w_shadow_read():
    # -w /etc/shadow -p rwa (module 40): every read is audited
    with open("/etc/shadow", "rb") as f:
        f.read(1)


def w_file_churn():
    # create, rename, truncate, utime, unlink with auid set (module 35)
    p = f"{WORK}/f"
    _write(p)
    os.rename(p, p + "2")
    os.truncate(p + "2", 0)
    os.utime(p + "2", (0, 0))
    os.unlink(p + "2")


def w_var_log():
    # open with O_TRUNC and unlink under /var/log (module 35)
    p = f"/var/log/.{TAG}"
    _write(p)
    os.unlink(p)


def w_chmod_chown():
    # chmod and chown with auid set (modules 40, 45)
    p = f"{WORK}/c"
    if not os.path.exists(p):
        _write(p)
    os.chmod(p, 0o640)
    os.chown(p, 0, 0)


def w_chmod_setuid():
    # chmod with the setuid bit (module 34)
    p = f"{WORK}/s"
    if not os.path.exists(p):
        _write(p)
    os.chmod(p, 0o4700)
    os.chmod(p, 0o700)


def w_setuid():
    # setresuid with auid set (module 40); root setting its own ids is a no-op
    os.setresuid(0, 0, 0)


def w_tmpfile():
    # O_TMPFILE with auid set (module 45)
    os.close(os.open(WORK, os.O_TMPFILE | os.O_WRONLY, 0o600))


_srv = []


def w_connect_tcp_lo():
    # TCP connect to a local listener (module 50); Laurel drops 127.0.0.1 in filter-sockaddr
    if not _srv:
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        s.listen(1024)
        _srv.append(s)

        def acc():
            while True:
                c, _ = s.accept()
                c.close()
        threading.Thread(target=acc, daemon=True).start()
    c = socket.socket()
    c.connect(_srv[0].getsockname())
    c.close()


def w_connect_udp():
    # UDP connect to a TEST-NET-1 address (RFC 5737): no packet is sent, but connect is audited and Laurel
    # writes it (not loopback). Same pattern as a resolver query (module 50).
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    c.connect(("192.0.2.1", 53))
    c.close()


def w_sendto_udp():
    # UDP sendto without connect (module 50, DET-029): a datagram to TEST-NET-1 (RFC 5737), the pattern of a
    # resolver or a beacon that does not connect. One event each.
    if not _srv:
        _srv.append(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    _srv[0].sendto(b"x", ("192.0.2.1", 9))


def w_exec_kill9():
    # a child killed by SIGKILL: exec event, kill syscall (DET-014, any user) and the process watcher's
    # KILLED record (DET-080); no end event (the child makes no exit_group call)
    p = subprocess.Popen(["/bin/sleep", "60"])
    os.kill(p.pid, signal.SIGKILL)
    p.wait()


_n = [0]


def w_exec_longargv():
    # exec with a long, different command line each time (8 kB, like a long Java or Node command line): the
    # enricher caches every command line (bounded by entries, not bytes) and copies it into the events that
    # refer to it, so this measures its memory per entry and how much larger its output is than Laurel's
    _n[0] += 1
    args = ["/bin/true", f"--run={_n[0]}"] + [f"--opt{i}=" + "v" * 60 for i in range(128)]
    pid = os.posix_spawn("/bin/true", args, {})
    os.waitpid(pid, 0)


def w_connect_forked():
    # a forked child (no exec) that connects, like a server's worker or a backdoor that forks: the enricher has
    # no exec event for it and reads /proc once per process
    pid = os.fork()
    if pid == 0:
        try:
            c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            c.connect(("192.0.2.1", 53))
        finally:
            os._exit(0)
    os.waitpid(pid, 0)


def w_syscall_mix():
    # common syscalls that no rule audits (stat, open/read/close of a world-readable file, getppid): the cost
    # every process on the host pays for the audit rules being loaded (see --challenge, syscall tax)
    os.stat("/")
    fd = os.open("/etc/hostname", os.O_RDONLY)
    os.read(fd, 64)
    os.close(fd)
    os.getppid()


def w_bind_udp():
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    c.bind(("0.0.0.0", 0))
    c.close()


def w_unaudited():
    # control: getppid is not audited by any module
    os.getppid()


SCENARIOS = {
    # name: (function, modules, auid-dependent)
    "control_getppid": (w_unaudited, "none (control)", False),
    "exec": (w_exec, "10 + 12 (+04/05 checked, no match)", False),
    "exec_tmp": (w_exec_tmp, "05 + 10", False),
    "exec_setuid": (w_exec_setuid, "04 + 10 + 11 + 40", False),
    "fork": (w_fork, "11", False),
    "thread": (w_thread, "11 (clone3: threads not excluded)", False),
    "memfd": (w_memfd, "20", False),
    "kill_sigterm": (w_kill, "25", True),
    "watch_cron_d": (w_watch_cron, "30 (watch)", False),
    "watch_profile_d": (w_watch_profile, "30 (watch)", False),
    "watch_systemd": (w_watch_systemd, "30 (watch)", False),
    "shadow_read": (w_shadow_read, "40 (watch r)", False),
    "file_churn": (w_file_churn, "35", True),
    "var_log_trunc": (w_var_log, "35 (/var/log)", False),
    "chmod_chown": (w_chmod_chown, "40 + 45", True),
    "chmod_setuid": (w_chmod_setuid, "34 + 40", False),
    "setresuid": (w_setuid, "40", True),
    "tmpfile": (w_tmpfile, "45", True),
    "connect_tcp_lo": (w_connect_tcp_lo, "50", False),
    "connect_udp": (w_connect_udp, "50", False),
    "bind_udp": (w_bind_udp, "50", False),
    "sendto_udp": (w_sendto_udp, "50 (sendto)", False),
    "exec_kill9": (w_exec_kill9, "10 + 12 + 25 + process watcher", False),
    "exec_longargv": (w_exec_longargv, "10 + 12 (8 kB command lines)", False),
    "connect_forked": (w_connect_forked, "11 + 50 (forked child, no exec)", False),
    "syscall_mix": (w_syscall_mix, "none (unaudited syscalls)", False),
}


def worker(name, rate, secs, guard):
    """Run one scenario; rate 0 = as fast as possible. Prints a JSON result line."""
    setup_dirs()
    fn = SCENARIOS[name][0]
    fn()  # warm-up (creates listeners, files)
    stop_flag = []
    # Reading the audit status needs root; a worker under --as-uid runs only unaudited syscalls (no guard needed)
    guarded = os.geteuid() == 0

    def watch():
        while guarded and not stop_flag:
            try:
                if audit_status()["backlog"] > guard:
                    stop_flag.append("guard")
            except OSError:
                pass
            time.sleep(0.1)
    threading.Thread(target=watch, daemon=True).start()
    r0 = os.times()
    t0 = time.monotonic()
    n = 0
    end = t0 + secs
    while not stop_flag:
        now = time.monotonic()
        if now >= end:
            break
        if rate:
            due = t0 + n / rate
            if due > now:
                time.sleep(min(due - now, 0.05))
                continue
        fn()
        n += 1
        # The watcher thread can be starved (GIL) by a tight loop: a single process reached 15 844 of 16 384
        # in the lab. Check synchronously as well.
        if guarded and n % 256 == 0 and audit_status()["backlog"] > guard:
            stop_flag.append("guard")
    el = time.monotonic() - t0
    r1 = os.times()
    stop_flag.append("done")
    for v in _victim:
        v.kill()
        v.wait()
    sys_t = (r1.system - r0.system) + (r1.children_system - r0.children_system)
    usr_t = (r1.user - r0.user) + (r1.children_user - r0.children_user)
    print(json.dumps({"ops": n, "elapsed": el, "sys": sys_t, "user": usr_t,
                      "guard": stop_flag[0] == "guard"}))


# ---------------------------------------------------------------- measurement (orchestrator)
TCK = os.sysconf("SC_CLK_TCK")


def pids(name, arg=None):
    """Processes whose comm is name; with arg, also one of whose arguments ends in arg. comm is cut at 15
    characters, so the enricher, the process watcher and the capacity monitor all show "auditd-modular-"."""
    out = []
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                with open(f"/proc/{p}/comm") as f:
                    if f.read().strip() != name:
                        continue
                if arg:
                    with open(f"/proc/{p}/cmdline", "rb") as f:
                        if not any(a.endswith(arg.encode()) for a in f.read().split(b"\0")):
                            continue
                out.append(int(p))
            except OSError:
                pass
    return out


def daemons():
    return {"auditd": pids("auditd"), "laurel": pids("laurel"),
            "enrich": pids("auditd-modular-", "-enrich"), "procwatch": pids("auditd-modular-", "-procwatch"),
            "capacity": pids("auditd-modular-", "-capacity")}


def cpu_ticks(ps):
    t = 0
    for p in ps:
        try:
            with open(f"/proc/{p}/stat") as f:
                fields = f.read().rsplit(")", 1)[1].split()
            t += int(fields[11]) + int(fields[12])
        except (OSError, IndexError):
            pass
    return t


def rss_mb(ps):
    t = 0
    for p in ps:
        try:
            with open(f"/proc/{p}/status") as f:
                for ln in f:
                    if ln.startswith("VmRSS:"):
                        t += int(ln.split()[1])
        except OSError:
            pass
    return t / 1024


def proc_sum(ps, fn):
    t = 0
    for p in ps:
        try:
            t += fn(p)
        except (OSError, ValueError, IndexError):
            pass
    return t


def _io_wchar(p):
    # bytes passed to write(2) and similar: the daemon's own log writes plus anything else it writes (state)
    with open(f"/proc/{p}/io") as f:
        for ln in f:
            if ln.startswith("wchar:"):
                return int(ln.split()[1])
    return 0


def _ctxt(p):
    # context switches: each one is a wakeup of the daemon
    n = 0
    with open(f"/proc/{p}/status") as f:
        for ln in f:
            if ln.startswith(("voluntary_ctxt_switches", "nonvoluntary_ctxt_switches")):
                n += int(ln.split()[1])
    return n


def _fds(p):
    return len(os.listdir(f"/proc/{p}/fd"))


def snapshot(d):
    """CPU ticks, written bytes, context switches, open files and RSS of each daemon."""
    return {k: {"cpu": cpu_ticks(v), "wchar": proc_sum(v, _io_wchar), "ctxt": proc_sum(v, _ctxt),
                "fds": proc_sum(v, _fds), "rss": rss_mb(v)} for k, v in d.items()}


def add_deltas(r, d, s0, s1, wall):
    for k in d:
        cpu_s = (s1[k]["cpu"] - s0[k]["cpu"]) / TCK
        r[f"{k}_cpu"] = round(cpu_s / wall * 100, 1)
        r[f"{k}_cpu_s"] = round(cpu_s, 3)
        r[f"{k}_wchar_MB"] = round((s1[k]["wchar"] - s0[k]["wchar"]) / 1e6, 3)
        r[f"{k}_wakeups_s"] = round((s1[k]["ctxt"] - s0[k]["ctxt"]) / wall, 1)
        r[f"{k}_fds"] = s1[k]["fds"]
        r[f"{k}_fds_start"] = s0[k]["fds"]
        r[f"{k}_rss"] = round(s1[k]["rss"], 1)
        r[f"{k}_rss_start"] = round(s0[k]["rss"], 1)


class LogCounter:
    """Counts lines and bytes appended to a file that is rotated by rename (file -> file.1), and optionally
    watches for a text. poll() keeps the file open, so a rotation is followed however often it happens."""

    def __init__(self, path, from_end=True, count=None):
        self.path = path
        self.f = open(path, "rb")
        if from_end:
            self.f.seek(0, 2)
        self.lines = self.bytes = 0
        self.tail = b""
        self.count, self.hits, self.part = count, 0, b""  # complete lines that contain count

    def _take(self, chunk, find):
        self.lines += chunk.count(b"\n")
        self.bytes += len(chunk)
        if self.count:
            *full, self.part = (self.part + chunk).split(b"\n")
            self.hits += sum(1 for ln in full if self.count in ln)
        if find:
            data = self.tail + chunk
            self.tail = data[-len(find):]
            return find in data
        return False

    def poll(self, find=None):
        hit = False
        while True:
            chunk = self.f.read(1 << 20)
            if chunk:
                hit = self._take(chunk, find) or hit
                continue
            try:
                if os.stat(self.path).st_ino != os.fstat(self.f.fileno()).st_ino:
                    # rotated: the writer may have added lines to the old file after our last read and before
                    # the rename; read them before moving on (they were missed before)
                    while chunk := self.f.read(1 << 20):
                        hit = self._take(chunk, find) or hit
                    self.f.close()
                    self.f = open(self.path, "rb")
                    continue
            except OSError:
                pass
            return hit


def wait_marker(lc, marker, timeout=120):
    """Seconds until marker appears in the counter's file, or None."""
    t0 = time.monotonic()
    m = marker.encode()
    while time.monotonic() - t0 < timeout:
        if lc.poll(m):
            return time.monotonic() - t0
        time.sleep(0.05)
    return None


def run_worker(name, rate, secs, guard, noauid, uid=None):
    cmd = [sys.executable, "-I", os.path.abspath(__file__), "--worker", name,
           "--rate", str(rate), "--secs", str(secs), "--guard", str(guard)]
    if uid is not None:
        cmd += ["--as-uid", str(uid)]
    if noauid:
        # a transient service has no login uid: rules with auid!=unset do not match
        cmd = ["systemd-run", "--quiet", "--wait", "--pipe", "--collect", "-E", f"PERF_TAG={TAG}", "--"] + cmd
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=secs + 120)
    for ln in out.stdout.splitlines()[::-1]:
        if ln.startswith("{"):
            return json.loads(ln)
    raise RuntimeError(f"worker {name} failed: {out.stderr.strip()[-500:]}")


def plugin_overflow():
    """auditd's "plugin queue overflow detected" (yes/no, set until auditd restarts), from its state report
    (auditctl --signal state writes /run/audit/auditd.state); None if unknown."""
    try:
        before = os.stat("/run/audit/auditd.state").st_mtime_ns
    except OSError:
        before = 0
    subprocess.run(["auditctl", "--signal", "state"], capture_output=True)
    for _ in range(20):
        try:
            if os.stat("/run/audit/auditd.state").st_mtime_ns != before:
                break
        except OSError:
            pass
        time.sleep(0.1)
    try:
        for line in open("/run/audit/auditd.state"):
            if line.startswith("plugin queue overflow detected"):
                return line.split("=", 1)[1].strip() == "yes"
    except OSError:
        pass
    return None


def plugin_drops(since, overflow0):
    """Events auditd dropped for its plugins (Laurel) since a wall-clock time: one "queue to plugins is full"
    line in auditd's journal per event, until auditd stops reporting ("reporting limit reached"); so a lower
    bound. The kernel's lost counter does not see these. After the limit auditd logs nothing more until it
    restarts (lab), so the state report's overflow flag is read too: set during the run means at least 1; already
    set before it, drops of this run cannot be seen ("unknown", restart auditd for a clean measurement)."""
    out = subprocess.run(["journalctl", "-u", "auditd", "--since", f"@{since:.3f}", "-o", "cat", "--no-pager"],
                         capture_output=True, text=True).stdout
    n = out.count("queue to plugins is full")
    if "reporting limit reached" in out:
        return f">={n}"
    if n == 0 and overflow0 is not False:
        return "unknown (overflow before the run)" if overflow0 else n
    if n == 0 and plugin_overflow():
        return ">=1"
    return n


def measure(name, rate, secs, guard, noauid=False, count=None, uid=None):
    d = daemons()
    w0 = time.time()
    ov0 = plugin_overflow()
    st0 = audit_status()
    s0 = snapshot(d)
    lc = LogCounter(LAUREL_LOG, count=count)
    end_log = ENRICH_LOG if d["enrich"] and os.path.exists(ENRICH_LOG) else LAUREL_LOG
    ec = LogCounter(end_log) if end_log != LAUREL_LOG else None
    maxbl = [0]
    done = []
    lock = threading.Lock()

    def sample():
        while not done:
            try:
                maxbl[0] = max(maxbl[0], audit_status()["backlog"])
            except OSError:
                pass
            with lock:
                lc.poll()
                if ec:
                    ec.poll()
            time.sleep(0.1)
    th = threading.Thread(target=sample, daemon=True)
    th.start()
    t0 = time.monotonic()
    if name.startswith("mix:"):
        parts = [(x.split(":")[0], int(x.split(":")[1])) for x in name[4:].split(",")]
        outs = [None] * len(parts)

        def one(i, sc, rt):
            outs[i] = run_worker(sc, rt, secs, guard, noauid, uid)
        ths = [threading.Thread(target=one, args=(i, sc, rt)) for i, (sc, rt) in enumerate(parts)]
        [t.start() for t in ths]
        [t.join() for t in ths]
        res = {"ops": sum(o["ops"] for o in outs), "elapsed": max(o["elapsed"] for o in outs),
               "sys": sum(o["sys"] for o in outs), "guard": any(o["guard"] for o in outs)}
        rate = sum(rt for _, rt in parts)
    else:
        res = run_worker(name, rate, secs, guard, noauid, uid)
    t_load = time.monotonic() - t0
    # Only [A-Za-z0-9_-]: Laurel parses USER text into key/value pairs at ':' and '='
    marker = re.sub(r"[^A-Za-z0-9_-]", "_", f"{TAG}-mark-{name}-{rate}-{int(noauid)}-{time.monotonic_ns()}")
    done.append(1)
    th.join()  # the sampler must not read past the marker
    audit_marker(marker)
    drain = wait_marker(ec or lc, marker)
    if count:
        # Records written by a daemon after it saw the event (the process watcher's KILLED) can come after the
        # marker: wait for them, at most 3 s, or they are missed here and counted in the next measurement
        end = time.monotonic() + 3
        while lc.hits < res["ops"] and time.monotonic() < end:
            time.sleep(0.05)
            lc.poll()
    wall = time.monotonic() - t0
    s1 = snapshot(d)
    lc.poll()
    st1 = audit_status()
    ops = res["ops"]
    r = {
        "scenario": name, "modules": "mix" if name.startswith("mix:") else SCENARIOS[name][1], "rate": rate or "max", "auid": "unset" if noauid else "set",
        "ops": ops, "ops_s": round(ops / res["elapsed"], 1),
        "us_op": round(res["elapsed"] / ops * 1e6, 1) if ops else None,
        "sys_us_op": round(res["sys"] / ops * 1e6, 1) if ops else None,
        "events": lc.lines, "events_per_op": round(lc.lines / ops, 2) if ops else None,
        "MB": round(lc.bytes / 1e6, 2), "enrich_MB": round(ec.bytes / 1e6, 2) if ec else None,
        "backlog_max": maxbl[0], "lost": st1["lost"] - st0["lost"], "plugin_dropped": plugin_drops(w0, ov0),
        "drain_s": round(drain, 2) if drain is not None else "timeout",
        "guard_stop": res["guard"], "load_s": round(t_load, 1), "wall_s": round(wall, 2),
        "sys_s": round(res["sys"], 3), "elapsed_s": round(res["elapsed"], 3), "hits": lc.hits,
    }
    add_deltas(r, d, s0, s1, wall)
    return r


def cleanup():
    for p in (f"/etc/cron.d/.{TAG}", f"/etc/profile.d/.{TAG}", f"/etc/systemd/system/.{TAG}",
              f"/var/log/.{TAG}", f"/tmp/.{TAG}-true"):
        try:
            os.unlink(p)
        except OSError:
            pass
    shutil.rmtree(WORK, ignore_errors=True)


CAP_STEPS = [250, 500, 750, 1000, 1250, 1500, 1750, 2000, 2500, 3000, 3500, 4000, 5000, 6000, 8000, 10000,
             12500, 15000, 20000, 25000, 30000, 40000, 50000]


def capacity(secs, guard, out):
    """Raise the rate of audited, written events (UDP connect, 1 event each) step by step. A step is steady when
    the rate was reached, nothing was lost, and the queue never held more than 0.1 s of events (min 200).
    A failed step is repeated once (background spikes). Capacity = the last steady step."""
    print("rate_ev_s\treached_ev_s\tbacklog_max\tlost\tauditd_cpu\tlaurel_cpu\tenrich_cpu\tsteady", flush=True)
    last = None
    r = None
    steady = False
    for r in CAP_STEPS:
        n = -(-r // 5000)  # one worker per 5 000 ops/s
        spec = "mix:" + ",".join(f"connect_udp:{r // n}" for _ in range(n))
        for attempt in (1, 2):
            res = measure(spec, 0, secs, guard)
            reached = res["ops_s"]
            steady = (res["lost"] == 0 and not res["guard_stop"] and reached >= 0.95 * r
                      and res["backlog_max"] <= max(200, r // 10))
            print(f"{r}\t{reached:.0f}\t{res['backlog_max']}\t{res['lost']}\t{res['auditd_cpu']}\t{res['laurel_cpu']}\t"
                  f"{res['enrich_cpu']}\t{'yes' if steady else 'no'}{'' if attempt == 1 else ' (retry)'}", flush=True)
            if out:
                with open(out, "a") as f:
                    f.write(json.dumps(res | {"capacity_step": r, "steady": steady}) + "\n")
            time.sleep(3)
            if steady:
                break
        if not steady:
            break
        last = r
    if last is None:
        print("CAPACITY: below 250 events/s (or the background load is already high)")
    elif steady:
        print(f"CAPACITY: at least {last} events/s (highest step tested)")
    else:
        print(f"CAPACITY: {last} events/s sustained (not steady at {r}); compare with the peak of scripts/measure.sh")
        print("Set the ceiling of this host to the lowest of several runs: sh scripts/deploy.sh --ceiling N --apply")
    return last


def main():
    p = argparse.ArgumentParser()
    p.add_argument("scenarios", nargs="*")
    p.add_argument("--list", action="store_true")
    p.add_argument("--rate", type=int, default=100, help="fixed-rate phase, ops/s (0 = skip)")
    p.add_argument("--secs", type=int, default=20)
    p.add_argument("--max-secs", type=int, default=10, help="max-rate phase seconds (0 = skip)")
    p.add_argument("--noauid", action="store_true", help="also run auid-dependent scenarios with auid unset")
    p.add_argument("--guard", type=int, default=0, help="stop load above this backlog (default 25%% of limit)")
    p.add_argument("--out", help="append JSON results here")
    p.add_argument("--worker")
    p.add_argument("--as-uid", type=int, help=argparse.SUPPRESS)
    p.add_argument("--capacity", action="store_true",
                   help="find the sustained events/s of this host's pipeline (step ramp, --secs per step)")
    a = p.parse_args()
    if a.list:
        for k, v in SCENARIOS.items():
            print(f"{k:18} modules {v[1]}{'  (auid)' if v[2] else ''}")
        return
    if a.worker:
        global TAG
        TAG = os.environ.get("PERF_TAG", TAG)
        if a.as_uid is not None:
            # Switch user, then fork: the audit context of a task is decided when it is created (task filter
            # list), so only the child runs under the rules that match the new uid (--challenge, syscall tax)
            os.setgroups([])
            os.setresgid(a.as_uid, a.as_uid, a.as_uid)
            os.setresuid(a.as_uid, a.as_uid, a.as_uid)
            pid = os.fork()
            if pid:
                os._exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
        return worker(a.worker, a.rate, a.secs, a.guard)
    if os.geteuid() != 0:
        sys.exit("run as root")
    st = audit_status()
    guard = a.guard or st["backlog_limit"] // 4
    os.environ["PERF_TAG"] = TAG
    if a.capacity:
        print(f"# tag {TAG}  backlog_limit={st['backlog_limit']} guard={guard} cpus={os.cpu_count()}", flush=True)
        try:
            capacity(a.secs, guard, a.out)
        finally:
            cleanup()
        return
    names = a.scenarios or list(SCENARIOS)
    print(f"# tag {TAG}  enabled={st['enabled']} failure={st['failure']} backlog_limit={st['backlog_limit']} "
          f"guard={guard}  daemons={ {k: v for k, v in daemons().items()} }", flush=True)
    cols = ("scenario", "rate", "auid", "ops_s", "us_op", "sys_us_op", "events_per_op", "auditd_cpu",
            "laurel_cpu", "enrich_cpu", "procwatch_cpu", "backlog_max", "lost", "drain_s", "MB", "guard_stop")
    print("\t".join(cols), flush=True)
    try:
        for n in names:
            if n.startswith("mix:"):
                r = measure(n, 0, a.secs, guard)
                print("\t".join(str(r.get(c)) for c in cols), flush=True)
                print("# rss MB start->end: " + ", ".join(f"{k} {r[k + '_rss_start']}->{r[k + '_rss']}"
                                                         for k in ("auditd", "laurel", "enrich", "procwatch")), flush=True)
                if a.out:
                    with open(a.out, "a") as f:
                        f.write(json.dumps(r) + "\n")
                continue
            phases = ([a.rate] if a.rate else []) + ([0] if a.max_secs else [])
            for rate in phases:
                variants = [False] + ([True] if a.noauid and SCENARIOS[n][2] else [])
                for na in variants:
                    r = measure(n, rate, a.secs if rate else a.max_secs, guard, na)
                    print("\t".join(str(r.get(c)) for c in cols), flush=True)
                    if a.out:
                        with open(a.out, "a") as f:
                            f.write(json.dumps(r) + "\n")
                    time.sleep(2)
    finally:
        cleanup()


if __name__ == "__main__":
    main()
