"""Workloads: processes (exec, fork, threads, memfd, signals, setuid, unaudited calls)."""
import os
import shutil
import signal
import subprocess
import sys
import threading
import time

from . import common
from .common import WORK


def setup_dirs():
    if os.geteuid() == 0:
        os.makedirs(WORK, exist_ok=True)


def w_exec():
    pid = os.posix_spawn("/bin/true", ["/bin/true"], {})
    os.waitpid(pid, 0)


def w_exec_tmp():
    p = f"/tmp/.{common.TAG}-true"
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


def w_syscall_mix():
    # common syscalls that no rule audits (stat, open/read/close of a world-readable file, getppid): the cost
    # every process on the host pays for the audit rules being loaded (see --challenge, syscall tax)
    os.stat("/")
    fd = os.open("/etc/hostname", os.O_RDONLY)
    os.read(fd, 64)
    os.close(fd)
    os.getppid()


def w_unaudited():
    # control: getppid is not audited by any module
    os.getppid()
