#!/usr/bin/python3 -I
"""The acts of tests 102 to 104, each done without the usual command: by system calls of this program, by copies of a program
under another name, or over another interface. Harmless: files and processes of its own, a value written back unchanged, a
device and a unit that nobody uses.

Usage: bypass.py calls|host|chain TAG DIR    prints {"act": pid, ...}
"""
import ctypes as c
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import warnings

warnings.simplefilter("ignore", DeprecationWarning)  # fork beside a thread that only serves a socket
L = c.CDLL(None, use_errno=True)
WHAT, TAG, DIR = sys.argv[1:4]
PIDS = {}
AT = -100


def sc(n, *x):
    return L.syscall(c.c_long(n), *[c.c_long(a) if isinstance(a, int) else a for a in x])


def openat2(path, flags, mode=0, at=AT):
    return sc(437, at, path.encode(), c.create_string_buffer(struct.pack("QQQ", flags, mode, 0), 24), 24)


def act(name, f, wait=True):
    """f in a process of its own"""
    sys.stdout.flush()
    pid = os.fork()
    if pid == 0:
        try:
            f()
        except Exception as e:  # the check then finds nothing
            print(name, repr(e), file=sys.stderr)
        os._exit(0)
    PIDS[name] = pid
    if wait:
        os.waitpid(pid, 0)
    return pid


def own_address():
    """an address of this host that is not loopback (nothing is sent)"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(("192.0.2.1", 9))
    return s.getsockname()[0]


def calls():
    p = lambda n: os.path.join(DIR, TAG + "-" + n)

    def child(r):
        if r == 0:
            os._exit(0)
        if r > 0:
            os.waitpid(r, 0)
    NEWUTS, SIGCHLD = 0x04000000, 17
    act("clone", lambda: child(sc(56, NEWUTS | SIGCHLD, 0, 0, 0, 0)))
    act("clone3", lambda: child(sc(435, c.create_string_buffer(struct.pack("8Q", NEWUTS, 0, 0, 0, SIGCHLD, 0, 0, 0), 64), 64)))
    act("clone3_plain", lambda: child(sc(435, c.create_string_buffer(struct.pack("8Q", 0, 0, 0, 0, SIGCHLD, 0, 0, 0), 64), 64)))
    act("suid_open", lambda: os.open(p("suid1"), os.O_CREAT | os.O_WRONLY, 0o4755))
    act("suid_openat2", lambda: openat2(p("suid2"), os.O_CREAT | os.O_WRONLY, 0o4755))
    act("plain_openat2", lambda: openat2(p("plain"), os.O_CREAT | os.O_WRONLY, 0o644))
    act("tmpfile_openat2", lambda: openat2(DIR, os.O_TMPFILE | os.O_RDWR, 0o600))
    t = p("attr")
    open(t, "w").close()
    v = c.create_string_buffer(b"x")
    act("setxattrat", lambda: sc(463, AT, t.encode(), 0, b"user.acc", c.create_string_buffer(struct.pack("QII", c.addressof(v), 1, 0)), 16))

    def fsx():
        f, b = os.open(t, os.O_RDONLY), c.create_string_buffer(28)
        L.ioctl(f, c.c_ulong(0x801c581f), b)   # FS_IOC_FSGETXATTR, written back as it is
        L.ioctl(f, c.c_ulong(0x401c5820), b)
    act("fssetxattr", fsx)
    act("file_setattr", lambda: sc(469, AT, t.encode(), c.create_string_buffer(24), 24, 0))
    d = "/var/tmp/" + TAG + "-drop"
    act("drop_openat2", lambda: os.write(openat2(d, os.O_CREAT | os.O_WRONLY, 0o755), b"#!/bin/sh\n"))
    log = "/var/log/" + TAG + ".log"
    with open(log, "w") as f:
        f.write("one\ntwo\n")
    act("log_over", lambda: os.write(os.open(log, os.O_RDWR), b"xxx"))
    act("log_openat2", lambda: os.write(openat2(log, os.O_WRONLY), b"yyy"))
    act("log_append", lambda: os.write(os.open(log, os.O_WRONLY | os.O_APPEND), b"three\n"))
    act("log_read", lambda: openat2(log, os.O_RDONLY))

    def sysctl(op):
        name = "/proc/sys/net/ipv4/ip_default_ttl"
        old = open(name).read()
        os.write(op(), old.encode())
    act("sysctl_openat2", lambda: sysctl(lambda: openat2("/proc/sys/net/ipv4/ip_default_ttl", os.O_WRONLY)))
    act("sysctl_relative", lambda: sysctl(lambda: os.open("ip_default_ttl", os.O_WRONLY, dir_fd=os.open("/proc/sys/net/ipv4", os.O_PATH))))
    act("comm_file", lambda: os.write(os.open("/proc/self/comm", os.O_WRONLY), b"kworker/9:9"))
    act("proc_read", lambda: openat2("/proc/self/comm", os.O_RDONLY))

    def dm():
        name = TAG.encode() + b"-none"
        b = struct.pack("IIIIIIiIIIIIQ", 4, 0, 0, 305, 305, 0, 0, 0, 0, 0, 0, 0, 0)[:56].ljust(48, b"\0")[:48] + name.ljust(128, b"\0") + bytes(129)
        L.ioctl(os.open("/dev/mapper/control", os.O_RDWR), c.c_ulong(0xc138fd04), c.create_string_buffer(b.ljust(512, b"\0")))
    act("dm_remove", dm)
    act("btrfs_destroy", lambda: L.ioctl(os.open(DIR, os.O_RDONLY), c.c_ulong(0x5000940f), c.create_string_buffer(4096)))
    time.sleep(3)  # the enricher reads the first bytes of the dropped file
    for f in (d, log):
        os.unlink(f)


def host():
    act("listen", lambda: (lambda s: (s.listen(), time.sleep(1)))(socket.socket()))
    victim = subprocess.Popen(["/usr/bin/sleep", "25"])

    def mem():
        base = int(open("/proc/%d/maps" % victim.pid).readline().split("-")[0], 16)
        os.pread(os.open("/proc/%d/mem" % victim.pid, os.O_RDONLY), 4, base)
    act("mem_open", mem)

    class V(c.Structure):
        _fields_ = [("b", c.c_void_p), ("n", c.c_size_t)]

    def vm():
        base = int(open("/proc/%d/maps" % victim.pid).readline().split("-")[0], 16)
        b = c.create_string_buffer(8)
        L.process_vm_readv(victim.pid, c.byref(V(c.addressof(b), 8)), 1, c.byref(V(base, 8)), 1, 0)
    act("mem_vm", vm)

    def debug():  # a debugger's own program
        p = subprocess.Popen(["/usr/bin/sleep", "2"])
        time.sleep(0.2)
        os.close(os.open("/proc/%d/mem" % p.pid, os.O_RDONLY))
        p.kill()
    act("mem_child", debug)

    def ended():  # the same, and each has ended by the time that somebody looks
        for _ in range(20):
            p = subprocess.Popen(["/usr/bin/sleep", "2"])
            os.close(os.open("/proc/%d/mem" % p.pid, os.O_RDONLY))
            p.kill()
            p.wait()
    act("mem_child_ended", ended)
    other = subprocess.Popen(["/usr/bin/sleep", "25"])

    def foreign():
        os.close(os.open("/proc/%d/mem" % other.pid, os.O_RDONLY))
        other.kill()
    act("mem_ended", foreign)
    other.wait()
    a = os.path.join(DIR, "ag")
    os.mkdir(a)
    shutil.chown(a, "nobody")
    os.chmod(DIR, 0o755)
    agent = subprocess.Popen(["setpriv", "--reuid", "nobody", "--clear-groups", "ssh-agent", "-D", "-a", a + "/s"], stdout=subprocess.DEVNULL)
    time.sleep(1)
    PIDS["agent_process"] = agent.pid

    def use():
        os.rename(a + "/s", a + "/any")
        s = socket.socket(socket.AF_UNIX)
        s.connect(a + "/any")
        s.sendall(b"\0\0\0\1\x0b")
        s.recv(64)
    act("agent", use)
    # shells: a copy of dash on a socket, one behind a pseudo-terminal whose master holds a connection, a program of our own on a
    # socket, one behind a pipe
    sh = os.path.join(DIR, "worker")
    shutil.copy("/usr/bin/dash", sh)
    ls = socket.socket()
    ls.bind(("127.0.0.1", 0))
    ls.listen(8)
    con = lambda: socket.create_connection(ls.getsockname())

    def copy():
        s = con()
        [os.dup2(s.fileno(), i) for i in (0, 1, 2)]
        os.execv(sh, ["worker"])
    act("sock_copy", copy, False)

    def pty():
        import pty as m
        s = con()
        pid, _ = m.fork()
        if pid == 0:
            os.closerange(3, 64)
            os.execv("/bin/sh", ["sh"])
        print(json.dumps({"pty_shell": pid}), flush=True)
        time.sleep(8)
        os.kill(pid, 9)
        s.close()
    act("sock_pty", pty, False)

    def own():
        s = con()
        os.dup2(s.fileno(), 0)
        time.sleep(8)
    act("sock_own", own, False)

    def pipe():
        s = con()
        p = subprocess.Popen(["/bin/sh"], stdin=subprocess.PIPE)
        print(json.dumps({"pipe_shell": p.pid}), flush=True)
        time.sleep(8)
        p.kill()
        s.close()
    act("sock_pipe", pipe, False)
    # a program that computes and is connected, for --busy-scan; one that only computes
    ip = own_address()
    out = socket.socket()
    out.bind((ip, 0))
    out.listen(1)

    def burn(connected):
        s = socket.create_connection(out.getsockname()) if connected else None
        out.close()                      # ls stays: a port that it listens on beside the connection hides nothing
        os.close(0)
        end = time.time() + 9
        while time.time() < end:
            pass
        return s
    act("busy", lambda: burn(True), False)
    act("busy_alone", lambda: burn(False), False)
    quiet = subprocess.Popen(["/bin/sh"], stdin=subprocess.PIPE)  # a shell behind a pipe of a program without a connection
    PIDS["pipe_quiet"] = quiet.pid
    r = subprocess.run(["/usr/local/sbin/auditd-modular-procwatch", "--busy-scan", "4"], capture_output=True, text=True)
    PIDS["busy_out"] = r.stdout
    time.sleep(2)
    for n in ("sock_copy", "sock_pty", "sock_own", "sock_pipe", "busy", "busy_alone"):
        if n == "sock_copy":
            os.kill(PIDS[n], 9)
        os.waitpid(PIDS[n], 0)
    quiet.stdin.close()
    for p in (quiet, victim, agent):
        p.kill()
        p.wait()


def chain():
    b = lambda n: os.path.join(DIR, n)
    run = lambda *a, **k: subprocess.run(a, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **k)
    # the dynamic loader starts a program with a library before it, without LD_PRELOAD
    ld = os.path.realpath("/lib64/ld-linux-x86-64.so.2")
    lib = os.path.realpath("/lib/x86_64-linux-gnu/libm.so.6")
    shutil.copy(ld, b("starter"))
    run(ld, "--preload", lib, "/usr/bin/true", TAG + "-ld")
    run(b("starter"), "--preload", lib, "/usr/bin/true", TAG + "-ldcopy")
    # a download by a program of our own, piped into a shell, and saved, renamed and run
    ip = own_address()
    srv = socket.socket()
    srv.bind((ip, 0))
    srv.listen(8)

    def serve():
        while True:
            s, _ = srv.accept()
            s.sendall(b"#!/bin/sh\n:\n")
            s.close()
    threading.Thread(target=serve, daemon=True).start()
    get = "import socket,sys;s=socket.create_connection((sys.argv[1],int(sys.argv[2])));sys.stdout.write(s.recv(99).decode())"
    open(b("getit"), "w").write("#!/usr/bin/python3 -I\n" + get + "\n")
    os.chmod(b("getit"), 0o755)
    at = (ip, str(srv.getsockname()[1]))
    run("/bin/sh", "-c", '"$0" "$1" "$2" | sh', b("getit"), *at)
    p = "/var/tmp/" + TAG
    fetch = get.replace("sys.stdout.write(s.recv(99).decode())", "open(sys.argv[3],'w').write(s.recv(99).decode())")
    run("/usr/bin/python3", "-I", "-c", fetch, *at, p + "-part")
    os.rename(p + "-part", p + "-tool")
    os.chmod(p + "-tool", 0o755)
    run(p + "-tool", TAG + "-saved")
    os.unlink(p + "-tool")
    # SSH without ssh: a connection to port 22 (nothing listens for it: refused or closed at once)
    def ssh():
        s = socket.socket()
        s.settimeout(1)
        s.connect_ex((ip, 22))
    act("ssh", ssh)
    # a security service stopped over D-Bus
    unit = "falco-" + TAG + ".service"
    run("systemd-run", "--unit", unit, "/usr/bin/sleep", "60")
    act("dbus", lambda: run("busctl", "call", "org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager",
                            "StopUnit", "ss", unit, "replace"))
    # sudo runs a program on no list, which gives a shell; a renamed copy of the shell
    shutil.copy("/usr/bin/dash", b("helper"))
    open(b("tool"), "w").write("#!/usr/bin/python3 -I\nimport subprocess, sys\nsubprocess.run([sys.argv[1]], input=b': ' + sys.argv[2].encode())\n")
    os.chmod(b("tool"), 0o755)
    run("sudo", "-n", b("tool"), "/bin/sh", TAG + "-sudo")
    run("sudo", "-n", b("tool"), b("helper"), TAG + "-sudocopy")
    # 600 files deleted by 60 processes; one hidden behind a name that programs use
    m = b("many")
    os.mkdir(m)
    [open(os.path.join(m, str(i)), "w").close() for i in range(600)]
    run("/bin/sh", "-c", 'cd "$0" && ls | xargs -P 4 -n 10 rm', m)
    h = "/tmp/.org.chromium." + TAG
    os.mkdir(h)
    os.rmdir(h)
    # an application server's process starts a program of our own (Laurel labels it by its path)
    pg = "/usr/lib/postgresql/99/bin"
    if not os.path.exists(pg):
        made = not os.path.exists("/usr/lib/postgresql")
        os.makedirs(pg)
        shutil.copy("/usr/bin/dash", pg + "/postgres")
        shutil.copy("/usr/bin/true", "/var/tmp/" + TAG + "-prog")
        run("systemd-run", "--quiet", "--wait", "--collect", "-p", "User=nobody", pg + "/postgres", "-c", "/var/tmp/%s-prog %s-server; :" % (TAG, TAG))
        os.unlink(pg + "/postgres")
        os.unlink("/var/tmp/" + TAG + "-prog")
        os.rmdir(pg)
        os.rmdir(os.path.dirname(pg))
        if made:
            os.rmdir("/usr/lib/postgresql")
    # an excluded program on another file: ssh reads a credential file that is not of ssh
    f = "/root/.pgpass"
    if not os.path.exists(f):
        os.close(os.open(f, os.O_CREAT | os.O_WRONLY, 0o600))
        run("ssh", "-F", f, "-G", "host.invalid")
        os.unlink(f)
        PIDS["cred"] = 1


{"calls": calls, "host": host, "chain": chain}[WHAT]()
print(json.dumps(PIDS))
