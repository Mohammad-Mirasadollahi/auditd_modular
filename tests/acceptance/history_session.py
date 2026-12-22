# Tests #100 and #101: what a shell does with its history, and what happens to a history file.
#   history_session.py shells TAG   interactive shells on pseudo-terminals, one per case, all at the same time; prints
#                                   {"case": pid}. Each has a mount namespace with an empty directory over root's home,
#                                   so root's own .bash_history is never written.
#   history_session.py files TAG    changes of history files that did not exist before (root's .zsh_history, ...), by a
#                                   program of our own and by renamed copies of the usual tools; removed at the end.
# No case has the usual command in its plain form: variables, copies and own code do the same thing.
import ctypes, json, os, pty, select, shutil, signal, struct, subprocess, sys, tempfile, time

mode, tag = sys.argv[1], sys.argv[2]
work = tempfile.mkdtemp(prefix=tag + "-hist-", dir="/var/tmp")
libc = ctypes.CDLL(None, use_errno=True)


def shell(name, lines, rc="", exe="/usr/bin/bash", end="exit"):
    home = os.path.join(work, name)
    os.mkdir(home, 0o700)
    with open(home + "/rc", "w") as f:
        f.write("HISTCONTROL=ignoreboth\nPS1='$ '\n" + rc)
    r, w = os.pipe()
    pid, fd = pty.fork()
    if pid == 0:
        os.read(r, 1)
        MS_BIND, MS_REC, MS_PRIVATE, CLONE_NEWNS = 4096, 16384, 1 << 18, 0x20000
        if libc.unshare(CLONE_NEWNS) or libc.mount(b"none", b"/", None, MS_REC | MS_PRIVATE, None) \
                or libc.mount(home.encode(), b"/root", None, MS_BIND, None):
            os._exit(99)
        os.chdir("/root")
        os.execve(exe, ["bash", "--rcfile", "/root/rc", "-i"], {"HOME": "/root", "PATH": os.environ["PATH"], "TERM": "dumb"})
    os.write(w, b"x")
    return {"name": name, "pid": pid, "fd": fd, "lines": lines + ([end] if end else [])}


def drain(fds, t):
    stop = time.time() + t
    while time.time() < stop:
        for fd in select.select(fds, [], [], 0.05)[0]:
            try:
                os.read(fd, 4096)
            except OSError:
                fds = [x for x in fds if x != fd]


def shells():
    copy = os.path.join(work, tag + "-prog")
    shutil.copy("/usr/bin/bash", copy)
    os.chmod(copy, 0o755)
    s = [
        shell("normal", ["true 1", "true 1", "true 2", "!!"]),
        shell("prompt", ["true 1", "true 2"], rc="PROMPT_COMMAND='history -a; history -c; history -r'\n"),
        shell("read_e", ["true 1", "read -e x", " typed", "true 2"]),
        shell("space", ["true 1", " true " + tag + "-space"]),
        shell("off", ["true 1", "o=hi; set +o ${o}story", "true " + tag + "-off"]),
        shell("clear", ["true 1", "h=history; $h -c", "true 2"]),
        shell("delete", ["true 1", "h=history; $h -d 1"]),
        shell("unset", ["true 1", "v=HISTFILE; unset $v"]),
        shell("null", ["true 1", "read HISTFILE <<< /dev/null"]),
        shell("kill", ["true 1", "true 2"], end="kill -9 $$"),
        shell("copy", ["true 1"] + ["true 2"] * 9 + [" true " + tag + "-copy"], exe=copy),
    ]
    fds = [x["fd"] for x in s]
    drain(fds, 1.5)
    for i in range(max(len(x["lines"]) for x in s)):
        for x in s:
            if i < len(x["lines"]):
                try:
                    os.write(x["fd"], x["lines"][i].encode() + b"\r")
                except OSError:
                    pass
        drain(fds, 0.4)
    drain(fds, 1)
    for x in s:
        os.kill(x["pid"], signal.SIGKILL)
        os.waitpid(x["pid"], 0)
    print(json.dumps({x["name"]: x["pid"] for x in s}))


def files():
    names = [".zsh_history", ".mysql_history", ".psql_history", ".python_history"]
    z, m, p, y = ["/root/" + n for n in names]
    if any(os.path.lexists(f) for f in (z, m, p, y)):
        sys.exit("one of root's history files exists: not touched")
    lines = "".join("command %d\n" % i for i in range(20))
    try:
        for f in (z, m, p, y):
            with open(f, "x") as h:
                h.write(lines)
        time.sleep(6)
        # a bash saves its own lines there: left out of the log; its redirection is not
        pid, fd = pty.fork()
        if pid == 0:
            os.execve("/usr/bin/bash", ["bash", "--norc", "-i"], {"HISTFILE": m, "HOME": work, "PATH": os.environ["PATH"], "TERM": "dumb"})
        drain([fd], 1)
        for ln in ("true 1", "true >> " + p, "exit"):
            os.write(fd, ln.encode() + b"\r")
            drain([fd], 0.4)
        os.waitpid(pid, 0)
        # appended: a detection of the writer (DET-060), nothing lost
        with open(y, "a") as h:
            h.write("appended by a script\n")
        # one line overwritten through a mapping: no write(2), no truncation
        import mmap
        with open(z, "r+b") as h:
            mm = mmap.mmap(h.fileno(), 0)
            mm[0:9] = b"xxxxxxxxx"
            mm.flush()
        # openat2(2) with O_TRUNC: the flags are in memory, not in the audit record
        how = ctypes.create_string_buffer(struct.pack("QQQ", os.O_WRONLY | os.O_TRUNC, 0, 0))
        os.close(libc.syscall(437, -100, m.encode(), how, 24))
        # a renamed copy of rm
        rm = os.path.join(work, tag + "-tidy")
        shutil.copy(os.path.realpath("/usr/bin/rm"), rm)
        os.chmod(rm, 0o755)
        subprocess.run(["rm", p], executable=rm)
        time.sleep(6)
        os.remove(y)
        os.symlink("/dev/null", y)
        time.sleep(5)
    finally:
        for f in (z, m, p, y):
            if os.path.lexists(f):
                os.remove(f)
    print(json.dumps({"pid": os.getpid()}))


try:
    shells() if mode == "shells" else files()
finally:
    shutil.rmtree(work, ignore_errors=True)
