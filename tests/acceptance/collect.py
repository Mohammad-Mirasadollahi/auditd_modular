#!/usr/bin/env python3
"""Ways to gather data on a host, each done without the usual tool (tests 107 to 110, docs/collection-roadmap.md).

Usage: python3 -I collect.py WAY DIR [ARG]. Everything it makes lies below DIR (a private directory of the test); nothing leaves the host.
"""
import gzip
import io
import os
import pty
import socket
import struct
import subprocess
import sys
import tarfile
import time


def data(d, n=320, size=3000):
    """n files only their owner can read."""
    os.makedirs(d + "/data", exist_ok=True)
    os.chmod(d, 0o700)
    line = b"name,account,amount\n"
    for i in range(n):
        with open("%s/data/f%03d" % (d, i), "wb") as f:
            f.write((b"%05d " % i + line * (size // len(line) + 1))[:size])
        os.chmod("%s/data/f%03d" % (d, i), 0o600)


def files(d):
    return sorted(os.path.join(d, "data", f) for f in os.listdir(d + "/data"))


def read(path):
    with open(path, "rb") as f:
        return f.read()


def device(d, path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    os.close(fd)


def node(d, path):
    """The same device under a name of our own."""
    os.mknod(d + "/node", 0o600 | 0o020000, os.stat(path).st_rdev)
    try:
        device(d, d + "/node")
    finally:
        os.unlink(d + "/node")


def terminal(d, _):
    """The terminal of another session, opened by its name, by a process that did not make it. (Its maker opens it as well: no capture.)"""
    pid, fd = pty.fork()
    if pid == 0:
        time.sleep(4)
        os._exit(0)
    time.sleep(0.5)
    device(d, os.ptsname(fd))
    subprocess.run([sys.executable, "-I", os.path.abspath(__file__), "device", d, os.ptsname(fd)], check=True)
    os.waitpid(pid, 0)


def prompt(d, _):
    """What a false `sudo` does: lines are read that are not shown."""
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(sys.executable, [sys.executable, "-I", "-c", "import getpass; getpass.getpass('[sudo] password: ')"])
    time.sleep(1.5)
    os.write(fd, b"x\n")
    os.waitpid(pid, 0)


def serve(path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    s = socket.socket(socket.AF_UNIX)
    s.bind(path)
    s.listen(1)
    return s


def server(d, name):
    """A connection to a socket with the name of a display, sound or database server. The watcher looks for new servers every 3 s."""
    path = "%s/%s" % (d, name)
    s = serve(path)
    time.sleep(5)
    c = socket.socket(socket.AF_UNIX)
    c.connect(path)
    c.close()
    s.close()
    os.unlink(path)


def bulk(d, _):
    for f in files(d):
        read(f)


def children(d, _):
    """One process for each file: no process reads more than one."""
    for f in files(d):
        if os.fork() == 0:
            read(f)
            os._exit(0)
        os.wait()


def same(d, _):
    """400 processes that each open one and the same file: what a loop over git or curl does with their configuration."""
    for _ in range(400):
        if os.fork() == 0:
            read(files(d)[0])
            os._exit(0)
        os.wait()


def few(d, _):
    for f in files(d)[:50]:
        read(f)


def again(d, _):
    """One file 1000 times: a log that is followed."""
    for _ in range(1000):
        read(files(d)[0])


def library(d, out):
    with tarfile.open(out, "w:gz", compresslevel=1) as t:
        for f in files(d):
            t.add(f)
        t.addfile(*noise(100000))


def noise(n):
    i = tarfile.TarInfo("noise")
    i.size = n
    return i, io.BytesIO(os.urandom(n))


def cipher(d, out):
    """An own cipher: a random stream over the joined files, no header."""
    b = b"".join(read(f) for f in files(d))
    k = os.urandom(len(b))
    with open(out, "wb") as f:
        f.write((int.from_bytes(b, "big") ^ int.from_bytes(k, "big")).to_bytes(len(b), "big"))


def joined(d, out):
    """Every byte shifted by the same number: no header, and the content does not look random."""
    t = bytes((i + 13) % 256 for i in range(256))
    with open(out, "wb") as f:
        for p in files(d):
            f.write(read(p).translate(t))


def copy(d, out):
    os.makedirs(out, exist_ok=True)
    for f in files(d):
        with open(os.path.join(out, os.path.basename(f)), "wb") as o:
            o.write(read(f))


def download(d, out):
    """An archive written by a program that read nothing private."""
    with open(out, "wb") as f:
        f.write(gzip.compress(os.urandom(2000000), 1))


def arp(d, addr):
    """An ARP reply on the loopback interface that says ADDR is here."""
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind(("lo", 0x0806))
    mac = b"\2\0\0\0\0\1"
    s.send(b"\xff" * 6 + mac + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + mac + socket.inet_aton(addr) + b"\0" * 6 + socket.inet_aton("127.0.0.1"))


def dhcp(d, _):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.9", 67))
    s.sendto(b"x", ("127.0.0.1", 9))


def database(d, port):
    s = socket.socket()
    s.settimeout(1)
    s.connect_ex(("127.0.0.1", int(port)))


def hook(d, target):
    """A uprobe on a function of TARGET, made and taken away through tracefs: no bpftrace, no library."""
    t = "/sys/kernel/tracing/"
    name = "amodtest%d" % os.getpid()
    append(t + "uprobe_events", "p:%s/x %s:0x%x\n" % (name, target, entry(target)))
    e = t + "events/%s/enable" % name
    try:
        with open(e, "w") as f:
            f.write("1")
        time.sleep(0.2)
    finally:
        with open(e, "w") as f:
            f.write("0")
        append(t + "uprobe_events", "-:%s/x\n" % name)


def append(path, text):
    """Without truncating the file (that would take every probe of the host away), and without the seek of open(.., "a")."""
    fd = os.open(path, os.O_WRONLY | os.O_APPEND)
    try:
        os.write(fd, text.encode())
    finally:
        os.close(fd)


def entry(path):
    """File offset of the program's first instruction."""
    b = read(path)
    at, = struct.unpack_from("<Q", b, 24)
    ph, = struct.unpack_from("<Q", b, 32)
    size, count = struct.unpack_from("<HH", b, 54)
    for i in range(count):
        kind, _, off, va, _, length = struct.unpack_from("<IIQQQQ", b, ph + i * size)
        if kind == 1 and va <= at < va + length:
            return at - va + off
    raise SystemExit("no entry")


if __name__ == "__main__":
    way, where = sys.argv[1:3]
    if way == "data":
        data(where, *map(int, sys.argv[3:]))
    else:
        {f.__name__: f for f in (device, node, terminal, prompt, server, bulk, children, same, few, again, library, cipher, joined, copy, download, arp,
                                 dhcp, database, hook)}[way](where, sys.argv[3] if len(sys.argv) > 3 else "")
