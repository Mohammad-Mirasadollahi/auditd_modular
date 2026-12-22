#!/usr/bin/env python3
"""Ways to stay unseen on a host, each done without the usual tool (tests 111 to 115, docs/stealth-roadmap.md).

Usage: python3 -I stealth.py WAY DIR [ARG..]. What it makes lies below DIR (a private directory of the test); nothing leaves the host.
"""
import ctypes
import os
import random
import re
import socket
import stat
import struct
import subprocess
import sys
import time


def variants(d):
    """Files made from the test's program: without sections, filled up, with another program, with encrypted data, packed."""
    b = open(d + "/tool", "rb").read()
    noise = random.Random(1).randbytes(65536)
    bare = bytearray(b)
    bare[0x28:0x30] = bytes(8)          # e_shoff
    bare[0x3A:0x40] = bytes(6)          # e_shentsize, e_shnum, e_shstrndx
    for name, data in (("bare", bytes(bare)), ("padded", b + bytes(3 << 20)), ("carrier", b + b), ("secret", b + noise),
                       ("upx", b + b"\0" * 32 + b"UPX!" + b"\0" * 32)):
        with open("%s/%s" % (d, name), "wb") as f:
            f.write(data)
        os.chmod("%s/%s" % (d, name), 0o755)
    with open(d + "/script", "w", encoding="utf-8") as f:
        f.write("#!/bin/sh\n# " + "\u200b\u2060" * 20 + "\n:\n")
    os.chmod(d + "/script", 0o755)


def receive(d, out):
    """A program that comes over a connection, written by a program that has read no other."""
    s = socket.create_server(("127.0.0.1", 0))
    child = os.fork()
    if not child:
        c = s.accept()[0]
        c.sendall(open(d + "/tool", "rb").read())
        os._exit(0)
    c = socket.create_connection(s.getsockname())
    data = b""
    while True:
        x = c.recv(65536)
        if not x:
            break
        data += x
    with open(out, "wb") as f:
        f.write(data)
    os.chmod(out, 0o755)
    os.waitpid(child, 0)


def sleeper(d):
    """A script of no package that has an installed program sleep for it."""
    p = subprocess.Popen(["sleep", "700"], start_new_session=True, stdout=subprocess.DEVNULL)
    print(p.pid, flush=True)
    time.sleep(3)


def listen(d, kind):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x88B5)) if kind == "packet" else socket.socket(socket.AF_INET, socket.SOCK_RAW, 253)
    time.sleep(13)
    s.close()


def knock(d, ports, then):
    """Closed ports of this host's own address, then an open one. The kernel takes these packets as those of another host."""
    out = subprocess.run(["ip", "-4", "-o", "addr", "show", "scope", "global"], capture_output=True, text=True).stdout
    ip = re.search(r"inet ([0-9.]+)", out).group(1)
    for p in ports.split(","):
        s = socket.socket()
        s.settimeout(0.5)
        try:
            s.connect((ip, int(p)))
        except OSError:
            pass
        s.close()
    srv = socket.create_server((ip, 0)) if then == "0" else None
    s = socket.create_connection((ip, srv.getsockname()[1] if srv else int(then)), 1)
    s.close()


def device(d, major, minor):
    """A character device under a name of our own; the kernel looks at the number. Without the driver the open fails, after the call."""
    p = d + "/node"
    os.mknod(p, stat.S_IFCHR | 0o600, os.makedev(int(major), int(minor)))
    try:
        os.close(os.open(p, os.O_RDWR | os.O_NONBLOCK))
    except OSError:
        pass
    os.unlink(p)


def disk(d, path):
    """A disk opened for writing. O_EXCL makes the open of a disk in use fail (open(2)), so nothing can be written."""
    try:
        os.close(os.open(path, os.O_WRONLY | os.O_EXCL))
    except OSError:
        pass


def login(d):
    """The records that PAM and sshd write for a login (audit_log_acct_message(3))."""
    a = ctypes.CDLL("libaudit.so.1", use_errno=True)
    f = a.audit_log_acct_message
    f.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int]
    fd = a.audit_open()

    def rec(kind, user, addr):
        f(fd, kind, b"/usr/sbin/sshd", b"PAM:authentication" if kind == 1100 else b"login", user, 0xFFFFFFFF, None, addr, b"ssh", 1)
    rec(1100, b"root", b"192.0.2.51")       # a password
    rec(1112, b"daemon", b"192.0.2.52")     # a service's account
    rec(1112, b"root", b"192.0.2.53")       # root without a password: everyday


def remove(d, *paths):
    for p in paths:
        os.unlink(p)


def rewrite(d, path):
    """The list of known hosts without its first line, in place."""
    lines = open(path).readlines()
    with open(path, "w") as f:
        f.writelines(lines[1:])


def append(d, path):
    with open(path, "a") as f:
        f.write("x\n")


if __name__ == "__main__":
    globals()[sys.argv[1]](*sys.argv[2:])
