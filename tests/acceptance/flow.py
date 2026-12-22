#!/usr/bin/env python3
"""Senders for the lab tests of the byte counts (DET-132 to DET-134), without any of the usual commands.

  flow.py net up|down          "another host": network namespace amodflow, 192.0.2.2 and 2001:db8:77::2 behind a veth pair
  flow.py peer                 what listens there (run in the namespace): 9001 takes, 9002 gives 9 MB, 9003 UDP
  flow.py ways TAG             1 000 000 bytes each way, one process a way; prints {"way": pid}
  flow.py send TAG BYTES [N [SECONDS]]   BYTES over N connections, each open for SECONDS; prints the pid
  flow.py get TAG              takes the 9 MB of port 9002
  flow.py serve TAG            a listener on this host from which the peer fetches 1 000 000 bytes; prints the pid

io_uring by its system calls: io_uring_setup(2), io_uring_enter(2)
https://man7.org/linux/man-pages/man2/io_uring_enter.2.html, struct io_uring_sqe in linux/io_uring.h.
"""
import ctypes, json, mmap, os, socket, struct, subprocess, sys, threading, time

NS, V4, V6, N = "amodflow", "192.0.2.2", "2001:db8:77::2", 1000000


def sh(*a, check=True):
    return subprocess.run(a, check=check, stdout=subprocess.DEVNULL, stderr=None if check else subprocess.DEVNULL).returncode


def net(up):
    if not up:
        sh("ip", "netns", "del", NS, check=False)  # its end of the pair and ours go with it
        return
    if sh("ip", "netns", "add", NS, check=False):
        sys.exit("flow.py: the namespace %s exists" % NS)
    sh("ip", "link", "add", "amodflow0", "type", "veth", "peer", "name", "amodflow1", "netns", NS)
    ns = ("ip", "-n", NS)
    sh("ip", "addr", "add", "192.0.2.1/30", "dev", "amodflow0")
    sh("ip", "-6", "addr", "add", "2001:db8:77::1/64", "dev", "amodflow0", "nodad")
    sh(*ns, "addr", "add", V4 + "/30", "dev", "amodflow1")
    sh(*ns, "-6", "addr", "add", V6 + "/64", "dev", "amodflow1", "nodad")
    for c in (("ip",), ns):
        sh(*c, "link", "set", "amodflow0" if c == ("ip",) else "amodflow1", "up")
    sh(*ns, "link", "set", "lo", "up")
    time.sleep(1)


def peer():
    def take(c):
        with c:
            while c.recv(1 << 20):
                pass

    def give(c):
        with c:
            c.sendall(b"d" * 9 * N)

    def listen(port, f):
        s = socket.create_server(("::", port), family=socket.AF_INET6, dualstack_ipv6=True, backlog=64)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_FASTOPEN, 5)
        while True:
            threading.Thread(target=f, args=(s.accept()[0],), daemon=True).start()

    for port, f in ((9001, take), (9002, give)):
        threading.Thread(target=listen, args=(port, f), daemon=True).start()
    u = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    u.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    u.bind(("::", 9003))
    while True:
        u.recv(65536)


def tcp(ip=V4, port=9001):
    s = socket.create_connection((ip, port), timeout=10)
    s.settimeout(None)  # blocking: splice and io_uring use the descriptor itself
    return s


def iouring(s, data):
    libc = ctypes.CDLL(None, use_errno=True)
    p = ctypes.create_string_buffer(120)
    fd = libc.syscall(425, 8, p)
    if fd < 0:
        raise OSError(ctypes.get_errno(), "io_uring_setup")
    sq_entries, cq_entries = struct.unpack_from("II", p, 0)
    head, tail, mask, _, _, _, array = struct.unpack_from("7I", p, 40)
    ring = mmap.mmap(fd, array + sq_entries * 4, offset=0)
    sqes = mmap.mmap(fd, sq_entries * 64, offset=0x10000000)
    at = 0
    buf = ctypes.create_string_buffer(data, len(data))
    cq = struct.unpack_from("6I", p, 80)
    cring = mmap.mmap(fd, cq[5] + cq_entries * 16, offset=0x8000000)
    while at < len(data):
        t = struct.unpack_from("I", ring, tail)[0]
        i = t & struct.unpack_from("I", ring, mask)[0]
        # opcode 26 IORING_OP_SEND, fd, address, length
        sqes[i * 64:i * 64 + 64] = struct.pack("BBHiQQI", 26, 0, 0, s.fileno(), 0, ctypes.addressof(buf) + at, len(data) - at).ljust(64, b"\0")
        struct.pack_into("I", ring, array + 4 * i, i)
        struct.pack_into("I", ring, tail, t + 1)
        if libc.syscall(426, fd, 1, 1, 1, None, 0) < 0:
            raise OSError(ctypes.get_errno(), "io_uring_enter")
        h = struct.unpack_from("I", cring, cq[0])[0]
        res = struct.unpack_from("Qi", cring, cq[5] + 16 * (h & struct.unpack_from("I", cring, cq[2])[0]))[1]
        struct.pack_into("I", cring, cq[0], h + 1)
        if res <= 0:
            raise OSError(-res, "io_uring send")
        at += res


def ways():
    data = b"x" * N
    # an address of the link with the same lower half as the peer's, as in every router solicitation
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
        s.sendto(b"x", ("ff02::2", 9003, 0, socket.if_nametoindex("amodflow0")))

    def write():
        s, d = tcp(), data
        while d:
            d = d[os.write(s.fileno(), d):]

    def tmp():
        f = open("/var/tmp/amodflow.%d" % os.getpid(), "w+b")
        os.unlink(f.name)
        f.write(data)
        f.flush()
        f.seek(0)
        return f

    def splice():
        s, f, (r, w), left = tcp(), tmp(), os.pipe(), N
        while left:
            n = os.splice(f.fileno(), w, min(65536, left))
            left -= n
            while n:
                n -= os.splice(r, s.fileno(), n)

    def fastopen():
        s = socket.socket()
        s.sendto(data[:1000], socket.MSG_FASTOPEN, (V4, 9001))
        s.sendall(data[1000:])

    def udp(ip, connected):
        s = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_DGRAM)
        if connected:
            s.connect((ip, 9003))
        for _ in range(1000):
            s.send(data[:1000]) if connected else s.sendto(data[:1000], (ip, 9003))

    def icmp():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
        for i in range(1000):
            s.sendto(struct.pack("!BBHHH", 8, 0, 0, 0, i) + data[:992], (V4, 0))

    def thread():
        t = threading.Thread(target=lambda: tcp().sendall(data))
        t.start()
        t.join()

    return {"send": lambda: tcp().sendall(data), "write": write, "sendfile": lambda: tcp().sendfile(tmp()), "splice": splice, "fastopen": fastopen,
            "iouring": lambda: iouring(tcp(), data), "thread": thread, "tcp6": lambda: tcp(V6).sendall(data), "udp": lambda: udp(V4, True),
            "udpto": lambda: udp(V4, False), "udp6to": lambda: udp(V6, False), "icmp": icmp}


def main():
    what = sys.argv[1]
    if what == "net":
        net(sys.argv[2] == "up")
    elif what == "peer":
        peer()
    elif what == "ways":
        out = {}
        for name, f in ways().items():
            pid = os.fork()
            if pid == 0:
                try:
                    f()
                except Exception as e:
                    print(name, repr(e), file=sys.stderr, flush=True)
                    os._exit(1)
                os._exit(0)
            os.waitpid(pid, 0)
            out[name] = pid
        print(json.dumps(out))
    elif what == "send":
        total, n = int(sys.argv[3]), int(sys.argv[4]) if len(sys.argv) > 4 else 1
        for _ in range(n):
            with tcp() as s:
                s.sendall(b"x" * (total // n // 2))
                time.sleep(float(sys.argv[5]) if len(sys.argv) > 5 else 0)
                s.sendall(b"x" * (total // n - total // n // 2))
        print(os.getpid())
    elif what == "get":
        with tcp(port=9002) as s:
            while s.recv(1 << 20):
                pass
        print(os.getpid())
    elif what == "serve":
        l = socket.create_server(("192.0.2.1", 0))
        p = subprocess.Popen(["ip", "netns", "exec", NS, sys.executable, "-I", "-c", "import socket,sys\ns=socket.create_connection(('192.0.2.1',int(sys.argv[1])))\nwhile s.recv(1<<20): pass",
                              str(l.getsockname()[1])])
        c, _ = l.accept()
        l.close()  # nothing listens on the port any more
        c.sendall(b"x" * N)
        c.close()
        p.wait()
        print(os.getpid())


main()
