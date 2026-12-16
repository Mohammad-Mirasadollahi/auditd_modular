"""Workloads: network (TCP and UDP connect, sendto, bind)."""
import os
import socket
import threading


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


def w_bind_udp():
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    c.bind(("0.0.0.0", 0))
    c.close()
