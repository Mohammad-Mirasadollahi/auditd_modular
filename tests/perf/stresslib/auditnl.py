"""Audit status and marker records over netlink (no exec of auditctl)."""
import socket
import struct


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
