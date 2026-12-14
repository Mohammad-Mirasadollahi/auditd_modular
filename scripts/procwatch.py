#!/usr/bin/python3 -I
"""auditd-modular-procwatch: records every process that was killed by a signal (DET-080, EventID 5).

A killed process runs no more code, so no audit rule can record its end (exit_group is never called). The kernel
still sends an exit event for every task from its exit path (do_exit -> proc_exit_connector) to the process events
connector (NETLINK_CONNECTOR, CN_IDX_PROC; linux/cn_proc.h). This watcher reads those events, so it sees a kill
whatever ended the process: kill/tkill/tgkill/pidfd_send_signal from any program, user, container or ABI,
systemctl kill, cgroup.kill, the OOM killer, faults, SIGPIPE, timers.

For each killed process (main thread only) it writes one USER record into the audit trail:
  auditd-modular-procwatch KILLED pid=.. ppid=.. uid=.. signal=9 signame=SIGKILL core=no info=exec comm=".." cmdline=".."
(comm and cmdline come from the process, so they are last: a quoted value cannot be read as an earlier field; a
value with a quote, backslash, control or non-ASCII character is written in hex, as audit writes untrusted text)
and the same line to the journal. Its own state goes out the same way (EventID 142):
  auditd-modular-procwatch INFO started tracked=N        (also after a restart: someone may have killed it)
  auditd-modular-procwatch INFO stopping signal=15
  auditd-modular-procwatch ALERT events lost             (the kernel queue overflowed, ENOBUFS)

uid, comm and cmdline are read from /proc when the process executes a program (PROC_EVENT_EXEC) and when the
watcher starts: after the kill the process is gone. A forked child that never executed a program is reported with
its parent's (info=parent).

Spec: docs/event-ids.md, "Killed processes". Needs CAP_NET_ADMIN (connector) and CAP_AUDIT_WRITE (USER record);
see the systemd unit.
"""
import errno
import os
import re
import signal
import socket
import struct
import sys
import time

AUDIT_USER = 1005
NLM_F_REQUEST, NLM_F_ACK = 1, 4
NETLINK_CONNECTOR, CN_IDX_PROC, CN_VAL_PROC = 11, 1, 1
PROC_CN_MCAST_LISTEN, PROC_CN_MCAST_IGNORE = 1, 2
PROC_EVENT_EXEC, PROC_EVENT_EXIT = 0x2, 0x80000000
NLMSG_DONE = 3
RCVBUF = 8 << 20
TAG = "auditd-modular-procwatch"
SAFE = re.compile(r'[\x20\x21\x23-\x26\x28-\x5b\x5d-\x7e]+\Z')  # printable ASCII without " ' or backslash: quoted, else hex


def enc(raw):
    """Untrusted text as audit writes it: quoted when safe, else hex (so it cannot forge fields)."""
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    if SAFE.match(text):
        return '"%s"' % text
    return (raw if isinstance(raw, bytes) else raw.encode()).hex().upper() or '""'


def audit_user(text):
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 9)  # NETLINK_AUDIT
    try:
        s.settimeout(2)
        body = text.encode() + b"\0"
        s.send(struct.pack("=LHHLL", 16 + len(body), AUDIT_USER, NLM_F_REQUEST | NLM_F_ACK, 2, 0) + body)
        s.recv(8192)
    except OSError as e:
        print("%s: audit write failed: %s" % (TAG, e), file=sys.stderr, flush=True)
    finally:
        s.close()


def emit(text):
    line = TAG + " " + text
    print(line, flush=True)
    audit_user(line)


def read_proc(pid):
    """(uid, comm, cmdline) of a live process, or None. The files are opened relative to the /proc/<pid>
    directory, so all three come from the same process even if the pid is reused meanwhile, and raw os calls
    avoid file objects (lab: 45 instead of 75 us per process; this runs for every exec on the host)."""
    try:
        d = os.open("/proc/%d" % pid, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return None
    try:
        uid = os.fstat(d).st_uid
        f = os.open("comm", os.O_RDONLY, dir_fd=d)
        try:
            comm = os.read(f, 64).rstrip(b"\n")
        finally:
            os.close(f)
        f = os.open("cmdline", os.O_RDONLY, dir_fd=d)
        try:
            cmd = os.read(f, 4096)
        finally:
            os.close(f)
        return uid, comm, cmd.rstrip(b"\0").replace(b"\0", b" ")[:256]
    except OSError:
        return None
    finally:
        os.close(d)


def scan():
    table = {}
    for name in os.listdir("/proc"):
        if name.isdigit():
            info = read_proc(int(name))
            if info:
                table[int(name)] = info + ("start",)
    return table


def connector(op):
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_CONNECTOR)
    try:
        s.setsockopt(socket.SOL_SOCKET, 33, RCVBUF)  # SO_RCVBUFFORCE (CAP_NET_ADMIN)
    except OSError:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, RCVBUF)
    s.bind((0, CN_IDX_PROC))
    # struct proc_input {mcast_op, event_type}: the kernel drops other event types (cn_proc.c cn_filter)
    payload = struct.pack("=II", op, PROC_EVENT_EXEC | PROC_EVENT_EXIT)
    msg = struct.pack("=IIIIHH", CN_IDX_PROC, CN_VAL_PROC, 0, 0, len(payload), 0) + payload
    s.send(struct.pack("=IHHII", 16 + len(msg), NLMSG_DONE, 0, 0, 0) + msg)
    return s


def main():
    stop = []

    def on_signal(num, _frame):
        stop.append(num)
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    sock = connector(PROC_CN_MCAST_LISTEN)  # listen first, then scan: no process falls between the two
    table = scan()
    emit("INFO started tracked=%d" % len(table))
    lost = 0
    last_alert = 0.0
    while not stop:
        try:
            data = sock.recv(65536)
        except InterruptedError:
            continue
        except OSError as e:
            if e.errno == errno.ENOBUFS:  # queue overflowed: events are missing
                lost += 1
                now = time.monotonic()
                if now - last_alert >= 10:
                    emit("ALERT events lost overflows=%d (process events were dropped by the kernel; table reread)" % lost)
                    last_alert, lost = now, 0
                    table = scan()
                continue
            if e.errno == errno.EINTR:
                continue
            raise
        off = 0
        while off + 16 <= len(data):
            nl_len = struct.unpack_from("=I", data, off)[0]
            if nl_len < 16:
                break
            ev = off + 16 + 20  # nlmsghdr, cn_msg
            if ev + 16 <= off + nl_len:
                what = struct.unpack_from("=I", data, ev)[0]
                if what == PROC_EVENT_EXEC:
                    pid, tgid = struct.unpack_from("=ii", data, ev + 16)
                    info = read_proc(tgid)
                    if info:
                        table[tgid] = info + ("exec",)
                elif what == PROC_EVENT_EXIT:
                    pid, tgid, code, _sig, ppid, ptgid = struct.unpack_from("=iiIIii", data, ev + 16)
                    if pid == tgid:  # the main thread: the process
                        info = table.pop(tgid, None)
                        sig = code & 0x7F
                        if sig:
                            if info is None:  # forked, never executed a program: it is a copy of its parent
                                info = table.get(ptgid)
                                src = "parent" if info else "none"
                            else:
                                src = info[3]
                            uid, comm, cmd = info[:3] if info else (-1, b"", b"")
                            try:
                                name = signal.Signals(sig).name
                            except ValueError:
                                name = "SIG%d" % sig
                            emit("KILLED pid=%d ppid=%d uid=%d signal=%d signame=%s core=%s info=%s comm=%s cmdline=%s"
                                 % (tgid, ptgid, uid, sig, name, "yes" if code & 0x80 else "no", src, enc(comm), enc(cmd)))
            off += (nl_len + 3) & ~3
    emit("INFO stopping signal=%d" % stop[0])


if __name__ == "__main__":
    main()
