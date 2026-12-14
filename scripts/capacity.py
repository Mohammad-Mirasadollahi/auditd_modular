#!/usr/bin/python3 -I
"""auditd-modular-capacity: tells you when this host goes above its audit ceiling.

The ceiling of a host is the event rate its pipeline (kernel queue -> auditd -> Laurel -> enricher) sustains
without falling behind; measure it with tests/perf/stress.py --capacity and set it with
deploy.sh --ceiling N (file /etc/auditd-modular/capacity.conf). docs/performance.md, "Raising the ceiling".

Every second it reads:
  - the event rate: new lines of Laurel's log, counted per second of their event ID timestamp (one JSON line is
    one event), the same definition as peak_events_per_s of scripts/measure.sh
  - the kernel queue: backlog, backlog_limit and lost from the kernel audit status over netlink (AUDIT_GET,
    linux/audit.h), without running auditctl (an exec every second would itself be audited)

At the end of every window (default 60 s) with something to report it writes one line:
  WARN  near_ceiling    the busiest second reached warn_pct (default 80) % of the ceiling
  WARN  over_ceiling    the busiest second reached the ceiling
  ALERT queue_filling   the kernel queue reached queue_pct (default 10) % of backlog_limit: the pipeline did
                        not keep up, whatever the ceiling says
  ALERT records_lost    the kernel dropped records (lost rose): events are missing from the log
and, once things are normal again, one INFO back_to_normal line.

Each line goes to:
  - /var/log/auditd-modular/capacity.log (JSON lines; collect it with the SIEM)
  - the journal (journalctl -u auditd-modular-capacity)
  - the audit trail itself as a USER record whose text starts with "auditd-modular-capacity" (like the
    integrity check), so the SIEM sees it in the same stream (it can itself be dropped while the queue is full;
    the file and the journal keep it)

Without a ceiling only queue_filling and records_lost are checked.
Needs CAP_AUDIT_CONTROL (AUDIT_GET) and CAP_AUDIT_WRITE (USER record); see the systemd unit.
"""
import argparse
import json
import os
import re
import signal
import socket
import struct
import sys
import time

CONF = "/etc/auditd-modular/capacity.conf"
DEFAULTS = {"ceiling": 0, "warn_pct": 80, "queue_pct": 10, "window": 60}
ADVICE = "raise this host's ceiling or remove noise: docs/performance.md#raising-the-ceiling"
RE_TS = re.compile(rb'\n\{"ID":"(\d+)\.')  # with "\n" in front of each chunk; 14x faster than ^ with re.M

AUDIT_GET, AUDIT_USER = 1000, 1005
NLM_F_REQUEST, NLM_F_ACK = 1, 4


def audit_status():
    """Return (backlog, backlog_limit, lost) from the kernel (struct audit_status, linux/audit.h)."""
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 9)  # NETLINK_AUDIT
    try:
        s.settimeout(2)
        s.send(struct.pack("=LHHLL", 16, AUDIT_GET, NLM_F_REQUEST, 1, 0))
        while True:
            data = s.recv(8192)
            typ = struct.unpack_from("=LH", data)[1]
            if typ == AUDIT_GET:
                f = struct.unpack_from("=8L", data, 16)  # mask enabled failure pid rate_limit backlog_limit lost backlog
                return f[7], f[5], f[6]
            if typ == 2:  # NLMSG_ERROR
                raise PermissionError("AUDIT_GET refused (needs CAP_AUDIT_CONTROL)")
    finally:
        s.close()


def audit_user(text):
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 9)
    try:
        s.settimeout(2)
        body = text.encode() + b"\0"
        s.send(struct.pack("=LHHLL", 16 + len(body), AUDIT_USER, NLM_F_REQUEST | NLM_F_ACK, 2, 0) + body)
        s.recv(8192)
    finally:
        s.close()


def read_conf(path):
    c = dict(DEFAULTS)
    try:
        for ln in open(path):
            k, _, v = ln.partition("=")
            k, v = k.strip(), v.split("#")[0].strip()
            if k in c and v.isdigit():
                c[k] = int(v)
    except FileNotFoundError:
        pass
    c["window"] = max(c["window"], 5)
    return c


class Counter:
    """Counts events per second in Laurel's log; follows rotation by rename (audit.log -> audit.log.1)."""

    def __init__(self, path):
        self.path, self.f, self.ino, self.rest = path, None, None, b""
        self.per_sec = {}
        self.open(at_end=True)

    def open(self, at_end):
        try:
            f = open(self.path, "rb")
        except OSError:
            return
        if at_end:
            f.seek(0, 2)
        self.f, self.ino, self.rest = f, os.fstat(f.fileno()).st_ino, b""

    def drain(self):
        while self.f:
            data = self.f.read(4 << 20)
            if not data:
                break
            data = self.rest + data
            cut = data.rfind(b"\n") + 1
            self.rest = data[cut:]
            for ts in RE_TS.findall(b"\n" + data[:cut]):
                t = int(ts)
                self.per_sec[t] = self.per_sec.get(t, 0) + 1

    def poll(self):
        self.drain()
        try:
            ino = os.stat(self.path).st_ino
        except OSError:
            return
        if ino != self.ino:  # rotated: the old file is complete (drained above), read the new one from its start
            if self.f:
                self.f.close()
            self.f = None
            self.open(at_end=False)
            self.drain()

    def take_complete(self, now):
        """Seconds older than 3 s are complete (Laurel writes an event once all its records arrived)."""
        done = [t for t in self.per_sec if t < now - 3]
        return [(t, self.per_sec.pop(t)) for t in sorted(done)]


def main():
    ap = argparse.ArgumentParser(description="Warn when this host goes above its audit ceiling.")
    ap.add_argument("--input", default="/var/log/laurel/audit.log")
    ap.add_argument("--log", default="/var/log/auditd-modular/capacity.log")
    ap.add_argument("--config", default=CONF)
    ap.add_argument("--window", type=int, help="override the window of the config (seconds; for tests)")
    ap.add_argument("--for", dest="duration", type=int, default=0, help="stop after N seconds (tests)")
    a = ap.parse_args()

    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    conf, conf_mtime = read_conf(a.config), None
    out = open(a.log, "a", buffering=1) if a.log != "-" else None

    def emit(level, reasons, stats):
        rec = {"time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "level": level, "reasons": reasons} | stats
        if level != "INFO":
            rec["advice"] = ADVICE
        rec = {k: v for k, v in rec.items() if v is not None}
        line = json.dumps(rec, separators=(",", ":"))
        if out:
            out.write(line + "\n")
        print(line, flush=True)
        # numbers only: free text with spaces or colons would be split into odd fields by the USER record parsers
        kv = " ".join(f"{k}={v}" for k, v in stats.items() if isinstance(v, int))
        try:
            audit_user(f"auditd-modular-capacity {level} {','.join(reasons)} {kv}")
        except OSError as e:
            print(f"USER record not sent: {e}", file=sys.stderr, flush=True)

    cnt = Counter(a.input)
    backlog, limit, lost = audit_status()
    emit("INFO", ["started"], {"ceiling": conf["ceiling"] or None, "warn_pct": conf["warn_pct"],
                               "queue_pct": conf["queue_pct"], "window_s": a.window or conf["window"],
                               "backlog_limit": limit,
                               "note": None if conf["ceiling"] else "no ceiling set: only the queue and lost are "
                               "checked (deploy.sh --ceiling N)"})
    start = win_start = time.monotonic()
    peak = peak_t = over = near = max_backlog = 0
    lost0, alerted = lost, False
    while True:
        time.sleep(1)
        try:
            m = os.stat(a.config).st_mtime
        except OSError:
            m = None
        if m != conf_mtime:
            conf, conf_mtime = read_conf(a.config), m
        window = a.window or conf["window"]
        ceiling = conf["ceiling"]
        cnt.poll()
        try:
            backlog, limit, lost = audit_status()
        except OSError as e:
            print(f"audit status: {e}", file=sys.stderr, flush=True)
        max_backlog = max(max_backlog, backlog)
        for t, n in cnt.take_complete(time.time()):
            if n > peak:
                peak, peak_t = n, t
            if ceiling:
                over += n >= ceiling
                near += ceiling * conf["warn_pct"] / 100 <= n < ceiling
        now = time.monotonic()
        if now - win_start >= window:
            reasons = []
            if lost > lost0:
                reasons.append("records_lost")
            if limit and max_backlog >= limit * conf["queue_pct"] / 100:
                reasons.append("queue_filling")
            if over:
                reasons.append("over_ceiling")
            elif near:
                reasons.append("near_ceiling")
            stats = {"peak_events_per_s": peak,
                     "peak_at": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(peak_t)) if peak_t else None,
                     "ceiling": ceiling or None, "seconds_over_ceiling": over if ceiling else None,
                     "seconds_near_ceiling": near if ceiling else None, "max_backlog": max_backlog,
                     "backlog_limit": limit, "lost_new": lost - lost0 if lost >= lost0 else None,
                     "window_s": round(now - win_start)}
            if reasons:
                emit("ALERT" if {"records_lost", "queue_filling"} & set(reasons) else "WARN", reasons, stats)
                alerted = True
            elif alerted:
                emit("INFO", ["back_to_normal"], stats)
                alerted = False
            win_start = now
            peak = peak_t = over = near = 0
            max_backlog, lost0 = backlog, lost
        if a.duration and now - start >= a.duration:
            return


if __name__ == "__main__":
    main()
