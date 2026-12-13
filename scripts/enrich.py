#!/usr/bin/python3 -I
"""Auditd-Modular process command-line enricher.

Laurel (v0.8.2) records a process's own command line (EXECVE.ARGV) but, for its parent, only the event ID,
pid, comm and exe (SYSCALL.PPID / SYSCALL.SPAWNED_BY). This service follows Laurel's JSON log and adds the
command line that each of those event IDs points to, so every event carries what Sysmon calls
ParentCommandLine (and, for non-exec events, the acting process's own CommandLine):

  SYSCALL.PPID.ARGV / ARGV_STR         command line of the parent process (ppid)
  SYSCALL.SPAWNED_BY.ARGV / ARGV_STR   command line of the process that spawned this one; only when it is a
                                       different process than PPID (after an exec without fork), to save space
  SYSCALL.PID.ARGV / ARGV_STR          command line of the acting process (non-exec events only;
                                       for exec events it is EXECVE.ARGV itself)
  ...ARGV_SOURCE = "proc"              only when the value was read from /proc instead of a logged exec

How an event ID is resolved:
  1. Laurel sets PID/PPID/SPAWNED_BY.EVENT_ID to the event in which that process was last exec'd (lab-observed,
     inferred: laurel(8) only says "the first event ID referring to the parent process or its start time").
     Every successful execve is logged (rules.d/10-process-tree.rules), so the ID is usually an exec event
     already read: its EXECVE.ARGV is the answer.
  2. A process that forked without exec (shell subshells, $(...)) or started before Laurel has an ID that is
     not an exec event. If the event is recent (default: < 10 s old) and the process is still alive, its
     /proc/<pid>/cmdline is read (proc(5)); a forked child inherits its parent's command line. For SPAWNED_BY
     the comm in /proc/<pid>/comm must match the logged comm (guards against pid reuse).
  3. Otherwise no ARGV is added.

Input:  Laurel's log (default /var/log/laurel/audit.log), followed across Laurel's renaming rotation.
Output: the same events, one JSON object per line, with the fields above added
        (default /var/log/auditd-modular/audit.log, rotated by size like Laurel's log). Lines that are not
        JSON are copied unchanged. The SIEM reads this file instead of Laurel's.
State:  read position and recent command lines (default /var/lib/auditd-modular-enrich/state.json), saved
        every 30 s and on stop. After a crash, up to 30 s of events can be written twice; none are skipped
        unless Laurel rotated its log more than once while this service was stopped.

Sources: laurel(8) v0.8.2 https://github.com/threathunters-io/laurel/blob/v0.8.2/man/laurel.8.md
         proc(5) /proc/pid/cmdline, /proc/pid/comm https://man7.org/linux/man-pages/man5/proc.5.html
         Sysmon Event ID 1 ParentCommandLine https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
"""
import argparse
import collections
import json
import os
import signal
import sys
import time

SAVE_EVERY = 30.0
POLL = 0.2


class ArgvCache:
    """Event ID -> (argv list, source); least recently used entries are dropped first."""

    def __init__(self, limit):
        self.limit = limit
        self.d = collections.OrderedDict()

    def get(self, eid):
        v = self.d.get(eid)
        if v is not None:
            self.d.move_to_end(eid)
        return v

    def put(self, eid, argv, source):
        self.d[eid] = (argv, source)
        self.d.move_to_end(eid)
        while len(self.d) > self.limit:
            self.d.popitem(last=False)

    def dump(self, n):
        items = list(self.d.items())[-n:]
        return [[k, v[0], v[1]] for k, v in items]

    def load(self, rows):
        for k, argv, src in rows:
            self.put(k, argv, src)


def event_time(eid):
    try:
        return float(eid.split(":", 1)[0])
    except (ValueError, AttributeError):
        return 0.0


def read_proc(pid, comm=None):
    """Command line of a live process from /proc, or None. comm, when given, must match /proc/<pid>/comm."""
    try:
        pid = int(pid)
        if pid <= 0:
            return None
        if comm is not None:
            with open(f"/proc/{pid}/comm", "rb") as f:
                # comm is at most 15 bytes (TASK_COMM_LEN 16); Laurel logs the same kernel value
                if f.read().rstrip(b"\n").decode("utf-8", "replace") != comm[:15]:
                    return None
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            raw = f.read()
    except (OSError, ValueError, TypeError):
        return None
    if not raw:
        return None  # kernel threads and zombies have an empty cmdline
    return [a.decode("utf-8", "backslashreplace") for a in raw.rstrip(b"\0").split(b"\0")]


class Enricher:
    def __init__(self, args):
        self.a = args
        self.cache = ArgvCache(args.cache_entries)
        self.stats = collections.Counter()

    def own_argv(self, ev):
        ex = ev.get("EXECVE")
        if isinstance(ex, dict) and isinstance(ex.get("ARGV"), list):
            return ex["ARGV"]
        pt = ev.get("PROCTITLE")
        if isinstance(pt, dict) and isinstance(pt.get("ARGV"), list):
            return pt["ARGV"]
        return None

    def lookup(self, eid, pid, comm, recent):
        hit = self.cache.get(eid)
        if hit is not None:
            return hit
        if recent and pid is not None:
            argv = read_proc(pid, comm)
            if argv is not None:
                self.cache.put(eid, argv, "proc")
                return argv, "proc"
        return None

    def enrich(self, ev):
        eid = ev.get("ID")
        sc = ev.get("SYSCALL")
        if not isinstance(sc, dict):
            return False
        is_exec = isinstance(ev.get("EXECVE"), dict)
        if is_exec and eid:
            argv = self.own_argv(ev)
            if argv is not None:
                self.cache.put(eid, argv, "exec")
        recent = (time.time() - event_time(eid)) < self.a.proc_max_age
        changed = False
        sb = sc.get("SPAWNED_BY")
        sb = sb if isinstance(sb, dict) else {}
        pp = sc.get("PPID")
        same = isinstance(pp, dict) and pp.get("EVENT_ID") is not None and pp.get("EVENT_ID") == sb.get("EVENT_ID")
        for field, pid, comm in (
            # PPID first: when SPAWNED_BY is the same process, its pid and comm guard the /proc read
            ("PPID", sb.get("pid") if same else sc.get("ppid"), sb.get("comm") if same else None),
            ("SPAWNED_BY", sb.get("pid"), sb.get("comm")),
            ("PID", sc.get("pid"), sc.get("comm")),
        ):
            o = sc.get(field)
            if not isinstance(o, dict) or "EVENT_ID" not in o or "ARGV" in o:
                continue
            ref = o["EVENT_ID"]
            if field == "SPAWNED_BY" and same:
                continue  # already in PPID.ARGV
            if field == "PID" and (is_exec or ref == eid):
                continue  # an exec event's own command line is EXECVE.ARGV
            res = self.lookup(ref, pid, comm, recent)
            if res is None:
                self.stats["miss_" + field] += 1
                continue
            argv, src = res
            o["ARGV"] = argv
            o["ARGV_STR"] = " ".join(argv)
            if src != "exec":
                o["ARGV_SOURCE"] = src
            self.stats["hit_" + field] += 1
            changed = True
        return changed


class RotatingWriter:
    """Size-based rotation like Laurel's: file, file.1 ... file.(generations-1)."""

    def __init__(self, path, size, generations):
        self.path, self.size, self.gens = path, size, generations
        self.f = open(path, "ab")
        os.chmod(path, 0o640)

    def write(self, data):
        self.f.write(data)
        if self.f.tell() >= self.size:
            self.rotate()

    def rotate(self):
        self.f.close()
        for i in range(self.gens - 1, 0, -1):
            src = self.path if i == 1 else f"{self.path}.{i - 1}"
            if os.path.exists(src):
                os.replace(src, f"{self.path}.{i}")
        self.f = open(self.path, "ab")
        os.chmod(self.path, 0o640)

    def flush(self):
        self.f.flush()
        os.fsync(self.f.fileno())


class Follower:
    """Reads complete lines from a file that is rotated by rename (file -> file.1)."""

    def __init__(self, path, ino, offset):
        self.path = path
        self.f = None
        self.ino = None
        self.buf = b""
        st = self._stat(path)
        old = self._stat(path + ".1")
        if ino is not None and st and st.st_ino == ino:
            self._open(path, offset)
        elif ino is not None and old and old.st_ino == ino:
            self._open(path + ".1", offset)  # rotated while stopped: finish the old file first
        elif ino is not None:
            print(f"enrich: saved input file is gone (rotated more than once?); starting at the beginning of "
                  f"{path}", file=sys.stderr)
            self._open(path, 0)
        else:
            self._open(path, 0)

    @staticmethod
    def _stat(p):
        try:
            return os.stat(p)
        except OSError:
            return None

    def _open(self, p, offset):
        if self.f:
            self.f.close()
        self.f = open(p, "rb")
        self.ino = os.fstat(self.f.fileno()).st_ino
        size = os.fstat(self.f.fileno()).st_size
        self.pos = offset if offset <= size else 0  # end of the last line handed out
        self.f.seek(self.pos)
        self.buf = b""

    def position(self):
        return self.ino, self.pos

    def lines(self):
        """Yield the complete lines available now; return when there are none."""
        while True:
            chunk = self.f.read(1 << 20)
            if chunk:
                self.buf += chunk
                *done, self.buf = self.buf.split(b"\n")
                for ln in done:
                    self.pos += len(ln) + 1
                    yield ln
                continue
            st = self._stat(self.path)
            if st is not None and st.st_ino != self.ino:
                # Laurel renamed the file and started a new one; the old one is complete (drained above)
                if self.buf:
                    ln = self.buf
                    self.buf = b""
                    yield ln
                self._open(self.path, 0)
                continue
            return


def main():
    # Our process name starts with "auditd-modular-": a "pkill -HUP auditd" without -x must not kill us
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--input", default="/var/log/laurel/audit.log")
    p.add_argument("--output", default="/var/log/auditd-modular/audit.log")
    p.add_argument("--state", default="/var/lib/auditd-modular-enrich/state.json")
    p.add_argument("--size", type=int, default=50_000_000, help="rotate output at this many bytes")
    p.add_argument("--generations", type=int, default=10)
    p.add_argument("--cache-entries", type=int, default=100_000)
    p.add_argument("--state-entries", type=int, default=20_000, help="command lines kept across restarts")
    p.add_argument("--proc-max-age", type=float, default=10.0,
                   help="read /proc only for events younger than this many seconds")
    p.add_argument("--once", action="store_true", help="process what is there now, then exit (tests)")
    a = p.parse_args()

    en = Enricher(a)
    ino = offset = None
    try:
        with open(a.state) as f:
            st = json.load(f)
        ino, offset = st["ino"], st["offset"]
        en.cache.load(st.get("argv", []))
    except FileNotFoundError:
        pass
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(f"enrich: ignoring unreadable state {a.state}: {e}", file=sys.stderr)

    first_run = ino is None
    src = Follower(a.input, ino, offset or 0)
    out = RotatingWriter(a.output, a.size, a.generations)
    if first_run and not a.once:
        # First start: learn the command lines already logged (rotated files oldest first), but do not copy
        # old events (the SIEM has them)
        def learn(lines):
            for ln in lines:
                try:
                    en.enrich(json.loads(ln))
                except ValueError:
                    pass
        for i in range(a.generations, 0, -1):
            try:
                with open(f"{a.input}.{i}", "rb") as f:
                    learn(f)
            except OSError:
                pass
        learn(src.lines())
        print(f"enrich: first start, learned {len(en.cache.d)} command lines from {a.input}", file=sys.stderr)

    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))

    def save():
        out.flush()
        i, o = src.position()
        tmp = a.state + ".new"
        with open(tmp, "w") as f:
            json.dump({"ino": i, "offset": o, "argv": en.cache.dump(a.state_entries)}, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, a.state)

    last_save = time.monotonic()
    while not stop:
        n = 0
        for ln in src.lines():
            n += 1
            try:
                ev = json.loads(ln)
            except ValueError:
                out.write(ln + b"\n")
                continue
            if isinstance(ev, dict) and en.enrich(ev):
                out.write(json.dumps(ev, ensure_ascii=False, separators=(",", ":")).encode() + b"\n")
            else:
                out.write(ln + b"\n")  # unchanged: copy the original bytes
            if stop:
                break
        if n:
            out.f.flush()
        if time.monotonic() - last_save >= SAVE_EVERY:
            save()
            last_save = time.monotonic()
        if a.once:
            break
        if not n:
            time.sleep(POLL)
    save()
    print(f"enrich: stopped; {dict(en.stats)}", file=sys.stderr)


if __name__ == "__main__":
    main()
