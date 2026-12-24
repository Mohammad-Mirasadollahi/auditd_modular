#!/usr/bin/python3 -I
"""Offline test of the enricher's input follower (auditd-modular-enrich, rust/src/bin/enrich/follower.rs) against
Laurel-style rotation (file -> file.1 -> ... -> file.G, the oldest deleted), as in Laurel's RAM log
(docs/design.md, "Log storage: one copy on disk").

The binary runs on a temporary directory, through its own files only: --input, --output, --state and stderr.
Cases: reader keeps up (restarted each time, and running); reader restarted from a saved position after several
rotations; files deleted before they were read (loss reported); running reader overtaken by deletion (loss
reported); a quiet log that is written to, rotated, deleted and made again while the reader waits, which costs no
wakeups, and a stop meanwhile; a reader killed right after its first start; a new log in RAM with the inode number of
the one before the host was started again. The binary runs as nobody, so the loss
alert goes to stderr only: without CAP_AUDIT_WRITE no USER record (EventID 143) reaches this host's audit trail.

Run as root: python3 tests/enrich/follower.py [--bin PATH]   (default: rust/target/release, else the installed one)
"""
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "..", "..", "rust", "target", "release", "auditd-modular-enrich")
if "--bin" in sys.argv:
    BIN = sys.argv[sys.argv.index("--bin") + 1]
elif not os.path.exists(BIN):
    BIN = "/usr/local/sbin/auditd-modular-enrich"
NOBODY = 65534
AS_NOBODY = ["setpriv", f"--reuid={NOBODY}", f"--regid={NOBODY}", "--clear-groups", "--inh-caps=-all"]


class Laurel:
    def __init__(self, d, gens):
        self.path, self.gens, self.n = os.path.join(d, "audit.log"), gens, 0
        open(self.path, "wb").close()
        os.chown(self.path, NOBODY, NOBODY)

    def write(self, k):
        with open(self.path, "ab") as f:
            for _ in range(k):
                self.n += 1
                f.write(b"%d\n" % self.n)

    def rotate(self):
        old = f"{self.path}.{self.gens}"
        if os.path.exists(old):
            os.unlink(old)
        for i in range(self.gens - 1, 0, -1):
            if os.path.exists(f"{self.path}.{i}"):
                os.replace(f"{self.path}.{i}", f"{self.path}.{i + 1}")
        os.replace(self.path, self.path + ".1")
        open(self.path, "wb").close()


class Reader:
    """The enricher on the Laurel directory d; lines it wrote and loss alerts it printed."""

    def __init__(self, d, L):
        self.d, self.L, self.err = d, L, ""
        self.out, self.state = os.path.join(d, "out.log"), os.path.join(d, "state.json")

    def args(self, once):
        return AS_NOBODY + [BIN, "--input", self.L.path, "--output", self.out, "--state", self.state,
                            "--size", "1000000000", "--proc-max-age", "0"] + (["--once"] if once else [])

    def once(self):
        if not os.path.exists(self.state):
            # the first start without a state learns the existing lines without copying them: start at 0 instead
            with open(self.state, "w") as f:
                f.write('{"ino":%d,"offset":0}' % os.stat(self.L.path).st_ino)
            os.chown(self.state, NOBODY, NOBODY)
        self.err += subprocess.run(self.args(True), capture_output=True, text=True, timeout=30).stderr

    def start(self, first=False):
        if not first:
            self.once()
        self.p = subprocess.Popen(self.args(False), stderr=subprocess.PIPE, text=True)
        end = time.time() + 10  # running: it holds the input file open
        while time.time() < end and not self.holds(self.L.path):
            time.sleep(0.05)

    def holds(self, path):
        fd = f"/proc/{self.p.pid}/fd"
        try:
            return any(os.readlink(os.path.join(fd, x)) == path for x in os.listdir(fd))
        except OSError:
            return False

    def wait_for(self, n, timeout=10):
        end = time.time() + timeout
        while time.time() < end and (not self.got() or self.got()[-1] != n):
            time.sleep(0.1)

    def stop(self):
        self.p.send_signal(signal.SIGTERM)
        self.err += self.p.communicate(timeout=10)[1]

    def got(self):
        with open(self.out) as f:
            return [int(x) for x in f.read().split()]

    def lost(self):
        return [ln.split("reason=")[1].split()[0] for ln in self.err.splitlines() if "ALERT input_lost" in ln]


fails = 0


def check(name, ok, detail=""):
    global fails
    fails += not ok
    print(f"{'PASS' if ok else 'FAIL'}  {name}{'  ' + detail if detail and not ok else ''}")


def run(case, where=None):
    d = tempfile.mkdtemp(dir=where)
    os.chown(d, NOBODY, NOBODY)
    try:
        return case(d)
    finally:
        shutil.rmtree(d)


def keeps_up(d):
    L = Laurel(d, 4)
    R = Reader(d, L)
    for _ in range(6):
        L.write(5)
        R.once()
        L.rotate()
    L.write(3)
    R.once()
    got = R.got()
    check("reader keeps up (restarted each time): every line once, in order",
          got == list(range(1, L.n + 1)) and not R.lost(), f"{got[:12]} lost={R.lost()}")


def keeps_up_running(d):
    L = Laurel(d, 4)
    R = Reader(d, L)
    R.start()
    for _ in range(6):
        L.write(5)
        R.wait_for(L.n)
        L.rotate()
    L.write(3)
    R.wait_for(L.n)
    R.stop()
    got = R.got()
    check("running reader keeps up: every line once, in order",
          got == list(range(1, L.n + 1)) and not R.lost(), f"{got[:12]} lost={R.lost()}")


def restart(d):
    L = Laurel(d, 4)
    R = Reader(d, L)
    L.write(5)
    R.once()
    for _ in range(3):  # stopped while Laurel rotated 3 times
        L.write(5)
        L.rotate()
    L.write(2)
    R.once()
    got = R.got()
    check("restart after 3 rotations: goes on from the saved position, nothing lost",
          got == list(range(1, L.n + 1)) and not R.lost(), f"{got} lost={R.lost()}")


def deleted(d):
    L = Laurel(d, 2)
    R = Reader(d, L)
    L.write(5)
    R.once()
    for _ in range(4):  # 4 rotations, 2 generations kept: unread files deleted
        L.write(5)
        L.rotate()
    L.write(2)
    R.once()
    got = R.got()
    check("files deleted before they were read: loss reported, the rest read in order",
          R.lost() == ["restart"] and got == sorted(got) and got[-1] == L.n, f"{got} lost={R.lost()}")


def deleted_while_open(d):
    L = Laurel(d, 2)
    R = Reader(d, L)
    L.write(5)
    R.start()
    R.wait_for(L.n)
    R.p.send_signal(signal.SIGSTOP)  # the running reader does not read while Laurel rotates 4 times
    for _ in range(4):
        L.write(5)
        L.rotate()
    L.write(2)
    R.p.send_signal(signal.SIGCONT)
    R.wait_for(L.n)
    R.stop()
    got = R.got()
    check("running reader overtaken by deletion: loss reported, no line twice",
          R.lost() == ["behind"] and len(got) == len(set(got)) and got[-1] == L.n, f"{got} lost={R.lost()}")


def quiet(d):
    L = Laurel(d, 4)
    R = Reader(d, L)
    L.write(1)
    R.start()
    late = []

    def seen(what):
        t = time.time()
        L.write(3)
        R.wait_for(L.n)
        late.append((what, round(time.time() - t, 2)))

    def wakeups():
        with open(f"/proc/{R.p.pid}/status") as f:
            return next(int(ln.split()[1]) for ln in f if ln.startswith("voluntary_ctxt_switches"))
    time.sleep(1)
    n = wakeups()
    time.sleep(2)
    n = wakeups() - n
    seen("a write")
    time.sleep(1)
    os.unlink(L.path)
    time.sleep(1)
    seen("a deletion")
    time.sleep(1)
    os.replace(L.path, L.path + ".1")  # Laurel makes the new file at its next write, not at the rename
    time.sleep(1)
    seen("a rotation")
    time.sleep(1)
    t = time.time()
    R.stop()
    late.append(("a stop", round(time.time() - t, 2)))
    check("a quiet log is waited for: every line once, soon after its write",
          R.got() == list(range(1, L.n + 1)) and all(x < 1 for _, x in late), f"{R.got()} {late} lost={R.lost()}")
    check("waiting costs no wakeups", n <= 1, f"{n} in 2 s")


def killed(d):
    L = Laurel(d, 4)
    R = Reader(d, L)
    L.write(5)  # logged before the first start: learned, not copied
    R.start(first=True)
    time.sleep(1)
    L.write(5)
    R.wait_for(L.n)
    R.p.kill()
    R.p.communicate()
    L.write(5)
    R.start(first=True)
    R.wait_for(L.n)
    R.stop()
    got = R.got()
    check("killed right after the first start: the lines of the meantime are read", set(got) == set(range(6, L.n + 1)), f"{got}")


def host_started_again(d):
    L = Laurel(d, 4)
    R = Reader(d, L)
    L.write(5)
    R.once()
    with open(R.state) as f:
        s = json.load(f)
    s["boot"] = "00000000"  # saved in another start of the host
    with open(R.state, "w") as f:
        json.dump(s, f)
    open(L.path, "wb").close()  # the same inode, and after a while it is as long as the old one was
    n = L.n
    L.write(20)
    R.once()
    got = R.got()
    check("log in RAM after a start of the host: read from its beginning, loss reported",
          got == list(range(1, n + 1)) + list(range(n + 1, L.n + 1)) and R.lost() == ["restart"], f"{got} lost={R.lost()}")


if os.geteuid() != 0:
    sys.exit("run as root (the binary is run as nobody)")
print("binary:", os.path.realpath(BIN))
for c in (keeps_up, keeps_up_running, restart, deleted, deleted_while_open, quiet, killed):
    run(c)
run(host_started_again, "/dev/shm")
print("RESULT:", "OK" if not fails else f"{fails} FAIL")
sys.exit(1 if fails else 0)
