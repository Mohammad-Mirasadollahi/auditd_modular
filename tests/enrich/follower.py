#!/usr/bin/python3 -I
"""Offline test of the enricher's Follower (scripts/enrich.py) against Laurel-style rotation (file -> file.1 -> ...
-> file.G, the oldest deleted), as in Laurel's RAM log (docs/design.md, "Log storage: one copy on disk").

Cases: reader keeps up; reader more than one rotation behind (every line, in order, no loss reported); reader
restarted from a saved position after several rotations; files deleted before they were read (loss reported);
saved file gone at start (loss reported). Run: python3 tests/enrich/follower.py
"""
import importlib.util
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("enrich", os.path.join(HERE, "..", "..", "scripts", "enrich.py"))
E = importlib.util.module_from_spec(spec)
spec.loader.exec_module(E)


class Laurel:
    def __init__(self, d, gens):
        self.path, self.gens, self.n = os.path.join(d, "audit.log"), gens, 0
        open(self.path, "wb").close()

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


fails = 0


def check(name, ok, detail=""):
    global fails
    fails += not ok
    print(f"{'PASS' if ok else 'FAIL'}  {name}{'  ' + detail if detail and not ok else ''}")


def run(case):
    d = tempfile.mkdtemp()
    try:
        return case(d)
    finally:
        shutil.rmtree(d)


def read(fw):
    return [int(x) for x in fw.lines()]


def keeps_up(d):
    L, lost = Laurel(d, 4), []
    fw = E.Follower(L.path, None, 0, lost.append)
    got = []
    for _ in range(6):
        L.write(5)
        got += read(fw)
        L.rotate()
    L.write(3)
    got += read(fw)
    check("reader keeps up: every line once, in order", got == list(range(1, L.n + 1)) and not lost, str(got[:10]))


def behind(d):
    L, lost = Laurel(d, 4), []
    fw = E.Follower(L.path, None, 0, lost.append)
    L.write(5)
    got = read(fw)
    for _ in range(3):  # the reader does not run while Laurel rotates 3 times
        L.write(5)
        L.rotate()
    L.write(4)
    got += read(fw)
    check("3 rotations behind: every line once, in order, no loss reported",
          got == list(range(1, L.n + 1)) and not lost, f"{got} lost={lost}")


def restart(d):
    L, lost = Laurel(d, 4), []
    fw = E.Follower(L.path, None, 0, lost.append)
    L.write(5)
    got = read(fw)
    ino, pos = fw.position()
    fw.f.close()
    for _ in range(3):  # stopped while Laurel rotated 3 times
        L.write(5)
        L.rotate()
    L.write(2)
    fw = E.Follower(L.path, ino, pos, lost.append)
    got += read(fw)
    check("restart after 3 rotations: goes on from the saved position, nothing lost",
          got == list(range(1, L.n + 1)) and not lost, f"{got} lost={lost}")


def deleted(d):
    L, lost = Laurel(d, 2), []
    fw = E.Follower(L.path, None, 0, lost.append)
    L.write(5)
    got = read(fw)
    ino, pos = fw.position()
    fw.f.close()
    for _ in range(4):  # 4 rotations, 2 generations kept: unread files deleted
        L.write(5)
        L.rotate()
    L.write(2)
    fw = E.Follower(L.path, ino, pos, lost.append)
    got += read(fw)
    check("files deleted before they were read: loss reported, the rest read in order",
          lost == ["restart"] and got == sorted(got) and got[-1] == L.n, f"{got} lost={lost}")


def deleted_while_open(d):
    L, lost = Laurel(d, 2), []
    fw = E.Follower(L.path, None, 0, lost.append)
    L.write(5)
    got = read(fw)
    for _ in range(4):
        L.write(5)
        L.rotate()
    L.write(2)
    got += read(fw)
    check("running reader overtaken by deletion: loss reported, no line twice",
          lost == ["behind"] and len(got) == len(set(got)) and got[-1] == L.n, f"{got} lost={lost}")


for c in (keeps_up, behind, restart, deleted, deleted_while_open):
    run(c)
print("RESULT:", "OK" if not fails else f"{fails} FAIL")
sys.exit(1 if fails else 0)
