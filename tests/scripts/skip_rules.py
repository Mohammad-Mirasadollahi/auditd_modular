#!/usr/bin/python3 -I
"""skip_rules.py - the rules scripts/gen-skip-rules.sh makes hide no other rule.

The kernel takes the first rule that matches a call (kernel/auditsc.c: each rule has a priority by its place, for the rules
of the exit list and those bound to an inode alike). This test does the same for many calls, once over the rules
alone and once with the generated block in front of them: the same rule must win. A call that no rule matches may end at a
"never" rule of the block, but not when the kernel can write a record of an EventID during it (the SYSCALL record
that names the program would be lost), and the busy calls must end there (that is what the block is for).

Two lists of rules are tried: rules.d/ of this repository, with stand-ins for auditctl, ausyscall and id (no root, nothing
loaded), and, as root on a host with the rules loaded, the loaded ones (--live: read only, with the installed file).

Usage: python3 -I tests/scripts/skip_rules.py [--live]      exit 1 when a rule is hidden
"""
import functools
import glob
import os
import random
import re
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
KEY = " -F key=auditd_modular_skip"
# The syscalls of the permission classes on x86_64: include/asm-generic/audit_read.h, audit_write.h, audit_dir_write.h and
# audit_change_attr.h of https://github.com/torvalds/linux; open, openat and openat2 count by their flags
CLASS = {
    "r": "readlink quotactl listxattr llistxattr flistxattr getxattr lgetxattr fgetxattr readlinkat getxattrat "
         "listxattrat quotactl_fd file_getattr",
    "w": "acct swapon quotactl truncate ftruncate bind fallocate quotactl_fd rename mkdir rmdir creat link unlink symlink "
         "mknod mkdirat mknodat unlinkat renameat linkat symlinkat renameat2",
    "a": "chmod fchmod chown lchown fchown setxattr lsetxattr fsetxattr removexattr lremovexattr fremovexattr fchownat "
         "fchmodat fchmodat2 setxattrat removexattrat link linkat file_setattr",
    "x": "execve execveat"}
CLASS = {k: set(v.split()) for k, v in CLASS.items()}
# ATTRIBUTES of the generator: a rule with permissions does not count for these, so its calls of them end at the block
ATTRIBUTES = set("readlink readlinkat getxattr lgetxattr fgetxattr listxattr llistxattr flistxattr getxattrat listxattrat "
                 "file_getattr".split())
OPENS = {"open": 1, "openat": 2}   # the argument that holds the flags
IFMT = {"4096": "fifo", "8192": "character", "16384": "dir", "24576": "block", "32768": "file", "40960": "link",
        "49152": "socket"}
GATED = (0x80000, 0x90800, 0x0, 0x90000)   # GATE_FLAGS of the generator
NUM = ("a0", "a1", "a2", "a3", "uid", "euid", "auid", "saddr_fam")   # fields compared as numbers here


def num(s):
    s = {"unset": "-1"}.get(s, s)
    return int(s, 0) & 0xffffffff


class Rule:
    """One line of auditctl -l: its action, arch, syscalls (None = all), permissions and field tests."""

    def __init__(self, line):
        w = line.split()
        self.line, self.arch, self.perm, self.key, self.tests = line, None, None, None, []
        self.sc = set()
        if w[0] == "-w":
            self.act, self.sc = "always", None
            opt = dict(zip(w[2::2], w[3::2]))
            self.perm, self.key = opt.get("-p", "rwxa"), opt.get("-k")
            self.tests = ["dir=" + w[1] if w[1] in DIRS or os.path.isdir(w[1]) else "path=" + w[1]]
            return
        self.act = [x for x in w[1].split(",") if x != "exit"][0]
        for o, v in zip(w[2::2], w[3::2]):
            if o == "-S":
                self.sc |= set(v.split(","))
            elif o == "-C":
                self.tests.append("C " + v)
            elif v.startswith("arch="):
                self.arch = v[5:]
            elif v.startswith("perm="):
                self.perm = v[5:]
            elif v.startswith("key="):
                self.key = v[4:]
            else:
                f = v[9:] if v.startswith("filetype=") else None
                self.tests.append("filetype=" + IFMT.get(f, f) if f else v)
        if not self.sc or "all" in self.sc:
            self.sc = None

    def same(self, o, flags):
        """The copy o does and says the same as this rule (o may test the flags it is made for)."""
        extra = [t for t in o.tests if t not in self.tests]
        return (self.act, self.key) == (o.act, o.key) and all(t in o.tests for t in self.tests) and \
            all(flags is not None and t.startswith("a2=") and num(t[3:]) == flags for t in extra)

    def match(self, c):
        if self.arch and self.arch != c["arch"] or self.sc is not None and c["sc"] not in self.sc:
            return False
        if self.perm and not perm(self.perm, c):
            return False
        return all(test(t, c) for t in self.tests)


def perm(p, c):
    if c["sc"] in OPENS:
        f = c["a%d" % OPENS[c["sc"]]] & 3
        return any(x in p for x in ("r", "w", "rw", "")[f]) if f < 3 else False
    return any(c["sc"] in CLASS[x] for x in p)


@functools.lru_cache(None)
def number(t):
    """(field, operator, value) of a test of a number, else None"""
    m = re.match(r"(%s)(!=|<=|>=|&=|=|&|<|>)(.*)$" % "|".join(NUM), t)
    return m and (m[1], m[2], num(m[3]))


OPS = {"=": lambda v, x: v == x, "!=": lambda v, x: v != x, "<": lambda v, x: v < x, ">": lambda v, x: v > x,
       "<=": lambda v, x: v <= x, ">=": lambda v, x: v >= x, "&": lambda v, x: v & x != 0, "&=": lambda v, x: v & x == x}


def test(t, c):
    m = number(t)
    if not m:
        return t in c["true"]          # any other field: true or not, the same for a rule and its copy
    v = c[m[0]]
    # no address was passed: the kernel's test fails, whatever the operator
    return v is not None and OPS[m[1]](v, m[2])


def by_call(rules):
    """The rules that can match a syscall of an arch, in order."""
    idx = {}

    def get(arch, sc):
        k = (arch, sc)
        if k not in idx:
            idx[k] = [r for r in rules if (not r.arch or r.arch == arch) and (r.sc is None or sc in r.sc)]
        return idx[k]
    return get


def first(get, c):
    return next((r for r in get(c["arch"], c["sc"]) if r.match(c)), None)


def alone(get, c):
    """The rule that has to win: the first one. For ATTRIBUTES none with permissions counts; but there are no gates for
    32-bit calls, so one that any rule names passes the whole list."""
    rules = get(c["arch"], c["sc"])
    left_out = c["sc"] in ATTRIBUTES and (c["arch"] == "b64" or all(r.perm for r in rules))
    return next((r for r in rules if not (left_out and r.perm) and r.match(c)), None)


def call(arch, sc, **kw):
    c = {"arch": arch, "sc": sc, "a0": 3, "a1": 0, "a2": 0, "a3": 0, "uid": 0, "euid": 0, "auid": 0, "saddr_fam": None,
         "true": set()}
    c.update(kw)
    return c


def calls(rules, rnd):
    """Calls around every rule: all its tests true, then one of them false, with other values at random."""
    consts = {f: sorted({m[2] + d & 0xffffffff for r in rules for t in r.tests
                         for m in [number(t)] if m and m[0] == f for d in (-1, 0, 1)} | {0, 1})
              for f in ("a0", "a1", "a2", "a3")}
    consts["a2"] += [0x80000, 0x90800, 0x90000, 0x80001, 0x80241, 0x80002, 0xa0000]
    consts["a1"] += [0x8914, 0x89a2, 0x5401, 0x5412, 0x541b, 0x107, 0x1b]
    atoms = sorted({t for r in rules for t in r.tests if not number(t)})
    every = sorted(set().union(*[r.sc for r in rules if r.sc]) | set().union(*CLASS.values()) | {"stat", "read"})

    def rand(arch, sc):
        c = call(arch, sc, uid=rnd.choice((0, 33, 1000)), auid=rnd.choice((0, 1000, 0xffffffff)),
                 saddr_fam=rnd.choice((None, None, 1, 2, 10, 16)))
        c["euid"] = rnd.choice((c["uid"], c["uid"], 0))
        for f in consts:
            c[f] = rnd.choice(consts[f])
        c["true"] = set(rnd.sample(atoms, 2)) if atoms else set()
        return c

    def satisfy(c, t):
        m = number(t)
        if not m:
            c["true"].add(t)
        elif not test(t, c):
            x = m[2]
            c[m[0]] = {"=": x, "!=": x ^ 1, "<": x - 1, ">": x + 1, "<=": x, ">=": x, "&": x,
                       "&=": (c[m[0]] or 0) | x}[m[1]]

    for r in rules:
        if r.sc is None:
            names = sorted(set().union(*[CLASS[p] for p in r.perm or "rwxa"]) | set(OPENS))
        else:
            names = sorted(r.sc)
        for sc in names if len(names) < 12 else rnd.sample(names, 12) + [n for n in names if n in OPENS]:
            for arch in ([r.arch] if r.arch else ["b64", "b32"]):
                for drop in [None] + r.tests:
                    c = rand(arch, sc)
                    for t in r.tests:
                        if t != drop:
                            satisfy(c, t)
                    if r.perm and sc in OPENS:
                        c["a%d" % OPENS[sc]] = rnd.choice(GATED if "r" in r.perm else (0x80001, 0x80241))
                    yield c
                    if sc == "openat" and arch == "b64" and drop is None and (not r.perm or "r" in r.perm):
                        for f in GATED:
                            yield dict(c, a2=f)
    for sc in every:
        for _ in range(40):
            yield rand(rnd.choice(("b64", "b64", "b32")), sc)


def compare(name, rules, block, seed=7):
    """The first rule for every call, without and with the block; the calls that must and must not end at the block."""
    bad, n, ended = 0, 0, 0
    old, new = by_call(rules), by_call(block + rules)
    mine = {id(r) for r in block}
    for c in calls(rules, random.Random(seed)):
        n += 1
        a, b = alone(old, c), first(new, c)
        if a is None:
            ended += b is not None
            ok = b is None or b.act == "never" and id(b) in mine
        else:
            ok = b is not None and a.same(b, c["a2"] if c["sc"] == "openat" else None)
        if not ok:
            bad += 1
            if bad <= 5:
                print("      %s\n        alone: %s\n        with the block: %s" % (
                    c, a and a.line[:200], b and b.line[:200]))
    print("%s  %s: the same rule wins for %d calls (%d of those no rule matches end at the block)" % (
        "FAIL" if bad else "PASS", name, n, ended))
    # the kernel refuses a rule that is there already (audit_compare_rule: same fields in the same order, same syscalls)
    whole = lambda r: (r.act, r.arch, r.perm, r.key, tuple(r.tests), r.sc and frozenset(r.sc))
    twice = {whole(r) for r in block} & {whole(r) for r in rules}
    if twice or len({whole(r) for r in block}) != len(block):
        bad += 1
        print("FAIL  %s: a rule of the block exists already, the kernel would refuse one: %s" % (name, list(twice)[:1]))
    svc, user = dict(uid=33, euid=33, auid=0xffffffff), dict(uid=1000, euid=1000, auid=1000)
    watched = dict(true={t for r in rules if r.perm for t in r.tests if not number(t)}, **user)
    walk = [("audit configuration, root, no address", call("b64", "sendto")),
            ("the same with sendmsg to the kernel's netlink address", call("b64", "sendmsg", saddr_fam=16)),
            ("a logged-in user's netlink message (firewall in its own namespace)", call("b64", "sendmsg", saddr_fam=16, **user)),
            ("a setuid program's netlink message", call("b64", "sendto", uid=1000, euid=0, auid=0xffffffff)),
            ("iptables through setsockopt", call("b64", "setsockopt", a1=0, a2=0x40)),
            ("ebtables through setsockopt", call("b64", "setsockopt", a1=0, a2=0x80)),
            ("promiscuous mode through setsockopt", call("b64", "setsockopt", a1=0x107, a2=1)),
            ("SO_DETACH_BPF", call("b64", "setsockopt", a1=1, a2=0x1b)),
            ("SIOCSIFFLAGS", call("b64", "ioctl", a1=0x8914)), ("SIOCBRADDIF", call("b64", "ioctl", a1=0x89a2)),
            ("TIOCSTI", call("b64", "ioctl", a1=0x5412))] + \
           [(s, call(a, s)) for a in ("b64", "b32") for s in ("bpf", "init_module", "finit_module", "delete_module", "execve",
                                                             "execveat")] + \
           [("32-bit " + s, call("b32", s)) for s in ("socketcall", "sendto", "sendmsg", "setsockopt", "ioctl", "chown32",
                                                      "fchown32", "lchown32", "truncate64", "ftruncate64")]
    stop = [("close", call("b64", "close")), ("32-bit close", call("b32", "close")), ("dup2", call("b64", "dup2")),
            ("read", call("b64", "read")), ("stat", call("b64", "stat")), ("ioctl TCGETS", call("b64", "ioctl", a1=0x5401)),
            ("ioctl FICLONE", call("b64", "ioctl", a1=0x40049409)),
            ("setsockopt TCP_NODELAY", call("b64", "setsockopt", a1=6, a2=1)), ("socket", call("b64", "socket", a0=2, a1=1)),
            ("connect to a unix socket", call("b64", "connect", saddr_fam=1)),
            ("a service's send", call("b64", "sendto", **svc)), ("a service's sendmsg", call("b64", "sendmsg", **svc)),
            ("a message to a unix socket", call("b64", "sendmsg", saddr_fam=1)), ("kill 0", call("b64", "kill")),
            ("readlink of a file that is not watched", call("b64", "readlink")),
            ("getxattr of one", call("b64", "lgetxattr")), ("open to read", call("b64", "openat", a2=0x80000)),
            ("opendir", call("b64", "openat", a2=0x90800))] + \
           [("%s %s of a watched file" % (a, s), call(a, s, **watched)) for a in ("b64", "b32") for s in ("readlink", "lgetxattr")]
    for text, c in walk:
        a, b = first(old, c), first(new, c)
        if (a is None) and b is not None:
            bad += 1
            print("FAIL  %s: %s ends at the block, its SYSCALL record is lost: %s" % (name, text, b.line[:200]))
    for text, c in stop:
        a, b = alone(old, c), first(new, c)
        if a is None and (b is None or id(b) not in mine):
            bad += 1
            print("FAIL  %s: %s passes the whole list" % (name, text))
    if not bad:
        print("PASS  %s: %d calls keep the SYSCALL record of a kernel record, %d busy calls end at the block" % (
            name, len(walk), len(stop)))
    return bad == 0


STUB = r"""#!/bin/sh
# stand-in for auditctl: -l prints the list, the generator's probe rule is added to it with the syscalls of its classes
T=$(dirname "$0")
case "$1" in
  -l) cat "$T/list"; [ -f "$T/probe" ] && cat "$T/probe"; exit 0 ;;
  -d) rm -f "$T/probe"; exit 0 ;;
  -a) p=$(printf '%s\n' "$@" | sed -n 's/^perm=//p'); a=$(printf '%s\n' "$@" | sed -n 's/^arch=//p')
      s=$(cat "$T/open"); for c in $(echo "$p" | sed 's/./& /g'); do s="$s,$(cat "$T/class.$c")"; done
      echo "-a always,exit -F arch=$a -S $s -F dir=/x -F perm=$p -F uid=-300000000 -F key=auditd_modular_probe" > "$T/probe" ;;
esac
"""


def shipped():
    """rules.d/ as auditctl -l prints it."""
    out = []
    for f in sorted(glob.glob(os.path.join(REPO, "rules.d", "*.rules"))):
        if os.path.basename(f).startswith("02-"):
            continue
        for l in open(f, encoding="utf-8"):
            l = l.split("#")[0].strip() if l.startswith("#") else l.strip()
            if l.startswith("-w "):
                out.append(l)
            elif l.startswith("-a "):
                l = re.sub(r" -k (\S+)", r" -F key=\1", l).replace("=unset", "=-1")
                p = re.search(r"perm=(\w+)", l)
                if " -S " not in l:
                    s = ",".join(sorted(set().union(*[CLASS[x] for x in p[1]]) | set(OPENS) | {"openat2"})) if p else "all"
                    l = re.sub(r"^(-a \S+(?: -F arch=\S+)?)", r"\1 -S " + s, l)
                out.append(l)
    return out


DIRS = set()
# Rules that somebody adds: reads of attributes by name, a busy service's datagrams left out (docs/config.md 20.2)
OWN = ["-a never,exit -F arch=b64 -S sendto,sendmsg,sendmmsg -F exe=/opt/app/server -F uid=993 -F auid=-1",
       "-a always,exit -F arch=b64 -S readlink -F path=/etc/own -F success=1 -F key=own_readlink",
       "-a always,exit -F arch=b32 -S lgetxattr -F path=/etc/own2 -F key=own_getxattr", "-w /etc/own3 -p r -k own_read"]


def from_repo(name, more=()):
    lines = shipped() + list(more)
    DIRS.update(l.split()[1] for l in lines if l.startswith("-w ") and l.split()[1].endswith("/"))
    # every name the list and the test use, and some the kernel has besides
    names = {s for l in lines for m in re.findall(r"-S ([\w,]+)", l) for s in m.split(",")} - {"all"}
    names |= set().union(*CLASS.values()) | set(OPENS) | set(
        "read write close close_range dup dup2 dup3 stat ioctl setsockopt sendto sendmsg sendmmsg socketcall socket connect "
        "prctl kill tkill tgkill bpf init_module finit_module delete_module execve execveat chown32 fchown32 lchown32 "
        "truncate64 ftruncate64 openat2".split())
    with tempfile.TemporaryDirectory() as t:
        def put(name, text, mode=0o644):
            with open(os.path.join(t, name), "w") as f:
                f.write(text)
            os.chmod(os.path.join(t, name), mode)
        put("list", "\n".join(lines) + "\n")
        put("open", "open,openat,openat2")
        for k, v in CLASS.items():
            put("class." + k, ",".join(sorted(v)))
        put("auditctl", STUB, 0o755)
        put("id", "#!/bin/sh\necho 0\n", 0o755)
        put("ausyscall", "#!/bin/sh\necho 'Using a syscall table:'\ncat <<'E'\n%s\nE\n" % "\n".join(
            "%d\t%s" % x for x in enumerate(sorted(names))), 0o755)
        p = subprocess.run(["sh", os.path.join(REPO, "scripts", "gen-skip-rules.sh")], capture_output=True, text=True,
                           env={"PATH": t + ":" + os.environ.get("PATH", "/usr/bin:/bin")})
    if p.returncode or "## gates:" not in p.stdout:
        print("FAIL  gen-skip-rules.sh over " + name + ": status %d %s" % (p.returncode, (p.stderr or p.stdout[-300:]).strip()))
        return False
    block = [l for l in p.stdout.splitlines() if l.startswith("-a")]
    ok = block[-1].endswith(KEY) and sum(l.endswith(KEY) for l in block) == 1
    print("%s  the key marks the last of the %d rules of the block, and only it" % ("PASS" if ok else "FAIL", len(block)))
    exits = [l for l in lines if l.startswith("-w ") or "exit" in l.split()[1].split(",")]
    return compare(name, [Rule(l) for l in exits], [Rule(l.replace(KEY, "")) for l in block]) and ok


def live():
    lines = subprocess.run(["auditctl", "-l"], capture_output=True, text=True).stdout.splitlines()
    end = max([i for i, l in enumerate(lines) if l.endswith(KEY)], default=-1) + 1
    lines = [l for l in lines if l.startswith(("-a", "-w"))]
    if not end:
        print("SKIP  loaded rules: no skip rule loaded")
        return True
    exits = [l for l in lines if l.startswith("-w ") or "exit" in l.split()[1].split(",")]
    return compare("loaded rules", [Rule(l) for l in exits[end:]], [Rule(l.replace(KEY, "")) for l in exits[:end]])


if __name__ == "__main__":
    a = sys.argv[1:]
    if a not in ([], ["--live"]):
        print("unknown option: %s (skip_rules.py [--live])" % " ".join(a), file=sys.stderr)
        sys.exit(2)
    sys.exit(0 if (live() if a else all([from_repo("rules.d"), from_repo("rules.d and an operator's own", OWN)])) else 1)
