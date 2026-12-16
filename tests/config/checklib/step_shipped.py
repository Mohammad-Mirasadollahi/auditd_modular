"""Step 4b: the shipped builtin-* rules (docs/config.md section 15) on the input."""
import json
import os
import re
import subprocess

from .common import BIN, REPO, check, run
from .decision import decide


NET_SYSCALLS = ["connect", "sendto", "sendmsg", "sendmmsg", "socketcall"]


def step_shipped(d, inp):
    """The shipped file (auditd/config.example.toml): valid, the same trusted programs as auditd/network-trusted.conf,
    and every builtin-* rule drops what the filter it replaces dropped, and nothing else (docs/config.md section 15)."""
    print("== 4b. the shipped file: the filters moved from the kernel rules and Laurel")
    import tomllib
    ex = os.path.join(REPO, "auditd/config.example.toml")
    r = subprocess.run([BIN, "--config-check", ex], capture_output=True, text=True)
    check(r.returncode == 0 and r.stdout.strip().endswith("0 warnings"), "valid, no warning: " + r.stdout.strip().splitlines()[-1])
    rules = tomllib.load(open(ex, "rb"))["exclude"]
    # same trusted programs, users and syscalls as auditd/network-trusted.conf
    conf = [ln.split(None, 2) for ln in open(os.path.join(REPO, "auditd/network-trusted.conf")) if ln.strip() and not ln.startswith("#")]
    net = {x["name"]: x for x in rules if x["name"].startswith("builtin-net-")}
    bad = []
    for path, users, *_ in conf:
        hit = None
        for x in net.values():
            m = x["match"]
            exe = m.get("SYSCALL.exe", {})
            probe = path.replace("*", "28254")
            if exe.get("is") == path or ("*" in path and "regex" in exe and re.search(exe["regex"], probe)
                                         and not re.search(exe["regex"], path.replace("*", "28254/../x"))):
                hit = x
        u = users.split("|")
        if not hit:
            bad.append(path + ": no rule")
            continue
        m = hit["match"]
        if (sorted(hit["eventid"]) != [3, 125] or m.get("SYSCALL.AUID") != {"is": "unset"}
                or m.get("SYSCALL.UID") not in ({"is": u[0]} if len(u) == 1 else {"in": u},)
                or m.get("SYSCALL.SYSCALL") != {"in": NET_SYSCALLS} or hit.get("mode", "drop") != "drop"):
            bad.append(path + ": rule " + hit["name"] + " differs")
        net.pop(hit["name"])
    check(not bad and not net, "the %d builtin-net-* rules are network-trusted.conf, one to one (program, user, "
          "service only, syscalls)%s" % (len(conf), (": " + "; ".join(bad + list(net))) if bad or net else ""))

    # synthetic events, made from a real connect event so the line has the shape the enricher reads
    tpl = None
    for ln in open(inp, "rb"):
        if b'"SYSCALL":"connect"' in ln and b'"SOCKADDR"' in ln and ln.startswith(b'{"ID":'):
            tpl = json.loads(ln)
            if isinstance(tpl.get("SYSCALL"), dict) and tpl["SYSCALL"].get("key") == "tactic_c2_network_out":
                break
            tpl = None
    if tpl is None:
        check(False, "no connect event in the input to build the synthetic events from")
        return
    cases = []
    def add(name, want, first=False, **kw):
        e = json.loads(json.dumps(tpl))
        e["ID"] = "1999999999.%03d:%d" % (len(cases), 900000 + len(cases))
        sc = e["SYSCALL"]
        # a program no shipped rule trusts, from a login session: the template is whatever connect came first in the
        # log (on the lab once a service a builtin-net-* rule drops), the cases below set what they test
        sc.update({"exe": "/usr/local/bin/acc-client", "comm": "acc-client", "AUID": "root", "auid": 0,
                   "UID": "root", "uid": 0})
        sc["PID"] = {"EVENT_ID": e["ID"] if first else "1999999998.000:1", "comm": sc.get("comm"), "exe": sc.get("exe"), "pid": sc.get("pid")}
        for k, v in kw.get("sc", {}).items():
            if v is None:
                sc.pop(k, None)
            else:
                sc[k] = v
        for k in kw.get("drop", []):
            e.pop(k, None)
        for k, v in kw.get("rec", {}).items():
            e[k] = v
        cases.append((name, want, e))
    clone = {"SYSCALL": "clone", "syscall": 56, "key": "fork_tracking", "items": 0}
    add("thread: clone a0 with CLONE_VM", "drop", first=True, sc=dict(clone, ARGV=["0x3d0f00", "0x0", "0x0", "0x0"]), drop=["SOCKADDR"])
    add("fork, first event of its process", "keep", first=True, sc=dict(clone, ARGV=["0x1200011", "0x0", "0x0", "0x0"]), drop=["SOCKADDR"])
    add("fork, not the first event", "drop", sc=dict(clone, ARGV=["0x1200011", "0x0", "0x0", "0x0"]), drop=["SOCKADDR"])
    add("fork whose 4th argument has bit 0x100 (only a0 counts)", "keep", first=True, sc=dict(clone, ARGV=["0x1200011", "0x0", "0x0", "0x7ffd1f00"]), drop=["SOCKADDR"])
    xa = {"SYSCALL": "setxattr", "syscall": 188, "key": "tactic_persistence_capability", "items": 1}
    add("xattr on cgroupfs", "drop", sc=xa, drop=["SOCKADDR"], rec={"PATH": [{"item": 0, "name": "/sys/fs/cgroup/user.slice/user-0.slice/x.service"}]})
    add("xattr through /sys/fs/cgroup/../../usr/bin (another file)", "keep", sc=xa, drop=["SOCKADDR"], rec={"PATH": [{"item": 0, "name": "/sys/fs/cgroup/../../usr/bin/ls"}]})
    add("ioctl on cgroupfs (not an xattr syscall)", "keep", sc=dict(xa, SYSCALL="ioctl", syscall=16), drop=["SOCKADDR"], rec={"PATH": [{"item": 0, "name": "/sys/fs/cgroup/x"}]})
    def sa(addr, fam="inet"):
        return {"SOCKADDR": [{"SADDR": {"saddr_fam": fam, "addr": addr, "port": 9}}]}
    add("connect to 127.0.0.1", "drop", rec=sa("127.0.0.1"))
    add("connect to ::1", "drop", rec=sa("::1", "inet6"))
    add("connect to ::ffff:127.0.0.1 (Laurel's filter missed it)", "drop", rec=sa("::ffff:127.0.0.1", "inet6"))
    add("connect to 127.0.0.1, first event of its process", "keep", first=True, rec=sa("127.0.0.1"))
    add("connect to 127.0.0.2 (Laurel's list had 127.0.0.1 only)", "keep", rec=sa("127.0.0.2"))
    add("connect to 192.0.2.5", "keep", rec=sa("192.0.2.5"))
    apt = {"exe": "/usr/lib/apt/methods/http", "AUID": "unset", "auid": 4294967295, "UID": "_apt", "uid": 42}
    add("APT http method as a service, as _apt", "drop", sc=apt, rec=sa("192.0.2.6"))
    add("same program from a login session", "keep", sc=dict(apt, AUID="root", auid=0), rec=sa("192.0.2.6"))
    add("same program as root", "keep", sc=dict(apt, UID="root", uid=0), rec=sa("192.0.2.6"))
    add("a copy of it in /tmp", "keep", sc=dict(apt, exe="/tmp/http"), rec=sa("192.0.2.6"))
    add("snapd of a snap revision, as a service", "drop", sc={"exe": "/snap/snapd/28254/usr/lib/snapd/snapd", "AUID": "unset", "auid": 4294967295, "UID": "root", "uid": 0}, rec=sa("192.0.2.7"))
    src = d + "/shipped-in.log"
    with open(src, "w") as f:
        for _, _, e in cases:
            f.write(json.dumps(e, ensure_ascii=False, separators=(",", ":")) + "\n")
    for label, extra in (("fast path", []), ("slow path", ["--slow"])):
        out, err = run(d, "shipped-" + label.split()[0], ["--config", ex] + extra, src)
        kept = {json.loads(ln)["ID"] for ln in out}
        wrong = []
        for name, want, e in cases:
            got = "keep" if e["ID"] in kept else "drop"
            enr = [json.loads(ln) for ln in out if json.loads(ln)["ID"] == e["ID"]]
            ind = decide(rules, enr[0] if enr else dict(e, EVENT={"EventID": {"clone": 110, "setxattr": 105, "ioctl": 105}.get(e["SYSCALL"]["SYSCALL"], 3)}))[0]
            if got != want or (got == "keep" and ind not in ("keep", "protected")):
                wrong.append("%s: %s (expected %s)" % (name, got, want))
        check(not wrong, "%s: %d cases, each dropped or kept as the old filter did%s" % (label, len(cases), (": " + "; ".join(wrong)) if wrong else ""))
