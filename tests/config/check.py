#!/usr/bin/env python3
"""check.py - the config file of the enricher (docs/config.md) on real events.

Runs auditd-modular-enrich --once on a copy of Laurel's log (all generations, oldest first, or the given file) and
checks, in a temporary directory:

  1. no rules: without a file, with --config none, with an empty file and with rules that match nothing, the output
     is byte for byte the output of a run without config (fast and reference path);
  2. rules: rules built from the events themselves (is, in, begins_with, contains, regex, cidr, numbers, arrays,
     test mode, a rule on a protected event); the decision for every line is computed again here, independently of
     the enricher, and the output must be exactly the kept lines (marked lines: the same event plus
     EVENT.ConfigTest), on the fast path and on the reference path;
  3. counters (config_stats) and --config-dry-run give the same numbers;
  4. --config-check: a valid file passes, a broken one fails with the line of the error;
  5. reload: a running enricher (not --once) takes a new file on SIGHUP, keeps the old rules when the new file is
     broken, and reports both;
  6. /proc (docs/config.md section 17): a command line read from /proc is written in Laurel's encoding, and a
     process named g++ is found.

Step 5 writes the enricher's INFO/ALERT records into the audit trail (EventID 143), as the service does.
Usage: python3 -I tests/config/check.py [--bin PATH] [FILE]   (as root; default binary rust/target/release/...)
Exit 1 on any failure.
"""
import glob
import ipaddress
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections import Counter

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BIN = os.path.join(REPO, "rust/target/release/auditd-modular-enrich")
args = sys.argv[1:]
if args[:1] == ["--bin"]:
    BIN, args = args[1], args[2:]
FAILS = []


def check(ok, what):
    print(("PASS " if ok else "FAIL ") + what)
    if not ok:
        FAILS.append(what)


def run(d, name, extra, inp):
    """--once run into d/name; returns (output lines as bytes, stderr)."""
    o = os.path.join(d, name)
    os.mkdir(o)
    r = subprocess.run([BIN, "--input", inp, "--output", o + "/out.log", "--state", o + "/state.json",
                        "--size", "999999999999", "--proc-max-age", "0", "--once"] + extra,
                       capture_output=True, text=True)
    with open(o + "/out.log", "rb") as f:
        return f.read().split(b"\n")[:-1], r.stderr


# ------------------------------------------------------------------ the decision, written again (docs/config.md)

def leaves(v, path):
    if isinstance(v, list):
        if path and path[0].isdigit():  # an index picks one element (SYSCALL.ARGV.0)
            if int(path[0]) < len(v):
                yield from leaves(v[int(path[0])], path[1:])
            return
        for x in v:
            yield from leaves(x, path)
    elif isinstance(v, dict):
        if path and path[0] in v:
            yield from leaves(v[path[0]], path[1:])
    elif not path:
        yield v


def text(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float, str)):
        return str(v)
    return None


def in_net(s, net):
    try:
        ip = ipaddress.ip_address(s.strip())
    except (ValueError, AttributeError):
        return False
    n = ipaddress.ip_network(net, strict=False)
    if ip.version == 6 and ip.ipv4_mapped is not None and n.version == 4:
        ip = ip.ipv4_mapped
    if ip.version == 4 and n.version == 6:
        ip = ipaddress.IPv6Address("::ffff:" + str(ip))
    return ip.version == n.version and ip in n


def holds(op, x, v):
    if op in ("is", "in"):
        want = x if op == "in" else [x]
        return text(v) is not None and text(v) in [str(w) for w in want]
    if op == "cidr":
        return isinstance(v, str) and any(in_net(v, n) for n in (x if isinstance(x, list) else [x]))
    if op in ("lt", "le", "gt", "ge"):
        if not isinstance(v, (int, float)) or isinstance(v, bool):
            return False
        return {"lt": v < x, "le": v <= x, "gt": v > x, "ge": v >= x}[op]
    if not isinstance(v, str):
        return False
    return {"begins_with": v.startswith(x), "ends_with": v.endswith(x), "contains": x in v,
            "regex": re.search(x, v) is not None}[op]


def matches(rule, ev):
    for path, ops in rule["match"].items():
        p = path.split(".")
        for op, x in ops.items():
            if not any(holds(op, x, v) for v in leaves(ev.get(p[0]), p[1:])):
                return False
    return True


PROTECTED = {4, 16, 140, 141, 142, 143}


def decide(rules, ev):
    """('keep'|'drop'|'mark'|'protected', rule index)"""
    eid = (ev.get("EVENT") or {}).get("EventID")
    sc = ev.get("SYSCALL") if isinstance(ev.get("SYSCALL"), dict) else {}
    prot = eid in PROTECTED or sc.get("key") == "tactic_evasion_tamper"
    test = None
    pid = sc.get("PID") if isinstance(sc.get("PID"), dict) else {}
    first = isinstance(ev.get("ID"), str) and ev.get("ID") == pid.get("EVENT_ID")
    for i, r in enumerate(rules):
        if r.get("keep_first_per_process") and first:
            continue
        if eid in r["eventid"] and matches(r, ev):
            if prot:
                return "protected", i
            if r.get("mode", "drop") == "drop":
                return "drop", i
            if test is None:
                test = i
    return ("mark", test) if test is not None else ("keep", None)


def toml_of(rules):
    out = ["version = 1", ""]
    for r in rules:
        out += ["[[exclude]]", "name = %s" % json.dumps(r["name"]), "eventid = %s" % json.dumps(r["eventid"])]
        if "mode" in r:
            out.append("mode = %s" % json.dumps(r["mode"]))
        if r.get("keep_first_per_process"):
            out.append("keep_first_per_process = true")
        out.append("[exclude.match]")
        for path, ops in r["match"].items():
            parts = []
            for op, x in ops.items():
                if op == "regex":
                    parts.append("%s = '%s'" % (op, x))
                else:
                    parts.append("%s = %s" % (op, json.dumps(x)))
            out.append("%s = { %s }" % (json.dumps(path), ", ".join(parts)))
        out.append("")
    return "\n".join(out)


def build_rules(events):
    """Rules taken from the events themselves, so each one matches something."""
    by = Counter()
    exe1, keys, ips, ports, dirs = Counter(), Counter(), Counter(), Counter(), Counter()
    for ev in events:
        eid = ev["EVENT"]["EventID"]
        by[eid] += 1
        sc = ev.get("SYSCALL") if isinstance(ev.get("SYSCALL"), dict) else {}
        if eid == 1 and isinstance(sc.get("exe"), str):
            exe1[sc["exe"]] += 1
        if isinstance(sc.get("key"), str) and eid not in (1, 3) and eid not in PROTECTED:
            keys[(eid, sc["key"])] += 1
        net = ev["EVENT"].get("Network") or {}
        ip = net.get("DestinationIp")
        if eid == 3 and isinstance(ip, str):
            try:
                a = ipaddress.ip_address(ip)
                a = (a.ipv4_mapped if a.version == 6 else None) or a
                if a.version == 4:
                    ips[str(ipaddress.ip_network(str(a) + "/24", strict=False))] += 1
            except ValueError:
                pass
        if eid == 3 and isinstance(net.get("DestinationPort"), int):
            ports[net["DestinationPort"]] += 1
        for p in ev.get("PATH") or []:
            if isinstance(p, dict) and isinstance(p.get("name"), str) and p["name"].startswith("/"):
                dirs[(eid, "/" + p["name"].split("/")[1] + "/")] += 1
    rules = []
    top_exe = [e for e, _ in exe1.most_common(3)]
    if top_exe:
        rules.append({"name": "exec-top", "eventid": [1], "match": {"SYSCALL.exe": {"is": top_exe[0]}}})
    if len(top_exe) > 1:
        rules.append({"name": "exec-in-test", "eventid": [1], "mode": "test",
                      "match": {"SYSCALL.exe": {"in": top_exe[1:]}, "SYSCALL.UID": {"begins_with": "r"}}})
    if keys:
        (eid, key), _ = keys.most_common(1)[0]
        rules.append({"name": "key-contains", "eventid": [eid], "match": {"SYSCALL.key": {"contains": key[2:]}}})
        rules.append({"name": "comm-regex-test", "eventid": [eid], "mode": "test",
                      "match": {"SYSCALL.comm": {"regex": "^[a-k]"}}})
    if ips:
        rules.append({"name": "net-cidr", "eventid": [3], "match": {"EVENT.Network.DestinationIp": {"cidr": ips.most_common(1)[0][0]}}})
    if ports:
        p = ports.most_common(1)[0][0]
        rules.append({"name": "net-port", "eventid": [3, 125], "match": {"EVENT.Network.DestinationPort": {"ge": p, "le": p}}})
    if dirs:
        (eid, d), _ = dirs.most_common(1)[0]
        rules.append({"name": "path-array", "eventid": [eid], "match": {"PATH.name": {"begins_with": d}}})
    # an index into an array: the program name as typed (EXECVE.ARGV.0)
    argv0 = Counter(ev["EXECVE"]["ARGV"][0] for ev in events if ev["EVENT"]["EventID"] == 1
                    and isinstance((ev.get("EXECVE") or {}).get("ARGV"), list) and ev["EXECVE"]["ARGV"])
    if argv0:
        rules.append({"name": "argv-index", "eventid": [1], "match": {"EXECVE.ARGV.0": {"is": argv0.most_common(1)[0][0]}}})
    # keep_first_per_process on the second most common key: its first event of each process is kept
    if len(keys) > 1:
        (eid, key), _ = keys.most_common(2)[1]
        rules.append({"name": "keep-first", "eventid": [eid], "keep_first_per_process": True,
                      "match": {"SYSCALL.key": {"is": key}}})
    # matches nothing (no such program)
    rules.append({"name": "nothing", "eventid": [1], "match": {"SYSCALL.exe": {"is": "/nonexistent/x"}}})
    return rules


# ------------------------------------------------------------------ steps

def compare(rules, base, out, label):
    """out must be the kept lines of base, marked ones with EVENT.ConfigTest."""
    want, n = [], Counter()
    for ln in base:
        try:
            ev = json.loads(ln)
        except ValueError:
            want.append(("raw", ln))
            continue
        d, i = decide(rules, ev) if isinstance(ev, dict) and "EVENT" in ev else ("keep", None)
        n[d] += 1
        if d == "drop":
            n[rules[i]["name"]] += 1
            continue
        if d == "mark":
            n[rules[i]["name"]] += 1
            ev["EVENT"]["ConfigTest"] = rules[i]["name"]
            want.append(("ev", ev))
        else:
            want.append(("raw", ln))
    ok = len(want) == len(out)
    bad = 0
    for (k, w), got in zip(want, out):
        if k == "raw" and got != w:
            # the reference path may write a key Laurel repeated once (tests/enrich/compare.sh)
            try:
                if json.loads(got) == json.loads(w) and "ConfigTest" not in json.loads(got).get("EVENT", {}):
                    continue
            except ValueError:
                pass
            bad += 1
        elif k == "ev" and json.loads(got) != w:
            bad += 1
    check(ok and bad == 0, "%s: %d lines in, %d kept, %d dropped, %d marked, %d protected kept; %d differ"
          % (label, len(base), len(out), n["drop"], n["mark"], n["protected"], bad + abs(len(want) - len(out))))
    return n


def step_no_rules(d, inp):
    print("== 1. no rules: output unchanged")
    for path in ("fast", "slow"):
        x = ["--slow"] if path == "slow" else []
        base, _ = run(d, "base-" + path, x + ["--config", "none"], inp)
        open(d + "/empty.toml", "w").close()
        with open(d + "/nomatch.toml", "w") as f:
            f.write('version = 1\n[[exclude]]\nname = "n"\neventid = [1, 3]\n[exclude.match]\n'
                    '"SYSCALL.exe" = { is = "/nonexistent/x" }\n')
        for name, extra in (("nofile", ["--config", d + "/missing.toml"]), ("empty", ["--config", d + "/empty.toml"]),
                            ("nomatch", ["--config", d + "/nomatch.toml"])):
            out, _ = run(d, name + "-" + path, x + extra, inp)
            check(out == base, "%s path, %s: byte-identical to no config (%d lines)" % (path, name, len(base)))


def step_rules(d, inp):
    print("== 2./3. rules from the events, decision checked line by line")
    base_fast, _ = run(d, "r-base-fast", ["--config", "none"], inp)
    base_slow, _ = run(d, "r-base-slow", ["--slow", "--config", "none"], inp)
    events = [e for e in (json.loads(x) for x in base_slow if x.startswith(b"{")) if "EVENT" in e]
    rules = build_rules(events)
    # a rule on events that carry the tamper key must not drop them: make one such event and a rule for it
    rules.append({"name": "tamper-protected", "eventid": [], "match": {"SYSCALL.exe": {"is": "/usr/bin/tamper-test"}}})
    tam = None
    # The template is the first event of the log with a project key that is no exec, and that the tamper key gives an
    # EventID a rule may name: 4, 16 and 140-143 are refused by --config-check ("protected"), and which event comes
    # first depends on the log (it failed on a host whose log held a kill event first).
    for ln in open(inp, "rb"):
        if b'"SYSCALL":{' in ln and b'"key":"tactic_' in ln and b'"EXECVE"' not in ln:
            t = json.loads(ln)
            t["SYSCALL"]["key"] = "tactic_evasion_tamper"
            c = subprocess.run([BIN, "--classify"], input=json.dumps(t), capture_output=True, text=True)
            try:
                eid = json.loads(c.stdout.strip().splitlines()[0])[0]
            except (ValueError, IndexError, TypeError):
                continue
            if eid not in (4, 16, 140, 141, 142, 143):
                tam = json.loads(ln)
                break
    tin = inp
    if tam:
        tam["ID"] = "1.000:999999999"
        tam["SYSCALL"]["key"] = "tactic_evasion_tamper"
        tam["SYSCALL"]["exe"] = "/usr/bin/tamper-test"
        tin = d + "/in-tamper.log"
        shutil.copy(inp, tin)
        with open(tin, "a") as f:
            f.write(json.dumps(tam, separators=(",", ":")) + "\n")
        base_fast, _ = run(d, "r-base-fast2", ["--config", "none"], tin)
        base_slow, _ = run(d, "r-base-slow2", ["--slow", "--config", "none"], tin)
        t_eid = json.loads(base_slow[-1])["EVENT"]["EventID"]
        rules[-1]["eventid"] = [t_eid]
    else:
        rules.pop()
    with open(d + "/rules.toml", "w") as f:
        f.write(toml_of(rules))
    print("   rules: " + ", ".join("%s%s" % (r["name"], "(test)" if r.get("mode") == "test" else "") for r in rules))
    r = subprocess.run([BIN, "--config-check", d + "/rules.toml"], capture_output=True, text=True)
    check(r.returncode == 0, "--config-check accepts the rules: " + r.stdout.strip().splitlines()[-1])
    res = {}
    for path, base in (("fast", base_fast), ("slow", base_slow)):
        x = ["--slow"] if path == "slow" else []
        out, err = run(d, "rules-" + path, x + ["--config", d + "/rules.toml"], tin)
        n = compare(rules, base, out, path + " path")
        res[path] = (n, err)
        if path == "slow":
            evs = [json.loads(x) for x in base if x.startswith(b"{")]
            for rl in rules:
                if rl["name"] != "nothing":
                    hits = sum(1 for e in evs if "EVENT" in e and e["EVENT"]["EventID"] in rl["eventid"] and matches(rl, e))
                    check(hits > 0, "rule %s matches %d events (decides %d; a drop rule before it wins)"
                          % (rl["name"], hits, n[rl["name"]]))
        if tam:
            check(n["protected"] >= 1, "%s path: the tamper-key event matched a rule and was kept" % path)
        m = re.search(r"config_stats total=(\d+) rules=(\S+)", err)
        total = n["drop"] + n["mark"]
        check(bool(m) and int(m.group(1)) == total, "%s path: config_stats total=%s, expected %d"
              % (path, m.group(1) if m else "none", total))
        if m:
            got = dict(x.rsplit(":", 1) for x in m.group(2).split(","))
            check(all(int(got.get(rl["name"], 0)) == n[rl["name"]] for rl in rules if rl["name"] != "tamper-protected"),
                  "%s path: config_stats per rule" % path)
    # dry run on the final log without config (the slow base: one value per key, as parsed)
    r = subprocess.run([BIN, "--config-dry-run", d + "/rules.toml", "--input", d + "/r-base-slow2/out.log"
                        if tam else d + "/r-base-slow/out.log", "--samples", "1"], capture_output=True, text=True)
    n = res["slow"][0]
    okd = r.returncode == 0
    for rl in rules:
        mm = re.search(r"^rule %s: \S+(?: \(test\))? (\d+) events" % re.escape(rl["name"]), r.stdout, re.M)
        okd = okd and bool(mm) and int(mm.group(1)) == n[rl["name"]]
    check(okd, "--config-dry-run gives the same count per rule")
    if tam:
        check("protected events, which are kept" in r.stdout, "--config-dry-run reports the protected match")


def step_check(d):
    print("== 4. --config-check")
    bad = d + "/bad.toml"
    with open(bad, "w") as f:
        f.write('version = 1\n[[exclude]]\nname = "x"\neventid = [1]\n[exclude.match]\n'
                '"SYSCALL.exe" = { contians = "a", is = "b" }\n')
    r = subprocess.run([BIN, "--config-check", bad], capture_output=True, text=True)
    check(r.returncode == 1 and "unknown operator 'contians'; did you mean 'contains'" in r.stdout,
          "typo in an operator: " + r.stdout.strip().splitlines()[1])
    with open(bad, "w") as f:
        f.write('version = 1\n[[exclude]]\nname = "x"\neventid = [143]\n[exclude.match]\n"USER.msg" = { contains = "a" }\n')
    r = subprocess.run([BIN, "--config-check", bad], capture_output=True, text=True)
    check(r.returncode == 1 and "protected" in r.stdout, "protected EventID refused: " + r.stdout.strip().splitlines()[1])
    with open(bad, "w") as f:
        f.write('version = 1\n[[exclude]]\nname = "x"\neventid = [1]\n[exclude.match]\n"SYSCALL.exe" = { is = "a" \n')
    r = subprocess.run([BIN, "--config-check", bad], capture_output=True, text=True)
    check(r.returncode == 1 and "line 6" in r.stdout, "syntax error with its line: " + r.stdout.strip().splitlines()[1])
    # every problem of a file in one run, in file order, each with the text of its line and how to write it
    src = ['version = 1', 'mode = "dorp"', '[[exclude]]', 'name = "backup agent"', 'eventid = [3, 143, 999]',
           '[exclude.match]', '"EVENT.Network.DestinationIp" = { cidr = ["192.0.2.0/24", "10.0.0.0/33"] }',
           '"SYSCALL.uid" = { gt = "1000" }', '"SYSCALL.exe" = "/usr/bin/true"', '[[exclude]]', 'name = "jobs"',
           'eventids = [1]', '[exclude.match]', '"SYSCALL.UID" = { equals = "root" }']
    with open(bad, "w") as f:
        f.write("\n".join(src) + "\n")
    r = subprocess.run([BIN, "--config-check", bad], capture_output=True, text=True)
    want = [(2, '"drop"'), (4, '"backup-agent"'), (5, "143 is protected"), (5, "999 does not exist"), (7, "10.0.0.0/33"),
            (8, "write gt = 1000"), (9, '{ is = "/usr/bin/true" }'), (10, "'eventid' is missing"),
            (12, "did you mean 'eventid'"), (14, "did you mean 'is'")]
    out = r.stdout.splitlines()
    errs = [ln for ln in out if ln.startswith("ERROR: line ")]
    ok = r.returncode == 1 and out[0].endswith("%d problems; the file is not used (the enricher keeps the rules it has):" % len(want))
    ok = ok and len(errs) == len(want)
    for (n, has), ln in zip(want, errs):
        i = out.index(ln)
        ok = ok and ln.startswith("ERROR: line %d: " % n) and has in ln and out[i + 1].endswith("| " + src[n - 1])
    check(ok, "%d problems on 9 lines: all reported at once, in file order, each with its line" % len(errs))
    if not ok:
        print(r.stdout)
    r = subprocess.run([BIN, "--config-dry-run", bad, "--input", bad], capture_output=True, text=True)
    check(r.returncode == 1 and sum(ln.startswith("ERROR: line ") for ln in r.stdout.splitlines()) == len(want),
          "--config-dry-run refuses the file with the same list")
    with open(bad, "w") as f:
        f.write('version = 1\n[[exclude]]\nname = "x"\neventid = [1]\n[exclude.match]\n"EXECVE.ARGV" = { is = "+5" }\n')
    r = subprocess.run([BIN, "--config-check", bad], capture_output=True, text=True)
    check(r.returncode == 0 and "%2b" in r.stdout and "chooses itself" in r.stdout, "warnings printed, file accepted")
    ex = os.path.join(REPO, "auditd/config.example.toml")
    if os.path.exists(ex):
        r = subprocess.run([BIN, "--config-check", ex], capture_output=True, text=True)
        check(r.returncode == 0, "the example file is valid: " + r.stdout.strip().splitlines()[-1])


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


def wait_lines(path, n, secs=20):
    end = time.time() + secs
    while time.time() < end:
        try:
            with open(path, "rb") as f:
                if f.read().count(b"\n") >= n:
                    return True
        except FileNotFoundError:
            pass
        time.sleep(0.2)
    return False


def step_reload(d, inp):
    print("== 5. reload with SIGHUP (running enricher, not --once)")
    lines = [ln for ln in open(inp, "rb")][:6000]
    evs = [json.loads(ln) for ln in lines]
    # the most common exe of part 1: part 1 drops it (rule A), part 2 nothing (rule B), part 3 keeps B
    exes = Counter(e["SYSCALL"]["exe"] for e in evs[:2000]
                   if isinstance(e.get("SYSCALL"), dict) and isinstance(e["SYSCALL"].get("exe"), str))
    exe = exes.most_common(1)[0][0]
    o = d + "/reload"
    os.mkdir(o)
    src = o + "/in.log"
    open(src, "wb").close()
    with open(o + "/state.json", "w") as f:
        json.dump({"ino": os.stat(src).st_ino, "offset": 0}, f)
    tun = o + "/config.toml"
    rule = 'version = 1\n[[exclude]]\nname = "%s"\neventid = %s\n[exclude.match]\n"SYSCALL.exe" = { is = %s }\n'
    known = json.load(open(os.path.join(REPO, "rust/tables.json")))["event_names"]
    eids = [int(k) for k in known if int(k) not in PROTECTED]
    with open(tun, "w") as f:
        f.write(rule % ("reload-a", json.dumps(eids), json.dumps(exe)))
    err = open(o + "/err", "w")
    p = subprocess.Popen([BIN, "--input", src, "--output", o + "/out.log", "--state", o + "/state.json",
                          "--proc-max-age", "0", "--config", tun], stderr=err)
    with open(o + "/all.log", "wb") as f:
        f.writelines(lines)
    enriched, _ = run(o, "base", ["--config", "none"], o + "/all.log")
    rule_a = [{"name": "reload-a", "eventid": eids, "match": {"SYSCALL.exe": {"is": exe}}}]
    try:
        parts = [lines[0:2000], lines[2000:4000], lines[4000:6000]]
        kept = 0
        for k, part in enumerate(parts):
            if k == 1:
                with open(tun, "w") as f:
                    f.write(rule % ("reload-b", json.dumps(eids), json.dumps("/nonexistent/x")))
                os.kill(p.pid, signal.SIGHUP)
            if k == 2:
                with open(tun, "w") as f:
                    f.write("version = 1\n[[exclude]\n")  # broken
                os.kill(p.pid, signal.SIGHUP)
            time.sleep(1.0)  # the reload happens between lines, before the next part is read
            with open(src, "ab") as f:
                f.writelines(part)
            n_drop = sum(1 for ln in enriched[0:2000] if decide(rule_a, json.loads(ln))[0] == "drop") if k == 0 else 0
            kept += len(part) - n_drop
            ok = wait_lines(o + "/out.log", kept)
            time.sleep(0.5)
            got = open(o + "/out.log", "rb").read().count(b"\n")
            check(ok and got == kept and (k > 0 or n_drop > 0), "part %d: %d lines written, expected %d (%s)" % (
                k + 1, got, kept, ["rule A drops %d" % n_drop, "after reload rule B drops nothing",
                                   "broken file, rule B kept"][k]))
    finally:
        p.send_signal(signal.SIGTERM)
        p.wait(timeout=20)
        err.close()
    e = open(o + "/err").read()
    check(e.count("INFO config_loaded") == 2, "two loads reported (start, first reload)")
    check("ALERT config_invalid" in e and "rules loaded before stay in use" in e, "broken file reported, old rules kept")
    check(re.search(r"config_stats total=\d+ rules=reload-a:\d+", e) is not None, "counters of rule A reported at reload")


def step_proc(d):
    print("== 6. /proc command lines in Laurel's encoding")
    base = None
    for f in sorted(glob.glob("/var/log/laurel/audit.log*")):
        for ln in open(f, errors="replace"):
            if '"SOCKADDR"' in ln and '"PID":{"EVENT_ID"' in ln and '"EXECVE"' not in ln:
                base = json.loads(ln)
                break
        if base:
            break
    if not base:
        check(False, "no network event in Laurel's log to build the test from")
        return
    child = "import ctypes, time; ctypes.CDLL(None).prctl(15, b'g++', 0, 0, 0); time.sleep(60)"
    p = subprocess.Popen(["python3", "-I", "-c", child, "tail", "-n", "+5", "%x", "a\tb"])
    try:
        time.sleep(0.7)
        for comm in ("g%2b%2b",):
            e = json.loads(json.dumps(base))
            e["ID"] = "%.3f:99" % time.time()
            e.pop("PROCTITLE", None)
            sc = e["SYSCALL"]
            sc.update({"pid": p.pid, "comm": comm, "exe": "/usr/bin/python3.14"})
            sc["PID"] = {"EVENT_ID": "%.3f:1" % (time.time() - 1), "comm": comm, "exe": "/usr/bin/python3.14", "pid": p.pid}
            for k in ("PPID", "SPAWNED_BY"):
                sc.pop(k, None)
            o = d + "/proc"
            os.mkdir(o)
            with open(o + "/in.log", "w") as f:
                f.write(json.dumps(e, separators=(",", ":")) + "\n")
            subprocess.run([BIN, "--input", o + "/in.log", "--output", o + "/out.log", "--state", o + "/state.json",
                            "--once", "--config", "none"], capture_output=True)
            pr = json.loads(open(o + "/out.log").readline())["EVENT"].get("Process", {})
            want = "python3 -I -c %s tail -n %%2b5 %%25x a%%09b" % child.replace("+", "%2b")
            check(pr.get("CommandLineSource") == "proc" and pr.get("CommandLine") == want,
                  "process named g++ (comm %s) found in /proc; command line %r" % (comm, pr.get("CommandLine")))
    finally:
        p.kill()
        p.wait()


def main():
    if not os.access(BIN, os.X_OK):
        sys.exit("no binary %s (sh scripts/build.sh)" % BIN)
    d = tempfile.mkdtemp(prefix="auditd-modular-config.", dir="/var/tmp")
    try:
        inp = d + "/in.log"
        if args:
            shutil.copy(args[0], inp)
        else:
            files = sorted(glob.glob("/var/log/laurel/audit.log.*"), key=lambda f: -int(f.rsplit(".", 1)[1]))
            with open(inp, "wb") as o:
                for f in files + ["/var/log/laurel/audit.log"]:
                    with open(f, "rb") as i:
                        shutil.copyfileobj(i, o)
            # only complete lines
            with open(inp, "rb+") as o:
                data = o.read()
                o.seek(0)
                o.truncate()
                o.write(data[:data.rfind(b"\n") + 1])
        print("binary %s, %d input lines" % (BIN, sum(1 for _ in open(inp, "rb"))))
        step_no_rules(d, inp)
        step_rules(d, inp)
        step_check(d)
        step_shipped(d, inp)
        step_reload(d, inp)
        step_proc(d)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    print("\n%d failed" % len(FAILS) if FAILS else "\nall passed")
    sys.exit(1 if FAILS else 0)


main()
