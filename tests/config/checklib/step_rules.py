"""Steps 1-3: no rules (output unchanged), rules (the same decision as the Python version), counters."""
import json
import re
import shutil
import subprocess
from collections import Counter

from .common import BIN, check, run
from .decision import decide, matches
from .rules import build_rules, toml_of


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
    base_slow, _ = run(d, "r-base-slow", ["--slow", "--config", "none"], inp, keep=True)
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
        base_slow, _ = run(d, "r-base-slow2", ["--slow", "--config", "none"], tin, keep=True)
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
