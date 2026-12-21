"""Step 5: a running enricher reloads the file on SIGHUP and keeps the old rules for a broken one."""
import hashlib
import json
import os
import re
import signal
import subprocess
import time
from collections import Counter

from .common import BIN, REPO, check, run
from .decision import PROTECTED, decide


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
    o = d + "/reload"
    os.mkdir(o)
    # only lines the enricher writes without a config: it drops some itself (a 32-bit socketcall that is none of its
    # cases, rust/src/bin/enrich/sockcall.rs), and those would make every count below too high
    with open(o + "/all.log", "wb") as f:
        f.writelines([ln for ln in open(inp, "rb")][:8000])
    enriched_all, _ = run(o, "base", ["--config", "none"], o + "/all.log")
    ids = {json.loads(ln).get("ID") for ln in enriched_all}
    lines = [ln for ln in open(o + "/all.log", "rb") if json.loads(ln).get("ID") in ids][:6000]
    enriched = enriched_all[:6000]
    evs = [json.loads(ln) for ln in lines]
    # the most common exe of part 1: part 1 drops it (rule A), part 2 nothing (rule B), part 3 keeps B
    exes = Counter(e["SYSCALL"]["exe"] for e in evs[:2000]
                   if isinstance(e.get("SYSCALL"), dict) and isinstance(e["SYSCALL"].get("exe"), str))
    exe = exes.most_common(1)[0][0]
    src = o + "/in.log"
    open(src, "wb").close()
    with open(o + "/state.json", "w") as f:
        json.dump({"ino": os.stat(src).st_ino, "offset": 0}, f)
    tun = o + "/config.toml"
    rule = 'version = 1\n[[exclude]]\nname = "%s"\neventid = %s\n[exclude.match]\n"SYSCALL.exe" = { is = %s }\n'
    known = json.load(open(os.path.join(REPO, "rust/tables.json")))["event_names"]
    eids = [int(k) for k in known if int(k) not in PROTECTED]
    text_a = rule % ("reload-a", json.dumps(eids), json.dumps(exe))
    with open(tun, "w") as f:
        f.write(text_a)
    err = open(o + "/err", "w")
    p = subprocess.Popen([BIN, "--input", src, "--output", o + "/out.log", "--state", o + "/state.json",
                          "--proc-max-age", "0", "--config", tun], stderr=err)
    rule_a = [{"name": "reload-a", "eventid": eids, "match": {"SYSCALL.exe": {"is": exe}}}]
    try:
        parts = [lines[0:2000], lines[2000:4000], lines[4000:6000]]
        kept = 0
        for k, part in enumerate(parts):
            if k == 1:
                # with the operator's label: the load record must carry it
                text_b = (rule % ("reload-b", json.dumps(eids), json.dumps("/nonexistent/x"))).replace(
                    "version = 1\n", "version = 1\nrevision = \"reload test B\"\n", 1)
                with open(tun, "w") as f:
                    f.write(text_b)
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
    sums = re.findall(r"INFO config_loaded .* sha256=([0-9a-f]{64}) modified=\S+", e)
    check(sums == [hashlib.sha256(text_a.encode()).hexdigest(), hashlib.sha256(text_b.encode()).hexdigest()],
          "each load reports the SHA-256 of the file it read (as sha256sum prints it) and its time")
    check('revision="reload test B"' in e and e.count("revision=") == 1, "the revision label of the file is reported")
    check(re.search(r"INFO started version=\d+\.\d+\.\d+ deployed=\S+ commit=\S+ config=\S+", e) is not None,
          "start record with the enricher's version, the deploy and the config file")
    check("ALERT config_invalid" in e and "rules loaded before stay in use" in e, "broken file reported, old rules kept")
    check(re.search(r"config_stats total=\d+ rules=reload-a:\d+", e) is not None, "counters of rule A reported at reload")
