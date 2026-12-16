"""One measurement: a worker under load, the daemons' cost, the backlog and lost records."""
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time

from . import common
from .auditnl import audit_marker, audit_status
from .common import ENRICH_LOG, LAUREL_LOG, WORK
from .logcount import LogCounter, wait_marker
from .procstats import add_deltas, daemons, snapshot
from .worker import SCENARIOS

# the worker runs stress.py again (--worker), in a process of its own
STRESS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "stress.py")


def run_worker(name, rate, secs, guard, noauid, uid=None):
    cmd = [sys.executable, "-I", STRESS, "--worker", name,
           "--rate", str(rate), "--secs", str(secs), "--guard", str(guard)]
    if uid is not None:
        cmd += ["--as-uid", str(uid)]
    if noauid:
        # a transient service has no login uid: rules with auid!=unset do not match
        cmd = ["systemd-run", "--quiet", "--wait", "--pipe", "--collect", "-E", f"PERF_TAG={common.TAG}", "--"] + cmd
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=secs + 120)
    for ln in out.stdout.splitlines()[::-1]:
        if ln.startswith("{"):
            return json.loads(ln)
    raise RuntimeError(f"worker {name} failed: {out.stderr.strip()[-500:]}")


def plugin_overflow():
    """auditd's "plugin queue overflow detected" (yes/no, set until auditd restarts), from its state report
    (auditctl --signal state writes /run/audit/auditd.state); None if unknown."""
    try:
        before = os.stat("/run/audit/auditd.state").st_mtime_ns
    except OSError:
        before = 0
    subprocess.run(["auditctl", "--signal", "state"], capture_output=True)
    for _ in range(20):
        try:
            if os.stat("/run/audit/auditd.state").st_mtime_ns != before:
                break
        except OSError:
            pass
        time.sleep(0.1)
    try:
        for line in open("/run/audit/auditd.state"):
            if line.startswith("plugin queue overflow detected"):
                return line.split("=", 1)[1].strip() == "yes"
    except OSError:
        pass
    return None


def plugin_drops(since, overflow0):
    """Events auditd dropped for its plugins (Laurel) since a wall-clock time: one "queue to plugins is full"
    line in auditd's journal per event, until auditd stops reporting ("reporting limit reached"); so a lower
    bound. The kernel's lost counter does not see these. After the limit auditd logs nothing more until it
    restarts (lab), so the state report's overflow flag is read too: set during the run means at least 1; already
    set before it, drops of this run cannot be seen ("unknown", restart auditd for a clean measurement)."""
    out = subprocess.run(["journalctl", "-u", "auditd", "--since", f"@{since:.3f}", "-o", "cat", "--no-pager"],
                         capture_output=True, text=True).stdout
    n = out.count("queue to plugins is full")
    if "reporting limit reached" in out:
        return f">={n}"
    if n == 0 and overflow0 is not False:
        return "unknown (overflow before the run)" if overflow0 else n
    if n == 0 and plugin_overflow():
        return ">=1"
    return n


def measure(name, rate, secs, guard, noauid=False, count=None, uid=None):
    d = daemons()
    w0 = time.time()
    ov0 = plugin_overflow()
    st0 = audit_status()
    s0 = snapshot(d)
    lc = LogCounter(LAUREL_LOG, count=count)
    end_log = ENRICH_LOG if d["enrich"] and os.path.exists(ENRICH_LOG) else LAUREL_LOG
    ec = LogCounter(end_log) if end_log != LAUREL_LOG else None
    maxbl = [0]
    done = []
    lock = threading.Lock()

    def sample():
        while not done:
            try:
                maxbl[0] = max(maxbl[0], audit_status()["backlog"])
            except OSError:
                pass
            with lock:
                lc.poll()
                if ec:
                    ec.poll()
            time.sleep(0.1)
    th = threading.Thread(target=sample, daemon=True)
    th.start()
    t0 = time.monotonic()
    if name.startswith("mix:"):
        parts = [(x.split(":")[0], int(x.split(":")[1])) for x in name[4:].split(",")]
        outs = [None] * len(parts)

        def one(i, sc, rt):
            outs[i] = run_worker(sc, rt, secs, guard, noauid, uid)
        ths = [threading.Thread(target=one, args=(i, sc, rt)) for i, (sc, rt) in enumerate(parts)]
        [t.start() for t in ths]
        [t.join() for t in ths]
        res = {"ops": sum(o["ops"] for o in outs), "elapsed": max(o["elapsed"] for o in outs),
               "sys": sum(o["sys"] for o in outs), "guard": any(o["guard"] for o in outs)}
        rate = sum(rt for _, rt in parts)
    else:
        res = run_worker(name, rate, secs, guard, noauid, uid)
    t_load = time.monotonic() - t0
    # Only [A-Za-z0-9_-]: Laurel parses USER text into key/value pairs at ':' and '='
    marker = re.sub(r"[^A-Za-z0-9_-]", "_", f"{common.TAG}-mark-{name}-{rate}-{int(noauid)}-{time.monotonic_ns()}")
    done.append(1)
    th.join()  # the sampler must not read past the marker
    audit_marker(marker)
    drain = wait_marker(ec or lc, marker)
    if count:
        # Records written by a daemon after it saw the event (the process watcher's KILLED) can come after the
        # marker: wait for them, at most 3 s, or they are missed here and counted in the next measurement
        end = time.monotonic() + 3
        while lc.hits < res["ops"] and time.monotonic() < end:
            time.sleep(0.05)
            lc.poll()
    wall = time.monotonic() - t0
    s1 = snapshot(d)
    lc.poll()
    st1 = audit_status()
    ops = res["ops"]
    r = {
        "scenario": name, "modules": "mix" if name.startswith("mix:") else SCENARIOS[name][1], "rate": rate or "max", "auid": "unset" if noauid else "set",
        "ops": ops, "ops_s": round(ops / res["elapsed"], 1),
        "us_op": round(res["elapsed"] / ops * 1e6, 1) if ops else None,
        "sys_us_op": round(res["sys"] / ops * 1e6, 1) if ops else None,
        "events": lc.lines, "events_per_op": round(lc.lines / ops, 2) if ops else None,
        "MB": round(lc.bytes / 1e6, 2), "enrich_MB": round(ec.bytes / 1e6, 2) if ec else None,
        "backlog_max": maxbl[0], "lost": st1["lost"] - st0["lost"], "plugin_dropped": plugin_drops(w0, ov0),
        "drain_s": round(drain, 2) if drain is not None else "timeout",
        "guard_stop": res["guard"], "load_s": round(t_load, 1), "wall_s": round(wall, 2),
        "sys_s": round(res["sys"], 3), "elapsed_s": round(res["elapsed"], 3), "hits": lc.hits,
    }
    add_deltas(r, d, s0, s1, wall)
    return r


def cleanup():
    for p in (f"/etc/cron.d/.{common.TAG}", f"/etc/profile.d/.{common.TAG}", f"/etc/systemd/system/.{common.TAG}",
              f"/var/log/.{common.TAG}", f"/tmp/.{common.TAG}-true"):
        try:
            os.unlink(p)
        except OSError:
            pass
    shutil.rmtree(WORK, ignore_errors=True)
