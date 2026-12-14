#!/usr/bin/python3 -I
"""Challenge suite: hard, production-shaped load against the whole pipeline, each item with a resource budget.

stress.py measures one module at a time. This suite looks for anything that would raise a production host's
resource use: work done at rest, a cost every process pays, per-event costs of each daemon, memory that grows
with what it caches, extra disk writes, leaks over a long run, and events that must not be lost. Each item prints
the measurement, its budget and PASS / FAIL. Budgets assume a busy production server: 100 program starts/s and
100 network events/s should cost the whole pipeline (auditd, Laurel, enricher, process watcher, capacity
monitor) at most ≈ 10–15% of one core, and nothing may grow without bound (docs/performance.md, Challenge suite).

Items
  idle        the pipeline at rest (CPU, wakeups, writes that are not log lines)
  tax         cost of the loaded rules for syscalls no rule audits (every process pays it)
  exec        program-start storm, one worker per CPU, as fast as possible
  longargv    8 kB command lines: enricher output size and memory per cached command line
  cachemem    enricher command-line cache pushed past its limit with 8 kB command lines (offline)
  forked      network events from forked children (no exec event: /proc read per process)
  network     UDP sendto at 1 000/s (the per-event cost of a network event)
  threads     thread storm (every thread exit reaches the process watcher)
  kills       SIGKILL storm: every killed process must be recorded
  soak        heavy mix for --soak seconds with log rotation: leaks (memory, files), loss, drain

Usage: python3 tests/perf/challenge.py [--soak 300] [--out FILE] [item ...]
Run as root from an SSH session on a test host first; same safety guard as stress.py (load stops at 25% of the
kernel queue). "tax" adds the task rule `-a never,task -F uid=3999999999` (an unused uid) for ≈ 10 s and deletes
it afterwards. Writes events to the SIEM while it runs.
Sources: task filter list, auditctl(8) https://man7.org/linux/man-pages/man8/auditctl.8.html
         /proc/<pid>/io wchar, /proc/<pid>/status ctxt switches, proc(5)
         https://man7.org/linux/man-pages/man5/proc.5.html
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import stress as S  # noqa: E402

TAX_UID_OFF, TAX_UID_ON = 3999999999, 3999999998  # unused uids: no process on a host runs under them
TASK_RULE = ["never,task", "-F", f"uid={TAX_UID_OFF}"]
DAEMONS = ("auditd", "laurel", "enrich", "procwatch", "capacity")
ENRICH_MEMORY_MAX_MB = 512  # auditd/systemd/auditd-modular-enrich.service MemoryMax
ENRICH_CACHE_MB = 128  # auditd-modular-enrich --cache-mb default

results = []


def verdict(item, what, value, budget, ok, unit=""):
    results.append({"item": item, "check": what, "value": value, "budget": budget, "pass": bool(ok)})
    print(f"{'PASS' if ok else 'FAIL'}  {item:9} {what:52} {value}{unit}  (budget {budget}{unit})", flush=True)


def total_cpu_s(r):
    return sum(r.get(f"{k}_cpu_s", 0) for k in DAEMONS)


def per_op_us(r, k=None):
    cpu = r.get(f"{k}_cpu_s", 0) if k else total_cpu_s(r)
    return round(cpu / r["ops"] * 1e6, 1) if r["ops"] else None


def show(r):
    keep = {k: v for k, v in r.items() if k.endswith(("_cpu", "_wakeups_s", "_wchar_MB")) or k in (
        "ops", "ops_s", "events", "events_per_op", "MB", "enrich_MB", "backlog_max", "lost", "drain_s", "guard_stop")}
    print("      " + json.dumps(keep), flush=True)


def no_loss(item, r):
    verdict(item, "records lost", r["lost"], 0, r["lost"] == 0)
    # auditd -> Laurel: auditd drops events when its plugin queue (q_depth) is full; the kernel counter misses them
    verdict(item, "events dropped for Laurel (auditd plugin queue)", r["plugin_dropped"], 0, r["plugin_dropped"] == 0)
    verdict(item, "drain after the load (s)", r["drain_s"], 2, r["drain_s"] != "timeout" and r["drain_s"] <= 2)


# ---------------------------------------------------------------- items
def idle(a, guard):
    d = S.daemons()
    lc, ec = S.LogCounter(S.LAUREL_LOG), S.LogCounter(S.ENRICH_LOG)
    s0, t0 = S.snapshot(d), time.monotonic()
    while time.monotonic() - t0 < a.idle:
        time.sleep(1)
        lc.poll()
        ec.poll()
    wall = time.monotonic() - t0
    s1 = S.snapshot(d)
    r = {"ops": 0}
    S.add_deltas(r, d, s0, s1, wall)
    ev_s = lc.lines / wall
    print(f"      background events/s {ev_s:.1f}; " + ", ".join(
        f"{k} {r[k + '_cpu']}% {r[k + '_wakeups_s']}/s" for k in DAEMONS), flush=True)
    cpu = round(total_cpu_s(r) / wall * 100, 2)
    verdict("idle", "CPU of all daemons at rest (% of one core)", cpu, 0.5, cpu <= 0.5, "%")
    for k in DAEMONS:
        verdict("idle", f"{k}: wakeups per second", r[f"{k}_wakeups_s"], 20, r[f"{k}_wakeups_s"] <= 20)
    # writes beyond the log lines themselves (state files, rewrites): scaled to MB per hour
    extra = (r["enrich_wchar_MB"] - ec.bytes / 1e6) * 3600 / wall
    verdict("idle", "enricher writes besides its log (MB/h)", round(extra, 1), 5, extra <= 5)
    for k in ("procwatch", "capacity"):
        mbh = r[f"{k}_wchar_MB"] * 3600 / wall
        verdict("idle", f"{k}: writes (MB/h)", round(mbh, 2), 1, mbh <= 1)


def auditctl(*args):
    return subprocess.run(["auditctl", *args], capture_output=True, text=True)


def tax(a, guard):
    # Same unaudited syscalls, as fast as possible, in a process with an audit context (all rules evaluated on
    # every syscall) and in one without (task rule "never"): the difference is what every process pays.
    if any(f"uid={TAX_UID_OFF}" in ln for ln in auditctl("-l").stdout.splitlines()):
        sys.exit("a task rule for the test uid is already loaded; remove it first")
    on = S.measure("syscall_mix", 0, a.tax_secs, guard, uid=TAX_UID_ON)
    add = auditctl("-a", *TASK_RULE)
    if add.returncode:
        print(f"      cannot add the task rule: {add.stderr.strip()}", flush=True)
        return
    try:
        off = S.measure("syscall_mix", 0, a.tax_secs, guard, uid=TAX_UID_OFF)
    finally:
        rm = auditctl("-d", *TASK_RULE)
        if rm.returncode:
            print(f"      WARNING: could not delete the task rule: {rm.stderr.strip()}", flush=True)
    left = [ln for ln in auditctl("-l").stdout.splitlines() if f"uid={TAX_UID_OFF}" in ln]
    verdict("tax", "temporary task rule removed", "yes" if not left else "NO", "yes", not left)
    pct = round((on["us_op"] / off["us_op"] - 1) * 100, 1)
    print(f"      syscall mix (stat, open, read, close, getppid): {on['us_op']} us with the rules, "
          f"{off['us_op']} us without", flush=True)
    verdict("tax", "unaudited syscalls: extra time per syscall (%)", pct, 25, pct <= 25, "%")


def exec_storm(a, guard):
    n = os.cpu_count() or 1
    r = S.measure("mix:" + ",".join("exec:0" for _ in range(n)), 0, a.secs, guard)
    show(r)
    no_loss("exec", r)
    verdict("exec", "pipeline CPU per program start (us)", per_op_us(r), 1500, per_op_us(r) <= 1500)
    verdict("exec", "process watcher CPU per program start (us)", per_op_us(r, "procwatch"), 100,
            per_op_us(r, "procwatch") <= 100)
    verdict("exec", "enricher CPU per program start (us)", per_op_us(r, "enrich"), 300, per_op_us(r, "enrich") <= 300)


def longargv(a, guard):
    r = S.measure("exec_longargv", 0, a.secs, guard)
    show(r)
    no_loss("longargv", r)
    amp = round(r["enrich_MB"] / r["MB"], 2) if r["MB"] else None
    verdict("longargv", "enricher output / Laurel output (bytes)", amp, 2.0, amp is not None and amp <= 2.0, "x")
    verdict("longargv", "enricher CPU per program start (us)", per_op_us(r, "enrich"), 300,
            per_op_us(r, "enrich") <= 300)


def enrich_bin():
    """The installed enricher (what this host runs), else the repository's build."""
    for b in ("/usr/local/sbin/auditd-modular-enrich",
              os.path.join(HERE, "..", "..", "rust", "target", "release", "auditd-modular-enrich")):
        if os.path.exists(b):
            return b
    sys.exit("auditd-modular-enrich not found: sh scripts/build.sh")


def run_enrich_fifo(lines):
    """Runs the enricher --once on lines given through a FIFO, output discarded through a FIFO (nothing on disk,
    no file to rotate); returns (peak RSS in MB, its stop line)."""
    import tempfile
    import threading
    d = tempfile.mkdtemp(dir="/var/tmp")
    fin, fout = os.path.join(d, "in"), os.path.join(d, "out")
    os.mkfifo(fin)
    os.mkfifo(fout)
    try:
        p = subprocess.Popen([enrich_bin(), "--input", fin, "--output", fout, "--state", os.path.join(d, "state"),
                              "--once", "--proc-max-age", "0"], stderr=subprocess.PIPE)

        def drain():
            with open(fout, "rb") as f:
                while f.read(1 << 20):
                    pass
        t = threading.Thread(target=drain)
        t.start()
        with open(fin, "wb") as f:
            for ln in lines:
                f.write(ln)
        _, status, ru = os.wait4(p.pid, 0)
        p.returncode = status
        t.join()
        err = p.stderr.read().decode(errors="replace")
        return ru.ru_maxrss / 1024, next((x for x in err.splitlines() if "stopped" in x), err.strip())
    finally:
        subprocess.run(["rm", "-rf", d])


def cachemem(a, guard):
    # Fill the enricher's command-line cache (its default entry and byte limits) with 8 kB command lines, half of
    # them referred to by a later event, well past its byte limit; then measure the memory the process really
    # holds (peak RSS above a run on one event). The cache must stay inside its bound whatever the command lines
    # look like.
    limit_mb, n = ENRICH_CACHE_MB, 40000
    sc = '"SYSCALL":{"key":null,"ARGV":["0x0","0x0","0x0","0x0"],"ARCH":"x86_64","SYSCALL":'

    def events(k):
        for i in range(1, k + 1):
            argv = ["/usr/bin/java", f"-Drun={i}"] + [f"--opt{j}=" + "v" * 60 for j in range(128)]
            yield (f'{{"ID":"1.0:{i}",{sc}"execve","pid":{i},"PPID":{{"EVENT_ID":"1.0:0"}}}},'
                   f'"EXECVE":{{"argc":{len(argv)},"ARGV":{json.dumps(argv)}}}}}\n').encode()
            if i % 2:  # referred to: the JSON fragment replaces the list
                yield (f'{{"ID":"2.0:{i}",{sc}"openat","pid":{i},"PPID":{{"EVENT_ID":"1.0:{i}"}}}}}}\n').encode()
    base, _ = run_enrich_fifo(events(1))
    peak, stop = run_enrich_fifo(events(n))
    held = peak - base
    m = re.search(r"cache: (\d+) entries, (\d+) bytes accounted", stop)
    kept, accounted = (int(m.group(1)), int(m.group(2)) / 1e6) if m else (0, 0.0)
    print(f"      {n} command lines of 8 kB inserted, {kept} kept, accounted {accounted:.0f} MB, "
          f"held {held:.0f} MB (peak RSS {peak:.0f} MB, {base:.0f} MB with one event)", flush=True)
    verdict("cachemem", f"memory held by the cache (MB, limit {limit_mb})", round(held), round(limit_mb * 1.2),
            held <= limit_mb * 1.2)
    verdict("cachemem", "held / accounted bytes", round(held / accounted, 2) if accounted else None, 1.2,
            bool(accounted) and held <= accounted * 1.2)


def forked(a, guard):
    r = S.measure("connect_forked", 0, a.secs, guard)
    show(r)
    no_loss("forked", r)
    verdict("forked", "enricher CPU per network event of a forked child (us)", per_op_us(r, "enrich"), 300,
            per_op_us(r, "enrich") <= 300)


def network(a, guard):
    r = S.measure("sendto_udp", 1000, a.secs, guard)
    show(r)
    no_loss("network", r)
    verdict("network", "pipeline CPU per network event (us)", per_op_us(r), 600, per_op_us(r) <= 600)
    verdict("network", "enricher CPU per network event (us)", per_op_us(r, "enrich"), 150,
            per_op_us(r, "enrich") <= 150)


def threads(a, guard):
    r = S.measure("thread", 0, a.secs, guard)
    show(r)
    no_loss("threads", r)
    verdict("threads", "process watcher CPU per thread (us)", per_op_us(r, "procwatch"), 30,
            per_op_us(r, "procwatch") <= 30)
    verdict("threads", "events per thread", r["events_per_op"], 1.2, r["events_per_op"] <= 1.2)


def kills(a, guard):
    r = S.measure("exec_kill9", 0, a.secs, guard, count=b"auditd-modular-procwatch KILLED")
    show(r)
    no_loss("kills", r)
    verdict("kills", "killed processes recorded", f"{r['hits']}/{r['ops']}", "all",
            r["ops"] and r["hits"] >= r["ops"])
    verdict("kills", "process watcher CPU per killed process (us)", per_op_us(r, "procwatch"), 300,
            per_op_us(r, "procwatch") <= 300)


DISK = re.compile(r"(sd[a-z]+|vd[a-z]+|xvd[a-z]+|nvme[0-9]+n[0-9]+)$")


def disk_written():
    """Bytes written to the host's whole disks (/proc/diskstats field 10, 512-byte sectors), all writers."""
    t = 0
    with open("/proc/diskstats") as f:
        for ln in f:
            x = ln.split()
            if DISK.match(x[2]):
                t += int(x[9]) * 512
    return t


def soak(a, guard):
    mix = "mix:" + ",".join(["exec:90", "fork:90", "thread:150", "file_churn:150", "connect_udp:150",
                             "sendto_udp:150", "connect_forked:30", "chmod_chown:60", "shadow_read:30",
                             "watch_cron_d:15", "kill_sigterm:30", "exec_kill9:15"])
    d0 = disk_written()
    r = S.measure(mix, 0, a.soak, guard)
    disk_kb = round((disk_written() - d0) / r["events"] / 1024, 2) if r["events"] else None
    show(r)
    no_loss("soak", r)
    # Every writer on the host counts (journal, other services): the budget is one copy of the final log line
    # (about 2 kB here) plus margin; three copies came to ≈ 5 kB per event
    print(f"      disk writes {disk_kb} kB per event; final log {r['enrich_MB'] * 1e6 / r['events'] / 1024:.2f} kB "
          f"per event", flush=True)
    verdict("soak", "disk writes per event, whole host (kB)", disk_kb, 3.0, disk_kb is not None and disk_kb <= 3.0)
    verdict("soak", "load reached (ops/s, of 960 asked)", r["ops_s"], 912, r["ops_s"] >= 912)
    for k in DAEMONS:
        verdict("soak", f"{k}: open files start -> end", f"{r[k + '_fds_start']}->{r[k + '_fds']}", "no growth",
                r[k + "_fds"] <= r[k + "_fds_start"])
    for k in ("auditd", "laurel", "procwatch", "capacity"):
        g = round(r[k + "_rss"] - r[k + "_rss_start"], 1)
        verdict("soak", f"{k}: memory growth (MB)", g, 5, g <= 5)
    print(f"      enricher memory {r['enrich_rss_start']} -> {r['enrich_rss']} MB (its cache fills up to its limit; "
          f"see cachemem)", flush=True)


ITEMS = {"idle": idle, "tax": tax, "exec": exec_storm, "longargv": longargv, "cachemem": cachemem,
         "forked": forked, "network": network, "threads": threads, "kills": kills, "soak": soak}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("items", nargs="*", help=f"default: all ({' '.join(ITEMS)})")
    p.add_argument("--secs", type=int, default=20, help="seconds per load item")
    p.add_argument("--idle", type=int, default=120, help="seconds of the idle item")
    p.add_argument("--tax-secs", type=int, default=10)
    p.add_argument("--soak", type=int, default=300, help="seconds of the soak item")
    p.add_argument("--out", help="write the verdicts as JSON lines here")
    a = p.parse_args()
    if os.geteuid() != 0:
        sys.exit("run as root")
    bad = [i for i in a.items if i not in ITEMS]
    if bad:
        sys.exit(f"unknown item(s): {bad}; known: {' '.join(ITEMS)}")
    st = S.audit_status()
    guard = st["backlog_limit"] // 4
    os.environ["PERF_TAG"] = S.TAG
    d = S.daemons()
    print(f"# tag {S.TAG} cpus={os.cpu_count()} backlog_limit={st['backlog_limit']} guard={guard} "
          f"daemons={ {k: v for k, v in d.items()} }", flush=True)
    missing = [k for k in DAEMONS if not d[k]]
    if missing:
        print(f"# not running: {missing} (their checks measure nothing)", flush=True)
    try:
        for name in a.items or list(ITEMS):
            print(f"== {name}", flush=True)
            ITEMS[name](a, guard)
            time.sleep(3)
    finally:
        S.cleanup()
    failed = [r for r in results if not r["pass"]]
    print(f"\nRESULT: {len(results) - len(failed)} pass, {len(failed)} fail", flush=True)
    if a.out:
        with open(a.out, "a") as f:
            for r in results:
                f.write(json.dumps(r | {"tag": S.TAG}) + "\n")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
