#!/usr/bin/python3 -I
"""Per-module load test for the audit pipeline (run ON the server as root, from an SSH session).

For each scenario, a worker drives the syscalls that one rule module audits, first at a fixed "busy server" rate,
then as fast as one process can. While it runs, the audit pipeline is measured:

  ops/s, us/op             worker throughput; sys_us/op is kernel time per operation, which includes the
                           cost of building audit records in the calling process
  auditd/laurel/enrich/procwatch %   CPU of each daemon over the window plus drain (100% = one core)
  rss                      resident memory of each daemon after the window (MB)
  backlog_max, lost        kernel audit queue (read over netlink, no auditctl exec) and lost-record delta
  events, MB               lines and bytes Laurel wrote
  drain_s                  time from the end of the load until a marker sent after it reaches the end of the
                           pipeline (enricher log if installed, else Laurel's log)

Safety: a guard reads the backlog every 0.1 s and stops the load when it exceeds --guard (default 25% of
backlog_limit). With failure=1 and backlog_wait_time, a full queue makes every audited syscall wait, so the
guard keeps the test far from that point. Load processes are also stopped on Ctrl-C.

Scenarios that use "auid" rules can also run with --noauid: the same worker in a systemd service (auid unset),
where those rules do not match. The difference is the cost of the audit records themselves.

Usage: python3 tests/perf/stress.py [--list] [--rate 100] [--secs 20] [--max-secs 10] [--noauid] [scenario ...]
       python3 tests/perf/stress.py --capacity --secs 15      (this host's sustained events/s: step ramp)
       python3 tests/perf/stress.py --secs 300 mix:exec:50,thread:50,file_churn:50   (concurrent workers, soak)
Sources: audit_status / AUDIT_GET / AUDIT_USER in linux/audit.h
         https://github.com/torvalds/linux/blob/master/include/uapi/linux/audit.h
         auditctl(8) backlog_wait_time, -f https://man7.org/linux/man-pages/man8/auditctl.8.html
"""
import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # stresslib/: python3 -I leaves the script's folder out
from stresslib import common  # noqa: E402
from stresslib.auditnl import audit_status  # noqa: E402
from stresslib.capacity import capacity  # noqa: E402
from stresslib.measure import cleanup, measure  # noqa: E402
from stresslib.procstats import daemons  # noqa: E402
from stresslib.worker import SCENARIOS, worker  # noqa: E402
# challenge.py imports this file and uses these too (S.<name>)
from stresslib.common import ENRICH_LOG, LAUREL_LOG, TAG  # noqa: E402,F401
from stresslib.logcount import LogCounter  # noqa: E402,F401
from stresslib.procstats import add_deltas, snapshot  # noqa: E402,F401


def main():
    p = argparse.ArgumentParser()
    p.add_argument("scenarios", nargs="*")
    p.add_argument("--list", action="store_true")
    p.add_argument("--rate", type=int, default=100, help="fixed-rate phase, ops/s (0 = skip)")
    p.add_argument("--secs", type=int, default=20)
    p.add_argument("--max-secs", type=int, default=10, help="max-rate phase seconds (0 = skip)")
    p.add_argument("--noauid", action="store_true", help="also run auid-dependent scenarios with auid unset")
    p.add_argument("--guard", type=int, default=0, help="stop load above this backlog (default 25%% of limit)")
    p.add_argument("--out", help="append JSON results here")
    p.add_argument("--worker")
    p.add_argument("--as-uid", type=int, help=argparse.SUPPRESS)
    p.add_argument("--capacity", action="store_true",
                   help="find the sustained events/s of this host's pipeline (step ramp, --secs per step)")
    a = p.parse_args()
    if a.list:
        for k, v in SCENARIOS.items():
            print(f"{k:18} modules {v[1]}{'  (auid)' if v[2] else ''}")
        return
    if a.worker:
        common.TAG = os.environ.get("PERF_TAG", common.TAG)
        if a.as_uid is not None:
            # Switch user, then fork: the audit context of a task is decided when it is created (task filter
            # list), so only the child runs under the rules that match the new uid (--challenge, syscall tax)
            os.setgroups([])
            os.setresgid(a.as_uid, a.as_uid, a.as_uid)
            os.setresuid(a.as_uid, a.as_uid, a.as_uid)
            pid = os.fork()
            if pid:
                os._exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
        return worker(a.worker, a.rate, a.secs, a.guard)
    if os.geteuid() != 0:
        sys.exit("run as root")
    st = audit_status()
    guard = a.guard or st["backlog_limit"] // 4
    os.environ["PERF_TAG"] = common.TAG
    if a.capacity:
        print(f"# tag {common.TAG}  backlog_limit={st['backlog_limit']} guard={guard} cpus={os.cpu_count()}",
              flush=True)
        try:
            capacity(a.secs, guard, a.out)
        finally:
            cleanup()
        return
    names = a.scenarios or list(SCENARIOS)
    print(f"# tag {common.TAG}  enabled={st['enabled']} failure={st['failure']} backlog_limit={st['backlog_limit']} "
          f"guard={guard}  daemons={ {k: v for k, v in daemons().items()} }", flush=True)
    cols = ("scenario", "rate", "auid", "ops_s", "us_op", "sys_us_op", "events_per_op", "auditd_cpu",
            "laurel_cpu", "enrich_cpu", "procwatch_cpu", "backlog_max", "lost", "drain_s", "MB", "guard_stop")
    print("\t".join(cols), flush=True)
    try:
        for n in names:
            if n.startswith("mix:"):
                r = measure(n, 0, a.secs, guard)
                print("\t".join(str(r.get(c)) for c in cols), flush=True)
                print("# rss MB start->end: " + ", ".join(f"{k} {r[k + '_rss_start']}->{r[k + '_rss']}"
                                                         for k in ("auditd", "laurel", "enrich", "procwatch")), flush=True)
                if a.out:
                    with open(a.out, "a") as f:
                        f.write(json.dumps(r) + "\n")
                continue
            phases = ([a.rate] if a.rate else []) + ([0] if a.max_secs else [])
            for rate in phases:
                variants = [False] + ([True] if a.noauid and SCENARIOS[n][2] else [])
                for na in variants:
                    r = measure(n, rate, a.secs if rate else a.max_secs, guard, na)
                    print("\t".join(str(r.get(c)) for c in cols), flush=True)
                    if a.out:
                        with open(a.out, "a") as f:
                            f.write(json.dumps(r) + "\n")
                    time.sleep(2)
    finally:
        cleanup()


if __name__ == "__main__":
    main()
