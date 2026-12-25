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
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # checklib/: python3 -I leaves the script's folder out
from checklib.common import BIN, FAILS, args  # noqa: E402
from checklib.step_check import step_check  # noqa: E402
from checklib.step_engines import step_engines  # noqa: E402
from checklib.step_proc import step_proc  # noqa: E402
from checklib.step_reload import step_reload  # noqa: E402
from checklib.step_rules import step_no_rules, step_rules  # noqa: E402
from checklib.step_shipped import step_shipped  # noqa: E402


def main():
    if not os.access(BIN, os.X_OK):
        sys.exit("no binary %s (sh scripts/build.sh)" % BIN)
    # two inputs and three outputs at a time, each some larger than the log; what the host writes meanwhile needs room too
    size = sum(os.path.getsize(f) for f in (args[:1] or glob.glob("/var/log/laurel/audit.log*")))
    need, free = 8 * size + (512 << 20), shutil.disk_usage("/var/tmp").free
    if free < need:
        sys.exit("/var/tmp has %d MB free, this check wants %d MB there" % (free >> 20, need >> 20))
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
        step_engines(d)
        step_reload(d, inp)
        step_proc(d)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    print("\n%d failed" % len(FAILS) if FAILS else "\nall passed")
    sys.exit(1 if FAILS else 0)


main()
