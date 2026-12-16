"""The binary under test, the failure list, and running the enricher once on a file."""
import os
import subprocess
import sys


REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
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
