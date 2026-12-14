#!/bin/sh
# compare.sh - the enricher's fast path against its reference path (--slow) on real events.
#
# Copies Laurel's log (all generations, oldest first) or the given file, runs auditd-modular-enrich --once both ways
# into a temporary directory, and compares line by line: every line must be byte for byte the same, or, where
# Laurel wrote a key twice in one object (the reference path parses and writes again, keeping one), the same once
# parsed. Prints the counts; exit 1 on any other difference.
#
# Usage: sh tests/enrich/compare.sh [--bin PATH] [FILE]
#        default binary: rust/target/release/auditd-modular-enrich, else the installed one
set -eu

REPO=$(cd "$(dirname "$0")/../.." && pwd)
BIN="$REPO/rust/target/release/auditd-modular-enrich"
[ -x "$BIN" ] || BIN=/usr/local/sbin/auditd-modular-enrich
if [ "${1:-}" = "--bin" ]; then BIN=$2; shift 2; fi
D=$(mktemp -d /var/tmp/auditd-modular-compare.XXXXXX)
trap 'rm -rf "$D"' EXIT

if [ $# -gt 0 ]; then cp "$1" "$D/in.log"
else
  for f in $(ls /var/log/laurel/audit.log.* 2>/dev/null | sort -t. -k3 -rn) /var/log/laurel/audit.log; do cat "$f"; done > "$D/in.log"
fi
# /proc is read for neither (--proc-max-age 0): both see the same input only
for m in fast slow; do
  flag=""; [ "$m" = slow ] && flag=--slow
  # shellcheck disable=SC2086
  "$BIN" --input "$D/in.log" --output "$D/$m.log" --state "$D/$m.state" --once --proc-max-age 0 \
    --size 100000000000 $flag 2>"$D/$m.err" || { cat "$D/$m.err"; exit 1; }
done
python3 -I - "$D/fast.log" "$D/slow.log" <<'EOF'
import json, sys
a = open(sys.argv[1], "rb").read().split(b"\n")
b = open(sys.argv[2], "rb").read().split(b"\n")
same = parsed = bad = 0
for i, (x, y) in enumerate(zip(a, b)):
    if x == y:
        same += 1
        continue
    try:
        ok = json.loads(x) == json.loads(y)
    except ValueError:
        ok = False
    if ok:
        parsed += 1
    else:
        bad += 1
        if bad <= 3:
            print(f"line {i + 1} differs:\n  fast: {x[:300]!r}\n  slow: {y[:300]!r}")
if len(a) != len(b):
    bad += 1
    print(f"line counts differ: fast {len(a)}, slow {len(b)}")
print(f"{same} lines identical, {parsed} equal once parsed (a key written twice by Laurel), {bad} different")
print("RESULT:", "OK" if not bad else "FAIL")
sys.exit(1 if bad else 0)
EOF
