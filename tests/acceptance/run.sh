#!/bin/sh
# Acceptance tests (docs/operations.md). Run ON the server as root from an SSH session (auid must be set).
# Each test runs a harmless command tagged with a unique marker, then searches Laurel's output for it.
# Matching JSON lines are saved under captures/ for the detection registry.
#
# Usage: sh tests/acceptance/run.sh [test numbers...]   (default: the core tests 1-9; all: $(seq 1 121))
# Exit status: 0 when no test failed, 1 otherwise.
set -u

LOG=/var/log/laurel/audit.log
REPO=$(cd "$(dirname "$0")/../.." && pwd)
CAP="$REPO/captures"; mkdir -p "$CAP"
TAG="acc$(date +%s)$$"
PASS=0; FAIL=0
LOST0=$(auditctl -s | awk '$1=="lost"{print $2}')

[ -f "$LOG" ] || { echo "no $LOG - is Laurel running?" >&2; exit 1; }
# Fresh capture files for the tests in this run
for n in ${*:-1 2 3 4 5 6 7 8 9}; do rm -f "$CAP"/DET-*-test"$n".json; done
start_line=$(wc -l < "$LOG")

start_ino=$(stat -c %i "$LOG")

. "$REPO/tests/acceptance/lib.sh"
# The tests, t1 ... t121, by topic (tests/acceptance/cases/)
. "$REPO/tests/acceptance/cases/core.sh"
. "$REPO/tests/acceptance/cases/syscalls.sh"
. "$REPO/tests/acceptance/cases/persistence.sh"
. "$REPO/tests/acceptance/cases/log_wipe.sh"
. "$REPO/tests/acceptance/cases/privesc_raw.sh"
. "$REPO/tests/acceptance/cases/persistence_ext.sh"
. "$REPO/tests/acceptance/cases/evasion_ext.sh"
. "$REPO/tests/acceptance/cases/privesc_ext.sh"
. "$REPO/tests/acceptance/cases/native.sh"
. "$REPO/tests/acceptance/cases/integrity.sh"
. "$REPO/tests/acceptance/cases/enricher.sh"
. "$REPO/tests/acceptance/cases/capacity.sh"
. "$REPO/tests/acceptance/cases/event_ids.sh"
. "$REPO/tests/acceptance/cases/killed.sh"
. "$REPO/tests/acceptance/cases/network.sh"
. "$REPO/tests/acceptance/cases/config.sh"
. "$REPO/tests/acceptance/cases/config_filters.sh"
. "$REPO/tests/acceptance/cases/config_watch.sh"
. "$REPO/tests/acceptance/cases/inbound.sh"
. "$REPO/tests/acceptance/cases/file_proc.sh"
. "$REPO/tests/acceptance/cases/dns.sh"
. "$REPO/tests/acceptance/cases/ptrace.sh"
. "$REPO/tests/acceptance/cases/pipe.sh"
. "$REPO/tests/acceptance/cases/module.sh"
. "$REPO/tests/acceptance/cases/arch32.sh"
. "$REPO/tests/acceptance/cases/webshell.sh"
. "$REPO/tests/acceptance/cases/roles.sh"
. "$REPO/tests/acceptance/cases/sockcall.sh"
. "$REPO/tests/acceptance/cases/dns_enc.sh"
. "$REPO/tests/acceptance/cases/dns_tcp.sh"
. "$REPO/tests/acceptance/cases/history.sh"
. "$REPO/tests/acceptance/cases/correlated.sh"
. "$REPO/tests/acceptance/cases/discovery.sh"
. "$REPO/tests/acceptance/cases/bypass.sh"
. "$REPO/tests/acceptance/cases/flow.sh"
. "$REPO/tests/acceptance/cases/collect.sh"
. "$REPO/tests/acceptance/cases/stealth.sh"
. "$REPO/tests/acceptance/cases/container.sh"

TESTS=${*:-1 2 3 4 5 6 7 8 9}
for n in $TESTS; do
  if command -v "t$n" >/dev/null 2>&1; then "t$n"
  else echo "FAIL  #$n no such test"; FAIL=$((FAIL + 1)); fi
done
echo "== summary: pass=$PASS fail=$FAIL (tag $TAG, captures in $CAP)"
[ "$FAIL" -eq 0 ]
