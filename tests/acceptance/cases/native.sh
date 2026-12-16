# shellcheck shell=sh
# Tests 58-59: native records without a rule, and exploit environment variables.
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
# Native records, no rule: ANOM_ABEND (crash), BPRM_FCAPS (file capabilities on exec), ADD_GROUP (shadow-utils)
nat() { # nat <test> <det> <record> <pattern>
  pf=$(mktemp); printf '%s\n' "$4" > "$pf"; i=0
  # Single-record events (ANOM_ABEND) reach Laurel's log only when the next events arrive: wait up to 10 s
  until new_lines | grep -F "\"$3\"" | grep -qF -f "$pf" || [ $i -ge 10 ]; do sleep 1; i=$((i + 1)); done
  if new_lines | grep -F "\"$3\"" | grep -qF -f "$pf"; then echo "PASS  #$1 $2 $3"; PASS=$((PASS + 1))
  else echo "FAIL  #$1 $2 $3 pattern=$4"; FAIL=$((FAIL + 1)); fi; rm -f "$pf"; }
t58() { pid=$(sh -c 'echo $$; exec python3 -I -c "import ctypes, os, signal
ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)  # PR_SET_DUMPABLE 0: no core file
os.kill(os.getpid(), signal.SIGSEGV)"' 2>/dev/null)
        nat 58 DET-076 ANOM_ABEND "\"pid\":$pid,"
        if command -v setpriv >/dev/null && command -v getcap >/dev/null && getcap /usr/bin/ping 2>/dev/null | grep -q cap_; then
          setpriv --reuid=65534 --regid=65534 --clear-groups /usr/bin/ping -c1 -W1 127.0.0.1 >/dev/null 2>&1
          nat 58 DET-076 BPRM_FCAPS '"exe":"/usr/bin/ping"'
        else echo "SKIP  #58 BPRM_FCAPS (no file capabilities on ping)"; fi
        if command -v groupadd >/dev/null; then g=$(echo "z$TAG" | cut -c1-30); groupadd "$g" && groupdel "$g"
          nat 58 DET-076 ADD_GROUP '"exe":"/usr/sbin/groupadd"'; fi; }
# Exploit environment variables captured by Laurel execve-env
t59() { GLIBC_TUNABLES="glibc.acc=$TAG-t59" GCONV_PATH="/nonexistent-$TAG-t59" /bin/sleep 0.2
        check 59 DET-077 tactic_execution "glibc.acc=$TAG-t59"; check 59 DET-077 tactic_execution "nonexistent-$TAG-t59"; }
