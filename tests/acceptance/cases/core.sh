# shellcheck shell=sh
# Tests 1-9: exec, timestomp, truncate, listener, FIFO, environment, auditd reload, lost records.
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
t1() { bash -c "sh -c 'id >/dev/null; : $TAG-t1'"; check 1 DET-001 tactic_execution "$TAG-t1"
       f="$CAP/DET-001-test1.json"; [ -f "$f" ] && { echo "INFO  #1 parent links:"; grep -o '"SPAWNED_BY":{[^}]*}' "$f" | sed 's/^/        /'; }; }
t2() { sh -c ": $TAG-t2"; check 2 DET-001 tactic_execution "$TAG-t2"
       f="$CAP/DET-001-test2.json"
       if [ -f "$f" ] && grep -q '"LABELS":\[[^]]*"remote_ssh"' "$f"; then echo "PASS  #2 SYSCALL.LABELS contains remote_ssh (inherited from sshd)"
       else echo "FAIL  #2 remote_ssh label not found in SYSCALL.LABELS"; FAIL=$((FAIL + 1)); fi; }
t3() { f=/tmp/$TAG-t3; touch "$f"; touch -t 202001010000 "$f"; rm -f "$f"; check 3 DET-022 tactic_evasion_timestomp "$TAG-t3"; }
t4() { f=/tmp/$TAG-t4; echo x > "$f"; truncate -s 0 "$f"; rm -f "$f"
       check 4 DET-023 tactic_evasion_file_truncate "$TAG-t4"; check 4 DET-023 tactic_evasion_file_delete "$TAG-t4"; }
t5() { python3 -m http.server 18888 --bind 0.0.0.0 >/dev/null 2>&1 & p=$!; sleep 2; kill "$p" 2>/dev/null
       curl -s -m 3 -o /dev/null http://1.1.1.1 || true
       check 5 DET-030 tactic_c2_network_bind 18888; check 5 DET-029 tactic_c2_network_out 1.1.1.1; }
t6() { f=/tmp/$TAG-t6; mkfifo "$f"; rm -f "$f"; check 6 DET-010 tactic_execution_pipe "$TAG-t6"; }
# Laurel reads the environment from the live process (inferred from lab behavior): a process that exits
# within ~1 ms can lose ENV (2/40 misses for /bin/true, 0/40 for sleep 0.2). The test uses a 0.5 s process.
t7() { LD_PRELOAD=/nonexistent-$TAG-t7 /bin/sleep 0.5 2>/dev/null; check 7 DET-001 tactic_execution "nonexistent-$TAG-t7"; }
t8() { pkill -HUP -x auditd; sleep 2
       if [ -f /var/log/laurel/state ]; then echo "PASS  #8 state file present"; PASS=$((PASS + 1))
       else echo "FAIL  #8 no state file"; FAIL=$((FAIL + 1)); fi
       if pgrep -x laurel >/dev/null; then echo "PASS  #8 laurel running after HUP"; PASS=$((PASS + 1))
       else echo "FAIL  #8 laurel not running"; FAIL=$((FAIL + 1)); fi; }
# The kernel counter only resets at boot (and a load test can raise it on purpose): compare with the run's start
t9() { lost=$(auditctl -s | awk '$1=="lost"{print $2}'); en=$(auditctl -s | awk '$1=="enabled"{print $2}')
       echo "INFO  #9 enabled=$en lost=$lost (at start of run: $LOST0)"
       if [ "$lost" = "$LOST0" ]; then echo "PASS  #9 no records lost during this run"; PASS=$((PASS + 1))
       else echo "FAIL  #9 $((lost - LOST0)) records lost during this run"; FAIL=$((FAIL + 1)); fi; }
