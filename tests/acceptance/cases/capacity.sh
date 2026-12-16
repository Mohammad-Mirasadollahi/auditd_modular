# shellcheck shell=sh
# Test 62: the capacity monitor above a test-only ceiling.
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
# Capacity monitor: a run above a (test-only) ceiling must be logged to its file and to the audit trail.
# A second instance with its own config, log and a 5 s window; the installed service is not touched.
t62() { mon=/usr/local/sbin/auditd-modular-capacity; st="$REPO/tests/perf/stress.py"
        [ -f /etc/systemd/system/auditd-modular-capacity.service ] || { echo "SKIP  #62 capacity monitor not installed (deploy.sh --capacity)"; return; }
        conf=$(mktemp); log="$CAP/CAPACITY-test62.log"; rm -f "$log"
        printf 'ceiling = 200\nwindow = 5\n' > "$conf"
        "$mon" --config "$conf" --log "$log" --for 24 >/dev/null 2>&1 &
        mp=$!; sleep 2
        python3 -I "$st" --rate 600 --secs 8 --max-secs 0 connect_udp >/dev/null
        wait "$mp"; rm -f "$conf"
        # the warning names the load as its biggest source: the stress worker's UDP datagrams (docs/performance.md)
        for want in '"level":"WARN","reasons":["over_ceiling"]' '"reasons":["back_to_normal"]' \
                    '"top":[{"exe":"/usr/bin/python3' '"key":"tactic_c2_network_out"'; do
          if grep -qF "$want" "$log"; then echo "PASS  #62 capacity log: $want"; PASS=$((PASS + 1))
          else echo "FAIL  #62 capacity log: $want"; FAIL=$((FAIL + 1)); fi
        done
        nat 62 capacity USER 'auditd-modular-capacity WARN over_ceiling'
        nat 62 capacity USER 'top1_key=tactic_c2_network_out'; }
