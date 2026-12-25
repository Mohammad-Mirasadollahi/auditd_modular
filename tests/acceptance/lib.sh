# shellcheck shell=sh
# Helpers: the log lines since the run's start, and check (a key and a pattern in a new line).
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
# Laurel rotates audit.log (audit.log -> audit.log.1 -> ...); a long run crosses rotations (found in the lab)
# Laurel's log is in RAM and rotates at 16 MB (docs/design.md, "Log storage"): a run crosses several rotations.
# Lines since the start: the rest of the start file (now audit.log.N), then audit.log.(N-1) ... audit.log.
new_lines() { sleep 3
  n=0; while [ -f "$(gen $n)" ] && [ "$(stat -c %i "$(gen $n)")" != "$start_ino" ]; do n=$((n + 1)); done
  if [ ! -f "$(gen $n)" ]; then
    echo "WARN  the start file was rotated away; checking the files left" >&2
    n=$((n - 1)); while [ $n -ge 0 ]; do cat "$(gen $n)"; n=$((n - 1)); done; return
  fi
  tail -n +"$((start_line + 1))" "$(gen $n)"; n=$((n - 1))
  while [ $n -ge 0 ]; do cat "$(gen $n)"; n=$((n - 1)); done; }
gen() { if [ "$1" -eq 0 ]; then echo "$LOG"; else echo "$LOG.$1"; fi; }

# check <test-id> <det-id> <key> <pattern>: pass if a new line contains both key and pattern.
# Patterns are passed to grep through files (-f), so the audited grep command line does not contain
# them and cannot match itself; grep's own events are also excluded.
check() {
  t=$1; det=$2; key=$3; pat=$4
  kf=$(mktemp); pf=$(mktemp)
  printf '"%s"\n' "$key" > "$kf"; printf '%s\n' "$pat" > "$pf"
  # up to 5 tries (new_lines waits 3 s each): after a HUP Laurel reloads its state before it writes again, which took
  # 6 s on the lab after a heavy load (the events were late, not lost)
  i=0; out=""
  while [ -z "$out" ] && [ $i -lt 5 ]; do
    out=$(new_lines | grep -F -f "$kf" | grep -F -f "$pf" | grep -vF '"comm":"grep"'); i=$((i + 1))
  done
  rm -f "$kf" "$pf"
  if [ -n "$out" ]; then
    echo "PASS  #$t $det key=$key"
    # Append: a test may check several keys/patterns; overwriting lost earlier samples
    echo "$out" >> "$CAP/$det-test$t.json"; PASS=$((PASS + 1))
  else
    echo "FAIL  #$t $det key=$key pattern=$pat"; FAIL=$((FAIL + 1))
  fi
}

# A test's python checker prints one "PASS  #N ..." or "FAIL  #N ..." line per result. pyc runs it with its output
# also kept; tally <N> <n> then counts those lines. A checker that crashed (a traceback on stderr) or printed fewer
# than n results counts the missing ones as failures, with a FAIL line: its exit status alone once gave one silent
# failure and n-1 passes for checks that never ran. "SKIP  #N ..." is a result too: one that this host cannot give.
pyc() { "$@" | tee "$CAP/.checker.out"; }
tally() {
  p=$(grep -c "^PASS  #$1 " "$CAP/.checker.out" 2>/dev/null); p=${p:-0}
  f=$(grep -c "^FAIL  #$1 " "$CAP/.checker.out" 2>/dev/null); f=${f:-0}
  s=$(grep -c "^SKIP  #$1 " "$CAP/.checker.out" 2>/dev/null); s=${s:-0}
  if [ $((p + f + s)) -ne "$2" ]; then
    echo "FAIL  #$1 the checker printed $((p + f + s)) of $2 results (crashed? see above)"; f=$(($2 - p - s))
  fi
  PASS=$((PASS + p)); FAIL=$((FAIL + f)); rm -f "$CAP/.checker.out"
}
