#!/bin/sh
# check.sh - the shell scripts: syntax under dash and bash, option handling, exit status. Changes nothing.
#
# Every script is run only with options that must stop it before it acts (an unknown option, a missing value,
# --help), and, where a script could change the host, with a PATH that holds only sed: if the option check ever
# breaks, the script fails at its first other command (id, auditctl) instead of acting. The dry run of deploy.sh
# (its default) runs with the normal PATH: it only reads.
#
# Usage: sh tests/scripts/check.sh   (as root for the deploy.sh dry run; the rest works as any user)
# Exit 1 on any failure.
set -u
REPO=$(cd "$(dirname "$0")/../.." && pwd)
cd "$REPO" || exit 1
PASS=0; FAIL=0
res() { if [ "$1" -eq 0 ]; then echo "PASS  $2"; PASS=$((PASS + 1)); else echo "FAIL  $2"; FAIL=$((FAIL + 1)); fi; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir "$T/bin"; ln -s "$(command -v sed)" "$T/bin/sed"
SAFE="$T/bin"

# run <expected status> <expected text in the output, or ""> <description> <command...>
run() {
  want=$1; text=$2; what=$3; shift 3
  out=$("$@" 2>&1); rc=$?
  ok=0
  [ "$rc" -eq "$want" ] || ok=1
  if [ -n "$text" ]; then case "$out" in *"$text"*) ;; *) ok=1 ;; esac; fi
  res "$ok" "$what (status $rc, want $want)"
  [ "$ok" -eq 0 ] || printf '%s\n' "$out" | head -5 | sed 's/^/      /'
}

echo "== syntax"
for f in scripts/*.sh scripts/deploy/*.sh tests/acceptance/run.sh tests/acceptance/lib.sh tests/acceptance/cases/*.sh \
         tests/enrich/compare.sh tests/scripts/check.sh; do
  dash -n "$f" 2>"$T/err"; res $? "dash -n $f"
  bash -n "$f" 2>"$T/err"; res $? "bash -n $f"
done
# constructs dash does not have (comments and awk/python text aside: only lines that start with code)
bad=$(grep -nE '^[^#]*(\[\[ |function [a-z_]+ *(\(\)|\{)|\$\x27|<<<|echo -e |set -o pipefail)' scripts/*.sh scripts/deploy/*.sh \
      tests/acceptance/run.sh tests/acceptance/lib.sh tests/acceptance/cases/*.sh \
      | grep -v 'awk\|python' || true)
[ -z "$bad" ]; res $? "no bash-only constructs in the scripts${bad:+: $bad}"
# variables that bash sets itself, where it is /bin/sh: LINES, for one, is the height of the terminal after each command. (BASH_ENV it only reads.)
bad=$(grep -nE '^([^#]*[^A-Za-z0-9_$#])?(LINES|COLUMNS|RANDOM|SRANDOM|SECONDS|EPOCH[A-Z]+|UID|EUID|PPID|GROUPS|DIRSTACK|HOSTNAME|HOSTTYPE|OSTYPE|MACHTYPE|SHLVL|LINENO|REPLY|OPTARG|BASH|BASH(OPTS|PID)|BASH_([A-DF-Z][A-Z_0-9]*|EXECUTION_STRING))=' \
      scripts/*.sh scripts/deploy/*.sh tests/acceptance/run.sh tests/acceptance/lib.sh tests/acceptance/cases/*.sh || true)
[ -z "$bad" ]; res $? "no variable that bash overwrites${bad:+: $bad}"
# text that a wrong encoding broke
bad=$(grep -lE $(printf '\303\242\342\202\254') scripts/*.sh scripts/deploy/*.sh tests/acceptance/run.sh \
      tests/acceptance/lib.sh tests/acceptance/cases/*.sh README.md docs/*.md 2>/dev/null || true)
[ -z "$bad" ]; res $? "no broken UTF-8 (mojibake)${bad:+: $bad}"

echo "== options: unknown ones are refused before anything is done"
run 2 "takes no option" "rollback.sh --dry-run refused"        env PATH="$SAFE" /bin/sh scripts/rollback.sh --dry-run
run 0 "Emergency rollback" "rollback.sh --help prints help"   env PATH="$SAFE" /bin/sh scripts/rollback.sh --help
run 2 "unknown option" "integrity.sh --bogus refused"          env PATH="$SAFE" /bin/sh scripts/integrity.sh --bogus
run 0 "baseline" "integrity.sh --help prints help"             env PATH="$SAFE" /bin/sh scripts/integrity.sh --help
# the host-specific disk watches come from /sys/block (DET-013), not from the rule file
if grep -q 'dev/sd' rules.d/25-evasion-advanced.rules; then echo "FAIL  25-evasion-advanced.rules has a fixed /dev/sd* watch"; FAIL=$((FAIL + 1)); else echo "PASS  no fixed disk device in module 25"; PASS=$((PASS + 1)); fi
if [ -d /sys/block ] && sh scripts/gen-host-rules.sh 2>/dev/null | grep -q 'tactic_cred_raw_disk'; then echo "PASS  gen-host-rules.sh writes the disk watches"; PASS=$((PASS + 1)); elif [ -d /sys/block ] && ls /sys/block | grep -qE '^(sd|vd|xvd|hd|nvme|mmcblk)'; then echo "FAIL  gen-host-rules.sh writes no disk watch"; FAIL=$((FAIL + 1)); else echo "SKIP  no disk on this host"; fi
run 2 "unknown option" "noise-install.sh --bogus refused"      env PATH="$SAFE" /bin/sh scripts/noise-install.sh --bogus
run 2 "unknown option" "gen-skip-rules.sh --aply refused"      env PATH="$SAFE" /bin/sh scripts/gen-skip-rules.sh --aply
run 2 "unknown option" "gen-host-rules.sh --aply refused"      env PATH="$SAFE" /bin/sh scripts/gen-host-rules.sh --aply
run 2 "unknown option" "gen-laurel-roles.sh --aply refused"    env PATH="$SAFE" /bin/sh scripts/gen-laurel-roles.sh --aply
run 2 "whole number" "measure.sh abc refused"                  env PATH="$SAFE" /bin/sh scripts/measure.sh abc
run 2 "whole number" "measure.sh 0 refused"                    env PATH="$SAFE" /bin/sh scripts/measure.sh 0
run 2 "unknown option" "deploy.sh --bogus refused"             env PATH="$SAFE" /bin/sh scripts/deploy.sh --bogus
run 0 "Default is a dry run" "deploy.sh --help prints help"    env PATH="$SAFE" /bin/sh scripts/deploy.sh --help
for o in --rules --backlog --raw-log --laurel-log --ceiling --decoy; do
  run 2 "$o needs a value" "deploy.sh $o without a value"     env PATH="$SAFE" /bin/sh scripts/deploy.sh "$o"
  run 2 "$o needs a value" "deploy.sh $o --apply: --apply is not its value" env PATH="$SAFE" /bin/sh scripts/deploy.sh "$o" --apply
done
run 2 "needs a number" "deploy.sh --backlog x"                 env PATH="$SAFE" /bin/sh scripts/deploy.sh --backlog x
run 2 "yes or no" "deploy.sh --raw-log maybe"                  env PATH="$SAFE" /bin/sh scripts/deploy.sh --raw-log maybe
run 2 "cannot be combined" "deploy.sh --all --no-enrich"       env PATH="$SAFE" /bin/sh scripts/deploy.sh --all --no-enrich
# the help text: each line of the --all list is whole (two lines were once joined)
sh scripts/deploy.sh --help 2>&1 | grep -q -- '--config --ima --laurel-log ram'; res $? "deploy.sh --help: --all list intact"
grep -q -- '--net-filter --config --ima --laurel-log ram' README.md; res $? "README: --all list names --config and --ima"

echo "== skip rule"
# the 32-bit syscalls the kernel counts in a watch's classes must stay out of the skip rule (probe does not list them)
for sc in chown32 fchown32 lchown32 truncate64 ftruncate64; do
  grep -E '^KEEP=' scripts/gen-skip-rules.sh | grep -qw "$sc"; res $? "gen-skip-rules.sh keeps $sc out of the skip rule"
done
# the first rule that matches is the same with and without the generated block: over rules.d/, and over what is loaded
run 0 "same rule wins" "skip rule and gates hide no rule of rules.d/ (skip_rules.py)" python3 -I tests/scripts/skip_rules.py
if [ "$(id -u)" -eq 0 ] && auditctl -l 2>/dev/null | grep -q -- "key=auditd_modular_skip"; then
  run 0 "same rule wins" "skip rule and gates hide no loaded rule (skip_rules.py --live)" python3 -I tests/scripts/skip_rules.py --live
else echo "SKIP  skip_rules.py --live: not root, or no skip rule loaded"; fi

echo "== acceptance runner"
n=$(cat tests/acceptance/cases/*.sh | grep -c '^t[0-9]*()')
grep -q "seq 1 $n)" README.md; res $? "README runs all $n acceptance tests (seq 1 $n)"
grep -q '^\[ "$FAIL" -eq 0 \]' tests/acceptance/run.sh; res $? "run.sh exits non-zero when a test failed"

m=$(sed -n 's/^MODULES="\(.*\)"$/\1/p' scripts/rollback.sh); miss=""
for f in rules.d/*.rules; do case " $m " in *" $(basename "$f" .rules) "*) ;; *) miss="$miss $f" ;; esac; done
[ -z "$miss" ]; res $? "rollback.sh removes every rule module of rules.d/$miss"

echo "== version command"
run 0 "Auditd-Modular" "version.sh: prints the versions, status 0" sh scripts/version.sh
run 2 "unknown option" "version.sh: unknown option refused" sh scripts/version.sh --bogus
run 0 "Usage:" "version.sh --help" sh scripts/version.sh --help
run 2 "unknown option" "package-splunk.sh --bogus refused"      sh scripts/package-splunk.sh --bogus
run 2 "needs a folder" "package-splunk.sh --out without a value" sh scripts/package-splunk.sh --out
run 0 "Usage:" "package-splunk.sh --help"                         sh scripts/package-splunk.sh --help
run 0 "TA-auditd-modular/default/props.conf" "package-splunk.sh builds the add-on package" \
    sh scripts/package-splunk.sh --no-check --out "$T/pkg"
for b in enrich procwatch dnswatch shellwatch enumwatch flowwatch collectwatch stealthwatch capacity net-filter; do
  f=rust/target/release/auditd-modular-$b
  [ -x "$f" ] || continue
  # -V must print and exit before the program opens anything; timeout ends a daemon that would start instead
  run 0 "auditd-modular-$b " "auditd-modular-$b -V prints its version and exits" timeout 5 "$f" -V
  grep -aq 'auditd-modular-version=[0-9][^;]*;' "$f"; res $? "auditd-modular-$b carries its version text"
done

echo "== ATT&CK coverage map"
run 0 "up to date" "docs/attack and docs/attack-coverage.md match the registry (gen-attack-map.py --check)" \
  python3 -I scripts/gen-attack-map.py --check
run 1 "unknown option" "gen-attack-map.py: unknown option refused" python3 -I scripts/gen-attack-map.py --bogus

if [ "$(id -u)" -eq 0 ]; then
  echo "== deploy.sh dry run (reads only)"
  run 0 "DRY-RUN" "deploy.sh --rules none: dry run, status 0" sh scripts/deploy.sh --rules none
fi

echo "== summary: pass=$PASS fail=$FAIL"
[ "$FAIL" -eq 0 ]
