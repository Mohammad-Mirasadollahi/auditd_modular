#!/bin/sh
# check.sh - the shell scripts: syntax under dash and bash, option handling, exit status. Changes nothing.
#
# Every script is run only with options that must stop it before it acts (an unknown option, a missing value,
# --help), and, where a script could change the host, with a PATH that holds only programs that read: if the option
# check ever breaks, the script fails at its first other command (id, auditctl) instead of acting. The dry run of
# deploy.sh (its default) runs with the normal PATH: it only reads.
#
# Usage: sh tests/scripts/check.sh   (as root for the deploy.sh dry run; the rest works as any user)
# Exit 1 on any failure.
set -u
REPO=$(cd "$(dirname "$0")/../.." && pwd)
cd "$REPO" || exit 1
PASS=0; FAIL=0
res() { if [ "$1" -eq 0 ]; then echo "PASS  $2"; PASS=$((PASS + 1)); else echo "FAIL  $2"; FAIL=$((FAIL + 1)); fi; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir "$T/bin"; for c in sed dirname uname cat cut sha256sum; do ln -s "$(command -v "$c")" "$T/bin/$c"; done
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
         tests/enrich/compare.sh tests/scripts/*.sh; do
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
for o in --rules --backlog --raw-log --laurel-log --ceiling --decoy --tetragon; do
  run 2 "$o needs a value" "deploy.sh $o without a value"     env PATH="$SAFE" /bin/sh scripts/deploy.sh "$o"
  run 2 "$o needs a value" "deploy.sh $o --apply: --apply is not its value" env PATH="$SAFE" /bin/sh scripts/deploy.sh "$o" --apply
done
run 2 "needs a number" "deploy.sh --backlog x"                 env PATH="$SAFE" /bin/sh scripts/deploy.sh --backlog x
run 2 "yes or no" "deploy.sh --raw-log maybe"                  env PATH="$SAFE" /bin/sh scripts/deploy.sh --raw-log maybe
run 2 "cannot be combined" "deploy.sh --all --no-enrich"       env PATH="$SAFE" /bin/sh scripts/deploy.sh --all --no-enrich
for o in --containers --kube-audit "--tetragon /nonexistent/tetragon.tar.gz"; do
  # shellcheck disable=SC2086
  run 2 "cannot be combined" "deploy.sh --no-containers $o"    env PATH="$SAFE" /bin/sh scripts/deploy.sh --no-containers $o
  # shellcheck disable=SC2086
  run 2 "cannot be combined" "deploy.sh $o --no-containers"    env PATH="$SAFE" /bin/sh scripts/deploy.sh $o --no-containers
done
run 1 "run as root" "deploy.sh --no-containers --tetragon off is taken" env PATH="$SAFE" /bin/sh scripts/deploy.sh --no-containers --tetragon off
# what --containers and --tetragon need is looked at before the first change (scripts/deploy/checks.sh)
mkdir "$T/copy"; cp -R scripts "$T/copy/"
run 2 "there is no cargo" "deploy.sh --containers without the program and without cargo" env PATH="$SAFE" /bin/sh "$T/copy/scripts/deploy.sh" --containers --apply
if [ -r /sys/kernel/btf/vmlinux ] && [ ! -e /usr/local/bin/tetragon ] && [ ! -e /usr/bin/tetragon ] && [ ! -e /usr/local/sbin/auditd-modular-tetragon ]; then
  run 2 "is not there. Bring this file" "deploy.sh --tetragon with a missing file" env PATH="$SAFE" /bin/sh scripts/deploy.sh --tetragon /nonexistent/tetragon.tar.gz --apply
  : > "$T/other.tar.gz"
  run 2 "its SHA-256 is not" "deploy.sh --tetragon with another file" env PATH="$SAFE" /bin/sh scripts/deploy.sh --tetragon "$T/other.tar.gz" --apply
else echo "SKIP  deploy.sh --tetragon FILE: there is a Tetragon, or this kernel has no BTF"; fi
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

echo "== functions of the rule generator and of deploy.sh, on made-up files"
# is <expected> <what it is> <description>
is() {
  [ "$1" = "$2" ]; ok=$?; res "$ok" "$3"
  [ "$ok" -eq 0 ] || printf '%s\n' "$1" "$2" | sed '1s/^/      want: /; 2,$s/^/      got:  /'
}
G="$T/gen"; mkdir "$G"
sed -n '/^real() {/,/^}/p; /^opt() {/,/^}/p; /^sock() {/,/^}/p; /^sockdirs() {/,/^}/p' scripts/gen-host-rules.sh | sed "s|/run/docker.pid|$G/pid|" > "$G/functions.sh"
. "$G/functions.sh"
# opt(): the data directory of the dockerd that runs. The processes wait for a line that never comes
mkfifo "$G/wait"; exec 9<>"$G/wait"
while IFS='|' read -r args root conf; do
  # shellcheck disable=SC2086
  sh -c 'read -r x' dockerd $args < "$G/wait" & p=$!
  n=0; until grep -q dockerd "/proc/$p/cmdline" 2>/dev/null || [ "$n" -ge 50 ]; do n=$((n + 1)); sleep 0.1; done
  echo "$p" > "$G/pid"
  is "$root|$conf" "$(opt '--data-root --graph -g')|$(opt --config-file)" "gen-host-rules.sh opt: dockerd $args"
  kill "$p"; wait "$p" 2>/dev/null
done <<'EOF'
-H fd://||
--data-root /data/docker -H fd://|/data/docker|
-H fd:// --data-root=/data/docker|/data/docker|
-g /d --config-file=/x/daemon.json|/d|/x/daemon.json
--data-root||
EOF
exec 9>&-
is "" "$(opt --config-file)" "gen-host-rules.sh opt: no such process"
# real(): the directory that a rule names, for the kernel follows no link at the end of a path
mkdir -p "$G/a/dir" "$G/a/odd dir"; ln -s "$G/a/dir" "$G/a/link"; ln -s "$G/a/gone" "$G/a/dangling"; ln -s "$G/a/odd dir" "$G/a/odd"; ln -s / "$G/a/root"
real "$G/a/dir" && is "$G/a/dir" "$q" "gen-host-rules.sh real: a directory"
real "$G/a/link" && is "$(readlink -f "$G/a/dir")" "$q" "gen-host-rules.sh real: a link to one"
for f in dangling odd root; do run 1 "not watched" "gen-host-rules.sh real: the link \"$f\" gives no rule" real "$G/a/$f"; done
run 1 "" "gen-host-rules.sh real: what is not there gives no rule" real "$G/a/gone"
# sock(): a directory that only our file for systemd has made, and that nothing is in, is not that of an engine
mkdir -p "$G/a/empty" "$G/a/used"; : > "$G/a/used/state"
printf 'd %s 0755 0 0 -\n' "$G/a/empty" "$G/a/used" > "$G/ours.conf"
for c in "ours empty 0" "ours used 3" "ours gone 0" "none empty 3"; do
  # shellcheck disable=SC2086
  set -- $c; SOCKDIRS="$G/$1.conf"
  is "$3" "$(sock "$G/a/$2/x.sock" | grep -c '^-a')" "gen-host-rules.sh sock: directory \"$2\", our file \"$1\""
done
# sockdirs(): the directories in /run, and those above them, as they are; systemd takes the lines
if [ -d /run/systemd/journal ]; then
  for f in /run/systemd/journal/x.sock /run/x.sock /var/lib/x/x.sock; do echo "-a always,exit -F arch=b64 -S connect -F path=$f -k tactic_privesc_runtime_socket"; done > "$G/rules"
  sockdirs "$G/rules" > "$G/dirs.conf"
  is "$(for d in /run/systemd /run/systemd/journal; do echo "d $d $(stat -c '%04a %u %g' "$d") -"; done)" "$(cat "$G/dirs.conf")" "gen-host-rules.sh sockdirs: the directories in /run only"
  if [ "$(id -u)" -eq 0 ] && command -v systemd-tmpfiles >/dev/null; then
    mkdir "$G/root"; systemd-tmpfiles --create --root="$G/root" "$G/dirs.conf" 2>"$T/err" && [ -d "$G/root/run/systemd/journal" ]; res $? "gen-host-rules.sh sockdirs: systemd-tmpfiles makes them"
  fi
fi

# the services and the config file of k3s and RKE2 (scripts/deploy/kube.sh)
K="$T/kube"; mkdir "$K" "$K/units"
sed -n '/^kube_lines() {/p; /^k3s_services() {/,/^}/p; /^kube_other_config() {/,/^}/p; /^kube_audit_of() {/,/^}/p' scripts/deploy/kube.sh > "$K/functions.sh"
. "$K/functions.sh"
KUBE_UNITS="$K/none $K/units"
is "" "$(k3s_services)" "kube.sh k3s_services: none"
# as the installer writes them (https://github.com/k3s-io/k3s/blob/v1.37.4%2Bk3s1/install.sh, create_systemd_service_file)
printf '[Service]\nEnvironmentFile=-/etc/default/%%N\nExecStart=/usr/local/bin/k3s \\\n    server \\\n\n' > "$K/units/k3s-one.service"
printf '[Service]\nExecStart=/usr/local/bin/k3s \\\n    agent \\\n\n' > "$K/units/k3s-agent.service"
printf '[Service]\n# ExecStart=/usr/local/bin/k3s server\nExecStart=/usr/bin/true\n' > "$K/units/k3s-killall.service"
printf "[Service]\nExecStart=/opt/bin/k3s \\\\\n    server \\\\\n\t'--config' \\\\\n\t'/etc/other.yaml' \\\\\n\n" > "$K/units/k3s-two.service"
is "k3s-one k3s-two" "$(k3s_services | tr '\n' ' ' | sed 's/ $//')" "kube.sh k3s_services: servers of any name, no agent, no comment"
usual=/etc/rancher/k3s/config.yaml
other() { if kube_other_config /etc/rancher/k3s/config.yaml "$1"; then echo yes; else echo no; fi; }
is no "$(other "$K/units/k3s-one.service")" "kube.sh kube_other_config: the unit of the installer"
is yes "$(other "$K/units/k3s-two.service")" "kube.sh kube_other_config: --config on a line of its own"
while IFS='|' read -r want line; do
  printf '%s\n' "$line" > "$K/line"
  is "$want" "$(other "$K/line")" "kube.sh kube_other_config: $line"
done <<EOF
no|ExecStart=/usr/local/bin/k3s server --config $usual
no|ExecStart=/usr/local/bin/k3s server "--config=$usual" --debug
no|ExecStart=/usr/local/bin/k3s server -c $usual
no|K3S_CONFIG_FILE="$usual"
no|# K3S_CONFIG_FILE=/opt/k3s.yaml
no|ExecStartPre=/bin/sh -xc '! /usr/bin/systemctl is-enabled --quiet nm-cloud-setup.service 2>/dev/null'
no|ExecStopPost=-/bin/sh -c "systemd-cgls /system.slice/%n | grep -Eo '[0-9]+ (containerd|kubelet)' | awk '{print \$1}' | xargs -r kill"
no|ExecStart=/usr/local/bin/k3s server --cluster-init --kubelet-arg=config=/x
yes|ExecStart=/usr/local/bin/k3s server --config $usual.d/x.yaml
yes|ExecStart=/usr/local/bin/k3s server --config=/opt/k3s.yaml
yes|ExecStart=/usr/local/bin/k3s server '-c' '/opt/k3s.yaml'
yes|ExecStart=/bin/sh -c '/usr/local/bin/k3s server -c /opt/k3s.yaml'
yes|K3S_CONFIG_FILE=/opt/k3s.yaml
yes|Environment=RKE2_CONFIG_FILE=/opt/rke2.yaml
EOF
# audit settings are told by their name: the line can hold the token of the cluster
printf 'token: "audit-secret"\nkube-apiserver-arg:\n  - "audit-log-path=/var/log/a.log"\n#  - "audit-policy-file=/x"\n' > "$K/config.yaml"
is "         $K/config.yaml: audit-log-path=/var/log/a.log" "$(kube_audit_of "$K/config.yaml" "$K/not-there")" "kube.sh kube_audit_of: the setting only"

echo "== deploy.sh --apply for containers, Tetragon and Kubernetes, on a made-up host (deploy_steps.sh)"
mkdir "$T/steps" "$T/src"; cp -R scripts containers auditd "$T/src/"; cp tests/scripts/deploy_steps.sh "$T/src/"; chmod -R go+rX "$T/src"
if [ "$(id -u)" -ne 0 ]; then sh "$T/src/deploy_steps.sh" "$T/src" "$T/steps" > "$T/steps.txt" 2>&1; rc=$?
elif command -v setpriv >/dev/null; then   # as nobody: it can change nothing else
  chmod 711 "$T"; chown 65534:65534 "$T/steps"
  setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs sh "$T/src/deploy_steps.sh" "$T/src" "$T/steps" > "$T/steps.txt" 2>&1; rc=$?
else echo "SKIP  deploy_steps.sh: needs setpriv (util-linux), or an ordinary user"; : > "$T/steps.txt"; rc=0; fi
cat "$T/steps.txt"
PASS=$((PASS + $(grep -c '^PASS' "$T/steps.txt"))); FAIL=$((FAIL + $(grep -c '^FAIL' "$T/steps.txt")))
[ "$rc" -eq 0 ]; res $? "deploy_steps.sh: status 0"

# a config file that some release shipped was never edited: deploy.sh knows it and brings the new one
shipped=$(sed -n '/^CFGF_SHIPPED="/,/"$/p' scripts/deploy/config.sh); miss=""
for v in $(git tag --list 'v*' 2>/dev/null); do
  git cat-file -e "$v:auditd/config.example.toml" 2>/dev/null || continue
  case "$shipped" in *"$(git show "$v:auditd/config.example.toml" | sha256sum | cut -d' ' -f1)"*) ;; *) miss="$miss $v" ;; esac
done
[ -z "$miss" ]; res $? "deploy.sh knows the config file of every release${miss:+, but not of$miss}"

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
for b in enrich procwatch dnswatch shellwatch enumwatch flowwatch collectwatch stealthwatch contwatch capacity net-filter; do
  f=rust/target/release/auditd-modular-$b
  [ -x "$f" ] || continue
  # -V must print and exit before the program opens anything; timeout ends a daemon that would start instead
  run 0 "auditd-modular-$b " "auditd-modular-$b -V prints its version and exits" timeout 5 "$f" -V
  grep -aq 'auditd-modular-version=[0-9][^;]*;' "$f"; res $? "auditd-modular-$b carries its version text"
  # built with a newer glibc a program can ask for symbols that an older one does not have, and the loader refuses it there (Rust's std::process does so)
  glibc=$(sed -n 's/^| glibc | \(2\.[0-9]*\) or newer for the ready-built.*/\1/p' README.md); need=$(grep -ao 'GLIBC_2\.[0-9.]*' "$f" | sed 's/^GLIBC_//' | sort -uV | tail -n 1)
  [ -n "$glibc" ] && [ "$(printf '%s\n%s\n' "$glibc" "$need" | sort -V | tail -n 1)" = "$glibc" ]; res $? "auditd-modular-$b needs glibc ${need:-(none)}, README promises ${glibc:-?}"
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
