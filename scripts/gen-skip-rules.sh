#!/bin/sh
# gen-skip-rules.sh - generate 02-skip-unwatched.rules: one "never,exit" rule per arch for the syscalls that no loaded
# rule can match, first in the exit list, so the kernel stops there for them instead of walking every rule
# (docs/performance.md, "Skip rule for unwatched syscalls"). Run as root, after the other rules are loaded.
#
# Usage: sh scripts/gen-skip-rules.sh            print the rules this host gets
#        sh scripts/gen-skip-rules.sh --apply    write /etc/audit/rules.d/02-skip-unwatched.rules; prints
#                                               "changed" or "unchanged" (then load: augenrules --load)
#        sh scripts/gen-skip-rules.sh --check    exit 1 and print what the loaded skip rule hides from another loaded
#                                               rule; adds no rule (the integrity check runs it every 15 minutes)
# deploy.sh installs it as /usr/local/sbin/auditd-modular-skip-rules and runs it after every load.
#
# A syscall can match a rule only when a rule names it (-S) or a watch's permissions select it: the kernel matches
# perm= only on the syscalls of its classes and on open/openat/openat2/execve by their flags (audit_match_perm,
# https://github.com/torvalds/linux/blob/master/kernel/auditsc.c). The -S lists come from auditctl -l; the syscalls
# of each permission set from the kernel itself: a temporary rule with that perm= for an unused uid, read back and
# deleted at once. Syscalls during which the kernel writes the special records the EventIDs use are never skipped.
# Sources: audit.rules(7) https://man7.org/linux/man-pages/man7/audit.rules.7.html, auditctl(8), ausyscall(8)
set -eu

OUT=/etc/audit/rules.d/02-skip-unwatched.rules
KEY=auditd_modular_skip
PROBE_UID=3999999996   # no process runs under it: the probe rule never matches
# sendto/sendmsg/sendmmsg/socketcall: USER, CONFIG_CHANGE, account and service records; setsockopt: NETFILTER_CFG
# (legacy iptables); bpf/close: BPF load/unload; module syscalls; execve/execveat (docs/event-ids.md, step 1)
KEEP="sendto sendmsg sendmmsg socketcall setsockopt bpf close init_module finit_module delete_module execve execveat"

MODE=${1:-print}
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
T=$(mktemp -d)
cleanup() {
  for f in "$T"/probe.*; do [ -f "$f" ] && auditctl -d $(cat "$f") >/dev/null 2>&1; done
  rm -rf "$T"
}
trap cleanup EXIT INT TERM

auditctl -l > "$T/loaded"
grep -v -- "key=$KEY" "$T/loaded" > "$T/rules" || true

# syscalls named with -S by exit rules of one arch; "ALL" when a rule of that arch (or without arch) has no -S list
named() {  # $1 = b64 | b32
  awk -v a="$1" '
    /^-a [a-z]+,exit|^-a exit,[a-z]+/ {
      arch = ""; s = ""
      for (i = 1; i <= NF; i++) {
        if ($i == "-F" && $(i + 1) ~ /^arch=/) arch = substr($(i + 1), 6)
        if ($i == "-S") s = s "," $(i + 1)
      }
      if (arch != "" && arch != a) next
      if (s == "") { print "ALL"; next }
      n = split(substr(s, 2), x, ","); for (j = 1; j <= n; j++) print x[j]
    }' "$T/rules"
}

# permission sets of the watches (-w path -p P; no -p = rwxa) and of perm= fields without -S
perms() {
  awk '/^-w / { p = "rwxa"; for (i = 1; i <= NF; i++) if ($i == "-p") p = $(i + 1); print p }' "$T/rules"
  grep -v -- " -S " "$T/rules" | grep -o -- "perm=[rwxa]*" | cut -d= -f2 || true
}

# syscalls a permission set selects, read from the kernel (one probe rule, deleted at once)
expand() {  # $1 = arch, $2 = perm
  mkdir -p "$T/d"
  args="always,exit -F arch=$1 -F dir=$T/d -F perm=$2 -F uid=$PROBE_UID -F key=auditd_modular_probe"
  echo "$args" > "$T/probe.$1.$2"
  auditctl -a $args >/dev/null
  auditctl -l | grep -- "key=auditd_modular_probe" | awk '{for (i = 1; i <= NF; i++) if ($i == "-S") print $(i + 1)}' | tr ',' '\n'
  auditctl -d $args >/dev/null
  rm -f "$T/probe.$1.$2"
}

echo "$KEEP" | tr ' ' '\n' > "$T/keep"
PSETS=$(perms | sort -u | tr '\n' ' ')

if [ "$MODE" = "--check" ]; then
  # Without probe rules: the skip rule against the -S lists of the other loaded rules, and the watch permission
  # sets against those the file was made for (the syscalls of a permission set are fixed in the kernel)
  bad=""
  for a in b64 b32; do named "$a" | sort -u > "$T/used.$a"; done
  covered=$(sed -n 's/^## watch permission sets covered: //p' "$OUT" 2>/dev/null)
  for p in $PSETS; do
    case " $covered " in *" $p "*) ;; *) bad="$bad new-watch-permissions:$p" ;; esac
  done
  for a in b64 b32; do
    held=$(grep -- "key=$KEY" "$T/loaded" | grep -- "arch=$a " | awk '{for (i = 1; i <= NF; i++) if ($i == "-S") print $(i + 1)}' | tr ',' '\n' | sort -u)
    [ -n "$held" ] || continue
    if grep -qx ALL "$T/used.$a"; then bad="$bad $a:all-syscalls"; continue; fi
    h=$(echo "$held" | grep -Fxf "$T/used.$a" | sed "s/^/$a:/" | tr '\n' ' ')
    bad="$bad $h"
  done
  bad=$(echo $bad)
  [ -z "$bad" ] && { echo "skip rule: OK"; exit 0; }
  echo "skip rule hides: $bad"
  exit 1
fi

for a in b64 b32; do
  { named "$a"; for p in $PSETS; do expand "$a" "$p"; done; } | sort -u > "$T/used.$a"
done

{
  echo "## 02-skip-unwatched.rules - generated by scripts/gen-skip-rules.sh from the rules loaded on this host;"
  echo "## do not edit. One never rule per arch for the syscalls no other rule can match: the kernel stops here for"
  echo "## them instead of walking the whole exit list (docs/performance.md, \"Skip rule for unwatched syscalls\")."
  echo "## Regenerate after any rule change: sh scripts/gen-skip-rules.sh --apply && augenrules --load"
  echo "## watch permission sets covered: $PSETS"
  for a in b64 b32; do
    if grep -qx ALL "$T/used.$a"; then echo "## $a: a rule without -S names every syscall: nothing to skip"; continue; fi
    table=x86_64; [ "$a" = b32 ] && table=i386
    skip=$(ausyscall "$table" --dump | awk 'NR > 1 {print $2}' | sort -u |
           grep -vxF -f "$T/used.$a" | grep -vxF -f "$T/keep" | tr '\n' ',' | sed 's/,$//')
    [ -n "$skip" ] && echo "-a never,exit -F arch=$a -S $skip -F key=$KEY"
  done
} > "$T/out"

case "$MODE" in
  --apply)
    if [ -f "$OUT" ] && cmp -s "$T/out" "$OUT"; then echo unchanged; exit 0; fi
    install -m 0640 "$T/out" "$OUT.tmp" && mv "$OUT.tmp" "$OUT"
    echo changed ;;
  *) cat "$T/out" ;;
esac
