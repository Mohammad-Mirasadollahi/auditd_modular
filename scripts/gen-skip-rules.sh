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
#
# After the skip rules, a gate for read-only opens (b64): for each flag value in GATE_FLAGS, a copy of every loaded
# rule that can match an openat with exactly those flags (in load order, restricted with -S openat -F a2=V), then
# "never" for them. A -p wa watch can never match a read-only open (the kernel compares perm with ACC_MODE(flags)),
# so those opens skip the ~170 watches; the first rule that matches them is the same as before. The copies carry no
# perm= (it holds for these opens when it has r; with perm=, auditctl adds the syscalls of its classes to the rule,
# and the copy could then match other syscalls whose a2 happens to equal V).
# Sources: audit.rules(7) https://man7.org/linux/man-pages/man7/audit.rules.7.html, auditctl(8), ausyscall(8)
set -eu

OUT=/etc/audit/rules.d/02-skip-unwatched.rules
KEY=auditd_modular_skip
PROBE_UID=3999999996   # no process runs under it: the probe rule never matches
# Never skipped: a record the kernel writes during a syscall makes it write the SYSCALL record at the exit too, unless
# a never rule matches there (auditsc_get_stamp sets AUDIT_STATE_RECORD; the exit filter overrides it). So the
# syscalls during which the records of the EventIDs are written stay out: sendto/sendmsg/sendmmsg/socketcall (USER,
# CONFIG_CHANGE, account and service records), setsockopt (NETFILTER_CFG, legacy iptables), bpf and the syscalls that
# release a BPF fd (BPF load/unload: close, close_range, dup2, dup3; execve closes O_CLOEXEC fds), module syscalls,
# execve/execveat (BPRM_FCAPS). Lab: an UNLOAD during a skipped close came without its SYSCALL record.
# Also the 32-bit only syscalls that the kernel counts in the attribute and write classes of a watch (-p a, -p w) on
# ia32 (include/asm-generic/audit_change_attr.h and audit_write.h): the probe gets its list from audit-userspace,
# which lacks them, so a 32-bit chown32 or truncate64 on a watched file (shadow, sudoers) was skipped (review, 2026-12-15).
KEEP="sendto sendmsg sendmmsg socketcall setsockopt bpf close close_range dup2 dup3 init_module finit_module delete_module execve execveat chown32 fchown32 lchown32 truncate64 ftruncate64"
# This file turns the skip rules and the gate off (the generated file then holds no rule): for hosts that need the
# SYSCALL record of other records written during skipped syscalls or read-only opens (AppArmor, IMA)
OPTOUT=/etc/auditd-modular/no-skip-rules
# Read-only openat flags, most frequent first (lab, bpftrace 25 s; 96% of read-only opens): O_RDONLY|O_CLOEXEC,
# opendir (O_RDONLY|O_NONBLOCK|O_DIRECTORY|O_CLOEXEC), O_RDONLY, O_DIRECTORY|O_CLOEXEC
GATE_FLAGS="0x80000 0x90800 0x0 0x90000"

MODE=${1:-print}
case "$MODE" in print|--apply|--check) ;; *) echo "unknown option: $MODE (gen-skip-rules.sh [--apply|--check])" >&2; exit 2 ;; esac
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
T=$(mktemp -d)
cleanup() {
  for f in "$T"/probe.*; do [ -f "$f" ] && auditctl -d $(cat "$f") >/dev/null 2>&1; done
  rm -rf "$T"
}
trap cleanup EXIT INT TERM

auditctl -l > "$T/loaded"
# The rules this script made are one block at the top (02-skip-unwatched.rules sorts first; 00/01 hold no rules) and
# end with a rule keyed $KEY; the copies of the gate keep their rule's key, so the block is cut by position.
last=$(grep -n -- "key=$KEY" "$T/loaded" | tail -n 1 | cut -d: -f1)
tail -n +$(( ${last:-0} + 1 )) "$T/loaded" > "$T/rules"

# Does the flag test f (a2=..., a2&=..., ...) hold for flags v?
holds() {  # $1 = field, $2 = value
  v=$(( $2 ))
  case "$1" in
    a2\&=*) m=$(( ${1#a2&=} )); [ $(( v & m )) -eq "$m" ] ;;
    a2\&*)  m=$(( ${1#a2&} ));  [ $(( v & m )) -ne 0 ] ;;
    a2!=*)  [ "$v" -ne $(( ${1#a2!=} )) ] ;;
    a2\<=*) [ "$v" -le $(( ${1#a2<=} )) ] ;;
    a2\>=*) [ "$v" -ge $(( ${1#a2>=} )) ] ;;
    a2\<*)  [ "$v" -lt $(( ${1#a2<} )) ] ;;
    a2\>*)  [ "$v" -gt $(( ${1#a2>} )) ] ;;
    a2=*)   [ "$v" -eq $(( ${1#a2=} )) ] ;;
    *) return 0 ;;
  esac
}

# auditctl -l prints filetype as the number of S_IFMT (filetype=4096) but accepts only the name when a rule is added
# (auditctl(8): file, dir, socket, link, character, block, fifo; values: inode(7) S_IFMT): give the copy the name
filetype_name() {
  case "$1" in
    4096) echo fifo ;; 8192) echo character ;; 16384) echo dir ;; 24576) echo block ;;
    32768) echo file ;; 40960) echo link ;; 49152) echo socket ;; *) echo "$1" ;;
  esac
}

# The gate for read-only opens (see the header); "OFF <reason>" when a loaded rule makes it unsafe
gate() {
  set -f
  for V in $GATE_FLAGS; do
    while IFS= read -r line; do
      set -- $line
      case "$1" in
        -w)
          path=$2; perm=rwxa; key=""
          while [ $# -gt 0 ]; do
            case "$1" in -p) perm=$2; shift ;; -k) key=$2; shift ;; esac; shift
          done
          case "$perm" in *r*) ;; *) continue ;; esac
          f=path; [ -d "$path" ] && f=dir
          echo "-a always,exit -F arch=b64 -S openat -F a2=$V -F $f=$path${key:+ -F key=$key}" ;;
        -a)
          case "$2" in *,exit|exit,*) ;; *) continue ;; esac
          act=${2%,exit}; act=${act#exit,}
          arch=""; sc=""; perm=""; rest=""; ok=1
          shift 2
          while [ $# -gt 0 ]; do
            case "$1" in
              -S) sc="$sc,$2"; shift ;;
              -F) case "$2" in
                    arch=*) arch=${2#arch=} ;;
                    perm=*) perm=${2#perm=} ;;
                    a2*) holds "$2" "$V" || ok=0; rest="$rest -F $2" ;;
                    filetype=*) rest="$rest -F filetype=$(filetype_name "${2#filetype=}")" ;;
                    *) rest="$rest -F $2" ;;
                  esac; shift ;;
              -C) rest="$rest -C $2"; shift ;;
            esac
            shift
          done
          [ "$arch" = b32 ] && continue
          [ -z "$sc" ] && { echo "OFF a b64 exit rule without a syscall list"; return; }
          case "$sc," in *,openat,*|*,all,*) ;; *) continue ;; esac
          [ -n "$perm" ] && case "$perm" in *r*) ;; *) continue ;; esac
          [ "$ok" -eq 1 ] || continue
          echo "-a $act,exit -F arch=b64 -S openat -F a2=$V$rest" ;;
      esac
    done < "$T/rules"
    echo "-a never,exit -F arch=b64 -S openat -F a2=$V -F key=$KEY"
  done
  set +f
}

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
  # explicit returns: called as "expand ... || ...", where set -e does not apply
  auditctl -a $args >/dev/null || return 1
  auditctl -l | grep -- "key=auditd_modular_probe" | awk '{for (i = 1; i <= NF; i++) if ($i == "-S") print $(i + 1)}' | tr ',' '\n'
  auditctl -d $args >/dev/null || return 1
  rm -f "$T/probe.$1.$2"
}

echo "$KEEP" | tr ' ' '\n' > "$T/keep"
PSETS=$(perms | sort -u | tr '\n' ' ')

if [ "$MODE" = "--check" ] && [ -e "$OPTOUT" ]; then
  if grep -q -- "key=$KEY" "$T/loaded"; then echo "skip rule hides: loaded-although-off"; exit 1; fi
  echo "skip rule: off ($OPTOUT)"; exit 0
fi
if [ "$MODE" = "--check" ]; then
  # Without probe rules: the skip rule against the -S lists of the other loaded rules, and the watch permission
  # sets against those the file was made for (the syscalls of a permission set are fixed in the kernel)
  bad=""
  for a in b64 b32; do named "$a" | sort -u > "$T/used.$a"; done
  [ -f "$OUT" ] || { echo "skip rule hides: no $OUT (run: $0 --apply)"; exit 1; }
  covered=$(sed -n 's/^## watch permission sets covered: //p' "$OUT" 2>/dev/null || true)
  for p in $PSETS; do
    case " $covered " in *" $p "*) ;; *) bad="$bad new-watch-permissions:$p" ;; esac
  done
  gate > "$T/gate"
  grep -q '^OFF' "$T/gate" && : > "$T/gate"
  sed -n '/^## open gate/,$p' "$OUT" 2>/dev/null | grep '^-a' > "$T/gate.file" || true
  cmp -s "$T/gate" "$T/gate.file" || bad="$bad open-gate-stale"
  # every rule of the file is loaded: auditctl refuses a rule it cannot parse and goes on with the next (-c), so a
  # copy of the gate that failed to load would let the "never" after it skip the opens that copy keeps
  [ "${last:-0}" -eq "$(grep -c '^-a' "$OUT")" ] || bad="$bad not-loaded:${last:-0}-of-$(grep -c '^-a' "$OUT")"
  for a in b64 b32; do
    held=$(grep -- "key=$KEY" "$T/loaded" | grep -v -- " -F a2=" | grep -- "arch=$a " | awk '{for (i = 1; i <= NF; i++) if ($i == "-S") print $(i + 1)}' | tr ',' '\n' | sort -u)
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

# not in a pipeline: a failed probe (auditctl -a refused, for example with rules locked) must stop the script; in
# a pipeline its status was lost, and the skip rule then held the syscalls of that permission set (too wide)
[ -e "$OPTOUT" ] || for a in b64 b32; do
  named "$a" > "$T/raw.$a"
  for p in $PSETS; do
    expand "$a" "$p" > "$T/exp" || { echo "probe for perm=$p ($a) failed: no skip rule written" >&2; exit 1; }
    [ -s "$T/exp" ] || { echo "probe for perm=$p ($a) found no syscall: no skip rule written" >&2; exit 1; }
    cat "$T/exp" >> "$T/raw.$a"
  done
  sort -u "$T/raw.$a" > "$T/used.$a"
done

if [ -e "$OPTOUT" ]; then
  echo "## 02-skip-unwatched.rules - generated by scripts/gen-skip-rules.sh: off on this host ($OPTOUT exists)" > "$T/out"
  for a in b64 b32; do : > "$T/used.$a"; done
  PSETS=""
else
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
  gate > "$T/gate"
  if grep -q '^OFF' "$T/gate"; then
    echo "## open gate: off ($(sed -n 's/^OFF //p' "$T/gate" | head -n 1))"
  else
    echo "## open gate: read-only openat with flags $GATE_FLAGS; copies of the rules that can match them come first"
    cat "$T/gate"
  fi
} > "$T/out"
fi

case "$MODE" in
  --apply)
    if [ -f "$OUT" ] && cmp -s "$T/out" "$OUT"; then echo unchanged; exit 0; fi
    install -m 0640 "$T/out" "$OUT.tmp" && mv "$OUT.tmp" "$OUT"
    echo changed ;;
  *) cat "$T/out" ;;
esac
