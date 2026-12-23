#!/bin/sh
# gen-skip-rules.sh - generate 02-skip-unwatched.rules: the rules at the top of the exit list that end the kernel's walk
# over it early (docs/performance.md, "Skip rule for unwatched syscalls"): one "never,exit" rule per arch for the
# syscalls that no loaded rule can match, then gates for the busy syscalls that a few rules name. Run as root, after
# the other rules are loaded.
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
# deleted at once.
#
# A gate for a syscall: a copy of every loaded rule that can match it, in load order and only for it, then "never" for
# it. The first rule that matches a call is the same as before (the first match wins, kernel/auditsc.c), so no event of
# a rule changes; a call that no rule matches stops at the gate instead of passing the ~330 rules of the exit list.
#  - syscalls of no permission class (GATE_PLAIN) and of the class "read" (GATE_READ);
#  - read-only opens: for each flag value in GATE_FLAGS, the rules that can match an openat with exactly those flags
#    (-S openat -F a2=V). A -p wa watch can never match one (the kernel compares perm with ACC_MODE(flags)).
# The copies carry no perm= (it holds when it has r; with perm=, auditctl adds the syscalls of its classes to the rule,
# and the copy could then match other syscalls whose a2 happens to equal V). Each also names $SPARE: the kernel refuses a
# rule that exists already (EEXIST), and a copy of a rule for gated syscalls only would be one. Only b64: 32-bit programs
# are rare.
# Sources: audit.rules(7) https://man7.org/linux/man-pages/man7/audit.rules.7.html, auditctl(8), ausyscall(8)
set -eu

OUT=/etc/audit/rules.d/02-skip-unwatched.rules
KEY=auditd_modular_skip
PROBE_UID=3999999996   # no process runs under it: the probe rule never matches
SPARE=afs_syscall      # reserved in the kernel's table, never implemented (and held by the skip rule, before the gates)
# A record the kernel writes during a syscall makes it write the SYSCALL record at the exit too (pid, exe, user), unless
# a never rule matches there (auditsc_get_stamp sets AUDIT_STATE_RECORD; the exit filter overrides it). So the calls
# during which the records of the EventIDs are written are never stopped by a never rule:
#  - sendto, sendmsg, sendmmsg: CONFIG_CHANGE and NETFILTER_CFG, whoever may change them (GATE_COND below);
#  - setsockopt and ioctl: NETFILTER_CFG of legacy iptables, ANOM_PROMISCUOUS (GATE_COND below);
#  - bpf (BPF load), module syscalls, execve/execveat (BPRM_FCAPS); socketcall, all of these for 32-bit programs.
# close, close_range, dup2 and dup3 were kept too until 1.5, for one record: the UNLOAD of a BPF program whose last
# descriptor they close (on kernels before 6.6, and for a program that just exits, it always came alone). The LOAD event
# with the same prog-id names the process. They are the busiest syscalls of all, and each call passed the whole list.
# Also the 32-bit only syscalls that the kernel counts in the attribute and write classes of a watch (-p a, -p w) on
# ia32 (include/asm-generic/audit_change_attr.h and audit_write.h): the probe gets its list from audit-userspace,
# which lacks them, so a 32-bit chown32 or truncate64 on a watched file (shadow, sudoers) was skipped (review, 2026-12-15).
KEEP="sendto sendmsg sendmmsg socketcall setsockopt ioctl bpf init_module finit_module delete_module execve execveat chown32 fchown32 lchown32 truncate64 ftruncate64"
# This file turns the skip rules and the gates off (the generated file then holds no rule): for hosts that need the
# SYSCALL record of other records written during skipped or gated syscalls (AppArmor, SELinux, IMA)
OPTOUT=/etc/auditd-modular/no-skip-rules
# Gates for syscalls (b64). Each name is used only when the kernel's permission sets agree with its line (fits)
GATE_PLAIN="ioctl setsockopt sendto sendmsg sendmmsg socket connect prctl kill tkill tgkill rt_sigqueueinfo rt_tgsigqueueinfo pidfd_send_signal"
GATE_READ="readlink readlinkat getxattr lgetxattr fgetxattr listxattr llistxattr flistxattr getxattrat listxattrat file_getattr"
# "syscalls:fields" of the never rules of the syscalls in KEEP, separated with ";"; what they leave out passes the whole
# list, so that a record written during it keeps its SYSCALL record:
#  - ioctl: 0x8900-0x89FF are the ioctls of sockets (linux/sockios.h; SIOCSIFFLAGS and SIOCBRADDIF turn promiscuous mode
#    on), 0x5412 is TIOCSTI (its TTY record);
#  - setsockopt: level 0x107 is SOL_PACKET (PACKET_ADD_MEMBERSHIP turns promiscuous mode on); options from 0x40 are those of
#    netfilter (linux/netfilter/x_tables.h XT_BASE_CTL 64, linux/netfilter_bridge/ebtables.h EBT_BASE_CTL 128); 0x1B and
#    0x32-0x34 attach and detach BPF programs (asm-generic/socket.h);
#  - sends: to a unix socket (family 1), and by services without root rights and without a login (auid unset). A netlink
#    message is a send too, so all sends of root, of a logged-in user and of setuid programs still pass the whole list.
GATE_COND="ioctl:-F a1<0x8900 -F a1!=0x5412;ioctl:-F a1>0x89FF;setsockopt:-F a1!=0x107 -F a2<0x40 -F a2!=0x1B -F a2!=0x32 -F a2!=0x33 -F a2!=0x34;sendto,sendmsg,sendmmsg:-F saddr_fam=1;sendto,sendmsg,sendmmsg:-F uid!=0 -F euid!=0 -F auid=-1"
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
# The rules this script made are one block at the top (02-skip-unwatched.rules sorts first; 00/01 hold no rules). Its
# last rule carries $KEY (up to 1.5 all its never rules did); the copies of the gates keep their rule's key, so the block is cut
# by position. The other never rules carry no key: the kernel copies the key of a matching rule on every match.
last=$(grep -n -- "key=$KEY" "$T/loaded" | tail -n 1 | cut -d: -f1)
tail -n +$(( ${last:-0} + 1 )) "$T/loaded" > "$T/rules"

# The gates (see the header), one pass over the loaded rules; "OFF <reason>" when a rule makes them unsafe
gates() {  # $1 = syscalls of no permission class, $2 = syscalls of the class "read"
  # auditctl -l prints the watch of a directory like the watch of a file
  awk '$1 == "-w" { print $2 }' "$T/rules" | while IFS= read -r p; do if [ -d "$p" ]; then printf '%s\n' "$p"; fi; done > "$T/dirs"
  awk -v plain="$1" -v reads="$2" -v flags="$GATE_FLAGS" -v cond="$GATE_COND" -v spare="$SPARE" '
    function hex(s,   i, n) {
      if (s !~ /^0[xX]/) return s + 0
      s = tolower(substr(s, 3)); n = 0
      for (i = 1; i <= length(s); i++) n = n * 16 + index("0123456789abcdef", substr(s, i, 1)) - 1
      return n
    }
    function band(a, b,   r, p) {
      r = 0
      for (p = 1; a > 0 && b > 0; p *= 2) { if (a % 2 && b % 2) r += p; a = int(a / 2); b = int(b / 2) }
      return r
    }
    # does the flag test f (a2=..., a2&=..., ...) hold for the flags v?
    function holds(f, v,   m) {
      if (f ~ /^a2&=/) { m = hex(substr(f, 5)); return band(v, m) == m }
      if (f ~ /^a2&/) return band(v, hex(substr(f, 4))) != 0
      if (f ~ /^a2!=/) return v != hex(substr(f, 5))
      if (f ~ /^a2<=/) return v <= hex(substr(f, 5))
      if (f ~ /^a2>=/) return v >= hex(substr(f, 5))
      if (f ~ /^a2</) return v < hex(substr(f, 4))
      if (f ~ /^a2>/) return v > hex(substr(f, 4))
      return v == hex(substr(f, 4))
    }
    # auditctl -l prints filetype as the number of S_IFMT (filetype=4096) but takes only the name when a rule is added
    # (auditctl(8): file, dir, socket, link, character, block, fifo; values: inode(7) S_IFMT)
    function ftype(n) {
      return n == "4096" ? "fifo" : n == "8192" ? "character" : n == "16384" ? "dir" : n == "24576" ? "block" : \
             n == "32768" ? "file" : n == "40960" ? "link" : n == "49152" ? "socket" : n
    }
    function off(why) { print "OFF " why; dead = 1; exit }
    BEGIN {
      np = split(plain, P, " "); nr = split(reads, R, " "); nv = split(flags, V, " "); nc = split(cond, C, ";")
      for (i = 1; i <= np; i++) known[P[i]] = 1
    }
    FILENAME == ARGV[1] { isdir[$0] = 1; next }
    $1 != "-w" && $1 != "-a" { next }
    {
      arch = sc = perm = rest = ""; n2 = 0
      if ($1 == "-w") {
        act = "always"; sc = "all"; perm = "rwxa"; k = ""; rest = " -F " (($2 in isdir) ? "dir=" : "path=") $2
        for (i = 3; i <= NF; i += 2)
          if ($i == "-p") perm = $(i + 1); else if ($i == "-k") k = " -F key=" $(i + 1); else off("cannot read: " $0)
        rest = rest k
      } else {
        split($2, x, ",")
        if (x[2] == "exit") act = x[1]; else if (x[1] == "exit") act = x[2]; else next
        for (i = 3; i <= NF; i += 2) {
          f = $(i + 1)
          if ($i == "-S") sc = sc "," f
          else if ($i == "-C") rest = rest " -C " f
          else if ($i != "-F") off("cannot read: " $0)
          else if (f ~ /^arch=/) arch = substr(f, 6)
          else if (f ~ /^perm=/) perm = substr(f, 6)
          else {
            if (f ~ /^a2[&!<>=]/) a2[++n2] = f
            else if (f ~ /^filetype=/) f = "filetype=" ftype(substr(f, 10))
            rest = rest " -F " f
          }
        }
      }
      if (arch == "b32") next
      if (sc == "") off("a b64 exit rule without a syscall list")
      sc = "," sc ","; all = index(sc, ",all,") > 0; s = ""
      if (perm == "") for (i = 1; i <= np; i++) if (all || index(sc, "," P[i] ",")) { s = s "," P[i]; seen[P[i]] = 1 }
      if (perm != "" && perm !~ /r/) next
      for (i = 1; i <= nr; i++) if (all || index(sc, "," R[i] ",")) { s = s "," R[i]; seen[R[i]] = 1 }
      if (s != "") copy = copy "-a " act ",exit -F arch=b64 -S " substr(s, 2) "," spare rest "\n"
      if (!all && !index(sc, ",openat,")) next
      for (j = 1; j <= nv; j++) {
        ok = 1
        for (i = 1; i <= n2; i++) if (!holds(a2[i], hex(V[j]))) ok = 0
        if (ok) open[j] = open[j] "-a " act ",exit -F arch=b64 -S openat," spare " -F a2=" V[j] rest "\n"
      }
    }
    END {
      if (dead) exit
      printf "%s", copy
      for (i = 1; i <= nc; i++) {
        p = index(C[i], ":"); n = split(substr(C[i], 1, p - 1), x, ","); s = ""
        for (j = 1; j <= n; j++) if (x[j] in known) s = s "," x[j]
        for (j = 1; j <= n; j++) partly[x[j]] = 1
        if (s != "") print "-a never,exit -F arch=b64 -S " substr(s, 2) " " substr(C[i], p + 1)
      }
      # the others: a syscall that no rule names is in the skip rule already
      s = ""
      for (i = 1; i <= np; i++) if (P[i] in seen && !(P[i] in partly)) s = s "," P[i]
      for (i = 1; i <= nr; i++) if (R[i] in seen) s = s "," R[i]
      if (s != "") print "-a never,exit -F arch=b64 -S " substr(s, 2)
      for (j = 1; j <= nv; j++) printf "%s%s\n", open[j], "-a never,exit -F arch=b64 -S openat -F a2=" V[j]
    }' "$T/dirs" "$T/rules"
}

# syscalls named with -S by exit rules of one arch; "ALL" when a rule of that arch (or without arch) names every one
# (no -S list, or "-S all": auditctl -l prints that for a rule given without -S), unless its perm= narrows it (perms)
named() {  # $1 = b64 | b32
  awk -v a="$1" '
    /^-a [a-z]+,exit|^-a exit,[a-z]+/ {
      arch = ""; s = ""; perm = 0
      for (i = 1; i <= NF; i++) {
        if ($i == "-F" && $(i + 1) ~ /^arch=/) arch = substr($(i + 1), 6)
        if ($i == "-F" && $(i + 1) ~ /^perm=/) perm = 1
        if ($i == "-S") s = s "," $(i + 1)
      }
      if (arch != "" && arch != a) next
      if (s == "" || index(s ",", ",all,")) { if (!perm) print "ALL"; next }
      n = split(substr(s, 2), x, ","); for (j = 1; j <= n; j++) print x[j]
    }' "$T/rules"
}

# permission sets of the watches (-w path -p P; no -p = rwxa) and of perm= fields without a syscall list
perms() {
  awk '
    $1 == "-w" { p = "rwxa"; for (i = 3; i < NF; i++) if ($i == "-p") p = $(i + 1); print p; next }
    { s = p = ""
      for (i = 3; i < NF; i++) { if ($i == "-S") s = s "," $(i + 1); if ($i == "-F" && $(i + 1) ~ /^perm=/) p = substr($(i + 1), 6) }
      if (p != "" && (s == "" || index(s ",", ",all,"))) print p }' "$T/rules"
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

# those of the syscalls $2... that this kernel knows and that the permission sets in use select as they should:
# $1 = none: no set selects it; $1 = r: the sets with r select it and the others do not
fits() {
  class=$1; shift
  for s in "$@"; do
    grep -qx "$s" "$T/known" || continue
    ok=1; seen=0
    for p in $PSETS; do
      want=0; case "$class$p" in r*r*) want=1; seen=1 ;; esac
      has=0; grep -qx "$s" "$T/exp.b64.$p" && has=1
      [ "$has" -eq "$want" ] || ok=0
    done
    [ "$class" = none ] || [ "$seen" -eq 1 ] || ok=0
    [ "$ok" -eq 0 ] || printf '%s ' "$s"
  done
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
  covered=$(sed -n 's/^## watch permission sets covered: //p' "$OUT")
  for p in $PSETS; do
    case " $covered " in *" $p "*) ;; *) bad="$bad new-watch-permissions:$p" ;; esac
  done
  # the gates made again from the rules loaded now, for the syscalls the file names
  gates "$(sed -n 's/^## gates: \(.*\) | .*/\1/p' "$OUT")" "$(sed -n 's/^## gates: .* | //p' "$OUT")" > "$T/gate"
  grep -q '^OFF' "$T/gate" && : > "$T/gate"
  sed -n "/^## gates/,\$ { /^-a/ { s/ -F key=$KEY\$//; p; }; }" "$OUT" > "$T/gate.file"
  cmp -s "$T/gate" "$T/gate.file" || bad="$bad gate-stale"
  # every rule of the file is loaded: auditctl refuses a rule it cannot parse and goes on with the next (-c), so a
  # copy of the gate that failed to load would let the "never" after it skip the opens that copy keeps
  [ "${last:-0}" -eq "$(grep -c '^-a' "$OUT")" ] || bad="$bad not-loaded:${last:-0}-of-$(grep -c '^-a' "$OUT")"
  skips=$(sed '/^## gates/,$d' "$OUT" | grep -c '^-a' || true)
  for a in b64 b32; do
    held=$(head -n "$skips" "$T/loaded" | grep -- "arch=$a " | awk '{for (i = 1; i <= NF; i++) if ($i == "-S") print $(i + 1)}' | tr ',' '\n' | sort -u)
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

if [ -e "$OPTOUT" ]; then
  echo "## 02-skip-unwatched.rules - generated by scripts/gen-skip-rules.sh: off on this host ($OPTOUT exists)" > "$T/out"
else
  # not in a pipeline: a failed probe (auditctl -a refused, for example with rules locked) must stop the script; in
  # a pipeline its status was lost, and the skip rule then held the syscalls of that permission set (too wide)
  for a in b64 b32; do
    named "$a" > "$T/raw.$a"
    for p in $PSETS; do
      expand "$a" "$p" > "$T/exp.$a.$p" || { echo "probe for perm=$p ($a) failed: no skip rule written" >&2; exit 1; }
      [ -s "$T/exp.$a.$p" ] || { echo "probe for perm=$p ($a) found no syscall: no skip rule written" >&2; exit 1; }
      cat "$T/exp.$a.$p" >> "$T/raw.$a"
    done
    sort -u "$T/raw.$a" > "$T/used.$a"
  done
  ausyscall x86_64 --dump | awk 'NR > 1 {print $2}' | sort -u > "$T/known"
  plain=$(fits none $GATE_PLAIN); reads=$(fits r $GATE_READ)
  plain=${plain% }; reads=${reads% }
  {
    echo "## 02-skip-unwatched.rules - generated by scripts/gen-skip-rules.sh from the rules loaded on this host;"
    echo "## do not edit. One never rule per arch for the syscalls no other rule can match, then gates (copies of the"
    echo "## rules that can match a syscall, then never for it): the kernel stops here for them instead of walking the"
    echo "## whole exit list (docs/performance.md, \"Skip rule for unwatched syscalls\")."
    echo "## Regenerate after any rule change: sh scripts/gen-skip-rules.sh --apply && augenrules --load"
    echo "## watch permission sets covered: $PSETS"
    for a in b64 b32; do
      if grep -qx ALL "$T/used.$a"; then echo "## $a: a rule without -S names every syscall: nothing to skip"; continue; fi
      table=x86_64; [ "$a" = b32 ] && table=i386
      skip=$(ausyscall "$table" --dump | awk 'NR > 1 {print $2}' | sort -u |
             grep -vxF -f "$T/used.$a" | grep -vxF -f "$T/keep" | tr '\n' ',' | sed 's/,$//')
      [ -n "$skip" ] && echo "-a never,exit -F arch=$a -S $skip"
    done
    gates "$plain" "$reads" > "$T/gate"
    if grep -q '^OFF' "$T/gate"; then
      echo "## gates off: $(sed -n 's/^OFF //p' "$T/gate" | head -n 1)"
    else
      echo "## gates: $plain | $reads"
      cat "$T/gate"
    fi
  } > "$T/body"
  # the key on the last rule only: it marks the end of the block
  n=$(grep -n '^-a' "$T/body" | tail -n 1 | cut -d: -f1)
  sed "${n:-1}s/^-a.*/& -F key=$KEY/" "$T/body" > "$T/out"
fi

case "$MODE" in
  --apply)
    if [ -f "$OUT" ] && cmp -s "$T/out" "$OUT"; then echo unchanged; exit 0; fi
    install -m 0640 "$T/out" "$OUT.tmp" && mv "$OUT.tmp" "$OUT"
    echo changed ;;
  *) cat "$T/out" ;;
esac
