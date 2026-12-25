#!/bin/sh
# Audit configuration integrity check (DET-078). Run ON the server as root, normally from the systemd timer
# auditd-modular-integrity.timer (installed by: sh scripts/deploy.sh --integrity --apply).
#
#   integrity.sh --baseline   record the current state as trusted (deploy.sh does this after every load)
#   integrity.sh [--check]    compare with the baseline; report OK or ALERT (records the current lost counter, as
#                             the timer does)
#
# What is compared (SHA-256):
#   - the rules loaded in the kernel (auditctl -l) and the enabled flag (auditctl -s)
#   - rule and config files: /etc/audit/rules.d/*.rules, auditd.conf, plugins.d/laurel.conf, /etc/laurel/config.toml
#   - binaries: auditd, auditctl, augenrules, laurel; the enricher, the capacity monitor, the process watcher and their units, when installed
#   - auditd and laurel are running (and the enricher, the capacity monitor and the process watcher, when installed);
#     Laurel's log is in RAM when var-log-laurel.mount is enabled
#   - the kernel's "lost" counter: ALERT when it rose since the previous run. With --backlog_wait_time 0
#     (00-base.rules) a full queue drops records instead of stalling the host, so this is the flood/overload signal.
#   - events auditd dropped for Laurel (its plugin queue full; the kernel counter misses them), from auditd's journal.
# The result goes into the audit trail itself as a USER record (auditctl -m, text starts with
# "auditd-modular-integrity"), and to syslog (tag auditd-modular-integrity) in case auditd is down.
# The SIEM alerts on "ALERT" and on a missing OK message (every 15 minutes).
#
# Sources: auditctl(8) -l, -s, -m https://man7.org/linux/man-pages/man8/auditctl.8.html
#          T1685.004 https://attack.mitre.org/techniques/T1685/004/
# Limitation: root can also change the baseline or stop the timer. Those actions are themselves recorded
# (DET-001 exec, DET-007 watches, CONFIG_CHANGE), so the events must reach the SIEM before they can be removed.
set -u
case "${1:-}" in
  ""|--check|--baseline) ;;
  -h|--help) sed -n '2,/^set /p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
  *) echo "unknown option: $1 (integrity.sh [--check|--baseline])" >&2; exit 2 ;;
esac
[ -w /etc/passwd ] || [ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }

DIR=/var/lib/auditd-modular
BASE=$DIR/integrity.baseline
LOSTF=$DIR/lost.last        # "BOOT_ID COUNT": the counter only rises within one boot
DEPLF=$DIR/deploying        # made by deploy.sh while it changes rules and files
SKIPF=$DIR/skip.checked     # the boot, the day and what the skip rule was checked with when it was last found good
SKIPBIN=/usr/local/sbin/auditd-modular-skip-rules
TAG=auditd-modular-integrity
NL='
'
umask 077
# Every program that is started here is about ten audit records on every host, every 15 minutes: one hash of everything, one question to
# the kernel and one to systemd. The shell does the rest itself.
BOOTID=unknown; read -r BOOTID 2>/dev/null < /proc/sys/kernel/random/boot_id
now=$(date +%s)

status() {  # sets en, pid, lost
  en='' pid='' lost=''
  while read -r k v _; do case $k in enabled) en=$v ;; pid) pid=$v ;; lost) lost=$v ;; esac; done <<X
$(auditctl -s)
X
}

# What is compared, unsorted: the hashes as sha256sum prints them (the kernel's rules are "-") and "watchdir" lines; "isdir" lines only
# for the check of the skip rule. $to_lines (awk) makes the lines of the baseline of them.
state() {
  echo "enabled $en"
  # (a name that is no file, as a link to nothing or a directory, in the form of a hash: it is told like a file)
  set --
  for f in /etc/audit/rules.d/*.rules; do
    if [ -f "$f" ]; then set -- "$@" "$f"; elif [ -e "$f" ] || [ -L "$f" ]; then echo "unreadable  $f"; fi
  done
  # A watch of a directory that did not exist when the rules were loaded is a watch of that one name: files
  # created below it later are not recorded (auditctl). Record which watched directories exist, so that a
  # directory appearing later is reported, and the rules are loaded again.
  # (read by getline: as an input file, one that cannot be read would end gawk before the files behind it)
  awk 'BEGIN { for (i = 1; i < ARGC; i++) while ((getline < ARGV[i]) > 0) if ($1 == "-w" && !($2 in seen)) { seen[$2]; print $2 } }' "$@" | while IFS= read -r d; do
    case $d in
      */) if [ -d "$d" ]; then echo "watchdir $d present"; else echo "watchdir $d missing"; fi ;;
      *) [ -d "$d" ] && echo "isdir $d" ;;
    esac
  done
  # The kernel goes through such a link once, when the rule is loaded. snapd turns it to a directory of the new version at each update
  for d in /var/snap/microk8s/current /var/snap/docker/current; do
    if [ -L "$d" ] && grep -qs -- "[ =]$d/" "$@"; then echo "watchdir $d $(readlink "$d")"; fi
  done
  for f in /etc/audit/auditd.conf /etc/audit/plugins.d/laurel.conf /etc/laurel/config.toml \
           /usr/local/sbin/auditd-modular-enrich /etc/systemd/system/auditd-modular-enrich.service \
           /usr/local/sbin/auditd-modular-capacity /etc/systemd/system/auditd-modular-capacity.service \
           /usr/local/sbin/auditd-modular-procwatch /etc/systemd/system/auditd-modular-procwatch.service \
           /usr/local/sbin/auditd-modular-dnswatch /etc/systemd/system/auditd-modular-dnswatch.service \
           /usr/local/sbin/auditd-modular-shellwatch /etc/systemd/system/auditd-modular-shellwatch.service \
           /usr/local/sbin/auditd-modular-enumwatch /etc/systemd/system/auditd-modular-enumwatch.service \
           /usr/local/sbin/auditd-modular-flowwatch /etc/systemd/system/auditd-modular-flowwatch.service \
           /usr/local/sbin/auditd-modular-collectwatch /etc/systemd/system/auditd-modular-collectwatch.service /etc/auditd-modular/collectwatch.conf \
           /usr/local/sbin/auditd-modular-stealthwatch /etc/systemd/system/auditd-modular-stealthwatch.service /etc/auditd-modular/stealthwatch.conf \
           /usr/local/sbin/auditd-modular-contwatch /etc/systemd/system/auditd-modular-contwatch.service /etc/auditd-modular/contwatch.conf \
           /usr/local/sbin/auditd-modular-tetragon /usr/local/sbin/auditd-modular-tetra /etc/systemd/system/auditd-modular-tetragon.service \
           /usr/local/lib/auditd-modular-tetragon/conf.d/* /usr/local/lib/auditd-modular-tetragon/policies/* /usr/local/lib/auditd-modular-tetragon/bpf/* \
           /etc/tmpfiles.d/auditd-modular-sockets.conf /etc/rancher/k3s/auditd-modular-audit-policy.yaml /etc/rancher/k3s/config.yaml.d/zz-auditd-modular.yaml \
           /etc/rancher/rke2/auditd-modular-audit-policy.yaml /etc/rancher/rke2/config.yaml.d/zz-auditd-modular.yaml \
           /etc/auditd-modular/flowwatch.conf /etc/auditd-modular/enumwatch.conf /etc/auditd-modular/shellwatch.conf /usr/share/pam-configs/auditd-modular-tty \
           /etc/systemd/system/var-log-laurel.mount /etc/systemd/system/auditd.service.d/auditd-modular-laurel-ram.conf \
           $SKIPBIN /etc/auditd-modular/config.toml /etc/ima/ima-policy \
           /usr/local/sbin/auditd-modular-integrity /etc/systemd/system/auditd-modular-integrity.service \
           /etc/systemd/system/auditd-modular-integrity.timer /usr/local/sbin/auditd-modular-version; do [ -f "$f" ] && set -- "$@" "$f"; done
  bin=''
  IFS=:
  for b in auditd auditctl augenrules laurel; do for d in $PATH; do [ -f "$d/$b" ] && [ -x "$d/$b" ] && { bin="$bin $d/$b"; break; }; done; done
  unset IFS
  # (with the coreutils in Rust GNU's is still there under this name, and needs half the time)
  sum=sha256sum; command -v gnusha256sum >/dev/null 2>&1 && sum=gnusha256sum
  # shellcheck disable=SC2046,SC2086  # words are wanted
  auditctl -l | $sum -- - "$@" ${bin:+$(readlink -f $bin)} || for f; do $sum -- "$f" >/dev/null 2>&1 || echo "unreadable  $f"; done
}
# (not LINES: bash writes the height of the terminal into that)
to_lines='
  function name(l) { if (l ~ /^(file|watchdir) /) sub(/ [^ ]*$/, "", l); else sub(/ .*/, "", l); return l }
  { l = $0 }
  !/^(enabled|watchdir|isdir) / { h = $1; f = substr($0, length(h) + 3); l = f == "-" ? "kernel-rules " h : "file " f " " h }'

report() { # report <OK|ALERT> <text>
  # A changed file is told by its name, which anyone who changes the rules can choose. auditctl refuses a text with a control character or a byte
  # outside of ASCII, and one of more than some 8 900 bytes; for one with a ' in it, which ends the text of a USER record, Laurel writes no event
  # (lab). syslog has the names as they are.
  text=$2
  [ "$1" = OK ] || text=$(printf '%s' "$2" | LC_ALL=C tr "'" '`' | LC_ALL=C tr -c ' -~' '?' | LC_ALL=C cut -c1-8000)
  auditctl -m "$TAG $1: $text" 2>/dev/null || true
  # started by its unit: what is written here goes to syslog with the tag, facility and level that logger gives it
  # (printf: the echo of some shells makes a new line of a \n, which sha256sum writes for one in the name of a file)
  if [ -n "${STDOUT_IS_SYSLOG:-}" ]; then printf '%s\n' "$1: $2"; return; fi
  printf '%s\n' "$TAG $1: $2"
  logger -p authpriv.warning -t "$TAG" -- "$1: $2" 2>/dev/null || true
}

if [ "${1:-}" = "--baseline" ]; then
  mkdir -p "$DIR"; chmod 700 "$DIR"
  status
  state | awk "$to_lines"' !/^isdir / { print l }' | LC_ALL=C sort > "$BASE.new" && mv "$BASE.new" "$BASE"; chmod 600 "$BASE"
  echo "$BOOTID $lost" > "$LOSTF"; chmod 600 "$LOSTF"
  echo "baseline written: $BASE ($(grep -c . "$BASE") entries)"
  auditctl -m "$TAG BASELINE: new baseline recorded" 2>/dev/null || true
  exit 0
fi

# deploy.sh is changing rules and files right now: a comparison would only report that (a marker older than 30
# minutes is left over from a deploy that was killed, and does not count)
if [ -e "$DEPLF" ] && [ -n "$(find "$DEPLF" -mmin -30 2>/dev/null)" ]; then
  echo "$TAG: skipped, deploy.sh is running"; exit 0
fi
[ -f "$BASE" ] || { report ALERT "no baseline ($BASE); run integrity.sh --baseline"; exit 2; }

problems=""
add() { problems="${problems:+$problems; }$1"; }

# (records lost while this runs are told by the next run)
status
# The first line: all that the check of the skip rule depends on. Then the names of the lines that changed, were added or
# disappeared since the baseline
out=$(state | awk -v base="$BASE" -v skip="$SKIPBIN" 'BEGIN { while ((getline l < base) > 0) old[l] }'"$to_lines"'
  /^(watchdir|isdir) / || l ~ /^kernel-rules / || f == skip || f ~ /\/02-skip-unwatched\.rules$/ { key = key l "|" }
  { f = "" }
  /^isdir / || seen[l]++ { next }
  l in old { delete old[l]; next }
  { new[name(l)] }
  END { for (l in old) new[name(l)]; print "key " key; for (n in new) print n }')
# (split by the shell: ${out#"$key"} compares again for each beginning of the text, 20 s with 3000 watched directories)
# shellcheck disable=SC2086  # words are wanted
{ IFS=$NL; set -f; set -- $out; set +f; key=${1:-}; [ $# -eq 0 ] || shift; changed="$*"; unset IFS; }
[ -n "${key#key }" ] || add "the comparison with the baseline failed"  # (the kernel's rules are always in it)
if [ -n "$changed" ]; then
  changed=$(printf '%s\n' "$changed" | sort -u | tr '\n' ',' | sed 's/,$//')
  add "changed: $changed"
fi
case "$changed" in *watchdir*) add "a watched directory appeared or went away: its watch does not cover new files until the rules are loaded again (deploy.sh --rules none --apply)" ;; esac

[ "$en" = "0" ] && add "auditing disabled (enabled 0)"
[ "${pid:-0}" = "0" ] && add "auditd not running (pid 0)"
# auditd starts Laurel: a child of it (proc_tid_children(5)). Else, or on a kernel without that file, any process of this name
laurel_runs() {
  for t in "/proc/${pid:-0}/task"/*/children; do
    kids=''; read -r kids 2>/dev/null < "$t"
    for c in $kids; do n=''; read -r n 2>/dev/null < "/proc/$c/comm"; [ "$n" = laurel ] && return 0; done
  done
  pgrep -x laurel >/dev/null
}
laurel_runs || add "laurel not running"
mounted() { while read -r _ _ _ _ m _; do [ "$m" = "$1" ] && return 0; done < /proc/self/mountinfo; return 1; }
# the installed units: one that is enabled has to be active
set --
for u in var-log-laurel.mount auditd-modular-enrich.service auditd-modular-capacity.service auditd-modular-procwatch.service auditd-modular-dnswatch.service \
         auditd-modular-shellwatch.service auditd-modular-enumwatch.service auditd-modular-flowwatch.service auditd-modular-collectwatch.service \
         auditd-modular-stealthwatch.service auditd-modular-contwatch.service auditd-modular-tetragon.service; do [ -f "/etc/systemd/system/$u" ] && set -- "$@" "$u"; done
if [ $# -gt 0 ]; then
  u='' is='' on=''
  while IFS='=' read -r k v; do
    case $k in
      Id) u=${v#auditd-modular-} ;;
      ActiveState) is=$v ;;
      UnitFileState) on=$v ;;
      "") # the end of a unit
        case $u/$is in
          var-log-laurel.mount/*) mounted /var/log/laurel && on='' ;;
          */active|*/reloading|*/refreshing) on='' ;;
        esac
        case $on in # the answers for which `systemctl is-enabled` says yes
          enabled|enabled-runtime|static|alias|indirect|generated|transient)
            case $u in
              var-log-laurel.mount) add "laurel log not in RAM (var-log-laurel.mount not mounted)" ;;
              enrich.service) add "enricher not running" ;;
              capacity.service) add "capacity monitor not running" ;;
              *) add "${u%.service} not running" ;;
            esac ;;
        esac
        on='' is='' ;;
    esac
  done <<X
$(systemctl show -p Id -p ActiveState -p UnitFileState "$@" 2>/dev/null)

X
fi
# The skip rule and the gates (02-skip-unwatched.rules) must not end a call that another loaded rule can match: that rule
# would never fire (docs/performance.md, "Skip rule for unwatched syscalls"). The answer depends on nothing but the kernel and what is in $key:
# asked again when that changed, after each start of the host, once a day, and as long as the answer is not good
key="$BOOTID $((now / 86400)) $key"
[ -e /etc/auditd-modular/no-skip-rules ] && key="off $key"
was=''; IFS= read -r was 2>/dev/null < "$SKIPF"
if [ "$was" != "$key" ] && [ -x "$SKIPBIN" ]; then
  if auditctl -l | grep -q -- "key=auditd_modular_skip"; then
    r=$("$SKIPBIN" --check 2>&1) || { add "$r (run: deploy.sh --rules none --apply)"; key=''; }
  fi
  printf '%s\n' "$key" > "$SKIPF"
fi
# auditd drops events for Laurel when its plugin queue (q_depth) is full; the kernel's lost counter does not see
# it. auditd logs one line per dropped event, until its reporting limit (docs/performance.md, "Plugin queue")
DROPF=$DIR/plugin-drops.last
since=''; read -r since 2>/dev/null < "$DROPF"; echo "$now" > "$DROPF"
if [ -n "$since" ] && command -v journalctl >/dev/null 2>&1; then
  j=$(journalctl -u auditd --since "@$since" -o cat --no-pager 2>/dev/null)
  case $j in *"queue to plugins is full"*)
    drops=$(printf '%s\n' "$j" | grep -c "queue to plugins is full")
    case $j in *"reporting limit reached"*) drops="at least $drops" ;; esac
    add "auditd dropped $drops events for Laurel since the last check (plugin queue full: flood or Laurel too slow)" ;;
  esac
fi
pboot='' prev=''; read -r pboot prev 2>/dev/null < "$LOSTF"
echo "$BOOTID ${lost:-0}" > "$LOSTF"
# First run, or a new boot (the counter restarted): nothing to compare
if [ "$pboot" = "$BOOTID" ] && [ -n "$prev" ]; then
  if [ "${lost:-0}" -gt "$prev" ] 2>/dev/null; then
    add "lost $((lost - prev)) audit records since the last check (queue full: flood or overload)"
  elif [ "${lost:-0}" -lt "$prev" ] 2>/dev/null; then
    add "the lost counter went down within one boot ($prev to $lost): $LOSTF was changed, or the kernel counter was reset"
  fi
fi

if [ -n "$problems" ]; then
  report ALERT "$problems (lost=$lost)"; exit 1
fi
report OK "kernel rules, config files and binaries match the baseline (enabled=$en lost=$lost)"
