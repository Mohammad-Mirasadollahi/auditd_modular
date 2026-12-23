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
# "auditd-modular-integrity"), and to syslog (logger, tag auditd-modular-integrity) in case auditd is down.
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
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }

DIR=/var/lib/auditd-modular
BASE=$DIR/integrity.baseline
LOSTF=$DIR/lost.last        # "BOOT_ID COUNT": the counter only rises within one boot
DEPLF=$DIR/deploying        # made by deploy.sh while it changes rules and files
BOOTID=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown)
TAG=auditd-modular-integrity

files() {
  ls /etc/audit/rules.d/*.rules 2>/dev/null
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
           /etc/auditd-modular/flowwatch.conf /etc/auditd-modular/enumwatch.conf /etc/auditd-modular/shellwatch.conf /usr/share/pam-configs/auditd-modular-tty \
           /etc/systemd/system/var-log-laurel.mount /etc/systemd/system/auditd.service.d/auditd-modular-laurel-ram.conf \
           /usr/local/sbin/auditd-modular-skip-rules /etc/auditd-modular/config.toml /etc/ima/ima-policy \
           /usr/local/sbin/auditd-modular-integrity /etc/systemd/system/auditd-modular-integrity.service \
           /etc/systemd/system/auditd-modular-integrity.timer /usr/local/sbin/auditd-modular-version; do [ -f "$f" ] && echo "$f"; done
  for b in auditd auditctl augenrules laurel; do p=$(command -v "$b" 2>/dev/null) && [ -n "$p" ] && readlink -f "$p"; done
}

state() {
  echo "kernel-rules $(auditctl -l | sha256sum | cut -d' ' -f1)"
  echo "enabled $(auditctl -s | awk '$1=="enabled"{print $2}')"
  files | sort -u | while IFS= read -r f; do echo "file $f $(sha256sum "$f" | cut -d' ' -f1)"; done
  # A watch of a directory that did not exist when the rules were loaded is a watch of that one name: files
  # created below it later are not recorded (auditctl). Record which watched directories exist, so that a
  # directory appearing later is reported, and the rules are loaded again.
  cat /etc/audit/rules.d/*.rules 2>/dev/null | awk '$1=="-w" && $2 ~ /\/$/ {print $2}' | sort -u |
    while IFS= read -r d; do if [ -d "$d" ]; then echo "watchdir $d present"; else echo "watchdir $d missing"; fi; done
}

report() { # report <OK|ALERT> <text>
  msg="$TAG $1: $2"
  echo "$msg"
  auditctl -m "$msg" 2>/dev/null || true
  logger -p authpriv.warning -t "$TAG" -- "$1: $2" 2>/dev/null || true
}

if [ "${1:-}" = "--baseline" ]; then
  mkdir -p "$DIR"; chmod 700 "$DIR"
  state > "$BASE.new" && mv "$BASE.new" "$BASE"; chmod 600 "$BASE"
  echo "$BOOTID $(auditctl -s | awk '$1=="lost"{print $2}')" > "$LOSTF"; chmod 600 "$LOSTF"
  echo "baseline written: $BASE ($(grep -c . "$BASE") entries)"
  auditctl -m "$TAG BASELINE: new baseline recorded" 2>/dev/null || true
  exit 0
fi

# deploy.sh is changing rules and files right now: a comparison would only report that (a marker older than 30
# minutes is left over from a deploy that was killed, and does not count)
if [ -n "$(find "$DEPLF" -mmin -30 2>/dev/null)" ]; then
  echo "$TAG: skipped, deploy.sh is running"; exit 0
fi
[ -f "$BASE" ] || { report ALERT "no baseline ($BASE); run integrity.sh --baseline"; exit 2; }

problems=""
add() { problems="${problems:+$problems; }$1"; }

cur=$(mktemp); state > "$cur"
# Lines that changed, were added or disappeared since the baseline
changed=$(diff "$BASE" "$cur" | sed -n 's/^[<>] //p' | awk '{ if ($1 == "file" || $1 == "watchdir") print $1 " " $2; else print $1 }' | sort -u | tr '\n' ',' | sed 's/,$//')
rm -f "$cur"
[ -n "$changed" ] && add "changed: $changed"
case "$changed" in *watchdir*) add "a watched directory appeared or went away: its watch does not cover new files until the rules are loaded again (deploy.sh --rules none --apply)" ;; esac

en=$(auditctl -s | awk '$1=="enabled"{print $2}')
[ "$en" = "0" ] && add "auditing disabled (enabled 0)"
pid=$(auditctl -s | awk '$1=="pid"{print $2}')
[ "${pid:-0}" = "0" ] && add "auditd not running (pid 0)"
pgrep -x laurel >/dev/null || add "laurel not running"
if [ -f /etc/systemd/system/var-log-laurel.mount ] && systemctl is-enabled --quiet var-log-laurel.mount 2>/dev/null; then
  mountpoint -q /var/log/laurel || add "laurel log not in RAM (var-log-laurel.mount not mounted)"
fi
if [ -f /etc/systemd/system/auditd-modular-enrich.service ] && systemctl is-enabled --quiet auditd-modular-enrich.service 2>/dev/null; then
  systemctl is-active --quiet auditd-modular-enrich.service || add "enricher not running"
fi
if [ -f /etc/systemd/system/auditd-modular-capacity.service ] && systemctl is-enabled --quiet auditd-modular-capacity.service 2>/dev/null; then
  systemctl is-active --quiet auditd-modular-capacity.service || add "capacity monitor not running"
fi
if [ -f /etc/systemd/system/auditd-modular-procwatch.service ] && systemctl is-enabled --quiet auditd-modular-procwatch.service 2>/dev/null; then
  systemctl is-active --quiet auditd-modular-procwatch.service || add "procwatch not running"
fi
if [ -f /etc/systemd/system/auditd-modular-dnswatch.service ] && systemctl is-enabled --quiet auditd-modular-dnswatch.service 2>/dev/null; then
  systemctl is-active --quiet auditd-modular-dnswatch.service || add "dnswatch not running"
fi
if [ -f /etc/systemd/system/auditd-modular-shellwatch.service ] && systemctl is-enabled --quiet auditd-modular-shellwatch.service 2>/dev/null; then
  systemctl is-active --quiet auditd-modular-shellwatch.service || add "shellwatch not running"
fi
if [ -f /etc/systemd/system/auditd-modular-enumwatch.service ] && systemctl is-enabled --quiet auditd-modular-enumwatch.service 2>/dev/null; then
  systemctl is-active --quiet auditd-modular-enumwatch.service || add "enumwatch not running"
fi
if [ -f /etc/systemd/system/auditd-modular-flowwatch.service ] && systemctl is-enabled --quiet auditd-modular-flowwatch.service 2>/dev/null; then
  systemctl is-active --quiet auditd-modular-flowwatch.service || add "flowwatch not running"
fi
if [ -f /etc/systemd/system/auditd-modular-collectwatch.service ] && systemctl is-enabled --quiet auditd-modular-collectwatch.service 2>/dev/null; then
  systemctl is-active --quiet auditd-modular-collectwatch.service || add "collectwatch not running"
fi
if [ -f /etc/systemd/system/auditd-modular-stealthwatch.service ] && systemctl is-enabled --quiet auditd-modular-stealthwatch.service 2>/dev/null; then
  systemctl is-active --quiet auditd-modular-stealthwatch.service || add "stealthwatch not running"
fi
# The skip rule and the gates (02-skip-unwatched.rules) must not end a call that another loaded rule can match: that rule
# would never fire (docs/performance.md, "Skip rule for unwatched syscalls")
if [ -x /usr/local/sbin/auditd-modular-skip-rules ] && auditctl -l | grep -q -- "key=auditd_modular_skip"; then
  r=$(/usr/local/sbin/auditd-modular-skip-rules --check 2>&1) || add "$r (run: deploy.sh --rules none --apply)"
fi
# auditd drops events for Laurel when its plugin queue (q_depth) is full; the kernel's lost counter does not see
# it. auditd logs one line per dropped event, until its reporting limit (docs/performance.md, "Plugin queue")
DROPF=$DIR/plugin-drops.last
now=$(date +%s); since=$(cat "$DROPF" 2>/dev/null); echo "$now" > "$DROPF"; chmod 600 "$DROPF"
if [ -n "$since" ] && command -v journalctl >/dev/null 2>&1; then
  j=$(journalctl -u auditd --since "@$since" -o cat --no-pager 2>/dev/null)
  drops=$(printf '%s\n' "$j" | grep -c "queue to plugins is full" || true)
  if [ "${drops:-0}" -gt 0 ]; then
    printf '%s\n' "$j" | grep -q "reporting limit reached" && drops="at least $drops"
    add "auditd dropped $drops events for Laurel since the last check (plugin queue full: flood or Laurel too slow)"
  fi
fi
lost=$(auditctl -s | awk '$1=="lost"{print $2}')
set -- $(cat "$LOSTF" 2>/dev/null); pboot=${1:-}; prev=${2:-}
echo "$BOOTID ${lost:-0}" > "$LOSTF"; chmod 600 "$LOSTF"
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
