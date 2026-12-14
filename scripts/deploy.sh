#!/bin/sh
# Deploy Auditd-Modular files on the local host (run ON the server, from the copied repo directory).
# Default is a dry run: shows what would change and touches nothing.
#
# Usage:
#   sh scripts/deploy.sh --all [--ceiling N] [--apply]     everything below
#   sh scripts/deploy.sh [--apply] [--rules 00,10,20] [--laurel] [--auditd-conf] [--host-rules] [--integrity] [--enrich]
#                        [--backlog N] [--raw-log yes|no] [--no-enrich] [--capacity] [--ceiling N] [--procwatch] [--net-filter]
#     --all            = --laurel --auditd-conf --host-rules --integrity --enrich --capacity --procwatch --net-filter,
#                      with all rule modules.
#                      The per-host knobs (--backlog, --raw-log, --ceiling) are not set by --all; add them if needed.
#     --rules LIST     rule modules by numeric prefix (default: all); "none" installs no rule module
#                      (to install or update only a component, e.g. --rules none --enrich)
#     --laurel         install laurel/config.toml and the auditd plugin file
#     --auditd-conf    set the keys from auditd/auditd.conf.settings in /etc/audit/auditd.conf
#     --host-rules     generate 32-persistence-host.rules for this host (scripts/gen-host-rules.sh)
#     --integrity      install the integrity check (scripts/integrity.sh) and its 15-minute systemd timer
#     --enrich         install the command-line enricher (scripts/enrich.py, service auditd-modular-enrich):
#                      writes /var/log/auditd-modular/audit.log with parent command lines; point the SIEM there
#   Capacity knobs for this host only (docs/performance.md, "Raising the ceiling"):
#     --backlog N      kernel queue size, written to 01-host-backlog.rules (overrides -b of 00-base.rules);
#                      helps with bursts, not with sustained load.
#     --raw-log yes|no auditd's own raw log (write_logs). Laurel writes the JSON log either way; "no" saves auditd
#                      CPU and disk, but ausearch/aureport then have nothing to read. Needs: systemctl restart auditd
#     --no-enrich      stop and disable the command-line enricher (point the SIEM back at Laurel's log)
#   --capacity       install the capacity monitor (scripts/capacity.py, service auditd-modular-capacity): logs to
#                    /var/log/auditd-modular/capacity.log, the journal and the audit trail when this host goes
#                    above its ceiling, its kernel queue fills or records are lost
#   --ceiling N      this host's ceiling in events/s (from tests/perf/stress.py --capacity), written to
#                    /etc/auditd-modular/capacity.conf; the monitor rereads it, no restart needed
#   --net-filter     generate 49-network-trusted.rules (scripts/gen-net-filter.py): outbound connections of
#                    trusted system programs (package updates, NTP, DNS upstream, ...) are not recorded; docs/network.md
#   --procwatch      install the process watcher (scripts/procwatch.py, service auditd-modular-procwatch): writes
#                    a USER record (EventID 5, DET-080) for every process killed by a signal (docs/event-ids.md)
#     --apply          actually change the system (otherwise dry run)
# When the integrity check is installed, every --apply ends by recording a new baseline.
# The rules are never locked: a 99-finalize.rules (-e 2) left by an earlier version is moved to the backup folder.
set -eu

REPO=$(cd "$(dirname "$0")/.." && pwd)
APPLY=0; ALL=0; RULES=""; DO_LAUREL=0; DO_CONF=0; DO_HOST=0; DO_INTEG=0; DO_ENRICH=0; BACKLOG=""; RAWLOG=""; NO_ENRICH=0; DO_CAP=0; CEILING=""; DO_PW=0; DO_NET=0
while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1 ;;
    --all) ALL=1 ;;
    --rules) shift; RULES="$1" ;;
    --laurel) DO_LAUREL=1 ;;
    --auditd-conf) DO_CONF=1 ;;
    --host-rules) DO_HOST=1 ;;
    --integrity) DO_INTEG=1 ;;
    --enrich) DO_ENRICH=1 ;;
    --backlog) shift; BACKLOG="$1"
      case "$BACKLOG" in ''|*[!0-9]*) echo "--backlog needs a number" >&2; exit 2 ;; esac ;;
    --raw-log) shift; RAWLOG="$1"
      case "$RAWLOG" in yes|no) ;; *) echo "--raw-log needs yes or no" >&2; exit 2 ;; esac ;;
    --no-enrich) NO_ENRICH=1 ;;
    --capacity) DO_CAP=1 ;;
    --procwatch) DO_PW=1 ;;
    --net-filter) DO_NET=1 ;;
    --ceiling) shift; CEILING="$1"
      case "$CEILING" in ''|*[!0-9]*) echo "--ceiling needs a number (events/s)" >&2; exit 2 ;; esac ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

if [ "$ALL" -eq 1 ]; then
  [ "$NO_ENRICH" -eq 1 ] && { echo "--all installs the enricher; it cannot be combined with --no-enrich" >&2; exit 2; }
  DO_LAUREL=1; DO_CONF=1; DO_HOST=1; DO_INTEG=1; DO_ENRICH=1; DO_CAP=1; DO_PW=1; DO_NET=1
fi

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
command -v auditctl >/dev/null || { echo "auditd is not installed" >&2; exit 1; }

STAMP=$(date +%Y%m%d-%H%M%S)
BACKUP=/root/auditd-modular-backup/$STAMP
run() { if [ "$APPLY" -eq 1 ]; then "$@"; else echo "DRY-RUN: $*"; fi; }

enabled=$(auditctl -s | awk '$1=="enabled"{print $2}')
if [ "$enabled" = "2" ]; then
  echo "WARNING: audit rules are locked (enabled 2). File changes apply only after reboot."
fi

# ---- select rule files
select_rules() {
  for f in "$REPO"/rules.d/*.rules; do
    p=$(basename "$f" | cut -c1-2)
    if [ "$RULES" = "none" ]; then
      continue
    elif [ -z "$RULES" ]; then
      echo "$f"
    else
      case ",$RULES," in *",$p,"*) echo "$f" ;; esac
    fi
  done
}

run mkdir -p "$BACKUP"
echo "== Rule modules"
if [ -f /etc/audit/rules.d/99-finalize.rules ]; then
  # Earlier versions shipped an optional lock (-e 2). The project no longer locks the rules.
  echo "remove: /etc/audit/rules.d/99-finalize.rules (old -e 2 lock; moved to $BACKUP)"
  run mv /etc/audit/rules.d/99-finalize.rules "$BACKUP/"
fi
for f in $(select_rules); do
  dst=/etc/audit/rules.d/$(basename "$f")
  if [ -f "$dst" ] && cmp -s "$f" "$dst"; then echo "unchanged: $dst"; continue; fi
  echo "install: $dst"; [ -f "$dst" ] && diff -u "$dst" "$f" || true
  [ -f "$dst" ] && run cp -p "$dst" "$BACKUP/"
  run install -m 0640 "$f" "$dst"
done

if [ "$DO_LAUREL" -eq 1 ]; then
  echo "== Laurel"
  [ -x /usr/local/sbin/laurel ] || echo "WARNING: /usr/local/sbin/laurel not found"
  for pair in "laurel/config.toml:/etc/laurel/config.toml" "auditd/plugins.d/laurel.conf:/etc/audit/plugins.d/laurel.conf"; do
    src="$REPO/${pair%%:*}"; dst="${pair#*:}"
    if [ -f "$dst" ] && cmp -s "$src" "$dst"; then echo "unchanged: $dst"; continue; fi
    echo "install: $dst"; [ -f "$dst" ] && diff -u "$dst" "$src" || true
    [ -f "$dst" ] && run cp -p "$dst" "$BACKUP/"
    run install -D -m 0640 "$src" "$dst"
  done
fi

if [ "$DO_CONF" -eq 1 ]; then
  echo "== auditd.conf"
  conf=/etc/audit/auditd.conf
  run cp -p "$conf" "$BACKUP/"
  grep -Ev '^\s*(#|$)' "$REPO/auditd/auditd.conf.settings" | while IFS= read -r line; do
    key=$(echo "$line" | cut -d= -f1 | tr -d ' '); val=$(echo "$line" | cut -d= -f2- | sed 's/^ *//')
    cur=$(awk -F= -v k="$key" '{gsub(/ /,"",$1)} $1==k {sub(/^ */,"",$2); print $2}' "$conf")
    if [ "$cur" = "$val" ]; then echo "unchanged: $key = $val"; continue; fi
    echo "set: $key = $val (was: ${cur:-<unset>})"
    if grep -qE "^\s*$key\s*=" "$conf"; then
      run sed -i "s|^\s*$key\s*=.*|$key = $val|" "$conf"
    elif [ "$APPLY" -eq 1 ]; then
      echo "$key = $val" >> "$conf"
    else
      echo "DRY-RUN: append '$key = $val'"
    fi
  done
fi

if [ "$DO_INTEG" -eq 1 ]; then
  echo "== Integrity check (DET-078)"
  for pair in "scripts/integrity.sh:/usr/local/sbin/auditd-modular-integrity:0700" \
              "auditd/systemd/auditd-modular-integrity.service:/etc/systemd/system/auditd-modular-integrity.service:0644" \
              "auditd/systemd/auditd-modular-integrity.timer:/etc/systemd/system/auditd-modular-integrity.timer:0644"; do
    src="$REPO/${pair%%:*}"; rest="${pair#*:}"; dst="${rest%%:*}"; mode="${rest#*:}"
    if [ -f "$dst" ] && cmp -s "$src" "$dst"; then echo "unchanged: $dst"; continue; fi
    echo "install: $dst"
    [ -f "$dst" ] && run cp -p "$dst" "$BACKUP/"
    run install -m "$mode" "$src" "$dst"
  done
  run install -d -m 0700 /var/lib/auditd-modular   # before --host-rules: the generator watches the baseline here
  run systemctl daemon-reload
  # Started after the baseline is written (below): a timer started now would run once at once, without a baseline
  run systemctl enable auditd-modular-integrity.timer
fi

if [ "$DO_ENRICH" -eq 1 ]; then
  echo "== Command-line enricher (auditd-modular-enrich)"
  command -v python3 >/dev/null || echo "WARNING: python3 not found; the enricher needs it"
  id _laurel >/dev/null 2>&1 || echo "WARNING: user _laurel not found (create it as in README, Laurel step)"
  for pair in "scripts/enrich.py:/usr/local/sbin/auditd-modular-enrich:0755" \
              "auditd/systemd/auditd-modular-enrich.service:/etc/systemd/system/auditd-modular-enrich.service:0644"; do
    src="$REPO/${pair%%:*}"; rest="${pair#*:}"; dst="${rest%%:*}"; mode="${rest#*:}"
    if [ -f "$dst" ] && cmp -s "$src" "$dst"; then echo "unchanged: $dst"; continue; fi
    echo "install: $dst"
    [ -f "$dst" ] && run cp -p "$dst" "$BACKUP/"
    run install -m "$mode" "$src" "$dst"
  done
  run systemctl daemon-reload
  run systemctl enable auditd-modular-enrich.service
  run systemctl restart auditd-modular-enrich.service
fi

if [ -n "$CEILING" ]; then
  echo "== Ceiling of this host: $CEILING events/s (/etc/auditd-modular/capacity.conf)"
  f=/etc/auditd-modular/capacity.conf
  [ -f "$f" ] && run cp -p "$f" "$BACKUP/"
  if [ "$APPLY" -eq 1 ]; then
    mkdir -p /etc/auditd-modular
    old=$(grep -vE '^\s*ceiling\s*=' "$f" 2>/dev/null || true)
    { [ -n "$old" ] && echo "$old" || echo "# auditd-modular-capacity (scripts/capacity.py): warn_pct, queue_pct and window can be set here too"
      echo "ceiling = $CEILING"; } > "$f.tmp" && chmod 0644 "$f.tmp" && mv "$f.tmp" "$f"
  else echo "DRY-RUN: write ceiling = $CEILING to $f"; fi
fi

if [ "$DO_CAP" -eq 1 ]; then
  echo "== Capacity monitor (auditd-modular-capacity)"
  for pair in "scripts/capacity.py:/usr/local/sbin/auditd-modular-capacity:0755" \
              "auditd/systemd/auditd-modular-capacity.service:/etc/systemd/system/auditd-modular-capacity.service:0644"; do
    src="$REPO/${pair%%:*}"; rest="${pair#*:}"; dst="${rest%%:*}"; mode="${rest#*:}"
    if [ -f "$dst" ] && cmp -s "$src" "$dst"; then echo "unchanged: $dst"; continue; fi
    echo "install: $dst"
    [ -f "$dst" ] && run cp -p "$dst" "$BACKUP/"
    run install -m "$mode" "$src" "$dst"
  done
  [ -f /etc/auditd-modular/capacity.conf ] || [ -n "$CEILING" ] || \
    echo "NOTE: no ceiling set; measure it (tests/perf/stress.py --capacity) and run deploy.sh --ceiling N --apply"
  run systemctl daemon-reload
  run systemctl enable auditd-modular-capacity.service
  run systemctl restart auditd-modular-capacity.service
fi

if [ "$DO_PW" -eq 1 ]; then
  echo "== Process watcher (auditd-modular-procwatch)"
  for pair in "scripts/procwatch.py:/usr/local/sbin/auditd-modular-procwatch:0755" \
              "auditd/systemd/auditd-modular-procwatch.service:/etc/systemd/system/auditd-modular-procwatch.service:0644"; do
    src="$REPO/${pair%%:*}"; rest="${pair#*:}"; dst="${rest%%:*}"; mode="${rest#*:}"
    if [ -f "$dst" ] && cmp -s "$src" "$dst"; then echo "unchanged: $dst"; continue; fi
    echo "install: $dst"
    [ -f "$dst" ] && run cp -p "$dst" "$BACKUP/"
    run install -m "$mode" "$src" "$dst"
  done
  run systemctl daemon-reload
  run systemctl enable auditd-modular-procwatch.service
  run systemctl restart auditd-modular-procwatch.service
fi

if [ -n "$BACKLOG" ]; then
  echo "== Kernel queue for this host: -b $BACKLOG (01-host-backlog.rules)"
  [ "$BACKLOG" -lt 8192 ] && echo "WARNING: below 8192; bursts will drop records sooner"
  f=/etc/audit/rules.d/01-host-backlog.rules
  [ -f "$f" ] && run cp -p "$f" "$BACKUP/"
  if [ "$APPLY" -eq 1 ]; then
    printf '%s\n' "## 01-host-backlog.rules - written by deploy.sh --backlog (host-specific; overrides 00-base.rules)" \
      "-b $BACKLOG" > "$f"; chmod 0640 "$f"
  else echo "DRY-RUN: write $f with -b $BACKLOG"; fi
fi

if [ -n "$RAWLOG" ]; then
  echo "== auditd raw log: write_logs = $RAWLOG"
  conf=/etc/audit/auditd.conf
  cur=$(awk -F= '{gsub(/ /,"",$1)} $1=="write_logs" {gsub(/ /,"",$2); print $2}' "$conf")
  if [ "$cur" = "$RAWLOG" ]; then echo "unchanged: write_logs = $RAWLOG"
  else
    run cp -p "$conf" "$BACKUP/"
    if grep -qE '^\s*write_logs\s*=' "$conf"; then run sed -i "s|^\s*write_logs\s*=.*|write_logs = $RAWLOG|" "$conf"
    elif [ "$APPLY" -eq 1 ]; then echo "write_logs = $RAWLOG" >> "$conf"; else echo "DRY-RUN: append 'write_logs = $RAWLOG'"; fi
    echo "NOTE: takes effect after: systemctl restart auditd"
  fi
fi

if [ "$NO_ENRICH" -eq 1 ]; then
  echo "== Command-line enricher: disable"
  run systemctl disable --now auditd-modular-enrich.service
  echo "NOTE: point the SIEM back at /var/log/laurel/audit.log"
fi

if [ "$DO_HOST" -eq 1 ]; then
  echo "== Host rules (32-persistence-host.rules)"
  [ -f /etc/audit/rules.d/32-persistence-host.rules ] && run cp -p /etc/audit/rules.d/32-persistence-host.rules "$BACKUP/"
  if [ "$APPLY" -eq 1 ]; then sh "$REPO/scripts/gen-host-rules.sh" --apply; else sh "$REPO/scripts/gen-host-rules.sh" | grep -c '^-' | sed 's/^/DRY-RUN: would write rules: /'; fi
fi

if [ "$DO_NET" -eq 1 ]; then
  echo "== Network trusted list (49-network-trusted.rules)"
  [ -f /etc/audit/rules.d/49-network-trusted.rules ] && run cp -p /etc/audit/rules.d/49-network-trusted.rules "$BACKUP/"
  if [ "$APPLY" -eq 1 ]; then python3 -I "$REPO/scripts/gen-net-filter.py" --apply
  else python3 -I "$REPO/scripts/gen-net-filter.py" | grep -c '^-a never,exit -F arch=b64' | sed 's/^/DRY-RUN: trusted programs: /'; fi
fi

echo "== Load"
if [ "$APPLY" -eq 1 ]; then
  if ! augenrules --load; then echo "ERROR: augenrules reported a failure — read the output above" >&2; fi
  pkill -HUP -x auditd || true
  sleep 2
  auditctl -s
  if [ -x /usr/local/sbin/auditd-modular-integrity ]; then
    /usr/local/sbin/auditd-modular-integrity --baseline
    systemctl is-enabled --quiet auditd-modular-integrity.timer 2>/dev/null && systemctl start auditd-modular-integrity.timer
    [ "$enabled" = "2" ] && echo "NOTE: locked: after the reboot that loads the new rules, run: auditd-modular-integrity --baseline"
  fi
  echo "Backup: $BACKUP"
else
  echo "DRY-RUN: augenrules --load && pkill -HUP -x auditd"
  [ -x /usr/local/sbin/auditd-modular-integrity ] || [ "$DO_INTEG" -eq 1 ] && echo "DRY-RUN: auditd-modular-integrity --baseline"
fi
