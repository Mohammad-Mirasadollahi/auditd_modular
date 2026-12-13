#!/bin/sh
# Deploy Auditd-Modular files on the local host (run ON the server, from the copied repo directory).
# Default is a dry run: shows what would change and touches nothing.
#
# Usage:
#   sh scripts/deploy.sh [--apply] [--rules 00,10,20] [--laurel] [--auditd-conf] [--host-rules]
#     --rules LIST     rule modules by numeric prefix (default: all except 99)
#     --laurel         install laurel/config.toml and the auditd plugin file
#     --auditd-conf    set the keys from auditd/auditd.conf.settings in /etc/audit/auditd.conf
#     --host-rules     generate 32-persistence-host.rules for this host (scripts/gen-host-rules.sh)
#     --apply          actually change the system (otherwise dry run)
set -eu

REPO=$(cd "$(dirname "$0")/.." && pwd)
APPLY=0; RULES=""; DO_LAUREL=0; DO_CONF=0; DO_HOST=0
while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1 ;;
    --rules) shift; RULES="$1" ;;
    --laurel) DO_LAUREL=1 ;;
    --auditd-conf) DO_CONF=1 ;;
    --host-rules) DO_HOST=1 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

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
    if [ -z "$RULES" ]; then
      [ "$p" = "99" ] && continue
      echo "$f"
    else
      case ",$RULES," in *",$p,"*) echo "$f" ;; esac
    fi
  done
}

run mkdir -p "$BACKUP"
echo "== Rule modules"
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

if [ "$DO_HOST" -eq 1 ]; then
  echo "== Host rules (32-persistence-host.rules)"
  [ -f /etc/audit/rules.d/32-persistence-host.rules ] && run cp -p /etc/audit/rules.d/32-persistence-host.rules "$BACKUP/"
  if [ "$APPLY" -eq 1 ]; then sh "$REPO/scripts/gen-host-rules.sh" --apply; else sh "$REPO/scripts/gen-host-rules.sh" | grep -c '^-' | sed 's/^/DRY-RUN: would write rules: /'; fi
fi

echo "== Load"
if [ "$APPLY" -eq 1 ]; then
  if ! augenrules --load; then echo "ERROR: augenrules reported a failure — read the output above" >&2; fi
  pkill -HUP auditd || true
  sleep 2
  auditctl -s
  echo "Backup: $BACKUP"
else
  echo "DRY-RUN: augenrules --load && pkill -HUP auditd"
fi
