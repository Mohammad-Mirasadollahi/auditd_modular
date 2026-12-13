#!/bin/sh
# Emergency rollback (docs/operations.md). Run ON the server as root.
# Disables the Laurel plugin and moves this project's rule modules out of /etc/audit/rules.d.
# If rules are locked (enabled 2), files are changed but take effect only after a reboot.
set -eu
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }

MODULES="00-base 04-exec-privesc 05-exec-tmpdir 10-process-tree 11-fork-tracking 20-execution-evasion 25-evasion-advanced 26-evasion-extended 30-persistence 31-persistence-extended 32-persistence-host 34-privesc 35-file-delete-timestomp 40-cred-privesc 45-evasion-syscalls 50-network-c2 99-finalize"
BACKUP=/root/auditd-modular-backup/rollback-$(date +%Y%m%d-%H%M%S)
mkdir -p "$BACKUP"

enabled=$(auditctl -s | awk '$1=="enabled"{print $2}')

if [ -f /etc/audit/plugins.d/laurel.conf ]; then
  cp -p /etc/audit/plugins.d/laurel.conf "$BACKUP/"
  sed -i 's/^\s*active\s*=.*/active = no/' /etc/audit/plugins.d/laurel.conf
  echo "Laurel plugin disabled"
fi

for m in $MODULES; do
  f=/etc/audit/rules.d/$m.rules
  [ -f "$f" ] && mv "$f" "$BACKUP/" && echo "moved $f"
done

if [ "$enabled" = "2" ]; then
  echo "Rules are locked (enabled 2): reboot the server to apply. Backup: $BACKUP"
  exit 0
fi

# Explicit delete: with an empty rules.d, augenrules loads nothing and the old rules stay in the kernel
# (found in a rollback drill).
auditctl -D
augenrules --load || true
pkill -HUP auditd || true
echo "rules now loaded:"; auditctl -l
sleep 2
auditctl -s
echo "Rollback done. Backup: $BACKUP"
