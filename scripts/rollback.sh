#!/bin/sh
# Emergency rollback (docs/operations.md). Run ON the server as root.
# Disables the Laurel plugin and moves this project's rule modules out of /etc/audit/rules.d.
# Also removes the integrity timer, the command-line enricher, the capacity monitor and the process watcher services.
# If rules are locked (enabled 2), files are changed but take effect only after a reboot.
set -eu
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }

MODULES="00-base 01-host-backlog 04-exec-privesc 05-exec-tmpdir 10-process-tree 11-fork-tracking 12-process-end 20-execution-evasion 25-evasion-advanced 26-evasion-extended 30-persistence 31-persistence-extended 32-persistence-host 34-privesc 35-file-delete-timestomp 40-cred-privesc 45-evasion-syscalls 49-network-trusted 50-network-c2 99-finalize"
BACKUP=/root/auditd-modular-backup/rollback-$(date +%Y%m%d-%H%M%S)
mkdir -p "$BACKUP"

enabled=$(auditctl -s | awk '$1=="enabled"{print $2}')

if [ -f /etc/audit/plugins.d/laurel.conf ]; then
  cp -p /etc/audit/plugins.d/laurel.conf "$BACKUP/"
  sed -i 's/^\s*active\s*=.*/active = no/' /etc/audit/plugins.d/laurel.conf
  echo "Laurel plugin disabled"
fi

if [ -f /etc/systemd/system/auditd-modular-integrity.timer ]; then
  systemctl disable --now auditd-modular-integrity.timer 2>/dev/null || true
  mv /etc/systemd/system/auditd-modular-integrity.timer /etc/systemd/system/auditd-modular-integrity.service "$BACKUP/" 2>/dev/null || true
  mv /usr/local/sbin/auditd-modular-integrity "$BACKUP/" 2>/dev/null || true
  systemctl daemon-reload
  echo "integrity check timer removed"
fi

if [ -f /etc/systemd/system/auditd-modular-capacity.service ]; then
  systemctl disable --now auditd-modular-capacity.service 2>/dev/null || true
  mv /etc/systemd/system/auditd-modular-capacity.service /usr/local/sbin/auditd-modular-capacity "$BACKUP/" 2>/dev/null || true
  [ -f /etc/auditd-modular/capacity.conf ] && mv /etc/auditd-modular/capacity.conf "$BACKUP/"
  systemctl daemon-reload
  echo "capacity monitor removed (its log /var/log/auditd-modular/capacity.log is kept)"
fi
if [ -f /etc/systemd/system/auditd-modular-procwatch.service ]; then
  systemctl disable --now auditd-modular-procwatch.service 2>/dev/null || true
  mv /etc/systemd/system/auditd-modular-procwatch.service /usr/local/sbin/auditd-modular-procwatch "$BACKUP/" 2>/dev/null || true
  systemctl daemon-reload
  echo "process watcher removed"
fi
if [ -f /etc/systemd/system/auditd-modular-enrich.service ]; then
  systemctl disable --now auditd-modular-enrich.service 2>/dev/null || true
  mv /etc/systemd/system/auditd-modular-enrich.service /usr/local/sbin/auditd-modular-enrich "$BACKUP/" 2>/dev/null || true
  systemctl daemon-reload
  echo "command-line enricher removed (its log /var/log/auditd-modular is kept)"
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
pkill -HUP -x auditd || true
echo "rules now loaded:"; auditctl -l
sleep 2
auditctl -s
echo "Rollback done. Backup: $BACKUP"
