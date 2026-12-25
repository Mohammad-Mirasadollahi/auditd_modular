#!/bin/sh
# Emergency rollback (docs/operations.md). Run ON the server as root.
# Disables the Laurel plugin and moves this project's rule modules out of /etc/audit/rules.d.
# Turns auditd's raw log on again and removes Laurel's RAM log (var-log-laurel.mount).
# Also removes the integrity timer, the command-line enricher, the capacity monitor and the process watcher services.
# If rules are locked (enabled 2), files are changed but take effect only after a reboot.
# Usage: sh scripts/rollback.sh          (takes no option; --help prints this)
set -eu
# any option stops here: "rollback.sh --help" or "--dry-run" must not roll back
case "${1:-}" in
  "") ;;
  -h|--help) sed -n '2,/^set /p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
  *) echo "rollback.sh takes no option ($1); it rolls back at once (sh $0 --help)" >&2; exit 2 ;;
esac
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }

MODULES="00-base 01-host-backlog 02-skip-unwatched 03-kernel-filters 04-exec-privesc 05-exec-tmpdir 10-process-tree 11-fork-tracking 12-process-end 20-execution-evasion 25-evasion-advanced 26-evasion-extended 27-process-tamper 30-persistence 31-persistence-extended 32-persistence-host 33-decoy 34-privesc 35-file-delete-timestomp 36-file-drop 40-cred-privesc 41-discovery 45-evasion-syscalls 46-clock 49-network-trusted 50-network-c2 51-socketcall 98-config-watch 98-openat2 99-finalize"
BACKUP=/root/auditd-modular-backup/rollback-$(date +%Y%m%d-%H%M%S)
mkdir -p "$BACKUP"

enabled=$(auditctl -s | awk '$1=="enabled"{print $2}')

if [ -f /etc/audit/plugins.d/laurel.conf ]; then
  cp -p /etc/audit/plugins.d/laurel.conf "$BACKUP/"
  sed -i 's/^\s*active\s*=.*/active = no/' /etc/audit/plugins.d/laurel.conf
  echo "Laurel plugin disabled"
fi

# Laurel is off now, so auditd's own raw log must be on again (deploy turns it off: docs/design.md, Log storage)
if grep -qE '^\s*write_logs\s*=\s*no' /etc/audit/auditd.conf; then
  cp -p /etc/audit/auditd.conf "$BACKUP/"
  sed -i 's/^\s*write_logs\s*=.*/write_logs = yes/' /etc/audit/auditd.conf
  echo "auditd raw log turned on again (write_logs = yes)"
fi
# Laurel's RAM log: not mounted again at boot; unmounted after auditd's restart below
RAMLOG=0
if [ -f /etc/systemd/system/var-log-laurel.mount ]; then
  systemctl disable var-log-laurel.mount 2>/dev/null || true
  mv /etc/systemd/system/var-log-laurel.mount /etc/systemd/system/auditd.service.d/auditd-modular-laurel-ram.conf "$BACKUP/" 2>/dev/null || true
  systemctl daemon-reload
  RAMLOG=1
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
if [ -f /etc/systemd/system/auditd-modular-dnswatch.service ]; then
  systemctl disable --now auditd-modular-dnswatch.service 2>/dev/null || true
  mv /etc/systemd/system/auditd-modular-dnswatch.service /usr/local/sbin/auditd-modular-dnswatch "$BACKUP/" 2>/dev/null || true
  systemctl daemon-reload
  echo "DNS watcher removed"
fi
if [ -f /etc/systemd/system/auditd-modular-shellwatch.service ]; then
  # its probe and trace buffer are removed when it stops
  systemctl disable --now auditd-modular-shellwatch.service 2>/dev/null || true
  mv /etc/systemd/system/auditd-modular-shellwatch.service /usr/local/sbin/auditd-modular-shellwatch \
     /etc/auditd-modular/shellwatch.conf "$BACKUP/" 2>/dev/null || true
  systemctl daemon-reload
  echo "shell watcher removed"
fi
if [ -f /etc/systemd/system/auditd-modular-enumwatch.service ]; then
  # its probes and trace buffer are removed when it stops
  systemctl disable --now auditd-modular-enumwatch.service 2>/dev/null || true
  mv /etc/systemd/system/auditd-modular-enumwatch.service /usr/local/sbin/auditd-modular-enumwatch "$BACKUP/" 2>/dev/null || true
  [ -f /etc/auditd-modular/enumwatch.conf ] && mv /etc/auditd-modular/enumwatch.conf "$BACKUP/"
  systemctl daemon-reload
  echo "discovery watcher removed"
fi
if [ -f /etc/systemd/system/auditd-modular-flowwatch.service ]; then
  # its probes and trace buffer are removed when it stops
  systemctl disable --now auditd-modular-flowwatch.service 2>/dev/null || true
  mv /etc/systemd/system/auditd-modular-flowwatch.service /usr/local/sbin/auditd-modular-flowwatch "$BACKUP/" 2>/dev/null || true
  [ -f /etc/auditd-modular/flowwatch.conf ] && mv /etc/auditd-modular/flowwatch.conf "$BACKUP/"
  # the programs it has learned; hashes only
  [ -d /var/lib/auditd-modular-flowwatch ] && mv /var/lib/auditd-modular-flowwatch "$BACKUP/"
  systemctl daemon-reload
  echo "byte count watcher removed"
fi
if [ -f /etc/systemd/system/auditd-modular-collectwatch.service ]; then
  # its probes and trace buffer are removed when it stops
  systemctl disable --now auditd-modular-collectwatch.service 2>/dev/null || true
  mv /etc/systemd/system/auditd-modular-collectwatch.service /usr/local/sbin/auditd-modular-collectwatch "$BACKUP/" 2>/dev/null || true
  [ -f /etc/auditd-modular/collectwatch.conf ] && mv /etc/auditd-modular/collectwatch.conf "$BACKUP/"
  systemctl daemon-reload
  echo "collection watcher removed"
fi
if [ -f /etc/systemd/system/auditd-modular-stealthwatch.service ]; then
  # its probes and trace buffer are removed when it stops
  systemctl disable --now auditd-modular-stealthwatch.service 2>/dev/null || true
  mv /etc/systemd/system/auditd-modular-stealthwatch.service /usr/local/sbin/auditd-modular-stealthwatch "$BACKUP/" 2>/dev/null || true
  [ -f /etc/auditd-modular/stealthwatch.conf ] && mv /etc/auditd-modular/stealthwatch.conf "$BACKUP/"
  systemctl daemon-reload
  echo "stealth watcher removed"
fi
if [ -f /etc/systemd/system/auditd-modular-contwatch.service ] || [ -f /usr/local/sbin/auditd-modular-contwatch ] ||
   [ -f /etc/auditd-modular/contwatch.conf ] || [ -d /var/lib/auditd-modular-contwatch ]; then
  # its probes and trace buffers are removed when it stops
  systemctl disable --now auditd-modular-contwatch.service 2>/dev/null || true
  for f in /etc/systemd/system/auditd-modular-contwatch.service /usr/local/sbin/auditd-modular-contwatch; do [ ! -f "$f" ] || mv "$f" "$BACKUP/"; done
  [ -f /etc/auditd-modular/contwatch.conf ] && mv /etc/auditd-modular/contwatch.conf "$BACKUP/"
  # where it stopped to read the audit log of Kubernetes
  [ -d /var/lib/auditd-modular-contwatch ] && mv /var/lib/auditd-modular-contwatch "$BACKUP/contwatch-state"
  systemctl daemon-reload
  echo "container watcher removed"
fi
if [ -f /etc/systemd/system/auditd-modular-tetragon.service ] || [ -f /usr/local/sbin/auditd-modular-tetragon ] || [ -d /usr/local/lib/auditd-modular-tetragon ]; then
  # deploy --tetragon: ours only; its programs leave the kernel when it stops, or with this directory when it was killed
  systemctl disable --now auditd-modular-tetragon.service 2>/dev/null || true
  rm -rf /sys/fs/bpf/auditd-modular-tetragon /sys/fs/bpf/auditd-modular-tetragon_old
  mkdir -p "$BACKUP/tetragon"
  for f in /etc/systemd/system/auditd-modular-tetragon.service /usr/local/sbin/auditd-modular-tetragon /usr/local/sbin/auditd-modular-tetra; do [ ! -f "$f" ] || mv "$f" "$BACKUP/tetragon/"; done
  [ -d /usr/local/lib/auditd-modular-tetragon ] && mv /usr/local/lib/auditd-modular-tetragon "$BACKUP/tetragon/lib"
  systemctl daemon-reload
  echo "Tetragon removed (its log /var/log/tetragon is kept)"
elif command -v tetra >/dev/null && [ -S /run/tetragon/tetragon.sock ]; then
  # TETRAGON_POLICIES=yes: a Tetragon of somebody else has our policies
  for p in $(tetra --server-address unix:///run/tetragon/tetragon.sock tracingpolicy list 2>/dev/null | grep -oE 'auditd-modular-[a-z0-9-]+' | sort -u); do
    echo "NOTE: a Tetragon that is not ours still has our policy $p: tetra tracingpolicy delete $p"
  done
fi
for k in k3s rke2; do
  # deploy --kube-audit: the policy stays, for an API server that is told to read it does not start without it
  f=/etc/rancher/$k/config.yaml.d/zz-auditd-modular.yaml
  [ -f "$f" ] || continue
  mv "$f" "$BACKUP/$k-zz-auditd-modular.yaml"
  if [ "$k" = k3s ]; then u=k3s; else u=rke2-server; fi   # (k3s can have another name: INSTALL_K3S_NAME)
  echo "audit log of the API server ($k): off after \"systemctl restart $u\"; only then delete /etc/rancher/$k/auditd-modular-audit-policy.yaml"
done
if [ -f /etc/auditd-modular/decoys ]; then
  # deploy --decoy: only the files that deploy itself made, listed there
  while IFS= read -r f; do [ -f "$f" ] && mv "$f" "$BACKUP/decoy-$(basename "$f")" && echo "decoy removed: $f"; done < /etc/auditd-modular/decoys
  mv /etc/auditd-modular/decoys "$BACKUP/"
fi
if [ -f /usr/share/pam-configs/auditd-modular-tty ]; then
  # deploy --tty-audit: sessions that are open keep TTY auditing until they end
  DEBIAN_FRONTEND=noninteractive pam-auth-update --package --remove auditd-modular-tty || true
  mv /usr/share/pam-configs/auditd-modular-tty "$BACKUP/"
  echo "TTY auditing removed (pam_tty_audit): new sessions are not recorded"
fi
REPO_IMA="$(cd "$(dirname "$0")/.." && pwd)/ima/ima-policy"
if [ -f /etc/ima/ima-policy ] && cmp -s "$REPO_IMA" /etc/ima/ima-policy; then
  # only this project's policy (deploy --ima); the kernel keeps the loaded one until the next boot
  mv /etc/ima/ima-policy "$BACKUP/"
  echo "IMA policy file removed: the kernel keeps the loaded policy (module hashes) until the next boot"
fi
if [ -f /etc/auditd-modular/config.toml ]; then
  # kept in place (and copied): the operator's work; nothing reads it once the enricher is gone
  cp -p /etc/auditd-modular/config.toml "$BACKUP/"
  echo "config file kept: /etc/auditd-modular/config.toml (copy in $BACKUP)"
fi
if [ -f /etc/systemd/system/auditd-modular-enrich.service ]; then
  systemctl disable --now auditd-modular-enrich.service 2>/dev/null || true
  mv /etc/systemd/system/auditd-modular-enrich.service /usr/local/sbin/auditd-modular-enrich "$BACKUP/" 2>/dev/null || true
  systemctl daemon-reload
  echo "command-line enricher removed (its log /var/log/auditd-modular is kept)"
fi

# the directories that systemd makes for the rules on the sockets of engines (gen-host-rules.sh); those of this start of the host stay until the next
[ ! -f /etc/tmpfiles.d/auditd-modular-sockets.conf ] || mv /etc/tmpfiles.d/auditd-modular-sockets.conf "$BACKUP/"

for m in $MODULES; do
  f=/etc/audit/rules.d/$m.rules
  [ -f "$f" ] && mv "$f" "$BACKUP/" && echo "moved $f"
done
mv /usr/local/sbin/auditd-modular-skip-rules "$BACKUP/" 2>/dev/null || true  # 02-skip-unwatched.rules generator
mv /usr/local/sbin/auditd-modular-version /etc/auditd-modular/deployed "$BACKUP/" 2>/dev/null || true  # version command, deploy record

if [ "$enabled" = "2" ]; then
  echo "Rules are locked (enabled 2): reboot the server to apply. Backup: $BACKUP"
  exit 0
fi

# Explicit delete: with an empty rules.d, augenrules loads nothing and the old rules stay in the kernel
# (found in a rollback drill).
auditctl -D
augenrules --load || true
pkill -HUP -x auditd || true
# The plugin change and write_logs take effect only when auditd starts again
systemctl restart auditd || echo "WARNING: restart auditd yourself: systemctl restart auditd"
if [ "$RAMLOG" -eq 1 ]; then
  umount /var/log/laurel 2>/dev/null && echo "Laurel's RAM log unmounted" || echo "NOTE: /var/log/laurel stays a tmpfs until the next reboot"
fi
echo "rules now loaded:"; auditctl -l
sleep 2
auditctl -s
echo "Rollback done. Backup: $BACKUP"
