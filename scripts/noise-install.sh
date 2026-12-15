#!/bin/sh
# Tuning: install (or --remove) the hourly noise summary job. Run ON the server as root from the repo copy.
# Install: copies noise-summary.sh to /usr/local/sbin/auditd-modular-noise-summary and the cron file to /etc/cron.d/
# (not into /opt/auditd-modular: that is where the release or the git clone is).
# Remove: deletes both; the collected summaries in /var/lib/auditd-modular/noise are kept.
set -eu
case "${1:-}" in ""|--remove) ;; *) echo "unknown option: $1 (noise-install.sh [--remove])" >&2; exit 2 ;; esac
here=$(dirname "$0")
if [ "${1:-}" = "--remove" ]; then
  # /opt/auditd-modular/noise-summary.sh: where versions up to 1.1.0 installed it
  rm -f /etc/cron.d/auditd-modular-noise /usr/local/sbin/auditd-modular-noise-summary /opt/auditd-modular/noise-summary.sh
  echo "removed cron job; data kept in /var/lib/auditd-modular/noise"; exit 0
fi
install -d -m 700 /var/lib/auditd-modular /var/lib/auditd-modular/noise
install -m 700 "$here/noise-summary.sh" /usr/local/sbin/auditd-modular-noise-summary
rm -f /opt/auditd-modular/noise-summary.sh   # the copy of versions up to 1.1.0
install -m 644 "$here/noise-cron" /etc/cron.d/auditd-modular-noise
echo "installed:"; ls -l /usr/local/sbin/auditd-modular-noise-summary /etc/cron.d/auditd-modular-noise
