#!/bin/sh
# Tuning: install (or --remove) the hourly noise summary job. Run ON the server as root from the repo copy.
# Install: copies noise-summary.sh to /opt/auditd-modular/ and the cron file to /etc/cron.d/.
# Remove: deletes both; the collected summaries in /var/lib/auditd-modular/noise are kept.
set -eu
here=$(dirname "$0")
if [ "${1:-}" = "--remove" ]; then
  rm -f /etc/cron.d/auditd-modular-noise /opt/auditd-modular/noise-summary.sh
  echo "removed cron job; data kept in /var/lib/auditd-modular/noise"; exit 0
fi
install -d -m 700 /opt/auditd-modular /var/lib/auditd-modular /var/lib/auditd-modular/noise
install -m 700 "$here/noise-summary.sh" /opt/auditd-modular/noise-summary.sh
install -m 644 "$here/noise-cron" /etc/cron.d/auditd-modular-noise
echo "installed:"; ls -l /opt/auditd-modular/noise-summary.sh /etc/cron.d/auditd-modular-noise
