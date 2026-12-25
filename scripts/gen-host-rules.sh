#!/bin/sh
# Generate 32-persistence-host.rules: persistence and defense-evasion locations that depend on the host
# (run ON the server as root). auditctl has no ~ and no wildcards, and a watch whose parent directory is missing
# fails to load, so per-user files and optional components are written out per host. A watch is emitted only if
# the path or its parent exists. Registry: DET-013 (disks), DET-033..DET-061, DET-099, DET-102, DET-121..DET-126, DET-151..DET-155, DET-172, DET-177..DET-179, DET-194, DET-195 (docs/detection-registry.md); every block below names
# the sources it is based on.
#
# Usage: sh scripts/gen-host-rules.sh            # print the rules
#        sh scripts/gen-host-rules.sh --apply    # write /etc/audit/rules.d/32-persistence-host.rules
# Re-run after adding users, installing Python versions or packages, then load (reboot if rules are locked).
# No "set -e": optional paths are tested with [ -d ] && ..., which returns non-zero by design.
set -u
case "${1:-}" in ""|--apply) ;; *) echo "unknown option: $1 (gen-host-rules.sh [--apply])" >&2; exit 2 ;; esac
OUT=/etc/audit/rules.d/32-persistence-host.rules
# The kernel refuses a rule whose directory is not there. The directories of the engines in /run are gone after each start of the host, and the rules are
# loaded before the engines start: systemd makes them first from this file (tmpfiles.d(5) https://man7.org/linux/man-pages/man5/tmpfiles.d.5.html;
# auditd's units start after systemd-tmpfiles-setup.service)
SOCKDIRS=/etc/tmpfiles.d/auditd-modular-sockets.conf

w() { # w <path> <key>: a directory (trailing /) only if it exists; a file if it or its parent exists
  p=$1; k=$2
  case "$p" in
    */) [ -d "$p" ] && echo "-w $p -p wa -k $k" ;;
    *) if [ -e "$p" ] || [ -d "$(dirname "$p")" ]; then echo "-w $p -p wa -k $k"; fi ;;
  esac
  return 0
}
wp() { # wp <path> <key>: watch the path, or its first missing component (so "mkdir -p" of the path is seen)
  p=$1; while [ ! -e "$p" ] && [ ! -d "$(dirname "$p")" ]; do p=$(dirname "$p"); done
  echo "-w $p -p wa -k $2"
}
d() { # d <dir> <key> <perm>: session-only recursive syscall rule on an existing directory
  [ -d "$1" ] && echo "-a always,exit -F arch=b64 -F dir=$1 -F perm=$3 -F auid!=unset -k $2" || true
}
hist() { # hist <file>: every write to a shell history file (DET-060)
  [ -d "$(dirname "$1")" ] && echo "-w $1 -p wa -k tactic_evasion_history" || true
}
cred() { # cred <file>: opens of a credential file for reading (DET-099). The programs that use one every day are left out by
  # the config file (builtin-cred-*): the kernel takes one exe field in a rule (kernel/auditfilter.c), not a list
  [ -e "$1" ] || [ -d "$(dirname "$1")" ] || return 0
  for a in b64 b32; do echo "-a always,exit -F arch=$a -S open,openat,openat2 -F path=$1 -F perm=r -k tactic_cred_files"; done
}
creds() { # creds <home>: the credential files of one home directory
  for f in "$1"/.ssh/id_rsa "$1"/.ssh/id_ecdsa "$1"/.ssh/id_ed25519 "$1"/.ssh/id_*; do
    case "$f" in *'*'|*.pub) continue ;; esac
    cred "$f"
  done | awk '!s[$0]++'
  cred "$1/.aws/credentials"
  for f in credentials.db access_tokens.db application_default_credentials.json; do cred "$1/.config/gcloud/$f"; done
  for f in msal_token_cache.json accessTokens.json service_principal_entries.json; do cred "$1/.azure/$f"; done
  cred "$1/.kube/config"
  for f in .git-credentials .config/git/credentials; do cred "$1/$f"; done
  cred "$1/.netrc"
  cred "$1/.pgpass"
  cred "$1/.docker/config.json"
}
disc() { # disc <path> <key>: opens of a file, or of what is in a directory, for reading (DET-121, DET-122, DET-124..DET-126); only
  # what exists. The programs whose work it is are left out by the config file (builtin-discovery-*)
  f=path; [ -d "$1" ] && f=dir; [ -e "$1" ] || return 0
  case "$1" in *[!A-Za-z0-9/._@+-]*) echo "# not watched (a character auditctl does not take): $(printf %s "$1" | tr -c 'A-Za-z0-9/._@+-' '?')"; return 0 ;; esac
  for a in b64 b32; do echo "-a always,exit -F arch=$a -S open,openat,openat2 -F $f=$1 -F perm=r -k $2"; done
}
have() { # have <program or path>...: one of these is on this host
  for x; do case "$x" in /*) [ -e "$x" ] ;; *) command -v "$x" >/dev/null 2>&1 ;; esac && return 0; done
  return 1
}
real() { # real <dir>: sets q to the directory itself, for the kernel does not follow a link that is the last part of a path (kernel/audit_tree.c, kern_path())
  q=$1; [ ! -L "$1" ] || q=$(readlink -f "$1")
  case "$q" in *[!A-Za-z0-9/._@+-]*) ;; /*/*) [ ! -d "$q" ] || return 0 ;; esac
  [ ! -L "$1" ] || echo "# not watched: the link $1 leads to no directory that a rule can name"
  return 1
}
creddir() { # creddir <dir>: the same for what is in a directory of keys (DET-099), at any depth
  real "$1" || return 0
  for a in b64 b32; do echo "-a always,exit -F arch=$a -S open,openat,openat2 -F dir=$q -F perm=r -k tactic_cred_files"; done
}
logs() { # logs <dir> [<program>]: logs deleted, cut or emptied by another program than the one that keeps them (DET-024), like module 35 for /var/log.
  # Without a program, one that moves with each of its versions, the config file leaves it out (builtin-log-pods)
  case "${2:-}" in *[!A-Za-z0-9/._@+-]*) return 0 ;; esac
  [ -z "${2:-}" ] || [ -f "$2" ] || return 0
  real "$1" || return 0
  for a in b64 b32; do
    echo "-a always,exit -F arch=$a -S unlink,unlinkat,truncate,ftruncate,creat -F dir=$q${2:+ -F exe!=$2} -k tactic_evasion_log_wipe"
    echo "-a always,exit -F arch=$a -S openat -F a2&=0x200 -F dir=$q${2:+ -F exe!=$2} -k tactic_evasion_log_wipe"
    echo "-a always,exit -F arch=$a -S open -F a1&=0x200 -F dir=$q${2:+ -F exe!=$2} -k tactic_evasion_log_wipe"
  done
}
opt() { # opt "<names>": the value of an option of the dockerd that runs, "--data-root DIR" or "--data-root=DIR"
  p=/proc/$(cat /run/docker.pid 2>/dev/null)/cmdline; [ -r "$p" ] || return 0
  tr '\0' '\n' < "$p" | awk -v names="$1" 'BEGIN { n = split(names, a, " "); for (i = 1; i <= n; i++) want[a[i]] = 1 }
    here { print; exit } $0 in want { here = 1; next } { i = index($0, "=") } i && substr($0, 1, i - 1) in want { print substr($0, i + 1); exit }'
}
sock() { # sock <socket>: connections to it (DET-102)
  p=$(dirname "$1"); [ -d "$p" ] || return 0
  # an empty directory that only our file for systemd has made: the engine was not started since, or is gone
  [ -S "$1" ] || ! grep -qs "^d $p " "$SOCKDIRS" || [ -n "$(ls -A "$p")" ] || return 0
  echo "-a always,exit -F arch=b64 -S connect -F path=$1 -k tactic_privesc_runtime_socket"
  echo "-a always,exit -F arch=b32 -S connect -F path=$1 -k tactic_privesc_runtime_socket"
  echo "-a always,exit -F arch=b32 -S socketcall -F a0=3 -F path=$1 -k tactic_privesc_runtime_socket"
}
sockdirs() { # sockdirs <rules>: the file SOCKDIRS for these rules: each directory in /run that a socket is in, and those above it, as they are now
  sed -n 's|.* -F path=\(/run/.*\)/[^/]* -k tactic_privesc_runtime_socket$|\1|p' "$1" | sort -u | while read -r p; do
    while [ "$p" != /run ]; do echo "$p"; p=${p%/*}; done
  done | sort -u | while read -r p; do echo "d $p $(stat -c '%04a %u %g' "$p") -"; done
}
discs() { # discs <home>: browser profiles and shell histories of one home directory
  for p in "$1"/.mozilla/firefox/*/ "$1"/snap/firefox/common/.mozilla/firefox/*/; do
    [ -d "$p" ] && for f in places.sqlite logins.json key4.db; do disc "$p$f" tactic_discovery_browser; done
  done
  for p in "$1"/.config/google-chrome "$1"/.config/chromium "$1"/.config/BraveSoftware/Brave-Browser "$1"/.config/microsoft-edge \
           "$1"/snap/chromium/common/chromium; do
    for q in "$p"/Default "$p"/Profile_*; do [ -d "$q" ] && for f in Bookmarks History Cookies; do disc "$q/$f" tactic_discovery_browser; done; done
  done
  for f in .bash_history .zsh_history .python_history .mysql_history .psql_history .local/share/fish/fish_history; do
    disc "$1/$f" tactic_discovery_history; done
}
own() { # own <dir> <key>: opens for reading in the data directory of a service (DET-151, DET-152) by another user, or from a login
  # session. The service itself matches neither rule and costs nothing: the kernel compares the user
  real "$1" || return 0
  u=$(stat -c %u "$q")
  for a in b64 b32; do
    echo "-a always,exit -F arch=$a -S open,openat,openat2 -F dir=$q -F perm=r -F uid!=$u -k $2"
    echo "-a always,exit -F arch=$a -S open,openat,openat2 -F dir=$q -F perm=r -F uid=$u -F auid!=unset -k $2"
  done
}
store() { # store <dir>: the store of a cluster (DET-099). Where its service runs as root, root without a login session is not told from it by the kernel:
  # every open counts, and the config file leaves the services out (builtin-cred-cluster, builtin-cred-control-plane)
  if [ "$(stat -Lc %u "$1" 2>/dev/null)" = 0 ]; then creddir "$1"; else own "$1" tactic_cred_files; fi
}
mails() { # mails <home>: mailboxes (DET-153) and forwarding rules (DET-154) of one home directory
  for p in Maildir Mail mail .thunderbird snap/thunderbird/common/.thunderbird .local/share/evolution/mail .local/share/local-mail; do
    [ -d "$1/$p" ] && disc "$1/$p" tactic_collection_mail; done
  for f in .forward .procmailrc .mailfilter .dovecot.sieve; do w "$1/$f" tactic_collection_mail_forward; done
  w "$1/sieve/" tactic_collection_mail_forward
  for p in "$1"/.thunderbird/*/Mail/* "$1"/.thunderbird/*/ImapMail/* "$1"/snap/thunderbird/common/.thunderbird/*/*Mail/*; do
    [ -d "$p" ] || continue
    case "$p" in *[!A-Za-z0-9/._@+-]*) echo "# not watched (a character auditctl does not take): the filters of a mail folder"; continue ;; esac
    w "$p/msgFilterRules.dat" tactic_collection_mail_forward
  done
}
conns() { # conns <file or dir> <program>: the list of hosts connected to is changed by another program than the one that keeps it
  # (DET-177). Appends are dropped by the enricher: they add a host, and take none away
  f=path; [ -d "$1" ] && f=dir; [ -e "$1" ] || [ -d "$(dirname "$1")" ] || return 0
  case "$1" in *[!A-Za-z0-9/._@+-]*) return 0 ;; esac
  for a in b64 b32; do echo "-a always,exit -F arch=$a -F $f=$1 -F perm=wa -F exe!=$2 -k tactic_evasion_connection_history"; done
}
mailbox() { # mailbox <dir>: mail deleted, replaced or emptied by a login session (DET-178); the services that deliver mail have none
  [ -d "$1" ] && [ ! -L "$1" ] || return 0
  case "$1" in *[!A-Za-z0-9/._@+-]*) return 0 ;; esac
  for a in b64 b32; do
    echo "-a always,exit -F arch=$a -S unlink,unlinkat,rename,renameat,renameat2,truncate -F dir=$1 -F auid!=unset -k tactic_evasion_mailbox"
    echo "-a always,exit -F arch=$a -S openat -F a2&01000 -F dir=$1 -F auid!=unset -k tactic_evasion_mailbox"
    echo "-a always,exit -F arch=$a -S open -F a1&01000 -F dir=$1 -F auid!=unset -k tactic_evasion_mailbox"
  done
}
src() { echo "#   $*"; }  # source line

gen() {
echo "## 32-persistence-host.rules — generated by scripts/gen-host-rules.sh on $(hostname -s) at $(date -u +%Y-%m-%dT%H:%MZ)"
echo "## Do not edit: re-run the generator. Registry: docs/detection-registry.md"

echo; echo "# DET-013 raw reads of the disks of this host (the memory watch /dev/mem is static, module 25). No MITRE mapping (hunting"
echo "# telemetry); sources: Linux block device names https://www.kernel.org/doc/Documentation/admin-guide/devices.txt,"
echo "# audit.rules(7) https://man7.org/linux/man-pages/man7/audit.rules.7.html (-w path -p r)."
echo "# Disks, their partitions (/sys/block/<disk>/<partition>/partition,"
echo "# https://www.kernel.org/doc/Documentation/ABI/stable/sysfs-block) and device-mapper and md devices"
echo "# (dm-N: LVM, LUKS; mdN: RAID): a file system on a partition or a logical volume is read raw through that device"
echo "# (debugfs, dd). /dev/mapper/<name> is a symlink to /dev/dm-N, the watch is on the inode. Lab: no read"
echo "# of a partition or dm device in 10 minutes."
for b in /sys/block/*; do
  n=${b##*/}
  case "$n" in
    sd*|vd*|xvd*|hd*|nvme*n*|mmcblk*)
      [ -b "/dev/$n" ] && echo "-w /dev/$n -p r -k tactic_cred_raw_disk"
      for pt in "$b/$n"*; do
        [ -f "$pt/partition" ] && [ -b "/dev/${pt##*/}" ] && echo "-w /dev/${pt##*/} -p r -k tactic_cred_raw_disk"
      done ;;
    dm-*|md*) [ -b "/dev/$n" ] && echo "-w /dev/$n -p r -k tactic_cred_raw_disk" ;;
  esac
done

echo; echo "# DET-033 systemd user units (system-wide user dirs) — T1543.002"
src https://attack.mitre.org/techniques/T1543/002/
src "systemd.unit(5) https://man7.org/linux/man-pages/man5/systemd.unit.5.html"
w /etc/xdg/systemd/user/ tactic_persistence_systemd
w /usr/local/lib/systemd/system/ tactic_persistence_systemd
w /usr/local/lib/systemd/user/ tactic_persistence_systemd
w /usr/local/share/systemd/user/ tactic_persistence_systemd
w /usr/share/systemd/user/ tactic_persistence_systemd
echo "# DET-034 generators under /usr/local — T1543.002"
src "systemd.generator(7) https://man7.org/linux/man-pages/man7/systemd.generator.7.html"
w /usr/local/lib/systemd/system-generators/ tactic_persistence_generator
w /usr/local/lib/systemd/user-generators/ tactic_persistence_generator

echo; echo "# DET-035 RHEL-family rc paths — T1037.004"
src https://attack.mitre.org/techniques/T1037/004/
src "Elastic part 2 https://www.elastic.co/security-labs/sequel-on-persistence-mechanisms"
w /etc/rc.d/rc.local tactic_persistence_init
w /etc/rc.d/init.d/ tactic_persistence_init
echo "# DET-036 RHEL at spool — T1053.002"
src https://attack.mitre.org/techniques/T1053/002/
src "bfuzzy auditd-attack (/var/spool/at) https://github.com/bfuzzy/auditd-attack/blob/master/auditd-attack.rules"
w /var/spool/at/ tactic_persistence_cron

echo; echo "# DET-039 XDG autostart (system) — T1547.013"
src https://attack.mitre.org/techniques/T1547/013/
src "XDG Autostart spec https://specifications.freedesktop.org/autostart/latest/"
w /etc/xdg/autostart/ tactic_persistence_autostart
w /usr/share/autostart/ tactic_persistence_autostart

echo; echo "# DET-040 Package manager hooks — T1546.016 (inferred)"
src https://attack.mitre.org/techniques/T1546/016/
src "apt.conf(5) https://manpages.debian.org/bookworm/apt/apt.conf.5.en.html"
src "Elastic part 2 https://www.elastic.co/security-labs/sequel-on-persistence-mechanisms ; PANIX https://github.com/Aegrah/PANIX"
w /etc/apt/apt.conf.d/ tactic_persistence_pkg_hook
w /etc/apt/apt.conf tactic_persistence_pkg_hook
w /etc/dnf/plugins/ tactic_persistence_pkg_hook
w /etc/dnf/dnf.conf tactic_persistence_pkg_hook
w /etc/yum/pluginconf.d/ tactic_persistence_pkg_hook
w /usr/lib/yum-plugins/ tactic_persistence_pkg_hook
w /etc/yum.conf tactic_persistence_pkg_hook
for p in /usr/lib/python3*/site-packages/dnf-plugins; do [ -d "$p" ] && w "$p/" tactic_persistence_pkg_hook; done
echo "# DET-041 Package maintainer scripts — T1546.016"
src "T1546.016 (preinst/postinst) https://attack.mitre.org/techniques/T1546/016/"
src "Elastic part 4 https://www.elastic.co/security-labs/approaching-the-summit-on-persistence"
w /var/lib/dpkg/info/ tactic_persistence_pkg_scripts

echo; echo "# DET-044 SSH system rc — T1098.004 (inferred)"
src https://attack.mitre.org/techniques/T1098/004/
src "sshd(8) SSHRC https://manpages.debian.org/bookworm/openssh-server/sshd.8.en.html"
w /etc/ssh/sshrc tactic_persistence_ssh

echo; echo "# DET-045 PAM module files — T1556.003"
src https://attack.mitre.org/techniques/T1556/003/
src "pam.d(5) https://manpages.debian.org/bookworm/libpam-runtime/pam.d.5.en.html"
src "libpam-modules file list https://packages.debian.org/bookworm/amd64/libpam-modules/filelist"
for p in /usr/lib/x86_64-linux-gnu/security /usr/lib/aarch64-linux-gnu/security /usr/lib64/security /lib64/security /lib/security; do
  # skip paths that resolve to an already listed directory (usr-merge symlinks)
  [ -d "$p" ] && [ "$(readlink -f "$p")" = "$p" ] && w "$p/" tactic_persistence_pam
done

echo; echo "# DET-046 Python startup hooks (.pth, sitecustomize, usercustomize) — T1546.018"
src https://attack.mitre.org/techniques/T1546/018/
src "Python site module https://docs.python.org/3/library/site.html"
if command -v python3 >/dev/null; then
  for p in $(python3 -I -c 'import site; print(" ".join(site.getsitepackages()))' 2>/dev/null); do d "$p" tactic_persistence_python w; done
fi
for p in /etc/python3*; do [ -d "$p" ] && w "$p/" tactic_persistence_python; done

echo; echo "# DET-047 polkit rules — no ATT&CK technique (telemetry)"
src "polkit(8) https://manpages.debian.org/bookworm/polkitd/polkit.8.en.html"
src "Elastic part 5 https://www.elastic.co/security-labs/the-grand-finale-on-linux-persistence"
w /etc/polkit-1/rules.d/ tactic_persistence_polkit
w /usr/share/polkit-1/rules.d/ tactic_persistence_polkit
w /etc/polkit-1/localauthority/ tactic_persistence_polkit
echo "# DET-048 D-Bus system services and policy — no ATT&CK technique (telemetry)"
src "dbus-daemon(1) https://manpages.debian.org/bookworm/dbus-daemon/dbus-daemon.1.en.html"
w /etc/dbus-1/system.d/ tactic_persistence_dbus
w /usr/share/dbus-1/system.d/ tactic_persistence_dbus
w /usr/share/dbus-1/system-services/ tactic_persistence_dbus
w /usr/local/share/dbus-1/system-services/ tactic_persistence_dbus
echo "# DET-049 Network dispatcher scripts (run as root) — no ATT&CK technique (telemetry)"
src "NetworkManager-dispatcher(8) https://manpages.debian.org/bookworm/network-manager/NetworkManager-dispatcher.8.en.html"
src "networkd-dispatcher(8) https://manpages.ubuntu.com/manpages/noble/man8/networkd-dispatcher.8.html"
w /etc/NetworkManager/dispatcher.d/ tactic_persistence_netdispatch
w /usr/lib/NetworkManager/dispatcher.d/ tactic_persistence_netdispatch
w /etc/networkd-dispatcher/ tactic_persistence_netdispatch
w /usr/lib/networkd-dispatcher/ tactic_persistence_netdispatch

echo; echo "# DET-050 dracut modules — T1542 (inferred)"
src https://attack.mitre.org/techniques/T1542/
src "Elastic part 5 https://www.elastic.co/security-labs/the-grand-finale-on-linux-persistence"
w /usr/lib/dracut/modules.d/ tactic_persistence_boot

echo; echo "# DET-053 Web roots — T1505.003"
src https://attack.mitre.org/techniques/T1505/003/
src "Berba part 1 https://pberba.github.io/security/2021/11/22/linux-threat-hunting-for-persistence-sysmon-auditd-webshell/"
w /var/www/ tactic_persistence_webshell
echo "# the default roots of nginx, lighttpd and Tomcat packages; a changed login page there also collects passwords — T1056.003"
src https://attack.mitre.org/techniques/T1056/003/
for p in /usr/share/nginx/html/ /srv/www/ /srv/http/ /var/lib/tomcat*/webapps/; do w "$p" tactic_persistence_webshell; done

echo; echo "# ---- Defense evasion (ATT&CK v20.1: TA0005 Stealth / TA0112 Defense Impairment)"
echo "# DET-055 Root certificate stores — T1553.004"
src https://attack.mitre.org/techniques/T1553/004/
src "update-ca-trust(8) https://www.mankier.com/8/update-ca-trust"
src "update-ca-certificates(8) https://manpages.debian.org/bookworm/ca-certificates/update-ca-certificates.8.en.html"
src "Elastic SSL Certificate Deletion https://github.com/elastic/detection-rules/blob/main/rules/linux/defense_evasion_ssl_certificate_deletion.toml"
w /etc/pki/ca-trust/source/ tactic_evasion_root_cert
w /usr/share/pki/ca-trust-source/ tactic_evasion_root_cert
[ -d /etc/ssl/certs ] && [ ! -L /etc/ssl/certs ] && w /etc/ssl/certs/ tactic_evasion_root_cert

echo "# DET-056 Firewall configuration — T1686 (rule changes themselves arrive as NETFILTER_CFG records, no key)"
src https://attack.mitre.org/techniques/T1686/
src "ufw-framework(8) https://manpages.ubuntu.com/manpages/noble/man8/ufw-framework.8.html"
src "firewalld directories https://firewalld.org/documentation/configuration/directories.html"
src "Elastic Linux UFW Configuration File Modification https://github.com/elastic/detection-rules/blob/main/rules/linux/defense_evasion_linux_ufw_configuration_file_modification.toml"
src "/etc/nftables.conf: read by nftables.service (verified on the lab host); /etc/iptables: iptables-persistent (inferred)"
w /etc/ufw/ tactic_evasion_firewall
[ -d /etc/ufw ] && w /etc/default/ufw tactic_evasion_firewall
w /etc/nftables.conf tactic_evasion_firewall
w /etc/iptables/ tactic_evasion_firewall
w /etc/firewalld/ tactic_evasion_firewall

echo "# DET-057 Mandatory access control policy (AppArmor, SELinux) — T1685"
src https://attack.mitre.org/techniques/T1685/
src "apparmor(7) https://manpages.debian.org/bookworm/apparmor/apparmor.7.en.html"
src "apparmor_parser(8) (apparmorfs /sys/kernel/security/apparmor) https://manpages.debian.org/bookworm/apparmor/apparmor_parser.8.en.html"
src "selinux_config(5) https://man7.org/linux/man-pages/man5/selinux_config.5.html"
src "Elastic AppArmor Policy Interface Access https://github.com/elastic/detection-rules/blob/main/rules/linux/defense_evasion_apparmor_policy_access.toml"
src "Elastic SELinux Configuration Creation or Renaming https://github.com/elastic/detection-rules/blob/main/rules/linux/defense_evasion_selinux_configuration_creation_or_renaming.toml"
w /etc/apparmor.d/ tactic_evasion_mac
w /etc/apparmor/ tactic_evasion_mac
for f in .load .replace .remove; do [ -e "/sys/kernel/security/apparmor/$f" ] && w "/sys/kernel/security/apparmor/$f" tactic_evasion_mac; done
w /etc/selinux/ tactic_evasion_mac

echo "# DET-059 Logging configuration (rsyslog) — T1685"
src "rsyslog.conf(5) https://manpages.debian.org/bookworm/rsyslog/rsyslog.conf.5.en.html"
src "Elastic Attempt to Disable Syslog Service https://github.com/elastic/detection-rules/blob/main/rules/linux/defense_evasion_attempt_to_disable_syslog_service.toml"
if [ -e /etc/rsyslog.conf ]; then w /etc/rsyslog.conf tactic_evasion_log_config; w /etc/rsyslog.d/ tactic_evasion_log_config; fi

echo "# DET-007 (extended) Integrity check baseline (DET-078) — T1685.004"
src "https://attack.mitre.org/techniques/T1685/004/ ; auditctl(8) https://man7.org/linux/man-pages/man8/auditctl.8.html"
if [ -d /var/lib/auditd-modular ]; then w /var/lib/auditd-modular/integrity.baseline tactic_evasion_tamper; fi

echo; echo "# DET-099 Credential files read — T1552.001, T1552.004, T1552.007 (the files of each user: below)"
src https://attack.mitre.org/techniques/T1552/001/
src https://attack.mitre.org/techniques/T1552/004/
src https://attack.mitre.org/techniques/T1552/007/
src "ssh(1) FILES https://man7.org/linux/man-pages/man1/ssh.1.html ; AWS CLI https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-files.html"
src "gcloud https://cloud.google.com/sdk/docs/authorizing ; Azure CLI https://learn.microsoft.com/en-us/cli/azure/msal-based-azure-cli"
src "kubeconfig https://kubernetes.io/docs/concepts/configuration/organize-cluster-access-kubeconfig/ ; service account tokens"
src "https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/ ; git-credential-store https://git-scm.com/docs/git-credential-store"
src ".netrc https://everything.curl.dev/usingcurl/netrc.html ; .pgpass https://www.postgresql.org/docs/current/libpq-pgpass.html"
src "docker login https://docs.docker.com/reference/cli/docker/login/ ; audit.rules(7) https://man7.org/linux/man-pages/man7/audit.rules.7.html"
echo "# auditctl adds the other system calls of perm=r (getxattr, readlink: ls -l); the skip rule ends those, or the config file drops them."
for f in /etc/ssh/ssh_host_*_key; do [ -f "$f" ] && cred "$f"; done
echo "# a Kubernetes node: the administrator's access, the keys that every other identity of the cluster is signed with, the kubelet's own, and the store that has"
echo "# all secrets as they are (https://kubernetes.io/docs/concepts/configuration/secret/)"
src "kubeadm https://kubernetes.io/docs/reference/setup-tools/kubeadm/implementation-details/ ; PKI https://kubernetes.io/docs/setup/best-practices/certificates/"
src "k3s https://docs.k3s.io/cluster-access , https://github.com/k3s-io/k3s/blob/main/pkg/daemons/control/deps/deps.go , https://github.com/k3s-io/k3s/blob/main/pkg/agent/config/config.go ; RKE2 https://docs.rke2.io/cluster_access"
src "k0s https://docs.k0sproject.io/stable/user-management/ , https://github.com/k0sproject/k0s/blob/main/pkg/config/cfgvars.go ; MicroK8s https://github.com/canonical/microk8s/tree/master/microk8s-resources/default-args"
for f in admin.conf super-admin.conf controller-manager.conf scheduler.conf kubelet.conf bootstrap-kubelet.conf; do cred "/etc/kubernetes/$f"; done
for f in /etc/rancher/k3s/k3s.yaml /etc/rancher/rke2/rke2.yaml /var/lib/rancher/k3s/server/token /var/lib/rancher/rke2/server/token /var/lib/k0s/kubelet.conf; do cred "$f"; done
for p in /var/lib/rancher/k3s/agent /var/lib/rancher/rke2/agent; do for f in kubelet.kubeconfig client-kubelet.key serving-kubelet.key; do cred "$p/$f"; done; done
for p in /etc/kubernetes/pki /var/lib/kubelet/pki /var/lib/k0s/kubelet/pki /var/lib/rancher/k3s/server/tls /var/lib/rancher/k3s/server/cred /var/lib/rancher/rke2/server/tls /var/lib/rancher/rke2/server/cred \
         /var/lib/k0s/pki /var/snap/microk8s/current/certs /var/snap/microk8s/current/credentials; do creddir "$p"; done
for p in /var/lib/etcd /var/lib/rancher/k3s/server/db /var/lib/rancher/rke2/server/db /var/lib/k0s/etcd /var/lib/k0s/db /var/snap/microk8s/current/var/kubernetes/backend; do store "$p"; done
# a pod's token, when this runs in a pod: on a node the tokens are on a tmpfs of each pod, which a rule does not reach
cred /var/run/secrets/kubernetes.io/serviceaccount/token
echo "# root (/root)"
creds /root

echo; echo "# DET-121 sudoers.d read — T1087.001 (sudoers itself: module 41)"
src https://attack.mitre.org/techniques/T1087/001/
src "sudoers(5) https://man7.org/linux/man-pages/man5/sudoers.5.html"
disc /etc/sudoers.d tactic_discovery_sudoers
echo "# DET-122 Password policy, Red Hat family — T1201"
src https://attack.mitre.org/techniques/T1201/
src "authselect(8) https://www.mankier.com/8/authselect (the files that /etc/pam.d/system-auth links to)"
disc /etc/authselect/system-auth tactic_discovery_policy
[ -L /etc/pam.d/system-auth ] || disc /etc/pam.d/system-auth tactic_discovery_policy
echo "# DET-124 Saved Wi-Fi networks — T1016.002"
src https://attack.mitre.org/techniques/T1016/002/
src "NetworkManager nm-settings-keyfile(5) https://manpages.debian.org/bookworm/network-manager/nm-settings-keyfile.5.en.html"
disc /etc/NetworkManager/system-connections tactic_discovery_wifi
disc /etc/wpa_supplicant tactic_discovery_wifi
echo "# DET-125 Browser profiles — T1217 ; DET-126 shell histories — T1552.003, T1497.002 (the files of each user: below)"
src https://attack.mitre.org/techniques/T1217/
src https://attack.mitre.org/techniques/T1552/003/
src https://attack.mitre.org/techniques/T1497/002/
echo "# root (/root)"
discs /root

echo; echo "# ---- Collection (ATT&CK v20.1: TA0009)"
echo "# DET-151 Files of a database — T1213.006 ; DET-152 of a Git or wiki server — T1213: opened by anyone but the service"
src https://attack.mitre.org/techniques/T1213/006/
src https://attack.mitre.org/techniques/T1213/
src "data directories: MySQL https://dev.mysql.com/doc/refman/8.4/en/data-directory.html ; PostgreSQL https://www.postgresql.org/docs/current/storage-file-layout.html"
src "MongoDB https://www.mongodb.com/docs/manual/reference/configuration-options/ (storage.dbPath) ; Gitea https://docs.gitea.com/administration/config-cheat-sheet"
src "audit.rules(7) https://man7.org/linux/man-pages/man7/audit.rules.7.html (dir, uid, auid)"
for p in mysql mariadb postgresql pgsql mongodb mongo redis valkey elasticsearch opensearch couchdb cassandra influxdb clickhouse neo4j; do
  own "/var/lib/$p" tactic_collection_database; done
for p in /var/lib/gitea /var/lib/forgejo /var/opt/gitlab/git-data /var/lib/gitolite /var/lib/gitolite3 /srv/git /var/lib/mediawiki /var/atlassian; do
  own "$p" tactic_collection_repository; done
echo "# DET-153 Mailboxes — T1114 ; DET-154 Mail forwarding — T1114.003 (the files of each user: below)"
src https://attack.mitre.org/techniques/T1114/
src https://attack.mitre.org/techniques/T1114/003/
src "aliases(5) https://man7.org/linux/man-pages/man5/aliases.5.html ; Postfix local(8) (.forward) https://www.postfix.org/local.8.html ; Sieve RFC 5228 https://www.rfc-editor.org/rfc/rfc5228"
src "Dovecot mail location https://doc.dovecot.org/main/core/config/mail_location.html ; FHS /var/mail https://refspecs.linuxfoundation.org/FHS_3.0/fhs/ch05s11.html"
for p in /var/mail /var/spool/mail /var/vmail /var/spool/imap; do [ -d "$p" ] && [ ! -L "$p" ] && disc "$p" tactic_collection_mail; done
for p in /etc/aliases /etc/procmailrc /etc/postfix/ /etc/exim4/ /etc/exim/ /etc/mail/ /etc/dovecot/; do w "$p" tactic_collection_mail_forward; done
echo "# DET-155 Names sent elsewhere — T1557: hosts(5), resolv.conf(5) and the file it points to"
src https://attack.mitre.org/techniques/T1557/
src https://attack.mitre.org/detectionstrategies/DET0296/
src "hosts(5) https://man7.org/linux/man-pages/man5/hosts.5.html ; resolv.conf(5) https://man7.org/linux/man-pages/man5/resolv.conf.5.html"
w /etc/hosts tactic_collection_name_resolution
w /etc/resolv.conf tactic_collection_name_resolution
if [ -L /etc/resolv.conf ]; then p=$(readlink -f /etc/resolv.conf); case "$p" in /*) [ -f "$p" ] && w "$p" tactic_collection_name_resolution ;; esac; fi
echo "# root (/root)"
mails /root

echo; echo "# ---- Stealth (ATT&CK v20.1: TA0005)"
echo "# DET-177 List of the hosts connected to — T1070.007"
src https://attack.mitre.org/techniques/T1070/007/
src "sshd(8), SSH_KNOWN_HOSTS https://man7.org/linux/man-pages/man8/sshd.8.html ; ssh_config(5) UpdateHostKeys (ssh rewrites the file) https://man7.org/linux/man-pages/man5/ssh_config.5.html"
src "NetworkManager(8), /var/lib/NetworkManager https://networkmanager.dev/docs/api/latest/NetworkManager.html ; audit.rules(7) (exe) https://man7.org/linux/man-pages/man7/audit.rules.7.html"
conns /root/.ssh/known_hosts /usr/bin/ssh
conns /etc/ssh/ssh_known_hosts /usr/bin/ssh
[ -d /var/lib/NetworkManager ] && conns /var/lib/NetworkManager /usr/sbin/NetworkManager
echo "# DET-178 Mail deleted — T1070.008 (the mailboxes of each user: below)"
src https://attack.mitre.org/techniques/T1070/008/
src "FHS /var/mail https://refspecs.linuxfoundation.org/FHS_3.0/fhs/ch05s11.html ; open(2) O_TRUNC https://man7.org/linux/man-pages/man2/open.2.html"
for p in /var/mail /var/spool/mail /var/vmail /var/spool/imap /root/Maildir /root/Mail /root/mail; do mailbox "$p"; done
echo "# DET-179 Code of an Electron application changed — T1218.015"
src https://attack.mitre.org/techniques/T1218/015/
src "ASAR archives https://www.electronjs.org/docs/latest/tutorial/asar-archives ; dpkg(1) https://man7.org/linux/man-pages/man1/dpkg.1.html"
for p in /opt/*/resources/app.asar /opt/*/*/resources/app.asar /usr/lib/*/resources/app.asar /usr/share/*/resources/app.asar; do
  case "$p" in *'*'*|*[!A-Za-z0-9/._@+-]*) continue ;; esac
  [ -f "$p" ] && for a in b64 b32; do echo "-a always,exit -F arch=$a -F path=$p -F perm=wa -F exe!=/usr/bin/dpkg -k tactic_evasion_electron"; done
done
echo "# DET-172 Firmware files that the kernel loads into devices, and variables of the system's firmware — T1542.002"
src https://attack.mitre.org/techniques/T1542/002/
src "firmware search path https://docs.kernel.org/driver-api/firmware/fw_search_path.html ; efivarfs https://docs.kernel.org/filesystems/efivarfs.html"
for p in /usr/lib/firmware /lib/firmware; do
  [ -d "$p" ] && [ ! -L "$p" ] && [ ! -L "${p%/firmware}" ] && for a in b64 b32; do echo "-a always,exit -F arch=$a -F dir=$p -F perm=wa -F exe!=/usr/bin/dpkg -k tactic_evasion_firmware"; done
done
[ -d /sys/firmware/efi/efivars ] && for a in b64 b32; do echo "-a always,exit -F arch=$a -F dir=/sys/firmware/efi/efivars -F perm=wa -k tactic_evasion_firmware"; done

echo; echo "# ---- Containers, pods and their engines (docs/container-roadmap.md)"
echo "# DET-102 Container runtime sockets — T1611: who can write to one starts a container with the host's disk"
src https://attack.mitre.org/techniques/T1611/
src "Docker daemon attack surface https://docs.docker.com/engine/security/ ; containerd https://github.com/containerd/containerd/blob/main/docs/ops.md"
src "Docker's own containerd https://github.com/moby/moby/blob/master/daemon/command/daemon.go ; the ones Kubernetes uses https://kubernetes.io/docs/setup/production-environment/container-runtimes/"
src "k3s and RKE2 https://github.com/k3s-io/k3s/blob/master/pkg/agent/config/config_linux.go ; k0s https://github.com/k0sproject/k0s/blob/main/pkg/component/worker/containerd/utils_other.go"
src "MicroK8s https://github.com/canonical/microk8s/blob/master/microk8s-resources/default-args/containerd ; Podman https://docs.podman.io/en/latest/markdown/podman-system-service.1.html"
src "BuildKit https://github.com/moby/buildkit/blob/master/util/appdefaults/appdefaults_linux.go ; Incus https://linuxcontainers.org/incus/docs/main/explanation/security/"
src "LXD https://github.com/canonical/lxd/blob/main/client/connection.go"
src "NRI of containerd and CRI-O: a plugin gives containers hooks, programs that run with the engine's rights https://github.com/containerd/containerd/blob/main/docs/NRI.md"
src "https://github.com/containerd/nri#security-considerations"
src "connect(2) https://man7.org/linux/man-pages/man2/connect.2.html ; unix(7) https://man7.org/linux/man-pages/man7/unix.7.html"
for k in /run/docker.sock /run/docker/containerd/containerd.sock /run/containerd/containerd.sock /run/k3s/containerd/containerd.sock /run/k3s/cri-dockerd/cri-dockerd.sock \
         /run/k0s/containerd.sock /var/snap/microk8s/common/run/containerd.sock /run/crio/crio.sock /run/podman/podman.sock /run/buildkit/buildkitd.sock /run/nri/nri.sock \
         /run/snap.docker/containerd/containerd.sock /run/incus/unix.socket /var/lib/incus/unix.socket /var/lib/lxd/unix.socket /var/snap/lxd/common/lxd/unix.socket; do sock "$k"; done
[ -S /run/cri-dockerd.sock ] && sock /run/cri-dockerd.sock
echo "# DET-194 Files from which containers are started without being asked for — T1543.005, T1610: static pods of the kubelet, manifests that k3s, RKE2 and k0s"
echo "# put into the cluster, quadlets of Podman (the directories in /run, which are empty after a restart, are not watched). Before DET-195: the first rule that fits counts"
src https://attack.mitre.org/techniques/T1543/005/
src https://attack.mitre.org/techniques/T1610/
src "static pods https://kubernetes.io/docs/tasks/configure-pod-container/static-pod/ ; k3s https://docs.k3s.io/installation/packaged-components ; RKE2 https://docs.rke2.io/advanced"
src "k0s https://docs.k0sproject.io/stable/manifests/ ; podman-systemd.unit(5) https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html"
for p in /etc/kubernetes/manifests /var/lib/rancher/k3s/server/manifests /var/lib/rancher/k3s/agent/pod-manifests /var/lib/rancher/rke2/server/manifests /var/lib/rancher/rke2/agent/pod-manifests \
         /var/lib/k0s/manifests /etc/containers/systemd /usr/share/containers/systemd; do w "$p/" tactic_persistence_container_manifest; done
echo "# DET-195 Configuration of the engines and the kubelet, and the programs that they start as root: runtimes, hooks, plugins for networks, volumes and passwords — T1543.005"
src https://attack.mitre.org/techniques/T1543/005/
src "dockerd(8) (daemon.json) https://docs.docker.com/reference/cli/dockerd/ ; containerd https://github.com/containerd/containerd/blob/main/docs/man/containerd-config.toml.5.md"
src "containerd looks for its runtimes in /opt/containerd first https://github.com/containerd/containerd/blob/main/plugins/services/opt/service.go ; Docker as a snap https://github.com/canonical/docker-snap"
src "CRI-O https://github.com/cri-o/cri-o/blob/main/docs/crio.conf.d.5.md ; containers.conf(5) https://github.com/containers/common/blob/main/docs/containers.conf.5.md"
src "hooks https://github.com/containers/common/blob/main/pkg/hooks/docs/oci-hooks.5.md ; CNI https://www.cni.dev/docs/spec/ ; NRI https://github.com/containerd/nri ; CDI https://github.com/cncf-tags/container-device-interface"
src "where Podman looks for the programs of its networks https://github.com/containers/common/blob/main/pkg/config/default.go , https://github.com/containers/common/blob/main/pkg/config/config_linux.go"
src "kubelet https://kubernetes.io/docs/tasks/administer-cluster/kubelet-config-file/ ; FlexVolume https://github.com/kubernetes/kubernetes/blob/master/pkg/volume/flexvolume/probe.go"
src "programs that give the kubelet passwords for images https://kubernetes.io/docs/tasks/administer-cluster/kubelet-credential-provider/ , for k3s and RKE2 https://github.com/k3s-io/k3s/blob/main/pkg/cli/cmds/agent.go"
src "k3s https://docs.k3s.io/installation/configuration , https://docs.k3s.io/advanced (containerd), https://github.com/k3s-io/k3s/blob/main/cmd/k3s/main.go (data) ; k0s https://docs.k0sproject.io/stable/configuration/"
k=tactic_persistence_container_service
for p in /etc/docker /etc/containerd /etc/crio /etc/containers /usr/share/containers /etc/cni/net.d /opt/cni/bin /usr/lib/cni /usr/libexec/cni /usr/libexec/podman /usr/lib/podman /etc/kubernetes /etc/rancher /etc/k0s \
         /var/lib/k0s/bin /var/snap/microk8s/current/args /var/snap/docker/current/config; do w "$p/" $k; done
for p in /var/lib/kubelet/config.yaml /var/lib/kubelet/kubeadm-flags.env /etc/default/kubelet /etc/sysconfig/kubelet /etc/default/docker /etc/sysconfig/docker; do
  [ -e "$p" ] && w "$p" $k; done
echo "# Where they look by themselves although it is usually not there: whoever makes it there has a program started as root. The first part that is missing is watched"
have containerd /usr/local/bin/containerd && for p in /opt/containerd/bin /opt/containerd/lib; do wp "$p" $k; done
have containerd /usr/local/bin/containerd crio /var/lib/rancher /var/lib/k0s && for p in /opt/nri/plugins /etc/nri/conf.d; do wp "$p" $k; done
have containerd /usr/local/bin/containerd crio podman dockerd /var/lib/rancher /var/lib/k0s && wp /etc/cdi $k
for d in /var/lib/rancher/k3s /var/lib/rancher/rke2; do
  [ -d "$d" ] || continue
  for f in data agent/containerd/bin agent/containerd/lib agent/etc/containerd agent/etc/cni agent/etc/kubelet.conf.d; do wp "$d/$f" $k; done
  wp /var/lib/rancher/credentialprovider $k
done
[ -d /var/lib/kubelet ] && wp /usr/libexec/kubernetes/kubelet-plugins/volume/exec $k
[ -d /var/lib/rancher/rke2 ] && wp /var/lib/kubelet/volumeplugins $k
have podman && for p in /usr/local/libexec/podman /usr/local/lib/podman /usr/local/libexec/cni /usr/local/lib/cni; do wp "$p" $k; done
echo "# DET-024 The output of the containers of Docker deleted by another program than dockerd — T1685.006 (that of pods is below /var/log: module 35)"
src https://attack.mitre.org/techniques/T1685/006/
src "json-file https://docs.docker.com/engine/logging/drivers/json-file/ ; audit.rules(7) (exe) https://man7.org/linux/man-pages/man7/audit.rules.7.html"
# with "userns-remap" they are in a directory that is called by the numbers of the user and group: https://docs.docker.com/engine/security/userns-remap/
root=$(opt "--data-root --graph -g"); conf=$(opt --config-file)
[ -n "$root" ] || root=$(sed -n 's/.*"data-root"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${conf:-/etc/docker/daemon.json}" 2>/dev/null | head -1)
root=${root:-/var/lib/docker}
dockerd=$(readlink -f "$(command -v dockerd 2>/dev/null || echo /usr/bin/dockerd)")
for p in "$root" "$root"/[0-9]*.[0-9]*; do logs "$p/containers" "$dockerd"; done
logs /var/snap/docker/common/var-lib-docker/containers
echo "# DET-024 The audit log of an API server that keeps it elsewhere — T1685.006: by whom, for the container watcher tells only that it was cut or taken away (DET-214)"
src "k3s https://docs.k3s.io/security/hardening-guide ; RKE2 https://docs.rke2.io/security/hardening_guide ; MicroK8s: the place that deploy.sh --kube-audit proposes"
for p in /var/lib/rancher/k3s/server/logs /var/lib/rancher/rke2/server/logs /var/snap/microk8s/common/var/log; do logs "$p"; done

echo; echo "# Per-user files: accounts with a login shell and an existing home (root is in modules 26/30/31)."
echo "# DET-043 shell rc — T1546.004; DET-044 SSH — T1098.004; DET-033 user units — T1543.002;"
echo "# DET-039 autostart — T1547.013; DET-048 user D-Bus services; DET-046 user site-packages — T1546.018; DET-194 quadlets — T1543.005;"
echo "# DET-060 shell and program history tampering — T1070.003 / T1690. Sources as in modules 26 and 31 and above:"
src "bash(1) https://man7.org/linux/man-pages/man1/bash.1.html ; sshd_config(5) https://man7.org/linux/man-pages/man5/sshd_config.5.html"
src "T1546.004 https://attack.mitre.org/techniques/T1546/004/ ; T1070.003 https://attack.mitre.org/techniques/T1070/003/"
uid_min=$(awk '$1=="UID_MIN"{print $2}' /etc/login.defs 2>/dev/null); uid_min=${uid_min:-1000}
awk -F: -v m="$uid_min" '$3>=m && $3<65534 && $7 !~ /(nologin|false)$/ {print $1":"$6}' /etc/passwd |
while IFS=: read -r user home; do
  case "$home" in ""|/|/nonexistent) continue ;; esac
  [ -d "$home" ] || continue
  echo "# user $user ($home)"
  for f in .bashrc .profile .bash_profile .bash_login .bash_logout .zshrc .zprofile .zshenv .zlogin .zlogout .pam_environment; do
    w "$home/$f" tactic_persistence_shell; done
  if [ -d "$home/.ssh" ]; then
    for f in authorized_keys authorized_keys2 rc environment; do w "$home/.ssh/$f" tactic_persistence_ssh; done
  else wp "$home/.ssh" tactic_persistence_ssh; fi
  for p in .config/systemd/user .local/share/systemd/user; do wp "$home/$p" tactic_persistence_systemd; done
  [ -x /usr/bin/podman ] && wp "$home/.config/containers/systemd" tactic_persistence_container_manifest
  wp "$home/.config/autostart" tactic_persistence_autostart
  wp "$home/.local/share/dbus-1/services" tactic_persistence_dbus
  for p in "$home"/.local/lib/python3*/site-packages; do [ -d "$p" ] && w "$p/" tactic_persistence_python; done
  for f in .bash_history .zsh_history .python_history .mysql_history .psql_history .node_repl_history \
           .rediscli_history .lesshst .local/state/lesshst .local/share/fish/fish_history; do hist "$home/$f"; done
  creds "$home"
  discs "$home"
  mails "$home"
  conns "$home/.ssh/known_hosts" /usr/bin/ssh
  for p in Maildir Mail mail; do mailbox "$home/$p"; done
done
echo "# DET-060 root's fish and less histories (module 26 has root's other history files; these directories may not exist)"
hist /root/.local/share/fish/fish_history
hist /root/.local/state/lesshst
return 0
}

# Several user paths can collapse to the same missing ancestor: keep the first watch per path
dedup() { awk '/^-w / { if (seen[$2]++) next } { print }'; }

if [ "${1:-}" = "--apply" ]; then
  [ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
  tmp=$(mktemp); gen | dedup > "$tmp"; install -m 0640 "$tmp" "$OUT"
  sockdirs "$OUT" > "$tmp"
  if [ -s "$tmp" ]; then
    { echo "# Written by auditd-modular (scripts/gen-host-rules.sh): the rules on the sockets of container engines need these directories when the host starts"; cat "$tmp"; } > "$tmp.d"
    install -m 0644 "$tmp.d" "$SOCKDIRS"
  else rm -f "$SOCKDIRS"; fi
  rm -f "$tmp" "$tmp.d"
  echo "wrote $OUT ($(grep -c '^-' "$OUT") rules). Load: augenrules --load (or reboot if enabled 2)."
else
  gen | dedup
fi
