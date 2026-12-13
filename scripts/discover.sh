#!/bin/sh
# Host discovery before deployment (docs/operations.md). Read-only: changes nothing on the host.
# Usage (from Windows): .\scripts\remote.ps1 -TargetHost <host> -Script scripts/discover.sh > reports\phase1-<host>.txt
# Usage (from a Unix shell): ssh <host> 'sh -s' < scripts/discover.sh > reports/phase1-<host>.txt

section() { printf '\n===== %s =====\n' "$1"; }

section "1. OS / kernel / arch"
cat /etc/os-release 2>/dev/null
uname -r; uname -m
getconf PAGESIZE 2>/dev/null
section "1b. Kernel HZ"
grep -E '^CONFIG_HZ(_[0-9]+)?=' "/boot/config-$(uname -r)" 2>/dev/null || zcat /proc/config.gz 2>/dev/null | grep -E '^CONFIG_HZ='

section "2. auditd version / packages / plugin dirs"
command -v auditd auditctl augenrules 2>/dev/null
auditctl -v 2>/dev/null
dpkg -l 2>/dev/null | grep -Ei 'audit' || rpm -qa 2>/dev/null | grep -i audit
ls -ld /etc/audit /etc/audit/plugins.d /etc/audit/rules.d /etc/audisp/plugins.d 2>/dev/null
systemctl is-active auditd 2>/dev/null; systemctl is-enabled auditd 2>/dev/null
systemctl show auditd -p RefuseManualStop 2>/dev/null
auditctl -s 2>/dev/null
auditctl -l 2>/dev/null | head -n 50
ls -la /etc/audit/rules.d/ 2>/dev/null
grep -Ev '^\s*(#|$)' /etc/audit/auditd.conf 2>/dev/null

section "3. UID_MIN"
grep -E '^\s*UID_(MIN|MAX)' /etc/login.defs

section "4. nsswitch (LDAP/SSSD?)"
grep -E '^(passwd|group|shadow):' /etc/nsswitch.conf
systemctl is-active sssd nscd 2>/dev/null

section "5. SELinux / AppArmor"
command -v getenforce >/dev/null && getenforce
command -v aa-status >/dev/null && aa-status --enabled 2>/dev/null && echo "AppArmor enabled"
cat /sys/module/apparmor/parameters/enabled 2>/dev/null

section "6. Real paths of shells and tools"
readlink -f /bin/sh /bin/bash /bin/dash /usr/bin/sh /usr/bin/bash /usr/bin/curl /usr/bin/wget /usr/bin/python3 2>/dev/null
ls -ld /bin /sbin /lib 2>/dev/null

section "6b. Listening services"
ss -tulpn 2>/dev/null | head -n 60

section "6c. Running executables (unique)"
ps -eo user,exe --no-headers 2>/dev/null | awk '{print $1, $2}' | sort -u | head -n 120
for p in /proc/[0-9]*; do readlink "$p/exe" 2>/dev/null; done | sort | uniq -c | sort -rn | head -n 60

section "6d. Service binaries of interest"
for b in nginx apache2 httpd php-fpm java node mysqld mariadbd postgres sshd cron crond dockerd containerd tomcat; do
  p=$(command -v "$b" 2>/dev/null); [ -n "$p" ] && echo "$b -> $(readlink -f "$p")"
done
systemctl list-units --type=service --state=running --no-pager --no-legend 2>/dev/null | awk '{print $1}'

section "6e. Block devices"
lsblk -dno NAME,TYPE,SIZE 2>/dev/null
ls -l /dev/mem /dev/kmem 2>/dev/null

section "7. io_uring usage / headers"
grep -l io_uring /proc/[0-9]*/fdinfo/* 2>/dev/null | head -n 5
cat /proc/sys/kernel/io_uring_disabled 2>/dev/null

section "7b. Constants from headers (if installed)"
for f in /usr/include/linux/sched.h; do [ -f "$f" ] && grep -E 'define (CLONE_VM|CLONE_THREAD)\b' "$f"; done
grep -rhE 'define\s+(AF_INET|AF_INET6|AF_PACKET|PF_INET|PF_INET6|PF_PACKET)\s' /usr/include/*/bits/socket.h /usr/include/bits/socket.h 2>/dev/null
grep -rhE 'SOCK_RAW\s*=' /usr/include/*/bits/socket_type.h /usr/include/bits/socket_type.h 2>/dev/null

section "8. Syscall table names known to auditd"
for s in fork vfork clone clone3 execveat io_uring_setup move_mount fchmodat2 memfd_create bpf process_vm_writev renameat2 utime utimes futimesat mknod setresuid; do
  printf '%s=' "$s"; ausyscall x86_64 "$s" 2>/dev/null || ausyscall "$s" 2>/dev/null || echo "unknown"
done

section "9. Resources"
nproc; free -m; df -h / /var /var/log 2>/dev/null
mount | grep -E ' /(tmp|var/tmp|dev/shm) '

section "10. Containers"
command -v docker podman kubectl crictl 2>/dev/null
