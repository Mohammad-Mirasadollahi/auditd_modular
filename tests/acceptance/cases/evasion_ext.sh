# shellcheck shell=sh
# Tests 43-53: modules 05/26/45 and the generated evasion rules (DET-054..DET-067).
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
# ---- Modules 05/26/45 and generated evasion rules (DET-054..DET-067)
# Exec of our own script in /tmp and /dev/shm (DET-054)
t43() { for d in /tmp /dev/shm; do f="$d/$TAG-t43$(basename $d)"; printf '#!/bin/sh\n:\n' > "$f"; chmod 700 "$f"; "$f"; rm -f "$f"
          check 43 DET-054 tactic_execution_tmp "$TAG-t43$(basename $d)"; done; }
# CA store, sysctl.d, journald drop-in dir (dot-files: update-ca-certificates reads *.crt, sysctl *.conf)
t44() { tt /usr/local/share/ca-certificates t44a 44 DET-055 tactic_evasion_root_cert
        tt /etc/sysctl.d t44b 44 DET-058 tactic_evasion_sysctl
        j=/etc/systemd/journald.conf.d; if [ -d "$j" ]; then tt "$j" t44c 44 DET-059 tactic_evasion_log_config
        else mkdir "$j"; rmdir "$j"; check 44 DET-059 tactic_evasion_log_config "journald.conf.d"; fi; }
# Hard link to root's history file (old path = history file), then the link is removed; history is untouched
t45() { h=/root/.bash_history; [ -f "$h" ] || { echo "SKIP  #45 no $h"; return; }
        ln "$h" "/root/.$TAG-t45"; rm -f "/root/.$TAG-t45"; check 45 DET-060 tactic_evasion_history "$TAG-t45"; }
# chown to the current owner, and FS_IOC_SETFLAGS with the file's current flags, on our own temp file
t46() { f="/var/tmp/$TAG-t46"; : > "$f"
        pysys "$TAG-t46a" "os.chown('$f', os.getuid(), os.getgid())"
        pysys "$TAG-t46b" "
import fcntl, array
fd = os.open('$f', os.O_RDONLY); a = array.array('l', [0])
try:
    fcntl.ioctl(fd, 0x80086601, a); fcntl.ioctl(fd, 0x40086602, a)
except OSError: pass
os.close(fd)"; rm -f "$f"
        check 46 DET-062 tactic_evasion_perm "$TAG-t46a"; check 46 DET-063 tactic_evasion_immutable "$TAG-t46b"; }
# Socket filter options with invalid arguments on our own UDP socket (fail with EINVAL/EBADF, still recorded)
t47() { pysys "$TAG-t47" "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for opt, val in ((26, bytes(16)), (50, (-1).to_bytes(4, 'little', signed=True))):
    try: s.setsockopt(socket.SOL_SOCKET, opt, val)
    except OSError: pass
s.close()"; check 47 DET-064 tactic_evasion_socket_filter "$TAG-t47"; }
# SYSLOG_ACTION_CLEAR as nobody: fails with EPERM, so the ring buffer is not cleared, but the call is recorded
t48() { command -v setpriv >/dev/null || { echo "SKIP  #48 no setpriv"; return; }
        setpriv --reuid=65534 --regid=65534 --clear-groups python3 -I -c "# $TAG-t48
import ctypes; ctypes.CDLL(None).syscall(103, 5, None, 0)"
        check 48 DET-065 tactic_evasion_log_wipe "$TAG-t48"; }
t49() { pysys "$TAG-t49" "libc.prctl(15, b'acc-t49', 0, 0, 0)"; check 49 DET-066 tactic_evasion_proc_name "$TAG-t49"; }
t50() { pysys "$TAG-t50" "os.close(os.open('/var/tmp', os.O_TMPFILE | os.O_WRONLY, 0o600))"
        check 50 DET-067 tactic_evasion_fileless "$TAG-t50"; }
# Generated rules (32): firewall, AppArmor, rsyslog (dot-files: ufw, apparmor and rsyslog ignore them)
t51() { [ -d /etc/ufw ] && tt /etc/ufw t51a 51 DET-056 tactic_evasion_firewall
        [ -d /etc/apparmor.d ] && tt /etc/apparmor.d t51b 51 DET-057 tactic_evasion_mac
        [ -d /etc/rsyslog.d ] && tt /etc/rsyslog.d t51c 51 DET-059 tactic_evasion_log_config
        # Reload an already loaded profile unchanged: writes .replace in apparmorfs
        p=/etc/apparmor.d/lsb_release
        if command -v apparmor_parser >/dev/null && [ -f "$p" ] && [ -e /sys/kernel/security/apparmor/.replace ]; then
          sh -c "apparmor_parser -r $p; : $TAG-t51d"; check 51 DET-057 tactic_evasion_mac "apparmor_parser"; fi; }
# Firewall change itself: kernel NETFILTER_CFG record (no key) for an empty test table, then the table is deleted
t52() { command -v nft >/dev/null || { echo "SKIP  #52 no nft"; return; }
        tb="acc${TAG#acc}"; tb=$(echo "$tb" | cut -c1-24)
        nft add table inet "$tb" && nft delete table inet "$tb"
        pf=$(mktemp); echo "$tb" > "$pf"
        if new_lines | grep -F '"NETFILTER_CFG"' | grep -qF -f "$pf"; then echo "PASS  #52 DET-056 NETFILTER_CFG"; PASS=$((PASS + 1))
        else echo "FAIL  #52 DET-056 NETFILTER_CFG for table $tb"; FAIL=$((FAIL + 1)); fi; rm -f "$pf"; }
# Exported history variable is captured by Laurel execve-env (DET-060 / T1690)
t53() { HISTFILE="/dev/null-$TAG-t53" /bin/sleep 0.5; check 53 DET-060 tactic_execution "null-$TAG-t53"; }
