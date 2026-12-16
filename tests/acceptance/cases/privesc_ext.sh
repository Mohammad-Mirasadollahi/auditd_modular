# shellcheck shell=sh
# Tests 54-57: privilege escalation (modules 04 and 34).
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
# ---- Privilege escalation (modules 04 and 34). Calls run as nobody where they fail with EPERM.
# Setuid-root exec by a non-root user: su prints its help and exits; nothing is changed
t54() { command -v setpriv >/dev/null && [ -u /usr/bin/su ] || { echo "SKIP  #54 no setpriv or setuid su"; return; }
        setpriv --reuid=65534 --regid=65534 --clear-groups /usr/bin/su --help "$TAG-t54" </dev/null >/dev/null 2>&1
        check 54 DET-068 tactic_privesc_exec "$TAG-t54"; }
# SUID and SGID bits on our own empty temp file, then removed with the file
t55() { f="/var/tmp/$TAG-t55"; : > "$f"; chmod u+s "$f"; chmod g+s "$f"; rm -f "$f"
        check 55 DET-069 tactic_privesc_suid "$TAG-t55"; }
# userfaultfd, AF_ALG socket, kexec_load and chroot as nobody: all fail with EPERM (or succeed harmlessly)
t56() { command -v setpriv >/dev/null || { echo "SKIP  #56 no setpriv"; return; }
        nb() { setpriv --reuid=65534 --regid=65534 --clear-groups python3 -I -c "# $1
import ctypes, socket
l = ctypes.CDLL(None, use_errno=True)
$2"; }
        nb "$TAG-t56a" "l.syscall(323, 0)"
        nb "$TAG-t56b" "
try: socket.socket(38, socket.SOCK_SEQPACKET, 0).close()
except OSError: pass"
        nb "$TAG-t56c" "l.syscall(246, 0, 0, 0, 0)"
        nb "$TAG-t56d" "l.syscall(161, b'/')"
        check 56 DET-070 tactic_privesc_exploit "$TAG-t56a"
        check 56 DET-071 tactic_privesc_exploit "$TAG-t56b"
        check 56 DET-072 tactic_privesc_kexec "$TAG-t56c"
        check 56 DET-073 tactic_privesc_namespace "$TAG-t56d"; }
# Privilege configuration files opened for append and closed unchanged
t57() { for f in /etc/sudo.conf /etc/security/capability.conf /etc/nsswitch.conf /etc/subuid; do
          [ -f "$f" ] && pysys "$TAG-t57" "open('$f', 'a').close()"; done
        [ -f /etc/sudo.conf ] && check 57 DET-074 tactic_privesc_sudo "$TAG-t57"
        [ -f /etc/security/capability.conf ] && check 57 DET-075 tactic_privesc_capability "$TAG-t57"
        [ -f /etc/nsswitch.conf ] && check 57 DET-017 tactic_persistence_ldpreload "$TAG-t57"
        [ -f /etc/subuid ] && check 57 DET-020 tactic_persistence_account "$TAG-t57"; }
