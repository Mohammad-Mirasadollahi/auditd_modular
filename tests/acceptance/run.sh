#!/bin/sh
# Acceptance tests (docs/operations.md). Run ON the server as root from an SSH session (auid must be set).
# Each test runs a harmless command tagged with a unique marker, then searches Laurel's output for it.
# Matching JSON lines are saved under captures/ for the detection registry.
#
# Usage: sh tests/acceptance/run.sh [test numbers...]   (default: the core tests 1-9; all: $(seq 1 76))
# Exit status: 0 when no test failed, 1 otherwise.
set -u

LOG=/var/log/laurel/audit.log
REPO=$(cd "$(dirname "$0")/../.." && pwd)
CAP="$REPO/captures"; mkdir -p "$CAP"
TAG="acc$(date +%s)$$"
PASS=0; FAIL=0
LOST0=$(auditctl -s | awk '$1=="lost"{print $2}')

[ -f "$LOG" ] || { echo "no $LOG - is Laurel running?" >&2; exit 1; }
# Fresh capture files for the tests in this run
for n in ${*:-1 2 3 4 5 6 7 8 9}; do rm -f "$CAP"/DET-*-test"$n".json; done
start_line=$(wc -l < "$LOG")

start_ino=$(stat -c %i "$LOG")
# Laurel rotates audit.log (audit.log -> audit.log.1 -> ...); a long run crosses rotations (found in the lab)
# Laurel's log is in RAM and rotates at 16 MB (docs/design.md, "Log storage"): a run crosses several rotations.
# Lines since the start: the rest of the start file (now audit.log.N), then audit.log.(N-1) ... audit.log.
new_lines() { sleep 3
  n=0; while [ -f "$(gen $n)" ] && [ "$(stat -c %i "$(gen $n)")" != "$start_ino" ]; do n=$((n + 1)); done
  if [ ! -f "$(gen $n)" ]; then
    echo "WARN  the start file was rotated away; checking the files left" >&2
    n=$((n - 1)); while [ $n -ge 0 ]; do cat "$(gen $n)"; n=$((n - 1)); done; return
  fi
  tail -n +"$((start_line + 1))" "$(gen $n)"; n=$((n - 1))
  while [ $n -ge 0 ]; do cat "$(gen $n)"; n=$((n - 1)); done; }
gen() { if [ "$1" -eq 0 ]; then echo "$LOG"; else echo "$LOG.$1"; fi; }

# check <test-id> <det-id> <key> <pattern>: pass if a new line contains both key and pattern.
# Patterns are passed to grep through files (-f), so the audited grep command line does not contain
# them and cannot match itself; grep's own events are also excluded.
check() {
  t=$1; det=$2; key=$3; pat=$4
  kf=$(mktemp); pf=$(mktemp)
  printf '"%s"\n' "$key" > "$kf"; printf '%s\n' "$pat" > "$pf"
  # up to 5 tries (new_lines waits 3 s each): after a HUP Laurel reloads its state before it writes again, which took
  # 6 s on the lab after a heavy load (the events were late, not lost)
  i=0; out=""
  while [ -z "$out" ] && [ $i -lt 5 ]; do
    out=$(new_lines | grep -F -f "$kf" | grep -F -f "$pf" | grep -vF '"comm":"grep"'); i=$((i + 1))
  done
  rm -f "$kf" "$pf"
  if [ -n "$out" ]; then
    echo "PASS  #$t $det key=$key"
    # Append: a test may check several keys/patterns; overwriting lost earlier samples
    echo "$out" >> "$CAP/$det-test$t.json"; PASS=$((PASS + 1))
  else
    echo "FAIL  #$t $det key=$key pattern=$pat"; FAIL=$((FAIL + 1))
  fi
}

t1() { bash -c "sh -c 'id >/dev/null; : $TAG-t1'"; check 1 DET-001 tactic_execution "$TAG-t1"
       f="$CAP/DET-001-test1.json"; [ -f "$f" ] && { echo "INFO  #1 parent links:"; grep -o '"SPAWNED_BY":{[^}]*}' "$f" | sed 's/^/        /'; }; }
t2() { sh -c ": $TAG-t2"; check 2 DET-001 tactic_execution "$TAG-t2"
       f="$CAP/DET-001-test2.json"
       if [ -f "$f" ] && grep -q '"LABELS":\[[^]]*"remote_ssh"' "$f"; then echo "PASS  #2 SYSCALL.LABELS contains remote_ssh (inherited from sshd)"
       else echo "FAIL  #2 remote_ssh label not found in SYSCALL.LABELS"; FAIL=$((FAIL + 1)); fi; }
t3() { f=/tmp/$TAG-t3; touch "$f"; touch -t 202001010000 "$f"; rm -f "$f"; check 3 DET-022 tactic_evasion_timestomp "$TAG-t3"; }
t4() { f=/tmp/$TAG-t4; echo x > "$f"; truncate -s 0 "$f"; rm -f "$f"
       check 4 DET-023 tactic_evasion_file_truncate "$TAG-t4"; check 4 DET-023 tactic_evasion_file_delete "$TAG-t4"; }
t5() { python3 -m http.server 18888 --bind 0.0.0.0 >/dev/null 2>&1 & p=$!; sleep 2; kill "$p" 2>/dev/null
       curl -s -m 3 -o /dev/null http://1.1.1.1 || true
       check 5 DET-030 tactic_c2_network_bind 18888; check 5 DET-029 tactic_c2_network_out 1.1.1.1; }
t6() { f=/tmp/$TAG-t6; mkfifo "$f"; rm -f "$f"; check 6 DET-010 tactic_execution_pipe "$TAG-t6"; }
# Laurel reads the environment from the live process (inferred from lab behavior): a process that exits
# within ~1 ms can lose ENV (2/40 misses for /bin/true, 0/40 for sleep 0.2). The test uses a 0.5 s process.
t7() { LD_PRELOAD=/nonexistent-$TAG-t7 /bin/sleep 0.5 2>/dev/null; check 7 DET-001 tactic_execution "nonexistent-$TAG-t7"; }
t8() { pkill -HUP -x auditd; sleep 2
       if [ -f /var/log/laurel/state ]; then echo "PASS  #8 state file present"; PASS=$((PASS + 1))
       else echo "FAIL  #8 no state file"; FAIL=$((FAIL + 1)); fi
       if pgrep -x laurel >/dev/null; then echo "PASS  #8 laurel running after HUP"; PASS=$((PASS + 1))
       else echo "FAIL  #8 laurel not running"; FAIL=$((FAIL + 1)); fi; }
# The kernel counter only resets at boot (and a load test can raise it on purpose): compare with the run's start
t9() { lost=$(auditctl -s | awk '$1=="lost"{print $2}'); en=$(auditctl -s | awk '$1=="enabled"{print $2}')
       echo "INFO  #9 enabled=$en lost=$lost (at start of run: $LOST0)"
       if [ "$lost" = "$LOST0" ]; then echo "PASS  #9 no records lost during this run"; PASS=$((PASS + 1))
       else echo "FAIL  #9 $((lost - LOST0)) records lost during this run"; FAIL=$((FAIL + 1)); fi; }

# ---- Module 20. Syscalls are called with invalid arguments so they fail harmlessly
# (nothing is loaded, traced or created); failed calls are still audited (no success filter).
# Syscall numbers are looked up with ausyscall, not hardcoded. The tag is the FIRST line of the python
# code: the kernel truncates PROCTITLE to 128 bytes, so a tag at the end is cut off (found in testing).
pysys() { # pysys <tag> <python statements using nr(name) and libc>
  python3 -c "# $1
import ctypes, os, subprocess
libc = ctypes.CDLL(None, use_errno=True)
nr = lambda n: int(subprocess.check_output(['ausyscall', 'x86_64', n, '--exact']).split()[0])
$2"
}
t10() { pysys "$TAG-t10" "os.close(os.memfd_create('acc'))"; check 10 DET-003 tactic_evasion_fileless "$TAG-t10"; }
t11() { pysys "$TAG-t11" "libc.syscall(nr('finit_module'), -1, b'', 0); libc.syscall(nr('delete_module'), b'acc_no_such_module', 0)"
        check 11 DET-004 tactic_persistence_rootkit "$TAG-t11"; }
t12() { pysys "$TAG-t12" "libc.syscall(nr('ptrace'), 16, 999999999, 0, 0)"; check 12 DET-005 tactic_evasion_injection "$TAG-t12"; }
t13() { pysys "$TAG-t13" "libc.syscall(nr('bpf'), 9999, 0, 0)"; check 13 DET-006 tactic_evasion_ebpf "$TAG-t13"; }
t14() { f=/etc/laurel/.$TAG-t14; touch "$f"; rm -f "$f"; check 14 DET-007 tactic_evasion_tamper "$TAG-t14"; }

# ---- Module 25. Same approach: invalid arguments or no-op calls.
t15() { pysys "$TAG-t15" "import ctypes as c; libc.syscall(nr('process_vm_readv'), 999999999, None, 0, None, 0, 0)"
        check 15 DET-008 tactic_evasion_mem_access "$TAG-t15"; }
t16() { pysys "$TAG-t16" "libc.syscall(nr('io_uring_setup'), 0, None)"; check 16 DET-009 tactic_evasion_iouring "$TAG-t16"; }
# unshare(0) changes nothing; setns(-1, 0) fails with EBADF
t17() { pysys "$TAG-t17" "libc.syscall(nr('unshare'), 0); libc.syscall(nr('setns'), -1, 0)"
        check 17 DET-011 tactic_privesc_namespace "$TAG-t17"; }
# mount/umount2 on a path that does not exist fail with ENOENT
t18() { pysys "$TAG-t18" "libc.mount(b'none', b'/nonexistent-acc', b'tmpfs', 0, None); libc.umount2(b'/nonexistent-acc', 0)"
        check 18 DET-012 tactic_evasion_mount "$TAG-t18"; }
# Opening the device is enough for the watch; count=0 reads nothing from /dev/mem, 1 sector from the disk
# Opens through python, not a renamed copy of dd/chmod/head: uutils coreutils (Ubuntu 26.04+) is one multicall
# binary that picks the tool from argv[0], so a renamed copy fails with "unknown program" before any syscall.
# The watch records the open even when it fails (EPERM on /dev/mem). Disk: first sd/vd/nvme disk watched in 25.
# The lines a log gained since a mark (inode and line count taken before the test). The enriched log rotates at
# 50 MB, which can happen during a test: then the old file is the .1 generation and the rest is in the new file.
newlines() { # newlines <file> <inode-then> <lines-then>
  if [ "$(stat -c %i "$1")" = "$2" ]; then tail -n +"$(($3 + 1))" "$1"
  elif [ -f "$1.1" ] && [ "$(stat -c %i "$1.1")" = "$2" ]; then tail -n +"$(($3 + 1))" "$1.1"; cat "$1"
  else cat "$1"; fi
}

t19() { d=$(for x in /dev/sda /dev/vda /dev/nvme0n1; do [ -b "$x" ] && { echo "$x"; break; }; done)
        pysys "$TAG-t19" "
for p in ('/dev/mem', '$d'):
    try: os.close(os.open(p, os.O_RDONLY))
    except OSError: pass"
        check 19 DET-013 tactic_cred_raw_mem "$TAG-t19"; check 19 DET-013 tactic_cred_raw_disk "$TAG-t19"; }
# SIGTERM via kill (a1=15) and via tgkill (a2=15) to our own sleep processes
t20() { sleep 30 & p=$!; sh -c "kill -TERM $p; : $TAG-t20a"; wait "$p" 2>/dev/null
        sleep 30 & p=$!; pysys "$TAG-t20b" "libc.syscall(nr('tgkill'), $p, $p, 15)"; wait "$p" 2>/dev/null
        check 20 DET-014 tactic_evasion_kill "$TAG-t20a"; check 20 DET-014 tactic_evasion_kill "$TAG-t20b"; }

# ---- Module 30. Create and immediately remove a dot-file in each watched directory.
# Dot-files without the consumer's suffix are ignored by systemd, cron, ld.so, sshd (Include *.conf),
# PAM and profile.d (*.sh), so nothing is ever loaded. /etc/rc.local and /etc/ld.so.preload are NOT
# touched (creating them could change boot or every process); their watches are covered by the same rule type.
touch_rm() { f="$1/.$TAG-$2"; touch "$f"; rm -f "$f"; }
t21() { touch_rm /etc/systemd/system t21; touch_rm /usr/lib/systemd/system t21u
        check 21 DET-015 tactic_persistence_systemd "$TAG-t21"; check 21 DET-015 tactic_persistence_systemd "$TAG-t21u"; }
t22() { touch_rm /etc/cron.d t22; check 22 DET-016 tactic_persistence_cron "$TAG-t22"; }
t23() { touch_rm /etc/ld.so.conf.d t23; check 23 DET-017 tactic_persistence_ldpreload "$TAG-t23"; }
t24() { touch_rm /etc/ssh/sshd_config.d t24; check 24 DET-018 tactic_persistence_ssh "$TAG-t24"; }
t25() { touch_rm /etc/pam.d t25; check 25 DET-019 tactic_persistence_pam "$TAG-t25"; }
# No-op chmod (same mode) = attribute change on /etc/passwd without changing it; tagged copy of chmod
t26() { pysys "$TAG-t26" "os.chmod('/etc/passwd', os.stat('/etc/passwd').st_mode & 0o7777)"
        check 26 DET-020 tactic_persistence_account "$TAG-t26"; }
t27() { touch_rm /etc/profile.d t27; check 27 DET-021 tactic_persistence_shell "$TAG-t27"; }
# Package manager label: Laurel label-exe sets SYSCALL.LABELS "software_mgmt" on dpkg's exec event
t28() { dpkg --version >/dev/null
        pf=$(mktemp); echo '"exe":"/usr/bin/dpkg"' > "$pf"
        new_lines | grep -F -f "$pf" | grep -vF '"comm":"grep"' | grep -q '"LABELS":\[[^]]*"software_mgmt"' \
          && { echo "PASS  #28 dpkg exec labeled software_mgmt"; PASS=$((PASS + 1)); } \
          || { echo "FAIL  #28 software_mgmt label not seen on dpkg"; FAIL=$((FAIL + 1)); }
        rm -f "$pf"; }

# ---- Module 35. Log wipe: our own test file under /var/log, truncated then deleted.
t29() { f="/var/log/$TAG-t29.log"; echo x > "$f"; truncate -s 0 "$f"; rm -f "$f"
        check 29 DET-024 tactic_evasion_log_wipe "$TAG-t29"
        # must NOT be shadowed by the generic delete rule
        pf=$(mktemp); printf '%s\n' "$TAG-t29" > "$pf"
        if new_lines | grep -F -f "$pf" | grep -vF '"comm":"grep"' | grep -qF '"tactic_evasion_file_delete"'; then
          echo "FAIL  #29 /var/log delete also/instead keyed file_delete"; FAIL=$((FAIL + 1)); fi; rm -f "$pf"; }
# Shell redirect wipe (O_TRUNC open) of our own test file under /var/log
t30() { f="/var/log/$TAG-t30.log"; echo x > "$f"; sh -c ": > $f"; rm -f "$f"
        check 30 DET-024 tactic_evasion_log_wipe "$TAG-t30"; }

# ---- Module 40
# Open /etc/shadow read-only and read 0 bytes, with a tagged copy of head (nothing is printed or stored)
t31() { pysys "$TAG-t31" "os.close(os.open('/etc/shadow', os.O_RDONLY))"
        check 31 DET-025 tactic_cred_access "$TAG-t31"; }
# sudo ignores sudoers.d files whose name contains '.' (sudoers(5)), so a dot-file is never loaded
# An edit by rename (visudo, passwd, useradd replace the file so) and a delete keep the watch key: module 34 sorts
# before module 35 (DET-023), whose rename/unlink rule would otherwise take the key (found in the lab, 2026-12-15)
t32() { touch_rm /etc/sudoers.d t32; check 32 DET-026 tactic_privesc_sudo "$TAG-t32"
        f="/etc/sudoers.d/.$TAG-t32a"; touch "$f"; mv "$f" "/etc/sudoers.d/.$TAG-t32r"; rm -f "/etc/sudoers.d/.$TAG-t32r"
        check 32 DET-026 tactic_privesc_sudo "$TAG-t32r"; }
# SUID bit on our own non-executable temp file via chmod, then via fchmodat2 (452); then deleted
t33() { f="/tmp/$TAG-t33"; : > "$f"; chmod 4644 "$f"
        pysys "$TAG-t33b" "libc.syscall(452, -100, b'$f', 0o644, 0)"; rm -f "$f"
        check 33 DET-027 tactic_privesc_perm "$TAG-t33"; check 33 DET-027 tactic_privesc_perm "$TAG-t33b"; }
# setresuid/setresgid to the current ids (root -> root): no change
t34() { pysys "$TAG-t34" "os.setresgid(0, 0, 0); os.setresuid(0, 0, 0)"; check 34 DET-028 tactic_privesc_uid "$TAG-t34"; }

# ---- Module 50. Raw sockets opened and closed immediately (nothing is received or sent).
# AF_PACKET+SOCK_RAW, and AF_INET+SOCK_RAW|SOCK_CLOEXEC (0x80000) to prove the a1&=3 bit test ignores flags.
t35() { pysys "$TAG-t35" "import socket; socket.socket(17, 3, 0).close(); socket.socket(2, 3 | 0x80000, 1).close()"
        check 35 DET-031 tactic_collection_raw_socket "$TAG-t35"
        pysys "$TAG-t35v6" "import socket; socket.socket(10, 3, 58).close()"
        check 35 DET-031 tactic_collection_raw_socket "$TAG-t35v6"; }

# ---- Modules 31/32 (extended persistence). Dot-files are ignored by every consumer below: systemd and
# run-parts skip hidden files; udev reads *.rules, modprobe.d *.conf, polkit *.rules, D-Bus *.conf,
# grub.d only executable files; PAM loads modules by name; Python reads *.pth. Each file is empty and removed at once.
tt() { touch_rm "$1" "$2"; check "$3" "$4" "$5" "$TAG-$2"; }  # tt <dir> <tag-suffix> <test> <det> <key>
t36() { tt /etc/systemd/user t36a 36 DET-033 tactic_persistence_systemd
        tt /run/systemd/system t36b 36 DET-033 tactic_persistence_systemd
        tt /etc/systemd/system-generators t36c 36 DET-034 tactic_persistence_generator
        tt /usr/lib/systemd/system-generators t36d 36 DET-034 tactic_persistence_generator; }
t37() { tt /etc/init.d t37a 37 DET-035 tactic_persistence_init
        tt /etc/rc2.d t37b 37 DET-035 tactic_persistence_init
        tt /etc/update-motd.d t37c 37 DET-037 tactic_persistence_motd
        tt /etc/udev/rules.d t37d 37 DET-038 tactic_persistence_udev
        tt /etc/modprobe.d t37e 37 DET-042 tactic_persistence_kmod_conf; }
t38() { tt /etc/skel t38a 38 DET-043 tactic_persistence_shell
        tt /etc/grub.d t38b 38 DET-050 tactic_persistence_boot
        tt /etc/initramfs-tools t38c 38 DET-050 tactic_persistence_boot; }
# New file in /usr/local/bin (DET-051); xattr on our own temp file (DET-052, same syscall setcap uses)
t39() { tt /usr/local/bin t39a 39 DET-051 tactic_persistence_binary
        f="/tmp/$TAG-t39b"; : > "$f"; pysys "$TAG-t39b" "os.setxattr('$f', 'user.acc', b'1')"; rm -f "$f"
        check 39 DET-052 tactic_persistence_capability "$TAG-t39b"; }
# Host-generated rules (32): run only after scripts/gen-host-rules.sh --apply and a load/reboot
t40() { tt /etc/apt/apt.conf.d t40a 40 DET-040 tactic_persistence_pkg_hook
        tt /usr/lib/x86_64-linux-gnu/security t40b 40 DET-045 tactic_persistence_pam
        tt /etc/polkit-1/rules.d t40c 40 DET-047 tactic_persistence_polkit
        tt /etc/dbus-1/system.d t40d 40 DET-048 tactic_persistence_dbus
        tt /etc/networkd-dispatcher t40e 40 DET-049 tactic_persistence_netdispatch; }
t41() { p=$(python3 -I -c 'import site; print(site.getsitepackages()[0])'); [ -d "$p" ] || p=/usr/lib/python3/dist-packages
        tt "$p" t41a 41 DET-046 tactic_persistence_python
        tt /etc/xdg/autostart t41b 41 DET-039 tactic_persistence_autostart; }
# Per-user files of the first login user that has a ~/.ssh without authorized_keys2 (never touches existing files)
t42() { u=$(awk -F: '$3>=1000 && $3<65534 && $7 !~ /(nologin|false)$/ {print $6}' /etc/passwd |
          while read -r h; do [ -d "$h/.ssh" ] && [ ! -e "$h/.ssh/authorized_keys2" ] && { echo "$h"; break; }; done)
        if [ -z "$u" ]; then echo "SKIP  #42 no suitable user home"; return; fi
        f="$u/.ssh/authorized_keys2"; sh -c ": > $f; : $TAG-t42"; rm -f "$f"
        check 42 DET-044 tactic_persistence_ssh "authorized_keys2"; }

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
# Native records, no rule: ANOM_ABEND (crash), BPRM_FCAPS (file capabilities on exec), ADD_GROUP (shadow-utils)
nat() { # nat <test> <det> <record> <pattern>
  pf=$(mktemp); printf '%s\n' "$4" > "$pf"; i=0
  # Single-record events (ANOM_ABEND) reach Laurel's log only when the next events arrive: wait up to 10 s
  until new_lines | grep -F "\"$3\"" | grep -qF -f "$pf" || [ $i -ge 10 ]; do sleep 1; i=$((i + 1)); done
  if new_lines | grep -F "\"$3\"" | grep -qF -f "$pf"; then echo "PASS  #$1 $2 $3"; PASS=$((PASS + 1))
  else echo "FAIL  #$1 $2 $3 pattern=$4"; FAIL=$((FAIL + 1)); fi; rm -f "$pf"; }
t58() { pid=$(sh -c 'echo $$; exec python3 -I -c "import ctypes, os, signal
ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)  # PR_SET_DUMPABLE 0: no core file
os.kill(os.getpid(), signal.SIGSEGV)"' 2>/dev/null)
        nat 58 DET-076 ANOM_ABEND "\"pid\":$pid,"
        if command -v setpriv >/dev/null && command -v getcap >/dev/null && getcap /usr/bin/ping 2>/dev/null | grep -q cap_; then
          setpriv --reuid=65534 --regid=65534 --clear-groups /usr/bin/ping -c1 -W1 127.0.0.1 >/dev/null 2>&1
          nat 58 DET-076 BPRM_FCAPS '"exe":"/usr/bin/ping"'
        else echo "SKIP  #58 BPRM_FCAPS (no file capabilities on ping)"; fi
        if command -v groupadd >/dev/null; then g=$(echo "z$TAG" | cut -c1-30); groupadd "$g" && groupdel "$g"
          nat 58 DET-076 ADD_GROUP '"exe":"/usr/sbin/groupadd"'; fi; }
# Exploit environment variables captured by Laurel execve-env
t59() { GLIBC_TUNABLES="glibc.acc=$TAG-t59" GCONV_PATH="/nonexistent-$TAG-t59" /bin/sleep 0.2
        check 59 DET-077 tactic_execution "glibc.acc=$TAG-t59"; check 59 DET-077 tactic_execution "nonexistent-$TAG-t59"; }

# Integrity check (DET-078): a temporary rule must raise ALERT, removing it must return OK (unlocked hosts only)
t60() { ic=/usr/local/sbin/auditd-modular-integrity
        [ -x "$ic" ] || { echo "SKIP  #60 integrity check not installed (deploy.sh --integrity)"; return; }
        [ "$(auditctl -s | awk '$1=="enabled"{print $2}')" = "1" ] || { echo "SKIP  #60 rules locked"; return; }
        "$ic" >/dev/null || { echo "SKIP  #60 baseline does not match before the test"; return; }
        k=$(echo "z$TAG" | cut -c1-30)
        auditctl -a always,exit -F arch=b64 -S acct -k "$k"
        "$ic" >/dev/null; auditctl -d always,exit -F arch=b64 -S acct -k "$k"
        nat 60 DET-078 USER 'auditd-modular-integrity ALERT: changed: kernel-rules'
        "$ic" >/dev/null && { echo "PASS  #60 DET-078 OK after removal"; PASS=$((PASS + 1)); } \
          || { echo "FAIL  #60 DET-078 still ALERT after removal"; FAIL=$((FAIL + 1)); }
        nat 60 DET-078 CONFIG_CHANGE "\"key\":\"$k\""; }

# Command-line enricher: the parent's command line must be added to the child's exec event.
#   a) parent is a logged exec (bash -c that forks)      -> SYSCALL.PPID.ARGV
#   b) parent is a forked subshell without exec          -> SYSCALL.PPID.ARGV, ARGV_SOURCE "proc"
#      (the subshell stays 2 s: /proc is read only while it runs, and Laurel may deliver the event late)
#   c) bash execs its last command without forking       -> SYSCALL.SPAWNED_BY.ARGV (the replaced bash)
# The child's own argv (sleep 0.3n) does not contain the marker, so a match can only come from the enrichment.
t61() { elog=/var/log/auditd-modular/audit.log
        [ -f "$elog" ] || { echo "SKIP  #61 enricher not installed (deploy.sh --enrich)"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/ENRICH-test61.json"
        bash -c ": $TAG-t61a; /bin/sleep 0.31; true"
        bash -c ": $TAG-t61b; ( /bin/sleep 0.32; sleep 2; true )"
        bash -c ": $TAG-t61c; /bin/sleep 0.33"
        sleep 4
        newlines "$elog" "$ei" "$es" | python3 -I -c '
import json, sys
tag, cap = sys.argv[1], sys.argv[2]
want = {"0.31": ("a", "PPID", "exec"), "0.32": ("b", "PPID", "proc"), "0.33": ("c", "SPAWNED_BY", "exec")}
found = set()
for ln in sys.stdin:
    if tag not in ln:
        continue
    e = json.loads(ln); a = e.get("EXECVE", {}).get("ARGV", [])
    if a[:1] != ["/bin/sleep"] or len(a) < 2 or a[1] not in want:
        continue
    part, field, src = want[a[1]]; o = e["SYSCALL"].get(field, {})
    if any(tag + "-t61" + part in x for x in o.get("ARGV", [])) and o.get("ARGV_SOURCE", "exec") == src:
        found.add(part); open(cap, "a").write(ln)
for part, field, src in sorted(want.values()):
    print(("PASS" if part in found else "FAIL") + "  #61 enrich " + part + ": " + field + ".ARGV (source " + src + ")")
sys.exit(len(want) - len(found))' "$TAG" "$CAP/ENRICH-test61.json"
        r=$?; PASS=$((PASS + 3 - r)); FAIL=$((FAIL + r)); }

# Capacity monitor: a run above a (test-only) ceiling must be logged to its file and to the audit trail.
# A second instance with its own config, log and a 5 s window; the installed service is not touched.
t62() { mon=/usr/local/sbin/auditd-modular-capacity; st="$REPO/tests/perf/stress.py"
        [ -f /etc/systemd/system/auditd-modular-capacity.service ] || { echo "SKIP  #62 capacity monitor not installed (deploy.sh --capacity)"; return; }
        conf=$(mktemp); log="$CAP/CAPACITY-test62.log"; rm -f "$log"
        printf 'ceiling = 200\nwindow = 5\n' > "$conf"
        "$mon" --config "$conf" --log "$log" --for 24 >/dev/null 2>&1 &
        mp=$!; sleep 2
        python3 -I "$st" --rate 600 --secs 8 --max-secs 0 connect_udp >/dev/null
        wait "$mp"; rm -f "$conf"
        # the warning names the load as its biggest source: the stress worker's UDP datagrams (docs/performance.md)
        for want in '"level":"WARN","reasons":["over_ceiling"]' '"reasons":["back_to_normal"]' \
                    '"top":[{"exe":"/usr/bin/python3' '"key":"tactic_c2_network_out"'; do
          if grep -qF "$want" "$log"; then echo "PASS  #62 capacity log: $want"; PASS=$((PASS + 1))
          else echo "FAIL  #62 capacity log: $want"; FAIL=$((FAIL + 1)); fi
        done
        nat 62 capacity USER 'auditd-modular-capacity WARN over_ceiling'
        nat 62 capacity USER 'top1_key=tactic_c2_network_out'; }

# Event IDs (docs/event-ids.md): real actions must get the EventID and DET the document gives them.
t63() { elog=/var/log/auditd-modular/audit.log
        [ -f "$elog" ] || { echo "SKIP  #63 enricher not installed (deploy.sh --enrich)"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test63.json"
        cf="/etc/cron.d/.$TAG-t63"; ff="/tmp/$TAG-t63.fifo"; sf="/tmp/$TAG-t63.suid"
        bash -c ": $TAG-t63-exec; true"
        echo "# $TAG" > "$cf"; rm -f "$cf"
        mkfifo "$ff"; rm -f "$ff"
        : > "$sf"; chmod 4644 "$sf"; rm -f "$sf"
        python3 -I -c "import socket; s = socket.socket(2, 2); s.connect(('192.0.2.1', 9))  # $TAG-t63-net"
        [ -x /usr/local/sbin/auditd-modular-integrity ] && /usr/local/sbin/auditd-modular-integrity >/dev/null
        sleep 4
        newlines "$elog" "$ei" "$es" | python3 -I -c '
import json, sys
tag, cap = sys.argv[1], sys.argv[2]
# name, text that identifies the event, syscall name(s) (None: an event without SYSCALL), EventID, DET
want = [("exec", tag + "-t63-exec", "execve", 1, "DET-001"),
        ("cron write", ".%s-t63" % tag, "openat", 11, "DET-016"),
        ("cron delete", ".%s-t63" % tag, "unlinkat", 26, "DET-016"),
        ("fifo", tag + "-t63.fifo", "mknodat", 17, "DET-010"),
        ("suid chmod", tag + "-t63.suid", ("chmod", "fchmodat", "fchmodat2"), 103, "DET-069"),
        ("connect", tag + "-t63-net", "connect", 3, "DET-029"),
        ("integrity", "auditd-modular-integrity", None, 140, "DET-078")]
found = {}
for ln in sys.stdin:
    e = json.loads(ln)
    for name, text, sc, eid, det in want:
        if name in found or text not in ln:
            continue
        got = e["SYSCALL"].get("SYSCALL") if isinstance(e.get("SYSCALL"), dict) else None
        if got not in (sc if isinstance(sc, tuple) else (sc,)):
            continue
        ev = e.get("EVENT", {})
        found[name] = ev.get("EventID") == eid and det in ev.get("DET", []) and list(e)[1] == "EVENT"
        if found[name]:
            open(cap, "a").write(ln)
        else:
            print("      got", ev)
fail = 0
for name, text, sc, eid, det in want:
    ok = found.get(name)
    fail += not ok
    print(("PASS" if ok else "FAIL") + "  #63 event id %s: EventID %d, %s%s" % (name, eid, det, "" if name in found else " (event not found)"))
sys.exit(fail)' "$TAG" "$CAP/EVENT-test63.json"
        r=$?; PASS=$((PASS + 7 - r)); FAIL=$((FAIL + r)); }

t64() { elog=/var/log/auditd-modular/audit.log
        [ -f "$elog" ] || { echo "SKIP  #64 enricher not installed (deploy.sh --enrich)"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test64.json"
        bash -c ": $TAG-t64-exit; exit 7"
        bash -c "exec -a $TAG-t64-killed sleep 30" & kp=$!; sleep 1; kill -9 "$kp"; wait "$kp" 2>/dev/null
        sleep 4
        newlines "$elog" "$ei" "$es" | python3 -I -c '
import json, sys
tag, cap = sys.argv[1], sys.argv[2]
execs, ends = {}, []
for ln in sys.stdin:
    e = json.loads(ln)
    sc = e.get("SYSCALL")
    if not isinstance(sc, dict):
        continue
    if sc.get("SYSCALL") in ("execve", "execveat") and tag + "-t64-" in ln:
        execs["exit" if tag + "-t64-exit" in ln else "killed"] = e["ID"]
    elif sc.get("SYSCALL") == "exit_group":
        ends.append((e, ln))
fail = 0
def res(ok, text):
    global fail
    fail += not ok
    print(("PASS" if ok else "FAIL") + "  #64 " + text)
pid_of = lambda e: (e["SYSCALL"].get("PID") or {}).get("EVENT_ID")
end = [(e, ln) for e, ln in ends if execs.get("exit") and pid_of(e) == execs["exit"]]
ok = bool(end) and end[0][0].get("EVENT", {}).get("EventID") == 5 and "DET-079" in end[0][0]["EVENT"].get("DET", []) \
     and end[0][0]["SYSCALL"]["ARGV"][0] == "0x7" and list(end[0][0])[1] == "EVENT"
if ok:
    open(cap, "a").write(end[0][1])
elif end:
    print("      got", end[0][0].get("EVENT"), end[0][0]["SYSCALL"].get("ARGV"))
res(ok, "process end: EventID 5, DET-079, exit status 0x7, PID.EVENT_ID = ID of its exec event" + ("" if end else " (event not found)"))
res("killed" in execs and not [1 for e, _ in ends if pid_of(e) == execs["killed"]],
    "process killed by SIGKILL has no exit_group event (the process watcher reports it, #65)")
sys.exit(fail)' "$TAG" "$CAP/EVENT-test64.json"
        r=$?; PASS=$((PASS + 2 - r)); FAIL=$((FAIL + r)); }

# Killed processes: victim side (process watcher, DET-080) and sender side (DET-014), docs/event-ids.md
t65() { elog=/var/log/auditd-modular/audit.log
        if [ ! -f "$elog" ] || ! systemctl is-active --quiet auditd-modular-procwatch.service; then
          echo "SKIP  #65 enricher or process watcher not installed (deploy.sh --enrich --procwatch)"; return; fi
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test65.json"
        bash -c "exec -a $TAG-t65-kill9 sleep 30" & p1=$!; sleep 0.5; kill -9 "$p1"; wait "$p1" 2>/dev/null
        bash -c "exec -a $TAG-t65-pipe yes" | head -c 1 >/dev/null
        bash -c "exec -a $TAG-t65-svc sleep 30" & p3=$!; sleep 0.5
        systemd-run --quiet --wait --collect /usr/bin/kill -TERM "$p3"; wait "$p3" 2>/dev/null
        old=$(systemctl show -p MainPID --value auditd-modular-procwatch.service)
        systemctl kill -s KILL auditd-modular-procwatch.service; sleep 3
        new=$(systemctl show -p MainPID --value auditd-modular-procwatch.service)
        sleep 2
        newlines "$elog" "$ei" "$es" | python3 -I -c '
import json, re, sys
tag, cap, p1, p3, old, new = sys.argv[1:7]
killed, senders, started, stops = {}, {}, [], []
for ln in sys.stdin:
    e = json.loads(ln)
    ev = e.get("EVENT", {})
    u = e.get("USER")
    msg = u.get("msg") if isinstance(u, dict) else None
    # comm and cmdline: quoted, or hex when they hold a space or another character audit writes in hex
    text = msg
    if isinstance(msg, str):
        for k in ("comm", "cmdline"):
            m = re.search(r" " + k + r"=([0-9A-F]+)(?= |$)", msg)
            if m:
                text += " " + bytes.fromhex(m.group(1)).decode("utf-8", "replace")
    if isinstance(msg, str) and msg.startswith("auditd-modular-procwatch KILLED") and tag + "-t65-" in text:
        name = re.search(tag + r"-t65-(\w+)", text).group(1)
        killed[name] = (ev, dict(re.findall(r"(\w+)=(\S+)", msg.split(" comm=")[0])), ln)
    elif isinstance(msg, str) and msg.startswith("auditd-modular-procwatch INFO started"):
        started.append((ev, u))
    st = e.get("SERVICE_STOP")
    if isinstance(st, dict) and "auditd-modular-procwatch" in json.dumps(st):
        stops.append(ev)
    sc = e.get("SYSCALL")
    if isinstance(sc, dict) and sc.get("key") == "tactic_evasion_kill":
        for o in e.get("OBJ_PID") or []:
            senders[str(o.get("opid"))] = (ev, sc)
fail = 0
def res(ok, text):
    global fail
    fail += not ok
    print(("PASS" if ok else "FAIL") + "  #65 " + text)
def victim(name, sig):
    k = killed.get(name)
    ok = bool(k) and k[0].get("EventID") == 5 and "DET-080" in k[0].get("DET", []) and k[1].get("signal") == sig \
         and k[1].get("info") == "exec"
    if ok:
        open(cap, "a").write(k[2])
    return ok
res(victim("kill9", "9"), "kill -9: EventID 5, DET-080, signal=9, process named")
s = senders.get(p1)
res(bool(s) and s[0].get("EventID") == 112 and "DET-014" in s[0].get("DET", []), "kill -9: sender event 112 names the target (OBJ_PID.opid)")
res(victim("pipe", "13"), "SIGPIPE from the kernel (no kill syscall): EventID 5, signal=13")
res(victim("svc", "15"), "kill from a service (auid unset): victim recorded, signal=15")
s = senders.get(p3)
res(bool(s) and s[1].get("auid") == 4294967295, "kill from a service (auid unset): sender recorded")
# systemctl kill -s KILL uses cgroup.kill (no kill syscall): the stop is recorded by systemd, not by DET-014
res(old != new and new != "0" and any(ev.get("EventID") == 142 for ev, _ in started)
    and any(ev.get("EventID") == 4 for ev in stops),
    "watcher killed (systemctl kill -s KILL): SERVICE_STOP 4, restarted, wrote started (142)")
sys.exit(fail)' "$TAG" "$CAP/EVENT-test65.json" "$p1" "$p3" "$old" "$new"
        r=$?; PASS=$((PASS + 6 - r)); FAIL=$((FAIL + r)); }

# Network: connect, UDP sendto, 32-bit, the trusted list and ways around it (docs/network.md)
t66() { elog=/var/log/auditd-modular/audit.log; m=/usr/lib/apt/methods/http
        [ -f "$elog" ] || { echo "SKIP  #66 enricher not installed (deploy.sh --enrich)"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test66.json"; d=$(mktemp -d /var/tmp/acc66.XXXXXX); chmod 755 "$d"
        curl -s -m 1 "http://192.0.2.20/$TAG" >/dev/null
        python3 -I -c "import socket; socket.socket(2, 2).sendto(b'$TAG', ('192.0.2.21', 53))"
        python3 -I -c "
import os, socket, time
if os.fork() == 0:  # a forked child that never executes a program: identified through /proc
    time.sleep(0.5); socket.socket(2, 2).sendto(b'$TAG', ('192.0.2.26', 53)); time.sleep(2); os._exit(0)
os.wait()" &
        b32=no
        if command -v as >/dev/null && command -v ld >/dev/null; then
          cat > "$d/c32.s" <<'ASM'
.section .data
sa:   .word 2
      .byte 0, 9, 192, 0, 2, 22
      .long 0, 0
sargs: .long 2, 1, 0
cargs: .long 0, sa, 16
.section .text
.globl _start
_start:
  mov $102, %eax; mov $1, %ebx; mov $sargs, %ecx; int $0x80
  mov %eax, cargs
  mov $102, %eax; mov $3, %ebx; mov $cargs, %ecx; int $0x80
  mov $359, %eax; mov $2, %ebx; mov $1, %ecx; xor %edx, %edx; int $0x80
  mov %eax, %ebx; mov $362, %eax; mov $sa, %ecx; mov $16, %edx; int $0x80
  mov $1, %eax; xor %ebx, %ebx; int $0x80
ASM
          as --32 -o "$d/c32.o" "$d/c32.s" 2>/dev/null && ld -m elf_i386 -o "$d/c32" "$d/c32.o" 2>/dev/null && "$d/c32" && b32=yes
        fi
        trusted=no
        # trusted by a kernel rule (host without the enricher) or by the config file (docs/config.md section 15)
        if [ -x "$m" ] && id _apt >/dev/null 2>&1 && { grep -q "exe=$m " /etc/audit/rules.d/49-network-trusted.rules 2>/dev/null ||
             { grep -q "\"SYSCALL.exe\" = { is = \"$m\" }" /etc/auditd-modular/config.toml 2>/dev/null &&
               grep -q "^-w $m " /etc/audit/rules.d/49-network-trusted.rules 2>/dev/null; }; }; then
          trusted=yes
          acq() { printf '600 URI Acquire\nURI: http://%s/%s\nFilename: /tmp/acc66\n\n' "$1" "$TAG"; }
          acq 192.0.2.23 > "$d/in23"; acq 192.0.2.24 > "$d/in24"; acq 192.0.2.25 > "$d/in25"; chmod 644 "$d"/in*
          systemd-run --quiet --wait --collect -p User=_apt -p StandardInput=file:"$d/in23" timeout 2 "$m" >/dev/null 2>&1
          timeout 2 setpriv --reuid=_apt --regid=nogroup --clear-groups "$m" < "$d/in24" >/dev/null 2>&1
          cp "$m" "$d/http-copy"
          systemd-run --quiet --wait --collect -p User=_apt -p StandardInput=file:"$d/in25" timeout 2 "$d/http-copy" >/dev/null 2>&1
          systemd-run --quiet --wait --collect ln "$m" "$d/http-link"
        fi
        sleep 3; rm -rf "$d"
        newlines "$elog" "$ei" "$es" | python3 -I -c '
import json, sys
cap, b32, trusted = sys.argv[1], sys.argv[2], sys.argv[3]
net, links = {}, []
for ln in sys.stdin:
    e = json.loads(ln)
    sc = e.get("SYSCALL")
    if not isinstance(sc, dict):
        continue
    if sc.get("key") == "tactic_c2_network_out":
        for s in e.get("SOCKADDR") or []:
            a = (s.get("SADDR") or {}).get("addr")
            if a:
                net.setdefault(a, []).append((e.get("EVENT", {}), sc, ln))
    elif sc.get("key") == "tactic_evasion_net_filter" and "http-link" in ln:
        links.append((e.get("EVENT", {}), ln))
fail = 0
def res(ok, text, skip=False):
    global fail
    if skip:
        print("SKIP  #66 " + text); return
    fail += not ok
    print(("PASS" if ok else "FAIL") + "  #66 " + text)
def is3(a, sc_names, arch=None):
    hits = [(ev, sc, ln) for ev, sc, ln in net.get(a, []) if ev.get("EventID") == 3 and "DET-029" in ev.get("DET", [])
            and sc.get("SYSCALL") in sc_names and (arch is None or sc.get("ARCH") == arch)]
    if hits:
        open(cap, "a").write(hits[0][2])
    return bool(hits)
res(is3("192.0.2.20", ("connect",)), "connect from a session: EventID 3, DET-029")
res(is3("192.0.2.21", ("sendto",)), "UDP sendto without connect: EventID 3")
def proc(a):
    for ev, sc, ln in net.get(a, []):
        return ev.get("Process", {}), ev.get("Network", {}), sc
    return {}, {}, {}
p, n, sc = proc("192.0.2.20")
res(p.get("Image") == sc.get("exe") and "192.0.2.20/" in p.get("CommandLine", "") and p.get("CommandLineSource") == "exec"
    and p.get("ProcessGuid") == (sc.get("PID") or {}).get("EVENT_ID") and p.get("ProcessId") == sc.get("pid")
    and p.get("ParentCommandLine") and n.get("Direction") == "outbound" and n.get("DestinationIp") == "192.0.2.20"
    and n.get("DestinationPort") == 80, "EVENT.Process names the process (Image, CommandLine, ProcessGuid, parent), EVENT.Network the address")
p, n, sc = proc("192.0.2.26")
res("192.0.2.26" in p.get("CommandLine", "") and p.get("ProcessId") == sc.get("pid"),
    "forked child without exec: EVENT.Process.CommandLine found (%s)" % p.get("CommandLineSource"))
res(is3("192.0.2.22", ("socketcall",), "i386"), "32-bit program, socketcall connect: EventID 3", b32 != "yes")
res(is3("192.0.2.22", ("connect",), "i386"), "32-bit program, connect: EventID 3", b32 != "yes")
t = trusted != "yes"
res("192.0.2.23" not in net, "trusted program (APT http method) as a service as _apt: filtered", t)
res(is3("192.0.2.24", ("connect",)), "same program from a session (auid set): recorded", t)
res(is3("192.0.2.25", ("connect",)), "copy of the trusted program as a service: recorded", t)
res(bool(links) and links[0][0].get("EventID") == 101 and "DET-081" in links[0][0].get("DET", []),
    "hardlink of the trusted program from a service: EventID 101, DET-081", t)
sys.exit(fail)' "$CAP/EVENT-test66.json" "$b32" "$trusted"
        r=$?; n=4; [ "$b32" = yes ] && n=$((n + 2)); [ "$trusted" = yes ] && n=$((n + 4))
        PASS=$((PASS + n - r)); FAIL=$((FAIL + r)); }

# DET-007: the config file's directory is watched like the audit and Laurel configuration (docs/config.md section 13)
t67() { f=/etc/auditd-modular/.$TAG-t67; mkdir -p /etc/auditd-modular; touch "$f"; rm -f "$f"
        check 67 DET-007 tactic_evasion_tamper "$TAG-t67"; }

# Config file in the running enricher (docs/config.md): a test-mode rule marks, a drop rule drops (the event is
# still in Laurel's log), other events are untouched. The operator's file is put back afterwards.
t68() { elog=/var/log/auditd-modular/audit.log; tf=/etc/auditd-modular/config.toml; en=/usr/local/sbin/auditd-modular-enrich
        [ -f "$elog" ] && systemctl is-active --quiet auditd-modular-enrich || { echo "SKIP  #68 enricher not running"; return; }
        "$en" --help 2>&1 | grep -q -- --config || { echo "SKIP  #68 the installed enricher has no config file (deploy.sh --enrich)"; return; }
        rm -f "$CAP/CONFIG-test68.json"; bak=$(mktemp); had=no
        [ -f "$tf" ] && { cp -p "$tf" "$bak"; had=yes; }
        tx=$(readlink -f /usr/bin/true)   # the file that runs (events hold the resolved path); not the shell builtin
        { echo 'version = 1'
          for m in mark:test drop:drop; do
            printf '[[exclude]]\nname = "acc-t68-%s"\neventid = [1]\nmode = "%s"\n[exclude.match]\n' "${m%%:*}" "${m#*:}"
            printf '"SYSCALL.exe" = { is = "%s" }\n"EXECVE.ARGV" = { is = "%s-t68%s" }\n' "$tx" "$TAG" "$(echo "${m%%:*}" | cut -c1)"
          done; } > "$tf"
        chown root:_laurel "$tf" 2>/dev/null; chmod 0640 "$tf"
        systemctl reload auditd-modular-enrich; sleep 2
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog")
        /usr/bin/true "$TAG-t68m"; /usr/bin/true "$TAG-t68d"; /usr/bin/true "$TAG-t68k"
        sleep 4
        if [ "$had" = yes ]; then cp -p "$bak" "$tf"; else rm -f "$tf"; fi
        rm -f "$bak"; systemctl reload auditd-modular-enrich
        newlines "$elog" "$ei" "$es" | python3 -I -c '
import json, sys
tag, cap = sys.argv[1], sys.argv[2]
seen = {}
for ln in sys.stdin:
    if tag + "-t68" not in ln:
        continue
    e = json.loads(ln)
    a = (e.get("EXECVE") or {}).get("ARGV") or []
    if len(a) == 2 and a[1].startswith(tag + "-t68"):
        seen[a[1][-1]] = e["EVENT"].get("ConfigTest")
        open(cap, "a").write(ln)
r = [("m" in seen and seen["m"] == "acc-t68-mark", "test mode: event kept and marked EVENT.ConfigTest = acc-t68-mark"),
     ("d" not in seen, "drop: event not in the final log"),
     ("k" in seen and seen["k"] is None, "other event: kept, not marked")]
for ok, t in r:
    print(("PASS" if ok else "FAIL") + "  #68 " + t)
sys.exit(sum(1 for ok, _ in r if not ok))' "$TAG" "$CAP/CONFIG-test68.json"
        r=$?; PASS=$((PASS + 3 - r)); FAIL=$((FAIL + r))
        check 68 DET-001 tactic_execution "$TAG-t68d"   # the dropped event is still in Laurel's log
}

# The filters moved from the kernel rules and Laurel into the config file (docs/config.md section 15), on a host with
# the enricher: each event now reaches Laurel's log and is left out of the final log by its builtin-* rule; the
# control events and a path that only looks like cgroupfs are kept.
t69() { elog=/var/log/auditd-modular/audit.log; llog=/var/log/laurel/audit.log; tf=/etc/auditd-modular/config.toml
        { [ -f "$elog" ] && systemctl is-active --quiet auditd-modular-enrich && grep -q '^name = "builtin-threads"' "$tf" 2>/dev/null; } ||
          { echo "SKIP  #69 the shipped filters are not config rules on this host (enricher, deploy.sh --config)"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); ls=$(wc -l < "$llog"); li=$(stat -c %i "$llog"); rm -f "$CAP/CONFIG-test69.json"
        d=$(mktemp -d /var/tmp/acc69.XXXXXX); chmod 755 "$d"; thr=no
        if command -v cc >/dev/null; then
          printf '%s\n' '#define _GNU_SOURCE' '#include <sched.h>' '#include <stdlib.h>' '#include <sys/wait.h>' \
            'static int f(void *a) { (void)a; return 0; }' \
            'int main(void) { char *s = malloc(65536); for (int i = 0; i < 20; i++) { int p = clone(f, s + 65536, CLONE_VM | SIGCHLD, 0); if (p > 0) waitpid(p, 0, 0); } return 0; }' > "$d/t.c"
          cc -O2 -o "$d/clonevm-$TAG" "$d/t.c" 2>/dev/null && "$d/clonevm-$TAG" && thr=yes
        fi
        python3 -I -c "
import os, socket
tag = '$TAG'
for _ in range(20):  # forks
    p = os.fork()
    if p == 0: os._exit(0)
    os.waitpid(p, 0)
s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s4.sendto(tag.encode(), ('127.0.0.1', 9)); s6.sendto(tag.encode(), ('::1', 9))
s6.sendto(tag.encode(), ('::ffff:127.0.0.1', 9)); s4.sendto(tag.encode(), ('192.0.2.31', 9))
cg = '/sys/fs/cgroup/acc69-' + tag
os.mkdir(cg)
for p in (cg, '/sys/fs/cgroup/../../$d/'.replace('//', '/') + 'x-' + tag):
    if not p.startswith('/sys/fs/cgroup/acc'): open(p.replace('/sys/fs/cgroup/../..', ''), 'w').close()
    try: os.setxattr(p, 'user.acc69', b'1')
    except OSError: pass
os.rmdir(cg)" 2>/dev/null
        sleep 4
        newlines "$llog" "$li" "$ls" > "$d/laurel"; newlines "$elog" "$ei" "$es" > "$d/final"
        python3 -I - "$TAG" "$d" "$thr" "$CAP/CONFIG-test69.json" <<'PY'
import json, sys
tag, d, thr, cap = sys.argv[1:]
def load(f):
    out = []
    for ln in open(f):
        try: out.append((json.loads(ln), ln))
        except ValueError: pass
    return out
lau, fin = load(d + "/laurel"), load(d + "/final")
fin_ids = {e.get("ID") for e, _ in fin}
def mine(e):
    return tag in json.dumps(e.get("PROCTITLE")) or tag in (e.get("SYSCALL") or {}).get("exe", "")
def sc(e): return e.get("SYSCALL") or {}
def first(e): return e.get("ID") == (sc(e).get("PID") or {}).get("EVENT_ID")
fail = 0
def res(ok, text, skip=False):
    global fail
    if skip: print("SKIP  #69 " + text); return
    fail += not ok; print(("PASS" if ok else "FAIL") + "  #69 " + text)
def moved(name, sel, skip=False):
    ev = [(e, ln) for e, ln in lau if mine(e) and sel(e)]
    kept = [ln for e, ln in ev if e["ID"] in fin_ids]
    bad = [ln for e, ln in ev if e["ID"] in fin_ids and not first(e)]
    for ln in kept[:1]: open(cap, "a").write(ln)
    res(len(ev) > 0 and not bad, "%s: %d in Laurel's log, %d in the final log (first event of a process only)" % (name, len(ev), len(kept)), skip)
clone = lambda e: sc(e).get("SYSCALL") == "clone" and sc(e).get("key") == "fork_tracking"
moved("threads (clone, CLONE_VM)", lambda e: clone(e) and int(sc(e)["ARGV"][0], 16) & 0x100, thr != "yes")
moved("forks (key fork_tracking)", lambda e: clone(e) and not int(sc(e)["ARGV"][0], 16) & 0x100)
def addr(e): return [(s.get("SADDR") or {}).get("addr") for s in e.get("SOCKADDR") or []]
for a in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
    moved("loopback " + a, lambda e, a=a: a in addr(e))
ctl = [e for e, _ in lau if mine(e) and "192.0.2.31" in addr(e)]
res(bool(ctl) and all(e["ID"] in fin_ids for e in ctl), "control: 192.0.2.31 kept")
def path(e): return [p.get("name", "") for p in e.get("PATH") or []]
xa = lambda e: sc(e).get("SYSCALL") in ("setxattr", "lsetxattr") and any(tag in p for p in path(e))
cg = [(e, ln) for e, ln in lau if xa(e) and any(p.startswith("/sys/fs/cgroup/acc69") for p in path(e))]
res(bool(cg) and not any(e["ID"] in fin_ids for e, _ in cg), "xattr on cgroupfs: %d in Laurel's log, left out of the final log" % len(cg))
tr = [(e, ln) for e, ln in lau if xa(e) and any("/../" in p for p in path(e))]
fin_by = {e.get("ID"): e for e, _ in fin}
fe = [fin_by[e["ID"]] for e, _ in tr if e["ID"] in fin_by]
for e, ln in tr[:1]: open(cap, "a").write(ln)
res(bool(fe) and all(x["EVENT"]["EventID"] == 105 and "DET-052" in x["EVENT"].get("DET", []) for x in fe),
    "xattr through /sys/fs/cgroup/../.. (another file): kept, EventID 105, DET-052")
sys.exit(fail)
PY
        r=$?; n=7; [ "$thr" = yes ] && n=8
        PASS=$((PASS + n - r)); FAIL=$((FAIL + r)); rm -rf "$d"; }

# [[watch]] of the config file (docs/config.md section 22): deploy.sh --config writes 98-config-watch.rules and loads
# it (skip rule and read gate regenerated); a read of the file is EventID 106 and a write EventID 11, both with the
# watch's name as key and no DET; /etc/shadow keeps the project's key (its rule matches first); removed again.
t70() { elog=/var/log/auditd-modular/audit.log; tf=/etc/auditd-modular/config.toml; wf=/etc/audit/rules.d/98-config-watch.rules
        [ -f "$elog" ] && [ -f "$tf" ] || { echo "SKIP  #70 no enricher or config file (deploy.sh --enrich --config)"; return; }
        /usr/local/sbin/auditd-modular-enrich --help 2>&1 | grep -q -- --config-watch-rules ||
          { echo "SKIP  #70 the installed enricher has no [[watch]] (deploy.sh --enrich)"; return; }
        [ -f "$wf" ] && { echo "SKIP  #70 this host has its own watches ($wf)"; return; }
        # the file is under /srv, not /tmp or /var/tmp: module 36 records creating opens there with its own key
        rm -f "$CAP/WATCH-test70.json"; bak=$(mktemp); cp -p "$tf" "$bak"; d="/srv/$TAG-t70"; mkdir -p "$d"; echo x > "$d/f"
        printf '\n[[watch]]\nname = "acc-t70"\npath = "%s/f"\naccess = ["read", "write"]\n\n[[watch]]\nname = "acc-t70-shadow"\npath = "/etc/shadow"\naccess = ["read"]\n' "$d" >> "$tf"
        sh "$REPO/scripts/deploy.sh" --config --apply > "$CAP/WATCH-test70-deploy.txt" 2>&1
        if grep -q -- "-k acc-t70$" "$wf" 2>/dev/null && auditctl -l | grep -q "key=acc-t70$"; then
          echo "PASS  #70 deploy: $wf written and loaded"; PASS=$((PASS + 1))
        else echo "FAIL  #70 deploy: $wf written and loaded (see $CAP/WATCH-test70-deploy.txt)"; FAIL=$((FAIL + 1)); fi
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog")
        cat "$d/f" > /dev/null; echo y >> "$d/f"; head -c1 /etc/shadow > /dev/null
        sleep 4
        cp -p "$bak" "$tf"; rm -f "$bak"
        sh "$REPO/scripts/deploy.sh" --config --apply >> "$CAP/WATCH-test70-deploy.txt" 2>&1
        newlines "$elog" "$ei" "$es" | python3 -I -c '
import json, sys
d, cap = sys.argv[1], sys.argv[2]
seen = []
for ln in sys.stdin:
    if d not in ln and "/etc/shadow" not in ln:
        continue
    e = json.loads(ln); s = e.get("SYSCALL") or {}
    names = [p.get("name") for p in (e.get("PATH") or []) if isinstance(p, dict)]
    if d + "/f" in names or "/etc/shadow" in names:
        seen.append((s.get("key"), s.get("SYSCALL"), e["EVENT"]["EventID"], e["EVENT"].get("DET"), names))
        open(cap, "a").write(ln)
def has(key, eid, det=None):
    return any(k == key and i == eid and (det is None and not t or det is not None and det in (t or [])) for k, _, i, t, _ in seen)
r = [(has("acc-t70", 106), "read of the watched file: EventID 106, key acc-t70, no DET"),
     (has("acc-t70", 11), "write of the watched file: EventID 11, key acc-t70, no DET"),
     (has("tactic_cred_access", 106, "DET-025") and not any(k == "acc-t70-shadow" for k, *_ in seen),
      "/etc/shadow keeps the project key tactic_cred_access (DET-025)")]
for ok, t in r:
    print(("PASS" if ok else "FAIL") + "  #70 " + t)
sys.exit(sum(1 for ok, _ in r if not ok))' "$d" "$CAP/WATCH-test70.json"
        r=$?; PASS=$((PASS + 3 - r)); FAIL=$((FAIL + r))
        if [ ! -f "$wf" ] && ! auditctl -l | grep -q "acc-t70" && /usr/local/sbin/auditd-modular-skip-rules --check >/dev/null; then
          echo "PASS  #70 removed again: no $wf, no rule, skip rule OK"; PASS=$((PASS + 1))
        else echo "FAIL  #70 removed again: no $wf, no rule, skip rule OK"; FAIL=$((FAIL + 1)); fi
        rm -rf "$d"; }

# ---- Inbound connections (DET-082): the process watcher reads the kernel's socket diagnostics once a second.
t71() { elog=/var/log/auditd-modular/audit.log
        [ -f "$elog" ] && systemctl is-active --quiet auditd-modular-procwatch || { echo "SKIP  #71 enricher or process watcher not installed"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test71.json"
        python3 -I -c '
import socket, time
srv = []
# 48733: a dual-stack listener ([::], IPV6_V6ONLY off) with an IPv4 client
for fam, addr, port, to in ((socket.AF_INET, "127.0.0.1", 48731, "127.0.0.1"), (socket.AF_INET6, "::1", 48732, "::1"),
                            (socket.AF_INET6, "::", 48733, "127.0.0.1")):
    s = socket.socket(fam); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if fam == socket.AF_INET6: s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, addr != "::")
    s.bind((addr, port)); s.listen(5); srv.append((s, to, port))
keep = []
for s, to, port in srv:
    c = socket.create_connection((to, port)); a, _ = s.accept(); keep += [c, a]
time.sleep(3.5)   # the watcher looks once a second
' &
        wait $!
        sleep 3
        newlines "$elog" "$ei" "$es" | python3 -I -c '
import json, sys
cap = sys.argv[1]; got = {}
for ln in sys.stdin:
    if "auditd-modular-connwatch" not in ln:
        continue
    e = json.loads(ln); m = (e.get("USER") or {}).get("msg") or ""
    if isinstance(m, dict): m = m.get("text", "")
    kv = dict(x.split("=", 1) for x in m.split()[2:] if "=" in x)
    if kv.get("lport") in ("48731", "48732", "48733"):
        got[kv["lport"]] = (e["EVENT"]["EventID"], e["EVENT"].get("DET"), kv)
        open(cap, "a").write(ln)
r = [("48731" in got and got["48731"][0] == 3 and got["48731"][1] == ["DET-082"] and got["48731"][2]["raddr"] == "127.0.0.1",
      "IPv4 connection to a listening port: EventID 3, DET-082, peer address"),
     ("48732" in got and got["48732"][0] == 3 and got["48732"][2]["raddr"] == "::1", "IPv6 connection: EventID 3, peer ::1"),
     ("48733" in got and got["48733"][2]["raddr"] == "127.0.0.1",
      "IPv4 client of a dual-stack listener: peer written as IPv4 (not ::ffff:127.0.0.1)"),
     (all(v[2]["rport"] not in ("48731", "48732", "48733") for v in got.values()),
      "only the accepted side is recorded (the client socket is on an ephemeral port)")]
for ok, t in r:
    print(("PASS" if ok else "FAIL") + "  #71 " + t)
sys.exit(sum(1 for ok, _ in r if not ok))' "$CAP/EVENT-test71.json"
        r=$?; PASS=$((PASS + 4 - r)); FAIL=$((FAIL + r)); }

t72() { elog=/var/log/auditd-modular/audit.log
        [ -f "$elog" ] && auditctl -l 2>/dev/null | grep -q tactic_exec_file_drop || { echo "SKIP  #72 enricher or 36-file-drop rules not loaded"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test72.json"
        d=/tmp/acc72-$$; mkdir -p $d
        cat /usr/bin/true > $d/dropped.bin
        cat /usr/bin/true > "$d/a+b%c.bin"
        printf '#!/bin/sh\necho x\n' > $d/dropped.sh
        # ELF relocatable (e_type 1, what a compiler writes) and plain text: not programs
        printf '\177ELF\002\001\001\000\000\000\000\000\000\000\000\000\001\000' > $d/object.o
        printf 'plain text\n' > $d/plain.txt
        sleep 4
        newlines "$elog" "$ei" "$es" | python3 -I -c '
import json, sys
cap = sys.argv[1]; d = sys.argv[2]; got = {}
for ln in sys.stdin:
    if d not in ln:
        continue
    e = json.loads(ln); ev = e.get("EVENT") or {}
    if ev.get("EventID") not in (11, 29):
        continue
    for p in e.get("PATH") or []:
        if p.get("name", "").startswith(d) and p.get("nametype") == "CREATE":
            got[p["name"].rsplit("/", 1)[1]] = ev
            open(cap, "a").write(ln)
g = lambda n: got.get(n) or {}
b, s = g("dropped.bin"), g("dropped.sh")
r = [(b.get("EventID") == 29 and b.get("DET") == ["DET-083"] and (b.get("File") or {}).get("Type") == "ELF",
      "program (ELF) created in /tmp: EventID 29, DET-083, File.Type ELF"),
     (s.get("EventID") == 29 and (s.get("File") or {}).get("Type") == "script", "script with #! created in /tmp: EventID 29, File.Type script"),
     (g("a%2bb%25c.bin").get("EventID") == 29, "program whose name Laurel encodes (+ and %): EventID 29"),
     (g("object.o").get("EventID") == 11 and g("plain.txt").get("EventID") == 11,
      "object file and plain text created in /tmp: stay EventID 11")]
for ok, x in r:
    print(("PASS" if ok else "FAIL") + "  #72 " + x)
sys.exit(sum(1 for ok, _ in r if not ok))' "$CAP/EVENT-test72.json" "$d"
        r=$?; rm -rf $d; PASS=$((PASS + 4 - r)); FAIL=$((FAIL + r)); }

t73() { elog=/var/log/auditd-modular/audit.log
        [ -f "$elog" ] && auditctl -l 2>/dev/null | grep -q tactic_evasion_proc_mem || { echo "SKIP  #73 enricher or 27-process-tamper rules not loaded"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test73.json"
        d=/var/tmp/acc73-$$; mkdir -p $d/busy.d; cp /usr/bin/sleep $d/busy.d/sleep
        $d/busy.d/sleep 20 & B=$!
        sleep 20 & V=$!
        sleep 0.5
        python3 -I -c '
import os, sys
v, d = int(sys.argv[1]), sys.argv[2]
os.close(os.open("/proc/%d/mem" % v, os.O_RDWR))           # another process: opened, nothing written
os.close(os.open("/proc/self/mem", os.O_RDWR))             # itself
with open("/proc/self/oom_score_adj", "w") as f: f.write("0")  # another /proc file: stays 11
try:
    os.open(d + "/busy.d/sleep", os.O_WRONLY)                       # running executable: ETXTBSY
except OSError:
    pass
print(os.getpid())' $V $d > $d/pid
        kill $B $V 2>/dev/null; wait $B $V 2>/dev/null
        sleep 4
        newlines "$elog" "$ei" "$es" | python3 -I -c '
import json, sys
cap, d, v, me = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(open(sys.argv[2] + "/pid").read())
got = []
for ln in sys.stdin:
    if "tactic_evasion_proc_mem" not in ln and "tactic_evasion_exe_busy" not in ln:
        continue
    e = json.loads(ln)
    if (e.get("SYSCALL") or {}).get("pid") != me:
        continue
    got.append(e); open(cap, "a").write(ln)
tam = [(e["EVENT"].get("EventID"), e["EVENT"].get("DET"), e["EVENT"].get("Tamper") or {}) for e in got]
oth = [e for e in got if e["EVENT"].get("EventID") != 25]
r = [(any(i == 25 and t == ["DET-084"] and x.get("TargetProcessId") == v and x.get("Self") is False for i, t, x in tam),
      "/proc/PID/mem of another process opened for writing: EventID 25, DET-084, TargetProcessId"),
     (any(i == 25 and x.get("Path") == "/proc/self/mem" and x.get("Self") is True for i, t, x in tam),
      "/proc/self/mem: EventID 25, Self true"),
     (any(i == 25 and t == ["DET-085"] and x.get("Path") == d + "/busy.d/sleep" for i, t, x in tam),
      "write to a running executable refused (ETXTBSY): EventID 25, DET-085"),
     (any(e["EVENT"].get("EventID") == 11 and "oom_score_adj" in json.dumps(e.get("PATH")) for e in oth),
      "another file under /proc written: stays EventID 11")]
for ok, x in r:
    print(("PASS" if ok else "FAIL") + "  #73 " + x)
sys.exit(sum(1 for ok, _ in r if not ok))' "$CAP/EVENT-test73.json" "$d" "$V"
        r=$?; rm -rf $d; PASS=$((PASS + 4 - r)); FAIL=$((FAIL + r)); }

t74() { elog=/var/log/auditd-modular/audit.log
        [ -f "$elog" ] && systemctl is-active --quiet auditd-modular-procwatch || { echo "SKIP  #74 enricher or process watcher not installed"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test74.json"
        d=/var/tmp/acc74-$$; mkdir -p $d/del $d/rep; chmod 755 $d $d/del $d/rep
        cp /usr/bin/sleep $d/del/sleep; cp /usr/bin/sleep $d/rep/sleep
        # another user's process: reading its exe link needs CAP_SYS_PTRACE
        su -s /bin/sh nobody -c "exec $d/del/sleep 30" & A=$!
        $d/rep/sleep 30 & B=$!
        python3 -I -c '
import os
fd = os.memfd_create("acc74payload", 0)
os.write(fd, open("/usr/bin/bash", "rb").read())   # not coreutils: it refuses to run under another name
os.execve(fd, ["bash", "-c", "read -t 30 x </dev/zero; sleep 30"], {"PATH": "/usr/bin:/bin"})' & C=$!
        # su opens a PAM session first: wait until the program runs before deleting it
        n=0; until pgrep -u nobody -f "$d/del/sleep" >/dev/null || [ $n -ge 50 ]; do sleep 0.2; n=$((n + 1)); done
        sleep 1
        rm $d/del/sleep                                   # deleted while it runs
        cp /usr/bin/sleep $d/rep/new; mv $d/rep/new $d/rep/sleep   # replaced by rename
        sleep 9
        newlines "$elog" "$ei" "$es" | python3 -I -c '
import json, sys
cap, d = sys.argv[1], sys.argv[2]
got = []
for ln in sys.stdin:
    if "auditd-modular-exewatch" not in ln:
        continue
    e = json.loads(ln); m = (e.get("USER") or {}).get("msg") or ""
    if isinstance(m, dict): m = m.get("text", "")
    got.append((e["EVENT"].get("EventID"), e["EVENT"].get("DET"), m)); open(cap, "a").write(ln)
def exe(m):  # the exe= value: "text", or hex when the text has a space or other characters
    v = m.split(" exe=", 1)[1].split()[0]
    return v[1:-1] if v.startswith(chr(34)) else bytes.fromhex(v).decode("latin-1")
has = lambda kind, f: [g for g in got if g[2].split()[1:2] == [kind] and f(exe(g[2]))]
dl, rp = has("DELETED", lambda x: x == d + "/del/sleep"), has("DELETED", lambda x: x == d + "/rep/sleep")
mf = has("MEMFD", lambda x: x.startswith("/memfd:acc74payload"))
r = [(bool(dl) and dl[0][0] == 25 and dl[0][1] == ["DET-086"] and " uid=65534 " in dl[0][2],
      "program deleted while it runs (another user): EventID 25, DET-086"),
     (bool(rp) and rp[0][0] == 25, "program replaced by rename while it runs: EventID 25, DELETED"),
     (bool(mf) and mf[0][0] == 25 and mf[0][1] == ["DET-087"], "program run from a memfd: EventID 25, DET-087"),
     (len(dl) <= 1 and len(rp) <= 1, "reported once per file")]
for ok, x in r:
    print(("PASS" if ok else "FAIL") + "  #74 " + x)
sys.exit(sum(1 for ok, _ in r if not ok))' "$CAP/EVENT-test74.json" "$d"
        r=$?; kill $A $B $C 2>/dev/null; pkill -u nobody -f "$d/del/sleep" 2>/dev/null; wait $A $B $C 2>/dev/null; rm -rf $d
        PASS=$((PASS + 4 - r)); FAIL=$((FAIL + r)); }

t75() { elog=/var/log/auditd-modular/audit.log
        [ -f "$elog" ] && systemctl is-active --quiet auditd-modular-dnswatch || { echo "SKIP  #75 enricher or DNS watcher not installed"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test75.json"
        tag=acc75-$$
        # DNS queries sent by hand (stdlib only): one socket, one query, closed at once
        q='
import os, socket, struct, sys
def ask(server, name, qtype, wait):
    m = struct.pack(">HHHHHH", os.getpid() & 0xffff, 0x0100, 1, 0, 0, 0)
    for l in name.split(b"."):
        m += bytes([len(l)]) + l
    m += b"\0" + struct.pack(">HH", qtype, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(wait); s.sendto(m, (server, 53))
    try: s.recv(4096)
    except OSError: pass
    s.close()
ask(sys.argv[1], sys.argv[2].encode("latin-1"), int(sys.argv[3]), float(sys.argv[4]))'
        su -s /bin/sh nobody -c "python3 -I -c '$q' 127.0.0.53 $tag-user.example.com 1 2" >/dev/null 2>&1
        python3 -I -c "$q" 127.0.0.53 "$tag-a b\"q.example.com" 16 2
        python3 -I -c "$q" 127.0.0.1 $tag-silent.example.com 1 0.2   # nothing listens there
        getent hosts example.com >/dev/null
        sleep 5
        newlines "$elog" "$ei" "$es" | python3 -I -c '
import json, sys
cap, tag = sys.argv[1], sys.argv[2]
got = []
def val(m, f):  # "text", or hex when the text has a space or other characters
    v = m.split(" " + f + "=", 1)[1].split()[0]
    return v[1:-1] if v.startswith(chr(34)) else bytes.fromhex(v).decode("latin-1")
for ln in sys.stdin:
    if "auditd-modular-dnswatch QUERY" not in ln:
        continue
    e = json.loads(ln); m = (e.get("USER") or {}).get("msg") or ""
    if isinstance(m, dict): m = m.get("text", "")
    got.append((e["EVENT"].get("EventID"), e["EVENT"].get("DET"), m))
    if tag in m or "example.com" in m: open(cap, "a").write(ln)
by = lambda n: [g for g in got if val(g[2], "name") == n]
u, w, t = by(tag + "-user.example.com"), by(tag + "-a b" + chr(34) + "q.example.com"), by(tag + "-silent.example.com")
g = [x for x in by("example.com") if val(x[2], "comm") == "getent" and " type=A " in x[2]]
r = [(bool(u) and u[0][0] == 22 and u[0][1] == ["DET-088"] and " uid=65534 " in u[0][2] and val(u[0][2], "comm") == "python3"
      and " pid=-1 " not in u[0][2] and " server=127.0.0.53 " in u[0][2],
      "query of another user via the local resolver: EventID 22, DET-088, its process"),
     (bool(g) and " status=NOERROR " in g[0][2] and val(g[0][2], "results") != "" and " pid=-1 " not in g[0][2],
      "getent lookup: answer addresses and the process"),
     (bool(w) and " type=TXT " in w[0][2] and val(w[0][2], "comm") == "python3", "name with a space and a quote: written as hex, read back"),
     (bool(t) and " status=TIMEOUT " in t[0][2] and val(t[0][2], "comm") == "python3", "no answer: status=TIMEOUT with the process"),
     (not any("systemd-resolved" in x[2] for x in got), "the resolver forwarding a query is not recorded")]
for ok, x in r:
    print(("PASS" if ok else "FAIL") + "  #75 " + x)
sys.exit(sum(1 for ok, _ in r if not ok))' "$CAP/EVENT-test75.json" "$tag"
        r=$?; PASS=$((PASS + 5 - r)); FAIL=$((FAIL + r)); }

t76() { elog=/var/log/auditd-modular/audit.log
        [ -f "$elog" ] && systemctl is-active --quiet auditd-modular-enrich || { echo "SKIP  #76 enricher not installed"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test76.json"
        # attach to a child, read its registers and a word of its stack, write both back unchanged, detach
        out=$(python3 -I -c '
import ctypes, os, struct, time
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.restype = ctypes.c_long
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
pid = os.fork()
if pid == 0:
    time.sleep(20); os._exit(0)
assert libc.ptrace(16, pid, None, None) == 0          # PTRACE_ATTACH
os.waitpid(pid, 0)
regs = ctypes.create_string_buffer(27 * 8)            # struct user_regs_struct (x86_64)
assert libc.ptrace(12, pid, None, regs) == 0          # PTRACE_GETREGS
rsp = struct.unpack_from("27Q", regs.raw)[19]
ctypes.set_errno(0); word = libc.ptrace(2, pid, rsp, None)   # PTRACE_PEEKDATA
assert ctypes.get_errno() == 0
assert libc.ptrace(5, pid, rsp, word) == 0            # PTRACE_POKEDATA (the same word)
assert libc.ptrace(13, pid, None, regs) == 0          # PTRACE_SETREGS (the same registers)
assert libc.ptrace(17, pid, None, None) == 0          # PTRACE_DETACH
os.kill(pid, 9); os.waitpid(pid, 0)
print(pid, hex(rsp), os.getpid())') || { echo "FAIL  #76 injection test program failed"; FAIL=$((FAIL + 6)); return; }
        strace -f -o /dev/null ls /usr/bin >/dev/null 2>&1
        sleep 4
        newlines "$elog" "$ei" "$es" | python3 -I -c '
import json, sys
cap, child, rsp, me = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
mine, st = [], []
for ln in sys.stdin:
    if "\"SYSCALL\":\"ptrace\"" not in ln:
        continue
    e = json.loads(ln); sc = e["SYSCALL"]
    if sc.get("pid") == me:
        mine.append(e); open(cap, "a").write(ln)
    elif sc.get("exe") == "/usr/bin/strace":
        st.append(e)
req = lambda e: int(e["SYSCALL"]["ARGV"][0], 16)
by = lambda r: [e for e in mine if req(e) == r]
at, pk, sr = by(16), by(5), by(13)
r = [(len(at) == 1 and at[0]["EVENT"]["EventID"] == 10 and at[0]["EVENT"].get("DET") == ["DET-005"],
      "PTRACE_ATTACH: EventID 10, DET-005"),
     (len(pk) == 1 and pk[0]["EVENT"]["EventID"] == 8 and pk[0]["EVENT"].get("DET") == ["DET-089"]
      and pk[0]["EVENT"].get("Injection") == {"Request": "PTRACE_POKEDATA", "TargetProcessId": child, "Address": rsp},
      "PTRACE_POKEDATA: EventID 8, DET-089, request, target and address"),
     (len(sr) == 1 and sr[0]["EVENT"]["EventID"] == 8
      and sr[0]["EVENT"].get("Injection") == {"Request": "PTRACE_SETREGS", "TargetProcessId": child, "Address": None},
      "PTRACE_SETREGS: EventID 8, target"),
     (pk and "T1055.008" in pk[0]["EVENT"].get("MITRE", []), "MITRE T1055.008"),
     (not any(req(e) in (2, 12, 17) for e in mine), "reads and detach not recorded (PEEKDATA, GETREGS, DETACH)"),
     (0 < len(st) <= 4, "strace of a short command: only its attach recorded (%d records)" % len(st))]
for ok, x in r:
    print(("PASS" if ok else "FAIL") + "  #76 " + x)
sys.exit(sum(1 for ok, _ in r if not ok))' "$CAP/EVENT-test76.json" $out
        r=$?; PASS=$((PASS + 6 - r)); FAIL=$((FAIL + r)); }

TESTS=${*:-1 2 3 4 5 6 7 8 9}
for n in $TESTS; do
  if command -v "t$n" >/dev/null 2>&1; then "t$n"
  else echo "FAIL  #$n no such test"; FAIL=$((FAIL + 1)); fi
done
echo "== summary: pass=$PASS fail=$FAIL (tag $TAG, captures in $CAP)"
[ "$FAIL" -eq 0 ]
