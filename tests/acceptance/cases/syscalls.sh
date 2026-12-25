# shellcheck shell=sh
# Tests 10-20: modules 20 and 25, syscalls called with invalid arguments; raw devices; kill.
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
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
# The enricher's log is written after Laurel's: a fixed sleep before reading it failed under load. First an exec with
# a marker of its own (no $TAG: no checker matches it), then up to 20 s until the marker is in the file; the events
# of the test came before it. The watchers' own records (procwatch, dnswatch) keep the test's sleep for their delay.
flush_wait() { # flush_wait <file>; FLUSHED=1: nobody writes to it any more
  [ -z "${FLUSHED:-}" ] || return 0
  m="flush-$$-$(date +%s%N)"; sh -c ": $m"
  i=0; until tail -c 4000000 "$1" 2>/dev/null | grep -qF "$m" || [ $i -ge 40 ]; do sleep 0.5; i=$((i + 1)); done
}
newlines() { # newlines <file> <inode-then> <lines-then>
  flush_wait "$1"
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
