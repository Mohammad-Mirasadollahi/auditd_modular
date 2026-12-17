# shellcheck shell=sh
# Test 79: 32-bit syscalls (arch=b32 twins of every syscall rule). A static 32-bit program (tests/acceptance/sys32.c,
# no libc; built here with gcc -m32 -nostdlib) makes one i386 syscall per run: each run must give its rule's key and
# EventID, with SYSCALL.ARCH i386 and Laurel's i386 name. Arguments are harmless: our own files, invalid descriptors
# and paths, and the calls that would change the host (kexec, syslog clear, AF_ALG, userfaultfd, chroot) as nobody.
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
t79() { elog=/var/log/auditd-modular/audit.log
        [ -f "$elog" ] && systemctl is-active --quiet auditd-modular-enrich || { echo "SKIP  #79 enricher not installed"; return; }
        command -v setpriv >/dev/null || { echo "SKIP  #79 no setpriv"; return; }
        d=/var/tmp/$TAG-t79; mkdir -p "$d"; R=$d/sys32
        gcc -m32 -static -nostdlib -fno-pie -no-pie -fno-stack-protector -O1 -o "$R" "$REPO/tests/acceptance/sys32.c" 2>/dev/null \
          && "$R" 20 || { echo "SKIP  #79 cannot build or run a 32-bit program (gcc -m32, CONFIG_IA32_EMULATION)"; rm -rf "$d"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); rm -f "$CAP/EVENT-test79.json"
        man=$d/manifest; : > "$man"
        # run32 LABEL USER KEY EVENTID NAME NR [ARG...]: one 32-bit syscall, as root or as nobody
        run32() { l=$1 u=$2 k=$3 e=$4 n=$5; shift 5
                  if [ "$u" = nobody ]; then setpriv --reuid=65534 --regid=65534 --clear-groups "$R" "$@" & else "$R" "$@" & fi
                  p=$!; wait "$p"; echo "$p|$l|$k|$e|$n" >> "$man"; }
        f=$d/file; : > "$f"; lg=/var/log/$TAG-t79.log; : > "$lg"; ub=/usr/local/bin/.$TAG-t79; : > "$ub"
        run32 "memfd_create" root tactic_evasion_fileless 107 memfd_create 356 "s:$TAG" 0
        run32 "finit_module" root tactic_persistence_rootkit 6 finit_module 350 -1 s: 0
        run32 "delete_module" root tactic_persistence_rootkit 120 delete_module 129 s:acc_no_such_module 0
        run32 "ptrace attach" root tactic_evasion_injection 10 ptrace 26 16 999999999 0 0
        run32 "ptrace pokedata" root tactic_evasion_inject_write 8 ptrace 26 5 999999999 0 0
        run32 "bpf" root tactic_evasion_ebpf 122 bpf 357 9999 0 0
        run32 "process_vm_readv" root tactic_evasion_mem_access 10 process_vm_readv 347 999999999 0 0 0 0
        run32 "io_uring_setup" root tactic_evasion_iouring 124 io_uring_setup 425 0 0
        run32 "mknodat FIFO" root tactic_execution_pipe 17 mknodat 297 -100 "s:$d/fifo" 0x1180 0
        run32 "unshare" root tactic_privesc_namespace 114 unshare 310 0
        run32 "setns" root tactic_privesc_namespace 114 setns 346 -1 0
        run32 "mount" root tactic_evasion_mount 115 mount 21 s:none s:/nonexistent-acc s:tmpfs 0 0
        run32 "umount" root tactic_evasion_mount 115 umount 22 s:/nonexistent-acc
        run32 "umount2" root tactic_evasion_mount 115 umount2 52 s:/nonexistent-acc 0
        [ -f /root/.bash_history ] && run32 "link of the shell history" root tactic_evasion_history 101 link 9 s:/root/.bash_history "s:/root/.$TAG-t79h"
        rm -f "/root/.$TAG-t79h"
        run32 "open /proc/self/mem for writing" root tactic_evasion_proc_mem 25 open 5 s:/proc/self/mem 2
        run32 "openat /proc/self/mem for writing" root tactic_evasion_proc_mem 25 openat 295 -100 s:/proc/self/mem 2
        run32 "open of the running program for writing (ETXTBSY)" root tactic_evasion_exe_busy 25 open 5 "s:$R" 1
        run32 "file created in /run/systemd/system" root tactic_persistence_systemd 11 open 5 "s:/run/systemd/system/.$TAG-t79" 0x41 0x1a4
        rm -f "/run/systemd/system/.$TAG-t79"
        run32 "truncate64 in /usr/local/bin" root tactic_persistence_binary 102 truncate64 193 "s:$ub" 0 0
        rm -f "$ub"
        run32 "setxattr" root tactic_persistence_capability 105 setxattr 226 "s:$f" s:user.acc s:1 1 0
        run32 "chmod SUID" root tactic_privesc_suid 103 chmod 15 "s:$f" 0x9a4
        run32 "fchmodat2 SUID" root tactic_privesc_suid 103 fchmodat2 452 -100 "s:$f" 0x9a4 0
        run32 "userfaultfd (nobody)" nobody tactic_privesc_exploit 116 userfaultfd 374 0
        run32 "AF_ALG socket (nobody)" nobody tactic_privesc_exploit 116 socket 359 38 5 0
        run32 "kexec_load (nobody)" nobody tactic_privesc_kexec 121 sys_kexec_load 283 0 0 0 0
        run32 "chroot (nobody)" nobody tactic_privesc_namespace 114 chroot 61 s:/
        run32 "truncate64 of a log" root tactic_evasion_log_wipe 102 truncate64 193 "s:$lg" 0 0
        run32 "open O_TRUNC of a log" root tactic_evasion_log_wipe 11 open 5 "s:$lg" 0x201
        rm -f "$lg"
        run32 "utimensat_time64" root tactic_evasion_timestomp 2 utimensat_time64 412 -100 "s:$f" 0 0
        run32 "utime" root tactic_evasion_timestomp 2 utime 30 "s:$f" 0
        run32 "file created in /tmp" root tactic_exec_file_drop 11 open 5 "s:/tmp/$TAG-t79" 0x41 0x1a4
        rm -f "/tmp/$TAG-t79"
        run32 "creat in /var/tmp" root tactic_exec_file_drop 11 creat 8 "s:$d/creat" 0x1a4
        run32 "setuid32" root tactic_privesc_uid 111 setuid32 213 0
        run32 "setresuid32" root tactic_privesc_uid 111 setresuid32 208 0 0 0
        run32 "setuid (16-bit)" root tactic_privesc_uid 111 setuid 23 0
        run32 "setgid32" root tactic_privesc_uid 111 setgid32 214 0
        run32 "setreuid32 (unchanged)" root tactic_privesc_uid 111 setreuid32 203 -1 -1
        run32 "setregid32 (unchanged)" root tactic_privesc_uid 111 setregid32 204 -1 -1
        run32 "setresgid32 (unchanged)" root tactic_privesc_uid 111 setresgid32 210 -1 -1 -1
        run32 "fchown32 (bad descriptor)" root tactic_evasion_perm 104 fchown32 207 -1 0 0
        run32 "ftruncate64 (bad descriptor)" root tactic_evasion_file_truncate 102 ftruncate64 194 -1 0 0
        run32 "chmod" root tactic_privesc_perm 103 chmod 15 "s:$f" 0x1a4
        run32 "chown32" root tactic_evasion_perm 104 chown32 212 "s:$f" 0 0
        run32 "lchown32" root tactic_evasion_perm 104 lchown32 198 "s:$f" 0 0
        run32 "fchownat" root tactic_evasion_perm 104 fchownat 298 -100 "s:$f" 0 0 0
        run32 "FS_IOC32_SETFLAGS" root tactic_evasion_immutable 105 ioctl 54 -1 0x40046602 0
        run32 "FS_IOC_SETFLAGS (the 64-bit value)" root tactic_evasion_immutable 105 ioctl 54 -1 0x40086602 0
        run32 "setsockopt SO_ATTACH_FILTER" root tactic_evasion_socket_filter 123 setsockopt 366 -1 1 26 0 0
        run32 "syslog clear (nobody)" nobody tactic_evasion_log_wipe 128 syslog 103 5 0 0
        run32 "prctl PR_SET_NAME" root tactic_evasion_proc_name 113 prctl 172 15 s:acc-t79
        run32 "open O_TMPFILE" root tactic_evasion_fileless 107 open 5 s:/var/tmp 0x410001 0x180
        run32 "raw socket" root tactic_collection_raw_socket 126 socket 359 2 3 1
        run32 "unlink" root tactic_evasion_file_delete 26 unlink 10 "s:$f"
        sleep 4
        newlines "$elog" "$ei" "$es" | pyc python3 -I -c '
import json, sys
cap, man = sys.argv[1], sys.argv[2]
want = {}
for ln in open(man):
    p, label, key, eid, name = ln.rstrip("\n").split("|")
    want[int(p)] = (label, key, int(eid), name)
got = {}
for ln in sys.stdin:
    if "\"i386\"" not in ln:
        continue
    e = json.loads(ln)
    s = e.get("SYSCALL") or {}
    w = want.get(s.get("pid"))
    if w is None or s.get("ARCH") != "i386" or s.get("SYSCALL") != w[3]:
        continue
    got[s["pid"]] = e
    open(cap, "a").write(ln)
bad = 0
for p, (label, key, eid, name) in want.items():
    e = got.get(p)
    if e is None:
        ok, why = False, "no event"
    else:
        k, ev = e["SYSCALL"].get("key"), (e.get("EVENT") or {}).get("EventID")
        ok, why = k == key and ev == eid, "key %s, EventID %s" % (k, ev)
    print("%s  #79 32-bit %s (%s): key %s, EventID %d%s" % ("PASS" if ok else "FAIL", label, name, key, eid, "" if ok else " | got " + why))
    bad += not ok
sys.exit(bad)' "$CAP/EVENT-test79.json" "$man"
        tally 79 "$(wc -l < "$man")"
        rm -rf "$d"; }
