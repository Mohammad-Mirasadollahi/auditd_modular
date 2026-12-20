# Detection registry

Every detection in this repository, with the sources that justify it. A detection is not enabled until
its MITRE mapping **and** its technical source (man page or tool documentation) have been read and
support it. Anything inferred rather than read is said so in the notes.

Status flow: `Draft` → `Sources verified` → `Lab tested` → `Enabled`.
`Lab tested` means a non-destructive test in `tests/acceptance/run.sh` produced the expected event
(test numbers below) on the reference lab host (see [design.md](design.md#tested-environment)).
All sources were checked on 2026-12-13.

## MITRE ATT&CK v20 note
ATT&CK v20 (content version v20.1) changed several IDs that older audit rule sets still use:
- The **Defense Evasion** tactic is split into **TA0005 Stealth** and **TA0112 Defense Impairment**
  ([tactics](https://attack.mitre.org/tactics/enterprise/)).
- **T1562 / T1562.001** → **T1685 Disable or Modify Tools** ([T1685](https://attack.mitre.org/techniques/T1685/)).
- **T1562.012** → **T1685.004** Disable or Modify Linux Audit System Log ([link](https://attack.mitre.org/techniques/T1685/004/)).
- **T1070.002** → **T1685.006** Clear Linux or Mac System Logs ([link](https://attack.mitre.org/techniques/T1685/006/)).

Old IDs still redirect, but SIEM rules should store the current ones.

## Shared sources

| ID | Source | URL |
| :--- | :--- | :--- |
| S-LAUREL-CFG | Laurel `config.toml` | https://github.com/threathunters-io/laurel/blob/master/etc/laurel/config.toml |
| S-LAUREL-MAN | laurel(8) | https://github.com/threathunters-io/laurel/blob/master/man/laurel.8.md |
| S-LAUREL-ABOUT | laurel-about(7) | https://github.com/threathunters-io/laurel/blob/master/man/laurel-about.7.md |
| S-LAUREL-RULES | laurel-audit-rules(7) | https://github.com/threathunters-io/laurel/blob/master/man/laurel-audit-rules.7.md |
| S-LAUREL-REL | Laurel releases | https://github.com/threathunters-io/laurel/releases |
| S-AUDITCTL | auditctl(8) | https://man7.org/linux/man-pages/man8/auditctl.8.html |
| S-AUDITRULES | audit.rules(7) | https://man7.org/linux/man-pages/man7/audit.rules.7.html |
| S-AUDITDCONF | auditd.conf(5) | https://man7.org/linux/man-pages/man5/auditd.conf.5.html |
| S-NEO | Neo23x0 audit.rules | https://github.com/Neo23x0/auditd/blob/master/audit.rules |

Laurel keys must be checked against the **release tarball of the pinned version** (v0.8.2), not `master`:
for example, v0.8.2 uses `user-groups` where `master` uses `uid-groups`.

Man pages are man-pages 6.19 on man7.org: `https://man7.org/linux/man-pages/man<section>/<name>.<section>.html`
(for example `man2/execve.2.html`).

auditctl operator note (S-AUDITCTL): `n&v` is a "bit mask" (AND is non-zero), and `n&=v` is a "bit test"
(AND, then check that the result equals v). A `-w` watch on a directory is recursive ("will place a recursive watch
on the directory and its whole subtree"), and wildcards and `~` are not supported, so per-user paths are generated per host.

### Persistence research sources (checked 2026-12-13)
Used for DET-033..DET-053 and the module 31/32 extension of DET-015..DET-021.

| ID | Source | URL |
| :--- | :--- | :--- |
| E1 | Elastic Security Labs, "Linux Detection Engineering - A primer on persistence mechanisms" (R. Groenewoud, 2024-08-21) | https://www.elastic.co/security-labs/primer-on-persistence-mechanisms |
| E2 | Elastic, "... A Sequel on Persistence Mechanisms" (2024-08-30) | https://www.elastic.co/security-labs/sequel-on-persistence-mechanisms |
| E3 | Elastic, "... A Continuation on Persistence Mechanisms" (2025-01-27) | https://www.elastic.co/security-labs/continuation-on-persistence-mechanisms |
| E4 | Elastic, "... Approaching the Summit on Persistence Mechanisms" (2025-02-11) | https://www.elastic.co/security-labs/approaching-the-summit-on-persistence |
| E5 | Elastic, "... The Grand Finale on Linux Persistence" (2025-02-27) | https://www.elastic.co/security-labs/the-grand-finale-on-linux-persistence |
| B1 | Pepe Berba, "Hunting for Persistence in Linux (Part 1): Auditd, Sysmon, Osquery, and Webshells" | https://pberba.github.io/security/2021/11/22/linux-threat-hunting-for-persistence-sysmon-auditd-webshell/ |
| B2 | Berba, Part 2: Account Creation and Manipulation | https://pberba.github.io/security/2021/11/23/linux-threat-hunting-for-persistence-account-creation-manipulation/ |
| B3 | Berba, Part 3: Systemd, Timers, and Cron | https://pberba.github.io/security/2022/01/30/linux-threat-hunting-for-persistence-systemd-timers-cron/ |
| B4 | Berba, Part 4: Initialization Scripts and Shell Configuration | https://pberba.github.io/security/2022/02/06/linux-threat-hunting-for-persistence-initialization-scripts-and-shell-configuration/ |
| B5 | Berba, Part 5: Systemd Generators | https://pberba.github.io/security/2022/02/07/linux-threat-hunting-for-persistence-systemd-generators/ |
| PANIX | PANIX (Persistence Against *NIX), technique list and `modules/revert/revert_<name>.sh` (paths each technique writes) | https://github.com/Aegrah/PANIX |
| S-BFUZZY | bfuzzy auditd-attack rules | https://github.com/bfuzzy/auditd-attack/blob/master/auditd-attack.rules |
| M-STIX | MITRE ATT&CK STIX bundle, collection v20.1 (platforms and descriptions) | https://github.com/mitre-attack/attack-stix-data |

Technical sources for the new paths (each read for the exact directories it names):

| Source | URL |
| :--- | :--- |
| systemd.unit(5), "Unit File Load Path" (system and user search paths) | https://man7.org/linux/man-pages/man5/systemd.unit.5.html |
| systemd.generator(7) | https://man7.org/linux/man-pages/man7/systemd.generator.7.html |
| systemd.timer(5) | https://man7.org/linux/man-pages/man5/systemd.timer.5.html |
| cron(8), crontab(1) (Debian) | https://manpages.debian.org/bookworm/cron/cron.8.en.html, https://manpages.debian.org/bookworm/cron/crontab.1.en.html |
| anacrontab(5) | https://man7.org/linux/man-pages/man5/anacrontab.5.html |
| at(1) (Debian), FILES | https://manpages.debian.org/bookworm/at/at.1.en.html |
| udev(7) | https://man7.org/linux/man-pages/man7/udev.7.html |
| update-motd(5) (Ubuntu): "executed by pam_motd(8) as the root user at each login" | https://manpages.ubuntu.com/manpages/noble/man5/update-motd.5.html |
| XDG Autostart specification | https://specifications.freedesktop.org/autostart/latest/ |
| apt.conf(5): `DPkg::Pre-Invoke`/`Post-Invoke` run shell commands | https://manpages.debian.org/bookworm/apt/apt.conf.5.en.html |
| modules-load.d(5); modprobe.d(5) (`install`: "can be any shell command"); modules(5) | https://man7.org/linux/man-pages/man5/modules-load.d.5.html, https://manpages.debian.org/bookworm/kmod/modprobe.d.5.en.html, https://manpages.debian.org/bookworm/kmod/modules.5.en.html |
| bash(1) INVOCATION; Debian bash(1) (`/etc/bash.bashrc`) | https://man7.org/linux/man-pages/man1/bash.1.html, https://manpages.debian.org/bookworm/bash/bash.1.en.html |
| pam_env(8) (`/etc/environment`, `pam_env.conf`, `~/.pam_environment`) | https://man7.org/linux/man-pages/man8/pam_env.8.html |
| sshd(8) SSHRC (`~/.ssh/rc`, `/etc/ssh/sshrc`); sshd_config(5) `AuthorizedKeysFile` | https://manpages.debian.org/bookworm/openssh-server/sshd.8.en.html, https://man7.org/linux/man-pages/man5/sshd_config.5.html |
| pam.d(5); Debian libpam-modules file list (module directory) | https://manpages.debian.org/bookworm/libpam-runtime/pam.d.5.en.html, https://packages.debian.org/bookworm/amd64/libpam-modules/filelist |
| Python `site` module (`.pth` files, `sitecustomize`) | https://docs.python.org/3/library/site.html |
| polkit(8) (`/etc/polkit-1/rules.d`, `/usr/share/polkit-1/rules.d`) | https://manpages.debian.org/bookworm/polkitd/polkit.8.en.html |
| dbus-daemon(1) (system.d, system-services) | https://manpages.debian.org/bookworm/dbus-daemon/dbus-daemon.1.en.html |
| NetworkManager-dispatcher(8); networkd-dispatcher(8) ("Defaults to /etc/networkd-dispatcher:/usr/lib/networkd-dispatcher", run as root) | https://manpages.debian.org/bookworm/network-manager/NetworkManager-dispatcher.8.en.html, https://manpages.ubuntu.com/manpages/noble/man8/networkd-dispatcher.8.html |
| initramfs-tools(7) (hooks run while the image is built; boot scripts) | https://manpages.debian.org/bookworm/initramfs-tools-core/initramfs-tools.7.en.html |
| GNU GRUB manual, "Simple configuration" (`/etc/default/grub`, `/etc/grub.d`) | https://www.gnu.org/software/grub/manual/grub/html_node/Simple-configuration.html |
| capabilities(7), "File capabilities": stored in the xattr `security.capability` (set by setcap(8)) | https://man7.org/linux/man-pages/man7/capabilities.7.html |

ATT&CK v20.1 note for persistence: T1574.006 (Dynamic Linker Hijacking) and T1548.001 (Setuid and Setgid) are still
valid techniques but are **no longer listed under the Persistence tactic** (M-STIX). They remain the right mappings for
DET-017 and DET-027.

## Registry

Each event in the enricher's log names its detection in `EVENT.DET` and its techniques in `EVENT.MITRE`
([event-ids.md](event-ids.md)); `tests/event-ids/check.py` checks those lists against this registry.

**32-bit programs.** Every syscall rule (`-S`) has an `arch=b32` twin, so each detection below covers 32-bit
programs and `int 0x80` from 64-bit ones too, with the i386 names where they differ (`chown32`, `setuid32`,
`truncate64`, `utimensat_time64`, `umount`; `kexec_load` as its number 283, which Laurel names `sys_kexec_load`;
`FS_IOC32_SETFLAGS` 0x40046602 and also the 64-bit `FS_IOC_SETFLAGS` 0x40086602 for DET-063, since
`compat_sys_ioctl` passes the other commands on to `do_vfs_ioctl`; lab: a 32-bit `FS_IOC_GETFLAGS` 0x80086601
returned 0). Sources: the kernel's i386 table
https://github.com/torvalds/linux/blob/master/arch/x86/entry/syscalls/syscall_32.tbl , ausyscall(8)
https://man7.org/linux/man-pages/man8/ausyscall.8.html , include/uapi/linux/fs.h
https://github.com/torvalds/linux/blob/master/include/uapi/linux/fs.h , fs/ioctl.c
https://github.com/torvalds/linux/blob/master/fs/ioctl.c . Not covered: `socket` and `setsockopt` called
through `socketcall(2)` (family, type and option are in memory, which audit cannot filter): raw sockets (DET-031),
`AF_ALG` (DET-071) and socket filters (DET-064) of a 32-bit program that uses `socketcall` are not recorded; their
direct syscalls are. Lab tested (#79). Watches (`-w`) never had an arch: they see 32-bit syscalls as well.

| ID | Name | Key / module | MITRE | Technical sources | Status | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| DET-001 | Process execution | `tactic_execution` / 10 | [T1059](https://attack.mitre.org/techniques/T1059/) Command and Scripting Interpreter | execve(2), S-AUDITCTL, S-LAUREL-RULES | Lab tested (#1 #2 #7) | Generic execution telemetry. Sub-techniques T1059.004 / .006 for SIEM rules. |
| DET-002 | Fork tracking (support only) | `fork_tracking` / 11 | — (not an alert) | clone(2), S-LAUREL-RULES | Lab tested (after reboot: 500 threads → 0 events, 20 forks → 20 events; acceptance 1–61 pass) | Thread filter fixed to `a0&0x100` (clone flags are the first syscall argument, clone(2) VERSIONS; lab data: forks `a0=0x1200011`, threads `a0=0xd0f00`). Laurel's guidance uses `a2` (a pointer), which let 5 274 thread clones through in 20 min. `clone3` no longer tracked: flags are in `struct clone_args` (clone(2)), glibc creates threads with it (lab-observed). See [performance.md](performance.md#findings). |
| DET-003 | Fileless execution (memfd_create) | `tactic_evasion_fileless` / 20 | [T1620](https://attack.mitre.org/techniques/T1620/) Reflective Code Loading | memfd_create(2) | Lab tested (#10) | T1620 mentions anonymous in-memory files but not memfd by name. The mapping is inferred. |
| DET-004 | Kernel module load/unload | `tactic_persistence_rootkit` / 20 | [T1547.006](https://attack.mitre.org/techniques/T1547/006/) Kernel Modules and Extensions | init_module(2), delete_module(2), S-NEO, [ima_policy](https://www.kernel.org/doc/Documentation/ABI/testing/ima_policy), [ima_api.c](https://github.com/torvalds/linux/blob/master/security/integrity/ima/ima_api.c) | Lab tested (#11, #78) | EventID 6 carries `EVENT.Module` {Name, Path, Hashes, Signature}: `Signature` {Signed, Issuer, KeyId, HashAlgorithm} is read by the enricher from the module file (appended PKCS#7 signature: kernel include/linux/module_signature.h https://github.com/torvalds/linux/blob/master/include/linux/module_signature.h, module-signing https://www.kernel.org/doc/html/latest/admin-guide/module-signing.html, RFC 5652 https://www.rfc-editor.org/rfc/rfc5652#section-5.3; the file is read as it is when the event is processed: inferred to be the loaded one, compare Hashes; lab: equal to `modinfo` signer, sig_key, sig_hashalgo); the name from the KERN_MODULE record, the file and its hash from the IMA INTEGRITY_RULE record (`deploy.sh --ima`, policy `audit func=MODULE_CHECK`); IMA audits a file once a boot until it changes, so a reload of the same file has no hash (docs/event-ids.md) |
| DET-005 | ptrace: a process takes control of another | `tactic_evasion_injection` / 20 | [T1055.008](https://attack.mitre.org/techniques/T1055/008/) Ptrace System Calls | ptrace(2) https://man7.org/linux/man-pages/man2/ptrace.2.html (`PTRACE_ATTACH`, `PTRACE_SEIZE`, `PTRACE_TRACEME`), include/uapi/linux/ptrace.h https://github.com/torvalds/linux/blob/master/include/uapi/linux/ptrace.h (request numbers 16, 0x4206, 0) | Lab tested (#12, #76) | EventID 10. Only the requests that start tracing are recorded (`-F a0=`): the requests a tracer makes after it (read registers or memory, continue, step, syscall stops) are not, as one `strace ls` made 658 records, 2 of them the attach (lab). Writes into the tracee are DET-089. |
| DET-089 | ptrace: code or registers of another process written (Sysmon 8) | `tactic_evasion_inject_write` / 20 | [T1055.008](https://attack.mitre.org/techniques/T1055/008/) Ptrace System Calls (the technique page names `PTRACE_POKETEXT` and `PTRACE_SETREGS`) | ptrace(2) https://man7.org/linux/man-pages/man2/ptrace.2.html (`PTRACE_POKETEXT`, `PTRACE_POKEDATA`: copy a word into the tracee's memory; `PTRACE_POKEUSER`: into its USER area; `PTRACE_SETREGS`, `PTRACE_SETFPREGS`, `PTRACE_SETREGSET`: modify its registers), include/uapi/linux/ptrace.h https://github.com/torvalds/linux/blob/master/include/uapi/linux/ptrace.h (request numbers 4, 5, 6, 0x4205), arch/x86/include/uapi/asm/ptrace-abi.h https://github.com/torvalds/linux/blob/master/arch/x86/include/uapi/asm/ptrace-abi.h (13, 15 on x86) | Lab tested (#76) | EventID 8 with `EVENT.Injection` (request, target pid, address). Debuggers write breakpoints with `PTRACE_POKETEXT` and change registers: expect these from `gdb` and similar tools (exclude by `exe` in the config file). Failed requests are recorded too. Sysmon 8 (CreateRemoteThread) has no direct Linux counterpart: inferred as the closest one. |
| DET-006 | eBPF program load | `tactic_evasion_ebpf` / 20 | [T1205.002](https://attack.mitre.org/techniques/T1205/002/) Socket Filters | bpf(2), S-NEO | Lab tested (#13) | Partial fit: T1205.002 covers BPF socket-filter backdoors, not all eBPF loads. |
| DET-007 | Audit/Laurel config tampering | `tactic_evasion_tamper` / 20 | [T1685.004](https://attack.mitre.org/techniques/T1685/004/) | S-AUDITCTL (`-w -p wa`) | Lab tested (#14 #67) | Watches `/etc/audit/`, `/etc/laurel/`, their logs, and `/etc/auditd-modular/` (the config file decides which events reach the SIEM; docs/config.md section 13). |
| DET-008 | Cross-process memory access | `tactic_evasion_mem_access` / 25 | [T1055](https://attack.mitre.org/techniques/T1055/) Process Injection | process_vm_readv(2) | Lab tested (#15) | process_vm_writev is not named on the T1055 page. The mapping is inferred. |
| DET-009 | io_uring use | `tactic_evasion_iouring` / 25 | none found | io_uring_setup(2) | Lab tested (#16), telemetry only | No ATT&CK technique describes io_uring audit evasion. Hunting telemetry, not an alert. |
| DET-010 | Named pipe / device node | `tactic_execution_pipe` / 25 | [T1559](https://attack.mitre.org/techniques/T1559/) Inter-Process Communication | mknod(2), mkfifo(3) | Lab tested (#6) | Partial fit. `mkfifo` calls `mknodat` (strace). |
| DET-090 | Named pipe opened (Sysmon 18) | `tactic_execution_pipe_open` / 25 | [T1559](https://attack.mitre.org/techniques/T1559/) Inter-Process Communication | fifo(7) https://man7.org/linux/man-pages/man7/fifo.7.html (a FIFO is entered into the file system and opened by name; both ends open it before data passes), open(2) https://man7.org/linux/man-pages/man2/open.2.html, auditctl(8) https://man7.org/linux/man-pages/man8/auditctl.8.html (`filetype` field; the `filesystem` rule list), include/uapi/linux/magic.h https://github.com/torvalds/linux/blob/master/include/uapi/linux/magic.h (`PIPEFS_MAGIC` 0x50495045) | Lab tested (#77) | EventID 18, every successful open of a FIFO by either end, every user, 64- and 32-bit. Anonymous pipes reopened through `/dev/fd/N` (bash `<(...)`) or `/dev/stdin` have the FIFO file type too; the `never,filesystem` rule for pipefs leaves them out (lab: before it, `cat <(echo x)` made a record of `/dev/fd/63`; after, none). Idle lab: no FIFO open in 10 minutes. Opens with `O_PATH` (they resolve the name and open no end of the pipe; open(2) "O_PATH") are left out by `never` rules for `open` and `openat`; `openat2` passes its flags in a structure audit does not record, so an `O_PATH` `openat2` of a FIFO is still recorded. A FIFO used as a reverse-shell relay (`mkfifo f; sh -i < f | nc ... > f`) gives 17 and two 18. Sysmon 18 as the counterpart: inferred (a FIFO has no client and server). |
| DET-091 | Program started by a web service (web shell) | `tactic_execution` and its variants / 10 (EventID 1) | [T1505.003](https://attack.mitre.org/techniques/T1505/003/) Web Shell | MITRE T1505.003 https://attack.mitre.org/techniques/T1505/003/ ("A Web shell may provide a set of functions to execute or a command-line interface on the system that hosts the Web server"; its detection strategy: "execution of unexpected system utilities ... by apache/nginx"), Laurel laurel(8) `[label-process]` https://github.com/threathunters-io/laurel/blob/master/man/laurel.8.md (`label-exe` is applied "when Laurel first sees a process", `propagate-labels` passes labels "to child processes"), PHP `system()` https://www.php.net/manual/en/function.system.php ("executes the given command") | B1 | Lab tested (#80) | The enricher adds DET-091 and T1505.003 to an EventID 1 event, whatever its key (`tactic_execution`, `_tmp`, `tactic_privesc_exec`), when the real user (`SYSCALL.UID`) is `www-data`, `nginx`, `apache`, `httpd`, `wwwrun`, `caddy` or `lighttpd`, or when the process carries Laurel's label `web_server` (`laurel/config.toml`: nginx, Apache, lighttpd, Caddy and php-fpm; the label passes to every descendant, so `curl` run by a `sh` run by php-fpm is found, and a process that left its parent (`setsid`, double fork) or became root keeps it). Not the server's own start or reload (the label is set on its own exec, lab: dpkg's exec event carries `software_mgmt`). The reason is that `auid` is unset for everything a service starts, so dropping `auid=unset` events hides web shells, and keeping only "parent is nginx" misses all but the first command. No `auid` filter. A server at another path, or Tomcat/Jetty (java with `-Dcatalina.base` / `-Djetty.base`): `deploy.sh --host-rules` runs `scripts/gen-laurel-roles.sh`, which writes a `label-exe` or `label-argv` line for each running one (sources: laurel(8) `label-exe`/`label-argv`, proc_pid_exe(5), Tomcat RUNNING.txt `CATALINA_BASE`, Jetty operations guide `jetty.base`; lab: a copy of dash at an odd path and one started as `java -Dcatalina.base=..` got the label after the config was installed and auditd restarted, #81 tests the generator). Other web users: add a `label-exe` line to Laurel's config. Noise to expect: PHP `mail()` (sendmail), image tools, `rotatelogs`; drop them with a config rule on `EVENT.DET` and `SYSCALL.exe`. A web shell that runs no program (PHP `eval`, file writes, sockets) is not seen here: see DET-053 and module 50. Started before Laurel: no label, the user rule still applies. Lab: acceptance #80 (Laurel label and user, auid unset under `systemd-run`). Kernel key by uid was rejected: a rule before module 10 hides DET-068/DET-069 keys (first match wins), after it never matches. |
| DET-011 | Namespace manipulation | `tactic_privesc_namespace` / 25 | [T1611](https://attack.mitre.org/techniques/T1611/) Escape to Host | unshare(2), setns(2) | Lab tested (#17) | T1611 names `unshare`; setns is not named. |
| DET-012 | Mount manipulation | `tactic_evasion_mount` / 25 | [T1611](https://attack.mitre.org/techniques/T1611/) Escape to Host; [T1564.013](https://attack.mitre.org/techniques/T1564/013/) Bind Mounts (hiding `/proc/<pid>`, per its description) | mount(2), move_mount(2), umount(2) | Lab tested (#18) | |
| DET-013 | Raw memory/disk read | `tactic_cred_raw_mem` / 25, `tactic_cred_raw_disk` / 32 (generated) | none (T1006 is not a Linux technique) | S-AUDITCTL, [sysfs-block](https://www.kernel.org/doc/Documentation/ABI/stable/sysfs-block) (`/sys/block/<disk>/<partition>/partition`), [sysfs-block-dm](https://www.kernel.org/doc/Documentation/ABI/testing/sysfs-block-dm) | Lab tested (#19), telemetry only | The disk watches are written per host by `scripts/gen-host-rules.sh` from `/sys/block`: the disks (sd, vd, xvd, hd, nvme, mmcblk), their partitions, and the device-mapper (`dm-N`: LVM, LUKS; `/dev/mapper/*` are symlinks to them) and md devices, where the file systems are; before, only whole disks were watched, and a raw read of the root logical volume was not recorded (review 2026-12-17; lab: a `dd` through `/dev/mapper/...` is recorded, no other read of those devices in 10 minutes). Run `deploy.sh --host-rules` again after adding a disk or a volume. |
| DET-014 | Signal sent to end or stop a process (sender side) | `tactic_evasion_kill` / 25 | [T1685](https://attack.mitre.org/techniques/T1685/) Disable or Modify Tools | kill(2) https://man7.org/linux/man-pages/man2/kill.2.html, tkill(2) (incl. tgkill) https://man7.org/linux/man-pages/man2/tkill.2.html, rt_sigqueueinfo(2) https://man7.org/linux/man-pages/man2/rt_sigqueueinfo.2.html, pidfd_send_signal(2) https://man7.org/linux/man-pages/man2/pidfd_send_signal.2.html, signal(7) https://man7.org/linux/man-pages/man7/signal.7.html | Lab tested (#20 #65) | All six signal syscalls, 64- and 32-bit, every user (no `auid` filter: a web shell or a service has `auid` unset). Every signal except 0 (existence check), `SIGCHLD` 17, `SIGCONT` 18, `SIGURG` 23 (Go preemption), `SIGWINCH` 28 and 32/33 (glibc internal, signal(7) "Real-time signals"); `SIGSTOP` and the stop signals are kept. Signal in `a1` (kill, tkill, rt_sigqueueinfo, pidfd_send_signal) or `a2` (tgkill, rt_tgsigqueueinfo). The event's `OBJ_PID.opid` is the target (lab). The victim side is DET-080. Lab: no such signal on the idle lab host in 2 minutes. |
| DET-015 | systemd/init persistence | `tactic_persistence_systemd`, `tactic_persistence_init` / 30 | [T1543.002](https://attack.mitre.org/techniques/T1543/002/) Systemd Service | S-AUDITCTL | Lab tested (#21) | `/etc/rc.local` maps to [T1037.004](https://attack.mitre.org/techniques/T1037/004/) RC Scripts (description names `rc.local`, M-STIX). |
| DET-016 | Cron persistence | `tactic_persistence_cron` / 30 | [T1053.003](https://attack.mitre.org/techniques/T1053/003/) Cron | S-AUDITCTL | Lab tested (#22) | |
| DET-017 | Dynamic linker hijacking | `tactic_persistence_ldpreload` / 30 | [T1574.006](https://attack.mitre.org/techniques/T1574/006/) Dynamic Linker Hijacking | ld.so(8) | Lab tested (#23) | `LD_PRELOAD` in the environment is captured by Laurel (`execve-env`); see the limitations in design.md. |
| DET-018 | SSH config/keys | `tactic_persistence_ssh` / 30 | [T1098.004](https://attack.mitre.org/techniques/T1098/004/) SSH Authorized Keys | sshd_config(5) | Lab tested (#24) | |
| DET-019 | PAM modification | `tactic_persistence_pam` / 30 | [T1556.003](https://attack.mitre.org/techniques/T1556/003/) Pluggable Authentication Modules | pam(8) | Lab tested (#25) | |
| DET-020 | Account changes | `tactic_persistence_account` / 30 | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Local Account | S-AUDITCTL | Lab tested (#26) | |
| DET-021 | Shell profile modification | `tactic_persistence_shell` / 30 | [T1546.004](https://attack.mitre.org/techniques/T1546/004/) Unix Shell Configuration Modification | S-AUDITCTL | Lab tested (#27) | |
| DET-022 | Timestomping | `tactic_evasion_timestomp` / 35 | [T1070.006](https://attack.mitre.org/techniques/T1070/006/) Timestomp | utimensat(2), utime(2) | Lab tested (#3) | `touch -t` calls `utimensat` (strace). |
| DET-023 | File delete / rename / truncate | `tactic_evasion_file_delete`, `tactic_evasion_file_truncate` / 35 | [T1070.004](https://attack.mitre.org/techniques/T1070/004/) File Deletion | unlink(2), rename(2), truncate(2) | Lab tested (#4) | |
| DET-024 | Log wipe | `tactic_evasion_log_wipe` / 35 | [T1685.006](https://attack.mitre.org/techniques/T1685/006/) | S-AUDITCTL (`dir`), open(2) (`O_TRUNC`) | Lab tested (#29 #30) | Covers delete, truncate and `> file` (open with `O_TRUNC`) under `/var/log`. |
| DET-025 | shadow/gshadow access | `tactic_cred_access` / 34 | [T1003.008](https://attack.mitre.org/techniques/T1003/008/) /etc/passwd and /etc/shadow | S-AUDITCTL | Lab tested (#31) | |
| DET-026 | sudoers modification | `tactic_privesc_sudo` / 34 | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) Sudo and Sudo Caching | sudoers(5) | Lab tested (#32) | |
| DET-027 | Permission change (chmod/SUID) | `tactic_privesc_perm` / 40 | [T1548.001](https://attack.mitre.org/techniques/T1548/001/) Setuid and Setgid; [T1222.002](https://attack.mitre.org/techniques/T1222/002/) (names chmod) | chmod(2) | Lab tested (#33) | `fchmodat2` is audited by number (452 on x86_64): auditd 3.1.2 did not know its name, 4.1 does, the number loads on both. |
| DET-028 | UID/GID change | `tactic_privesc_uid` / 40 | [T1548](https://attack.mitre.org/techniques/T1548/) Abuse Elevation Control Mechanism | setuid(2), setreuid(2), setresuid(2) | Lab tested (#34) | |
| DET-029 | Outbound connection or datagram | `tactic_c2_network_out` / 50 (filter: 49, generated) | [T1071](https://attack.mitre.org/techniques/T1071/) Application Layer Protocol | connect(2), send(2), sendmmsg(2), socketcall(2), S-AUDITCTL (`saddr_fam`, `exe`) | Lab tested (#5 #66) | `connect`, and `sendto`/`sendmsg`/`sendmmsg` with an IPv4/IPv6 address (UDP without connect), 64- and 32-bit, 32-bit `socketcall` (`a0` 3, 11, 16, 20). Lab: before this, UDP `sendto` and a 32-bit program's connects were not recorded. No success filter: non-blocking connects return EINPROGRESS. System programs on the trusted list are not recorded as services: [network.md](network.md). Inbound connections are not possible with audit (no peer address on `accept`, lab). |
| DET-030 | Listening port (bind) | `tactic_c2_network_bind` / 50 | [T1571](https://attack.mitre.org/techniques/T1571/) Non-Standard Port | bind(2), socketcall(2) | Lab tested (#5) | Moderate fit. 64- and 32-bit, 32-bit `socketcall` `a0` = 2. |
| DET-031 | Raw socket creation (AF_INET, AF_INET6, AF_PACKET) | `tactic_collection_raw_socket` / 50 | [T1040](https://attack.mitre.org/techniques/T1040/) Network Sniffing; [T1095](https://attack.mitre.org/techniques/T1095/) | socket(2), packet(7), S-AUDITCTL (`&=`) | Lab tested (#35) | `type` may carry `SOCK_CLOEXEC`/`SOCK_NONBLOCK`, so the rule uses the bit test `a1&=3`. |
| DET-032 | Telemetry watchdog (SIEM) | Laurel `marker` | [T1685.004](https://attack.mitre.org/techniques/T1685/004/) | S-LAUREL-CFG (`marker`, `statusreport-period`) | Draft | Laurel 0.8.2 writes the marker and status report to **syslog**, not to its audit log. The watchdog must read syslog, or alert when no audit events arrive for N minutes. |

### Persistence extension (modules 31 and 32)
Module 31 is static; module 32 is generated per host by `scripts/gen-host-rules.sh` (paths that exist on that host,
per-user files). Lab-tested with acceptance tests #36–#42 (22/22 pass, full regression 39/39). DET-036, DET-041 and DET-053 are not yet tested (see Open items).

| ID | Name | Key / module | MITRE | Technical sources | Threat references | Status | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| DET-033 | systemd user units, runtime units, timers | `tactic_persistence_systemd` / 31, 32 | [T1543.002](https://attack.mitre.org/techniques/T1543/002/) Systemd Service; timers [T1053.006](https://attack.mitre.org/techniques/T1053/006/) | systemd.unit(5), systemd.timer(5) | E1, B3, PANIX (systemd) | Lab tested (#36) | T1543.002 names `/systemd/user` under `$HOME`; T1053.006 names `~/.config/systemd/user/`. `/run/systemd/system` is session-only (systemd itself writes there). E1 headings say "T1453", a typo for T1543. |
| DET-034 | systemd generators | `tactic_persistence_generator` / 31, 32 | [T1543.002](https://attack.mitre.org/techniques/T1543/002/) | systemd.generator(7) | E1, B5, PANIX (generator_persistence) | Lab tested (#36) | T1543.002 explicitly covers generators (M-STIX). Generators run as root early at boot and on every daemon-reload. |
| DET-035 | SysV init scripts, runlevel links, RHEL rc.local | `tactic_persistence_init` / 31, 32 | [T1037](https://attack.mitre.org/techniques/T1037/); rc.local [T1037.004](https://attack.mitre.org/techniques/T1037/004/) | (Elastic/Berba paths; `/etc/rc.d/rc.local` RHEL) | E2, B4, PANIX (initd_backdoor, rc_local_backdoor), S-NEO | Lab tested (#37) | systemd runs init.d scripts through systemd-sysv-generator. |
| DET-036 | at, anacron, cron access files | `tactic_persistence_cron` / 31, 32 | [T1053.002](https://attack.mitre.org/techniques/T1053/002/) At; [T1053.003](https://attack.mitre.org/techniques/T1053/003/) Cron | at(1), anacrontab(5), crontab(1) | E1, PANIX (at), S-NEO, S-BFUZZY | Sources verified | Debian at jobs are in `/var/spool/cron/atjobs`, already covered by the module 30 watch on `/var/spool/cron/`. T1053.002 names `at.allow`/`at.deny`. |
| DET-037 | MOTD scripts | `tactic_persistence_motd` / 31 | [T1037](https://attack.mitre.org/techniques/T1037/) (inferred) | update-motd(5) | E2, B4, PANIX (motd_backdoor) | Lab tested (#37) | No ATT&CK technique names MOTD (M-STIX). T1037 follows E2: the scripts run as root at each login. |
| DET-038 | udev rules | `tactic_persistence_udev` / 31 | [T1546.017](https://attack.mitre.org/techniques/T1546/017/) Udev Rules | udev(7) | E2, PANIX (udev) | Lab tested (#37) | T1546.017 lists the same rule directories and `RUN+=`. |
| DET-039 | XDG autostart | `tactic_persistence_autostart` / 32 | [T1547.013](https://attack.mitre.org/techniques/T1547/013/) XDG Autostart Entries | XDG autostart spec | E1, PANIX (xdg) | Lab tested (#41) | Only effective with a desktop session; generated only where the directories exist. |
| DET-040 | Package manager hooks (APT, DNF/YUM plugins) | `tactic_persistence_pkg_hook` / 32 | [T1546.016](https://attack.mitre.org/techniques/T1546/016/) Installer Packages (inferred) | apt.conf(5) | E2, PANIX (package_manager_persistence) | Lab tested (#40) | T1546.016 names maintainer scripts only, not APT hooks or yum plugins; mapping follows E2. |
| DET-041 | Package maintainer scripts | `tactic_persistence_pkg_scripts` / 32 | [T1546.016](https://attack.mitre.org/techniques/T1546/016/) | T1546.016 (`preinst`, `postinst`, `prerm`, `postrm`); `/var/lib/dpkg/info` verified on the lab host (not named in dpkg(1)) | E4, PANIX (malicious_package) | Sources verified | Every package install writes here; expect events labeled `software_mgmt`. |
| DET-042 | Kernel module autoload configuration | `tactic_persistence_kmod_conf` / 31 | [T1547.006](https://attack.mitre.org/techniques/T1547/006/) | modules-load.d(5), modprobe.d(5), modules(5) | E3, PANIX (lkm), S-NEO | Lab tested (#37) | T1547.006 does not name these files; they are how modules load at boot. modprobe.d `install` can run any shell command. |
| DET-043 | Shell and login environment (system, root, per-user, skeleton) | `tactic_persistence_shell` / 31, 32 | [T1546.004](https://attack.mitre.org/techniques/T1546/004/) | bash(1), Debian bash(1), pam_env(8) | E1, B4, PANIX (shell_profile) | Lab tested (#38) | T1546.004 names the bash and zsh files used here. `/etc/environment`, `pam_env.conf`, `~/.pam_environment` and `/etc/skel` are inferred additions (environment injection, new-account seeding). |
| DET-044 | SSH per-user keys and rc scripts | `tactic_persistence_ssh` / 32 | [T1098.004](https://attack.mitre.org/techniques/T1098/004/) | sshd_config(5) `AuthorizedKeysFile`, sshd(8) SSHRC | E1, E3, B2, PANIX (authorized_keys) | Lab tested (#42) | Specific files are watched (not the whole `~/.ssh`) to avoid `known_hosts` noise; a missing `~/.ssh` is watched for creation. `~/.ssh/rc` and `/etc/ssh/sshrc` are inferred (they run at every SSH login). |
| DET-045 | PAM module files | `tactic_persistence_pam` / 32 | [T1556.003](https://attack.mitre.org/techniques/T1556/003/) | pam.d(5), Debian libpam-modules file list | E4, PANIX (pam) | Lab tested (#40) | T1556.003 names `pam_unix.so`. The directory is architecture-specific; the generator watches the real path (not usr-merge symlinks). |
| DET-046 | Python startup hooks | `tactic_persistence_python` / 32 | [T1546.018](https://attack.mitre.org/techniques/T1546/018/) Python Startup Hooks | Python `site` docs | — | Lab tested (#41) | T1546.018 names `.pth` files, `sitecustomize.py`, `usercustomize.py`. Site dirs come from `site.getsitepackages()` on each host; session-only syscall rules, because pip installs write there. |
| DET-047 | polkit rules | `tactic_persistence_polkit` / 32 | none found (telemetry) | polkit(8) | E5, PANIX (polkit), S-NEO | Lab tested (#40) | No ATT&CK technique (M-STIX). E5 calls T1543 the "closest match". |
| DET-048 | D-Bus system services and policy | `tactic_persistence_dbus` / 32 | none found (telemetry) | dbus-daemon(1) | E5, PANIX (dbus) | Lab tested (#40) | No ATT&CK technique (M-STIX). E5 suggests T1543. |
| DET-049 | Network dispatcher scripts | `tactic_persistence_netdispatch` / 32 | none found (telemetry) | NetworkManager-dispatcher(8), networkd-dispatcher(8) | E5, PANIX (network_manager) | Lab tested (#40) | No ATT&CK technique (M-STIX). networkd-dispatcher (used on Ubuntu servers) is the systemd-networkd equivalent; it is an inferred addition. |
| DET-050 | Boot chain: GRUB, initramfs, dracut, /boot | `tactic_persistence_boot` / 31, 32 | [T1542](https://attack.mitre.org/techniques/T1542/) Pre-OS Boot (inferred) | GNU GRUB manual, initramfs-tools(7) | E5, PANIX (grub, initramfs), S-NEO (`/boot` writes) | Lab tested (#38) | T1542 does not name GRUB or initramfs; mapping follows E5. Kernel updates write here (labeled `software_mgmt`). |
| DET-051 | System binary replacement | `tactic_persistence_binary` / 31 | [T1554](https://attack.mitre.org/techniques/T1554/) Compromise Host Software Binary | S-AUDITCTL (`dir`, `perm`) | E2, PANIX (system_binary_backdoor), S-NEO (`/usr` writes) | Lab tested (#39) | Session writes to `/usr/{,local/}{bin,sbin}`. `perm=w` only, so chmod/SUID still reaches DET-027. |
| DET-052 | File capabilities and other xattrs (setcap, setfacl, hidden data) | `tactic_persistence_capability` / 31 | [T1548](https://attack.mitre.org/techniques/T1548/) (inferred); [T1222.002](https://attack.mitre.org/techniques/T1222/002/) (ACLs, `system.posix_acl_*`); [T1564.014](https://attack.mitre.org/techniques/T1564/014/) Extended Attributes | capabilities(7), xattr(7), setxattr(2) | E2, PANIX (cap_backdoor), S-NEO (perm_mod) | Lab tested (#39) | T1548's description does not mention capabilities (M-STIX); mapping follows E2. All session xattr writes are recorded; the SIEM should alert on `security.capability`. Lab: the per-user systemd manager removes xattrs on cgroupfs at every user-service restart (572 events in 10 min); `/sys/fs/cgroup` is excluded with a `never` rule (takes effect after the next reboot). |
| DET-053 | Web roots | `tactic_persistence_webshell` / 32 | [T1505.003](https://attack.mitre.org/techniques/T1505/003/) Web Shell | S-AUDITCTL | B1, E3, PANIX (web_shell) | Sources verified | Generated only if `/var/www` exists; other web roots must be added per role. |

Also added in module 31 for existing entries: `/etc/shells` (DET-020; E3 "System User Backdoors"), `/etc/skel` (DET-043).

Not covered, by design:
- **git hooks and git config** (E2, PANIX): per repository, so they cannot be watched statically.
- **Malicious containers** (E4, T1610): belong to container runtime telemetry.
- **Kernel module files in `/usr/lib/modules`**: loading is caught by DET-004 instead.
- **Upstart** (`/etc/init/`, E2): obsolete.

### Defense evasion extension (modules 05, 26, 45 and 32)
ATT&CK v20.1 has no single Defense Evasion tactic: the techniques are under **TA0005 Stealth** and **TA0112 Defense
Impairment**. All Linux techniques of both tactics (98, from M-STIX) were reviewed; this section adds what auditd
can see as a syscall or file event. Lab-tested on the main server (Ubuntu 26.04, kernel 7.0, auditd 4.1.2):
acceptance tests #43–#53, 79/79 with the full regression; no system noise on the new keys in the first 8.6 minutes.

Sources for this section (checked 2026-12-13):

| ID | Source | URL |
| :--- | :--- | :--- |
| EL | Elastic detection-rules, Linux `defense_evasion_*` rules (71 files; the rule used is named per entry). They still use pre-v20 IDs (T1562.x, T1070.002); the mapping below is v20.1. | https://github.com/elastic/detection-rules/tree/main/rules/linux |
| M-STIX | ATT&CK v20.1 technique descriptions | https://github.com/mitre-attack/attack-stix-data |
| update-ca-certificates(8) | Debian CA store | https://manpages.debian.org/bookworm/ca-certificates/update-ca-certificates.8.en.html |
| update-ca-trust(8) | RHEL CA store (`/etc/pki/ca-trust/source/anchors/`) | https://www.mankier.com/8/update-ca-trust |
| ufw-framework(8) | ufw files (`/etc/ufw`, `/etc/default/ufw`, `user.rules`) | https://manpages.ubuntu.com/manpages/noble/man8/ufw-framework.8.html |
| firewalld | configuration directories (`/etc/firewalld`) | https://firewalld.org/documentation/configuration/directories.html |
| apparmor(7), apparmor_parser(8) | `/etc/apparmor.d`; apparmorfs at `/sys/kernel/security/apparmor` | https://manpages.debian.org/bookworm/apparmor/apparmor.7.en.html, https://manpages.debian.org/bookworm/apparmor/apparmor_parser.8.en.html |
| selinux_config(5) | `/etc/selinux/config` | https://man7.org/linux/man-pages/man5/selinux_config.5.html |
| sysctl.d(5) | `/etc/sysctl.d`, `/run/sysctl.d`, `/usr/local/lib/sysctl.d`, `/usr/lib/sysctl.d` | https://man7.org/linux/man-pages/man5/sysctl.d.5.html |
| journald.conf(5), rsyslog.conf(5) | logging configuration | https://man7.org/linux/man-pages/man5/journald.conf.5.html, https://manpages.debian.org/bookworm/rsyslog/rsyslog.conf.5.en.html |
| bash(1) | `HISTFILE`, `~/.bash_history` | https://man7.org/linux/man-pages/man1/bash.1.html |
| doas.conf(5) | `/etc/doas.conf` | https://manpages.debian.org/bookworm/opendoas/doas.conf.5.en.html |
| chown(2) | ownership syscalls | https://man7.org/linux/man-pages/man2/chown.2.html |
| ioctl_iflags(2), chattr(1) | `FS_IOC_SETFLAGS`, `FS_IMMUTABLE_FL` | https://man7.org/linux/man-pages/man2/ioctl_iflags.2.html, https://man7.org/linux/man-pages/man1/chattr.1.html |
| socket(7) | `SO_ATTACH_FILTER`, `SO_ATTACH_BPF` | https://man7.org/linux/man-pages/man7/socket.7.html |
| syslog(2), dmesg(1) | `SYSLOG_ACTION_READ_CLEAR (4)`, `SYSLOG_ACTION_CLEAR (5)` | https://man7.org/linux/man-pages/man2/syslog.2.html, https://man7.org/linux/man-pages/man1/dmesg.1.html |
| PR_SET_NAME(2const) | process name (`comm`) | https://man7.org/linux/man-pages/man2/PR_SET_NAME.2const.html |
| open(2) | `O_TMPFILE` | https://man7.org/linux/man-pages/man2/open.2.html |

Constants were read from the lab host's kernel headers: `FS_IOC_SETFLAGS` 0x40086602, `SO_ATTACH_FILTER` 26,
`SO_ATTACH_BPF` 50, `SOL_SOCKET` 1, `PR_SET_NAME` 15, `__O_TMPFILE` 0x400000.

| ID | Name | Key / module | MITRE (v20.1) | Technical sources | Threat references | Status | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| DET-054 | Execution from `/tmp`, `/var/tmp`, `/dev/shm` | `tactic_execution_tmp` / 05 | [T1027.011](https://attack.mitre.org/techniques/T1027/011/) Fileless Storage (names `/dev/shm`; `/tmp`, `/var/tmp` inferred) | S-AUDITCTL (`dir`) | EL "Process Execution Followed by Self-Deletion" | Lab tested (#43) | Sorts before module 10 and replaces `tactic_execution` for these execs (search the key prefix `tactic_execution`). One key per rule: Laurel writes several keys as one string `a%01b` (lab). |
| DET-055 | Root certificate stores | `tactic_evasion_root_cert` / 26, 32 | [T1553.004](https://attack.mitre.org/techniques/T1553/004/) Install Root Certificate | update-ca-certificates(8), update-ca-trust(8) | EL "Root Certificate Installation", "SSL Certificate Deletion" | Lab tested (#44) | `/etc/ssl/certs` changes on every CA package update (labeled `software_mgmt`). |
| DET-056 | Firewall configuration and rule changes | `tactic_evasion_firewall` / 32; kernel `NETFILTER_CFG` | [T1686](https://attack.mitre.org/techniques/T1686/) Disable or Modify System Firewall | ufw-framework(8), firewalld directories; `/etc/nftables.conf` read by `nftables.service` (verified on the lab host); `/etc/iptables` (iptables-persistent, inferred) | EL "Linux UFW Configuration File Modification", "Attempt to Disable IPTables or Firewall" | Lab tested (#51, #52) | The kernel writes a `NETFILTER_CFG` record for every nftables/iptables table change **without any rule** (no key; table, family, op, comm). The SIEM should alert on it. |
| DET-057 | Mandatory access control policy (AppArmor, SELinux) | `tactic_evasion_mac` / 32 | [T1685](https://attack.mitre.org/techniques/T1685/) Disable or Modify Tools | apparmor(7), apparmor_parser(8), selinux_config(5) | EL "AppArmor Policy Interface Access" (`.load`, `.replace`, `.remove`), "SELinux Configuration Creation or Renaming", "Potential Disabling of AppArmor" | Lab tested (#51) | auditd accepts watches on apparmorfs files (lab). Expect events when snap or package updates load profiles. |
| DET-058 | Kernel parameter configuration | `tactic_evasion_sysctl` / 26 | [T1685](https://attack.mitre.org/techniques/T1685/) (inferred) | sysctl.d(5) | EL "Suspicious Kernel Feature Activity" (ASLR, ptrace_scope, sysrq...) | Lab tested (#44) | Runtime writes to `/proc/sys` cannot be watched; `sysctl -w` is in the exec event (DET-001). |
| DET-059 | Logging configuration (journald, rsyslog) | `tactic_evasion_log_config` / 26, 32 | [T1685](https://attack.mitre.org/techniques/T1685/) (description: "logging infrastructure (e.g., syslog)") | journald.conf(5), rsyslog.conf(5) | EL "Linux Journald Service Disabled", "Attempt to Disable Syslog Service" | Lab tested (#44, #51) | Stopping the services is visible in the exec event (DET-001). |
| DET-060 | Shell history tampering | `tactic_evasion_history` / 26 (root), 32 (users); Laurel `execve-env` | [T1070.003](https://attack.mitre.org/techniques/T1070/003/) Clear Command History; [T1690](https://attack.mitre.org/techniques/T1690/) Prevent Command History Logging | bash(1) | EL "Shell History Clearing via Environment Variables" | Lab tested (#45, #53) | Records delete, rename, link/symlink (`ln -sf /dev/null`) and `truncate`. Exported `HISTFILE`, `HISTSIZE`, `HISTFILESIZE`, `HISTCONTROL` and `HISTIGNORE` appear in every exec event's `ENV`. bash itself renames the file on `history -w` (and at exit without `histappend`); exe-based exclusions did not work on kernel 7.0 (lab). |
| DET-061 | doas configuration | `tactic_privesc_sudo` / 26 | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) | doas.conf(5) | EL "Potential Defense Evasion via Doas" | Sources verified | Not tested: doas is not installed on the lab hosts. |
| DET-062 | Ownership changes (chown family) | `tactic_evasion_perm` / 45 | [T1222.002](https://attack.mitre.org/techniques/T1222/002/) (names chown and chmod) | chown(2) | EL "Access Control List Modification via setfacl" (ACLs: DET-052) | Lab tested (#46) | Sessions only. Package installs from a session also chown (labeled `software_mgmt`). chmod is DET-027. |
| DET-063 | Inode flags (chattr +i / +a) | `tactic_evasion_immutable` / 45 | [T1222.002](https://attack.mitre.org/techniques/T1222/002/) | ioctl_iflags(2), chattr(1) | EL "File made Immutable by Chattr" | Lab tested (#46) | The flag value is in memory, so every flag change is recorded; the chattr argv (DET-001) shows which flag. |
| DET-064 | Socket filters (classic BPF / eBPF on a socket) | `tactic_evasion_socket_filter` / 45 | [T1205.002](https://attack.mitre.org/techniques/T1205/002/) Socket Filters | socket(7) | T1205.002 description (backdoors activated by a filter) | Lab tested (#47) | No auid filter: implants run as daemons. DHCP clients and packet capture tools also attach filters; tune per host. |
| DET-065 | Kernel ring buffer cleared | `tactic_evasion_log_wipe` / 45 | [T1685.006](https://attack.mitre.org/techniques/T1685/006/) | syslog(2), dmesg(1) | EL "Attempt to Clear Kernel Ring Buffer" | Lab tested (#48) | The test calls `SYSLOG_ACTION_CLEAR` as `nobody` (EPERM), so the buffer is not cleared. |
| DET-066 | Process name change (`PR_SET_NAME`) | `tactic_evasion_proc_name` / 45 | [T1036](https://attack.mitre.org/techniques/T1036/) Masquerading (inferred) | PR_SET_NAME(2const) | EL "Potential Process Name Stomping with Prctl" (auditd `prctl`, `a0 == f`) | Lab tested (#49) | Sessions only. Noisy: Python 3.14 and other runtimes name every new thread with `PR_SET_NAME` (one event per thread), and audit cannot tell a thread from the process. **SIEM: alert only when the new name (`comm`) looks like a system process or kernel thread and is not the name of `exe`** (logic in [design.md](design.md#json-field-reference-verified-with-real-events-laurel-082), SIEM notes). Lab: 0 alerts in 63 553 events; `kworker/0:1` and `sshd` renames from python both alerted ([performance.md](performance.md#findings)). T1036.011 covers overwriting argv in memory, which needs no syscall and is not visible to auditd. |
| DET-067 | Unnamed temporary files (`O_TMPFILE`) | `tactic_evasion_fileless` / 45 | [T1027.011](https://attack.mitre.org/techniques/T1027/011/) (inferred) | open(2) | EL "Potential Fileless Execution via O_TMPFILE" | Lab tested (#50) | Sessions only. Same key as memfd (DET-003). |

Mappings added to existing entries: DET-012 also T1564.013 Bind Mounts; DET-027 also T1222.002; DET-052 also
T1222.002 (ACLs via `setfacl` write `system.posix_acl_*`, xattr(7)) and T1564.014 Extended Attributes.
Already covered before: T1620 (DET-003), T1014/T1547.006 (DET-004), T1055.008 (DET-005), T1205.002 eBPF (DET-006),
T1685.004 (DET-007), T1055 (DET-008), T1685 kill (DET-014), T1070.006 (DET-022), T1070.004 (DET-023),
T1685.006 (DET-024), T1574.006 (DET-017), T1542 (DET-050), T1556.003 (DET-019, DET-045).

SIEM detections over the exec telemetry (DET-001, full argv and `ENV` from Laurel); auditd cannot filter on
arguments, so these need no extra rule:

| Behavior | MITRE (v20.1) | Elastic rule (EL) |
| :--- | :--- | :--- |
| `systemctl stop/disable/mask` of auditd, apparmor, journald, rsyslog, security agents | T1685, T1685.004 | "Attempt to Disable Auditd Service", "Potential Disabling of AppArmor", "Linux Journald Service Disabled", "Attempt to Disable Syslog Service" |
| `setenforce 0` | T1685 | "Potential Disabling of SELinux" |
| `ufw disable`, `iptables -F`, `nft flush ruleset` | T1686 | "Attempt to Disable IPTables or Firewall" (the change itself is also a `NETFILTER_CFG` record) |
| `journalctl --vacuum-*`, `dmesg -C` | T1685.006 | "Attempt to Clear Logs via Journalctl", "Attempt to Clear Kernel Ring Buffer" |
| `base64 -d`, `xxd -r`, hex/base32 payloads | T1140 | "Unusual Base64 Encoding/Decoding Activity", "Potential Hex Payload Execution via Command-Line" |
| `bpftool prog/map/link` changes | T1014 | "BPF Program Tampering via bpftool" |
| `mount` over `/proc/<pid>` or onto `/tmp`, `/dev/shm`, home dirs | T1564.013 | "Suspicious Path Mounted" (the syscall is DET-012) |
| Hidden files created in `/tmp`, `/var/tmp`, `/dev/shm` | T1564.001 | "Creation of Hidden Files and Directories via CommandLine" |
| Exec followed by deletion of the same binary | T1070.004 | "Process Execution Followed by Self-Deletion" (DET-054 + DET-023) |
| `LD_PRELOAD` on the command line or in `ENV` | T1574.006 | "Unusual Preload Environment Variable Process Execution" |

Not covered by auditd, by design:
- **Writes to `/proc/<pid>/mem`, `/proc/<pid>/maps`** (T1055.009) and **`/proc/sys`**: procfs cannot be watched.
- **Hidden files by name** (T1564.001): auditd cannot match file names with wildcards; use the exec query above.
- **`> ~/.bash_history`, `history -c`, `unset HISTFILE`**: an `O_TRUNC` open is what bash does itself when saving
  history; the others are shell builtins with no syscall.
- **Editing `utmp`/`wtmp` in place** (T1070.007): logins write these files all the time; deletion and truncation
  are DET-024.
- **Argv overwrite in memory** (T1036.011), **obfuscation** (T1027.x), **sandbox and debugger checks** (T1497, T1622):
  no distinctive syscall.

### Privilege escalation extension (modules 04 and 34, Laurel, native records)
[TA0004 Privilege Escalation](https://attack.mitre.org/tactics/TA0004/) has 33 Linux techniques in ATT&CK v20.1
(M-STIX). 24 of them are also Persistence techniques, and most of those were already covered (DET-015..053). This
section adds the rest.
It was lab-tested on the main server with acceptance tests #54–#59: 94/94 with the full regression. In the first
5.9 minutes after deployment the system produced no events on the new keys outside the tests.

Sources for this section (checked 2026-12-13):

| ID | Source | URL |
| :--- | :--- | :--- |
| EL-PE | Elastic detection-rules, Linux `privilege_escalation_*` rules (52 files; the rule used is named per entry) | https://github.com/elastic/detection-rules/tree/main/rules/linux |
| AU-PCI | audit-userspace sample rules: `-S execve -C uid!=euid -F euid=0` (PCI DSS 10.2.5.b) | https://github.com/linux-audit/audit-userspace/blob/master/rules/30-pci-dss-v31.rules |
| auditctl(8) | `-C` field comparison (uid, euid, suid, fsuid, obj_uid...) | https://man7.org/linux/man-pages/man8/auditctl.8.html |
| vm sysctl | `vm.unprivileged_userfaultfd`: restricting userfaultfd "may make certain vulnerabilities more difficult to exploit" | https://docs.kernel.org/admin-guide/sysctl/vm.html |
| AF_ALG | address_families(7); kernel crypto user-space interface; Copy Fail (CVE-2026-31431) write-up | https://man7.org/linux/man-pages/man7/address_families.7.html, https://docs.kernel.org/crypto/userspace-if.html, https://xint.io/blog/copy-fail-linux-distributions |
| kexec_load(2), chroot(2), pivot_root(2), userfaultfd(2) | syscalls | https://man7.org/linux/man-pages/man2/kexec_load.2.html, https://man7.org/linux/man-pages/man2/chroot.2.html, https://man7.org/linux/man-pages/man2/pivot_root.2.html, https://man7.org/linux/man-pages/man2/userfaultfd.2.html |
| sudo.conf(5) | sudo plugins and paths | https://www.sudo.ws/docs/man/sudo.conf.man/ |
| capability.conf(5) | pam_cap | https://manpages.debian.org/bookworm/libpam-cap/capability.conf.5.en.html |
| nsswitch.conf(5), subuid(5), subgid(5) | NSS service libraries; subordinate id ranges | https://man7.org/linux/man-pages/man5/nsswitch.conf.5.html, https://man7.org/linux/man-pages/man5/subuid.5.html, https://man7.org/linux/man-pages/man5/subgid.5.html |
| audit.h, audit-records.h | record types `ANOM_ABEND` (1701), `BPRM_FCAPS` (1321), `ADD_GROUP` (1116), `GRP_MGMT` (1132), `USER_CMD` (1123) | https://github.com/torvalds/linux/blob/master/include/uapi/linux/audit.h, https://github.com/linux-audit/audit-userspace/blob/master/lib/audit-records.h |
| Qualys, oss-sec | CVE-2023-4911 (`GLIBC_TUNABLES`), CVE-2021-4034 (`GCONV_PATH`, pkexec) | https://blog.qualys.com/vulnerabilities-threat-research/2023/10/03/cve-2023-4911-looney-tunables-local-privilege-escalation-in-the-glibcs-ld-so, https://seclists.org/oss-sec/2022/q1/80 |

Constants read on the lab host: `AF_ALG` 38, `S_ISUID` 04000, `S_ISGID` 02000; syscalls userfaultfd 323,
kexec_load 246, kexec_file_load 320, chroot 161, pivot_root 155 (ausyscall). The lab host has
`vm.unprivileged_userfaultfd = 0` and `kernel.apparmor_restrict_unprivileged_userns = 1`.

| ID | Name | Key / module | MITRE (v20.1) | Technical sources | Threat references | Status | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| DET-068 | Setuid-root execution (real uid ≠ 0, effective uid = 0) | `tactic_privesc_exec` / 04 | [T1548.001](https://attack.mitre.org/techniques/T1548/001/), [T1548.003](https://attack.mitre.org/techniques/T1548/003/) | auditctl(8) `-C`, AU-PCI | EL-PE "Suspicious SUID Binary Execution (Auditd Sequence)", "Potential Root Effective Shell from Non-Standard Path via Auditd", "Potential Sudo Privilege Escalation via CVE-2019-14287" | Lab tested (#54) | Sorts before 05 and 10, so these execs carry this key instead of `tactic_execution`; process-tree queries must include it. Every `sudo`, `su`, `pkexec`, `passwd` run by a non-root user matches. The binary, argv and `ENV` are in the same event. |
| DET-069 | SUID/SGID bit set | `tactic_privesc_suid` / 34 | [T1548.001](https://attack.mitre.org/techniques/T1548/001/) (names `chmod u+s`, `chmod 4777`, `chmod g+s`) | chmod(2), inode(7) | T1548.001 | Lab tested (#55) | No auid filter (web shells). Other chmod calls keep DET-027. Package installs of setuid binaries also match (labeled `software_mgmt`). |
| DET-070 | userfaultfd | `tactic_privesc_exploit` / 34 | [T1068](https://attack.mitre.org/techniques/T1068/) (inferred) | userfaultfd(2), vm sysctl | Kernel docs (vm sysctl) | Lab tested (#56) | Legitimate users: QEMU post-copy migration, CRIU. |
| DET-071 | AF_ALG socket by a non-root user | `tactic_privesc_exploit` / 34 | [T1068](https://attack.mitre.org/techniques/T1068/) | address_families(7), kernel crypto docs | EL-PE "Potential Copy Fail (CVE-2026-31431) Exploitation via AF_ALG Socket" (auditd `socket` a0 == 38, `user.id != 0`), Copy Fail write-up | Lab tested (#56) | Elastic's sequence also uses `splice` and a following root exec (DET-068). |
| DET-072 | kexec load/unload | `tactic_privesc_kexec` / 34 | [T1547.006](https://attack.mitre.org/techniques/T1547/006/) (inferred) | kexec_load(2) | EL-PE "Kernel Load or Unload via Kexec Detected" (maps T1611, T1547.006, T1014) | Lab tested (#56) | kdump loads a crash kernel at boot on hosts that use it. |
| DET-073 | chroot / pivot_root from sessions | `tactic_privesc_namespace` / 34 | [T1611](https://attack.mitre.org/techniques/T1611/) | chroot(2), pivot_root(2) | EL-PE "Chroot Execution in Container Context", "Potential CVE-2025-32463 Sudo Chroot Execution Attempt" | Lab tested (#56) | `auid!=unset`: sshd-auth chroots at every SSH login with auid unset (lab). Same key as DET-011. |
| DET-074 | sudo front-end configuration | `tactic_privesc_sudo` / 34 | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) (inferred) | sudo.conf(5) | EL-PE "Potential Sudo Hijacking" | Lab tested (#57) | Plugins in sudo.conf are shared objects loaded by sudo as root. Ubuntu 26.04 uses sudo-rs (`/usr/lib/cargo/bin/sudo`), which still reads `/etc/sudoers`; on that host it did not write a `USER_CMD` record (lab). |
| DET-075 | pam_cap capability grants | `tactic_privesc_capability` / 34 | [T1548](https://attack.mitre.org/techniques/T1548/) (inferred) | capability.conf(5) | — | Lab tested (#57) | |
| DET-076 | Native records (no rule): crash, file capabilities on exec, group changes | `ANOM_ABEND`, `BPRM_FCAPS`, `ADD_GROUP`, `GRP_MGMT`, `ADD_USER`, `USER_MGMT` | [T1068](https://attack.mitre.org/techniques/T1068/) (crashes, inferred); [T1548](https://attack.mitre.org/techniques/T1548/) (`BPRM_FCAPS`); [T1098.007](https://attack.mitre.org/techniques/T1098/007/) Additional Local or Domain Groups | audit.h, audit-records.h | EL-PE "Potential Buffer Overflow Attack Detected", "Privilege Escalation via CAP_SETUID/SETGID Capabilities" | Lab tested (#58) | The kernel writes `ANOM_ABEND` for a crashing process and `BPRM_FCAPS` when an exec gains file capabilities (`fp` shows them); shadow-utils writes `ADD_GROUP`/`GRP_MGMT`. Laurel writes single-record events late (up to a few seconds). |
| DET-077 | Exploit environment variables | Laurel `execve-env`, in the exec event (DET-001 / DET-068) | [T1068](https://attack.mitre.org/techniques/T1068/), [T1574.006](https://attack.mitre.org/techniques/T1574/006/) | ld.so(8) | EL-PE "Potential Privilege Escalation via CVE-2023-4911", "Potential Privilege Escalation via PKEXEC"; Qualys, oss-sec | Lab tested (#59) | `GLIBC_TUNABLES` and `GCONV_PATH` added to `LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`. |

Also added in module 34 for existing entries: `/etc/nsswitch.conf` (DET-017, T1574.006; EL-PE "Potential CVE-2025-32463
Nsswitch File Creation"), `/etc/subuid` and `/etc/subgid` (DET-020, T1098 inferred).

Mappings added to existing entries: DET-011 (`unshare`/`setns`, `a0` holds the namespace flags) also
[T1068](https://attack.mitre.org/techniques/T1068/), the event Elastic's "Potential Privilege Escalation via unshare
Followed by Root Process" uses; T1611's description names `unshare`. DET-005 (`ptrace`) also serves EL-PE "Potential
Sudo Token Manipulation via Process Injection" and "Privilege Escalation via GDB CAP_SYS_PTRACE".

Linux privilege escalation techniques and where they are covered:

| Technique | Coverage |
| :--- | :--- |
| T1037, T1037.004, T1053.x, T1543.002, T1546.004/.016/.017/.018, T1547.006, T1547.013, T1098.004 | Persistence modules 30, 31, 32 (DET-015..053) |
| T1548.001 Setuid and Setgid | DET-068, DET-069, DET-027 |
| T1548.003 Sudo and Sudo Caching | DET-026, DET-061, DET-068, DET-074 |
| T1548 (capabilities) | DET-052 (setcap), DET-075, DET-076 `BPRM_FCAPS` |
| T1068 Exploitation for Privilege Escalation | DET-070, DET-071, DET-076 `ANOM_ABEND`, DET-077, DET-011, DET-009 (io_uring) |
| T1611 Escape to Host | DET-011, DET-012, DET-073, DET-004, DET-072 |
| T1055, T1055.008, T1055.009, T1055.014 | DET-005, DET-008; `/proc/<pid>/mem` writes are not visible (see the evasion section) |
| T1078.x Valid Accounts | native PAM records (`USER_AUTH`, `USER_LOGIN`, `USER_START`) plus DET-020 and DET-025 |
| T1098, T1098.007 | DET-020, DET-025 (group files), DET-076 `ADD_GROUP` / `GRP_MGMT` |
| T1546.005 Trap | shell builtin, no syscall; the shell files that set it are DET-021 and DET-043 |

SIEM detections over existing telemetry (no extra rule):

| Behavior | MITRE (v20.1) | Elastic rule (EL-PE) |
| :--- | :--- | :--- |
| `sudo -u#-1` or `sudo -u#4294967295` | T1548.003, T1068 | "Potential Sudo Privilege Escalation via CVE-2019-14287" |
| `sudo -R` / `--chroot` with a user-writable directory | T1068 | "Potential CVE-2025-32463 Sudo Chroot Execution Attempt" |
| pkexec with `GCONV_PATH` or an empty argv; any exec with `GLIBC_TUNABLES` | T1068 | "Potential Privilege Escalation via PKEXEC", "Potential Privilege Escalation via CVE-2023-4911" |
| `bash -p` / `sh -p` with effective uid 0 | T1548.001 | "Potential Root Effective Shell from Non-Standard Path via Auditd" |
| `nsenter -t 1`, `docker run --privileged`, `docker -H unix://`, `mount` of the host disk in a container | T1611 | "Nsenter to PID Namespace via Auditd", "Potential Privilege Escalation through Writable Docker Socket", "Potential Chroot Container Escape via Mount" |
| writes to `core_pattern` via `sysctl -w`, `tee`, `echo` | T1611 | "Potential Container Escape via Kernel core_pattern Modification" |
| `openssl passwd` followed by a write to `/etc/passwd` | T1136.001 | "Suspicious Passwd File Event Action" (DET-020 has the write) |
| `unshare -r` / `--map-root-user` followed by a root process | T1068 | "Potential Privilege Escalation via unshare Followed by Root Process" (DET-011) |
| interpreters (`python`, `perl`...) or shells with `-c` followed by `sudo`/`su`/`pkexec` | T1548.001 | "Suspicious SUID Binary Execution (Auditd Sequence)" (DET-068) |
| wildcard injection (`tar --checkpoint-action`, `rsync -e`) | T1068 | "Potential Shell via Wildcard Injection Detected" |

Not added, by design:
- **`keyctl` / `add_key`** (named in T1611's description): `pam_keyinit` calls them in login sessions. Not measured.
- **Docker/containerd socket access**: whether a watch catches `connect()` on a Unix socket was not tested, and Docker
  is not installed on the lab hosts. The exec telemetry covers the `docker` client.
- **`/proc/sys/kernel/core_pattern`, cgroup v1 `release_agent`**: procfs and cgroupfs writes are not watched (see DET-052).

### Audit configuration integrity
| ID | Name | Key / record | MITRE (v20.1) | Technical sources | Status | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| DET-078 | Audit configuration integrity check (hash baseline) | `USER` record with text `auditd-modular-integrity OK/ALERT/BASELINE`; syslog tag `auditd-modular-integrity`; native `CONFIG_CHANGE`; baseline file watched with `tactic_evasion_tamper` (32) | [T1685.004](https://attack.mitre.org/techniques/T1685/004/) | auditctl(8) `-l`, `-s`, `-m`, `-e` (https://man7.org/linux/man-pages/man8/auditctl.8.html); audit.h `AUDIT_CONFIG_CHANGE` 1305 (https://github.com/torvalds/linux/blob/master/include/uapi/linux/audit.h) | Lab tested (#60) | `scripts/integrity.sh`, systemd timer every 15 minutes. Compares SHA-256 of `auditctl -l`, the enabled flag, rule/config files and audit binaries with the baseline written by `deploy.sh`. Used instead of the `-e 2` lock (the project does not lock the rules; operations.md section 5). Lab: a rule added by root raised `ALERT: changed: kernel-rules` and a `CONFIG_CHANGE` record (`op=add_rule`, key, auid); on the locked host `auditctl -e 1` was denied with `CONFIG_CHANGE ... res=0`, and `systemctl restart auditd` kept all rules with `lost 0`. Also ALERTs when the kernel `lost` counter rose since the previous run (`--backlog_wait_time 0` drops records instead of stalling; lab: 2 s flood → `ALERT: lost 233461 audit records`, next run OK). |

### Process end
| ID | Name | Key / module | MITRE | Technical sources | Status | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| DET-079 | Process end (telemetry) | `process_end` / 12 | — (not an alert) | exit_group(2) https://man7.org/linux/man-pages/man2/exit_group.2.html; _exit(2) https://man7.org/linux/man-pages/man2/_exit.2.html; signal(7) https://man7.org/linux/man-pages/man7/signal.7.html; Sysmon Event ID 5 https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon | Lab tested (#64) | EventID 5 (event-ids.md). Audits `exit_group` (b64 and b32): exit status in `a0`, Laurel's `PID.EVENT_ID` names the exec event of the process. A process ended by a signal makes no system call and is not logged (lab: `kill -9`, `timeout` → no event). The raw `exit` syscall ends one thread only (_exit(2)) and is not audited. |
| DET-080 | Process killed by a signal (victim side, process watcher) | `USER` record `auditd-modular-procwatch KILLED ...` from `auditd-modular-procwatch` (`rust/src/bin/procwatch/`) | [T1685](https://attack.mitre.org/techniques/T1685/) Disable or Modify Tools | proc connector: linux/cn_proc.h https://github.com/torvalds/linux/blob/master/include/uapi/linux/cn_proc.h, drivers/connector/cn_proc.c https://github.com/torvalds/linux/blob/master/drivers/connector/cn_proc.c (`proc_exit_connector`, called from `do_exit` in kernel/exit.c https://github.com/torvalds/linux/blob/master/kernel/exit.c); wait(2) https://man7.org/linux/man-pages/man2/wait.2.html (`WTERMSIG`, `WCOREDUMP`); signal(7) | Lab tested (#65) | EventID 5. The kernel sends an exit event for every task from its exit path, so a kill by any means (any syscall, kernel, OOM, container, 32-bit) is seen; only the main thread is reported. Lab: `kill -9` → `exit_code` 9, `kill -TERM` → 15, `abort()` → 134 (6 + core bit). Needs `CAP_NET_ADMIN` (lab: without it no events) and `CAP_AUDIT_WRITE`. Its own stop, kill and lost events are logged (event-ids.md, "Killed processes"). T1685 is inferred: killing a security tool is the evasion case; any kill is recorded. |
| DET-082 | Inbound TCP connection accepted (process watcher) | `USER` record `auditd-modular-connwatch ACCEPT ...` from `auditd-modular-procwatch` (`rust/src/bin/procwatch/`) | none (hunting telemetry; Sysmon 3 with `Initiated=false`) | sock_diag(7) https://man7.org/linux/man-pages/man7/sock_diag.7.html, linux/inet_diag.h https://github.com/torvalds/linux/blob/master/include/uapi/linux/inet_diag.h (`inet_diag_req_v2`, `inet_diag_msg`), tcp(7) https://man7.org/linux/man-pages/man7/tcp.7.html (states LISTEN, ESTABLISHED) | Lab tested (#71) | EventID 3. Once a second the watcher lists the TCP sockets in LISTEN and ESTABLISHED (IPv4 and IPv6); an ESTABLISHED socket on a listening local port that was not there at the previous look is recorded with local and peer address and port, the socket owner's uid and the socket inode. A connection that opens and closes within one second is not seen (the audit `accept` records carry no peer address: network.md). The record names the process that holds the socket: ` pid=N comm=.. exe=..`, found by reading `/proc/PID/fd` for the socket inode (`socket:[inode]`, proc(5) https://man7.org/linux/man-pages/man5/proc.5.html), from the highest pid down (a forked child that handles the connection before its parent; inferred), once for all new connections of a second and for at most 100 ms; ` pid=unknown` when none is found (the connection closed first, or the time was spent). Needs `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH` (lab: with only `CAP_SYS_PTRACE` the directory of a root process gives "Permission denied"; the watcher writes `WARN inbound connections without their process` once, EventID 142). Cost (lab, 2 vCPU): idle 0.7% of a CPU, 20 new connections a second +0.7%, 150 a second 4%. At most 200 records a second, the rest counted in an ALERT (142). |
| DET-083 | Executable file dropped in a world-writable directory | `tactic_exec_file_drop` / 36 | none (hunting telemetry; Sysmon 29 FileExecutableDetected) | open(2) https://man7.org/linux/man-pages/man2/open.2.html (`O_CREAT`), auditctl(8) https://man7.org/linux/man-pages/man8/auditctl.8.html (`dir`), elf(5) https://man7.org/linux/man-pages/man5/elf.5.html (magic `0x7f 'E' 'L' 'F'`), execve(2) https://man7.org/linux/man-pages/man2/execve.2.html (`#!` interpreter scripts), Sysmon Event ID 29 https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon | Lab tested (#72) | Audits successful creations under the three directories; the enricher reads the first 18 bytes when it processes the event (ELF `ET_EXEC`/`ET_DYN` or `#!`; object files and core dumps are not reported) (inferred: audit has no close event, so a file still being written is judged by what it holds then). Not seen: rename into the directory, writes through an old descriptor, deleted before enrichment, content written more than about 1 s after creation, files of another mount namespace (PrivateTmp, containers: the inode must match), names relative to a directory descriptor; a read slower than 200 ms (FUSE, NFS) pauses the check with `WARN executable_check_stalled`. |
| DET-084 | Another process's memory written through /proc/PID/mem | `tactic_evasion_proc_mem` / 27 | [T1055.009](https://attack.mitre.org/techniques/T1055/009/) Process Injection: Proc Memory | proc_pid_mem(5) https://man7.org/linux/man-pages/man5/proc_pid_mem.5.html (`PTRACE_MODE_ATTACH_FSCREDS` check), open(2) https://man7.org/linux/man-pages/man2/open.2.html (`O_WRONLY`, `O_RDWR`), auditctl(8) https://man7.org/linux/man-pages/man8/auditctl.8.html (`dir`), Sysmon Event ID 25 https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon | Lab tested (#73) | EventID 25. `dir=/proc` works on procfs (lab-tested on kernel 7.0; no source states it: inferred). The rule matches every write open under `/proc`; the enricher reports only `.../mem` (other files stay 11). Refused opens are kept. Volume (lab, 2026-12-16): no write open under `/proc` in 2 min idle, and only the test's own events in about 10 min with a full `deploy.sh --all --apply`. Debuggers (gdb) write `/proc/PID/mem` of the program they debug. Not seen: `openat2`, `process_vm_writev` (EventID 10), `ptrace` writes (EventID 10). |
| DET-085 | Write to a running executable refused (`ETXTBSY`) | `tactic_evasion_exe_busy` / 27 | [T1554](https://attack.mitre.org/techniques/T1554/) Compromise Host Software Binary (inferred: the page names replacing or infecting a legitimate binary, not this error) | open(2) https://man7.org/linux/man-pages/man2/open.2.html (`ETXTBSY`), truncate(2) https://man7.org/linux/man-pages/man2/truncate.2.html, Sysmon Event ID 25 https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon | Lab tested (#73) | EventID 25. An attempt that the kernel refuses (still returned on kernel 7.0, lab-tested); `cp` over a running program gives it. Also a swap file opened with `O_TRUNC` and a file the kernel is loading as a module or firmware. Replacing the file with `rename(2)` or deleting it is not refused and not reported here (roadmap). |
| DET-086 | Process running from a deleted or replaced executable (process watcher) | `USER` record `auditd-modular-exewatch DELETED ...` from `auditd-modular-procwatch` (`rust/src/bin/procwatch/`) | [T1070.004](https://attack.mitre.org/techniques/T1070/004/) File Deletion (inferred: the program file of a running process was removed) | proc_pid_exe(5) https://man7.org/linux/man-pages/man5/proc_pid_exe.5.html (" (deleted)" appended when the pathname has been unlinked; `PTRACE_MODE_READ_FSCREDS` check), capabilities(7) https://man7.org/linux/man-pages/man7/capabilities.7.html (`CAP_SYS_PTRACE`: reading `/proc/pid/exe` of other processes), stat(2) https://man7.org/linux/man-pages/man2/stat.2.html (`st_nlink`), Sysmon Event ID 25 https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon | Lab tested (#74) | EventID 25. Every 5 s the watcher reads `/proc/PID/exe` of every process; a file with link count 0 (deleted, or replaced by `rename(2)`: the name now points to another file) is reported once per file (device, inode) while processes run it (forgotten when none does: an inode number may be reused), with the number of processes that run it. Package upgrades replace the files of running services: expect one record per such program until the service is restarted. A process that ends within 5 s of the change is not seen. Needs `CAP_SYS_PTRACE`. |
| DET-087 | Process running from a memfd (process watcher) | `USER` record `auditd-modular-exewatch MEMFD ...` from `auditd-modular-procwatch` | [T1027.011](https://attack.mitre.org/techniques/T1027/011/) Fileless Storage | proc_pid_exe(5) https://man7.org/linux/man-pages/man5/proc_pid_exe.5.html (" (deleted)" appended when the pathname has been unlinked; `PTRACE_MODE_READ_FSCREDS` check), capabilities(7) https://man7.org/linux/man-pages/man7/capabilities.7.html (`CAP_SYS_PTRACE`: reading `/proc/pid/exe` of other processes), stat(2) https://man7.org/linux/man-pages/man2/stat.2.html (`st_nlink`), memfd_create(2) https://man7.org/linux/man-pages/man2/memfd_create.2.html (the link target is prefixed with `memfd:`) | Lab tested (#74) | EventID 25. A program started from a `memfd_create` file (`fexecve`); the creation itself is EventID 107 (DET-067 and module 20). Once per file while processes run it. |
| DET-088 | DNS query and the process that sent it (DNS watcher) | `USER` record `auditd-modular-dnswatch QUERY ...` from `auditd-modular-dnswatch` (`rust/src/bin/dnswatch/`) | none (hunting telemetry; Sysmon 22 DNSEvent) | RFC 1035 https://www.rfc-editor.org/rfc/rfc1035 (header, question, answer, name compression 4.1.4), RFC 3596 https://www.rfc-editor.org/rfc/rfc3596 (`AAAA`), packet(7) https://man7.org/linux/man-pages/man7/packet.7.html (`SOCK_DGRAM`, `PACKET_OUTGOING`, `PACKET_HOST`, `CAP_NET_RAW`), Linux Socket Filtering https://www.kernel.org/doc/html/latest/networking/filter.html (classic BPF, `SKF_AD_PROTOCOL`), sock_diag(7) https://man7.org/linux/man-pages/man7/sock_diag.7.html (UDP socket lookup by addresses and ports, inode, uid), proc_pid_fd(5) https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html (`socket:[inode]`), netlink(7) https://man7.org/linux/man-pages/man7/netlink.7.html and capabilities(7) https://man7.org/linux/man-pages/man7/capabilities.7.html (`CAP_AUDIT_READ`: read audit log via multicast netlink socket) | Lab tested (#75) | EventID 22. One record per query, written when the answer arrives or after 3 s (`TIMEOUT`). `owner` says how the process was found (`audit`, `found`: exact; `audit-near`: inferred; `audit-ambiguous`: a guess; `gone`). Useful to hunt for DNS used as a command channel (MITRE ATT&CK Application Layer Protocol: DNS, https://attack.mitre.org/techniques/T1071/004/) and for generated or fast-changing names (Dynamic Resolution, https://attack.mitre.org/techniques/T1568/); not mapped, as most queries are normal. Queries of systemd-resolved itself are not recorded (inferred: they would always name the resolver). Not DNS over TCP, TLS or HTTPS. |

### Network trusted list
| ID | Name | Key / module | MITRE | Technical sources | Status | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| DET-081 | Trusted network program changed or hardlinked (filter bypass attempt) | `tactic_evasion_net_filter` / 49 (generated by `auditd-modular-net-filter`) | [T1554](https://attack.mitre.org/techniques/T1554/) Compromise Host Software Binary | auditctl(8) `-w`, `path` https://man7.org/linux/man-pages/man8/auditctl.8.html; link(2) https://man7.org/linux/man-pages/man2/link.2.html; proc_sys_fs(5) `protected_hardlinks` https://man7.org/linux/man-pages/man5/proc_sys_fs.5.html | Lab tested (#66) | For every path on the trusted list ([network.md](network.md)); with the enricher, every program a network drop rule of the config file names (docs/config.md section 15): a write/attribute watch and `link`/`linkat` rules. A hardlink is the same file, so the kernel's `exe` filter would trust it (lab); the config file compares the path, so it would not, but creating it is still this event (lab: `ln` from a service recorded, with the config file too). Package upgrades of the listed programs trigger it too (expected). T1554 is inferred: replacing a trusted program is the case it names. |

## Open items
- DET-032 needs a SIEM implementation.
- DET-061 (doas) has no lab test.
- DET-036 (at/cron access files) and DET-041 (dpkg maintainer scripts) have no acceptance test yet; DET-053 is not generated on the lab host (no `/var/www`).
- DET-052: the cgroupfs exclusion is confirmed on the main server (no systemd xattr events); the old lab host loads it at its next reboot.
- DET-050: `grub-editenv` writes `/boot/grub/grubenv` at every boot (about 3 events, auid unset); expected.
