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

| ID | Name | Key / module | MITRE | Technical sources | Status | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| DET-001 | Process execution | `tactic_execution` / 10 | [T1059](https://attack.mitre.org/techniques/T1059/) Command and Scripting Interpreter | execve(2), S-AUDITCTL, S-LAUREL-RULES | Lab tested (#1 #2 #7) | Generic execution telemetry. Sub-techniques T1059.004 / .006 for SIEM rules. |
| DET-002 | Fork tracking (support only) | `fork_tracking` / 11 | — (not an alert) | clone(2), S-LAUREL-RULES | Lab tested | Thread filter `a2&0x100` from Laurel's guidance; `CLONE_VM = 0x100` in `linux/sched.h`. |
| DET-003 | Fileless execution (memfd_create) | `tactic_evasion_fileless` / 20 | [T1620](https://attack.mitre.org/techniques/T1620/) Reflective Code Loading | memfd_create(2) | Lab tested (#10) | T1620 mentions anonymous in-memory files but not memfd by name. The mapping is inferred. |
| DET-004 | Kernel module load/unload | `tactic_persistence_rootkit` / 20 | [T1547.006](https://attack.mitre.org/techniques/T1547/006/) Kernel Modules and Extensions | init_module(2), delete_module(2), S-NEO | Lab tested (#11) | |
| DET-005 | ptrace injection | `tactic_evasion_injection` / 20 | [T1055.008](https://attack.mitre.org/techniques/T1055/008/) Ptrace System Calls | ptrace(2) | Lab tested (#12) | |
| DET-006 | eBPF program load | `tactic_evasion_ebpf` / 20 | [T1205.002](https://attack.mitre.org/techniques/T1205/002/) Socket Filters | bpf(2), S-NEO | Lab tested (#13) | Partial fit: T1205.002 covers BPF socket-filter backdoors, not all eBPF loads. |
| DET-007 | Audit/Laurel config tampering | `tactic_evasion_tamper` / 20 | [T1685.004](https://attack.mitre.org/techniques/T1685/004/) | S-AUDITCTL (`-w -p wa`) | Lab tested (#14) | |
| DET-008 | Cross-process memory access | `tactic_evasion_mem_access` / 25 | [T1055](https://attack.mitre.org/techniques/T1055/) Process Injection | process_vm_readv(2) | Lab tested (#15) | process_vm_writev is not named on the T1055 page. The mapping is inferred. |
| DET-009 | io_uring use | `tactic_evasion_iouring` / 25 | none found | io_uring_setup(2) | Lab tested (#16), telemetry only | No ATT&CK technique describes io_uring audit evasion. Hunting telemetry, not an alert. |
| DET-010 | Named pipe / device node | `tactic_execution_pipe` / 25 | [T1559](https://attack.mitre.org/techniques/T1559/) Inter-Process Communication | mknod(2), mkfifo(3) | Lab tested (#6) | Partial fit. `mkfifo` calls `mknodat` (strace). |
| DET-011 | Namespace manipulation | `tactic_privesc_namespace` / 25 | [T1611](https://attack.mitre.org/techniques/T1611/) Escape to Host | unshare(2), setns(2) | Lab tested (#17) | T1611 names `unshare`; setns is not named. |
| DET-012 | Mount manipulation | `tactic_evasion_mount` / 25 | [T1611](https://attack.mitre.org/techniques/T1611/) Escape to Host | mount(2), move_mount(2), umount(2) | Lab tested (#18) | |
| DET-013 | Raw memory/disk read | `tactic_cred_raw_mem`, `tactic_cred_raw_disk` / 25 | none (T1006 is not a Linux technique) | S-AUDITCTL | Lab tested (#19), telemetry only | Disk device names are host-specific (`/dev/sda`, `/dev/nvme0n1`, ...). |
| DET-014 | Process kill (SIGKILL/SIGTERM) | `tactic_evasion_kill` / 25 | [T1685](https://attack.mitre.org/techniques/T1685/) Disable or Modify Tools | kill(2), tkill(2) (incl. tgkill) | Lab tested (#20) | The signal is argument `a1` for kill/tkill and `a2` for tgkill (confirmed with real events). |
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
| DET-025 | shadow/gshadow access | `tactic_cred_access` / 40 | [T1003.008](https://attack.mitre.org/techniques/T1003/008/) /etc/passwd and /etc/shadow | S-AUDITCTL | Lab tested (#31) | |
| DET-026 | sudoers modification | `tactic_privesc_sudo` / 40 | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) Sudo and Sudo Caching | sudoers(5) | Lab tested (#32) | |
| DET-027 | Permission change (chmod/SUID) | `tactic_privesc_perm` / 40 | [T1548.001](https://attack.mitre.org/techniques/T1548/001/) Setuid and Setgid | chmod(2) | Lab tested (#33) | `fchmodat2` is audited by number (452 on x86_64) because auditd 3.1.2 does not know its name. |
| DET-028 | UID/GID change | `tactic_privesc_uid` / 40 | [T1548](https://attack.mitre.org/techniques/T1548/) Abuse Elevation Control Mechanism | setuid(2), setreuid(2), setresuid(2) | Lab tested (#34) | |
| DET-029 | Outbound connection | `tactic_c2_network_out` / 50 | [T1071](https://attack.mitre.org/techniques/T1071/) Application Layer Protocol | connect(2), S-AUDITCTL (`saddr_fam`) | Lab tested (#5) | No success filter: non-blocking connects return EINPROGRESS. |
| DET-030 | Listening port (bind) | `tactic_c2_network_bind` / 50 | [T1571](https://attack.mitre.org/techniques/T1571/) Non-Standard Port | bind(2) | Lab tested (#5) | Moderate fit. |
| DET-031 | Raw socket creation | `tactic_collection_raw_socket` / 50 | [T1040](https://attack.mitre.org/techniques/T1040/) Network Sniffing; [T1095](https://attack.mitre.org/techniques/T1095/) | socket(2), packet(7), S-AUDITCTL (`&=`) | Lab tested (#35) | `type` may carry `SOCK_CLOEXEC`/`SOCK_NONBLOCK`, so the rule uses the bit test `a1&=3`. |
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
| DET-052 | File capabilities (setcap) | `tactic_persistence_capability` / 31 | [T1548](https://attack.mitre.org/techniques/T1548/) (inferred) | capabilities(7), setxattr(2) | E2, PANIX (cap_backdoor), S-NEO (perm_mod) | Lab tested (#39) | T1548's description does not mention capabilities (M-STIX); mapping follows E2. All session xattr writes are recorded; the SIEM should alert on `security.capability`. Lab: the per-user systemd manager removes xattrs on cgroupfs at every user-service restart (572 events in 10 min); `/sys/fs/cgroup` is excluded with a `never` rule (takes effect after the next reboot). |
| DET-053 | Web roots | `tactic_persistence_webshell` / 32 | [T1505.003](https://attack.mitre.org/techniques/T1505/003/) Web Shell | S-AUDITCTL | B1, E3, PANIX (web_shell) | Sources verified | Generated only if `/var/www` exists; other web roots must be added per role. |

Also added in module 31 for existing entries: `/etc/shells` (DET-020; E3 "System User Backdoors"), `/etc/skel` (DET-043).

Not covered, by design:
- **git hooks and git config** (E2, PANIX): per repository, so they cannot be watched statically.
- **Malicious containers** (E4, T1610): belong to container runtime telemetry.
- **Kernel module files in `/usr/lib/modules`**: loading is caught by DET-004 instead.
- **Upstart** (`/etc/init/`, E2): obsolete.

## Open items
- DET-032 needs a SIEM implementation.
- DET-036 (at/cron access files) and DET-041 (dpkg maintainer scripts) have no acceptance test yet; DET-053 is not generated on the lab host (no `/var/www`).
- DET-052: confirm after the next reboot that the cgroupfs exclusion removes the systemd noise.
- DET-050: `grub-editenv` writes `/boot/grub/grubenv` at every boot (about 3 events, auid unset); expected.
