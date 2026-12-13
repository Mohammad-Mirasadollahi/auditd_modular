# Design

## Goal and principle
Sysmon-like telemetry for Linux servers, built on **auditd** (kernel sensor) and **Laurel** (enrichment and JSON).

The rules target **behavior (TTPs), not specific exploits.** An exploit-specific rule stops being useful after the patch;
a behavior rule (a service spawning a shell, a kernel module loaded outside package management, a log wiped by a
session) keeps working across exploits. Each layer has one job:

| Layer | Job |
| :--- | :--- |
| auditd rules (`rules.d/`) | Sensor: record the syscalls and file changes an attacker has to make |
| Laurel (`laurel/config.toml`) | Context: process tree, labels, environment, hashes, JSON; drop known noise |
| SIEM | Correlate events into detections; tune per server role |

Noise is reduced per server role (labels and filters), not by deleting sensor coverage.
Every detection is traceable to its sources: see [detection-registry.md](detection-registry.md).

## Pipeline
```
kernel audit ──> auditd ──(plugin, stdin)──> laurel ──> /var/log/laurel/audit.log (JSON lines) ──> SIEM
                   │
                   └──> /var/log/audit/audit.log (raw, optional: write_logs)
```
- auditd uses `log_format = RAW`; Laurel does the translation (`[translate] universal`, `user-db`).
- Laurel runs as the unprivileged user `_laurel` and keeps process state in `/var/log/laurel/state`.

## Rule modules
Loaded by `augenrules` in file-name order. Each module can be deployed and measured on its own.

| File | Covers | Registry |
| :--- | :--- | :--- |
| `00-base.rules` | `-D`, buffer (`-b`), failure mode (`-f 1`), `--backlog_wait_time`, `-c` | — |
| `04-exec-privesc.rules` | execs that gain root through a setuid binary (`-C uid!=euid -F euid=0`; must sort before 05 and 10) | DET-068 |
| `05-exec-tmpdir.rules` | execs from `/tmp`, `/var/tmp`, `/dev/shm` (key `tactic_execution_tmp`; must sort before 10) | DET-054 |
| `10-process-tree.rules` | `execve`/`execveat` (b64 and b32) | DET-001 |
| `11-fork-tracking.rules` | fork/vfork/clone/clone3, threads excluded | DET-002 |
| `20-execution-evasion.rules` | memfd, kernel modules, ptrace, bpf, audit/Laurel tampering | DET-003..007 |
| `25-evasion-advanced.rules` | process memory access, io_uring, FIFOs, namespaces, mounts, raw devices, kill | DET-008..014 |
| `26-evasion-extended.rules` | root CA store, sysctl config, journald config, root shell history, doas | DET-055..061 |
| `30-persistence.rules` | systemd, cron, ld.so, SSH, PAM, accounts, shell profiles | DET-015..021 |
| `31-persistence-extended.rules` | user/runtime systemd units, generators, SysV init, at/anacron, MOTD, udev, module autoload config, shell/env files, boot chain, system binaries, file capabilities | DET-033..052 |
| `32-persistence-host.rules` | **generated per host** by `scripts/gen-host-rules.sh`: per-user files, Python site dirs, PAM module dir, polkit, D-Bus, dispatchers, XDG autostart, package hooks, web roots, RHEL paths; defense evasion: CA stores, firewall config, AppArmor/SELinux, rsyslog, users' shell history | DET-033..061 |
| `34-privesc.rules` | SUID/SGID chmod, userfaultfd, AF_ALG sockets, kexec, chroot/pivot_root, sudo.conf, pam_cap, nsswitch.conf, subuid/subgid (before 35 and 40) | DET-069..075 |
| `35-file-delete-timestomp.rules` | timestomp, delete/rename/truncate, log wipe | DET-022..024 |
| `40-cred-privesc.rules` | shadow, sudoers, chmod/SUID, setuid family | DET-025..028 |
| `45-evasion-syscalls.rules` | chown family, chattr flags, socket filters, kernel ring buffer clear, `PR_SET_NAME`, `O_TMPFILE` (broad rules, after 40) | DET-062..067 |
| `50-network-c2.rules` | outbound connect, bind, raw sockets | DET-029..031 |
| `99-finalize.rules` | optional `-e 2` kernel lock (see operations.md section 5) | — |

### Rule-writing rules learned in the lab
1. **The first matching exit rule wins.** An event gets the key of the first rule that matches it. Consequences:
   - A watch such as `-w /usr/bin/dpkg -p x -k software_mgmt` never fires, because the generic `execve` rule
     (module 10) matches first. Label executables in Laurel (`label-exe`) instead.
   - Specific rules must come before generic ones: the log-wipe rule is placed before the generic delete rule in
     module 35, and an exclusion (`never`) must come before the rule it excludes.
2. **Session scope is `-F auid!=unset`** (not `auid>=1000`), so root logins are covered while daemons are excluded.
3. **Bit flags use the bit test `&=`.** `socket` types carry `SOCK_CLOEXEC` (Python sets it by default: `0x80003`), so
   `-F a1=3` misses raw sockets; `-F a1&=3` does not.
4. **Check argument positions per syscall.** The signal is `a1` for `kill`/`tkill` and `a2` for `tgkill`; open flags are `a1`
   for `open` and `a2` for `openat`.
5. **Do not filter on success where failures matter.** Non-blocking `connect` returns `EINPROGRESS`; a failed module load
   or ptrace attempt is itself suspicious.
6. **`-F dir=` needs a path.** Descriptor-based calls (`ftruncate`) have no PATH record and cannot match `dir=`.
7. **Unknown syscall names:** auditd 3.1.2 does not know `fchmodat2`; the rule uses its x86_64 number (452).
   Syscall numbers are architecture-specific.
8. **Use `-c`, not `-i`,** in the base module, so a rule that fails to load makes `augenrules` report failure.
9. Distribution defaults: Ubuntu's `/etc/audit/rules.d/audit.rules` contains `-D` and sorts after `00-…`; move it away
   before deploying.
10. **Watches cannot use `~` or wildcards, and a watch whose parent directory is missing fails to load.**
   Per-user and optional paths are therefore generated per host (module 32), and a missing directory is watched
   at its first missing component so that its creation is recorded.

### Persistence coverage
Modules 30–32 cover the Linux persistence mechanisms described by Elastic Security Labs' five-part series, Pepe Berba's
"Hunting for Persistence in Linux", PANIX, and the Linux techniques under ATT&CK v20.1 TA0003. Each path comes from the
man page or specification of the component that reads it. The full source list is in the registry.

## Laurel configuration
Pinned to **Laurel v0.8.2** (minimum v0.8.1 for `exe-hash`).

| Setting | Purpose |
| :--- | :--- |
| `spawned-by`, `pid` | Process tree: `SYSCALL.SPAWNED_BY` links each process to its parent's exec event |
| `exe-hash` | SHA-256 of the executable (`SYSCALL.EXE_HASH`) |
| `execve-env` | Selected environment variables (`LD_PRELOAD`, `LD_AUDIT`, `PYTHONPATH`, `SSH_CONNECTION`, ...) |
| `label-exe` + `propagate-labels` | Role labels inherited by children (`remote_ssh`, `scheduled_task`, `software_mgmt`, ...) |
| `unlabel-exe` | Network tools and interpreters lose the trusted `maint_script` label |
| `filter-keys = ["fork_tracking"]` | Fork events feed the process tree but are not written |
| `filter-sockaddr` | Drops `127.0.0.1` / `::1` network events (about 95% of network events on a busy host) |
| `filter-action` | `log` (to `filtered.log`) while tuning; `drop` in final state |
| `statusreport-period`, `marker` | Heartbeat; written to **syslog**, not to the audit log |

Laurel reads `/etc/laurel/config.toml` only at start: after a config change run `systemctl restart auditd`
(SIGHUP restarts Laurel without root, and it cannot reread the root-only config).

## JSON field reference (verified with real events, Laurel 0.8.2)
| Field | Content |
| :--- | :--- |
| `ID` | Event ID `timestamp:serial` (join key) |
| `SYSCALL.SYSCALL`, `.exit`, `.exe`, `.key`, `.auid`, `.uid` | Syscall record |
| `SYSCALL.ARGV` | Syscall arguments a0–a3 as **hex strings** |
| `SYSCALL.SPAWNED_BY` | Parent: `EVENT_ID` (or `START_TIME` for processes started before auditing), `pid`, `comm`, `exe` |
| `SYSCALL.LABELS` | Laurel labels of the process |
| `SYSCALL.EXE_HASH` | SHA-256 of the executable |
| `EXECVE.ARGV`, `EXECVE.ARGV_STR` | Full command line (use this, not `PROCTITLE`) |
| `EXECVE.ENV.<NAME>` | Captured environment variables |
| `PATH[].name`, `CWD.cwd` | File paths |
| `SOCKADDR[].SADDR` | `{saddr_fam, addr, port}` |
| `PROCTITLE.ARGV` | Command line **truncated to 128 bytes by the kernel** |

SIEM notes:
- SUID/SGID: alert on `SYSCALL.ARGV[2] & 0xC00` for chmod-family events, not on every chmod.
- `truncate -s0 <log>` appears as `ftruncate` without a path: correlate with the `truncate` exec event's `ARGV_STR`.
- Searching the audit log with `grep <pattern>` puts the pattern into the log (grep itself is audited); exclude
  `"comm":"grep"` or pass patterns with `grep -f`.

## Tested environment
Reference lab host: Ubuntu 24.04.4, kernel 6.8, x86_64, HZ=1000, AppArmor, auditd 3.1.2, Laurel 0.8.2 (glibc build),
running Splunk and Docker as the main workload. All 67 rules loaded, `lost 0`.

Second host: Ubuntu 26.04 LTS, kernel 7.0, x86_64, AppArmor, auditd 4.1.2, Laurel 0.8.2 (glibc build), with
**uutils (Rust) coreutils**. All modules 00–50 (with 04, 05, 26, 31, 32, 34, 45) loaded (223 rules), acceptance tests 1–60: 97/97, `lost 0`.
- auditd 4 prints "Old style watch rules are slower" for every `-w` rule; it is informational, the rules load.
- uutils is one multicall binary that selects the tool from `argv[0]`, so a renamed copy of `dd`, `chmod` or `head`
  fails with "unknown program". The tests therefore use python for tagged file access. Rules do not use `exe=` filters,
  so they are unaffected.

| Measurement | Value |
| :--- | :--- |
| CPU, all modules (steady state) | auditd ≈ 1.1%, Laurel ≈ 1.8% of one core |
| Fork tracking cost (module 11) | +0.4 percentage points per daemon |
| Laurel output | ≈ 8–9 events/s, ≈ 1.1 GB/day before tuning (mostly the SIEM's own activity) |
| Reboot with `-e 2` | Rules, lock and Laurel return automatically (`ExecStartPost=augenrules --load`) |

Noise sources seen (tuning candidates): the SIEM's own FIFOs, binds and localhost traffic; sshd and cron
authentication (`cred_access`, `privesc_uid`); Laurel's own log rotation (`tamper`).

## Limitations
1. **No DNS content with PID.** Complement with resolver logging, or an eBPF sensor (Falco, Tetragon).
2. **Detection only.** Nothing is blocked and deleted files are not archived. Complement with `noexec,nosuid,nodev` on
   `/tmp`, `/var/tmp`, `/dev/shm`, and fapolicyd or Tetragon enforcement.
3. **32-bit syscalls:** only modules 10 and 11 have `arch=b32` rules. A 32-bit binary can make the other syscalls unaudited.
4. **Early boot:** without `audit=1` on the kernel command line, processes started before auditd have no audit context.
   Recommended: `audit=1 audit_backlog_limit=8192`.
5. **`-e 2` locks the rules, not the daemon.** Root can still stop auditd; the SIEM watchdog (DET-032) must alert on it.
6. **Environment capture race.** Laurel reads the environment of the live process (inferred from lab behavior). A process
   that exits within about 1 ms can lose `EXECVE.ENV` (2 of 40 runs of `/bin/true`). `/etc/ld.so.preload` is watched separately.
7. **`PROCTITLE` is truncated** at 128 bytes; use `EXECVE.ARGV_STR`.
8. **Local retention is short** without off-host shipping (10 × 50 MB ≈ 11 h at 1.1 GB/day). Ship logs to the SIEM.
9. Device paths (`/dev/sda`) and syscall numbers (452) in the rules are host/architecture-specific; check them per host.
