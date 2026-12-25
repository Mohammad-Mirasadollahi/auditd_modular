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
| Enricher (`auditd-modular-enrich`, optional) | Parent and acting-process command lines (Sysmon `ParentCommandLine`) |
| SIEM | Correlate events into detections; tune per server role |

Noise is reduced per server role (labels and filters), not by deleting sensor coverage.
Every detection is traceable to its sources: see [detection-registry.md](detection-registry.md).

## Pipeline
```
kernel audit ──> auditd ──(plugin, stdin)──> laurel ──> /var/log/laurel/audit.log (JSON lines, in RAM: tmpfs)
                   │                                         │
                   │                             auditd-modular-enrich ──> /var/log/auditd-modular/audit.log ──> SIEM
                   │                                                         (the only copy on disk)
                   └──> /var/log/audit/audit.log (raw; off by default: write_logs = no; per host: --raw-log yes)
(optional) auditd-modular-capacity: reads Laurel's log rate and the kernel queue ──> /var/log/auditd-modular/capacity.log
(optional) auditd-modular-procwatch: kernel process events (killed processes), host state read from /proc ──> USER records ──> kernel audit
(optional) auditd-modular-dnswatch: DNS packets (UDP 53) + sending process ──> USER records ──> kernel audit
(optional) auditd-modular-shellwatch: bash's history functions and readline() (uprobes, tracefs), history files ──> USER records ──> kernel audit
(optional) auditd-modular-enumwatch: who reads the host's tables and files (kprobes, fanotify) ──> USER records ──> kernel audit
(optional) auditd-modular-flowwatch: bytes sent and received per process and peer (sums kept in the kernel, tracefs) ──> USER records ──> kernel audit
(optional) auditd-modular-collectwatch: capture devices, hooks, files read and archived in bulk, forged ARP (kernel probes, tracefs) ──> USER records ──> kernel audit
(optional) auditd-modular-stealthwatch: program files, processes, mounts, accounts compared with what they claim to be (/proc, kernel probes) ──> USER records ──> kernel audit
(optional) auditd-modular-contwatch: containers, pods and their engines (kernel probes or Tetragon, Docker's and Podman's events, the audit log of Kubernetes) ──> USER records ──> kernel audit
```
With the enricher installed, the SIEM reads `/var/log/auditd-modular/audit.log` instead of Laurel's log: it holds
the same events, in the same order, with command lines added (see below), less the events the config file
`/etc/auditd-modular/config.toml` excludes ([config.md](config.md); no file, nothing excluded).
- auditd uses `log_format = RAW`; Laurel does the translation (`[translate] universal`, `user-db`).
- Laurel runs as the unprivileged user `_laurel` and keeps process state in `/var/log/laurel/state`.

### Log storage: one copy on disk
Every event used to be written three times: auditd's raw log, Laurel's log and the enricher's log (lab, network
events: 1.4 + 1.1 + 2.6 kB per event). Only the last one is read (by the SIEM), so by default:

| Copy | Where | Why |
| :--- | :--- | :--- |
| auditd raw log | off (`write_logs = no`, `auditd/auditd.conf.settings`) | only `ausearch`/`aureport` read it; auditd CPU −20–25% without it (performance.md) |
| Laurel's log | `/var/log/laurel` is a **tmpfs** (RAM, 128 MB, unit `var-log-laurel.mount`); Laurel rotates at 16 MB and keeps 4 old files (≤ 80 MB) | it is only the enricher's input; the path is unchanged, so every tool reads it where it always did |
| enricher's log | `/var/log/auditd-modular/audit.log`, on disk, 10 × 50 MB | the final log, shipped to the SIEM |

Trade-offs (accepted for the lower resource use; per host, `deploy.sh --raw-log yes` and `--laurel-log disk` bring
the copies back):
- **No independent copy on the host.** If Laurel or the enricher is stopped or crashes, the events of that time
  are only in the RAM buffer. Systemd restarts both (auditd restarts Laurel; the enricher restarts after 1 s), the
  integrity check reports a daemon that is not running, and the SIEM sees the gap in the heartbeat.
- **The RAM buffer is bounded.** It holds Laurel's last 5 files (≤ 80 MB): hours at rest, about a minute at
  1 000 events/s. If the enricher falls further behind than that, Laurel deletes files it has not read. The enricher
  follows the rotated files in order (`file.N` → … → `file.1` → `file`), and when the file it was reading is gone it
  writes `auditd-modular-enrich ALERT input_lost` into the audit trail (EventID 143), so the loss is visible in the
  SIEM.
- **Power loss or a crash** loses what is in RAM and not yet copied: normally under one second of events (the
  enricher reads them within 0.2 s and writes its log at once).
- **Laurel's process state** (`/var/log/laurel/state`) is in RAM too: it starts empty after a reboot, when every
  process is new anyway.
- **`--no-enrich`** makes Laurel's log the final log again: it needs `--laurel-log disk` (deploy.sh refuses
  otherwise), and Laurel's 16 MB × 5 files may then be too little retention (raise `[auditlog] size`/`generations`).

## Implementation (Rust)
The programs that run on the hosts are written in Rust, in one Cargo package ([`rust/`](../rust)): no
interpreter per daemon (each Python daemon took ≈ 10 MB of memory before doing any work), and less CPU per event.

| Binary (installed in `/usr/local/sbin`) | Source | Job |
| :--- | :--- | :--- |
| `auditd-modular-enrich` | `rust/src/bin/enrich/` | the enricher: command lines, EVENT, EVENT.Process/Network |
| `auditd-modular-procwatch` | `rust/src/bin/procwatch/` | the process watcher (killed processes, DET-080; inbound TCP connections, DET-082; programs deleted or replaced while they run and memfd programs, DET-086/087; shells on a network connection, changed kernel helpers, hidden processes, opens of credential processes' memory, DET-097/101/108/114) |
| `auditd-modular-dnswatch` | `rust/src/bin/dnswatch/` | the DNS watcher (DNS queries and the process that sent them, DET-088) |
| `auditd-modular-shellwatch` | `rust/src/bin/shellwatch/` | the shell watcher (what a bash does with its history and what the history files lose, EventID 155, DET-095/096, `deploy.sh --history`; each line typed into bash at once, EventID 134, DET-094, `deploy.sh --tty-audit`) |
| `auditd-modular-enumwatch` | `rust/src/bin/enumwatch/` | the discovery watcher (programs that read the list of processes or survey the host, whatever their name, EventIDs 153 and 154, DET-128/130/131), and four acts no rule can test (DET-011, 030, 113, 114) |
| `auditd-modular-flowwatch` | `rust/src/bin/flowwatch/` | the byte count watcher (bytes sent per process and peer, EventID 158, DET-132; large uploads and new senders, EventID 159, DET-133/134) |
| `auditd-modular-collectwatch` | `rust/src/bin/collectwatch/` | the collection watcher (capture devices, password prompts, hooks, bulk reads, archives, ARP and DHCP, database clients; EventIDs 160 to 165, DET-135 to DET-150) |
| `auditd-modular-stealthwatch` | `rust/src/bin/stealthwatch/` | the stealth watcher (program files, false names, hidden processes, mounts, disks, accounts, services, knocks; EventIDs 166 to 170, DET-156 to DET-175) |
| `auditd-modular-contwatch` | `rust/src/bin/contwatch/` | the container watcher (starts, joins, foreign programs, ways out, files that matter inside; what Docker, Podman and Kubernetes were asked for; EventIDs 171 to 178, DET-183 to DET-193, DET-196 to DET-215, DET-217, DET-218). Not in `--all` |
| `auditd-modular-capacity` | `rust/src/bin/capacity/` | the capacity monitor |
| `auditd-modular-net-filter` | `rust/src/bin/net-filter.rs` | generates `49-network-trusted.rules` (deploy only) |

- **The EventID tables** (docs/event-ids.md) are one JSON file, [`rust/tables.json`](../rust/tables.json), built into
  the enricher. `tests/event-ids/check.py` reads the same file and asks the binary to classify its test events
  (`auditd-modular-enrich --classify`), so document, tables and code are checked against each other as before.
- **Same behavior, same files.** Paths, options, log formats, state files (`state.json`, `state.json.argv`, as a stop
  leaves them) and audit records are those of the Python versions, so a host switches without any other change. When the
  enricher was ported, its output was compared byte for byte with the Python version's on the lab's logs (both
  paths, 47 942 events: identical), as were the process watcher's, the capacity monitor's and the network filter
  generator's; the Python versions stay in the git history. Fast and reference path are compared with
  `tests/enrich/compare.sh` (the binary's `--slow` is the reference path): every line is identical, or equal once
  parsed where Laurel wrote a key twice in one object (`SPAWNED_BY.pid`; the reference path keeps one).
- **Dependencies:** `serde_json` (with `preserve_order`, so events keep Laurel's field order, and
  `arbitrary_precision`, so numbers keep their text), `regex`, `memchr`, `libc` (netlink sockets, `openat`).
  Versions are pinned in `rust/Cargo.lock`.
- **Build:** `sh scripts/build.sh` (`cargo build --release --locked`) on a build host with the oldest glibc of the
  fleet, or on each host; `deploy.sh` installs from `rust/target/release/` and runs the build itself when the
  binaries are missing or older than the sources and `cargo` is installed. Production hosts need no compiler.
- The tests and load tools (`tests/`) stay in Python: they run only when testing.

## Rule modules
Loaded by `augenrules` in file-name order. Each module can be deployed and measured on its own.

| File | Covers | Registry |
| :--- | :--- | :--- |
| `00-base.rules` | `-D`, buffer (`-b 32768`), failure mode (`-f 1`), `--backlog_wait_time 0` (never block), `-c` | — |
| `02-skip-unwatched.rules` | **generated per host** by `scripts/gen-skip-rules.sh` after every load: one `never,exit` rule per arch for the syscalls no other rule can match, then gates (copies of the rules that can match a busy syscall, then `never` for it), so the kernel stops there instead of walking the whole list ([performance](performance.md#skip-rule-for-unwatched-syscalls)) | — |
| `03-kernel-filters.rules` | only on a host **without** the enricher (`deploy.sh --no-enrich`): kernel `never` rules for thread creation (`CLONE_VM` in `a0`) and xattr changes on cgroupfs; with the enricher these are rules of the config file ([config.md](config.md#15-the-filters-of-the-kernel-rules-and-laurel-moved-into-this-file)) | — |
| `04-exec-privesc.rules` | execs that gain root through a setuid binary (`-C uid!=euid -F euid=0`; must sort before 05 and 10), `clone` with new namespaces (before 11) | DET-011, 068 |
| `05-exec-tmpdir.rules` | execs from `/tmp`, `/var/tmp`, `/dev/shm` (key `tactic_execution_tmp`; must sort before 10) | DET-054 |
| `10-process-tree.rules` | `execve`/`execveat` (b64 and b32) | DET-001 |
| `11-fork-tracking.rules` | fork/vfork/clone (threads, `CLONE_VM` in `a0`, are left out of the final log by the config file, or by module 03), `clone3` not tracked | DET-002 |
| `12-process-end.rules` | `exit_group` (b64 and b32): process end with exit status; processes killed by a signal are not seen | DET-079 |
| `20-execution-evasion.rules` | memfd, kernel modules, ptrace (attach; writes into another process), bpf, audit/Laurel tampering | DET-003..007, DET-089 |
| `25-evasion-advanced.rules` | process memory access, io_uring, FIFOs (created, opened), namespaces, mounts, raw devices, kill | DET-008..014, DET-090 |
| `26-evasion-extended.rules` | root CA store, sysctl config, journald config, root shell history, doas | DET-055..061 |
| `27-process-tamper.rules` | `/proc/PID/mem` opened for writing, writes to a running executable refused (`ETXTBSY`) | DET-084, DET-085 |
| `30-persistence.rules` | systemd, cron, ld.so, SSH, PAM, accounts, shell profiles | DET-015..021 |
| `31-persistence-extended.rules` | user/runtime systemd units, generators, SysV init, at/anacron, MOTD, udev, module autoload config, shell/env files, boot chain, system binaries, file capabilities | DET-033..052 |
| `32-persistence-host.rules` | **generated per host** by `scripts/gen-host-rules.sh`: per-user files, Python site dirs, PAM module dir, polkit, D-Bus, dispatchers, XDG autostart, package hooks, web roots, RHEL paths; defense evasion: CA stores, firewall config, AppArmor/SELinux, rsyslog, users' shell history | DET-033..061 |
| `33-decoy.rules` | **written per host** by `deploy.sh --decoy`: decoy files | DET-127 |
| `34-privesc.rules` | shadow and sudoers watches (before 35: an edit by rename keeps their key), SUID/SGID chmod, userfaultfd, AF_ALG sockets, kexec, chroot/pivot_root, sudo.conf, pam_cap, nsswitch.conf, subuid/subgid (before 35 and 40) | DET-025, DET-026, DET-069..075 |
| `35-file-delete-timestomp.rules` | timestomp, delete/rename/truncate, log wipe | DET-022..024 |
| `36-file-drop.rules` | files and directories created in `/tmp`, `/var/tmp`, `/dev/shm` | DET-083, DET-117 |
| `40-cred-privesc.rules` | chmod/SUID, setuid family | DET-027..028 |
| `41-discovery.rules` | sudoers, password policy and authentication log read (after 34 and 35: an open for writing keeps their keys) | DET-121..123 |
| `45-evasion-syscalls.rules` | chown family, chattr flags, socket filters, kernel ring buffer clear, `PR_SET_NAME`, `O_TMPFILE` (broad rules, after 40) | DET-062..067 |
| `46-clock.rules` | the system clock set or adjusted | DET-116 |
| `49-network-trusted.rules` | generated per host (`auditd-modular-net-filter`): watches the trusted system programs; with the enricher their connections are dropped by the config file and the list comes from it, without the enricher this file also drops them (`never` rules) ([network.md](network.md)) | DET-081 |
| `50-network-c2.rules` | outbound connect and datagrams (64/32-bit, `socketcall`), bind, raw sockets | DET-029..031 |
| `51-socketcall.rules` | 32-bit `socket` and `setsockopt` through `socketcall(2)`; installed only with the enricher, which sorts them | DET-031, 064, 071 |
| `98-openat2.rules` | opens by `openat2(2)`, whose flags are in memory; installed only with the enricher, which sorts them | DET-024, 058, 066, 067, 069, 083, 084 |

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
7. **Unknown syscall names:** auditd 3.1.2 did not know `fchmodat2` (4.1 does); the rule uses its x86_64 number (452), which loads on both.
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
| `execve-env` | Selected environment variables: `LD_PRELOAD`, `LD_AUDIT`, `SSH_CONNECTION`, ..., and those that bring code to an interpreter (`PYTHONPATH`, `PERL5LIB`, `BASH_ENV`, `JAVA_TOOL_OPTIONS`, ...: `rust/src/environ.rs`, DET-129). Where a server exports a `CLASSPATH` of many kB, each program that it starts has it in its event: take `CLASSPATH` out of the list there. Then the class of a `java NAME` without `-cp` counts as one of the directory that Java was started in |
| `label-exe` + `propagate-labels` | Role labels inherited by children (`remote_ssh`, `scheduled_task`, `software_mgmt`, ...) |
| `unlabel-exe` | Network tools and interpreters lose the trusted `maint_script` label |
| `filter-keys`, `filter-sockaddr` | **Empty on a host with the enricher**: fork events and `127.0.0.1` / `::1` network events (about 95% of network events on a busy host) are written by Laurel and left out of the final log by the config file (`builtin-fork-tracking`, `builtin-loopback-*`, [config.md](config.md#15-the-filters-of-the-kernel-rules-and-laurel-moved-into-this-file)). Without the enricher `deploy.sh` installs `["fork_tracking"]` and `["127.0.0.1", "::1"]`: fork events feed the process tree but are not written |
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
| `SYSCALL.PPID.EVENT_ID` | Event in which the parent (`ppid`) was last exec'd (lab-observed); join key to its `EXECVE` |
| `SYSCALL.PPID.ARGV`, `.ARGV_STR` | Enricher: parent command line (Sysmon `ParentCommandLine`). Of one over 10 000 bytes, here and in the next rows, a mark stands for what is left out: `<<< Skipped: bytes=N >>>` inside an argument, `<<< Skipped: args=N, bytes=N >>>` for some of them |
| `EVENT.EventID`, `.EventName`, `.DET`, `.MITRE` | Enricher: Sysmon-style event type, second field of every event ([event-ids.md](event-ids.md)) |
| `SYSCALL.SPAWNED_BY.ARGV`, `.ARGV_STR` | Enricher: only when `SPAWNED_BY` differs from `PPID` (the image replaced by an exec without fork) |
| `SYSCALL.PID.ARGV`, `.ARGV_STR` | Enricher, non-exec events: command line of the acting process (who connected, wrote, deleted) |
| `...ARGV_SOURCE` | Enricher: `"proc"` when read from `/proc/<pid>/cmdline` instead of a logged exec |
| `SYSCALL.LABELS` | Laurel labels of the process |
| `SYSCALL.EXE_HASH` | SHA-256 of the executable |
| `EXECVE.ARGV`, `EXECVE.ARGV_STR` | Full command line (use this, not `PROCTITLE`). `ARGV_STR` joins arguments with spaces and drops quoting: `bash -c "a b"` and `bash -c a b` look the same; `ARGV` is exact |
| `EXECVE.ENV.<NAME>` | Captured environment variables |
| `PATH[].name`, `CWD.cwd` | File paths |
| `SOCKADDR[].SADDR` | `{saddr_fam, addr, port}` |
| `PROCTITLE.ARGV` | Command line **truncated to 128 bytes by the kernel** |

SIEM notes:
- DET-066 (`tactic_evasion_proc_name`): threads are renamed all the time. Alert only on masquerading: `SYSCALL.comm`
  (the new name) matches
  `^(\[?k(worker|threadd|softirqd|swapd|auditd)|migration/|rcu_|watchdog/|cpuhp/|idle_inject|(systemd|sshd|cron|crond|rsyslogd|dbus-daemon|agetty|login|polkitd|udevd|init|bash|sh|dash|zsh)$)`
  and differs from the first 15 bytes of the basename of `SYSCALL.exe`. Extend the name list with the host's own daemons.
- SUID/SGID: alert on `SYSCALL.ARGV[2] & 0xC00` for chmod-family events, not on every chmod.
- `truncate -s0 <log>` appears as `ftruncate` without a path: correlate with the `truncate` exec event's `ARGV_STR`.
- Searching the audit log with `grep <pattern>` puts the pattern into the log (grep itself is audited); exclude
  `"comm":"grep"` or pass patterns with `grep -f`.

## Command-line enricher (optional)
Laurel v0.8.2 has no option that adds the parent's command line: its `PPID` and `SPAWNED_BY` enrichments give the
parent's event ID, pid, comm and exe only ([laurel(8) v0.8.2](https://github.com/threathunters-io/laurel/blob/v0.8.2/man/laurel.8.md),
`[enrich] pid`, `ppid-verbose`, `spawned-by`). `auditd-modular-enrich` (`rust/src/bin/enrich/`, service of the same name, user `_laurel`)
follows Laurel's log and fills it in:

0. Fast path: the parent's event ID is found in the line and the cached `,"ARGV":[...],"ARGV_STR":"..."` fragment is
   inserted into the original line, so the other bytes are unchanged. Of program starts and of created and renamed files
   only the fields that the detections read are decoded (`rust/src/pick.rs`); rarer events that a detection reads (DNS
   queries, logins, records of the watchers) are parsed for it. Events that get more fields than that (connections, module
   loads, shell history and others) and lines of an unexpected shape take the full parse, the reference path (`--slow`
   forces it; same fields, verified on 179 641 lab events): `ID` not first, a line that does not end with `}` (text after
   the object, or a line cut short), a second `"ID":` (a cut line followed by the next one, or `ID` twice), an `EVENT`
   key already there, a `SYSCALL` record twice in one line (the full parse keeps the last), and any line that is not valid
   JSON as a whole.
   The last check is a plain scan (`clearly_valid_json`: structure, strings, numbers, UTF-8, no control character, at
   most 127 levels), not a tree: a full parse of every line costs 25-35% more CPU, the scan about 10-15% of the
   enricher's own run (about 2 microseconds a line, lab 2026-12-15). It says "valid" only when it is sure; anything
   doubtful (a lone surrogate escape, a control character) takes the full parse, which decides. A line that is not
   valid JSON is written as it is, as on the reference path. Laurel writes none of these (0 of 55 530 lab lines).
   If the saved position is inside a line (the input file is not the one it was saved for: an inode reused), the
   rest of that line is skipped and `ALERT input_lost reason=partial` is written. A state file that exists but
   cannot be read is not a first run: reading restarts at the oldest input file (events may repeat, none is
   skipped) and `reason=restart` is written. A state file written as a whole is on disk before the rename that
   publishes it. A write error on the output stops the enricher (exit 1, systemd restarts it) before the position is
   saved: nothing is skipped. A loss held back by the 10 s rate limit is reported when the 10 s are over.
1. It remembers `EXECVE.ARGV` of every exec event by its `ID` (up to 20 000 and 48 MB, least recently used dropped first; all
   are kept across restarts). It repeats at most 10 000 bytes of a command line: so much Laurel logs of the arguments of an
   exec event (`execve-argv-limit-bytes`), but a single one of 128 kB it passes on as it is, and `/proc` (step 3) gives
   256 kB. Repeated in every event of the process and of its children, that filled the log, and the events were longer than
   the Splunk add-on reads (65 536 characters). The exec event that `EVENT_ID` names has all that Laurel logged.
   - The longest arguments lose their middle first (`<<< Skipped: bytes=N >>>`), so each is still at its place, above all
     the script of an interpreter. When 300 bytes of each are still too many, arguments in the middle of the line are left
     out: `<<< Skipped: args=N, bytes=N >>>`, as Laurel writes it.
   - Where Laurel left some out of the exec event, the same mark is there. When these were the last ones, its event says
     so only by an `EXECVE.argc` that is larger than the list: `<<< Skipped: args=N >>>` at the end.
   - `<<< Skipped >>>` at the end: `/proc` had more than 256 kB, and how much nobody asked.
   - An event has each command line as a list and as a text, so one with three of 10 000 bytes (its own, that of the
     parent and that of the program that started it) still has some 83 000 characters.
2. For `PPID`, `SPAWNED_BY` and (non-exec events) `PID`, it looks up `EVENT_ID`. Laurel points these at the event in
   which the process was last exec'd (lab-observed; laurel(8) says only "the first event ID referring to the parent
   process or its start time"), and every successful exec is logged (module 10), so most lookups hit.
3. A process that forked without exec (shell subshells, `$(...)`) or was started before Laurel has no exec event.
   For events younger than 10 s, the enricher reads `/proc/<pid>/cmdline` of the still-running process
   ([proc(5)](https://man7.org/linux/man-pages/man5/proc.5.html)) and marks it `ARGV_SOURCE: "proc"`; a forked child
   inherits its parent's command line. When `/proc/<pid>/comm` is known from the event it must match (pid reuse).
   The command line is written in Laurel's encoding (`+` as `%2b`, `%` as `%25`, control and invalid bytes as `%xx`),
   so it looks the same as one from an exec event ([config.md](config.md#6-how-values-are-written-in-the-event)).
4. Otherwise no `ARGV` is added.

Ordering is kept and nothing is dropped except by the config file ([config.md](config.md#2-where-it-runs)); lines that
are not JSON are copied unchanged. The read position is saved every 30 s, so a crash can repeat up to 30 s of events but
does not skip any, unless Laurel rotated its log more than once while the service was stopped. Right before it the
command lines that came since the last save are added to `state.json.argv`: after a crash the exec events behind the
saved position are read again, so no logged command line is missing. One that is far back in the file and still used
gets a mark there, a row with its event ID alone: a restart keeps the newest and would take it for an old one. The whole
file (10 MB) is written only at a stop, after 20 000 new ones and after a failed write. While Laurel's log is in RAM the
position is written over the old one without a sync: the kernel still has it when the enricher crashes, and a power loss
takes the log with it. The number of the boot is saved beside the position: the log after the next start of the host is
another one, though it can have the same inode number. When the log is quiet, the enricher waits for the next write
(inotify) and reads 0.1 s after it; while events keep coming it reads five times a second. Laurel's heartbeat passes
through, so the telemetry watchdog (DET-032) also notices a stopped enricher; the integrity check (DET-078) reports
`enricher not running`.

Of its own answers the integrity check remembers one: that the skip rule hides nothing (`/var/lib/auditd-modular/skip.checked`, with the hashes of
all that the answer depends on). Unlike the baseline this file has no watch: a false entry in it could only help together with changed
rules, and those are `ALERT changed: kernel-rules` at the same run.

Lab result (acceptance test 61, and 2 354 live events): `PPID.ARGV` present in 94% of events that have `PPID`;
5% of those hits came from `/proc`. Misses are mostly processes started before the enricher's history and already gone.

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
| Enricher | ≈ 30–40 MB RAM (the cgroup also counts the page cache of its log: the current file and the one before, up to 100 MB); ≈ 5% of a core at 3 000 events/s, 18 µs for each ([performance](performance.md#processor-time-of-the-enricher-per-event)); output 1.5–1.9× the size of Laurel's log on the lab host, whose shell command lines are long (an AI coding agent's 3 KB wrappers); +500 MB disk at 10 × 50 MB |
| Reboot | Rules and Laurel return automatically (`ExecStartPost=augenrules --load`) |

Noise sources seen (tuning candidates): the SIEM's own FIFOs, binds and localhost traffic; sshd and cron
authentication (`cred_access`, `privesc_uid`); Laurel's own log rotation (`tamper`).

## Limitations
1. **No DNS content with PID.** Complement with resolver logging, or an eBPF sensor (Falco, Tetragon).
2. **Detection only.** Nothing is blocked and deleted files are not archived. Complement with `noexec,nosuid,nodev` on
   `/tmp`, `/var/tmp`, `/dev/shm`, and fapolicyd or Tetragon enforcement.
3. **32-bit syscalls:** every syscall rule has an `arch=b32` twin (watches have no arch and see both), so a 32-bit
   program or `int 0x80` does not escape the rules ([detection-registry.md](detection-registry.md#registry)). `socket` and
   `setsockopt` through `socketcall(2)` have their arguments in memory: module 51 records them and the enricher sorts them
   (raw sockets, `AF_ALG`, `SO_ATTACH_FILTER`; `SO_ATTACH_BPF` is not found, [event-ids.md](event-ids.md)).
   **A watch on a directory that does not exist yet** is a watch of that name only: auditctl makes a directory watch
   when the directory is there at load time. Files created below it later are not recorded until the rules are loaded
   again (`/etc/zsh/` on a host without zsh). The integrity check records which watched directories exist
   (`watchdir` lines of the baseline) and raises an ALERT when one appears or goes away, with the command that loads
   the rules again. The same for the link of a snap with rules (`/var/snap/microk8s/current`), which leads to another
   directory after each update of the snap.
4. **Early boot:** without `audit=1` on the kernel command line, processes started before auditd have no audit context.
   Recommended: `audit=1 audit_backlog_limit=8192`.
5. **Rules are not locked.** Root can change the rules or stop auditd. Every change writes a `CONFIG_CHANGE` record and
   is reported by the integrity check (DET-078); the SIEM watchdog (DET-032) must alert when the host goes silent.
6. **Environment capture race.** Laurel reads the environment of the live process (inferred from lab behavior). A process
   that exits within about 1 ms can lose `EXECVE.ENV` (2 of 40 runs of `/bin/true`). `/etc/ld.so.preload` is watched separately. The watchers read
   `/proc/PID/environ` when they look at a process: of one that has ended by then, or that wrote over it, they do not know what its environment
   brought to its script (DET-129).
7. **`PROCTITLE` is truncated** at 128 bytes; use `EXECVE.ARGV_STR`.
8. **Local retention is short** without off-host shipping (10 × 50 MB ≈ 11 h at 1.1 GB/day). Ship logs to the SIEM.
9. **Correlated detections count with fixed limits and in memory** (`rust/src/bin/enrich/detect/`): slower attacks stay below
   them, a restart of the enricher forgets the counts, and what the process watcher finds in `/proc` is seen every 2 s only
   ([detection-registry.md](detection-registry.md), DET-097 to DET-117).
10. **The enricher is outside the kernel and Laurel.** If it stops, the SIEM stops receiving events (Laurel's log keeps
   them); the integrity check and the heartbeat watchdog alert on it. Its `/proc` fallback can miss processes that
   exited before it ran, and it cannot verify a parent whose comm is not in the event against pid reuse.
11. Device paths are written per host (`gen-host-rules.sh`, DET-013); the syscall number 452 in the rules is architecture-specific (x86_64).
