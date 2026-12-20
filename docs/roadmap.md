# Roadmap: coverage compared with Sysmon

What this project records compared with [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
for Windows, and what is left to do. EventID numbers and their meaning: [event-ids.md](event-ids.md). Known limits of
the pipeline: [design.md](design.md#limitations). State of 1.4.0.

## Covered

| Sysmon | Here | Notes |
| :--- | :--- | :--- |
| 1 Process creation | 1 | command line, parent, `ProcessGuid` (Laurel's `SYSCALL.PID.EVENT_ID`), `Hashes` (SHA-256 of the executable, Laurel `exe-hash`, up to 10 MB) |
| 2 File creation time changed | 2 | Linux cannot set a file's creation time: any change of its timestamps (timestomping) |
| 3 Network connection | 3 | outbound (`connect`, `sendto`/`sendmsg`/`sendmmsg`; trusted system programs not recorded) and inbound TCP, read once a second from the kernel's socket diagnostics, with the peer address and the process that holds the socket (pid, comm, exe) ([network.md](network.md#inbound-connections)) |
| 4 Sysmon service state changed | 4 | the audit pipeline's own services |
| 5 Process terminated | 5 | normal exit (`exit_group`) and killed by a signal (process watcher) |
| 6 Driver loaded | 6 | kernel module loaded, with `EVENT.Module` {Name, Path, Hashes}: the hash of the module file from IMA (`deploy.sh --ima`), also for a module loaded from a memfd, and `Signature` {Signed, Issuer, KeyId, HashAlgorithm} read from the module file ([event-ids.md](event-ids.md#how-the-eventid-is-chosen)) |
| 8 CreateRemoteThread | 8 | Linux cannot start a thread in another process: `ptrace` requests that write into one (code or memory: `PTRACE_POKETEXT`/`POKEDATA`; registers: `PTRACE_POKEUSER`, `SETREGS`, `SETFPREGS`, `SETREGSET`), with the request, target pid and address ([event-ids.md](event-ids.md#how-the-eventid-is-chosen)) |
| 9 RawAccessRead | 9 | raw disk device opened for reading |
| 10 ProcessAccess | 10 | `ptrace` attach (`PTRACE_ATTACH`, `PTRACE_SEIZE`, `PTRACE_TRACEME`), `process_vm_readv`/`process_vm_writev` |
| 11 FileCreate | 11 | file created or opened for writing |
| 16 Sysmon configuration change | 16 | audit rules and settings changed |
| 17 Pipe created | 17 | named pipe (FIFO) created |
| 18 Pipe connected | 18 | every open of a named pipe (FIFO), by its reader or its writer (DET-090); anonymous pipes reopened through `/dev/fd` are left out in the kernel |
| 22 DNS query | 22 | DNS watcher: every query sent over UDP or TCP port 53 with the name, type, answer and the process that sent it; DNS over TLS and HTTPS only as connections (DET-092, DET-093; [event-ids.md](event-ids.md#dns-queries-dns-watcher)) |
| 25 ProcessTampering | 25 | `/proc/PID/mem` opened for writing (another process or itself), writes to a running executable refused with `ETXTBSY`, and (process watcher, every 5 s) a process whose program file was deleted or replaced by `rename`, or that runs from a memfd ([event-ids.md](event-ids.md#how-the-eventid-is-chosen)) |
| 26 FileDeleteDetected | 26 | file or directory deleted |
| 29 FileExecutableDetected | 29 | a program (ELF `ET_EXEC`/`ET_DYN`) or `#!` script created in `/tmp`, `/var/tmp` or `/dev/shm`; the enricher reads the first bytes when it processes the event, and a file still empty then once more when the event is 1 s old, so content written more than a second after the file was created, and files in another mount namespace (PrivateTmp, containers), are not seen ([event-ids.md](event-ids.md#how-the-eventid-is-chosen)) |
| Sysmon configuration file (filters) | `config.toml` | `[[exclude]]` rules by any field of the event; `[[watch]]` adds files to record ([config.md](config.md)) |

Linux events Sysmon has no number for (100-199): rename, link, truncate, permission, owner and attribute changes,
file reads of watched files, in-memory files, device nodes, fork, privilege change, signals, process name change,
namespaces, mounts, exploit primitives, module unload, kexec, eBPF, socket filters, io_uring, bind, raw sockets,
`/dev/mem`, kernel log clear, account changes, crashes, firewall changes, service state, and the pipeline's own
status (140-143).

32-bit programs (and `int 0x80` from 64-bit ones) are covered by every syscall rule (an `arch=b32` twin each) and by
module 51 for `socket` and `setsockopt` through `socketcall` (not `SO_ATTACH_BPF`: [event-ids.md](event-ids.md)).

## To do

Attacks to detect next, by priority (1 first). MITRE IDs are checked against ATT&CK v20.1; "inferred" marks a
technique whose page does not name the behavior. Each item gets its registry entry, sources and a lab test when it is
built (`docs/detection-registry.md`).

| Priority | Attack | MITRE (v20.1) | How | Where |
| :--- | :--- | :--- | :--- | :--- |
| 1 | Reverse shell and bind shell | [T1059.004](https://attack.mitre.org/techniques/T1059/004/), [T1571](https://attack.mitre.org/techniques/T1571/) | a shell or interpreter (bash, sh, python, perl, nc) whose stdin or stdout is a socket instead of a terminal; today the exec and the connect are recorded but not linked | process watcher (`/proc/PID/fd/0..2`) |
| 1 | Cryptomining | [T1496.001](https://attack.mitre.org/techniques/T1496/001/) | DNS queries for known mining pools, connections to stratum ports (3333, 4444, 5555, 14444), miner arguments (`stratum+tcp://`, `--donate-level`) | DNS watcher, enricher |
| 1 | Credential files read | [T1552.001](https://attack.mitre.org/techniques/T1552/001/), [T1552.004](https://attack.mitre.org/techniques/T1552/004/), [T1552.007](https://attack.mitre.org/techniques/T1552/007/) | reads of SSH private keys (`~/.ssh/id_*`), `~/.aws/credentials`, gcloud and Azure CLI files, `~/.kube/config`, Kubernetes service account tokens, `.git-credentials`, `.netrc`, `.pgpass`, `~/.docker/config.json` | rules (watches generated per home directory, like `gen-skip-rules.sh`) |
| 1 | Exploited service starts a shell | [T1190](https://attack.mitre.org/techniques/T1190/), [T1505](https://attack.mitre.org/techniques/T1505/) | DET-091 extended to application servers (java, node, gunicorn, uwsgi) and databases (postgres `COPY ... PROGRAM`, mysql, redis, mongod): a shell or download tool started by them (the Log4Shell pattern) | enricher, Laurel labels |
| 1 | Container escape | [T1611](https://attack.mitre.org/techniques/T1611/) | writes to `/proc/sys/kernel/core_pattern`, `/proc/sys/kernel/modprobe` and cgroup v1 `release_agent` (not watched today: procfs and cgroupfs), connections to `docker.sock` and `containerd.sock` | process watcher (read the values every few seconds), rules |
| 1 | Brute force and password spraying (SSH, su, sudo) | [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | failed `USER_AUTH` records counted per source address and per user over a time window, and a success after failures (the records are there; the count is not) | enricher |
| 2 | DNS tunneling and DGA domains | [T1071.004](https://attack.mitre.org/techniques/T1071/004/), [T1568.002](https://attack.mitre.org/techniques/T1568/002/) | long or high-entropy labels, many TXT or NULL queries for one domain, many NXDOMAIN answers for one process | DNS watcher |
| 2 | Ransomware and data destruction | [T1486](https://attack.mitre.org/techniques/T1486/), [T1485](https://attack.mitre.org/techniques/T1485/), [T1490](https://attack.mitre.org/techniques/T1490/) | many renames, writes or deletes by one process within seconds; snapshots and backups removed (`lvremove`, `btrfs subvolume delete`, `zfs destroy`) | enricher (a counter per process) |
| 2 | Download and run | [T1105](https://attack.mitre.org/techniques/T1105/), [T1059](https://attack.mitre.org/techniques/T1059/) | `curl ... \| sh`, and a file downloaded to `/tmp`, made executable and run; DET-083 and DET-054 record the steps but do not link them | enricher |
| 2 | Hidden processes (kernel rootkit) | [T1014](https://attack.mitre.org/techniques/T1014/) | a pid that answers `kill(pid, 0)` and has a `/proc/PID` but is not listed in `/proc` (the `unhide` method) | process watcher |
| 2 | Security or logging service stopped | [T1685](https://attack.mitre.org/techniques/T1685/) | `systemctl stop`, `disable` or `mask` of rsyslog, journald, falco, osquery or an EDR agent; EventID 4 covers only this project's own services | enricher (exec events) |
| 2 | Network interface in promiscuous mode | [T1040](https://attack.mitre.org/techniques/T1040/) (inferred) | the kernel's native `ANOM_PROMISCUOUS` record, which nothing reports today | enricher, `rust/tables.json` |
| 3 | Discovery burst | [T1082](https://attack.mitre.org/techniques/T1082/), [T1083](https://attack.mitre.org/techniques/T1083/), [T1087](https://attack.mitre.org/techniques/T1087/) | many discovery commands (`id`, `uname -a`, `sudo -l`, `find / -perm -4000`) in one session within a short time | enricher |
| 3 | SSH lateral movement and agent hijacking | [T1021.004](https://attack.mitre.org/techniques/T1021/004/), [T1563.001](https://attack.mitre.org/techniques/T1563/001/) | outbound SSH from a server, and use of another user's `SSH_AUTH_SOCK` | enricher, rules |
| 3 | Memory of credential processes read | [T1003.007](https://attack.mitre.org/techniques/T1003/007/) | reads of `/proc/PID/mem` of sshd, password managers and similar, `gcore`; only writes are recorded today (DET-084) | rules |
| 3 | Shell escape from a program run with sudo | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) | a shell whose parent is a non-shell program started by sudo (editors, pagers: GTFOBins) | enricher |
| 3 | System time changed | [T1070](https://attack.mitre.org/techniques/T1070/) (inferred) | `settimeofday`, `clock_settime`, `adjtimex` that set the clock, which nothing records today | rules |
| 3 | Hidden files and directories in temporary directories | [T1564.001](https://attack.mitre.org/techniques/T1564/001/) | names that start with a dot (`.x`, `...`) created in `/tmp`, `/var/tmp`, `/dev/shm` | enricher (EventID 11) |

Priority 1 is common in real intrusions on Linux servers or has no coverage at all. Brute force, ransomware, download and run, and the
discovery burst need counts over time in the enricher: they get a fixed memory and CPU limit before they are built.

The limits that remain are written down where they apply: `SO_ATTACH_BPF` through `socketcall`
([event-ids.md](event-ids.md)), a DNS query over TCP split over segments and DNS over HTTPS to a resolver that is not in the
list ([event-ids.md](event-ids.md#dns-queries-dns-watcher)), and the pipeline limits in [design.md](design.md#limitations).

## Left to other tools

| Sysmon | Why not here | Use instead |
| :--- | :--- | :--- |
| 7 Image loaded | every shared library load is an `openat`/`mmap`: the volume and cost of auditing all of them are too high ([config.md section 21](config.md#21-left-out-on-purpose)); `/etc/ld.so.preload` and `LD_PRELOAD` are covered | an eBPF sensor (Falco, Tetragon) |
| 23 File delete archived | audit records, it does not copy files | backups, snapshots |
| 27 / 28 File block | audit detects, it cannot block | fapolicyd, Tetragon enforcement, `noexec` mounts |

## Windows only

12-14 (registry), 15 (alternate data streams), 19-21 (WMI), 24 (clipboard): no Linux equivalent.
