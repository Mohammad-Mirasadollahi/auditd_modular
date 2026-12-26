# Roadmap: coverage compared with Sysmon

What this project records compared with [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
for Windows, and what is left to do. EventID numbers and their meaning: [event-ids.md](event-ids.md). Known limits of
the pipeline: [design.md](design.md#limitations). State of 1.6.0.

## Covered

| Sysmon | Here | Notes |
| :--- | :--- | :--- |
| 1 Process creation | 1 | command line, parent, `ProcessGuid` (Laurel's `SYSCALL.PID.EVENT_ID`), `Hashes` (SHA-256 of the executable, Laurel `exe-hash`, up to 10 MB) |
| 2 File creation time changed | 2 | Linux cannot set a file's creation time: any change of its timestamps (timestomping) |
| 3 Network connection | 3 | outbound (`connect`, `sendto`/`sendmsg`/`sendmmsg`; trusted system programs not recorded) and inbound TCP, read from the kernel's socket diagnostics within a second of an accepted connection, with the peer address and the process that holds the socket (pid, comm, exe) ([network.md](network.md#inbound-connections)) |
| 4 Sysmon service state changed | 4 | the audit pipeline's own services |
| 5 Process terminated | 5 | normal exit (`exit_group`) and killed by a signal (process watcher) |
| 6 Driver loaded | 6 | kernel module loaded, with `EVENT.Module` {Name, Path, Hashes}: the hash of the module file from IMA (`deploy.sh --ima`), also for a module loaded from a memfd, and `Signature` {Signed, Issuer, KeyId, HashAlgorithm} read from the module file ([event-ids.md](event-ids.md#how-the-eventid-is-chosen)) |
| 8 CreateRemoteThread | 8 | Linux cannot start a thread in another process: `ptrace` requests that write into one (code or memory: `PTRACE_POKETEXT`/`POKEDATA`; registers: `PTRACE_POKEUSER`, `SETREGS`, `SETFPREGS`, `SETREGSET`), with the request, target pid and address ([event-ids.md](event-ids.md#how-the-eventid-is-chosen)) |
| 9 RawAccessRead | 9 | raw disk device opened for reading |
| 10 ProcessAccess | 10 | `ptrace` attach (`PTRACE_ATTACH`, `PTRACE_SEIZE`, `PTRACE_TRACEME`), `process_vm_readv`/`process_vm_writev`, and the memory of another process read by any program (DET-114) |
| 11 FileCreate | 11 | file created or opened for writing |
| 16 Sysmon configuration change | 16 | audit rules and settings changed |
| 17 Pipe created | 17 | named pipe (FIFO) created |
| 18 Pipe connected | 18 | every open of a named pipe (FIFO), by its reader or its writer (DET-090); anonymous pipes reopened through `/dev/fd` are left out in the kernel |
| 22 DNS query | 22 | DNS watcher: every query sent over UDP or TCP port 53 with the name, type, answer and the process that sent it; DNS over TLS and HTTPS only as connections (DET-092, DET-093; [event-ids.md](event-ids.md#dns-queries-dns-watcher)) |
| 25 ProcessTampering | 25 | `/proc/PID/mem` opened for writing (another process or itself), writes to a running executable refused with `ETXTBSY`, and (process watcher, every 4 s) a process whose program file was deleted or replaced by `rename`, or that runs from a memfd ([event-ids.md](event-ids.md#how-the-eventid-is-chosen)) |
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

## Attacks covered beyond Sysmon

Built in 1.5.0 ([detection-registry.md](detection-registry.md), "Correlated events and host state", has sources, limits and lab tests):

| Attack | Detection |
| :--- | :--- |
| Reverse shell and bind shell | DET-097 (EventID 150) |
| Cryptomining | DET-098 (156) |
| Credential files read | DET-099 |
| Exploited application or database server starts a program | DET-100 |
| Container escape: kernel helpers, runtime sockets | DET-101 (152), DET-102 (109) |
| Brute force, password spraying, success after failures | DET-103 (132) |
| DNS tunnel, generated domains | DET-104 |
| Ransomware and data destruction | DET-105, DET-106 (157) |
| Download and run | DET-107 |
| Hidden processes | DET-108 (151) |
| Security or logging service stopped | DET-109 |
| Interface in promiscuous mode | DET-110 (136) |
| Discovery burst | DET-111 |
| SSH lateral movement, agent hijacking | DET-112, DET-113 |
| Memory of credential processes read | DET-114 |
| Shell escape from a program run with sudo | DET-115 |
| System time changed | DET-116 (129) |
| Hidden names in temporary directories | DET-117 |
| Discovery commands, labelled with their technique | DET-118 |
| Port scan, host sweep, by any program | DET-119 |
| Directory and file sharing services asked | DET-120 |
| sudoers, password policy, logs, Wi-Fi, browser and history files read | DET-121 to DET-126 (106) |
| Decoy files | DET-127 |
| List of processes read by a program of any name | DET-128 (153) |
| Discovery by a program that no package installed | DET-129 |
| Connections, neighbours, modules, hardware, logs, ... read, or a survey of the host, by a tool of any name | DET-130, DET-131 (154) |
| Bytes sent by each process, large uploads, programs that send to a network for the first time | DET-132 (158), DET-133, DET-134 (159) |
| Keyboard, screen, microphone, camera and foreign terminals opened, display and sound servers used by unknown programs | DET-135 to DET-140 (160) |
| Password prompts of unknown programs, hooks on libraries | DET-141, DET-142 (161) |
| Many private files, shares and removable disks read, archives made, files copied together | DET-143 to DET-145 (162), DET-146, DET-147 (163) |
| Forged ARP, DHCP servers, database clients in a session | DET-148, DET-149 (164), DET-150 (165) |
| Files of databases, Git servers and mailboxes read, mail forwarding and name resolution changed | DET-151 to DET-155 (106, 11) |
| Programs with the name, place or content of another, packed, padded, made on this host, moved | DET-156 to DET-162 (166) |
| Processes with a false name, cut off from their session, waiting long, with code from memory | DET-163 to DET-168 (167) |
| Kernel functions redirected, hidden modules, processes covered by a mount, file disks, virtual machines, raw disk writes | DET-169 to DET-172 (168) |
| Accounts and services that pass for others, packet listeners and knocks | DET-173, DET-174 (169), DET-175 (170) |
| Persistence removed, connection history and mail deleted, default accounts, tracing of itself, crashed security programs | DET-176 to DET-182 (26, 11, 132, 10, 131) |
| Containers: started, with power over their host, entered from outside, programs that are not of the image | DET-183 to DET-186 (171, 173, 174) |
| Ways out of a container, secrets read and files changed in it, mounts and namespaces, images built, forged audit records | DET-187 to DET-193 (175, 106, 11, 26, 100, 101, 102, 115, 114, 171, 178) |
| Files from which containers start, settings of the engines | DET-194, DET-195 (11) |
| What Docker and Podman were asked for: images, builds, exec, copies | DET-196 to DET-202 (176) |
| What Kubernetes was asked for: exec, workloads, secrets, tokens, roles, lists, admission | DET-203 to DET-215, DET-217, DET-218 (177) |
| Connections to a kubelet, etcd or Docker over the network | DET-216 (3) |

## To do

Built after its own plan: collection ([collection-roadmap.md](collection-roadmap.md)), stealth ([stealth-roadmap.md](stealth-roadmap.md)), containers and Kubernetes ([container-roadmap.md](container-roadmap.md); tried with Docker, Podman and k3s on a real host; to try with CRI-O and other clusters). Planned: exfiltration, open and stealthy, phases 2 to 5 (phase 1 is built; [exfiltration-roadmap.md](exfiltration-roadmap.md)). Left to test on a suitable host: DET-102 with a real Docker or containerd, DET-100
with real servers, DET-108 and DET-169 against a kernel rootkit, DET-171 with KVM, DET-172 on a host with EFI.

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
