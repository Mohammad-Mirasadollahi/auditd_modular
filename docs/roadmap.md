# Roadmap: coverage compared with Sysmon

What this project records compared with [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
for Windows, and what is left to do. EventID numbers and their meaning: [event-ids.md](event-ids.md). Known limits of
the pipeline: [design.md](design.md#limitations). State of 1.3.0.

## Covered

| Sysmon | Here | Notes |
| :--- | :--- | :--- |
| 1 Process creation | 1 | command line, parent, `ProcessGuid` (Laurel's `SYSCALL.PID.EVENT_ID`), `Hashes` (SHA-256 of the executable, Laurel `exe-hash`, up to 10 MB) |
| 2 File creation time changed | 2 | Linux cannot set a file's creation time: any change of its timestamps (timestomping) |
| 3 Network connection | 3 | outbound (`connect`, `sendto`/`sendmsg`/`sendmmsg`; trusted system programs not recorded) and inbound TCP, read once a second from the kernel's socket diagnostics, with the peer address, no pid ([network.md](network.md#inbound-connections)) |
| 4 Sysmon service state changed | 4 | the audit pipeline's own services |
| 5 Process terminated | 5 | normal exit (`exit_group`) and killed by a signal (process watcher) |
| 6 Driver loaded | 6 | kernel module loaded, with `EVENT.Module` {Name, Path, Hashes}: the hash of the module file from IMA (`deploy.sh --ima`), also for a module loaded from a memfd; no signature field ([event-ids.md](event-ids.md#how-the-eventid-is-chosen)) |
| 8 CreateRemoteThread | 8 | Linux cannot start a thread in another process: `ptrace` requests that write into one (code or memory: `PTRACE_POKETEXT`/`POKEDATA`; registers: `PTRACE_POKEUSER`, `SETREGS`, `SETFPREGS`, `SETREGSET`), with the request, target pid and address ([event-ids.md](event-ids.md#how-the-eventid-is-chosen)) |
| 9 RawAccessRead | 9 | raw disk device opened for reading |
| 10 ProcessAccess | 10 | `ptrace` attach (`PTRACE_ATTACH`, `PTRACE_SEIZE`, `PTRACE_TRACEME`), `process_vm_readv`/`process_vm_writev` |
| 11 FileCreate | 11 | file created or opened for writing |
| 16 Sysmon configuration change | 16 | audit rules and settings changed |
| 17 Pipe created | 17 | named pipe (FIFO) created |
| 18 Pipe connected | 18 | every open of a named pipe (FIFO), by its reader or its writer (DET-090); anonymous pipes reopened through `/dev/fd` are left out in the kernel |
| 22 DNS query | 22 | DNS watcher: every query sent over UDP port 53 with the name, type, answer and the process that sent it; not DNS over TCP, TLS or HTTPS ([event-ids.md](event-ids.md#dns-queries-dns-watcher)) |
| 25 ProcessTampering | 25 | `/proc/PID/mem` opened for writing (another process or itself), writes to a running executable refused with `ETXTBSY`, and (process watcher, every 5 s) a process whose program file was deleted or replaced by `rename`, or that runs from a memfd ([event-ids.md](event-ids.md#how-the-eventid-is-chosen)) |
| 26 FileDeleteDetected | 26 | file or directory deleted |
| 29 FileExecutableDetected | 29 | a program (ELF `ET_EXEC`/`ET_DYN`) or `#!` script created in `/tmp`, `/var/tmp` or `/dev/shm`; the enricher reads the first bytes when it processes the event, and a file still empty then once more when the event is 1 s old, so content written more than a second after the file was created, and files in another mount namespace (PrivateTmp, containers), are not seen ([event-ids.md](event-ids.md#how-the-eventid-is-chosen)) |
| Sysmon configuration file (filters) | `config.toml` | `[[exclude]]` rules by any field of the event; `[[watch]]` adds files to record ([config.md](config.md)) |

Linux events Sysmon has no number for (100-199): rename, link, truncate, permission, owner and attribute changes,
file reads of watched files, in-memory files, device nodes, fork, privilege change, signals, process name change,
namespaces, mounts, exploit primitives, module unload, kexec, eBPF, socket filters, io_uring, bind, raw sockets,
`/dev/mem`, kernel log clear, account changes, crashes, firewall changes, service state, and the pipeline's own
status (140-143).

32-bit programs (and `int 0x80` from 64-bit ones) are covered by every syscall rule (an `arch=b32` twin each), except
`socket` and `setsockopt` through `socketcall` ([design.md](design.md#limitations)).

## To do

Planned, in this order. Nothing here is implemented; each item needs the measurements, sources and lab tests every
detection needs ([detection-registry.md](detection-registry.md)) before it is added, and its row is removed from here
when it is done.

| # | Sysmon | Gap | Planned approach | Notes |
| ---: | :--- | :--- | :--- | :--- |
| 1 | 3 (fields) | an inbound TCP connection has the peer address but no process ([network.md](network.md#inbound-connections)) | the process watcher already reads `/proc` every 5 s: match the socket's inode of each accepted connection with `/proc/PID/fd` and add `pid`, `comm` and `exe` | what a backdoor or web shell listens with is then in the event; a connection that ends before the scan has no process (say so in the event) |
| 2 | 6 (fields) | the module hash is there, the module signature is not | read `signer` and `sig_id` from the module file (kmod's appended signature trailer) next to the IMA hash | an unsigned module, or one signed by an unknown key, is then visible; the compressed `.ko.zst` has to be handled |
| 3 | — | the server roles of Laurel's labels are a fixed list (`web_server`: nginx, Apache, lighttpd, php-fpm, Caddy); a Tomcat or another server needs a line added by hand | `deploy.sh --host-rules` looks at the services that run on the host (systemd units, listening programs) and writes the `label-exe` lines for them | DET-091 then covers every web server of the host without editing `laurel/config.toml` |
| 4 | — | `socket` and `setsockopt` called through `socketcall(2)` by a 32-bit program are not recorded (arguments in memory) | measure a rule on `socketcall` itself (`a0` = 1 for `socket`, 14 for `setsockopt`) and its noise; if too noisy, keep the limit and say so | raw sockets (DET-031), `AF_ALG` (DET-071) and socket filters (DET-064) of a 32-bit program |
| 5 | 22 (fields) | the DNS watcher sees only UDP port 53: DNS over TCP, DNS over TLS (port 853) and DNS over HTTPS are not recorded ([event-ids.md](event-ids.md#dns-queries-dns-watcher)) | TCP port 53: read the length-prefixed query in the same kernel filter. DoT and DoH are encrypted, so record only the connection to a known resolver (a list of addresses and port 853) with the process that made it, not the name | the content of DoT and DoH cannot be read from the host; say so in the event and the registry; measure the CPU of the TCP filter before it is added |

## Left to other tools

| Sysmon | Why not here | Use instead |
| :--- | :--- | :--- |
| 7 Image loaded | every shared library load is an `openat`/`mmap`: the volume and cost of auditing all of them are too high ([config.md section 21](config.md#21-left-out-on-purpose)); `/etc/ld.so.preload` and `LD_PRELOAD` are covered | an eBPF sensor (Falco, Tetragon) |
| 23 File delete archived | audit records, it does not copy files | backups, snapshots |
| 27 / 28 File block | audit detects, it cannot block | fapolicyd, Tetragon enforcement, `noexec` mounts |

## Windows only

12-14 (registry), 15 (alternate data streams), 19-21 (WMI), 24 (clipboard): no Linux equivalent.
