# Roadmap: coverage compared with Sysmon

What this project records compared with [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
for Windows, and what is left to do. EventID numbers and their meaning: [event-ids.md](event-ids.md). Known limits of
the pipeline: [design.md](design.md#limitations). State of 1.1.0.

## Covered

| Sysmon | Here | Notes |
| :--- | :--- | :--- |
| 1 Process creation | 1 | command line, parent, `ProcessGuid` (Laurel's `SYSCALL.PID.EVENT_ID`), `Hashes` (SHA-256 of the executable, Laurel `exe-hash`, up to 10 MB) |
| 2 File creation time changed | 2 | Linux cannot set a file's creation time: any change of its timestamps (timestomping) |
| 3 Network connection | 3 | outbound only (`connect`, `sendto`/`sendmsg`/`sendmmsg`); trusted system programs not recorded ([network.md](network.md)) |
| 4 Sysmon service state changed | 4 | the audit pipeline's own services |
| 5 Process terminated | 5 | normal exit (`exit_group`) and killed by a signal (process watcher) |
| 6 Driver loaded | 6 | kernel module loaded; no hash or signature fields |
| 9 RawAccessRead | 9 | raw disk device opened for reading |
| 10 ProcessAccess | 10 | `ptrace`, `process_vm_readv`/`process_vm_writev` |
| 11 FileCreate | 11 | file created or opened for writing |
| 16 Sysmon configuration change | 16 | audit rules and settings changed |
| 17 Pipe created | 17 | named pipe (FIFO) created |
| 26 FileDeleteDetected | 26 | file or directory deleted |
| Sysmon configuration file (filters) | `config.toml` | `[[exclude]]` rules by any field of the event; `[[watch]]` adds files to record ([config.md](config.md)) |

Linux events Sysmon has no number for (100-199): rename, link, truncate, permission, owner and attribute changes,
file reads of watched files, in-memory files, device nodes, fork, privilege change, signals, process name change,
namespaces, mounts, exploit primitives, module unload, kexec, eBPF, socket filters, io_uring, bind, raw sockets,
`/dev/mem`, kernel log clear, account changes, crashes, firewall changes, service state, and the pipeline's own
status (140-143).

## To do

Linux equivalents that are missing or partial, in the order planned. Nothing here is implemented; each item needs
the measurements, sources and lab tests every detection needs (detection-registry.md) before it is added.

| # | Sysmon | Gap | Planned approach | Notes |
| ---: | :--- | :--- | :--- | :--- |
| 1 | 3 (inbound) | inbound connections are not recorded; only the listening port (`bind`, 125) | find a source with the peer address: the `accept`/`accept4` audit records carry none (lab, `rules.d/50-network-c2.rules`); candidates are `getpeername` after accept (inferred), or the connection tracking of the firewall | measure the volume on a busy server first |
| 2 | 29 FileExecutableDetected | no event for a new executable file written to disk | in the enricher: a file closed after writing (EventID 11) that starts with the ELF magic or `#!`, in writable directories | needs the write rules to cover those directories; cost of reading the first bytes |
| 3 | 25 ProcessTampering | only execution from memory (`memfd_create`, `O_TMPFILE`, 107) | writes to `/proc/PID/mem` of another process and replacing a running executable | `process_vm_writev` is already 10 |
| 4 | 8 CreateRemoteThread | code injection is seen only as `ptrace` (10) | mark `ptrace` requests that write code or registers (`PTRACE_POKETEXT`, `PTRACE_SETREGS`) as injection | the request is the syscall's first argument |
| 5 | 18 Pipe connected | only FIFO creation is recorded | opens of FIFOs in shared directories | volume |
| 6 | 6 (fields) | no hash of a loaded kernel module | hash of the module file in the enricher (`finit_module` gives a file descriptor) | `init_module` passes memory, not a file |
| 7 | — | 32-bit syscalls: only modules 04, 05, 10, 11, 12, 25 and 50 have `arch=b32` rules ([design.md](design.md#limitations)) | `arch=b32` rules for the other modules | a 32-bit program can make the others unaudited |

## Left to other tools

| Sysmon | Why not here | Use instead |
| :--- | :--- | :--- |
| 7 Image loaded | every shared library load is an `openat`/`mmap`: the volume and cost of auditing all of them are too high ([config.md section 21](config.md#21-left-out-on-purpose)); `/etc/ld.so.preload` and `LD_PRELOAD` are covered | an eBPF sensor (Falco, Tetragon) |
| 22 DNS query | audit does not see the content of DNS packets | resolver logging (systemd-resolved, dnsmasq) or an eBPF sensor |
| 23 File delete archived | audit records, it does not copy files | backups, snapshots |
| 27 / 28 File block | audit detects, it cannot block | fapolicyd, Tetragon enforcement, `noexec` mounts |

## Windows only

12-14 (registry), 15 (alternate data streams), 19-21 (WMI), 24 (clipboard): no Linux equivalent.
