# Event IDs (Sysmon-style)

Every event in the enricher's log (`/var/log/auditd-modular/audit.log`) carries one fixed field, `EVENT`, that says
what the event is, like Sysmon's `EventID`:

```json
{"ID":"1797238082.713:3801567","EVENT":{"EventID":1,"EventName":"ProcessCreate","DET":["DET-001"],"MITRE":["T1059"]},"SYSCALL":{...},"EXECVE":{...}}
```

| Field | Type | Meaning |
| :--- | :--- | :--- |
| `EVENT.EventID` | number | What happened (tables below). Always present; `0` = not classified. |
| `EVENT.EventName` | string | Fixed name of that EventID. |
| `EVENT.DET` | list of strings | The detection(s) in [detection-registry.md](detection-registry.md) that recorded the event. Absent when no detection applies. |
| `EVENT.MITRE` | list of strings | MITRE ATT&CK techniques of those detections (as in the registry). Absent when none. |
| `EVENT.ConfigTest` | string | Only when a config-file rule in test mode matched: the rule's name; the event would be dropped in drop mode ([config.md](config.md)). |

`EVENT` is written right after `ID`, so it is the second field of every line. EventIDs 3 and 125 also carry
`EVENT.Process` and `EVENT.Network` (next section). Lines that are not audit events
(no `ID`) are copied unchanged. It is added by the command-line
enricher only (`deploy.sh --enrich`); Laurel's own log (`/var/log/laurel/audit.log`) does not have it.

## Process and network fields (EventIDs 3 and 125)
A connection must name the process that made it without searching other events. For EventID 3 (`NetworkConnect`)
and 125 (`NetworkBind`) the enricher adds two flat objects to `EVENT`, with Sysmon's field names:

```json
"EVENT":{"EventID":3,"EventName":"NetworkConnect","DET":["DET-029"],"MITRE":["T1071"],
 "Process":{"ProcessId":57594,"ProcessGuid":"1797259327.075:109946","Image":"/usr/bin/curl",
            "CommandLine":"curl -s http://192.0.2.20/","CommandLineSource":"exec","Hashes":"SHA256=b618fe7f...",
            "User":"root","LoginUser":"root","ParentProcessId":54333,"ParentProcessGuid":"1797258946.647:98077",
            "ParentImage":"/usr/bin/dash","ParentCommandLine":"sh run.sh"},
 "Network":{"Direction":"outbound","Syscall":"connect","Family":"inet","DestinationIp":"192.0.2.20","DestinationPort":80}}
```

| Field | From | Absent when |
| :--- | :--- | :--- |
| `Process.ProcessId` | `SYSCALL.pid` (thread group ID) | never |
| `Process.ProcessGuid` | `SYSCALL.PID.EVENT_ID`: the `ID` of the process's exec event (EventID 1), as Sysmon's ProcessGuid joins events of one process | the process started before Laurel (then `ProcessStartTime` = `SYSCALL.PID.START_TIME`) |
| `Process.Image` | `SYSCALL.exe`, the executable the kernel ran (not a name the process chose) | never |
| `Process.CommandLine`, `CommandLineSource` | `exec`: its logged exec event; `proc`: `/proc/<pid>/cmdline` while it runs (a process started before Laurel, or forked without exec); `proctitle`: the event's own `PROCTITLE`, which the kernel cuts at 128 bytes (lab). From the first two, at most 10 000 bytes, with a mark for what is left out of a longer one ([design](design.md#command-line-enricher-optional)) | none of the three is available |
| `Process.Hashes` | `SHA256=` + Laurel's `EXE_HASH` | the file is larger than `exe-hash-size-limit` (10 MB), or was gone or not readable when Laurel hashed it |
| `Process.User`, `LoginUser` | `SYSCALL.UID`, `SYSCALL.AUID` (names from Laurel; `LoginUser` is the user who logged in, kept across `sudo`/`su`) | Laurel could not translate them |
| `Process.Service` | `SYSCALL.PID.systemd_service` | not a systemd service, or Laurel did not add it |
| `Process.ParentProcessId`, `ParentProcessGuid`, `ParentCommandLine` | `SYSCALL.ppid`, `SYSCALL.PPID.EVENT_ID`, `SYSCALL.PPID.ARGV_STR` | as for the process |
| `Process.ParentImage` | `SYSCALL.SPAWNED_BY.exe` when `SPAWNED_BY` is the parent (`pid` = `ppid`) | otherwise |
| `Network.Direction` | `outbound` (3) or `listen` (125) | never |
| `Network.Syscall` | the system call (`connect`, `sendto`, `socketcall`, `bind`, ...) | never |
| `Network.Family` | `SOCKADDR.SADDR.saddr_fam` (`inet`, `inet6`) | no address in the event |
| `Network.DestinationIp`, `DestinationPort` (3); `LocalIp`, `LocalPort` (125) | `SOCKADDR.SADDR.addr`, `.port` | no address in the event |

Not available from audit (see [network.md](network.md)): the source port, the protocol (audit does not record the
socket type; `sendto`/`sendmsg`/`sendmmsg` with an address are almost always UDP) and the peer of an inbound
connection. The original records stay unchanged next to `EVENT`.

## Numbering rules
1. **1–29: same number and same meaning as Sysmon.** A Sysmon number is used only where the Linux event records
   the same thing as the Sysmon event of that number ([Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)).
   Where the meaning differs, the event gets its own number from rule 2, never a Sysmon number.
2. **100–199: Linux events that Sysmon has no number for.** Grouped by tens: 100 files, 110 processes and
   privileges, 120 kernel and network, 130 native audit records, 140 this project's own
   messages, 150 states of the host that the process watcher finds, 160 data gathered and what hides, 171 on
   containers.
3. **0: Other.** An event that no row below matches (for example an AppArmor `AVC` or a `USER` message from another
   program). Its record types are still in the event; `0` shows the SIEM which events are not classified yet.
4. Numbers are never reused or renumbered. A new kind of event gets a new number, and this file is changed first.

## EventID list

| EventID | EventName | Meaning | Sysmon |
| ---: | :--- | :--- | :--- |
| 0 | Other | not classified (rule 3) | — |
| 1 | ProcessCreate | a program was executed | 1 Process creation |
| 2 | FileCreateTime | a process set a file's timestamps (timestomping) | 2 A process changed a file creation time; see "Differences" |
| 3 | NetworkConnect | a process opened an outbound connection (`connect`) or sent a datagram to an address (`sendto`/`sendmsg`/`sendmmsg`); system programs on the trusted list are not recorded ([network.md](network.md)). Also an inbound TCP connection that was accepted (USER record `auditd-modular-connwatch ACCEPT`, from the process watcher, with the peer address: [network.md](network.md#inbound-connections)) | 3 Network connection (`Initiated` true or false) |
| 4 | AuditServiceStateChange | a service of the audit pipeline started or stopped | 4 Sysmon service state changed |
| 5 | ProcessTerminate | a process ended: by calling `exit_group` (normal exit, exit status in the event) or by a signal (killed; reported by the process watcher, signal in the event) | 5 Process terminated; see "Differences" |
| 6 | DriverLoad | a kernel module was loaded | 6 Driver loaded |
| 8 | ProcessInjection | a process wrote into another process with `ptrace`: a word of its memory or code (`PTRACE_POKETEXT`, `PTRACE_POKEDATA`), or its registers (`PTRACE_POKEUSER`, `PTRACE_SETREGS`, `PTRACE_SETFPREGS`, `PTRACE_SETREGSET`); the request, target and address are in `EVENT.Injection` | 8 CreateRemoteThread; see "Differences" |
| 9 | RawAccessRead | a raw disk device was opened for reading | 9 RawAccessRead |
| 10 | ProcessAccess | a process took control of another (`ptrace` attach: `PTRACE_ATTACH`, `PTRACE_SEIZE`, `PTRACE_TRACEME`) or read or wrote its memory (`process_vm_readv/writev`; not the reads of `strace`, which follow its attach); or `/proc/PID/mem` of a process that holds credentials was opened (process watcher, `auditd-modular-hostwatch MEMORY_OPEN`), or the memory of any process by one that did not start it (discovery watcher, `auditd-modular-enumwatch MEMORY_ACCESS`) | 10 ProcessAccess |
| 11 | FileCreate | a file was created or written (opened for writing, created, overwritten) | 11 FileCreate |
| 16 | AuditConfigChange | the audit configuration (rules, settings) changed | 16 ServiceConfigurationChange (Sysmon's own configuration) |
| 17 | PipeCreated | a named pipe (FIFO) was created | 17 PipeEvent (Pipe Created) |
| 18 | PipeConnected | a named pipe (FIFO) was opened, by its reader or its writer; the pipe is `PATH.name`, the open flags `SYSCALL.ARGV` | 18 PipeEvent (Pipe Connected); see "Differences" |
| 22 | DnsQuery | a process sent a DNS query over UDP or TCP port 53 (DNS watcher, `USER` record `auditd-modular-dnswatch QUERY`): the name, type, answer and the process that sent it | 22 DNSEvent (DNS query) |
| 25 | ProcessTampering | another process's memory written through `/proc/PID/mem` (opened for writing; refused attempts included), or a write to the executable of a running program refused with `ETXTBSY`, or (process watcher, `USER` record `auditd-modular-exewatch DELETED|MEMFD ...`) a process that runs a program whose file was deleted or replaced, or a memfd; `EVENT.Tamper` has `Type` (`ProcMemoryWrite` or `RunningImageWrite`), `Path`, and for `/proc/PID/mem` `TargetProcessId` and `Self` | 25 ProcessTampering (process image changed) |
| 26 | FileDeleteDetected | a file or directory was deleted (no copy is kept) | 26 FileDeleteDetected |
| 29 | FileExecutableDetected | a file under `/tmp`, `/var/tmp` or `/dev/shm` was created or opened with `O_CREAT` and its first bytes are an ELF header or `#!` (the enricher reads the file when it enriches the event, so a file deleted within seconds stays EventID 11); `EVENT.File` has `Path` and `Type` (`ELF` or `script`) | 29 FileExecutableDetected |
| 100 | FileRename | a file was renamed or moved | — |
| 101 | FileLink | a hard or symbolic link was created | — |
| 102 | FileTruncate | a file was truncated (`truncate`, `ftruncate`) | — |
| 103 | FilePermissionChange | a file's mode changed (`chmod` family, includes SUID/SGID) | — |
| 104 | FileOwnerChange | a file's owner or group changed (`chown` family) | — |
| 105 | FileAttributeChange | extended attributes or inode flags changed (`setxattr` family, `chattr`) | — |
| 106 | FileRead | a watched sensitive file was opened for reading | — |
| 107 | MemoryFileCreate | an anonymous in-memory or unnamed file was created (`memfd_create`, `O_TMPFILE`) | — |
| 108 | DeviceNodeCreate | a device node or other special file (not a FIFO) was created (`mknod`) | — |
| 109 | LocalSocketConnect | a process connected to a watched Unix socket: the control socket of a container runtime (`docker.sock`, `containerd.sock`, ...); or to the SSH or GPG agent of another user (discovery watcher, `auditd-modular-enumwatch AGENT_CONNECT`) | — |
| 110 | ProcessFork | a process forked (process-tree support, not an alert) | — |
| 111 | PrivilegeChange | a process changed its user or group IDs (`setuid` family) | — |
| 112 | ProcessSignal | a process sent a signal that ends or stops a process (every signal except 0, `SIGCHLD`, `SIGCONT`, `SIGURG`, `SIGWINCH` and glibc's internal 32 and 33) | — |
| 113 | ProcessNameChange | a process changed its own name (`prctl(PR_SET_NAME)`) | — |
| 114 | NamespaceChange | a process changed namespace or root (`unshare`, `setns`, `chroot`, `pivot_root`, `clone` with `CLONE_NEW*`), or was made in new ones by `clone3` (discovery watcher, `auditd-modular-enumwatch NAMESPACE_CLONE`) | — |
| 115 | MountChange | a file system was mounted, unmounted or moved | — |
| 116 | ExploitPrimitive | a kernel feature often used by exploits (`userfaultfd`, `AF_ALG` socket by a non-root user) | — |
| 120 | KernelModuleUnload | a kernel module was unloaded | — |
| 121 | KernelImageLoad | a new kernel was loaded (`kexec`) | — |
| 122 | BpfProgram | an eBPF program or map was made, loaded, attached, opened, written or taken away (`bpf` syscall, kernel `BPF` record: load/unload). Not recorded: reading the entries of a map that is open already, also through a descriptor that another process handed over, and reading type information (BTF). An `op=UNLOAD` comes without a process; the `LOAD` with the same `prog-id` names it ([performance](performance.md#skip-rule-for-unwatched-syscalls)) | — |
| 123 | SocketFilterAttach | a BPF filter was attached to a socket | — |
| 124 | IoUringSetup | an io_uring instance was created (its I/O bypasses syscall auditing) | — |
| 125 | NetworkBind | a process bound a network port (`bind`), or listens on one that the kernel chose without a `bind` (discovery watcher, `auditd-modular-enumwatch LISTEN_UNBOUND`) | — |
| 126 | RawSocketCreate | a raw or packet socket was created | — |
| 127 | RawMemoryAccess | `/dev/mem` was opened | — |
| 128 | KernelLogClear | the kernel ring buffer was cleared (`syslog` clear actions) | — |
| 129 | SystemTimeChange | the system clock was set or adjusted (`clock_settime`, `settimeofday`, `adjtimex`, `clock_adjtime`) by a program other than the time service; `EVENT.Clock` has `Action` (`set` or `adjust`) and, when the kernel gives it, `OffsetSeconds` | — |
| 130 | AccountChange | a user or group was added, deleted or changed | — |
| 131 | ProcessCrash | a process ended abnormally (core-dumping signal) | — |
| 132 | UserAuthentication | an authentication or a login attempt, with its result (PAM and sshd records: `su`, `sudo`, SSH, console) | — |
| 133 | FirewallConfigChange | the kernel firewall (netfilter) configuration changed | — |
| 134 | TerminalInput | what was typed in an interactive session: the kernel's TTY audit records (`TTY`, `pam_tty_audit`, `deploy.sh --tty-audit`) and, as soon as Enter is pressed, each line of bash (shell watcher, `USER` record `auditd-modular-shellwatch LINE`), with the lines in `EVENT.Terminal` and the lines that hide or clear the shell history (section "Terminal input") | — |
| 135 | ServiceStateChange | another systemd service started or stopped | — (Sysmon 4 covers only Sysmon itself) |
| 136 | InterfacePromiscuous | a network interface entered (`prom` not 0) or left (`prom` 0) promiscuous mode. When it is left because a packet socket is closed, the event has no process; the one that entered it names the process | — |
| 140 | IntegrityCheck | result of the audit configuration integrity check (OK / ALERT / BASELINE) | — |
| 141 | CapacityWarning | the capacity monitor's warning or alert (above the ceiling, queue filling, records lost) | — |
| 142 | ProcessWatchStatus | the process watcher's own status (started, stopping, kernel events lost); `INFO started version=X` of the process, DNS, shell and discovery watchers gives the version that runs from then on | — |
| 143 | EnricherStatus | the enricher lost input: Laurel's RAM log rotated away a file it had not read (`ALERT input_lost`); its start with its version, the deployed version and git commit (`INFO started version=X deployed=X commit=GIT config=PATH`); config file loaded with its SHA-256, time and revision label, refused, warnings and hourly counts (`INFO config_loaded`, `ALERT config_invalid`, `WARN config_warning`, `INFO config_stats`: [config.md](config.md#9-modes-counters-and-alerts)) | — |
| 150 | SocketShell | a program runs with a network connection as its standard input or output, or a shell reads its commands from a process that holds one (process watcher, `USER` record `auditd-modular-hostwatch SOCKET_SHELL`) | — |
| 151 | HiddenProcess | a process answers a system call but is not listed in `/proc` (process watcher, `auditd-modular-hostwatch HIDDEN_PROCESS`) | — |
| 152 | KernelHelperChange | a value that names a program the kernel starts as root on the host (`core_pattern`, `modprobe`, `release_agent`, ...) was opened for writing (audit) or has changed (process watcher, `auditd-modular-hostwatch KERNEL_HELPER`) | — |
| 153 | ProcessListRead | a program that is not a known tool read the list of processes from `/proc` (discovery watcher, `USER` record `auditd-modular-enumwatch PROCESS_LIST`) | — |
| 154 | HostInfoRead | a program of no package, or a shell itself, read information about the host: connections, neighbours, modules, hardware, logs, ... (discovery watcher, `auditd-modular-enumwatch HOST_INFO`, `HOST_SURVEY`) | — |
| 155 | ShellHistoryChange | a bash kept a line out of its history, cleared or deleted entries, or ended without saving; or a history file lost lines (shell watcher, `USER` record `auditd-modular-shellwatch HISTORY`, `HISTORY_FILE`; section "Shell history") | — |
| 156 | SustainedCpuUse | a program of no package used half a core or more for five minutes while it was connected to another host (process watcher, `USER` record `auditd-modular-hostwatch CPU_NETWORK`) | — |
| 157 | SnapshotDelete | a snapshot or volume was removed: an `ioctl` that deletes a Btrfs subvolume or a device-mapper device | — |
| 158 | NetworkFlow | bytes a process sent to and received from another host, over all its connections to that service (byte count watcher, `USER` record `auditd-modular-flowwatch FLOW`) | — |
| 159 | DataUpload | a program sent much more to a host than it got from there, or sends to a network for the first time (byte count watcher, `auditd-modular-flowwatch LARGE_UPLOAD`, `NEW_SENDER`) | — |
| 160 | CaptureDeviceOpen | a program opened a keyboard, the screen, a microphone, a camera or the terminal of another session, or connected to the display or sound server (collection watcher, `USER` record `auditd-modular-collectwatch DEVICE_OPEN`, `SERVER_CONNECT`) | — |
| 161 | InputCapture | a program of no package asks for a password in a terminal, or a program hooks a function of a library (collection watcher, `PASSWORD_PROMPT`, `LIBRARY_HOOK`) | — |
| 162 | BulkFileRead | many private files, many files of a network share, or a removable disk were read within a minute (collection watcher, `BULK_READ`, `MOUNT_READ`) | — |
| 163 | DataStaged | an archive or encrypted file was made of private files, or many of them were copied (collection watcher, `ARCHIVE_WRITTEN`, `FILES_COPIED`) | — |
| 164 | NetworkSpoof | a program sent an ARP packet with an address this host does not have, or answers as a DHCP server (collection watcher, `ARP_CLAIM`, `DHCP_SERVER`) | — |
| 165 | DatabaseConnect | a program of a login session connected to a database (collection watcher, `DATABASE_CONNECT`) | — |
| 166 | SuspiciousProgram | a program or script of no package started whose name, place, content or origin is that of a hidden one (stealth watcher, `USER` record `auditd-modular-stealthwatch PROGRAM`) | — |
| 167 | ProcessConcealed | a running process hides its session, name, code or start, or waits long before it acts (stealth watcher, `PROCESS`) | — |
| 168 | HostConcealment | a kernel function is redirected, a module, process or file system hidden, a virtual machine started, a disk or firmware opened for writing (stealth watcher, `HIDDEN_MODULE`, `KERNEL_HOOK`, `PROCESS_COVERED`, `FILE_DISK`, `VIRTUAL_MACHINE`, `DISK_WRITE`, `FIRMWARE_OPEN`) | — |
| 169 | FalseIdentity | an account or a service passes for another (stealth watcher, `ACCOUNT`, `SERVICE`) | — |
| 170 | TrafficSignal | a program listens to packets without an open port, or another host knocked on closed ports and was let in (stealth watcher, `PACKET_LISTENER`, `KNOCK`) | — |
| 171 | ContainerStart | the first program of a container runs, with what the container may do to its host (container watcher, `USER` record `auditd-modular-contwatch START`) | — |
| 172 | ContainerStop | a container ended (container watcher, `STOP`) | — |
| 173 | ContainerJoin | a program was started from outside in a container that runs: by its engine (`exec`), or by a program that entered its namespaces (container watcher, `JOIN`) | — |
| 174 | ContainerDrift | a program or script ran in a container that did not come with its image (container watcher, `PROGRAM`) | — |
| 175 | ContainerEscape | a process in a container did what leads out of it: a namespace, disk, file, process or socket of the host or of another container (container watcher, `ESCAPE`) | — |
| 176 | ContainerEngineAct | what an engine tells of itself: an image pulled, pushed, built, loaded or made of a container, a command, a copy, a setting (container watcher, `ENGINE`) | — |
| 177 | KubernetesRequest | a request to the API server of Kubernetes that matters, from its audit log (container watcher, `KUBE`) | — |
| 178 | AuditRecordForged | a container, a step of a build, or somebody else than the container watcher in its name, sent an audit record in the name of this project, or a record ends its own quotes: the record itself (enricher), and that a container sent it (container watcher, `FORGED`) | — |

Not produced: 7, 12–15, 19–21, 23, 24, 27, 28 (images, registry, WMI, clipboard,
file delete archived, file block) and 255. Linux equivalents planned or left to other tools:
[roadmap.md](roadmap.md).

## How the EventID is chosen
The enricher looks at the record types of the event and, for syscall events, at the syscall name, its arguments
and the rule key, in this order; the first match wins.

**Step 1: special records.** If the event contains one of these records, it decides the EventID, even when the
event also has a `SYSCALL` record:

| Record type | EventID | Condition |
| :--- | ---: | :--- |
| `CONFIG_CHANGE`, `DAEMON_CONFIG` | 16 | — |
| `NETFILTER_CFG` | 133 | — |
| `ANOM_ABEND` | 131 | — |
| `ADD_USER`, `DEL_USER`, `USER_MGMT`, `ADD_GROUP`, `DEL_GROUP`, `GRP_MGMT` | 130 | — |
| `USER_AUTH`, `USER_LOGIN` | 132 | — |
| `ANOM_PROMISCUOUS` | 136 | — |
| `DAEMON_START`, `DAEMON_END`, `DAEMON_ABORT` | 4 | (auditd's own records, when they reach Laurel) |
| `SERVICE_START`, `SERVICE_STOP` | 4 | unit is `auditd`, `audit-rules`, `auditd-modular-enrich`, `auditd-modular-capacity`, `auditd-modular-integrity`, `auditd-modular-procwatch`, `auditd-modular-dnswatch`, `auditd-modular-shellwatch`, `auditd-modular-enumwatch`, `auditd-modular-flowwatch`, `auditd-modular-collectwatch`, `auditd-modular-stealthwatch`, `auditd-modular-contwatch` or `auditd-modular-tetragon` |
| `SERVICE_START`, `SERVICE_STOP` | 135 | any other unit |
| `USER` | 140 | text starts with `auditd-modular-integrity` |
| `USER` | 141 | text starts with `auditd-modular-capacity` |
| `USER` | 5 | text starts with `auditd-modular-procwatch KILLED` |
| `USER` | 3 | text starts with `auditd-modular-connwatch` |
| `USER` | 25 | text starts with `auditd-modular-exewatch` |
| `USER` | 22 | text starts with `auditd-modular-dnswatch QUERY` |
| `USER` | 142 | text starts with `auditd-modular-dnswatch` (any other) |
| `USER` | 134 | text starts with `auditd-modular-shellwatch LINE` |
| `USER` | 155 | text starts with `auditd-modular-shellwatch HISTORY` |
| `USER` | 142 | text starts with `auditd-modular-shellwatch` (any other) |
| `USER` | 153 | text starts with `auditd-modular-enumwatch PROCESS_LIST` |
| `USER` | 154 | text starts with `auditd-modular-enumwatch HOST_` |
| `USER` | 114 | text starts with `auditd-modular-enumwatch NAMESPACE_CLONE` |
| `USER` | 10 | text starts with `auditd-modular-enumwatch MEMORY_ACCESS` |
| `USER` | 109 | text starts with `auditd-modular-enumwatch AGENT_CONNECT` |
| `USER` | 125 | text starts with `auditd-modular-enumwatch LISTEN_UNBOUND` |
| `USER` | 142 | text starts with `auditd-modular-enumwatch` (any other) |
| `USER` | 158 | text starts with `auditd-modular-flowwatch FLOW` |
| `USER` | 159 | text starts with `auditd-modular-flowwatch LARGE_UPLOAD` |
| `USER` | 159 | text starts with `auditd-modular-flowwatch NEW_SENDER` |
| `USER` | 142 | text starts with `auditd-modular-flowwatch` (any other) |
| `USER` | 160 | text starts with `auditd-modular-collectwatch DEVICE_OPEN` |
| `USER` | 160 | text starts with `auditd-modular-collectwatch SERVER_CONNECT` |
| `USER` | 161 | text starts with `auditd-modular-collectwatch PASSWORD_PROMPT` |
| `USER` | 161 | text starts with `auditd-modular-collectwatch LIBRARY_HOOK` |
| `USER` | 162 | text starts with `auditd-modular-collectwatch BULK_READ` |
| `USER` | 162 | text starts with `auditd-modular-collectwatch MOUNT_READ` |
| `USER` | 163 | text starts with `auditd-modular-collectwatch ARCHIVE_WRITTEN` |
| `USER` | 163 | text starts with `auditd-modular-collectwatch FILES_COPIED` |
| `USER` | 164 | text starts with `auditd-modular-collectwatch ARP_CLAIM` |
| `USER` | 164 | text starts with `auditd-modular-collectwatch DHCP_SERVER` |
| `USER` | 165 | text starts with `auditd-modular-collectwatch DATABASE_CONNECT` |
| `USER` | 142 | text starts with `auditd-modular-collectwatch` (any other) |
| `USER` | 166 | text starts with `auditd-modular-stealthwatch PROGRAM` |
| `USER` | 167 | text starts with `auditd-modular-stealthwatch PROCESS signs` |
| `USER` | 168 | text starts with `auditd-modular-stealthwatch HIDDEN_MODULE` |
| `USER` | 168 | text starts with `auditd-modular-stealthwatch KERNEL_HOOK` |
| `USER` | 168 | text starts with `auditd-modular-stealthwatch PROCESS_COVERED` |
| `USER` | 168 | text starts with `auditd-modular-stealthwatch FILE_DISK` |
| `USER` | 168 | text starts with `auditd-modular-stealthwatch VIRTUAL_MACHINE` |
| `USER` | 168 | text starts with `auditd-modular-stealthwatch DISK_WRITE` |
| `USER` | 168 | text starts with `auditd-modular-stealthwatch FIRMWARE_OPEN` |
| `USER` | 169 | text starts with `auditd-modular-stealthwatch ACCOUNT` |
| `USER` | 169 | text starts with `auditd-modular-stealthwatch SERVICE` |
| `USER` | 170 | text starts with `auditd-modular-stealthwatch PACKET_LISTENER` |
| `USER` | 170 | text starts with `auditd-modular-stealthwatch KNOCK` |
| `USER` | 142 | text starts with `auditd-modular-stealthwatch` (any other) |
| `USER` | 171 | text starts with `auditd-modular-contwatch START` |
| `USER` | 172 | text starts with `auditd-modular-contwatch STOP` |
| `USER` | 173 | text starts with `auditd-modular-contwatch JOIN` |
| `USER` | 174 | text starts with `auditd-modular-contwatch PROGRAM` |
| `USER` | 175 | text starts with `auditd-modular-contwatch ESCAPE` |
| `USER` | 115 | text starts with `auditd-modular-contwatch MOUNT` |
| `USER` | 114 | text starts with `auditd-modular-contwatch NAMESPACE` |
| `USER` | 106 | text starts with `auditd-modular-contwatch FILE_READ` |
| `USER` | 11 | text starts with `auditd-modular-contwatch FILE_WRITE` |
| `USER` | 26 | text starts with `auditd-modular-contwatch FILE_DELETE` |
| `USER` | 100 | text starts with `auditd-modular-contwatch FILE_RENAME` |
| `USER` | 101 | text starts with `auditd-modular-contwatch FILE_LINK` |
| `USER` | 102 | text starts with `auditd-modular-contwatch FILE_CUT` |
| `USER` | 176 | text starts with `auditd-modular-contwatch ENGINE` |
| `USER` | 177 | text starts with `auditd-modular-contwatch KUBE` |
| `USER` | 178 | text starts with `auditd-modular-contwatch FORGED`; or it starts with `auditd-modular` and its sender is in a container or in a step of a build; or with `auditd-modular-contwatch` and its sender is not that service, or it was sent with `auditctl -m`; or the text of a record of any type ends its own quotes ([below](#containers-pods-and-their-engines-container-watcher)): before all other rows, whatever it says of itself |
| `USER` | 142 | text starts with `auditd-modular-contwatch` (any other) |
| `USER` | 142 | text starts with `auditd-modular-procwatch` (any other) |
| `USER` | 150 | text starts with `auditd-modular-hostwatch SOCKET_SHELL` |
| `USER` | 151 | text starts with `auditd-modular-hostwatch HIDDEN_PROCESS` |
| `USER` | 152 | text starts with `auditd-modular-hostwatch KERNEL_HELPER` |
| `USER` | 10 | text starts with `auditd-modular-hostwatch MEMORY_OPEN` |
| `USER` | 156 | text starts with `auditd-modular-hostwatch CPU_NETWORK` |
| `USER` | 143 | text starts with `auditd-modular-enrich` |
| `BPF` | 122 | — |
| `TTY` | 134 | — |

The "text" of a `USER` record is its `msg` value. When the text contains `key: value` parts, Laurel splits it
into an object and the text is in `msg.text` (lab-observed: `auditd-modular-integrity OK: ...` arrives as
`"msg":{"text":"auditd-modular-integrity OK", ...}`); both forms are matched.

**Step 2: syscall.** Otherwise, if the event has a `SYSCALL` record, the syscall name (`SYSCALL.SYSCALL`, as
Laurel translates it) decides. A 32-bit syscall (`SYSCALL.ARCH` `i386`) has its i386 name: most are the same, the
others are in the table (`chown32`, `truncate64`, ...):

| Syscall | EventID |
| :--- | ---: |
| `execve`, `execveat` | 1 |
| `utime`, `utimes`, `utimensat`, `futimesat`, `utimensat_time64` | 2 |
| `connect` | 109 with key `tactic_privesc_runtime_socket`, else 3 |
| `sendto`, `sendmsg`, `sendmmsg` | 3 with key `tactic_c2_network_out`, else 0 |
| `socketcall` | 3 with key `tactic_c2_network_out`, 125 with key `tactic_c2_network_bind`, 109 with key `tactic_privesc_runtime_socket`, else 0 |
| `init_module`, `finit_module` | 6 |
| `ptrace` | 8 with key `tactic_evasion_inject_write`, else 10 |
| `process_vm_readv`, `process_vm_writev` | 10 |
| `creat`, `mkdir`, `mkdirat` | 11 |
| `open`, `openat`, `openat2` | by flags, see below |
| `mknod`, `mknodat` | 17 if the file type in the mode is FIFO, else 108 |
| `unlink`, `unlinkat`, `rmdir` | 26 |
| `rename`, `renameat`, `renameat2` | 100 |
| `link`, `linkat`, `symlink`, `symlinkat` | 101 |
| `truncate`, `ftruncate`, `truncate64`, `ftruncate64` | 102 |
| `chmod`, `fchmod`, `fchmodat`, `fchmodat2` | 103 |
| `chown`, `fchown`, `lchown`, `fchownat`, `chown32`, `fchown32`, `lchown32` | 104 |
| `setxattr`, `lsetxattr`, `fsetxattr`, `removexattr`, `lremovexattr`, `fremovexattr`, `setxattrat`, `removexattrat`, `file_setattr` | 105 |
| `ioctl` | 157 with key `tactic_impact_snapshot`, else 105 |
| `memfd_create` | 107 |
| `exit_group` | 5 |
| `fork`, `vfork`, `clone3` | 110 |
| `clone` | 114 with key `tactic_privesc_namespace`, else 110 |
| `setuid`, `setgid`, `setreuid`, `setregid`, `setresuid`, `setresgid`, `setuid32`, `setgid32`, `setreuid32`, `setregid32`, `setresuid32`, `setresgid32` | 111 |
| `kill`, `tkill`, `tgkill`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo`, `pidfd_send_signal` | 112 |
| `prctl` | 113 |
| `unshare`, `setns`, `chroot`, `pivot_root` | 114 |
| `mount`, `umount`, `umount2`, `move_mount` | 115 |
| `userfaultfd` | 116 |
| `socket` | 116 with key `tactic_privesc_exploit`, 126 with key `tactic_collection_raw_socket`, else 0 |
| `delete_module` | 120 |
| `kexec_load`, `kexec_file_load`, `sys_kexec_load` (Laurel's name for the 32-bit `kexec_load`, lab) | 121 |
| `bpf` | 122 |
| `setsockopt` | 123 |
| `io_uring_setup` | 124 |
| `bind` | 125 |
| `settimeofday`, `clock_settime`, `clock_settime64`, `stime`, `adjtimex`, `clock_adjtime`, `clock_adjtime64` | 129 |
| `syslog` | 128 |
| any other | 0 |

`open`, `openat`, `openat2` by their flags (`open`: second argument, `openat`: third; Laurel's `SYSCALL.ARGV`, hex),
except for one key: key `tactic_execution_pipe_open` → 18, whatever the flags (module 25: a FIFO opened for
reading or writing). Otherwise:
1. `__O_TMPFILE` bit (`0x400000`) set → 107.
2. Written: access mode (`flags & 3`) is `O_WRONLY` or `O_RDWR`, or `O_CREAT` (`0x40`) or `O_TRUNC` (`0x200`) is set → 11.
3. Read only, key `tactic_cred_raw_disk` → 9; key `tactic_cred_raw_mem` → 127; any other key → 106.
4. Flags that cannot be read (malformed argument) → 0.
5. `openat2` passes its flags in a structure in memory. The kernel records them in an `OPENAT2` record
   ([audit.h](https://github.com/torvalds/linux/blob/master/include/uapi/linux/audit.h)), which Laurel writes as
   `"OPENAT2": [{"oflag": "01001", "mode": "0o4755", "resolve": "0x0"}]`, in octal: the event is classified by them as in 1-4.
   Without that record (an old kernel): read-only keys (`tactic_cred_raw_disk` 9, `tactic_cred_raw_mem` 127) as in 3, any
   other key → 11 (the rules that fire on it ask for writes).

`mknod` mode: second argument (`mknodat`: third); `mode & 0xF000 == 0x1000` is a FIFO.

**After step 2: ptrace injection.** An event whose rule key is `tactic_evasion_inject_write` (module 20: `ptrace`
requests that write into the tracee) has EventID 8 and DET-089 from step 2, and gets `EVENT.Injection` = `{"Request":
"PTRACE_POKEDATA", "TargetProcessId": N, "Address": "0x..."}` from the arguments of `ptrace(request, pid, addr,
data)` (Laurel's `SYSCALL.ARGV`): the request by name (its number in hex for one the rules do not name), the target
pid, and the address written (`POKETEXT`/`POKEDATA`: in the target's memory; `POKEUSER`: an offset in its USER area,
which holds the registers; `SETREGSET`: the register set; `null` for `SETREGS` and `SETFPREGS`). Failed requests are
recorded too (`SYSCALL.success`). In the reference path only; `--classify` answers 8 without the object.

**After step 2: 32-bit socketcall.** A 32-bit program may call `socket` and `setsockopt` through `socketcall(2)` (calls 1 and
14), whose arguments are in memory, so no audit rule can test them. Module 51 (`rules.d/51-socketcall.rules`, installed
only with the enricher) records every such call with the key `auditd_modular_sockcall`; the kernel copies the arguments into
a `SOCKETCALL` record (type 1304), which Laurel writes as `"SOCKETCALL": [{"nargs": 3, "a0": "%11", "a1": "3", "a2": "0"}]`.
The enricher (`rust/src/bin/enrich/sockcall.rs`, reference path) then gives the event the EventID and DET of the direct call:
a raw socket (`AF_INET` 2, `AF_INET6` 10 or `AF_PACKET` 17 with `type & 3 == 3`) is 126 / DET-031, `AF_ALG` (38) by a user
other than root is 116 / DET-071, `setsockopt` at level 1 with option 26 (`SO_ATTACH_FILTER`) is 123 / DET-064; every other
call is dropped, so nothing else is written (`sockcall_dropped` in the stop statistics). Auditd writes an argument in
hexadecimal and, like Laurel, decodes a value that looks like hex-encoded bytes: 38 is `a0=26`, shown as `"&"`, 17 is `"%11"`,
255 `"%ff"`; a value of an odd number of digits is kept (`"3"`, `"a"`, `"80003"`). The enricher undoes this. A decoded
one-byte value that is a digit cannot be told from the plain number: `"2"` is 2 or 0x32 (50), so `SO_ATTACH_BPF` (50)
looks like `SO_REUSEADDR` (2) and is not found; families and socket types are not affected (none above 46 or 5 exists).
Lab (kernel 7.0): 11 cases of test 82; cost: 1 500 dropped calls added 2 CPU ticks (about 13 µs each) to the enricher.

**After step 2: kernel module loads.** An `init_module` or `finit_module` event (EventID 6, DET-004) gets
`EVENT.Module` = `{"Name": "cordic", "Path": "/usr/lib/modules/.../cordic.ko.zst", "Hashes": "SHA256=...", "Signature": {...}}`:
- `Name`: the `KERN_MODULE` record, the name the kernel read from the module
  ([kernel/audit.c](https://github.com/torvalds/linux/blob/master/kernel/audit.c) `audit_log_kern_module`); `null`
  when the load failed before that (a bad file descriptor, a file that is no module).
- `Path` and `Hashes`: the `INTEGRITY_RULE` record that IMA writes, in the same event, for the file `finit_module`
  loads when the IMA policy has the rule `audit func=MODULE_CHECK`
  ([ima_policy](https://www.kernel.org/doc/Documentation/ABI/testing/ima_policy); `ima/ima-policy`, installed by
  `deploy.sh --ima`): the kernel hashes the bytes it loads (a compressed module as it is on disk, so the hash is that
  of the `.ko.zst` file), with its default algorithm (`CONFIG_IMA_DEFAULT_HASH`, SHA256 on Ubuntu). A module loaded
  from a `memfd` (no file in any file system) has the path `memfd:<name>`, the name the program gave it (lab).
- `Path` and `Hashes` are `null` without that policy, for `init_module` (a module passed from memory has no file:
  IMA does not hash it), and when IMA has already audited that file in this boot and it has not changed since: IMA
  writes the record once a file (`IMA_AUDITED`,
  [security/integrity/ima/ima_api.c](https://github.com/torvalds/linux/blob/master/security/integrity/ima/ima_api.c)
  `ima_audit_measurement`), so the first load of every file, a new or changed one included, carries its hash; a
  module loaded again from the same file is found by `Name` in the earlier event.
- `Signature` = `{"Signed": true, "Issuer": "Build time autogenerated kernel key", "KeyId": "1c9e...77", "HashAlgorithm":
  "sha512"}`, read by the enricher from the file at `Path` when it processes the event. A signed module ends with its PKCS#7
  signature, a `struct module_signature` and the text `~Module signature appended~` (kernel
  [module_signature.h](https://github.com/torvalds/linux/blob/master/include/linux/module_signature.h),
  [module-signing](https://www.kernel.org/doc/html/latest/admin-guide/module-signing.html)); the issuer's commonName,
  the serial number (the key id, lower-case hex) and the digest algorithm come from its first SignerInfo (RFC 5652, section 5.3;
  they are what `modinfo` prints as `signer`, `sig_key` and `sig_hashalgo`; lab: equal for a distribution module). A
  `.ko.zst` was signed before it was compressed, so it is decompressed first (at most 32 MB read, 64 MB decompressed, a window of
  at most 32 MB). `{"Signed": false, ...}` with `null` fields: no signature at the end (the kernel loads such a module
  unless `module.sig_enforce` or lockdown refuses it). `null`: no `Path`, a path that is not a regular file, a file that cannot be
  read, a `.xz` or `.gz` module (not read), or the old log being replayed at start. The file is read as it is now: one replaced after
  the load shows its own signature, so compare `Hashes` with the file. In the reference path only.

The IMA policy: the kernel takes one per boot when `CONFIG_IMA_WRITE_POLICY` is off (Ubuntu). `deploy.sh --ima`
installs `/etc/ima/ima-policy`, which systemd loads at boot, writes it into the kernel now when no policy is loaded
yet in this boot, and never replaces another policy (a host with its own IMA policy adds the line itself). The rule
only audits: nothing is measured, appraised or refused. Lab after a reboot (2026-12-19): the policy was loaded by
systemd at boot (`/sys/kernel/security/ima/policy` is gone once a policy is in), and the first module load of the boot
(test #78) carried its hash. In the reference path only; `--classify` answers 6 without
the object.

**After step 2: opens that a rule could not test.** An audit rule cannot test the arguments of `openat2`, or that a log is
opened to be overwritten and not appended to. The rules record more and the enricher (`rust/src/bin/enrich/openhow.rs`,
reference path) drops the rest:
- key `tactic_evasion_log_write` (module 35: a file under `/var/log` opened for writing without `O_TRUNC`): with `O_APPEND` the
  event is dropped, since such a writer can only add lines; else it is DET-024. The files that are written in
  place as their format asks (the journal, `wtmp`, `btmp`, `lastlog`) are left out by the config rules `builtin-log-*`, each for
  its own program;
- key `tactic_exec_file_drop` with `openat2`: dropped without `O_CREAT`, as the rules for `openat` test it;
- keys of module 98 (every `openat2` that no other rule matched, reads too): a read-only one is dropped;
- key `tactic_evasion_openat2` (module 98): `O_TMPFILE` is 107 / DET-067, `O_CREAT`
  with a set-user-ID or set-group-ID mode is 11 / DET-069, every other one is dropped.

**After step 2: kernel parameters and process names.** A write open under `/proc` (key `tactic_evasion_proc_mem`) of a file under
`/proc/sys` gets `EVENT.Sysctl` = `{"Name": "kernel.randomize_va_space"}` and DET-058, whatever program wrote it (`sysctl`, `echo`, one's
own). One of `/proc/PID/comm` or `/proc/PID/task/TID/comm` in a login session becomes EventID 113 with DET-066 and
`EVENT.ProcessName` = `{"TargetProcessId": N}`.

**After step 2: process tampering.** An event whose rule key is `tactic_evasion_proc_mem` (module 27: a file under
`/proc` opened for writing) becomes EventID 25 with DET-084 when its `PATH` item (decoded, joined with `CWD.cwd` when
relative, normalized) is `/proc/N/mem`, `/proc/N/task/T/mem`, `/proc/self/mem` or `/proc/thread-self/mem`;
`EVENT.Tamper` = `{"Type": "ProcMemoryWrite", "Path": ..., "TargetProcessId": N, "Self": ...}` (`self` and
`thread-self` are the writer's own pid, `Self` true). Leading `/proc/X/root` parts are removed (they name the same
file). The kernel rule matches the file it opened, the `PATH` name is the text the program passed: a name of
another shape that ends in `mem` and was opened (`success` yes) is a memory file too, with `TargetProcessId` null:
a symlink to `/proc/N`, `openat` on a descriptor of `/proc/N` (relative name `mem`), `..` after a magic link
(`/proc/N/cwd/../mem`). Other files under `/proc` (`oom_score_adj`, `loginuid`) keep their EventID (11). A symlink to the memory file itself has another name: the key `tactic_evasion_proc_mem` on an EventID 11 event
is still worth an alert. An event whose key is `tactic_evasion_exe_busy` (a write to a running executable
refused with `ETXTBSY`) becomes EventID 25 with DET-085 and `EVENT.Tamper` = `{"Type": "RunningImageWrite", "Path":
...}`, whatever step 2 gave it (11 for `open`, 102 for `truncate`). Nothing is read from disk. In the reference path
only, like the next one; `--classify` answers what step 2 gives.

**After step 2: programs started by a web service.** An EventID 1 event (whatever its key) gets DET-091 and T1505.003
added when `SYSCALL.UID` (the real user) is `www-data`, `nginx`, `apache`, `httpd`, `wwwrun`, `caddy` or `lighttpd`, or
`SYSCALL.LABELS` holds `web_server` (Laurel's label for nginx, Apache, lighttpd, Caddy and php-fpm, passed to every
process they start; `laurel/config.toml`) and the program is not a web server itself (`nginx`, `apache2`, `httpd`,
`lighttpd`, `caddy`, `php-fpm*`: Laurel labels a process when it first sees it, so the server's own start carries the
label). The `auid` is not looked at: for everything a service starts it is unset. The event keeps its other DETs
(DET-001). The fast path leaves such a line to the reference path (a cheap pattern on the line).

**After step 2: terminal input.** An EventID 134 event (a `TTY` record or a shell watcher's line) gets `EVENT.Terminal` (section "Terminal input") and, for
lines that keep commands out of the shell history, DET-095 and T1690, for lines that clear it, DET-096 and T1070.003.
An EventID 16 event whose `CONFIG_CHANGE` is `op=tty_set` with `new-enabled` not 0 (TTY auditing turned on, which
`pam_tty_audit` does at each login) gets DET-094 instead of DET-078, and no MITRE; turned off (`new-enabled=0`), it keeps
DET-078 and T1685.004. The fast path leaves lines with a `TTY` record to the reference path.

**After step 2: shell history.** An event whose key is `tactic_evasion_history` gets `EVENT.History` with what was done to which
file; the program that owns the file and saves it (`Action` `Saved` or `Rewritten`) loses DET-060 and its MITRE. An EventID
155 event gets `EVENT.History` too, with DET-095 (T1690) or DET-096 (T1070.003) by its action, and `EVENT.ChangedBy`, the
last process that changed the file in the ten seconds before (section "Shell history").

**After step 2: encrypted DNS.** An EventID 3 event from a `connect` gets DET-092 and T1071.004 added when the destination port
is 853 (DNS over TLS, RFC 7858), and DET-093 when the destination is a public resolver of Cloudflare, Google or Quad9 on
port 443 (DNS over HTTPS, RFC 8484; the addresses are in `rust/src/bin/enrich/dns_enc.rs`, each from the provider's own
page). It is a lead, not proof: the content of such a connection cannot be read, and another resolver or a web request to
the same address looks the same. The process, its command line and its user come from the event.

**After step 2: executable files.** An event that step 2 gives EventID 11 and whose rule key is
`tactic_exec_file_drop` (module 36: files created under `/tmp`, `/var/tmp` and `/dev/shm`; the kernel matches the
directory, so a path through a symlink counts too) is looked at once more by the enricher. It takes the last `PATH`
item that is not a parent directory, decodes Laurel's `%xx` encoding of the name (`+`, `%`, bytes that are not UTF-8),
joins a relative name with `CWD.cwd`, opens the file without following a symlink and without blocking on a FIFO,
checks that it is the file of the event (the `inode` and `dev` of the `PATH` item) and reads the first 18 bytes; an item
whose `mode` is that of a directory, a FIFO or another file that is not a regular one is not opened. An
ELF program or shared object (`7f 45 4c 46`, `e_type` `ET_EXEC` or `ET_DYN`: not the object files a compiler writes,
not core dumps) or a file starting with `#!` makes the event EventID 29 with DET-083 and `EVENT.File` = `{"Path": ...,
"Type": "ELF"}` or `"script"` (`Path` encoded as Laurel writes names). Everything else stays 11: a file that cannot be
read (deleted, not a regular file); a file of a program in another mount namespace (systemd `PrivateTmp=yes`, a
container: its `/tmp/x` is not the host's `/tmp/x`, lab-tested with `systemd-run -p PrivateTmp=yes`); a name relative
to another directory descriptor (`openat` with a `dirfd`: the joined path is another file, which the inode check
refuses); and a file whose first bytes are written more than a second after it was created. A program writes right
after its open (`cp`, `cat > f`, a download), but the enricher can see the event within a millisecond of the open:
a file that is still empty, or shorter than an ELF header and starting like one (or with `#`), is read again once
its event is 1 s old (lab: before, 9 of 80 `cat /usr/bin/true > /tmp/f` stayed 11; a file written 0.4 s after its
open is 29, test #72). That wait is to a point in time (event time + 1 s), not a pause per file: an enricher already
1 s behind the events does not wait, its rate does not drop and the events keep their order; at most it runs 1 s
behind while files are being created empty. The read runs in a thread of its own: when it takes more than 200
ms (a FUSE or network file system that does not answer) the event stays 11, the enricher writes `WARN
executable_check_stalled` (EventID 143) and skips the check until that read returns (`INFO executable_check_resumed`
with the number of files not checked). The files of events that arrive together are read one after the other for one
wake-up of that thread, up to 64 files ahead; an answer counts for 100 ms, later the file is read again at its event's
turn. The read may update the file's access time (relatime). `--classify` does not read files, so it answers 11.

**Step 3.** Anything else → 0.

Implementation note: the enricher decides events whose first record is `SYSCALL` and that have no `BPRM_FCAPS`
from the raw line, without parsing it (the special records of step 1 never follow a `SYSCALL` record: the kernel
writes `SYSCALL` at syscall exit followed by its auxiliary records, and records logged during the syscall before
it; [kernel/auditsc.c](https://github.com/torvalds/linux/blob/master/kernel/auditsc.c) `audit_log_exit`, inferred;
lab: no exception in 711 792 events). All other events are parsed. Both ways give the same result (checked on
129 707 lab events with `--slow`).

The `success` field of `SYSCALL` is not used: a failed attempt has the same EventID (filter on
`SYSCALL.success` in the SIEM when needed).

## DET and MITRE
`DET` comes from the rule key (`SYSCALL.key`), plus the records of step 1. A key used by several registry entries
that differ only by path (base module and host module) lists all of them; where the syscall tells them apart,
only the matching one is listed.

| Key | DET | Narrowed by syscall |
| :--- | :--- | :--- |
| `tactic_execution` | DET-001 | |
| `fork_tracking` | DET-002 | |
| `process_end` | DET-079 | |
| `tactic_evasion_fileless` | DET-003, DET-067 | `memfd_create` → DET-003; `open`/`openat` → DET-067 |
| `tactic_persistence_rootkit` | DET-004 | `unlink`, `unlinkat` → DET-004, DET-176 |
| `tactic_evasion_injection` | DET-005 | |
| `tactic_evasion_inject_write` | DET-089 | |
| `tactic_evasion_ebpf` | DET-006 | |
| `tactic_evasion_tamper` | DET-007, DET-078 | |
| `tactic_evasion_mem_access` | DET-008 | |
| `tactic_evasion_iouring` | DET-009 | |
| `tactic_execution_pipe` | DET-010 | |
| `tactic_execution_pipe_open` | DET-090 | |
| `tactic_privesc_namespace` | DET-011, DET-073 | `unshare`/`setns`/`clone` → DET-011; `chroot`/`pivot_root` → DET-073 |
| `tactic_evasion_mount` | DET-012 | |
| `tactic_cred_raw_mem`, `tactic_cred_raw_disk` | DET-013 | |
| `tactic_evasion_kill` | DET-014 | |
| `tactic_persistence_systemd` | DET-015, DET-033 | `unlink`, `unlinkat` → DET-015, DET-033, DET-176 |
| `tactic_persistence_init` | DET-015, DET-035 | `unlink`, `unlinkat` → DET-015, DET-035, DET-176 |
| `tactic_persistence_cron` | DET-016, DET-036 | `unlink`, `unlinkat` → DET-016, DET-036, DET-176 |
| `tactic_persistence_ldpreload` | DET-017 | `unlink`, `unlinkat` → DET-017, DET-176 |
| `tactic_persistence_ssh` | DET-018, DET-044 | `unlink`, `unlinkat` → DET-018, DET-044, DET-176 |
| `tactic_persistence_pam` | DET-019, DET-045 | `unlink`, `unlinkat` → DET-019, DET-045, DET-176 |
| `tactic_persistence_account` | DET-020 | `unlink`, `unlinkat` → DET-020, DET-176 |
| `tactic_persistence_shell` | DET-021, DET-043 | `unlink`, `unlinkat` → DET-021, DET-043, DET-176 |
| `tactic_evasion_timestomp` | DET-022 | |
| `tactic_evasion_file_delete`, `tactic_evasion_file_truncate` | DET-023 | |
| `tactic_evasion_log_wipe` | DET-024, DET-065 | `syslog` → DET-065; other syscalls → DET-024 |
| `tactic_cred_access` | DET-025 | |
| `tactic_privesc_sudo` | DET-026, DET-061, DET-074 | |
| `tactic_privesc_perm` | DET-027 | |
| `tactic_privesc_uid` | DET-028 | |
| `tactic_c2_network_out` | DET-029 | |
| `tactic_c2_network_bind` | DET-030 | |
| `tactic_collection_raw_socket` | DET-031 | |
| `tactic_evasion_net_filter` | DET-081 | |
| `tactic_cred_files` | DET-099 | |
| `tactic_privesc_runtime_socket` | DET-102 | |
| `tactic_evasion_clock` | DET-116 | |
| `tactic_discovery_sudoers` | DET-121 | |
| `tactic_discovery_policy` | DET-122 | |
| `tactic_discovery_log` | DET-123 | |
| `tactic_discovery_wifi` | DET-124 | |
| `tactic_discovery_browser` | DET-125 | |
| `tactic_discovery_history` | DET-126 | |
| `tactic_discovery_decoy` | DET-127 | |
| `tactic_collection_database` | DET-151 | |
| `tactic_collection_repository` | DET-152 | |
| `tactic_collection_mail` | DET-153 | |
| `tactic_collection_mail_forward` | DET-154 | |
| `tactic_collection_name_resolution` | DET-155 | |
| `tactic_evasion_connection_history` | DET-177 | |
| `tactic_evasion_mailbox` | DET-178 | |
| `tactic_evasion_electron` | DET-179 | |
| `tactic_evasion_firmware` | DET-172 | |
| `tactic_persistence_generator` | DET-034 | `unlink`, `unlinkat` → DET-034, DET-176 |
| `tactic_persistence_motd` | DET-037 | `unlink`, `unlinkat` → DET-037, DET-176 |
| `tactic_persistence_udev` | DET-038 | `unlink`, `unlinkat` → DET-038, DET-176 |
| `tactic_persistence_autostart` | DET-039 | `unlink`, `unlinkat` → DET-039, DET-176 |
| `tactic_persistence_pkg_hook` | DET-040 | `unlink`, `unlinkat` → DET-040, DET-176 |
| `tactic_persistence_pkg_scripts` | DET-041 | `unlink`, `unlinkat` → DET-041, DET-176 |
| `tactic_persistence_kmod_conf` | DET-042 | `unlink`, `unlinkat` → DET-042, DET-176 |
| `tactic_persistence_python` | DET-046 | `unlink`, `unlinkat` → DET-046, DET-176 |
| `tactic_persistence_polkit` | DET-047 | `unlink`, `unlinkat` → DET-047, DET-176 |
| `tactic_persistence_dbus` | DET-048 | `unlink`, `unlinkat` → DET-048, DET-176 |
| `tactic_persistence_netdispatch` | DET-049 | `unlink`, `unlinkat` → DET-049, DET-176 |
| `tactic_persistence_boot` | DET-050 | `unlink`, `unlinkat` → DET-050, DET-176 |
| `tactic_persistence_binary` | DET-051 | `unlink`, `unlinkat` → DET-051, DET-176 |
| `tactic_persistence_capability` | DET-052 | `unlink`, `unlinkat` → DET-052, DET-176 |
| `tactic_persistence_container_manifest` | DET-194 | `unlink`, `unlinkat` → DET-194, DET-176 |
| `tactic_persistence_container_service` | DET-195 | `unlink`, `unlinkat` → DET-195, DET-176 |
| `tactic_persistence_webshell` | DET-053 | `unlink`, `unlinkat` → DET-053, DET-176 |
| `tactic_execution_tmp` | DET-054 | |
| `tactic_evasion_root_cert` | DET-055 | |
| `tactic_evasion_firewall` | DET-056 | |
| `tactic_evasion_mac` | DET-057 | |
| `tactic_evasion_sysctl` | DET-058 | |
| `tactic_evasion_log_config` | DET-059 | |
| `tactic_evasion_history` | DET-060 | |
| `tactic_evasion_perm` | DET-062 | |
| `tactic_evasion_immutable` | DET-063 | |
| `tactic_evasion_log_write` | DET-024 | |
| `tactic_evasion_openat2` | DET-067, DET-069 | |
| `tactic_impact_snapshot` | DET-106 | |
| `tactic_evasion_socket_filter` | DET-064 | |
| `tactic_evasion_proc_name` | DET-066 | |
| `tactic_privesc_exec` | DET-068 | |
| `tactic_privesc_suid` | DET-069 | |
| `tactic_privesc_exploit` | DET-070, DET-071 | `userfaultfd` → DET-070; `socket` → DET-071 |
| `tactic_privesc_kexec` | DET-072 | |
| `tactic_privesc_capability` | DET-075 | |

Records of step 1 add (before the key's entries):

| Record | DET | MITRE |
| :--- | :--- | :--- |
| `NETFILTER_CFG` | DET-056 | from the registry |
| `ANOM_ABEND` | DET-076 | T1068 |
| `BPRM_FCAPS` (in an exec event; EventID stays 1) | DET-076 | T1548 |
| `ADD_GROUP`, `DEL_GROUP`, `GRP_MGMT` | DET-076 | T1098.007 |
| `ADD_USER`, `DEL_USER`, `USER_MGMT` | DET-076 | T1136.001 (inferred: the registry lists it for DET-020, account files) |
| `CONFIG_CHANGE`, `USER` `auditd-modular-integrity` | DET-078 | from the registry |
| `USER` `auditd-modular-procwatch` | DET-080 | from the registry |
| `USER` `auditd-modular-connwatch` | DET-082 | from the registry (none: hunting telemetry) |
| `USER` `auditd-modular-exewatch DELETED` | DET-086 | from the registry |
| `USER` `auditd-modular-exewatch MEMFD` | DET-087 | from the registry |
| `ANOM_PROMISCUOUS` | DET-110 | from the registry |
| `USER` `auditd-modular-hostwatch SOCKET_SHELL` | DET-097 | from the registry |
| `USER` `auditd-modular-hostwatch KERNEL_HELPER` | DET-101 | from the registry |
| `USER` `auditd-modular-hostwatch HIDDEN_PROCESS` | DET-108 | from the registry |
| `USER` `auditd-modular-hostwatch MEMORY_OPEN` | DET-114 | from the registry |
| `USER` `auditd-modular-dnswatch QUERY` | DET-088 | from the registry (none: hunting telemetry) |
| `USER` `auditd-modular-shellwatch LINE` | DET-094 | from the registry (none: hunting telemetry) |
| `USER` `auditd-modular-enumwatch PROCESS_LIST` | DET-128 | from the registry |
| `USER` `auditd-modular-flowwatch FLOW` | DET-132 | from the registry |
| `USER` `auditd-modular-flowwatch LARGE_UPLOAD` | DET-133 | from the registry |
| `USER` `auditd-modular-flowwatch NEW_SENDER` | DET-134 | from the registry |
| `USER` `auditd-modular-enumwatch NAMESPACE_CLONE` | DET-011 | from the registry |
| `USER` `auditd-modular-enumwatch MEMORY_ACCESS` | DET-114 | from the registry |
| `USER` `auditd-modular-enumwatch AGENT_CONNECT` | DET-113 | from the registry |
| `USER` `auditd-modular-enumwatch LISTEN_UNBOUND` | DET-030 | from the registry |
| `USER` `auditd-modular-hostwatch CPU_NETWORK` | DET-098 | from the registry |
| `TTY` | DET-094 | from the registry (none: hunting telemetry) |

`MITRE` is the union, in order, of the techniques the registry gives for each listed DET (a parent technique is
left out when its sub-technique is listed), except for DET-076, which is narrowed per record as above. A key that
is not in this table (a new rule) gives no `DET`; its EventID still comes from step 2.

## After step 2: correlated detections
Some detections need more than the rule key: the command line, the parent, or a count over time. The enricher adds them
to the event that completes them, after its EventID is chosen: the DET and its techniques join `EVENT.DET` and
`EVENT.MITRE`, and an object says why. The EventID does not change. Times are those of the events, not of the clock.

| DET | On EventID | Object in `EVENT` | Fields |
| :--- | :--- | :--- | :--- |
| DET-098 | 1, 3, 22 | `Mining` | `Indicator` (`Arguments`, `StratumPort`, `PoolDomain`), `Value` |
| DET-100 | 1 | `Service` | `Role` (`app_server`, `db_server`), `ParentProgram` |
| DET-103 | 132 | `Burst` | `Type` (`PasswordGuessing`, `PasswordSpraying`, `SuccessAfterFailures`), `Count`, `WindowSeconds`, `CountedBy` (`source`, `account`), `Accounts`, `Account`, `SourceIp` |
| DET-104 | 22 | `Burst` | `Type` (`DnsLongNames`, `DnsTxtQueries`, `DnsNxDomains`), `Count`, `WindowSeconds`, `Domain` or `ProcessId` |
| DET-105 | 26, 100 | `Burst` | `Type` (`MassDelete`, `MassRename`, `MassRenameExtension`), `Count`, `WindowSeconds`, `ProcessId`, `Extension` |
| DET-106 | 1 | — | |
| DET-107 | 1 | `Download` | `Type` (`CommandLine`, `Pipe`, `File`), `Tool`, `Path`, `DownloadEvent` (the `ID` of the download's event) |
| DET-109 | 1 | `Service` | `Action` (`stop`, `disable`, `mask`, `kill`), `Units` |
| DET-111 | 1 | `Burst` | `Type` (`Discovery`), `Count` (different commands), `Commands` (all of them), `WindowSeconds` |
| DET-112 | 1 | `Ssh` | `Destination`, `User` |
| DET-113 | 1 | `SshAgent` | `Socket`, `OwnerUid` |
| DET-114 | 1 | `Memory` | `Tool`, `TargetProcessId` |
| DET-115 | 1 | `Sudo` | `Program` |
| DET-117 | 11, 29, 100 | — | |
| DET-118 | 1 | `Discovery` | `Command` (the command's name and what matters of its arguments) |
| DET-119 | 3 | `Burst` | `Type` (`PortScan`, `HostSweep`), `Count`, `WindowSeconds`, `CountedBy` (`process`, `parent`), `ProcessId`, `Target` (address or network) |
| DET-120 | 3 | `Directory` | `Service` (`LDAP`, `SMB`, `NFS`, `CloudMetadata`), `Target` |
| DET-216 | 3 | `ContainerApi` | `Service` (`Kubelet`, `Etcd`, `Docker`), `Target`, `Port` |
| DET-128 | 153 | `Process` | `ProcessId`, `ProcessGuid`, `Image`, `CommandLine`: from the program's exec event, also when the process was gone |
| DET-129 | 1, 3, 11, 106, 153, 154 | `Program` | `Path` (`<<< Skipped >>>`: a script among the arguments that were left out of a long command line; `.../NAME`: one whose directory is not known, as with `perl -S`; `...`: not known; of Java the jar, the source file or the first place of the class path), `Kind` (`file`, `script`, `inline`, `stdin`), `Packaged` (`false`), `Preload` (`true`: other code runs beside the script or the tool, which can be of a package then: an option loads it, as `node -r FILE` and `java -javaagent:FILE`, a variable of the environment brings it, as `PYTHONPATH`, it lies beside the name that the interpreter was called by, as in a virtual environment, or the interpreter itself is of no package) |
| DET-130 | 154 (`HOST_INFO`) | `Discovery`, `Process` | `Information`: one kind; `Process` as for DET-128 |
| DET-131 | 154 (`HOST_SURVEY`) | `Discovery`, `Process` | `Information`: the kinds; the process is the one that completed them |
| DET-132 | 158 | `Network`, `Process` | [below](#bytes-sent-byte-count-watcher) |
| DET-133, DET-134 | 159 | `Network`, `Process`, `Program` | the same; `Program` as for DET-129, here also for a program of a package (`Packaged` is `true` then) |
| DET-135 to DET-150 | 160 to 165 | `Collection`, `Process`, `Program` | [below](#data-gathered-on-this-host-collection-watcher); the techniques of DET-140, DET-146 and DET-147 are those of the record, not all of the registry entry |
| DET-156 to DET-175, DET-022 | 166 to 170 | `Stealth`, `Process` | [below](#what-hides-stealth-watcher); the techniques are those of the signs found, not all of the registry entries |
| DET-183 to DET-193 | 11, 26, 100 to 102, 106, 114, 115, 171, 173 to 175, 178 | `Container`, `Process` | [below](#containers-pods-and-their-engines-container-watcher); the techniques are those of the record, not all of the registry entry |
| DET-196 to DET-202 | 176 | `Container`, for Podman `Process` too | [below](#what-the-engines-were-asked-for); the techniques are those of the act |
| DET-180 | 132 | `Login` | `Account`, `Type` (`service`: uid 1 to 999, `default`: root or the first user of an image), `SourceIp` |
| DET-181 | 10 | `Program` | as for DET-129 |
| DET-182 | 131 | `Stealth` | `File`: the program that crashed |

- DET-118 to DET-120, DET-130, DET-131 and DET-216 cover several techniques: `EVENT.MITRE` gets only those of the command, service
  or information found.

- A burst is reported once when it reaches its limit, on the event that reaches it, and again only after a full window:
  `Count` is the number at that moment, not the final one. The limits and windows: [detection-registry.md](detection-registry.md).
- The counters have a fixed size (at most 8 192 keys each; the oldest go first) and start empty when the enricher starts;
  the old log that is replayed at its first start is not counted.
- An `[[exclude]]` rule of `config.toml` can match these fields; an event is counted before it is excluded.

DET-101 and DET-116 are chosen by the event itself: an open for writing (key `tactic_evasion_proc_mem`) of
`core_pattern`, `modprobe`, `hotplug` or `poweroff_cmd` under `/proc/sys/kernel/` is EventID 152 with
`EVENT.KernelHelper` {`Name`, `Source` = `audit`}, not 11 or 25. EventID 129 has `EVENT.Clock` {`Action`: `set`, `adjust`;
`OffsetSeconds`: the step, from the kernel's `TIME_INJOFFSET` record}; `adjtimex` and `clock_adjtime` calls that only read
the clock's state (no `TIME_` record) are dropped.

## Differences from Sysmon
- **2:** Sysmon records a change of a file's *creation* time. Linux has no call that sets the creation (birth) time;
  `utime`/`utimensat` set the access and modification times ([utimensat(2)](https://man7.org/linux/man-pages/man2/utimensat.2.html)).
  The purpose (timestomping, T1070.006) is the same, so 2 is used.
- **26, not 23:** Sysmon 23 also archives the deleted file; 26 only logs the deletion. Audit only logs, so 26.
- **3 is outbound only.** Audit records no peer address for an accepted connection, so inbound connections have no
  event (lab; [network.md](network.md)). A listening port (`bind`) is 125. The source port is not recorded.
- **4 and 16** cover the audit pipeline itself (auditd, the rules, this project's services), as Sysmon's 4 and 16
  cover Sysmon itself. Other services are 135.
- **5** is written only when the process calls `exit_group` ([exit_group(2)](https://man7.org/linux/man-pages/man2/exit_group.2.html):
  "terminates all threads in the calling process's thread group"; the glibc `_exit()`/`exit()` wrapper calls it
  since glibc 2.3, [_exit(2)](https://man7.org/linux/man-pages/man2/_exit.2.html)). A process ended by a signal
  (`SIGKILL`, `SIGTERM`, `SIGSEGV`, ...; [signal(7)](https://man7.org/linux/man-pages/man7/signal.7.html): "Default
  action is to terminate the process") makes no system call, so audit cannot see its end (lab: `kill -9` and
  `timeout` → no `exit_group`). Those ends come from the **process watcher** (below) as a `USER` record, also 5.
  A crash with a core dump also gives 131 (`ANOM_ABEND`). Sysmon's ProcessGuid is replaced by Laurel's `SYSCALL.PID.EVENT_ID`: the `ID` of the
  event in which the process was executed (lab-observed: the 5 event of `sh -c 'exit 7'` names the `ID` of its 1
  event). The exit status is `SYSCALL.ARGV[0]` (hex); the parent sees `status & 0xFF` (_exit(2)).
- **22** is written when the answer arrives (or 3 s pass without one), one record per query: a lookup of a name
  usually sends two (`A` and `AAAA`). Sysmon 22 comes from the Windows DNS client; Linux has no system resolver
  service that every program uses, so the watcher reads the packets (below). DNS over TCP port 53 is read too (below); TLS and HTTPS are not (DET-092, DET-093 record the connection).
- **8:** Sysmon 8 records a thread created in another process (`CreateRemoteThread`). Linux has no call that
  starts a thread in another process: a debugger-style injector attaches with `ptrace`, writes code into the
  target (`PTRACE_POKETEXT`) and points its registers at it (`PTRACE_SETREGS`), and the target itself then runs
  the code, or calls `clone` to start a thread ([ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html);
  [T1055.008](https://attack.mitre.org/techniques/T1055/008/)). 8 is that write. The attach is 10 (DET-005); writes
  through `/proc/PID/mem` are 25 (DET-084) and through `process_vm_writev` 10 (DET-008).
- **18:** Sysmon 18 records a client connecting to a named pipe. A Linux named pipe is a FIFO: both ends open it
  by name, the reader and the writer ([fifo(7)](https://man7.org/linux/man-pages/man7/fifo.7.html)), so 18 is every
  successful open of a FIFO, by either end (a read-only open: the reader; written: the writer), except an `O_PATH`
  open with `open`/`openat` (it resolves the name and opens no end). There is no server
  and client, so there is no direction. Anonymous pipes (shell `|`, `<(...)`) are not named pipes and are left out,
  also when they are reopened through `/dev/fd/N` or `/dev/stdin` (module 25, a filesystem rule for pipefs). The
  FIFO's creation is 17 (DET-010).
- **10** for `ptrace` is the request that gives control of another process (`PTRACE_ATTACH`, `PTRACE_SEIZE`,
  `PTRACE_TRACEME`), the Linux counterpart of opening a process handle; the requests a tracer makes after it (read
  registers or memory, continue, step) are not recorded.
- **6:** a Linux kernel module plays the role of a Windows driver; Sysmon's hash/signature fields are not present.
- **11** includes writes to existing files and new directories, because file watches (`-p wa`) fire on any write
  open. Sysmon 11 is "created or overwritten".

## Killed processes (process watcher)
A process killed by a signal does not run any more code, so no audit rule can record its end. Two sources cover it:

| Side | Source | EventID | Can it be avoided? |
| :--- | :--- | ---: | :--- |
| **Victim** (the process that ended) | the kernel's process events connector (`NETLINK_CONNECTOR`, `CN_IDX_PROC`, [linux/cn_proc.h](https://github.com/torvalds/linux/blob/master/include/uapi/linux/cn_proc.h)), read by `auditd-modular-procwatch` | 5, DET-080 | No by the killer: the kernel sends an exit event for **every** process from its exit path, whatever ended it (`kill` from any program or container, `systemctl kill`, `cgroup.kill`, the OOM killer, `SIGSEGV`, `SIGPIPE`, timers, `PR_SET_PDEATHSIG`, a 32-bit program). Only by stopping the watcher itself, which is logged (next table). |
| **Sender** (who sent the signal) | audit rules on `kill`, `tkill`, `tgkill`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo`, `pidfd_send_signal`, 64- and 32-bit, every user (no `auid` filter) | 112, DET-014 | Signals sent by the kernel itself (OOM killer, faults, `SIGPIPE`, timers, `cgroup.kill`) have no sender syscall: the victim side still reports them. |

The watcher writes one `USER` record per killed process (only the main thread, `pid` = thread group ID):

```
auditd-modular-procwatch KILLED pid=27089 ppid=27077 uid=0 signal=9 signame=SIGKILL core=no info=exec comm="sleep" cmdline=736C656570203330
```

| Field | Meaning |
| :--- | :--- |
| `pid`, `ppid` | the process and its parent (from the kernel event) |
| `signal`, `signame` | the signal that ended it (`exit_code & 0x7f`; [wait(2)](https://man7.org/linux/man-pages/man2/wait.2.html) `WTERMSIG`) |
| `core` | `yes` when a core dump was written (`exit_code & 0x80`, `WCOREDUMP`) |
| `uid`, `comm`, `cmdline` | owner, name and command line (first 256 bytes), read from `/proc` when the process executed its program (`info=exec`) or when the watcher started (`info=start`); a forked child that never executed a program gets its parent's (`info=parent`); `info=none` if neither is known; `info=gone` (`uid=-1`, both names empty) for a program that was killed before the watcher had read it, never its parent's or its predecessor's values: when more than 20 programs start in a second they are read together every 50 ms, but not in the 10 s after a signal ended a process: of programs that crash one after the other only the first can be without a name. The exec event of the same `pid` has the rest. These come from the process, so they are the last fields. A value of printable ASCII without a space, `"`, `'` or `\` is quoted; any other value is hex (`736C656570203330` = `sleep 30`), like audit's own untrusted strings (the kernel's rule: `"` or a byte below 0x21 or above 0x7e). A space must be hex: auparse splits a record at spaces also inside quotes, so `cmdline="sleep 30 res=failed"` would add a field `res` (lab, 2026-12-15). |

Who killed it: the 112 event whose `OBJ_PID.opid` is the same `pid`, just before. No 112 event means the kernel
ended it (or the sender is a kernel feature listed above). Process lifetime: the 1 event of the same `pid`
before it.

Ways around it, and what records them:

| Attempt | What records it |
| :--- | :--- |
| stop or disable the watcher (`systemctl stop`) | `SERVICE_STOP` → 4; the watcher writes `stopping` (142); the integrity check (DET-078) reports `procwatch not running` |
| kill the watcher (`kill -9`, `systemctl kill`) | systemd writes `SERVICE_STOP` with `res=failed` → 4 in every case; a `kill` syscall also gives the sender's 112 event (`systemctl kill -s KILL` uses `cgroup.kill`, no syscall: lab); systemd restarts it within 1 s and it writes `started` (142) and reads `/proc` again. Kills during that second are seen only on the sender side (112). |
| flood the kernel with process events so the watcher's queue overflows (`ENOBUFS`) | the watcher writes `ALERT events lost` (142) with the count; its queue is 8 MiB (`SO_RCVBUFFORCE`) |
| fake a `KILLED` record | needs `CAP_AUDIT_WRITE`, which Docker and containerd give to every container; a genuine one has `uid` = Laurel's user and `PID.EVENT_ID` = the watcher's exec event. One sent by a process in a container is EventID 178 (DET-193), not 5 |
| stop the process instead of killing it (`SIGSTOP`) | the sender's 112 event (`SIGSTOP` is recorded); not by the watcher (the process did not end) |
| freeze it with the cgroup freezer (`cgroup.freeze`) | not recorded (cgroup files are not watched, DET-052) |


### Programs deleted or replaced while they run (process watcher)
The watcher knows which file each process runs: it reads `/proc/PID/exe` of the processes that the kernel names as new or as running
another program, and of all every 30 s. Every 4 s it asks each file that runs for the number of its names, by way of one of its processes.
A program file with link count 0 (deleted, or replaced
by `rename`: its name now points to another file) or a `memfd_create` file gives one `USER` record, EventID 25:

```
auditd-modular-exewatch DELETED pid=4242 uid=0 dev=252:0 inode=1051590 processes=1 at=scan exe="/usr/sbin/sshd" comm="sshd" cmdline=..
```

`MEMFD` instead of `DELETED` for a memfd (DET-087; DELETED is DET-086); `processes` is the number of processes that
run the file; `at=start` for what was there when the watcher started. Each file (`dev`, `inode`) is reported once
while processes run it; a file run only by processes that did not run it at the previous look is reported again (an
inode number is reused once the file is gone). A process that ends within 4 s of the change is not seen, and a process that
puts another file in the place of its own without starting it (`prctl`, `PR_SET_MM_EXE_FILE`) within 30 s. Package
upgrades replace the files of running services: one record per such program until it is restarted. Reading the link
of another user's process needs `CAP_SYS_PTRACE` (proc_pid_exe(5)); without it the watcher writes `WARN exe watch
cannot read the executable of N processes ...` once (EventID 142). At most 100 records a scan; the rest is counted in `ALERT exe watch dropped=N`.

### State of the host (process watcher)
Every two seconds the process watcher looks for what no audit rule can record. Each finding is one `USER` record:

```
auditd-modular-hostwatch SOCKET_SHELL pid=4242 ppid=4240 uid=33 via=socket fd=0 proto=tcp local=192.0.2.10:51000 peer=198.51.100.7:4444 kind=shell exe="/usr/bin/dash" comm="sh" cmdline=7368202D69
auditd-modular-hostwatch CPU_NETWORK pid=4242 uid=1000 seconds=300 percent=97 proto=tcp local=192.0.2.10:51000 peer=198.51.100.7:443 exe="/tmp/x" comm="x" cmdline="/tmp/x"
auditd-modular-hostwatch KERNEL_HELPER name=core_pattern old="core" new=7C2F746D702F78202570
auditd-modular-hostwatch HIDDEN_PROCESS pid=4242 uid=0 proc=yes comm="x" cmdline="/tmp/x"
auditd-modular-hostwatch MEMORY_OPEN target_pid=900 target=sshd pid=4242 uid=0 comm="dd" cmdline=...
```

| Record | EventID | Fields |
| :--- | ---: | :--- |
| `SOCKET_SHELL` | 150, DET-097 | `via`: `socket` (`fd` is the descriptor), `parent`, `pipe` or `pty` (`carrier` is the pid of the process that holds the connection and the other end of what the shell reads); `proto`, `local`, `peer`; `kind`: `shell`, `interpreter` or `program`, a label |
| `CPU_NETWORK` | 156, DET-098 | `seconds`, `percent` of one core since the busy time began; the connection as above. Looked for every 10 s while the host uses half a core or more, else once a minute. `auditd-modular-procwatch --busy-scan SECONDS` does the same look once, with another limit, on standard output |
| `KERNEL_HELPER` | 152, DET-101 | `name`: `core_pattern`, `modprobe`, `hotplug`, `poweroff_cmd`, `uevent_helper`, or `release_agent:` with the controllers of the cgroup v1 hierarchy; `old`, `new` |
| `HIDDEN_PROCESS` | 151, DET-108 | `proc`: whether `/proc/PID` can be opened by name. Every 30 s the kernel's own number of threads is compared with those of the listed processes; three times too few in a row, and every pid is asked at once. Beside that a slow pass asks all pids, for a rootkit that changes the number too: those up to the last one given within 2 hours, the rest within 24 hours (15 minutes and 2 hours where the numbers cannot be compared: in a container, or when something begins or ends all the time) |
| `MEMORY_OPEN` | 10, DET-114 | `target_pid`, `target`: whose memory; `pid`: who opened it, `unknown` when it was already gone |

`comm`, `cmdline`, `old` and `new` are quoted or hex as in the `KILLED` record. More than 50 findings in one look are
counted in `ALERT host watch dropped=N` (EventID 141).

### What programs learn about the host (discovery watcher)
`auditd-modular-enumwatch` (its own service, `deploy.sh --enumwatch`) does not look at commands: it sees in the kernel that
information about the host is read, whatever the program is called and however it asks. Audit rules cannot: procfs cannot be
watched for one reader, and nearly every program opens `/etc/passwd`. Three sources, no eBPF program:

| Source | What it shows |
| :--- | :--- |
| kernel probes on functions that only print or dump a table ([kprobetrace](https://docs.kernel.org/trace/kprobetrace.html), an ftrace instance of its own) | the list of processes; connections, neighbours, routes and interfaces, from `/proc/net` or over netlink; modules; mounts; DMI data; CPU and kernel version |
| [fanotify(7)](https://man7.org/linux/man-pages/man7/fanotify.7.html) on a few files, by inode | users, groups, `hosts`, `resolv.conf`, `os-release`, `fstab`, `crontab`, logins, logs and the journal, the package list; and, in the same order, the files that are opened to start a program, which tells what a process was when it opened one of these |
| a count of the directories each thread reads, made in the kernel ([histogram trigger](https://docs.kernel.org/trace/histogram.html)) | a walk through the file system |

```
auditd-modular-enumwatch PROCESS_LIST pid=4242 ppid=4100 uid=0 auid=1000 ses=3 how=list count=1 state=live comm="x" exe="/tmp/x" cmdline="/tmp/x"
auditd-modular-enumwatch HOST_INFO what=connections pid=4242 ppid=4100 uid=0 auid=1000 ses=3 state=live comm="x" exe="/tmp/x" cmdline="/tmp/x"
auditd-modular-enumwatch HOST_SURVEY what=processes,connections,modules,users,network by=process pid=4242 ... state=live comm="x" exe="/tmp/x" cmdline="/tmp/x"
auditd-modular-enumwatch NAMESPACE_CLONE namespaces=user,mnt pid=4242 ... state=live comm="x" exe="/tmp/x" cmdline="/tmp/x"
auditd-modular-enumwatch MEMORY_ACCESS target_pid=900 target="/usr/sbin/sshd" holds=credentials pid=4242 ...
auditd-modular-enumwatch AGENT_CONNECT agent_pid=910 agent=ssh-agent agent_uid=1000 pid=4242 ...
auditd-modular-enumwatch LISTEN_UNBOUND proto=tcp port=41234 pid=4242 ...
```

| Field | Meaning |
| :--- | :--- |
| `how`, `count` | `list`, or `lookup` with the number of pids tried by name without a listing (100 within 10 s; the kernel counts them, so the record comes up to 3 s later) |
| `what` | `processes`, `connections`, `neighbours`, `modules`, `hardware`, `software`, `logs`, `logins`, `schedule`, `tree`: one is enough for a `HOST_INFO`; `network`, `mounts`, `system`, `users`, `groups`: libraries read them in every program, so they count for a `HOST_SURVEY` only |
| `by` | the five kinds came from one `process`, or from the children of one `parent`. Opens of the `users`, `groups`, `network`, `system` and `mounts` files are told up to 3 s later, for the program that opened them. Where that is not certain (the process ran a program of a package and one of no package, and the second was started through the loader or is on a file system mounted after the watcher started), for the one of no package |
| `state` | `live`, or `gone`: the process ended, or runs another program, before the watcher looked. Then the fields are those that the kernel told when the program started: `ppid`, `uid`, `auid`, `ses`, the first 256 bytes of the arguments (`cmdline` ends with `...` when there were more), and as `exe` the path it was executed by; `EVENT.Process` has the rest when the enricher saw its exec event. A path that leads to another file by now is written as the name the program was called by, a very long one as `.../NAME`, a program in memory as `/memfd:NAME (deleted)`. Where the kernel tells only the path (older than 6.6, or without BTF), `ppid`, `uid`, `auid`, `ses` are `unknown` and `cmdline` is empty |
| `comm`, `exe`, `cmdline` | quoted or hex as in the `KILLED` record, at most 1 024 bytes |

**Whose program.** `PROCESS_LIST` is written for every program but the known tools (ps, top, pgrep, pidof, lsof, fuser, ss,
systemd, Laurel, this project's). `HOST_INFO` and `HOST_SURVEY` are written for a program, script or inline code (`python3 -c`)
that no installed package has, for a script beside which other code runs (`node -r FILE`, `PYTHONPATH=DIR python3 FILE`), and for a shell that reads by itself. The answer comes from the program file, never from its
name: the path must be in a package list, and the running file must be the host's file at that path (device and inode), so a
program called `ps`, a copy of a tool, or a file mounted over one does not pass. In a container the packages are not known:
a program in its system directories passes. `IGNORE=` in `/etc/auditd-modular/enumwatch.conf` leaves out more programs of the
host (a path that ends with `/` is a directory); ignore an agent's own program, not `/usr/bin/python3`.

**Acts that no audit rule sees whole.** Four probes read an argument of a kernel function, and a filter in the kernel passes only the
calls that count, so ordinary ones cost nothing more. They ask nothing about the program:

| Record | EventID | When |
| :--- | ---: | :--- |
| `NAMESPACE_CLONE` | 114, DET-011 | `clone3` with a `CLONE_NEW*` flag in a login session (`namespaces`); `clone` has a rule (module 04) |
| `MEMORY_ACCESS` | 10, DET-114 | the kernel's check for a debugger's right on another process's memory (`/proc/PID/mem`, `process_vm_readv`), unless the reader started the target; `holds` is `credentials` for SSH, agents, keyrings, sssd, ... |
| `AGENT_CONNECT` | 109, DET-113 | a connection to an SSH or GPG agent of a user that is neither the process's uid nor its login uid |
| `LISTEN_UNBOUND` | 125, DET-030 | `listen` on a TCP socket without a port; `port` is what the kernel chose |

One process is reported once in 10 seconds for the same act and object. They read arguments by name, which needs kernel 6.6 or later with
BTF; without it `WARN probes missing=...` (EventID 142) names them and the audit rules remain.
(`lookup` in that list: pids tried by name are not counted.)

What comes again and again says nothing new. From the fifth time within 10 seconds on the kernel leaves it out for a while: a thread of an
installed program that lists the processes or reads the same table for 10 minutes (of any other program for 10 seconds), a reader of one process's
memory for 10 seconds, connections to a socket that is no agent's for a minute. It is heard again within 0.2 s when the thread starts another program,
and the sockets when an agent starts.

The same program, command line and user is reported once in 10 minutes for each kind, a survey once for each parent. Own
state: EventID 142 (`INFO started ... probes=N files=N`, `INFO stopping`, `WARN not started`, `WARN files not watched`, `ALERT
dropped=N`). A function that a kernel does not have is left out (`probes` is then lower).

Not seen: what a program learns without one of these sources (`uname(2)`, `getuid(2)`, the clock, the time zone, its own
environment), code injected into a packaged program, and a program that the attacker installed as a package.

### Bytes sent (byte count watcher)
Audit records that a connection is opened, not what goes through it. `auditd-modular-flowwatch` (its own service, `deploy.sh --flowwatch`) lets the kernel
add up the bytes of each thread and connection ([histogram triggers](https://docs.kernel.org/trace/histogram.html) on the
tracepoints `sock_send_length` and `sock_recv_length`, no eBPF program) and reads the sums once a second. Every send passes there: `write`,
`sendfile`, `splice` and io_uring too.

```
auditd-modular-flowwatch FLOW dir=out proto=tcp raddr=198.51.100.7 rport=443 sent=1200000 received=5200 connections=3 seconds=14 pid=4242 ppid=4100 uid=1000 auid=1000 ses=3 state=gone comm="x" exe="/tmp/x" cmdline="/tmp/x"
auditd-modular-flowwatch FLOW dir=in proto=tcp raddr=198.51.100.7 lport=22 sent=900000 received=3000 connections=1 seconds=60 pid=900 ...
auditd-modular-flowwatch LARGE_UPLOAD proto=tcp raddr=198.51.100.7 rport=443 sent=51000000 received=20000 seconds=3600 pid=4242 ...
auditd-modular-flowwatch NEW_SENDER net=198.51.100.0/24 proto=tcp raddr=198.51.100.7 rport=443 sent=1200000 program=file pid=4242 ...
```

| Record | EventID | When |
| :--- | ---: | :--- |
| `FLOW` | 158, DET-132 | nothing moved for 10 s, the process runs another program, or every 5 minutes of a long transfer; from 10 000 bytes sent on. A smaller sum is kept for an hour and grows |
| `LARGE_UPLOAD` | 159, DET-133 | at once: 50 MB more sent to a host than received from it, by one program within an hour |
| `NEW_SENDER` | 159, DET-134 | at once: 1 MB sent to a network this program never sent as much to; not in the first 7 days. `program`: how it is known (`package`, `file`, `script`, `code`, `kernel`, `unknown`) |

The enricher puts the numbers into `EVENT`, so a search does not read text:

| Field of `EVENT.Network` | From |
| :--- | :--- |
| `Direction` | `outbound`: this host opened the connection (every datagram counts as such); `inbound`: accepted here, the data is fetched |
| `DestinationIp`, or `SourceIp` when inbound | `raddr` |
| `DestinationPort` | the port of the service: `rport`, or `lport` when inbound |
| `Protocol` | `tcp`, `udp`, `icmp`, `icmp6`, `sctp`, `mptcp`, or the address family (`vsock`, `packet`, `bluetooth`, ...), whose peer is not read |
| `BytesSent`, `BytesReceived`, `Connections`, `DurationSeconds` | of this record only; add up the records of a long transfer. `Connections` stops at 1 024 |
| `DestinationNetwork` | `net` of `NEW_SENDER` |

`EVENT.Process` is the program of the process's exec event, or what the record says; `state=gone` means what it does in the records of the [discovery
watcher](#what-programs-learn-about-the-host-discovery-watcher). `FLOW` records go to the audit trail only (`--print` also prints them, when the watcher is run by
hand); the alerts and its own state go to the journal too. More than 100 `FLOW` records a second are counted in `ALERT dropped=N uncounted=M` (EventID 142; `M`:
entries for which the kernel's tables had no room, or the watcher's own of 16 384 flows and 8 MB, where the quiet ones that sent least make room first). Limits: the registry,
[DET-132 to DET-134](detection-registry.md#exfiltration-det-132-to-det-134).

### Data gathered on this host (collection watcher)
`auditd-modular-collectwatch` (its own service, `deploy.sh --collectwatch`, Linux 6.6 with BTF) looks at the acts of collection
([collection-roadmap.md](collection-roadmap.md)) in the kernel: kprobes with filters, no eBPF program. It does not look at a command line.

```
auditd-modular-collectwatch DEVICE_OPEN what=keyboard device="/dev/input/event1" program=foreign pid=4242 ppid=4100 uid=0 auid=1000 ses=3 state=live comm="x" exe="/tmp/x" cmdline="/tmp/x"
auditd-modular-collectwatch BULK_READ by=process files=320 bytes=1920000 seconds=60 example="/home/u/doc/a" program=packaged pid=4243 ...
auditd-modular-collectwatch ARCHIVE_WRITTEN format=gzip file="/tmp/a.tgz" size=213354 files=320 bytes=1920000 on=local program=packaged pid=4244 ...
```

| Record | EventID, DET | When |
| :--- | :--- | :--- |
| `DEVICE_OPEN what=keyboard\|terminal\|screen\|microphone\|camera device=..` | 160, DET-135 to DET-139 | the device is opened for reading by any program but the servers whose work it is; `terminal`: one that another session uses (`user_pid`) |
| `SERVER_CONNECT what=display\|sound socket=..` | 160, DET-140 | a program of no package connects to the X11, Wayland, PipeWire or PulseAudio server |
| `PASSWORD_PROMPT device=..` | 161, DET-141 | a program of no package switches the echo of a terminal off and goes on reading lines |
| `LIBRARY_HOOK file=.. offset=..` | 161, DET-142 | a uprobe is put on a file |
| `BULK_READ by=process\|children files=N bytes=N example=..` | 162, DET-143 | 300 different private files within a minute; `children`: of the process named, together |
| `MOUNT_READ kind=network\|removable files=N mount=.. fs=..` | 162, DET-144, DET-145 | 100 different files of a share within a minute; the first file of a removable disk |
| `ARCHIVE_WRITTEN format=.. file=.. size=N files=N bytes=N on=..` | 163, DET-146 | a file is closed that holds an archive or looks encrypted; `files` and `bytes`: the private files its writer, or its pipeline, opened |
| `FILES_COPIED files=N written=N on=.. to=..` | 163, DET-147 | 100 private files read and as many written within a minute |
| `ARP_CLAIM op=reply\|request addr=..` | 164, DET-148 | at once |
| `DHCP_SERVER via=socket\|packet` | 164, DET-149 | at once, then once a day |
| `DATABASE_CONNECT kind=.. socket=..` or `raddr=.. rport=..` | 165, DET-150 | a login session connects to a database server |

`program`: `packaged`, `foreign` (a file, script or inline code of no package, or a script beside which other code runs: `Preload` of DET-129) or `shell` (a packaged shell itself). The same program, command line and user
doing the same to the same object is told once in 10 minutes. The enricher adds:

| Field of `EVENT.Collection` | From |
| :--- | :--- |
| `What` | `what` or `kind`: `keyboard`, `display`, `network`, `mysql`, ... |
| `Object` | the device, socket, file, mount point or address |
| `Files`, `FilesWritten`, `Bytes`, `Size`, `Port` | the numbers of the record |
| `Format`, `By`, `On`, `FileSystem` | `format`, `by`, `on`, `fs` |

`EVENT.Process` is the program of the process's exec event, or what the record says (`state=gone`: as with the [discovery
watcher](#what-programs-learn-about-the-host-discovery-watcher)); `EVENT.Program` tells whether a package has it. More than 50 records a second are counted in `ALERT
dropped=N uncounted=M` (EventID 142; `M`: entries for which the kernel's tables had no room). A kernel function that is missing is named in `WARN probes missing=..`.
Limits of each: the registry, [DET-135 to DET-155](detection-registry.md#collection-det-135-to-det-155).

### What hides (stealth watcher)
`auditd-modular-stealthwatch` (its own service, `deploy.sh --stealthwatch`, Linux 6.6 with BTF) compares what a program, process, account or service claims to be with
what its file, its memory and the kernel say ([stealth-roadmap.md](stealth-roadmap.md)). It does not look for a command.

```
auditd-modular-stealthwatch PROGRAM signs=renamed_copy,made_decoded kind=file file="/var/tmp/kworker" original="/usr/bin/nc.openbsd" maker="/usr/bin/base64" maker_pid=4100 program=foreign pid=4242 ppid=4100 uid=0 auid=1000 ses=3 state=live comm="kworker" exe="/var/tmp/kworker" cmdline="/var/tmp/kworker"
auditd-modular-stealthwatch PROCESS signs=orphan,ignores_hangup program=foreign pid=4243 ...
auditd-modular-stealthwatch KNOCK raddr=192.0.2.7 ports=7000,8000,9000 opened=22
```

| Record | EventID, DET | When |
| :--- | :--- | :--- |
| `PROGRAM signs=.. kind=file\|script file=..` | 166 | a program or script of no package starts and has one of the signs below |
| `PROCESS signs=..` | 167 | a running process has one; looked for every five seconds in its first 20 s, then every 15 s, in a program of a package every minute; `delay` at once |
| `HIDDEN_MODULE name=.. seen=proc\|sysfs\|ftrace` | 168, DET-169 | a kernel module is in one of the lists only, at two looks ten seconds apart; `seen`: where it is |
| `KERNEL_HOOK function=.. by=.. module=..` | 168, DET-169 | code of a module is called for a kernel function |
| `PROCESS_COVERED target_pid=N fs=..` | 168, DET-170 | something is mounted at `/proc/N` |
| `FILE_DISK file=.. device=.. hidden=yes\|no` | 168, DET-170 | a file is used as a disk, but those of snapd |
| `VIRTUAL_MACHINE device=kvm` | 168, DET-171 | a program opens the KVM device |
| `DISK_WRITE device=..` | 168, DET-172 | a disk is opened for writing by a program that does not manage disks |
| `FIRMWARE_OPEN device=..` | 168, DET-172 | a flash device (MTD) is opened |
| `ACCOUNT signs=.. uid=N name=.. like=..` | 169, DET-173 | `/etc/passwd` has such an account, at the start and after each change |
| `SERVICE signs=.. unit=.. like=.. runs=..` | 169, DET-174 | a unit file of no package looks like one of a package |
| `PACKET_LISTENER socket=packet\|raw` | 170, DET-175 | a program of no package has such a socket |
| `KNOCK raddr=.. ports=.. opened=N` | 170, DET-175 | 3 to 10 different closed ports within 10 seconds, then a connection within 30; told up to a second later |

| Sign | DET | Meaning |
| :--- | :--- | :--- |
| `copy`, `renamed_copy` | DET-156, DET-157 | the content of the installed program `original`, elsewhere, under its own or another name |
| `installed_name`, `system_directory`, `first_in_path` | DET-156 | the name of an installed command; lies among installed programs; is found before the installed one in `PATH` |
| `reversed_name`, `invisible_name`, `trailing_space`, `false_type`, `hidden_path` | DET-158 | the name is not what it looks like |
| `packed`, `no_sections`, `padded`, `embedded`, `encrypted_data`, `invisible_text` | DET-159 | what the file holds |
| `made_decoded`, `made_compiled`, `made_received`, `made_dropped`, `made_itself` | DET-160 | how the file came to be in the last hour, by `maker` |
| `moved_copy` | DET-161 | ran from `earlier` before |
| `through` | DET-162 | the installed program `through` ran it in its own process |
| `borrowed_time` | DET-022 | its time stamp is that of an installed file and older than the file itself |
| `orphan` | DET-163 | its parent is gone while it still belongs to a session, or to another program's service |
| `kernel_thread`, `other_program`, `arguments_changed` | DET-164 | shows the name of something else; `was`: the command line it was started with |
| `ignores_hangup`, `ignores_stop` | DET-165 | SIGHUP, SIGTERM do nothing to it |
| `single_instance` | DET-166 | holds a lock on the whole file `lock` |
| `delay` | DET-167 | went to sleep for `seconds` within a minute of its start |
| `memory_code`, `foreign_library` | DET-168 | runs code that is in no file, or in the file `library` of no package |
| `second_root`, `look_alike`, `system_shell`, `hidden_greeter` | DET-173 | uid 0 twice; name like that of `like`; a system account got a login shell; hidden from the login screen |
| `look_alike`, `official_name`, `same_description` | DET-174 | name like that of the installed unit `like`; a name of the system's own; its description |

The same signs of the same program and user are told once a day. The enricher adds `EVENT.Stealth`:

| Field | From |
| :--- | :--- |
| `Signs` | `signs`, as a list |
| `File`, `Kind`, `Original`, `Maker`, `MakerProcessId`, `Earlier`, `Through`, `Runs` | `file` or `unit`, `kind`, `original`, `maker`, `maker_pid`, `earlier`, `through`, `runs` |
| `StartedAs`, `Lock`, `Library`, `Seconds` | `was`, `lock`, `library`, `seconds` |
| `Function`, `Callback`, `Module`, `Name`, `Seen`, `TargetProcessId`, `FileSystem`, `Device`, `Hidden` | the same of the records of the host |
| `Name`, `Like` | of an account or a unit |
| `Socket`, `SourceIp`, `Ports`, `Opened` | of 170 |

`EVENT.Process` is the program of the process's exec event, or what the record says (`state=gone`: as with the [discovery
watcher](#what-programs-learn-about-the-host-discovery-watcher)). More than 50 records a second are counted in `ALERT dropped=N lost=N` (EventID 142; `lost`: lines
of the kernel's trace that were overwritten). A kernel function that is missing is named in `WARN probes missing=..`. Limits of each: the registry, [DET-156 to
DET-182](detection-registry.md#stealth-det-156-to-det-182).

### Containers, pods and their engines (container watcher)
Every event of a process that is in a container has `EVENT.Container`: Laurel writes the ID of the container beside the process, and the enricher adds what the
engine wrote about it (Docker, containerd, CRI-O, Podman, nerdctl, Kubernetes): the name, the image, the pod. This needs no watcher. Laurel takes the ID from the
first line of `/proc/PID/cgroup` ([its source](https://github.com/threathunters-io/laurel/blob/v0.8.2/src/procfs.rs)): where a tree of control groups version 1 that nothing is put into comes
first (`1:name=systemd:/`, mounted for containers with an old systemd), no ordinary event has its container. The container watcher says so (`laurel blind`), and its own records do not depend on it.
Laurel takes the first part of the path that begins or ends with 64 hexadecimal digits. So `conmon`, with which Podman and CRI-O watch a container from the host
(`libpod-conmon-ID.scope`), and the runtime and hooks that it starts have `EVENT.Container` too, though they are programs of the host; a step of a build by BuildKit has none.

**`OwnerId`** is there when the group lies in the part of the tree that belongs to an ordinary user of the host (`user@N.service`): N, his number. It is a rootless container of his, or no
container at all: he names his groups himself, and `systemd-run --user --scope --unit=ID` gives any program the ID that a container of root has. So such an event never has the
names of root's container, and its program is judged as one of the host (DET-129, DET-181). The names of his own containers come with the records of the container watcher.

```json
"EVENT":{"EventID":1,"EventName":"ProcessCreate","DET":["DET-001"],"MITRE":["T1059"],
 "Container":{"Id":"4f0c...","Engine":"containerd","Name":"web","Image":"docker.io/library/nginx:1.29","Pod":"web-7d4b9c-x2x7p","Namespace":"shop"}}
```

The audit rules of the host do not hear everything in a container: many ask for a login, which a process in a container does not have, and a rule about a
file means the file of the host. `auditd-modular-contwatch` (its own service, `deploy.sh --containers`) adds what is missing. It hears in the kernel what a
process cannot avoid when it does the thing itself: a program starts, a namespace, a disk, a mount or a file is opened. It does not look for a command
([container-roadmap.md](container-roadmap.md)).

```
auditd-modular-contwatch START container="4f0c..." engine="docker" name="web" image="nginx:1.29" signs="host_path,privileged" caps="sys_admin,sys_ptrace" paths="/etc" seccomp=off users=host pid=4242 ppid=4200 uid=0 auid=unset ses=unset state=live comm="nginx" exe="/usr/sbin/nginx" cmdline=...
auditd-modular-contwatch ESCAPE container="4f0c..." engine="docker" name="web" image="nginx:1.29" sign=host_namespace spaces=mnt,pid program=written pid=4311 ...
```

| Record | EventID, DET | When |
| :--- | :--- | :--- |
| `START` | 171, DET-183 | the first program of a container runs. With `signs` DET-184; `kind=build` (a step that builds an image) DET-192; `kind=sandbox` (it only holds the namespaces of a pod) no DET. `restart=always` or `unless-stopped`: Docker starts it again with the host (also T1543.005). `kind=running`: it ran already, for `seconds`, when the watcher was started (after a boot too), or its start was among events that were lost; 20 of them a second. One in which only the runtime was at work then, or a program that the runtime runs before the container's own (a hook), is told when its first program starts, or after half a minute to a minute (a hook) or one and a half to two minutes (the runtime alone). `kind=restored`: its processes were made from files (`podman container restore`, `docker start --checkpoint`), and no program started; or nobody has seen its first program start. `mounts=unknown`: not all of its mounts are known, and no engine wrote them down: `host_root`, `host_path` and `runtime_socket` can be missing. Its first program had ended before they were read, or had another root directory by then (`chroot(2)`), or there was no time for all of them |
| `STOP seconds=N` | 172 | the container ended after so long |
| `JOIN way=engine\|namespaces terminal=yes\|no` | 173, DET-185 | a program starts in a container that runs, and who made it is outside: its engine (`docker exec`, `kubectl exec`, a health check), or a program that entered its namespaces by itself, and is not in its control group (with control groups of version 1 this is always `engine`). With `signs` and `caps` (as of `START`) when it has more rights over the host than the container: also DET-184 |
| `PROGRAM from=written\|changed\|volume\|memory\|unknown file=.. type=elf\|script` | 174, DET-186 | a program that did not come with the image: it was written into the container, a file of the image was changed (also when that one was put back in its place since), it lies on a volume and is newer than the container (or on a file system that something in the container has mounted, whatever time it gives), or it is in memory. `type` is read from the file: it is missing when a program of its own was deleted by then; what an interpreter runs is a `script`, also when it is gone. `unknown`: nobody can say it, and that can be by intention: a file system of the container did not answer in time, was not asked any more (`ALERT no answer`, below) or lets nobody look; the process of a script had another root directory than the container, and has ended; or `package.json` does not say plainly which file Node.js runs, or that one is not there |
| `ESCAPE sign=..` | 175, DET-187 | the next table |
| `MOUNT type=.. source=.. to=..`, `NAMESPACE spaces=..` | 115, 114, DET-191 | a mount or new namespaces made in a container. `type` is the kind of a new file system, or what was done with one that there was: `bind` (it is at a second place), `move`, `remount` (it has other rights: read-only no more). Up to about Linux 6.8 a mount of a file system that there is only once (`debugfs`) is followed by a `remount` of the same: the kernel sets its options again. A `proc` that a runtime makes for itself each time it starts something in a container, and puts nowhere, is not told |
| `FILE_READ kind=..`; `FILE_RENAME`, `FILE_LINK` with the same kinds | 106, 100, 101, DET-188 | a file with secrets was opened to be read, or read and written: `hashes`, `secret`, `token` (service account), `kubeconfig`. Or it, or the directory that has it (`.kube`, `.aws`, `.docker`, `.azure`, `gcloud`), got another name |
| `FILE_WRITE`, `FILE_RENAME`, `FILE_LINK` `kind=..` | 11, 100, 101, DET-189 | a file that something is started by, or trusted by: `accounts`, `sudoers`, `login_keys`, `preload`, `cron`, `unit`, `shell`, `manifest`. Also when it changes its name with another one, or the directory that has it gets a new name |
| `FILE_DELETE`, `FILE_CUT`, `FILE_RENAME` `kind=log\|history` | 26, 102, 100, DET-190 | a log or a history of a shell is gone, or another file has taken its place |
| `FORGED text=..` | 178, DET-193 | a process in a container sent a record in the name of this project, as it is or in hexadecimal digits, or several records in one message (this record shows the first of them). The forged records are in the log too, and are 178 by themselves (one in digits is a text for nobody here, and stays 0): the enricher looks at who sent each one (`EVENT.Process`, `EVENT.Container`), and takes nothing from its text. A record in the name of this watcher is 178 also when a process of the host sent it, or a step of a build, that is not the watcher's service |
| `ENGINE act=..` | 176, DET-196 to DET-202 | Docker or Podman was asked for something: [below](#what-the-engines-were-asked-for) |
| `KUBE signs=..` | 177, DET-203 to DET-215, DET-217, DET-218 | the API server of Kubernetes was asked for something: [below](#what-was-asked-of-kubernetes) |

| Sign of `START` | The container |
| :--- | :--- |
| `privileged` | has all capabilities of the host and no seccomp filter |
| `capability` | has one that is enough to take over the host: `dac_read_search`, `sys_module`, `sys_rawio`, `sys_ptrace`, `sys_admin`, `bpf` (`caps` has these and some more) |
| `host_pid`, `host_net`, `host_ipc` | shares this namespace with the host |
| `host_root`, `host_path` | has the host's root directory, or one of the directories where the host keeps programs, settings, secrets and logs (`paths`), also by way of a volume that is such a directory, or has one as a layer. One that may only be read counts for its settings and secrets, not for programs and logs (`/usr`, `/boot`, `/var/log`) or `/sys`, nor for what many containers are given to read: `/etc/hosts`, `/etc/resolv.conf` and the certificates of the host. Who may write there can lead the host elsewhere, and is told |
| `runtime_socket` | has the socket of an engine, by which any other container can be made, or that of its plugins (NRI), by which programs can be run on the host |

A device of the host that a container was given (`docker run --device`) is no sign of its start: `ESCAPE sign=disk` tells who opens a disk, with this right or without it.

| Sign of `ESCAPE` | What a process in a container did |
| :--- | :--- |
| `host_namespace`, `other_container` | entered a namespace of the host, or of another container (`spaces`, `to`). The mounts of a service of the host count as those of the host: the same files are there |
| `host_root`, `host_directory` | made the host's root directory its own, or runs with it, however it got there; began in a directory of the host that is mounted nowhere in the container |
| `left_cgroup` | moved a process out of the control group of its container (`to`), or made one outside of it (clone3(2)) |
| `disk`, `disk_mounted` | opened a disk of the host as a device, or by a device beside it that reads the same disk (`device`: `sda`, `sg0`, `nvme0`), mounted one (`access`, `result`) |
| `cgroup_mounted`, `kernel_fs_mounted` | mounted a tree of control groups version 1, or gave one other options (`way="remount"`): its `release_agent` runs on the host; or mounted a file system that shows or changes the whole kernel |
| `file_handle` | opened a file by its number, which finds every file of the same disk |
| `fanotify` | had whatever is opened on a mount, in a file system or in a directory (`file`) handed over to it as open files (fanotify(7)): with a directory that the host opens it has all of the host's files. Not told of a program that only wants to know what is opened (`FAN_REPORT_FID`), as long as no process of its container has a group that gets open files |
| `process_outside` | took hold of a process that is not in the container (`target`, `target_exe`, `to` when it is in another one). `way`: it went to the files of that process by `/proc/PID/root`, `cwd`, `exe`, `fd` or `map_files`, or read its environment (`environ`), where services have their passwords; without `way` by ptrace(2) or its memory |
| `host_terminal` | typed into a terminal of the host (`device`: `pts0`, `tty1`), as TIOCSTI does it: whoever came in from there without a terminal of its own (`nsenter`, `chroot`, `runc exec` by hand) has a shell of the host behind it, which reads that when they leave. The terminal of `docker exec -it` belongs to the container, and is not told |
| `kernel_file` | opened for writing what makes the kernel start a program on the host, or stop it (`core_pattern`, `release_agent`, `uevent_helper`, ...) |
| `host_file` | touched a file of accounts, keys, units or logs that is the host's own (`file`: its path on the host), or wrote any file by way of a mount of the host with fewer rights than others |
| `host_memory` | opened the memory or the ports of the host |
| `runtime_socket` | connected to the socket of an engine, or of its plugins (`to`), at which nobody of this container listens. Not when it lies in a file system that only this container has: that is the socket of a daemon of its own |
| `service_socket` | connected with the rights of root (its effective user) to the service manager or the system bus of the host (`to`: `/run/systemd/private`, `/run/dbus/system_bus_socket`), by which any program can be started on the host (not to those of a container that has a systemd of its own); or to Tetragon (`tetragon.sock`), by which a program can delete what this watcher hears with |
| `kernel_crypto` | opened a socket to the cryptography of the kernel (`AF_ALG`), which Docker's seccomp profile refuses and Kubernetes allows: with an error in it (CVE-2026-31431) a container changes files that it can only read. Also T1068 |
| `runs_on_host` | nothing itself: a program or script (`file`) of this container or of its image runs on the host, as a process of the host. `by="kernel"`: the kernel started it, as it does with what `core_pattern` and `release_agent` name, or a program of the host with this file as an argument (`\|/bin/sh /proc/%P/root/x`). The last step of many escapes, whatever the first one was |

The same act of the same program in the same container is told once a day; what an application does by itself with files is told once for all containers of
its kind (the image, the name and the namespace). Attempts that failed are told as well, with `result=denied` or `errorN` where the kernel says so. That needs a kernel with `CONFIG_FPROBE` that still knows
at the end of a function what it was called with (Linux 6.9 and later, 6.6 from 6.6.59 on, and the 6.8 of Ubuntu 24.04 from 6.8.0-58 on): elsewhere the watcher hears only that such a call begins. Then a record has no `result`, and `fanotify`, `mount_setattr` and `open_tree_attr` no path (`file`, `to`). Tetragon tells the result only
of `disk`, `file_handle` and, from Linux 5.1 on, a new file system (`MOUNT`, `disk_mounted`, `cgroup_mounted`, `kernel_fs_mounted`), and that of the first call in ten seconds; of the rest it tells none.

| Field of `EVENT.Container` | From |
| :--- | :--- |
| `Id`, `Engine`, `Name`, `Image`, `Pod`, `Namespace`, `PodUid` | `container`, `engine`, `name`, `image`, `pod`, `namespace`, `pod_uid`. A container that no engine named has `Engine` = `unknown`, the number of its mount namespace as `Id` (`mnt:[4026532290]`), and its control group in `ControlGroup` |
| `OwnerId` | `owner`: the ordinary user in whose part of the tree it runs (above) |
| `Kind`, `Signs`, `Capabilities`, `HostPaths`, `Mounts`, `Seccomp` (`on`, `off`), `UserNamespace` (`host`, `own`), `Seconds`, `RestartPolicy` | of `START` and `STOP`: `kind`, `signs`, `caps`, `paths`, `mounts`, `seccomp`, `users`, `seconds`, `restart` |
| `Way`, `Terminal`, `Signs`, `Capabilities` | of `JOIN` |
| `Origin`, `File`, `Type` | of `PROGRAM`: `from`, `file`, `type` |
| `Sign`, `Namespaces`, `To`, `Way`, `Device`, `Access`, `Result`, `File`, `Type`, `Source`, `StartedBy`, `TargetProcessId`, `TargetImage` | of `ESCAPE`, `MOUNT` and `NAMESPACE`: `sign`, `spaces`, `to`, ..., `by` |
| `Kind`, `File`, `To`, `Joined` | of the records on files; `Joined` = `yes`: the program came in from outside (`JOIN`), or it is one that is still on its way in and has started none there |
| `ProgramOrigin` | where the program that did it came from (of `runs_on_host`: where `File` came from): `image`, `written`, `changed`, `volume`, `memory`, `unknown` |
| `Record` | the text of a forged record |

`EVENT.Process` is the program of the process's exec event, or what the record says.

**A record that ends its own quotes.** The kernel writes the text of a user record between two `'` as it is. A `'` in the text ends it for every reader, and what follows is read as more
fields: `x' pid=1 msg='auditd-modular-integrity ALERT rules changed` comes with two `pid` and two `msg`, and for most readers the last ones count. Such a record is 178 with DET-193,
whatever its type is (`USER`, `USER_LOGIN`, `SERVICE_STOP`, ...) and whoever sent it: the record keeps the fields that the kernel wrote, `EVENT.Forged` has the others, and `EVENT.Process`
and `EVENT.Container` are those of the sender. This needs no watcher.

What the watcher says of itself (EventID 142):

| Record | Meaning |
| :--- | :--- |
| `INFO started ... sensor=kernel\|tetragon\|none containers=N engines=N kube_audit=yes\|no` | what it hears with, and what it has found: each of the containers is told, as `START kind=running` |
| `ALERT dropped=N lost=N` | more than 50 records of a kind in a second (20 of each sign of `ESCAPE`, 100 of `KUBE`) were counted and not written; `lost`: events that the kernel had no room for (the counts of its buffer; with Tetragon also starts of which it told nothing). `dropped` also counts programs whose file was not looked at because more than 1024 were waiting (no DET-186 for them), and entries of Podman in the journal from other users than root, more than 5 in a second of all of them together. Who can fill the log with one kind of record does not hide another kind by it |
| `WARN probes missing=..`, `WARN no sensor: ..` | a function of the kernel that is not there, or a policy that Tetragon could not load (`tetragon`: it does not run); nothing can be heard at all |
| `ALERT probes were switched off=.. (on again)`, `ALERT probes are gone=.. (starting anew)` | somebody switched the watcher's own probes off, or removed them: root on the host, or a container that has the kernel's tracing. A name that is none of a probe is a setting of the watcher's own part of the tracing that was changed so that it hears less (`set_event_pid`, `trace_clock`, `tracing_cpumask`, `buffer_size_kb`, ...), or `EVENT/trigger` and `FUNCTION:COMMAND`, something that the kernel does at an event or function from now on (`traceoff` stops all probes of the watcher): all of these are put right again, within half a minute. With Tetragon the second one names its policies, or `tetragon` when it has ended, half a minute to a minute later |
| `ALERT tetragon throttled group=..` | so many programs start in this control group that Tetragon does not tell them for a while (`conf.d/cgroup-rate`): what they are is not known. `lost=` counts them |
| `ALERT probes of this host are switched off=..`, `INFO probes of this host are on again` | all probes of the kernel are switched off (`/sys/kernel/debug/kprobes/enabled`, `/proc/sys/kernel/ftrace_enabled`): no watcher of this project hears anything. The watcher does not switch them on: whoever did it may have a reason |
| `ALERT stuck seconds=N` | a single event has taken longer than two minutes, because something in a container did not answer, and the watcher is started anew |
| `ALERT no answer from the files of containers, not asked=N` | a file system in a container does not answer, or answers late. Of each minute the watcher waits 3 seconds for one container and 24 for all together (the first 50 milliseconds of each question do not count, but with them it is 9 and 40 at most), and the part of it that looks where programs came from (174) 20 and 40 (a container whose files have always answered in time it asks even then). The lists of the mounts, for which any user can keep it waiting who makes a great many mounts, count as one more container that has 12 seconds. What it would have asked beyond that it does not ask, N times: of a program is not known then where it came from (174 with `Origin` = `unknown`), of a container what is mounted in it (171 with `Mounts` = `unknown`), and of a file whether it is the host's own |
| `WARN laurel blind tree=..` at its start, `ALERT laurel blind tree=..` when it comes later, `INFO laurel sees containers again` | see above; who may mount control groups can do it on purpose |
| `INFO stopping signal=N` | it was asked to end |

Those about the engines and the audit log of a cluster are with these below. Limits of each detection: the registry,
[DET-183 on](detection-registry.md#containers-and-kubernetes-det-183-on).

#### What the engines were asked for
The kernel does not show an image that is fetched, or the name of what was exported. The engines tell it themselves: Docker by its events API, Podman by its entries in the
journal (`rust/src/bin/contwatch/engine.rs`).

```
auditd-modular-contwatch ENGINE act=commit container="4f0c..." engine="docker" name="web" image="nginx:1.29" target="web-copy:1" image_id="sha256:9b1c..." event=container:commit
auditd-modular-contwatch ENGINE act=pull engine="podman" image="docker.io/library/alpine:latest" event=image:pull pid=4242 uid=0 auid=1000 exe="/usr/bin/podman" cmdline=...
```

| `act` | DET | What was asked for |
| :--- | :--- | :--- |
| `pull`, `load` | DET-196 | an image was fetched from a registry, or read from a file. Podman says so at every `podman run`: the same image is told once a day for each user, and again after it was deleted |
| `build`, `commit`, `import` | DET-197 | an image was made on this host: from a build, from a container (`target` is its name), from an archive |
| `push` | DET-198 | an image was sent to a registry |
| `exec`, `attach` | DET-199 | a command (`cmd`) was started in a running container, or somebody holds its input and output. The same command in the same container is told once a day |
| `copy_out`, `export`, `save`, `mount`, `checkpoint` | DET-200 | files, the whole file system, an image or the memory of the processes (`checkpoint`) left the container or the engine |
| `update` with `restart=always` or `unless-stopped`; `plugin` (create, pull, enable); `service` (create, update); `reload` | DET-201 | something starts by itself from now on, or the daemon has read its settings again (`registry_mirrors`, `insecure_registries`, `runtimes`) |
| `delete`; `prune` of containers, images, volumes | DET-202 | an image, stopped containers with their logs, or the data of volumes are gone. That one container was removed (`docker rm`) is not told: each one made with `--rm` ends so, and `STOP` has told its end |
| `tag`, `rename`, `copy_in`, `update` with another `restart` or none, `prune` of anything else (build cache, networks), `secret`, `config`, `node`, and the ends of plugins and services | none | facts for the search. After `rename` later events have the new name; Docker tells the old one too (`OldName`) |

`EVENT.Container` has `Act`, `EngineEvent` (the engine's own words), `Id`, `Engine`, `Name`, `Image`, and where they are known `OldName`, `ImageId`, `Target`, `Command`, `RestartPolicy`, `Replicas`, `NodeRole`,
`NodeAvailability`, `InsecureRegistries`, `RegistryMirrors`, `Runtimes`, `DefaultRuntime`, `UserId`, `LoginUserId`. Docker does not say who asked. For Podman `EVENT.Process` is who did it, from the
fields that journald itself writes. Every user can write entries into the journal, also about the containers of others: where `UserId` is not 0, all but the user
and the process is only what this user says, and no name is learned from it.

What the watcher says of the engines themselves (EventID 142):

| Record | Meaning |
| :--- | :--- |
| `INFO engine followed engine=.. socket=.. api=..` | this engine answers, and its events are read from now on |
| `WARN engine lost\|not followed engine=.. socket=.. error=..` | it does not answer any more, or refuses: it is asked again and again until it does. What it was asked for meanwhile is told then, as far as the engine still has it |
| `INFO engine not followed engine=docker socket=.. error=..` | Docker's socket is there, but its daemon does not run, or writes its number to another file than the usual ones (`--pidfile`). It is not asked: that would start it |
| `WARN journal not followed error=..` | the journal cannot be read, so nothing is known of what Podman was asked for; it is tried again |
| `WARN engines: not the path of a socket: ..` | a part of `ENGINES` in the settings that is not understood |

What an engine does not tell is in the registry, [DET-196 to DET-202](detection-registry.md#containers-and-kubernetes-det-183-on): images that a build fetches or sends by itself, an engine in a container, what was asked while the watcher was not running.

#### What was asked of Kubernetes
From the audit log of the API server (`deploy.sh --kube-audit`; `rust/src/bin/contwatch/kube.rs`). One record is one request; it can have several signs, and so several detections.

```
auditd-modular-contwatch KUBE signs="exec" verb="create" resource="pods" subresource="exec" namespace="shop" object="web-7d4b9c-x2x7p" user="kubernetes-admin" groups="kubeadm:cluster-admins,system:authenticated" source_ip="192.0.2.7" code=101 decision=allow audit_id="..." received="2026-01-31T12:30:05.123456Z" to="web" command="sh" agent="kubectl/v1.38.0..."
```

| Sign | DET | What was asked for |
| :--- | :--- | :--- |
| `exec`, `attach`, `ephemeral_container`, `port_forward`; `proxy` of a node to `/run`, `/exec`, `/attach`, `/cri`, `/checkpoint`, `/portForward`, or with `oversize` | DET-203 | a command or a connection into a pod (`command`; `to`: the container, or the path behind the proxy, as it is asked for there) |
| `kubelet_api` | DET-203 | a kubelet was asked directly, past the API server, and asks it whether this login (`requester`) may do that (`granted`): what was asked is not known. `right`: `proxy` (commands too), `log` (the files below `/var/log` of the node) or `checkpoint` (the memory of a container is written to the disk) |
| `privileged`, `capability`, `host_pid`, `host_net`, `host_ipc`, `host_root`, `host_path`, `runtime_socket`, `unconfined`, `system_namespace`; `oversize`, `not_logged` of a workload or volume | DET-204 | a workload with power over its host, or among those of the cluster itself; a volume that is a directory of a node; or one whose content was not looked at: too long, not readable (a name that stands there twice too), or missing in the log, because the server could not write it down |
| `image_changed` | DET-204 | a pod that runs already got another image: its container starts again with it, in the place of the old one. With `Verb` = `update` only perhaps: an update has the image in any case |
| `job`, `cronjob`, `daemonset`, `static_pod` | DET-205 | a workload that runs by itself, at a time, on every node, or from a file on a node |
| `secret_read`, `secrets_listed` | DET-206 | one secret by its name; all of a namespace or of the cluster. Not only by `get`, `list` and `watch`: a `patch` is answered with the whole secret, a `deletecollection` with all that it deletes, and a `delete` that has to wait with the secret, also when nothing is changed (`dryRun=All`) |
| `token_request` | DET-207 | a token of a service account (`issued`: its number, which is `credential` in the requests made with it) |
| `token_stored` | DET-207 | a token without an end was put into a secret: the one of a service account, for which somebody has made the secret, or a bootstrap token, which is a login by itself |
| `role_changed`, `role_wildcard`, `role_escalate`, `binding_changed`, `binding_admin`, `binding_everyone`, `escalation_refused` | DET-208 | rights in the cluster (`grants`, `role`, `subjects`). With `oversize`: a patch, and the log does not have the whole role or binding; only what the patch itself brings is told |
| `role_deleted`, `binding_deleted` | DET-208 | rights that were taken away: this can lock the administrators out |
| `impersonation`, `anonymous` | DET-209 | in the name of somebody else (`as`, `as_groups`); without a login, and allowed |
| `access_review`, `enumeration`, `refused` with code 403, `proxy` of a node to anything else | DET-210 | what may this login do, and what is there: asked for, listed (14 kinds of objects in ten minutes: `kinds`), or tried (`refused`, `distinct`) |
| `refused` with code 401 | DET-211 | many requests without a valid login from one address: at 20 in ten minutes, and again at 200, 2000 and so on, each once a day |
| `admission_changed`, `pod_security_changed`; `oversize`, `not_logged` of a namespace | DET-212 | what checks new workloads was changed: webhooks and policies of admission (each other content is told, of a patch what the server has answered), the level of Pod Security of a namespace (`privileged`, or no label any more: each of the two) |
| `api_service_changed`, `network_policy_changed`, `network_policy_deleted` | DET-212 | which server answers for a part of the API; the policies that keep pods apart, also those of Calico, Cilium and others: one more can let in what the others keep out. Each other content is told, and is in the audit log (`AuditId`). Where another API server answers for a group, as that of Calico does for `projectcalico.org`, this log has no content of it: look for the request of that server for `crd.projectcalico.org` right after it |
| `csr_approved` | DET-213 | a client certificate was approved (`signer`; `requester`: who asked for it; `cert_user`, `cert_groups`: the login that it is good for), as the server has it, whatever the client sent. `cert_user` = `(not read)`: the answer of the server is not in the log |
| `events_deleted`, `audit_log_cut`, `audit_log_gone`, `audit_log_late` | DET-214 | the events of a namespace were deleted; the audit log itself (`file`) was changed: it was emptied (also when it is as long as before), is shorter than the server has written it or, for some seconds now, longer, has a gap or something in front of a line (a full disk or a power cut can do that too), or two who have it open to write are at different places in it; its name is gone, or belongs to another file while the server writes into this one; the server deletes its old files before they were read. All of it is read on. A request can be told twice when somebody has touched the log |
| `token_elsewhere` | DET-215 | the token of a pod was used from another address than before (`first_ip`). `moved` = `yes`: from now on this counts as the address of the pod, for the old one was not used for an hour |
| `account_created` | DET-217 | a service account was made |
| `data_deleted`, `snapshot_deleted` | DET-218 | a namespace with all that is in it, a volume or a claim to one, the definition of a kind (CustomResourceDefinition) with all objects of this kind; the snapshot of a volume, or of several at once |
| `token_review`, `proxy` of pods and services; `oversize`, `not_logged` beside the sign of a role, a binding, a certificate or a session | none | facts for the search |

`not_logged`: a patch whose end is not in the log two minutes after its beginning (`code` = 0). Before Kubernetes 1.37, and later when the YAML begins with a brace, the server cannot write down a patch in YAML, as a
server-side apply sends it, and says nothing at all about how it ended. A patch that still runs when the watcher is stopped is told in the same way.

`EVENT.Kubernetes` has `Signs`, `Verb`, `ApiGroup` (two groups can have kinds of the same name; not there for the core group: pods, secrets), `Resource`, `Subresource`, `Namespace`, `Object`, `Path`, `User`, `Groups`, `As`,
`AsGroups`, `SourceIp`, `ForwardedFor` (what the client says), `Code`, `Decision` (`allow`, `forbid`),
`Outcome` (below), `AuditId`, `Received`, `CredentialId`, `TokenPod`, `TokenNode`, `UserAgent` (what the client says), and what belongs to a sign: `Command`, `To`, `Images`, `HostPaths`, `Capabilities`, `Grants`,
`Role`, `Subjects`, `Signer`, `Requester`, `Granted` (`yes`, `no`), `Right`, `CertificateUser`, `CertificateGroups`, `IssuedCredentialId`, `Refused` (at least so many), `Distinct`, `Kinds`, `FirstSourceIp`, `Moved`, `DryRun`, `ServiceAccounts`, `Secrets`,
`Selector` (which objects a deletion of many was for: `labelSelector`, `fieldSelector`, `limit`; without it all of the namespace, or of the cluster when there is no `Namespace`),
`Objects`, `Burst`, `File`. No text of a secret or token is read. A session or a watch is told when it begins.

- A request that was refused has the same signs, with its `Code`: it is a try. Not when `Outcome` stands beside a code of 400 or more. `done`: it was carried out, and only the answer could not be given in the form that the
  client asked for, which he can bring about. `unknown`: the server has failed or did not wait for the end; or it was to delete many objects, and some of them can be gone.
- `Command` of a workload is what its containers run, cut after 300 bytes. A password that somebody has written into it is in the record.
- Two values stand for what the log does not have: `As` = `(too long)`, a request in the name of somebody whom the server has cut out of a line that was too long, and `(copy of /PATH)` in `Images`, `HostPaths`, `Command`,
  `ServiceAccounts` and `Secrets`, a JSON patch that takes the value from another place of the object.
- `ServiceAccounts` and `Secrets` say what a workload gets: the accounts whose token it has, and the secrets it can read. They stand in records that are told for another reason. An ordinary pod is not told for them.
- `DryRun` = `yes`: a deletion that was only tried (`--dry-run=server`), and nothing is gone. `unknown`: the URI says `dryRun`, and the log has no content that could say otherwise. A deletion of secrets that `kubectl` only
  tried has no `DryRun` and looks like a real one: its option is in the content, which is never logged for secrets.
- The same request of the same login is told once a day. For a person the name of the object counts too. The cluster itself (service accounts, nodes, controllers) does the same to hundreds of objects: there the names of
  sessions, proxies, tokens, accounts, certificates, network policies and deletions count, and the commands and directories of workloads and volumes, for the first ten a day when all the rest is the same (login, network, signs,
  kind, namespace; of a session also the command). One more record has `Objects` = 11: from then on the others are not told. Namespaces, and the account `default` that each new one gets, are counted for the whole cluster. The head of `kube.rs` says more.
- `Burst` = 100: so many different requests of one sort (signs, whether it was done, kind of object, in whose name) came from one login and network within ten minutes; `Burst` = 1000: so many of all sorts, from everywhere. The next ones of
  this sort are only counted (`held_back`, below). The first of another sort is told all the same.
- What the watcher says of this log itself (EventID 142): `INFO kube audit=FILE from=end`, `begin` or `saved` (the place where it stopped the last time); `WARN kube audit=FILE from=earlier` (the end of what was read then is not there any more, as after a power cut or a crash of the kernel; or somebody has cut it
  out, and then there is an `audit_log_cut` too: it goes on some seconds before that, and tells some requests twice); `WARN kube audit=FILE from=lost` (none of its last eight places is there: the file was deleted or packed); `WARN kube audit is off` or `is not there`; `WARN kube audit: the place in the log is not kept in FILE: ERROR` (after its next start it can tell some requests twice, or not know those that were made meanwhile); and once a minute, when there is something to say, `WARN kube audit lines too_long=N not_understood=N held_back=N`: lines of more than 1 MiB, which are told
  without their content, lines that are no records of the API server (`audit_log_cut` too, when others were), and requests that were only counted.
- Each API server has its own log. In a cluster with several of them, search the records of all nodes of the control plane together. One of them alone can take a pod for a stranger (DET-215), or the controllers for somebody who
  empties a namespace (DET-206, DET-218), because it did not see what came before.
- Compare `TokenNode` with `SourceIp`: the first is the node of the pod. Where the network hides the addresses of pods (flannel, and so k3s, for what goes to a node), all pods of a node have the address of the node. A token
  that is used in another pod of the same node then looks as before.

## DNS queries (DNS watcher)
Audit records the address a process sends to, not the content of the packet, so the name asked for is not in any
audit record. `auditd-modular-dnswatch` (its own service) reads the DNS packets of every interface, loopback
included, from a packet socket ([packet(7)](https://man7.org/linux/man-pages/man7/packet.7.html)) with a kernel
filter that passes only port 53 ([Linux Socket Filtering](https://www.kernel.org/doc/html/latest/networking/filter.html)),
and writes one `USER` record per query when the answer arrives, EventID 22:

```
auditd-modular-dnswatch QUERY pid=4242 ppid=4100 uid=1000 type=A status=NOERROR answers=2 server=127.0.0.53 sport=40312 latency_ms=12 owner=found name="example.com" results="192.0.2.7;192.0.2.8;" comm="curl" exe="/usr/bin/curl" cmdline=..
```

| Field | Meaning |
| :--- | :--- |
| `pid`, `ppid`, `uid`, `exe`, `comm`, `cmdline` | the process that sent the query (see `owner`); `pid=-1` when it was not found. `exe` and `cmdline` hold at most 1024 bytes (a longer value is cut and ends with `...`): the kernel cuts the text of a `USER` record at 8560 characters (`AUDIT_MESSAGE_TEXT_MAX`, linux/audit.h), and they come last, after `name` and `results` |
| `type` | the question type (`A`, `AAAA`, `CNAME`, `MX`, `TXT`, `PTR`, `SRV`, `HTTPS`, ... or `TYPEn`) |
| `status` | the answer code (`NOERROR`, `NXDOMAIN`, `SERVFAIL`, `REFUSED`, ...; [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035) 4.1.1), or `TIMEOUT` when no answer came within 3 s, before the same socket sent another query with the same number, or before the watcher was stopped, or `MALFORMED`: a packet to port 53 that is not a DNS query the watcher can read (no question, a label longer than 63 bytes, cut short); `type` is then `TYPE0` and `name` the first 64 bytes after the header. Data can leave in any packet to port 53, so these are recorded, not dropped |
| `answers`, `results` | the number of answer records; the `A` and `AAAA` addresses and `CNAME` targets among them, each followed by `;` |
| `server`, `sport`, `latency_ms` | the server the query went to, the source port of the query, the time between the packets of the query and of its answer (of a `TIMEOUT`: the time waited) |
| `name` | the name asked for (first question) |

Values a remote server or a process controls (`exe`, `comm`, `name`, `results`, `cmdline`) are quoted, or written
in hex when they hold a space, a quote or a non-printable byte, as audit writes untrusted text.

**The sending process.** `owner` says how it was found:

| `owner` | How | Exact |
| :--- | :--- | :--- |
| `audit` | the `connect`/`sendto`/`sendmsg`/`sendmmsg` record of module 50 (key `tactic_c2_network_out`) for the same socket: the watcher reads the audit trail as it is written (the audit multicast group, `CAP_AUDIT_READ`) and, for a send to port 53, reads the socket of descriptor `a0` of that process while it is open (the trail is read when a query was seen); the socket that sent the packet is looked up by its addresses and ports in the kernel's socket table ([sock_diag(7)](https://man7.org/linux/man-pages/man7/sock_diag.7.html)); the two have the same inode | yes (socket inode) |
| `found` | as `audit`, but without its audit record (a sender in the rules' never list, io_uring): the process that holds `socket:[inode]` in `/proc/PID/fd` ([proc_pid_fd(5)](https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html)). Looked for after 3 ms, or 1 ms when the answer is there, among the last senders found so and the 16 newest processes of the socket's user, after 20 ms among all; one search for all queries that wait, at most a fifth of a processor | yes |
| `audit-near` | the socket closed before either way could read it; the one process that sent to that server within 0.5 s (audit record) | inferred |
| `audit-ambiguous` | as `audit-near`, but more than one process sent to that server then: the nearest in time | no: a guess |
| `gone` | not found (module 50 not loaded, or its record lost; a sender without an audit record that closed its socket within 1 to 3 ms) | — |

Lab (installed service; `getent`, `python3`, `curl` and `dig` started 5 at a time, to the network server and to
the local resolver): 147 queries, 146 named the right program, 141 of them exactly (`audit` or `found`), 4
`audit-ambiguous` were right by time, one `gone`; after the changes of the next paragraph (cost), 80 of 80 right,
66 exactly. An IPv6 socket that sends to an IPv4 server (`::ffff:a.b.c.d`) is found the same way. A program that sends a query and closes the socket within a few
milliseconds (a cached answer of a local resolver) is found through module 50 only; without module 50 those
have `owner=gone`, and a trusted program of the network filter ([network.md](network.md)) has no audit record.

**Local resolver.** A query sent to a local caching resolver (systemd-resolved at `127.0.0.53`) is recorded with
the program that asked. The resolver's own queries to the upstream server (it forwarding a query it was asked, or
refreshing its cache) are not recorded: their process would always be the resolver (`--keep-resolver` records
them too). The resolver is a process of the system user `systemd-resolve` (passwd(5); its unit runs it as that user)
running `/usr/lib/systemd/systemd-resolved`, or a process of that user whose program was not read: the program alone
is not enough, as any user can start that file (with `LD_PRELOAD`) and send queries from it. A host without that
user leaves no query out. A name the resolver answers from its cache is still recorded, as it sends an answer packet.

**DNS over TCP (port 53).** The same two kernel filters pass TCP packets to or from port 53 as well (the ports are at the same
place in a TCP and a UDP header), and the watcher reads the message after the two-byte length of RFC 1035 section 4.2.2
(RFC 1035 https://www.rfc-editor.org/rfc/rfc1035). A segment without data (SYN, ACK, FIN) is dropped in user space. The socket is
found with sock_diag for TCP (`tcp_diag_dump_one`, whose lookup takes the addresses the other way round than UDP's) and the
process as for UDP; the record has `proto=tcp` (`proto=udp` for the others). Read: a query that is whole in one segment (the length
and the message together, as resolver libraries, `dig` and `systemd-resolved` send it), and the first part of an answer (name, type,
status and the records that fit in the first segment). Not read: a query whose length and message go in separate segments,
and the answers beyond the first segment (the result list may then be short).
Lab: test 84, two queries on one connection, with the process; no change in loopback TCP throughput with the filter on
(6 s runs at 140 000 packets a second: 193-207 MB/s with the watcher, 185-192 without; the difference is noise).

**Not seen:** DNS over TLS (853) or HTTPS (DoH: encrypted, port 443; the connection is DET-092 / DET-093 in EventID 3),
DNS on a port other than 53, names resolved without a packet (`/etc/hosts`, `nscd`, systemd-resolved asked over
D-Bus or Varlink: `resolvectl query`). A query on IPv6 with extension headers, or an IPv4 fragment, is not seen.

**Cost** (lab, 2 vCPU): two kernel filters keep the watcher away from what it does not need: the packet filter passes
only the copy of a query that is sent and of an answer that is received (on loopback each packet is seen twice), and
the audit-trail filter passes only the module 50 send record and the port 53 address record, so the host's other
audit records do not reach it (the kernel still makes one copy of each record for its group, some 3 µs). No measurable CPU
without queries, also while the host runs 85 programs a second. A query with its answer costs 420 µs of CPU (1 530 µs before
2026-12-23; a test program that opens a socket for each query), a TCP connection to another port 20 µs (37 µs before):
its records are read when a query needs them, otherwise at most 50 times a second, so that the kernel's buffer does not
overflow. Each query also gives the audit record of its send (module 50) and the `USER` record.

**Volume and limits.** At most 200 records a second, counted when the query is seen; the rest (the resolver's own are not told apart from
others there), and packets the kernel dropped (queue 8 MiB), are
counted in `ALERT dropped=N` (EventID 142) at most every 10 s. At most 10 000 queries wait for an answer. The
watcher writes `INFO started` and `INFO stopping ... queries=N socket_open=N found=N resolver_skipped=N` (142); only these go
to the journal too, queries go to the audit trail only (`--print` also prints them, when it is run by hand). Its rights:
`CAP_NET_RAW` (packet socket), `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH` (`/proc/PID/fd` and `exe` of other users'
processes; the `fd` directory is mode 0500 of its owner), `CAP_AUDIT_READ`
(audit trail) and `CAP_AUDIT_WRITE` (its records); it runs as the Laurel user. Install: `deploy.sh --dnswatch`
(part of `--all`).
## Terminal input (TTY audit and shell watcher)
`deploy.sh --tty-audit USERS` turns on two sources, both EventID 134 with `EVENT.Terminal`:
- **TTY audit** (`pam_tty_audit`, kernel): every key typed by those users, in any program, but written late (below).
- **Shell watcher** (`auditd-modular-shellwatch`): each line of an interactive bash, as soon as Enter is pressed,
  so a session left open is seen too (section "Shell watcher").

With TTY auditing on (`deploy.sh --tty-audit`: `pam_tty_audit`, off by default), the kernel records what is typed on
a terminal by the users it is on for, and writes it as a `TTY` record ([pam_tty_audit(8)](https://man7.org/linux/man-pages/man8/pam_tty_audit.8.html)).
Laurel keeps the record as `"TTY":[{"pid":..,"ses":..,"comm":"bash","data":" echo x%0did%0d",...}]` (lab: `%XX` for
bytes outside printable ASCII and for `%` and `+`; `%0d` is Enter, `%7f` Backspace). The event is EventID 134, and the
enricher adds `EVENT.Terminal`:

```json
"EVENT":{"EventID":134,"EventName":"TerminalInput","DET":["DET-094","DET-079","DET-095","DET-096"],"MITRE":["T1690","T1070.003"],
 "Terminal":{"Program":"bash","ProcessId":59811,"Session":1,"User":"root","LoginUser":"alice",
  "Lines":[" wget http://192.0.2.20/x","unset HISTFILE","history -c","exit"],
  "HistoryEvasion":[{"Pattern":"leading_space","Line":" wget http://192.0.2.20/x","DET":"DET-095","MITRE":["T1690"]},
                    {"Pattern":"unset_histfile","Line":"unset HISTFILE","DET":"DET-095","MITRE":["T1690"]},
                    {"Pattern":"history_clear","Line":"history -c","DET":"DET-096","MITRE":["T1070.003"]}]}}
```

| Field | Meaning |
| :--- | :--- |
| `Source` | `tty_audit` (a `TTY` record) or `shellwatch` (the shell watcher's line) |
| `Program`, `ProcessId`, `Session`, `User`, `LoginUser` | `comm`, `pid`, `ses`, `UID`, `AUID` of the first `TTY` record (the program that read the input); for the shell watcher `comm`, `pid`, `ses`, `user`, `login_user` of its record |
| `Terminal`, `Exe` | shell watcher only: the shell's terminal (`pts/0`) and program file |
| `Lines` | shell watcher: the line bash ran (pasted text with newlines: one entry per line). TTY audit: the lines typed, after the editing keys: Backspace and `^H` remove a character, `^U` the line, `^W` a word, `^C` drops the line (not run); Enter ends a line; the last line may be unfinished. Tab (completion) stays as `\t` |
| `EditedLines` | positions in `Lines` of lines where arrow, Home/End or other control keys were used: the cursor moved or a history line was recalled, so the text may differ from what ran. Absent when none |
| `HistoryEvasion` | one entry per pattern found in a line (below); only when `Program` is a shell (`bash`, `sh`, `dash`, `zsh`, `ksh`, `mksh`, `fish`, ...). Absent when none |

Patterns (`rust/src/bin/enrich/tty.rs`). DET-095, T1690 Prevent Command History Logging:

| Pattern | Matches |
| :--- | :--- |
| `leading_space` | the line starts with a space: not saved when bash's `HISTCONTROL` has `ignorespace` or `ignoreboth` (Ubuntu's default `.bashrc`) or zsh has `HIST_IGNORE_SPACE` |
| `unset_histfile` | `unset HISTFILE` |
| `histfile_set` | `HISTFILE=...` (any value, `export`/`declare -x`/`typeset` too) |
| `histsize_zero` | `HISTSIZE=0`, `HISTFILESIZE=0` |
| `histcontrol_set` | `HISTCONTROL=...`, `HISTIGNORE=...` |
| `history_off` | `set +o history`, `shopt -uo history` |
| `kill_shell` | `kill -9 $$` (and `-KILL`, `-s KILL`, `$BASHPID`): the shell ends without saving its history |
| `shell_without_history` | `bash +o history`, `fish --private` / `-P` |
| `zsh_history_option` | `setopt HIST_IGNORE_SPACE` (any case, underscores optional), `fc -p` |
| `tool_history_off` | `MYSQL_HISTFILE=`, `PSQL_HISTORY=`, `NODE_REPL_HISTORY=`, `REDISCLI_HISTFILE=`, `LESSHISTFILE=`, `PYTHON_HISTORY=` |

DET-096, T1070.003 Clear Command History:

| Pattern | Matches |
| :--- | :--- |
| `history_clear` | `history -c` |
| `history_delete` | `history -d N` |
| `history_file_wipe` | a history file (`.bash_history`, `.zsh_history`, `.python_history`, `.mysql_history`, `.psql_history`, `.node_repl_history`, `.rediscli_history`, `.lesshst`, `fish_history`, `$HISTFILE`) named with `rm`, `shred`, `truncate`, `unlink`, `ln`, a `>` redirection into it, or `cp`/`mv`/`dd` from `/dev/null` |

When the record is written: the kernel buffers the input of each process and writes it when the buffer is full
(4 096 bytes), when the terminal switches between line mode and character mode, or when the process ends
(`drivers/tty/tty_audit.c`). bash and zsh read in character mode the whole session, so their input usually arrives in
one record when the shell exits (lab: one record at `exit`, in the `exit_group` event of the shell, which is then 134
instead of 5 and keeps DET-079 of its key `process_end`). Input typed with echo off (password prompts) is not recorded unless `log_passwd` is set; other input
is, including secrets typed on a command line. Programs other than shells (editors, `mysql`, `python`) are recorded too:
their keys are in `Lines`, without patterns.

Limits: a pattern is a label on text, never the only thing that finds these techniques: a variable
(`h=history; $h -c`), a command built at run time, an alias or a function hides it. What the shell really did with its
history is EventID 155 (section "Shell history"). A root user can turn TTY auditing off for a process (`AUDIT_TTY_SET`): that is a
`CONFIG_CHANGE op=tty_set new-enabled=0` record (EventID 16, DET-078), and the PAM files are watched (DET-019).

## Shell watcher
TTY auditing writes the input of bash and zsh late: they read in character mode, and the kernel writes that input
when its 4 096-byte buffer is full or the shell exits ([tty_audit.c](https://github.com/torvalds/linux/blob/master/drivers/tty/tty_audit.c)),
so a session left open shows nothing. `auditd-modular-shellwatch` (its own service, installed with
`deploy.sh --history`, part of `--all`; the lines of the users of `--tty-audit`) puts a kernel return probe on bash's `readline()`, the function that returns each line
typed ([readline(3)](https://man7.org/linux/man-pages/man3/readline.3.html)), through tracefs alone
([uprobetracer](https://docs.kernel.org/trace/uprobetracer.html): no eBPF program, nothing compiled on the host),
in a trace buffer of its own (an ftrace instance `auditd-modular-shellwatch`, group `auditd_modular_shellwatch`;
removed when it stops). For each line of a user in its list it writes, within milliseconds:

```
auditd-modular-shellwatch LINE pid=75383 ppid=75381 uid=0 auid=1000 ses=1 tty=pts/0 user="root" login_user="alice" comm="bash" exe="/usr/bin/bash" line=20756E736574204849535446494C45
```

`line`, and the other values a user controls (`comm`, `exe`, `user`, `login_user`), are written as audit writes
untrusted text: `"text"` when it is printable without a space, else hex (here ` unset HISTFILE`). The line is what
bash got from readline: editing keys applied, a leading space kept. The enricher makes it EventID 134, DET-094, with
`EVENT.Terminal` and the same patterns (DET-095, DET-096). With both sources on, a line is reported twice: now by
the watcher, and when the session ends by TTY auditing (`Source` tells them apart).

Users: `--users` (from `--tty-audit USERS`, the same patterns as `pam_tty_audit`), matched with the user the shell
runs as. Own state (EventID 142): `INFO started version=.. users=.. probes=/usr/bin/bash`, `INFO stopping lines=N`,
`WARN not probed ...` / `WARN not started ...`, `ALERT dropped=N` (more than 200 lines a second, or lines the trace
buffer lost). It runs as root (tracefs is root's) with only `CAP_SYS_PTRACE` (`/proc/PID/exe` of other users'
shells), `CAP_DAC_READ_SEARCH` (history files in homes closed to others, read only) and `CAP_AUDIT_WRITE`. Without
`--tty-audit` the list of users is empty: no typed line is recorded.

A bash that is not `/usr/bin/bash` (a renamed copy, one deleted after its start, the bash of a container) is probed too, whatever its
name: its program has bash's functions. The kernel tells which programs start with a terminal or get one (instance
`auditd-modular-shellwatch-tty`), and their files are looked at within a second; without that probe, all processes every second.

Not seen by the watcher (TTY auditing still has them, late): shells other than bash (zsh, fish, ksh), a bash without its
symbol table (static and stripped), `bash --noediting` (it does not call readline; its history is still followed), and
programs other than shells. For those, TTY auditing writes the input when the program exits: lab, `dash -i` reading
in line mode, nothing while it was open, one `TTY` record at `exit`. A bash replaced by an update is probed again
within 30 s. Stopping the service is a `SERVICE_STOP` (EventID 4); removing its probe from tracefs needs root.

## Shell history
Two sources tell of every change of a shell's history, whatever command, program or system call made it.

**What a bash does with its list** (`deploy.sh --history`, the shell watcher; every user, `--tty-audit` or not). The functions
bash calls are watched, not the text of a command, so `h=history; $h -c`, an alias or `eval` make no difference:

```
auditd-modular-shellwatch HISTORY action=not_saved lines=12 end=killed pid=75383 ppid=75381 uid=0 auid=1000 ses=1 tty=pts/0 user="root" login_user="alice" comm="bash" exe="/usr/bin/bash"
```

**What a history file lost** (same watcher): `.bash_history`, `.zsh_history`, `.python_history`, `.mysql_history` and
`.psql_history` of root and of every account with a login shell are looked at every two seconds; after a change the lines are
compared with those before (kept in memory as hashes; no text is ever written):

```
auditd-modular-shellwatch HISTORY_FILE action=lines_removed removed=3 left=120 added=0 user="alice" file="/home/alice/.bash_history"
```

Both are EventID 155 with `EVENT.History`; for a file, `EVENT.ChangedBy` names the process that changed it, from the audit event
of the same file (key `tactic_evasion_history`, DET-060):

```json
"EVENT":{"EventID":155,"EventName":"ShellHistoryChange","DET":["DET-096"],"MITRE":["T1070.003"],
 "History":{"Action":"LinesRemoved","File":"/home/alice/.bash_history","User":"alice","Removed":3,"Left":120,"Added":0},
 "ChangedBy":{"ProcessId":4242,"Image":"/usr/bin/python3.14","User":"alice","LoginUser":"alice","Session":3,
  "CommandLine":"python3 x.py","Action":"OpenedForWriting","Event":"1797000000.123:4567"}}
```

| `Action` | DET | Meaning |
| :--- | :--- | :--- |
| `NotKept` | DET-095 | a line was run and not added to the list. `Reason`: `Filter` (a leading space, `HISTCONTROL`, `HISTIGNORE`), `HistoryOff` (`set +o history` in any form). A repetition of the entry before it is not reported (`ignoredups`: nothing is lost). `Line` only for the users of `--tty-audit` |
| `NotSaved` | DET-095 | a shell ended and its `Lines` new entries were not written. `Reason`: `Exit` (`HISTFILE` unset, history off), `Killed` (`kill -9 $$`, a killed session) |
| `SavedElsewhere` | DET-095 | they were written to `File` (`/dev/null`, ...), not to the user's `.bash_history` |
| `Linked` | DET-095 | the history file is now a symbolic link to `Target`; also told at each start of the watcher |
| `Cleared` | DET-096 | the list was emptied (`history -c`), at most once in ten minutes for a shell. Not reported when the file is read again right after it and has every entry (`PROMPT_COMMAND='history -a; history -c; history -r'`) |
| `EntryDeleted` | DET-096 | entries were deleted from the list; `Calls` = how many times |
| `Emptied`, `FileDeleted`, `Replaced` | DET-096 | the file has no lines, is gone, or is no regular file any more (also: larger than what is compared, 8 MiB a file and 500 000 lines a user) |
| `LinesRemoved` | DET-096 | lines are missing or changed; `Removed`, `Left`, `Added` count them |
| `LinesInserted` | DET-096 | nothing is missing, but new lines are not at the end |

Not reported for a file: lines added at the end, and the oldest lines cut off while at least 500 stay (what `HISTFILESIZE` does).

**Every write to a history file** (rules, DET-060; modules 26 and 32): `EVENT.History` = `Action`, `File`, `Program`.

| `Action` | Meaning |
| :--- | :--- |
| `Saved` | the program that owns the file saved it: no DET, and left out of the log (`builtin-history-saved`). bash: the file opened with exactly `O_WRONLY\|O_APPEND`, or made with mode 0600; a redirection typed in a bash has `O_CREAT` and mode 0666. less, python, mysql, psql, node, redis-cli, zsh, fish: the installed program and its own file only, and python and node only without a script or `-c` |
| `Rewritten` | bash put its own new copy in place (`history -w`, `HISTFILESIZE`), or another owner did: no DET; the watcher tells what it lost |
| `Emptied`, `Appended`, `OpenedForWriting`, `Deleted`, `Renamed`, `Linked`, `AttributesChanged` | by any other program, or by a command of the shell |

Limits:
- Shells other than bash: only their file (zsh), or only the writes to it (fish); dash keeps no history.
- `HISTFILE=/another/file` set by the administrator is `SavedElsewhere` at each session: leave it out in the config file.
- In a bash that was open before the watcher started, a first line kept out by `HISTIGNORE` counts as a repetition (one after a
  space does not).
- A change undone within two seconds, and changes while the watcher is stopped, are not compared; the writes are still recorded.
- A shell that ends within about a millisecond of its start is `Killed` also when it called `exit`: the probe on that call listens to the
  shells that are known (each script calls it too).
- The files are those of the accounts of `/etc/passwd`; a user of a directory service has the first source only.
- A shell with a mount namespace of its own can have another directory over its home: its file is then not the one compared
  (the mount is DET-012, the namespace DET-011).
- Lines are read from the trace buffer as text: a line with a newline and a forged trace line inside could mislead the watcher.
  The line itself is recorded for the users of `--tty-audit`.

## Cost
An event costs the enricher 18 µs of one core on the lab host (five log files as Laurel wrote them, 2026-12-23), so about 5 % of a core at
3 000 events/s. A program start takes some 40 µs, a connection to another host 44 µs, the end of a process or a deleted file 6 µs; the
table is in [performance](performance.md#processor-time-of-the-enricher-per-event). While no event comes it does nothing.

## Limits
- `EVENT` exists only in the enricher's log. A host without the enricher has no EventID.
- Where a key belongs to several DETs that differ only by path (for example `tactic_persistence_systemd`, DET-015
  and DET-033), all of them are listed; the path is in the event's `PATH` records.
- 5 misses processes whose last thread ends with the raw `exit` system call ("terminates only the calling
  thread", _exit(2); not audited, it fires for every thread). Killed processes are reported only while the process
  watcher runs (see "Killed processes" for what it cannot see).
- Flag decoding uses the generic Linux values (`asm-generic/fcntl.h`, `linux/stat.h`), the same values the rules use
  (`a2&=0x400000`). They match x86_64 and i386, where this project is tested.

## SIEM examples
- All process starts: `EVENT.EventID = 1`.
- Process lifetime: join `EVENT.EventID = 5` on `SYSCALL.PID.EVENT_ID` with the `ID` of the `EventID = 1` event;
  the end time is the 5 event's time, the exit status `SYSCALL.ARGV[0]`.
- Persistence file writes: `EVENT.EventID = 11 AND EVENT.DET IN ("DET-015", "DET-016", ...)`.
- Unclassified events, to extend this table: `EVENT.EventID = 0`, grouped by record type.
- Commands kept out of the shell history or history cleared: `EVENT.EventID = 155` (what the shell did, what a file lost and
  who changed it), and `EVENT.DET IN ("DET-095", "DET-096")` for the labels on typed text as well; what was
  typed: `EVENT.Terminal.Lines` of `EVENT.EventID = 134`.

- Attacks found by correlation: `EVENT.Burst.Type` (counts), `EVENT.Download`, `EVENT.Mining`, `EVENT.Sudo`, `EVENT.SshAgent`.
- Reverse and bind shells: `EVENT.EventID = 150`, joined with the 1 event of the same `pid`.

## Keeping code and document in step
`rust/tables.json` holds these tables as data (built into `auditd-modular-enrich`). `tests/event-ids/check.py`
reads this file and the registry and fails if any table here differs from the code, if a DET's MITRE list differs
from the registry, or if the binary classifies a described case differently (`auditd-modular-enrich --classify`).
Change this file first, then `rust/tables.json`, then rebuild (`sh scripts/build.sh`) and run the check.

## Sources
- Sysmon event IDs and names: [Sysmon (Microsoft Learn)](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon).
- TTY audit: [pam_tty_audit(8)](https://man7.org/linux/man-pages/man8/pam_tty_audit.8.html), [drivers/tty/tty_audit.c](https://github.com/torvalds/linux/blob/master/drivers/tty/tty_audit.c) (when the input is written), [kernel/audit.c](https://github.com/torvalds/linux/blob/master/kernel/audit.c) (`op=tty_set`); history: [bash(1)](https://man7.org/linux/man-pages/man1/bash.1.html), [zsh options](https://zsh.sourceforge.io/Doc/Release/Options.html), [fish(1)](https://fishshell.com/docs/current/cmds/fish.html).
- Audit record types (`CONFIG_CHANGE`, `NETFILTER_CFG`, `ANOM_ABEND`, `BPF`, ...): [linux/audit.h](https://github.com/torvalds/linux/blob/master/include/uapi/linux/audit.h).
- DNS: [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035) (message format, name compression), [RFC 3596](https://www.rfc-editor.org/rfc/rfc3596) (`AAAA`), [packet(7)](https://man7.org/linux/man-pages/man7/packet.7.html), [sock_diag(7)](https://man7.org/linux/man-pages/man7/sock_diag.7.html), [proc_pid_fd(5)](https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html), [netlink(7)](https://man7.org/linux/man-pages/man7/netlink.7.html) (audit multicast group), [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html) (`CAP_AUDIT_READ`, `CAP_NET_RAW`).
- Process events connector: [linux/cn_proc.h](https://github.com/torvalds/linux/blob/master/include/uapi/linux/cn_proc.h), [kernel/cn_proc.c](https://github.com/torvalds/linux/blob/master/drivers/connector/cn_proc.c); exit status: [wait(2)](https://man7.org/linux/man-pages/man2/wait.2.html).
- Process end: [exit_group(2)](https://man7.org/linux/man-pages/man2/exit_group.2.html), [_exit(2)](https://man7.org/linux/man-pages/man2/_exit.2.html), [signal(7)](https://man7.org/linux/man-pages/man7/signal.7.html).
- Open flags: [open(2)](https://man7.org/linux/man-pages/man2/open.2.html), values in [asm-generic/fcntl.h](https://github.com/torvalds/linux/blob/master/include/uapi/asm-generic/fcntl.h).
- File types: [mknod(2)](https://man7.org/linux/man-pages/man2/mknod.2.html), [inode(7)](https://man7.org/linux/man-pages/man7/inode.7.html), values in [linux/stat.h](https://github.com/torvalds/linux/blob/master/include/uapi/linux/stat.h).
- Laurel's event layout (record order, `SYSCALL.SYSCALL`, `SYSCALL.ARGV`, `key`): lab-observed with Laurel 0.8.2.
- DET and MITRE: [detection-registry.md](detection-registry.md).
