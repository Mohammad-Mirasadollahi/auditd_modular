# Roadmap: exfiltration, open and stealthy

What is planned to detect data leaving a Linux host: every exfiltration technique of
[ATT&CK TA0010](https://attack.mitre.org/tactics/TA0010/) (v20.1), and the ways to do it without being noticed. **Phase 1 is
built** (DET-132 to DET-134); of the rest only what the column "Today" names. What is covered now is in
[attack-coverage.md](attack-coverage.md); general plans are in [roadmap.md](roadmap.md).

- [The rule](#the-rule)
- [Where we are: measured](#where-we-are-measured)
- [Methods: open](#methods-open)
- [Methods: stealthy](#methods-stealthy)
- [What to build](#what-to-build)
- [Order of work](#order-of-work)
- [What a host sensor cannot see](#what-a-host-sensor-cannot-see)
- [Sources](#sources)

## The rule
No item may depend on a command. `curl`, `rclone`, `scp` or `tar` can be renamed, replaced by ten lines of code, or not used at
all. Every item answers one or more of these questions, which no tool can avoid:

1. **Collected**: which process read data worth stealing, or gathered many files into one?
2. **Moved**: how many bytes left, from which process, to where, over which protocol?
3. **Linked**: did the bytes come from the process that read the data, or from one it handed the data to?

Names (of a program, a domain, a cloud service) are labels on such an event, never the reason for it. Each item is tested with
a tool of our own, a renamed copy of the usual tool, and an ordinary use that must stay silent.

## Where we are: measured
Before phase 1 the pipeline recorded that a connection was **opened**, not how much was **sent**. Lab test on kernel 7.0 (2026-12-22): one process
per way, about 1 MB each over loopback; beside it, a sum kept in the kernel by the tracepoint `sock:sock_send_length`.

| Way of sending | Pipeline before phase 1 | Sum in the kernel |
| :--- | :--- | :--- |
| TCP, `send` | connection only (EventID 3) | 1 000 000 bytes |
| TCP, `write` | connection only | 1 000 000 bytes |
| TCP, `sendfile` | connection only | 1 000 000 bytes |
| TCP, `splice` | connection only | 1 000 000 bytes |
| TCP Fast Open | first `sendto` only | 1 000 000 bytes |
| UDP, connected | one `connect` for 1 000 datagrams | 1 000 000 bytes (only with the filter `ret > 0`: a failed send counts as a negative number) |
| ICMP echo from a datagram socket | one event for 1 000 packets, protocol not told | 1 000 000 bytes, protocol 1 |
| Unix socket pair (hand-over to another process) | **nothing** | 1 000 000 bytes |
| `AF_VSOCK` (to the hypervisor), the attempt | **nothing** | no route on the lab: no byte sent |

The sum cost about 0.5 microseconds a send (300 000 sends of 100 bytes, three runs with and without). It is made in the kernel, so
it does not produce an event for each packet. This is the base of phase 1. The finished watcher counts all of these ways except the last two (the
Unix pair is a hand-over, X5), and io_uring, exactly (test 105). It needs more fields than this first sum and costs more: [performance.md](performance.md#byte-count-watcher-eventids-158-159).

Other gaps in today's rules that matter here:
- **DET-104 (DNS tunnel) counts within 60 seconds**: 14 long names a minute stay under its limit of 15, which is roughly 3 MB a day
  (calculated: about 147 bytes in a name of full length). Names shorter than 30 characters are not counted.
- **ICMP without root**: the raw socket rule (DET-031) needs `SOCK_RAW`; `SOCK_DGRAM` with `IPPROTO_ICMP` does not match it.
- **io_uring by a service**: `io_uring_setup` is recorded only for processes of a login session (`auid` set).
- **The trusted list** leaves out connections of some system programs run by the system. Someone with root can start exactly those
  programs as a service and send data with them.
- **Inbound connections** were looked at without a size. Since phase 1 the amount is recorded (EventID 158, `inbound`); nothing alerts on it yet (X15).

## Methods: open
"Items" are in [What to build](#what-to-build).

| Technique | How it is done on Linux | Today | Items |
| :--- | :--- | :--- | :--- |
| [T1041](https://attack.mitre.org/techniques/T1041/) Over the C2 channel | the shell or implant sends files through the connection it already has | the shell itself (DET-097), bytes (DET-132, DET-133) | X5 |
| [T1048](https://attack.mitre.org/techniques/T1048/) Over another protocol | a second connection, to another address | connection, bytes (DET-132, DET-133) | X5 |
| [T1048.001](https://attack.mitre.org/techniques/T1048/001/) Symmetric encryption | own cipher on a TCP or UDP socket | connection | X1, X5, X6 |
| [T1048.002](https://attack.mitre.org/techniques/T1048/002/) Asymmetric encryption | HTTPS, SSH/SFTP, FTPS, QUIC | connection, bytes (DET-132, DET-133) | X5 |
| [T1048.003](https://attack.mitre.org/techniques/T1048/003/) Not encrypted | FTP, HTTP, SMTP, DNS, ICMP, a plain socket | connection; fast DNS tunnels (DET-104) | X1, X7, X9 |
| [T1567](https://attack.mitre.org/techniques/T1567/) Web service | upload by an API over HTTPS | connection, DNS name | X1, X3, X13 |
| [T1567.001](https://attack.mitre.org/techniques/T1567/001/) Code repository | push, or a new public repository with stolen tokens ([Shai-Hulud](https://attack.mitre.org/software/S9008/)) | credential files read (DET-099) | X3, X5, X13 |
| [T1567.002](https://attack.mitre.org/techniques/T1567/002/) Cloud storage | sync tools (also [renamed](https://redcanary.com/blog/threat-detection/rclone-mega-extortion)), object storage API | connection, DNS name | X1, X3, X13 |
| [T1567.003](https://attack.mitre.org/techniques/T1567/003/) Text storage sites | one HTTPS request with the text | connection, DNS name | X5, X13 |
| [T1567.004](https://attack.mitre.org/techniques/T1567/004/) Webhook | one HTTPS request to a chat or automation service | connection, DNS name | X5, X13 |
| [T1020](https://attack.mitre.org/techniques/T1020/) Automated | a script or service collects and sends in a loop | its persistence (cron, units) | X4, X10 |
| [T1029](https://attack.mitre.org/techniques/T1029/) Scheduled | sent at night, or together with the backup | its persistence | X4, X10 |
| [T1030](https://attack.mitre.org/techniques/T1030/) Size limits | equal pieces below a threshold | nothing | X4, X10 |
| [T1011](https://attack.mitre.org/techniques/T1011/), [T1011.001](https://attack.mitre.org/techniques/T1011/001/) Other medium, Bluetooth | Wi-Fi, modem, Bluetooth instead of the watched network | nothing | X8, X16 |
| [T1052](https://attack.mitre.org/techniques/T1052/), [T1052.001](https://attack.mitre.org/techniques/T1052/001/) Physical medium, USB | copy to a disk that was just plugged in | mounts | X16 |
| [T1020.001](https://attack.mitre.org/techniques/T1020/001/) Traffic duplication | MITRE lists only network devices and IaaS; on Linux a `tc` mirror or an nftables `dup` does the same (inferred) | firewall changes, promiscuous mode (DET-110) | X11 |
| [T1537](https://attack.mitre.org/techniques/T1537/) Cloud account | a snapshot or bucket is shared inside the cloud | not on the host | cloud logs |

Before the sending, on every path: [T1005](https://attack.mitre.org/techniques/T1005/) local data,
[T1039](https://attack.mitre.org/techniques/T1039/) network share, [T1074](https://attack.mitre.org/techniques/T1074/) staging,
[T1119](https://attack.mitre.org/techniques/T1119/) automated collection, [T1560](https://attack.mitre.org/techniques/T1560/)
archive by utility, library or own code (X5, X6).

## Methods: stealthy
What an attacker does so that the rows above do *not* look unusual.

| # | Method | Why it is missed | What still shows it | Items |
| :--- | :--- | :--- | :--- | :--- |
| **Slow and small** | | | | |
| S1 | Low and slow: small pieces, long pauses, random delays ([T1030](https://attack.mitre.org/techniques/T1030/), [T1029](https://attack.mitre.org/techniques/T1029/)) | every limit per minute is respected | the sum over a day and a week, kept on disk | X4, X10 |
| S2 | Hidden in the busy hours or in the backup window | the total of the host looks normal | the sum per *program and destination*, not per host | X3, X4 |
| S3 | Many destinations, a little to each ([T1090.003](https://attack.mitre.org/techniques/T1090/003/)) | no destination stands out | the sum per *process and session* over all destinations | X4 |
| **Hidden in a protocol** | | | | |
| S4 | Slow DNS tunnel: few names, short names, several domains ([low throughput DNS](https://arxiv.org/abs/1709.08395)) | below DET-104 | different names under one domain that nobody asks twice, counted over 24 hours | X7 |
| S5 | DNS over HTTPS, TLS or QUIC ([RFC 8484](https://www.rfc-editor.org/rfc/rfc8484), [RFC 9250](https://www.rfc-editor.org/rfc/rfc9250), [evasive DoH](https://arxiv.org/abs/2512.20423)) | the question is encrypted | connections to addresses that no DNS answer on the host named; bytes by process | X7, X1 |
| S6 | ICMP payload, also a whole shell ([BPFDoor's icmpShell](https://www.rapid7.com/blog/post/tr-new-whitepaper-stealthy-bpfdoor-variants/), [VoidLink](https://research.checkpoint.com/2026/voidlink-the-cloud-native-malware-framework/)) | no port, no connection | ICMP bytes of a process: `ping` sends one small packet a second | X9 |
| S7 | Header fields: IP ID, TCP sequence numbers ([Murdoch and Lewis](https://www.cl.cam.ac.uk/~sjm217/papers/ih05coverttcp.pdf)) | the payload is empty or harmless | a program needs a raw or packet socket for it (DET-031 today) | X9 |
| S8 | Timing: the pause between packets is the message ([pattern survey](https://arxiv.org/abs/1406.2901)) | contents and size are normal | **not visible**; only the reading of the data is | X5 |
| S9 | Steganography in pictures, documents ([T1001.002](https://attack.mitre.org/techniques/T1001/002/), [T1027.003](https://attack.mitre.org/techniques/T1027/003/)) | the file sent is a valid picture | the process that wrote the picture had read the data | X5, X6 |
| S10 | Tunnel in another protocol ([T1572](https://attack.mitre.org/techniques/T1572/)): SSH forwarding, WebSocket, WireGuard, a TUN device, developer tunnels | one long connection to a known service | a new TUN or WireGuard interface; a long connection that sends more than it receives | X2, X11 |
| **By someone trusted** | | | | |
| S11 | Services everybody uses: cloud storage, Git, chat, domain fronting ([T1090.004](https://attack.mitre.org/techniques/T1090/004/)) | the destination is allowed | who sends, how much, for the first time | X3, X13 |
| S12 | A trusted program does the sending: started by root as a service, or with a library loaded into it | the trusted list leaves it out | volume counted for trusted programs too | X12 |
| S13 | A local daemon does the sending: mail server, syslog forwarder, DNS resolver, monitoring agent | the sender is the daemon | bytes over Unix sockets and loopback into the daemon, then out of it | X5, X12 |
| S14 | A socket handed over: `SCM_RIGHTS` ([unix(7)](https://man7.org/linux/man-pages/man7/unix.7.html)), [`pidfd_getfd`](https://man7.org/linux/man-pages/man2/pidfd_getfd.2.html), a shared SSH connection ([ssh(1)](https://man7.org/linux/man-pages/man1/ssh.1.html)) | the sender never opened a connection | the process that sends is not the one that connected | X14 |
| S15 | Reader and sender are different processes: a pipe, a file in `/dev/shm`, shared memory | no single process does both | the mark on the data follows pipes, sockets and files | X5 |
| **In another direction** | | | | |
| S16 | The data is *fetched*: SFTP or `cat` in an SSH session, a file put below the web root, a web shell, a listening port | there is no outbound connection at all | bytes sent on an **accepted** connection | X15 |
| S17 | Over an internal host first ([T1090.001](https://attack.mitre.org/techniques/T1090/001/), [T1074.002](https://attack.mitre.org/techniques/T1074/002/)), an NFS/SMB share, a FUSE file system | internal traffic is not suspicious; writing to a mount is no network call of the process | bytes to internal hosts too; bytes written to a network or FUSE mount | X3, X16 |
| S18 | Beside the IP network: `AF_VSOCK` ([vsock(7)](https://man7.org/linux/man-pages/man7/vsock.7.html)), Bluetooth, a volume shared with a container | network rules look at IPv4 and IPv6 | sends by address family | X8, X16 |
| **Below the sensors** | | | | |
| S19 | No system call per send: io_uring ([io_uring(7)](https://man7.org/linux/man-pages/man7/io_uring.7.html)) | audit records system calls | the kernel's sum is behind them all (test 105) | X1 |
| S20 | Reading without opening the file: raw disk, snapshot, a copy in a backup, a database query, memory | the watches are on the file | raw disk and memory reads are recorded today (EventIDs 9, 10); databases only by bytes | X2, X5 |
| S21 | Encrypted or encoded first ([T1560.003](https://attack.mitre.org/techniques/T1560/003/), [T1132](https://attack.mitre.org/techniques/T1132/)) | content inspection finds nothing | nothing here reads content: bytes and relations stay the same | X5, X6 |

## What to build
Limits are starting values and this project's choice. They are set after a week of the host's own numbers, not before.

### Phase 1: count the bytes (built)
`auditd-modular-flowwatch`; what it sees and what not: [registry](detection-registry.md#exfiltration-det-132-to-det-134).
- **X1 Bytes of each connection**: EventID 158 `NetworkFlow`, DET-132. Sums per thread and connection in the kernel
  ([histogram trigger](https://docs.kernel.org/trace/histogram.html) on `sock:sock_send_length`). The peer comes from the same event, or for datagrams from the
  call, not from the socket table, so a connection of milliseconds is counted as well. The tracepoint exists since Linux 6.3; the probes on it, and
  `sendfile`/`splice` through it, since 6.5 (kernel source). On older kernels `tcpi_bytes_acked` from
  [sock_diag(7)](https://man7.org/linux/man-pages/man7/sock_diag.7.html) gives TCP only, without connections shorter than one look.
- **X2 Large upload**: EventID 159, DET-133. 50 MB *more* sent to a host than received from it, by one program within an hour, over all its connections. (The
  first plan was five times what it received: a server that answers with rubbish avoids a ratio.)
- **X3 New sender**: EventID 159, DET-134. A program that never sent 1 MB to this network does so now, after a week of learning. Known by its package or
  the hash of its content, so a renamed copy is a new sender only if its content is new.

### Phase 2: link the data to the sender
- **X4 Sums over a day and a week**, per program, session and destination, and per session over all destinations. Kept on disk with
  the enricher's state, so a restart or a patient attacker does not clear them. This one item answers S1, S2 and S3.
- **X5 Marked data.** A process that reads a file of a protected set (credentials of DET-099, decoys of DET-127, `[[watch]]` files, and
  directories the administrator names) gets a mark. The mark follows `fork`, pipes, Unix sockets, and files the process writes. When a marked
  process sends to another host, one event tells the file, the path of the mark, and the bytes. Proposed EventID `SensitiveDataSent`.
  A **decoy** that is read and followed by a send is the strongest signal of all: it has no innocent use.
- **X6 Staging.** One process reads many files of several directories and writes one file of similar size, with contents that look random (from
  a sample of the bytes, by any program or library). Sources: opens seen by [fanotify](https://man7.org/linux/man-pages/man7/fanotify.7.html),
  `/proc/PID/io`. Backup programs of a package are told apart by their file *and* by where they write.

### Phase 3: the hidden channels
- **X7 Patient DNS.** Per domain over 24 hours: number of different names, how many are asked only once, bytes in them, whatever their
  length. Per process: connections to public addresses that no DNS answer on this host contained (a sign of DoH or a built-in address;
  programs configured with fixed addresses are the ordinary case).
- **X8 Other address families.** `connect` and `sendto` on `AF_VSOCK`, Bluetooth, SCTP and others: audit rules like those of module 50.
- **X9 ICMP and raw.** ICMP bytes per process, for raw and for datagram sockets; packets larger than `ping`'s default or more than a
  few a second for a minute. EventID 3 also gets the protocol.
- **X10 Rhythm.** Hours of sends of nearly the same size, or at nearly the same interval, to one destination by a program of no package.
  Random delays blur it, so it only raises the weight of X4 and is no detection alone.
- **X11 Tunnels and mirrors.** A new TUN, WireGuard or other tunnel interface, a `tc` mirror and an nftables `dup`: seen in the kernel's
  own network configuration, whichever program made them.

### Phase 4: the trusted ways
- **X12 No blind spot for trusted programs.** The trusted list keeps leaving out their *connections*, but X1 to X4 count their bytes, and
  what enters a local mail, syslog or DNS service from another process.
- **X13 Kind of destination, a label.** Cloud storage, code repository, paste site, webhook, tunnel service: from the DNS answer. It only
  names the technique (T1567.001 to .004) on an event of X2 to X5.
- **X14 Borrowed socket.** The process that sends is not the one that connected and is no child of it. Ordinary for servers that pass
  connections to workers: tied to the server's own program files.
- **X15 Data fetched from the host.** X1 for accepted connections: an SSH session, a web server's worker or a new listener that sent far
  more than that service usually does.

### Phase 5: not the network
- **X16 Disks and mounts.** Bytes written to a removable disk, and to NFS, SMB and FUSE mounts, per process; a mass storage device that
  appears for the first time.

## Order of work

| Phase | Items | Closes | Done when |
| :--- | :--- | :--- | :--- |
| 1 | X1, X2, X3 | T1041, T1048, T1567 by volume; S19 | **built**: every way of sending to another host in the table above, and io_uring, gives the right number of bytes and the right process, within 1 % |
| 2 | X4, X5, X6 | S1, S2, S3, S9, S15, S21; T1020, T1029, T1030, T1560 | 5 MB sent in pieces over hours is found; a decoy sent by a self-written tool through a pipe and a second process is found |
| 3 | X7 to X11 | S4, S5, S6, S10, S18 | a DNS tunnel of 5 names a minute, and an ICMP sender without root, are found |
| 4 | X12 to X15 | S11, S12, S13, S14, S16 | a file fetched by SFTP, and one sent through the mail server, are found |
| 5 | X16 | T1052, T1011, S17 | a copy to a new disk and to a FUSE mount are found |

Phase 1 came first because phases 2 and 4 need its numbers. If only one thing were built next, X5 with the decoys gives the fewest false
alarms. For every item: a registry entry with sources and limits, a new EventID or field in [event-ids.md](event-ids.md), the
Splunk add-on, an acceptance test with the bypasses, and its cost in [performance.md](performance.md).

## What a host sensor cannot see
- **S8 timing channels**, and header fields written by a kernel module (the loading of the module is seen: DET-004, EventID 6).
- **The content of encrypted traffic.** Nothing here breaks TLS; [encrypted client hello](https://www.rfc-editor.org/rfc/rfc9849) hides the name too.
- **`AF_XDP` and devices driven from user space**: packets that do not pass a kernel socket's send are not in the sum
  (inferred; the eBPF program that `AF_XDP` needs is seen when it is loaded, DET-006).
- **Root that stops the watcher.** Stopping it is reported (DET-109); what follows is not.
- **T1537 and snapshots** taken by the cloud or the hypervisor, and a photo of the screen.

For these use an egress firewall that denies by default, network flow logs outside the host, and the cloud's audit log. They also
check this project's numbers: a flow that the firewall saw and the host did not report is itself a finding.

## Sources
- MITRE ATT&CK v20.1: the technique pages linked above, and the detection strategies for Linux:
  [DET0131](https://attack.mitre.org/detectionstrategies/DET0131/) (T1048), [DET0348](https://attack.mitre.org/detectionstrategies/DET0348/) (T1041:
  sensitive file read, then more bytes out than in), [DET0213](https://attack.mitre.org/detectionstrategies/DET0213/) (T1030: similar sizes at regular
  intervals), [DET0397](https://attack.mitre.org/detectionstrategies/DET0397/) (T1020), [DET0399](https://attack.mitre.org/detectionstrategies/DET0399/) (T1029),
  [DET0548](https://attack.mitre.org/detectionstrategies/DET0548/) (T1567), [DET0570](https://attack.mitre.org/detectionstrategies/DET0570/) (T1567.002).
  Several of them start from tool names; here only their file, byte and time parts are used.
- Kernel: [sock.h tracepoints](https://github.com/torvalds/linux/blob/master/include/trace/events/sock.h),
  [tcp.h `tcp_info`](https://github.com/torvalds/linux/blob/master/include/uapi/linux/tcp.h), [sendfile(2)](https://man7.org/linux/man-pages/man2/sendfile.2.html),
  [splice(2)](https://man7.org/linux/man-pages/man2/splice.2.html), [icmp(7)](https://man7.org/linux/man-pages/man7/icmp.7.html),
  [tc-mirred(8)](https://man7.org/linux/man-pages/man8/tc-mirred.8.html), [TUN/TAP](https://docs.kernel.org/networking/tuntap.html).
- Rows without a link of their own (S2, S12, S13, S16 to S18, S20) are inferred from how Linux works, not taken from a report.
