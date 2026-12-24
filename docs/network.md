# Network connections (EventID 3) and the trusted list

EventID 3 (`NetworkConnect`, as Sysmon 3) records a process that opens an outbound IPv4/IPv6 connection or sends a
datagram to an address. Detection DET-029, key `tactic_c2_network_out`, module `50-network-c2.rules`. Noise from
the system's own network programs (package updates, time sync, DNS upstream, DHCP, log forwarding) is removed by
a per-host **trusted list**, generated into `49-network-trusted.rules`.

## What is recorded

| System call | When | ABI |
| :--- | :--- | :--- |
| `connect` | TCP connections, and UDP sockets that set a fixed peer | 64-bit and 32-bit |
| `sendto`, `sendmsg`, `sendmmsg` | a datagram sent **with** a destination address: UDP without `connect`, TCP Fast Open | 64-bit and 32-bit |
| `socketcall` (`a0` = 3 connect, 11 sendto, 16 sendmsg, 20 sendmmsg) | old 32-bit programs call the network through this one system call | 32-bit |

Only addresses of the families `AF_INET` (2) and `AF_INET6` (10) are recorded (`-F saddr_fam`, auditctl(8)): local
Unix sockets and netlink are not network traffic. A `send*` call on a connected socket carries no address and is
not recorded (its `connect` was).

Why the extra calls: without them a program can send data without a `connect`. Lab, before this change:
- UDP `sendto` to an address made no event, so a DNS tunnel or UDP exfiltration was invisible.
- A static 32-bit program (`as --32`, `ld -m elf_i386`) connected through `socketcall` and through the 32-bit
  `connect`, and **neither** was recorded.
- After: both 32-bit calls are recorded (lab, acceptance test 66).

Which process made the connection is in `EVENT.Process`, flat, with Sysmon's names (`Image`, `ProcessId`,
`ProcessGuid`, `CommandLine`, `User`, `LoginUser`, `Hashes`, `Parent*`), and the address in `EVENT.Network`
(`DestinationIp`, `DestinationPort`): [event-ids.md](event-ids.md#process-and-network-fields-eventids-3-and-125).
The command line is found also for a process that started before Laurel or forked without executing a program
(`CommandLineSource` = `proc`; lab, acceptance test 66). The original records stay:
`SYSCALL` (who: `exe`, `pid`, `uid`, `auid`, `PID.EVENT_ID` = its exec event, `PPID` and parent command
line from the enricher) and `SOCKADDR.SADDR` (where: `addr`, `port`, `saddr_fam`). `success`/`exit` are the call's
result; a non-blocking `connect` returns `EINPROGRESS` (-115) and is still recorded, so `success=no` does not mean
"no connection".

Listening sockets are EventID 125 (`bind`, DET-030, now also 32-bit and `socketcall` `a0` = 2).

## Inbound connections
Audit cannot see the peer of an accepted connection (below), so the process watcher (`auditd-modular-procwatch`,
`deploy.sh --procwatch`) asks the kernel's socket diagnostics (`NETLINK_SOCK_DIAG`, [sock_diag(7)](https://man7.org/linux/man-pages/man7/sock_diag.7.html))
for every TCP socket in LISTEN or ESTABLISHED, IPv4 and IPv6, once a second when the kernel accepted a connection since
the last look (`PassiveOpens` in `/proc/net/snmp`). An ESTABLISHED socket whose local port is
a listening port and that was not there at the previous look is an accepted connection (DET-082, EventID 3):

```
auditd-modular-connwatch ACCEPT proto=tcp laddr=10.0.0.1 lport=22 raddr=10.0.0.2 rport=40000 uid=0 inode=123456 pid=812 comm="sshd" exe="/usr/sbin/sshd"
```

`uid` is the owner of the socket (the server), `inode` links it to `ss -p` / `/proc/net/tcp`; `pid`, `comm` and `exe` are the
process that holds the socket, found in `/proc/PID/fd` (`pid=unknown` when none is found: the connection closed before the
look, or the 75 ms a second the look may take were spent; the process that had the last connection of that port, its parent and their
children are looked at first, then the processes of the socket's owner; it needs `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH`, see the unit).
A connection that waits until the server takes it is reported then, at the latest after 3 seconds. Connections that exist when the watcher
starts are not reported. Limits: a connection that opens and closes within a second is not seen; UDP and other
protocols are not covered; loopback connections are recorded too, so a database on the same host shows every client
(drop them with an `[[exclude]]` on `USER.msg` with `contains = " raddr=127.0.0.1 "` if wanted). At most 200 records a second;
the rest is counted in `auditd-modular-procwatch ALERT inbound dropped=N` (EventID 142), sent at most once in 10 s
with the sum since the last one. An IPv4 client of a dual-stack listener (`[::]:port`) is written as IPv4 (`raddr=a.b.c.d`,
not `::ffff:a.b.c.d`), so the same `[[exclude]]` matches both.

## What is not recorded, and why

| Gap | Reason |
| :--- | :--- |
| Peer address from the audit `accept`/`accept4` records | `accept`/`accept4` records carry no peer address (lab: the `accept4` record has no `SOCKADDR`; the kernel records an address only when it copies one *from* the program, `move_addr_to_kernel` in [net/socket.c](https://github.com/torvalds/linux/blob/master/net/socket.c), inferred). The listening port is in EventID 125; the peer comes from the socket diagnostics (section "Inbound connections"). |
| Source port of an outbound connection | chosen by the kernel after the call; audit records only the address passed in. |
| Whether a non-blocking connection succeeded | decided after the call returns. |
| Whether anything was sent | A `connect` of a UDP socket sends nothing. `getaddrinfo(3)` of the C library makes one for each address of a name, to see which of its own addresses the host would use ([RFC 6724](https://www.rfc-editor.org/rfc/rfc6724); inferred from the calls seen in the lab): one lookup of a name with four addresses gives four events. What was sent is EventID 158. |
| A datagram to an address of family 0 (`AF_UNSPEC`) | Linux sends it as IPv4 (lab), and the rules name the families 2 and 10. The byte count watcher counts it (EventID 158). |
| DNS names | audit sees the connection to the DNS server, not the question: the DNS watcher reads the packets (EventID 22, [event-ids.md](event-ids.md#dns-queries-dns-watcher)). A trusted program (below) has no audit record, so the DNS watcher finds its process only from the socket. |
| I/O submitted through io_uring | not a system call; only `io_uring_setup` is recorded (EventID 124, DET-009). |
| Loopback `127.0.0.1` and `::1` are left out | audit cannot filter by destination address: the config file does it (`builtin-loopback-connect`, `builtin-loopback-bind`, also for `::ffff:127.0.0.1`), or Laurel's `filter-sockaddr` without the enricher. The first event of each process is kept. The rest of `127.0.0.0/8` is kept; local tunnels and proxies (SSH `-L`, chisel) use loopback, so remove those rules where that matters. |

## The trusted list
**On a host with the enricher** (the default) the trusted programs are rules of the config file,
`builtin-net-NAME` in `/etc/auditd-modular/config.toml` ([config.md](config.md#15-the-filters-of-the-kernel-rules-and-laurel-moved-into-this-file)),
with the same three conditions as below (`SYSCALL.exe`, `SYSCALL.AUID` = `unset`, `SYSCALL.UID`) and the same
syscalls. Add a host's own programs there. `auditd-modular-net-filter --config` then writes only the DET-081 watches
of the programs those rules name into `49-network-trusted.rules`.

**On a host without the enricher** (`deploy.sh --no-enrich`): file
[auditd/network-trusted.conf](../auditd/network-trusted.conf) (shipped) and
`/etc/auditd-modular/network-trusted.conf` (this host's additions, same format). `auditd-modular-net-filter` (`rust/src/bin/net-filter.rs`) turns
them into `/etc/audit/rules.d/49-network-trusted.rules` (`deploy.sh --net-filter`, part of `--all`; re-run after
installing or upgrading a listed program, for example after a snap refresh). The file sorts before
`50-network-c2.rules`, and audit uses the first matching rule (auditctl(8)), so these `never` rules win.
tests/config/check.py checks that the shipped config file and this list name the same programs, users and syscalls.

A connection is filtered only when **all three** hold:

| Condition | Audit field | What it stops |
| :--- | :--- | :--- |
| the process runs exactly that program | `-F exe=<path>`: the kernel compares the executable file of the process, not its name | a copy or a renamed program is logged (lab: a copy of `curl` run as a service was logged) |
| it was not started from a login session | `-F auid=unset` | an admin, or an attacker with a session, running the same program is logged (lab: `curl` from a session logged, the same as a service filtered) |
| it runs as the listed user | `-F uid=<n>` (first listed user that exists; skipped entry if none) | a web shell or other service running the trusted program under another user is logged |

What is on the shipped list and why: package management (APT methods as `_apt`, snapd, PackageKit, fwupd, dnf5,
zypper), time (chronyd, timesyncd, ntpd), DNS upstream (systemd-resolved: the program that asked for the name
connects to the local stub and **is** logged), network setup (networkd, NetworkManager, dhclient, dhcpcd, avahi),
the sshd socket generator (lab-observed at boot), printing (cupsd, cups-browsed, also as snaps) and log forwarding
(rsyslogd, audisp-remote, journal-upload).

Lab, 5.7 hours before the list: `chronyd` 279 events, `sshd-socket-generator` 72, `snapd` 9, `cups` 6, all from
these programs as services.

Never on the list (the generator refuses them, also from the host file): shells, interpreters and generic network
tools that can connect anywhere: `sh`, `bash`, `dash`, `zsh`, `python*`, `perl`, `ruby`, `node`, `php*`, `java`,
`curl`, `wget`, `nc`, `ncat`, `socat`, `ssh`, `scp`, `sftp`, `telnet`, `openssl`, `git`, `gawk` (`/inet/tcp`),
`rsync`, `ftp`, `tnftp`, `lftp`, `busybox`, `env`. The name before a `.` counts too: `/usr/bin/nc` is a link to
`nc.openbsd` on Debian and Ubuntu, and the generator checks the link's target. A path with a space or a control
character is skipped (an audit rule cannot hold it). This is
why `unattended-upgrades` (Python) and `dnf` 4 (Python) are not listed: their downloads go through the APT methods
(listed) or are logged.

A UDP log shipper must be on the list (in the host file if it is not shipped): it sends every log line with
`sendto`, each send would be an event, and the event would be shipped again.

### Ways around the list, and what records them

| Attempt | What records it |
| :--- | :--- |
| copy or rename a trusted program and run it | not the same file: the connection is logged (lab) |
| run a trusted program from a session | `auid` is set: logged |
| run it from a service under another user (web shell) | `uid` differs: logged (except entries whose user is `root`) |
| **hardlink** a trusted program elsewhere and run it as a service | a hardlink is the same file, so its connections are filtered (lab). Creating the link is recorded: the generated file adds `link`/`linkat` rules on every trusted path, key `tactic_evasion_net_filter` (DET-081, EventID 101; lab). Hardlinks need the same file system and, with `fs.protected_hardlinks = 1`, write access to the file (root). |
| replace or change a trusted program | a write watch on every trusted path, key `tactic_evasion_net_filter` (DET-081). Package upgrades of these programs also trigger it (exe `dpkg`, `rpm`): expected. |
| inject code into a running trusted program | ptrace is EventID 10 (DET-005); `LD_PRELOAD` is in the exec event's environment (DET-017). |
| edit the list or the generated file | `/etc/audit/rules.d` and `/etc/auditd-modular` changes are watched (DET-007) and the rules are in the integrity baseline (DET-078). |

## Cost
On the idle lab host the `send*` rules recorded nothing extra; the list removes the steady system noise above. A
host that serves UDP itself (a DNS or NTP server, a syslog collector) answers every client with `sendto`/`sendmsg`
to an address: add that server to the host file, or every answer is an event (about 0.7 ms of one core over all programs of this project).
For a service that sends more than the config file should have to drop, a kernel rule: [config.md](config.md#202-one-busy-program-on-one-host-a-kernel-never-rule).

## Sources
- connect(2) https://man7.org/linux/man-pages/man2/connect.2.html, send(2) https://man7.org/linux/man-pages/man2/send.2.html,
  sendmmsg(2) https://man7.org/linux/man-pages/man2/sendmmsg.2.html, socketcall(2) https://man7.org/linux/man-pages/man2/socketcall.2.html,
  accept(2) https://man7.org/linux/man-pages/man2/accept.2.html, sock_diag(7) https://man7.org/linux/man-pages/man7/sock_diag.7.html,
  linux/inet_diag.h https://github.com/torvalds/linux/blob/master/include/uapi/linux/inet_diag.h, tcp(7) https://man7.org/linux/man-pages/man7/tcp.7.html.
- auditctl(8) https://man7.org/linux/man-pages/man8/auditctl.8.html: `saddr_fam`, `exe`, `auid`, `uid`, `path`, first match.
- Hardlink protection: [proc_sys_fs(5)](https://man7.org/linux/man-pages/man5/proc_sys_fs.5.html) `protected_hardlinks`.
- Sysmon Event ID 3: [Sysmon (Microsoft Learn)](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon).
