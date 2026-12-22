# Roadmap: collection

What is needed to detect the gathering of data on a Linux host: every technique of
[ATT&CK TA0009](https://attack.mitre.org/tactics/TA0009/) (v20.1) that MITRE lists for Linux, and the ways to do it without being
noticed. What is covered now is in [attack-coverage.md](attack-coverage.md); what happens to the data next is in
[exfiltration-roadmap.md](exfiltration-roadmap.md).

- [The rule](#the-rule)
- [Where we started](#where-we-started)
- [Techniques](#techniques)
- [Stealthy ways](#stealthy-ways)
- [What to build](#what-to-build)
- [Order of work](#order-of-work)
- [What is built](#what-is-built)
- [What a host sensor cannot see](#what-a-host-sensor-cannot-see)
- [Sources](#sources)

## The rule
No item may depend on a command. MITRE's own analytics for Linux name `tar`, `xclip`, `arecord` or `zenity`; each can be renamed,
replaced by a few lines of code, or not used at all. An item watches what no tool can avoid: the device that is opened, the socket that is
connected to, the file that is read or written, the packet that leaves. Names of programs, ports and files are labels, or say
whose program it is (one of an installed package, compared by its file and not by its name).

## Where we started
MITRE lists 39 techniques and sub-techniques under Collection; 27 of them for Linux. Before this work the registry named **none** of the 27.
Neighbours were covered under other tactics: credential files (DET-099), browser files (DET-125), histories (DET-126), decoys (DET-127),
`ptrace` (DET-005, DET-089), `LD_PRELOAD` (DET-017, DET-077), web roots (DET-053), raw disks (DET-013), sniffing (DET-031, DET-110).

Lab test on kernel 7.0 (2026-12-22), kernel probes through tracefs, each with a program of our own:

| Behaviour | Kernel function | Seen |
| :--- | :--- | :--- |
| a character device is opened (terminal, screen, keyboard, sound, camera) | `chrdev_open` | device number and mode |
| a terminal stops echoing while it still reads lines (a password prompt) | `tty_set_termios` | the new flags |
| a function of a library or program is hooked for the whole host | `uprobe_register` | the file and the offset |
| an ARP packet of a program's own | `packet_xmit`, also with `PACKET_QDISC_BYPASS` | the address it claims |
| a regular file is opened | `security_file_open` (also for io_uring, inferred from fs/open.c) | device, inode, owner, size |
| a written file is closed | `__fput` | device, inode, size, name |

Opens that count as *private* (the file belongs to a user, or others may not read it or its directory) were 2 in 12 idle seconds of 773 opens in all: a limit
on them is quiet, where a limit on all opens would mostly count libraries.

## Techniques

| Technique | How it is done on Linux | Items |
| :--- | :--- | :--- |
| [T1005](https://attack.mitre.org/techniques/T1005/) Data from Local System | walk through homes and configuration, read what is there | C5 |
| [T1025](https://attack.mitre.org/techniques/T1025/) Data from Removable Media | read a disk that someone plugged in | C6 |
| [T1039](https://attack.mitre.org/techniques/T1039/) Data from Network Shared Drive | read an NFS, SMB or FUSE mount | C6 |
| [T1056](https://attack.mitre.org/techniques/T1056/) Input Capture | a false `sudo` or login prompt in the terminal | C3 |
| [T1056.001](https://attack.mitre.org/techniques/T1056/001/) Keylogging | `/dev/input/event*`, `/dev/hidraw*`, the terminal of another session, X11 events, a hook on `readline` | C1, C2, C4 |
| [T1056.002](https://attack.mitre.org/techniques/T1056/002/) GUI Input Capture | a window that asks for the password | C2 |
| [T1056.003](https://attack.mitre.org/techniques/T1056/003/) Web Portal Capture | the login page of a portal is changed | C12 |
| [T1056.004](https://attack.mitre.org/techniques/T1056/004/) Credential API Hooking | uprobes on libpam or libssl, `LD_PRELOAD`, code written into a process | C4, C12 |
| [T1074.001](https://attack.mitre.org/techniques/T1074/001/) Local Data Staging | files copied into one directory, or packed into one file | C7, C8 |
| [T1074.002](https://attack.mitre.org/techniques/T1074/002/) Remote Data Staging | the same, onto a share | C7, C8 |
| [T1113](https://attack.mitre.org/techniques/T1113/) Screen Capture | the framebuffer, the text consoles (`/dev/vcs*`), the display server | C1, C2 |
| [T1114](https://attack.mitre.org/techniques/T1114/) Email Collection | mailboxes in `/var/mail`, `~/Maildir`, a mail program's profile | C11 |
| [T1114.003](https://attack.mitre.org/techniques/T1114/003/) Email Forwarding Rule | `~/.forward`, `/etc/aliases`, Sieve or procmail rules, Thunderbird filters | C11 |
| [T1115](https://attack.mitre.org/techniques/T1115/) Clipboard Data | the selection of the X11 or Wayland server | C2 |
| [T1119](https://attack.mitre.org/techniques/T1119/) Automated Collection | a script or service that does T1005 in a loop | C5 |
| [T1123](https://attack.mitre.org/techniques/T1123/) Audio Capture | the ALSA capture device, or the sound server | C1, C2 |
| [T1125](https://attack.mitre.org/techniques/T1125/) Video Capture | `/dev/video*` | C1 |
| [T1213](https://attack.mitre.org/techniques/T1213/) Data from Information Repositories | the files of a Git or wiki server on this host | C10 |
| [T1213.006](https://attack.mitre.org/techniques/T1213/006/) Databases | a client from a session; the database's files copied | C10 |
| [T1557](https://attack.mitre.org/techniques/T1557/) Adversary-in-the-Middle | names sent elsewhere through `/etc/hosts`, `/etc/resolv.conf` | C9 |
| [T1557.002](https://attack.mitre.org/techniques/T1557/002/) ARP Cache Poisoning | ARP packets that claim the gateway's address | C9 |
| [T1557.003](https://attack.mitre.org/techniques/T1557/003/) DHCP Spoofing | a DHCP server of the attacker's | C9 |
| [T1560](https://attack.mitre.org/techniques/T1560/), [.001](https://attack.mitre.org/techniques/T1560/001/), [.002](https://attack.mitre.org/techniques/T1560/002/), [.003](https://attack.mitre.org/techniques/T1560/003/) Archive Collected Data | a utility, a library, or the attacker's own cipher | C7 |

(T1074 is covered through its two sub-techniques.) The other 12 have no Linux entry in ATT&CK: T1114.001, T1114.002, T1185, T1213.001 to .005, T1530, T1557.001, T1557.004 and
T1602 with its two sub-techniques. They belong to Windows, cloud services or network devices, and their logs.

## Stealthy ways

| # | Method | Why it is missed | What still shows it | Items |
| :--- | :--- | :--- | :--- | :--- |
| H1 | A self-written or renamed tool | rules look for `tar`, `xclip`, `arecord` | the device, socket or file is the same | all |
| H2 | One process for each file (`find -exec`) | no single process reads much | the sum over the children of one parent | C5, C7, C8 |
| H3 | No system call per file: io_uring | audit records system calls | the kernel function behind it | C5 |
| H4 | A copy of the device node (`mknod /tmp/x c 13 64`) | the watch is on `/dev/input` | the device number, not the path | C1 |
| H5 | Own encryption, no known file header | magic numbers do not match | the content looks random, and the writer read as much private data | C7 |
| H6 | Collected inside a trusted program: a hook in libssl, a changed login page | the program is the right one | the hook itself, the write to the page | C4, C12 |
| H7 | Run as a service, without a login session | rules want `auid` set | C1 to C9 do not ask for a session | C1 to C9 |
| H8 | Slow: a few files a minute | below every limit | **not here**: needs the sums over days of the exfiltration roadmap (X4) | |

## What to build
Limits are starting values and this project's choice; each is a setting.

### Phase 1: capture from devices and servers
A new watcher, `auditd-modular-collectwatch`: kernel probes with filters in the kernel, so ordinary work costs no event.
- **C1 Capture devices.** Any program that opens for reading a keyboard (`input` event or hidraw), the screen (framebuffer, text consoles), a
  sound capture device or a camera, and is not the display, login or sound server itself; or that reads a terminal another session uses.
- **C2 Display and sound servers.** A program of no package connects to the X11 or Wayland server (screen, clipboard, keys, false windows) or
  to PipeWire or PulseAudio.
- **C3 Password prompts.** A program of no package switches the echo of a terminal off and goes on reading lines.
- **C4 Library hooks.** Any program but this project's own hooks a function with a uprobe; the hooked file is named.

### Phase 2: files
- **C5 Bulk read.** 300 different private files within a minute, by one process or by the children of one parent. A service's own workers on
  the service's own files are left out.
- **C6 Shares and removable media.** 100 different files of a network mount within a minute; the first read from a removable disk.
- **C7 Archives.** A written file whose header is that of an archive or encrypted file, or whose content looks random, by a process (or a pipeline) that opened
  at least as many bytes of private files. The header gives the format; whose program it is separates utility, library and own code.
- **C8 Staging.** 100 private files read and 100 files written within a minute, by one process or the children of one parent.

### Phase 3: network, databases, mail
- **C9 In the middle.** An ARP packet from a program that claims an address this host does not have; a program that answers from the
  DHCP server's port; changes of `/etc/hosts` and `/etc/resolv.conf`.
- **C10 Databases and repositories.** A connection to a database from a login session (socket name or port: a label of the kind); the files of a
  database, Git or wiki server opened by anyone but the service.
- **C11 Mail.** Mailboxes opened by anything but the mail service and a mail program on its own profile; changes of forwarding rules.
- **C12 What exists already.** The registry entries of web roots and `LD_PRELOAD` get their Collection techniques (code written into a process keeps its own, T1055), and the
  usual web roots besides `/var/www` are watched.

## Order of work

| Phase | Items | Closes | Done when |
| :--- | :--- | :--- | :--- |
| 1 | C1 to C4 | T1056 (.001, .002, .004), T1113, T1115, T1123, T1125 | a self-written reader, a renamed `cat` and a copied device node are reported; login, sudo and the display server are not |
| 2 | C5 to C8 | T1005, T1025, T1039, T1074, T1119, T1560 | `tar`, a renamed `tar`, a Python archive and an own cipher over the same files are reported, also with one process per file; a download and a package update are not |
| 3 | C9 to C12 | T1056.003, T1114, T1213, T1557 | a forged ARP reply, a database client in a session and a read of a mailbox are reported; the service itself is not |

For every item: a registry entry with sources and limits, an EventID in [event-ids.md](event-ids.md), the Splunk add-on, an acceptance test with
the bypasses, and the cost in [performance.md](performance.md).

## What is built
All three phases (2026-12-22): the watcher `auditd-modular-collectwatch` (`deploy.sh --collectwatch`) and generated audit rules (`--host-rules`).
Sources, limits and test status of each: [detection-registry.md](detection-registry.md#collection-det-135-to-det-155).

| Item | Detections | EventID |
| :--- | :--- | :--- |
| C1 | DET-135 keyboard, DET-136 terminal, DET-137 screen, DET-138 microphone, DET-139 camera | 160 |
| C2 | DET-140 display or sound server | 160 |
| C3 | DET-141 password prompt | 161 |
| C4 | DET-142 library hook | 161 |
| C5 | DET-143 bulk read | 162 |
| C6 | DET-144 network share, DET-145 removable disk | 162 |
| C7 | DET-146 archive or encrypted file | 163 |
| C8 | DET-147 files copied together | 163 |
| C9 | DET-148 forged ARP, DET-149 DHCP server; DET-155 `/etc/hosts` and `/etc/resolv.conf` | 164; 11 |
| C10 | DET-150 database client; DET-151 database files, DET-152 Git and wiki files | 165; 106 |
| C11 | DET-153 mailboxes, DET-154 forwarding | 106; 11 |
| C12 | T1056.003 in DET-053 (more web roots), T1056.004 in DET-017 and DET-077 | 11, 1 |

Not tested on real hardware, because the lab host has none: microphone, camera, a USB disk, an NFS or SMB server, a display server.

## What a host sensor cannot see
- **What happens inside the display server.** An installed screenshot or clipboard program and an installed editor make the same connection. Only
  programs of no package are reported; a packaged one shows as its exec event.
- **A hook inside a process that needs no other**: a program changed on disk is seen as a file change, not as a hook.
- **Collection inside an application**: a query through a web application's own database connection looks like its other queries. Use the database's log.
- **Slow collection** (H8), until sums over days exist.
- **Remote mailboxes, wikis and cloud storage**: their own logs.
- **IPv6 neighbour spoofing** and forged router advertisements: only the raw socket (DET-031).

## Sources
- MITRE ATT&CK v20.1: the technique pages above, and the detection strategies with a Linux analytic:
  [DET0380](https://attack.mitre.org/detectionstrategies/DET0380/) (T1005), [DET0511](https://attack.mitre.org/detectionstrategies/DET0511/) (T1025),
  [DET0410](https://attack.mitre.org/detectionstrategies/DET0410/) (T1039), [DET0089](https://attack.mitre.org/detectionstrategies/DET0089/) (T1056.001),
  [DET0521](https://attack.mitre.org/detectionstrategies/DET0521/) (T1056.002), [DET0480](https://attack.mitre.org/detectionstrategies/DET0480/) (T1056.003),
  [DET0139](https://attack.mitre.org/detectionstrategies/DET0139/) (T1056.004), [DET0261](https://attack.mitre.org/detectionstrategies/DET0261/) (T1074.001),
  [DET0071](https://attack.mitre.org/detectionstrategies/DET0071/) (T1074.002), [DET0346](https://attack.mitre.org/detectionstrategies/DET0346/) (T1113),
  [DET0476](https://attack.mitre.org/detectionstrategies/DET0476/) (T1114), [DET0576](https://attack.mitre.org/detectionstrategies/DET0576/) (T1114.003),
  [DET0341](https://attack.mitre.org/detectionstrategies/DET0341/) (T1115), [DET0186](https://attack.mitre.org/detectionstrategies/DET0186/) (T1119),
  [DET0221](https://attack.mitre.org/detectionstrategies/DET0221/) (T1123), [DET0197](https://attack.mitre.org/detectionstrategies/DET0197/) (T1125),
  [DET0413](https://attack.mitre.org/detectionstrategies/DET0413/) (T1213), [DET0242](https://attack.mitre.org/detectionstrategies/DET0242/) (T1213.006),
  [DET0296](https://attack.mitre.org/detectionstrategies/DET0296/) (T1557), [DET0387](https://attack.mitre.org/detectionstrategies/DET0387/) (T1557.002),
  [DET0468](https://attack.mitre.org/detectionstrategies/DET0468/) (T1557.003), [DET0526](https://attack.mitre.org/detectionstrategies/DET0526/) (T1560),
  [DET0298](https://attack.mitre.org/detectionstrategies/DET0298/), [DET0268](https://attack.mitre.org/detectionstrategies/DET0268/) and
  [DET0438](https://attack.mitre.org/detectionstrategies/DET0438/) (T1560.001 to .003). Many start from tool names; here only their file, device and
  network parts are used.
- Kernel: [device numbers](https://www.kernel.org/doc/Documentation/admin-guide/devices.txt), [input](https://docs.kernel.org/input/input.html),
  [kprobe events](https://docs.kernel.org/trace/kprobetrace.html), [uprobe events](https://docs.kernel.org/trace/uprobetracer.html),
  [histogram triggers](https://docs.kernel.org/trace/histogram.html), [packet(7)](https://man7.org/linux/man-pages/man7/packet.7.html),
  [termios(3)](https://man7.org/linux/man-pages/man3/termios.3.html), [vcs(4)](https://man7.org/linux/man-pages/man4/vcs.4.html).
- Protocols: [RFC 826](https://www.rfc-editor.org/rfc/rfc826) (ARP), [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131) (DHCP: the server's port is 67).
