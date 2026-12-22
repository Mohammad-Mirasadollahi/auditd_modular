# Roadmap: stealth

What is needed to detect the ways to stay unseen on a Linux host: every technique of
[ATT&CK TA0005](https://attack.mitre.org/tactics/TA0005/) (v20.1, "Stealth"; the former Defense Evasion without Defense Impairment, TA0112)
that MITRE lists for Linux. What is covered now is in [attack-coverage.md](attack-coverage.md).

- [The rule](#the-rule)
- [Where we started](#where-we-started)
- [Techniques](#techniques)
- [How the watcher decides](#how-the-watcher-decides)
- [Ways around it](#ways-around-it)
- [What a host sensor cannot see](#what-a-host-sensor-cannot-see)
- [Sources](#sources)

## The rule
No item may depend on a command. MITRE's own analytics for Linux name `base64`, `upx`, `nohup` or `mount`; each can be renamed or replaced by a
few lines of code. What hides makes a claim: "I am `sshd`", "I am a thread of the kernel", "I am a picture", "I was here before". Each claim can be
compared with what the file, the process and the kernel say. So most items here are a comparison, not a search for a tool.

## Where we started
MITRE lists 83 techniques and sub-techniques of Stealth for Linux. Before this work the registry named 25 of them: rootkit traces (DET-004, DET-108),
injection (DET-005, DET-089, DET-114), deletes, time stamps, logs and histories (DET-022 to DET-024, DET-060, DET-095, DET-096), hidden files and mounts
(DET-012, DET-117), `LD_PRELOAD` (DET-017, DET-077), code in memory (DET-003, DET-087), socket filters (DET-064), and what a program asks
about the machine (DET-130). Nothing looked at the program file itself, at the name a process shows, or at accounts and services that pass for others.

## Techniques
*Label*: the exec event shows it, but only by its command line, which is not counted as covered.

| Technique | How it is done on Linux | Detection |
| :--- | :--- | :--- |
| [T1014](https://attack.mitre.org/techniques/T1014/) Rootkit | a module that redirects kernel functions and takes itself off the list | DET-169, DET-004, DET-108 |
| [T1027](https://attack.mitre.org/techniques/T1027/) Obfuscated Files or Information | see the sub-techniques | below |
| [.001](https://attack.mitre.org/techniques/T1027/001/) Binary Padding | megabytes of zeros at the end | DET-159 `padded` |
| [.002](https://attack.mitre.org/techniques/T1027/002/) Software Packing | UPX, or a packer of one's own | DET-159 `packed` |
| [.003](https://attack.mitre.org/techniques/T1027/003/) Steganography | data in a picture | no: the reader looks like any program that reads a picture |
| [.004](https://attack.mitre.org/techniques/T1027/004/) Compile After Delivery | source brought here and compiled | DET-160 `made_compiled` |
| [.005](https://attack.mitre.org/techniques/T1027/005/) Indicator Removal from Tools | a tool changed until no signature fits | no: nothing here depends on signatures of tools, so it gains nothing |
| [.006](https://attack.mitre.org/techniques/T1027/006/), [.017](https://attack.mitre.org/techniques/T1027/017/) HTML and SVG Smuggling | a page builds the file in the browser | the file when it runs (DET-160); not the page |
| [.008](https://attack.mitre.org/techniques/T1027/008/) Stripped Payloads | headers taken away | DET-159 `no_sections`; `strip` alone leaves an ordinary file |
| [.009](https://attack.mitre.org/techniques/T1027/009/) Embedded Payloads | a program inside a program or script | DET-159 `embedded`, DET-160 `made_dropped` |
| [.010](https://attack.mitre.org/techniques/T1027/010/) Command Obfuscation | quoting, encoding, variables | label only: what the command does is seen, not how it was written |
| [.011](https://attack.mitre.org/techniques/T1027/011/) Fileless Storage | `/dev/shm`, memfd, extended attributes | DET-003, DET-067, DET-087 |
| [.013](https://attack.mitre.org/techniques/T1027/013/) Encrypted/Encoded File | an encrypted part behind the program | DET-159 `encrypted_data`, DET-160 `made_decoded` |
| [.014](https://attack.mitre.org/techniques/T1027/014/) Polymorphic Code | the program writes a changed copy over itself | DET-160 `made_itself` |
| [.015](https://attack.mitre.org/techniques/T1027/015/) Compression | an archive | partly: the archive in a program (`embedded`) and the unpacked program (`made_decoded`) |
| [.016](https://attack.mitre.org/techniques/T1027/016/) Junk Code Insertion | code that does nothing | no |
| [.018](https://attack.mitre.org/techniques/T1027/018/) Invisible Unicode | characters without width in names and scripts | DET-158, DET-159 `invisible_text` |
| [T1036](https://attack.mitre.org/techniques/T1036/) Masquerading | see the sub-techniques | below |
| [.002](https://attack.mitre.org/techniques/T1036/002/), [.006](https://attack.mitre.org/techniques/T1036/006/), [.008](https://attack.mitre.org/techniques/T1036/008/) Right-to-Left, Space, File Type | the name reads as another | DET-158 |
| [.003](https://attack.mitre.org/techniques/T1036/003/) Rename Legitimate Utilities | a copy of `nc` called `kworker` | DET-157 |
| [.004](https://attack.mitre.org/techniques/T1036/004/) Masquerade Task or Service | `systemd-netw0rkd.service` | DET-174 |
| [.005](https://attack.mitre.org/techniques/T1036/005/) Match Legitimate Name or Location | `/usr/lib/x/helper`, `/tmp/sshd` | DET-156, DET-164 |
| [.009](https://attack.mitre.org/techniques/T1036/009/) Break Process Trees | double fork, `setsid` | DET-163 |
| [.010](https://attack.mitre.org/techniques/T1036/010/) Masquerade Account Name | `rooot`, `sys1og` | DET-173 |
| [.011](https://attack.mitre.org/techniques/T1036/011/) Overwrite Process Arguments | `argv[0] = "[kworker/0:1]"` | DET-164, DET-066 |
| [.012](https://attack.mitre.org/techniques/T1036/012/) Browser Fingerprint | a false browser in the HTTP header | no: inside TLS |
| [T1055](https://attack.mitre.org/techniques/T1055/) Process Injection, [.008](https://attack.mitre.org/techniques/T1055/008/), [.009](https://attack.mitre.org/techniques/T1055/009/) | ptrace, `/proc/PID/mem` | DET-005, DET-089, DET-114; the result: DET-168 |
| [.014](https://attack.mitre.org/techniques/T1055/014/) VDSO Hijacking | the code of the vDSO replaced or its calls redirected | partly: the ptrace(2) or write to `/proc/PID/mem` that does it (DET-005, DET-114); the changed vDSO itself is not looked at |
| [T1070](https://attack.mitre.org/techniques/T1070/), [.003](https://attack.mitre.org/techniques/T1070/003/), [.004](https://attack.mitre.org/techniques/T1070/004/), [.006](https://attack.mitre.org/techniques/T1070/006/) Indicator Removal | histories, files, time stamps | DET-022 to DET-024, DET-060, DET-095, DET-096, DET-116; a borrowed time stamp when the program runs |
| [.007](https://attack.mitre.org/techniques/T1070/007/) Clear Network Connection History | `known_hosts`, NetworkManager, login records | DET-177, DET-024 |
| [.008](https://attack.mitre.org/techniques/T1070/008/) Clear Mailbox Data | mail deleted | DET-178 |
| [.009](https://attack.mitre.org/techniques/T1070/009/) Clear Persistence | the unit or cron file removed | DET-176 |
| [.010](https://attack.mitre.org/techniques/T1070/010/) Relocate Malware | moves after its first start | DET-161 |
| [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts, [.001](https://attack.mitre.org/techniques/T1078/001/) Default Accounts | root by password, a service's account | DET-180, DET-173 |
| [.002](https://attack.mitre.org/techniques/T1078/002/), [.003](https://attack.mitre.org/techniques/T1078/003/) Domain and Local Accounts | a stolen password that works | no: the login is right; guessing before it is DET-103, and each login is recorded (EventID 132) |
| [T1140](https://attack.mitre.org/techniques/T1140/) Deobfuscate/Decode Files | anything that writes a program out of other data | DET-160 `made_decoded` |
| [T1205](https://attack.mitre.org/techniques/T1205/), [.001](https://attack.mitre.org/techniques/T1205/001/), [.002](https://attack.mitre.org/techniques/T1205/002/) Traffic Signaling | knocks, a packet socket with a filter | DET-175, DET-064 |
| [T1211](https://attack.mitre.org/techniques/T1211/) Exploitation for Stealth | a security program is made to crash | DET-182: a crash only |
| [T1218](https://attack.mitre.org/techniques/T1218/) System Binary Proxy Execution | an installed program starts the attacker's | DET-162, DET-115 |
| [.015](https://attack.mitre.org/techniques/T1218/015/) Electron Applications | the application's code is changed | DET-179 |
| [T1480](https://attack.mitre.org/techniques/T1480/), [.001](https://attack.mitre.org/techniques/T1480/001/) Execution Guardrails, Environmental Keying | runs only on the right host | no: a program that reads the host's name does what most do; many such questions together are DET-131 |
| [.002](https://attack.mitre.org/techniques/T1480/002/) Mutual Exclusion | a lock file | DET-166 |
| [T1497](https://attack.mitre.org/techniques/T1497/), [.001](https://attack.mitre.org/techniques/T1497/001/), [.002](https://attack.mitre.org/techniques/T1497/002/) Sandbox Evasion | asks for hardware and history | DET-130, DET-126 |
| [.003](https://attack.mitre.org/techniques/T1497/003/), [T1678](https://attack.mitre.org/techniques/T1678/) Time Based Checks, Delay Execution | a long sleep | DET-167 |
| [T1542](https://attack.mitre.org/techniques/T1542/), [.002](https://attack.mitre.org/techniques/T1542/002/), [.003](https://attack.mitre.org/techniques/T1542/003/) Pre-OS Boot | firmware, boot sector, boot files | DET-172, DET-050 |
| [T1564](https://attack.mitre.org/techniques/T1564/), [.001](https://attack.mitre.org/techniques/T1564/001/) Hidden Files and Directories | a dot name | DET-117, DET-158 `hidden_path` |
| [.002](https://attack.mitre.org/techniques/T1564/002/) Hidden Users | taken off the login screen | DET-173 |
| [.003](https://attack.mitre.org/techniques/T1564/003/) Hidden Window | a window outside the screen | no: known to the display server only |
| [.005](https://attack.mitre.org/techniques/T1564/005/) Hidden File System | a file mounted as a disk | DET-170 |
| [.006](https://attack.mitre.org/techniques/T1564/006/) Run Virtual Instance | a small machine under QEMU | DET-171 |
| [.007](https://attack.mitre.org/techniques/T1564/007/) VBA Stomping | a document | no: a matter of the mail gateway |
| [.008](https://attack.mitre.org/techniques/T1564/008/) Email Hiding Rules | a filter that moves mail away | DET-154: the same files as forwarding |
| [.011](https://attack.mitre.org/techniques/T1564/011/) Ignore Process Interrupts | `nohup`, `trap` | DET-165 |
| [.012](https://attack.mitre.org/techniques/T1564/012/) File/Path Exclusions | a place that the scanner leaves out | no: each scanner has its own list. The exclusions of this project are watched by DET-078 |
| [.013](https://attack.mitre.org/techniques/T1564/013/) Bind Mounts | a mount over `/proc/PID` | DET-170, DET-012 |
| [.014](https://attack.mitre.org/techniques/T1564/014/) Extended Attributes | data in `user.*` attributes | DET-052 |
| [T1574](https://attack.mitre.org/techniques/T1574/), [.006](https://attack.mitre.org/techniques/T1574/006/) Dynamic Linker Hijacking | `LD_PRELOAD`, `ld.so.preload` | DET-017, DET-077; the library at work: DET-168 |
| [.007](https://attack.mitre.org/techniques/T1574/007/) PATH | a false `ls` in a directory that comes first | DET-156 `first_in_path` |
| [T1620](https://attack.mitre.org/techniques/T1620/) Reflective Code Loading | code decrypted into memory | DET-168, DET-087 |
| [T1622](https://attack.mitre.org/techniques/T1622/) Debugger Evasion | `PTRACE_TRACEME` on itself | DET-181 |
| [T1684](https://attack.mitre.org/techniques/T1684/), [.001](https://attack.mitre.org/techniques/T1684/001/), [.002](https://attack.mitre.org/techniques/T1684/002/) Social Engineering | false mail, false persons | no: outside the host |

## How the watcher decides
`auditd-modular-stealthwatch` asks four questions, and none of them is "which command":

1. **Whose file is it?** Owned by an installed package or not. An installed command under another name is known by its build ID, or by size and content.
2. **What does the file hold, and who wrote it?** Read when it runs. The writer is known from the write of the ELF header, seen in the kernel.
3. **Does the process show what it is?** Name, arguments, parent, session, signal mask, locks and memory map, compared with the file that runs.
4. **What does the kernel say?** Function hooks, module lists, mounts, disks, packet sockets, refused connections.

A single sign is often honest: an administrator's own tool runs from `/opt`, holds a lock and has no parent. Two or three signs of one program are rarely so. On a
server, alert at once on `renamed_copy`, `kernel_thread`, `reversed_name`, `invisible_name`, EventID 168 but `FILE_DISK`, and 169; collect the others and look at
programs with more than one.

## Ways around it

| # | Method | Why it is missed | What still shows it |
| :--- | :--- | :--- | :--- |
| H1 | The attacker's program is installed as a package | the package database is believed | the installation itself (DET-041), changes of package files (DET-051) |
| H2 | Only installed programs are used, as they are | every file and name is right | what they do: the detections of the other tactics |
| H3 | A process that lives less than five seconds | the scan of `/proc` comes later | its start is still examined (EventID 166) |
| H4 | The file is copied with copy_file_range(2), `mmap` or io_uring | no write is seen, so no maker | content, name and place when it runs |
| H5 | Many short sleeps, or a timer | no single long one | the start of a timer or cron job (DET-015, DET-016) |
| H6 | Everything happens in a container | its packages are not known here | the exec events and rules see it; the container's image should be scanned |
| H7 | A rootkit that lies to `/proc`, `/sys` and tracefs | the watcher reads what the kernel shows | the load of the module before (DET-004), forwarded off the host at once |

## What a host sensor cannot see
- **What a program thinks**: keys made from the host's name, junk code, a look at its own memory (T1480.001, T1027.016).
- **Data in pictures, pages and documents** until something of it is written as a program or run (T1027.003, .006, .017, T1564.007).
- **What is inside TLS** (T1036.012), **windows** (T1564.003) and **letters to people** (T1684).
- **A right password in the wrong hands** (T1078.002, .003): compare place and time of logins in the SIEM.

## Sources
- MITRE ATT&CK v20.1: the technique pages above; each registry entry names the detection strategy of its technique. Many start from tool names; here only
  their file, process and kernel parts are used.
- Kernel: [ftrace](https://docs.kernel.org/trace/ftrace.html), [kprobe events](https://docs.kernel.org/trace/kprobetrace.html),
  [device numbers](https://www.kernel.org/doc/Documentation/admin-guide/devices.txt), [sysfs-module](https://www.kernel.org/doc/Documentation/ABI/testing/sysfs-module).
- Manual pages: [elf(5)](https://man7.org/linux/man-pages/man5/elf.5.html), [proc_pid_maps(5)](https://man7.org/linux/man-pages/man5/proc_pid_maps.5.html),
  [proc_pid_status(5)](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html), [proc_locks(5)](https://man7.org/linux/man-pages/man5/proc_locks.5.html),
  [cgroups(7)](https://man7.org/linux/man-pages/man7/cgroups.7.html), [packet(7)](https://man7.org/linux/man-pages/man7/packet.7.html).
