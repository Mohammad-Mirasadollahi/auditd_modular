# Auditd-Modular

> **Check the coverage:** which MITRE ATT&CK techniques are detected, and by which detections:
> **[interactive ATT&CK matrix](https://mohammad-mirasadollahi.github.io/auditd_modular/)** (click a technique to
> see every detection behind it, with its rules and test status; techniques that are not for Linux, such as the
> Windows-only ones, are marked) ·
> [coverage table](docs/attack-coverage.md) ·
> [open in ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/#layerURL=https://raw.githubusercontent.com/Mohammad-Mirasadollahi/auditd_modular/main/docs/attack/layer.json)

Behavior-based (TTP-focused) telemetry for Linux servers, built on **auditd + [Laurel](https://github.com/threathunters-io/laurel)**,
in the modular spirit of [sysmon-modular](https://github.com/olafhartong/sysmon-modular).

Rules target what an attacker has to do (execute from a service, persist, evade or impair defenses, escalate privileges, talk to C2),
not specific exploits. Each rule module maps to MITRE ATT&CK techniques, and every detection is listed with its
sources and test status in the [detection registry](docs/detection-registry.md).

```
kernel audit ──▶ auditd ──▶ Laurel (plugin) ──▶ /var/log/laurel/audit.log (one JSON line per event) ──▶ your SIEM
                  rules.d/*.rules         process tree, labels, exe hash, decoded argv
                                                   │ optional enricher: + parent command line (ParentCommandLine)
                                                   └──▶ /var/log/auditd-modular/audit.log ──▶ your SIEM
```

## Requirements

| Item | Version / note |
| :--- | :--- |
| Linux | x86_64 with systemd. Tested on Ubuntu 24.04 (kernel 6.8) and Ubuntu 26.04 (kernel 7.0) |
| auditd | 3.1 or newer from the distribution (tested 3.1.2 and 4.1.2) |
| Laurel | v0.8.2 ([release](https://github.com/threathunters-io/laurel/releases/tag/v0.8.2)) |
| python3 | used by the host rule generator and the tests |
| glibc | 2.34 or newer for the ready-built programs of a release: Ubuntu 22.04+, Debian 12+, RHEL/Rocky/Alma 9+ (`ldd --version`) |
| Rust (cargo, rustc) | only to [build from source](#building-from-source); tested with 1.93.1. A release needs no compiler |
| Access | root on the server |

The rule modules use x86_64 syscall numbers (`arch=b64`); other architectures need review first.

## Installation

All commands run **on the server as root**. The rules are never locked, so every change applies without a reboot.
Step 8 protects the configuration with an integrity check.

### 1. Download the latest release

Each [release](https://github.com/Mohammad-Mirasadollahi/auditd_modular/releases) has
`auditd-modular-<version>-x86_64-linux.tar.gz`: the repository at that version with the host programs already built,
so the server needs no compiler. These commands find the latest version, check the download against `SHA256SUMS`
and unpack it to `/opt/auditd-modular`:

```sh
cd /tmp
REPO=https://github.com/Mohammad-Mirasadollahi/auditd_modular
V=$(curl -fsSLI -o /dev/null -w '%{url_effective}' $REPO/releases/latest); V=${V##*/v}
echo "latest release: $V"                          # or set V yourself, e.g. V=1.5.0
curl -fsSLO $REPO/releases/download/v$V/auditd-modular-$V-x86_64-linux.tar.gz
curl -fsSLO $REPO/releases/download/v$V/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS           # must print: OK
mkdir -p /opt/auditd-modular
tar -xzf auditd-modular-$V-x86_64-linux.tar.gz -C /opt/auditd-modular --strip-components=1
cd /opt/auditd-modular
sh scripts/build.sh --check && echo "programs ready"
```

Optional, but recommended: `sh scripts/discover.sh` prints a read-only summary of the host (kernel, auditd, NSS,
AppArmor/SELinux, services, disks) that the next steps refer to. To build the programs yourself instead, see
[Building from source](#building-from-source).

### 2. Install auditd

```sh
apt-get install -y auditd          # Debian / Ubuntu
# dnf install -y audit             # RHEL / Fedora
```

### 3. Install Laurel

Pick the build: use **glibc** if `/etc/nsswitch.conf` lists `systemd`, `sss` or `ldap` for `passwd`/`group`
(Ubuntu does), otherwise the static **musl** build is fine. Verify the SHA-256 against the digest shown on the
release page.

```sh
cd /tmp
curl -fsSLO https://github.com/threathunters-io/laurel/releases/download/v0.8.2/laurel-0.8.2-x86_64-glibc.tar.gz
echo "c9b495acf67e9941760b24308145b513b2ee2a0a5bfe0a5bd70d5133c27c6e6c  laurel-0.8.2-x86_64-glibc.tar.gz" | sha256sum -c
tar -xzf laurel-0.8.2-x86_64-glibc.tar.gz
install -m 0755 laurel-0.8.2-x86_64-glibc/bin/laurel /usr/local/sbin/laurel
useradd --system --home-dir /var/log/laurel --create-home _laurel
laurel --version
```

### 4. Prepare the host

```sh
# The distribution's default rules contain -D and would load after our 00-base; move them away
mkdir -p /root/auditd-modular-backup/distro-default
mv /etc/audit/rules.d/audit.rules /root/auditd-modular-backup/distro-default/ 2>/dev/null || true
```

Check the host-specific values before deploying:
- `rules.d/25-evasion-advanced.rules` watches `/dev/mem`; the raw-read watches of your disks are generated per host by `deploy.sh --host-rules`
  (`sd*`, `vd*`, `nvme*`, ... from `/sys/block`).
- `laurel/config.toml` labels known services (`label-exe`); add the ones this server runs.

### 5. Deploy

`deploy.sh` is a **dry run** unless `--apply` is given, and backs up every file it replaces to
`/root/auditd-modular-backup/<timestamp>/`.

```sh
cd /opt/auditd-modular
sh scripts/deploy.sh --all                  # dry run: shows what would change
sh scripts/deploy.sh --all --apply          # everything
systemctl restart auditd                    # starts Laurel with its config

python3 tests/perf/stress.py --capacity --secs 15        # measure this host's ceiling (twice; take the lowest)
sh scripts/deploy.sh --rules none --ceiling 2500 --apply # tell the capacity monitor (2500 = your result)
```

`--all` = `--laurel --auditd-conf --host-rules --integrity --enrich --capacity --procwatch --dnswatch --enumwatch --flowwatch --collectwatch --stealthwatch --history --net-filter --config --ima --laurel-log ram` with all rule modules.
Single parts: `--laurel`, `--auditd-conf`, `--host-rules`, `--integrity`, `--enrich`, `--capacity`, `--procwatch`, `--dnswatch`, `--enumwatch`, `--flowwatch`, `--collectwatch`, `--stealthwatch`, `--history`,
`--net-filter`, `--ima`, `--rules 00,10,...`
(`--rules none` = no rule module).
Not in `--all`, opt-in: `--tty-audit root` (or `root,admin`, `*`) records what those users type in their sessions
(EventID 134, DET-094; [docs/operations.md](docs/operations.md#terminal-input-tty-audit)). bash lines are
reported as soon as Enter is pressed (shell watcher), even when the session is never closed. `--tty-audit off` ends it.
Commands hidden from the shell history, history cleared and history files changed are told without it, for every user and
without typed text (`--history`, EventID 155, DET-095/DET-096; [docs/operations.md](docs/operations.md#shell-history)).

Also not in `--all`, for hosts that run containers: `--containers` (Docker, containerd, CRI-O, Podman, LXC, each node of a Kubernetes cluster) tells
which container and pod did what, the ways out of it, and what the engine was asked for; `--kube-audit` on the servers of a cluster adds who asked
Kubernetes for what. The watcher runs on the host, without an image or a DaemonSet; where it is installed, `--all` updates it, and says when the audit policy of the cluster is an
older one ([docs/operations.md](docs/operations.md#containers)). A server without a connection to the Internet: [docs/operations.md](docs/operations.md#installation-without-a-connection).

#### Command-line enricher (`--enrich`)
Laurel gives each process event its own command line (`EXECVE.ARGV`), but for the parent only an event ID. The
enricher (service `auditd-modular-enrich`) adds the parent's command line, like Sysmon's `ParentCommandLine`, and
writes the result to `/var/log/auditd-modular/audit.log`: point the SIEM there instead of Laurel's log.

Example from the lab: `sh -c 'echo backup-job; tar -czf /dev/null /etc/hostname; true'` (fields shortened).

Laurel's log (`/var/log/laurel/audit.log`): who started `tar` is only an event ID.
```json
{"ID":"1797238082.713:3801567","SYSCALL":{"ppid":215702,"pid":215703,"comm":"tar","exe":"/usr/bin/tar","key":"tactic_execution",
  "PPID":{"EVENT_ID":"1797238082.710:3801565"}},
 "EXECVE":{"ARGV":["tar","-czf","/dev/null","/etc/hostname"]}}
```
Enricher's log (`/var/log/auditd-modular/audit.log`): the same event, with a Sysmon-style event ID (`EVENT`) and the
parent's command line.
```json
{"ID":"1797238082.713:3801567","EVENT":{"EventID":1,"EventName":"ProcessCreate","DET":["DET-001"],"MITRE":["T1059"]},
 "SYSCALL":{"ppid":215702,"pid":215703,"comm":"tar","exe":"/usr/bin/tar","key":"tactic_execution",
  "PPID":{"EVENT_ID":"1797238082.710:3801565",
          "ARGV":["sh","-c","echo backup-job; tar -czf /dev/null /etc/hostname; true"],
          "ARGV_STR":"sh -c echo backup-job; tar -czf /dev/null /etc/hostname; true"}},
 "EXECVE":{"ARGV":["tar","-czf","/dev/null","/etc/hostname"]}}
```

| Sysmon (event 1) | Auditd-Modular field |
| :--- | :--- |
| `EventID` | `EVENT.EventID` (enricher) |
| `CommandLine` | `EXECVE.ARGV` |
| `ParentCommandLine` | `SYSCALL.PPID.ARGV` / `ARGV_STR` (enricher) |
| `ParentProcessId`, `ParentImage` | `SYSCALL.ppid`, parent event's `SYSCALL.exe` (`PPID.EVENT_ID`) |

When the parent forked without a logged exec (a subshell), the command line is read from `/proc` and marked
`"ARGV_SOURCE":"proc"`; when `bash -c` replaced itself with its last command, the replaced process is in
`SYSCALL.SPAWNED_BY.ARGV`. Other fields and limits: [docs/design.md](docs/design.md#command-line-enricher-optional).

#### Event IDs (`EVENT`)
Every event in the enricher's log starts with `EVENT`: what happened, as a number like Sysmon's `EventID`, plus the
detection (`DET`, see the registry) and MITRE techniques. Numbers 1–29 are used only where the meaning is the same
as in Sysmon; Linux-only events have their own numbers from 100; 0 means not classified.

| EventID | Event | EventID | Event |
| ---: | :--- | ---: | :--- |
| 1 / 5 | ProcessCreate (exec) / ProcessTerminate (exit or killed) | 100–108 | file rename, link, truncate, mode, owner, attributes, read, in-memory file, device node |
| 2 | FileCreateTime (timestomp) | 110–116 | fork, uid change, kill, name change, namespace, mount, exploit primitives |
| 3 | NetworkConnect (outbound, also UDP; trusted system programs filtered) | 120–128 | module unload, kexec, eBPF, socket filter, io_uring, bind, raw socket, /dev/mem, dmesg clear |
| 4 / 16 | audit service state / audit configuration change | 130–135 | account change, crash, firewall change, other services |
| 6 | DriverLoad (kernel module) | 140 / 141 / 142 / 143 | integrity check / capacity warning / process watcher status / enricher lost input |
| 9, 10, 11, 17, 26 | RawAccessRead, ProcessAccess, FileCreate, PipeCreated, FileDeleteDetected | 0 | Other |

Network events (3, 125) also carry `EVENT.Process` (`Image`, `ProcessId`, `ProcessGuid`, `CommandLine`, `User`,
parent) and `EVENT.Network` (`DestinationIp`, `DestinationPort`), so the process behind every connection is named
in the event itself.

Full list, how each number is chosen and the differences from Sysmon: [docs/event-ids.md](docs/event-ids.md).

#### Capacity of each host (`--capacity`, `--ceiling N`)
One copy of each event on disk: auditd writes no raw log and Laurel's log is in RAM; the enricher's log is the
final copy ([docs/design.md](docs/design.md#log-storage-one-copy-on-disk); per host: `--raw-log yes`,
`--laurel-log disk`). Per-host capacity knobs: `--backlog N`, `--no-enrich`. Measure a host's ceiling with
`python3 tests/perf/stress.py --capacity` and its busiest second with `sh scripts/measure.sh 3600`
([docs/performance.md](docs/performance.md#capacity-of-each-server)). `deploy.sh --capacity --ceiling N` installs a
monitor that logs to `/var/log/auditd-modular/capacity.log` when the host goes above that ceiling, its kernel queue
fills or records are lost ([details](docs/performance.md#knowing-when-a-host-goes-above-its-ceiling)).

`--host-rules` runs `scripts/gen-host-rules.sh`, which writes `32-persistence-host.rules` for this host's users and
installed components. Re-run it after adding users or packages. On a production server you may prefer to add the
modules one at a time (`--rules 00,10`, then `11`, `20`, …) and check the noise after each.
`--host-rules` also runs `scripts/gen-laurel-roles.sh`: it looks at the running web servers (nginx, Apache, lighttpd, Caddy,
OpenResty, php-fpm, Tomcat, Jetty) and writes a Laurel label line for each one that runs from a path the shipped config does not
name (`/etc/auditd-modular/laurel-roles.conf`, merged into Laurel's config), so DET-091 sees what they start. Restart auditd to apply.

### 6. Verify

```sh
auditd-modular-version                           # versions: Auditd-Modular, each binary and service, auditd, Laurel, kernel, OS
auditctl -s | grep -E 'enabled|lost|backlog'    # expect: enabled 1, lost 0
systemctl is-active auditd-modular-enrich auditd-modular-procwatch auditd-modular-dnswatch auditd-modular-enumwatch auditd-modular-flowwatch auditd-modular-collectwatch auditd-modular-stealthwatch auditd-modular-shellwatch auditd-modular-capacity   # expect: active ×9
auditctl -l | wc -l                              # number of loaded rules
sh scripts/health.sh                             # processes, backlog, Laurel output and heartbeat
sh tests/acceptance/run.sh $(seq 1 121)           # run from an SSH session (the tests need a login auid)
tail -n 1 /var/log/laurel/audit.log              # one JSON event
```

The tests are non-destructive: they use invalid arguments, their own temporary files, and dot-files that the target
programs ignore. Matching events are saved to `captures/` (not tracked by git).

### 7. Tune

Collect noise for a few days of normal workload, then tune with Laurel labels and filters first:

```sh
sh scripts/noise-install.sh          # hourly summary → /var/lib/auditd-modular/noise/
sh scripts/noise-report.sh 25        # rank noise by key, exe, parent, labels, argv and path
```

Turn off SSH-client "remote monitoring" features (for example in MobaXterm) while measuring: they run several
commands every second in your session. See [docs/operations.md](docs/operations.md#4-tune).

To leave noisy events out of the final log, list them in one file, `/etc/auditd-modular/config.toml`, like a Sysmon
configuration: a rule names EventIDs and fields of the event as they appear in it ([docs/config.md](docs/config.md)).

```sh
grep -m1 '"EventID":1,' /var/log/auditd-modular/audit.log | auditd-modular-enrich --explain --rule   # a rule to start from
auditd-modular-enrich --config-dry-run /etc/auditd-modular/config.toml --input /var/log/auditd-modular/audit.log.1
sh scripts/deploy.sh --config --apply   # check the file, reload the enricher, update the integrity baseline
```

The same file names more files for the kernel to record (an application's secrets, a key directory): a `[[watch]]`
entry (path, access read/write/attr, name) becomes a kernel rule, after this project's own rules, when
`deploy.sh --config --apply` runs ([docs/config.md](docs/config.md#22-watching-more-files-watch)).

New rules start in test mode (events kept, marked `EVENT.ConfigTest`); switch them to `drop` once they mark only what
you meant.

### 8. Protect the configuration

Install the integrity check. Every 15 minutes it compares SHA-256 hashes of
the loaded rules, the config files and the audit binaries with a trusted baseline, and writes
`auditd-modular-integrity OK` or `... ALERT: changed: ...` into the audit log (and syslog) for the SIEM.

```sh
sh scripts/deploy.sh --integrity --apply  # installs the check and its timer; every later --apply refreshes the baseline
auditd-modular-integrity                  # run it by hand: OK or ALERT
```

The rules are not locked (no `-e 2`): rule changes and rollbacks apply at once, and tampering is reported by the
integrity check, the native `CONFIG_CHANGE` records and the SIEM ([docs/operations.md](docs/operations.md#5-protect-the-configuration-integrity-check)).

### Roll back

```sh
sh scripts/rollback.sh    # disables Laurel and moves this project's rules to /root/auditd-modular-backup/; also removes the integrity timer, the enricher, the capacity monitor and the process watcher
```

The rollback is immediate.

### Upgrade

Download the new release as in step 1; unpacking over `/opt/auditd-modular` replaces the project's files (keep a copy
of the files you changed, such as `laurel/config.toml` or `auditd/network-trusted.conf`, and put your changes back).
Then apply it, as a dry run first:

```sh
cd /opt/auditd-modular
sh scripts/deploy.sh --all                 # shows what would change
sh scripts/deploy.sh --all --apply
```

Read the release notes first: some versions also ask for `systemctl restart auditd`.

## Which logs to send to the SIEM

With `deploy.sh --all` (the enricher installed), **send one file: `/var/log/auditd-modular/audit.log`**, one JSON event
per line. Every other log of the host is either a copy of it or its input.

| Log | Send? | Why |
| :--- | :--- | :--- |
| `/var/log/auditd-modular/audit.log` | **Yes** | The final log: every detection with its `EVENT` (EventID, `DET`, `MITRE`), parent command lines, and this project's own status events (EventID 140 integrity check, 141 capacity monitor, 142 process and DNS watchers, 143 enricher). Alert on `ALERT` in EventIDs 140-143. |
| `/var/log/auditd-modular/audit.log.1` ... `.9` | No | Rotated copies of the same file (10 x 50 MB). Let the agent follow the file through rotation (rename), and keep it from reading the old files again. |
| `/var/log/auditd-modular/capacity.log` | No | The same warnings are in the main log as EventID 141 (and in the journal). |
| `/var/log/laurel/audit.log` | No | The enricher's input, the same events without `EVENT` and parent command lines. In RAM by default (tmpfs). Send it only on a host without the enricher. |
| `/var/log/audit/audit.log` | No | auditd's raw log: off by default (`write_logs = no`). The same events unparsed. |

Notes:
- Forward in near real time: root can delete local logs, so a detection counts only once the event has left the host.
- Splunk: install the CIM add-on [`splunk/TA-auditd-modular`](splunk/TA-auditd-modular/README.md) (sourcetype `auditd_modular:json`; package it with `sh scripts/package-splunk.sh`): processes, files, network, DNS, changes and this project's alerts appear in the CIM data models and Enterprise Security.
- Give the SIEM agent read access to `/var/log/auditd-modular` if it does not run as root ([docs/operations.md](docs/operations.md)).
- Without the enricher, send `/var/log/laurel/audit.log` instead (and the integrity and capacity messages come in it as `USER` records).
- Also alert on **no events at all** from a host for several minutes (EventID 140 `OK` arrives every 15 minutes): a silent host is a finding.
- The integrity check also writes to syslog (tag `auditd-modular-integrity`), in case auditd itself is down; collect syslog or
  the journal of the units `auditd`, `auditd-modular-enrich` as well if you want that second path.

## Rule modules

| File | Covers |
| :--- | :--- |
| `00-base.rules` | Buffer, failure mode, error handling |
| `04-exec-privesc.rules` | execs that gain root through a setuid binary (key `tactic_privesc_exec`), `clone` with new namespaces |
| `05-exec-tmpdir.rules` | execs from `/tmp`, `/var/tmp`, `/dev/shm` (key `tactic_execution_tmp`) |
| `10-process-tree.rules` | `execve`/`execveat` |
| `11-fork-tracking.rules` | fork/clone for Laurel's process tree (dropped by Laurel) |
| `12-process-end.rules` | process end (`exit_group`, EventID 5; exit status, link to the exec event) |
| `20-execution-evasion.rules` | memfd, kernel modules, ptrace (attach; writes into another process), bpf, audit tampering |
| `25-evasion-advanced.rules` | process memory access, io_uring, FIFOs (created, opened), namespaces, mounts, raw devices, kill |
| `26-evasion-extended.rules` | root CA store, sysctl and journald config, shell and program history (bash, zsh, Python, MySQL, psql, Node.js, redis-cli, less), doas |
| `27-process-tamper.rules` | `/proc/PID/mem` opened for writing, writes to a running executable (input of EventID 25) |
| `30-persistence.rules` | systemd, cron, ld.so, SSH, PAM, accounts, shell profiles |
| `31-persistence-extended.rules` | generators, user units, init.d, at/anacron, MOTD, udev, module autoload, boot chain, binaries, capabilities |
| `32-persistence-host.rules` | generated per host: per-user files, Python hooks, PAM modules, polkit, D-Bus, dispatchers, package hooks, firewall/AppArmor/SELinux/rsyslog config, CA stores, users' shell and program history |
| `33-decoy.rules` | written per host by `deploy.sh --decoy`: decoy files (DET-127) |
| `34-privesc.rules` | SUID/SGID bits, exploit primitives (userfaultfd, AF_ALG), kexec, chroot, sudo.conf, pam_cap, nsswitch.conf |
| `35-file-delete-timestomp.rules` | timestomp, delete/rename/truncate, log wipe |
| `36-file-drop.rules` | files and directories created in `/tmp`, `/var/tmp`, `/dev/shm` (input of EventID 29 and of hidden names, DET-117) |
| `40-cred-privesc.rules` | chmod, setuid family (the shadow and sudoers watches are in `34-privesc.rules`) |
| `41-discovery.rules` | sudoers, password policy and authentication log read (DET-121 to DET-123) |
| `45-evasion-syscalls.rules` | chown, chattr flags, socket filters, ring buffer clear, process rename, `O_TMPFILE` |
| `46-clock.rules` | the system clock set or adjusted, except adjustments by the time services (EventID 129) |
| `49-network-trusted.rules` | generated per host: watches of the trusted system programs (DET-081); without the enricher also the rules that leave out their connections |
| `50-network-c2.rules` | outbound connect and UDP datagrams (64/32-bit), bind, raw sockets |
| `51-socketcall.rules` | 32-bit `socket` and `setsockopt` through `socketcall(2)` (with the enricher only) |
| `98-openat2.rules` | opens by `openat2(2)`, whose flags only the enricher can read (with the enricher only) |

Firewall rule changes (`NETFILTER_CFG`), crashes (`ANOM_ABEND`), execs that gain file capabilities (`BPRM_FCAPS`) and
group changes (`ADD_GROUP`, `GRP_MGMT`) arrive as native records without a key. Process creation uses the keys
`tactic_execution`, `tactic_execution_tmp` and `tactic_privesc_exec`.
Every event carries its rule key (for example `tactic_persistence_systemd`) in `SYSCALL.key`; the registry maps each
key to its detection, MITRE technique and sources.

## Layout

| Path | Content |
| :--- | :--- |
| `rules.d/` | auditd rule modules, loaded in numeric order by `augenrules` |
| `laurel/config.toml` | Laurel enrichment, labels and filters (Laurel v0.8.2) |
| `auditd/` | auditd plugin file for Laurel and the `auditd.conf` keys to set |
| `scripts/discover.sh` | Read-only host discovery (kernel, arch, auditd, NSS, MAC, services) |
| `scripts/deploy.sh` | Install rules/Laurel config on the host; dry run unless `--apply` (its steps are in `scripts/deploy/`) |
| `scripts/gen-host-rules.sh` | Generate the host-specific persistence rules (module 32) |
| `scripts/gen-laurel-roles.sh` | Label the web servers running on this host for Laurel (DET-091) |
| `ima/ima-policy` | IMA policy `audit func=MODULE_CHECK`: the hash of every kernel module loaded from a file, in EventID 6 (`deploy.sh --ima`) |
| `rust/` | The host programs in Rust ([design](docs/design.md#implementation-rust)); `rust/tables.json` holds the EventID tables |
| `rust/src/bin/enrich/` | Optional enricher `auditd-modular-enrich`: parent command lines, EventIDs (`deploy.sh --enrich`) |
| `rust/src/bin/capacity/` | Optional capacity monitor `auditd-modular-capacity`: logs when the host goes above its ceiling, with the programs that make the most events; `--top 60` shows what uses the resources (troubleshooting) (`deploy.sh --capacity`) |
| `rust/src/bin/net-filter.rs` | `auditd-modular-net-filter`: generates `49-network-trusted.rules` from the config file (with the enricher) or from `auditd/network-trusted.conf` (`deploy.sh --net-filter`) |
| `rust/src/bin/procwatch/` | Process watcher `auditd-modular-procwatch`: records every process killed by a signal, from the kernel's process events, every accepted inbound TCP connection, and every process whose program file was deleted or replaced while it runs, or that runs from a memfd (`deploy.sh --procwatch`) |
| `rust/src/bin/shellwatch/` | Shell watcher `auditd-modular-shellwatch`: every change of the shell history, in the shell (probes on bash's functions through tracefs) and in the history files (`deploy.sh --history`), and each line typed into an interactive bash, as soon as Enter is pressed, for the users of `deploy.sh --tty-audit` |
| `rust/src/bin/enumwatch/` | Discovery watcher `auditd-modular-enumwatch`: programs that read the list of processes, or information about the host without belonging to a package, whatever their name (kernel probes through tracefs, fanotify) (`deploy.sh --enumwatch`) |
| `rust/src/bin/flowwatch/` | Byte count watcher `auditd-modular-flowwatch`: how many bytes each process sends, to where, large uploads and new senders (sums in the kernel, tracefs) (`deploy.sh --flowwatch`) |
| `rust/src/bin/collectwatch/` | Collection watcher `auditd-modular-collectwatch`: capture devices, hooks, password prompts, bulk reads, archives, forged ARP, database clients (kernel probes, tracefs) (`deploy.sh --collectwatch`) |
| `rust/src/bin/stealthwatch/` | Stealth watcher `auditd-modular-stealthwatch`: programs, processes, mounts, accounts and services that hide or pass for others (`/proc`, kernel probes, tracefs) (`deploy.sh --stealthwatch`) |
| `rust/src/bin/contwatch/` | Container watcher `auditd-modular-contwatch`: containers and pods, what is done in them, ways out, and what Docker, Podman and Kubernetes were asked for (kernel probes or Tetragon, the engines' events, the API server's audit log) (`deploy.sh --containers`, `--kube-audit`) |
| `containers/` | The audit policy for the API server of Kubernetes, and the policies and settings for Tetragon on older kernels |
| `rust/src/bin/dnswatch/` | DNS watcher `auditd-modular-dnswatch`: records every DNS query sent over UDP with its name, type and answer, and the process that sent it (`deploy.sh --dnswatch`) |
| `splunk/TA-auditd-modular/` | Splunk add-on: the enricher's log mapped to the CIM data models (Endpoint, Network Traffic, DNS, Change, Alerts) ([its README](splunk/TA-auditd-modular/README.md)) |
| `scripts/package-splunk.sh` | Checks the Splunk add-on and builds its installable package, `dist/TA-auditd-modular-<version>.tgz` |
| `scripts/build.sh` | Builds the host programs (`cargo build --release --locked`); `deploy.sh` runs it when they are missing or stale |
| `tests/event-ids/check.py` | Checks that the enricher's event-ID tables (`rust/tables.json`) and its classification match docs/event-ids.md and the registry |
| `scripts/health.sh` | `lost`/backlog, processes, Laurel logs, heartbeat |
| `scripts/version.sh` | Versions of everything, installed by `deploy.sh` as `auditd-modular-version`: the deployed Auditd-Modular version (commit, date, options, from `/etc/auditd-modular/deployed`), each binary (read from the file, never run) and its service, the rule files and loaded rules, auditd and its package, kernel audit status, Laurel, kernel, OS, systemd. The binaries also answer `--version` |
| `scripts/rollback.sh` | Disable Laurel, remove this project's rules, the integrity timer, the enricher, the capacity monitor and the process watcher |
| `scripts/measure.sh` | CPU, events/s, backlog and lost over a time window |
| `scripts/noise-install.sh` | Install (or `--remove`) the hourly noise summary cron job |
| `scripts/noise-summary.sh` | Summarize the previous hour of Laurel output into `/var/lib/auditd-modular/noise/` |
| `scripts/noise-report.sh` | Rank noise sources over all collected hours (tuning input) |
| `scripts/offline-bundle.sh`, `scripts/offline-install.sh` | Everything for a server without a connection in one archive, made on a machine that has one; and its installation there |
| `tests/acceptance/run.sh` | Non-destructive acceptance tests (helpers in `lib.sh`, the tests by topic in `cases/`) |
| `tests/perf/stress.py` | Per-module load test with a backlog guard ([docs/performance.md](docs/performance.md)); its parts are in `tests/perf/stresslib/` |
| `tests/perf/challenge.py` | Challenge suite: production-shaped load, each item with a resource budget (PASS/FAIL) |
| `tests/enrich/follower.py` | Offline test: the enricher follows Laurel's rotations and reports lost files |
| `tests/enrich/compare.sh` | The enricher's fast path against its reference path (`--slow`) on Laurel's current log |
| `tests/scripts/check.sh` | The shell scripts: syntax under dash and bash, option handling and exit status (changes nothing) |
| `tests/splunk/check.py` | The Splunk add-on on the enricher's log, without Splunk: a simulator of the features it uses; checks the indexed EventID, the watcher records, the CIM values, and that every EventID is mapped or listed as unmapped |
| `cd rust && cargo test --release` | Unit tests of the host programs: JSON output, caches, rotation, fast path = reference path on unusual lines, config and `[[watch]]` checks, generic tools, capacity limits, procwatch encoding |

## Documentation

| Document | Content |
| :--- | :--- |
| [docs/design.md](docs/design.md) | Principles, pipeline, rule-writing rules, Laurel config, JSON fields, tested environments, limitations |
| [docs/detection-registry.md](docs/detection-registry.md) | Every detection with its MITRE mapping, technical sources and test status |
| [docs/attack-coverage.md](docs/attack-coverage.md) | ATT&CK coverage by tactic and technique, generated from the registry (`scripts/gen-attack-map.py`); interactive matrix in `docs/index.html` (the GitHub Pages root) |
| [docs/event-ids.md](docs/event-ids.md) | Sysmon-style event IDs (`EVENT`) of the enricher's log: numbers, how they are chosen, differences from Sysmon |
| [docs/network.md](docs/network.md) | Network connections (EventID 3): what is recorded, the trusted list and the ways around it |
| [docs/performance.md](docs/performance.md) | Load test results per module, pipeline capacity, findings |
| [docs/operations.md](docs/operations.md) | Prepare, deploy, test, tune, protect (integrity check) and roll back in detail |
| [docs/config.md](docs/config.md) | The config file: leave noisy events out of the final log by any field, like a Sysmon configuration |
| [docs/roadmap.md](docs/roadmap.md) | Coverage compared with Sysmon: what is covered, what is planned, what is left to other tools |
| [docs/exfiltration-roadmap.md](docs/exfiltration-roadmap.md) | Plan for exfiltration: every ATT&CK method, the stealthy ways, what to build and in which order |
| [docs/collection-roadmap.md](docs/collection-roadmap.md) | Collection: every ATT&CK method for Linux, the stealthy ways, what is built and what a host cannot see |
| [docs/stealth-roadmap.md](docs/stealth-roadmap.md) | Stealth: every ATT&CK method for Linux, how each is told, the ways around it and what a host cannot see |
| [docs/container-roadmap.md](docs/container-roadmap.md) | Containers and Kubernetes: every ATT&CK method, the ways out of a container, what hears what, and what has not been tried yet |

Host addresses, inventories, test reports and captured events are kept out of git (see `.gitignore`).

## Building from source

Build from source to follow the `main` branch, to change the programs, or for hosts whose glibc is older than 2.34.
The enricher, process watcher, capacity monitor and network trusted list generator are written in Rust
([design](docs/design.md#implementation-rust)); `deploy.sh` installs them from `rust/target/release/` to
`/usr/local/sbin/`.

```sh
apt-get install -y git cargo       # Debian / Ubuntu (rustc comes with cargo)
# dnf install -y git cargo         # RHEL / Fedora
cd /opt
git clone https://github.com/Mohammad-Mirasadollahi/auditd_modular.git auditd-modular
cd /opt/auditd-modular
sh scripts/build.sh                # cargo build --release --locked → rust/target/release/
sh scripts/build.sh --check && echo "programs ready"
```

Then continue with [step 2](#2-install-auditd). The first build downloads the pinned dependencies
(`rust/Cargo.lock`) from crates.io and takes 1 to 2 minutes on 2 vCPU. The programs need only glibc and
`libgcc_s`, so the compiler can be removed afterwards (`apt-get purge cargo rustc`). The repository uses Git's
SHA-256 object format; Git older than 2.29 cannot clone it (download the source archive of a release instead).

`deploy.sh` checks the programs before it changes anything: with cargo installed it builds them when the sources are
newer; without cargo it uses `rust/target/release/` as it is, and stops with an error when there are no programs.
After `git pull`, run `sh scripts/build.sh` (or let `deploy.sh` do it).

**Build once, copy to hosts without a compiler.** Build on a machine with the **same or an older glibc** than the
hosts (for example the oldest distribution release in the fleet), then copy the repository with the programs:

```sh
# on the build machine
cd /opt/auditd-modular && sh scripts/build.sh
cd /opt && tar -czf /tmp/auditd-modular.tar.gz --exclude=.git --exclude=captures \
    --exclude=deps --exclude=build --exclude=.fingerprint --exclude=incremental \
    auditd-modular                 # with the programs in rust/target/release/, without cargo's work files
# on each host (as root)
tar -xzf auditd-modular.tar.gz -C /opt
ldd --version | head -n 1          # glibc of the host: same or newer than the build machine's
```

## License

[Apache License 2.0](LICENSE)
