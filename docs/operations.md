# Operations

All scripts run **on the server as root**, from a copy of this repository: a release unpacked to
`/opt/auditd-modular` ([README, step 1](../README.md#1-download-the-latest-release)) or a git clone.

## 1. Prepare a host
1. Discover the host: `sh scripts/discover.sh` (read-only). Check kernel and architecture, auditd version,
   disk device names (for `25-evasion-advanced.rules`), `nsswitch.conf` (glibc Laurel build if `systemd` NSS is used),
   SELinux or AppArmor, and the main services (for Laurel labels).
2. Install auditd from the distribution and Laurel v0.8.2 from its release page (verify the SHA-256), create the
   `_laurel` user, as described in Laurel's `INSTALL.md`.
3. Move the distribution's default rules file away (Ubuntu: `/etc/audit/rules.d/audit.rules` contains `-D`).

## 2. Deploy
`scripts/deploy.sh` is a **dry run** unless `--apply` is given. It backs up every file it replaces to
`/root/auditd-modular-backup/<timestamp>/`, then runs `augenrules --load`.

Everything at once: `--all` installs Laurel, the auditd settings, every rule module, the host rules, the integrity
check, the command-line enricher, the capacity monitor, the process watcher and the network trusted list. The rules
are never locked: a `99-finalize.rules`
(`-e 2`) left by an earlier version is moved to the backup folder (the kernel keeps the lock until the next reboot).

The enricher, capacity monitor, process watcher and network trusted list generator are compiled programs (Rust,
[design](design.md#implementation-rust)). `deploy.sh` installs them from `rust/target/release/` and builds them
first (`sh scripts/build.sh`) when they are missing or older than `rust/` and `cargo` is installed. A release
([README, step 1](../README.md#1-download-the-latest-release)) has them built (glibc 2.34+); otherwise build them
([README, Building from source](../README.md#building-from-source)).

```sh
sh scripts/deploy.sh --all                          # dry run: shows every change
sh scripts/deploy.sh --all --apply
systemctl restart auditd                            # starts Laurel with its config
python3 tests/perf/stress.py --capacity --secs 15   # twice, off-peak; take the lowest
sh scripts/deploy.sh --rules none --ceiling N --apply   # this host's ceiling for the capacity monitor
```

Step by step instead:

```sh
sh scripts/deploy.sh --rules 00,10                          # dry run: show the diff
sh scripts/deploy.sh --rules 00,10 --laurel --auditd-conf --apply
systemctl restart auditd                                    # needed after any Laurel config change
```

Host-specific persistence rules (module 32) are generated on the host. Re-run after adding users, Python versions or
packages such as polkit or a web server:

```sh
sh scripts/gen-host-rules.sh                    # print what would be generated
sh scripts/deploy.sh --rules 31 --host-rules --apply
```

Optional, for Sysmon-style `ParentCommandLine` ([design](design.md#command-line-enricher-optional)): install the
command-line enricher and point the SIEM at its log, `/var/log/auditd-modular/audit.log`, instead of Laurel's:

```sh
sh scripts/deploy.sh --rules none --enrich --apply   # --rules none: only the enricher, no rule module
systemctl status auditd-modular-enrich
```

On its first start it reads Laurel's existing logs to learn command lines, then writes only new events (the SIEM
already has the old ones). If the SIEM agent does not run as root, give it read access to `/var/log/auditd-modular`
(group `_laurel`, mode 0640 files in a 0750 directory).

Recommended order: `00,10` with Laurel first, then add one module at a time (`11`, `04`, `05`, `20`, `25`, `26`, `30`, `31` + host rules, `34`, `35`, `40`, `45`, `50`),
measuring cost and noise after each (`sh scripts/measure.sh 120`) and running its acceptance tests.

## 3. Test
`tests/acceptance/run.sh` runs non-destructive tests (invalid arguments, dot-files that consumers ignore, the
test's own temporary files) and saves matching events to `captures/`. It exits 1 when a test failed.

All the other tests, after a change (none of them changes the host; as root):

```sh
cd rust && cargo test --release && cd ..     # unit tests
python3 -I tests/event-ids/check.py          # EventID tables = docs/event-ids.md and the registry
python3 -I tests/config/check.py             # the config file on Laurel's current log
sh tests/enrich/compare.sh                   # fast path = reference path on Laurel's current log
python3 -I tests/enrich/follower.py          # following Laurel's rotations
sh tests/scripts/check.sh                    # the shell scripts: syntax, options, exit status
python3 -I tests/splunk/check.py             # the Splunk add-on on the enricher's log (no Splunk needed)
```

```sh
sh tests/acceptance/run.sh                  # core tests 1–9
sh tests/acceptance/run.sh 10 11 12 13 14   # module 20
```

| Tests | Module |
| :--- | :--- |
| 1–9 | core (process tree, labels, timestomp, delete, network, FIFO, LD_PRELOAD, HUP, lost) |
| 10–14 | 20 |
| 6, 15–20 | 25 |
| 21–28 | 30 |
| 3, 4, 29, 30 | 35 |
| 31–34 | 40 |
| 5, 35 | 50 |
| 36–39 | 31 |
| 40–42 | 32 (generated) |
| 43 | 05 |
| 44, 45 | 26 |
| 46–50 | 45 |
| 51 | 32 (generated, defense evasion) |
| 52 | kernel `NETFILTER_CFG` (no rule) |
| 53 | Laurel `execve-env` (`HISTFILE`) |
| 54 | 04 |
| 55–57 | 34 |
| 58 | native records `ANOM_ABEND`, `BPRM_FCAPS`, `ADD_GROUP` (no rule) |
| 59 | Laurel `execve-env` (`GLIBC_TUNABLES`, `GCONV_PATH`) |
| 60 | integrity check (`deploy.sh --integrity`; skipped when not installed, or while an old lock is active) |
| 61 | command-line enricher (`deploy.sh --enrich`; skipped when not installed): `PPID.ARGV` from an exec and from `/proc`, `SPAWNED_BY.ARGV` |
| 67 | 20: watch on `/etc/auditd-modular/` (DET-007) |
| 68 | config file in the running enricher: test mode marks `EVENT.ConfigTest`, drop leaves the event out of the final log (it stays in Laurel's), other events untouched; the operator's file is put back |
| 69 | filters moved into the config file: threads, forks, loopback (also `::ffff:127.0.0.1`), cgroupfs xattrs reach Laurel's log and are left out of the final log; a control address and a `/sys/fs/cgroup/../..` path are kept |
| 70 | `[[watch]]` of the config file: `deploy.sh --config --apply` writes and loads `98-config-watch.rules`; read of the file EventID 106, write 11, key = the watch's name, no DET; `/etc/shadow` keeps the project key (DET-025); removed again with the skip rule in order (skipped when the host has its own watches) |

`sh scripts/health.sh` checks `lost`, backlog, the processes and Laurel's output.

`auditd-modular-version` (installed by every `deploy.sh --apply`; `sh scripts/version.sh` from a copy of the repository)
prints the version of each part: the Auditd-Modular version, git commit, date and options of the last deploy
(`/etc/auditd-modular/deployed`), the version of each installed binary and the state of its service, the rule files
and the number of loaded rules, auditd (and its package), the kernel audit status, Laurel, the kernel, the OS and
systemd. It changes nothing and runs no binary of this project: their version is read from the file (each one carries
the text `auditd-modular-version=X;`). Each binary also answers `--version` (or `-V`) and exits at once.

The log says the same from the moment each part starts, so after an update or a config change the SIEM shows which
version was in use when: every daemon writes its version in its start record (`auditd-modular-enrich INFO started
version=X deployed=X commit=GIT config=PATH`, EventID 143; `auditd-modular-procwatch INFO started version=X` and the DNS
watcher's, 142; `auditd-modular-capacity INFO started version=X`, 141), and the enricher writes, at start and after
each reload, the config file's SHA-256, time and `revision` label (`INFO config_loaded ... sha256=HEX modified=TIME
revision="TEXT"`, [config.md](config.md#9-modes-counters-and-alerts)).

Load test (per module, with a backlog guard): `python3 tests/perf/stress.py --noauid`. Results and capacity of the
lab host: [performance.md](performance.md).

Capacity of each server: measure the busiest second with `sh scripts/measure.sh 3600` (`peak_events_per_s`) at peak
time, and the ceiling off-peak with `python3 tests/perf/stress.py --capacity --secs 15` (twice, take the lower). Keep
the peak below half of the ceiling. To raise one host's ceiling: `--no-enrich` or `--backlog N` (per host; measured
effects in [performance.md](performance.md#raising-the-ceiling)).

Challenge suite (budgets per item, PASS/FAIL): `python3 tests/perf/challenge.py`; run it after any change to the
rules, Laurel's config or the daemons, before production ([performance.md](performance.md#challenge-suite)).

### Log storage (one copy on disk)
By default (`deploy.sh --all`) auditd writes no raw log and Laurel's log is in RAM (`/var/log/laurel` is a 128 MB
tmpfs, `var-log-laurel.mount`); the enricher's `/var/log/auditd-modular/audit.log` is the only copy on disk
([design.md](design.md#log-storage-one-copy-on-disk)). Per host:

| Need | Command |
| :--- | :--- |
| `ausearch` / `aureport` on this host | `sh scripts/deploy.sh --rules none --raw-log yes --apply`, then `systemctl restart auditd` |
| Laurel's log on disk again | `sh scripts/deploy.sh --rules none --laurel-log disk --apply` |
| Laurel's log in RAM | `sh scripts/deploy.sh --rules none --laurel-log ram --apply` |

A switch of `--laurel-log` stops auditd for a few seconds, waits until the enricher has read Laurel's log to its end,
carries Laurel's process state over, mounts or unmounts, and starts everything again. If the enricher falls behind
by more than Laurel's RAM buffer (5 files of 16 MB: about a minute at 1 000 events/s, hours at rest), it writes
`auditd-modular-enrich ALERT input_lost` (EventID 143; `reason=behind`: Laurel rotated files away unread, events are
missing; `partial` and `restart`: the saved position was unusable, events may repeat): alert on it in the SIEM. auditd 4.1.2 can crash (SEGV)
while it stops; systemd starts it again normally (lab, also seen before this change).

## 4. Tune
Collect noise for several days of normal workload before changing anything:

```sh
sh scripts/noise-install.sh            # hourly cron job → /var/lib/auditd-modular/noise/*.jsonl
sh scripts/noise-report.sh 25          # rank noise by key, exe, parent, labels, argv and path
sh scripts/noise-install.sh --remove   # stop collecting (data is kept)
```

Summaries cover UTC hours; `complete = false` means that hour started before the oldest retained log.
Measure with no interactive monitoring running: SSH clients with a remote-monitoring bar (for example MobaXterm) run
`head`, `tail`, `df`, `who` and `sleep` every second in the session, about 500 `tactic_execution` events per minute
(found in the lab). Turn that feature off rather than filtering it.
On a host with the enricher, every exclusion is a rule of the config file (below), including the filters this
project ships (forks, threads, cgroup xattrs, loopback, trusted network programs: rules named `builtin-*`). A kernel
`never` rule saves more CPU; use one only for very high volume from an exact `exe` + path, placed before the rule it
excludes. Without the enricher, use Laurel labels and filters.

For everything else, the config file `/etc/auditd-modular/config.toml` ([config.md](config.md)) drops events from
the final log by any field of the event, after enrichment:

1. `grep -m1 '"EventID":N,' /var/log/auditd-modular/audit.log | auditd-modular-enrich --explain --rule` prints a rule
   from a noisy event (program, user, parent); narrow it down and add it with `mode = "test"`.
2. `auditd-modular-enrich --config-dry-run /etc/auditd-modular/config.toml --input /var/log/auditd-modular/audit.log.1`
   shows how many events each rule would take, with samples.
3. `sh scripts/deploy.sh --config --apply` checks the file, reloads the enricher (`systemctl reload`), and records the
   integrity baseline. A file with errors is not loaded; the rules in use stay.
4. Marked events carry `EVENT.ConfigTest`; when they are the ones you meant, set `mode = "drop"` and apply again.

Each hour the enricher reports how many events each rule took (`INFO config_stats`, EventID 143). Write rules on the
program and the user, not on command lines alone (an attacker chooses those). EventIDs 4, 16, 140–143 and
audit-tampering events cannot be dropped.

To record a file of this host that no module watches (an application's secrets, a key directory), add a `[[watch]]`
entry to the same file and run `deploy.sh --config --apply`: it writes `/etc/audit/rules.d/98-config-watch.rules`,
loads it and regenerates the skip rule; a reload of the enricher alone does not change kernel rules. The events have
the watch's name as `SYSCALL.key`, an EventID by syscall (read 106, write 11) and no DET; check their volume with
`auditd-modular-capacity --top 60` ([config.md section 22](config.md#22-watching-more-files-watch)).

## 5. Protect the configuration: integrity check
Set `filter-action = "drop"` and disable `[filterlog]` in `laurel/config.toml` first.

The rules are **not locked** (no `-e 2`): rule changes, fixes of noisy rules and rollbacks apply at once, without a
reboot. Tampering stays visible: every rule change or disable writes a native `CONFIG_CHANGE` record with the user's
`auid` and the key; DET-007 watches the audit and Laurel files and `/etc/auditd-modular/` (the config file); DET-001 records the `auditctl`/`systemctl` command
line; and the integrity check below compares everything with a trusted hash baseline. **Forward the logs to the SIEM
in near real time**: root can delete local logs, so detection depends on the events leaving the host first.

### Integrity check (DET-078)
`sh scripts/deploy.sh --integrity --apply` installs `/usr/local/sbin/auditd-modular-integrity` and a systemd timer
(every 15 minutes, first run 5 minutes after boot). It compares SHA-256 hashes of the loaded kernel rules
(`auditctl -l`), the enabled flag, the rule and config files, and the auditd/auditctl/augenrules/Laurel binaries
against a baseline in `/var/lib/auditd-modular/`, and checks that auditd and Laurel are running. Every file is hashed at every
run. Only the check of the skip rule is remembered: its answer depends on the kernel, the loaded rules and the generated file, so it is
asked again when one of them changed, after each start of the host, once a day, and at every run while the answer is not good.
The result is written into the audit trail as a `USER` record (`auditctl -m`), text
`auditd-modular-integrity OK: ...` or `auditd-modular-integrity ALERT: changed: kernel-rules, file /etc/...`,
and to syslog with tag `auditd-modular-integrity` (in case auditd itself is down).
- SIEM: alert on `ALERT`, and on no `OK` message for more than 30 minutes (timer stopped or host silent).
- `ALERT: lost N audit records since the last check` (counted at the start of each run) means the kernel queue was full and records were dropped
  (`--backlog_wait_time 0` drops instead of stalling the host): a flood (possibly an attempt to hide activity) or
  sustained overload. Look at the top keys/exe of that window (`scripts/measure.sh`) and the kernel log
  (`audit: backlog limit exceeded`).
- `ALERT: auditd dropped N events for Laurel since the last check`: auditd's queue to Laurel (`q_depth`) was full
  and auditd dropped events before Laurel saw them; the kernel's `lost` counter does not show this. Same causes as
  above, or Laurel is too slow for the load ([performance](performance.md#plugin-queue)); `journalctl -u auditd`
  shows when (`queue to plugins is full`).
- `skip rule hides: ...`: a loaded rule may never fire, because `02-skip-unwatched.rules` ends the kernel's walk before it
  (a rule added by hand after the last deploy: `b64:NAME`, `gate-stale`, `new-watch-permissions:P`), or a part of that file is not
  loaded (`not-loaded:N-of-M`). Run `sh scripts/deploy.sh --rules none --apply` to regenerate it.
- `capacity monitor not running`: the service `auditd-modular-capacity` is installed but stopped (see below).
- `procwatch not running`: the service `auditd-modular-procwatch` is installed but stopped: killed processes are
  not recorded on the victim side (see below).
- `dnswatch not running`: the service `auditd-modular-dnswatch` is installed but stopped: DNS queries are not
  recorded (see below).
- `shellwatch not running`: the service `auditd-modular-shellwatch` is installed but stopped: changes of the shell
  history (EventID 155) are not told, and typed lines arrive only when the shell exits (TTY auditing).
- `enumwatch not running`: the service `auditd-modular-enumwatch` is installed but stopped: programs that read the list of
  processes and other information about the host are not recorded.
- `flowwatch not running`: the service `auditd-modular-flowwatch` is installed but stopped: the bytes that leave the host are not counted.
- `collectwatch not running`: the service `auditd-modular-collectwatch` is installed but stopped: EventIDs 160 to 165 are not produced.
- `stealthwatch not running`: the service `auditd-modular-stealthwatch` is installed but stopped: EventIDs 166 to 170 are not produced.
- Every `deploy.sh --apply` records a new baseline, so planned changes do not alert. After a manual change, run
  `auditd-modular-integrity --baseline`.
- Root can change the baseline or stop the timer too, but those actions are recorded (the baseline file is watched,
  key `tactic_evasion_tamper`; `systemctl stop` is in the exec event) and the missing `OK` message is itself the alert.

### Capacity monitor
`sh scripts/deploy.sh --capacity --ceiling N --apply` (N from `tests/perf/stress.py --capacity`) reports when this
host goes above its ceiling: `/var/log/auditd-modular/capacity.log`, the journal and a `USER` record
`auditd-modular-capacity WARN|ALERT <reasons> ... top1_exe=... top1_key=...` (the three biggest sources of the window). SIEM: alert on `ALERT` (`queue_filling`, `records_lost`); collect
`WARN` (`near_ceiling`, `over_ceiling`) per host to see which server needs a higher ceiling. Levels and the knobs to
raise it: [performance.md](performance.md#knowing-when-a-host-goes-above-its-ceiling).

### When a host is slow because of audit
Run `auditd-modular-capacity --top 60` as root: CPU of each part of the pipeline, events per second, the kernel queue,
and the programs that make the most events, with what the config file drops and a hint per program
([performance.md](performance.md#what-uses-the-resources-auditd-modular-capacity---top)). It writes nothing; a capacity
`WARN`/`ALERT` line names the same top sources for the window it reports.

Each watcher and the enricher has a limit for its memory (`MemoryMax=` in its unit, 64 to 512 MB) and since 2026-12-23 one for what it has
in swap (`MemorySwapMax=64M`). The kernel ends a service that passes both, and systemd starts it again within seconds: `systemctl show -p NRestarts
auditd-modular-enumwatch` counts that, and its end is EventID 4. What a service takes now is in `systemctl status`.

### Network trusted list
With the enricher, the trusted programs are `builtin-net-*` rules of the config file; add this host's own (a UDP log
shipper, a DNS/NTP server this host runs, a monitoring agent) as rules there, with the same three conditions, and run
`deploy.sh --config --apply`: it also writes the DET-081 watches of those programs into `49-network-trusted.rules`.
Without the enricher:
`deploy.sh --net-filter` (part of `--all`) writes `/etc/audit/rules.d/49-network-trusted.rules` from
`auditd/network-trusted.conf` and `/etc/auditd-modular/network-trusted.conf` (this host's additions: a UDP log
shipper, a DNS/NTP server this host runs, a monitoring agent). Format: `path user(s) reason`. Run it again after
installing or upgrading a listed program (a snap refresh changes the snap path), then it reloads the rules. An
event with key `tactic_evasion_net_filter` (DET-081) means a trusted program was changed or hardlinked: expected
during package upgrades (exe `dpkg`), otherwise investigate. Details: [network.md](network.md).

### Process watcher
`sh scripts/deploy.sh --procwatch --apply` (part of `--all`) installs `auditd-modular-procwatch`. It writes a `USER`
record `auditd-modular-procwatch KILLED pid=... signal=... comm=... cmdline=...` (EventID 5, DET-080) for every
process killed by a signal, whatever sent it, and its own state (`INFO started`, `INFO stopping`, `ALERT events
lost`, EventID 142). SIEM: alert on `ALERT`, on a `SERVICE_STOP` of the unit (EventID 4) and on `started` outside a
deploy or a reboot. Who killed a process: the EventID 112 event whose `OBJ_PID.opid` is its `pid`. Details and the
ways around it: [event-ids.md](event-ids.md#killed-processes-process-watcher).

The same service writes `auditd-modular-hostwatch SOCKET_SHELL`, `CPU_NETWORK` (156), `KERNEL_HELPER`, `HIDDEN_PROCESS` (EventIDs 150, 152,
151) and `MEMORY_OPEN` (EventID 10): alert on each of them
([event-ids.md](event-ids.md#state-of-the-host-process-watcher)). To look for hidden processes at once:

```bash
auditd-modular-procwatch --hidden-scan
```

### Correlated detections
Password guessing, mass deletes, downloads that are run and the like are marked on the event that completes them:
alert on `EVENT.DET`, read `EVENT.Burst`, `EVENT.Download`, ... for the reason. A false alarm of a known program is left out
with an `[[exclude]]` rule on these fields ([config.md](config.md)); the limits are constants in
`rust/src/bin/enrich/detect/`. DET-112 (every outbound `ssh`) is for hunting, not for alerts.

The watches of credential files (DET-099) and runtime sockets (DET-102) are made for the accounts and programs of the
host: run `sh scripts/deploy.sh --host-rules --apply` after adding a user or installing Docker or Kubernetes. A program that
reads its own credential file daily: copy `builtin-cred-git` in the config file for it, with its program and its file. Without the enricher these
filters do not apply, so ssh's own reads of its keys are logged too.

### DNS watcher
`sh scripts/deploy.sh --dnswatch --apply` (part of `--all`) installs `auditd-modular-dnswatch`. It writes a `USER`
record `auditd-modular-dnswatch QUERY pid=... type=... status=... server=... owner=... exe=... name=... results=...`
(EventID 22, DET-088) for every DNS query a process sends over UDP, with the process that sent it, and its own state
(`INFO started`, `INFO stopping`, `WARN`, `ALERT dropped=N`, EventID 142). It finds the process exactly for most
queries from the socket itself; for a program that closes its socket within milliseconds it uses the
`connect`/`sendto` record of module 50, so keep module 50 loaded. SIEM: alert on `ALERT`, on a `SERVICE_STOP` of the
unit (EventID 4); hunt on names (`name`), `NXDOMAIN` bursts, `TXT` queries and unusual programs (`exe`). Fields,
`owner` values and what it cannot see: [event-ids.md](event-ids.md#dns-queries-dns-watcher).

### Discovery
`sh scripts/deploy.sh --enumwatch --apply` (part of `--all`) installs the discovery watcher: EventID 153 (DET-128) for a
program, other than ps and the like, that reads the list of processes, and EventID 154 (DET-130, DET-131) for a program of no
package that reads connections, modules, logs, ... or surveys the host. It does not go by command names. A monitoring agent
that was not installed as a package does the same all day: put its program in `/etc/auditd-modular/enumwatch.conf` as `IGNORE=/path/of/agent,/opt/monitor/` and restart the service.

`sh scripts/deploy.sh --decoy /root/.db-backup.cnf,/srv/passwords.txt --apply` (not part of `--all`) watches files that nobody has a
reason to open (DET-127). A path that does not exist is made, with made-up credentials in it; an existing file is watched as
it is. Give all of them each time: the rule file is written new. `--decoy off` removes the rules and moves the files made
here to the backup. Do not write the names down where an attacker reads them, and leave the directory out of backup and
indexing programs.

What to alert on: DET-127, DET-131, DET-119, and DET-129 with any of DET-119 to DET-130 (a scan, a list of processes or a read
of sudoers by a program that no package installed). DET-118 is a label for hunting; DET-111 says that one session ran
many. The first days show which programs of the host do such things as their work: exclude them ([config.md](config.md)).

### Bytes sent
`sh scripts/deploy.sh --flowwatch --apply` (part of `--all`) installs the byte count watcher: EventID 158 (DET-132) says how much a process sent to
which host, EventID 159 (DET-133, DET-134) tells a large upload and a program that sends to a network for the first time. Alert on
159; use 158 to answer "how much, and where to" for any other alert. For the first 7 days DET-134 only learns: install it while the
host is known to be clean. The limits are in `/etc/auditd-modular/flowwatch.conf` (then restart the service):

```
MIN_BYTES=10k
LARGE=50M
NEW=1M
LEARN_DAYS=7
```

A backup or a mirror is a large upload every night: exclude it by its program *and* its destination ([config.md](config.md)). To learn
again, stop the service and remove `/var/lib/auditd-modular-flowwatch/senders`. `WARN only TCP connections ...` (EventID 142) means a kernel
before 6.5 ([limits](detection-registry.md#exfiltration-det-132-to-det-134)).

### Data gathered
`sh scripts/deploy.sh --collectwatch --apply` (part of `--all`) installs the collection watcher (Linux 6.6 with BTF): EventIDs 160 to 165 for programs that open
a keyboard, screen, microphone or camera, hook a library, read or copy many private files, make an archive of them, forge ARP, or use a
database from a login session. Alert at once on 160, 161 and 164 on a server: nothing there has a reason to do so. 162 and 163 also tell what backups,
indexing and builds do: the first days show which programs those are. Limits and exceptions are in
`/etc/auditd-modular/collectwatch.conf` (then restart the service):

```
BULK=300
SHARE=100
COPY=100
IGNORE=/usr/bin/restic,/opt/backup/
SHARES=/mnt/projects
MEDIA=/mnt/usb
```

`IGNORE` leaves a program out of everything, so give the path of a program file that only this work uses, never `/usr/bin/tar` or `/usr/bin/python3`; for those
use an `[[exclude]]` with `EVENT.Program.Path` *and* `EVENT.Collection.Object` ([config.md](config.md)). `SHARES` and `MEDIA` name mount points
to treat as a network share or a removable disk. The strongest sign is a chain: 162, then 163, then 159 (upload) of one session.

The rules on databases, Git servers and mailboxes (DET-151 to DET-155) are generated for what the host has: run `sh scripts/deploy.sh --host-rules --apply`
again after installing such a server.

### What hides
`sh scripts/deploy.sh --stealthwatch --apply` (part of `--all`) installs the stealth watcher (Linux 6.6 with BTF): EventIDs 166 to 170 for programs, processes,
mounts, accounts and services that are not what they claim to be. Alert at once on `EVENT.Stealth.Signs` with `renamed_copy`, `kernel_thread`, `reversed_name` or
`invisible_name`, on 168 but `FILE_DISK`, and on 169. The other signs are often honest alone (an administrator's tool in `/opt` holds a lock and has no parent):
look at programs with two or more. Each finding is told once a day. Settings are in `/etc/auditd-modular/stealthwatch.conf` (then restart the service):

```
DELAY=60
IGNORE=/opt/agent/bin/agent,/srv/build/
```

`DELAY` is the shortest sleep that is told, in seconds. `IGNORE` leaves out program files, or everything below a directory that ends in `/`: name only places
that no ordinary user can write to, or an attacker puts the program there. A host that compiles software tells of `made_compiled` all day: name its
build directory. Programs that a language's own installer puts below a home directory belong to no package, so they count as foreign.

The rules on `known_hosts`, mailboxes, Electron applications and firmware (DET-172, DET-177 to DET-179) are generated for what the host has: run
`sh scripts/deploy.sh --host-rules --apply` again after adding users or such applications.

### Kernel module hashes (IMA)
`sh scripts/deploy.sh --ima --apply` (part of `--all`) installs `ima/ima-policy` as `/etc/ima/ima-policy` (one rule,
`audit func=MODULE_CHECK`): the kernel then hashes every kernel module it loads from a file and EventID 6 carries
`EVENT.Module` with the module's name, file and hash ([event-ids.md](event-ids.md#how-the-eventid-is-chosen)). The
kernel takes one IMA policy per boot (Ubuntu: `CONFIG_IMA_WRITE_POLICY` is off): deploy loads it now when none is
loaded yet, otherwise it applies from the next boot; a host that has its own `/etc/ima/ima-policy` keeps it (add the
line to it). Rollback removes the file; the loaded policy stays until the next boot. It only audits: no file is
measured, appraised or refused.

### Shell history
`sh scripts/deploy.sh --history --apply` (part of `--all`) installs the shell watcher `auditd-modular-shellwatch` (service of the
same name). It tells of every change of a shell's history (EventID 155, DET-095 and DET-096), for every user: a command that
bash did not keep, entries cleared or deleted, a shell that ended without saving, and lines that disappeared from a history file,
whichever program or command did it, with that process in `EVENT.ChangedBy`
([event-ids.md](event-ids.md#shell-history)). No typed text is recorded unless `--tty-audit` names the user.
- On a host whose `HISTCONTROL` has `ignorespace` (Ubuntu's default), every command typed after a space is an event.
- An administrator who sets `HISTFILE` to another file for everyone gets `SavedElsewhere` at each session: exclude it in the
  config file by `EVENT.History.File`.
- SIEM: alert on a `SERVICE_STOP` of `auditd-modular-shellwatch` (EventID 4) and on its `WARN`/`ALERT` records (142).
- It reads the history files (as hashes in memory) and needs a kernel with user probes; without them it is not installed (a note).

### Terminal input (TTY audit)
`sh scripts/deploy.sh --tty-audit root --apply` (not part of `--all`) turns on the kernel's TTY auditing for root's
interactive sessions through `pam_tty_audit` (Debian/Ubuntu: a pam-auth-update profile,
`/usr/share/pam-configs/auditd-modular-tty`; other systems: deploy prints the PAM line to add), and tells the
shell watcher `auditd-modular-shellwatch` (service of the same name, users in `/etc/auditd-modular/shellwatch.conf`)
to report each line of their bash as soon as Enter is pressed. Give a list
(`root,admin`) or `*` for every user; `--tty-audit off` ends it (the watcher stays for the shell history, without typed lines). It applies from the next login of those users.
The enricher turns the input into lines (EventID 134, `EVENT.Terminal`) and marks the lines that keep a command out
of the shell history (DET-095, T1690: a command typed after a space, `unset HISTFILE`, `set +o history`,
`HISTFILE=`, `HISTSIZE=0`, `kill -9 $$`, ...) or clear it (DET-096, T1070.003: `history -c`, `> ~/.bash_history`,
`rm ~/.bash_history`). These patterns are labels on text, which a variable or an alias avoids; what the shell really did is EventID 155 (above). Patterns and fields: [event-ids.md](event-ids.md#terminal-input-tty-audit-and-shell-watcher).

Before turning it on:
- It records every key those users type: commands, and secrets typed on a command line (`mysql -pSECRET`). Password
  prompts with echo off are not recorded. Treat the log as sensitive and tell the users if your policy requires it.
- When it arrives: the kernel writes a shell's input when the shell exits (or every 4 096 bytes of typing), so a
  session left open shows nothing there. For bash the shell watcher closes that gap: each line within about a second,
  the session still open (lab). zsh, fish, dash and other shells: only when they exit. The watcher hooks
  `/usr/bin/bash` (a kernel return probe on its `readline()`, through tracefs; no eBPF): a copy of bash elsewhere is
  hooked within a second or two of its start. SIEM: alert on a `SERVICE_STOP` of `auditd-modular-shellwatch`
  (EventID 4) and on its `WARN`/`ALERT` records (EventID 142).
- The switch at each login is a `CONFIG_CHANGE op=tty_set` record: DET-094 (no alert). Turning it off for a running
  process stays DET-078, the tampering alert.
- Version report (`scripts/version.sh`): `TTY auditing on for root` and the watcher's version. Rollback
  removes the profile and the watcher, `--tty-audit off` only the profile; the watcher's probes go when it stops.

## 6. Roll back
`sh scripts/rollback.sh` disables the Laurel plugin and moves this project's rule modules to
`/root/auditd-modular-backup/rollback-<timestamp>/`. It also stops and removes the integrity timer, the
command-line enricher, the capacity monitor, the process watcher, the DNS watcher, the shell watcher, the discovery watcher, decoy files made by `--decoy` and TTY auditing (`--tty-audit`; open sessions keep it until they end) (the log in `/var/log/auditd-modular` is kept). Point the SIEM back at Laurel's log.
The script also runs `auditctl -D` and reloads, so the change is immediate (with an empty `rules.d`,
`augenrules --load` alone does not clear the kernel rules). On a host still locked by an old `-e 2`, reboot.

To restore: `sh scripts/deploy.sh --all --apply`, then `systemctl restart auditd`.
