# Operations

All scripts run **on the server as root**, from a copy of this repository. From Windows, `scripts/remote.ps1` copies the
repository to the host over SSH (normalizing CRLF and BOM) and runs one script there:

```powershell
.\scripts\remote.ps1 -TargetHost <host> -Script <script> -Arguments '<args>'
# or set $env:AUDITD_MODULAR_HOST and omit -TargetHost
```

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

Everything at once: `--all` installs Laurel, the auditd settings, every rule module **except 99** (the lock), the
host rules, the integrity check, the command-line enricher and the capacity monitor. It never installs
`99-finalize.rules` (`--all --rules 99` is refused); if a host already has it from an earlier deploy, deploy.sh
warns and leaves it.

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
`99` (lock) comes last.

## 3. Test
`tests/acceptance/run.sh` runs non-destructive tests (invalid arguments, dot-files that consumers ignore, the
test's own temporary files) and saves matching events to `captures/`.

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
| 60 | integrity check (`deploy.sh --integrity`; skipped when locked or not installed) |
| 61 | command-line enricher (`deploy.sh --enrich`; skipped when not installed): `PPID.ARGV` from an exec and from `/proc`, `SPAWNED_BY.ARGV` |

`sh scripts/health.sh` checks `lost`, backlog, the processes and Laurel's output.

Load test (per module, with a backlog guard): `python3 tests/perf/stress.py --noauid`. Results and capacity of the
lab host: [performance.md](performance.md).

Capacity of each server: measure the busiest second with `sh scripts/measure.sh 3600` (`peak_events_per_s`) at peak
time, and the ceiling off-peak with `python3 tests/perf/stress.py --capacity --secs 15` (twice, take the lower). Keep
the peak below half of the ceiling. To raise one host's ceiling: `deploy.sh --raw-log no`, `--no-enrich` or
`--backlog N` (per host; measured effects in [performance.md](performance.md#raising-the-ceiling)).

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
Tune with Laurel labels and filters first; use `never` rules only for exact `exe` + path combinations, placed before
the rule they exclude.

## 5. Protect the configuration: integrity check (default) and lock (optional)
Set `filter-action = "drop"` and disable `[filterlog]` in `laurel/config.toml` first.

### What the lock (`-e 2`) does
auditctl(8): "Any attempt to change the configuration in this mode will be audited and denied. The configuration can
only be changed by rebooting the machine." There is no password or unlock command. Tested on the locked lab host:

| Action while locked | Result |
| :--- | :--- |
| `auditctl -a ...`, `auditctl -D`, `auditctl -e 0` / `-e 1` (even as root) | denied; a `CONFIG_CHANGE` record with `res=0` is written |
| Changing files in `/etc/audit/rules.d` | allowed; loaded only at the next boot (`augenrules` reports "immutable mode") |
| `systemctl restart auditd` (package update, Laurel config change) | works; the kernel keeps all rules, `lost 0` |
| Stopping or killing auditd / Laurel as root | possible: the lock protects the rules, not the daemon |
| Rebooting | loads whatever is in `rules.d`, including an attacker's edits |

Consequences for operations:
- **Rule changes need a reboot**: adding a detection, fixing a noisy rule or rolling back is not possible without one.
  Plan rule changes for a maintenance window.
- **Package updates still work**: an auditd update restarts the daemon; its `augenrules` step fails harmlessly while
  locked. Laurel updates and `laurel/config.toml` changes need only `systemctl restart auditd`.
- **Troubleshooting is slower**: a rule that floods the log stays until reboot (Laurel filters still apply at once).

### Recommendation
- **Default: unlocked (`enabled 1`) with the integrity check.** Rule changes stay immediate. Tampering is still
  visible: every rule change or disable writes a native `CONFIG_CHANGE` record with the user's `auid` and the key;
  DET-007 watches the audit and Laurel files; DET-001 records the `auditctl`/`systemctl` command line; and the
  integrity check below compares everything with a trusted hash baseline.
- **Lock only servers whose rules rarely change** (after tuning), and accept a reboot for every rule change.
- Either way, **forward the Laurel log to the SIEM in near real time**: root can delete local logs, so detection
  depends on the events leaving the host first.

### Integrity check (DET-078)
`sh scripts/deploy.sh --integrity --apply` installs `/usr/local/sbin/auditd-modular-integrity` and a systemd timer
(every 15 minutes, first run 5 minutes after boot). It compares SHA-256 hashes of the loaded kernel rules
(`auditctl -l`), the enabled flag, the rule and config files, and the auditd/auditctl/augenrules/Laurel binaries
against a baseline in `/var/lib/auditd-modular/`, and checks that auditd and Laurel are running.
The result is written into the audit trail as a `USER` record (`auditctl -m`), text
`auditd-modular-integrity OK: ...` or `auditd-modular-integrity ALERT: changed: kernel-rules, file /etc/...`,
and to syslog with tag `auditd-modular-integrity` (in case auditd itself is down).
- SIEM: alert on `ALERT`, and on no `OK` message for more than 30 minutes (timer stopped or host silent).
- `ALERT: lost N audit records since the last check` means the kernel queue was full and records were dropped
  (`--backlog_wait_time 0` drops instead of stalling the host): a flood (possibly an attempt to hide activity) or
  sustained overload. Look at the top keys/exe of that window (`scripts/measure.sh`) and the kernel log
  (`audit: backlog limit exceeded`).
- `capacity monitor not running`: the service `auditd-modular-capacity` is installed but stopped (see below).
- Every `deploy.sh --apply` records a new baseline, so planned changes do not alert. After a manual change, run
  `auditd-modular-integrity --baseline`. Locked hosts: run it after the reboot that loads new rules.
- Root can change the baseline or stop the timer too, but those actions are recorded (the baseline file is watched,
  key `tactic_evasion_tamper`; `systemctl stop` is in the exec event) and the missing `OK` message is itself the alert.

### Locking (optional)
1. Enable `-e 2` in `rules.d/99-finalize.rules` and deploy it: `sh scripts/deploy.sh --rules 99 --apply`.
2. Check `auditctl -s` shows `enabled 2`. Adding a rule now fails with "immutable mode", even as root.
3. Reboot once and confirm the rules, the lock and Laurel come back, with `lost 0`.

To change rules on a locked host: edit or deploy the files, reboot, then run `auditd-modular-integrity --baseline`.
To stop locking: delete `/etc/audit/rules.d/99-finalize.rules` and reboot.

### Capacity monitor
`sh scripts/deploy.sh --capacity --ceiling N --apply` (N from `tests/perf/stress.py --capacity`) reports when this
host goes above its ceiling: `/var/log/auditd-modular/capacity.log`, the journal and a `USER` record
`auditd-modular-capacity WARN|ALERT <reasons> ...`. SIEM: alert on `ALERT` (`queue_filling`, `records_lost`); collect
`WARN` (`near_ceiling`, `over_ceiling`) per host to see which server needs a higher ceiling. Levels and the knobs to
raise it: [performance.md](performance.md#knowing-when-a-host-goes-above-its-ceiling).

## 6. Roll back
`sh scripts/rollback.sh` disables the Laurel plugin and moves this project's rule modules to
`/root/auditd-modular-backup/rollback-<timestamp>/`. It also stops and removes the integrity timer and the
command-line enricher (its log in `/var/log/auditd-modular` is kept). Point the SIEM back at Laurel's log.
- **Unlocked:** the script also runs `auditctl -D` and reloads, so the change is immediate. With an empty `rules.d`,
  `augenrules --load` alone does not clear the kernel rules.
- **Locked (`enabled 2`):** the kernel keeps every rule until reboot. Reboot to apply the rollback.

To restore: `sh scripts/deploy.sh --rules 00,10,11,20,25,30,35,40,50,99 --laurel --apply`, then `systemctl restart auditd`.
