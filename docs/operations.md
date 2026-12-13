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

`sh scripts/health.sh` checks `lost`, backlog, the processes and Laurel's output.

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

## 5. Lock
1. Set `filter-action = "drop"` and disable `[filterlog]` in `laurel/config.toml`.
2. Enable `-e 2` in `rules.d/99-finalize.rules` and deploy it: `sh scripts/deploy.sh --rules 99 --apply`.
3. Check `auditctl -s` shows `enabled 2`. Adding a rule now fails with "immutable mode", even as root.
4. Reboot once and confirm the rules, the lock and Laurel come back, with `lost 0`.

In the locked state, rule changes take effect **only after a reboot**. Laurel-only changes take effect after
`systemctl restart auditd`.

## 6. Roll back
`sh scripts/rollback.sh` disables the Laurel plugin and moves this project's rule modules to
`/root/auditd-modular-backup/rollback-<timestamp>/`.
- **Unlocked:** the script also runs `auditctl -D` and reloads, so the change is immediate. With an empty `rules.d`,
  `augenrules --load` alone does not clear the kernel rules.
- **Locked (`enabled 2`):** the kernel keeps every rule until reboot. Reboot to apply the rollback.

To restore: `sh scripts/deploy.sh --rules 00,10,11,20,25,30,35,40,50,99 --laurel --apply`, then `systemctl restart auditd`.
