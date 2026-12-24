# Performance and load tests

Measured on 2026-12-13 on the second lab host (Ubuntu 26.04 LTS, kernel 7.0, x86_64, **2 vCPU, 7.4 GB RAM**,
auditd 4.1.2, Laurel 0.8.2, all modules loaded and locked, command-line enricher running). Tool:
[`tests/perf/stress.py`](../tests/perf/stress.py). Raw results are not tracked; re-run the tool to reproduce them.

## Method
- One **scenario per module**: a worker process repeats the syscall that the module audits (exec, fork, thread,
  memfd, kill, writes in watched directories, `/etc/shadow` read, file create/rename/truncate/utime/unlink, chmod,
  chown, setresuid, `O_TMPFILE`, connect, bind). `--list` shows the mapping.
- Each scenario runs **20 s at 100 operations/s** (a busy server) and **10 s as fast as one process can** (stress).
- Scenarios whose rules filter on `auid!=unset` also run in a systemd service (auid unset), where the rules do not
  match. The difference is the cost of the audit records themselves.
- Measured: worker throughput and µs per operation; CPU of auditd, Laurel and the enricher (100% = one core); their
  memory; the kernel backlog (read over netlink, so the measurement adds no exec events); lost records; events and
  bytes written; drain time (a marker sent after the load until it leaves the enricher).
- **Safety guard:** the load stops when the backlog passes 25% of `backlog_limit` (4 096). With the guard in a
  separate thread only, one process still reached 15 844 of 16 384 (the thread was starved); the worker now also
  checks every 256 operations, and the same test stopped at 4 442.
- Background noise on the idle host: ≈ 13 events/s, so "events/op" is ≈ 0.13 higher than the scenario alone.

## Results per module
| Scenario | Modules | Events/op | 100/s: auditd / Laurel / enricher CPU % | Max: ops/s | Max: µs/op | Max: backlog | Stopped by guard |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: |
| `control_getppid` | none (control) | 0.15 | 0.4 / 0.7 / 1.2 | 403,339 | 2.5 | 0 | no |
| `exec` | 10 (+04/05 checked, no match) | 1.13 | 3.8 / 6.2 / 2.4 | 298 | 3361.0 | 6 | no |
| `exec_tmp` | 05 + 10 | 1.13 | 3.6 / 5.9 / 2.3 | 425 | 2355.0 | 7 | no |
| `exec_setuid` | 04 + 10 + 11 + 40 | 3.21 | 6.2 / 11.1 / 4.4 | 160 | 6236.8 | 6 | no |
| `fork` | 11 | 0.13 | 2.0 / 1.5 / 0.8 | 540 | 1852.1 | 3 | no |
| `thread` | 11 + 45 (see findings 1, 2) | 1.19 | 3.4 / 4.0 / 1.1 | 2,341 | 427.1 | 1,609 | no |
| `memfd` | 20 | 1.13 | 2.9 / 3.3 / 1.1 | 51,638 | 19.4 | 11,549 | yes |
| `kill_sigterm` | 25 | 1.13 | 3.0 / 3.5 / 1.3 | 18,622 | 53.7 | 15,844 | yes |
| `watch_cron_d` | 30 (watch) | 1.13 | 3.5 / 4.5 / 1.5 | 2,237 | 447.1 | 477 | no |
| `watch_profile_d` | 30 (watch) | 1.14 | 3.0 / 3.7 / 1.2 | 2,807 | 356.2 | 979 | no |
| `watch_systemd` | 30 (watch) | 1.13 | 2.9 / 3.9 / 1.6 | 2,874 | 347.9 | 770 | no |
| `shadow_read` | 40 (watch r) | 1.13 | 3.1 / 3.3 / 1.6 | 16,906 | 59.2 | 6,938 | yes |
| `file_churn` | 35 | 4.13 | 5.8 / 7.4 / 4.2 | 3,539 | 282.6 | 5,353 | yes |
| `var_log_trunc` | 35 (/var/log) | 2.13 | 3.7 / 4.5 / 2.4 | 5,538 | 180.6 | 4,368 | yes |
| `chmod_chown` | 40 + 45 | 2.13 | 3.7 / 5.6 / 2.1 | 9,733 | 102.7 | 6,947 | yes |
| `chmod_setuid` | 34 + 40 | 2.13 | 4.0 / 4.9 / 2.2 | 11,260 | 88.8 | 6,862 | yes |
| `setresuid` | 40 | 2.13 | 3.0 / 4.3 / 1.9 | 9,243 | 108.2 | 4,104 | yes |
| `tmpfile` | 45 | 1.13 | 3.2 / 3.5 / 1.9 | 11,146 | 89.7 | 4,913 | yes |
| `connect_tcp_lo` | 50 (Laurel drops loopback) | 0.13 | 2.3 / 2.4 / 0.6 | 7,042 | 142.0 | 3,476 | no |
| `connect_udp` | 50 | 1.13 | 3.2 / 3.3 / 1.1 | 28,320 | 35.3 | 7,796 | yes |
| `bind_udp` | 50 | 1.13 | 3.0 / 3.5 / 1.8 | 13,302 | 75.2 | 6,556 | yes |

Lost records: **0** in every run. Drain time after the load: **0.05–0.7 s** in every run. The "Max" CPU columns are
left out: the guard stopped most of those runs within seconds, so their CPU averages are not comparable.

Cost of the audit record for the calling process (same operation, rules matching or not):

| Scenario | Max ops/s, auid set (audited) | Max ops/s, auid unset (not audited) | µs/op set / unset |
| :--- | ---: | ---: | ---: |
| `kill_sigterm` | 18,622 | 279,139 | 53.7 / 3.6 |
| `file_churn` | 3,539 | 9,018 | 282.6 / 110.9 |
| `chmod_chown` | 9,733 | 51,355 | 102.7 / 19.5 |
| `setresuid` | 9,243 | 10,151 | 108.2 / 98.5 |
| `tmpfile` | 11,146 | 41,946 | 89.7 / 23.8 |

An audited syscall costs the caller roughly **40–80 µs** more on this host (2 vCPU shared with auditd and Laurel).
Operations that are already slow (exec ≈ 3 ms) are barely affected; cheap syscalls in tight loops are slowed down
2–15×. `rm -rf` of a large tree or `tar x` as a logged-in user is the realistic case (`file_churn`: 2.5× slower).

**Module 12 (process end), added after these measurements:** one more event for every process that ends normally
(`exit_group`), so the `exec` scenario becomes ≈ 2.13 events per exec. Lab: 1 000 runs of `/usr/bin/true` gave
1 000 exec and 1 000 end events; an end line is about as large as an exec line (≈ 5 kB vs 5.7 kB there), because
Laurel adds the process's and its parent's command line (`PID.ARGV`, `PPID.ARGV`). On a host that starts many short
processes, count it in the ceiling ([Capacity of each server](#capacity-of-each-server)); to leave it out, delete
`/etc/audit/rules.d/12-process-end.rules` and run `augenrules --load`.

**Process watcher and the wider signal rules (DET-080, DET-014), added after these measurements:** the watcher reads
the kernel's process events (exec and exit only, filtered in the kernel) and writes an audit record only for a
killed process. Lab, extreme burst (8 000 threads, 2 000 forks and 3 000 killed processes in 12 s): 0.84 s of CPU
(≈ 7 % of a core, mostly the 3 000 records), 13 MB memory, all 3 000 kills recorded, no overflow, `lost 0`. At
rest it uses no measurable CPU. The signal rules now cover every user and both ABIs; on the idle lab host they
recorded nothing in 2 minutes. Programs that signal other processes all the time (a .NET runtime suspending threads
with a real-time signal, inferred) would add events: check `scripts/measure.sh` for `tactic_evasion_kill`.

## Pipeline capacity
One worker at fixed rates of audited, written events (`connect_udp`, 1 event each), 20 s each:

| Events/s | Max backlog | auditd / Laurel / enricher CPU % | Result |
| ---: | ---: | ---: | :--- |
| 500 | 4 | 11.3 / 13.3 / 4.5 | steady |
| 1 000 | 4 | 17.6 / 18.9 / 7.3 | steady |
| 2 000 | 1 590 | 27.5 / 31.2 / 18.1 | queue grows slowly |
| 3 000 | 3 897 | 30.6 / 39.5 / 24.2 | queue grows (full in ≈ 80 s) |
| 4 500 | > 4 096 | 35.5 / 45.8 / 30.3 | stopped by guard |

**Sustained capacity on this host before the fixes: ≈ 1 500–2 000 events/s.** Above it the backlog grows; it is not
CPU-bound in the daemons (each stays under 50% of a core) but limited by the auditd → Laurel hand-off on 2 vCPUs.

After the fixes and a reboot, the automatic ramp (`--capacity`, 15 s per step) gave **6 000** and **4 000 events/s**
in two runs on the same host (next steps not steady: 8 000 and 5 000). The daemons stayed under 50% of a core each.
How much of the gain comes from the thread fix and how much from the reboot was not separated. The spread between
runs is why a host's capacity is taken as the lowest of at least two runs.

## Combined load and soak
All scenarios below ran at the same time (one worker each). Busy mix per second: 30 exec, 30 fork, 50 threads,
50 file create/rename/truncate/delete, 100 UDP connects, 20 chmod+chown, 10 shadow reads, 5 cron.d writes, 10 SIGTERM.

| Run | Ops/s | Events/s | auditd / Laurel / enricher CPU % | Max backlog | Lost | Drain | Laurel log | Enricher log |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Busy mix, 60 s | 305 | 456 | 7.3 / 8.7 / 3.6 | 24 | 0 | 0.2 s | 38.6 MB | 60.1 MB |
| Heavy mix (3×), 60 s | 915 | 1 333 | 16.1 / 20.1 / 10.3 | 28 | 0 | 0.05 s | 112.7 MB | 176.5 MB |
| Busy mix, 300 s soak | 305 | 457 | 7.9 / 9.2 / 3.7 | 41 | 0 | 0.1 s | 191.5 MB | 299.1 MB |

Memory during the soak: auditd 2.6 → 2.6 MB, Laurel 18.4 → 18.4 MB (flat), enricher 76 → 84 MB (its command-line
cache filling up; bounded at 100 000 entries then, 20 000 since 2026-12-23; systemd `MemoryMax=512M`).

## Findings
1. **Thread creation was audited (module 11).** The thread filter `-F a2&0x100` (from laurel-audit-rules(7) v0.8.2)
   tests `a2`, but the raw `clone` syscall has its flags in `a0` on x86_64 (lab data: forks `a0=0x1200011`, threads
   `a0=0xd0f00`). In 20 minutes, 5 274 thread clones were logged. glibc also creates threads with `clone3`, whose flags
   are inside a struct that audit cannot read (500 Python threads → 500 `clone3` events). Laurel drops these events,
   but the kernel, auditd and Laurel still process them. **Fixed in `rules.d/11-fork-tracking.rules`** (`a0&0x100`,
   and `clone3` no longer tracked). Lab tested after a reboot: see "After the fixes" below.
2. **Thread names trigger DET-066 (module 45).** Python 3.14 names each new thread with `prctl(PR_SET_NAME)`, so a
   logged-in user's multithreaded program writes one `tactic_evasion_proc_name` event per thread (300 threads → 300
   events). Audit cannot tell a thread from its process, so this is solved in the SIEM: alert only when the new name
   looks like a system process or kernel thread and is not `exe`'s name (logic in design.md, SIEM notes). **Fixed:**
   0 alerts in 63 553 lab events; simulated `kworker/0:1` and `sshd` renames both alerted.
3. **One process can fill the audit queue in under a second.** Any cheap audited syscall in a tight loop
   (`kill` on one's own process with auid set, `memfd_create`, UDP `connect`, `/etc/shadow` reads) produces 17 000–50 000
   records/s against a capacity of ≈ 2 000/s. The tests ran as root; signalling one's own process needs no privilege
   ([kill(2)](https://man7.org/linux/man-pages/man2/kill.2.html)), so any logged-in user can do the same (inferred, not run as a non-root user). With `-f 1` and `--backlog_wait_time 60000`,
   once the queue is full **every audited syscall on the host waits up to 60 s** before its record is dropped: the
   "auditd hang". The guard kept the tests below 30% of the queue, so the full-queue state itself was not entered.
   **Fixed in `rules.d/00-base.rules`:** `--backlog_wait_time 0` (never block: a record that does not fit is dropped
   and counted in `lost`, which the SIEM alerts on, so a flood is itself visible) and `-b 32768` (twice the burst
   headroom: ≈ 16 s at 2 000 events/s above capacity). Not chosen: `-r` (a fixed kernel rate limit an attacker could
   use to hide events). Verified after reboot: see "After the fixes" below.
4. **Local retention under load is minutes, not hours.** At the heavy mix, Laurel and the enricher each rotated
   50 MB about every 50 s, so 10 × 50 MB holds ≈ 8–10 minutes. Ship to the SIEM in near real time (already
   required) or raise `generations`.
5. **Enricher output is ≈ 1.55× Laurel's log** under the mixed load (lab host with long shell command lines).
6. Not a problem: auditd and Laurel memory are flat; drain after any burst is under 1 s; no records were lost.

## After the fixes (rebooted, rules locked, `-b 32768`, `--backlog_wait_time 0`, fixed module 11)
**Threads:** 500 Python threads → 0 fork-tracking events (before: 500); 20 forks → 20 events. Since boot: no
`clone3` and no `CLONE_VM` clone recorded. In the per-module test, `thread` reached 3 237 threads/s (before: 2 341)
with a maximum backlog of 6 (before: 1 609). The one event per thread that remains is the `PR_SET_NAME` record
(DET-066), filtered by the SIEM logic of finding 2.

**Full queue, on purpose** (guard off, 2 flooding processes, one per vCPU: `kill` and `memfd_create`, 8 s):

| Measurement | Result |
| :--- | :--- |
| Flood rate | 103 693 audited syscalls/s |
| Queue | full (32 768) for 7 s |
| Records dropped (`lost`) | 843 415, kernel log `audit: backlog limit exceeded` |
| Latency of an audited syscall in another process (UDP connect) | p99 1.5 ms, max 5.5 ms (with the old setting: up to 60 s per call) |
| Latency of an unaudited syscall (getppid) | p99 0.1 ms, max 0.8 ms |
| `backlog_wait_time_actual` | 0 (the kernel never waited) |
| Queue empty again after the flood | 1.1 s; auditd, Laurel and the enricher kept running |
| Integrity check | `ALERT: lost 233461 audit records since the last check` after a second 2 s flood, then `OK` |

**Per-module test, repeated** (guard 8 192 = 25% of the new limit): lost 0 in every run; CPU at 100/s per module
1–6% (auditd), 1–7% (Laurel), 1–5% (enricher). Combined load:

| Run | Ops/s | Events/s | auditd / Laurel / enricher CPU % | Max backlog | Lost | Drain |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Busy mix, 60 s | 305 | 440 | 6.6 / 7.1 / 3.6 | 24 | 0 | 0.2 s |
| Heavy mix (3×), 60 s | 915 | 1 322 | 13.9 / 16.7 / 10.2 | 18 | 0 | 0.2 s |

Memory: auditd 10.7 MB (the larger queue), Laurel 18.1 MB, enricher 49–52 MB, all flat during the runs.

**Acceptance tests 1–61:** 97 checks pass, 0 fail (#60 skipped: rules locked). Test #9 now checks for records lost
during the run instead of the boot-time counter, which a load test raises on purpose.

## Capacity of each server
The ceiling depends on CPU count and speed, the kernel, and what else runs on the host, so measure it per server:

1. **Peak load:** at the busiest time of day (backups, deploys, batch jobs), run `sh scripts/measure.sh 3600`.
   `peak_events_per_s` is the busiest second; the average (`per_s`) hides bursts (lab: average 12.6, peak 107).
2. **Capacity:** off-peak, run `python3 tests/perf/stress.py --capacity --secs 15` at least twice and take the
   lowest result. The test runs on top of the host's real load, so the result is the headroom that is left. It writes
   events at the tested rates (here up to ≈ 8 000/s for 15 s), which also reach the SIEM; the guard stops it at 25% of
   the queue and, with `--backlog_wait_time 0`, nothing on the host can stall.
3. **Rule of thumb:** keep the peak below **half** of the capacity. The kernel queue (`-b 32768`) absorbs short bursts
   above it: ≈ 16 s at 2 000 events/s over the capacity.
4. **Tell the host its ceiling:** `sh scripts/deploy.sh --capacity --ceiling N --apply` (N = the lowest result).
   From then on the capacity monitor reports when the host goes above it (next section).
5. **If the host needs more:** see "Raising the ceiling" below.

Measured spread on the lab VM: 6 000, 4 000, 6 000, 6 000, 2 500 and 3 000 events/s over six ramps on the same day.
During a 3 000/s step the VM had no CPU steal and was 40–60% idle, but disk writes came in bursts of 25–56 MB/s
(normally ≈ 7 MB/s): every event is written up to three times (auditd's raw log, Laurel's log, the enricher's log),
and the backlog spikes when a writer waits for writeback. So the ceiling of a host depends on its disk as much as on
its CPU, and varies with what else writes to that disk; hence the lowest of several runs.

## Knowing when a host goes above its ceiling
`deploy.sh --capacity` installs the capacity monitor (`auditd-modular-capacity`, service `auditd-modular-capacity`,
user `_laurel` with only `CAP_AUDIT_CONTROL` and `CAP_AUDIT_WRITE`). Every second it counts the events of Laurel's
log per second (same definition as `peak_events_per_s` of `measure.sh`). It reads the kernel queue (`backlog`,
`lost`) over netlink, without running `auditctl`: every second while 100 or more events a second come, for 5 s after that and
while the queue is not empty, else every 5 s (the kernel starts a thread for each answer: 0.4 ms in all, lab), and at the end of each
window. At the end of each 60 s window with something to report it writes one line:

| Level | Reason | Meaning | What to do |
| :--- | :--- | :--- | :--- |
| WARN | `near_ceiling` | the busiest second reached 80% of the ceiling | watch it; plan to raise the ceiling or remove noise |
| WARN | `over_ceiling` | at least one second at or above the ceiling | the kernel queue absorbs short bursts; if it repeats, raise the ceiling |
| ALERT | `queue_filling` | the queue reached 10% of `backlog_limit`: the pipeline did not keep up | raise the ceiling (below) |
| ALERT | `records_lost` | the kernel dropped records; events are missing | raise the ceiling now, and look for a flood (`measure.sh`) |
| INFO | `back_to_normal` | the first quiet window after a warning | — |

The line goes to `/var/log/auditd-modular/capacity.log` (JSON; collect it with the SIEM), the journal
(`journalctl -u auditd-modular-capacity`) and the audit trail as a `USER` record whose text starts with
`auditd-modular-capacity` (it can be dropped itself when the queue is full; the file keeps it). Example from the lab
(ceiling 2 500, load 3 000 events/s):

```json
{"time":"2026-12-14T08:38:28+0000","level":"WARN","reasons":["over_ceiling"],"peak_events_per_s":3040,"peak_at":"2026-12-14T08:38:12+0000","ceiling":2500,"seconds_over_ceiling":14,"seconds_near_ceiling":0,"max_backlog":0,"backlog_limit":32768,"lost_new":0,"window_s":61,"advice":"raise this host's ceiling or remove noise: docs/performance.md#raising-the-ceiling"}
```

**Which programs.** A `WARN` or `ALERT` line also names the three biggest sources of the window, so the alert says
what to look at without a separate log (nothing is written while the host is normal). A source is the program and the
rule key of an event: `SYSCALL.exe` and the key of its `SYSCALL` record (`-` without a key); an event without a
`SYSCALL` record counts under its first record type (`USER`, `CONFIG_CHANGE`, ...). In the JSON line:
`"top":[{"exe":"/usr/bin/python3","key":"fork_tracking","events":72600,"share_pct":65}, ...]` (events of the whole
window); in the `USER` record: `top1_exe=/usr/bin/python3 top1_key=fork_tracking top1_events=72600 ...` (in the
record, characters other than letters, digits and `/._+-` become `_`, at most 128 per value: the program path comes
from the host and is free text). At most 4 096 different sources are counted per window, the rest as `(other)`.

### What uses the resources: `auditd-modular-capacity --top`
For troubleshooting, run on the host as root (writes nothing, sends nothing, costs nothing when not running):

```sh
auditd-modular-capacity --top 60     # watch 60 s, then print the report
```

It reads the same inputs as the monitor plus the enricher's log (`/var/log/auditd-modular/audit.log`) and the CPU
time of each process of the pipeline (`/proc/PID/stat`), and prints:

- CPU of auditd, Laurel, the enricher, the process watcher and the capacity monitor (% of one core);
- events per second (average and busiest second), the kernel queue's maximum, records lost;
- the top sources (program and key, as above) with events/s, their share, how many reach the final log, and how
  many the config file dropped (Laurel's count minus the enricher's for that source);
- the cost per event on this host during the window (CPU of auditd + Laurel + enricher / events), and a rough share
  per source (its events × that cost: sources differ, so an estimate);
- a hint for a source above 5% of a core: if the config file drops it, the CPU was spent before the drop and a kernel
  `never` rule saves it ([config.md](config.md#202-one-busy-program-on-one-host-a-kernel-never-rule)); if it reaches
  the SIEM, check whether it is noise (an `[[exclude]]` rule) or a load to plan for.

Lab, 2026-12-14 (25 s; 300 program starts per second and a test program creating 1 500 threads per second, which
the config file drops; other sources left out):

```
CPU, % of one core:
  auditd                        7.6%
  laurel                       14.9%
  auditd-modular-enrich         3.5%
  auditd-modular-procwatch      3.2%
  auditd-modular-capacity       0.2%
  pipeline                     25.9%  (auditd + laurel + enricher)

events (Laurel's log): 1687/s, busiest second 2226 at 22:08:27
kernel queue: max 3 of 32768, records lost 0
pipeline cost per event on this host now: 154 us

top sources (program, key), then per source:
    events/s  share  final log/s  dropped  est. CPU
  /opt/acc-top/busy-threads fork_tracking
      1193.6    71%          0.0     100%     18.4%
  /usr/bin/gnutrue tactic_execution
       238.8    14%        238.8       0%      3.7%

hints:
  - /opt/acc-top/busy-threads (fork_tracking): about 18% of a core, dropped by the config file after it was made; a kernel never rule saves the CPU (docs/config.md section 20.2)
```

The counts follow Laurel's log across rotations like the monitor; the final log is read the same way. Events written
in the last seconds of the window may be counted in Laurel's log and not yet in the final one; a source's dropped
count is never below 0.

`/etc/auditd-modular/capacity.conf` holds `ceiling` (events/s), and optionally `warn_pct` (80), `queue_pct` (10) and
`window` (60 s); the monitor rereads it when it changes. A percentage outside 1–100 is ignored with a message (0 would
be reached by an idle host: an ALERT every window), and a window under 5 s counts as 5 s (also with `--window`). Without a ceiling only `queue_filling` and `records_lost`
are reported. Cost on the lab host: under 1% of a core at 3 000 events/s (0.2 s CPU in 30 s, profiled), ≈ 20 MB RAM.
Counting the sources did not change it measurably (2026-12-14, 30 s at 1 000 forks/s: 0.12% of a core before, 0.13%
after; 300 program starts/s: 0.12% before, 0.11% after).
The capacity test (`stress.py --capacity`) goes above the ceiling on purpose, so expect warnings while it runs.
The integrity check hashes the monitor and its unit, and reports `capacity monitor not running`.

## Raising the ceiling
Each knob is per host (`deploy.sh`), so one busy server can be raised without changing the others.

| Knob | How | Measured effect on the lab host | Cost |
| :--- | :--- | :--- | :--- |
| Remove noise | `measure.sh` top keys/programs → Laurel `filter-labels`, labels, rule tuning (operations.md §4) | fewer events is the only lever that scales without limit | tuning time; never drop detection coverage |
| Faster enricher | default since this change (splices the command line into the original line; only exec events are parsed) | enricher CPU at 3 000 events/s: ≈ 17% → 4–6% of a core; 2.5× less CPU offline, byte-for-byte same fields (0 differences in 179 641 events) | — |
| Enricher decodes only what is read | default since 2026-12-23 | its processor time per event: 34.6 → 18.2 µs on average ([per event](#processor-time-of-the-enricher-per-event)) | — |
| One copy on disk (default) | `deploy.sh --all` (raw log off, Laurel's log in RAM) | disk writes 6.2 → 2.1 kB per event, auditd CPU −29% (soak, [Challenge suite](#challenge-suite)); raw log off alone: capacity 6 000 and 6 000 events/s (raw log on: 6 000 and 4 000) | no `ausearch`/`aureport`; no second copy on the host (design.md, Log storage) |
| `--no-enrich` | `deploy.sh --no-enrich --apply` | removes the third copy of every event and the enricher's CPU | no `PPID.ARGV`; the SIEM reads Laurel's log |
| `--backlog N` | `deploy.sh --backlog 65536 --apply` | absorbs longer bursts (32 768 ≈ 16 s at 2 000 events/s above capacity; 65 536 ≈ 33 s) | kernel memory while the queue is full; does not raise sustained capacity |
| More vCPU, faster disk | VM sizing | not measured here (inferred from the CPU and I/O profile above) | — |

After any change: `python3 tests/perf/stress.py --capacity --secs 15` (twice) to see the new ceiling, then set it
with `deploy.sh --ceiling N --apply`.

## Plugin queue
Between the kernel and Laurel there are two queues: the kernel's (`-b 32768`, 00-base.rules) and auditd's queue to
its plugins (`q_depth` in auditd.conf). auditd reads the kernel queue at once, so in a flood the kernel queue stays
nearly empty and the plugin queue fills. When it is full, auditd drops the event for Laurel and writes
`queue to plugins is full - dropping event` to its journal, one line per event until its reporting limit
([auditd.conf(5)](https://man7.org/linux/man-pages/man5/auditd.conf.5.html), `q_depth` and `overflow_action`).
**The kernel's `lost` counter does not count these events**; the state report (`auditctl --signal state`, then
`/run/audit/auditd.state`) only says `plugin queue overflow detected = yes` since auditd started.

Lab (2 vCPU), SIGKILL storm at full speed (≈ 1 200 kills/s, 3 events each, both CPUs busy): with `q_depth = 8192`
a few events in 5 000 never reached Laurel (found by pid: the process watcher had sent them, the kernel had not
lost them). auditd held 4.7 kB per queued event (peak RSS 38.6 MB with the queue full). With `q_depth = 32768` (now
in `auditd.conf.settings`, as deep as the kernel queue) bursts four times longer pass; auditd's peak RSS was 142 MB,
only while full. A load above what Laurel can process still overflows any queue: that is the host's ceiling
([Capacity of each server](#capacity-of-each-server)).

Laurel keeps the memory that a flood made it take: 163 MB on the lab long after one, 24 MB of it in memory and the rest in swap, where it
costs nothing. `pkill -HUP -x auditd` frees it: auditd starts Laurel again, which reads its state back (within 1 s at rest; events wait in
auditd's queue meanwhile). Do it when the host is calm; every `deploy.sh --apply` that changes the rules or Laurel's files does it too.

So that it is never silent:
- the integrity check (every 15 minutes) reports `ALERT ... auditd dropped N events for Laurel since the last
  check` from auditd's journal;
- every item of the challenge suite fails on `events dropped for Laurel (auditd plugin queue)` above 0 (before, its
  "records lost" checked only the kernel counter and missed them).

## Skip rule for unwatched syscalls
**What every process pays.** With rules loaded, every syscall of every process has an audit context, and at its exit
the kernel walks the whole exit list, rule by rule, checking each rule's syscall mask (`__audit_filter_op` in
[kernel/auditsc.c](https://github.com/torvalds/linux/blob/master/kernel/auditsc.c)). The walk does not stop for a
syscall that no rule names: with 319 rules (167 of them `-w` watches) it costs the same for `getppid` as for
`openat`. [audit.rules(7)](https://man7.org/linux/man-pages/man7/audit.rules.7.html): "The more rules, the bigger
the performance hit"; watches in the `-w` form are kept "at the expense of system performance".

Measured on the lab (2 vCPU, kernel 7.0, 319 rules), ns per syscall, one syscall at a time, under a uid no process
uses (a small benchmark run three ways: with the context; with the context and a temporary `never,exit` first rule
for that uid; with no context, through a temporary `never,task` rule, which applies at fork):

| Syscall | No context | Context, list not walked | Context, whole list (before) |
| :--- | ---: | ---: | ---: |
| `getppid` | 724 | 960 | 2 915 |
| `read` (0 bytes) | 824 | 1 034 | 2 714 |
| `close` (bad fd) | 733 | 923 | 2 674 |
| `stat` | 1 359 | 1 899 | 3 918 |
| `openat` read-only + `close` | 3 197 | 4 093 | 8 769 |

So ≈ 85-90% of the extra time is the walk, not the context.

**The rule.** `scripts/gen-skip-rules.sh` writes `02-skip-unwatched.rules`: one `-a never,exit` rule per arch (b64,
b32), first in the exit list, naming every syscall that no other loaded rule can match. A syscall can be matched
only if a rule names it with `-S`, or if a watch's permissions (`-p`/`perm=`) select it: the kernel matches `perm`
only on the syscalls of its classes and on `open`/`openat`/`openat2`/`execve` by their flags (`audit_match_perm` in
kernel/auditsc.c). The generator reads both from the loaded rules: the `-S` lists from `auditctl -l`, and the
syscalls of each permission set from the kernel itself (a temporary rule with that `perm=` for an unused uid, read
back with `auditctl -l` and deleted).

One exception, since 2026-12-23: the calls that read a link's target or a file's extended attributes and flags (`readlink`,
`getxattr`, `listxattr`, `file_getattr` and their relatives). The kernel counts them to the permission `r`, and `auditctl` adds
them to every rule with `perm=r`, so any `ls -l` or service that looked at a watched file made an event that the config file
then dropped (`builtin-*-attributes`), and some came through: a VMware guest's agent reads the link target of each disk twice a minute,
about 5 800 events a day (12 MB of the final log) that said "raw disk read" where nothing was read. They now count for a rule only
when it names them with `-S` and has no `perm=`. A rule with both looks in `auditctl -l` like one that `auditctl` completed, so
its attribute calls are not recorded either.

**What it changes, and what is kept.** No rule matched a skipped syscall before either, so no event that a rule
made is lost. One thing does change: when the kernel writes a record during a syscall (a `BPF` unload, an AppArmor
denial), it marks the syscall to be recorded (`auditsc_get_stamp` sets `AUDIT_STATE_RECORD`) and writes its
`SYSCALL` record at the exit, with pid, exe and user, even when no rule names the syscall; a matching `never` rule
at the exit overrides that, and the record then comes alone. (Corrected in 1.0.1: 1.0.0 said such records came
alone before too, from a seccomp test; seccomp logs before the syscall's audit context starts, so it proved
nothing.) Lab: a `BPF` unload during a skipped `close` came without its `SYSCALL` record. So the syscalls during
which the kernel writes the records the EventIDs use are never skipped as a whole: `sendto`, `sendmsg`, `sendmmsg`,
`socketcall` (`USER`, `CONFIG_CHANGE`, `NETFILTER_CFG`, account and service records), `setsockopt` and `ioctl`
(`NETFILTER_CFG` of legacy iptables, `ANOM_PROMISCUOUS`), `bpf`, `init_module`, `finit_module`, `delete_module`, `execve`,
`execveat` (`BPRM_FCAPS`). Other records written during a skipped syscall
or a gated one (below), such as AppArmor denials or IMA measurements, come without their `SYSCALL`
record; on the lab none occurred in 62 000 events. A host that needs them: create
`/etc/auditd-modular/no-skip-rules` and run `deploy.sh --rules none --apply`; the generated file then holds no rule
(and the integrity check says `skip rule: off`). The acceptance tests run with the rules loaded.

`close`, `close_range`, `dup2` and `dup3` were kept as well until 2026-12-23, for the record of a `BPF` program that is unloaded
when its last descriptor is closed. They are among the busiest syscalls of all, and each call passed every rule. Now they
are skipped, and two records come without a process, about five seconds late (Laurel waits that long for the rest of an
event): `BPF` `op=UNLOAD` (EventID 122; the `LOAD` event with the same `prog-id` names the process) and `prom=0`, the end of
promiscuous mode, when a packet socket is closed (EventID 136; its beginning names the process). A program that just ends
always gave both that way.

**A program under strace.** `strace` reads the arguments of its tracee with `process_vm_readv`, several times for each system call. Every read was an event:
208 287 in 27 s for one traced program, 7 586 in the busiest second, 383 MB of the 500 MB that the final log keeps (lab, 2026-12-24; no record was lost, but
that is over the ceiling of most hosts). A rule leaves out the reads of the program file `/usr/bin/strace`; its attach is still recorded. Other programs that read the
memory of processes all the time are not left out: samplers such as py-spy, or MPI libraries that copy messages with this call (inferred). A
host with these needs such a rule for their program file, before DET-008 in `25-evasion-advanced.rules`.

**Keeping it right.** A rule added later for a skipped syscall would be dead: the skip rule comes first. So
`deploy.sh` runs the generator after every load (and loads again when the list changed), and the integrity check
(`auditd-modular-integrity`) reports `ALERT ... skip rule hides: <syscalls>` when a loaded rule names a syscall that
the skip rule holds. After loading rules by hand, run `sh scripts/gen-skip-rules.sh --apply && augenrules --load`.

**Gates.** A syscall that a few rules name cannot be skipped, but nearly all of its calls match none of them and still passed
the whole list. So `02-skip-unwatched.rules` also holds, after the skip rules, gates (b64 only: 32-bit programs are rare). A gate
is a copy of every loaded rule that can match the call, in load order and restricted to it, then a `never` rule for it. Every
rule that could match comes first, in the same order, so the rule that wins, its key and its action are the same as
before; the gate only ends the walk.

- **Read-only opens**, for the four flag values that make up ≈ 96% of opens on the lab (bpftrace, 25 s: `O_RDONLY|O_CLOEXEC`
  2 174, `opendir` 218, `O_RDONLY` 147, `O_DIRECTORY|O_CLOEXEC` 83): for each value V the rules that can match an `openat` with
  flags exactly V (`-S openat -F a2=V`). For `open`/`openat` the kernel matches a rule's permissions against the access mode of
  the flags only (`ACC_MODE(flags)`: read-only gives "read"), not against the syscall class (`audit_match_perm` in
  kernel/auditsc.c), so a watch with `-p wa` can never match one. The copies carry no `perm=`: it holds for these opens when it
  has `r`, and with `perm=` auditctl adds the syscalls of its classes to the rule.
- **Syscalls that no permission selects**: `socket`, `connect`, `prctl`, `kill` and its relatives, the calls that read attributes when a
  rule names one, and `ioctl`, `setsockopt`, `sendto`, `sendmsg`, `sendmmsg`. During the last five the kernel writes records of its own, so their `never` rules leave out the calls
  that can cause one, and these still pass every rule: the ioctls of sockets (0x8900 to 0x89FF, linux/sockios.h) and
  `TIOCSTI`; `setsockopt` of level `SOL_PACKET`, of the options from 64 on (netfilter) and of those that attach BPF programs; every
  send of root, of a logged-in user or of a setuid program (a netlink message is a send too). What ends early is a send to a
  Unix socket, and any send of a service that runs without root rights and without a login.

Lab, 2026-12-23 (2 vCPU, kernel 7.0, 660 rules before, 716 with the gates), ns for each call, the least of seven rounds:

| Call | Before | Now |
| :--- | ---: | ---: |
| `close` | 3 700 | 860 |
| `dup` and `close` | 4 700 | 1 790 |
| `ioctl` | 3 700 | 1 050 |
| `setsockopt` | 4 000 | 1 220 |
| `socket` and `close` | 13 000 | 6 000 |
| `openat` read-only and `close` | 10 300 | 6 500 |
| `openat` for writing and `close` | 11 600 | 9 400 |
| `sendto` with UDP (audited) | 17 800 | 13 700 |
| `send` of a service without a login | 7 800 | 4 200 |
| `send` of root or a logged-in user | 7 600 | 7 600 |
| `kill` with signal 0 | 6 000 | 3 000 |
| `stat` (skipped before as well) | 1 700 | 1 700 |

A rule that matches costs its key as well: the kernel copies the key for each call (40 to 80 ns), so only the last rule of the
file carries one (`auditd_modular_skip`): it marks the end of the generated block. Each copy also names `afs_syscall`, a number that
was never used: the kernel refuses a rule that is loaded already, and a copy of a rule for gated syscalls only would be one.

A b64 exit rule without a syscall list (it could match any call) turns the gates off. `tests/scripts/skip_rules.py` checks the
file: for some 12 000 calls, among them one for each rule, the same rule must win with and without the block, over `rules.d/`,
over `rules.d/` with rules an operator adds (no root needed for both) and with `--live` over the rules that are loaded.

The integrity check regenerates the gates from the loaded rules ([when](operations.md#integrity-check-det-078)). It reports `skip rule hides:` and `gate-stale` (a rule was added
since that a gate could hide), `not-loaded:N-of-M` (part of the file is not loaded), `new-watch-permissions:P` (a watch with a
permission set the file was not made for), `b64:NAME` or `b32:NAME` (a rule names a skipped syscall) or `b64:all-syscalls`.

**32-bit twins.** Every syscall rule has an `arch=b32` twin next to it (docs/detection-registry.md, "32-bit
programs"): 67 rules more, 414 in all on the lab (measured with 66). The kernel checks each rule of the list in turn
(`audit_filter_syscall` in kernel/auditsc.c), so a 64-bit syscall that walks the whole list passes them too; a
skipped syscall and a gated call do not walk it. Lab, 2026-12-17 (2 vCPU, kernel 7.0), `close(-1)` (which walked
the whole list then), best of 8 runs of 300 000 calls, twice: 3 342 / 3 566 ns with the twins, 2 753 / 2 813 ns
without, about 0.55 µs (≈ 8 ns a rule, ≈ 20%) more. Putting the twins together at the end of the list behind a
`-a never,exit -F arch=b64 -S all` rule measured 2 845 / 2 961 ns, but every b64 rule loaded after it (a host rule
file named later, `auditctl -a`) would then never match, so the twins stay next to their rules.

## Integrity check (every 15 minutes)
A program that a script starts is about ten audit records on every host (start, fork, end, the files it opens). The check started one or
more for each file and each unit, and its four runs made about two of three records that Laurel wrote in a quiet hour on the lab. Now one
`sha256sum` hashes everything, one `systemctl show` asks about all units, the shell does the rest, and the check of the skip rule
runs only when something it depends on changed ([operations](operations.md#integrity-check-det-078)). Lab, 2026-12-23 (2 vCPU, kernel 7.0,
136 lines in the baseline), one run, median:

| | Before | Now |
| :--- | ---: | ---: |
| programs started | 268 | 20 |
| processes made | 360 | 19 |
| CPU time of the check | 1 558 ms | 174 ms |

## Web service programs (DET-091)
The enricher leaves an EventID 1 line to the reference path (a full parse) when it holds a web user's name or the label
`web_server` (one regex per EventID 1 line); every other line keeps the fast path. Lab, 2026-12-19 (2 vCPU, kernel 7.0):
`auditd-modular-enrich --once` over 260 480 lines (20 copies of 13 024 real Laurel lines, 2 278 of them exec events),
CPU seconds (user + system), best of 5, the build before DET-091 against the one after:

| Input | Before | After | Change |
| :--- | ---: | ---: | ---: |
| real lines (no web user) | 10.85 | 11.08 | +2.1% |
| the same lines with every `UID` set to `www-data` (worst case: every exec takes the reference path) | 10.82 | 11.34 | +4.8% |

On a host whose web server starts programs rarely, the cost is the first row.

## 32-bit socketcall (module 51)
Every 32-bit `socket` and `setsockopt` through `socketcall(2)` takes the reference path (a full parse; `socketcall` always
did) and is dropped unless it is a raw socket, `AF_ALG` by a non-root user or `SO_ATTACH_FILTER`. Lab, 2026-12-20 (2 vCPU,
kernel 7.0): enricher CPU ticks (1/100 s) for 1 500 runs of `/bin/true`: 17; for 1 500 runs of a static 32-bit program that
makes one TCP `socket` call through `socketcall` (an exec each, plus the dropped call): 19. So a dropped call costs about
13 µs of the enricher. Only 32-bit programs reach the rules; a 64-bit host with none has no cost.

## Executable files dropped (EventID 29)
Module 36 audits successful file creations under `/tmp`, `/var/tmp` and `/dev/shm`, and the enricher reads the
first 18 bytes of each such file (docs/event-ids.md, step 1b). Lab, 2026-12-16 (2 vCPU, kernel 7.0):

| Measure | Result |
| :--- | ---: |
| module 36 events while building the Rust binaries and running tests | 305 in 4.6 min (≈ 66/min) |
| enricher CPU for 5,001 module 36 events, files present (`--once`, 3 runs) | 0.32-0.49 s |
| the same events with the path moved out of the drop directories (no file read) | 0.22-0.24 s |
| extra cost per event in a drop directory | ≈ 20 µs (a full parse and one `open`/`fstat`/`pread`) |

Since 2026-12-23 these events are not parsed as a whole, and files created together are read for one wake-up of the thread
that reads them: 66 µs an event instead of 113 ([per event](#processor-time-of-the-enricher-per-event)).

A host that builds software or unpacks archives in `/tmp` creates many more files: measure with
`auditd-modular-capacity --top` and exclude the builder (`[[exclude]]` on `SYSCALL.exe`, EventID 11) or narrow
the module.

## Process watcher: executables deleted or replaced (EventID 25)
Every 5 s the process watcher reads `/proc/PID/exe` of every process (one `open`, `readlinkat` and `fstatat` each). With the checks of 2026-12-22 (connections and relations of programs, processor time) it used 8 s of processor time in 352 s on the lab, 2.3 % of a core with about 240 processes, most of it the search for hidden processes; the discovery watcher with its four act probes 1 s in the same time.
Lab, 2026-12-16, 229 processes: the whole watcher (killed processes, inbound connections every second, this scan)
used 0.82 s of CPU in 60 s, about 1.4 % of one CPU; before this scan it used about 0.5 s a minute
(17.7 s in 33 min, with acceptance tests running). The cost grows with the number of processes.

## Process watcher: host state every two seconds (EventIDs 150-152)
Lab (2026-12-21, about 250 processes, rules loaded): the thread uses about 1.6 % of one core, the whole watcher about 2.2 %
and 3.5 MB of memory. Most of it is the search for hidden processes: one `getpgid` for each possible pid (4 194 304)
spread over 15 minutes; all at once (`--hidden-scan`) it takes 4 s.

**Less work at rest (lab, 2026-12-23, about 250 processes).** The whole watcher used 3.2 % of one core before and 1.2 to 1.5 % after:
- The pids above the last one given (`/proc/loadavg`) are asked once in two hours, those below still in 15 minutes.
- `/proc/PID/exe` is read again when the kernel tells of a new program in that process, and for all every 30 s, not every 2 s.
- The table of TCP sockets is read when the kernel accepted a connection (`PassiveOpens`) and once more after that. A new connection on a
  port without a listener is looked at a second time: a listener made while the table is read is missing in it (1 of 100 connections
  that came at once after their listener was not told; after the change 0 of 300).
- A socket on the standard input of a shell is asked for its protocol (`system.sockprotoname`) first; for a Unix socket the kernel no longer walks
  its connection table. With 5 000 connections open the watcher used 10.9 % before that and 0.8 to 1.0 % after, and the discovery watcher, which
  hears those walks, 3.1 % and less than 0.3 %.
- An interpreter that has run for a minute is looked at every 6 s, not every 2 s. With 3 000 idle Python processes: 15 % before, 7.8 % after.
- The end of a thread that is not the main one stays in the kernel (a socket filter).

## Processor time of the enricher per event
Lab, 2026-12-23 (2 vCPU, kernel 7.0): `auditd-modular-enrich --once` with the shipped config file, user and system time per
line in microseconds, best of 4, before and after the changes of that day. The first row is five log files as Laurel wrote them
(57 614 lines), the others 30 000 to 34 000 lines of one kind (3 000 with 8 kB).

| Events | Before | After |
| :--- | ---: | ---: |
| all | 34.6 | 18.2 |
| program start | 75.5 | 37.5 |
| program start with a command line of 8 kB: 100 arguments | 289 | 176 |
| the same, one argument | 198 | 104 |
| file created in a temporary directory and read | 113 | 66 |
| the same, already gone | 108 | 59 |
| directory created there | 87.6 | 16.4 |
| file renamed | 55.5 | 26.6 |
| connection to another host | 50.2 | 43.8 |
| connection to 127.0.0.1, dropped by the config file | 38.9 | 16.3 |
| fork | 21.6 | 10.9 |
| process end | 8.7 | 6.3 |
| file deleted | 8.7 | 6.5 |

The same on the live log, 100 times a second, all events of each and without what the enricher uses anyway: a file created, written
and deleted 129 before and 57 after, a short program run 78 and 36, a connection to 127.0.0.1 73 and 33.

Before, an event of any kind but the last two was decoded as a whole or nearly so, 60 to 100 fields, and written anew when it was
a connection or a created file. Now only the fields that the detections and the rules of the config file read are decoded
(`rust/src/pick.rs`), and created files keep Laurel's line. A connection to the host itself that is dropped gets no finished
event, files that were created together are read for one wake-up of the reading thread (0.35 waits an event instead of 1.5), and
the fields of a line are found without regular expressions. Connections that are written are still decoded as a whole.

## Correlated detections in the enricher
Lab (2026-12-21, 39 542 lines of Laurel's log, many of them test events, two runs each): 1.17 s of CPU before (1.4.1), 1.64 s
with the detections (1.5.0), about 30 and 41 microseconds a line. Connections and DNS queries are parsed for them; of program
starts, renames and created files only the fields that they read are decoded (since 2026-12-23); deletes are counted on the raw line.

## The enricher on a quiet host
Lab, 2026-12-23, 2 vCPU, before and after the changes of that day. The first line is an old and a new enricher side by side for 11 minutes: 20 000
saved command lines, one event a second, every third a program start, Laurel's log in RAM.

| | Before | After |
| :--- | ---: | ---: |
| Written besides its log (`/proc/<pid>/io`) | 110 MB/h | 0.7 MB/h |
| No event at all, 11 s: CPU, wakeups | 0.05 % of a core, 5/s | 0, 0 (it wakes every 30 s for the next save) |
| Three events every 1.25 s: CPU, wakeups | 0.10 % of a core, 5/s | 0.06 % of a core, 2/s |
| Memory after a start with 20 000 saved command lines | 72 MB | 30 MB |
| Memory after five log files of 16 MB more | 73 MB | 38 MB |
| Memory with 20 000 command lines that events have all referred to | 39 MB | 32 MB |
| Finished files of its log in the page cache (nine of 50 MB) | 355 MB | 50 MB, the last one (seen with files of 5 MB) |

The whole file of saved command lines (10.7 MB) was written every five minutes; now new ones are added to it. After 14 hours the enricher
held 138 MB, because its cache took 100 000 command lines or 128 MB; it takes 20 000 or 48 MB now. Events refer to programs that were
used lately: in half an hour of the final log (13 769 program starts) 99.95 % of 170 525 references went back to the last 1 000 used
command lines, and the furthest to the 5 695th. It takes at least 1 000 program starts or forks to push one out, whatever these look like
(a unit test). Before, about 170 program starts with an argument of 128 kB or 14 forks of a program with 2 MB of arguments emptied the whole cache.

**Long command lines.** Laurel leaves out the middle of a command line over 10 000 bytes, but passes on one argument of 128 kB as it is, and `/proc` gives
the enricher up to 256 kB. All of that was repeated in every event of such a process and of its children. Now the enricher repeats at most 10 000 bytes
([design.md](design.md#command-line-enricher-optional) says which); the exec event has the rest. Lab, 2026-12-24, made-up events of a program with one
argument of 131 000 characters that deletes files:

| | Before | After |
| :--- | ---: | ---: |
| Bytes of one event | 262 758 | 18 736 |
| 2 000 events (the final log keeps 500 MB) | 526 MB | 37 MB |
| CPU of the enricher for one event | 152 us | 27 us |
| Memory after 1 500 starts of an interpreter with a script name of 100 000 characters | 201 MB | 42 MB |

An event that comes to a quiet log is in the final log after 0.1 s, before after 0 to 0.2 s. The enricher was killed 120 times in the
middle of its work, saving every 0.3 s instead of 30: no event was lost, no line was broken and no command line was missing.

## Discovery watcher (EventIDs 153, 154)
Lab (2026-12-22, two CPUs, tests running): 0.09 s of CPU in about 45 s (0.2 % of one core), 7 MB of memory, most of it the hashes of
148 330 package paths. In 40 s of ordinary work the probed functions were called by this project's own programs, git and the
virtual machine's agent only; walks through directories are counted in the kernel. No record but those of the tests.
A thread that passed 100 lookups is left out in the kernel until its ten seconds end (2026-12-23): a scan of 90 000 paths a second cost 36 % of
one core and lost events before, and nothing measurable after; the program that scans runs at 6 instead of 12 us a path.
Under a load of 600 program starts in 6.7 s, half of them Python (whose command line is read at each start), it used 0.15 s of CPU.

## Byte count watcher (EventIDs 158, 159)
The kernel does the adding, so the cost is in the program that sends. Lab (2026-12-22, two virtual CPUs, kernel 7.0), CPU time of one
call with 100 bytes over loopback, median of 7 x 10 000, mean of two rounds with the service stopped and running:

| Call | Without | With |
| :--- | ---: | ---: |
| UDP `send`, connected | 7.8 us | 11.7 us |
| UDP `sendto` | 13.3 us | 16.6 us |
| TCP `send` and `recv` together | 16.5 us | 20.6 us |
| Unix socket `send` and `recv` together (not counted, only looked at) | 8.0 us | 10.2 us |

The `sendto` row includes its audit event (module 50 records each one) in both columns. About 2 microseconds for each send or receive, twice that for a datagram. It does not depend on the size: 100 MB in pieces of 64 kB cost
3 ms (calculated). A server that makes 100 000 small sends and receives a second pays about a fifth of a core; leave this watcher out there.
The watcher itself: 0.5 % of one core and 5 MB of memory in ordinary use. 24 000 sockets with one datagram each, within 8 s: 1.5 s of CPU, and all
6 000 000 bytes counted although the kernel's tables were emptied on the way. In an hour of ordinary work: 2 `FLOW` records.

**Connections that ended.** The kernel sorts and prints every row of its tables at each look, once a second. Until 1.5.0 a table was
cleared only when it was half full (8 192 rows), so a host paid for its past connections all the time, also at rest. Now a table is
cleared when 64 of its rows did not move, at most every 5 seconds. Lab (2026-12-22, two virtual CPUs, kernel 7.0), % of one core:

| State | 1.5.0 | Now |
| :--- | ---: | ---: |
| at rest, after thousands of short connections | 31-40 % | 0.4-0.6 % |
| mixed load of 1 280 operations a second, for 5 minutes (1.5.0) and 75 seconds (now) | 28 % | 3.9 % |

What moves while the kernel clears a table (2 to 18 ms) is not counted. Under about 500 new connections, 150 DNS queries and 400 small sends a second
(22 s, two rounds): one connection 0.06 % and 0.10 % too few (1.5.0: exact), 4 000 short connections 0.17 % and 0.19 % too few (1.5.0: 0.14 % and
0.09 %), and no connection with the wrong direction.

## DNS watcher (EventID 22)
The DNS watcher receives only the DNS packets it needs (a kernel filter passes a query when it is sent and an answer
when it is received, UDP port 53) and only two kinds of audit record (a second filter on the audit multicast socket:
the module 50 send record and its port 53 address record). It finds a socket with one lookup in the kernel's socket
table, not a walk over every UDP socket, and keeps its netlink sockets open. Lab, 2026-12-16, 2 vCPU, 20 s each:

| Load | Before (first version) | Now |
| :--- | ---: | ---: |
| 85 program starts a second, no DNS | 1.25 % | 0 % |
| 91 DNS queries a second to the local resolver (a new socket for each) | 7.7 % | 3.65 % (≈ 0.4 ms per query) |

Before the audit filter it received every audit record of the host (≈ 230 000 `recvfrom` in 10 s); now ≈ 17 system
calls a query. Most of the rest is in the kernel: the audit rules are checked for the watcher's own system calls too
(about a fifth of its CPU), as for every program; the project does not exclude its own daemons from audit. A host
making a few queries a second spends well under 1 %. Each query adds the audit record of its send (module 50) and its `USER` record to
the log; the watcher writes at most 200 records a second.

## Challenge suite
[`tests/perf/challenge.py`](../tests/perf/challenge.py) loads the whole pipeline the way a production server does and
gives each item a budget, so anything that raises a host's resource use shows up as FAIL. Items: rest (CPU, wakeups,
writes that are not log lines), the cost every process pays for the loaded rules ("tax": the same unaudited
syscalls with and without an audit context, through a temporary `never,task` rule for an unused uid), program-start
storm (one worker per CPU), 8 kB command lines, the enricher's cache pushed past its limit, network events of forked
children, 1 000 network events/s, thread storm, SIGKILL storm (every killed process must be recorded), and a mixed
soak (960 operations/s) for leaks, loss and disk writes of the whole host. Per daemon it measures CPU seconds, bytes
written (`/proc/<pid>/io`), wakeups (context switches), open files and memory.

Lab, 2 vCPU, 2026-12-14. "Before": the version of the previous release; "Python": with the fixes of that work
(one copy on disk, state file and cache fixes); "Rust": this version (programs in Rust, skip rule, `q_depth 32768`,
the challenge also counting events auditd dropped for Laurel):

| Item | Budget | Before | Python | Rust |
| :--- | ---: | ---: | ---: | ---: |
| CPU of all daemons at rest | 0.5% | 0.95% FAIL | 0.22% | 0.78% FAIL (note 1) |
| Enricher writes besides its log, at rest | 5 MB/h | 353 MB/h FAIL (full state file every 30 s) | 0 | 0 |
| Enricher cache with 8 kB command lines (memory held, limit 128 MB; 48 MB since 2026-12-23) | 154 MB | 3 300 MB, unbounded (offline) FAIL | 127 MB | 91 MB (note 2) |
| Disk writes per event, whole host (soak) | 3 kB | ≈ 6.2 kB (three copies; per-daemon bytes) | 2.1 kB | 2.1 kB |
| auditd / Laurel / enricher CPU (soak, 960 ops/s) | — | 19.1 / 22.9 / 14.2% | 13.6 / 26.5 / 12.6% | 12.9 / 25.5 / 4.3% |
| Records lost (kernel), any item | 0 | 0 | 0 | 0 |
| Events dropped for Laurel (auditd plugin queue), any item | 0 | not measured | not measured | 0 (note 3) |
| Killed processes recorded | all | 2 049 / 2 048 | 2 561 / 2 560 | 9 729 / 9 728 |
| Unaudited syscalls, extra time ("tax") | 25% | +141% FAIL | +175% FAIL | +71% FAIL (note 4) |
| Process watcher CPU per program start | 100 µs | 201 µs FAIL | 150 µs FAIL | 90 µs |
| Process watcher CPU per killed process | 300 µs | — | — | 113 µs |
| Enricher CPU per program start, 8 kB command lines | 300 µs | 372 µs FAIL | 475 µs FAIL | 204 µs |
| Enricher CPU per network event | 150 µs | 174 µs FAIL | 150 µs (at the limit) | 64 µs |
| Laurel memory growth during the soak | 5 MB | 10.3 MB FAIL | 15.4 MB FAIL | 10.3 MB FAIL (note 5) |

("Killed processes recorded" counts one more than the load: the stress worker's own helper.)

1. Laurel 0.4% and auditd 0.1% handling ≈ 10 background events/s on the lab during the run (the measuring
   session's own commands); the three programs of this project together 0.1%.
2. The state file is now written straight from the cache; before, saving it built a copy of the whole cache
   (held 301 MB in the first Rust run).
3. With `q_depth 8192` the SIGKILL storm lost a few events in 5 000 here, unseen by the kernel counter
   ([Plugin queue](#plugin-queue)).
4. The skip rule removed most of it for `stat`, `read`, `getppid`, the gate for read-only opens most of it for
   `open` (`openat` + `close` 8.8 -> 6.7 µs; [Skip rule](#skip-rule-for-unwatched-syscalls)). What remained then: `close`
   walked every rule (≈ 2 µs; skipped since 2026-12-23), and the audit
   context itself, with no rule walked: +26% `getppid`, +23% `read`, +42% `stat`, +29% `openat` on the lab. So the
   25% budget cannot be met while rules are loaded.
5. Laurel (v0.8.2, not part of this project): its process table and caches grow while thousands of processes
   start; open.

### Filters moved into the config file
With the enricher, the filters that dropped events in the kernel (threads, cgroupfs xattrs, trusted network
programs) and in Laurel (fork events, loopback) are rules of the config file
([config.md](config.md#15-the-filters-of-the-kernel-rules-and-laurel-moved-into-this-file)): the events are now
created, written by Laurel and read by the enricher before they are dropped. Lab, 2 vCPU, 2026-12-14, CPU of auditd +
Laurel + enricher per operation, 5 000 operations each, same host and script before and after:

| Operation | Before (kernel / Laurel filter) | After (config file) | Laurel's log (RAM) | Final log |
| :--- | ---: | ---: | ---: | :--- |
| thread creation (`clone` with `CLONE_VM`) | 2 µs | 110 µs | +996 bytes | unchanged (0) |
| fork + exit of the child | 404 µs | 512 µs | +1 012 bytes | unchanged (the exit event) |
| UDP datagram to `127.0.0.1` | 260 µs | 330 µs | +≈ 1 kB | unchanged (0) |

So about **+0.1 ms of one core per thread or fork** and **+0.07 ms per loopback event**: at 100 program starts/s
(one fork each) +1% of a core; a runtime that creates 1 000 threads/s with `clone` (Go; glibc uses `clone3`, which is
not audited) +11%; a host with 1 000 loopback connections/s (local database or proxy; Laurel's filter dropped about
95% of network events on a busy host) +7%. Where that is too much, deploy the host with `--no-enrich` (old filters)
or put a kernel `never` rule back for that program. Laurel also keeps more in its state: right after the challenge
load (`#done` 127 349) a restart of Laurel (`SIGHUP` to auditd) took 6 s to write and read its state, against
0.25 s at rest; events of that time are queued by auditd and arrive late, not lost (lab, acceptance test 10).
SIGKILL storm (challenge item `kills`, as fast as it goes), each run after an auditd restart, 3 runs each: with the
filters in the config file 7 400 to 30 000 kills per run, every one recorded, auditd's queue to Laurel full in 2
runs; with Laurel's old `filter-keys = ["fork_tracking"]` about 3 200 kills per run, 11 to 21 not recorded in every
run, the queue full in all 3. So at that rate the plugin queue fills with either setting; the move does not add to it.
(The challenge counted those drops as 0 once auditd had stopped logging them: it now also reads auditd's state
report, see `plugin_drops` in tests/perf/stress.py.) The
challenge suite stays within budget after the move
(29 pass, 0 fail; rest 0.48% of one core, budget 0.5%; enricher per network event of a forked child 77 -> 119 µs,
budget 300).

## Collection watcher (EventIDs 160 to 165)
Its probes run in the program that opens a file, so the cost is there. Lab (2026-12-22, two virtual CPUs, kernel 7.0), CPU time of one open and
close, median of 7 x 10 000, mean of two rounds with the service stopped and running:

| Call | Without | With |
| :--- | ---: | ---: |
| public file, read | 11.0 us | 16.2 us |
| private file, read | 10.2 us | 19.0 us |
| private file, one byte written | 20.3 us | 29.5 us |
| `/dev/null` | 10.4 us | 15.6 us |

So 5 to 9 microseconds for each open: 1 000 opens a second cost less than 1 % of a core, a server that opens 100 000 files a second pays more than
half a core and should do without this watcher. The watcher itself: 0.3 to 0.8 % of one core and 5 to 19 MB of memory.

Since 2026-12-23 the names of a written file are read only when 64 KB or more were written to it. Lab, all watchers running, median of five
rounds, before and after: open and close of a public file 12.6 and 9.7 us (part of it from the stealth watcher), a file opened, written and closed
20.5 and 17.3 us.

## Stealth watcher (EventIDs 166 to 170)
Its probes run in the program that writes, sleeps, opens or starts something. Lab (2026-12-22, two virtual CPUs, kernel 7.0, all other watchers running), CPU time of
one call, median of 7 rounds, mean of two runs with the service stopped and running:

| Call | Without | With |
| :--- | ---: | ---: |
| write(2) of 100 bytes to a file | 1.43 us | 1.93 us |
| open and close of a public file | 13.0 us | 13.9 us |
| nanosleep(2) of 1 ns | 13.4 us | 14.5 us |
| start and end of `/bin/true` | 2.11 ms | 2.14 ms |

So half a microsecond for each write: 10 000 writes a second cost 0.5 % of a core, a server that makes 200 000 a second pays 10 % and should do without
this watcher. The watcher itself: 0.5 to 0.8 % of one core at rest with 240 processes, 4.7 to 6.9 % with 3 000 more (every process is looked at each five
seconds, so it grows with their number) and 10 to 34 MB of memory; at the start, while it reads the lists of installed files, its control group reached 59 MB
(limit 64 MB, not reached any more; before 2026-12-23 it was, 308 times).

## Programs that start, and threads
Four watchers (byte counts, collection, discovery, stealth) read the program that starts, each for itself: one service for all would be one place whose failure ends all
four. Lab, 2026-12-23, 100 starts of `/bin/true` a second, microseconds of processor time per start, before and after: stealth 967 and 430 to 585,
discovery 201 and 71 to 97, collection 355 and 330 to 373, byte counts 345 and 308 to 356; the last two did not change. The start itself took 3.6 ms before and 3.0 to 3.2 ms after (median).
New threads are kept in a table of the kernel, read every five seconds or when a thread is not found in `/proc`; a line for each woke the three watchers
each time. 300 threads a second cost the collection watcher 52 us each before and 2 to 29 after, the byte counts 49 and 3 to 12. A thread that starts
and ends between the reading and the clearing of that table is not named; what it did is still told.

## Run it
```sh
python3 tests/perf/stress.py --list                         # scenarios and modules
python3 tests/perf/stress.py --noauid                       # all modules, 100/s then max (≈ 15 min)
python3 tests/perf/stress.py --capacity --secs 15            # this host's sustained events/s (run twice)
python3 tests/perf/stress.py --rate 2000 --max-secs 0 connect_udp           # one fixed rate
python3 tests/perf/stress.py --secs 300 mix:exec:30,thread:50,file_churn:50  # concurrent soak
python3 tests/perf/challenge.py                             # every item with its budget (≈ 10 min); exit 1 on FAIL
python3 tests/perf/challenge.py idle tax soak --soak 600    # some items only
```
Run from an SSH session as root, on a test host first. Writes only dot-files that cron, systemd and profile.d ignore,
and removes them at the end. The load raises the SIEM's ingest volume for the duration of the test.
