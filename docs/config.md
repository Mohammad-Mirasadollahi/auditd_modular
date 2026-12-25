# Config file (design)

**Status: implemented** (not in a release yet; design accepted 2026-12-14). The code follows this document
(rust/src/config/, rust/src/bin/enrich/); a change of behaviour changes this document first. Tests:
tests/config/check.py and acceptance tests #67 and #68. Facts measured on the lab (Ubuntu 26.04, Laurel v0.8.2) are marked "lab"; facts
no source states are marked "inferred".

One file, `/etc/auditd-modular/config.toml`, in which an operator lists the events to drop from the final log, the
way a Sysmon configuration excludes noise. "The config file" in these documents is this file, not Laurel's
`/etc/laurel/config.toml` or auditd's `auditd.conf`. Each rule names the EventIDs it applies to and conditions on fields of the
event, written exactly as they appear in the event.

## 0. Principles: least overhead, least complexity for the user

Every part of this design, and every later addition to it, must meet both goals at once. An addition that adds
overhead or asks more of the user is accepted only with a measured or stated reason in this document.

**Least overhead (CPU, memory, latency):**

| Rule | How this design meets it |
| :--- | :--- |
| No file, no cost | without a file (or an empty one) the enricher does no extra work and its output is byte-identical to today's (section 12) |
| Pay only for what can match | an event whose EventID no rule names costs one table lookup; a fast-path event is parsed only when every cheap check passes (section 12) |
| Never parse twice | events the enricher already parses are matched in place |
| Work once, at load | expressions, networks and paths are compiled when the file is loaded, never per event |
| Fixed limits | size limits on the file, rules and expressions (section 3), so a large file cannot slow the pipeline without bound |
| Measured, not assumed | each step of the implementation is checked by the challenge suite with the budgets of section 12 |

**Least complexity for the user:**

| Rule | How this design meets it |
| :--- | :--- |
| One file, one place | everything is in `/etc/auditd-modular/config.toml`; no other file to edit for filtering |
| Nothing to translate | keys and values are written as they appear in the event; `--explain --rule` prints a ready rule from an event (section 5) |
| Short rules | a rule is a name, the EventIDs and a few `field = { operator = value }` lines; defaults cover everything else (`mode = "drop"`) |
| Few, plain operators | `is`, `in`, `begins_with`, `ends_with`, `contains`, `regex`, `cidr` and four numeric comparisons; nothing else |
| Safe to try | test mode and `--config-dry-run` show the effect before anything is dropped (sections 9, 10) |
| Mistakes are reported, not hidden | errors and warnings name the rule and the key, and say what to write instead (section 11) |
| One command to apply | `deploy.sh --config` checks, reloads and re-baselines; no restart, no other step (section 10) |
| Nothing breaks the pipeline | a wrong file never stops logging and never drops more than before (section 10) |

Features left out on purpose for these reasons: include rules, negative operators, rule ordering or priorities,
per-field case options, variables and includes of other files. Each would add choices the user has to understand, for
cases the existing rules already cover. The larger ideas weighed and refused, with the reasons: [section 21](#21-left-out-on-purpose).

## 1. Scope

| In scope | Not in scope (this version) |
| :--- | :--- |
| Dropping events from the enricher's log (`/var/log/auditd-modular/audit.log`, what the SIEM reads) | Saving CPU in the kernel or Laurel: the event is still made; see [section 14](#14-kernel-rules-from-this-file-not-planned) and, for one busy program, [section 20.2](#202-one-busy-program-on-one-host-a-kernel-never-rule) |
| Conditions on any field of the final event, any EventID except the [protected](#8-protected-events) ones | "Include" rules (keep only what matches): one wrong rule would hide everything else |
| A test mode that marks instead of drops, a dry run over an existing log, counters per rule | Negative operators (`is not`, `not contains`) |
| Reload without restart; a broken file never stops the pipeline | Replacing Laurel's filters or the kernel rule selection (`deploy.sh --rules`); both stay as they are |

## 2. Where it runs

```
kernel rules ──▶ auditd ──▶ Laurel (filter-keys, filter-labels, filter-sockaddr) ──▶ enricher ──▶ log ──▶ SIEM
                                                                                    └─ config file
```

The enricher applies the file to each event **after** enriching it, just before writing it
(rust/src/bin/enrich/line.rs):

- It sees the final event, so every field the operator sees in the log or the SIEM can be used, with one meaning.
- The command-line cache is filled before the decision (`cache.put` runs while the event is enriched), so dropping an
  event does not change what later events say about their parents.
- Connections to 127.0.0.1 and ::1 (EventIDs 3 and 125), nearly all of the connections that the shipped rules drop, are
  decided before their command lines are added, so that no event is made to be thrown away
  (rust/src/bin/enrich/enricher/connection.rs). The decision is the same, and so is what the event leaves behind: when a
  rule before the one that drops it reads a field that is not known at that point, the event takes the ordinary way.
- Lines that are not events (no `ID` at the start) or that are not valid JSON are written unchanged today; they are
  never filtered.
- The read position advances over dropped events like over written ones; after a restart the same lines get the same
  decision (as long as the file did not change).

Events dropped earlier (kernel rules, Laurel's filters) never reach the enricher; the file cannot see or count them.

## 3. The file

| Item | Value |
| :--- | :--- |
| Path | `/etc/auditd-modular/config.toml` (outside the repository: an upgrade never overwrites it) |
| Owner, mode | `root:_laurel`, `0640` (the enricher runs as `_laurel` with `ProtectSystem=strict`: it can read `/etc`, not write) |
| Missing file | no filtering, normal operation; one line in the journal (`no config file ...`) |
| Empty file, or only comments | valid, no rules; any other content needs `version = 1` |
| Format | [TOML v1.0.0](https://toml.io/en/v1.0.0), UTF-8 (read with the `toml` crate, which also accepts TOML 1.1); a leading BOM and CRLF line ends are accepted (files edited on Windows) |
| Size limits | file ≤ 1 MiB, ≤ 1 000 rules, ≤ 32 conditions per rule, value ≤ 4 096 bytes, each regex ≤ 1 MiB compiled, ≤ 256 watches |
| Example | `auditd/config.example.toml` in the repository; `deploy.sh --config` copies it only when the file does not exist |

**Why TOML.** Laurel's configuration and Cargo already use it. Regular expressions are written as literal strings
(`'...'`) without escaping. A duplicate key is an error, values never change type silently, and indentation has no
meaning. YAML turns `no`/`off` into booleans and keeps the last of two equal keys without a word; XML needs `&lt;` and
`&amp;` inside expressions, and looking like a Sysmon file would suggest Sysmon's semantics (case-insensitive, other
fields), which this is not. JSON has no comments.

## 4. Schema

```toml
version = 1                  # required; files of another version are refused
revision = "2026-12-21 web"  # optional: your own label for this version of the file (1-100 characters, one line),
                             # written in the load record (section 9) so the log shows which file was in use
mode = "drop"                # "drop" (default) or "test" (mark, do not drop; see section 9)

[[exclude]]
name = "backup-agent-lan"    # required, unique, [A-Za-z0-9_-]{1,64}
eventid = [3]                # required, non-empty list of EventIDs from docs/event-ids.md
mode = "test"                # optional, overrides the top-level mode for this rule
keep_first_per_process = true  # optional (default false): never drop the first event of a process (below)
[exclude.match]              # required, at least one condition; all must hold (AND)
"EVENT.Process.Image" = { is = "/opt/backup/bin/agent" }
"EVENT.Network.DestinationIp" = { cidr = "192.0.2.0/24" }

[[exclude]]
name = "java-app-servers"
eventid = [1]
[exclude.match]
"SYSCALL.exe" = { regex = '^/usr/lib/jvm/[^/]+/bin/java$' }
"SYSCALL.UID" = { in = ["tomcat", "jetty"] }
```

- Rules are independent: an event is dropped when **any** rule matches it (OR between rules, AND inside a rule).
- One inline table may hold several operators for the same field; each is a condition (AND):
  `"SYSCALL.exe" = { begins_with = "/opt/app/", ends_with = "/worker" }`.
- A rule's `[exclude.match]` must follow its own `[[exclude]]` line (TOML: it belongs to the last array element).
- `keep_first_per_process = true` keeps an event the rule would drop when it is the first event Laurel recorded for
  its process: its `ID` equals `SYSCALL.PID.EVENT_ID` (lab: true for all 370 events Laurel's own
  `keep-first-per-process` kept). Other events point to that event (`PPID.EVENT_ID`, `SPAWNED_BY.EVENT_ID`), so the
  process tree in the SIEM keeps its anchors. Same meaning as Laurel's option of that name; it needs no memory.
- Unknown keys, at any level, are errors: a typo (`contians`, `eventids`) is reported with the rule's name (or number)
  and the key, and syntax errors with their line; nothing unknown is ignored.
- `[[watch]]` entries (more files for the kernel to record) may stand anywhere in the file: [section 22](#22-watching-more-files-watch).
- Rule names appear in the counters and alerts the enricher writes as `USER` records. Laurel turns ` key=value` tokens
  of some `USER` texts into separate fields (lab: in the integrity check's record, ` lost=0)` became the field `lost`),
  so a name holds no space, `=`, `,` or `:`, and the counters use one field (section 9).

## 5. Field paths (the "key")

A path is the chain of JSON keys from the top of the event to a value, joined by dots, **exactly as in the event**:
`SYSCALL.exe`, `EVENT.Network.DestinationIp`, `SYSCALL.PPID.exe`. Nothing is renamed or mapped, so what the operator
sees in the log or the SIEM is what they write. Keys are case-sensitive: `SYSCALL.UID` is the user name (`"root"`),
`SYSCALL.uid` the number (`0`).

- **Quoting.** In TOML an unquoted dotted key makes nested tables; the loader reads both forms as the same path, so
  `"SYSCALL.exe" = {...}` and `SYSCALL.exe = {...}` are equal. A nested table ends where its keys are operators.
- **Arrays.** A path continues into each element of an array and the condition holds if it holds for **any** element:
  `PATH.name` tests every `PATH` item, `EXECVE.ARGV` every argument, `EVENT.DET` every detection,
  `SOCKADDR.SADDR.addr` every address.
- **Index.** A number after an array picks one element, counted from 0: `SYSCALL.ARGV.0` is the first syscall
  argument (`a0`, for example the flags of `clone`), `EXECVE.ARGV.0` the program name as typed, `PATH.0.name` the
  first path. On an object a number is an ordinary key.
- **Path ends at an object** (`SYSCALL`) or the field is missing: the condition is false.
- **A key written twice in one object:** the last one counts. Laurel writes `pid` twice in its process objects
  `SYSCALL.PID` and `SYSCALL.PPID`; on the lab both values were equal in all 2 989 cases checked.

**Where to find the paths.** In the event itself (any SIEM shows the JSON keys), in [event-ids.md](event-ids.md), and
with the enricher:

```sh
tail -n 1 /var/log/auditd-modular/audit.log | auditd-modular-enrich --explain     # every path = value of the event
grep -m1 '"EventID":3,' /var/log/auditd-modular/audit.log | auditd-modular-enrich --explain --rule  # a rule to start from
```

`--explain --rule` prints a rule with `eventid` and the fields that identify the program (`exe`, user, parent) set
to the event's values, ready to be narrowed down. For a record of the container watcher these are what was seen (`Act`, `Kind`, `Sign`, ...) and the program, for a request to a
cluster the user, the verb, the resource, the namespace and the first of its signs; with an event of a container always the image and namespace, or the ID, too.

Common fields (lab):

| Want to filter on | EventID 1 (ProcessCreate) and other syscall events | EventIDs 3 and 125 (network) |
| :--- | :--- | :--- |
| Program | `SYSCALL.exe` | `EVENT.Process.Image` (or `SYSCALL.exe`) |
| Command line | `EXECVE.ARGV_STR` (1 only), `EXECVE.ARGV`, `PROCTITLE.ARGV` | `EVENT.Process.CommandLine` |
| User / login user | `SYSCALL.UID`, `SYSCALL.AUID` (names) | `EVENT.Process.User`, `EVENT.Process.LoginUser` |
| Parent | `SYSCALL.PPID.exe`, `SYSCALL.PPID.comm`, `SYSCALL.ppid` | `EVENT.Process.ParentCommandLine`, `EVENT.Process.ParentProcessId` |
| Detection | `SYSCALL.key`, `EVENT.DET`, `EVENT.MITRE` | same |
| File | `PATH.name`, `CWD.cwd` | — |
| Address | — | `EVENT.Network.DestinationIp`, `EVENT.Network.DestinationPort`, `SOCKADDR.SADDR.addr` |

Records without a syscall have other shapes, depending on who wrote them (lab):

| Record | Path of the text |
| :--- | :--- |
| Written by the pipeline's programs (process watcher `KILLED`, EventID 5; enricher, EventID 143) | `USER.msg`, a string: `auditd-modular-procwatch KILLED pid=... comm="sleep" cmdline=73...` (a command line with a space is hex) |
| Written through `auditctl -m` (integrity check, EventID 140) | `USER.msg.text` plus fields Laurel split off (`USER.msg.lost`, `USER.msg.exe`) |
| Service start/stop (EventID 4) | `SERVICE_START.msg.unit`, `SERVICE_STOP.msg.unit` |

**A program is a program of the host.** In a container `SYSCALL.exe` is the path in the container's own file system: whoever makes an image, or is root in a
container, can put any program at `/usr/bin/dockerd`. So a rule with a condition on the program (each field `exe`, `EVENT.Process.Image`, `EVENT.Program.Path`, those of its
parents, and the program in `EVENT.Terminal.Exe`, `EVENT.History.Program`, `EVENT.ChangedBy.Program`, `EVENT.Service.ParentProgram` and `EVENT.Sudo.Program`) never holds for an event of a container (one that has `SYSCALL.PID.container` or `EVENT.Container`), unless the rule has a condition on one of these fields itself:

```toml
[[exclude]]
name = "health-check-of-web"
eventid = [1]
[exclude.match]
"EVENT.Container.Image" = { is = "registry.example/shop/web:1.4" }
"SYSCALL.exe" = { is = "/usr/bin/curl" }
"SYSCALL.AUID" = { is = "unset" }           # not a user of the host who gives his own scope the name of this container (below)
```

| Container (EventIDs of processes, files and the container watcher) | Field |
| :--- | :--- |
| ID, engine | `EVENT.Container.Id`, `EVENT.Container.Engine` |
| Name, image | `EVENT.Container.Name`, `EVENT.Container.Image` |
| Pod, its namespace | `EVENT.Container.Pod`, `EVENT.Container.Namespace` |
| ID as Laurel has it | `SYSCALL.PID.container.id` |

Names and images are what the engine was told by whoever started the container: in a cluster the namespace says more than the name. An event is known to
be of a container by the 64 hexadecimal digits in the name of its control group. What follows from that for rules of your own:
- **Add `"SYSCALL.AUID" = { is = "unset" }` to an exclusion for a container** of Docker or of a cluster (EventIDs of processes, connections and files). A user of the
  host can give a scope of his own the ID of any container (`systemd-run --user --scope`), and the IDs are readable by everybody. His events have `EVENT.Container.OwnerId` then, and no name
  or image of the other one, but a condition on the ID holds for them. His processes have a login user, and what an engine started as a service has none. A container that somebody starts with `podman run` keeps the login user of this person
  ([Podman and the audit user](https://opensource.com/article/18/10/podman-more-secure-way-run-containers)); one that systemd starts (a quadlet) has none.
- LXC, systemd-nspawn, a container that was started by hand under a name of its own, and a `RUN` step of a build by BuildKit (its ID is shorter) have no such digits: a rule for a program
  holds for them as for the host. On a host that builds images of others, tie a rule for a program to its service as well: `"SYSCALL.PID.systemd_service.0" = { is = "snapd" }`.
- `conmon`, with which Podman and CRI-O watch a container from the host, has the digits in the name of its scope (`libpod-conmon-ID.scope`). So it, the runtime and the hooks that it
  starts count as the container: a rule for a program does not hold for them, and an exclusion for the container hides them.
- Who may use Docker's socket can call a container what he likes, also `k8s_POD_x`, like one that cri-dockerd makes for a pod.

**The program is the file that runs, after symlinks.** `SYSCALL.exe` is the resolved path: `/usr/bin/python3` runs as
`/usr/bin/python3.14`, and on Ubuntu 26.04 `chmod` runs as `/usr/lib/cargo/bin/coreutils/chmod` while `PATH.name` says
`/usr/bin/chmod` (lab). Always take values from `--explain`, not from memory.

## 6. How values are written in the event

Laurel writes the text of audit strings in an encoded form, in every string field it decodes (`exe`, `comm`,
`CWD.cwd`, `PATH.name`, `EXECVE.ARGV`, `PROCTITLE.ARGV`, ...). Measured with every printable ASCII character, a
control character, a non-ASCII UTF-8 character and an invalid byte (lab):

| In the program's bytes | In the event |
| :--- | :--- |
| `%` | `%25` |
| `+` | `%2b` |
| control bytes (tab, 0x01, ...) | `%09`, `%01`, ... (two lowercase hex digits) |
| bytes that are not valid UTF-8 | `%ff`, ... |
| space, every other printable ASCII character, valid UTF-8 (`é`) | unchanged |

So `tail -n +5` appears as `tail -n %2b5`, a program `/opt/x+y` as `/opt/x%2by`, a process `g++` as `g%2b%2b`.
Values in the file are compared with the field **as it appears in the event** (after JSON decoding, so `\"` in the
line is `"`); nothing is decoded further. `--explain` prints values in that form. `--config-check` warns about a value
that holds `+`, or `%` not followed by two lowercase hex digits: such a value can never match a string Laurel wrote.

## 7. Operators

All comparisons are case-sensitive and byte-exact on the value as defined in section 6.

| Operator | Value | Holds when the field is | Notes |
| :--- | :--- | :--- | :--- |
| `is` | string or number | equal to the value | compares the text: number `9` equals `9` and `"9"` |
| `in` | list of strings/numbers | equal to one of them | same comparison as `is` |
| `begins_with` | string | a string that starts with the value | |
| `ends_with` | string | a string that ends with the value | |
| `contains` | string | a string that contains the value | |
| `regex` | string | a string the expression matches | [Rust regex syntax](https://docs.rs/regex/latest/regex/#syntax), Unicode classes and `(?i)` included: linear time, no look-around or back-references; unanchored unless `^`/`$` are used; compiled at load |
| `cidr` | IPv4/IPv6 network or address, or a list of them | an IP address inside one of them | an IPv4 network also matches the IPv4-mapped IPv6 form (`::ffff:a.b.c.d`, [RFC 4291 §2.5.5.2](https://www.rfc-editor.org/rfc/rfc4291#section-2.5.5.2)); an IPv6 network is compared with an IPv4 address in that mapped form, so `::/0` and `::ffff:0:0/96` match every IPv4 address; not an address → false |
| `lt`, `le`, `gt`, `ge` | number | a number (JSON number) <, ≤, >, ≥ the value | strings are never compared as numbers |

The IPv4-mapped rule matters: a program using an IPv6 socket sends to `192.0.2.77` as `::ffff:192.0.2.77`, and that is
the address in the event (lab, `sendto` from an `AF_INET6` socket). Laurel's own `filter-sockaddr` does **not** do this:
with `"192.0.2.0/24"` it dropped the IPv4 form and kept the mapped one; both forms need an entry there
(`"192.0.2.0/24", "::ffff:192.0.2.0/120"`, lab).

## 8. Protected events

Never dropped, whatever the file says; a rule naming one of these EventIDs is an error at load, and the matcher checks
again before dropping (both, so a future code path cannot skip the check):

| EventID / condition | Why |
| :--- | :--- |
| 4 AuditServiceStateChange | start/stop of auditd and of this pipeline's services |
| 16 AuditConfigChange | audit rules or configuration changed |
| 140 IntegrityCheck, 141 CapacityWarning, 142 ProcessWatchStatus, 143 EnricherStatus | the pipeline's own health and alerts (including this file's alerts) |
| any event with `SYSCALL.key` = `tactic_evasion_tamper` | tampering with the audit or Laurel configuration (DET-007), including this file (section 13) |

## 9. Modes, counters and alerts

- **drop:** a matching event is not written.
- **test:** a matching event is written with one more field, `EVENT.ConfigTest` = the rule's name (the first rule that
  matched, in file order). Nothing else in the event changes. Use it for a new rule, then switch the rule to `drop`.
- **Both kinds match:** a matching drop rule drops the event, wherever it is in the file; otherwise the first matching
  test rule marks it.
- **Counters:** per rule, events dropped (or marked) since the last report. Once an hour, and before a reload or stop,
  the enricher writes `auditd-modular-enrich INFO config_stats total=N rules=NAME:N,NAME:N` (only rules with N > 0;
  nothing when no event was dropped or marked) as a `USER` record (EventID 143, text in `USER.msg`): the SIEM can
  alert on a sudden rise, or on a rule that drops most events.
- **Messages** (EventID 143, `USER` record, also in the journal); free text comes last and its `=` characters are
  written as `:`. A `'` is a `` ` `` in the record: it would end the text for Laurel, which then writes no event (lab):
  - `INFO started version=X deployed=X commit=GIT config=PATH` when the enricher starts: its own version, the version
    and git commit of the last `deploy.sh --apply` (`/etc/auditd-modular/deployed`, `unknown` without one) and the
    config file it reads;
  - `INFO config_loaded rules=N mode=drop|test watches=N file=PATH sha256=HEX modified=TIME [revision="TEXT"]` at start
    and after each reload (the watches are kernel rules: deploy loads them, the enricher only counts them). `sha256` is
    the file's SHA-256 as `sha256sum` prints it, `modified` its modification time, `revision` the file's own label (if
    it has one): after an edit or an update the log shows which file and which version were in use from when;
  - `ALERT config_invalid file=PATH kept=TEXT error=TEXT` (the file is refused; `kept` says which rules stay in use;
    see section 10);
  - `WARN config_warning file=PATH text=TEXT` for each warning of section 11.
- In `--once` runs (tests, tools) these messages go to stderr only, not into the audit trail.

## 10. Loading, reload and failure

| Situation | Behaviour |
| :--- | :--- |
| Start, valid file | rules active; `INFO config_loaded` |
| Start, invalid file | **runs without rules** (drops nothing: more events, never fewer) and writes `ALERT config_invalid`; never refuses to start (a stopped enricher would stop the whole log). The builtin-* rules stop too, so forks, threads and loopback events reach the SIEM until the file is fixed (lab: 20 forks gave 81 events in the final log, 0 with the file valid) |
| Reload (`systemctl reload auditd-modular-enrich`, i.e. `SIGHUP`), valid file | counters of the old rules written, new rules swapped in between two lines |
| Reload, invalid file | **old rules stay**; `ALERT config_invalid` |
| File deleted, then reload | no rules (as a missing file at start) |

`SIGHUP` sets a reload flag next to the stop flag (`install_reload_signal`, rust/src/signals.rs); the output loop checks
it between lines, writes the counters of the old rules and loads the file again.

New options of `auditd-modular-enrich`:

| Option | Does |
| :--- | :--- |
| `--config FILE` | the file to use (default `/etc/auditd-modular/config.toml`); `--config none` disables it |
| `--config-check [FILE]` | validates only: prints every problem and warning (section 11); exit 0 valid or no file, 1 invalid |
| `--config-dry-run FILE --input LOG [--samples N]` | applies the file to an existing final log (for example yesterday's `audit.log.1`) and prints per rule: events matched, share of all events, N sample lines; also matches it refused because they were protected. Writes nothing |
| `--explain [--rule]` | reads event lines on stdin and prints `path = value` for every value (section 5) |

`sh scripts/deploy.sh --config --apply` installs the example (every rule commented out) if no file exists, sets
`root:_laurel 0640`, runs `--config-check`, reloads the enricher only when the check passes, then records the new
state with `auditd-modular-integrity --baseline`. Alone it does only this: no rule module is installed or loaded.
With other options (and in `--all`) it is one step of the deployment.

The file is checked automatically before every reload: the unit runs
`ExecReload=/usr/local/sbin/auditd-modular-enrich --config-check`, then `ExecReload=/bin/kill -HUP $MAINPID`. With a
problem, `systemctl reload auditd-modular-enrich` fails, the list is in `journalctl -u auditd-modular-enrich`, and the
enricher is not signalled (it keeps its rules and keeps running). `deploy.sh --config` prints the same list and does not
reload.

## 11. Validation

**Errors** (the file is refused): TOML syntax; `version` missing or not 1; unknown key at any level; `name` missing,
duplicate or outside `[A-Za-z0-9_-]{1,64}`; `eventid` missing, empty, not in the EventID table, or protected;
`match` empty; unknown operator; value of the wrong type for the operator; invalid regex or address; any size limit.

**Every problem at once.** The check does not stop at the first problem: it lists all of them (at most 50), sorted by
line. Each one names its line, the rule and the field, says what is wrong and how to write it; `--config-check`,
`--config-dry-run` and `deploy.sh --config` print the text of the line under it:

```text
ERROR: /etc/auditd-modular/config.toml: 3 problems; the file is not used (the enricher keeps the rules it has):
ERROR: line 3: rule 'lab test': a name may only hold letters, digits, '_' and '-' (1 to 64), for example "lab-test"
       3 | name = "lab test"
ERROR: line 4: rule 'lab test': EventID 143 is protected and cannot be filtered (4, 16, 140-143 report the auditing itself; docs/config.md section 8): remove it from the list
       4 | eventid = [1, 143]
ERROR: line 6: rule 'lab test': field 'SYSCALL.exe': unknown operator 'contians'; did you mean 'contains'? (operators: is, in, begins_with, ends_with, contains, regex, cidr, lt, le, gt, ge)
       6 | "SYSCALL.exe" = { contians = "x" }
```

- Syntax errors (the TOML parser recovers and reports all it finds) get the usual cause: a backslash inside `"..."`
  (write regex values in `'...'`), a quote not closed, a header without its `]`, a key written twice, a missing comma
  in a list, a text without quotes.
- Usual mistakes get their own text: `[exclude]` instead of `[[exclude]]`, `[[exclude.match]]` instead of
  `[exclude.match]`, `[match]` or `name` outside a rule, a condition without an operator (`"SYSCALL.exe" = "/x"`),
  a number in quotes for `lt`/`gt`, a list given to `is`, a string `eventid`.
- A key or operator close to a known one gets "did you mean" (`contians` → `contains`, `starts_with` →
  `begins_with`, `eventids` → `eventid`, `dorp` → `drop`); so do unknown fields in warnings (`SYSCAL` → `SYSCALL`,
  `EVENT.Proces` → `Process`).
- The service writes the same list on one line, items separated by ` | `, in `ALERT config_invalid ... error=`.

**Warnings** (the file is accepted; each warning, with its line, is printed by `--config-check` and written once as
`WARN`):

| Warning | Why |
| :--- | :--- |
| the first part of a path is not a record or field the enricher writes (`SYSCAL.exe`) | the condition can never hold; the rule would silently never match |
| a string value holds `+`, or `%` not followed by two lowercase hex digits | Laurel writes them as `%2b`/`%25` (section 6); the value can never match. The warning gives the value as it must be written |
| an `is`/`begins_with` value of a program field (`SYSCALL.exe`, `EVENT.Process.Image`, `EVENT.Process.ParentImage`, the `exe` of `SYSCALL.PID`, `PPID`, `SPAWNED_BY`) is a symlink on this host | the event holds the target; the warning names it |
| every condition of a rule is on a field the program itself controls (`EXECVE.*`, `PROCTITLE.*`, `SYSCALL.comm`, `EVENT.Process.CommandLine`, `EVENT.Process.ParentCommandLine`, `PATH.name`, the `ARGV`/`ARGV_STR`/`comm` of `SYSCALL.PID`, `PPID`, `SPAWNED_BY`) | an attacker can shape those values to match the rule; add the program and the user |
| a program path under `/tmp`, `/var/tmp`, `/dev/shm`, `/home`, `/run/user` | any user can put a program there |
| a `regex` on a program path without `^` and `$` | `/opt/app/bin/x` also matches `/tmp/opt/app/bin/x.evil` |
| a `contains`/`ends_with` on `PATH.name` | `PATH.name` can be relative to the working directory or to a directory fd; a suffix also matches the attacker's own files |
| a drop rule on network events (3, 125) names a generic tool (shells, interpreters, `curl`, `wget`, `nc`, `socat`, `ssh`, `openssl`, `git`, ...) as the program | it can connect anywhere for anyone; the shipped trusted list refuses them (docs/network.md) |

## 12. Performance

The enricher's budgets of the [challenge suite](performance.md#challenge-suite) must hold with a file of 20 typical
rules, and with no file the output must be **byte-identical** to today's.

Measured on the lab (48 767 Laurel events, `--once`, user CPU, median of 3): all events through the parse path
(`--slow`) 1.52 s, about 31 µs per event; normal mode 1.23 s, with 49 % of the events on the parse path anyway
(network events and others that need the parsed event). A parse and rewrite therefore costs about 12 µs more per
event than the fast path (derived from the two runs).

- **Parsed events cost no parse.** On the parse path the matcher reads the event the enricher already holds.
- **EventID first.** On the fast path the EventID comes with the cached `EVENT` fragment; events whose EventID no rule
  names cost one table lookup.
- **Decode only what the rules read.** A fast-path candidate is not parsed whole: only the fields that the rules of its
  EventID name are decoded (plus `SYSCALL.key`, for the protected key, and with `keep_first_per_process` the two IDs that
  it compares); the rest of the line, often a long command line, is passed over. A full parse happens only to mark an
  event in test mode.
- **Drop loopback connections early.** A connection to 127.0.0.1 or ::1 is decided on a few fields of Laurel's event
  ([section 2](#2-where-it-runs)): when it is dropped, its command lines are looked up, but no event is built from them.
- **Literal pre-check.** On the fast path, for `is`, `in`, `begins_with`, `ends_with`, `contains` with values of
  printable ASCII without `"` and `\`, the value must occur in the raw line; if one such value is absent, the rule
  cannot match and the line is not parsed. Laurel writes no `\uXXXX` escapes for such characters (lab: none in the
  48 767 events), so the check cannot miss; other values skip it.
- **Parse only candidates.** A fast-path line is parsed only when a rule passes both checks.
- Targets: ≤ 1 µs added to an event whose EventID no rule names; ≤ 15 µs added to a fast-path candidate; checked by
  the challenge items exec, network, longargv and soak.

Result (lab, same 46 021 events, user CPU, median of 3): without a file, with an empty file and with rules that match
nothing, the output is byte-identical to the version before (tests/config/check.py, step 1). With 19 typical rules
(`is`, `in`, `regex`, `cidr`, numbers, two conditions per rule) on the EventIDs of most events: 1.29 s → 1.41 s, about
2.6 µs per event on average; with the same rules on an EventID no event has: 1.36 s (≈ 0.2 µs per event, the
lookup). The 4 936 fast-path candidates cost about 14 µs each (before decoding only `EVENT` and `SYSCALL`: 40 µs). Since
2026-12-23 only the fields that the rules read are decoded: with the shipped rules a fork costs the enricher 11 µs in all, not 22.

## 13. Security

- The file decides what the SIEM never sees, so it is protected like the rules:
  - the integrity check hashes it (`ALERT changed: file /etc/auditd-modular/config.toml`); `deploy.sh --config`
    re-baselines after a deliberate change (section 10);
  - a watch on `/etc/auditd-modular/` with key `tactic_evasion_tamper` (DET-007; today `/etc/laurel/` and the audit
    configuration are watched, not this directory) records every write, so a change is an event that cannot itself
    be dropped ([section 8](#8-protected-events)); needs a registry update and a lab test before it is marked
    "Lab tested";
  - every drop is counted and reported hourly (section 9).
- Write rules on what the attacker cannot choose: the program path (`SYSCALL.exe`, in a root-owned directory) and the
  user, then the parent. Rules on command lines, process names or file names alone are warned about (section 11).
- No negative operators and no include rules: a mistake drops too little, never everything.
- A field that is missing makes a condition false: an event without the expected fields is kept.

## 14. Kernel rules from this file (not planned)

Dropping in the enricher saves the SIEM and the disk, not the CPU of the kernel and Laurel (lab: about 0.1 ms of one
core per dropped event, [performance.md](performance.md#filters-moved-into-the-config-file)). Turning rules of this
file into kernel `never` rules automatically was designed and **is not planned** (decided 2026-12-14): the reasons are
in [section 21](#21-left-out-on-purpose). For a program whose volume makes that cost matter on one host, write one
kernel rule by hand ([section 20.2](#202-one-busy-program-on-one-host-a-kernel-never-rule)).

The other way does exist: `[[watch]]` entries of this file become kernel rules that **add** files to record
([section 22](#22-watching-more-files-watch)). A watch is written as the kernel takes it (a path, an access, a key);
nothing is translated.

## 15. The filters of the kernel rules and Laurel, moved into this file

On a host with the enricher (the default; `--all`), every exclusion the project ships is a rule of this file, so all
of them are in one place, can be read and changed like any rule, and are counted per rule (`config_stats`). The
shipped file (`auditd/config.example.toml`, installed as `/etc/auditd-modular/config.toml`) holds them, active, in a
section of their own:

| Before | Where it was | Rule in the config file | Same result because |
| :--- | :--- | :--- | :--- |
| thread creation: `clone` with `CLONE_VM` (`a0&0x100`) | kernel `never`, `11-fork-tracking.rules` | `builtin-threads`: EventID 110, `SYSCALL.SYSCALL` = `clone`, `SYSCALL.ARGV.0` (a0, hex) with bit `0x100` set | the same bit of the same argument; Laurel writes `a0` as `0x` and lowercase hex (lab) |
| fork events, key `fork_tracking` | Laurel `filter-keys`, with `keep-first-per-process` | `builtin-fork-tracking`: EventID 110, `SYSCALL.key` = `fork_tracking`, `keep_first_per_process = true` | Laurel keeps the first event of a process; the rule keeps the event whose `ID` is its process's first (section 4) |
| xattr changes under `/sys/fs/cgroup` | kernel `never`, `31-persistence-extended.rules` | `builtin-cgroup-xattr`: EventID 105, `PATH.name` begins with `/sys/fs/cgroup/` | the kernel's `dir=` is the path under that directory |
| loopback addresses `127.0.0.1`, `::1` | Laurel `filter-sockaddr`, with `keep-first-per-process` | `builtin-loopback`: EventID 3 `EVENT.Network.DestinationIp`, EventID 125 `EVENT.Network.LocalIp`, `cidr` `127.0.0.1` and `::1`, `keep_first_per_process = true` | same addresses; `cidr` also matches `::ffff:127.0.0.1`, which Laurel's filter does not (section 7) |
| trusted network programs (`auditd/network-trusted.conf`, 25 programs) | kernel `never` rules generated into `49-network-trusted.rules` | one rule per program, `builtin-net-NAME`: EventIDs 3 and 125, `SYSCALL.SYSCALL` in `connect`, `sendto`, `sendmsg`, `sendmmsg`, `socketcall`; `SYSCALL.exe` the program; `SYSCALL.AUID` = `unset`; `SYSCALL.UID` the listed user(s) | the same three conditions as the kernel rule (exactly this file, started by a service, as the listed user) and the same syscalls; snap revisions (`/snap/snapd/*/...`) are a `regex` on the revision number |

Rules that were never kernel or Laurel filters (since 1.5.0; [detection-registry.md](detection-registry.md)):

| Rules | What they leave out | Detection |
| :--- | :--- | :--- |
| `builtin-cred-ssh`, `builtin-cred-kube`, `builtin-cred-git`, `builtin-cred-docker` | a credential file read by the program it belongs to, on that program's files only | DET-099 |
| `builtin-cred-kube-admin` | the access of a cluster's administrator (`/etc/kubernetes/admin.conf`, `/etc/rancher/k3s/k3s.yaml`, ...), read by `kubectl` or `helm` of somebody who has logged in | DET-099 |
| `builtin-cred-attributes` | only its attributes read | DET-099 |
| `builtin-cred-cluster`, `builtin-cred-control-plane` | the services of a Kubernetes control plane on its keys, access files and store: as services of the host, or in their pods by the program of the service itself (`etcd`, not `etcdctl`) | DET-099 |
| `builtin-cred-public` | certificates without their keys, read by anyone: called `.crt` or `.pub`, and readable for everybody, which a key behind a link of such a name is not, unless root has changed its mode first | DET-099 |
| `builtin-runtime-socket`, `builtin-runtime-socket-bundled`, `builtin-runtime-socket-cluster` | the container runtime on its own socket; this project's container watcher, which asks Docker and Podman | DET-102 |
| `builtin-cluster-own-files` | what k3s, RKE2 and k0s write themselves at each start | DET-194, DET-195 |
| `builtin-log-journal`, `builtin-log-login` | logs that are written in place, by their own program | DET-024 |
| `builtin-log-pods` | the kubelet that turns over the output of its pods, Docker's snap that of its containers, and the API server of k3s, k0s and MicroK8s its audit log, each as its own service | DET-024 |
| `builtin-history-saved` | a shell that saves its own history | DET-060 |
| `builtin-discovery-*` | the programs whose work it is to read sudoers, the password policy, the authentication log, Wi-Fi, browser and history files | DET-121 to DET-126 |
| `builtin-collection-*` | the mail service, mail programs on their own profile, the network services on `resolv.conf`, this project's own readers | DET-151 to DET-155 |

The rules for the services of a cluster name the program and its service together (`SYSCALL.PID.systemd_service.0`, the first service of the path: below its group root can make others of any name),
because k3s and k0s are also a `kubectl` and a `ctr`: where k3s was installed under another name (`INSTALL_K3S_NAME`), its service `k3s-NAME` is not in them, and needs a rule of
your own with this name.

**After an update of this project**: a config file that you have edited is never changed. `deploy.sh --config` names the `builtin-*` rules of the new version that it does not have; compare
the others with `auditd/config.example.toml` (since 1.5.0: `builtin-cred-kube` and `builtin-runtime-socket` know more programs, and the rules for a cluster are new).

**Rules of your own that name a program** hold for the programs of the host only, since the version that knows containers (section 5). On a host with containers a rule that was made for a
program in a container does nothing any more: its events are written again. Add `EVENT.Container.Image` or `EVENT.Container.Namespace`, and `"SYSCALL.AUID" = { is = "unset" }`, and try it with
`--config-dry-run`. `--explain --rule` (section 5) writes these conditions by itself when the event is one of a container.

What changes:

- **Cost.** These events are now created by the kernel, written by auditd and Laurel and read by the enricher before
  they are dropped. Lab: about +0.1 ms of one core per thread or fork, +0.07 ms per loopback event; the final log is
  unchanged ([performance.md](performance.md#filters-moved-into-the-config-file)). On a host where that is too much, deploy it with `--no-enrich`
  (below), or put a kernel `never` rule back for that one program.
- **Laurel's log** (RAM, the enricher's input) holds the events the rules drop; the final log and the SIEM do not.
- **DET-081 stays.** `auditd-modular-net-filter` now takes its list from the config file: every program named
  (`is`/`in` on `SYSCALL.exe` or `EVENT.Process.Image`) in a drop rule on EventID 3 or 125 gets the watch and the
  `link`/`linkat` rules (key `tactic_evasion_net_filter`) in `49-network-trusted.rules`, which then holds no `never`
  rule. A replaced program file is still reported. A hardlink is reported too, though it would not be trusted any
  more: the rule compares the path the event names, and a hardlink has another path. Programs under `/snap` are on
  read-only images and get no watch. `deploy.sh --config` regenerates the file and loads the rules when it changed.
- **Generic tools** in a network drop rule draw a warning (section 11); the old list refused them.
- **Host additions** that used to go into `/etc/auditd-modular/network-trusted.conf` are now rules of the config
  file. `deploy.sh` reports a host file that still exists.

**Hosts without the enricher** (`deploy.sh --no-enrich`): nothing reads the config file, so the filters stay where they
were: Laurel's `filter-keys` and `filter-sockaddr`, the kernel `never` rules (now in their own module,
`03-kernel-filters.rules`, installed only on such hosts) and the generated `never` rules of the trusted list.
`deploy.sh` chooses per host: with the enricher installed or being installed it empties Laurel's two filter lists in
the installed `/etc/laurel/config.toml`, removes `03-kernel-filters.rules` and generates `49-network-trusted.rules`
without `never` rules; otherwise the reverse. `auditd/network-trusted.conf` is still the list for those hosts;
tests/config/check.py checks that it and the shipped config file name the same programs, users and syscalls.

Layers that remain:

| Layer | Configured in | Saves | Use for |
| :--- | :--- | :--- | :--- |
| Rule modules | `deploy.sh --rules` | everything after the kernel | whole areas a host does not need |
| **Config file** | `/etc/auditd-modular/config.toml` | the log and the SIEM | every exclusion, with any field of the event |
| SIEM | the SIEM | nothing upstream | views and alerts; keeps the raw data |

An event missing from the final log was left out by a rule module not installed or by the config file;
`--config-dry-run` and the counters show the config file's share.

## 16. Known limits

- Dropping a process's EventID 1 leaves its later events pointing to a `ProcessGuid` with no start event (as in
  Sysmon).
- `PATH.name` is the name the program passed, possibly relative (to the working directory or to a directory fd);
  `CWD.cwd` does not resolve the second case.
- Field paths follow the event format. A release that renames or moves a field lists it in its notes;
  `--config-check` then warns about the unknown path.
- A change to the file between a stop and a restart applies to the lines read after the restart, also to lines that
  were read once before the stop and are read again.

## 17. Prerequisite: one form for command lines read from /proc (fixed)

Two faults of the enricher made the same process look different in different events; a rule on a command line would
then match some of its events and miss others. Both are fixed (lab, 2026-12-14; tests/config/check.py step 6):

| Fault | Test | Effect |
| :--- | :--- | :--- |
| A command line read from `/proc` (`CommandLineSource` `proc`) is written raw, while Laurel's (`exec`) is encoded (section 6); invalid bytes become `\xff` instead of `%ff` (`decode_backslash`) | a live process with arguments `tail -n +5 %x`: `proc` gave `tail -n +5 %x`, Laurel writes `tail -n %2b5 %25x` | `EVENT.Process.CommandLine`, `ParentCommandLine`, `SYSCALL.PID.ARGV` and `SYSCALL.PPID.ARGV` differ by source |
| `read_proc` checks that the pid was not reused by comparing the event's `comm` (encoded) with `/proc/PID/comm` (raw) | a live process named `g++`: with the event's real `comm` `g%2b%2b` no command line; with `g++` it was found | processes whose name holds `+`, `%`, control or non-UTF-8 bytes never get a command line from `/proc` |

Fix: `read_proc` writes the bytes of `/proc/PID/cmdline` with Laurel's rule of section 6 (`laurel_encode` in
rust/src/encoding.rs, checked against Laurel's output for the same bytes), and compares `/proc/PID/comm` with the bytes
behind the logged `comm` (`laurel_decode`). The log now shows `proc` command lines in Laurel's form; the release notes
say so. Command lines cached before the update keep their old form until they leave the cache.

## 18. Implementation (done)

| Step | Where |
| :--- | :--- |
| 1. Command lines from /proc in Laurel's form (section 17) | rust/src/encoding.rs (`laurel_encode`, `laurel_decode`), rust/src/bin/enrich/procfs.rs (`read_proc`) |
| 2. Loading, validation, matching, warnings, counters, `--explain` | rust/src/config/ (new dependency `toml`, pinned in rust/Cargo.lock; CIDR with `std::net`) and its unit tests |
| 3. Decision in the output loop, pre-checks, test mode, hourly counters, `SIGHUP` reload | rust/src/bin/enrich/line.rs, main.rs and filter.rs, rust/src/signals.rs (`install_reload_signal`) |
| 4. `--config-check`, `--config-dry-run`, `--explain [--rule]`; example file | rust/src/bin/enrich/modes.rs, auditd/config.example.toml |
| 5. Unit `ExecReload`, `deploy.sh --config`, integrity check hashes the file, rollback keeps it | auditd/systemd/auditd-modular-enrich.service, scripts/deploy.sh, scripts/integrity.sh, scripts/rollback.sh |
| 6. Watch on `/etc/auditd-modular/` (DET-007) | rules.d/20-execution-evasion.rules, docs/detection-registry.md |
| 7. Tests | tests/config/check.py (no rules: byte-identical; rules built from real events, decision checked line by line by an independent implementation on both paths; counters and dry run; `--config-check`; reload valid → invalid; /proc), acceptance #67 (watch) and #68 (mark, drop and keep in the running service); `[[watch]]`: unit tests `watches` and `watch_host` (rust/src/config.rs), acceptance #70 |
| 8. Documents | this document, README (step 7 Tune), operations.md, event-ids.md, design.md, detection-registry.md |

## 19. Coming from Sysmon

The model is the same as a Sysmon configuration that starts from a shared one (SwiftOnSecurity's, sysmon-modular) and
excludes the noise of each host; the parts sit in different files because Linux audit decides in the kernel what is
recorded, and the kernel can test only a few fields (syscall, program, user, path, numeric arguments: auditctl(8)).

| Sysmon | Here |
| :--- | :--- |
| Event types (EventID 1, 3, 11, ...), built into Sysmon | `rules.d/` (what the kernel records) and `rust/tables.json` (which EventID it becomes): shipped |
| `onmatch="include"` (what is recorded) | the rule modules (`deploy.sh --rules`), and more files with `[[watch]]` in this file ([section 22](#22-watching-more-files-watch)): the kernel records them, nothing is made and then dropped |
| `RuleName` / `name="technique_id=..."` (meaning, written by the config's author) | `EVENT.DET` and `EVENT.MITRE`, from `rust/tables.json` and [detection-registry.md](detection-registry.md): shipped, with sources and lab tests |
| `onmatch="exclude"` (noise of this host) | `[[exclude]]` rules of this file |
| `condition="is"`, `begin with`, `end with`, `contains`, `image` | `is`, `begins_with`, `ends_with`, `contains`, plus `in`, `regex`, `cidr`, numeric comparisons |
| `<Rule groupRelation="and">` | all conditions of one rule (always "and"; several rules are "or") |
| `sysmon -c file` | `deploy.sh --config --apply` (checks first, refuses a broken file) |

What Sysmon does and this project does not: decide in the configuration **what is recorded**, on any field. Sysmon for
Linux gets that by recording through eBPF, not through audit (https://github.com/microsoft/SysmonForLinux); with audit,
a condition the kernel cannot test (command line, parent, address) is tested only after the event was made.

## 20. Recipes

### 20.1 "Drop all but ...": write the exception as a condition

There is no `keep` rule and no negative operator. An exception is written as a condition that the events to keep do
not meet. Example: drop the monitoring agent's `curl` connections, keep any `curl` connection to the internet:

```toml
[[exclude]]
name = "monitoring-curl-internal"
eventid = [3]
mode = "test"
[exclude.match]
"SYSCALL.exe" = { is = "/usr/bin/curl" }
"SYSCALL.UID" = { is = "zabbix" }
"EVENT.Network.DestinationIp" = { cidr = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] }
```

A connection to any other address does not match the last condition and is kept. With `mode = "drop"`,
`--config-check` warns that `curl` can connect anywhere: a reminder to narrow the rule, as the user and the addresses do
here. Likewise "drop the backup's shell
runs, but no other shell": `"EXECVE.ARGV" = { contains = "/opt/backup/run.sh" }` next to `"SYSCALL.exe" = { is =
"/usr/bin/bash" }`.

### 20.2 One busy program on one host: a kernel never rule

When one program makes so many events that the cost of dropping them here matters (lab: about 0.1 ms of one core
each; a program creating 1 000 threads per second with `clone` costs about 11% of a core), stop the kernel from making
them: a file of your own that sorts before the module it excludes from (`11-fork-tracking.rules` here), then load it
the way deploy.sh loads rules (it also refreshes the skip rule and the integrity baseline):

```sh
cat > /etc/audit/rules.d/03-local.rules <<'EOF'
## this host only: thread creation of /opt/app/server (docs/config.md section 20.2)
-a never,exit -F arch=b64 -S clone -F exe=/opt/app/server
-w /opt/app/server -p wa -k tactic_evasion_net_filter
EOF
sh scripts/deploy.sh --rules none --apply
```

Only the kernel's fields can be used (`exe`, `uid`, `auid`, syscall, `a0`..`a3`, `path`, `dir`: auditctl(8)); `uid` is
a number. The audit rules use the first rule that matches (auditctl(8)), so a `never` rule must come first, and it drops
**everything** it matches, with no test mode, no check and no counter: keep it to one program, one user if possible.
`-F exe=` trusts the file, not the name: the `-w` line records a change to the program, the way DET-081 does for the
trusted network programs. deploy.sh leaves this file in place, and so does `scripts/rollback.sh`: after a rollback, delete it yourself. Lab
(2026-12-14): a test program's 20 `clone` threads gave 20 events in Laurel's log before the file, 0 after; a change to
the program was recorded.

A service that sends many UDP datagrams to addresses (a DNS resolver, a media server, a sender of statistics) is the other case: each
datagram is an event, about 0.7 ms of one core over all programs of this project (lab, 2026-12-23; datagrams of a socket that was
connected make none). For one that runs as its own user and was started by the system, both architectures:

```sh
cat > /etc/audit/rules.d/03-local.rules <<'EOF'
## this host only: datagrams of /opt/app/server, user 993 (docs/config.md section 20.2)
-a never,exit -F arch=b64 -S sendto,sendmsg,sendmmsg -F exe=/opt/app/server -F uid=993 -F auid=unset
-a never,exit -F arch=b32 -S sendto,sendmsg,sendmmsg -F exe=/opt/app/server -F uid=993 -F auid=unset
-w /opt/app/server -p wa -k tactic_evasion_net_filter
EOF
sh scripts/deploy.sh --rules none --apply
```

Its connections (`connect`) stay recorded, and the byte count watcher still counts what it sends (EventIDs 158 and 159). Its datagrams are
missing then in EventID 3 and in what is made of it (DET-107, DET-119, DET-120), and its DNS queries (EventID 22) may come without the
name of the program. Never for a service that runs as root: a firewall change is a `sendmsg` too, and its record would name no process.

### 20.3 Not needed on this host: leave the module out

To stop a whole kind of event on a host, do not load its module (`deploy.sh --rules` with the list wanted,
[operations.md](operations.md)): that saves the CPU too, which a rule of this file cannot.

## 21. Left out on purpose

Weighed on 2026-12-14 and refused; each would add more to understand than it gives.

| Idea | Why not |
| :--- | :--- |
| `include` rules (keep only what matches, as Sysmon's `onmatch="include"`) | One wrong rule hides everything else of that EventID, silently: a misspelt field matches nothing, an attacker's unusual port or path is not on the list. An exclude mistake can only drop too little. Choosing what is recorded is the rule modules' job (20.3). |
| `keep` rules and negative operators | Most exceptions are a condition the kept events do not meet (20.1). A keep rule would make one rule's effect depend on another, and with kernel rules (next row) move rules between kernel and enricher unseen. |
| Kernel rules generated from this file | Only rules whose every condition is a kernel field could move (moving part of a rule drops more than it says); `-F exe` and `-F path` compare files, the event compares names (the `/sys/fs/cgroup/../..` case of section 15); a keep or a new condition would move a rule back silently and change the CPU. The cost it saves is about 1% of a core at 100 program starts per second; where it matters, 20.2 does it for one program. |
| A `[collect]` section to turn detections off | `deploy.sh --rules` already chooses the modules; two ways to do one thing. (Adding watched files was added later as `[[watch]]`, [section 22](#22-watching-more-files-watch): a watch is a path and an access, the line an administrator would write, so it has none of the problems of the row above.) |
| Recording every file access in the kernel and selecting here (exclude by default, include per file) | Measured 2026-12-14 on the lab: 85 `openat` per second idle, 1 080 at 100 program starts per second (10 per start; 120 for one `python3` with a few imports). At 0.15 to 0.4 ms per event made and dropped, that is 16 to 43% of a core at 100 starts per second, and more than one core on a busy host; Laurel's RAM log fills in seconds. It shows nothing more than watching the chosen files, which `[[watch]]` does in the kernel at no cost for other files. |
| No config file, only kernel and Laurel rules | The kernel cannot test command lines, parents or addresses (auditctl(8)), Laurel only keys, labels and addresses for all programs at once; no test mode, no check, no counters, and one wrong `never` rule hides everything it matches. |
| The kernel records everything, this file selects | With audit the cost is paid when the event is made (lab: about 0.4 to 0.5 ms of one core per event through the pipeline, so about 2 000 events per second per core), and `openat` alone runs thousands of times per second on an idle server. Sysmon for Linux uses eBPF for this (section 19); this project would have to be rewritten. |

## 22. Watching more files: `[[watch]]`

The rule modules watch the files this project knows. A host has its own (an application's secrets, a licence file, a
directory of keys): name them here and the kernel records them. Unlike an `[[exclude]]` rule this works in the kernel,
before any event is made: a watch costs nothing for the other files.

```toml
[[watch]]
name = "app-secrets"                 # the audit key: SYSCALL.key of the events, [A-Za-z0-9_-]{1,64}
path = "/opt/app/config/secrets.yml" # a file or a directory (everything below it)
access = ["read", "write"]           # any of "read", "write", "attr"
```

**How it is applied.** `deploy.sh --config --apply` checks the file, writes one line per watch,
`-w PATH -p PERMS -k NAME` (`read` r, `write` w, `attr` a), to `/etc/audit/rules.d/98-config-watch.rules`, loads the
rules and regenerates the skip rule and the gates (`02-skip-unwatched.rules`: without that, a gate would end
read-only opens before they reach a new read watch), then the integrity baseline. With no watch the file is removed.
A reload of the enricher (`systemctl reload`) does not change kernel rules: run deploy. Watches work without the
enricher too (`--no-enrich`): they are kernel rules.

**Order.** The file sorts after every module of this project, and audit uses the first rule that matches
(auditctl(8)): an event a project rule matches first keeps that rule's key, EventID and DET. A watch never hides or
renames a detection; it adds events no project rule records. `--config-check` warns when a project watch already
covers the path or lies below it, and when a project rule with `-F dir=` covers its directory (module 36: files
opened with `O_CREAT` under `/tmp`, `/var/tmp` and `/dev/shm`, so `echo x >> file` there keeps the key
`tactic_exec_file_drop`); then those events keep the project's key.

**What `read` means.** The file is opened for reading. Only its attributes read (`ls -l`: the target of a link, extended
attributes, flags) make no event, although the kernel counts these calls to the same permission: they run all the time and say
nothing about the content. (The skip rule ends them, [performance](performance.md#skip-rule-for-unwatched-syscalls); on a host
where it is off, they come as EventID 0.) To record them for a file, name the calls in a rule without `perm=`:
`-a always,exit -F arch=b64 -S readlink,getxattr -F path=FILE -k NAME`.

**The events.** EventID from the syscall, like any event ([event-ids.md](event-ids.md)): read-only open 106, open for
writing or creating 11, deletion 26, rename 100, attribute changes by their syscall; `SYSCALL.key` is the name;
`EVENT.DET` and `EVENT.MITRE` stay empty (a host's own file has no entry in the registry). The noise of a watch is
removed like any other: `"SYSCALL.key" = { is = "app-secrets" }` in an `[[exclude]]` rule, with the program that reads
the file legitimately. There is no `exec` access: every program start is already EventID 1 (module 10, whose rule
comes first).

**Errors** (the file is refused, as any problem): a name outside `[A-Za-z0-9_-]{1,64}`, used twice, starting with
`tactic_`, or equal to a key of this project (`rust/tables.json`: the event would get that detection's DET); a path
that is not absolute, not in plain form (`.` or `..` parts, `//`, a final `/`), with a space or a control character,
or `/` (the kernel refuses a watch on the top directory, auditctl(8)); `access` empty, with an unknown value or one
value twice; a path watched again with no access an earlier watch of it does not already record (the kernel uses the
first rule that matches, so the later name would never be in an event: merge the two); more than 256 watches.

**Warnings** (`--config-check`, on the host it runs on): `read` on a directory (every read below it is an event:
check the volume with `auditd-modular-capacity --top 60`); the path does not exist (the kernel watches a name in an
existing directory, so a file created later is recorded; inferred from auditctl(8) and kernel/audit_watch.c, lab
tested) or its directory does not exist (the kernel refuses the watch: the line is skipped at load, inferred, lab
tested); a project watch covers the path.

**Limit.** A kernel older than 5.16 does not record the flags of `openat2`: there a read through `openat2` of a watched
file comes as EventID 11 ([event-ids.md](event-ids.md), open rule 5).

## Sources

- TOML v1.0.0: https://toml.io/en/v1.0.0
- Rust `regex` syntax and guarantees: https://docs.rs/regex/latest/regex/#syntax
- IPv4-mapped IPv6 addresses, RFC 4291 §2.5.5.2: https://www.rfc-editor.org/rfc/rfc4291#section-2.5.5.2
- Laurel v0.8.2 (`filter-sockaddr`, labels, output format): https://github.com/threathunters-io/laurel/tree/v0.8.2
- Sysmon (configuration model compared here): https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- Sysmon for Linux (records through eBPF): https://github.com/microsoft/SysmonForLinux
- auditctl(8), `-F exe`/`uid`/`path`: https://man7.org/linux/man-pages/man8/auditctl.8.html
- proc(5), `/proc/PID/cmdline` and `comm`: https://man7.org/linux/man-pages/man5/proc.5.html
