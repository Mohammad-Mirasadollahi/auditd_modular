# TA-auditd-modular: Splunk add-on (CIM)

Splunk add-on for the final log of Auditd-Modular, `/var/log/auditd-modular/audit.log` (the enricher's log: one JSON
event per line, with `EVENT.EventID`, `DET` and `MITRE`; [docs/event-ids.md](../../docs/event-ids.md)). It maps every
event that a [Common Information Model](https://help.splunk.com/en/data-management/common-information-model/6.4) (CIM
6.4) data model describes to that model, so Enterprise Security, Security Essentials and any search on the data models
use it like Sysmon or Windows data. Fields that no data model has are left as the JSON gives them (`EVENT.*`,
`SYSCALL.*`, `PATH{}.*`, `EXECVE.ARGV{}`, ...): nothing is renamed or dropped.

| Item | Value |
| :--- | :--- |
| Sourcetype | `auditd_modular:json` |
| Input | `/var/log/auditd-modular/audit.log` (and its rotated files), example in `default/inputs.conf` (disabled) |
| Indexed field | `auditd_event_id` = `EVENT.EventID` (`auditd_event_id=1`; `fields.conf` declares it indexed) |
| Data models | Endpoint (Processes, Filesystem, Ports, Services), Network_Traffic, Network_Resolution (DNS), Change (Auditing, Account_Management, Network_Changes, Endpoint_Changes), Alerts |
| Needs | the enricher (`deploy.sh --enrich`, part of `--all`): Laurel's own log has no `EVENT` and is not mapped |

## Install

Build the package from the repository whenever it is needed (a first install, or after the add-on changed), then
install it as any Splunk app (`Apps > Manage Apps > Install app from file`, or unpack it to `$SPLUNK_HOME/etc/apps/`):

```sh
sh scripts/package-splunk.sh                  # writes dist/TA-auditd-modular-<version>.tgz and prints its SHA-256
```

The script first runs `tests/splunk/check.py` (on this host's enricher log when there is one) and writes nothing if
it fails. The package holds the add-on and `LICENSE`, never a `local/` folder or `local.meta`, with the links to the
repository's docs turned into GitHub links; the same files always give the same package. `--out DIR` writes it
elsewhere, `--no-check` skips the simulator (the version check still runs).

| Where | Why |
| :--- | :--- |
| Indexers or heavy forwarders (the first full Splunk instance the data passes) | Index time: line breaking, timestamp, `auditd_event_id`. Without it the event types find nothing. |
| Search heads (Enterprise Security too) | Search time: JSON fields, CIM fields, event types, tags. |
| Universal forwarders on the Linux hosts | Only the input: enable `[monitor:///var/log/auditd-modular]` in `local/inputs.conf` and set `index`. The forwarder needs read access to the directory (group `_laurel`; [docs/operations.md](../../docs/operations.md)). |

Then add the index to the index constraints of the data models (the macros `cim_<Model>_indexes`, set on the setup
page of the Splunk Common Information Model add-on) and accelerate the models you use. Events
indexed before the add-on was installed on the indexers have no `auditd_event_id` and stay out of the data models.

The input follows `audit.log` through rotation; the rotated files are listed too, so lines written just before a
rotation are read after a forwarder restart. On the first start the forwarder also reads the rotated files that are
there (up to 10 x 50 MB); add `ignoreOlderThan = 1d` to the input to skip old ones.

## Mapping

| EventID | EventName | Data model (dataset) | Tags | Selected by |
| ---: | :--- | :--- | :--- | :--- |
| 1 | ProcessCreate | Endpoint (Processes) | `process` `report` | `SYSCALL.success=yes` |
| 2, 9, 11, 17, 26, 29, 100-108, 127 | file events | Endpoint (Filesystem) | `endpoint` `filesystem` | `SYSCALL.success=yes` or a record of the container watcher, a file name in the event |
| 3 | NetworkConnect | Network_Traffic (All_Traffic) | `network` `communicate` | all |
| 158 | NetworkFlow | Network_Traffic (All_Traffic) | `network` `communicate` | all |
| 125 | NetworkBind | Endpoint (Ports) | `listening` `port` | `SYSCALL.success=yes` |
| 22 | DnsQuery | Network_Resolution (DNS) | `network` `resolution` `dns` | all |
| 4, 135 | AuditServiceStateChange, ServiceStateChange | Endpoint (Services) | `service` `report` | all |
| 16, 128 | AuditConfigChange, KernelLogClear | Change (Auditing_Changes) | `change` `audit` | all |
| 130 | AccountChange | Change (Account_Management) | `change` `account` | all |
| 133 | FirewallConfigChange | Change (Network_Changes) | `change` `network` | all |
| 6, 115, 120, 121 | DriverLoad, MountChange, KernelModuleUnload, KernelImageLoad | Change (Endpoint_Changes) | `change` `endpoint` | all |
| 132 | UserAuthentication | Authentication | `authentication` | every `USER_AUTH`, `USER_LOGIN` with `res=success` |
| 150-157, 159-170 | SocketShell, HiddenProcess, KernelHelperChange, ProcessListRead, HostInfoRead, ShellHistoryChange, SustainedCpuUse, SnapshotDelete, DataUpload, CaptureDeviceOpen, InputCapture, BulkFileRead, DataStaged, NetworkSpoof, DatabaseConnect, SuspiciousProgram, ProcessConcealed, HostConcealment, FalseIdentity, TrafficSignal | Alerts | `alert` | all |
| 171, 173-178 | ContainerStart, ContainerJoin, ContainerDrift, ContainerEscape, ContainerEngineAct, KubernetesRequest, AuditRecordForged | Alerts | `alert` | `severity=*`: 171 has one only with `EVENT.Container.Signs` |
| 140-143 | IntegrityCheck, CapacityWarning, ProcessWatchStatus, EnricherStatus | Alerts | `alert` | level `ALERT` or `WARN` |

Not in any data model, searchable as they are (by `auditd_event_id`, `EVENT.*` and the JSON fields; the common
process and user fields below are still set): 0 Other, 5 ProcessTerminate, 8 ProcessInjection, 10 ProcessAccess, 18
PipeConnected, 25 ProcessTampering, 110 ProcessFork, 111 PrivilegeChange, 112 ProcessSignal, 113 ProcessNameChange,
109
LocalSocketConnect, 114 NamespaceChange, 116 ExploitPrimitive, 122 BpfProgram, 123 SocketFilterAttach, 124 IoUringSetup, 126
RawSocketCreate, 129 SystemTimeChange, 131 ProcessCrash, 134 TerminalInput, 136 InterfacePromiscuous, 172 ContainerStop, and the `INFO` messages of 140-143. Why:
- 5, 110: the CIM says the Processes dataset is for the launch of processes, not for a running one or its end, and a
  fork runs no new program (the program is the parent's). 8, 10, 25, 111-114, 116: one process acting on another or
  on itself; no dataset describes it (Sysmon's 8, 10 and 25 are not in a data model either).
- 18: a FIFO opened by a reader or a writer, no change to the file system.
- 122-124, 126, 131, 134: no data model for eBPF, io_uring, raw sockets, crashes or terminal input.
- 172, and 171 of a container without power over its host: no dataset describes the life of a container (`Instance_Changes` of the Change model is for machines of a cloud).
- 109: a Unix socket has no network address. 129, 136: no dataset names the clock or an interface's mode.
- Failed calls (`SYSCALL.success=no`) of 1, the file events and 125: nothing was created, changed or bound, and a
  failed `execve` still has the caller's program in `SYSCALL.exe`. They stay searchable as their EventID.

## Fields

Common to every event (when the event has the data):

| CIM field | From |
| :--- | :--- |
| `dest`, `dvc` | `host` (the Linux host); for 3 and 22 `dest` is the remote side (below) |
| `vendor_product` | `auditd-modular` |
| `mitre_technique_id` | `EVENT.MITRE{}` |
| `user` | `EVENT.Process.User`, `SYSCALL.UID` (Laurel's name of the real uid), `EVENT.Terminal.User`, or the uid of a watcher record; for 130 the account or group that was changed (`msg.acct`, else its uid or gid) |
| `user_id` | `SYSCALL.uid`, the watcher's `uid`, or of 176 `EVENT.Container.UserId` |
| `src`, `src_ip`, `user` of 177 | `EVENT.Kubernetes.SourceIp`, `EVENT.Kubernetes.User`: who asked the API server, and from where |
| `process_id`, `process_guid` | `EVENT.Process.ProcessId`/`SYSCALL.pid`; `EVENT.Process.ProcessGuid`/`SYSCALL.PID.EVENT_ID` (the `ID` of the process's exec event) |
| `process_path`, `process_name`, `process_exec` | `EVENT.Process.Image`/`SYSCALL.exe` and its file name (watchers: `exe`, else `comm`) |
| `process` | the command line: `EVENT.Process.CommandLine`, `EXECVE.ARGV_STR` (EventID 1: the new program), `SYSCALL.PID.ARGV_STR`, the watcher's `cmdline`, `PROCTITLE` |
| `process_hash` | SHA-256: `EVENT.Process.Hashes`, `SYSCALL.EXE_HASH` |
| `process_current_directory` | `CWD.cwd` |
| `parent_process_id`, `parent_process_guid`, `parent_process` | `SYSCALL.ppid`, `SYSCALL.PPID.EVENT_ID`, `SYSCALL.PPID.ARGV_STR` (or `EVENT.Process.Parent*`) |
| `parent_process_path`, `parent_process_name`, `parent_process_exec` | `SYSCALL.SPAWNED_BY.exe` when `SPAWNED_BY` is the parent (`pid` = `ppid`), else the first word of the parent's command line |

Endpoint (Filesystem): `file_path`, `file_name` = the last `PATH` item (a rename: the new name; a delete: the deleted
name; a relative name joined with `CWD.cwd`), for 29 `EVENT.File.Path`. `action`:

| EventID | `action` |
| :--- | :--- |
| 11 | `created` when the `PATH` item is `CREATE`, else `modified` (an existing file opened for writing) |
| 17, 29, 101, 107, 108 | `created` |
| 26 | `deleted` |
| 2, 100, 102 | `modified` (timestamps, rename, truncate) |
| 103, 104 | `acl_modified` (mode, owner) |
| 105 | `acl_modified` for the `*xattr` calls, `modified` for `ioctl` (inode flags) |
| 9, 106, 127 | `read` |

The container watcher's records of 11, 26, 100, 101, 102 and 106 (`EVENT.Container.Kind`) have no `PATH`: `file_path` is `EVENT.Container.File`, or `To`
(the new name). It is a path inside the container named by `EVENT.Container.Id`, `Name`, `Image`, `Pod`, not one of `dest`.

Endpoint (Processes): `action` = `allowed`, and the process fields above (`process` is the new command line).

Network_Traffic (3): outbound (audit): `direction=outbound`, `src` = host, `dest`/`dest_ip`/`dest_port` =
`EVENT.Network.DestinationIp`/`DestinationPort`, `action` = `blocked` when the call failed with `EPERM` or `EACCES`
(-1, -13: refused by a firewall or security module), else `allowed` (a non-blocking `connect` returns `EINPROGRESS`).
Inbound (connection watcher, `auditd-modular-connwatch ACCEPT`): `direction=inbound`, `src`/`src_ip`/`src_port` =
`raddr`/`rport`, `dest`/`dest_ip`/`dest_port` = `laddr`/`lport`, `transport=tcp`. `transport=udp` for `sendto`,
`sendmsg`, `sendmmsg`; empty for `connect` (audit does not record the socket type, [docs/network.md](../../docs/network.md)).
`protocol=ip`, `protocol_version` 4 or 6. The source address and port of an outbound connection are not recorded.

Network_Traffic (158, byte count watcher): `bytes_out`, `bytes_in`, `bytes` = `EVENT.Network.BytesSent`, `BytesReceived` and their sum, seen from
the host; `direction`, `dest`, `dest_ip`, `dest_port`, `src`, `src_ip`, `transport` from `EVENT.Network` (`dest` is `unknown` for an address family
whose peer is not read). One record is one process, peer and service, over all connections (`EVENT.Network.Connections`). EventID 3
tells the same connections when they open: its event type is another one (`auditd_modular_network_flow` here), so that one can be disabled.

Endpoint (Ports, 125): `dest` = host, `dest_ip`/`dest_port` = `EVENT.Network.LocalIp`/`LocalPort`, `state=listening`,
process and user fields. `transport` is empty (no socket type in audit).

Network_Resolution (DNS, 22): `query` (name), `query_type` and `record_type` (`type`), `reply_code` (`NoError`,
`NXDomain`, `ServFail`, `FormErr`, `NotImp`, `Refused`, `RCODEn`; none for `TIMEOUT` and `MALFORMED`), `reply_code_id`,
`answer` (the addresses and CNAME targets, multivalue), `answer_count`, `message_type` (`Response`; `Query` when no
answer came, `TIMEOUT`, or the packet was `MALFORMED`), `query_count=1`, `src` = host, `src_port` (`sport`), `dest`
and `dest_ip` (`server`), `dest_port=53`, `transport` (`proto`), `duration` and `response_time` (`latency_ms` in
seconds), and the process that sent the query.

Endpoint (Services, 4 and 135): `service`, `service_name` = the systemd unit (`SERVICE_START`/`SERVICE_STOP`
`msg.unit`), or `auditd` for its own `DAEMON_START`/`DAEMON_END`; `status` = `started`, `stopped`, or `critical` when
`res` is `failed` (a unit that failed or was killed) or for `DAEMON_ABORT`. `start_mode` is not in the event.

Change (all): `status` `success`/`failure` (`res` of the record, or `SYSCALL.success`; of a mount in a container `EVENT.Container.Result`: none where the watcher does not know it), `user` = who made it (130: the
account changed, `src_user` = the login user who changed it), `command` = the command line:

| EventID | `change_type` | `object_category` | `object` | `action` |
| :--- | :--- | :--- | :--- | :--- |
| 16 | `audit` | `audit_rule` (op `add_rule`, `remove_rule`), else `audit_config` | the rule key, else the op | `created` (add_rule), `deleted` (remove_rule), else `modified`; `object_attrs` = op |
| 128 | `audit` | `log` | `kernel ring buffer` | `cleared` |
| 130 | `AAA` | `user` or `group` | `msg.acct`, else `msg.id` | `created` (`ADD_*`), `deleted` (`DEL_*`), `modified` (`*_MGMT`) |
| 133 | `firewall` | `firewall` | `NETFILTER_CFG` `table` | `created` (`*_register_*`), `deleted` (`*_unregister_*`), else `modified`; `object_attrs` = op |
| 6, 120 | `kernel` | `kernel_module` | the module name (`EVENT.Module.Name`, `KERN_MODULE.name`); `object_path` = `EVENT.Module.Path` | `created` (load), `deleted` (unload) |
| 121 | `kernel` | `kernel` | `kernel` | `modified` |
| 115 | `filesystem` | `mount` | the mount point (`PATH`); in a container what was mounted (`EVENT.Container.Source`), or where, when only its rights were changed (`EVENT.Container.To`) | `created` (mount), `deleted` (umount), `modified` (move_mount) |

Authentication (132): `action` = `success` or `failure` (`msg.res`), `app` = the program (`sshd`, `su`, ...), `user` =
the account tried, `src` = the peer address, or the host for a local attempt (then `src_user` = the login user who
made it), `dest` = host. A password login over SSH that succeeds gives two events, a `USER_AUTH` and a `USER_LOGIN`; a login
with a key may give the second only. Field names and values: Splunk's
[Authentication model](https://github.com/splunk/pytest-splunk-addon/blob/main/pytest_splunk_addon/data_models/Authentication.json).

Alerts (150-157, 159-170): `severity=high` (`medium` for 153 to 157 and 159 to 170), `type=alert`, `signature` = the EventName, `description` = the watcher's text, or the
command line of the process for an audit event.

Alerts (171, 173-178, container watcher): `signature` = the EventName and what was found (`ContainerEscape host_file`, `KubernetesRequest binding_admin,binding_changed`,
`ContainerEngineAct pull`). `severity`: `high` for a way out (175), a forged record (178) and the requests `anonymous`, `binding_everyone`, `escalation_refused`,
`token_elsewhere`, `audit_log_cut`, `audit_log_gone`; `low` for what is mostly work: 173 without a terminal and without `Signs`, 176, a deletion that was only tried (`EVENT.Kubernetes.DryRun` = `yes`) and shows nothing else,
and requests with nothing but `access_review`, `account_created`, `cronjob`, `daemonset`, `enumeration`, `job`, `kubelet_api`, `network_policy_changed`, `secret_read`, `secrets_listed`, `token_request`, `token_review`, or a `proxy`
that shows something of a node or leads to a pod or service; `medium` for the rest (also `token_stored`, `image_changed`, `role_deleted`, `binding_deleted`, `api_service_changed`, `network_policy_deleted` and `audit_log_late`), and for each command in a pod (DET-203) and each workload or namespace that could not be looked at (DET-204, DET-212), whatever way was taken. The detections and techniques are in `EVENT.DET` and `mitre_technique_id`, as everywhere.
A record that a container has forged in the name of this project comes as 178 too. Its text says what the forger likes: `process*`, `user` and `user_id` are those of the
process that sent it (`EVENT.Process`, `USER.uid`), and only `description` has the text. A text that ends its own quotes, to write over the fields of the kernel, comes as 178 as well:
what it wanted to be is in `EVENT.Forged`. Of one whose type is not `USER` (a forged `USER_LOGIN` or `SERVICE_STOP`) `user_id` and `description` are empty: read its record, and `EVENT.Forged`.

The discovery watcher also writes events of 10, 109, 114 and 125 (what no audit rule can see); they have the process fields and
`amod_target_pid`, `amod_agent`, `amod_namespaces` or `amod_listen_port`. They have no `SYSCALL`, so a 125 of this kind is not in
Endpoint (Ports).

Alerts (140-143, `ALERT` and `WARN` only): `app=auditd-modular`, `severity` (`critical` for the integrity check's
`ALERT`, `high` for other `ALERT`s, `medium` for `WARN`), `type` (`alarm`, `warning`), `signature` (the program and the
reason, e.g. `auditd-modular-capacity over_ceiling`), `signature_id` (the EventID), `description` (the whole text),
`id` (the event's `ID`).

Helper fields of the watcher records are prefixed `amod_` (for example `amod_signal` and `amod_signame` of a killed
process, `amod_dns_owner` of a DNS query).

## Performance

- **Timestamp**: read from `ID` at a fixed place (`TIME_PREFIX`, `MAX_TIMESTAMP_LOOKAHEAD = 14`): no date search in the
  line.
- **`auditd_event_id` is indexed**, from the first ~50 bytes of the line (the enricher writes `EVENT` right after
  `ID`). Every event type selects its EventIDs with `auditd_event_id=N` or `IN (...)`; `fields.conf` declares the field
  `INDEXED = true`, so the value is looked up in the index and a data model search or its
  acceleration reads only the events of that model, not the whole sourcetype. Cost: one small term per event in the
  index. `| tstats count where sourcetype=auditd_modular:json by auditd_event_id` counts the events without reading
  them.
- **`KV_MODE = json` only**: no `key=value` scan of the line (a command line such as `--effort=high` makes no field);
  `ANNOTATE_PUNCT = false` (the `punct` of a JSON line has no use).
- **`default/limits.conf`**: automatic JSON extraction reads only the start of an event, `[kv] maxchars` (default 10 240
  characters) and `[spath] extraction_cutoff` (default 5 000 bytes, which the limits.conf spec says "applies both the
  auto kv extraction and the spath command"). 18% of the lab's events are longer than 5 000 bytes and 8% longer than
  10 240 (long command lines), and their last records (`EXECVE`, `CWD`, `PATH`) would have no fields: both are set to
  65 536. `[kv] limit` (fields one auto kv extraction may make, default 100) is 200; lab events have up to 90 JSON
  fields. These settings are global (every sourcetype of the search head); on Splunk Cloud they need an app review.
- **The watcher regexes** start with a fixed text (`auditd-modular-dnswatch QUERY `, ...), so other events fail at once.
- **The CIM fields are calculated fields** (`EVAL-`); none
  needs a lookup.

## Limits

- Values are as Laurel writes them: some bytes in names and command lines are `%XX` (`%0a` for a newline, `%2b` for
  `+`; [docs/design.md](../../docs/design.md)); only the hex values of the watcher records are decoded.
- `user` is a uid number (not a name) for the records of the DNS, connection and process watchers, which write the uid only.
- A file name relative to a directory descriptor other than the current directory (`openat(dirfd, ...)`) is joined
  with `CWD.cwd` and is then wrong, as in the enricher. Calls on a descriptor (`fchmod`, `fchown`, `ftruncate`) and
  `memfd_create` name no file and are not in the Filesystem dataset.
- An account changed by uid only (`msg.id`): Laurel reads an even number of digits as hex bytes (`1001` becomes
  `%10%01`); the add-on removes the `%` and gets `1001` back, but a uid whose bytes are printable (such as `6162`, `ab`)
  is not recovered. `ADD_USER`, `DEL_USER` and `USER_MGMT` are mapped like `ADD_GROUP` (lab-observed) and are
  inferred: the lab has none.
- `transport` is unknown for `connect` (tcp or udp) and for bind; `start_mode` of services is not recorded.
- Checked offline, not yet in a Splunk instance: `tests/splunk/check.py` parses the add-on's files and runs them on a
  log with a small simulator of the Splunk features it uses (the index-time transform, JSON fields as `KV_MODE = json`
  names them, `EXTRACT`, the calculated fields in parallel with the eval functions as the SPL reference describes them,
  the event types and tags). On 123 920 lab events: no error, `auditd_event_id` = `EVENT.EventID` on every line, every
  watcher record parsed, every `action`, `status`, `severity`, `message_type` within the CIM's values. A real Splunk
  can still differ where the documentation is silent (JSON `null` values and repeated keys, a regex group that matches
  nothing).

## Keeping the add-on in step with the project

The add-on reads what the enricher writes, so a change to that output can break it without an error: a field the
CIM fields use is renamed, an event type no longer finds its events. With every change to the project, check
whether one of these changed, and update the add-on in the same change:

| Change in the project | Update in the add-on |
| :--- | :--- |
| An EventID added, removed or renumbered (`rust/tables.json`, [docs/event-ids.md](../../docs/event-ids.md)) | An event type in `default/eventtypes.conf` (and its tags), or the list of unmapped EventIDs under [Mapping](#mapping), with its reason |
| A field of `EVENT` (`Process`, `Network`, `Burst`, `Discovery`, `Program`, `Stealth`, `Container`, `Kubernetes`, `Login`, `File`, `Module`, ...) or a Laurel record renamed or moved | The `EVAL-` lines of `default/props.conf` that read it, and the [Fields](#fields) table |
| The text of a watcher record (`auditd-modular-dnswatch QUERY`, `connwatch ACCEPT`, `procwatch KILLED`, `hostwatch SOCKET_SHELL`, `CPU_NETWORK`, `enumwatch PROCESS_LIST`, `HOST_INFO`, `HOST_SURVEY`, `NAMESPACE_CLONE`, `MEMORY_ACCESS`, `AGENT_CONNECT`, `LISTEN_UNBOUND`, `flowwatch FLOW`, `LARGE_UPLOAD`, `NEW_SENDER`, `collectwatch DEVICE_OPEN` and its other records, `stealthwatch PROGRAM` and its other records, `contwatch START` and its other records) or of an integrity, capacity or enricher message | The `EXTRACT-` lines of `default/props.conf`, and the alert fields |
| A sign of `KUBE` added or renamed (`rust/src/bin/enrich/detect/cluster.rs`) | The three lists of signs in `EVAL-severity`: `high`, deletions that were only tried, `low` (a sign in none of them is `medium`, and so is each one of DET-203, DET-204 and DET-212 that the condition for these does not leave out), and a line in `tests/splunk/container-records.txt` |
| The log's path, rotation or first keys (`ID`, then `EVENT`) | `default/inputs.conf`, the index-time settings of `default/props.conf`, `default/transforms.conf` |

Then run `python3 -I tests/splunk/check.py`: it fails when an EventID of `rust/tables.json` is neither in an event
type nor listed as unmapped, when the indexed EventID or a watcher record is not read, or when a CIM field gets a
value the CIM does not list. Raise `version` in `default/app.conf` (`[launcher]` and `[id]`) for every change to the
add-on, and build a new package with `sh scripts/package-splunk.sh`.

## Sources

- CIM 6.4 data models (fields, prescribed values, tags):
  [Endpoint](https://help.splunk.com/en/data-management/common-information-model/6.4/data-models/endpoint),
  [Network Traffic](https://help.splunk.com/en/data-management/common-information-model/6.4/data-models/network-traffic),
  [Network Resolution (DNS)](https://help.splunk.com/en/data-management/common-information-model/6.4/data-models/network-resolution-dns),
  [Change](https://help.splunk.com/en/data-management/common-information-model/6.4/data-models/change),
  [Alerts](https://help.splunk.com/en/data-management/common-information-model/6.4/data-models/alerts).
- Splunk configuration (10.0 spec files): [props.conf](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.0/configuration-file-reference/10.0.10-configuration-file-reference/props.conf), [transforms.conf](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.0/configuration-file-reference/10.0.10-configuration-file-reference/transforms.conf), [fields.conf](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.0/configuration-file-reference/10.0.10-configuration-file-reference/fields.conf), [limits.conf](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.0/configuration-file-reference/10.0.10-configuration-file-reference/limits.conf), [eventtypes.conf](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.0/configuration-file-reference/10.0.10-configuration-file-reference/eventtypes.conf), [tags.conf](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.0/configuration-file-reference/10.0.10-configuration-file-reference/tags.conf), [app.conf](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.0/configuration-file-reference/10.0.10-configuration-file-reference/app.conf), [default.meta.conf](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.0/configuration-file-reference/10.0.10-configuration-file-reference/default.meta.conf).
- Search time: [the sequence of search-time operations](https://help.splunk.com/en/splunk-enterprise/manage-knowledge-objects/knowledge-management-manual/10.0/get-started-with-knowledge-objects/the-sequence-of-search-time-operations) (EXTRACT, automatic KV, aliases, calculated fields, lookups, event types, tags; each may use only the fields made before it), [calculated fields](https://help.splunk.com/en/splunk-enterprise/manage-knowledge-objects/knowledge-management-manual/10.0/calculated-fields) (processed in parallel, cannot be chained, replace a field of the same name even when null).
- SPL 10.2 evaluation functions: [comparison and conditional](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.2/evaluation-functions/comparison-and-conditional-functions) (`case` returns NULL when no condition is true; `in` only inside another function, quoted values), [text](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.2/evaluation-functions/text-functions) (`replace` with `"\\1"`, `substr` from 1), [multivalue](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.2/evaluation-functions/multivalue-eval-functions) (`mvindex` -1 = last, `mvcount` NULL for a missing field); [date and time format variables](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.2/time-format-variables-and-modifiers/date-and-time-format-variables) (`%s`, `%3N`).
- The events: [docs/event-ids.md](../../docs/event-ids.md) (EventIDs, `EVENT.Process`, `EVENT.Network`, the watcher
  records), [docs/network.md](../../docs/network.md).
- DNS reply codes: [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035) section 4.1.1.
- Audit record types: [linux/audit.h](https://github.com/torvalds/linux/blob/master/include/uapi/linux/audit.h).
