# Roadmap: containers and Kubernetes

What is needed to detect attacks in containers, out of them and on the cluster that runs them: every technique of the matrix
[Containers](https://attack.mitre.org/matrices/enterprise/containers/) of ATT&CK v20.1 (48 techniques and sub-techniques). What is covered now is in
[attack-coverage.md](attack-coverage.md); how it is installed, in [operations.md](operations.md#containers); the fields, in
[event-ids.md](event-ids.md#containers-pods-and-their-engines-container-watcher).

- [The rule](#the-rule)
- [Where we started](#where-we-started)
- [What hears what](#what-hears-what)
- [Techniques](#techniques)
- [Ways out of a container](#ways-out-of-a-container)
- [How the watcher decides](#how-the-watcher-decides)
- [Ways around it](#ways-around-it)
- [What a host sensor cannot see](#what-a-host-sensor-cannot-see)
- [What has been tried, and what has not](#what-has-been-tried-and-what-has-not)
- [Sources](#sources)

## The rule
No item may depend on a command. The usual rules for containers look for `docker`, `kubectl`, `nsenter` or `mount` in a command line, or for a list of images and program names. Each of them can be
renamed, or replaced by a few lines that speak to the same socket. So an item here is a fact that the kernel, the engine or the API server states itself: a process joined these namespaces, this program is
not part of the image, this login read that secret.

## Where we started
A container is a process of the host, and the rules of the other modules hear it. But they did not know that it was one:
- An event said `/etc/shadow` or `/bin/sh` and meant a file of the container. The path in an audit record is the one that the process sees.
- Rules that ask for a login (`auid!=unset`, 51 of the 229 syscall rules) are blind for containers: an engine is a service, and what it starts has no login.
- Rules on files (`path`, `dir`) hold for the files of the host. The same file in a container is another one.
- What seccomp refuses never reaches the audit rules, and what matters in `mount(2)` and `clone3(2)` is behind pointers that audit does not follow.
- Which image, which pod and who asked for it is not known to the kernel at all.

The registry had the ways out over helpers of the kernel (DET-101) and over the sockets of the engines (DET-102). Of the thirteen techniques that MITRE lists for containers and not for Linux, two were covered (T1552.007 by
DET-099, T1613 by DET-118), eleven were not.

## What hears what

| Sensor | Hears | Does not hear | Installed with |
| :--- | :--- | :--- | :--- |
| Rules of the host | the exec of every program (EventID 1), connections (3), modules, raw sockets, and what a process does to files of the host. The container is added to the event | files inside a container | the base |
| Container watcher, kernel | starts, ends, joins, programs that are not of the image, ways out, files that matter in a container (EventIDs 171 to 175, 178, and 106, 11, 26, 100 to 102, 114, 115) | what the engine and the cluster were asked for | `--containers` (Linux 6.6 with BTF) |
| Container watcher, Tetragon | nearly the same, on older kernels | [what is missing](detection-registry.md#containers-and-kubernetes-det-183-on): some ways to a disk and to other processes, the sending of forged records | `--containers --tetragon FILE` |
| Container watcher, engines | images, builds, exec and copy as they were asked for (176) | containerd, CRI-O, nerdctl and a rootless Docker: they tell nothing here | `--containers`, by itself where Docker or Podman runs |
| Container watcher, API server | who asked the cluster for what (177) | what is asked of a kubelet or of etcd directly | `--kube-audit`, on the servers of the cluster |
| Generated rules | the files from which containers start by themselves, the settings of the engines, their sockets (11, 109) | a directory of another name | `--host-rules` |

All of it runs on the host. No image, no DaemonSet and no change of a container is needed; in a cluster each node gets the same installation. The control plane of a managed cluster (EKS, AKS, GKE) is not a
host that one can install on: its audit log comes from the provider ([what a host sensor cannot see](#what-a-host-sensor-cannot-see)).

## Techniques
*Partly* means that a way to do it is left that is not told.

| Technique | How it is done with containers | Detection |
| :--- | :--- | :--- |
| [T1036](https://attack.mitre.org/techniques/T1036/) Masquerading, [.005](https://attack.mitre.org/techniques/T1036/005/) Match Legitimate Resource Name or Location | an image or a pod with the name of a known one, a pod among those of the cluster | partly: a workload in the namespaces of the cluster itself (DET-204 `system_namespace`). The name of an image is in the events and is compared with nothing |
| [.010](https://attack.mitre.org/techniques/T1036/010/) Masquerade Account Name | a service account that sounds like one of the cluster | partly: each new account with its name (DET-217); that the name is borrowed is not told |
| [T1046](https://attack.mitre.org/techniques/T1046/) Network Service Discovery | a scan of the pod network | DET-119, any program; the ports of kubelet, etcd and Docker one by one: DET-216 |
| [T1053](https://attack.mitre.org/techniques/T1053/) Scheduled Task/Job, [.007](https://attack.mitre.org/techniques/T1053/007/) Container Orchestration Job | a CronJob or Job; cron in a container | DET-205; DET-189 `cron` |
| [T1059](https://attack.mitre.org/techniques/T1059/) Command and Scripting Interpreter | a shell in a container | every program is in EventID 1 with its container; one that came from outside: DET-185 |
| [.013](https://attack.mitre.org/techniques/T1059/013/) Container CLI/API | `docker run`, `kubectl exec`, or what speaks to the same socket | DET-196, DET-197, DET-199, DET-203; the connection to the socket: DET-102, DET-187 `runtime_socket` |
| [T1068](https://attack.mitre.org/techniques/T1068/) Exploitation for Privilege Escalation | an error in the kernel, which all containers share | partly: DET-187 `kernel_crypto`, and what it is done for (`runs_on_host`, `host_file`). The error itself is not seen |
| [T1069](https://attack.mitre.org/techniques/T1069/) Permission Groups Discovery | "what may I do?" (`SelfSubjectRulesReview`) | DET-210 `access_review` |
| [T1070](https://attack.mitre.org/techniques/T1070/) Indicator Removal | logs and histories in a container, its output on the host, the image or the container itself, the events of a namespace | DET-190, DET-024, DET-202, DET-214 |
| [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts | requests in the name of somebody else | partly: DET-209 `impersonation`. A stolen login that does what its owner does, from where he does it, looks like him |
| [.001](https://attack.mitre.org/techniques/T1078/001/) Default Accounts | the API server lets everybody in; rights for `system:unauthenticated` | DET-209 `anonymous`, DET-208 `binding_everyone` |
| [.003](https://attack.mitre.org/techniques/T1078/003/) Local Accounts | an account of the container's own system | no: the login is right. The account when it is made: DET-189 `accounts` |
| [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation, [.006](https://attack.mitre.org/techniques/T1098/006/) Additional Container Cluster Roles | a client certificate, a role, a binding, a token without an end | DET-213, DET-208, DET-207 `token_stored` |
| [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force, [.001](https://attack.mitre.org/techniques/T1110/001/), [.003](https://attack.mitre.org/techniques/T1110/003/), [.004](https://attack.mitre.org/techniques/T1110/004/) | tokens or passwords tried at the API server | partly: DET-211 counts the requests without a valid login from one address, whichever of the three it is. Another service in a container keeps its own log |
| [T1133](https://attack.mitre.org/techniques/T1133/) External Remote Services | an API server, a Docker port or a dashboard that is open to everybody | DET-209 `anonymous`; who connects from this host to a Docker port, a kubelet or etcd: DET-216, to an API server or a dashboard: EventID 3 only; who connects to it: EventID 3, inbound |
| [T1136](https://attack.mitre.org/techniques/T1136/) Create Account, [.001](https://attack.mitre.org/techniques/T1136/001/) Local Account | `/etc/passwd` of a container, a service account | DET-189 `accounts`, DET-217 |
| [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application | the application in the container starts what the attacker wants | DET-100 (a server starts a program), DET-186 (a program that is not of the image), DET-097 (a shell on a connection) |
| [T1204](https://attack.mitre.org/techniques/T1204/) User Execution, [.003](https://attack.mitre.org/techniques/T1204/003/) Malicious Image | an image from a registry of the attacker's | DET-196 with the name and where it came from; that it is a bad one is not known |
| [T1485](https://attack.mitre.org/techniques/T1485/) Data Destruction | volumes pruned; a namespace, a claim or the definition of a kind deleted; files deleted in a volume | partly: DET-202, DET-218. Not the files that a process deletes in its own volume |
| [T1490](https://attack.mitre.org/techniques/T1490/) Inhibit System Recovery | snapshots of volumes deleted | DET-218 `snapshot_deleted`; on the host: DET-106. Backups elsewhere are not seen |
| [T1496](https://attack.mitre.org/techniques/T1496/) Resource Hijacking, [.001](https://attack.mitre.org/techniques/T1496/001/) Compute Hijacking | a miner in a container | DET-098, when it does not lie in a directory of the system; one that did not come with the image: DET-186. An image made for it: its start (DET-183) and the labels for miners |
| [.002](https://attack.mitre.org/techniques/T1496/002/) Bandwidth Hijacking | a proxy that sells the connection | partly: the bytes of each program (DET-132), large uploads and new senders (DET-133, DET-134) |
| [T1498](https://attack.mitre.org/techniques/T1498/) Network and [T1499](https://attack.mitre.org/techniques/T1499/) Endpoint Denial of Service | many requests; a container that takes all the memory | no: that is for the monitoring of the cluster. A crash is EventID 131 |
| [T1525](https://attack.mitre.org/techniques/T1525/) Implant Internal Image | an image changed here and sent to the registry | partly: DET-197 and then DET-198. Not one that the build sends by itself (`docker build --push` with containerd's image store): of it only DET-197 is told |
| [T1528](https://attack.mitre.org/techniques/T1528/) Steal Application Access Token | the token of a service account is read, asked for, kept in a secret or taken along | DET-188 `token`, DET-207, DET-215. Not a pod that is made with another service account, when it is an ordinary one |
| [T1543](https://attack.mitre.org/techniques/T1543/) Create or Modify System Process, [.005](https://attack.mitre.org/techniques/T1543/005/) Container Service | a restart policy, a DaemonSet, a static pod, a quadlet, a plugin of the engine | DET-183 `restart`, DET-194, DET-195, DET-201, DET-205; a systemd unit: DET-015 |
| [T1550](https://attack.mitre.org/techniques/T1550/) Use Alternate Authentication Material, [.001](https://attack.mitre.org/techniques/T1550/001/) Application Access Token | the token of a pod used from another place | DET-215 |
| [T1552](https://attack.mitre.org/techniques/T1552/) Unsecured Credentials, [.001](https://attack.mitre.org/techniques/T1552/001/) Credentials In Files | key files in a container; the keys of the cluster on a node | DET-188, DET-099 |
| [.007](https://attack.mitre.org/techniques/T1552/007/) Container API | secrets asked of the API server or of etcd | DET-206, DET-216 `Etcd`. Not an ordinary pod that is given a secret |
| [T1609](https://attack.mitre.org/techniques/T1609/) Container Administration Command | exec by the engine, the API server or the kubelet | DET-185 whichever of them it was; who asked: DET-199, DET-203; the way past the API server: DET-216 |
| [T1610](https://attack.mitre.org/techniques/T1610/) Deploy Container | any new container | DET-183, with power over its host DET-184, DET-204; on every node DET-205; another image for a pod that runs: DET-204 `image_changed` |
| [T1611](https://attack.mitre.org/techniques/T1611/) Escape to Host | [below](#ways-out-of-a-container) | DET-187, DET-191, DET-101, DET-102 |
| [T1612](https://attack.mitre.org/techniques/T1612/) Build Image on Host | a build where images are only run | DET-192, DET-197 |
| [T1613](https://attack.mitre.org/techniques/T1613/) Container and Resource Discovery | lists of everything there is | DET-210 `enumeration`, `refused`; past the API server: DET-216. Not what is asked of an engine over its socket: only that it was asked (DET-102) |
| [T1685](https://attack.mitre.org/techniques/T1685/) Disable or Modify Tools | the checks of new workloads taken away, another server for a part of the API, a false record written, the audit log cut or flooded | DET-212, DET-193, DET-214; on the host: DET-109 |

Techniques for Linux that are told in a container too, although MITRE does not list them for containers: hashes read (T1003.008), files that something starts or trusts (T1053.003, T1098.004, T1543.002, T1546.004,
T1548.003, T1574.006), programs brought along, changed or only in memory (T1105, T1554, T1620), files copied out (T1005), a tunnel through a pod (T1572).

## Ways out of a container
The published escapes differ in the error they use. What they do in the end does not, and that is what is looked at:

| Step | Examples | Detection |
| :--- | :--- | :--- |
| The kernel is told to start a program on the host | `core_pattern`, `release_agent`, `uevent_helper`, `modprobe`, a format for `binfmt_misc` | the setting: DET-187 `kernel_file`, DET-101. The program when it runs: DET-187 `runs_on_host`, `by="kernel"`. Audit has no record of its start at all |
| The kernel hands files of the host over | `fanotify(7)` on a directory or a mount that the host uses | DET-187 `fanotify` |
| A process holds a directory, a file or a device of the host | a volume of `/`, a descriptor that the runtime left open ([CVE-2024-21626](https://github.com/opencontainers/runc/security/advisories/GHSA-xr7r-f8xq-vfvv)), the disk, `/dev/mem` | DET-184 at the start; DET-187 `host_directory`, `host_file`, `disk`, `host_memory`, `disk_mounted` |
| A process opens files by their number | `open_by_handle_at(2)` ("shocker") | DET-187 `file_handle` |
| A process talks to somebody with more rights | the socket of Docker or containerd, a kubelet, etcd | DET-187 `runtime_socket`, DET-102, DET-216 |
| A process enters the host, or looks into one of its processes | `setns(2)`, `nsenter`, `ptrace(2)` on a process outside, its `/proc/PID/root` and `environ` | DET-187 `host_namespace`, `other_container`, `process_outside` |
| A process types for whoever came in | TIOCSTI on a terminal of the host that somebody brought along: `nsenter`, `chroot`, `runc exec` without a terminal of its own | DET-187 `host_terminal`. **Not told**: the terminal of `docker exec -it`, which belongs to the container: what is typed there runs in the container |
| A process makes what a container may not make | mounts, namespaces, control groups | DET-191, DET-187 `cgroup_mounted`, `kernel_fs_mounted` |
| A process loads code into the kernel | a module, BPF | the rules of the host hear it with its container: DET-004, DET-006 |
| A process uses an error of the kernel | `AF_ALG` ([CVE-2026-31431](https://www.openwall.com/lists/oss-security/2026/04/29/23)) | DET-187 `kernel_crypto`; others only by what comes after |
| The engine is made to act on a wrong path | links that are swapped while it mounts or copies ([CVE-2024-23651](https://github.com/moby/buildkit/security/advisories/GHSA-m3r6-h7wv-7xxv)) | the rules of the host see the engine writing there: DET-015 to DET-021, DET-033 to DET-050, and its own settings, hooks and plugins: DET-194, DET-195. It is not left out because it is the engine, but for k3s, RKE2 and k0s in their own directories, static pods and manifests included (`builtin-cluster-own-files`). **Not told**: a program in `/usr/bin`, `/usr/sbin`, `/usr/local/bin` or `/usr/local/sbin` that the engine writes over (DET-051), `/run/systemd/system`, the directories of Python's packages (DET-046) and extended attributes (DET-052): these rules ask for a login, which a service does not have, because updates and systemd itself write there |
| The host runs a file of the container | a hook, a helper that the engine takes out of the container ([CVE-2026-41567](https://github.com/moby/moby/security/advisories/GHSA-x86f-5xw2-fm2r)) | DET-187 `runs_on_host`. **Not seen**: a library of the container that a program of the host loads ([CVE-2019-14271](https://github.com/advisories/GHSA-v2cv-wwxq-qq97), `docker cp`; [CVE-2025-23266](https://github.com/advisories/GHSA-vmg3-7v43-9g23), a hook of the NVIDIA toolkit), only what it does then |

## How the watcher decides
- **What a container is.** The name of the control group that an engine or systemd gave it (Docker, containerd, CRI-O, Podman, LXC, systemd-nspawn). Without one: a mount namespace, a PID namespace and a root
  directory of its own. Nothing depends on the name of the runtime. A control group that a process of a container makes belongs to that container: where an engine runs in a container itself (`docker:dind`,
  `kind`), all of its containers count as the outer one, and what they do is told of that.
- **What it may do.** Read from its first process: capabilities, namespaces, mounts, seccomp. What the engine says about it is not asked: after a restore from a checkpoint the two can differ. Only when that
  process has ended before its mounts were read, those of the engine's `config.json` are taken.
- **When it starts.** When its first program does. One that ran before the watcher is told when that is started. In one that is restored from a checkpoint no program starts: it is told before the first
  thing of its processes that is told, or a second or two after they got into the control group. What the runtime starts in there before the first program (hooks) is not of the container.
- **What belongs to the image.** A program is known by the layer of the overlay file system its file lies in. Everything in the upper layer was not in the image, and neither was what lies on a volume or in memory and is newer than the last start of the container.
- **Who came from outside.** A process whose parent is not in the container, after the first one has run its program.
- **How often.** The same act of the same program in the same container once a day; escapes, joins with a terminal and forged records are not held back with those of others.
- **What is not decided.** Whether an act is wanted. A storage driver mounts, a build makes namespaces, a CI job uses the socket of the engine. Those go into an `[[exclude]]` rule with the image, the namespace
  and the sign, never with the name of a program.

## Ways around it

| | Way | Result | Answer |
| :--- | :--- | :--- | :--- |
| K1 | A tool of one's own instead of `docker`, `nsenter`, `kubectl` | nothing changes | tested: every act of the tests is made by a program written for them |
| K2 | A known program under another name | nothing changes | no name is compared |
| K3 | The program is copied to a path of the image (`cp tool /usr/bin/ls`) | it is told as `changed` | the layer decides, not the path. A file as long as the one of the image is compared as a whole |
| K4 | Only what the image has: its shell, its Python | no DET-186 | what it does is seen; what it is told to do is in the command line of EventID 1 |
| K5 | A program without `execve(2)`: code read into a running interpreter | no DET-186 | what it does is seen |
| K6 | A container with a kernel of its own | nothing of the inside is seen | [below](#what-a-host-sensor-cannot-see) |
| K7 | A container that shares the PID namespace of the host and has no name of an engine | taken for a service | its programs and connections are in the log as those of the host |
| K8 | A control group tree of version 1 is mounted before the others | the other events lose their container | `laurel blind` (EventID 142); the watcher's own records stay right |
| K9 | False records written by a container in the name of this project | they are in the log as what they are: EventID 178 | the enricher looks at who sent a record, whatever its form, and the watcher tells of the sending (DET-193); `--cap-drop=AUDIT_WRITE`. One in the name of another program (`sshd`) has only its `EVENT.Container` to tell it from a true one |
| K10 | A file under another name than the usual one (a copy of the token) | the read of the copy is not told | the read that made the copy is |
| K11 | A flood of acts, to hide one among them | the same is told once; what the watcher loses is counted (of what Tetragon loses, the programs that start). The API server can delete its log before it is read here: that is told, and not what was in it | `ALERT dropped=N lost=N`; each sign of a way out has a share of its own; `audit_log_late` |
| K12 | A file system of the attacker's that never answers (FUSE) | the watcher waits | it looks with a time limit, waits 3 seconds of a minute at most for one container and 24 for all (20 and 40 to find out where programs came from; a container that has always answered in time is asked even then, and the first twentieth of a second of each answer is not counted, unless that would make more than 9 and 40 seconds), and says what it has not asked (`ALERT no answer`); a program is told then, with `Origin` = `unknown`; it starts anew when it hangs (`ALERT stuck`) |
| K13 | The kubelet instead of the API server | not in the audit log of the cluster | DET-185 on the node, DET-216 where it came from, `kubelet_api` |
| K14 | A patch, or another content, in a form that the API server cannot write down | its content is missing | `not_logged`, `oversize` |
| K15 | A stolen token used in the same pod, for the usual | nothing | what it reads is told once a day (DET-206) |
| K16 | Root on the host stops the watcher, its probes or Tetragon, or changes its files | EventID 140 to 142 (`probes were switched off`, `probes are gone`), 4, 16. Also a setting that makes the probes hear less (chosen processes or processors, a small buffer) is told and put right | the log must leave the host at once. Not noticed: a buffer that is emptied in the moment before it is read |
| K17 | A container is started below the control group of another one, or under the name of one (`--cgroup-parent`) | it is told as a container of its own, with its signs | what counts is who made the group, and mounts and a root directory that no other container has. Only the ordinary events of its processes have the ID of the outer one |
| K18 | An image with the labels of a pod of the cluster; a container that is called like one | the labels change nothing | names are taken from what root's engine wrote about the container itself. Who may use the engine's socket can choose the name (`k8s_POD_x`), and is root of the host anyway |
| K19 | A user of the host gives a scope of his own the ID of a known container (`systemd-run --user --scope`) | his events have `EVENT.Container.OwnerId`, and none of the names of that container; his programs are judged as those of the host (DET-129) | an exclusion by the ID of a container needs `SYSCALL.AUID` = `unset` as well ([config.md](config.md#5-field-paths-the-key)). Root of the host can make such a scope in the system's part of the tree |
| K20 | It moves out of its control group and removes that | nothing changes | it is known by its mounts until its last process ends |
| K21 | A file system of its own over what it brought (an overlay, a tmpfs) | it is told as `volume` or `memory` | only the overlay that is the root directory of the container has an image below it. Whoever serves a file system or has made its image (FUSE, NFS, a squashfs, a disk) can call its files older than the container, or give them no time: of one that was mounted in the container each program is told, and of an overlay that is mounted after such a one |
| K22 | A secret is opened for reading and writing, or the directory that has it gets another name | nothing changes | the open is told by what the file is, not by how it was opened |
| K23 | The system calls of 32-bit programs, or the newest ones (`open_tree_attr`) | nothing changes | tested; a path that is given by a register with a wrong upper half is not shown, and with Tetragon none that a 32-bit entry was given |
| K24 | Thousands of control groups that are only named like containers | they are not kept | a container is looked up again when a program starts there |
| K25 | A thread that is not the first of its process starts the program, or a script is named by a link of `/proc` (`sh /proc/self/cwd/x`) | nothing changes | tested; the kernel tells which number a thread had, and such links are followed |
| K26 | The rights of root only for the moment in which a socket is connected (`setresuid(2)`) | nothing changes | tested; what counts is what the other side is told |
| K27 | The descriptor of a `fanotify` group is changed for another one while the kernel looks at it | nothing changes | tested; every mark is told once the container has a group that gets open files |
| K28 | A patch that is written in an odd way (a name with wrong bytes, `x/spec` in a JSON patch, `$patch` in another), or `%72un` and `..` in the path to a kubelet | nothing changes | the watcher reads it as the server reads it; what cannot be read is told as `oversize` |
| K29 | Something harmless first, so that the next one is "the same" or one too many: a try with `--dry-run=server` or one that is refused, another object, command, container or path, a hundred cheap requests | nothing changes | all of these count, and each sort of request has a limit of its own. Of a service account or controller the first ten objects a day (in sessions for each command), and the first ten commands or directories of workloads; then one record says that there are more |
| K30 | A directory of a node as a volume made before (PersistentVolume), and an ordinary pod with a claim to it | the pod is not told, the volume is | DET-204 `host_path`, `host_root` |
| K31 | The label for Pod Security changed through the status of a namespace | nothing changes | DET-212 |
| K32 | The stolen login of a controller or a node | what it changes is told like the rest, but for the status of objects (with their labels, annotations and owners), events, leases and the addresses behind a service: these are not in the log of our policy, and neither is what it only reads | the [limits](detection-registry.md#containers-and-kubernetes-det-183-on) of DET-203 to DET-218 |
| K33 | Another API server of the same cluster | the watcher beside that one tells it, without what the first one knows | search the records of all servers of the cluster together |
| K34 | The audit log gets another name, and an empty file its old one, once or many times | `audit_log_gone`, and it is read on | the kernel says who has which file open to write: one that was left is read as long as somebody writes there, and a new one that got another name at once is found where the server has it open (DET-214). Tetragon's log the same way |
| K35 | The client asks for an answer that hides what he did (only the metadata of a role), or for one that cannot be given: it is done, and the code says 400 | nothing changes | `oversize` with what the patch brings, `Outcome` = `done` (DET-208, [EventID 177](event-ids.md#what-was-asked-of-kubernetes)) |
| K36 | An object gets an owner that does not exist, and the garbage collector deletes it | the deletion is told with the login of the garbage collector | the log has who changed the object: the [limits](detection-registry.md#containers-and-kubernetes-det-183-on) |
| K37 | A webhook, an APIService or a network policy is changed to something harmless first, and then to what opens everything | nothing changes | each other content is told (DET-212), of a patch what the server has answered: the same patch can do something else the second time (`/webhooks/0` is taken away twice). One that the log does not have is never "the same" |
| K38 | An approval of a certificate in which another name stands than in the request | nothing changes | the server does not look at it, and neither does the watcher: the name is the one in the server's answer (DET-213) |
| K39 | The audit log is emptied or made longer, or a line is cut out of it or spoilt, while the API server goes on writing | `audit_log_cut`, and it is read on | the kernel says where all those go on who have the log open. All that is in it is read once, whoever has written it, and what is written over is read again; the first and the last bytes that were read are compared, not the length (DET-214). The same for Tetragon's log (`lost=`). Tried with a log that others change at random, for hours. Not seen: what is done to a line within the second before it is read, when another whole one takes its place, or it is cut out where the server appends or begins the next file just then |
| K40 | Many failed logins from one address after the first twenty | told again when there are 200, 2000 and so on within ten minutes | DET-211. Whoever stays below 200 in each ten minutes is told once a day, with `Refused` = 20, and whoever stays below 20 not at all: count the lines with code 401 in the audit log |
| K41 | Something else in the place of a log or of a file with the number of a daemon (a pipe, a link to a device), or a process that calls gigabytes of its memory its arguments | nothing changes | tested; nobody waits for a pipe, and of the arguments a megabyte is read |
| K42 | Something else in the place of a program or a script when it is looked at: the file of the image put back, a link, a directory, a pipe, a mount or a root directory that only this process has (`unshare(2)`, `chroot(2)`) | it is told, as `changed`, `written`, `volume`, `memory` or `unknown` | tested; it is looked for through somebody who has the mounts and the root directory that the process had when it started, and what is there is compared with the file of the image by its content. What is left: the [limits](detection-registry.md#containers-and-kubernetes-det-183-on) of DET-186 |
| K43 | A mount on `/`, or another root directory for the first program or for all (`pivot_root(2)`), so that the list of the mounts does not begin with the image any more | nothing changes | tested; the file system that was the root directory when the first program started is kept. A start of which only a part of the mounts is known says so (`mounts=unknown`) |
| K44 | So many mounts, processes with mounts of their own, or lines in a file that is read (`package.json`), that the watcher has no time or memory for them; or the kernel's lock for all lists of mounts is kept busy, which an ordinary user can do | what is left out is said: `mounts=unknown`, `Origin` = `unknown`, `ALERT no answer` | tested; each list, file and comparison has a limit of its time and its size, and all together have one for each minute |

## What a host sensor cannot see
- **gVisor and Kata Containers**: the host sees the sandbox, its memory and its packets, no program and no file of the workload. Use what the sandbox itself offers
  ([runtime monitoring of gVisor](https://gvisor.dev/docs/user_guide/runtimemonitor/)).
- **The control plane of a managed cluster.** Its audit log is a service of the provider: [EKS](https://docs.aws.amazon.com/eks/latest/userguide/control-plane-logs.html) to CloudWatch,
  [AKS](https://learn.microsoft.com/en-us/azure/aks/monitor-aks) to Azure Monitor, [GKE](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/audit-logging) to Cloud Logging. The nodes are hosts like others:
  everything but EventID 177 works there, if one can install on them (not on Fargate, Autopilot or virtual nodes).
- **Registries and build systems elsewhere**: an image that was changed before it came here.
- **Inside TLS**: what is asked of a kubelet, of etcd or of a service in a pod.
- **Windows containers.**

## What has been tried, and what has not
Tried on the main server (Linux 7.0) with containers that the test makes itself, without an engine (`tests/acceptance/container.c`, tests 116 to 120): what the watcher hears in the kernel, each act with a program
written for it. Of engines and clusters test 121 tries the way into the log: a program of the test answers on a socket as Docker's daemon does, an entry of the journal looks like one of Podman,
and an audit log is written, all after the documentation and the source of Docker, Podman and Kubernetes. "Lab tested" means this server and nothing else.

**Real engines and a cluster on the same server** (Linux 7.0, Ubuntu 26.04, beside all the other modules), used by hand, with images from the registries. No event of the audit system was lost, and no container was told that
was none:

| What | What was done with it | What was told |
| :--- | :--- | :--- |
| Docker 29.1.3 as Ubuntu installs it, with containerd 2.2.2, runc 1.4.0 and BuildKit | containers open to the host in each way, sessions, programs brought in, files, builds, images fetched, stored, sent and deleted; Docker and the watcher started anew | all of it, each act with name and image. Not tried: `plugin`, `service`, `checkpoint` |
| Podman 5.7.0 with crun 1.21 and runc, buildah 1.42.1, for root and for an ordinary user | containers, pods, `play kube`, sessions, builds, health checks, images, `checkpoint` and `restore` with runc and criu 4.2 | all of it (what criu makes again as `kind=restored`) but `podman cp`, for which Podman has no event. Two faults, put right: a `pull` was told at every `podman run`, and the steps of a build were told as ordinary containers |
| `ctr` and nerdctl 2.4.5 with containerd, LXC 6.0.6, systemd-nspawn 259 | containers, sessions, ends | all of it. nerdctl leaves only the digest of the image where the watcher reads it: `Image` is that. LXC for root gives its containers strong capabilities, so each start has `signs` |
| k3s 1.37.4, one node, with `--kube-audit` as documented | deployments, jobs, a DaemonSet, a static pod, secrets, accounts, roles and bindings, tokens, `kubectl exec`, `attach`, `cp`, `port-forward`, `debug`, `--as`, `auth can-i`, network policies, volumes, a namespace deleted; k3s and the watcher started anew | each container with its pod and namespace; the signs of DET-203 to DET-210, DET-212, DET-217 and DET-218 that belong to these acts. `kubectl logs` has none, by design. Two faults, put right: `HostPaths` left out `/proc` of the node when a pod has `hostPID`, and a token that the kubelet had renewed was told as a new file |
| Tetragon v1.8.0 as the sensor, on this kernel (which does not need it), with the cluster, Docker and Podman above | deployments, `kubectl exec`, containers and sessions of some milliseconds, builds, `checkpoint` and `restore`, for about an hour; the tests of the containers | what the kernel's own probes tell, but the [known limits](detection-registry.md#containers-and-kubernetes-det-183-on). Three faults, put right: a container of crun that ended at once was not told; a session of some milliseconds was told for the container before, which had had the same number of its mounts; and what criu starts to restore a container was told as starts of a privileged one, and the restored one as privileged too. Tetragon had 320 MB of memory |

What the cluster itself does is told too, once a day: the tokens of its controllers (32 in the first hour), the kubelet and the control plane that watch secrets, and on k3s the helper pod that makes a local volume in a directory of
the node. A quiet k3s of one node with three pods wrote 15 kB of audit log in nine minutes, some 2 MB a day; a start of k3s writes 150 kB.

The rest ran in an emulated machine (QEMU without the help of the processor, some thirty times slower than the host), which had the kernel of a distribution and nothing else but the watcher and what was tried.

**Real engines and a real API server**, on Linux 7.0 (with builds of the watcher from before the last repairs):

| What | What was done with it | What was told |
| :--- | :--- | :--- |
| Docker 29.10.2, with the containerd 2.4.3 and runc 1.5.3 that belong to it, and buildx 0.39.1 | containers with each way to the host open (privileged, with the host's PID namespace, network and `/`, with Docker's socket, with a capability and no seccomp), sessions, copies, health checks, a build, images that are made, stored and deleted; Docker and the watcher started anew | each start, end and session with name and image, a build (DET-192), `host_file`, programs that are not of the image; every act of DET-196 to DET-202 but `pull`, `push`, `plugin`, `service`, `reload` and `checkpoint` (`mount` is one of Podman) |
| runc 1.6.1 and 1.5.3 and crun 1.32 by themselves, containerd 2.4.3 with `ctr` | containers with hooks at each place, with `/` of the host as their own root, with a hook that goes into the container as the older one of NVIDIA does (a stand-in), a program brought in, `nsenter` by hand | the same acts with each of them; a container of `ctr` has `Engine` = `containerd` and the ID that it was given, but no name and no image; one that was made without an engine has `Engine` = `unknown` |
| kube-apiserver 1.38.0 with etcd 3.7.5 and our audit policy, asked with kubectl 1.38.0 and by hand | what DET-203 to DET-218 are for, also written in an odd way: a field twice or in the wrong case, YAML, a path with `..` to a kubelet, a JSON patch with `x/` before its path, a name of wrong bytes; the log emptied, made longer, spoilt and moved away; the server and the watcher started anew | every sign but `audit_log_late`, `snapshot_deleted` and `token_review`, and no request lost. A program of the test answered for the kubelet; there was no controller manager and no scheduler |

They made four false records that no container of the test had made, and one wrong label. For example runc starts itself from an overlay of its own, which can have the number that the overlay of an ended container
had before. All five are put right, and each has a test.

**The tests of what the kernel tells** (116 to 119, 116 checks) on other kernels:

| Kernel | What hears | Passed | Not possible with it |
| :--- | :--- | :--- | :--- |
| Linux 7.0, 6.12 (Debian 13), 6.8 (Ubuntu 24.04) | probes | 109, 108, 108 | before 6.15 there is no `open_tree_attr` |
| Linux 6.6 of Azure Linux 3 and of Alpine, built without `CONFIG_FPROBE` | probes, with fewer facts | 107, 106 | `result`, and the path of `fanotify`, `mount_setattr` and `open_tree_attr` (one check) |
| Linux 6.1 (Debian 12), 5.15 (Ubuntu 22.04), 4.18 (AlmaLinux 8, as RHEL 8) | Tetragon v1.8.0 with our policies | 95, 94, 92 | 13 or 14 of the checks, one of them only when its line is read too late ([With Tetragon](detection-registry.md#containers-and-kubernetes-det-183-on)), and one more before 5.4 |

What failed there failed for want of something in that machine: it has no audit daemon (five checks look at what the enricher makes of the records of others: DET-216, forged records, `EVENT.Container` of an ordinary
event), its `/var/tmp` lies in memory, it has no SCSI device, and ext4 is no part of two of the kernels. (6.1 and 4.18 were given
the kernel's module for FUSE.) What the first runs with Tetragon showed besides, a program below another root directory and a file of a container that the host runs by its descriptor, was a fault of the watcher
and is put right. On Alpine's 6.6 a script that leaves a directory in its place was told as `unknown` in one of two runs, and not as `changed`: the watcher looked just when neither was there. So "Lab tested" means Linux 7.0 only.

Left to try:
- CRI-O, a rootless Docker, a swarm and plugins of Docker, and NVIDIA's own hook;
- RKE2, kubeadm, k0s and MicroK8s, a cluster of several nodes, and the volume of the audit log of a large one;
- the signs of DET-211, DET-213, DET-214 and DET-215 on a whole cluster, and those of the others that the table above does not name;
- Tetragon with many containers and for days, and on a real host whose kernel needs it; RHEL 9 (Linux 5.14), and any machine with ARM processors.

Until then DET-211 and DET-213 to DET-215 say "Sources verified" in the registry and not "Lab tested": an emulated machine is not the lab.

## Sources
- MITRE ATT&CK v20.1, matrix [Containers](https://attack.mitre.org/matrices/enterprise/containers/), and the detection strategies named in the [registry](detection-registry.md#containers-and-kubernetes-det-183-on)
- Escapes: [advisories of runc](https://github.com/opencontainers/runc/security/advisories), [of BuildKit](https://github.com/moby/buildkit/security/advisories), Docker's
  [security page](https://docs.docker.com/engine/security/) and [seccomp profile](https://docs.docker.com/engine/security/seccomp/)
- Kubernetes: [auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/), [ways past the API server](https://kubernetes.io/docs/concepts/security/api-server-bypass-risks/),
  [good practice for RBAC](https://kubernetes.io/docs/concepts/security/rbac-good-practices/), [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
- Kernel: [cgroups(7)](https://man7.org/linux/man-pages/man7/cgroups.7.html), [namespaces(7)](https://man7.org/linux/man-pages/man7/namespaces.7.html),
  [overlayfs](https://docs.kernel.org/filesystems/overlayfs.html), [fprobe events](https://docs.kernel.org/trace/fprobetrace.html)
- Laurel 0.8.2, how it reads the container of a process: [procfs.rs](https://github.com/threathunters-io/laurel/blob/v0.8.2/src/procfs.rs)
