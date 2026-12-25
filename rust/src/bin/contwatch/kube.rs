//! What is asked of the API server of Kubernetes (EventID 177): its audit log is followed, and the requests that matter are told.
//!
//! | record | when |
//! | :--- | :--- |
//! | KUBE signs= verb= api_group= resource= subresource= namespace= object= path= user= groups= as= source_ip= code= decision= outcome= audit_id= ... agent= | a request with a sign is finished, or a session begins |
//! | KUBE signs=audit_log_cut or audit_log_gone file= | the log was emptied, or made shorter or longer than the server has written it; there is a gap in it or something in front of a line; or two who have it open to write are at different places in it. Or its name is gone for ten seconds, or the server writes into a file that has another name by now: the API server itself renames a file only when it is done with it |
//! | KUBE signs=audit_log_late file= | the API server has deleted old files before they were read here (--audit-log-maxbackup), or is about to: what was asked in the meantime is not known. Once an hour |
//! | INFO, WARN kube audit ... | a log is followed; there is an API server and no log; lines that were too long or not understood, records held back (EventID 142) |
//!
//! | sign | what was asked |
//! | :--- | :--- |
//! | exec, attach, port_forward, ephemeral_container | into a pod (`command`, `to`: the container) |
//! | proxy | nodes/proxy (the API of the kubelet, which runs commands too: `command`), pods/proxy, services/proxy (`to`: the path behind it, as it is asked for there) |
//! | privileged, capability, host_pid, host_net, host_ipc, host_root, host_path, runtime_socket, unconfined | a workload with these rights (`images`, `host_paths`, `caps`); or a volume that is a directory of a node, which a pod gets by a claim |
//! | system_namespace | a workload in kube-system, kube-public or kube-node-lease |
//! | job, cronjob, daemonset, static_pod | a workload that starts by itself or on every node; a static pod is a file on a node, told by its kubelet |
//! | image_changed | another image for a pod that runs already: its container starts again with it, and has what the pod has. An update has the image in any case: there it is only perhaps another one |
//! | oversize | a workload, volume, role, binding or namespace whose content was not looked at: in a line of more than 1 MiB, left out by the API server (--audit-log-truncate-enabled) or not written down by it, or a part of it cannot be read. Of a patch of a role or binding also when its answer is not in the log, or is not the object: the client has chosen another form, and only what the patch itself says is told. Of a session: its URI was cut |
//! | not_logged | a patch of one of these, or an approval, that was let in, and the log never says what became of it (`code=0`): the server could not write that down, see below |
//! | secret_read, secrets_listed | one secret by its name; all of a namespace or of the cluster. A patch is answered with the whole secret, also one that changes nothing, a deletion of many (`deletecollection`) with all that it deletes, and the deletion of one when it has to wait for something. Also with dryRun=All |
//! | token_request, token_review | a token of a service account was asked for (`issued`: its number); a token was shown to the API server |
//! | token_stored | a token without an end is in a secret now: of a service account, where somebody has made a secret for it; or a bootstrap token, which is a login by itself |
//! | role_changed, role_wildcard, role_escalate | roles; with everything allowed; with escalate, bind or impersonate (`grants`: some of what the rules lead to) |
//! | binding_changed, binding_admin, binding_everyone | role bindings; to cluster-admin; for everybody (`role`, `subjects`) |
//! | role_deleted, binding_deleted | what somebody was allowed until now: it can shut the administrators out |
//! | escalation_refused | a role or binding with rights that the user does not have: he may write it, and was refused all the same |
//! | account_created | a service account: a login of its own, which can do nothing until a binding names it |
//! | impersonation | in the name of somebody else (`as`, `as_groups`); without `as` it was refused |
//! | anonymous | without a login, and allowed. Not the health checks, /version and the cluster-info of kubeadm: everybody may read these |
//! | access_review | "who am I, and what may I do?" |
//! | kubelet_api | a kubelet was asked directly, not through this server, and asks here whether `requester` may do that (`granted`). `right`: nodes/proxy, which also runs commands in its pods; nodes/log, the files below /var/log; nodes/checkpoint, the memory of a container written to the disk. What was asked of it is not known |
//! | admission_changed, pod_security_changed | webhooks and policies of admission; a namespace that allows privileged pods from now on, or lost its label by a patch |
//! | api_service_changed, network_policy_changed, network_policy_deleted | which server answers for a group of the API; the policies that keep pods apart: one more can let in what the others keep out |
//! | csr_approved | a client certificate (`signer`; `requester`: who has asked for it; `cert_user`, `cert_groups`: the login that it is good for), as the answer of the server has them. `cert_user="(not read)"`: the log does not have that answer |
//! | events_deleted | the events of a namespace |
//! | data_deleted, snapshot_deleted | a namespace with all that is in it, a volume or a claim to one, the definition of a kind with all objects of that kind; the snapshot of a volume, or of several at once |
//! | refused | many different requests refused, or many without a valid login, within ten minutes (`refused`, `distinct`). Told again when it is ten times as many |
//! | enumeration | lists of many kinds of objects within ten minutes, more than "kubectl get all" asks for (`kinds`) |
//! | token_elsewhere | the token of a pod, used from another address than before (`first_ip`): somebody has taken it along, or the pod has another address since its node was started again (`moved`) |
//!
//! What a request is comes from the server: the object, the verb and the answer. The name of the client (`agent`) is only a label. A refused request is told
//! like one that was allowed, with its `code`. But not every code of 400 and more says that nothing was done, and a client can choose one that does not: then `outcome` is
//! there, `done` or `unknown` (Request::done). What a client has sent is read as the server reads it, else a small oddity would hide all of it: names with wrong bytes, a
//! JSON patch, the directives of a strategic merge patch, a path with "%72" and ".."; a name that stands there twice is not read at all (`oversize`). Requests with dryRun=All
//! that create or change an object change nothing and are left out (not when the URI is long: the server reads no parameters when there are too many). A deletion that is only
//! tried is told with `dry_run=yes`, and does not hide the one that comes after it; `unknown`: the URI says so, and the log has no body that could say otherwise.
//! In a list of names a comma that belongs to a name is "%2C", and "%" is "%25".
//!
//! The control plane does many of these all day. None of its identities is excluded here, because its credentials can be stolen like others; it is told less
//! often. (The log of our policy does not have all that they do: see the limits.) The same is told once a day, and what "the same" is depends on who asks (`Kube::first`,
//! `Kube::object`, `key`):
//! - everybody: the signs, the authenticated user, the address the request came from, what was done (get, list and watch are the same here: who wants to know what is new asks
//!   for all of it first), the kind of object and its namespace, whether it was done, and what makes it special: the command and the container, the path behind the proxy of a node,
//!   images, paths and capabilities, the rules of a role, the role and subjects of a binding, the login of a certificate, what stands in a webhook, a policy of admission or an
//!   APIService now, what a deletion of many asks for (`selector`), whether it was only tried. So a stolen credential shows when it is used from another address, for another
//!   namespace or for something else, and nothing harmless hides what comes after it;
//! - a person: the name of the object too, the command of a workload that has power over its host or runs by itself (of a hundred ordinary jobs each has its own
//!   arguments), and the path of a volume;
//! - identities of the cluster itself ("system:..." without system:masters: nodes, service accounts, controllers), and who has no login: the name only where it says most (a
//!   session, a token, a proxy, an account, a certificate, a network policy, the label of a namespace, all that is deleted). They do the same to hundreds: of these names, and of
//!   the commands and paths of workloads and volumes and of what stands in a network policy, the first NAMES are told a day when all the rest is the same. One record more says that
//!   the others are not told (`objects`). The command of a session belongs to that rest: whoever opens one for each step of a job (a runner of GitHub Actions in its Kubernetes
//!   mode) is told for each command, up to BURST. Namespaces are counted by themselves, and so are the accounts "default" that each new one gets. Tokens in kube-system are told
//!   for each account, for some of them may do everything. Of a service account the network (/24, /64) counts and not the address: each new pod has another one;
//! - what nobody has looked at (`oversize`, `not_logged`, a change of a webhook, an APIService or a network policy whose content the log does not have, an approval without the
//!   answer) is never the same as the last one. Of the cluster itself NAMES a day are told;
//! - a node may read only the secrets and ask for the tokens of its own pods, as the node authorizer checks: requests of this kind that it has allowed are told once a
//!   day for each node and address, whatever the namespace. Not those that a role allows;
//! - what kubelets ask about somebody (`kubelet_api`): once for each `requester`, `right` and answer, whichever node asks;
//! - what a token reads at another address than its pod (`token_elsewhere`), or somebody in the name of another (`impersonation`): once, whatever it is. What they change is
//!   told for each object, as above; of a portal that does everything in the name of its users only for each verb, kind of object and namespace. The new address of a token
//!   takes the place of the old one when that was not used for an hour and both are in the same network (/16, /48): that is told too (`moved`);
//! - replica sets, jobs and pods that the controllers make of a workload: silent when a workload with the same content (images, commands, rights, paths) was asked for in
//!   this namespace within the day, and that was told; otherwise told as above. This compares what was made, not who says so: another pod made with the credential of a
//!   controller shows. In the same way what the namespace controller deletes is silent in a namespace whose deletion was asked for. A controller never asks for anything here.
//!
//! Of one sort (the signs, whether it was done, whether a kubelet does something or shows it) and one kind of object BURST different requests of a user are told in ten
//! minutes from each network, of a portal for each of the users in whose name it asks, and of all of them BURSTS, then only the first of each other sort. The last one has
//! `burst`; the others are only counted (held_back). So with one login nobody can put a queue of hours before what he does next, or something cheap before something heavy.
//!
//! The log is read as it grows, through renames. The last PLACES places in it are kept in STATE: after a restart it goes on at the last one that is still there, at most some
//! fifteen seconds before the last line. After a power cut the end of the log can be missing (ext4 writes it to the disk some half a minute later): then it is an earlier one, and
//! what was asked since then is told once more. The first time it begins at the end. At most 20 records a second are written from here; the rest waits in the log.
//!
//! The length does not say how far the server is: it does not append to a file that it has made itself (lumberjack, openNew), so it goes on where it was when somebody has made
//! the log shorter, with zero bytes in front of that, or longer. The kernel tells where all those go on who have the file open to write (writer.rs), and nobody is taken for the
//! server: all of the file is read once, also what others have put there, that a second later; and what is written over is read again. So something is told twice only when one
//! who has written into the log closes it or goes back. The first bytes of the file and the last ones that were read are compared as well (`mark`).
//!
//! A file that was left is looked at for LEFT seconds more, and as long as one who has written into it has it open: the server closes a file before it gives it another name, so
//! whoever makes that grow has taken the log away. When somebody gives a new file another name before it was seen here, it is found where the one who has closed the last one
//! has it open (`Fled`): by a line of the log at its begin, or in front of the place where that one goes on.
//!
//! No text of a secret or token is in a record: they are in the bodies of requests, and of these only the fields named above are read, never those of secrets and tokens. Of
//! a line of more than 1 MiB the bodies are not kept at all, and its other texts are cut (`Long`). `command` and `to` can hold what a user typed, and the command of a
//! workload a password that somebody has put there. Values are cut (60 to 500 bytes); a record stays below 7000 bytes.
//!
//! What lasts (exec, attach, port-forward, proxy, a watch) is told when it begins: a shell can stay open for days, and a watch of all secrets as long as the
//! client likes (`timeoutSeconds`, endpoints/handlers/get.go). Which lines are of one request its number, the time of its arrival, the verb, the user and the URI say together:
//! the client can choose the number (header Audit-ID), and send two requests with the same in one packet. Then two ends have to come.
//!
//! Limits.
//! - Not in this log: what a kubelet is asked directly (port 10250), only that it was asked (`kubelet_api`), when it leaves the decision to the API server ("Webhook"; kept
//!   for five minutes there), and once a day for the client of the API server itself, which every "kubectl exec" uses; what is written into etcd; what k3s answers on the same
//!   port before its API server is asked, as /v1-k3s/server-bootstrap, where the token of a server is good for the keys of the cluster (pkg/server/handlers/router.go; that
//!   RKE2 does the same is inferred).
//! - Left out by our policy: who with a valid login, also in the name of others, watches other objects than secrets, asks what somebody else may do, reads what the server
//!   offers and its metrics, or writes a lease (but for those of kube-controller-manager and kube-scheduler): no `enumeration`, `impersonation` or `token_elsewhere` of him who
//!   does only that. What the control plane reads of ordinary objects; what a kubelet reads of nodes, pods, services, volumes and ConfigMaps, and what it changes of nodes,
//!   services and claims, also when it is refused; events that a node or service account reads or writes; the status of objects, and with it their labels, annotations and
//!   owners, written with the login of a node, of an account in kube-system or of the control plane; the addresses behind a service and the node of a pod, as the control plane writes them. Who has
//!   stolen their login is not seen there.
//! - Each API server has a log of its own, and this knows only that one. A token of a pod that is used at another server than the pod uses is the first one there, and then
//!   the pod itself is told. What the controllers do with a workload or namespace that was asked for at another server is told, for nobody has asked for it here. The records
//!   of all nodes of the control plane belong together.
//! - The address of a pod: who uses its token inside that pod, or in one with the same address, is not told from it. Where the network hides the addresses of pods, all pods
//!   of a node have that of the node (flannel does it, and so k3s: pkg/trafficmngr/iptables/iptables.go, MASQUERADE): only the use from another node or from outside shows.
//!   `token_node` is the node of the pod.
//! - An ordinary pod is not told, also when it gets another service account or a secret (`accounts` and `secrets` are only fields of what is told for another
//!   reason), what the values in its environment say, or what its image does. Nor another image by an update of a service account: controllers send all of a pod to change a label.
//! - What a mutating webhook adds to a pod is not in the request. Of a patch only the changed part is known.
//! - An update or apply carries the label for Pod Security as it was: a namespace that has allowed privileged pods for years is told then too. That it was left out in one is
//!   not seen.
//! - Kubelets up to 1.28 take the command of /run from the body of a POST too, which the log does not have: a /run without `command` is of interest.
//! - `token_stored`: with --use-service-account-credentials=false all controllers have the login that this looks for, and after a change of the CA of the cluster it writes every
//!   token anew (inferred). Who made the secret is not in the record: it was a `create` a moment before.
//! - With --anonymous-auth=false a health check without a login is a login that failed. It is counted by its path: who tries tokens on the same path from the same address, as
//!   that of a load balancer, is not told from it.
//! - Settings of the API server that are not ours can lose lines: with --audit-log-truncate-enabled one that is still longer than 100 KB without its bodies, and a client can make a
//!   URI that long (plugin/pkg/audit/truncate/truncate.go); with --audit-log-mode=batch what comes when the queue is full (.../buffered/buffered.go).
//! - Not told, though it is in the log: a policy of Kyverno or the like that is deleted, or its controller scaled to nothing; the ConfigMap of CoreDNS; a service with
//!   externalIPs; a CustomResourceDefinition that sends all objects of its kind to another server (`spec.conversion`); a HelmChart on k3s; nodes, workloads and secrets that
//!   are deleted; the owner of an object: with one that does not exist the garbage collector deletes it, and that is told with its login. A patch that has only finalizers, or owners
//!   that are taken away (`housekeeping`). The parameters of a ValidatingAdmissionPolicy, which any kind of object can hold; the tiers of Calico, which say what is asked first.
//! - With a policy that has no request bodies for workloads, volumes, roles and bindings, the signs that need the content are missing; without those of deletions one that was only
//!   tried can look like one that was done (with our policy too when kubectl tries to delete secrets, or network policies of a kind that it does not name); without the answers
//!   to patches of roles and bindings each of them is `oversize`; without the content of webhooks, APIServices and network policies, of patches the answers, each change of one is told, and without the
//!   answers to approvals each approval, and not for whom. A stolen credential that does the usual from the usual address looks like its owner.
//! - Whoever writes into the log on the host within the second before it is read: a line that is written over with another whole one, one that is cut out while the server
//!   appends (after its start, until it begins a new file), and the last ones of a file that are cut out in the second in which it begins the next one, leave nothing to be
//!   seen. A whole line that somebody adds in the form of the server is told like one of its own. Not found is a new file that is renamed and closed again before anybody
//!   looks, a server that writes into a file with another name already when this program starts, and, before Linux 5.14, one that has the log mounted under another name.
//!   Who takes the open file of the server out of its process (pidfd_getfd(2)) can move the place and set it back.
//! - The audit can only be switched off on the host (flags and files of the
//!   API server): seen are the missing or shortened file and, by the audit rules of the host, who changed it; a server that writes nothing looks like one that
//!   is asked nothing. When the server packs its old files (--audit-log-compress), what was written while this did not run and is packed already is lost.
//! - Before Kubernetes 1.37 the API server cannot write the end of a patch that is no JSON (a server-side apply in YAML, which other clients than kubectl can
//!   send) when the policy asks for its content, and leaves it out (apimachinery cannot encode it: plugin/pkg/audit/log/backend.go; handlers/patch.go,
//!   validateAndTranscodePatch since 1.37). Later ones cannot when the YAML begins with a brace: they take it for JSON (apimachinery, pkg/util/yaml/decoder.go, ToJSON). So our
//!   policy keeps the begin of patches, and one without an end after two minutes is `not_logged`: who, which object, and that it was not refused, for a refusal is written
//!   before the content is read; what was in it is not known. A server that is stopped in the middle of a patch looks the same, and so does a patch that runs when this
//!   program ends (of these a hundred are told; when it is killed, none). A policy of your own that leaves out RequestReceived shows nothing of it.
//! - A kind cluster keeps its log in the file system of the node container: give the path on the host.
//!
//! Sources: the format and stages: https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/,
//! https://github.com/kubernetes/kubernetes/blob/v1.38.0/staging/src/k8s.io/apiserver/pkg/apis/audit/types.go (only the last of the source addresses is not set by the
//! client), .../pkg/endpoints/filters/audit.go (a session has the stage ResponseStarted when it is opened), authn_audit.go (a failed login has no other stage),
//! authorization.go; which requests last: https://github.com/kubernetes/kubernetes/blob/v1.38.0/pkg/controlplane/apiserver/config.go (LongRunningFunc); what a deletion of
//! many answers: .../pkg/registry/generic/registry/store.go (DeleteCollection: "the list of deleted objects will be returned"), a patch: .../pkg/endpoints/handlers/patch.go;
//! what a token says of its pod: .../pkg/authentication/serviceaccount/util.go; one address for each pod, or one of each family:
//! https://kubernetes.io/docs/concepts/services-networking/; rotation: https://github.com/natefinch/lumberjack/blob/v2.2.1/lumberjack.go; what is dangerous:
//! https://kubernetes.io/docs/concepts/security/rbac-good-practices/, https://kubernetes.io/docs/concepts/security/pod-security-standards/ ("Baseline"); nodes:
//! https://kubernetes.io/docs/reference/access-authn-authz/node/; a check list: https://github.com/falcosecurity/plugins/tree/main/plugins/k8saudit/rules; places of the log:
//! https://docs.k3s.io/security/hardening-guide, https://docs.rke2.io/security/hardening_guide, https://kind.sigs.k8s.io/docs/user/auditing/, for k0s and MicroK8s the ones
//! that scripts/deploy/kube.sh proposes, and of https://github.com/canonical/microk8s-core-addons, addons/cis-hardening/enable;
//! https://attack.mitre.org/matrices/enterprise/containers/.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use auditd_modular::process::{id_of, text};
use auditd_modular::told::number;
use auditd_modular::{now_s, sha256_hex, signal_fd, sleep_s, stop_signal};
use serde_json::value::RawValue;
use crate::output::{emit, report, Told};
use crate::writer::{behind_hole, open_file, Far, Fled, Server};

const STATE: &str = "/var/lib/auditd-modular-contwatch/kube";
const LOGS: &[&str] = &[
    "/var/lib/rancher/k3s/server/logs/audit.log",
    "/var/lib/rancher/rke2/server/logs/audit.log",
    // kubeadm, as the documentation of Kubernetes has it
    "/var/log/kubernetes/audit/audit.log",
    // kind, inside the node
    "/var/log/kubernetes/kube-apiserver-audit.log",
    "/var/log/k0s/kube-apiserver-audit.log",
    "/var/snap/microk8s/common/var/log/kube-apiserver-audit.log",
    // the addon cis-hardening of MicroK8s
    "/var/log/apiserver/audit.log",
];
/// What only a host with an API server has
const SERVERS: &[&str] = &[
    "/etc/kubernetes/manifests/kube-apiserver.yaml",
    "/var/lib/rancher/k3s/server/tls/server-ca.key",
    "/var/lib/rancher/rke2/agent/pod-manifests/kube-apiserver.yaml",
    "/var/lib/k0s/pki/ca.key",
    "/var/snap/microk8s/current/args/kube-apiserver",
];
/// A worker of MicroK8s has the file of its API server too, and this one (https://github.com/canonical/microk8s, microk8s-resources/wrappers/run-kubelite-with-args)
const WORKER: &str = "/var/snap/microk8s/current/var/lock/clustered.lock";
const LOOK: Duration = Duration::from_secs(60);
const SAVE: Duration = Duration::from_secs(10);
/// So many places are kept of each log: after a power cut the last half minute of a file can be missing, for the server does not wait until its lines are on the disk
const PLACES: usize = 8;
/// The begin of a line of the server (it writes the fields in the order of types.go), and so many of them are tried in a line that is none
const EVENT: &str = r#"{"kind":"Event","apiVersion":"audit.k8s.io/"#;
const TRIES: usize = 8;
const LONGEST: usize = 1 << 20;
const CHUNK: usize = 64 << 10;
/// What is kept of a line that is longer: of each text, of the addresses, and of each field with all that is in it
const TEXT: usize = 4 << 10;
const FIELD: usize = 64 << 10;
/// A URI that Long has cut is not shorter: "&" is six bytes in the log
const SHORT: usize = TEXT / 6;
/// So long one log is read before the place is saved and the others have their turn
const TURN: Duration = Duration::from_secs(5);
/// So many bytes at the begin of a file, and before the place where it was read to, tell it from another one with the same inode: they have the numbers of requests
const HEAD: u64 = 256;
/// Seconds without the file until that is told, and until it is let go
const GONE: u32 = 10;
const LEFT: u32 = 600;
/// So many files that have another name now are looked at for LEFT seconds more; and so many that have none any more, for they need their room on the disk until then
const MANY: usize = 32;
const KEPT: usize = 2;
/// So many files that were read are known by their first bytes
const READ: usize = 1024;
/// How often it is told that the server is faster than this, and that there are lines that are not whole
const LATE: Duration = Duration::from_secs(3600);
const MINUTE: Duration = Duration::from_secs(60);
const PER_SEC: u32 = 20;
/// So many requests refused within ten minutes: different ones of one identity, or logins that failed from one address (inferred: who tries what a token is
/// good for asks for more kinds of objects; a broken client asks for the same again and again)
const REFUSED: usize = 10;
const FAILED: usize = 20;
/// So many kinds of objects listed within ten minutes: "kubectl get all" asks for ten (the category "all"), the rest is inferred
const KINDS: usize = 14;
const IDENTITIES: usize = 1024;
/// Pods whose address is remembered, sessions that have begun, and what is counted by its objects
const PODS: usize = 8192;
/// So many different requests of one kind by one identity are told in ten minutes, the others are only counted: else somebody who asks for a thousand secrets
/// that do not exist fills the queue for hours, and what comes after them is told when it is too late (inferred)
const BURST: usize = 100;
/// ... and so many of all kinds and from all its networks. After that only the first of each other sort is told (inferred)
const BURSTS: usize = 10 * BURST;
/// So many objects that an identity of the cluster did the same to in a namespace are told a day, one by one: a build service opens a session in each of its three hundred
/// pods. After that one more record says that the others are not (inferred)
const NAMES: usize = 10;
/// So many seconds without a request from its old address, until a pod can have a new one (inferred: a service in a pod asks more often than that)
const MOVED: i64 = 3600;
/// A record is shorter: the kernel cuts it at 8560 bytes (AUDIT_MESSAGE_TEXT_MAX, linux/audit.h)
const RECORD: usize = 7000;
/// The end of a patch comes within this time (--request-timeout: a minute), and so many are waited for; of those with a long line, some 100 KB, an eighth
const WAIT: Duration = Duration::from_secs(120);
const ASKED: usize = 512;
/// The deepest thing that is looked for is 11 levels down: a capability in a CronJob
const DEPTH: u32 = 24;

const ANONYMOUS: &str = "system:anonymous";
const EVERYONE: &[&str] = &[ANONYMOUS, "system:unauthenticated", "system:authenticated", "system:serviceaccounts"];
const SYSTEM: &[&str] = &["kube-system", "kube-public", "kube-node-lease"];
/// They make replica sets, jobs and pods of what others have asked for, or delete what is in a deleted namespace
/// (plugin/pkg/auth/authorizer/rbac/bootstrappolicy/controller_policy.go)
const MAKERS: &[&str] = &[
    "deployment-controller", "replicaset-controller", "replication-controller", "statefulset-controller", "daemon-set-controller", "job-controller", "cronjob-controller",
    "namespace-controller",
];
/// What the kubelet does behind nodes/proxy: a command, the memory of a container written to a file, a connection into a pod. Everything else shows what there is
/// (pkg/kubelet/server/server.go, InstallDefaultHandlers, InstallDebuggingHandlers; bin/enrich/detect/cluster.rs has the same)
const DOES: &[&str] = &["run", "exec", "attach", "cri", "checkpoint", "portForward"];
/// Capabilities that a pod may add by the level "Baseline"
const USUAL_CAPS: &[&str] = &[
    "AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD", "NET_BIND_SERVICE", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT",
];
/// What the level "Baseline" allows as seLinuxOptions.type
const USUAL_TYPES: &[&str] = &["", "container_t", "container_init_t", "container_kvm_t", "container_engine_t"];
/// The older way to say appArmorProfile
const APPARMOR: &str = "container.apparmor.security.beta.kubernetes.io/";
const LEVEL: &str = "pod-security.kubernetes.io/enforce";

type Map<'a> = BTreeMap<String, &'a RawValue>;

/// The text of a line. What is no Unicode is replaced as the server does it when it reads the same (sigs.k8s.io/json, decode.go, unquoteBytes): a wrong byte, and
/// "\ud800" without its other half, are U+FFFD then. The bytes of a patch are in the log as the client has sent them, and a name that cannot be read must not
/// hide what stands beside it.
fn readable(line: &[u8]) -> Cow<'_, str> {
    let line = String::from_utf8_lossy(line);
    let b = line.as_bytes();
    let unit = |at: usize| match b.get(at..at + 6) {
        Some([b'\\', b'u', hex @ ..]) => std::str::from_utf8(hex).ok().and_then(|h| u16::from_str_radix(h, 16).ok()),
        _ => None,
    };
    let (mut at, mut lone) = (0, Vec::new());
    while let Some(i) = b.get(at..).and_then(|rest| memchr::memchr(b'\\', rest)) {
        at += i;
        at += match unit(at) {
            Some(0xD800..=0xDBFF) if matches!(unit(at + 6), Some(0xDC00..=0xDFFF)) => 12,
            Some(0xD800..=0xDFFF) => {
                lone.push(at);
                6
            }
            // an escape has two characters at least: a backslash that comes second begins none
            _ => 2,
        };
    }
    if lone.is_empty() {
        return line;
    }
    let mut all = line.into_owned();
    lone.into_iter().for_each(|i| all.replace_range(i..i + 6, "\\ufffd"));
    Cow::Owned(all)
}

/// Only one level at a time is taken apart: the whole tree of a line of a megabyte could fill the memory of the unit.
fn map(raw: Option<&RawValue>) -> Map<'_> {
    raw.and_then(|r| serde_json::from_str(r.get()).ok()).unwrap_or_default()
}

/// One level of what a client has sent. None: something is there, and it cannot be read. That is said (`oversize`), and not taken for nothing.
fn level(raw: Option<&RawValue>) -> Option<Map<'_>> {
    match raw {
        Some(r) if r.get().starts_with('{') => serde_json::from_str::<Once>(r.get()).ok().map(|o| o.0),
        _ => Some(Map::new()),
    }
}

/// An object in which each name stands once. Of two the server takes the last one, or it makes one of both: so it does in the value of a JSON patch, and it only
/// warns of that (pkg/endpoints/handlers/patch.go, applyPatchToCurrentObject; https://github.com/kubernetes-sigs/json, internal/golang/encoding/json/decode.go, object).
/// No ordinary client writes a name twice.
struct Once<'a>(Map<'a>);

impl<'a> serde_core::Deserialize<'a> for Once<'a> {
    fn deserialize<D: serde_core::Deserializer<'a>>(d: D) -> Result<Once<'a>, D::Error> {
        struct V;
        impl<'a> serde_core::de::Visitor<'a> for V {
            type Value = Once<'a>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: serde_core::de::MapAccess<'a>>(self, mut m: A) -> Result<Once<'a>, A::Error> {
                let mut all = Map::new();
                while let Some((name, value)) = m.next_entry()? {
                    if all.insert(name, value).is_some() {
                        return Err(serde_core::de::Error::custom("a name comes twice"));
                    }
                }
                Ok(Once(all))
            }
        }
        d.deserialize_map(V)
    }
}

fn list(raw: Option<&RawValue>) -> Vec<&RawValue> {
    raw.and_then(|r| serde_json::from_str(r.get()).ok()).unwrap_or_default()
}

fn string(raw: Option<&RawValue>) -> String {
    raw.and_then(|r| serde_json::from_str(r.get()).ok()).unwrap_or_default()
}

fn strings(raw: Option<&RawValue>) -> Vec<String> {
    list(raw).into_iter().map(|r| string(Some(r))).collect()
}

fn at<'a>(m: &Map<'a>, key: &str) -> Option<&'a RawValue> {
    m.get(key).copied()
}

/// " key=value", nothing for an empty one.
fn field(key: &str, value: &str, max: usize) -> String {
    let v = value.as_bytes();
    match v.len() {
        0 => String::new(),
        n if n > max => format!(" {}={}", key, text(&[&v[..max - 3], b"..."].concat())),
        _ => format!(" {}={}", key, text(v)),
    }
}

/// The values of a list with a comma between them. One can have a comma itself, as the groups of a directory have ("cn=a,ou=b"): "%2C", and "%" is "%25" then.
fn joined<T: AsRef<str>>(l: impl IntoIterator<Item = T>) -> String {
    l.into_iter().map(|s| s.as_ref().replace('%', "%25").replace(',', "%2C")).collect::<Vec<_>>().join(",")
}

fn path_of(uri: &str) -> &str {
    uri.split('?').next().unwrap_or("")
}

/// A part of a URI without its "%2F". A plus is a space only in what comes after the "?".
fn decoded(v: &str, plus: u8) -> String {
    let (b, mut out, mut i) = (v.as_bytes(), Vec::new(), 0);
    while i < b.len() {
        let hex = if b[i] == b'%' { v.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok()) } else { None };
        out.push(hex.unwrap_or(if b[i] == b'+' { plus } else { b[i] }));
        i += if hex.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The values of a parameter of a URI.
fn params(uri: &str, name: &str) -> Vec<String> {
    let decode = |v: &str| decoded(v, b' ');
    uri.split_once('?').map_or("", |u| u.1).split('&').filter_map(|p| p.split_once('=')).filter(|p| decode(p.0) == name).map(|p| decode(p.1)).collect()
}

/// What is behind the proxy of a node, pod or service, as it is asked for there: the server decodes the path once and splits it at each "/"
/// (endpoints/request/requestinfo.go, splitPath), takes what comes after "proxy" (handlers/get.go, getRequestOptions) and joins it with path.Join, which takes out
/// "//", "." and ".." (pkg/registry/core/node/rest/proxy.go; apimachinery/pkg/util/net/http.go, JoinPreservingTrailingSlash).
fn behind(r: &Request) -> String {
    let path = decoded(path_of(&r.uri), b'+');
    let mut parts: Vec<&str> = Vec::new();
    // api/v1/nodes/NAME/proxy, and api/v1/namespaces/NAME/pods/NAME/proxy
    for part in path.trim_matches('/').split('/').skip(if r.resource == "nodes" { 5 } else { 7 }) {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    parts.iter().fold(String::new(), |all, part| all + "/" + part)
}

/// One operation of a JSON patch (https://www.rfc-editor.org/rfc/rfc6902), read as the server does it (gopkg.in/evanphx/json-patch.v4, patch.go): what stands before the
/// first "/" of a path is not looked at (findObject), only "add" and "replace" have a value, and only "copy" and "move" a place that it is taken from. What
/// else stands there is no use to the server, and must not mislead this.
struct Op<'a> {
    kind: String,
    path: Vec<String>,
    from: Vec<String>,
    value: Option<&'a RawValue>,
}

impl<'a> Op<'a> {
    /// None: it cannot be read. One at a time: a line has room for hundreds of thousands of them.
    fn of(raw: &'a RawValue) -> Option<Op<'a>> {
        let m = level(Some(raw))?;
        let kind = string(at(&m, "op"));
        let (puts, takes) = (matches!(kind.as_str(), "add" | "replace"), matches!(kind.as_str(), "copy" | "move"));
        // what is looked for is never as deep as DEPTH
        let names = |key: &str| string(at(&m, key)).split('/').skip(1).take(DEPTH as usize).map(|n| n.replace("~1", "/").replace("~0", "~")).collect();
        Some(Op { path: names("path"), from: if takes { names("from") } else { Vec::new() }, value: at(&m, "value").filter(|_| puts), kind })
    }

    fn takes(&self) -> bool {
        matches!(self.kind.as_str(), "copy" | "move")
    }
}

/// One line of the log.
#[derive(Default)]
struct Request<'a> {
    stage: String,
    verb: String,
    uri: String,
    group: String,
    resource: String,
    sub: String,
    namespace: String,
    name: String,
    user: String,
    groups: Vec<String>,
    /// the user and the groups that it acts as
    acts: Option<(String, Vec<String>)>,
    ip: String,
    forwarded: String,
    agent: String,
    code: i64,
    /// the answer is a Status: that something was done, or why not. Else it is the object
    closed: bool,
    message: String,
    decision: String,
    /// why it was allowed: a role gives a reason, the node authorizer gives none
    reason: String,
    id: String,
    received: String,
    issued: String,
    credential: String,
    pod: String,
    pod_uid: String,
    node: String,
    body: Option<&'a RawValue>,
    answer: Option<&'a RawValue>,
    /// the policy asks for the body: when none is here, there was none
    full: bool,
    /// the line was too long, and this is what Long has left of it
    long: bool,
    /// there was a body, and it is not here
    front: bool,
}

/// A line that is longer than LONGEST, taken as it comes. The client decides how long many fields are: each "&" of a URI is six bytes in the log, and a header
/// can name a hundred thousand addresses. So nothing is given up: texts are cut, the bodies are left out, of the addresses the last ones are kept (only the
/// last is not set by the client), and another field that is too large is null.
#[derive(Default)]
struct Long {
    out: Vec<u8>,
    depth: u32,
    /// how much of the text that is read now is there already
    text: Option<usize>,
    /// what is left of an escape: 5 after the backslash, then the digits after "u"
    escape: u8,
    /// where the last text at the top begins, and the value of the field
    name: usize,
    value: usize,
    addresses: bool,
    drop: bool,
}

impl Long {
    fn push(&mut self, c: u8) {
        // a line of the API server has twenty fields: this is no such line, and what is left is no JSON
        if !self.drop && self.out.len() < LONGEST * 2 {
            self.out.push(c);
        }
    }

    fn nothing(&mut self) {
        self.out.truncate(self.value);
        self.out.extend_from_slice(b"null");
        self.drop = true;
    }

    fn feed(&mut self, part: &[u8]) {
        part.iter().for_each(|c| self.byte(*c));
    }

    fn byte(&mut self, c: u8) {
        if let Some(n) = self.text {
            // a text is cut between two characters, never in an escape
            let begins = self.escape == 0 && c & 0xC0 != 0x80;
            if begins && c == b'"' {
                self.text = None;
                return self.push(c);
            }
            self.escape = match (self.escape, c) {
                (0, b'\\') => 5,
                (5, b'u') => 4,
                (5, _) | (0, _) => 0,
                (n, _) => n - 1,
            };
            if n < TEXT || !begins && n != usize::MAX {
                self.push(c);
                self.text = Some(n + 1);
            } else {
                self.text = Some(usize::MAX);
            }
            return;
        }
        match c {
            b'"' => {
                self.text = Some(0);
                if self.depth == 1 && !self.drop {
                    self.name = self.out.len();
                }
            }
            b'{' | b'[' => self.depth += 1,
            b'}' | b']' => {
                self.depth = self.depth.saturating_sub(1);
                self.drop &= self.depth > 0;
            }
            b',' if self.depth == 1 => self.drop = false,
            b':' if self.depth == 1 => {
                let body = matches!(&self.out[self.name..], b"\"requestObject\"" | b"\"responseObject\"");
                self.addresses = self.out[self.name..] == *b"\"sourceIPs\"";
                self.push(c);
                self.value = self.out.len();
                if body {
                    self.nothing();
                }
                return;
            }
            b',' if self.addresses && self.depth == 2 && self.out.len() - self.value > TEXT => return self.out.truncate(self.value + 1),
            _ => {}
        }
        self.push(c);
        if self.depth > 1 && !self.drop && self.out.len() - self.value > FIELD {
            self.nothing();
        }
    }
}

/// What is kept of a line that is too long, when all of it is there.
fn cut(line: &str) -> String {
    let mut l = Long::default();
    l.feed(line.as_bytes());
    readable(&l.out).into_owned()
}

impl<'a> Request<'a> {
    fn of(line: &'a str) -> Option<Request<'a>> {
        let m: Map = serde_json::from_str(line).ok()?;
        let s = |k: &str| string(at(&m, k));
        let part = |k: &str| map(at(&m, k));
        let (user, acts, object, status, notes) = (part("user"), part("impersonatedUser"), part("objectRef"), part("responseStatus"), part("annotations"));
        let (extra, mut ips) = (map(at(&user, "extra")), strings(at(&m, "sourceIPs")));
        let body = at(&m, "requestObject");
        // --audit-log-truncate-enabled: the API server itself takes the bodies out of an event of more than 100 KB (plugin/pkg/audit/truncate/truncate.go)
        let front = string(at(&notes, "audit.k8s.io/truncated")) == "true" || body.map_or(false, |b| b.get() == "null");
        let acting = || if at(&m, "impersonatedUser").map_or(false, |a| a.get() == "null") { "(too long)".into() } else { string(at(&acts, "username")) };
        let more = |k: &str| strings(at(&extra, &format!("authentication.kubernetes.io/{}", k))).into_iter().next().unwrap_or_default();
        Some(Request {
            stage: s("stage"),
            verb: s("verb"),
            uri: s("requestURI"),
            group: string(at(&object, "apiGroup")),
            resource: string(at(&object, "resource")),
            sub: string(at(&object, "subresource")),
            namespace: string(at(&object, "namespace")),
            name: string(at(&object, "name")),
            user: string(at(&user, "username")),
            groups: strings(at(&user, "groups")),
            acts: m.contains_key("impersonatedUser").then(|| (acting(), strings(at(&acts, "groups")))),
            ip: ips.pop().unwrap_or_default(),
            forwarded: ips.join(","),
            agent: s("userAgent"),
            code: at(&status, "code").and_then(|c| c.get().parse().ok()).unwrap_or(0),
            closed: !string(at(&status, "status")).is_empty(),
            message: string(at(&status, "message")),
            decision: string(at(&notes, "authorization.k8s.io/decision")),
            reason: string(at(&notes, "authorization.k8s.io/reason")),
            id: s("auditID"),
            received: s("requestReceivedTimestamp"),
            issued: string(at(&notes, "authentication.kubernetes.io/issued-credential-id")),
            credential: more("credential-id"),
            pod: more("pod-name"),
            pod_uid: more("pod-uid"),
            node: more("node-name"),
            body: body.filter(|_| !front),
            answer: at(&m, "responseObject"),
            full: matches!(s("level").as_str(), "Request" | "RequestResponse"),
            long: false,
            front,
        })
    }

    /// Whether it was done. None: nobody can say. The server has failed, or has given up waiting for what goes on all the same (504: handlers/finisher/finisher.go).
    /// And a client can ask for an answer that cannot be given, and is told so when all is done (handlers/response.go, transformResponseObject): a table with
    /// ?includeObject=x (400), or many objects as one (406). When he takes no plain JSON either, the log has not even the reason (responsewriters/writers.go,
    /// WriteObjectNegotiated).
    fn done(&self) -> Option<bool> {
        match self.code {
            100..=399 => Some(true),
            // who reads has got nothing
            _ if self.reads() => Some(false),
            0 | 500.. => None,
            400 | 406 if self.message.is_empty() => None,
            400 if self.message.starts_with("Unable to convert to Table as requested") => Some(true),
            406 if !self.message.starts_with("only the following media types are accepted") => Some(true),
            // when one of many is refused, others are gone already (registry/generic/registry/store.go, DeleteCollection: "NOT atomic")
            _ if self.verb == "deletecollection" && self.decision == "allow" => None,
            _ => Some(false),
        }
    }

    /// The log should have what is in it: the policy asks for that, and it was not refused. What was can have been refused before it was read.
    fn shown(&self) -> bool {
        self.full && self.stage != "RequestReceived" && self.done() != Some(false)
    }

    /// ... and has it not: the server took it out of the line, or could not write it down (audit/request.go, LogRequestObject, "Encoding failed of request object").
    fn absent(&self) -> bool {
        self.front || self.shown() && self.body.is_none()
    }

    /// It lasts as long as somebody uses it (LongRunningFunc; logs do too, which nobody asks for here). There is a line for its begin whatever the answer is.
    fn lasts(&self) -> bool {
        self.connects() || self.verb == "watch"
    }

    /// What it does is in its URI.
    fn connects(&self) -> bool {
        matches!(self.sub.as_str(), "exec" | "attach" | "portforward" | "proxy")
    }

    fn reads(&self) -> bool {
        matches!(self.verb.as_str(), "get" | "list" | "watch")
    }

    /// With dryRun=All nothing is changed. A deletion takes its options from its body when it has one, and only else from the URI (handlers/delete.go). None: what
    /// was in the body is not known, or the URI says so and the log does not say whether there was one. The URI is believed when it is short: of one with more
    /// than 10000 parameters the server reads none (net/url, urlmaxqueryparams), and does the work; and one that was cut can have been longer.
    fn dry(&self) -> Option<bool> {
        let uri = !self.reads() && self.uri.len() < SHORT && self.uri.split_once('?').map_or(false, |u| u.1.split('&').any(|p| p == "dryRun=All"));
        match self.body {
            _ if !self.deletes() => Some(uri),
            Some(b) => Some(!list(at(&map(Some(b)), "dryRun")).is_empty()),
            None if self.front || uri && !self.full => None,
            None => Some(uri),
        }
    }

    /// Creates or changes something.
    fn writes(&self) -> bool {
        matches!(self.verb.as_str(), "create" | "update" | "patch") && self.dry() != Some(true)
    }

    fn deletes(&self) -> bool {
        matches!(self.verb.as_str(), "delete" | "deletecollection")
    }

    /// Makes an object, or would have: a server-side apply makes what is not there. Only these codes say that a patch does not: it was there (200, 409), or it is not, and
    /// this one does not make it (404).
    fn makes(&self) -> bool {
        self.writes() && (self.verb == "create" || self.verb == "patch" && !matches!(self.code, 200 | 404 | 409))
    }

    /// Changes nothing: it reads, only tries, or asks who somebody is and what he may do (these two groups have nothing else).
    fn looks(&self) -> bool {
        self.reads() || self.dry() == Some(true) || matches!(self.group.as_str(), "authentication.k8s.io" | "authorization.k8s.io")
    }

    fn workload(&self) -> bool {
        matches!((self.group.as_str(), self.resource.as_str(), self.sub.as_str()),
                 ("", "pods" | "replicationcontrollers" | "podtemplates", "") | ("", "pods", "ephemeralcontainers" | "dynamic")
                 | ("apps", "deployments" | "replicasets" | "statefulsets" | "daemonsets", "") | ("batch", "jobs" | "cronjobs", ""))
    }

    /// A policy that keeps pods apart. Those of Calico, Cilium and others have names that end like this too. The staged ones of Calico only show what a policy would do
    /// (https://docs.tigera.io/calico/latest/network-policy/staged-network-policies)
    fn apart(&self) -> bool {
        self.sub.is_empty() && self.resource.ends_with("networkpolicies") && !(self.resource.starts_with("staged") && self.group.ends_with("projectcalico.org"))
    }

    /// Who looks at what others ask for (the webhooks and policies of admission), or answers for a group of the API (an APIService:
    /// https://kubernetes.io/docs/concepts/extend-kubernetes/api-extension/apiserver-aggregation/).
    fn guards(&self) -> bool {
        self.sub.is_empty() && (self.group == "admissionregistration.k8s.io" || self.group == "apiregistration.k8s.io" && self.resource == "apiservices")
    }

    /// What it does is in its content.
    fn by_content(&self) -> bool {
        self.workload() || self.apart() || self.guards() || matches!((self.group.as_str(), self.resource.as_str(), self.sub.as_str()),
                 ("", "namespaces", "" | "status" | "finalize") | ("", "persistentvolumes", "") | ("certificates.k8s.io", "certificatesigningrequests", "approval")
                 | ("rbac.authorization.k8s.io", "roles" | "clusterroles" | "rolebindings" | "clusterrolebindings", ""))
    }

    fn in_group(&self, g: &str) -> bool {
        self.groups.iter().any(|x| x == g)
    }

    fn anonymous(&self) -> bool {
        self.user == ANONYMOUS || self.in_group("system:unauthenticated")
    }

    /// system:apiserver is the API server itself, with a token that only its memory has; it is in system:masters.
    fn of_cluster(&self) -> bool {
        self.user.starts_with("system:") && !self.anonymous() && (!self.in_group("system:masters") || self.user == "system:apiserver")
    }

    /// It does the same to many objects by turns.
    fn by_turns(&self) -> bool {
        self.of_cluster() || self.anonymous()
    }

    fn maker(&self) -> bool {
        self.user == "system:kube-controller-manager" || self.user.strip_prefix("system:serviceaccount:kube-system:").map_or(false, |n| MAKERS.contains(&n))
    }

    /// Where it came from: of a service account the network, see above; without a login too when it is IPv6, where one host has a network of addresses.
    fn place(&self) -> String {
        let account = self.user.starts_with("system:serviceaccount:");
        let nobody = (self.user.is_empty() || self.user == ANONYMOUS) && self.ip.contains(':');
        if account || nobody { self.net() } else { self.ip.clone() }
    }

    /// The network it came from: who is told less after a burst does not begin anew with the next of the addresses he has.
    fn net(&self) -> String {
        match self.ip.parse() {
            Ok(IpAddr::V4(a)) => format!("{:?}", &a.octets()[..3]),
            Ok(IpAddr::V6(a)) => format!("{:?}", &a.segments()[..4]),
            _ => self.ip.clone(),
        }
    }

    /// The API server asks itself, through the loopback interface.
    fn server(&self) -> bool {
        self.user == "system:apiserver" && self.ip.parse::<IpAddr>().map_or(false, |a| a.is_loopback())
    }

    /// Everybody may read this without a login: ClusterRole system:public-info-viewer (bootstrappolicy/policy.go), and for "kubeadm join" one ConfigMap.
    fn public(&self) -> bool {
        match self.resource.as_str() {
            "" => matches!(path_of(&self.uri), "/healthz" | "/livez" | "/readyz" | "/version" | "/version/"),
            "configmaps" => self.verb == "get" && self.namespace == "kube-public" && self.name == "cluster-info",
            _ => false,
        }
    }
}

/// What a workload may do to its host, what it runs, and what it gets.
#[derive(Default)]
struct Posture {
    signs: BTreeSet<&'static str>,
    images: BTreeSet<String>,
    paths: BTreeSet<String>,
    caps: BTreeSet<String>,
    /// the number of all its commands and arguments, and the first of them
    run: u64,
    command: String,
    /// the service accounts whose token it has, and the secrets that it can read
    accounts: BTreeSet<String>,
    secrets: BTreeSet<String>,
}

/// What makes a workload dangerous when it is true.
fn right(key: &str) -> Option<&'static str> {
    match key {
        "privileged" | "hostProcess" => Some("privileged"),
        "hostPID" => Some("host_pid"),
        "hostNetwork" => Some("host_net"),
        "hostIPC" => Some("host_ipc"),
        _ => None,
    }
}

impl Posture {
    fn of(body: Option<&RawValue>) -> Posture {
        let mut p = Posture::default();
        let Some(raw) = body else { return p };
        if !raw.get().starts_with('[') {
            p.walk("", "", raw, 0);
        }
        // a JSON patch
        for op in list(body) {
            match Op::of(op) {
                Some(op) => p.operation(&op),
                None => p.unread(),
            }
        }
        p
    }

    /// Something in it cannot be looked at.
    fn unread(&mut self) {
        self.signs.insert("oversize");
    }

    fn operation(&mut self, op: &Op) {
        if let Some(i) = op.path.iter().position(|n| n == "metadata") {
            let known = |k: &String| k.starts_with(APPARMOR);
            match (&op.path[i + 1..], op.value) {
                ([], Some(v)) => self.metadata(Some(v)),
                ([a], Some(v)) if a == "annotations" => self.annotations(Some(v)),
                ([a, k], Some(v)) if a == "annotations" && known(k) && string(Some(v)) == "unconfined" => self.signs.extend(["unconfined"]),
                // the value that is taken is in the object, and not here
                ([a, k], None) if op.takes() && a == "annotations" && known(k) => self.signs.extend(["unconfined"]),
                ([], None) if op.takes() => self.unread(),
                ([a], None) if op.takes() && a == "annotations" => self.unread(),
                _ => {}
            }
            return;
        }
        // the place in a list: "-", or a number, which can have a sign (json-patch.v4, SupportNegativeIndices)
        let mut names = op.path.iter().rev().map(String::as_str).filter(|n| *n != "-" && n.parse::<i64>().is_err());
        let (key, up) = (names.next().unwrap_or(""), names.next().unwrap_or(""));
        match (op.value, right(key)) {
            (Some(v), _) => self.walk(up, key, v, 0),
            (None, _) if !op.takes() => {}
            (None, Some(sign)) => self.signs.extend([sign]),
            // what it is put into is known. A larger part can be anything, also what an operation before has put where nobody looks
            (None, None) => {
                if !self.leaf(up, key, format!("(copy of /{})", op.from.join("/"))) {
                    self.unread();
                }
            }
        }
    }

    fn metadata(&mut self, raw: Option<&RawValue>) {
        match level(raw) {
            Some(m) => self.annotations(at(&m, "annotations")),
            None => self.unread(),
        }
    }

    fn annotations(&mut self, raw: Option<&RawValue>) {
        match level(raw) {
            Some(m) if m.iter().any(|(k, v)| k.starts_with(APPARMOR) && string(Some(v)) == "unconfined") => self.signs.extend(["unconfined"]),
            Some(_) => {}
            None => self.unread(),
        }
    }

    /// The same words mean the same in a pod, in the template of a deployment or job, and in a part of one.
    fn walk(&mut self, up: &str, key: &str, raw: &RawValue, depth: u32) {
        if key == "metadata" {
            self.metadata(Some(raw));
        }
        if depth > DEPTH || matches!(key, "metadata" | "status") {
            return;
        }
        match raw.get().as_bytes().first() {
            Some(b'{') => match level(Some(raw)) {
                // what is run is read as it is run: the command, then its arguments
                Some(m) => {
                    m.get_key_value("command").into_iter().chain(m.iter().filter(|x| x.0 != "command")).for_each(|(k, v)| self.walk(key, k, v, depth + 1));
                }
                None => self.unread(),
            },
            Some(b'[') => list(Some(raw)).iter().for_each(|v| self.walk(up, key, v, depth + 1)),
            Some(b't') => self.signs.extend(right(key)),
            Some(b'"') => {
                self.leaf(up, key, string(Some(raw)));
            }
            _ => {}
        }
    }

    /// Whether it is something that is looked for.
    fn leaf(&mut self, up: &str, key: &str, v: String) -> bool {
        match (up, key) {
            // "local": a volume that is a directory of its node, as hostPath is
            ("hostPath" | "local", "path") if !matches!(v.as_str(), "/etc/localtime" | "/etc/timezone") => {
                let socket = crate::files::SOCKETS.contains(&v.rsplit('/').next().unwrap_or(""));
                self.signs.insert(if socket { "runtime_socket" } else if v.chars().all(|c| matches!(c, '/' | '.')) { "host_root" } else { "host_path" });
                self.paths.insert(v);
            }
            ("capabilities", "add") if !USUAL_CAPS.contains(&v.trim_start_matches("CAP_")) => {
                self.signs.insert("capability");
                self.caps.insert(v.trim_start_matches("CAP_").to_lowercase());
            }
            (_, "procMount") if v == "Unmasked" => {
                self.signs.insert("unconfined");
            }
            ("seccompProfile" | "appArmorProfile", "type") if v == "Unconfined" => {
                self.signs.insert("unconfined");
            }
            ("seLinuxOptions", "type") if !USUAL_TYPES.contains(&v.as_str()) => {
                self.signs.insert("unconfined");
            }
            (_, "command" | "args") => {
                self.run = number((self.run, key, &v));
                if self.command.len() < TEXT {
                    self.command += &format!("{}{}", if self.command.is_empty() { "" } else { " " }, v);
                }
            }
            (_, "image") => {
                self.images.insert(v);
            }
            (_, "serviceAccountName" | "serviceAccount") => {
                self.accounts.insert(v);
            }
            // a volume, a part of one ("projected"), and what is put into the environment
            ("secret", "secretName" | "name") | ("secretRef" | "secretKeyRef", "name") => {
                self.secrets.insert(v);
            }
            _ => return false,
        }
        true
    }

    fn fields(&self, f: &mut Found) {
        for (key, all, max) in [("images", &self.images, 400), ("host_paths", &self.paths, 400), ("caps", &self.caps, 200)] {
            f.say(key, &joined(all), max);
        }
        f.say("command", &self.command, 300);
        f.say("accounts", &joined(&self.accounts), 200);
        f.say("secrets", &joined(&self.secrets), 200);
    }
}

/// What the rules of a role lead to: https://kubernetes.io/docs/concepts/security/rbac-good-practices/#privilege-escalation-risks
fn grants(rules: Vec<&RawValue>) -> BTreeSet<&'static str> {
    const READ: &[&str] = &["get", "list", "watch"];
    const WRITE: &[&str] = &["create", "update", "patch"];
    // the kubelet and the API server take a command by "get" too (a websocket)
    const RESOURCES: &[(&str, &str, &[&str], &str)] = &[
        ("", "secrets", READ, "secrets"),
        ("", "pods/exec", &["get", "create"], "exec"),
        ("", "pods/attach", &["get", "create"], "exec"),
        ("", "nodes/proxy", &["get", "create"], "node_proxy"),
        ("", "serviceaccounts/token", &["create"], "tokens"),
        ("certificates.k8s.io", "certificatesigningrequests/approval", WRITE, "certificates"),
        ("admissionregistration.k8s.io", "mutatingwebhookconfigurations", WRITE, "admission"),
        ("admissionregistration.k8s.io", "validatingwebhookconfigurations", WRITE, "admission"),
        // a pod can have every secret and service account of its namespace
        ("", "pods", WRITE, "workloads"),
        ("", "replicationcontrollers", WRITE, "workloads"),
        ("apps", "deployments", WRITE, "workloads"),
        ("apps", "daemonsets", WRITE, "workloads"),
        ("apps", "statefulsets", WRITE, "workloads"),
        ("apps", "replicasets", WRITE, "workloads"),
        ("batch", "jobs", WRITE, "workloads"),
        ("batch", "cronjobs", WRITE, "workloads"),
        // a container more in a pod that runs
        ("", "pods/ephemeralcontainers", &["patch", "update"], "exec"),
        // a directory of the host, for a pod that needs no right for it
        ("", "persistentvolumes", &["create"], "volumes"),
        // the label for Pod Security
        ("", "namespaces", &["patch", "update"], "namespaces"),
    ];
    let mut out = BTreeSet::new();
    for r in rules {
        let r = map(Some(r));
        let (groups, resources, verbs) = (strings(at(&r, "apiGroups")), strings(at(&r, "resources")), strings(at(&r, "verbs")));
        let has = |l: &[String], x: &str| l.iter().any(|y| y == x);
        // of resources "*/exec" too: the exec of whatever there is
        let any = |l: &[String], x: &str| has(l, x) || has(l, "*") || x.split_once('/').map_or(false, |(_, sub)| l.iter().any(|y| y.strip_prefix("*/") == Some(sub)));
        if [&groups, &resources, &verbs].iter().all(|l| has(l, "*")) {
            out.insert("everything");
        }
        out.extend(["escalate", "bind", "impersonate"].iter().filter(|v| has(&verbs, v)));
        // since 1.35 there are "impersonate:user-info" and others (endpoints/filters/impersonation/mode.go)
        if verbs.iter().any(|v| v.starts_with("impersonate:")) {
            out.insert("impersonate");
        }
        // "*" is every verb, these three too
        if has(&verbs, "*") {
            if any(&groups, "rbac.authorization.k8s.io") && (any(&resources, "roles") || any(&resources, "clusterroles")) {
                out.extend(["escalate", "bind"]);
            }
            if any(&groups, "") && ["users", "groups", "serviceaccounts"].iter().any(|x| any(&resources, x)) {
                out.insert("impersonate");
            }
        }
        out.extend(RESOURCES.iter().filter(|x| any(&groups, x.0) && any(&resources, x.1) && x.2.iter().any(|v| any(&verbs, v))).map(|x| x.3));
    }
    out
}

/// What is told of a request.
#[derive(Default)]
struct Found {
    signs: BTreeSet<&'static str>,
    /// what makes it another one than the last with these signs, whoever asks
    what: String,
    /// ... and what is another one each time where somebody does this all day: it is counted as the names are
    each: String,
    /// to which object it was done is what counts, whoever asks
    one: bool,
    /// what was changed is not in the log: nobody can say that it is the same as the last time
    unread: bool,
    /// a kubelet does something, and does not only show it
    does: bool,
    /// fields of the record: the key, the value, and how much of it is told
    more: Vec<(&'static str, String, usize)>,
    /// ... and the numbers
    numbers: String,
    /// the content of a workload, that the controllers make others of; or that a namespace was deleted
    made: Option<String>,
}

impl Found {
    fn add(&mut self, sign: &'static str) {
        self.signs.insert(sign);
    }

    fn say(&mut self, key: &'static str, value: &str, max: usize) {
        if !value.is_empty() {
            self.more.push((key, value.into(), max));
        }
    }

    /// The number of what is in the object now. When it was changed, and the log does not say to what, it is never the same as the last time.
    fn content(&mut self, r: &Request) -> Option<u64> {
        let n = content(r).filter(|_| r.writes());
        self.unread = n.is_none() && r.writes() && r.done() != Some(false);
        n
    }

    /// The signs say who asks, and not what for: they come with every kind of object, also with one that does not exist.
    fn by_whom(&self) -> bool {
        self.signs.iter().all(|s| matches!(*s, "anonymous" | "impersonation" | "access_review" | "token_elsewhere"))
    }
}

/// A patch that has nothing but finalizers, or owners that are taken away. The garbage collector sends one for each object that is deleted in the foreground, as Argo CD does it, and
/// the controller of jobs for each pod that has ended (pkg/controller/garbagecollector/operations.go and patch.go, pkg/controller/job/job_controller.go; the API server itself lets
/// everybody do this with a role: pkg/registry/rbac/helpers.go, IsOnlyMutatingGCFields). By what it does, and not by the login. A new owner is something else: with one that does
/// not exist the object is deleted. And so is each patch of a secret: it is answered with all of it.
fn housekeeping(r: &Request) -> bool {
    let taken = |v: &RawValue| list(Some(v)).into_iter().all(|o| level(Some(o)).map_or(false, |o| string(at(&o, "$patch")) == "delete"));
    let known = |(k, v): (&String, &&RawValue)| match k.as_str() {
        "finalizers" | "$deleteFromPrimitiveList/finalizers" | "$setElementOrder/finalizers" | "uid" | "resourceVersion" | "$setElementOrder/ownerReferences" => true,
        "ownerReferences" => v.get().starts_with('[') && taken(v),
        _ => false,
    };
    let only = |m: Map| m.len() == 1 && level(at(&m, "metadata")).map_or(false, |m| !m.is_empty() && m.iter().all(known));
    let secret = r.group.is_empty() && r.resource == "secrets";
    r.verb == "patch" && r.code != 201 && !secret && r.body.is_some() && level(r.body).map_or(false, only)
}

/// The number of what stands in an object now. Not its metadata and its status: they change nothing here, and each update has another version. Of a patch only the answer of the server
/// says it. The same patch can do something else the second time: one that takes the first out of a list; or an apply, which takes away what the same `fieldManager` had put there
/// and does not name any more (https://kubernetes.io/docs/reference/using-api/server-side-apply/). None: the log has not got it.
fn content(r: &Request) -> Option<u64> {
    let own = |k: &str| !matches!(k, "metadata" | "status" | "kind" | "apiVersion");
    let m = level(Some(if r.verb == "patch" { r.answer } else { r.body }?))?;
    // the client chooses the form of an answer: it can be a table, or have nothing but the metadata (handlers/response.go, doTransformObject)
    if r.verb == "patch" && string(at(&m, "apiVersion")).split_once('/').map_or(true, |v| v.0 != r.group) {
        return None;
    }
    Some(number(m.iter().filter(|x| own(x.0)).map(|(k, v)| (k, v.get())).collect::<Vec<_>>()))
}

fn found(r: &Request) -> Found {
    let mut f = Found::default();
    match (r.group.as_str(), r.resource.as_str(), r.sub.as_str()) {
        _ if housekeeping(r) => {}
        ("", "pods", sub @ ("exec" | "attach" | "portforward")) => {
            f.add(match sub {
                "exec" => "exec",
                "attach" => "attach",
                _ => "port_forward",
            });
            let (to, command) = (params(&r.uri, "container").into_iter().next().unwrap_or_default(), params(&r.uri, "command").join(" "));
            f.say("to", &to, 63);
            f.say("command", &command, 500);
            (f.what, f.one) = (format!("{} {}", to, command), true);
        }
        ("", "nodes" | "pods" | "services", "proxy") => {
            f.add("proxy");
            let path = behind(r);
            let first = path.split('/').nth(1).unwrap_or("");
            f.say("to", &path, 200);
            if r.resource == "nodes" {
                f.does = DOES.contains(&first);
                // the kubelet takes the command of /run from "cmd", and that of /exec from "command" (pkg/kubelet/server/server.go, remotecommand/httpstream.go). Elsewhere
                // they are no commands, and make no other request
                let command = ["cmd", "command"].iter().filter(|_| f.does).flat_map(|k| params(&r.uri, k)).collect::<Vec<_>>().join(" ");
                f.say("command", &command, 500);
                f.what = format!("{} {}", path, command);
            }
            // a monitoring service asks every node for its numbers
            f.one = r.resource != "nodes" || !matches!(first, "" | "metrics" | "stats" | "healthz");
        }
        ("", "secrets", "") => secret(r, &mut f),
        // with dryRun=All too, a token is given out (pkg/registry/core/serviceaccount/storage/token.go does not look at it)
        ("", "serviceaccounts", "token") if r.verb == "create" => {
            f.add("token_request");
            f.say("issued", &r.issued, 60);
            f.one = true;
        }
        ("", "serviceaccounts", "") if r.makes() => {
            f.add("account_created");
            f.one = true;
        }
        ("authentication.k8s.io", "tokenreviews", _) if r.verb == "create" => f.add("token_review"),
        ("authorization.k8s.io", "selfsubjectaccessreviews" | "selfsubjectrulesreviews", _) | ("authentication.k8s.io", "selfsubjectreviews", _)
            if r.verb == "create" => f.add("access_review"),
        ("authorization.k8s.io", "subjectaccessreviews", "") if r.verb == "create" && r.in_group("system:nodes") => kubelet(r, &mut f),
        ("" | "events.k8s.io", "events", _) if r.deletes() => f.add("events_deleted"),
        // with the definition of a kind all objects of this kind are deleted
        ("", "namespaces" | "persistentvolumes" | "persistentvolumeclaims", "") | ("apiextensions.k8s.io", "customresourcedefinitions", "") if r.deletes() => {
            f.add("data_deleted");
            f.one = true;
        }
        ("snapshot.storage.k8s.io", "volumesnapshots" | "volumesnapshotcontents", "") | ("groupsnapshot.storage.k8s.io", "volumegroupsnapshots" | "volumegroupsnapshotcontents", "") if r.deletes() => {
            f.add("snapshot_deleted");
            f.one = true;
        }
        // one that names no service: this server itself answers, and it makes one for each new group of a CustomResourceDefinition, and deletes it with that (kube-aggregator,
        // pkg/controllers/autoregister/autoregister_controller.go). An update can have taken the service away
        ("apiregistration.k8s.io", "apiservices", "") if r.verb == "create" && of_this_server(r) || r.verb == "delete" && r.server() => {}
        _ if r.guards() && (r.writes() || r.deletes()) => {
            f.add(if r.resource == "apiservices" { "api_service_changed" } else { "admission_changed" });
            f.what = format!("{} {} {:?}", r.verb, r.name, f.content(r));
        }
        ("certificates.k8s.io", "certificatesigningrequests", "approval") if r.writes() => approval(r, &mut f),
        // a change of the status, or of what is left to do before it is gone, can change the labels too (pkg/registry/core/namespace/strategy.go)
        ("", "namespaces", "" | "status" | "finalize") if r.writes() => namespace(r, &mut f),
        // what it is made of cannot be changed afterwards (pkg/apis/core/validation/validation.go, ValidatePersistentVolumeUpdate)
        ("", "persistentvolumes", "") if r.makes() => volume(r, &mut f),
        ("rbac.authorization.k8s.io", kind @ ("roles" | "clusterroles" | "rolebindings" | "clusterrolebindings"), "") => {
            if r.writes() {
                rbac(r, &mut f);
            } else if r.deletes() {
                f.add(if kind.ends_with("roles") { "role_deleted" } else { "binding_deleted" });
                f.one = true;
            }
        }
        _ if r.apart() && (r.writes() || r.deletes()) => {
            f.add(if r.deletes() { "network_policy_deleted" } else { "network_policy_changed" });
            f.one = true;
            // some operators write new addresses into one all day
            f.each = f.content(r).map_or(String::new(), |n| n.to_string());
        }
        _ if r.writes() && r.workload() => workload(r, &mut f),
        _ => {}
    }
    // which of them, is in the URI (endpoints/handlers/delete.go, DeleteCollection; with a limit only so many: registry/generic/registry/store.go, DeleteCollection). One with a
    // selector that fits nothing must not hide the next one, which deletes them all
    if r.verb == "deletecollection" {
        f.each = r.uri.split_once('?').map_or("", |u| u.1).to_string();
        // ... so the same one again deletes others
        f.unread |= r.long || params(&r.uri, "limit").iter().any(|l| !l.is_empty());
        let which = ["labelSelector", "fieldSelector", "limit"].iter().flat_map(|k| params(&r.uri, k).into_iter().filter(|v| !v.is_empty()).map(move |v| format!("{}={}", k, v)));
        f.say("selector", &which.collect::<Vec<_>>().join("&"), 200);
    }
    // the namespace controller empties a namespace that somebody has deleted
    if r.dry() == Some(false) && (r.verb == "deletecollection" && r.maker() || r.verb == "delete" && r.resource == "namespaces" && r.group.is_empty()) {
        f.made = Some("deleted".into());
    }
    if r.anonymous() && r.decision == "allow" && !r.public() {
        f.add("anonymous");
        if r.resource.is_empty() {
            f.what = path_of(&r.uri).to_string();
        }
    }
    // the filter for impersonation is the only one that answers "forbidden" before the authorizer has put its decision into the log (inferred from the
    // order of the filters: pkg/server/config.go, DefaultBuildHandlerChain)
    if r.acts.is_some() || r.code == 403 && r.decision.is_empty() {
        f.add("impersonation");
        f.what += &format!(" {:?}", r.acts);
    }
    f
}

/// Secrets that are read, also where nobody asks to read: a patch is answered with the whole object (not one that has made it: 201), a deletion of many with all
/// that it deletes, and the deletion of one when it has to wait for something (a finalizer, propagationPolicy=Foreground); when it is finished, the answer is a
/// Status (pkg/registry/generic/registry/store.go, Delete; pkg/endpoints/handlers/delete.go).
/// And two that are a login from then on: one that is named so in kube-system (bootstrap.kubernetes.io/token: plugin/pkg/auth/authenticator/token/bootstrap/bootstrap.go
/// takes no other name), and one into which the controller manager writes the token of a service account, one without an end, because it was made for that
/// (kubernetes.io/service-account-token: pkg/controller/serviceaccount/tokens_controller.go). That it writes no others with this login is inferred.
fn secret(r: &Request, f: &mut Found) {
    let waits = r.verb == "delete" && (200..300).contains(&r.code) && !r.closed;
    if r.reads() || r.verb == "deletecollection" || r.verb == "patch" && r.code != 201 || waits {
        f.add(if r.name.is_empty() { "secrets_listed" } else { "secret_read" });
    }
    let bootstrap = r.namespace == "kube-system" && r.name.starts_with("bootstrap-token-");
    if r.writes() && (bootstrap || r.verb == "update" && r.done() != Some(false) && r.user == "system:kube-controller-manager") {
        f.add("token_stored");
        f.one = true;
    }
}

/// The spec of an APIService is there, and names no other server.
fn of_this_server(r: &Request) -> bool {
    let spec = map(at(&map(r.body), "spec"));
    !spec.is_empty() && at(&spec, "service").map_or(true, |s| s.get() == "null")
}

/// Who wants to use the API of a kubelet: pkg/kubelet/server/auth.go asks for the verb of the HTTP method and a subresource of the node. Most of it is "proxy";
/// "log" has the files in /var/log of the node, and "checkpoint" writes the memory of a container to its disk. The others only show something, and monitoring services ask for it
/// all day: numbers, the settings of the kubelet ("configz"), its pods with the values in their environment ("pods").
fn kubelet(r: &Request, f: &mut Found) {
    let (b, a) = (map(r.body), map(r.answer));
    let spec = map(at(&b, "spec"));
    let on = map(at(&spec, "resourceAttributes"));
    let right = string(at(&on, "subresource"));
    if string(at(&on, "resource")) != "nodes" || !matches!(right.as_str(), "proxy" | "log" | "checkpoint") {
        return;
    }
    let who = string(at(&spec, "user"));
    let granted = match at(&map(at(&a, "status")), "allowed").map(|x| x.get()) {
        Some("true") => "yes",
        // not there when it is false
        _ if !a.is_empty() => "no",
        _ => "",
    };
    f.add("kubelet_api");
    f.say("right", &right, 16);
    f.say("requester", &who, 256);
    f.say("granted", granted, 3);
    f.what = format!("{} {} {}", who, right, granted);
}

fn approval(r: &Request, f: &mut Found) {
    // A client sends the whole object, and the server takes only the conditions from it: whatever else stands there is not what was approved (pkg/registry/certificates/certificates/
    // strategy.go, csrApprovalStrategy, PrepareForUpdate: "newCSR.Spec = oldCSR.Spec"). That is in the answer, when the client wants to have the object
    let (a, b) = (map(r.answer), map(r.body));
    let spec = map(at(&a, "spec"));
    let conditions = list(at(&map(at(if spec.is_empty() { &b } else { &a }, "status")), "conditions"));
    // "Denied" is the other answer. Where none can be found it is not known
    if conditions.is_empty() || conditions.into_iter().any(|c| string(at(&map(Some(c)), "type")) == "Approved") {
        f.add("csr_approved");
        f.one = true;
        let (signer, requester) = (string(at(&spec, "signerName")), string(at(&spec, "username")));
        f.what = format!("{} {}", signer, requester);
        f.say("signer", &signer, 200);
        f.say("requester", &requester, 256);
        // The login that it is good for: who asked for it can have asked for another name. And the next request of this name can be for another one: when one was approved, it is
        // deleted after an hour (pkg/controller/certificates/cleaner/cleaner.go)
        match subject(&string(at(&spec, "request"))) {
            _ if r.done() == Some(false) => {}
            Some((user, groups)) => {
                f.each = format!("{} {:?}", user, groups);
                f.say("cert_user", &user, 256);
                f.say("cert_groups", &joined(groups), 200);
            }
            None => {
                f.unread = true;
                f.say("cert_user", "(not read)", 256);
            }
        }
    }
}

/// Whose certificate is asked for: the common name is the user, and each organization a group (https://kubernetes.io/docs/reference/access-authn-authz/authentication/).
/// `request` is a PKCS #10 request (https://www.rfc-editor.org/rfc/rfc2986) as PEM, in base64. None: it is not as it should be, and then nothing is guessed.
fn subject(request: &str) -> Option<(String, Vec<String>)> {
    let pem = base64(request.as_bytes())?;
    let pem = std::str::from_utf8(&pem).ok()?;
    // one block, and no others that a reader could take for it
    let (_, rest) = pem.split_once("-----BEGIN CERTIFICATE REQUEST-----")?;
    let (inner, _) = rest.split_once("-----END CERTIFICATE REQUEST-----")?;
    if pem.matches("-----BEGIN").count() != 1 {
        return None;
    }
    fn within(b: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
        der(b).filter(|x| x.0 == tag).map(|x| (x.1, x.2))
    }
    // before the text there can be headers: "Name: value"
    let all = base64(&inner.lines().filter(|l| !l.contains(':')).flat_map(|l| l.trim().bytes()).collect::<Vec<u8>>())?;
    let info = within(within(&all, 0x30)?.0, 0x30)?.0;
    let mut names = within(within(info, 0x02)?.1, 0x30)?.0;
    let (mut user, mut groups) = (String::new(), Vec::new());
    while !names.is_empty() {
        let (mut set, rest) = within(names, 0x31)?;
        names = rest;
        while !set.is_empty() {
            let (one, rest) = within(set, 0x30)?;
            set = rest;
            let (kind, value) = within(one, 0x06)?;
            let (tag, value, _) = der(value)?;
            let value = match tag {
                // UTF8String, NumericString, PrintableString, T61String, IA5String
                0x0c | 0x12..=0x14 | 0x16 => String::from_utf8_lossy(value).into_owned(),
                // BMPString: two bytes for each character
                0x1e => String::from_utf16_lossy(&value.chunks(2).map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])).collect::<Vec<_>>()),
                // no text is no name (crypto/x509/pkix)
                _ => continue,
            };
            // 2.5.4.3 and 2.5.4.10; of several common names the last one is taken (crypto/x509/pkix, FillFromRDNSequence)
            match kind {
                [0x55, 4, 3] => user = value,
                [0x55, 4, 10] => groups.push(value),
                _ => {}
            }
        }
    }
    Some((user, groups))
}

/// The first thing in a DER text: its tag, what is in it, and what comes after it.
fn der(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (tag, b) = b.split_first()?;
    let (n, b) = b.split_first()?;
    let (n, b) = match *n {
        n @ 0..=0x7f => (n as usize, b),
        // that many bytes have the length
        n @ 0x81..=0x84 => (b.get(..n as usize - 0x80)?.iter().fold(0, |all, c| all << 8 | *c as usize), &b[n as usize - 0x80..]),
        _ => return None,
    };
    Some((*tag, b.get(..n)?, &b[n..]))
}

fn base64(b: &[u8]) -> Option<Vec<u8>> {
    let (mut out, mut bits, mut n) = (Vec::with_capacity(b.len() / 4 * 3 + 3), 0u32, 0);
    let end = b.iter().rposition(|c| *c != b'=').map_or(0, |i| i + 1);
    for c in &b[..end] {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        (bits, n) = (bits << 6 | v as u32, n + 6);
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
        }
    }
    Some(out)
}

fn namespace(r: &Request, f: &mut Found) {
    // It is being deleted, and the namespace controller sends all of it to change its status. A client cannot make this time up: only where the object has one is it
    // put back, and else it may not be changed (pkg/registry/rest/update.go, BeforeUpdate; apimachinery pkg/api/validation/objectmeta.go)
    let ends = r.verb == "update" && !string(at(&map(at(&map(r.body), "metadata")), "deletionTimestamp")).is_empty();
    match opened(r.body).filter(|_| !r.absent()) {
        None => f.add("oversize"),
        Some(how) if !how.is_empty() && !ends => {
            f.add("pod_security_changed");
            f.one = true;
            // Without the label the default of the API server counts, which can be a strict one (AdmissionConfiguration): that must not hide what comes after it
            f.what = how.into();
        }
        _ => {}
    }
}

/// The label for Pod Security says "privileged" now, or was taken away by a patch ("none"). Empty: neither; the other levels are stricter. None: a part of the patch cannot be
/// read. https://kubernetes.io/docs/concepts/security/pod-security-admission/
fn opened(body: Option<&RawValue>) -> Option<&'static str> {
    let label = ["metadata", "labels", LEVEL];
    let low = |v: Option<&RawValue>| match string(v).as_str() { "privileged" => "privileged", "" => "none", _ => "" };
    if !body.map_or(false, |b| b.get().starts_with('[')) {
        let (mut now, mut emptied) = (body, false);
        for key in label {
            let m = level(now)?;
            // the directives of a strategic merge patch: with "delete" nothing is left, whatever stands beside it, with "replace" only what stands beside it, and
            // "$retainKeys" says what may stay (apimachinery/pkg/util/strategicpatch/patch.go, handleDirectiveInMergeMap, applyRetainKeysDirective)
            match string(at(&m, "$patch")).as_str() {
                "" => {}
                "delete" => return Some("none"),
                _ => emptied = true,
            }
            emptied |= m.contains_key("$retainKeys") && !strings(at(&m, "$retainKeys")).iter().any(|k| k == key);
            now = at(&m, key);
            match now {
                None => return Some(if emptied { "none" } else { "" }),
                // null takes it away
                Some(v) if v.get() == "null" => return Some("none"),
                _ => {}
            }
        }
        return Some(low(now));
    }
    // the operations are done one after the other: the last one that touches the label counts
    let mut now = "";
    for op in list(body) {
        let op = Op::of(op)?;
        let holds = |path: &[String]| path.len() <= label.len() && path.iter().zip(label).all(|(a, b)| a == b);
        if op.kind == "move" && holds(&op.from) {
            now = "none";
        }
        if holds(&op.path) && matches!(op.kind.as_str(), "add" | "replace" | "remove" | "copy" | "move") {
            let mut value = op.value;
            for key in &label[op.path.len()..] {
                value = at(&level(value)?, key);
            }
            // of what is taken away, or comes from another place, nothing is here
            now = low(value);
        }
    }
    Some(now)
}

/// A volume can be a directory of a node. A pod needs no right to use it, only a claim: Pod Security looks at the volumes that a pod names itself
/// (staging/src/k8s.io/pod-security-admission/policy/check_hostPathVolumes.go, check_restrictedVolumes.go).
fn volume(r: &Request, f: &mut Found) {
    let mut p = Posture::of(r.body);
    if r.absent() {
        p.unread();
    }
    // a provisioner makes one directory after the other in the same place
    let above = |path: &String| match path.trim_end_matches('/').rsplit_once('/') {
        Some((up, _)) if up.matches('/').count() > 1 => up.to_string(),
        _ => path.clone(),
    };
    f.what = format!("{:?} {:?}", p.signs, p.paths.iter().map(above).collect::<BTreeSet<_>>());
    f.each = joined(&p.paths);
    f.say("host_paths", &f.each.clone(), 400);
    f.signs = p.signs;
}

/// What a patch puts into a list of the object: the list of a merge patch, and of a JSON patch the value of each operation there.
fn put<'a>(body: Option<&'a RawValue>, name: &str) -> Vec<&'a RawValue> {
    if !body.map_or(false, |b| b.get().starts_with('[')) {
        return list(at(&map(body), name));
    }
    let of = |op: Op<'a>| match op.path.as_slice() {
        [] => list(at(&map(op.value), name)),
        [n] if n == name => list(op.value),
        [n, ..] if n == name => op.value.into_iter().collect(),
        _ => Vec::new(),
    };
    list(body).into_iter().filter_map(Op::of).flat_map(of).collect()
}

fn rbac(r: &Request, f: &mut Found) {
    // Of a patch only the answer has the whole object, and the client chooses its form: a table, or nothing but its metadata (Accept: application/json;as=Table;...:
    // handlers/response.go, doTransformObject). Then there is what the patch puts there, and what else the object has is not known
    let answer = map(r.answer);
    let whole = answer.contains_key("rules") || answer.contains_key("roleRef");
    let hidden = r.verb == "patch" && r.shown() && !whole;
    let b = if whole { answer } else { map(r.body) };
    let part = |name: &str| if whole { list(at(&b, name)) } else { put(r.body, name) };
    if hidden || r.absent() || level(r.body).is_none() {
        f.add("oversize");
    }
    f.what = r.name.clone();
    if r.resource.ends_with("roles") {
        f.add("role_changed");
        let g = grants(part("rules"));
        if g.contains("everything") {
            f.add("role_wildcard");
        }
        if ["escalate", "bind", "impersonate"].iter().any(|v| g.contains(v)) {
            f.add("role_escalate");
        }
        f.say("grants", &joined(g), 200);
        // `grants` names only some of the rights. By its labels a role gives what it has to others
        // (https://kubernetes.io/docs/reference/access-authn-authz/rbac/#aggregated-clusterroles)
        let (rules, meta) = (["rules", "aggregationRule"].map(|k| at(&b, k).map(|v| v.get())), map(at(&b, "metadata")));
        f.what += &format!(" {}", number((rules, at(&meta, "labels").map(|v| v.get()))));
    } else {
        f.add("binding_changed");
        let role = map(at(&b, "roleRef"));
        let name = string(at(&role, "name"));
        if name == "cluster-admin" {
            f.add("binding_admin");
        }
        let mut subjects = Vec::new();
        for s in part("subjects") {
            // a name alone: what a JSON patch puts at "/subjects/0/name"
            let (alone, s) = (string(Some(s)), map(Some(s)));
            let (kind, namespace, name) = (string(at(&s, "kind")), string(at(&s, "namespace")), string(at(&s, "name")) + &alone);
            if kind != "ServiceAccount" && EVERYONE.contains(&name.as_str()) {
                f.add("binding_everyone");
            }
            subjects.push(format!("{}:{}{}{}", kind, namespace, if namespace.is_empty() { "" } else { "/" }, name));
        }
        let (kind, subjects) = (string(at(&role, "kind")), joined(subjects));
        f.what += &format!(" {} {} {}", kind, name, subjects);
        if !name.is_empty() {
            f.say("role", &format!("{}/{}", kind, name), 260);
        }
        f.say("subjects", &subjects, 400);
    }
    // pkg/registry/rbac/validation/rule.go: the request was allowed, and what it wanted to give was not. Without a reason in the log it is told too: see Request::done
    if r.code == 403 && (r.message.contains("attempting to grant RBAC permissions not currently held") || r.message.is_empty() && r.decision == "allow") {
        f.add("escalation_refused");
    }
}

fn workload(r: &Request, f: &mut Found) {
    let mut p = Posture::of(r.body);
    if SYSTEM.contains(&r.namespace.as_str()) {
        p.signs.insert("system_namespace");
    }
    if r.absent() {
        p.unread();
    }
    f.what = format!("{:?} {:?} {:?} {:?}", p.signs, p.images, p.paths, p.caps);
    // the controllers take the commands over as they are. They change nothing in a pod that runs
    if r.resource != "pods" || r.verb != "patch" && r.sub.is_empty() {
        f.made = Some(format!("{} {}", f.what, p.run));
    }
    p.fields(f);
    let (power, image) = (!p.signs.is_empty(), !p.images.is_empty());
    f.signs = p.signs;
    match (r.resource.as_str(), r.sub.as_str()) {
        // "dynamic": ordinary containers for a pod that runs already (Kubernetes 1.38, alpha)
        ("pods", "ephemeralcontainers" | "dynamic") => {
            f.add("ephemeral_container");
            f.one = true;
        }
        // the plugin NodeRestriction lets a kubelet create nothing else (plugin/pkg/admission/noderestriction/admission.go)
        ("pods", _) if r.in_group("system:nodes") => {
            f.add("static_pod");
            f.what += &r.name;
        }
        // of a pod that runs hardly anything else can be changed, and the container starts again with it (pkg/apis/core/validation/validation.go, ValidatePodUpdate).
        // An update always has the image: a controller that changes something else would be told for each of its pods
        ("pods", _) if image && (r.verb == "patch" && r.code != 201 || r.verb == "update" && !r.user.starts_with("system:serviceaccount:")) => {
            f.add("image_changed");
            f.one = true;
        }
        ("jobs", _) => f.add("job"),
        ("cronjobs", _) => f.add("cronjob"),
        ("daemonsets", _) => f.add("daemonset"),
        _ => {}
    }
    // each of a hundred ordinary jobs has its own arguments
    if f.one {
        f.what += &format!(" {}", p.run);
    } else if power || !f.signs.is_empty() && !f.signs.contains("job") {
        f.each = p.run.to_string();
    }
}

/// What one identity was refused in ten minutes, or the kinds of objects that it listed.
#[derive(Default)]
struct Many {
    when: String,
    n: usize,
    distinct: HashSet<u64>,
}

/// What was told of one user in ten minutes: how much, of which sorts, and how much of each kind.
#[derive(Default)]
struct Burst {
    when: String,
    all: usize,
    sorts: HashSet<u64>,
    kinds: HashMap<u64, usize>,
}

#[derive(Default)]
struct Kube {
    told: Told,
    many: HashMap<u64, Many>,
    bursts: HashMap<u64, Burst>,
    /// the objects that an identity of the cluster did the same to on one day, NAMES of them
    names: HashMap<u64, (String, HashSet<u64>)>,
    /// sessions and watches that were told when they began
    begun: HashSet<u64>,
    /// patches whose end is still to come: when their begin was read, that line, and how many there are with this number
    asked: HashMap<u64, (Instant, String, u32)>,
    /// pods by the address that their token was used from first, and when it was used from there last
    pods: HashMap<u64, (IpAddr, i64)>,
    long: u64,
    broken: u64,
    /// a line was understood; and then one was not
    good: bool,
    torn: bool,
    held: u64,
}

/// The ten minutes of a request: "2026-01-31T12:3"
fn when<'a>(r: &'a Request) -> &'a str {
    r.received.get(..15).unwrap_or("")
}

/// A time as the server writes it, "2026-01-31T12:30:05.123456Z", in seconds since 1970: days_from_civil of https://howardhinnant.github.io/date_algorithms.html.
fn seconds(time: &str) -> i64 {
    let n = |from: usize, to: usize| time.get(from..to).and_then(|x| x.parse::<i64>().ok()).unwrap_or(0);
    let (month, day) = (n(5, 7), n(8, 10));
    let year = n(0, 4) - (month <= 2) as i64;
    let days = year * 365 + year / 4 - year / 100 + year / 400 + (153 * ((month + 9) % 12) + 2) / 5 + day - 719_469;
    days * 86400 + n(11, 13) * 3600 + n(14, 16) * 60 + n(17, 19)
}

/// The day or the ten minutes `was` are over: they were before `now`, or the clock of the server was wrong and `now` is more than a day before them. What ends now can
/// have begun some hours ago.
fn over(was: &str, now: &str) -> bool {
    was < now || seconds(was) - seconds(now) > 86400
}

/// The begin of a text of the client: Long has cut nothing of it.
fn short(s: &str) -> &[u8] {
    &s.as_bytes()[..s.len().min(SHORT)]
}

/// Both are in one network of 65536 addresses, or in one site of IPv6: a pod gets its new address from the addresses for pods (inferred: a cluster has one such
/// network, or one for each node).
fn near(a: IpAddr, b: IpAddr) -> bool {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => a.octets()[..2] == b.octets()[..2],
        (IpAddr::V6(a), IpAddr::V6(b)) => a.segments()[..3] == b.segments()[..3],
        _ => false,
    }
}

/// Makes room for one more: what is from another time goes first.
fn room<T>(all: &mut HashMap<u64, T>, who: u64, most: usize, now: impl Fn(&T) -> bool) {
    if all.len() >= most && !all.contains_key(&who) {
        all.retain(|_, x| now(x));
        if all.len() >= most {
            all.clear();
        }
    }
}

impl Kube {
    /// `whole`: the line as it was written; else what Long has left of it.
    fn line(&mut self, line: &[u8], whole: bool) -> Option<String> {
        if line.is_empty() {
            return None;
        }
        let line = readable(line);
        let Some(mut r) = Request::of(&line) else {
            // The server writes whole lines, and begins each in the same way. So somebody has put something in front of this one or has cut it, or the disk was full
            self.broken += 1;
            self.torn |= self.good;
            let inner = line.rmatch_indices(EVENT).map(|m| &line[m.0..]).filter(|l| l.len() < line.len()).take(TRIES).find(|l| Request::of(l).is_some()).map(String::from);
            return self.line(inner?.as_bytes(), whole);
        };
        self.good = true;
        self.long += !whole as u64;
        r.long = !whole;
        let id = number((short(&r.id), &r.received, &r.verb, short(&r.user), short(&r.uri)));
        let tell = match r.stage.as_str() {
            "RequestReceived" if r.verb == "patch" && r.by_content() => {
                // somebody is in hundreds of groups, or sends a long URI: of such a line is kept what is kept of one that is too long
                let big = |l: &str| l.len() > 2 * TEXT;
                let kept = if big(&line) { cut(&line) } else { line.to_string() };
                let (most, like) = (if big(&kept) { ASKED / 8 } else { ASKED }, self.asked.iter().filter(|a| big(&a.1 .1) == big(&kept)));
                let first = if like.clone().count() < most { None } else { like.min_by_key(|a| a.1 .0).map(|a| *a.0) };
                self.asked.entry(id).or_insert_with(|| (Instant::now(), kept, 0)).2 += 1;
                return self.without_end(first?);
            }
            "ResponseStarted" if r.lasts() => {
                if self.begun.len() >= PODS {
                    self.begun.clear();
                }
                self.begun.insert(id)
            }
            // a failed login is finished with this stage: there is no other one (authn_audit.go)
            "ResponseStarted" => r.code == 401,
            // of what lasts the end is new only when a policy leaves out the begin
            "ResponseComplete" | "Panic" => {
                if let Some(a) = self.asked.get_mut(&id) {
                    a.2 -= 1;
                    if a.2 == 0 {
                        self.asked.remove(&id);
                    }
                }
                !r.lasts() || !self.begun.remove(&id)
            }
            _ => false,
        };
        if tell { self.request(&r) } else { None }
    }

    fn without_end(&mut self, id: u64) -> Option<String> {
        let line = self.asked.remove(&id)?.1;
        self.request(&Request::of(&line)?)
    }

    /// Patches that began at least `wait` ago, and all that is in the log has been read.
    fn overdue(&mut self, wait: Duration) -> Vec<String> {
        let mut late: Vec<(Instant, u64)> = self.asked.iter().filter(|a| a.1 .0.elapsed() >= wait).map(|a| (a.1 .0, *a.0)).collect();
        late.sort();
        late.into_iter().filter_map(|a| self.without_end(a.1)).collect()
    }

    fn request(&mut self, r: &Request) -> Option<String> {
        let mut f = found(r);
        if r.stage == "RequestReceived" && r.writes() {
            f.add("not_logged");
        }
        // of a URI that is cut the command and the container can be missing
        if r.long && r.connects() && !f.signs.is_empty() {
            f.add("oversize");
        }
        if let Some((first, moved)) = self.elsewhere(r) {
            f.add("token_elsewhere");
            f.say("first_ip", &first.to_string(), 63);
            f.say("moved", if moved { "yes" } else { "" }, 3);
            f.what += &format!(" {} {} {}", r.pod_uid, r.ip, moved);
        }
        // Whoever has no login, or the token of a pod that is elsewhere: each object that he changes. Not of a portal that does everything in the name of its users
        f.one |= f.by_whom() && !r.looks() && r.acts.is_none();
        // What is only tried must not hide what is done afterwards. What is behind a proxy knows nothing of it, and a token is given out all the same
        // (pkg/registry/core/serviceaccount/storage/token.go does not look at it)
        if !r.reads() && !r.connects() && r.sub != "token" {
            f.say("dry_run", match r.dry() { Some(true) => "yes", None => "unknown", _ => "" }, 7);
            f.what += &format!(" {:?}", r.dry());
        }
        let mut tell = !f.signs.is_empty() && self.first(r, &mut f);
        if let Some((sign, count)) = self.count(r) {
            f.add(sign);
            f.numbers += &count;
            tell = true;
        }
        tell.then(|| record(r, &f))
    }

    /// The token of a pod, from another address than the first one: that address, and whether the pod has the new one from now on. A pod keeps its address as long as
    /// its node runs. When a node is started again without being drained, the same pod gets another one
    /// (https://kubernetes.io/docs/concepts/workloads/pods/pod-lifecycle/; pkg/kubelet/kuberuntime/kuberuntime_manager.go, SyncPod). So one near the old one takes its
    /// place when the old one was not used for MOVED. That is told too: somebody who waits so long wins nothing.
    /// A pod can have an address of each family, and uses one of them here: the service `kubernetes` has only one (pkg/controlplane/controller/kubernetesservice/controller.go,
    /// SingleStack).
    fn elsewhere(&mut self, r: &Request) -> Option<(IpAddr, bool)> {
        let ip: IpAddr = r.ip.parse().ok().filter(|_| !r.pod_uid.is_empty() && r.code != 401)?;
        let (pod, now) = (number(&r.pod_uid), seconds(&r.received));
        room(&mut self.pods, pod, PODS, |p| now - p.1 < MOVED);
        let known = self.pods.entry(pod).or_insert((ip, now));
        let (first, last) = *known;
        if first == ip {
            known.1 = last.max(now);
            return None;
        }
        let moved = now - last >= MOVED && near(first, ip);
        if moved {
            *known = (ip, now);
        }
        Some((first, moved))
    }

    /// An identity of the cluster did the same to NAMES other objects on this day.
    fn one_more(&mut self, r: &Request, f: &Found, same: u64, object: &str) -> bool {
        // the controllers of the cluster have their accounts there, and some of them may do everything
        let always = r.namespace == "kube-system" && (r.sub == "token" || f.signs.contains("token_stored"));
        if object.is_empty() || !r.by_turns() || always {
            return false;
        }
        let (day, object) = (r.received.get(..10).unwrap_or(""), number(object));
        room(&mut self.names, same, PODS, |x| !over(&x.0, day));
        let c = self.names.entry(same).or_default();
        if over(&c.0, day) {
            *c = (day.to_string(), HashSet::new());
        }
        if c.1.len() < NAMES {
            c.1.insert(object);
        }
        !c.1.contains(&object)
    }

    /// The same is told once a day: see the head of this file.
    fn first(&mut self, r: &Request, f: &mut Found) -> bool {
        let made = f.made.as_ref().map(|m| number(("made", &r.namespace, m)));
        // somebody has asked for this
        if r.maker() && made.map_or(false, |m| self.told.has(m)) {
            return false;
        }
        let (same, object) = same(r, f);
        // told within the day: it needs no room, neither here nor among the names
        let known = self.told.has((same, "", &object));
        // these signs come with every kind of object, also with one that does not exist: it must not make a new burst of each
        let on = if f.by_whom() { ("", "", "") } else { (r.group.as_str(), r.resource.as_str(), r.sub.as_str()) };
        // something cheap must not hide something heavy, and what one user of a portal does not what another one does
        let sort = number((&f.signs, f.does, r.done()));
        let (now, who, kind) = (when(r), number(&r.user), number((sort, r.net(), on, r.acts.as_ref().map(|a| &a.0))));
        // Each has up to a thousand numbers (some 50 KB): when there are many users, those who had little told until now begin anew
        room(&mut self.bursts, who, IDENTITIES / 4, |b| !over(&b.when, now) && b.all >= BURST);
        let b = self.bursts.entry(who).or_default();
        if over(&b.when, now) {
            *b = Burst { when: now.to_string(), ..Burst::default() };
        }
        if !known && (b.kinds.get(&kind).map_or(false, |n| *n >= BURST) || b.all >= BURSTS && b.sorts.contains(&sort)) {
            self.held += 1;
            return false;
        }
        // Not of what is held back: nobody has read of it, so what the controllers make of it is told
        if let Some(m) = made.filter(|_| r.done() == Some(true) && !r.maker()) {
            self.told.first(m);
        }
        if known {
            return false;
        }
        let more = self.one_more(r, f, same, &object);
        // that the others are not told is said on each day
        if !self.told.first(if more { (same, r.received.get(..10).unwrap_or(""), ">") } else { (same, "", object.as_str()) }) {
            return false;
        }
        let b = self.bursts.entry(who).or_default();
        let n = b.kinds.entry(kind).or_default();
        *n += 1;
        b.all += 1;
        b.sorts.insert(sort);
        // the last one that is told says so
        if b.all == BURSTS || *n == BURST {
            f.numbers += &format!(" burst={}", if b.all == BURSTS { BURSTS } else { BURST });
        }
        if more {
            f.numbers += &format!(" objects={}", NAMES + 1);
        }
        true
    }

    /// Counts what says something only when there is much of it: refused requests, and lists of one kind of object after the other. The sign and the numbers when
    /// it is much now, once a day for each identity and address; of refused ones once more when it is ten times as much.
    fn count(&mut self, r: &Request) -> Option<(&'static str, String)> {
        let sign = match r.code {
            401 | 403 if r.decision != "allow" => "refused",
            _ if r.verb == "list" && r.done() == Some(true) && !r.server() => "enumeration",
            _ => return None,
        };
        let refused = sign == "refused";
        // With --anonymous-auth=false a health check without a login is answered with 401 too, and the log has the same words for both ("Unauthorized"). It must not
        // use up what is told of those who try logins from there: each of these paths is counted by itself. That of the ConfigMap can be written in many ways ("%63luster-info")
        let public = match r.code == 401 && r.public() { true if r.resource.is_empty() => path_of(&r.uri), true => &r.name, _ => "" };
        let (when, who) = (when(r), number((sign, &r.user, r.acts.as_ref().map(|a| &a.0), r.place(), public)));
        // A name can be made up, by somebody who may act for others, and so can an address: the half that has done least goes first, and not who is about to be told
        let least = if self.many.len() >= IDENTITIES && !self.many.contains_key(&who) {
            let mut n: Vec<_> = self.many.values().filter(|x| x.when == when).map(|x| x.n).collect();
            n.sort_unstable();
            n.get(n.len() / 2).copied().unwrap_or(0)
        } else {
            0
        };
        room(&mut self.many, who, IDENTITIES, |x| x.when == when && x.n > least);
        let c = self.many.entry(who).or_default();
        if c.when != when {
            *c = Many { when: when.to_string(), ..Many::default() };
        }
        c.n += 1;
        if c.distinct.len() < if refused { REFUSED } else { KINDS } {
            let path = if r.resource.is_empty() { path_of(&r.uri) } else { "" };
            c.distinct.insert(if refused { number((&r.verb, &r.group, &r.resource, &r.sub, &r.namespace, &r.name, path)) } else { number((&r.group, &r.resource)) });
        }
        let kinds = c.distinct.len();
        let (much, count) = match (refused, r.code) {
            (false, _) => (kinds >= KINDS, format!(" kinds={}", kinds)),
            (_, 401) => (c.n >= FAILED, format!(" refused={} distinct={}", c.n, kinds)),
            _ => (kinds >= REFUSED, format!(" refused={} distinct={}", c.n, kinds)),
        };
        // the first record says little of how much it gets: one more whenever it is ten times as much
        let tens = if refused { (c.n / FAILED).max(1).ilog10() } else { 0 };
        (much && self.told.first((sign, who, tens))).then_some((sign, count))
    }
}

/// What a node may do for its own pods, and what the server asks itself: neither the object nor the namespace says more. The node authorizer has looked at it; it gives
/// no reason, and a role that allows more does (plugin/pkg/auth/authorizer/node/node_authorizer.go, plugin/pkg/auth/authorizer/rbac/rbac.go).
fn own(r: &Request, f: &Found) -> bool {
    let of_node = r.in_group("system:nodes") && r.of_cluster() && r.decision == "allow" && r.reason.is_empty();
    of_node && f.signs.len() == 1 && (f.signs.contains("secret_read") || f.signs.contains("token_request")) || r.server()
}

/// What "the same" is, see the head of this file: the number of everything but the object, and the object where it counts.
fn same(r: &Request, f: &Found) -> (u64, String) {
    let only = |s: &str| f.signs.len() == 1 && f.signs.contains(s);
    let who = (&f.signs, &r.user, r.place(), r.done());
    let verb = match r.verb.as_str() {
        // a session is a "create", or a "get" when it goes through a websocket
        _ if r.connects() && r.sub != "proxy" => "",
        // who wants to know what is new lists all of it first, and watches then
        _ if r.reads() => "read",
        v => v,
    };
    // each group of the API has names of its own: the network policies of Kubernetes, Calico and Antrea are called the same. Only the events are in two groups at once
    let group = if r.group == "events.k8s.io" { "" } else { r.group.as_str() };
    let all = match () {
        // every kubelet asks about the same few
        _ if only("kubelet_api") => number(("kubelet_api", &f.what)),
        _ if own(r, f) => number((who, group, &r.resource)),
        // a portal that asks everything in the name of its users; a pod with a new address, which reads what it always reads
        _ if only("impersonation") && r.looks() => number((who, verb, &f.what)),
        _ if only("token_elsewhere") && r.looks() => number((who, &f.what)),
        _ => {
            let (space, object) = object(r, f);
            return (number((who, verb, (group, &r.resource, &r.sub), space, &f.what)), object);
        }
    };
    (all, String::new())
}

/// The namespace, and the object: of a person always its name. An identity of the cluster does the same to many by turns: there the name counts only for what says most by it
/// (`one`), and so does what is another one each time (`each`).
fn object(r: &Request, f: &Found) -> (String, String) {
    let unread = f.unread || f.signs.iter().any(|s| matches!(*s, "oversize" | "not_logged"));
    let mut name = if f.one || unread || !r.by_turns() { r.name.clone() } else { String::new() };
    // nobody has looked at what is in it, so it is not the same as the last one. And a name that the server makes (generateName) is not in this log
    if unread || f.one && r.verb == "create" && r.name.is_empty() {
        name += &format!(" {}", r.received);
    }
    if !f.each.is_empty() {
        name += &format!(" {}", f.each);
    }
    // here a namespace is in itself; and each new one gets an account "default"
    if r.resource == "namespaces" || f.signs.contains("account_created") && r.name == "default" {
        return (String::new(), format!("{} {}", r.namespace, name));
    }
    (r.namespace.clone(), name)
}

/// One message for the kernel. What a client chooses can be long, and is twice as long where it has to be written in hex: then all of it is cut shorter.
fn record(r: &Request, f: &Found) -> String {
    let mut out = String::new();
    for half in 0..9 {
        out = written(r, f, half);
        if out.len() < RECORD {
            break;
        }
    }
    out
}

fn written(r: &Request, f: &Found, half: u32) -> String {
    let field = |key: &str, value: &str, max: usize| field(key, value, (max >> half).max(16));
    let decision = match (r.decision.as_str(), r.code) {
        ("allow", _) => " decision=allow",
        ("forbid", _) | ("", 401 | 403) => " decision=forbid",
        _ => "",
    };
    // the code alone would say that nothing was done
    let outcome = match r.done() {
        Some(true) if r.code >= 400 => "done",
        None if r.code >= 400 => "unknown",
        _ => "",
    };
    let (acts, as_groups) = r.acts.as_ref().map_or(Default::default(), |a| (a.0.clone(), joined(&a.1)));
    let mut out = format!("KUBE signs={}", joined(&f.signs));
    for (key, value, max) in [
        ("verb", r.verb.as_str(), 32),
        ("api_group", &r.group, 100),
        ("resource", &r.resource, 100),
        ("subresource", &r.sub, 63),
        ("namespace", &r.namespace, 63),
        ("object", &r.name, 253),
        ("path", if r.resource.is_empty() { path_of(&r.uri) } else { "" }, 200),
        ("user", &r.user, 256),
        ("groups", &joined(&r.groups), 256),
        ("as", &acts, 256),
        ("as_groups", &as_groups, 200),
        ("source_ip", &r.ip, 63),
        ("forwarded", &r.forwarded, 100),
    ] {
        out += &field(key, value, max);
    }
    out += &format!(" code={}{}{}", r.code, decision, field("outcome", outcome, 16));
    // `credential`: the number of the token that was used, and the pod that it was made for
    for (key, value, max) in [("audit_id", &r.id, 63), ("received", &r.received, 32), ("credential", &r.credential, 63), ("token_pod", &r.pod, 100), ("token_node", &r.node, 100)] {
        out += &field(key, value, max);
    }
    f.more.iter().for_each(|(key, value, max)| out += &field(key, value, *max));
    out + &f.numbers + &field("agent", &r.agent, 120)
}

/// Where the reading of a file stopped. The number of the device is left out: it can be another one after a restart of the host.
#[derive(Clone, Debug, PartialEq)]
struct Place {
    ino: u64,
    at: u64,
    /// when the file was written last: files that are younger have not been read
    time: i64,
    mark: String,
    /// which start of the host it was (random(4), boot_id)
    boot: String,
}

fn boot() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").map_or("-".into(), |b| b.trim().into())
}

/// The places of a log, the last one first.
fn keep(all: &mut Vec<Place>, p: Place) {
    if all.first() != Some(&p) {
        all.insert(0, p);
        all.truncate(PLACES);
    }
}

fn time_of(m: &std::fs::Metadata) -> i64 {
    m.mtime().saturating_mul(1_000_000_000).saturating_add(m.mtime_nsec())
}

/// The first of these files that was written after `time`, and is not `id`.
fn younger(files: &[PathBuf], time: i64, id: Option<(u64, u64)>) -> Option<&PathBuf> {
    files.iter().find(|f| std::fs::metadata(f).map_or(false, |m| time_of(&m) >= time && Some((m.dev(), m.ino())) != id))
}

fn begin(f: &File, n: u64) -> Option<String> {
    let mut b = vec![0u8; n as usize];
    f.read_exact_at(&mut b, 0).ok()?;
    Some(sha256_hex(&b))
}

/// The first bytes of a file and the last ones before `at`: as long as nothing was taken out of a log, they stay as they are. The length alone does not say that: the API server
/// does not append to a log that it has made itself (lumberjack.go, openNew: no O_APPEND), so when somebody empties the file it goes on where it was, and the file is as long
/// as before, with zero bytes in front.
fn mark(f: &File, at: u64) -> Option<String> {
    let n = at.min(HEAD) as usize;
    let mut b = vec![0u8; 2 * n];
    f.read_exact_at(&mut b[..n], 0).ok()?;
    f.read_exact_at(&mut b[n..], at - n as u64).ok()?;
    Some(sha256_hex(&b))
}

/// The files that the API server has renamed, the oldest first: audit.log is audit-2026-01-31T12-34-56.789.log then. `packed`: with ".gz", those that it has packed
/// afterwards (--audit-log-compress).
fn rotated(path: &Path, packed: &str) -> Vec<PathBuf> {
    let (Some(dir), Some(stem)) = (path.parent(), path.file_stem()) else { return Vec::new() };
    let (stem, ext) = (format!("{}-", stem.to_string_lossy()), path.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default() + packed);
    let is_time = |t: &str| t.len() == "2006-01-02T15-04-05.000".len() && t.starts_with(|c: char| c.is_ascii_digit());
    let is = |n: &String| n.strip_prefix(&stem).and_then(|n| n.strip_suffix(&ext)).map_or(false, is_time);
    let files = std::fs::read_dir(dir).into_iter().flatten().flatten();
    let mut names: Vec<String> = files.map(|e| e.file_name().to_string_lossy().into_owned()).filter(is).collect();
    names.sort_unstable();
    names.into_iter().map(|n| dir.join(n)).collect()
}

/// One log that is followed.
struct Log {
    path: PathBuf,
    file: File,
    id: (u64, u64),
    /// how far the file was read
    pos: u64,
    /// where the line begins that is not finished, and what there is of it
    from: u64,
    begun: Vec<u8>,
    /// what stands before that line, when it was read
    mark: Option<String>,
    long: Option<Long>,
    /// the rest of the line that is read is not wanted
    skip: bool,
    server: Server,
    /// it was told that the file has another name, and the server writes into it all the same
    moved: bool,
    /// zero bytes in front of a line
    hole: bool,
    /// seconds without a file of this name
    gone: u32,
    before: Vec<Before>,
    seen: Vec<Seen>,
    fled: Fled,
}

/// A file that was left, since when nothing was added to it, and whether it was told that something was
type Before = (Log, Instant, bool);

/// A file that was read to its end, by its first bytes (so many, and their hash): when a file is deleted, another one can get its number
type Seen = ((u64, u64), u64, String);

/// What the last look at a file has brought.
struct News {
    /// somebody has touched what was in it
    cut: bool,
    some: bool,
    end: bool,
    /// it can be seen where the server goes on in it
    known: bool,
}

impl Log {
    fn new(path: &Path, file: File, pos: u64) -> Option<Log> {
        let m = file.metadata().ok()?;
        let mark = mark(&file, pos);
        Some(Log { path: path.into(), file, id: (m.dev(), m.ino()), pos, from: pos, begun: Vec::new(), mark, long: None, skip: false, server: Server::default(), moved: false, hole: false,
                   gone: 0, before: Vec::new(), seen: Vec::new(), fled: Fled::default() })
    }

    /// Goes on at the first one of these places that is still there; without any at the end (`end`) or at the begin. And what it was.
    fn open(path: &Path, places: &[Place], end: bool) -> Option<(Log, &'static str)> {
        let live = open_file(path)?;
        let Some(p) = places.first() else {
            let size = if end { live.metadata().ok()?.len() } else { 0 };
            let mut l = Log::new(path, live, size)?;
            // in the middle of a line: that one is not ours
            l.skip = size > 0 && { let mut last = [0]; l.file.read_exact_at(&mut last, size - 1).ok()?; last != [b'\n'] };
            return Some((l, if end { "end" } else { "begin" }));
        };
        let is = |f: &File, p: &Place| f.metadata().map_or(false, |m| m.ino() == p.ino && m.len() >= p.at) && mark(f, p.at).as_ref() == Some(&p.mark);
        // the live one was opened first: when it gets another name now, it is not missed
        let old = rotated(path, "");
        let files: Vec<File> = old.iter().filter_map(|f| open_file(f)).chain(live.try_clone()).collect();
        if let Some((n, f)) = places.iter().enumerate().find_map(|(n, p)| Some((n, files.iter().find(|f| is(f, p))?.try_clone().ok()?))) {
            let mut l = Log::new(path, f, places[n].at)?;
            // the file is there, and its end is not what it was: when the host was not started again since then, somebody did that
            l.hole = n > 0 && places[n].ino == p.ino && p.boot == boot();
            return Some((l, if n == 0 { "saved" } else { "earlier" }));
        }
        // it was removed or packed: what came after it can still be here
        let next = younger(&old, p.time, None).and_then(|f| open_file(f)).unwrap_or(live);
        Some((Log::new(path, next, 0)?, "lost"))
    }

    fn place(&self) -> Option<Place> {
        // somebody who does not append can go on in front of what was read
        let at = self.server.low().map_or(self.from, |l| l.min(self.from));
        Some(Place { ino: self.id.1, at, time: time_of(&self.file.metadata().ok()?), mark: mark(&self.file, at)?, boot: boot() })
    }

    /// Goes on at another place.
    fn go(&mut self, to: u64) {
        (self.pos, self.from, self.skip, self.long) = (to, to, false, None);
        self.begun.clear();
    }

    /// A line that is not finished, and never will be: what stands behind it was read already.
    fn finish(&mut self, each: &mut dyn FnMut(&[u8], bool)) {
        match self.long.take() {
            _ if self.skip => {}
            Some(l) => each(&l.out, false),
            None if self.begun.is_empty() => {}
            None => each(&self.begun, true),
        }
        self.go(self.pos);
    }

    fn take(&mut self, part: &[u8]) {
        // What the server has left out: see mark(). When somebody has looked before it went on, that was told
        let hole = if self.begun.is_empty() && self.long.is_none() { part.iter().take_while(|c| **c == 0).count() } else { 0 };
        self.hole |= hole > 0 && self.server.hole(self.from);
        let part = &part[hole..];
        match &mut self.long {
            _ if self.skip => {}
            Some(l) => l.feed(part),
            None => {
                self.begun.extend_from_slice(part);
                if self.begun.len() > LONGEST {
                    let mut l = Long::default();
                    l.feed(&self.begun);
                    (self.long, self.begun) = (Some(l), Vec::new());
                }
            }
        }
    }

    /// To the end of the file or to `most`, but not longer than TURN after `began`. Whether there was something, and whether this is the end.
    fn read(&mut self, most: u64, began: Instant, each: &mut dyn FnMut(&[u8], bool)) -> (bool, bool) {
        let (mut chunk, mut some) = (vec![0u8; CHUNK], false);
        loop {
            let n = self.file.read_at(&mut chunk[..most.saturating_sub(self.pos).min(CHUNK as u64) as usize], self.pos).unwrap_or(0);
            if n == 0 {
                return (some, true);
            }
            some = true;
            let mut rest = &chunk[..n];
            // a hole. In a line there is never such a byte: the one that has begun is none any more
            if rest.iter().all(|c| *c == 0) {
                self.take(&[0]);
                self.pos = behind_hole(&self.file, self.pos + n as u64).min(most);
                if ending() || began.elapsed() >= TURN {
                    return (some, false);
                }
                continue;
            }
            while let Some(i) = memchr::memchr(b'\n', rest) {
                self.take(&rest[..i]);
                match self.long.take() {
                    _ if self.skip => {}
                    Some(l) => each(&l.out, false),
                    None => each(&self.begun, true),
                }
                self.skip = false;
                self.begun.clear();
                rest = &rest[i + 1..];
                self.from = self.pos + (n - rest.len()) as u64;
                // each() waits when there is much to tell
                if ending() || began.elapsed() >= TURN {
                    self.pos = self.from;
                    return (some, false);
                }
            }
            self.take(rest);
            if self.begun.is_empty() {
                self.begun.shrink_to(CHUNK);
            }
            self.pos += n as u64;
            if ending() || began.elapsed() >= TURN {
                return (some, false);
            }
        }
    }

    /// Reads what is new in this file, by whomever. `named`: it still has the name of the log.
    fn news(&mut self, named: bool, each: &mut dyn FnMut(&[u8], bool)) -> News {
        // was it emptied, or something cut out?
        let other = self.mark.is_some() && mark(&self.file, self.from) != self.mark;
        let l = self.server.look(&self.file, self.id, named, Far { pos: self.pos, line: self.from, other });
        let mut n = News { cut: l.cut, some: false, end: true, known: l.known };
        if let Some(to) = self.server.next().filter(|to| l.again || *to != self.from) {
            self.go(to);
        }
        let (from, before, began) = (self.from, if l.parts.is_empty() { None } else { mark(&self.file, self.from) }, Instant::now());
        for p in l.parts {
            if p.from != self.from {
                self.go(p.from);
            }
            let (some, end) = self.read(p.to, began, each);
            if end && p.ends && self.pos == p.to {
                self.finish(each);
            }
            self.server.read(p.from, self.from);
            (n.some, n.end) = (n.some | some, end);
            if !end {
                break;
            }
        }
        // ... and not while it was read
        self.mark = if before.is_some() && mark(&self.file, from) != before {
            n.end = false;
            before
        } else {
            mark(&self.file, self.from)
        };
        n.cut |= std::mem::take(&mut self.hole);
        n
    }

    /// The server closes a file before it gives it another name (lumberjack.go, rotate and openNew), so nothing can be added to one that was left. Where something is, somebody
    /// else has renamed it, or put another in its place, and the server goes on writing into it: it is read on. A sign the first time; and whether there is more to read.
    fn earlier(&mut self, each: &mut dyn FnMut(&[u8], bool)) -> (Option<&'static str>, bool) {
        let (mut sign, mut more) = (None, false);
        for (log, since, told) in &mut self.before {
            let n = log.news(false, each);
            more |= !n.end;
            if n.some {
                *since = Instant::now();
            }
            let new = n.some && !std::mem::replace(told, true);
            sign = sign.or(new.then_some("audit_log_gone")).or(n.cut.then_some("audit_log_cut"));
        }
        self.before.retain(|b| b.1.elapsed() < Duration::from_secs(LEFT.into()) || b.0.server.writes(b.0.id));
        // only what has no name any more takes room on the disk
        let nameless = |b: &Before| b.0.file.metadata().map_or(true, |m| m.nlink() == 0);
        while self.before.iter().filter(|b| nameless(b)).count() > KEPT {
            self.let_go(&nameless);
        }
        (sign, more)
    }

    /// One of the files before this one is not looked at any more. One that somebody still writes to is kept as long as there are others.
    fn let_go(&mut self, which: &dyn Fn(&Before) -> bool) {
        let idle = |b: &Before| which(b) && !b.0.server.writes(b.0.id);
        let first = |of: &dyn Fn(&Before) -> bool| self.before.iter().position(|b| of(b));
        let i = first(&|b| idle(b) && !b.2).or_else(|| first(&idle)).or_else(|| first(which));
        let mut gone = i.map(|i| self.before.remove(i).0);
        self.fled.closed(gone.iter_mut().flat_map(|l| l.server.gone()).collect());
        self.seen.extend(gone.and_then(|l| l.seen()));
    }

    /// Whether this is the file that is read, or one that was read already.
    fn knows(&self, f: &File) -> bool {
        let is = f.metadata().map(|m| ((m.dev(), m.ino()), m.len())).unwrap_or_default();
        is.0 == self.id || self.seen.iter().any(|s| s.0 == is.0 && (s.1 > 0 || is.1 == 0) && begin(f, s.1).as_ref() == Some(&s.2))
    }

    /// Whether a new file of the server has another name than that of the log: see Fled.
    fn astray(&mut self) -> bool {
        self.fled.closed(self.before.iter_mut().flat_map(|b| b.0.server.gone()).chain(self.server.gone()).collect());
        let all = self.fled.find(|pid| self.server.has(pid) || self.before.iter().any(|b| b.0.server.has(pid)), EVENT.as_bytes());
        if all.is_empty() {
            return false;
        }
        // those with a name of the log are read in their turn
        let named: Vec<_> = rotated(&self.path, "").iter().chain([&self.path]).filter_map(id_of).collect();
        let new = |f: &File| {
            let id = f.metadata().map(|m| (m.dev(), m.ino())).unwrap_or_default();
            !named.contains(&id) && !self.before.iter().any(|b| b.0.id == id) && !self.knows(f)
        };
        // the tests are one process
        let ours = |name: &Path| !cfg!(test) || name.parent() == self.path.parent();
        let all = all.into_iter().filter(|x| ours(&x.0) && new(&x.1));
        let new: Vec<Before> = all.filter_map(|x| Log::new(&self.path, x.1, 0)).map(|l| (l, Instant::now(), true)).collect();
        let some = !new.is_empty();
        self.before.extend(new);
        some
    }

    /// Its first bytes.
    fn seen(&self) -> Option<Seen> {
        let n = self.pos.min(HEAD);
        Some((self.id, n, begin(&self.file, n)?))
    }

    /// The file that comes after this one, from its begin; and whether the server is so far ahead that it can delete files before they are read (--audit-log-maxbackup).
    fn next(&self) -> Option<(File, bool)> {
        let m = self.file.metadata().ok()?;
        let old = rotated(&self.path, "");
        // by the last one of its names, for somebody can have given it another one. Without any it was removed while it was read
        let here = old.iter().rposition(|f| id_of(f) == Some(self.id));
        let after = |f: &PathBuf| here.is_some() || std::fs::metadata(f).map_or(false, |x| time_of(&x) >= time_of(&m));
        // neither what is no file nor a second name of one that was read already
        let mut rest = old.iter().skip(here.map_or(0, |i| i + 1)).filter(|f| after(f)).filter_map(|f| open_file(f)).filter(|f| !self.knows(f));
        let next = rest.next();
        // What is packed cannot be read here. The name says when the file was full, in UTC (lumberjack.go, backupName): this one after its last line, and all that came after it
        let stem = self.path.file_stem().map_or(0, |s| s.len() + 1);
        let full = |f: &PathBuf| f.file_name().and_then(|n| n.to_str()).and_then(|n| n.get(stem..)).map_or(0, seconds);
        let packed = rotated(&self.path, ".gz").iter().filter(|f| full(f) + 1 >= m.mtime()).count();
        let late = match here {
            // this one can be packed just now
            Some(i) => rest.next().is_some() || packed > Path::new(&format!("{}.gz", old[i].display())).exists() as usize,
            // It was deleted: because it is packed, or because it was one too many. Or it only has another name, or was missed already. Where the server keeps one old
            // file and packs it (--audit-log-maxbackup=1 --audit-log-compress), that one can be a later one, and nothing says so
            None => m.nlink() == 0 && packed != 1 && self.gone < GONE,
        };
        // the server is still in one of those before this one: these are not its own
        let away = self.before.iter().any(|b| b.0.server.writes(b.0.id));
        Some((next.or_else(|| open_file(&self.path))?, late && !away))
    }

    /// Reads what is new, or goes on to the file that came after this one. A sign when somebody has touched the log, or the server is too fast; and whether
    /// there is more to read.
    fn step(&mut self, each: &mut dyn FnMut(&[u8], bool)) -> (Option<&'static str>, bool) {
        let (before, more) = self.earlier(each);
        // looked at first: when the name belongs to another file already, the server has closed this one, and all of it is read now
        let live = id_of(&self.path);
        let n = self.news(live == Some(self.id), each);
        // hardly a server fills so many in that time; and when it is seen in this one, nothing comes to those any more
        let many = self.before.len() > MANY;
        if many {
            self.let_go(&|_| true);
        }
        let gone = many && !n.known && live == Some(self.id);
        let sign = n.cut.then_some("audit_log_cut").or(before).or(gone.then_some("audit_log_gone"));
        if !n.end {
            return (sign, true);
        }
        if live.map_or(true, |id| id == self.id) && self.astray() {
            return (sign.or(Some("audit_log_gone")), true);
        }
        if live == Some(self.id) {
            self.gone = 0;
            return (sign, more);
        }
        // the server closes a file before it gives it another name, and this one it has not closed
        let writes = self.server.writes(self.id);
        if live.is_none() && writes {
            self.gone = 0;
            return (sign.or((!std::mem::replace(&mut self.moved, true)).then_some("audit_log_gone")), more);
        }
        if live.is_some() {
            // what has the name now can also be no file: a link to /dev/null
            if let Some((file, late)) = self.next() {
                let id = file.metadata().map(|m| (m.dev(), m.ino())).ok();
                // somebody has given it its name back
                let was = self.before.iter().position(|b| Some(b.0.id) == id);
                if let Some(l) = was.map(|i| self.before.remove(i).0).or_else(|| Log::new(&self.path, file, 0)) {
                    let mut last = std::mem::replace(self, l);
                    (self.before, self.seen, self.fled) = (std::mem::take(&mut last.before), std::mem::take(&mut last.seen), std::mem::take(&mut last.fled));
                    self.seen.extend(last.seen());
                    self.seen.drain(..self.seen.len().saturating_sub(READ));
                    // it goes on there, and is read there: it was told, unless that was told of this file already
                    let new = writes && !last.moved;
                    self.before.push((last, Instant::now(), writes));
                    return (sign.or(new.then_some("audit_log_gone")).or(late.then_some("audit_log_late")), true);
                }
            }
        }
        // the server may still write into the file without a name
        self.gone = if n.some && self.gone > GONE { GONE + 1 } else { self.gone + 1 };
        (sign.or((self.gone == GONE).then_some("audit_log_gone")), more)
    }
}

type Places = BTreeMap<PathBuf, Vec<Place>>;

fn load(file: &Path) -> Places {
    let place = |l: &str| {
        let mut w = l.splitn(6, ' ');
        let (ino, at, time, mark, boot, path) = (w.next()?.parse().ok()?, w.next()?.parse().ok()?, w.next()?.parse().ok()?, w.next()?.to_string(), w.next()?.to_string(), w.next()?);
        Some((PathBuf::from(path), Place { ino, at, time, mark, boot }))
    };
    let (mut all, mut text) = (Places::new(), String::new());
    let _ = open_file(file).map(|mut f| f.read_to_string(&mut text));
    text.lines().filter_map(place).for_each(|(path, p)| all.entry(path).or_default().push(p));
    all
}

/// The new file takes the place of the old one when it is written: there is never half a one.
fn save(file: &Path, places: &Places) -> std::io::Result<()> {
    let new = file.with_extension("new");
    // half a one of the last time, or something that somebody has put there: a link, or a pipe that nobody reads
    let _ = std::fs::remove_file(&new);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new)?;
    for (path, p) in places.iter().flat_map(|(path, all)| all.iter().map(move |p| (path, p))) {
        writeln!(f, "{} {} {} {} {} {}", p.ino, p.at, p.time, p.mark, p.boot, path.display())?;
    }
    f.sync_all()?;
    std::fs::rename(&new, file)
}

/// The log is the queue: what is too much for this second waits there and is not dropped by report().
#[derive(Default)]
struct Pace {
    sec: u64,
    n: u32,
}

impl Pace {
    fn tell(&mut self, record: &str) {
        let now = now_s();
        if self.sec == now as u64 && self.n >= PER_SEC {
            sleep_s(1.0 - now.fract());
        }
        let sec = now_s() as u64;
        if self.sec != sec {
            *self = Pace { sec, n: 0 };
        }
        self.n += 1;
        report(record);
    }
}

fn shown(path: &Path) -> String {
    text(path.as_os_str().as_encoded_bytes())
}

/// What shows that this host has an API server.
fn server() -> Option<&'static str> {
    SERVERS.iter().copied().find(|s| Path::new(s).exists() && !(s.contains("microk8s") && Path::new(WORKER).exists()))
}

/// Looks for the logs that are not followed yet, and says so when an API server has none.
fn look(paths: &[PathBuf], known: &Places, first: bool, logs: &mut Vec<Log>, told: &mut Told) {
    for p in paths {
        if logs.iter().any(|l| l.path == *p) {
            continue;
        }
        // a log that comes later is read from its begin
        if let Some((l, from)) = Log::open(p, known.get(p).map_or(&[], |all| &all[..]), first) {
            emit(&format!("{} kube audit={} from={}", if ["lost", "earlier"].contains(&from) { "WARN" } else { "INFO" }, shown(p), from));
            logs.push(l);
        }
    }
    let server = server();
    if logs.is_empty() && (paths.len() == 1 || server.is_some()) && told.first("off") {
        if let [file] = paths {
            emit(&format!("WARN kube audit={} is not there (or no file): nothing is told of the API server until it is", shown(file)));
        } else if let Some(s) = server {
            emit(&format!("WARN kube audit is off: {} is here, and no log of its API server where one is looked for", s));
        }
    }
}

fn follow(paths: Vec<PathBuf>, state: PathBuf, stops: impl Fn() -> bool) {
    let (mut kube, mut pace, mut told, mut late) = (Kube::default(), Pace::default(), Told::default(), auditd_modular::told::Told::default());
    let mut known = load(&state);
    let mut logs: Vec<Log> = Vec::new();
    let (mut looked, mut saved) = (None::<Instant>, Instant::now());
    loop {
        if looked.map_or(true, |t| t.elapsed() >= LOOK) {
            look(&paths, &known, looked.is_none(), &mut logs, &mut told);
            looked = Some(Instant::now());
            let (long, held, broken) = (std::mem::take(&mut kube.long), std::mem::take(&mut kube.held), kube.broken);
            if long + held > 0 || broken > 0 && told.first("broken") {
                emit(&format!("WARN kube audit lines too_long={} not_understood={} held_back={}", long, broken, held));
                kube.broken = 0;
            }
        }
        let mut more = false;
        for l in &mut logs {
            let (sign, rest) = l.step(&mut |line, whole| if let Some(r) = kube.line(line, whole) { pace.tell(&r) });
            more |= rest;
            let torn = std::mem::take(&mut kube.torn) && late.first(("torn", &l.path), MINUTE);
            let sign = sign.or(torn.then_some("audit_log_cut"));
            if let Some(s) = sign.filter(|s| *s != "audit_log_late" || late.first(&l.path, LATE)) {
                pace.tell(&format!("KUBE signs={} file={}", s, shown(&l.path)));
            }
        }
        let stop = stops();
        if stop {
            // After the place that is saved now nobody reads the begin of these again. At once, for this program does not wait long
            kube.overdue(Duration::ZERO).iter().for_each(|r| { report(r); });
        } else if !more {
            kube.overdue(WAIT).iter().for_each(|r| pace.tell(r));
        }
        for l in logs.iter().filter(|l| l.gone >= LEFT) {
            known.remove(&l.path);
        }
        logs.retain(|l| l.gone < LEFT);
        if stop || saved.elapsed() >= SAVE {
            saved = Instant::now();
            let mut now = known.clone();
            logs.iter().filter_map(|l| Some((&l.path, l.place()?))).for_each(|(path, p)| keep(now.entry(path.clone()).or_default(), p));
            if now != known {
                known = now;
                if let Err(e) = save(&state, &known) {
                    if told.first("state") {
                        emit(&format!("WARN kube audit: the place in the log is not kept in {}: {}", state.display(), text(e.to_string().as_bytes())));
                    }
                }
            }
        }
        if stop {
            return;
        }
        // a signal ends it at once, and nobody else reads this descriptor
        let mut p = libc::pollfd { fd: signal_fd().unwrap_or(-1), events: libc::POLLIN, revents: 0 };
        unsafe { libc::poll(&mut p, 1, if more { 0 } else { 1000 }) };
    }
}

/// The program ends; and the log is still read
static ENDING: AtomicBool = AtomicBool::new(false);
static READS: AtomicBool = AtomicBool::new(false);

fn ending() -> bool {
    stop_signal() != 0 || ENDING.load(Ordering::Acquire)
}

/// The program ends, by a signal or to start anew: what waits is told and the place in the log saved, in three seconds at most. Pace can sleep for one of them.
pub(crate) fn stop() {
    ENDING.store(true, Ordering::Release);
    (0..150).take_while(|_| READS.load(Ordering::Acquire)).for_each(|_| std::thread::sleep(Duration::from_millis(20)));
}

/// Follows the audit log of the API server: 1, or 0 when there is none (it is looked for all the same). `which`: auto, off, or the file.
pub(crate) fn start(which: &str) -> usize {
    if which == "off" {
        return 0;
    }
    let paths: Vec<PathBuf> = if which == "auto" { LOGS.iter().map(PathBuf::from).collect() } else { vec![which.into()] };
    let here = which != "auto" || server().is_some() || LOGS.iter().any(|p| Path::new(p).exists());
    READS.store(true, Ordering::Release);
    std::thread::spawn(move || {
        // the directory of the unit (StateDirectory=, systemd.exec(5)): a second watcher, as in the tests, has its own
        let dir = std::env::var("STATE_DIRECTORY").ok().filter(|d| d.starts_with('/') && !d.contains(':'));
        follow(paths, dir.map_or_else(|| STATE.into(), |d| PathBuf::from(d + "/kube")), ending);
        READS.store(false, Ordering::Release);
    });
    here as usize
}

#[cfg(test)]
#[path = "kube_tests.rs"]
mod more_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// Real lines from the tests of Falco, https://github.com/falcosecurity/falco/tree/0.33.1/test/trace_files/k8s_audit (create_nginx_pod_privileged.json,
    /// attach_cluster_admin_role.json, exec_pod.json), without what is of no use here and with other addresses.
    const POD: &str = r#"{"kind":"Event","apiVersion":"audit.k8s.io/v1beta1","level":"RequestResponse","auditID":"a362d22b-db3c-4590-9505-23782f12925f","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/default/pods","verb":"create","user":{"username":"system:serviceaccount:kube-system:replicaset-controller","uid":"8d5e1349-d30f-11e8-96d9-080027728ac4","groups":["system:serviceaccounts","system:serviceaccounts:kube-system","system:authenticated"]},"sourceIPs":["::1"],"objectRef":{"resource":"pods","namespace":"default","apiVersion":"v1"},"responseStatus":{"metadata":{},"code":201},"requestObject":{"kind":"Pod","apiVersion":"v1","metadata":{"generateName":"nginx-deployment-5cdcc99dbf-","creationTimestamp":null,"labels":{"app":"nginx","pod-template-hash":"1787755869"}},"spec":{"containers":[{"name":"nginx","image":"nginx","resources":{},"terminationMessagePath":"/dev/termination-log","securityContext":{"privileged":true}}],"restartPolicy":"Always","securityContext":{},"schedulerName":"default-scheduler"},"status":{}},"requestReceivedTimestamp":"2018-10-25T14:09:12.572676Z","stageTimestamp":"2018-10-25T14:09:12.581541Z","annotations":{"authorization.k8s.io/decision":"allow","authorization.k8s.io/reason":"RBAC: allowed by ClusterRoleBinding \"system:controller:replicaset-controller\" of ClusterRole \"system:controller:replicaset-controller\" to ServiceAccount \"replicaset-controller/kube-system\""}}"#;
    const ADMIN: &str = r#"{"annotations":{"authorization.k8s.io/decision":"allow","authorization.k8s.io/reason":""},"auditID":"c97244c7-4aec-4714-946a-8204d00ecdca","kind":"Event","level":"RequestResponse","objectRef":{"apiGroup":"rbac.authorization.k8s.io","apiVersion":"v1","name":"some-reader-binding","resource":"clusterrolebindings"},"requestObject":{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"some-reader-binding"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"cluster-admin"},"subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"User","name":"minikube"}]},"requestReceivedTimestamp":"2018-10-26T14:26:34.238974Z","requestURI":"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings","responseStatus":{"code":201,"metadata":{}},"sourceIPs":["192.0.2.1"],"stage":"ResponseComplete","user":{"groups":["system:masters","system:authenticated"],"username":"minikube-user"},"verb":"create"}"#;
    const EXEC: &str = r#"{"annotations":{"authorization.k8s.io/decision":"allow","authorization.k8s.io/reason":""},"auditID":"ca1ed9f4-7bf4-4c85-81a8-1b11253d1ba6","kind":"Event","level":"Request","objectRef":{"apiVersion":"v1","name":"nginx-deployment-7998647bdf-phvq7","namespace":"default","resource":"pods","subresource":"exec"},"requestReceivedTimestamp":"2018-10-26T13:38:34.867116Z","requestURI":"/api/v1/namespaces/default/pods/nginx-deployment-7998647bdf-phvq7/exec?command=bash&container=nginx1&container=nginx1&stdin=true&stdout=true&tty=true","responseStatus":{"code":101,"metadata":{}},"sourceIPs":["192.0.2.1"],"stage":"ResponseStarted","user":{"groups":["system:masters","system:authenticated"],"username":"minikube-user"},"verb":"create"}"#;
    const DEPLOYER: &str = "system:serviceaccount:argocd:argocd-application-controller";

    /// A line as the server writes it: user, address, verb, "group/resource/subresource", "namespace/name", code, and the body.
    fn line(user: &str, ip: &str, verb: &str, what: &str, on: &str, code: i64, body: &str) -> String {
        let (w, o): (Vec<&str>, Vec<&str>) = (what.split('/').collect(), on.split('/').collect());
        let groups = if user.starts_with("system:serviceaccount:") { r#""system:serviceaccounts","system:authenticated""# } else if user.starts_with("system:node:") { r#""system:nodes","system:authenticated""# } else { r#""system:authenticated""# };
        let decision = if code == 403 { "forbid" } else { "allow" };
        let body = if body.is_empty() { String::new() } else { format!(r#""requestObject":{},"#, body) };
        format!(r#"{{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Request","auditID":"x","stage":"ResponseComplete","requestURI":"/x","verb":"{}","user":{{"username":"{}","groups":[{}]}},"sourceIPs":["{}"],"userAgent":"kubectl/v1.38.0","objectRef":{{"resource":"{}","namespace":"{}","name":"{}","apiGroup":"{}","subresource":"{}"}},"responseStatus":{{"metadata":{{}},"code":{}}},{}"requestReceivedTimestamp":"2026-01-31T12:34:56.000000Z","annotations":{{"authorization.k8s.io/decision":"{}"}}}}"#,
                verb, user, groups, ip, w[1], o[0], o[1], w[0], w[2], code, body, decision)
    }

    fn told(k: &mut Kube, l: &str) -> String {
        k.line(l.as_bytes(), true).unwrap_or_default()
    }

    fn signs(l: &str) -> String {
        told(&mut Kube::default(), l).split(' ').nth(1).unwrap_or("").trim_start_matches("signs=").to_string()
    }

    #[test]
    fn lines_of_a_server() {
        let mut k = Kube::default();
        assert_eq!(told(&mut k, POD), "KUBE signs=privileged verb=\"create\" resource=\"pods\" namespace=\"default\" user=\"system:serviceaccount:kube-system:replicaset-controller\" \
            groups=\"system:serviceaccounts,system:serviceaccounts:kube-system,system:authenticated\" source_ip=\"::1\" code=201 decision=allow audit_id=\"a362d22b-db3c-4590-9505-23782f12925f\" \
            received=\"2018-10-25T14:09:12.572676Z\" images=\"nginx\"");
        let r = told(&mut k, ADMIN);
        assert!(r.starts_with("KUBE signs=binding_admin,binding_changed verb=\"create\"") && r.ends_with(" role=\"ClusterRole/cluster-admin\" subjects=\"User:minikube\""), "{}", r);
        // a session: when it begins, not when it ends; at its end when a policy leaves out the begin
        let ls = |stage: &str| EXEC.replace("ResponseStarted", stage).replace("command=bash", "command=sh&command=-c&command=id%3B+ls");
        let is = |r: String| assert!(r.contains("signs=exec ") && r.contains(" code=101 ") && r.ends_with(&format!(" to=\"nginx1\" command={}", text(b"sh -c id; ls"))), "{}", r);
        assert_eq!(told(&mut k, &ls("RequestReceived")), "");
        is(told(&mut k, &ls("ResponseStarted")));
        assert_eq!((told(&mut k, &ls("ResponseComplete")), k.begun.len()), (String::new(), 0));
        is(told(&mut Kube::default(), &ls("ResponseComplete")));
        assert_eq!((told(&mut k, "{\"kind\":\"Event\"}"), told(&mut k, "2018 AUDIT: id=\"x\""), k.broken), (String::new(), String::new(), 1));
    }

    #[test]
    fn what_a_workload_may_do() {
        let of = |body: &str| signs(&line("jane", "192.0.2.1", "create", "apps/deployments/", "shop/web", 201, body));
        let spec = |s: &str| of(&format!(r#"{{"metadata":{{"annotations":{{"privileged":"true"}}}},"spec":{{"template":{{"spec":{}}}}}}}"#, s));
        assert_eq!(spec(r#"{"containers":[{"image":"a","securityContext":{"privileged":false,"capabilities":{"add":["NET_BIND_SERVICE"],"drop":["ALL"]}}}],"hostNetwork":false,"volumes":[{"hostPath":{"path":"/etc/localtime"}}]}"#), "");
        assert_eq!(spec(r#"{"hostPID":true,"hostIPC":true,"hostNetwork":true,"initContainers":[{"securityContext":{"capabilities":{"add":["CAP_SYS_ADMIN"]}}}]}"#), "capability,host_ipc,host_net,host_pid");
        assert_eq!(spec(r#"{"volumes":[{"hostPath":{"path":"/"}},{"hostPath":{"path":"/var/run/docker.sock"}},{"hostPath":{"path":"/etc"}}],"securityContext":{"seccompProfile":{"type":"Unconfined"}}}"#), "host_path,host_root,runtime_socket,unconfined");
        assert_eq!(spec(r#"{"volumes":[{"hostPath":{"path":"/var/run/nri/nri.sock"}}]}"#), "runtime_socket");
        // a JSON patch, with whole objects and single values
        assert_eq!(of(r#"[{"op":"add","path":"/spec/template/spec/hostPID","value":true},{"op":"add","path":"/spec/template/spec/containers/0/securityContext","value":{"privileged":true}}]"#), "host_pid,privileged");
        assert_eq!(of(r#"[{"op":"replace","path":"/spec/template/spec/volumes/0/hostPath/path","value":"/root"},{"op":"add","path":"/spec/template/spec/containers/0/securityContext/capabilities/add/-","value":"BPF"}]"#), "capability,host_path");
        let other = |what: &str, on: &str, user: &str| signs(&line(user, "192.0.2.1", "create", what, on, 201, r#"{"spec":{}}"#));
        assert_eq!((other("batch/cronjobs/", "shop/x", "jane"), other("apps/daemonsets/", "kube-system/x", "jane"), other("/pods/", "shop/x", "jane")), ("cronjob".into(), "daemonset,system_namespace".into(), String::new()));
        assert_eq!((other("/pods/ephemeralcontainers", "shop/x", "jane"), other("/pods/", "shop/x-n1", "system:node:n1"), other("example.com/pods/exec", "shop/x", "jane")), ("ephemeral_container".into(), "static_pod".into(), String::new()));
        let dry = line("jane", "192.0.2.1", "create", "batch/jobs/", "shop/x", 201, "{}");
        assert_eq!((signs(&dry.replace("\"/x\"", "\"/x?fieldManager=y&dryRun=All\"")), signs(&dry.replace("\"/x\"", "\"/x?dryRun=All;\""))), (String::new(), "job".into()));
    }

    #[test]
    fn rights_and_logins() {
        let by = |verb: &str, what: &str, on: &str, code: i64, body: &str| signs(&line("jane", "192.0.2.1", verb, what, on, code, body));
        const RBAC: &str = "rbac.authorization.k8s.io";
        assert_eq!(by("create", &format!("{}/clusterroles/", RBAC), "/x", 201, r#"{"rules":[{"verbs":["*"],"resources":["*"],"apiGroups":["*"]}]}"#), "role_changed,role_escalate,role_wildcard");
        // "*" on roles is escalate and bind too; "*/exec" is the exec of pods
        assert_eq!(by("create", &format!("{}/clusterroles/", RBAC), "/x", 201, r#"{"rules":[{"verbs":["*"],"resources":["clusterroles"],"apiGroups":["rbac.authorization.k8s.io"]}]}"#), "role_changed,role_escalate");
        let r = told(&mut Kube::default(), &line("jane", "192.0.2.1", "create", &format!("{}/clusterroles/", RBAC), "/x", 201, r#"{"rules":[{"verbs":["create"],"resources":["*/exec"],"apiGroups":[""]},{"verbs":["impersonate:user-info"],"resources":["users"],"apiGroups":["authentication.k8s.io"]}]}"#));
        assert!(r.contains(" grants=\"exec,impersonate\""), "{}", r);
        let mut k = Kube::default();
        let r = told(&mut k, &line("jane", "192.0.2.1", "update", &format!("{}/roles/", RBAC), "shop/x", 200, r#"{"rules":[{"apiGroups":[""],"verbs":["bind","get"],"resources":["secrets"]},{"apiGroups":["example.com"],"verbs":["*"],"resources":["*"]},{"apiGroups":[""],"verbs":["create"],"resources":["pods/exec"]}]}"#));
        assert!(r.contains("signs=role_changed,role_escalate ") && r.contains(" grants=\"bind,exec,secrets\" "), "{}", r);
        // a patch: the answer has the whole
        let patch = line("jane", "192.0.2.1", "patch", &format!("{}/clusterrolebindings/", RBAC), "/x", 200, r#"{"subjects":[{"kind":"Group","name":"system:unauthenticated"}]}"#);
        let whole = patch.replace(r#""requestReceived"#, r#""responseObject":{"roleRef":{"kind":"ClusterRole","name":"cluster-admin"},"subjects":[{"kind":"Group","name":"system:unauthenticated"},{"kind":"ServiceAccount","namespace":"a","name":"b"}]},"requestReceived"#);
        let r = told(&mut k, &whole);
        assert!(r.contains("signs=binding_admin,binding_changed,binding_everyone ") && r.contains("subjects=\"Group:system:unauthenticated,ServiceAccount:a/b\""), "{}", r);
        let refused = line("jane", "192.0.2.1", "create", &format!("{}/clusterrolebindings/", RBAC), "/x", 403, "{}").replace("\"forbid\"", "\"allow\"").replace("\"code\"", r#""message":"user \"jane\" (groups=[]) is attempting to grant RBAC permissions not currently held:\n{}","code""#);
        assert_eq!(signs(&refused), "binding_changed,escalation_refused");
        assert_eq!((by("get", "/secrets/", "shop/db", 200, ""), by("list", "/secrets/", "/", 200, ""), by("create", "/secrets/", "shop/db", 201, "")), ("secret_read".into(), "secrets_listed".into(), String::new()));
        // what else is answered with the content of secrets; a patch by which it was made is not, and a deletion that is finished is answered with a Status
        assert_eq!((by("patch", "/secrets/", "shop/db", 200, "{}"), by("deletecollection", "/secrets/", "shop/", 200, ""), by("patch", "/secrets/", "shop/db", 201, "{}")), ("secret_read".into(), "secrets_listed".into(), String::new()));
        let finished = |l: String| signs(&l.replace("\"code\":", "\"status\":\"Success\",\"code\":"));
        assert_eq!((finished(line("jane", "192.0.2.1", "delete", "/secrets/", "shop/db", 200, "")), by("delete", "/secrets/", "shop/db", 200, "")), (String::new(), "secret_read".into()));
        let dry = |verb: &str, on: &str| signs(&line("jane", "192.0.2.1", verb, "/secrets/", on, 200, "").replace("\"/x\"", "\"/x?dryRun=All\""));
        assert_eq!((dry("patch", "shop/db"), dry("deletecollection", "shop/")), ("secret_read".into(), "secrets_listed".into()));
        assert_eq!((by("create", "/serviceaccounts/token", "shop/x", 201, ""), by("create", "authentication.k8s.io/tokenreviews/", "/", 201, ""), by("create", "authorization.k8s.io/selfsubjectrulesreviews/", "/", 201, "")), ("token_request".into(), "token_review".into(), "access_review".into()));
        assert_eq!((by("create", "/serviceaccounts/", "shop/x", 201, ""), by("patch", "/serviceaccounts/", "shop/x", 201, ""), by("patch", "/serviceaccounts/", "shop/x", 200, "")), ("account_created".into(), "account_created".into(), String::new()));
        assert_eq!((by("delete", "/namespaces/", "/shop", 200, ""), by("deletecollection", "/persistentvolumeclaims/", "shop/", 200, ""), by("delete", "/persistentvolumes/status", "/x", 200, "")), ("data_deleted".into(), "data_deleted".into(), String::new()));
        assert_eq!((by("delete", "snapshot.storage.k8s.io/volumesnapshots/", "shop/x", 200, ""), by("create", "snapshot.storage.k8s.io/volumesnapshots/", "shop/x", 201, "")), ("snapshot_deleted".into(), String::new()));
        assert_eq!((by("delete", "admissionregistration.k8s.io/validatingwebhookconfigurations/", "/x", 200, ""), by("deletecollection", "/events/", "shop/", 200, "")), ("admission_changed".into(), "events_deleted".into()));
        assert_eq!((by("patch", "/namespaces/", "/shop", 200, r#"{"metadata":{"labels":{"pod-security.kubernetes.io/enforce":null}}}"#), by("create", "/namespaces/", "/shop", 201, r#"{"metadata":{"labels":{"pod-security.kubernetes.io/enforce":"restricted"}}}"#)), ("pod_security_changed".into(), String::new()));
        assert_eq!(by("patch", "/namespaces/", "/shop", 200, r#"[{"op":"replace","path":"/metadata/labels/pod-security.kubernetes.io~1enforce","value":"privileged"}]"#), "pod_security_changed");
        let csr = |t: &str| {
            let is = format!(r#"{{"spec":{{"signerName":"kubernetes.io/kube-apiserver-client","username":"eve"}},"status":{{"conditions":[{{"type":"{}"}}]}}}}"#, t);
            let l = line("jane", "192.0.2.1", "update", "certificates.k8s.io/certificatesigningrequests/approval", "/x", 200, &is);
            told(&mut Kube::default(), &l.replace("\"requestReceivedTimestamp\"", &format!("\"responseObject\":{},\"requestReceivedTimestamp\"", is)))
        };
        assert!(csr("Approved").contains(" signer=\"kubernetes.io/kube-apiserver-client\" requester=\"eve\"") && csr("Denied").is_empty());
        let plain = line("jane", "192.0.2.1", "get", "/pods/", "shop/x", 200, "");
        assert_eq!(signs(&plain), "");
        let r = told(&mut k, &plain.replace("\"sourceIPs\":[", r#""impersonatedUser":{"username":"system:admin","groups":["system:masters"]},"sourceIPs":["198.51.100.1","#));
        assert!(r.contains("signs=impersonation ") && r.contains(" as=\"system:admin\" as_groups=\"system:masters\" source_ip=\"192.0.2.1\" forwarded=\"198.51.100.1\""), "{}", r);
        assert_eq!(signs(&plain.replace("\"code\":200", "\"code\":403").replace(r#""authorization.k8s.io/decision":"allow""#, "")), "impersonation");
        let anonymous = plain.replace("jane", ANONYMOUS);
        assert_eq!((signs(&anonymous), signs(&anonymous.replace("200", "403").replace("\"allow\"", "\"forbid\""))), ("anonymous".into(), String::new()));
        let path = |p: &str| signs(&format!(r#"{{"stage":"ResponseComplete","requestURI":"{}","verb":"get","user":{{"username":"{}"}},"responseStatus":{{"code":200}},"annotations":{{"authorization.k8s.io/decision":"allow"}}}}"#, p, ANONYMOUS));
        assert_eq!((path("/livez?verbose"), path("/version"), path("/metrics")), (String::new(), String::new(), "anonymous".into()));
    }

    #[test]
    fn a_kubelet_and_its_path() {
        let l = EXEC.replace("ResponseStarted", "ResponseComplete").replace(r#""resource":"pods","subresource":"exec""#, r#""resource":"nodes","subresource":"proxy""#);
        let of = |uri: &str| l.replace("/api/v1/namespaces/default/pods/nginx-deployment-7998647bdf-phvq7/exec?command=bash", uri);
        let mut k = Kube::default();
        let r = told(&mut k, &of("/api/v1/nodes/n1/proxy/run/shop/web/app?cmd=id"));
        assert!(r.contains("signs=proxy ") && r.contains(" to=\"/run/shop/web/app\" command=\"id\""), "{}", r);
        assert!(!told(&mut k, &of("/api/v1/nodes/n1/proxy/run/shop/web/other?cmd=id")).is_empty() && !told(&mut k, &of("/api/v1/nodes/n1/proxy/pods")).is_empty());
        assert!(told(&mut k, &of("/api/v1/nodes/n1/proxy/run/shop/web/app?cmd=id")).is_empty() && told(&mut k, &of("/api/v1/nodes/n1/proxy/pods")).is_empty());
    }

    #[test]
    fn who_does_it_all_day() {
        let mut k = Kube::default();
        // a node reads the secrets of its pods: once, until its credential is used elsewhere or for something else
        let node = |ip: &str, verb: &str, on: &str, code: i64| line("system:node:n1", ip, verb, "/secrets/", on, code, "");
        assert!(!told(&mut k, &node("192.0.2.1", "get", "a/x", 200)).is_empty());
        assert!(told(&mut k, &node("192.0.2.1", "get", "b/y", 200)).is_empty());
        assert!(!told(&mut k, &node("198.51.100.7", "get", "b/y", 200)).is_empty());
        assert!(!told(&mut k, &node("192.0.2.1", "list", "/", 403)).is_empty());
        // a service account: its pods have many addresses
        let account = |ip: &str, on: &str| line(DEPLOYER, ip, "get", "/secrets/", on, 200, "");
        assert!(!told(&mut k, &account("10.42.0.5", "a/x")).is_empty() && told(&mut k, &account("10.42.0.77", "a/y")).is_empty());
        assert!(!told(&mut k, &account("10.42.0.5", "b/x")).is_empty() && !told(&mut k, &account("203.0.113.9", "a/x")).is_empty());
        // a person: each secret
        let person = |on: &str| line("jane", "192.0.2.9", "get", "/secrets/", on, 200, "");
        assert!(!told(&mut k, &person("a/x")).is_empty() && !told(&mut k, &person("a/y")).is_empty() && told(&mut k, &person("a/y")).is_empty());
    }

    #[test]
    fn what_the_controllers_make() {
        let mut k = Kube::default();
        let pod = r#"{"containers":[{"image":"agent:1","securityContext":{"privileged":true}}]}"#;
        let set = format!(r#"{{"spec":{{"template":{{"spec":{}}}}}}}"#, pod);
        let made = |on: &str, spec: &str| line("system:serviceaccount:kube-system:daemon-set-controller", "192.0.2.1", "create", "/pods/", on, 201, &format!(r#"{{"spec":{}}}"#, spec));
        assert!(told(&mut k, &line("jane", "192.0.2.9", "create", "apps/daemonsets/", "shop/agent", 201, &set)).contains("signs=daemonset,privileged "));
        assert!(told(&mut k, &made("shop/", pod)).is_empty());
        // the credential of the controller makes something that nobody has asked for
        assert!(told(&mut k, &made("shop/", &pod.replace("agent:1", "miner"))).contains("signs=privileged "));
        assert!(!told(&mut k, &made("other/", pod)).is_empty() && told(&mut k, &made("other/", pod)).is_empty());
        // what was refused was not asked for
        assert!(!told(&mut k, &line("jane", "192.0.2.9", "create", "apps/daemonsets/", "test/agent", 403, &set)).is_empty() && !told(&mut k, &made("test/", pod)).is_empty());
        // a job of a CronJob, every minute
        let job = r#"{"spec":{"template":{"spec":{"containers":[{"image":"backup"}]}}}}"#;
        assert!(told(&mut k, &line("jane", "192.0.2.9", "create", "batch/cronjobs/", "shop/b", 201, &format!(r#"{{"spec":{{"jobTemplate":{}}}}}"#, job))).contains("signs=cronjob "));
        assert!(told(&mut k, &line("system:serviceaccount:kube-system:cronjob-controller", "192.0.2.1", "create", "batch/jobs/", "shop/b-29", 201, job)).is_empty());
    }

    #[test]
    fn a_namespace_that_goes() {
        let mut k = Kube::default();
        let mut of = |user: &str, verb: &str, what: &str, on: &str| told(&mut k, &line(user, "192.0.2.1", verb, what, on, 200, "")).split(' ').nth(1).unwrap_or("").to_string();
        let controller = "system:serviceaccount:kube-system:namespace-controller";
        assert_eq!(of("jane", "delete", "/namespaces/", "test/test"), "signs=data_deleted");
        assert_eq!(["/secrets/", "/events/", "/persistentvolumeclaims/"].map(|w| of(controller, "deletecollection", w, "test/")), ["", "", ""]);
        // where nobody has deleted a namespace somebody has the credential of the controller
        assert_eq!(of(controller, "deletecollection", "/secrets/", "shop/"), "signs=secrets_listed");
        assert_eq!(of("joe", "deletecollection", "/events/", "test/"), "signs=events_deleted");
    }

    #[test]
    fn a_watch_that_stays_open() {
        let mut k = Kube::default();
        let l = line("jane", "192.0.2.1", "watch", "/secrets/", "/", 200, "");
        assert!(told(&mut k, &l.replace("ResponseComplete", "ResponseStarted")).starts_with("KUBE signs=secrets_listed verb=\"watch\""));
        assert_eq!(told(&mut k, &l), "");
        assert_eq!((signs(&l), signs(&l.replace("secrets", "pods"))), ("secrets_listed".into(), String::new()));
    }

    #[test]
    fn a_token_is_tried() {
        let mut k = Kube::default();
        let ask = |k: &mut Kube, i: usize, code: i64| told(k, &line(DEPLOYER, "10.42.0.5", "list", &format!("/kind{}/", i), "/", code, ""));
        assert!((0..50).all(|_| ask(&mut k, 0, 403).is_empty()) && (1..REFUSED - 1).all(|i| ask(&mut k, i, 403).is_empty()));
        let r = ask(&mut k, 99, 403);
        assert!(r.starts_with("KUBE signs=refused verb=\"list\" resource=\"kind99\"") && r.contains(" decision=forbid ") && r.contains(" refused=59 distinct=10 "), "{}", r);
        assert!((100..150).all(|i| ask(&mut k, i, 403).is_empty()));
        // without a valid login there is no user, only an address and this stage
        let failed = |ip: &str| format!(r#"{{"stage":"ResponseStarted","requestURI":"/api/v1/pods","verb":"list","user":{{}},"sourceIPs":["{}"],"objectRef":{{"resource":"pods"}},"responseStatus":{{"code":401,"message":"Authentication failed, attempted: bearer"}},"requestReceivedTimestamp":"2026-01-31T12:34:56.000000Z"}}"#, ip);
        assert_eq!((0..100).filter(|_| !told(&mut k, &failed("203.0.113.9")).is_empty()).count(), 1);
        for i in 0..IDENTITIES * 2 {
            told(&mut k, &failed(&format!("2001:db8:{:x}::1", i)));
        }
        assert!(k.many.len() <= IDENTITIES);
        // who is about to be told is not forgotten for the names that somebody makes up
        let mut k = Kube::default();
        assert_eq!((1..FAILED).filter(|_| !told(&mut k, &failed("203.0.113.9")).is_empty()).count(), 0);
        for i in 0..IDENTITIES * 3 {
            told(&mut k, &failed(&format!("2001:db8:{:x}::1", i)));
        }
        assert!(told(&mut k, &failed("203.0.113.9")).contains(" refused=20 distinct=1") && k.many.len() <= IDENTITIES);
    }

    #[test]
    fn somebody_looks_around() {
        let mut k = Kube::default();
        let mut list = |user: &str, i: usize, code: i64| told(&mut k, &line(user, "192.0.2.1", "list", &format!("/kind{}/", i), "shop/", code, ""));
        // "kubectl get all", again and again; what is not there
        assert!((0..40).all(|i| list("jane", i % 10, 200).is_empty()) && (10..60).all(|i| list("jane", i, 404).is_empty()));
        assert!((10..KINDS - 1).all(|i| list("jane", i, 200).is_empty()));
        let r = list("jane", 99, 200);
        assert!(r.starts_with("KUBE signs=enumeration verb=\"list\" resource=\"kind99\"") && r.contains(&format!(" kinds={} ", KINDS)), "{}", r);
        // once a day; somebody else is somebody else
        assert!((100..150).all(|i| list("jane", i, 200).is_empty()) && (0..50).filter(|i| !list("joe", *i, 200).is_empty()).count() == 1);
    }

    #[test]
    fn a_token_that_was_taken_along() {
        let mut k = Kube::default();
        let mut of = |pod: &str, ip: &str, what: &str, code: i64| {
            let extra = format!(r#""extra":{{"authentication.kubernetes.io/pod-name":["web-7c9"],"authentication.kubernetes.io/pod-uid":["{}"]}},"groups":["#, pod);
            told(&mut k, &line("system:serviceaccount:shop:web", ip, "get", what, "shop/x", code, "").replace("\"groups\":[", &extra))
        };
        // its own address; another pod of the same account; a pod that was made anew
        assert_eq!(of("u1", "10.42.0.5", "/configmaps/", 200) + &of("u1", "10.42.0.5", "/services/", 200) + &of("u2", "10.42.0.6", "/services/", 200) + &of("u3", "2001:db8::5", "/services/", 200), "");
        let r = of("u1", "10.42.0.9", "/configmaps/", 200);
        assert!(r.starts_with("KUBE signs=token_elsewhere verb=\"get\"") && r.contains("source_ip=\"10.42.0.9\"") && r.contains("token_pod=\"web-7c9\"") && r.contains(" first_ip=\"10.42.0.5\""), "{}", r);
        // the same is told once; another thing that is asked for; a refused request says it too, a login that failed says nothing
        assert_eq!(of("u1", "10.42.0.9", "/configmaps/", 200), "");
        assert!(of("u1", "10.42.0.9", "/secrets/", 403).contains("signs=secret_read,token_elsewhere ") && of("u1", "203.0.113.9", "/pods/", 401).is_empty());
        assert!(of("u1", "203.0.113.9", "/pods/", 200).contains(" first_ip=\"10.42.0.5\""));
        (0..PODS * 2).for_each(|i| assert_eq!(of(&format!("n{}", i), "10.42.0.5", "/pods/", 200), ""));
        assert!(k.pods.len() <= PODS);
    }

    #[test]
    fn nothing_too_long_and_no_panic() {
        let odd = "\u{1F600} \\\" ".repeat(2000);
        let l = line(&odd, &odd, "create", "batch/cronjobs/", &format!("shop/{}", odd), 201, &format!(r#"{{"spec":{{"containers":[{{"image":"{0}","securityContext":{{"capabilities":{{"add":["{0}"]}}}}}}],"volumes":[{{"hostPath":{{"path":"{0}"}}}}]}}}}"#, odd))
            .replace("kubectl/v1.38.0", &odd).replace("\"x\"", &format!("\"{}\"", odd)).replace("\"sourceIPs\"", &format!(r#""impersonatedUser":{{"username":"{0}","groups":["{0}"]}},"sourceIPs""#, odd));
        let r = told(&mut Kube::default(), &l);
        assert!(r.len() > 4000 && r.len() < 7000 && !r.contains('\n'), "{}", r.len());
        // every field at its longest
        let q = || odd.clone();
        let all = Request { verb: q(), resource: q(), sub: q(), namespace: q(), name: q(), user: q(), groups: vec![q()], acts: Some((q(), vec![q()])), ip: q(), forwarded: q(), agent: q(), id: q(), received: q(), credential: q(), pod: q(), node: q(), ..Request::default() };
        let mut f = Found { numbers: " refused=1000000 distinct=10 burst=100 objects=11".into(), ..Found::default() };
        for key in ["images", "host_paths", "caps", "command", "accounts", "secrets", "first_ip", "signer", "requester", "cert_user", "cert_groups"] {
            f.say(key, &odd, 500);
        }
        let r = record(&all, &f);
        // none of them is left out, all are cut the same way
        assert!(r.len() > 3000 && r.len() < RECORD && [" as_groups=", " images=", " cert_groups=", " objects=11 agent="].iter().all(|x| r.contains(x)), "{} {}", r.len(), r);
        for cut in (0..POD.len()).step_by(7) {
            told(&mut Kube::default(), &POD[..cut]);
        }
        for l in ["[]", "null", "{}", r#"{"stage":"Panic","user":[],"objectRef":7,"sourceIPs":"x"}"#, &format!("{}{}", "[".repeat(100_000), "]".repeat(100_000))] {
            told(&mut Kube::default(), l);
        }
        let deep = format!("{}true{}", r#"{"a":"#.repeat(20_000), "}".repeat(20_000));
        assert_eq!(signs(&line("jane", "192.0.2.1", "create", "/pods/", "shop/x", 201, &deep)), "");
        assert_eq!(params("/x?command=%C3%A9%zz%4&command&command=", "command"), ["é%zz%4", ""]);
    }

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("amod-kube-{}-{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn add(f: &Path, text: &str) {
        std::fs::OpenOptions::new().create(true).append(true).open(f).unwrap().write_all(text.as_bytes()).unwrap();
    }

    /// What the steps give until there is no more, long lines as "<long>"; and the sign.
    fn step(l: &mut Log) -> (String, Option<&'static str>) {
        let (mut all, mut sign, mut more) = (Vec::new(), None, true);
        while more {
            let s = l.step(&mut |x, whole| all.push(if whole { String::from_utf8_lossy(x).into_owned() } else { "<long>".into() }));
            (sign, more) = (sign.or(s.0), s.1);
        }
        (all.join(" "), sign)
    }

    #[test]
    fn a_log_that_is_renamed() {
        let d = dir("a");
        let (log, old) = (d.join("audit.log"), |n: u32| d.join(format!("audit-2026-01-31T12-34-0{}.000.log", n)));
        add(&log, "before\nhal");
        assert!(Log::open(&d.join("none"), &[], true).is_none() && Log::open(&d, &[], true).is_none());
        let (mut l, from) = Log::open(&log, &[], true).unwrap();
        assert_eq!((from, step(&mut l).0.as_str()), ("end", ""));
        // the rest of a line that began before is no line
        add(&log, "f\none\ntw");
        assert_eq!(step(&mut l), ("one".into(), None));
        add(&log, "o\nthree\n");
        std::fs::rename(&log, old(1)).unwrap();
        add(&log, "four\n");
        assert_eq!(step(&mut l), ("two three four".into(), None));
        // a restart, and two more files in between
        add(&log, "five\nsi");
        assert_eq!(step(&mut l).0, "five");
        let state = d.join("kube");
        save(&state, &Places::from([(log.clone(), vec![l.place().unwrap()])])).unwrap();
        add(&log, "x\n");
        std::fs::rename(&log, old(2)).unwrap();
        add(&old(3), "seven\n");
        add(&d.join("audit-policy.log"), "no\n");
        add(&log, "eight\n");
        let known = load(&state);
        let (mut l, from) = Log::open(&log, &known[&log], true).unwrap();
        assert_eq!((from, step(&mut l).0.as_str()), ("saved", "six seven eight"));
        // the file was removed: what was written after it is read
        let time = |f: &Path| time_of(&std::fs::metadata(f).unwrap());
        for (f, s) in [(old(1), 1), (old(2), 2), (old(3), 3), (log.clone(), 4)] {
            std::fs::File::options().write(true).open(f).unwrap().set_modified(std::time::UNIX_EPOCH + Duration::from_secs(s)).unwrap();
        }
        let mut wrong = known[&log].clone();
        (wrong[0].mark, wrong[0].time) = (sha256_hex(b"x"), time(&old(3)));
        let (mut l, from) = Log::open(&log, &wrong, true).unwrap();
        assert_eq!((from, step(&mut l).0.as_str()), ("lost", "seven eight"));
        wrong[0].time = time(&log) + 1;
        assert_eq!(step(&mut Log::open(&log, &wrong, true).unwrap().0).0, "eight");
        // it is removed while it is read, and more than one came after it
        let mut l = Log::new(&log, open_file(&old(1)).unwrap(), 0).unwrap();
        std::fs::remove_file(old(1)).unwrap();
        assert!(step(&mut l).0.ends_with("three four five six seven eight"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_log_that_is_touched() {
        let d = dir("b");
        let log = d.join("audit.log");
        add(&log, "");
        let (mut l, _) = Log::open(&log, &[], false).unwrap();
        // a line of more than a megabyte is skipped, and the ones around it are not
        add(&log, &format!("one\n{}\ntwo\n", "x".repeat(LONGEST + 3 * CHUNK)));
        assert_eq!(step(&mut l), ("one <long> two".into(), None));
        assert!(l.begun.capacity() <= CHUNK * 2);
        std::fs::write(&log, "three\n").unwrap();
        assert_eq!(step(&mut l), ("three".into(), Some("audit_log_cut")));
        std::fs::remove_file(&log).unwrap();
        let signs: Vec<_> = (0..15).filter_map(|_| step(&mut l).1).collect();
        assert_eq!((signs, l.gone), (vec!["audit_log_gone"], 15));
        add(&log, "four\n");
        assert_eq!(step(&mut l), ("four".into(), None));
        // the place in a line that is not finished is the begin of it, also of a long one
        add(&log, &"x".repeat(LONGEST + CHUNK));
        assert_eq!((step(&mut l), l.place().unwrap().at, l.begun.len()), ((String::new(), None), 5, 0));
        add(&log, "\nfive\n");
        assert_eq!((step(&mut l), l.place().unwrap().at), (("<long> five".into(), None), 5 + (LONGEST + CHUNK) as u64 + 6));
        // the log is a link to nowhere
        std::fs::remove_file(&log).unwrap();
        std::os::unix::fs::symlink("/dev/null", &log).unwrap();
        assert_eq!((0..15).filter_map(|_| step(&mut l).1).collect::<Vec<_>>(), ["audit_log_gone"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A line as follow() gives it when it is too long, in parts as they are read.
    fn long(k: &mut Kube, l: &str) -> String {
        assert!(l.len() > LONGEST);
        let mut x = Long::default();
        l.as_bytes().chunks(CHUNK - 1).for_each(|c| x.feed(c));
        assert!(x.out.len() < LONGEST / 2, "{}", x.out.len());
        k.line(&x.out, false).unwrap_or_default()
    }

    #[test]
    fn a_line_that_is_too_long() {
        let mut k = Kube::default();
        let body = |s: &str| line("jane", "192.0.2.1", "create", s, "shop/web", 201, &format!(r#"{{"spec":{{"args":["{}"],"hostPID":true}}}}"#, "\\\"}é".repeat(LONGEST / 4)));
        let r = long(&mut k, &body("apps/deployments/"));
        assert!(r.starts_with("KUBE signs=oversize verb=\"create\" api_group=\"apps\" resource=\"deployments\" namespace=\"shop\" object=\"web\" user=\"jane\"") && r.contains(" decision=allow "), "{}", r);
        // a label of a namespace behind a megabyte of annotations
        assert!(long(&mut k, &body("/namespaces/")).contains("signs=oversize "));
        // the client makes the line long: with its URI, with the addresses it says it came through, or with whom it acts as
        let exec = EXEC.replace("ResponseStarted", "ResponseComplete");
        let r = long(&mut k, &exec.replace("&container", &"\\u0026".repeat(LONGEST / 5)));
        assert!(r.contains("signs=exec,oversize ") && r.contains(" object=\"nginx-deployment-7998647bdf-phvq7\"") && r.contains(" source_ip=\"192.0.2.1\"") && r.contains("command=\"bash\""), "{}", r);
        let r = long(&mut Kube::default(), &exec.replace(r#"["192.0.2.1"]"#, &format!(r#"[{}"192.0.2.1"]"#, "\"198.51.100.1\",".repeat(LONGEST / 14))));
        assert!(r.contains("signs=exec,oversize ") && r.contains(" source_ip=\"192.0.2.1\" forwarded=\"198.51.100.1"), "{}", r);
        let r = long(&mut Kube::default(), &exec.replace(r#""sourceIPs""#, &format!(r#""impersonatedUser":{{"username":"root","extra":{{"a":[{}""]}}}},"sourceIPs""#, "\"b\",".repeat(LONGEST / 3))));
        assert!(r.contains("signs=exec,impersonation,oversize ") && r.contains(&format!(" as={}", text(b"(too long)"))), "{}", r);
        // a long URI does not make a change a dry run
        let job = line("jane", "192.0.2.1", "create", "batch/jobs/", "shop/x", 201, "{}");
        assert!(long(&mut k, &job.replace("\"/x\"", &format!("\"/x?dryRun=All{}\"", "\\u0026".repeat(LONGEST / 5)))).contains("signs=job,oversize "));
        // the words in a text, a cut in an escape, and what is no line of a server
        let l = format!(r#"{{"userAgent":"{}\u0026\",\"requestObject\":{{","verb":"get","requestObject":{{"a":[1]}},"x":[{{}}]}}"#, "x".repeat(TEXT - 3));
        let mut x = Long::default();
        x.feed(l.as_bytes());
        assert_eq!(String::from_utf8(x.out).unwrap(), format!(r#"{{"userAgent":"{}\u0026","verb":"get","requestObject":null,"x":[{{}}]}}"#, "x".repeat(TEXT - 3)));
        for bad in ["[", "{\"a\":", "\"", "}", ":", "{:", ",", "\\", "{\"sourceIPs\":[1,"] {
            let mut x = Long::default();
            x.feed(bad.repeat(LONGEST).as_bytes());
            assert!(x.out.len() <= LONGEST * 2 + 4);
            k.line(&x.out, false);
        }
    }

    #[test]
    fn what_an_attacker_can_hide() {
        // the server reads no parameters when there are more than 10000, and the job is made
        let job = line("jane", "192.0.2.1", "create", "batch/jobs/", "shop/x", 201, "{}");
        assert_eq!(signs(&job.replace("\"/x\"", &format!("\"/x?dryRun=All{}\"", "&".repeat(10_000)))), "job");
        assert_eq!(params("/x?%63ommand=id", "command"), ["id"]);
        // the API server took the body away, because it was too large for its own limit
        assert_eq!(signs(&line("jane", "192.0.2.1", "create", "/pods/", "shop/x", 201, "").replace(r#""annotations":{"#, r#""annotations":{"audit.k8s.io/truncated":"true","#)), "oversize");
        let patch = |what: &str, body: &str| signs(&line("jane", "192.0.2.1", "patch", what, "shop/x", 200, body));
        let pod = |body: &str| patch("apps/deployments/", body);
        assert_eq!(pod(r#"[{"op":"replace","path":"","value":{"spec":{"template":{"spec":{"hostPID":true}}}}}]"#), "host_pid");
        assert_eq!(pod(r#"[{"op":"copy","from":"/spec/template/spec/containers/0/tty","path":"/spec/template/spec/containers/0/securityContext/privileged"},{"op":"copy","from":"/metadata/annotations/x","path":"/spec/template/spec/volumes/0/hostPath/path"}]"#), "host_path,privileged");
        assert_eq!(pod(r#"[{"op":"test","path":"/spec/template/spec/hostPID","value":true}]"#), "");
        assert_eq!(pod(r#"{"spec":{"template":{"metadata":{"annotations":{"container.apparmor.security.beta.kubernetes.io/a":"unconfined"}}}}}"#), "unconfined");
        assert_eq!(pod(r#"{"spec":{"template":{"spec":{"securityContext":{"seLinuxOptions":{"type":"spc_t"}}}}}}"#), "unconfined");
        assert_eq!(pod(r#"{"spec":{"template":{"spec":{"securityContext":{"seLinuxOptions":{"type":"container_t"}}}}}}"#), "");
        let label = "/metadata/labels/pod-security.kubernetes.io~1enforce";
        let space = |body: String| patch("/namespaces/", &body) == "pod_security_changed";
        assert!(space(format!(r#"[{{"op":"add","path":"{0}","value":"restricted"}},{{"op":"replace","path":"{0}","value":"privileged"}}]"#, label)));
        assert!(!space(format!(r#"[{{"op":"remove","path":"{0}"}},{{"op":"add","path":"{0}","value":"restricted"}}]"#, label)));
        assert!(!space(format!(r#"[{{"op":"test","path":"{}","value":"privileged"}}]"#, label)) && !space(r#"[{"op":"add","path":"/metadata/labels/a","value":"b"}]"#.into()));
        assert!(space(format!(r#"[{{"op":"move","from":"{}","path":"/metadata/labels/a"}}]"#, label)) && space(r#"[{"op":"remove","path":"/metadata/labels"}]"#.into()));
        assert!(space(r#"[{"op":"replace","path":"/metadata/labels","value":{"a":"b"}}]"#.into()) && !space(r#"[{"op":"replace","path":"/metadata","value":{"labels":{"pod-security.kubernetes.io/enforce":"baseline"}}}]"#.into()));
        assert!(space(r#"{"metadata":{"labels":null}}"#.into()) && space(r#"{"metadata":{"labels":{"$patch":"replace"}}}"#.into()) && !space(r#"{"metadata":{"labels":{"a":"b"}}}"#.into()));
    }

    #[test]
    fn a_patch_that_the_server_cannot_write_down() {
        let mut k = Kube::default();
        let patch = |stage: &str, on: &str, id: &str| line("jane", "192.0.2.1", "patch", on, "shop/x", 0, "").replace("ResponseComplete", stage).replace("\"auditID\":\"x\"", &format!("\"auditID\":\"{}\"", id));
        let end = |on: &str, id: &str| line("jane", "192.0.2.1", "patch", on, "shop/x", 200, "{}").replace("\"auditID\":\"x\"", &format!("\"auditID\":\"{}\"", id));
        // its end comes: that is told, if it has a sign
        assert_eq!((told(&mut k, &patch("RequestReceived", "/pods/", "a")), k.asked.len()), (String::new(), 1));
        assert!(told(&mut k, &end("/pods/", "a")).is_empty() && k.asked.is_empty());
        // no end; the end of another request with the same number, which the client has chosen, is not that of this one
        told(&mut k, &patch("RequestReceived", "apps/daemonsets/", "a"));
        told(&mut k, &end("/pods/", "a").replace("T12:34", "T12:33"));
        assert!(k.overdue(WAIT).is_empty());
        let late = k.overdue(Duration::ZERO);
        assert!(late.len() == 1 && late[0].starts_with("KUBE signs=daemonset,not_logged verb=\"patch\" api_group=\"apps\" resource=\"daemonsets\"") && late[0].contains(" code=0 "), "{:?}", late);
        assert!(k.overdue(Duration::ZERO).is_empty());
        // what says enough without its content is not waited for, and too many are told before their time
        told(&mut k, &patch("RequestReceived", "/configmaps/", "b"));
        assert!(k.asked.is_empty());
        let all: Vec<String> = (0..ASKED + 2).map(|i| told(&mut k, &patch("RequestReceived", "rbac.authorization.k8s.io/roles/", &i.to_string()).replace("shop", &format!("shop{}", i)))).filter(|r| !r.is_empty()).collect();
        assert!(k.asked.len() == ASKED && all.len() == 2 && all[0].contains("signs=not_logged,role_changed ") && all[0].contains("namespace=\"shop0\""), "{:?}", all);
    }

    #[test]
    fn a_kubelet_that_was_asked_directly() {
        let ask = |k: &mut Kube, who: &str, sub: &str, status: &str| {
            let spec = format!(r#"{{"spec":{{"user":"{}","groups":["system:authenticated"],"resourceAttributes":{{"verb":"get","version":"v1","resource":"nodes","subresource":"{}","name":"n1"}}}}}}"#, who, sub);
            let l = line("system:node:n1", "192.0.2.5", "create", "authorization.k8s.io/subjectaccessreviews/", "/", 201, &spec);
            told(k, &l.replace("\"requestReceivedTimestamp\"", &format!("\"responseObject\":{{\"status\":{}}},\"requestReceivedTimestamp\"", status)))
        };
        let mut k = Kube::default();
        let r = ask(&mut k, "system:serviceaccount:shop:web", "proxy", r#"{"allowed":true}"#);
        assert!(r.starts_with("KUBE signs=kubelet_api ") && r.contains(" user=\"system:node:n1\"") && r.contains(" requester=\"system:serviceaccount:shop:web\" granted=\"yes\""), "{}", r);
        assert!(ask(&mut k, "system:serviceaccount:shop:web", "proxy", r#"{"allowed":true}"#).is_empty());
        assert!(ask(&mut k, "jane", "proxy", r#"{"allowed":false}"#).contains(" granted=\"no\""));
        // the metrics of a node, which are collected all day
        assert!(ask(&mut k, "system:serviceaccount:kube-system:metrics-server", "metrics", r#"{"allowed":true}"#).is_empty());
    }

    #[test]
    fn two_sessions_with_one_number() {
        let mut k = Kube::default();
        let begin = EXEC.to_string();
        let other = begin.replace("command=bash", "command=id");
        assert_ne!(begin, other);
        let time = begin.split("requestReceivedTimestamp\":\"").nth(1).unwrap()[..19].to_string();
        let other = other.replace(&time, &format!("{}9", &time[..18]));
        assert!(!told(&mut k, &begin).is_empty() && !told(&mut k, &other).is_empty() && told(&mut k, &begin).is_empty());
    }

    #[test]
    fn another_command_in_the_same_image() {
        let mut k = Kube::default();
        let pod = |run: &str| format!(r#"{{"containers":[{{"image":"agent:1","command":["{}"],"securityContext":{{"privileged":true}}}}]}}"#, run);
        assert!(!told(&mut k, &line("jane", "192.0.2.9", "create", "apps/daemonsets/", "shop/agent", 201, &format!(r#"{{"spec":{{"template":{{"spec":{}}}}}}}"#, pod("agent")))).is_empty());
        let mut made = |run: &str| told(&mut k, &line("system:serviceaccount:kube-system:daemon-set-controller", "192.0.2.1", "create", "/pods/", "shop/", 201, &format!(r#"{{"spec":{}}}"#, pod(run))));
        assert!(made("agent").is_empty() && made("sh").contains("signs=privileged "));
        // who calls himself the API server and comes from elsewhere
        let mut k = Kube::default();
        let own = |ip: &str, on: &str| line("system:apiserver", ip, "get", "/secrets/", on, 200, "");
        assert!(!told(&mut k, &own("::1", "a/x")).is_empty() && told(&mut k, &own("::1", "b/x")).is_empty());
        assert!(!told(&mut k, &own("192.0.2.7", "a/x")).is_empty() && !told(&mut k, &own("192.0.2.7", "b/x")).is_empty());
    }

    #[test]
    fn a_flood() {
        let mut k = Kube::default();
        let ask = |k: &mut Kube, i: usize, at: &str| told(k, &line("jane", &format!("2001:db8::{:x}", i), "get", "/secrets/", &format!("shop/none-{}", i), 404, "").replace("T12:34", at));
        let all: Vec<_> = (0..1000).map(|i| ask(&mut k, i, "T12:34")).filter(|r| !r.is_empty()).collect();
        assert_eq!((all.len(), k.held, all[BURST - 1].contains(" burst=100 "), all[BURST - 2].contains("burst")), (BURST, 900, true, false));
        // another act of the same user is told, and these again ten minutes later
        assert!(!told(&mut k, &line("jane", "2001:db8::1", "get", "/secrets/", "shop/db", 200, "")).is_empty());
        assert!(!ask(&mut k, 999, "T12:41").is_empty());
        // kinds of objects that do not exist make no burst of their own
        let n = (0..1000).filter(|i| !told(&mut k, &line(ANONYMOUS, "192.0.2.1", "list", &format!("/kind{}/", i), "/", 404, "")).is_empty()).count();
        assert_eq!(n, BURST);
        for i in 0..IDENTITIES * 2 {
            told(&mut k, &line(&format!("u{}", i), "192.0.2.1", "get", "/secrets/", "a/x", 200, ""));
        }
        assert!(k.bursts.len() <= IDENTITIES);
    }

    #[test]
    fn the_unit_gives() {
        assert_eq!(start("off"), 0);
        assert!(LOGS.iter().chain(SERVERS).all(|p| p.starts_with('/')));
    }
}
