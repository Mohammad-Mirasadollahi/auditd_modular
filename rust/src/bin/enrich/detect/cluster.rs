//! EventID 177: what was asked of the API server of Kubernetes, as auditd-modular-contwatch tells it from the audit log (KUBE), as fields of EVENT
//! (EVENT.Kubernetes), with the detections and techniques of its signs. A request can have several signs, and so several detections.
//!
//! The signs are described in bin/contwatch/kube.rs; what each technique is based on is in docs/detection-registry.md.

use serde_json::{Map, Value};
use super::container::{fields, Keys, TAG};
use super::Finding;

type Of = (&'static str, &'static [&'static str]);

/// A sign -> its detection
const SIGNS: &[(&str, Of)] = &[
    ("exec", ("DET-203", &["T1609", "T1059.013"])), ("attach", ("DET-203", &["T1609", "T1059.013"])), ("ephemeral_container", ("DET-203", &["T1609", "T1610"])),
    ("port_forward", ("DET-203", &["T1572"])), ("kubelet_api", ("DET-203", &["T1609"])),
    ("privileged", RIGHTS), ("capability", RIGHTS), ("host_pid", RIGHTS), ("host_net", RIGHTS), ("host_ipc", RIGHTS), ("host_root", RIGHTS), ("host_path", RIGHTS),
    ("runtime_socket", RIGHTS), ("unconfined", RIGHTS), ("system_namespace", DEPLOYED), ("image_changed", DEPLOYED),
    ("job", ("DET-205", &["T1053.007"])), ("cronjob", ("DET-205", &["T1053.007"])),
    ("daemonset", ("DET-205", &["T1543.005", "T1610"])), ("static_pod", ("DET-205", &["T1543.005", "T1610"])),
    ("secret_read", ("DET-206", &["T1552.007"])), ("secrets_listed", ("DET-206", &["T1552.007"])),
    ("token_request", ("DET-207", &["T1528"])), ("token_stored", ("DET-207", &["T1528", "T1098"])),
    ("role_changed", ROLES), ("role_wildcard", ROLES), ("role_escalate", ROLES), ("binding_changed", ROLES), ("binding_admin", ROLES), ("escalation_refused", ROLES),
    ("binding_everyone", ("DET-208", &["T1098.006", "T1078.001"])), ("role_deleted", TAKEN), ("binding_deleted", TAKEN),
    ("impersonation", ("DET-209", &["T1078"])), ("anonymous", ("DET-209", &["T1078.001", "T1133"])),
    ("access_review", ("DET-210", &["T1613", "T1069"])), ("enumeration", ("DET-210", &["T1613"])),
    ("admission_changed", CONTROLS), ("pod_security_changed", CONTROLS), ("api_service_changed", CONTROLS), ("network_policy_changed", NETWORK), ("network_policy_deleted", NETWORK),
    ("csr_approved", ("DET-213", &["T1098"])),
    ("events_deleted", ("DET-214", &["T1070"])), ("audit_log_cut", LOST), ("audit_log_gone", LOST), ("audit_log_late", LOST),
    ("token_elsewhere", ("DET-215", &["T1550.001", "T1528"])),
    ("account_created", ("DET-217", &["T1136.001"])),
    ("data_deleted", ("DET-218", &["T1485"])), ("snapshot_deleted", ("DET-218", &["T1490"])),
];
const COMMAND: Of = ("DET-203", &["T1609"]);
const RIGHTS: Of = ("DET-204", &["T1610", "T1611"]);
const DEPLOYED: Of = ("DET-204", &["T1610"]);
const ROLES: Of = ("DET-208", &["T1098.006"]);
/// Rights that somebody does not have any more
const TAKEN: Of = ("DET-208", &["T1531"]);
const CONTROLS: Of = ("DET-212", &["T1685"]);
/// What keeps pods apart: one policy more can let in what the others keep out
const NETWORK: Of = ("DET-212", &["T1686"]);
const LOST: Of = ("DET-214", &["T1685.006"]);
/// Many requests refused: without the right to do it, or without a valid login
const FORBIDDEN: Of = ("DET-210", &["T1613"]);
const NO_LOGIN: Of = ("DET-211", &["T1110"]);

/// What the kubelet does behind nodes/proxy: a command, the memory of a container written to a file, a connection into a pod; everything else shows what there is
/// (https://github.com/kubernetes/kubernetes/blob/v1.38.0/pkg/kubelet/server/server.go, InstallDefaultHandlers, InstallDebuggingHandlers).
const KUBELET: &[(&str, Of)] = &[("run", COMMAND), ("exec", COMMAND), ("attach", COMMAND), ("cri", COMMAND), ("checkpoint", COMMAND), ("portForward", ("DET-203", &["T1572"]))];

const KEYS: Keys = Keys {
    texts: &[
        ("verb", "Verb"), ("api_group", "ApiGroup"), ("resource", "Resource"), ("subresource", "Subresource"), ("namespace", "Namespace"), ("object", "Object"), ("path", "Path"), ("user", "User"),
        ("as", "As"), ("source_ip", "SourceIp"), ("forwarded", "ForwardedFor"), ("decision", "Decision"), ("outcome", "Outcome"), ("audit_id", "AuditId"), ("received", "Received"),
        ("credential", "CredentialId"), ("token_pod", "TokenPod"), ("token_node", "TokenNode"), ("first_ip", "FirstSourceIp"), ("issued", "IssuedCredentialId"),
        ("command", "Command"), ("to", "To"), ("role", "Role"), ("signer", "Signer"), ("requester", "Requester"), ("granted", "Granted"), ("file", "File"), ("agent", "UserAgent"),
        ("right", "Right"), ("dry_run", "DryRun"), ("moved", "Moved"), ("cert_user", "CertificateUser"), ("selector", "Selector"),
    ],
    lists: &[
        ("signs", "Signs"), ("groups", "Groups"), ("as_groups", "AsGroups"), ("images", "Images"), ("host_paths", "HostPaths"), ("caps", "Capabilities"), ("grants", "Grants"),
        ("subjects", "Subjects"), ("accounts", "ServiceAccounts"), ("secrets", "Secrets"), ("cert_groups", "CertificateGroups"),
    ],
    numbers: &[("code", "Code"), ("refused", "Refused"), ("distinct", "Distinct"), ("kinds", "Kinds"), ("burst", "Burst"), ("objects", "Objects")],
};

/// The detection of a sign. None: a fact without a technique (token_review, the proxy of pods and services).
fn of(sign: &str, o: &Map<String, Value>) -> Option<Of> {
    let at = |k: &str| o.get(k).and_then(|v| v.as_str()).unwrap_or("");
    match sign {
        "proxy" if at("Resource") == "nodes" => {
            let what = at("To").trim_start_matches('/').split('/').next().unwrap_or("");
            Some(KUBELET.iter().find(|k| k.0 == what).map_or(FORBIDDEN, |k| k.1))
        }
        "refused" => Some(if o.get("Code").and_then(|c| c.as_u64()) == Some(401) { NO_LOGIN } else { FORBIDDEN }),
        // its content was not looked at: of a namespace it is the label that lets privileged pods in, and what was asked of a kubelet can be a command. Sessions,
        // roles, approvals, and what checks workloads or keeps pods apart have a sign of their own
        "oversize" | "not_logged" => match (at("Resource"), at("Subresource")) {
            (r, _) if r.ends_with("networkpolicies") || matches!(at("ApiGroup"), "admissionregistration.k8s.io" | "apiregistration.k8s.io") => None,
            ("namespaces", _) => Some(CONTROLS),
            ("nodes", "proxy") => Some(COMMAND),
            (_, "exec" | "attach" | "portforward" | "proxy") => None,
            (r, _) if r.starts_with("role") || r.starts_with("clusterrole") || r.starts_with("certificate") => None,
            _ => Some(DEPLOYED),
        },
        _ => SIGNS.iter().find(|s| s.0 == sign).map(|s| s.1),
    }
}

/// The findings of a KUBE record: the first one has EVENT.Kubernetes. Empty: another record.
pub(super) fn findings(m: &str) -> Vec<Finding> {
    let Some(rest) = m.strip_prefix(TAG).and_then(|m| m.strip_prefix("KUBE ")) else { return vec![] };
    let mut o = fields(rest, &KEYS);
    // A name can have a comma itself, and then it is "%2C" in a list, and "%" is "%25" (bin/contwatch/kube.rs, joined). fields() has written each "%" as Laurel does
    for name in o.values_mut().filter_map(|v| v.as_array_mut()).flatten() {
        *name = Value::from(name.as_str().unwrap_or("").replace("%252C", ",").replace("%2525", "%25"));
    }
    let mut out: Vec<Finding> = Vec::new();
    for (det, techniques) in o.get("Signs").and_then(|s| s.as_array()).into_iter().flatten().filter_map(|s| of(s.as_str()?, &o)) {
        match out.iter_mut().find(|f| f.det == det) {
            Some(f) => {
                let all = f.techniques.get_or_insert_with(Vec::new);
                techniques.iter().for_each(|t| if !all.contains(t) { all.push(t) });
            }
            None => out.push(Finding::new(det).mitre(techniques)),
        }
    }
    if out.is_empty() {
        out.push(Finding::fact());
    }
    out[0].objects.push(("Kubernetes", o));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn told(t: &str) -> (Vec<(&'static str, Vec<&'static str>)>, Value) {
        let f = findings(&format!("{}KUBE {}", TAG, t));
        assert!(f[1..].iter().all(|f| f.objects.is_empty()));
        (f.iter().map(|f| (f.det, f.techniques.clone().unwrap_or_default())).collect(), Value::Object(f[0].objects[0].1.clone()))
    }

    #[test]
    fn requests() {
        assert_eq!(told("signs=\"exec\" verb=\"create\" resource=\"pods\" subresource=\"exec\" namespace=\"shop\" object=\"web\" user=\"kubernetes-admin\" groups=\"system:masters,system:authenticated\" \
                         source_ip=\"192.0.2.7\" code=101 decision=allow audit_id=\"a-1\" to=\"app\" command=6964202D61 agent=\"kubectl/v1.38\""),
                   (vec![("DET-203", vec!["T1609", "T1059.013"])],
                    json!({"Signs": ["exec"], "Verb": "create", "Resource": "pods", "Subresource": "exec", "Namespace": "shop", "Object": "web", "User": "kubernetes-admin",
                           "Groups": ["system:masters", "system:authenticated"], "SourceIp": "192.0.2.7", "Code": 101, "Decision": "allow", "AuditId": "a-1", "To": "app", "Command": "id -a",
                           "UserAgent": "kubectl/v1.38"})));
        // one request, several detections: each technique once
        let (dets, o) = told("signs=\"daemonset,host_pid,impersonation,privileged,system_namespace\" resource=\"daemonsets\" images=\"a:1,b:2\" code=201");
        assert_eq!(dets, [("DET-205", vec!["T1543.005", "T1610"]), ("DET-204", vec!["T1610", "T1611"]), ("DET-209", vec!["T1078"])]);
        assert_eq!(o["Images"], json!(["a:1", "b:2"]));
        let only = |t: &str| told(t).0;
        assert_eq!((only("signs=\"refused\" code=401 refused=50 distinct=1"), only("signs=\"refused\" code=403 refused=50 distinct=9")), (vec![("DET-211", vec!["T1110"])], vec![("DET-210", vec!["T1613"])]));
        assert_eq!(told("signs=\"audit_log_cut\" file=\"/var/log/a.log\""), (vec![("DET-214", vec!["T1685.006"])], json!({"Signs": ["audit_log_cut"], "File": "/var/log/a.log"})));
    }

    #[test]
    fn what_was_made_and_taken_away() {
        let only = |t: &str| told(t).0;
        for (sign, det, technique) in [("image_changed", "DET-204", vec!["T1610"]), ("token_stored", "DET-207", vec!["T1528", "T1098"]), ("role_deleted", "DET-208", vec!["T1531"]), ("binding_deleted", "DET-208", vec!["T1531"]),
                                       ("api_service_changed", "DET-212", vec!["T1685"]), ("network_policy_changed", "DET-212", vec!["T1686"]), ("network_policy_deleted", "DET-212", vec!["T1686"]),
                                       ("audit_log_late", "DET-214", vec!["T1685.006"])] {
            assert_eq!(only(&format!("signs=\"{}\" resource=\"x\"", sign)), [(det, technique)]);
        }
        let (_, o) = told("signs=\"csr_approved\" requester=\"bob\" cert_user=\"eve\" cert_groups=\"system:masters,ops\"");
        assert_eq!(o, json!({"Signs": ["csr_approved"], "Requester": "bob", "CertificateUser": "eve", "CertificateGroups": ["system:masters", "ops"]}));
        let (_, o) = told("signs=\"network_policy_deleted\" verb=\"deletecollection\" api_group=\"crd.projectcalico.org\" resource=\"networkpolicies\" selector=\"labelSelector=a=b&limit=5\"");
        assert_eq!(o, json!({"Signs": ["network_policy_deleted"], "Verb": "deletecollection", "ApiGroup": "crd.projectcalico.org", "Resource": "networkpolicies", "Selector": "labelSelector=a=b&limit=5"}));
        let (_, o) = told("signs=\"data_deleted\" code=504 decision=allow outcome=\"unknown\"");
        assert_eq!(o, json!({"Signs": ["data_deleted"], "Code": 504, "Decision": "allow", "Outcome": "unknown"}));
        let (_, o) = told("signs=\"daemonset\" command=6964202D61 accounts=\"deployer\" secrets=\"db,tls\" dry_run=\"yes\" moved=\"yes\" right=\"log\" objects=11");
        assert_eq!(o, json!({"Signs": ["daemonset"], "Command": "id -a", "ServiceAccounts": ["deployer"], "Secrets": ["db", "tls"], "DryRun": "yes", "Moved": "yes", "Right": "log", "Objects": 11}));
    }

    /// The groups of a directory have commas in their names, and a name that somebody has chosen must not look like two.
    #[test]
    fn names_with_a_comma() {
        let lists = |t: &str| {
            let o = told(t).1;
            (o["Groups"].clone(), o["Subjects"].clone())
        };
        let named = (json!(["cn=ops,ou=it", "system:authenticated"]), json!(["Group:a,User:b", "User:100%25,", "User:%252C"]));
        let of = |groups: &str, subjects: &str| lists(&format!("signs=\"binding_changed\" groups={} subjects={}", groups, subjects));
        let (groups, subjects) = ("cn=ops%2Cou=it,system:authenticated", "Group:a%2CUser:b,User:100%25%2C,User:%252C");
        // in quotes, as Laurel writes the message
        let quoted = |t: &str| format!("\"{}\"", auditd_modular::laurel_encode(t.as_bytes()));
        assert_eq!(of(&quoted(groups), &quoted(subjects)), named);
        // the kernel's way of writing a text with odd characters: the same text in hexadecimal digits
        let hex = |t: &str| t.bytes().map(|b| format!("{:02X}", b)).collect::<String>();
        assert_eq!(of(&hex(groups), &hex(subjects)), named);
        // a command is one text, and no list
        assert_eq!(told("signs=\"exec\" command=\"date %2b%252C\"").1["Command"], json!("date %2b%252C"));
    }

    #[test]
    fn what_depends_on_the_object() {
        let of = |t: &str| told(t).0[0].clone();
        assert_eq!(of("signs=\"proxy\" resource=\"nodes\" to=\"/run/shop/web/app\""), ("DET-203", vec!["T1609"]));
        assert_eq!((of("signs=\"proxy\" resource=\"nodes\" to=\"/pods\"").0, of("signs=\"proxy\" resource=\"nodes\"").0, of("signs=\"proxy\" resource=\"nodes\" to=\"/portForward/a/b\"").1), ("DET-210", "DET-210", vec!["T1572"]));
        // facts: the object is told, and no detection
        assert_eq!((of("signs=\"proxy\" resource=\"services\" to=\"/run\""), of("signs=\"token_review\"")), (("", vec![]), ("", vec![])));
        assert_eq!((of("signs=\"oversize\" resource=\"pods\"").0, of("signs=\"oversize\" resource=\"namespaces\"").0), ("DET-204", "DET-212"));
        assert_eq!(told("signs=\"oversize,role_changed\" resource=\"clusterroles\"").0, [("DET-208", vec!["T1098.006"])]);
        assert_eq!((of("signs=\"daemonset,not_logged\" resource=\"daemonsets\"").0, of("signs=\"not_logged\" resource=\"namespaces\"").0), ("DET-205", "DET-212"));
        assert_eq!(told("signs=\"kubelet_api\" resource=\"subjectaccessreviews\" requester=\"jane\" granted=\"no\""),
                   (vec![("DET-203", vec!["T1609"])], json!({"Signs": ["kubelet_api"], "Resource": "subjectaccessreviews", "Requester": "jane", "Granted": "no"})));
        assert_eq!(told("signs=\"csr_approved,not_logged\" resource=\"certificatesigningrequests\"").0, [("DET-213", vec!["T1098"])]);
        for (sign, group, resource, technique) in [("admission_changed", "admissionregistration.k8s.io", "validatingwebhookconfigurations", "T1685"), ("api_service_changed", "apiregistration.k8s.io", "apiservices", "T1685"),
                                                   ("network_policy_changed", "networking.k8s.io", "networkpolicies", "T1686"), ("network_policy_changed", "cilium.io", "ciliumclusterwidenetworkpolicies", "T1686")] {
            assert_eq!(told(&format!("signs=\"{},not_logged\" api_group=\"{}\" resource=\"{}\"", sign, group, resource)).0, [("DET-212", vec![technique])], "{}", resource);
        }
        // a session whose URI was too long is a session, and no workload; what was asked of a kubelet that way can have been a command
        assert_eq!(told("signs=\"exec,oversize\" resource=\"pods\" subresource=\"exec\"").0, [("DET-203", vec!["T1609", "T1059.013"])]);
        assert_eq!((told("signs=\"oversize,proxy\" resource=\"nodes\" subresource=\"proxy\"").0, of("signs=\"oversize,proxy\" resource=\"services\" subresource=\"proxy\"").0), (vec![("DET-203", vec!["T1609"]), ("DET-210", vec!["T1613"])], ""));
        assert_eq!((of("signs=\"oversize\" resource=\"namespaces\" subresource=\"status\"").0, of("signs=\"not_logged\" resource=\"persistentvolumes\"").0), ("DET-212", "DET-204"));
        assert_eq!(of("signs=\"proxy\" resource=\"nodes\" to=\"/checkpoint/shop/web/app\"").0, "DET-203");
        assert!(findings("auditd-modular-contwatch INFO kube audit=/x").is_empty() && findings("auditd-modular-contwatch ENGINE act=pull").is_empty());
    }
}
