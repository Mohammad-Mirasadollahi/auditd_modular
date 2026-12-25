//! More tests of kube.rs: what somebody does to stay unseen, and what a healthy cluster does all day.

use std::io::{Seek, SeekFrom};

use super::*;
use crate::output::SENT;

const RUNNER: &str = "system:serviceaccount:ops:runner";
const LABEL: &str = "/metadata/labels/pod-security.kubernetes.io~1enforce";
/// What a pod with all power over its host has in "spec"
const POWER: &str = r#""hostPID":true,"containers":[{"image":"evil","securityContext":{"privileged":true}}],"volumes":[{"hostPath":{"path":"/"}}]"#;

/// One request, as the API server writes it.
#[derive(Clone, Copy)]
struct Ask<'a> {
    user: &'a str,
    ip: &'a str,
    verb: &'a str,
    /// group/resource/subresource
    what: &'a str,
    /// namespace/name
    on: &'a str,
    uri: &'a str,
    code: i64,
    stage: &'a str,
    level: &'a str,
    body: &'a str,
    answer: &'a str,
    /// "Success" where the answer is no object
    status: &'a str,
    /// of a pod's token: the number of the pod
    pod: &'a str,
    /// in whose name
    acts: &'a str,
    reason: &'a str,
    message: &'a str,
    time: &'a str,
}

const ASK: Ask = Ask {
    user: "jane", ip: "192.0.2.1", verb: "get", what: "/pods/", on: "shop/web", uri: "/x", code: 200, stage: "ResponseComplete", level: "Request", body: "", answer: "", status: "",
    pod: "", acts: "", reason: "", message: "", time: "2026-01-31T12:34:56",
};

impl Ask<'_> {
    fn line(&self) -> String {
        let (w, o): (Vec<&str>, Vec<&str>) = (self.what.split('/').collect(), self.on.split('/').collect());
        let groups = match self.user {
            "" => "",
            ANONYMOUS => "\"system:unauthenticated\"",
            u if u.starts_with("system:serviceaccount:") => "\"system:serviceaccounts\",\"system:authenticated\"",
            u if u.starts_with("system:node:") => "\"system:nodes\",\"system:authenticated\"",
            _ => "\"system:authenticated\"",
        };
        let part = |key: &str, value: &str| if value.is_empty() { String::new() } else { format!(r#""{}":{},"#, key, value) };
        let pod = if self.pod.is_empty() { String::new() } else { format!(r#","extra":{{"authentication.kubernetes.io/pod-name":["web-0"],"authentication.kubernetes.io/pod-uid":["{}"]}}"#, self.pod) };
        let status = [("status", self.status), ("message", self.message)].iter().filter(|x| !x.1.is_empty()).map(|x| format!("\"{}\":{},", x.0, serde_json::to_string(x.1).unwrap())).collect::<String>();
        let acts = if self.acts.is_empty() { String::new() } else { format!(r#""impersonatedUser":{{"username":"{}"}},"#, self.acts) };
        let end = if self.stage == "RequestReceived" {
            String::new()
        } else {
            let decision = match self.code { 401 => String::new(), 403 => "\"authorization.k8s.io/decision\":\"forbid\",".into(), _ => "\"authorization.k8s.io/decision\":\"allow\",".to_string() };
            format!(r#""responseStatus":{{"metadata":{{}},{}"code":{}}},"annotations":{{{}"authorization.k8s.io/reason":"{}"}},"#, status, self.code, decision, self.reason)
        };
        format!(r#"{{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"{}","auditID":"x","stage":"{}","requestURI":"{}","verb":"{}","user":{{"username":"{}","groups":[{}]{}}},{}"sourceIPs":["{}"],"objectRef":{{"resource":"{}","namespace":"{}","name":"{}","apiGroup":"{}","subresource":"{}"}},{}{}{}"requestReceivedTimestamp":"{}.000000Z","userAgent":"curl/8"}}"#,
                self.level, self.stage, self.uri, self.verb, self.user, groups, pod, acts, self.ip, w[1], o[0], o[1], w[0], w[2], end, part("requestObject", self.body), part("responseObject", self.answer), self.time)
    }

    /// The record of it.
    fn to(&self, k: &mut Kube) -> String {
        k.line(self.line().as_bytes(), true).unwrap_or_default()
    }

    fn told(&self) -> String {
        self.to(&mut Kube::default())
    }

    /// Its signs, when it is the first request of all.
    fn signs(&self) -> String {
        signs_of(&self.told())
    }
}

fn signs_of(record: &str) -> String {
    record.split(' ').nth(1).unwrap_or("").trim_start_matches("signs=").to_string()
}

/// A patch, done.
fn patch<'a>(what: &'a str, body: &'a str) -> Ask<'a> {
    Ask { verb: "patch", what, on: if what == "/namespaces/" { "shop/shop" } else { "shop/web" }, body, ..ASK }
}

/// 300 requests in five hours: how many records.
fn all_day(k: &mut Kube, mut one: impl FnMut(&mut Kube, usize, &str) -> String) -> usize {
    (0..300).filter(|i| !one(k, *i, &format!("2026-01-31T{:02}:{:02}:56", 5 + i / 60, i % 60)).is_empty()).count()
}

fn workload(spec: &str) -> String {
    format!(r#"{{"spec":{{"template":{{"spec":{{{}}}}}}}}}"#, spec)
}

#[test]
fn a_name_that_cannot_be_read() {
    // the server makes U+FFFD of it, and does all the rest: with it everything is told as without it
    for odd in [r#""\ud800":1,"#, r#""\udc00\ud800":1,"#, r#""a\\\ud83d":"\ud83d","#, r#""\ud83d\u0041":[],"#, "\"@\":\"@\","] {
        let same = |what: &str, body: &str| {
            let l = patch(what, &body.replace('^', odd)).line();
            let bytes: Vec<u8> = l.bytes().map(|b| if b == b'@' { 0xFF } else { b }).collect();
            let r = signs_of(&Kube::default().line(&bytes, true).unwrap_or_default());
            assert!(!r.is_empty() && r == patch(what, &body.replace('^', "")).signs(), "{} {} {:?}", what, body, r);
        };
        for body in [r#"{^"spec":{"template":{"spec":{*}}}}"#, r#"{"spec":{"template":{"spec":{^*}}}}"#, r#"{"spec":{"template":{^"metadata":{^"annotations":{"container.apparmor.security.beta.kubernetes.io/a":"unconfined"}}}}}"#] {
            same("apps/deployments/", &body.replace('*', POWER));
        }
        same("apps/deployments/", r#"[{^"op":"add","path":"/spec/template/spec/hostPID","value":true}]"#);
        same("/namespaces/", r#"{^"metadata":{^"labels":{^"pod-security.kubernetes.io/enforce":"privileged"}}}"#);
        same("/namespaces/", &format!(r#"[{{^"op":"remove","path":"{}"}}]"#, LABEL));
        same("certificates.k8s.io/certificatesigningrequests/approval", r#"{^"status":{^"conditions":[{^"type":"Approved"}]}}"#);
    }
    // whole characters stay as they are, and an escaped backslash begins nothing
    for (from, to) in [(r"\ud83d\ude00 \\ud800 \u00e9", r"\ud83d\ude00 \\ud800 \u00e9"), (r"\ud800", r"\ufffd"), (r"\\\udfff\ud800\ud83d\ude00", r"\\\ufffd\ufffd\ud83d\ude00"), (r"\ud800\n\uD8", r"\ufffd\n\uD8")] {
        assert_eq!(readable(from.as_bytes()), to);
    }
    for s in [r"\ud800\udc00\\\ud800\u12", "\u{e9}\\u\u{e9}\\ud8\u{e9}0\\"] {
        (0..s.len()).for_each(|i| assert!(!readable(&s.as_bytes()[i..]).is_empty() && readable(&s.as_bytes()[..i]).len() <= 3 * i));
    }
    // what cannot be read all the same is said, and not taken for nothing
    let bad = RawValue::from_string(r#"{"\ud800":1}"#.into()).unwrap();
    assert!(level(Some(&bad)).is_none() && Op::of(&bad).is_none() && opened(Some(&bad)).is_none() && Posture::of(Some(&bad)).signs.contains("oversize"));
}

#[test]
fn a_json_patch_as_the_server_reads_it() {
    let space = |ops: &str| patch("/namespaces/", &ops.replace('^', LABEL)).signs();
    for ops in [
        // what stands before the first "/" is not looked at
        r#"[{"op":"add","path":"x^","value":"privileged"}]"#, r#"[{"op":"remove","path":"x^"}]"#, r#"[{"op":"move","from":"x^","path":"/metadata/annotations/x"}]"#,
        // "remove", "copy" and "move" have no value
        r#"[{"op":"remove","path":"^","value":"restricted"}]"#, r#"[{"op":"copy","from":"/metadata/annotations/x","path":"^","value":"restricted"}]"#,
        r#"[{"op":"move","from":"/metadata/annotations/x","path":"/metadata/labels","value":{"pod-security.kubernetes.io/enforce":"restricted"}}]"#,
        // all of the object
        r#"[{"op":"replace","path":"","value":{"metadata":{"labels":{}}}}]"#,
    ] {
        assert_eq!(space(ops), "pod_security_changed", "{}", ops);
    }
    for ops in [r#"[{"op":"add","path":"^","value":"restricted","from":"^"}]"#, r#"[{"op":"test","path":"^","value":"privileged"},{"op":"test","path":"","from":"^"}]"#, r#"[{"op":"add","path":"^/x","value":"privileged"}]"#] {
        assert_eq!(space(ops), "", "{}", ops);
    }
    let web = |ops: &str| patch("apps/deployments/", ops).signs();
    for (ops, signs) in [
        (r#"[{"op":"add","path":"x/spec/template/spec/hostPID","value":true}]"#, "host_pid"),
        (r#"[{"op":"copy","from":"/spec/template/spec/enableServiceLinks","path":"/spec/template/spec/hostPID","value":false}]"#, "host_pid"),
        // a place in a list can be counted from its end
        (r#"[{"op":"add","path":"/spec/template/spec/containers/0/securityContext/capabilities/add/-1","value":"SYS_ADMIN"}]"#, "capability"),
        (r#"[{"op":"add","path":"/spec/template/spec/containers/-1/securityContext/capabilities/add/-","value":"SYS_ADMIN"}]"#, "capability"),
        // the older way to say that a container has no profile
        (r#"[{"op":"add","path":"/spec/template/metadata/annotations/container.apparmor.security.beta.kubernetes.io~1a","value":"unconfined"}]"#, "unconfined"),
        (r#"[{"op":"add","path":"/spec/template/metadata/annotations","value":{"container.apparmor.security.beta.kubernetes.io/a":"unconfined"}}]"#, "unconfined"),
        (r#"[{"op":"add","path":"/spec/template/metadata","value":{"annotations":{"container.apparmor.security.beta.kubernetes.io/a":"unconfined"}}}]"#, "unconfined"),
        (r#"[{"op":"copy","from":"/metadata/annotations/x","path":"/spec/template/metadata/annotations/container.apparmor.security.beta.kubernetes.io~1a"}]"#, "unconfined"),
        (r#"[{"op":"add","path":"/spec/template/metadata/annotations/a","value":"unconfined"},{"op":"move","from":"/metadata/labels/a","path":"/metadata/labels/b"}]"#, ""),
        // put where nobody looks, and moved to where it counts
        (r#"[{"op":"add","path":"/metadata/x","value":{"hostPID":true}},{"op":"move","from":"/metadata/x","path":"/spec/template/spec"}]"#, "oversize"),
        (r#"[{"op":"move","from":"/metadata/x","path":"/spec/template/metadata"}]"#, "oversize"),
        (r#"[{"op":"remove","path":"/spec/template/spec/hostPID","value":true},{"op":"test","path":"/spec/template/spec/hostIPC","value":true},7]"#, ""),
        // a name that stands there twice: the server puts both together
        (r#"[{"op":"replace","path":"/spec/template/spec/containers/0","value":{"image":"a","securityContext":{"privileged":true},"securityContext":{}}}]"#, "oversize"),
        (r#"[{"op":"add","path":"/spec/template/spec/volumes/-","value":{"name":"a","hostPath":{"path":"/"},"host\u0050ath":null}}]"#, "oversize"),
        (r#"[{"op":"add","path":"/spec/template/metadata","value":{"annotations":{"container.apparmor.security.beta.kubernetes.io/a":"unconfined"},"annotations":{}}}]"#, "oversize"),
    ] {
        assert_eq!(web(ops), signs, "{}", ops);
    }
    assert_eq!(space(r#"[{"op":"replace","path":"/metadata","value":{"labels":{"pod-security.kubernetes.io/enforce":"privileged"},"labels":{"pod-security.kubernetes.io/enforce":"baseline"}}}]"#), "oversize");
    // a line of nothing but operations: they are looked at one by one
    let many = format!("[{}{{}}]", "{},".repeat(LONGEST / 3 - 500));
    assert_eq!(web(&many), "");
}

#[test]
fn a_patch_that_empties_the_labels() {
    let space = |body: &str| patch("/namespaces/", body).signs();
    for body in [
        r#"{"$patch":"replace","metadata":{"name":"shop"}}"#, r#"{"metadata":{"$patch":"replace","labels":{"a":"b"}}}"#, r#"{"metadata":{"labels":{"$patch":"delete","pod-security.kubernetes.io/enforce":"restricted"}}}"#,
        r#"{"metadata":{"labels":{"$retainKeys":["kubernetes.io/metadata.name"]}}}"#, r#"{"metadata":{"$retainKeys":["name","uid"],"name":"shop"}}"#, r#"{"metadata":null}"#,
    ] {
        assert_eq!(space(body), "pod_security_changed", "{}", body);
    }
    for body in [
        r#"{"$patch":"replace","metadata":{"labels":{"pod-security.kubernetes.io/enforce":"baseline"}}}"#, r#"{"metadata":{"labels":{"$retainKeys":["pod-security.kubernetes.io/enforce"]}}}"#,
        r#"{"metadata":{"$retainKeys":["labels"]}}"#, r#"{"spec":{"$patch":"replace"}}"#, r#"{"metadata":{"annotations":null}}"#,
    ] {
        assert_eq!(space(body), "", "{}", body);
    }
}

#[test]
fn labels_that_are_changed_by_a_side_door() {
    let body = r#"{"metadata":{"labels":{"pod-security.kubernetes.io/enforce":"privileged"}}}"#;
    for sub in ["/namespaces/status", "/namespaces/finalize", "/namespaces/"] {
        assert_eq!((Ask { on: "shop/shop", ..patch(sub, body) }.signs(), Ask { verb: "update", on: "shop/shop", ..patch(sub, body) }.signs()), ("pod_security_changed".into(), "pod_security_changed".into()));
    }
    // the namespace controller sends all of a namespace that is being deleted. That it is, nobody can make up: one that is made with such a time is an ordinary one
    let going = r#"{"metadata":{"deletionTimestamp":"2026-01-31T12:34:56Z","labels":{"pod-security.kubernetes.io/enforce":"privileged"}},"status":{"phase":"Terminating"}}"#;
    let of = |verb, what| Ask { user: "system:serviceaccount:kube-system:namespace-controller", verb, on: "shop/shop", ..patch(what, going) }.signs();
    assert_eq!((of("update", "/namespaces/status"), of("update", "/namespaces/finalize"), of("update", "/namespaces/")), (String::new(), String::new(), String::new()));
    assert_eq!((of("create", "/namespaces/"), of("patch", "/namespaces/status")), ("pod_security_changed".into(), "pod_security_changed".into()));
    // the server never writes the end of a patch in YAML
    let mut k = Kube::default();
    assert!(Ask { stage: "RequestReceived", on: "shop/shop", ..patch("/namespaces/status", "") }.to(&mut k).is_empty() && k.overdue(Duration::ZERO)[0].contains("signs=not_logged "));
}

#[test]
fn the_path_behind_a_proxy() {
    let node = |uri: &str| Ask { verb: "create", what: "/nodes/proxy", on: "/n1", uri, ..ASK }.told();
    for path in ["/run/shop/web/app", "//run/shop/web/app", "/pods/../run/shop/web/app", "/pods/%2e%2e/run/shop//web/app", "/./run/shop/web/./app", "/pods%2F..%2Frun/shop/web/app", "/%72un/shop/web/app/", "/../run/shop/web/app"] {
        let r = node(&format!("/api/v1/nodes/n1/proxy{}?cmd=id+-u", path));
        assert!(r.contains(&format!(" to=\"/run/shop/web/app\" command={} ", text(b"id -u"))), "{} {}", path, r);
    }
    assert!(node("/api/v1/nodes/proxy-1/%70roxy/exec/shop/web/app?command=sh&command=-c&command=id").contains(&format!(" to=\"/exec/shop/web/app\" command={} ", text(b"sh -c id"))));
    assert!(node("/api/v1/nodes/n1/proxy").contains("signs=proxy ") && !node("/api/v1/nodes/n1/proxy/").contains(" to="));
    let web = Ask { what: "/pods/proxy", uri: "/api/v1/namespaces/shop/pods/web:8080/proxy/a+b/%2e%2E/admin?x=/proxy/", ..ASK }.told();
    assert!(web.contains(" to=\"/admin\" "), "{}", web);
    // one harmless request does not hide the next, whoever asks
    for user in ["jane", RUNNER] {
        let mut k = Kube::default();
        let mut ask = |node: &str, path: &str| !Ask { user, what: "/nodes/proxy", on: &format!("/{}", node), uri: &format!("/api/v1/nodes/{}/proxy{}", node, path), ..ASK }.to(&mut k).is_empty();
        assert!(ask("n1", "//healthz") && ask("n1", "//run/kube-system/etcd-n1/etcd?cmd=cat+/etc/shadow") && ask("n1", "/run/shop/web/app?cmd=true"));
        assert!(ask("n1", "/run/shop/web/app?cmd=id") && ask("n2", "/run/shop/web/app?cmd=id") && ask("n1", "/pods/../exec/shop/web/app?command=id") && !ask("n1", "/run/shop/web/app?cmd=id"));
        assert!(ask("n1", "/pods") && ask("n1", "/containerLogs/shop/web/app"));
    }
    // a monitoring service asks every node for its numbers
    let mut k = Kube::default();
    let n = all_day(&mut k, |k, i, time| Ask { user: RUNNER, what: "/nodes/proxy", on: &format!("/n{}", i % 50), uri: &format!("/api/v1/nodes/n{}/proxy/metrics/cadvisor", i % 50), time, ..ASK }.to(k));
    assert_eq!(n, 1);
}

#[test]
fn a_volume_that_is_a_directory_of_a_node() {
    let volume = |path: &str| format!(r#"{{"spec":{{"capacity":{{"storage":"1Gi"}},"hostPath":{{"path":"{}"}}}}}}"#, path);
    let made = |body: &str| Ask { verb: "create", what: "/persistentvolumes/", on: "/pv", code: 201, body, ..ASK }.told();
    let r = made(&volume("/etc/kubernetes"));
    assert!(r.contains("signs=host_path ") && r.contains(" host_paths=\"/etc/kubernetes\" "), "{}", r);
    assert_eq!((signs_of(&made(&volume("/"))), signs_of(&made(&volume("/run/containerd/containerd.sock"))), signs_of(&made(r#"{"spec":{"local":{"path":"/mnt/a"}}}"#))), ("host_root".into(), "runtime_socket".into(), "host_path".into()));
    assert_eq!((signs_of(&made(r#"{"spec":{"csi":{"driver":"x"}}}"#)), signs_of(&made("null"))), (String::new(), "oversize".into()));
    // a patch that has made it; one that changes it cannot change this; and one whose end the server has not written
    let patched = |code| Ask { code, on: "/pv", ..patch("/persistentvolumes/", &volume("/")) }.signs();
    assert_eq!((patched(201), patched(200)), ("host_root".into(), String::new()));
    let mut k = Kube::default();
    Ask { stage: "RequestReceived", on: "/pv", ..patch("/persistentvolumes/", "") }.to(&mut k);
    assert!(k.overdue(Duration::ZERO)[0].contains("signs=not_logged "));
    // a provisioner makes one after the other in its directory; with its login somebody makes one for another
    let mut k = Kube::default();
    let mut by = |path: &str, name: &str| Ask { user: "system:serviceaccount:local-path-storage:provisioner", verb: "create", what: "/persistentvolumes/", on: &format!("/{}", name), code: 201, body: &volume(path), ..ASK }.to(&mut k);
    let n = (0..50).filter(|i| !by(&format!("/var/lib/rancher/k3s/storage/pvc-{}", i), &format!("pvc-{}", i)).is_empty()).count();
    assert!(n == NAMES + 1 && !by("/etc", "a").is_empty() && !by("/root", "b").is_empty() && !by("/var/lib/kubelet/pki", "c").is_empty());
}

#[test]
fn a_secret_that_waits_for_its_end() {
    // a finalizer holds it back, or its dependents: the answer is the secret
    let gone = |code, status| Ask { verb: "delete", what: "/secrets/", on: "shop/db", code, status, ..ASK }.signs();
    assert_eq!((gone(200, ""), gone(202, ""), gone(200, "Success"), gone(403, "Failure"), gone(404, "Failure")), ("secret_read".into(), "secret_read".into(), String::new(), String::new(), String::new()));
}

#[test]
fn which_object_it_was() {
    let mut k = Kube::default();
    let mut runner = |verb: &str, what: &str, on: &str| !Ask { user: RUNNER, verb, what, on, code: 201, ..ASK }.to(&mut k).is_empty();
    for (verb, what) in [("create", "/pods/exec"), ("create", "/pods/attach"), ("get", "/pods/portforward"), ("create", "/serviceaccounts/token"), ("create", "/serviceaccounts/"), ("delete", "/persistentvolumeclaims/"),
                         ("delete", "snapshot.storage.k8s.io/volumesnapshots/"), ("delete", "rbac.authorization.k8s.io/rolebindings/"), ("delete", "networking.k8s.io/networkpolicies/"), ("patch", "/pods/ephemeralcontainers"),
                         ("get", "/services/proxy"), ("create", "/pods/proxy")] {
        assert!(runner(verb, what, "shop/a") && runner(verb, what, "shop/b") && !runner(verb, what, "shop/a"), "{} {}", verb, what);
    }
    // all of them at once is something else than one
    assert!(runner("deletecollection", "/persistentvolumeclaims/", "shop/"));
    // reading: many by turns
    assert!(runner("get", "/secrets/", "shop/a") && !runner("get", "/secrets/", "shop/b"));

    let space = |k: &mut Kube, name: &str| Ask { user: RUNNER, verb: "create", what: "/namespaces/", on: &format!("/{}", name), code: 201, body: r#"{"metadata":{"labels":{"pod-security.kubernetes.io/enforce":"privileged"}}}"#, ..ASK }.to(k);
    assert!(!space(&mut k, "a").is_empty() && !space(&mut k, "b").is_empty() && space(&mut k, "b").is_empty());
    let approve = |k: &mut Kube, name: &str| Ask { user: RUNNER, verb: "update", what: "certificates.k8s.io/certificatesigningrequests/approval", on: &format!("/{}", name),
        body: r#"{"spec":{"signerName":"kubernetes.io/kube-apiserver-client-kubelet","username":"system:bootstrap:abcdef"},"status":{"conditions":[{"type":"Approved"}]}}"#, ..ASK }.to(k);
    assert!(!approve(&mut k, "node-1").is_empty() && !approve(&mut k, "node-2").is_empty() && approve(&mut k, "node-2").is_empty());
}

#[test]
fn many_objects_in_a_day() {
    // a build service opens a session in each of its pods, and a provisioner deletes the volume of each claim
    let day = |ask: Ask| {
        let (mut k, mut all) = (Kube::default(), Vec::new());
        let n = all_day(&mut k, |k, i, time| {
            let r = Ask { on: &format!("ci/{}", i), time, ..ask }.to(k);
            all.push(r.clone());
            r
        });
        let last = all.iter().rev().find(|r| !r.is_empty()).unwrap().clone();
        (n, last, k)
    };
    let attach = Ask { user: RUNNER, verb: "create", what: "/pods/attach", code: 101, stage: "ResponseStarted", uri: "/x/attach?container=build", ..ASK };
    let (n, last, mut k) = day(attach);
    assert!(n == NAMES + 1 && last.contains(" objects=11 ") && last.contains(" object=\"10\""), "{} {}", n, last);
    // another command, another container, another namespace and the next day are something new
    assert!(!Ask { uri: "/x/attach?container=vault", on: "ci/299", time: "2026-01-31T12:00:01", ..attach }.to(&mut k).is_empty() && !Ask { on: "shop/a", time: "2026-01-31T12:00:02", ..attach }.to(&mut k).is_empty());
    assert!(!Ask { on: "ci/300", time: "2026-02-01T00:00:01", ..attach }.to(&mut k).is_empty() && Ask { on: "ci/0", time: "2026-02-01T00:00:02", ..attach }.to(&mut k).is_empty());
    assert_eq!(day(Ask { user: RUNNER, verb: "delete", what: "/persistentvolumes/", ..ASK }).0, NAMES + 1);
    // a person is somebody else: each of them
    assert_eq!(day(Ask { user: "jane", ..attach }).0, 300);
    // the accounts of the controllers, some of which may do everything
    let mut k = Kube::default();
    let n = all_day(&mut k, |k, i, time| Ask { user: RUNNER, verb: "create", what: "/serviceaccounts/token", on: &format!("kube-system/{}", i % 40), code: 201, time, ..ASK }.to(k));
    assert_eq!(n, 40);
    for i in 0..IDENTITIES * 2 {
        Ask { on: &format!("ns{}/a", i), stage: "ResponseComplete", ..attach }.to(&mut k);
    }
    assert!(k.names.len() <= IDENTITIES);
}

#[test]
fn what_was_done_first_and_what_then() {
    let mut k = Kube::default();
    let as_admin = |ask: Ask, k: &mut Kube| !k.line(ask.line().replace("\"sourceIPs\"", r#""impersonatedUser":{"username":"admin"},"sourceIPs""#).as_bytes(), true).unwrap_or_default().is_empty();
    assert!(as_admin(ASK, &mut k) && as_admin(Ask { verb: "delete", ..ASK }, &mut k) && as_admin(Ask { verb: "deletecollection", on: "shop/", ..ASK }, &mut k) && !as_admin(Ask { verb: "list", on: "b/", ..ASK }, &mut k));
    let anonymous = |verb: &str, what: &str, k: &mut Kube| !Ask { user: ANONYMOUS, verb, what, on: "shop/", ..ASK }.to(k).is_empty();
    assert!(anonymous("list", "/pods/", &mut k) && anonymous("delete", "/pods/", &mut k) && !anonymous("get", "/pods/", &mut k));
    let secrets = |verb: &str, stage: &str, k: &mut Kube| !Ask { user: RUNNER, verb, what: "/secrets/", on: "shop/", stage, ..ASK }.to(k).is_empty();
    // who wants to stay informed lists them first, and watches then
    assert!(secrets("list", "ResponseComplete", &mut k) && !secrets("watch", "ResponseStarted", &mut k) && secrets("deletecollection", "ResponseComplete", &mut k));
}

#[test]
fn another_command_in_the_same_workload() {
    let mut k = Kube::default();
    let mut runner = |verb: &str, what: &str, body: &str| Ask { user: RUNNER, verb, what, on: "ci/", code: 201, body, ..ASK }.to(&mut k);
    let pod = |command: &str| format!(r#"{{"spec":{{"containers":[{{"image":"docker:dind","args":["-c","{}"],"command":["sh"],"securityContext":{{"privileged":true}}}}]}}}}"#, command);
    let r = runner("create", "/pods/", &pod("dockerd"));
    assert!(r.contains(&format!(" command={} ", text(b"sh -c dockerd"))) && runner("create", "/pods/", &pod("dockerd")).is_empty(), "{}", r);
    assert!(runner("create", "/pods/", &pod("nsenter -t1 -m sh")).contains(&format!(" command={} ", text(b"sh -c nsenter -t1 -m sh"))));
    // first something harmless
    for (what, up) in [("batch/cronjobs/", r#"{"spec":{"jobTemplate":^}}"#), ("apps/daemonsets/", "^")] {
        let change = |body: &str| up.replace('^', body);
        assert!(!runner("patch", what, r#"{"spec":{"suspend":false}}"#).is_empty() && !runner("patch", what, &change(&workload(r#""containers":[{"name":"a","command":["id"]}]"#))).is_empty());
        assert!(!runner("patch", what, &change(&workload(r#""containers":[{"name":"a","command":["sh"]}]"#))).is_empty() && runner("patch", what, r#"{"spec":{"suspend":false}}"#).is_empty());
    }
    // a batch system makes jobs of one image, each with its own arguments
    let n = all_day(&mut k, |k, i, time| Ask { user: RUNNER, verb: "create", what: "batch/jobs/", on: &format!("batch/run-{}", i), code: 201, body: &workload(&format!(r#""containers":[{{"image":"tool:1","args":["--id","{}"]}}]"#, i)), time, ..ASK }.to(k));
    assert_eq!(n, 1);
}

#[test]
fn a_token_that_lasts() {
    let manager = "system:kube-controller-manager";
    let by = |user: &str, verb: &str, on: &str, code: i64| signs_of(&Ask { user, verb, what: "/secrets/", on, code, level: "Metadata", ..ASK }.told());
    // the controller manager writes the token into the secret that somebody has made for it
    assert_eq!((by(manager, "update", "kube-system/a", 200), by(manager, "update", "kube-system/a", 409), by(RUNNER, "update", "kube-system/a", 200)), ("token_stored".into(), String::new(), String::new()));
    // a login by itself; the server takes it from there and by this name only
    let name = "kube-system/bootstrap-token-abcdef";
    assert_eq!((by("jane", "create", name, 201), by("jane", "update", name, 200), by("jane", "patch", name, 200), by("jane", "create", "shop/bootstrap-token-abcdef", 201)),
               ("token_stored".into(), "token_stored".into(), "secret_read,token_stored".into(), String::new()));
    let mut k = Kube::default();
    let mut two = |on: &str| !Ask { user: manager, verb: "update", what: "/secrets/", on, ..ASK }.to(&mut k).is_empty();
    assert!(two("shop/a") && two("shop/b") && !two("shop/a"));
}

#[test]
fn a_role_that_gets_more() {
    let role = |body: &str, k: &mut Kube| Ask { user: RUNNER, verb: "update", what: "rbac.authorization.k8s.io/clusterroles/", on: "/ops", body, ..ASK }.to(k);
    let rule = |group: &str, resource: &str, verb: &str| format!(r#"{{"rules":[{{"apiGroups":["{}"],"resources":["{}"],"verbs":["{}"]}}]}}"#, group, resource, verb);
    let mut k = Kube::default();
    // a harmless change first; the same again is the same
    assert!(!role(&rule("", "services", "get"), &mut k).is_empty() && role(&rule("", "services", "get"), &mut k).is_empty());
    for (group, resource, verb, grants) in [("", "pods", "create", "workloads"), ("apps", "*", "patch", "workloads"), ("batch", "cronjobs", "*", "workloads"), ("", "persistentvolumes", "create", "volumes"),
                                            ("", "pods/ephemeralcontainers", "patch", "exec"), ("", "namespaces", "update", "namespaces")] {
        let r = role(&rule(group, resource, verb), &mut k);
        assert!(r.contains(&format!(" grants=\"{}\"", grants)), "{} {}", resource, r);
    }
    // what has no name here is another role all the same, and so is one that gives its rights to others by a label
    assert!(!role(&rule("", "services", "delete"), &mut k).is_empty());
    let labelled = rule("", "services", "get").replacen('{', r#"{"metadata":{"labels":{"rbac.authorization.k8s.io/aggregate-to-view":"true"}},"#, 1);
    assert!(!role(&labelled, &mut k).is_empty() && !role(r#"{"rules":null,"aggregationRule":{"clusterRoleSelectors":[{}]}}"#, &mut k).is_empty());
}

#[test]
fn a_pod_with_a_new_address() {
    let at = |ip: &str, verb: &str, what: &str, on: &str, time: &str, k: &mut Kube| Ask { user: RUNNER, ip, verb, what, on, time: &format!("2026-01-31T{}:00", time), pod: "u1", ..ASK }.to(k);
    let mut k = Kube::default();
    assert!(at("10.42.1.7", "list", "/pods/", "shop/", "01:00", &mut k).is_empty());
    // its node was started again: what it reads all day is one record, and one more when it is clear that it has moved
    let mut n = Vec::new();
    for time in ["01:10", "01:50", "02:05", "09:00"] {
        for ns in 0..10 {
            for what in ["/pods/", "/configmaps/", "/services/", "apps/deployments/", "/events/"] {
                n.push(at("10.42.1.9", "list", what, &format!("ns{}/", ns), time, &mut k));
            }
        }
    }
    n.retain(|r| !r.is_empty());
    assert!(n.len() == 2 && !n[0].contains(" moved=") && n[1].contains(" first_ip=\"10.42.1.7\" moved=\"yes\" "), "{:?}", n);
    // what is changed is told, each kind of it
    let mut k = Kube::default();
    at("10.42.1.7", "list", "/pods/", "shop/", "01:00", &mut k);
    let mut thief = |verb: &str, what: &str, time: &str| at("198.51.100.9", verb, what, "shop/web", time, &mut k);
    assert!(!thief("get", "/pods/", "01:05").is_empty() && thief("get", "/services/", "01:05").is_empty() && !thief("delete", "apps/deployments/", "01:06").is_empty() && !thief("patch", "/services/", "01:06").is_empty());
    // an address from outside never becomes that of the pod, however long he waits; and what was read late is compared by its own time
    assert!(!thief("delete", "/services/", "23:00").contains(" moved=") && !at("10.42.9.9", "delete", "/services/", "shop/a", "00:30", &mut k).contains(" moved="));
    assert_eq!((seconds("2026-03-01T00:00:00.5Z") - seconds("2026-02-28T23:59:59Z"), seconds("2024-03-01T00:00:00Z") - seconds("2024-02-28T00:00:00Z"), seconds("2027-01-01T01:00:00Z") - seconds("2026-12-31T23:30:30Z")), (1, 172800, 5370));
    // the name of an old log has a time too; and nothing that stands there makes it panic
    assert_eq!((seconds("1970-01-01T00:00:00Z"), seconds("2026-01-31T12-34-56.789.log")), (0, 1_769_862_896));
    for odd in ["", "\u{e9}\u{e9}\u{e9}\u{e9}-99999-xx", "-999--9--9T-9--9--9", "+999-99-99T99:99:99", "9999-12-31T23:59:60Z"] {
        seconds(odd);
    }
}

#[test]
fn the_container_of_a_session() {
    let mut k = Kube::default();
    let mut exec = |user: &str, uri: &str| !Ask { user, verb: "create", what: "/pods/exec", code: 101, uri, ..ASK }.to(&mut k).is_empty();
    assert!(["jane", RUNNER].iter().all(|u| exec(u, "/x?command=sh&container=app") && exec(u, "/x?command=sh&container=vault") && !exec(u, "/x?command=sh&container=app")));
    // the URI is so long that the line is cut: the command is missing, that is said, and the next one is told too
    let mut k = Kube::default();
    let mut long = |time: &str| {
        let l = Ask { verb: "create", what: "/pods/exec", code: 101, uri: &format!("/x?a={}&command=sh", "\\u0026".repeat(LONGEST / 5)), time, ..ASK }.line();
        let mut x = Long::default();
        x.feed(l.as_bytes());
        k.line(&x.out, false).unwrap_or_default()
    };
    assert!(long("2026-01-31T12:34:56").contains("signs=exec,oversize ") && !long("2026-01-31T12:34:57").is_empty());
}

#[test]
fn the_image_of_a_pod_that_runs() {
    let image = r#"{"metadata":{"labels":{"a":"b"}},"spec":{"containers":[{"name":"web","image":"evil"}]}}"#;
    let by = |user: &str, verb: &str, code: i64, body: &str| signs_of(&Ask { user, verb, code, body, ..ASK }.told());
    assert_eq!((by("jane", "patch", 200, image), by(RUNNER, "patch", 200, image), by("jane", "update", 200, image), by("jane", "patch", 200, r#"[{"op":"replace","path":"/spec/containers/0/image","value":"evil"}]"#)),
               ("image_changed".into(), "image_changed".into(), "image_changed".into(), "image_changed".into()));
    // a pod that is made; an operator that sends all of its pod to change a label; the job controller, which counts the pods that have ended
    assert_eq!((by("jane", "create", 201, image), by("jane", "patch", 201, image), by(RUNNER, "update", 200, image)), (String::new(), String::new(), String::new()));
    assert_eq!(by("system:serviceaccount:kube-system:job-controller", "patch", 200, r#"{"metadata":{"$deleteFromPrimitiveList/finalizers":["batch.kubernetes.io/job-tracking"],"uid":"x"}}"#), "");
    let mut k = Kube::default();
    let mut pod = |on: &str| !Ask { user: RUNNER, on, ..patch("/pods/", image) }.to(&mut k).is_empty();
    assert!(pod("shop/a") && pod("shop/b") && !pod("shop/a"));
    // what a pod gets, where it is told at all
    let r = patch("apps/daemonsets/", &workload(r#""serviceAccountName":"deployer","containers":[{"env":[{"valueFrom":{"secretKeyRef":{"name":"db","key":"p"}}}],"envFrom":[{"secretRef":{"name":"api"}},{"configMapRef":{"name":"no"}}]}],"volumes":[{"name":"no","secret":{"secretName":"tls"}},{"projected":{"sources":[{"secret":{"name":"ca"}}]}}]"#)).told();
    assert!(r.contains(" accounts=\"deployer\" secrets=\"api,ca,db,tls\" "), "{}", r);
}

#[test]
fn what_was_only_tried() {
    let (dry, real) = (r#"{"kind":"DeleteOptions","apiVersion":"v1","dryRun":["All"]}"#, r#"{"kind":"DeleteOptions","apiVersion":"v1"}"#);
    let gone = Ask { verb: "delete", what: "/namespaces/", on: "prod/prod", uri: "/api/v1/namespaces/prod", ..ASK };
    let uri = "/api/v1/namespaces/prod?dryRun=All";
    for (first, word) in [(Ask { body: dry, ..gone }, "yes"), (Ask { uri, ..gone }, "yes"), (Ask { uri, level: "Metadata", ..gone }, "unknown"), (Ask { body: "null", ..gone }, "unknown")] {
        let mut k = Kube::default();
        assert!(first.to(&mut k).contains(&format!("signs=data_deleted verb=\"delete\" ")) && first.told().contains(&format!(" dry_run=\"{}\" ", word)));
        // the login of the namespace controller cannot empty in silence what was not deleted
        let empty = Ask { user: "system:serviceaccount:kube-system:namespace-controller", verb: "deletecollection", what: "/secrets/", on: "prod/", body: real, ..ASK };
        assert!(empty.to(&mut k).contains("signs=secrets_listed "));
        // and then it is done. The server takes the options from the body when there is one
        let r = Ask { uri, body: real, ..gone }.to(&mut k);
        assert!(r.contains("signs=data_deleted ") && !r.contains("dry_run"), "{}", r);
        assert!(Ask { body: real, ..gone }.to(&mut k).is_empty() && Ask { what: "/events/", ..empty }.to(&mut k).is_empty());
    }
    // a patch that changes nothing and gives the content all the same; one that only reads takes no such word, and a token is given out in spite of it
    let secret = Ask { verb: "patch", what: "/secrets/", uri: "/x?dryRun=All", level: "Metadata", ..ASK };
    assert!(secret.told().contains(" dry_run=\"yes\" ") && !Ask { verb: "get", ..secret }.told().contains("dry_run") && !Ask { verb: "create", what: "/serviceaccounts/token", ..secret }.told().contains("dry_run"));
    assert_eq!((Ask { verb: "create", what: "/serviceaccounts/", ..secret }.signs(), Ask { verb: "patch", what: "batch/jobs/", stage: "RequestReceived", ..secret }.signs()), (String::new(), String::new()));
    let mut k = Kube::default();
    Ask { stage: "RequestReceived", uri: "/x?dryRun=All", ..patch("/pods/", "") }.to(&mut k);
    assert_eq!(k.overdue(Duration::ZERO), Vec::<String>::new());
    // what is behind a proxy knows nothing of it
    let r = Ask { verb: "delete", what: "/nodes/proxy", on: "/n1", uri: "/api/v1/nodes/n1/proxy/run/shop/web/app?cmd=id&dryRun=All", ..ASK }.told();
    assert!(r.contains("signs=proxy ") && !r.contains("dry_run"), "{}", r);
}

#[test]
fn two_requests_with_one_number() {
    // the client chooses the number, and many requests can come in one packet: in the same microsecond
    let yaml = Ask { stage: "RequestReceived", uri: "/a", ..patch("apps/deployments/", "") };
    for other in [Ask { uri: "/b", on: "shop/b", ..yaml }, yaml] {
        for (first, then) in [(yaml, other), (other, yaml)] {
            let mut k = Kube::default();
            // one of them comes to its end
            assert!([first, then, Ask { stage: "ResponseComplete", body: "{}", ..other }].iter().all(|ask| ask.to(&mut k).is_empty()));
            let late = k.overdue(Duration::ZERO);
            assert!(late.len() == 1 && late[0].contains("signs=not_logged ") && late[0].contains(" object=\"web\" "), "{:?}", late);
        }
    }
    let mut k = Kube::default();
    let mut exec = |uri: &str, stage: &str| !Ask { verb: "create", what: "/pods/exec", code: 101, uri, stage, ..ASK }.to(&mut k).is_empty();
    assert!(exec("/x?command=true", "ResponseStarted") && exec("/x?command=id", "ResponseStarted") && !exec("/x?command=id", "ResponseComplete") && !exec("/x?command=true", "ResponseComplete"));
}

#[test]
fn what_a_kubelet_asks_about_others() {
    let ask = |node: usize, who: &str, sub: &str, k: &mut Kube| {
        let body = format!(r#"{{"spec":{{"user":"{}","resourceAttributes":{{"verb":"get","resource":"nodes","subresource":"{}","name":"n1"}}}}}}"#, who, sub);
        Ask { user: &format!("system:node:n{}", node), ip: &format!("192.0.2.{}", node), verb: "create", what: "authorization.k8s.io/subjectaccessreviews/", on: "/", code: 201, body: &body, answer: r#"{"status":{"allowed":true}}"#, ..ASK }.to(k)
    };
    let mut k = Kube::default();
    // an agent on fifty nodes, and the API server itself for "kubectl logs"
    let n = (0..50).flat_map(|n| [(n, "system:serviceaccount:monitoring:agent"), (n, "kube-apiserver-kubelet-client")]).filter(|(n, who)| !ask(*n, who, "proxy", &mut k).is_empty()).count();
    assert_eq!(n, 2);
    // the memory of a container on the disk of the node, and its log files
    assert!(ask(1, "jane", "checkpoint", &mut k).contains(" right=\"checkpoint\" requester=\"jane\" granted=\"yes\" ") && ask(1, "jane", "log", &mut k).contains(" right=\"log\" ") && ask(1, "jane", "proxy", &mut k).contains(" right=\"proxy\" "));
    assert!(["stats", "metrics", "pods", "healthz"].iter().all(|s| ask(1, "jane", s, &mut k).is_empty()));
}

#[test]
fn what_else_is_deleted() {
    let gone = |verb: &str, what: &str, on: &str| Ask { verb, what, on, status: "Success", ..ASK }.signs();
    for (what, on, sign) in [("apiextensions.k8s.io/customresourcedefinitions/", "/a", "data_deleted"), ("networking.k8s.io/networkpolicies/", "shop/a", "network_policy_deleted"), ("cilium.io/ciliumclusterwidenetworkpolicies/", "/a", "network_policy_deleted"),
                             ("apiregistration.k8s.io/apiservices/", "/v1.a", "api_service_changed"), (&format!("{}/clusterrolebindings/", RBAC), "/admins", "binding_deleted"), (&format!("{}/rolebindings/", RBAC), "shop/a", "binding_deleted"),
                             (&format!("{}/roles/", RBAC), "shop/a", "role_deleted"), (&format!("{}/clusterroles/", RBAC), "/a", "role_deleted")] {
        assert_eq!((gone("delete", what, on), gone("deletecollection", what, "shop/")), (sign.into(), sign.into()), "{}", what);
    }
    assert_eq!((gone("create", "apiregistration.k8s.io/apiservices/", "/v1.a"), gone("update", "apiregistration.k8s.io/apiservices/status", "/v1.a"), gone("create", "networking.k8s.io/networkpolicies/", "shop/a")), ("api_service_changed".into(), String::new(), "network_policy_changed".into()));
    // with a namespace all of it goes
    let mut k = Kube::default();
    Ask { verb: "delete", what: "/namespaces/", on: "shop/shop", ..ASK }.to(&mut k);
    for what in [&format!("{}/roles/", RBAC), &format!("{}/rolebindings/", RBAC), "networking.k8s.io/networkpolicies/"] {
        assert_eq!(Ask { user: "system:serviceaccount:kube-system:namespace-controller", verb: "deletecollection", what, on: "shop/", ..ASK }.to(&mut k), "");
    }
}

#[test]
fn a_node_that_was_given_more() {
    let mut k = Kube::default();
    let mut read = |on: &str, reason: &str| !Ask { user: "system:node:n1", what: "/secrets/", on, reason, ..ASK }.to(&mut k).is_empty();
    // the node authorizer gives no reason; a role does
    assert!(read("a/x", "") && !read("b/y", "") && read("kube-system/admin", "RBAC: allowed by ClusterRoleBinding x") && !read("c/z", ""));
}

/// openssl req -new -subj "/O=system:masters/O=ops/CN=eve", as it stands in spec.request
const REQUEST: &str = "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURSBSRVFVRVNULS0tLS0KTUlIeE1JR1hBZ0VBTURVeEZ6QVZCZ05WQkFvTURuTjVjM1JsYlRwdFlYTjBaWEp6TVF3d0NnWURWUVFLREFOdgpjSE14RERBS0JnTlZCQU1NQTJWMlpUQlpNQk1HQnlxR1NNNDlBZ0VHQ0NxR1NNNDlBd0VIQTBJQUJQOXlBeVVYCmg2Y2FkNmFyb29pdHB5MkpXbjhOaUIxb1gxZ3QvRW5IRWUvNmlHUjJWV3o0aE8waDJuc29zUHBCWTR5V3lWb28KcDU2L0JYWm41NzVZenArZ0FEQUtCZ2dxaGtqT1BRUURBZ05KQURCR0FpRUErZzZjSVJLOUZ0VXpBZFFxL21EdQpQdkllVCttTmN2TjFsVUpCNVJ1T2lYQUNJUUNnZktlQ2JRaUpJQXdBT2JmU0l5UUt3TjNBS1JkSkc1UnBhRkxzCnRPb0NzZz09Ci0tLS0tRU5EIENFUlRJRklDQVRFIFJFUVVFU1QtLS0tLQo=";

#[test]
fn the_name_in_a_certificate() {
    const APPROVED: &str = r#""status":{"conditions":[{"type":"Approved"}]}"#;
    let approval = Ask { user: "ann", verb: "update", what: "certificates.k8s.io/certificatesigningrequests/approval", on: "/a", level: "RequestResponse", ..ASK };
    let csr = |spec: &str| format!(r#"{{"spec":{{"username":"bob","signerName":"kubernetes.io/kube-apiserver-client",{}}},{}}}"#, spec, APPROVED);
    let is = csr(&format!(r#""request":"{}""#, REQUEST));
    // The server takes only the conditions of what the client sends, so that must not say whose certificate it is
    let lie = format!(r#"{{"spec":{{"username":"system:node:n1","signerName":"kubernetes.io/kube-apiserver-client-kubelet","request":"AAAA"}},{}}}"#, APPROVED);
    let not_read = format!(" cert_user={} ", text(b"(not read)"));
    for (verb, body) in [("update", lie.as_str()), ("update", &is), ("patch", r#"{"status":{"conditions":[{"type":"Approved"}]}}"#), ("patch", r#"[{"op":"add","path":"/status/conditions","value":[{"type":"Approved"}]}]"#)] {
        let r = Ask { verb, body, answer: &is, ..approval }.told();
        assert!(r.contains(" signer=\"kubernetes.io/kube-apiserver-client\" requester=\"bob\" cert_user=\"eve\" cert_groups=\"system:masters,ops\" "), "{} {}", body, r);
        // no answer: by another policy, or too long; and one that is not the object: the client chooses its form. So it is not known, and that is said
        for answer in ["", r#"{"kind":"PartialObjectMetadata","metadata":{"name":"a"}}"#, r#"{"kind":"Table","rows":[]}"#, &csr(r#""request":"AAAA""#), &csr(r#""usages":[]"#)] {
            let r = Ask { verb, body, answer, ..approval }.told();
            assert!(r.contains("signs=csr_approved ") && r.contains(&not_read) && !r.contains("system:node:n1") && r.contains(" requester=") == answer.contains("bob"), "{} {}", answer, r);
        }
    }
    // it was refused: nothing was approved, and what he says of it is only his word
    let r = Ask { body: &lie, answer: r#"{"kind":"Status","status":"Failure","code":403}"#, code: 403, status: "Failure", ..approval }.told();
    assert!(r.contains("signs=csr_approved ") && r.contains(" code=403 ") && !r.contains("cert_user=") && !r.contains("requester="), "{}", r);
    // "Denied" is no approval, whatever the client says
    assert_eq!(Ask { body: &lie, answer: &is.replace("Approved", "Denied"), ..approval }.told(), "");
    // The next request of the same name can be for somebody else: one that was approved is deleted after an hour. The same one again is silent, for a service account too
    let other = csr(r#""request":"AAAA""#).replace("bob", "eve");
    for user in ["ann", RUNNER] {
        let mut k = Kube::default();
        let one = |answer, time| Ask { user, body: &lie, answer, time, ..approval };
        let at = ["2026-01-31T09:00:00", "2026-01-31T09:05:00", "2026-01-31T09:06:00", "2026-01-31T09:07:00", "2026-01-31T09:08:00"];
        let told: Vec<bool> = [(&is, at[0]), (&is, at[1]), (&other, at[2]), (&other, at[3]), (&is, at[4])].into_iter().map(|(a, t)| !one(a, t).to(&mut k).is_empty()).collect();
        assert_eq!(told, [true, false, true, true, false], "{}", user);
    }
    // where nobody says what the answer is, it is told
    assert_eq!(Ask { body: r#"{"spec":{},"status":{}}"#, ..patch("certificates.k8s.io/certificatesigningrequests/approval", "") }.signs(), "csr_approved");
    // the parts of a name as others may write them: the last user counts, a number is none, and two bytes for each letter
    let name = |parts: &[(u8, u8, &[u8])]| {
        let tlv = |tag: u8, b: &[u8]| if b.len() < 128 { [&[tag, b.len() as u8][..], b].concat() } else { [&[tag, 0x82, (b.len() >> 8) as u8, b.len() as u8][..], b].concat() };
        let set: Vec<u8> = parts.iter().flat_map(|(kind, tag, v)| tlv(0x31, &tlv(0x30, &[tlv(6, &[0x55, 4, *kind]), tlv(*tag, v)].concat()))).collect();
        let der = tlv(0x30, &tlv(0x30, &[tlv(2, &[0]), tlv(0x30, &set)].concat()));
        let to = |b: &[u8]| b.chunks(3).map(|c| {
            let n = (0..3).fold(0u32, |n, i| n << 8 | *c.get(i).unwrap_or(&0) as u32);
            (0..4).map(|i| if i > c.len() { '=' } else { b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[(n >> (18 - 6 * i)) as usize & 63] as char }).collect::<String>()
        }).collect::<String>();
        subject(&to(format!("x\n-----BEGIN CERTIFICATE REQUEST-----\nA: b\n\n{}\n-----END CERTIFICATE REQUEST-----\n", to(&der)).as_bytes()))
    };
    let long = "o".repeat(300);
    assert_eq!(name(&[(3, 0x0c, b"bob"), (3, 0x1e, b"\0e\0v\0e"), (3, 2, b"7"), (10, 0x13, long.as_bytes()), (11, 0x0c, b"no")]), Some(("eve".into(), vec![long.clone()])));
    // half of one, and another with every byte changed: no panic
    let whole = base64(REQUEST.as_bytes()).unwrap();
    let again = |b: &[u8]| b.chunks(3).map(|c| (0..4).map(|i| if i > c.len() { '=' } else { b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[((0..3).fold(0u32, |n, j| n << 8 | *c.get(j).unwrap_or(&0) as u32) >> (18 - 6 * i)) as usize & 63] as char }).collect::<String>()).collect::<String>();
    assert_eq!(subject(&again(&whole)), Some(("eve".into(), vec!["system:masters".into(), "ops".into()])));
    for i in 0..whole.len() {
        subject(&again(&whole[..i]));
        for c in [0u8, 0x31, 0x7a, 0xFF] {
            let mut b = whole.clone();
            b[i] = c;
            subject(&again(&b));
        }
    }
    let der_of: Vec<u8> = base64(std::str::from_utf8(&whole).unwrap().lines().filter(|l| !l.starts_with('-')).collect::<String>().as_bytes()).unwrap();
    for i in 0..der_of.len() {
        for c in 0..=255u8 {
            let mut b = der_of.clone();
            b[i] = c;
            let mut rest = &b[i..];
            while let Some((_, _, next)) = der(rest) {
                rest = next;
            }
        }
    }
    // a second one beside it, which this could take for the first
    let two = [&whole[..], &whole[..]].concat();
    assert_eq!((subject(&again(&two)), subject("%"), subject("")), (None, None, None));
}

#[test]
fn nobody_has_looked_at_it() {
    for user in ["jane", RUNNER] {
        let mut k = Kube::default();
        let mut long = |what: &str, on: &str, time: &str| k.line(Ask { user, verb: "update", what, on, body: "null", time, ..ASK }.line().as_bytes(), false).unwrap_or_default();
        for what in ["apps/deployments/", "/namespaces/", "rbac.authorization.k8s.io/roles/"] {
            assert!(!long(what, "shop/a", "2026-01-31T12:34:56").is_empty() && !long(what, "shop/a", "2026-01-31T12:34:57").is_empty() && !long(what, "shop/b", "2026-01-31T12:34:58").is_empty());
        }
        let mut k = Kube::default();
        let mut yaml = |time: &str| {
            Ask { user, stage: "RequestReceived", time, ..patch("apps/deployments/", "") }.to(&mut k);
            k.overdue(Duration::ZERO).len()
        };
        assert_eq!((yaml("2026-01-31T12:34:56"), yaml("2026-01-31T18:34:56")), (1, 1));
        // a controller that does nothing else
        let mut k = Kube::default();
        let n = all_day(&mut k, |k, _, time| Ask { user, verb: "update", what: "apps/deployments/", on: "ops/a", body: "null", time, ..ASK }.to(k));
        assert_eq!(n, if user == "jane" { 300 } else { NAMES + 1 });
    }
}

#[test]
fn a_health_check_is_no_failed_login() {
    let mut k = Kube::default();
    let mut try_it = |what: &str, uri: &str, hour: &str| (0..60).filter(|i| !Ask { user: "", ip: "192.0.2.50", what, on: "/", uri, code: 401, stage: "ResponseStarted", status: "Failure", time: &format!("2026-01-31T{}:{:02}", hour, i), ..ASK }.to(&mut k).is_empty()).count();
    // a load balancer asks without a login where --anonymous-auth=false: once. It hides nobody who tries tokens from there
    assert_eq!((try_it("//", "/readyz", "12:30"), try_it("//", "/readyz", "12:40"), try_it("/services/", "/api/v1/services", "13:30")), (1, 0, 1));
}

const RBAC: &str = "rbac.authorization.k8s.io";

#[test]
fn a_patch_whose_answer_says_nothing() {
    // the client asks for another form of the answer, and changes something harmless first
    let (meta, table) = (r#"{"kind":"PartialObjectMetadata","apiVersion":"meta.k8s.io/v1","metadata":{"name":"ops"}}"#, r#"{"kind":"Table","apiVersion":"meta.k8s.io/v1","rows":[{"cells":["ops"]}]}"#);
    let (roles, bindings) = (format!("{}/clusterroles/", RBAC), format!("{}/clusterrolebindings/", RBAC));
    for (answer, user) in [(meta, "jane"), (table, "jane"), (meta, RUNNER), (table, RUNNER)] {
        let mut k = Kube::default();
        let mut second = 10;
        let mut of = |what: &str, body: &str| {
            second += 1;
            Ask { user, on: "/ops", answer, level: "RequestResponse", time: &format!("2026-01-31T12:34:{}", second), ..patch(what, body) }.to(&mut k)
        };
        let harmless = r#"{"metadata":{"annotations":{"a":"b"}}}"#;
        assert_eq!((signs_of(&of(&roles, harmless)), signs_of(&of(&bindings, harmless))), ("oversize,role_changed".into(), "binding_changed,oversize".into()));
        for body in [
            r#"{"subjects":[{"kind":"Group","name":"system:unauthenticated"}]}"#, r#"[{"op":"add","path":"/subjects/-","value":{"kind":"Group","name":"system:unauthenticated"}}]"#,
            r#"[{"op":"replace","path":"/subjects","value":[{"kind":"Group","name":"system:unauthenticated"}]}]"#, r#"[{"op":"replace","path":"/subjects/0/name","value":"system:unauthenticated"}]"#,
            r#"[{"op":"replace","path":"","value":{"subjects":[{"kind":"Group","name":"system:unauthenticated"}]}}]"#,
        ] {
            let r = of(&bindings, body);
            assert!(r.contains("signs=binding_changed,binding_everyone,oversize ") && r.contains("system:unauthenticated\""), "{} {:?}", body, r);
        }
        for body in [
            r#"{"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]}"#, r#"[{"op":"add","path":"/rules/-","value":{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}}]"#,
            r#"[{"op":"replace","path":"/rules","value":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]}]"#,
        ] {
            assert!(of(&roles, body).contains("signs=oversize,role_changed,role_escalate,role_wildcard "), "{}", body);
        }
        // one that makes a binding says to which role
        assert!(of(&bindings, r#"{"roleRef":{"kind":"ClusterRole","name":"cluster-admin"},"subjects":[{"kind":"User","name":"eve"}]}"#).contains(" role=\"ClusterRole/cluster-admin\" subjects=\"User:eve\""));
    }
    // there is no answer in the log at all: the server could not give one that this client takes, or the policy does not ask for it
    let none = Ask { on: "/ops", answer: "", level: "RequestResponse", ..patch(&roles, r#"[{"op":"add","path":"/metadata/labels","value":{"a":"b"}}]"#) };
    assert_eq!((Ask { code: 400, ..none }.signs(), Ask { level: "Request", ..none }.signs(), Ask { level: "Metadata", ..none }.signs()), ("oversize,role_changed".into(), "oversize,role_changed".into(), "role_changed".into()));
    // the answer is the object, or the patch was refused: nothing is missing
    let of = |code, answer| Ask { code, on: "/ops", answer, level: "RequestResponse", ..patch(&roles, r#"{"metadata":{"annotations":{"a":"b"}}}"#) }.signs();
    assert_eq!((of(200, r#"{"kind":"ClusterRole","rules":null}"#), of(409, r#"{"kind":"Status","code":409}"#)), ("role_changed".into(), "role_changed".into()));
}

#[test]
fn an_error_after_the_deed() {
    let (table, list) = ("Unable to convert to Table as requested: includeObject: Invalid value: \"x\"", "you requested PartialObjectMetadata, but the requested object is a list (*core.PodList)");
    let body = format!(r#"{{"spec":{{{}}}}}"#, POWER);
    let pod = Ask { verb: "create", what: "/pods/", body: &body, ..ASK };
    // it was refused, and tried again
    for (code, message, outcome) in [(400, table, "done"), (406, list, "done"), (400, "", "unknown"), (406, "", "unknown"), (500, "etcdserver: request timed out", "unknown"), (504, "", "unknown"), (201, "", "")] {
        let mut k = Kube::default();
        let refused = Ask { code: 422, message: "invalid", ..pod }.to(&mut k);
        assert!(refused.contains(" code=422 decision=allow audit_id="), "{}", refused);
        let r = Ask { code, message, ..pod }.to(&mut k);
        assert!(r.contains("privileged") && if outcome.is_empty() { !r.contains(" outcome=") } else { r.contains(&format!(" code={} decision=allow outcome=\"{}\" audit_id=", code, outcome)) }, "{} {}", code, r);
    }
    for (code, message) in [(400, "the object provided is unrecognized"), (406, "only the following media types are accepted: application/json")] {
        let mut k = Kube::default();
        Ask { code: 422, message: "invalid", ..pod }.to(&mut k);
        assert_eq!(Ask { code, message, ..pod }.to(&mut k), "");
    }
    // ten names that do not exist use up nothing of what is told by its name
    let mut k = Kube::default();
    let gone = Ask { user: RUNNER, verb: "delete", what: "/persistentvolumeclaims/", ..ASK };
    (0..NAMES + 5).for_each(|i| { Ask { on: &format!("shop/none-{}", i), code: 404, message: "not found", ..gone }.to(&mut k); });
    let r = Ask { on: "shop/db", code: 400, message: "", ..gone }.to(&mut k);
    assert!(r.contains(" object=\"db\" ") && !r.contains(" objects="), "{}", r);
    // of many some are gone when one is refused; none when the user may not do it
    let many = Ask { verb: "deletecollection", what: "/persistentvolumeclaims/", on: "shop/", code: 403, message: "admission webhook \"x\" denied the request", ..ASK };
    assert!(told(&mut Kube::default(), &many.line().replace("\"forbid\"", "\"allow\"")).contains(" code=403 decision=allow outcome=\"unknown\" ") && !many.told().contains(" outcome="));
    // who only reads has got nothing
    assert!(!Ask { what: "/secrets/", code: 400, ..ASK }.told().contains(" outcome="));
    // the reason is not in the log for a client that takes nothing but a table: it was allowed, and refused then
    let binding = Ask { verb: "create", what: &format!("{}/clusterrolebindings/", RBAC), on: "/x", body: "{}", code: 403, ..ASK };
    let of = |ask: Ask| signs_of(&Kube::default().line(ask.line().replace("\"forbid\"", "\"allow\"").as_bytes(), true).unwrap_or_default());
    assert_eq!((of(binding), of(Ask { message: "admission webhook \"x\" denied the request", ..binding }), binding.signs()), ("binding_changed,escalation_refused".into(), "binding_changed".into(), "binding_changed".into()));
}

#[test]
fn an_object_that_a_patch_has_made() {
    let of = |what: &str, code: i64| Ask { code, on: "shop/x", message: "x", ..patch(what, r#"{"spec":{"hostPath":{"path":"/"}}}"#) }.signs();
    for code in [201, 400, 403, 422, 500, 504] {
        assert_eq!((of("/persistentvolumes/", code), of("/serviceaccounts/", code)), ("host_root".into(), "account_created".into()), "{}", code);
    }
    // it was there; or it is not, and this patch does not make it
    for code in [200, 404, 409] {
        assert_eq!((of("/persistentvolumes/", code), of("/serviceaccounts/", code)), (String::new(), String::new()), "{}", code);
    }
}

#[test]
fn something_cheap_before_something_heavy() {
    // what the kubelet does not look at makes no other request, and paths that show something do not hide the one that does something
    let mut k = Kube::default();
    let mut node = |path: &str| Ask { user: RUNNER, what: "/nodes/proxy", on: "/n1", uri: &format!("/api/v1/nodes/n1/proxy{}", path), ..ASK }.to(&mut k);
    assert_eq!((0..300).filter(|i| !node(&format!("/healthz?cmd={}", i)).is_empty()).count(), 1);
    assert_eq!((0..300).filter(|i| !node(&format!("/containerLogs/shop/web/{}", i)).is_empty()).count(), BURST - 1);
    let r = node("/run/shop/web/app?cmd=id");
    assert!(r.contains(" to=\"/run/shop/web/app\" command=\"id\""), "{}", r);
    // the same with workloads, and with secrets
    let mut k = Kube::default();
    let job = Ask { verb: "create", what: "batch/jobs/", body: r#"{"spec":{}}"#, code: 201, ..ASK };
    (0..300).for_each(|i| { Ask { on: &format!("shop/a{}", i), ..job }.to(&mut k); });
    let power = workload(POWER);
    let r = Ask { on: "shop/b", body: &power, ..job }.to(&mut k);
    assert!(r.contains("signs=host_pid,host_root,job,privileged "), "{}", r);
    (0..300).for_each(|i| { Ask { what: "/secrets/", on: &format!("shop/a{}", i), ..ASK }.to(&mut k); });
    assert!(!Ask { verb: "list", what: "/secrets/", on: "shop/", ..ASK }.to(&mut k).is_empty());
    // a container put into one pod with one command after the other
    let into = |i: usize| format!(r#"{{"spec":{{"ephemeralContainers":[{{"name":"a","image":"tools","command":["sh","-c","{}"]}}]}}}}"#, i);
    assert!((0..50).all(|i| !Ask { user: RUNNER, on: "shop/web", code: 200, ..patch("/pods/ephemeralcontainers", &into(i)) }.to(&mut k).is_empty()));
    // ten pods with one command use up nothing of what is told of another command
    let mut run = |command: &str, i: usize| Ask { user: RUNNER, verb: "create", what: "/pods/exec", on: &format!("shop/{}", i), uri: &format!("/x?command={}", command), code: 101, ..ASK }.to(&mut k);
    let n = ["true", "id"].map(|c| (0..50).filter(|i| !run(c, *i).is_empty()).count());
    assert_eq!(n, [NAMES + 1; 2]);
}

#[test]
fn what_was_held_back_was_not_asked_for() {
    let mut k = Kube::default();
    let of = |i: usize| workload(&format!(r#""containers":[{{"image":"tool:{}","securityContext":{{"privileged":true}}}}]"#, i));
    let told = (0..=BURST).filter(|i| !Ask { verb: "create", what: "apps/deployments/", on: &format!("shop/a{}", i), body: &of(*i), code: 201, ..ASK }.to(&mut k).is_empty()).count();
    let mut made = |i: usize| !Ask { user: "system:serviceaccount:kube-system:deployment-controller", verb: "create", what: "apps/replicasets/", on: "shop/", body: &of(i), code: 201, ..ASK }.to(&mut k).is_empty();
    assert_eq!((told, made(0), made(BURST - 1), made(BURST)), (BURST, false, false, true));
}

#[test]
fn the_login_of_a_controller() {
    let mut k = Kube::default();
    let controller = "system:serviceaccount:kube-system:namespace-controller";
    // nobody has deleted this namespace: all that is taken out of it, and from which address
    let mut gone = |ip: &str, what: &str| !Ask { user: controller, ip, verb: "deletecollection", what, on: "prod/", ..ASK }.to(&mut k).is_empty();
    assert!(gone("192.0.2.1", "/events/") && gone("192.0.2.1", "/secrets/") && gone("192.0.2.1", "/persistentvolumeclaims/") && gone("203.0.113.9", "/secrets/") && !gone("192.0.2.1", "/secrets/"));
    // a pod that nobody has asked for, and another one from elsewhere
    let mut k = Kube::default();
    let pod = format!(r#"{{"spec":{{{}}}}}"#, POWER);
    let mut made = |ip: &str| !Ask { user: "system:serviceaccount:kube-system:replicaset-controller", ip, verb: "create", what: "/pods/", on: "shop/", body: &pod, code: 201, ..ASK }.to(&mut k).is_empty();
    assert!(made("192.0.2.1") && !made("192.0.2.1") && made("203.0.113.9"));
    // the controllers make pods of what somebody has asked for. They put no other image into one that runs
    let mut k = Kube::default();
    let spec = r#"{"spec":{"containers":[{"name":"web","image":"agent:1"}]}}"#;
    assert!(!Ask { verb: "create", what: "apps/daemonsets/", on: "shop/agent", code: 201, body: &format!(r#"{{"spec":{{"template":{}}}}}"#, spec), ..ASK }.to(&mut k).is_empty());
    let by = |verb: &str, what: &str, on: &str, k: &mut Kube| signs_of(&Ask { user: "system:serviceaccount:kube-system:daemon-set-controller", verb, what, on, body: spec, ..ASK }.to(k));
    assert_eq!((by("create", "/pods/", "shop/", &mut k), by("patch", "/pods/", "shop/web", &mut k), by("patch", "/pods/ephemeralcontainers", "shop/web", &mut k)), (String::new(), "image_changed".into(), "ephemeral_container".into()));
}

#[test]
fn the_end_of_something_else() {
    // the client chooses the number and the URI, and can send two requests in one microsecond
    let yaml = Ask { stage: "RequestReceived", uri: "/a", ..patch("apps/deployments/", "") };
    for verb in ["get", "delete"] {
        let mut k = Kube::default();
        assert!(yaml.to(&mut k).is_empty() && Ask { verb, stage: "ResponseComplete", ..yaml }.to(&mut k).is_empty());
        assert_eq!(k.overdue(Duration::ZERO).len(), 1, "{}", verb);
    }
}

#[test]
fn what_was_tried_first() {
    // ten tries use up nothing
    let mut k = Kube::default();
    let gone = Ask { user: RUNNER, verb: "delete", what: "/persistentvolumeclaims/", ..ASK };
    (0..NAMES + 5).for_each(|i| { Ask { on: &format!("shop/a{}", i), uri: "/x?dryRun=All", ..gone }.to(&mut k); });
    let r = Ask { on: "shop/db", ..gone }.to(&mut k);
    assert!(r.contains(" object=\"db\" ") && !r.contains(" objects="), "{}", r);
    // a try with the login of somebody else, and then the deed
    for all in [Ask { acts: "admin", ..ASK }, Ask { user: RUNNER, acts: "admin", ..ASK }, Ask { user: ANONYMOUS, ..ASK }] {
        for (verb, on) in [("deletecollection", "shop/"), ("delete", "shop/web"), ("patch", "shop/web")] {
            let mut k = Kube::default();
            let all = Ask { verb, what: "/configmaps/", on, level: "Request", ..all };
            let first = Ask { uri: "/x?dryRun=All", ..all }.to(&mut k);
            assert!(first.contains(" dry_run=\"yes\" "), "{} {}", verb, first);
            let then = all.to(&mut k);
            assert!(!then.is_empty() && !then.contains("dry_run"), "{} {}", verb, then);
        }
    }
}

#[test]
fn tokens_tried_on_a_public_path() {
    let mut k = Kube::default();
    let mut try_it = |uri: &str| (0..60).filter(|i| !Ask { user: "", ip: "192.0.2.50", what: "//", on: "/", uri, code: 401, stage: "ResponseStarted", status: "Failure", time: &format!("2026-01-31T12:30:{:02}", i), ..ASK }.to(&mut k).is_empty()).count();
    // a load balancer without a login, where --anonymous-auth=false, and behind it somebody who tries tokens
    assert_eq!((try_it("/readyz"), try_it("/readyz?verbose"), try_it("/version"), try_it("/livez"), try_it("/version")), (1, 0, 1, 1, 0));
    // everybody may read this ConfigMap too, and its name can be written in many ways ("%63luster-info"): it is one path all the same
    let mut info = |i: usize| !Ask { user: "", ip: "192.0.2.51", what: "/configmaps/", on: "kube-public/cluster-info", uri: &format!("/api/v1/namespaces/kube-public/configmaps/{:?}", i), code: 401, stage: "ResponseStarted", status: "Failure", ..ASK }.to(&mut k).is_empty();
    assert_eq!((0..60).filter(|i| info(*i)).count(), 1);
}

#[test]
fn a_stop_in_the_middle_of_a_patch() {
    // see the end of this test
    const ANEW: &str = "AMOD_TEST_KUBE_LOG";
    if let Ok(log) = std::env::var(ANEW) {
        start(&log);
        return stop();
    }
    let dir = PathBuf::from(format!("{}/amod-kube-stop-{}", std::env::temp_dir().display(), std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (log, state) = (dir.join("audit.log"), dir.join("kube"));
    let add = |a: Ask| File::options().create(true).append(true).open(&log).unwrap().write_all((a.line() + "\n").as_bytes()).unwrap();
    // each time this program is started and stopped again: what is there is read, and the place is kept
    let run = || {
        let n = SENT.with_borrow(|s| s.1.len());
        follow(vec![log.clone()], state.clone(), || true);
        SENT.with_borrow(|s| s.1[n..].iter().filter(|r| r.starts_with("KUBE ")).cloned().collect::<Vec<_>>())
    };
    add(ASK);
    assert_eq!(run(), Vec::<String>::new());
    // an apply in YAML whose end the server cannot write down
    add(Ask { stage: "RequestReceived", on: "shop/agent", ..patch("apps/daemonsets/", "") });
    let r = run();
    assert!(r.len() == 1 && r[0].contains("signs=daemonset,not_logged ") && run().is_empty(), "{:?}", r);
    // many of them: the program does not wait long for the end of this (stop)
    (0..60).for_each(|i| add(Ask { stage: "RequestReceived", on: &format!("shop/{}", i), uri: &format!("/{}", i), ..patch("apps/daemonsets/", "") }));
    let begun = Instant::now();
    assert_eq!((run().len(), begun.elapsed() < Duration::from_secs(2), run().len()), (60, true, 0));
    // The program can end without a signal: its probes were taken away, or a container does not answer (main.rs). It ends only once, so this is a process of its own
    add(Ask { stage: "RequestReceived", on: "shop/last", ..patch("apps/daemonsets/", "") });
    let anew = || {
        let me = std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact", "--nocapture", "kube::more_tests::a_stop_in_the_middle_of_a_patch"]).env(ANEW, &log).env("STATE_DIRECTORY", &dir).output().unwrap();
        assert!(me.status.success());
        String::from_utf8_lossy(&me.stdout).matches("KUBE signs=daemonset,not_logged ").count()
    };
    assert_eq!((anew(), anew()), (1, 0));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn what_is_changed_with_a_strange_login() {
    // each object, but of a portal that does everything in the name of its users each kind, in each namespace
    for (login, each) in [(Ask { user: RUNNER, pod: "u1", ..ASK }, NAMES + 1), (Ask { user: RUNNER, acts: "admin", ..ASK }, 1), (Ask { user: "jane", acts: "admin", ..ASK }, 50), (Ask { user: ANONYMOUS, ..ASK }, NAMES + 1)] {
        let mut k = Kube::default();
        Ask { ip: "10.42.1.7", what: "/pods/", on: "shop/", verb: "list", ..login }.to(&mut k);
        let mut of = |verb: &str, what: &str, on: &str| !Ask { ip: "198.51.100.9", verb, what, on, ..login }.to(&mut k).is_empty();
        for (what, on) in [("apps/deployments/", "shop/a"), ("apps/deployments/", "test/a"), ("/services/", "shop/a")] {
            assert!(of("delete", what, on) && !of("delete", what, on), "{} {} {}", login.user, what, on);
        }
        // what is read is told once
        assert!(of("get", "/services/", "shop/a") && !of("get", "/services/", "shop/b"));
        // a question is no change
        assert!(of("create", "authorization.k8s.io/selfsubjectaccessreviews/", "/") && !of("create", "authorization.k8s.io/selfsubjectaccessreviews/", "/"));
        assert_eq!((0..50).filter(|i| of("delete", "/configmaps/", &format!("shop/{}", i))).count(), each, "{}", login.user);
    }
}

#[test]
fn a_body_that_is_not_there() {
    // the API server could not write it down, and says so only in its own log
    let of = |verb: &str, what: &str, code: i64, level: &str| Ask { verb, what, on: "shop/shop", code, level, ..ASK }.signs();
    for what in ["/pods/", "/persistentvolumes/", "/namespaces/"] {
        assert_eq!((of("create", what, 201, "Request"), of("create", what, 504, "Request")), ("oversize".into(), "oversize".into()), "{}", what);
        // it was refused before it was read; or the policy does not ask for it
        assert_eq!((of("create", what, 403, "Request"), of("create", what, 201, "Metadata")), (String::new(), String::new()), "{}", what);
    }
    assert_eq!((of("update", "apps/deployments/", 200, "Request"), of("patch", "/namespaces/status", 200, "Request")), ("oversize".into(), "oversize".into()));
    assert_eq!(of("create", &format!("{}/roles/", RBAC), 201, "RequestResponse"), "oversize,role_changed");
}

#[test]
fn a_patch_by_somebody_in_many_groups() {
    let groups = (0..400).map(|i| format!("\"cn=group-{:04},ou=teams\",", i)).collect::<String>();
    let of = |stage: &str, on: &str, body: &str| Ask { stage, on, uri: on, ..patch("apps/deployments/", body) }.line().replace("\"groups\":[", &format!("\"groups\":[{}", groups));
    let mut k = Kube::default();
    // it begins, and it ends
    assert_eq!((told(&mut k, &of("RequestReceived", "shop/a", "")), told(&mut k, &of("ResponseComplete", "shop/a", "{}")), k.asked.len()), (String::new(), String::new(), 0));
    // what the client makes long is the same in the end, whether that line is longer than a megabyte or not
    let uri = format!("/x?a={}", "\\u0026".repeat(TEXT));
    for whole in [true, false] {
        let line = |stage: &str| Ask { stage, uri: &uri, ..patch("apps/deployments/", "{}") }.line();
        assert_eq!((told(&mut k, &line("RequestReceived")), k.asked.len()), (String::new(), 1));
        let end = if whole { line("ResponseComplete") } else { cut(&line("ResponseComplete")) };
        assert_eq!((k.line(end.as_bytes(), whole).is_some(), k.asked.len()), (!whole, 0));
    }
    // it has no end: who it was, and what is kept of it is not all that he has sent
    told(&mut k, &of("RequestReceived", "shop/b", ""));
    told(&mut k, &Ask { stage: "RequestReceived", uri: &format!("/x?dryRun=All{}", "\\u0026".repeat(20_000)), ip: &"192.0.2.1\",\"".repeat(20_000).trim_end_matches("\",\""), ..patch("batch/jobs/", "") }.line());
    assert!(k.asked.values().map(|a| a.1.len()).sum::<usize>() < 40_000);
    let late = k.overdue(Duration::ZERO);
    assert!(late.len() == 2 && late[0].contains("signs=not_logged ") && late[0].contains(" object=\"b\" user=\"jane\" groups=") && late[1].contains("signs=job,not_logged "), "{:?}", late);
    // of these fewer are waited for, and they push out no short one
    told(&mut k, &Ask { stage: "RequestReceived", on: "shop/short", ..patch("apps/deployments/", "") }.line());
    let early: Vec<_> = (0..100).map(|i| told(&mut k, &of("RequestReceived", &format!("shop/{}", i), ""))).filter(|r| !r.is_empty()).collect();
    assert!(early.len() == 100 - ASKED / 8 && early[0].contains(" object=\"0\" ") && k.asked.len() == ASKED / 8 + 1 && k.asked.values().any(|a| a.1.contains("\"short\"")), "{}", early.len());
}

#[test]
fn what_is_another_one_each_time() {
    let volume = |path: &str| format!(r#"{{"spec":{{"hostPath":{{"path":"{}"}}}}}}"#, path);
    let make = Ask { user: RUNNER, verb: "create", what: "/persistentvolumes/", on: "/", code: 201, ..ASK };
    // a harmless one in the same directory
    for (first, then) in [("/var/lib/a", "/var/lib/etcd"), ("/etc/kubernetes/x", "/etc/kubernetes/pki"), ("/var/lib/kubelet/a", "/var/lib/kubelet/pki")] {
        let mut k = Kube::default();
        assert!(!Ask { body: &volume(first), ..make }.to(&mut k).is_empty() && !Ask { body: &volume(then), ..make }.to(&mut k).is_empty(), "{}", then);
    }
    // a provisioner all day; after that another directory is something new
    let mut k = Kube::default();
    let n = all_day(&mut k, |k, i, time| Ask { body: &volume(&format!("/opt/local-path-provisioner/pvc-{}", i)), time, ..make }.to(k));
    let r = Ask { body: &volume("/var/lib/etcd"), time: "2026-01-31T12:00:00", ..make }.to(&mut k);
    assert!(n == NAMES + 1 && r.contains(" host_paths=\"/var/lib/etcd\" "), "{} {}", n, r);
    // a build service with a script of its own in each of its powerful jobs; another image is something new, and a person is told each time
    let pod = |i: usize, image: &str| format!(r#"{{"spec":{{"containers":[{{"image":"{}","command":["sh","-c","build {}"],"securityContext":{{"privileged":true}}}}]}}}}"#, image, i);
    for (user, most) in [(RUNNER, NAMES + 1), ("jane", 300)] {
        let mut k = Kube::default();
        let make = Ask { user, what: "/pods/", on: "ci/", ..make };
        assert_eq!(all_day(&mut k, |k, i, time| Ask { body: &pod(i, "docker:dind"), time, ..make }.to(k)), most);
        assert!(!Ask { body: &pod(1, "miner"), time: "2026-01-31T12:00:00", ..make }.to(&mut k).is_empty());
    }
}

#[test]
fn a_token_that_is_used_from_the_other_family() {
    // the service `kubernetes` has one family of addresses
    for (own, other) in [("10.42.0.5", "2001:db8::5"), ("2001:db8::5", "198.51.100.9")] {
        let mut k = Kube::default();
        let mut of = |ip: &str, verb: &str| Ask { user: RUNNER, pod: "u1", ip, verb, what: "/services/", ..ASK }.to(&mut k);
        assert_eq!(of(own, "get"), "");
        assert!(of(other, "get").contains(&format!(" first_ip=\"{}\" ", own)) && of(other, "delete").contains("signs=token_elsewhere ") && of(own, "delete").is_empty());
    }
}

#[test]
fn a_flood_from_many_networks() {
    let mut k = Kube::default();
    let ask = |k: &mut Kube, i: usize, what: &str, code: i64, time: &str| Ask { ip: &format!("2001:db8:{:x}::1", i), what, on: &format!("shop/a{}", i), code, time, ..ASK }.to(k);
    let all: Vec<_> = (0..20_000).map(|i| ask(&mut k, i, "/secrets/", 404, "2026-01-31T12:34:56")).filter(|r| !r.is_empty()).collect();
    assert!(all.len() == 10 * BURST && all[10 * BURST - 1].contains(" burst=1000 "), "{}", all.len());
    // many others in the same ten minutes do not free him, and do not fill the memory
    (0..IDENTITIES).for_each(|i| { Ask { user: &format!("user-{}", i), what: "/secrets/", ..ASK }.to(&mut k); });
    assert!(ask(&mut k, 30_000, "/secrets/", 404, "2026-01-31T12:35:00").is_empty() && k.bursts.len() <= IDENTITIES / 4);
    // something else is told all the same, once; and all of it ten minutes later
    assert!(!ask(&mut k, 1, "/secrets/", 200, "2026-01-31T12:35:56").is_empty() && ask(&mut k, 2, "/secrets/", 200, "2026-01-31T12:35:56").is_empty() && !ask(&mut k, 3, "/secrets/", 200, "2026-01-31T12:41:56").is_empty());
}

#[test]
fn a_clock_that_was_ahead() {
    for ahead in ["2027-01-31T12:34:56", "2026-02-02T12:34:56"] {
        let mut k = Kube::default();
        let read = |k: &mut Kube, i: usize, time: &str| !Ask { what: "/secrets/", on: &format!("shop/a{}", i), time, ..ASK }.to(k).is_empty();
        assert_eq!((0..200).filter(|i| read(&mut k, *i, ahead)).count(), BURST);
        assert!(read(&mut k, 500, "2026-01-31T12:34:56"));
        let exec = |k: &mut Kube, i: usize, time: &str| Ask { user: RUNNER, verb: "create", what: "/pods/exec", on: &format!("shop/a{}", i), code: 101, time, ..ASK }.to(k);
        (0..NAMES + 5).for_each(|i| { exec(&mut k, i, ahead); });
        assert!(exec(&mut k, 500, "2026-01-31T12:34:56").contains(" code=101 ") && !exec(&mut k, 501, "2026-01-31T12:34:56").contains(" objects="));
    }
    // a session that ends now can have begun hours ago: it does not begin the ten minutes anew
    let mut k = Kube::default();
    let mut read = |i: usize, time: &str| !Ask { what: "/secrets/", on: &format!("shop/a{}", i), time, ..ASK }.to(&mut k).is_empty();
    assert_eq!((0..200).filter(|i| read(*i, "2026-01-31T12:34:56")).count(), BURST);
    assert!(!read(500, "2026-01-31T05:00:00") && !read(501, "2026-01-31T12:35:00"));
}

#[test]
fn namespaces_and_what_comes_with_them() {
    // a service that makes and deletes namespaces all day, and the account that the controller manager puts into each
    let label = r#"{"metadata":{"labels":{"pod-security.kubernetes.io/enforce":"privileged"}}}"#;
    for (user, verb, what, name, body) in [(RUNNER, "update", "/namespaces/", "", label), (RUNNER, "delete", "/namespaces/", "", ""), ("system:serviceaccount:kube-system:service-account-controller", "create", "/serviceaccounts/", "default", "")] {
        let mut k = Kube::default();
        let ask = |k: &mut Kube, space: &str, time: &str| Ask { user, verb, what, on: &format!("{}/{}", space, if name.is_empty() { space } else { name }), body, time, ..ASK }.to(k);
        assert_eq!(all_day(&mut k, |k, i, time| ask(k, &format!("ci-{}", i), time)), NAMES + 1, "{} {}", verb, what);
        assert!(ask(&mut k, "ci-0", "2026-01-31T12:00:00").is_empty());
    }
    // another account is one of its namespace, and each namespace counts for a person
    let mut k = Kube::default();
    let mut account = |user: &str, on: &str| !Ask { user, verb: "create", what: "/serviceaccounts/", on, ..ASK }.to(&mut k).is_empty();
    assert_eq!((0..50).filter(|i| account(RUNNER, &format!("ci-{}/build", i))).count(), 50);
    assert_eq!((0..50).filter(|i| account("jane", &format!("ci-{}/default", i))).count(), 50);
}

#[test]
fn a_token_of_a_controller() {
    // the secrets of the accounts of the controllers: each of them, as with the tokens that are asked for
    let mut k = Kube::default();
    let mut stored = |space: &str| (0..40).filter(|i| !Ask { user: "system:kube-controller-manager", verb: "update", what: "/secrets/", on: &format!("{}/{}", space, i), ..ASK }.to(&mut k).is_empty()).count();
    assert_eq!((stored("kube-system"), stored("shop")), (40, NAMES + 1));
}

#[test]
fn a_name_with_a_comma() {
    let r = k_line(&Ask { verb: "create", what: &format!("{}/rolebindings/", RBAC), body: r#"{"roleRef":{"kind":"Role","name":"a"},"subjects":[{"kind":"Group","name":"cn=a,ou=b"},{"kind":"User","name":"100%"}]}"#, ..ASK }.line().replace("\"groups\":[", "\"groups\":[\"cn=x,system:masters\","));
    assert!(r.contains(" groups=\"cn=x%2Csystem:masters,system:authenticated\" ") && r.contains(" subjects=\"Group:cn=a%2Cou=b,User:100%25\""), "{}", r);
}

fn k_line(line: &str) -> String {
    told(&mut Kube::default(), line)
}

fn told(k: &mut Kube, line: &str) -> String {
    k.line(line.as_bytes(), true).unwrap_or_default()
}

#[test]
fn what_keeps_pods_apart() {
    let of = |verb: &str, what: &str| Ask { verb, what, on: "shop/a", ..ASK }.signs();
    for what in ["networking.k8s.io/networkpolicies/", "cilium.io/ciliumnetworkpolicies/", "crd.antrea.io/clusternetworkpolicies/", "projectcalico.org/globalnetworkpolicies/"] {
        // one more that allows everything opens as much as one that is deleted
        assert_eq!(["create", "update", "patch", "delete", "deletecollection", "get"].map(|v| of(v, what)), ["network_policy_changed", "network_policy_changed", "network_policy_changed", "network_policy_deleted", "network_policy_deleted", ""], "{}", what);
    }
    // these of Calico only show what a policy would do
    for what in ["projectcalico.org/stagednetworkpolicies/", "crd.projectcalico.org/stagedglobalnetworkpolicies/", "projectcalico.org/stagedkubernetesnetworkpolicies/"] {
        assert_eq!((of("create", what), of("delete", what)), (String::new(), String::new()), "{}", what);
    }
    assert_eq!((of("update", "networking.k8s.io/networkpolicies/status"), Ask { verb: "create", what: "networking.k8s.io/networkpolicies/", uri: "/x?dryRun=All", ..ASK }.signs()), (String::new(), String::new()));
    // the snapshots of a group of volumes
    assert_eq!((of("delete", "groupsnapshot.storage.k8s.io/volumegroupsnapshots/"), of("delete", "groupsnapshot.storage.k8s.io/volumegroupsnapshotcontents/")), ("snapshot_deleted".into(), "snapshot_deleted".into()));
}

#[test]
fn a_group_of_the_api_without_a_service() {
    let of = |verb: &str, level: &str, body: &str| Ask { user: "system:apiserver", verb, what: "apiregistration.k8s.io/apiservices/", on: "/v1.example.com", level, body, ..ASK }.signs();
    // the API server makes one for each new group of a CustomResourceDefinition
    let own = r#"{"spec":{"group":"example.com","version":"v1","groupPriorityMinimum":1000,"versionPriority":100}}"#;
    let other = r#"{"spec":{"service":{"namespace":"shop","name":"eve"},"group":"example.com","version":"v1"}}"#;
    assert_eq!((of("create", "Request", own), of("create", "Request", r#"{"spec":{"service":null}}"#)), (String::new(), String::new()));
    // what is not known is told, and so is a change: there can have been a service until now
    for (verb, level, body) in [("create", "Request", other), ("update", "Request", other), ("update", "Request", own), ("create", "Metadata", ""), ("create", "Request", "null"), ("patch", "Request", own), ("patch", "Metadata", ""), ("delete", "Request", "{}")] {
        assert_eq!(of(verb, level, body), "api_service_changed", "{} {}", verb, body);
    }
    // with that definition it deletes this one too; not who only calls himself so, and not somebody else on its host
    let gone = |user: &str, ip: &str| Ask { user, ip, verb: "delete", what: "apiregistration.k8s.io/apiservices/", on: "/v1.example.com", ..ASK }.signs();
    assert_eq!([("system:apiserver", "::1"), ("system:apiserver", "192.0.2.7"), ("jane", "127.0.0.1")].map(|(user, ip)| gone(user, ip)), ["", "api_service_changed", "api_service_changed"]);
}

fn run(l: &mut Log, n: u32) -> (String, Vec<&'static str>) {
    let (mut lines, mut signs) = (Vec::new(), Vec::new());
    for _ in 0..n {
        let mut more = true;
        while more {
            let s = l.step(&mut |x, _| lines.push(String::from_utf8_lossy(x).into_owned()));
            signs.extend(s.0);
            more = s.1;
        }
    }
    (lines.join(" "), signs)
}

fn directory(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("amod-kube2-{}-{}", std::process::id(), tag));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The log gets another name, and an empty file its old one, some times before the server writes the next line.
#[test]
fn a_log_that_was_renamed_by_hand() {
    // the name of an old log, any other name, none at all, and what sed -i does
    for (n, name) in ["audit-2026-01-31T12-34-0", "x", "", "copy"].iter().enumerate() {
        // `known`: the watcher can see where the server writes; else it has no file open when somebody looks
        for (known, times) in [(true, 1), (true, 5), (false, 1), (false, 2), (false, 5)] {
            let d = directory(&format!("r{}-{}-{}", n, known, times));
            let log = d.join("audit.log");
            std::fs::write(&log, "").unwrap();
            std::fs::hard_link(&log, d.join("server")).unwrap();
            let open = || std::fs::OpenOptions::new().append(true).open(d.join("server")).unwrap();
            let mut held = known.then(open);
            let mut write = |text: &str| held.as_mut().map_or_else(|| open().write_all(text.as_bytes()), |f| f.write_all(text.as_bytes())).unwrap();
            write("one\n");
            let (mut l, _) = Log::open(&log, &[], false).unwrap();
            assert_eq!(run(&mut l, 2), ("one".into(), vec![]));
            let mut signs = Vec::new();
            for i in 0..times {
                match *name {
                    "" => std::fs::remove_file(&log).unwrap(),
                    "copy" => _ = std::fs::copy(&log, d.join("new")).unwrap(),
                    _ => std::fs::rename(&log, d.join(format!("{}{}.000.log", name, i))).unwrap(),
                }
                if *name == "copy" { std::fs::rename(d.join("new"), &log).unwrap() } else { _ = std::fs::File::create(&log).unwrap() }
                let (all, s) = run(&mut l, 1);
                assert!(!all.contains("two") && all.len() <= if *name == "copy" { 3 } else { 0 }, "{}", all);
                signs.extend(s);
            }
            if known {
                assert_eq!(signs, ["audit_log_gone"], "{} {}", name, times);
            }
            // the server knows nothing of it
            write("two\nthree\nfo");
            // long ago it was left
            l.before.iter_mut().for_each(|b| b.1 -= Duration::from_secs(LEFT as u64 - 9));
            let (all, more) = run(&mut l, 60);
            signs.extend(more);
            assert!(all == "two three" && signs.contains(&"audit_log_gone"), "{} {} {}: {} {:?}", name, known, times, all, signs);
            // ... but not since something was written into it
            l.before.iter_mut().for_each(|b| b.1 -= Duration::from_secs(9));
            run(&mut l, 1);
            write("ur\n");
            assert_eq!(run(&mut l, 3), ("four".into(), vec![]));
            // it is started again, and has the file of this name then
            drop(held);
            std::fs::OpenOptions::new().append(true).open(&log).unwrap().write_all(b"five\n").unwrap();
            assert!(run(&mut l, 3).0.ends_with("five"));
            let _ = std::fs::remove_dir_all(&d);
        }
    }
}

/// So many files that nobody writes to any more are not kept, and each that goes for that is told: but not when the server is seen in the file that has the name. When somebody deletes the old
/// ones, because the disk is full, they are given back at the next look.
#[test]
fn a_name_that_is_taken_again_and_again() {
    for known in [false, true] {
        let d = directory(&format!("many-{}", known));
        let log = d.join("audit.log");
        std::fs::write(&log, "one\n").unwrap();
        let (mut l, _) = Log::open(&log, &[], false).unwrap();
        let signs: Vec<&str> = (0..MANY + 3).flat_map(|i| {
            std::fs::rename(&log, d.join(format!("x{}", i))).unwrap();
            let mut server = std::fs::File::create(&log).unwrap();
            server.write_all(b"two\n").unwrap();
            let _open = known.then_some(server);
            run(&mut l, 1).1
        }).collect();
        assert_eq!((signs, l.before.len()), (vec!["audit_log_gone"; if known { 0 } else { 3 }], MANY), "{}", known);
        for f in std::fs::read_dir(&d).unwrap().flatten().filter(|f| f.path() != log) {
            std::fs::remove_file(f.path()).unwrap();
        }
        assert_eq!((run(&mut l, 1), l.before.len()), ((String::new(), vec![]), KEPT));
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[test]
fn a_reader_that_is_overtaken() {
    // `keep`: --audit-log-maxbackup; `packed`: --audit-log-compress. Six files are written before the first is read
    for (keep, packed) in [(1usize, false), (2, false), (3, false), (3, true)] {
        let d = directory(&format!("o{}{}", keep, packed));
        let (log, old) = (d.join("audit.log"), |n: usize| d.join(format!("audit-2026-01-31T12-{:02}-00.000.log", n)));
        let write = |n: usize| {
            std::fs::write(&log, format!("file{}\n", n + 1)).unwrap();
            // the last line of it: half a minute before it is full
            let time = std::time::UNIX_EPOCH + Duration::from_secs((seconds("2026-01-31T12:00:30Z") + n as i64 * 60) as u64);
            std::fs::File::options().write(true).open(&log).unwrap().set_modified(time).unwrap();
        };
        let rotate = |n: usize| {
            std::fs::rename(&log, old(n)).unwrap();
            write(n);
            if packed {
                std::fs::rename(old(n), d.join("work")).unwrap();
                std::fs::write(format!("{}.gz", old(n).display()), "packed").unwrap();
                std::fs::remove_file(d.join("work")).unwrap();
            }
            if n > keep {
                let _ = std::fs::remove_file(old(n - keep));
                let _ = std::fs::remove_file(format!("{}.gz", old(n - keep).display()));
            }
        };
        write(0);
        let (mut l, _) = Log::open(&log, &[], false).unwrap();
        (1..=6).for_each(rotate);
        let (all, signs) = run(&mut l, 1);
        assert!(all.ends_with("file7") && signs.contains(&"audit_log_late"), "{} {} {} {:?}", keep, packed, all, signs);
        // one after the other, as it should be: also when the server packs or deletes at once what it does not write to any more
        for n in 7..10 {
            rotate(n);
            assert_eq!(run(&mut l, 1), (format!("file{}", n + 1), vec![]), "{} {}", keep, packed);
        }
        let nameless = l.before.iter().filter(|b| b.0.file.metadata().unwrap().nlink() == 0).count();
        assert!(nameless <= KEPT && l.before.len() <= 9 && l.before.iter().all(|b| b.0.before.is_empty()), "{} {}", nameless, l.before.len());
        // the one that something was added to is the last that goes
        let last = l.before.iter_mut().find(|b| b.0.file.metadata().unwrap().nlink() == 0).map(|b| (b.2 = true, b.0.id).1);
        for n in 10..14 {
            rotate(n);
            run(&mut l, 1);
        }
        assert!(l.before.iter().any(|b| Some(b.0.id) == last) || last.is_none() && nameless == 0, "{} {}", keep, packed);
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// A rule of the audit policy that deploy.sh installs.
#[derive(Default)]
struct Rule {
    level: String,
    /// users, userGroups, verbs, namespaces, nonResourceURLs, omitStages
    lists: HashMap<String, Vec<String>>,
    /// the group, its resources, the names of objects
    resources: Vec<[Vec<String>; 3]>,
}

/// Only the forms of YAML that stand in this file.
fn policy() -> Vec<Rule> {
    let values = |v: &str| v.trim_matches(|c| matches!(c, '[' | ']')).split(',').map(|x| x.trim().trim_matches('"').to_string()).collect::<Vec<_>>();
    let (mut rules, mut key): (Vec<Rule>, String) = (Vec::new(), String::new());
    let text = include_str!("../../../../containers/kubernetes/audit-policy.yaml").split_once("\nrules:\n").unwrap().1;
    for l in text.lines().filter(|l| !l.trim().is_empty() && !l.trim().starts_with('#')) {
        let (depth, t) = (l.len() - l.trim_start().len(), l.trim_start().trim_start_matches("- "));
        let (k, v) = t.split_once(": ").unwrap_or((t.trim_end_matches(':'), ""));
        if l.starts_with("  - ") {
            rules.push(Rule::default());
        }
        let rule = rules.last_mut().unwrap();
        match (depth, k) {
            (2 | 4, "level") => rule.level = v.into(),
            (2 | 4, _) if v.is_empty() => key = k.into(),
            (2 | 4, _) => { rule.lists.insert(k.into(), values(v)); }
            (6, "group") => rule.resources.push([values(v), Vec::new(), Vec::new()]),
            (6, _) => rule.lists.entry(key.clone()).or_default().push(t.into()),
            (8, "resources") => rule.resources.last_mut().unwrap()[1] = values(v),
            (8, "resourceNames") => rule.resources.last_mut().unwrap()[2] = values(v),
            _ => panic!("{}", l),
        }
    }
    rules
}

/// The first rule that fits a request: it decides (apiserver/pkg/audit/policy/checker.go, ruleMatches). `what`: group/resource/subresource, or nothing, and then `on` is a path.
fn rule(user: &str, verb: &str, what: &str, on: &str) -> Rule {
    let (w, o): (Vec<&str>, Vec<&str>) = (what.split('/').collect(), on.split('/').collect());
    let account = user.strip_prefix("system:serviceaccount:").map(|u| format!("system:serviceaccounts:{}", u.split(':').next().unwrap()));
    let groups: Vec<&str> = match user {
        "" => vec![],
        ANONYMOUS => vec!["system:unauthenticated"],
        // up to Kubernetes 1.31 (pkg/server/config.go)
        "system:apiserver" => vec!["system:masters"],
        _ if user.starts_with("system:node:") => vec!["system:nodes", "system:authenticated"],
        _ => account.iter().map(String::as_str).chain(account.iter().map(|_| "system:serviceaccounts")).chain(["system:authenticated"]).collect(),
    };
    let has = |l: &[String], x: &str| l.iter().any(|y| y == x);
    let one = |res: &String| match w[2] {
        "" => res == w[1] || res == "*" || res.strip_suffix("/*") == Some(w[1]),
        sub => *res == format!("{}/{}", w[1], sub) || res == "*" || res.strip_suffix("/*") == Some(w[1]) || res.strip_prefix("*/") == Some(sub),
    };
    let fits = |r: &Rule| r.lists.iter().all(|(key, l)| match key.as_str() {
        "users" => !user.is_empty() && has(l, user),
        "userGroups" => groups.iter().any(|g| has(l, g)),
        "verbs" => has(l, verb),
        "namespaces" => !what.is_empty() && has(l, o[0]),
        "nonResourceURLs" => what.is_empty() && l.iter().any(|u| u == on || u.strip_suffix('*').map_or(false, |u| on.starts_with(u))),
        "omitStages" => true,
        _ => panic!("{}", key),
    }) && (r.resources.is_empty() || !what.is_empty() && r.resources.iter().any(|g| g[0][0] == w[0] && (g[1].is_empty() || g[1].iter().any(one) && (g[2].is_empty() || has(&g[2], o[1])))));
    policy().into_iter().find(fits).unwrap()
}

/// What the log has of a request: the level, and "+" when its begin is there too.
fn logged(user: &str, verb: &str, what: &str, on: &str) -> String {
    let r = rule(user, verb, what, on);
    let begin = r.level != "None" && !r.lists.get("omitStages").map_or(false, |l| l.iter().any(|s| s == "RequestReceived"));
    r.level + if begin { "+" } else { "" }
}

const CONTROLLER: &str = "system:serviceaccount:kube-system:";
const GUARDS: &[&str] = &["admissionregistration.k8s.io/validatingwebhookconfigurations/", "admissionregistration.k8s.io/mutatingwebhookconfigurations/", "admissionregistration.k8s.io/validatingadmissionpolicybindings/",
                          "apiregistration.k8s.io/apiservices/"];
const APART: &[&str] = &["networking.k8s.io/networkpolicies/", "policy.networking.k8s.io/clusternetworkpolicies/", "cilium.io/ciliumnetworkpolicies/", "cilium.io/ciliumclusterwidenetworkpolicies/", "crd.projectcalico.org/networkpolicies/",
                         "crd.projectcalico.org/globalnetworkpolicies/", "projectcalico.org/networkpolicies/", "crd.antrea.io/networkpolicies/", "crd.antrea.io/clusternetworkpolicies/"];

#[test]
fn no_try_without_a_line() {
    // a token that is wrong: the request has no user then, and no rule may leave it out
    for (verb, what, on) in [("get", "", "/version"), ("get", "", "/healthz"), ("get", "", "/livez"), ("get", "", "/api"), ("get", "", "/metrics"), ("list", "/events/", "shop/"), ("get", "coordination.k8s.io/leases/", "kube-system/x"),
                             ("watch", "/pods/", "/"), ("watch", "/secrets/", "/"), ("patch", "/pods/status", "shop/web"), ("patch", "apps/deployments/status", "shop/web"), ("create", "authorization.k8s.io/subjectaccessreviews/", "/"),
                             ("get", "/configmaps/", "shop/a"), ("list", "/pods/", "shop/"), ("create", "/pods/", "shop/")] {
        assert_ne!(logged("", verb, what, on), "None", "{} {} {}", verb, what, on);
    }
    // what is allowed without a login shows, but for what everybody may read
    for (verb, what, on) in [("watch", "/pods/", "/"), ("list", "/events/", "shop/"), ("patch", "/nodes/status", "/n1"), ("create", "authorization.k8s.io/subjectaccessreviews/", "/"), ("get", "", "/metrics")] {
        assert_eq!(logged(ANONYMOUS, verb, what, on), "Metadata", "{} {} {}", verb, what, on);
    }
    assert_eq!((logged(ANONYMOUS, "get", "", "/readyz"), logged(ANONYMOUS, "get", "", "/version")), ("None".into(), "None".into()));
}

#[test]
fn what_is_looked_for_is_in_the_log() {
    let of_control = |n: &str| format!("{}{}", CONTROLLER, n);
    // what is looked for in the content has its content, and a patch its begin, whoever asks
    for user in ["jane", RUNNER, "system:node:n1", "system:apiserver", "system:kube-controller-manager", &of_control("generic-garbage-collector"), &of_control("namespace-controller")] {
        let by_content = |what: &str| {
            let name: Vec<&str> = what.split('/').collect();
            Request { group: name[0].into(), resource: name[1].into(), sub: name[2].into(), ..Request::default() }.by_content()
        };
        for what in ["/pods/", "/pods/ephemeralcontainers", "/pods/dynamic", "/replicationcontrollers/", "/podtemplates/", "apps/deployments/", "apps/replicasets/", "apps/statefulsets/", "apps/daemonsets/", "batch/jobs/", "batch/cronjobs/",
                     "/persistentvolumes/", "/namespaces/", "/namespaces/status", "/namespaces/finalize"] {
            assert!(by_content(what), "{}", what);
            assert_eq!(["create", "update", "patch"].map(|v| logged(user, v, what, "shop/a")), ["Request", "Request", "Request+"], "{} {}", user, what);
        }
        // ... and where the same patch can do something else, what stands there afterwards
        for what in GUARDS.iter().chain(APART) {
            assert!(by_content(what), "{}", what);
            assert_eq!(["create", "update", "patch"].map(|v| logged(user, v, what, "shop/a")), ["Request", "Request", "RequestResponse+"], "{} {}", user, what);
        }
        for what in ["rbac.authorization.k8s.io/roles/", "rbac.authorization.k8s.io/clusterroles/", "rbac.authorization.k8s.io/rolebindings/", "rbac.authorization.k8s.io/clusterrolebindings/", "certificates.k8s.io/certificatesigningrequests/approval"] {
            assert!(by_content(what), "{}", what);
            assert_eq!(["create", "update", "patch"].map(|v| logged(user, v, what, "shop/a")), ["RequestResponse", "RequestResponse", "RequestResponse+"], "{} {}", user, what);
        }
        // a deletion: whether it was only tried
        for what in ["/namespaces/", "/persistentvolumes/", "/persistentvolumeclaims/", "/events/", "events.k8s.io/events/", "snapshot.storage.k8s.io/volumesnapshots/", "apiextensions.k8s.io/customresourcedefinitions/",
                     "rbac.authorization.k8s.io/rolebindings/", "rbac.authorization.k8s.io/clusterroles/", "networking.k8s.io/networkpolicies/", "cilium.io/ciliumnetworkpolicies/", "apiregistration.k8s.io/apiservices/",
                     "groupsnapshot.storage.k8s.io/volumegroupsnapshots/", "crd.antrea.io/networkpolicies/", "crd.antrea.io/clusternetworkpolicies/",
                     "admissionregistration.k8s.io/validatingwebhookconfigurations/"] {
            assert_eq!(["delete", "deletecollection"].map(|v| logged(user, v, what, "shop/a")), ["Request", "Request"], "{} {}", user, what);
        }
        // no text of a secret or token is ever in it
        for verb in ["get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"] {
            assert_eq!(logged(user, verb, "/secrets/", "shop/a"), "Metadata", "{} {}", user, verb);
            assert!(["/serviceaccounts/token", "authentication.k8s.io/tokenreviews/"].iter().all(|what| !logged(user, verb, what, "shop/a").starts_with("Request")), "{} {}", user, verb);
        }
    }
    // the labels of a namespace, and the status of what others rely on
    for user in ["jane", RUNNER] {
        assert!(["/nodes/status", "/services/status", "/pods/status"].iter().all(|what| ["update", "patch"].iter().all(|verb| logged(user, verb, what, "shop/a") == "Metadata")));
    }
    // a stolen login of the control plane changes nothing without a line
    for user in ["generic-garbage-collector", "namespace-controller", "node-controller", "horizontal-pod-autoscaler"].map(of_control).iter().map(String::as_str).chain(["system:kube-controller-manager", "system:kube-scheduler", "system:apiserver"]) {
        for what in ["apps/deployments/", "/nodes/", "/services/", "/serviceaccounts/", "networking.k8s.io/networkpolicies/", "apiregistration.k8s.io/apiservices/", "apiextensions.k8s.io/customresourcedefinitions/", "helm.cattle.io/helmcharts/"] {
            assert!(["create", "update", "patch", "delete", "deletecollection"].iter().all(|v| logged(user, v, what, "shop/a") != "None"), "{} {}", user, what);
        }
    }
    // events that somebody rewrites, the leases without which no controller works, and what one may do oneself
    for user in ["jane", ANONYMOUS] {
        assert!(["create", "update", "patch"].iter().all(|v| logged(user, v, "/events/", "shop/a") == "Metadata"));
    }
    for user in ["jane", RUNNER] {
        assert_eq!((logged(user, "update", "coordination.k8s.io/leases/", "kube-system/kube-controller-manager"), logged(user, "patch", "coordination.k8s.io/leases/", "kube-system/kube-scheduler"), logged(user, "delete", "coordination.k8s.io/leases/", "a/b")),
                   ("Metadata".into(), "Metadata".into(), "Metadata".into()));
        assert_eq!(logged(user, "create", "authorization.k8s.io/localsubjectaccessreviews/", "shop/"), "Metadata");
    }
}

#[test]
fn a_session_has_one_line() {
    // whatever the answer is there is a line for its begin, and the end says nothing more (endpoints/filters/audit.go, WithAudit)
    for what in ["/pods/exec", "/pods/attach", "/pods/portforward", "/pods/proxy", "/services/proxy", "/nodes/proxy"] {
        for (user, verb) in [("jane", "create"), (RUNNER, "get"), ("system:apiserver", "get"), (ANONYMOUS, "create"), ("", "get")] {
            let r = rule(user, verb, what, "shop/a");
            assert_eq!((r.level.as_str(), r.lists["omitStages"].join(" ")), ("Metadata", "RequestReceived ResponseComplete".into()), "{} {}", user, what);
        }
    }
}

#[test]
fn the_status_of_objects() {
    // with it the owners, labels and annotations can be changed: only the control plane and the nodes write it without a line
    let all = ["/pods/status", "/nodes/status", "/services/status", "/resourcequotas/status", "/replicationcontrollers/status", "/persistentvolumes/status", "/persistentvolumeclaims/status", "apps/deployments/status", "apps/statefulsets/status",
               "apps/daemonsets/status", "apps/replicasets/status", "batch/jobs/status", "batch/cronjobs/status", "autoscaling/horizontalpodautoscalers/status", "policy/poddisruptionbudgets/status", "networking.k8s.io/ingresses/status",
               "storage.k8s.io/volumeattachments/status", "resource.k8s.io/resourceclaims/status", "certificates.k8s.io/certificatesigningrequests/status", "apiextensions.k8s.io/customresourcedefinitions/status", "apiregistration.k8s.io/apiservices/status",
               "flowcontrol.apiserver.k8s.io/flowschemas/status"];
    for what in all {
        for verb in ["update", "patch"] {
            assert!(["jane", RUNNER].iter().all(|user| logged(user, verb, what, "shop/a") == "Metadata"), "{}", what);
            assert!(["system:node:n1", "system:apiserver", "system:kube-controller-manager", "system:kube-scheduler", "system:cloud-controller-manager", &format!("{}job-controller", CONTROLLER)].iter().all(|user| logged(user, verb, what, "shop/a") == "None"), "{}", what);
        }
    }
}

#[test]
fn what_is_done_all_day_is_not_in_the_log() {
    let none = |user: &str, all: &[(&str, &str, &str)]| all.iter().for_each(|(verb, what, on)| assert_eq!(logged(user, verb, what, on), "None", "{} {} {} {}", user, verb, what, on));
    let lease = "coordination.k8s.io/leases/";
    none("system:node:n1", &[("update", lease, "kube-node-lease/n1"), ("patch", "/nodes/status", "/n1"), ("patch", "/pods/status", "shop/a"), ("create", "/events/", "shop/"), ("get", "/nodes/", "/n1"), ("watch", "/pods/", "/"), ("get", "/configmaps/", "shop/a")]);
    none("system:kube-controller-manager", &[("update", lease, "kube-system/kube-controller-manager"), ("list", "/pods/", "/"), ("watch", "example.com/widgets/", "/"), ("patch", "/nodes/status", "/n1"), ("create", "authorization.k8s.io/subjectaccessreviews/", "/"), ("create", "/events/", "shop/")]);
    none("system:kube-scheduler", &[("update", lease, "kube-system/kube-scheduler"), ("create", "/pods/binding", "shop/a"), ("patch", "/pods/status", "shop/a"), ("create", "events.k8s.io/events/", "shop/")]);
    none("system:apiserver", &[("get", "", "/healthz"), ("get", "", "/apis"), ("update", lease, "kube-system/apiserver-x"), ("watch", "/pods/", "/"), ("list", "/nodes/", "/"), ("update", "/endpoints/", "default/kubernetes"), ("update", "apiregistration.k8s.io/apiservices/status", "/v1.apps"),
                               ("create", "authorization.k8s.io/subjectaccessreviews/", "/")]);
    for (name, verb, what) in [("endpointslice-controller", "update", "discovery.k8s.io/endpointslices/"), ("endpoint-controller", "update", "/endpoints/"), ("deployment-controller", "update", "apps/deployments/status"), ("job-controller", "patch", "batch/jobs/status"),
                               ("resourcequota-controller", "update", "/resourcequotas/status"), ("node-controller", "patch", "/nodes/status"), ("generic-garbage-collector", "get", "/pods/"), ("namespace-controller", "list", "/services/")] {
        none(&format!("{}{}", CONTROLLER, name), &[(verb, what, "shop/a")]);
    }
    // an operator, wherever it runs
    none(RUNNER, &[("update", lease, "ops/runner"), ("get", lease, "ops/runner"), ("create", "/events/", "shop/"), ("patch", "events.k8s.io/events/", "shop/a"), ("watch", "/pods/", "/"),
                   ("create", "authorization.k8s.io/subjectaccessreviews/", "/"), ("get", "", "/api/v1"), ("get", "", "/openapi/v3"), ("get", "", "/metrics")]);
    // k3s, RKE2, k0s and kube-vip renew their leases with the login of an administrator
    none("kubernetes-admin", &[("update", lease, "kube-node-lease/k0s-ctrl-a"), ("get", lease, "kube-node-lease/k0s-ctrl-a"), ("get", "", "/version")]);
    none(ANONYMOUS, &[("get", "", "/healthz"), ("get", "", "/livez"), ("get", "", "/readyz")]);
}

/// A request whose `?timeout=` cannot be read ends before the login, and nothing of it is carried out (endpoints/filters/request_deadline.go): one line of this
/// stage, with 400 and without a user. It is no try of somebody without a login.
#[test]
fn a_timeout_that_cannot_be_read() {
    let ask = Ask { user: "", code: 400, stage: "ResponseStarted", uri: "/x?timeout=x", status: "Failure", ..ASK };
    for (verb, what) in [("get", "/secrets/"), ("create", "rbac.authorization.k8s.io/clusterrolebindings/"), ("delete", "/namespaces/"), ("patch", "/pods/")] {
        assert_eq!(Ask { verb, what, ..ask }.told(), "", "{} {}", verb, what);
    }
}

/// Something that changes little must not hide what is done to the same object later on the day.
#[test]
fn what_was_changed_in_a_policy() {
    for (what, on) in GUARDS.iter().map(|w| (w, "/guard")).chain(APART.iter().map(|w| (w, "shop/deny"))) {
        let group = what.split('/').next().unwrap();
        for user in ["jane", RUNNER] {
            for verb in ["patch", "update"] {
                let mut k = Kube::default();
                // the object as it is afterwards: in what an update brings, and in the answer to a patch
                let mut told = |label: &str, part: &str, api: &str, hour: u32| {
                    let object = format!(r#"{{"kind":"X","apiVersion":"{}","metadata":{{"resourceVersion":"{}","labels":{{"team":"{}"}}}},{},"status":{{"at":{}}}}}"#, api, hour, label, part, hour);
                    let time = format!("2026-01-31T{}:00:00", hour);
                    let ask = Ask { user, verb, what, on, time: &time, ..ASK };
                    !if verb == "patch" { Ask { body: r#"[{"op":"remove","path":"/spec/a/0"}]"#, answer: &object, level: "RequestResponse", ..ask } } else { Ask { body: &object, ..ask } }.to(&mut k).is_empty()
                };
                let (shut, open) = if what.contains("webhook") { (r#""webhooks":[{}]"#, r#""webhooks":[]"#) } else { (r#""spec":{"a":[{}]}"#, r#""spec":{"a":[]}"#) };
                let api = format!("{}/v1", group);
                let all = (told("a", shut, &api, 10), told("b", shut, &api, 11), told("b", open, &api, 12), told("c", open, &api, 13), told("c", shut, &api, 14));
                // told already: only what was not there on this day is
                assert_eq!(all, (true, false, true, false, false), "{} {} by {}", verb, what, user);
                // an answer that is not the object: a table, or only the metadata
                if verb == "patch" {
                    let other = [("meta.k8s.io/v1", 15), ("v1", 18), ("", 21)].map(|(api, h)| (h..h + 3).map(|h| told("a", shut, api, h)).collect::<Vec<_>>());
                    assert!(other.iter().flatten().all(|t| *t), "{} {:?}", what, other);
                }
                // no body: by another policy, or left out by the server. Then nobody can say that it is the same
                let mut k = Kube::default();
                let n = (0..8).filter(|h| !Ask { user, verb, what, on, level: "Metadata", time: &format!("2026-01-31T0{}:00:00", h), ..ASK }.to(&mut k).is_empty()).count();
                // ... but nothing was changed when it was refused
                let refused = (0..8).filter(|h| !Ask { user, verb, what, on, level: "Metadata", code: 403, time: &format!("2026-01-31T0{}:00:00", h), ..ASK }.to(&mut k).is_empty()).count();
                assert_eq!((n, refused), (8, 1), "{} {} by {}", verb, what, user);
            }
        }
    }
    // an operator that writes the addresses of a name into its policy all day; a person who does it is told each time
    let addresses = |user: &str| all_day(&mut Kube::default(), |k, i, time| Ask { user, verb: "update", what: "networking.k8s.io/networkpolicies/", on: "shop/egress", body: &format!(r#"{{"spec":{{"a":{}}}}}"#, i), time, ..ASK }.to(k));
    assert_eq!((addresses(RUNNER), addresses("jane")), (NAMES + 1, 300));
    // An apply in YAML whose end the server cannot write down: there is only its begin
    let mut k = Kube::default();
    for what in [GUARDS[0], GUARDS[3], APART[0]] {
        assert!(Ask { verb: "patch", what, on: "shop/x", stage: "RequestReceived", uri: what, ..ASK }.to(&mut k).is_empty());
    }
    let late: Vec<String> = k.overdue(Duration::ZERO).iter().map(|r| signs_of(r)).collect();
    assert_eq!(late, ["admission_changed,not_logged", "api_service_changed,not_logged", "network_policy_changed,not_logged"]);
}

/// The same patch can do something else the second time.
#[test]
fn what_the_same_patch_does() {
    let hooks = |names: &[&str]| format!(r#"{{"kind":"ValidatingWebhookConfiguration","apiVersion":"admissionregistration.k8s.io/v1","metadata":{{"name":"web"}},"webhooks":[{}]}}"#, names.iter().map(|n| format!(r#"{{"name":"{}"}}"#, n)).collect::<Vec<_>>().join(","));
    let first = r#"[{"op":"remove","path":"/webhooks/0"}]"#;
    // an apply that leaves out what the same manager had put there, after something harmless, and one with the name of another manager
    let apply = r#"{"apiVersion":"admissionregistration.k8s.io/v1","kind":"ValidatingWebhookConfiguration","metadata":{"name":"web"}}"#;
    let (label, helm) = (r#"{"metadata":{"labels":{"team":"a"}}}"#, "/x?fieldManager=helm&force=true");
    let (three, two, one, none) = (hooks(&["a", "b", "c"]), hooks(&["b", "c"]), hooks(&["c"]), hooks(&[]));
    for user in ["jane", RUNNER] {
        for all in [vec![("/x", first, &two), ("/x", first, &one), ("/x", first, &none)], vec![("/x", label, &three), (helm, apply, &none)], vec![("/x?fieldManager=mine", apply, &three), (helm, apply, &none)]] {
            let mut k = Kube::default();
            for (i, (uri, body, answer)) in all.iter().enumerate() {
                let time = format!("2026-01-31T1{}:00:00", i);
                assert_eq!(signs_of(&Ask { user, uri, answer, level: "RequestResponse", time: &time, ..patch(GUARDS[0], body) }.to(&mut k)), "admission_changed", "{} {} {}", user, body, i);
            }
        }
        // of many it deletes some each time (`limit` of ListOptions: https://github.com/kubernetes/kubernetes/blob/v1.38.0/staging/src/k8s.io/apimachinery/pkg/apis/meta/v1/types.go)
        for what in [GUARDS[0], APART[0], "/persistentvolumeclaims/", "rbac.authorization.k8s.io/rolebindings/"] {
            let mut k = Kube::default();
            let mut of = |uri: &str, hour: usize| Ask { user, verb: "deletecollection", what, on: "shop/", uri, time: &format!("2026-01-31T{}:00:00", 10 + hour), ..ASK }.to(&mut k).is_empty();
            assert_eq!([("/x?limit=1", 0), ("/x?limit=1", 1), ("/x?limit=1", 2), ("/x", 3), ("/x", 4)].map(|x| of(x.0, x.1)), [false, false, false, false, true], "{} {}", user, what);
        }
    }
}

/// Without its label a namespace has the default of the API server, and that can be a strict one: then only the second change opens it.
#[test]
fn what_the_label_says() {
    let set = |v: &str| format!(r#"{{"metadata":{{"labels":{{"pod-security.kubernetes.io/enforce":{}}}}}}}"#, v);
    for user in ["jane", RUNNER] {
        let mut k = Kube::default();
        let told: Vec<bool> = ["null", "null", "\"privileged\"", "\"privileged\"", "\"baseline\"", "null"].iter().enumerate()
            .map(|(i, v)| signs_of(&Ask { user, time: &format!("2026-01-31T1{}:00:00", i), ..patch("/namespaces/", &set(v)) }.to(&mut k)) == "pod_security_changed").collect();
        assert_eq!(told, [true, false, true, false, false, false], "{}", user);
    }
}

/// The network policies of Kubernetes, Calico and Antrea have one name, and other kinds too; and a part of an object is not the object.
#[test]
fn what_is_called_the_same_in_another_group() {
    let two = |first: Ask, then: Ask| {
        let mut k = Kube::default();
        let (a, b) = (first.to(&mut k), then.to(&mut k));
        assert!(!a.is_empty() && !b.is_empty(), "{} then {}: {:?} {:?}", first.what, then.what, a, b);
        assert!(Ask { time: "2026-01-31T18:00:00", ..then }.to(&mut k).is_empty());
        (a, b)
    };
    for user in ["jane", RUNNER] {
        for (verb, on, body) in [("delete", "shop/deny", ""), ("deletecollection", "shop/", ""), ("create", "shop/deny", r#"{"spec":{}}"#)] {
            let ask = Ask { user, verb, on, body, ..ASK };
            let (a, b) = two(Ask { what: "networking.k8s.io/networkpolicies/", ..ask }, Ask { what: "crd.projectcalico.org/networkpolicies/", time: "2026-01-31T15:00:00", ..ask });
            assert!(a.contains(" api_group=\"networking.k8s.io\" ") && b.contains(" api_group=\"crd.projectcalico.org\" "), "{} {}", a, b);
        }
    }
    let as_admin = Ask { verb: "create", acts: "admin", level: "Metadata", ..ASK };
    two(Ask { what: "/pods/binding", ..as_admin }, Ask { what: "/pods/eviction", time: "2026-01-31T15:00:00", ..as_admin });
    // the events are in two groups at once
    let mut k = Kube::default();
    let all = Ask { verb: "deletecollection", on: "shop/", ..ASK };
    assert!(!Ask { what: "/events/", ..all }.to(&mut k).is_empty() && Ask { what: "events.k8s.io/events/", ..all }.to(&mut k).is_empty());
    // the core group has no name
    assert!(!Ask { what: "/secrets/", ..ASK }.told().contains("api_group="));
}

/// The names of an evening must not use up those of the next day, and each day it is said that there were more.
#[test]
fn ten_names_on_each_day() {
    let claim = Ask { user: RUNNER, verb: "delete", what: "/persistentvolumeclaims/", ..ASK };
    let mut k = Kube::default();
    let mut some = |time: &str, tag: &str, n: usize| -> Vec<bool> {
        (0..n).map(|i| Ask { on: &format!("shop/{}{}", tag, i), time, ..claim }.to(&mut k)).filter(|r| !r.is_empty()).map(|r| r.contains(" objects=11 ")).collect()
    };
    let more = |n: usize| (0..=n).map(|i| i == n).collect::<Vec<_>>();
    assert_eq!((some("2026-01-31T20:00:00", "a", 20), some("2026-02-01T08:00:00", "b", 20)), (more(NAMES), more(NAMES)));
    // the ten of this day come again after midnight: they were told within the day, and say nothing about others
    assert_eq!((some("2026-02-01T23:50:00", "b", 10), some("2026-02-02T00:05:00", "b", 10), some("2026-02-02T00:10:00", "c", 30)), (vec![], vec![], more(NAMES)));
}

/// One service account does everything in the name of its users: what one of them does must not hide what another does.
#[test]
fn the_users_of_a_portal() {
    let portal = Ask { user: "system:serviceaccount:portal:web", ip: "10.42.0.9", verb: "create", what: "/pods/exec", code: 101, level: "Metadata", ..ASK };
    let mut k = Kube::default();
    let eve = (0..200).filter(|i| !Ask { acts: "eve", on: "eve/own", uri: &format!("/x?command=true&command={}", i), ..portal }.to(&mut k).is_empty()).count();
    let bob = Ask { acts: "bob", on: "prod/db-0", uri: "/x?command=sh", ..portal }.to(&mut k);
    assert!(eve == BURST && k.held == 100 && signs_of(&bob) == "exec,impersonation" && bob.contains(" as=\"bob\""), "{} {} {}", eve, k.held, bob);
    // who makes up a name for each has no more than one login: the last one of a thousand says so
    let mut k = Kube::default();
    let told: Vec<String> = (0..2000).map(|i| Ask { acts: &format!("u{}", i), on: "eve/own", uri: "/x?command=true", ..portal }.to(&mut k)).filter(|r| !r.is_empty()).collect();
    assert!(told.len() == BURSTS && told[BURSTS - 1].contains(" burst=1000"), "{}", told.len());
    // ten different requests of one user that are refused, and not five each of two
    let refused = |k: &mut Kube, acts: &str, from: usize, n: usize| (from..from + n).filter(|i| Ask { acts, verb: "get", what: "/configmaps/", on: &format!("shop/{}", i), code: 403, ..portal }.to(k).contains("refused")).count();
    let mut k = Kube::default();
    assert_eq!((refused(&mut k, "eve", 0, 5), refused(&mut k, "bob", 5, 5), refused(&mut k, "eve", 5, 5)), (0, 0, 1));
    // what was told already is not held back
    let mut k = Kube::default();
    let open = |k: &mut Kube, i: usize| !Ask { user: "jane", acts: "", uri: &format!("/x?command={}", i), ..portal }.to(k).is_empty();
    assert_eq!(((0..100).filter(|i| open(&mut k, *i)).count(), (0..100).filter(|i| open(&mut k, *i)).count(), k.held), (100, 0, 0));
}

/// What the garbage collector does to each object that is deleted in the foreground, and to those whose owner is gone: nobody has changed anything of it.
#[test]
fn nothing_but_finalizers() {
    let (gc, jobs) = (format!("{}generic-garbage-collector", CONTROLLER), format!("{}job-controller", CONTROLLER));
    let finalizer = r#"{"metadata":{"resourceVersion":"8123","finalizers":null}}"#;
    let owner = r#"{"metadata":{"uid":"u1","ownerReferences":[{"$patch":"delete","uid":"u2"}]}}"#;
    let meta = r#"{"kind":"PartialObjectMetadata","apiVersion":"meta.k8s.io/v1","metadata":{"name":"x","resourceVersion":"8124"}}"#;
    let rbac = ["rbac.authorization.k8s.io/roles/", "rbac.authorization.k8s.io/rolebindings/", "rbac.authorization.k8s.io/clusterroles/", "rbac.authorization.k8s.io/clusterrolebindings/"];
    let work = ["batch/jobs/", "batch/cronjobs/", "apps/daemonsets/", "apps/deployments/", "/pods/"];
    for what in rbac.iter().chain(&work).chain(GUARDS).chain(APART) {
        let patch = |body: &str| Ask { user: &gc, ip: "192.0.2.10", verb: "patch", what, on: "kube-system/app", level: logged(&gc, "patch", what, "kube-system/app").trim_end_matches('+'), body, answer: if rbac.contains(what) { meta } else { "" }, ..ASK }.signs();
        assert_eq!((patch(finalizer), patch(owner)), (String::new(), String::new()), "{}", what);
        // a new owner: with one that does not exist it is deleted. And whatever stands beside it
        for more in [r#"{"metadata":{"ownerReferences":[{"apiVersion":"v1","kind":"ConfigMap","name":"none","uid":"u2"}]}}"#, r#"{"metadata":{"finalizers":null,"labels":{"a":"b"}}}"#, r#"{"metadata":{"finalizers":null},"spec":{}}"#,
                     r#"{"metadata":{"finalizers":null},"metadata":{"labels":{}}}"#, r#"[{"op":"remove","path":"/metadata/finalizers"}]"#, r#"{"metadata":{}}"#, r#"{"metadata":{"ownerReferences":null}}"#, "{}"] {
            assert_ne!(patch(more), "", "{} {}", what, more);
        }
    }
    // whatever is in the patch of a secret, it is answered with all of it (a policy of one's own can log its content)
    assert_eq!(Ask { user: "eve", on: "prod/db", body: finalizer, ..patch("/secrets/", "") }.signs(), "secret_read");
    assert_eq!(Ask { user: &jobs, on: "kube-system/etcd-backup-29500-x2x7p", body: r#"{"metadata":{"$deleteFromPrimitiveList/finalizers":["batch.kubernetes.io/job-tracking"]}}"#, ..patch("/pods/", "") }.signs(), "");
    // who does it counts all the same: with the token of a pod that is somewhere else
    let mut k = Kube::default();
    let pod = Ask { user: RUNNER, pod: "u1", ..patch(rbac[0], finalizer) };
    Ask { ip: "10.42.0.7", ..pod }.to(&mut k);
    assert_eq!(signs_of(&Ask { ip: "198.51.100.9", ..pod }.to(&mut k)), "token_elsewhere");
}

/// Which of many are deleted is said by the selectors: one that fits nothing must not hide the next one, which deletes all.
#[test]
fn what_a_selector_says() {
    for user in ["jane", RUNNER] {
        for what in ["/persistentvolumeclaims/", "/events/", "/secrets/", "rbac.authorization.k8s.io/rolebindings/", "networking.k8s.io/networkpolicies/", "snapshot.storage.k8s.io/volumesnapshots/", GUARDS[0]] {
            let mut k = Kube::default();
            let all = Ask { user, verb: "deletecollection", what, on: "shop/", ..ASK };
            let none = Ask { uri: "/x?labelSelector=a%3Dnone&fieldSelector=&limit=5&timeout=30s", ..all }.to(&mut k);
            assert!(none.contains(" selector=\"labelSelector=a=none&limit=5\""), "{} {}", what, none);
            let every = Ask { time: "2026-01-31T12:35:00", ..all }.to(&mut k);
            assert!(!every.is_empty() && !every.contains(" selector="), "{} {}", what, every);
            assert!(Ask { time: "2026-01-31T12:36:00", ..all }.to(&mut k).is_empty());
        }
    }
    // the path of a list has a selector too, and that is no news
    assert!(!Ask { verb: "list", what: "/secrets/", on: "shop/", uri: "/x?labelSelector=a", ..ASK }.told().contains("selector="));
}

/// Somebody tries tokens all day from one address: the numbers say how it grows.
#[test]
fn failed_logins_all_day() {
    let mut k = Kube::default();
    let told: Vec<String> = (0..30_000).map(|i| Ask { user: "", code: 401, uri: "/api", what: "//", on: "/", stage: "ResponseStarted", time: &format!("2026-01-31T{:02}:{:02}:{:02}", 1 + i / 3600, i / 60 % 60, i % 60), ..ASK }.to(&mut k))
        .filter(|r| !r.is_empty()).collect();
    // one a second: six hundred within ten minutes
    assert!(told.len() == 2 && told[0].contains(" refused=20 ") && told[1].contains(" refused=200 "), "{:?}", told);
}

/// A line of the log: a namespace of this name is deleted.
fn act(name: &str) -> String {
    Ask { verb: "delete", what: "/namespaces/", on: &format!("{0}/{0}", name), ..ASK }.line() + "\n"
}

/// What follow() makes of the log: the signs, and the namespaces that were deleted.
fn look(l: &mut Log, k: &mut Kube) -> (Vec<&'static str>, Vec<String>) {
    let (mut signs, mut names, mut more) = (Vec::new(), Vec::new(), true);
    while more {
        let s = l.step(&mut |x, whole| names.extend(k.line(x, whole).map(|r| r.split(" object=\"").nth(1).unwrap().split('"').next().unwrap().to_string())));
        signs.extend(s.0.or(std::mem::take(&mut k.torn).then_some("audit_log_cut")));
        more = s.1;
    }
    (signs, names)
}

/// A server that has written five lines, which were read. `appends`: it has opened a log that was there. `known`: it can be seen where it writes.
struct Written {
    d: PathBuf,
    log: PathBuf,
    held: Option<File>,
    l: Log,
    k: Kube,
}

impl Written {
    fn new(tag: &str, appends: bool, known: bool) -> Written {
        let d = directory(tag);
        let log = d.join("audit.log");
        let mut f = std::fs::OpenOptions::new().create(true).append(appends).write(true).open(&log).unwrap();
        (0..5).for_each(|i| f.write_all(act(&format!("before{}", i)).as_bytes()).unwrap());
        let mut w = Written { l: Log::open(&log, &[], false).unwrap().0, held: known.then_some(f), k: Kube::default(), d, log };
        assert_eq!((w.look().1.len(), w.l.server.writes(w.l.id)), (5, known));
        w
    }

    fn act(&mut self, name: &str) {
        // one descriptor has one place, whoever writes with it
        let mut f = self.held.as_ref().map_or_else(|| self.other(), |f| f.try_clone().unwrap());
        f.write_all(act(name).as_bytes()).unwrap();
    }

    /// Somebody else.
    fn other(&self) -> File {
        std::fs::OpenOptions::new().append(true).open(&self.log).unwrap()
    }

    fn len(&self) -> u64 {
        std::fs::metadata(&self.log).unwrap().len()
    }

    /// The file is full: the server closes it, gives it another name and makes a new one.
    fn turn(&mut self, day: usize) {
        self.held = None;
        std::fs::rename(&self.log, self.d.join(format!("audit-2026-01-{:02}T00-00-00.000.log", day))).unwrap();
        self.held = Some(File::create(&self.log).unwrap());
    }

    fn look(&mut self) -> (Vec<&'static str>, Vec<String>) {
        look(&mut self.l, &mut self.k)
    }

    /// The signs, and how many lines there were: also those that say nothing new.
    fn lines(&mut self) -> (Vec<&'static str>, usize) {
        let (mut signs, mut n, mut more) = (Vec::new(), 0, true);
        while more {
            let s = self.l.step(&mut |_, _| n += 1);
            signs.extend(s.0);
            more = s.1;
        }
        (signs, n)
    }
}

impl Drop for Written {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.d);
    }
}

/// The server, when it does not append, goes on at its own place: in front of the new end.
#[test]
fn a_log_that_is_made_longer() {
    let old = act("before1").repeat(2000);
    let lines = "\n".repeat(1 << 20);
    for appends in [false, true] {
        for (n, more) in ["", &lines, &"{}\n".repeat(1 << 18), &old, "x", "x\n", &"x".repeat(LONGEST + 9), &"x".repeat(3 * LONGEST), &EVENT.repeat(TRIES + 9)].into_iter().enumerate() {
            let mut w = Written::new(&format!("longer-{}-{}", appends, n), appends, true);
            // one that takes long to read, too
            if more.is_empty() { w.other().set_len(w.len() + (1 << 40)).unwrap() } else { w.other().write_all(more.as_bytes()).unwrap() }
            let began = Instant::now();
            let (mut signs, mut names) = w.look();
            // it is told when it was not only a long write
            w.l.server.later();
            signs.extend(w.look().0);
            for i in 0..5 {
                w.act(&format!("evil{}", i));
                let (s, more) = w.look();
                signs.extend(s);
                names.extend(more);
            }
            // of a line that begins with three megabytes of something else nothing is left: that is told
            let first = (appends && more.len() > 2 * LONGEST) as usize;
            assert_eq!((signs.first(), names), (Some(&"audit_log_cut"), (first..5).map(|i| format!("evil{}", i)).collect()), "O_APPEND={} {}", appends, n);
            assert!(signs.len() <= 3 && began.elapsed() < Duration::from_secs(20), "O_APPEND={} {}: {:?} {:?}", appends, n, signs, began.elapsed());
        }
    }
}

/// ... and one byte in front of each act.
#[test]
fn a_byte_in_front_of_each_line() {
    for (appends, known) in [(false, true), (true, true), (true, false)] {
        for between in [false, true] {
            let mut w = Written::new(&format!("byte-{}-{}-{}", appends, known, between), appends, known);
            let (mut signs, mut names) = (Vec::new(), Vec::new());
            for i in 0..5 {
                w.other().write_all(b"x").unwrap();
                if between {
                    signs.extend(w.look().0);
                    w.l.server.later();
                    signs.extend(w.look().0);
                }
                w.act(&format!("evil{}", i));
                let (s, n) = w.look();
                signs.extend(s);
                names.extend(n);
            }
            // a server that does not append has written over it
            assert_eq!((signs.first(), names.len()), (Some(&"audit_log_cut").filter(|_| appends || between), 5), "O_APPEND={} known={} {}", appends, known, between);
        }
    }
}

/// The object of a request can have in it what looks like the begin of a line, but not more often than so many times: then the line is lost, and that is told.
#[test]
fn a_line_with_the_begin_of_another_one_in_it() {
    let begin = format!("{}v1\"}}", EVENT);
    for (n, found) in [(1, true), (TRIES - 1, true), (TRIES, false)] {
        let mut w = Written::new(&format!("in-{}", n), true, true);
        let body = format!("{{\"a\":[{}]}}", vec![&begin[..]; n].join(","));
        let line = Ask { verb: "delete", what: "/namespaces/", on: "evil/evil", body: &body, ..ASK }.line();
        w.held.as_ref().unwrap().write_all(format!("x{}\n", line).as_bytes()).unwrap();
        assert_eq!(w.look(), (vec!["audit_log_cut"], vec!["evil".to_string(); found as usize]), "{}", n);
    }
}

/// The last line is taken out before it was read. The server goes on where it was: behind zeros.
#[test]
fn a_line_that_is_cut_out() {
    for (appends, known) in [(false, true), (true, true), (true, false)] {
        for (between, part) in [(false, 0), (true, 0), (false, 40), (true, 40)] {
            let mut w = Written::new(&format!("out-{}-{}-{}-{}", appends, known, between, part), appends, known);
            let size = w.len();
            w.act("evil");
            // all of it, or not all
            w.other().set_len(size + part).unwrap();
            let mut signs = if between { w.look().0 } else { Vec::new() };
            w.act("after");
            let (more, names) = w.look();
            signs.extend(more);
            // when the server appends and nobody has looked, or it is not known where it writes, nothing is left of a whole line
            let nothing = part == 0 && appends && !(known && between);
            // what is left of a line stands in front of the next one: that is a second sign, which follow() tells once a minute
            let times = !nothing as usize + (part > 0 && known && between) as usize;
            assert_eq!((signs, names), (vec!["audit_log_cut"; times], vec!["after".to_string()]), "O_APPEND={} known={} {} {}", appends, known, between, part);
        }
    }
}

/// ... and one that had only begun, where nobody knows where the server writes: what stands before it is as it was, and is not read again.
#[test]
fn a_line_without_an_end_that_is_cut_out() {
    let mut w = Written::new("begun", true, false);
    let size = w.len();
    w.other().write_all(&act("evil").as_bytes()[..99]).unwrap();
    assert_eq!(w.lines(), (vec![], 0));
    w.other().set_len(size).unwrap();
    assert_eq!(w.lines(), (vec!["audit_log_cut"], 0));
    w.act("after");
    assert_eq!(w.lines(), (vec![], 1));
}

/// Emptied, and the server, which nobody has found, goes on where it was: the hole in front of its next line was told already.
#[test]
fn a_hole_from_the_begin_on() {
    let mut w = Written::new("first", false, false);
    let size = w.len();
    w.other().set_len(0).unwrap();
    assert_eq!(w.look(), (vec!["audit_log_cut"], vec![]));
    let mut f = std::fs::OpenOptions::new().write(true).open(&w.log).unwrap();
    f.seek(SeekFrom::Start(size)).unwrap();
    f.write_all(act("after").as_bytes()).unwrap();
    drop(f);
    assert_eq!(w.look(), (vec![], vec!["after".into()]));
}

/// While it is read somebody empties it, and right after that it is longer than before.
#[test]
fn a_log_that_is_emptied_while_it_is_read() {
    let mut w = Written::new("while", true, false);
    // more than what is read at once
    let n = 3 * CHUNK / act("x").len();
    w.other().write_all(act("x").repeat(n).as_bytes()).unwrap();
    let (log, mut first) = (w.log.clone(), true);
    let mut each = |_: &[u8], _: bool| {
        if std::mem::take(&mut first) {
            std::fs::write(&log, act("longer").repeat(n)).unwrap();
        }
    };
    // it is seen when it was read, and then it is read again
    assert_eq!(w.l.step(&mut each), (None, true));
    assert_eq!(w.lines(), (vec!["audit_log_cut"], n));
}

/// Who has the descriptor of the server too (pidfd_getfd(2)) can set it back: then the next lines stand in the place of older ones.
#[test]
fn a_server_that_is_set_back() {
    let mut w = Written::new("back", false, true);
    w.held.as_ref().unwrap().seek(SeekFrom::Start(act("before0").len() as u64)).unwrap();
    assert_eq!(w.lines(), (vec![], 0));
    w.act("evil");
    assert_eq!(w.look(), (vec![], vec!["evil".into()]));
    w.l.server.later();
    assert_eq!(w.lines(), (vec!["audit_log_cut"], 0));
}

/// Somebody else has it open to write for a while. Then it is read to its end, and later once more from where the server was the last time that this was known.
#[test]
fn somebody_who_writes_too() {
    let mut w = Written::new("too", false, true);
    let mut other = w.other();
    other.write_all("\n".repeat(3000).as_bytes()).unwrap();
    // that is read when it is no write of the server that is not done yet; and the file is longer than the server has made it
    assert_eq!(w.lines(), (vec![], 0));
    w.l.server.soon();
    assert_eq!(w.lines(), (vec![], 3000));
    w.l.server.later();
    assert_eq!([w.lines(), w.lines()], [(vec!["audit_log_cut"], 0), (vec![], 0)]);
    drop(other);
    w.act("evil");
    w.l.server.later();
    assert_eq!(w.lines(), (vec![], 1));
}

/// The server has closed a file that has no name any more, and that one is let go because there are too many: where the server went is asked all the same.
#[test]
fn a_server_that_has_left_a_file_that_is_let_go() {
    let mut w = Written::new("let-go", true, true);
    let mut others = Vec::new();
    // the file of the server and more lose their name, and somebody has each of them open
    for _ in 0..KEPT {
        std::fs::remove_file(&w.log).unwrap();
        others.push(File::create(&w.log).unwrap());
        w.look();
    }
    assert!(w.l.before.len() == KEPT && w.l.before[0].0.server.writes(w.l.before[0].0.id));
    // the server goes on in a new one: that gets another name, and the one before it none, before anybody looks
    w.turn(1);
    w.act("evil");
    std::fs::rename(&w.log, w.d.join("x")).unwrap();
    std::fs::remove_file(w.d.join("audit-2026-01-01T00-00-00.000.log")).unwrap();
    others.push(File::create(&w.log).unwrap());
    let evil = w.look();
    assert_eq!(evil.1, ["evil"], "{:?}", evil);
    w.act("more");
    assert_eq!(w.look().1, ["more"]);
}

/// Others have the log open too, and do at random what does not take a line away that was not read yet: write, also where the server will write next, go to another place, make
/// the file longer, give it another name. Whatever that is, each act of the server is told, and most of them once. ROUNDS=FROM-TO in the environment: other rounds than these.
#[test]
fn others_at_random() {
    let (mut acts, mut told) = (0, 0);
    // all of them are one process here, so it is never seen that the server is not in the file that has the name
    let look = |w: &mut Written| {
        w.l.fled.closed(vec![std::process::id() as i32]);
        w.look()
    };
    let rounds = std::env::var("ROUNDS").ok().and_then(|r| r.split_once('-').map(|r| (r.0.parse().unwrap(), r.1.parse().unwrap()))).unwrap_or((0, 40));
    for round in rounds.0..rounds.1 {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64.wrapping_mul(round + 1);
        let mut any = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 11) % n.max(1)
        };
        let mut w = Written::new(&format!("random-{}", round), any(2) == 0, true);
        let (mut others, mut names, mut signs, mut all, mut did) = (Vec::<File>::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for _ in 0..40 {
            let end = w.held.as_ref().unwrap().try_clone().unwrap().stream_position().unwrap();
            let i = any(others.len() as u64) as usize;
            let what = any(16);
            did.push(what);
            // a file that has not the name of the log, and that nobody has open any more, is not found: it is looked at before that
            if [11, 12].contains(&what) && id_of(&w.log) != w.held.as_ref().unwrap().metadata().ok().map(|m| (m.dev(), m.ino())) {
                names.extend(look(&mut w).1);
            }
            match what {
                0..4 => for _ in 0..=any(3) {
                    all.push(format!("n{}", all.len()));
                    w.act(all.last().unwrap());
                }
                4 => others.push(std::fs::OpenOptions::new().write(true).open(&w.log).unwrap()),
                5 => others.push(w.other()),
                // it goes somewhere: to the begin, to the place of the server, or far behind it
                6 if !others.is_empty() => _ = others[i].seek(SeekFrom::Start([0, end, end + any(3000), end + (1 << 30)][any(4) as usize])).unwrap(),
                // what was not read is not written over, and what stands behind the last one who is seen is read a moment later (HOLD)
                7 | 8 if !others.is_empty() => {
                    names.extend(w.look().1);
                    w.l.before.iter_mut().for_each(|b| b.0.server.soon());
                    w.l.server.soon();
                    names.extend(w.look().1);
                    others[i].write_all(["\n", "x", "{}\n", &"x\n".repeat(700), "\0\0", &act("other")][any(6) as usize].as_bytes()).unwrap();
                }
                9 => w.other().set_len(w.len() + 1 + any(1 << 20)).unwrap(),
                10 if !others.is_empty() => _ = others.remove(i),
                // it is full, for the next line does not fit; or the server is started again
                11 => {
                    w.held = None;
                    std::fs::rename(&w.log, w.d.join(format!("audit-2026-01-01T00-00-{:02}.000.log", did.len()))).unwrap();
                    w.held = Some(File::create(&w.log).unwrap());
                    all.push(format!("n{}", all.len()));
                    w.act(all.last().unwrap());
                }
                12 => w.held = Some(w.other()),
                13 => {
                    std::fs::rename(&w.log, w.d.join(format!("x{}", did.len()))).unwrap();
                    if any(2) == 0 { others.push(File::create(&w.log).unwrap()) } else { _ = File::create(&w.log).unwrap() }
                }
                14 => w.l.server.later(),
                _ => {}
            }
            if any(3) > 0 {
                let x = look(&mut w);
                signs.extend(x.0);
                names.extend(x.1);
            }
        }
        for _ in 0..3 {
            w.l.before.iter_mut().for_each(|b| b.0.server.later());
            w.l.server.later();
            names.extend(look(&mut w).1);
        }
        let lost: Vec<_> = all.iter().filter(|n| !names.contains(n)).collect();
        assert!(lost.is_empty(), "round {}: {:?} of {} after {:?}; signs {:?}", round, lost, all.len(), did, signs);
        (acts, told) = (acts + all.len(), told + names.iter().filter(|n| n.starts_with('n')).count());
    }
    println!("{} acts, told {} times", acts, told);
}

/// Nobody knows where the server writes: a hole that is larger than what can be read in a day.
#[test]
fn a_hole_without_end() {
    let mut w = Written::new("hole", true, false);
    w.other().set_len(8 << 40).unwrap();
    let began = Instant::now();
    assert_eq!(w.look(), (vec!["audit_log_cut"], vec![]));
    w.act("evil");
    assert_eq!(w.look(), (vec![], vec!["evil".into()]));
    assert!(began.elapsed() < Duration::from_secs(20), "{:?}", began.elapsed());
}

/// The log was made longer before anybody knew where the server writes: what was read behind that is not its own.
#[test]
fn a_server_that_is_found_later() {
    let mut w = Written::new("found", false, true);
    w.other().write_all("\n".repeat(3000).as_bytes()).unwrap();
    w.l.server.hide(true);
    assert_eq!(w.look(), (vec![], vec![]));
    assert_eq!(w.l.pos, w.len());
    w.act("evil");
    w.l.server.hide(false);
    // it has written over what was read
    assert_eq!(w.look(), (vec![], vec!["evil".into()]));
    w.l.server.later();
    assert_eq!(w.look(), (vec!["audit_log_cut"], vec![]));
    w.act("later");
    assert_eq!(w.look(), (vec![], vec!["later".into()]));
}

/// A log in the text form of old API servers has no line that is understood: that is no sign.
#[test]
fn a_log_of_another_form() {
    let mut k = Kube::default();
    let text = "2026-01-31T12:34:56.000000000Z AUDIT: id=\"x\" ip=\"192.0.2.1\" method=\"GET\"";
    assert_eq!((k.line(text.as_bytes(), true), k.torn, k.broken), (None, false, 1));
    assert!(k.line(act("a").trim_end().as_bytes(), true).is_some() && !k.torn);
    assert_eq!((k.line(text.as_bytes(), true), k.torn, k.broken), (None, true, 2));
}

/// The API server opens a log that it has made itself without O_APPEND (lumberjack.go, openNew): when somebody empties the file, it goes on where it was, and the file is as long as before.
#[test]
fn a_log_that_is_emptied_while_the_server_writes() {
    for append in [true, false] {
        for looks in 0..8 {
            let d = directory(&format!("emptied-{}-{}", append, looks));
            let log = d.join("audit.log");
            let mut server = std::fs::OpenOptions::new().create(true).append(append).write(true).open(&log).unwrap();
            let mut k = Kube::default();
            (0..5).for_each(|i| server.write_all(act(&format!("before{}", i)).as_bytes()).unwrap());
            let (mut l, _) = Log::open(&log, &[], false).unwrap();
            assert_eq!(look(&mut l, &mut k).1.len(), 5);
            // Three times it is emptied, and what the server writes next must be there; whether somebody looked in between must not matter
            for round in 0..3 {
                std::fs::OpenOptions::new().write(true).truncate(true).open(&log).unwrap();
                let mut signs = if looks >> round & 1 == 1 { look(&mut l, &mut k).0 } else { Vec::new() };
                server.write_all(act(&format!("after{}", round)).as_bytes()).unwrap();
                let (more, names) = look(&mut l, &mut k);
                signs.extend(more);
                assert_eq!((signs, names, k.broken), (vec!["audit_log_cut"], vec![format!("after{}", round)], 0), "O_APPEND={} {} {}", append, looks, round);
                assert_eq!(look(&mut l, &mut k), (vec![], vec![]));
            }
            // the place that is kept is a good one, for a start after this too
            let place = [l.place().unwrap()];
            assert_eq!(Log::open(&log, &place, true).unwrap().1, "saved");
            server.write_all(act("later").as_bytes()).unwrap();
            let (mut next, _) = Log::open(&log, &place, true).unwrap();
            assert_eq!(look(&mut next, &mut k), (vec![], vec!["later".into()]));
            // ... and not after it was emptied once more
            std::fs::OpenOptions::new().write(true).truncate(true).open(&log).unwrap();
            server.write_all(act("junk").repeat(9).as_bytes()).unwrap();
            assert_eq!(Log::open(&log, &place, true).unwrap().1, "lost");
            let _ = std::fs::remove_dir_all(&d);
        }
    }
    // the same file, emptied and filled with as much and more
    let d = directory("filled");
    let log = d.join("audit.log");
    std::fs::write(&log, "one evil\ntwo\n").unwrap();
    let (mut l, _) = Log::open(&log, &[], false).unwrap();
    assert_eq!(run(&mut l, 2), ("one evil two".into(), vec![]));
    std::fs::write(&log, "one good\ntwo\nthree\n").unwrap();
    assert_eq!(run(&mut l, 2), ("one good two three".into(), vec!["audit_log_cut"]));
    // a line that is written in two parts is no sign, and neither are zeros inside of one
    std::fs::write(&log, "one good\ntwo\nthree\nfo\0").unwrap();
    assert_eq!(run(&mut l, 2), (String::new(), vec![]));
    std::fs::write(&log, "one good\ntwo\nthree\nfo\0ur\n").unwrap();
    assert_eq!(run(&mut l, 2), ("fo\0ur".into(), vec![]));
    let _ = std::fs::remove_dir_all(&d);
}

/// Whatever stands where the places are kept: nobody waits for it, and they are kept there.
#[test]
fn a_place_for_the_places() {
    let d = directory("kept");
    let (state, new) = (d.join("kube"), d.join("kube.new"));
    let places = Places::from([(d.join("audit.log"), vec![Place { ino: 5, at: 7, time: 9, mark: "m".into(), boot: "b".into() }])]);
    let pipe = |p: &Path| assert_eq!(unsafe { libc::mkfifo(std::ffi::CString::new(p.to_str().unwrap()).unwrap().as_ptr(), 0o600) }, 0);
    std::fs::write(d.join("other"), "mine").unwrap();
    for what in ["pipe", "link", "half"] {
        match what {
            "pipe" => [&state, &new].into_iter().for_each(|p| pipe(p)),
            "link" => [&state, &new].into_iter().for_each(|p| std::os::unix::fs::symlink(d.join("other"), p).unwrap()),
            _ => [&state, &new].into_iter().for_each(|p| std::fs::write(p, "5 7").unwrap()),
        }
        assert_eq!(load(&state), Places::new(), "{}", what);
        save(&state, &places).unwrap();
        assert_eq!((load(&state), new.exists()), (places.clone(), false), "{}", what);
        std::fs::remove_file(&state).unwrap();
    }
    assert_eq!(std::fs::read_to_string(d.join("other")).unwrap(), "mine");
    std::fs::create_dir(&new).unwrap();
    assert!(save(&state, &places).is_err());
    std::fs::remove_dir_all(&d).unwrap();
}

/// The server does not wait until its lines are on the disk, but the place in the log is: after a power cut the file can end before that.
#[test]
fn a_log_whose_end_is_missing() {
    let d = directory("power");
    let (log, state) = (d.join("audit.log"), d.join("kube"));
    let mut server = std::fs::OpenOptions::new().create(true).append(true).open(&log).unwrap();
    let (mut l, _) = Log::open(&log, &[], false).unwrap();
    let (mut places, mut ends) = (Places::new(), Vec::new());
    for i in 0..PLACES + 3 {
        writeln!(server, "line {}", i).unwrap();
        ends.push(server.metadata().unwrap().len());
        assert_eq!(run(&mut l, 1).0, format!("line {}", i));
        // the same place is kept once
        (0..2).for_each(|_| keep(places.entry(log.clone()).or_default(), l.place().unwrap()));
    }
    save(&state, &places).unwrap();
    assert_eq!((load(&state), places[&log].len(), places[&log][0].at), (places.clone(), PLACES, ends[PLACES + 2]));
    let mut other = places[&log].clone();
    other.iter_mut().for_each(|p| p.boot = "another".into());
    // so much of the end is missing, and the server has written something else there since: somewhat of it, or more than there was
    for missing in 1..PLACES + 1 {
        for new in ["new\n".to_string(), "new\n".repeat(100)] {
            server.set_len(ends[PLACES + 2 - missing]).unwrap();
            server.write_all(new.as_bytes()).unwrap();
            for (places, signs) in [(&places[&log], vec!["audit_log_cut"]), (&other, vec![])] {
                let (mut l, from) = Log::open(&log, places, true).unwrap();
                let (lines, told) = run(&mut l, 2);
                // no place is left: all of it is read
                if missing == PLACES {
                    assert!(from == "lost" && told.is_empty() && lines.starts_with("line 0 line 1 line 2 new"), "{} {}", from, lines);
                } else {
                    assert_eq!((from, lines, told), ("earlier", new.trim_end().replace('\n', " "), signs), "{}", missing);
                }
            }
        }
    }
    // a new file has begun just before, and nothing of it is there: this one is read on from its last place
    server.set_len(0).unwrap();
    (0..PLACES + 2).for_each(|i| writeln!(server, "line {}", i).unwrap());
    let gone = Place { ino: 1, at: 7, time: 0, mark: "x".into(), boot: boot() };
    let (mut l, from) = Log::open(&log, &[&[gone], &places[&log][1..]].concat(), true).unwrap();
    assert_eq!((from, run(&mut l, 2)), ("earlier", (String::new(), vec![])));
    let _ = std::fs::remove_dir_all(&d);
}

/// Somebody else has the log open and does nothing with it, or has made it longer, before the watcher is started or after that: the server turns it over all the same.
#[test]
fn somebody_who_only_has_it_open() {
    for (appends, longer, before) in [(false, false, false), (true, false, false), (false, true, false), (true, true, false), (false, true, true)] {
        let mut w = Written::new(&format!("open-{}-{}-{}", appends, longer, before), appends, true);
        let other = std::fs::OpenOptions::new().write(true).append(!longer).open(&w.log).unwrap();
        if longer {
            other.set_len(w.len() + 100_000_000).unwrap();
        }
        if before {
            w.l = Log::open(&w.log, &[w.l.place().unwrap()], true).unwrap().0;
        }
        let (mut signs, mut names) = (Vec::new(), Vec::new());
        for day in 1..4 {
            for i in 0..9 {
                w.act(&format!("evil{}{}", day, i));
                let x = w.look();
                signs.extend(x.0);
                names.extend(x.1);
                w.l.server.later();
            }
            w.turn(day);
        }
        assert_eq!(names, (1..4).flat_map(|day| (0..9).map(move |i| format!("evil{}{}", day, i))).collect::<Vec<_>>(), "O_APPEND={} {} {}", appends, longer, before);
        assert!(signs.iter().all(|s| *s == "audit_log_cut") && signs.is_empty() != longer && signs.len() < 4, "O_APPEND={} {} {}: {:?}", appends, longer, before, signs);
    }
}

/// What else can have a name like that of an old file, and one that says that it is the last one: a second name of one of them, a link, a directory, a pipe, or a file of a time when the clock was wrong. Each file is read once.
#[test]
fn other_things_among_the_old_files() {
    for what in ["name", "link", "nowhere", "directory", "pipe", "old"] {
        let mut w = Written::new(&format!("among-{}", what), false, true);
        w.turn(1);
        w.act("good");
        assert_eq!(w.look(), (vec![], vec!["good".into()]));
        let it = w.d.join("audit-9999-12-31T00-00-00.000.log");
        match what {
            "name" => std::fs::hard_link(&w.log, &it).unwrap(),
            "link" => std::os::unix::fs::symlink("audit-2026-01-01T00-00-00.000.log", &it).unwrap(),
            "nowhere" => std::os::unix::fs::symlink("nowhere", &it).unwrap(),
            "directory" => std::fs::create_dir(&it).unwrap(),
            "pipe" => assert_eq!(unsafe { libc::mkfifo(std::ffi::CString::new(it.to_str().unwrap()).unwrap().as_ptr(), 0o600) }, 0),
            _ => std::fs::write(&it, act("old")).unwrap(),
        }
        let mut names = Vec::new();
        for day in 2..5 {
            w.turn(day);
            w.act(&format!("evil{}", day));
            for _ in 0..3 {
                let x = w.look();
                assert_eq!(x.0, Vec::<&str>::new(), "{}", what);
                names.extend(x.1);
                w.l.server.later();
            }
        }
        names.sort();
        let old = (what == "old").then_some("old");
        assert_eq!(names, ["evil2", "evil3", "evil4"].into_iter().chain(old).collect::<Vec<_>>(), "{}", what);
    }
}

/// The watcher has not run for long: more files are full than it keeps open. The server can have deleted some, but nobody has touched the log.
#[test]
fn many_files_at_once() {
    let mut w = Written::new("many", false, true);
    let place = [w.l.place().unwrap()];
    let time = |s: u64| std::time::UNIX_EPOCH + Duration::from_secs(1_767_225_600 + s);
    for i in 0..2 * MANY {
        w.held = None;
        std::fs::rename(&w.log, w.d.join(format!("audit-2026-01-{:02}T{:02}-00-00.000.log", 1 + i / 24, i % 24))).unwrap();
        w.held = Some(File::create(&w.log).unwrap());
        w.act(&format!("n{}", i));
        w.held.as_ref().unwrap().set_modified(time(3600 * i as u64 + 1800)).unwrap();
    }
    w.l = Log::open(&w.log, &place, true).unwrap().0;
    let (signs, names) = w.look();
    assert_eq!((names, signs.iter().find(|s| **s != "audit_log_late")), ((0..2 * MANY).map(|i| format!("n{}", i)).collect(), None));
}

/// The first line of a new file is cut out before anybody has read it, or the last one while the lines before it are read.
#[test]
fn a_line_that_is_cut_out_at_another_moment() {
    let mut w = Written::new("moment", false, true);
    w.turn(1);
    w.act("evil");
    w.other().set_len(0).unwrap();
    w.act("after");
    assert_eq!(w.look(), (vec!["audit_log_cut"], vec!["after".into()]));
    // more than is read at once
    let n = 2 * CHUNK / act("busy").len();
    w.held.as_ref().unwrap().write_all(act("busy").repeat(n).as_bytes()).unwrap();
    let (keep, log, mut first, mut lines) = (w.len(), w.log.clone(), true, 0);
    w.act("evil");
    let mut each = |_: &[u8], _: bool| {
        lines += 1;
        if std::mem::take(&mut first) {
            std::fs::OpenOptions::new().write(true).open(&log).unwrap().set_len(keep).unwrap();
        }
    };
    let sign = w.l.step(&mut each).0;
    assert_eq!(lines, n);
    w.act("later");
    let (signs, names) = w.look();
    assert_eq!((sign.into_iter().chain(signs).collect::<Vec<_>>(), names), (vec!["audit_log_cut"], vec!["later".to_string()]));
}

/// The server is another process here. It makes a new file, and somebody gives that another name before it was seen.
#[test]
fn a_new_file_that_is_renamed_at_once() {
    use std::process::{Command, Stdio};
    // What it does with that before: nothing; it cuts the first line out, so the next one stands behind a hole; it makes it longer or writes there before a server that appends does
    for (n, new) in [r#"exec 3>"$0""#, r#"exec 3>"$0"; printf %s "$1" >&3; : >"$0""#, r#"exec 3>>"$0"; truncate -s 9999 "$0""#, r#"exec 3>>"$0"; echo x >"$0""#].into_iter().enumerate() {
        let d = directory(&format!("astray-{}", n));
        let log = d.join("audit.log");
        let does = r#"exec 3>"$0"; printf %s "$1" >&3; echo; read x
            exec 3>&-; mv "$0" "${0%.log}-2026-01-31T12-34-56.000.log"; NEW; printf %s "$2" >&3; mv "$0" "$0.x"; : >"$0"; echo; read x
            printf %s "$3" >&3; echo; read x"#.replace("NEW", new);
        let mut server = Command::new("/bin/sh").args(["-c", &does]).arg(&log).args(["one", "two", "three"].map(act)).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let mut done = || std::io::Read::read_exact(server.stdout.as_mut().unwrap(), &mut [0]).unwrap();
        done();
        let (mut l, mut k) = (Log::open(&log, &[], false).unwrap().0, Kube::default());
        assert_eq!(look(&mut l, &mut k), (vec![], vec!["one".into()]));
        let mut go = || server.stdin.as_mut().unwrap().write_all(b"\n").unwrap();
        go();
        done();
        let (signs, names) = look(&mut l, &mut k);
        assert_eq!((signs[0], names), ("audit_log_gone", vec!["two".to_string()]), "{} {:?}", new, signs);
        go();
        done();
        assert_eq!(look(&mut l, &mut k), (vec![], vec!["three".into()]), "{}", new);
        go();
        server.wait().unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// The server writes as fast as it can, turns the log over and is started again, while it is read; and so is the watcher. Each line is read once, and in order.
#[test]
fn a_busy_server() {
    let d = directory("busy");
    let log = d.join("audit.log");
    let open = |new: bool| std::fs::OpenOptions::new().create(new).write(true).append(!new).truncate(new).open(&log).unwrap();
    let (first, done, began) = (open(true), std::sync::atomic::AtomicBool::new(false), Instant::now());
    std::thread::scope(|s| {
        let server = s.spawn(|| {
            let (mut f, mut n) = (first, 0u64);
            while began.elapsed() < Duration::from_secs(3) {
                (0..12).for_each(|i| f.write_all(format!("{} {}\n", n + i, "x".repeat(((n + i) * 7919 % 3000) as usize)).as_bytes()).unwrap());
                n += 12;
                if n % 1200 == 0 {
                    drop(f);
                    if n % 3600 > 0 {
                        std::fs::rename(&log, d.join(format!("audit-2026-02-01T{:02}-{:02}-{:02}.000.log", n / 3600 / 1200, n / 60 / 1200 % 60, n / 1200 % 60))).unwrap();
                    }
                    f = open(n % 3600 > 0);
                }
                std::thread::sleep(Duration::from_micros(900));
            }
            done.store(true, std::sync::atomic::Ordering::Release);
            // it is not closed before all is read
            (n, f)
        });
        let (mut l, mut next, mut looks, mut last) = (Log::open(&log, &[], false).unwrap().0, 0u64, 0u32, false);
        while !std::mem::replace(&mut last, done.load(std::sync::atomic::Ordering::Acquire)) {
            let mut more = true;
            while more {
                let s = l.step(&mut |x, _| {
                    assert_eq!(std::str::from_utf8(x).unwrap().split(' ').next(), Some(&next.to_string()[..]));
                    next += 1;
                });
                assert_eq!(s.0, None);
                more = s.1;
            }
            looks += 1;
            // for a moment there is no file of this name
            if let Some((new, from)) = l.place().filter(|_| looks % 50 == 0).and_then(|p| Log::open(&log, &[p], true)) {
                assert_eq!(from, "saved");
                l = new;
            }
            std::thread::sleep(Duration::from_micros(700));
        }
        assert_eq!(server.join().unwrap().0, next);
        println!("{} lines in {} looks", next, looks);
    });
    let _ = std::fs::remove_dir_all(&d);
}
