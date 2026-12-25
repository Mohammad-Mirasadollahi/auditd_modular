//! EVENT.Container: which container the process of an event is in. Laurel writes the ID of the container beside the process
//! (`container = true` in laurel/config.toml, SYSCALL.PID.container.id); the name, the image and the pod are read once for each container from what its
//! engine wrote (auditd_modular::container), or taken from the records of the container watcher: that one also knows a container that was gone a
//! second later, and one of a user whose files the enricher cannot read.
//!
//! A name decides about exclusions (docs/config.md), and anybody with CAP_AUDIT_WRITE can send a record that looks like one of the watcher: each container of
//! Docker has it (https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities). So names are taken only from the watcher's own
//! service, and not from what an ordinary user of the host says to the journal of his containers (ENGINE with a `UserId`).
//!
//! An ordinary user names the control groups in his own part of the tree, and with `systemd-run --user --scope` one can have the ID of a container of root.
//! So whatever is there has an `OwnerId`, no names of another container, and counts as the host where the packages of the host are asked (Of).

use std::borrow::Cow;
use std::time::{Duration, Instant};
use serde_json::{Map, Value};
use auditd_modular::container::{about, owner, owner_of, place, About};
use auditd_modular::laurel_encode;
use crate::fastmap::FastMap;
use crate::json::{js_val, py_int};

/// So many containers are remembered; when there are more, the half that was seen first is forgotten
const MANY: usize = 4096;
/// A container that no engine knew is asked for again after this time: its files are written while it starts
const AGAIN: Duration = Duration::from_secs(5);
/// The service of the container watcher.
const SERVICE: &str = "auditd-modular-contwatch";

/// A container as an event names it.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Of {
    pub(crate) id: String,
    /// the user who has it in his part of the tree (auditd_modular::container::owner())
    pub(crate) owner: Option<u32>,
}

struct Known {
    object: Map<String, Value>,
    /// `,"Container":{...}`
    text: std::rc::Rc<Vec<u8>>,
    /// its engine told of it
    named: bool,
    looked: Instant,
    number: u64,
}

#[derive(Default)]
pub(crate) struct Containers {
    /// by key()
    all: FastMap<String, Known>,
    next: u64,
}

/// What two containers are told from each other by: the ID, and the user who can choose it.
fn key(of: &Of) -> Cow<'_, str> {
    of.owner.map_or(Cow::Borrowed(&of.id[..]), |n| Cow::Owned(format!("{}@{}", of.id, n)))
}

fn object(of: &Of, a: &About) -> Map<String, Value> {
    let mut o = Map::new();
    for (k, v) in [("Id", &of.id[..]), ("Engine", a.engine), ("Name", &a.name), ("Image", &a.image), ("Pod", &a.pod), ("Namespace", &a.namespace)] {
        if !v.is_empty() {
            o.insert(k.into(), Value::from(laurel_encode(v.as_bytes())));
        }
        if let (Some(n), "Id") = (of.owner, k) {
            o.insert("OwnerId".into(), Value::from(n));
        }
    }
    o
}

impl Containers {
    fn put(&mut self, key: String, object: Map<String, Value>, named: bool) {
        if self.all.len() >= MANY {
            let from = self.next.saturating_sub(MANY as u64 / 2);
            self.all.retain(|_, k| k.number >= from);
        }
        let mut text = b",\"Container\":".to_vec();
        js_val(&mut text, &Value::Object(object.clone()));
        self.next += 1;
        self.all.insert(key, Known { object, text: std::rc::Rc::new(text), named, looked: Instant::now(), number: self.next });
    }

    /// `ask`: false while the old log is read: its containers are gone.
    fn get(&mut self, of: &Of, ask: bool) -> &Known {
        let key = key(of);
        if self.all.get(&key[..]).map_or(true, |k| ask && !k.named && k.looked.elapsed() > AGAIN) {
            // what the engine of a user wrote is only known to the container watcher
            let a = if ask && of.owner.is_none() { about(&of.id, None, None) } else { None };
            self.put(key.to_string(), object(of, a.as_ref().unwrap_or(&About::default())), a.is_some());
        }
        &self.all[&key[..]]
    }

    pub(crate) fn object(&mut self, of: &Of, ask: bool) -> Map<String, Value> {
        self.get(of, ask).object.clone()
    }

    pub(crate) fn text(&mut self, of: &Of, ask: bool) -> std::rc::Rc<Vec<u8>> {
        self.get(of, ask).text.clone()
    }

    /// From a record that the container watcher has sent (from_the_watcher()): `o` is its EVENT.Container.
    pub(crate) fn learn(&mut self, o: &Map<String, Value>) {
        let of_user = o.get("UserId").and_then(|u| u.as_u64()).map_or(false, |u| u != 0);
        let Some(id) = o.get("Id").and_then(|i| i.as_str()).filter(|_| !of_user) else { return };
        let owner = o.get("OwnerId").and_then(|u| u.as_u64()).map(|u| u as u32);
        let key = key(&Of { id: id.to_string(), owner }).into_owned();
        let of: Map<String, Value> = match self.all.get(&key).filter(|k| k.named) {
            None => ["Id", "OwnerId", "Engine", "Name", "Image", "Pod", "Namespace"].iter().filter_map(|k| Some((k.to_string(), o.get(*k)?.clone()))).collect(),
            // its engine calls it something else from now on
            Some(k) if o.get("Act").and_then(|a| a.as_str()) == Some("rename") && o.contains_key("Name") => {
                let mut of = k.object.clone();
                of.insert("Name".into(), o["Name"].clone());
                of
            }
            Some(_) => return,
        };
        let named = of.contains_key("Name") || of.contains_key("Image");
        self.put(key, of, named);
    }
}

/// Did the container watcher send this record? It still runs while its record is read; one that does not any more is not believed.
pub(crate) fn from_the_watcher(ev: &Map<String, Value>) -> bool {
    let pid = ev.get("USER").and_then(|u| u.get("pid")).and_then(py_int);
    pid.and_then(|p| std::fs::read_to_string(format!("/proc/{}/cgroup", p)).ok()).map_or(false, |g| in_its_service(&g))
}

fn in_its_service(groups: &str) -> bool {
    services(groups).any(|s| s == SERVICE)
}

fn services(groups: &str) -> impl Iterator<Item = &str> {
    groups.lines().filter_map(|l| system_service(l.splitn(3, ':').nth(2)?))
}

/// The service of the host whose control group this is. Only slices stand in front of it (systemd.slice(5): an administrator may choose another one than
/// system.slice), and only root makes a group in one. Below a container, and in the part of the tree that a user has, there is something else in front.
fn system_service(path: &str) -> Option<&str> {
    let (dir, name) = path.rsplit_once('/')?;
    dir.split('/').skip(1).all(|p| p.ends_with(".slice")).then(|| name.strip_suffix(".service")).flatten()
}

/// Can the watcher have sent a record in its name? What lives says it by its control group. Of what is gone Laurel knows the service: a step of a build can send
/// one and end at once, and for that Laurel knows no container (its ID is a short one). A copy that runs beside the watcher, for a test, has a longer name.
pub(crate) fn may_be_the_watcher(user: &Map<String, Value>) -> bool {
    let named = |s: &str| s.strip_prefix(SERVICE).map_or(false, |r| r.is_empty() || r.starts_with('-'));
    match groups_of(user) {
        Some(groups) => services(&groups).any(named),
        None => match user.get("PID").and_then(|p| p.get("systemd_service")?.as_array()).map(|a| &a[..]) {
            Some([Value::String(s)]) => named(s),
            Some(_) => false,
            None => laurel_is_blind(),
        },
    }
}

/// Can a process of the host have sent a record in the name of this project? Each of its programs runs as a service, or was started by somebody who has logged in.
/// A step of a build that has ended had neither, as far as Laurel knows. In doubt it was one of the host.
pub(crate) fn may_be_of_the_host(user: &Map<String, Value>) -> bool {
    let known = |p: &Map<String, Value>| !p.contains_key("systemd_service") && user.get("auid").and_then(py_int) == Some(u32::MAX as i64);
    !user.get("PID").and_then(|p| p.as_object()).map_or(false, known) || groups_of(user).is_some() || laurel_is_blind()
}

/// Those of the process that sent a record, as long as it lives.
fn groups_of(user: &Map<String, Value>) -> Option<String> {
    let pid = user.get("pid").and_then(py_int)?;
    std::fs::read_to_string(format!("/proc/{}/cgroup", pid)).ok()
}

/// Laurel takes the first line of /proc/PID/cgroup only: where nothing is put into that tree it knows no service of any process (docs/event-ids.md, "Containers").
fn laurel_is_blind() -> bool {
    std::fs::read_to_string("/proc/self/cgroup").map_or(false, |g| empty_first(&g))
}

fn empty_first(groups: &str) -> bool {
    let mut paths = groups.lines().filter_map(|l| l.splitn(3, ':').nth(2));
    paths.next() == Some("/") && paths.any(|p| p != "/")
}

/// The container of a process that lives.
pub(crate) fn of_process(pid: i64) -> Option<Of> {
    let groups = std::fs::read_to_string(format!("/proc/{}/cgroup", pid)).ok()?;
    // cgroup v1 has a line for each controller
    groups.lines().filter_map(|l| in_group(l.splitn(3, ':').nth(2)?)).next()
}

fn in_group(path: &str) -> Option<Of> {
    place(path).map(|p| Of { owner: owner(&path[..p.end]), id: p.id })
}

/// What Laurel has of the container of a process: that of a system call, or the sender of a record.
pub(crate) fn of(sc: &Map<String, Value>) -> Option<Of> {
    let p = sc.get("PID")?;
    let id = p.get("container")?.get("id")?.as_str().filter(|i| !i.is_empty())?;
    // Laurel has the services of the path in their order. One of a container of root can be the first of them (`docker-ID.scope` with a systemd in it): what its
    // users do there is told without the name of the container then
    let first = p.get("systemd_service").and_then(|s| s.get(0)).and_then(|s| s.as_str());
    Some(Of { id: id.to_string(), owner: first.and_then(owner_of) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn names_are_kept() {
        let mut c = Containers::default();
        let id = "a".repeat(64);
        let root = |id: &str| Of { id: id.into(), owner: None };
        assert_eq!(&c.text(&root(&id), false)[..], format!(",\"Container\":{{\"Id\":\"{}\"}}", id).as_bytes());
        // the watcher knows more
        let told = json!({"Id": id, "Engine": "docker", "Name": "web", "Image": "nginx", "Signs": ["privileged"]}).as_object().unwrap().clone();
        c.learn(&told);
        assert_eq!(Value::Object(c.object(&root(&id), true)), json!({"Id": id, "Engine": "docker", "Name": "web", "Image": "nginx"}));
        // a user of the host gives a group of his the same ID: he has none of this. His own container has its own names
        let his = |n| Of { id: id.clone(), owner: Some(n) };
        assert_eq!(&c.text(&his(1000), true)[..], format!(",\"Container\":{{\"Id\":\"{}\",\"OwnerId\":1000}}", id).as_bytes());
        c.learn(json!({"Id": id, "OwnerId": 1000, "Engine": "podman", "Name": "mine", "Image": "x"}).as_object().unwrap());
        assert_eq!(Value::Object(c.object(&his(1000), true)), json!({"Id": id, "OwnerId": 1000, "Engine": "podman", "Name": "mine", "Image": "x"}));
        assert_eq!((c.object(&his(1001), true).get("Name"), &c.object(&root(&id), true)["Name"]), (None, &Value::from("web")));
        // ... and a second record does not take the names away
        c.learn(json!({"Id": id, "Engine": "unknown"}).as_object().unwrap());
        assert_eq!(c.object(&root(&id), true)["Name"], "web");
        // another name: only the name is new
        c.learn(json!({"Id": id, "Engine": "docker", "Name": "db", "Image": "x", "Act": "rename", "OldName": "web"}).as_object().unwrap());
        assert_eq!(Value::Object(c.object(&root(&id), true)), json!({"Id": id, "Engine": "docker", "Name": "db", "Image": "nginx"}));
        // what an ordinary user tells the journal of a container; root has the number 0
        for (user, name) in [(1000, None), (0, Some("kube-apiserver"))] {
            c.learn(json!({"Id": "cd", "Engine": "podman", "Name": "kube-apiserver", "Act": "exec", "UserId": user}).as_object().unwrap());
            assert_eq!(c.all.get("cd").and_then(|k| k.object["Name"].as_str()), name);
        }
        // bounded
        for i in 0..3 * MANY {
            c.object(&root(&format!("{:064x}", i)), false);
        }
        assert!(c.all.len() <= MANY && c.all.contains_key(&format!("{:064x}", 3 * MANY - 1)));
        assert_eq!(object(&root("x"), &About { engine: "podman", name: "a\nb".into(), ..About::default() }), json!({"Id": "x", "Engine": "podman", "Name": "a%0ab"}).as_object().unwrap().clone());
    }

    #[test]
    fn who_sent_it() {
        assert!(in_its_service("0::/system.slice/auditd-modular-contwatch.service\n") && in_its_service("1:name=systemd:/system.slice/auditd-modular-contwatch.service\n0::/\n"));
        // Slice= of the administrator
        assert!(in_its_service("0::/audit.slice/audit-own.slice/auditd-modular-contwatch.service\n") && in_its_service("0::/auditd-modular-contwatch.service\n"));
        for no in ["", "0::/\n", "0::/user.slice/user-1000.slice/user@1000.service/system.slice/auditd-modular-contwatch.service\n", "0::/lxc.payload.a/system.slice/auditd-modular-contwatch.service\n",
                   "0::/system.slice/auditd-modular-contwatch.service/x\n", "0::/system.slice/auditd-modular-contwatch.services\n",
                   "0::/system.slice/docker-ID.scope/system.slice/auditd-modular-contwatch.service\n", "0::/docker/buildkit/x/auditd-modular-contwatch.service\n"] {
            assert!(!in_its_service(no), "{}", no);
        }
        // this process is none
        assert!(!from_the_watcher(json!({"USER": {"pid": std::process::id()}}).as_object().unwrap()) && !from_the_watcher(&Map::new()));
        // of one that is gone what Laurel knew of it; no process has this number (PID_MAX_LIMIT is 4194304)
        let may = |pid: i64, services: Value| may_be_the_watcher(json!({"pid": pid, "PID": {"EVENT_ID": "1.0:1", "systemd_service": services}}).as_object().unwrap());
        assert!(may(5000000, json!([SERVICE])) && may(5000000, json!(["auditd-modular-contwatch-try"])));
        for no in [json!(["docker"]), json!(["user@1000", SERVICE]), json!([]), json!(["auditd-modular-contwatcher"]), Value::Null] {
            assert!(!may(5000000, no.clone()), "{}", no);
        }
        // where Laurel knows no service of anybody, nothing follows from that
        assert!(empty_first("1:name=systemd:/\n0::/system.slice/x.service\n") && !empty_first("0::/system.slice/x.service\n") && !empty_first("0::/\n") && !empty_first(""));
        // any program of this project: neither a service nor a login is left of a step of a build
        let host = |pid: i64, auid: i64, p: Value| may_be_of_the_host(json!({"pid": pid, "auid": auid, "PID": p}).as_object().unwrap());
        let unset = u32::MAX as i64;
        assert!(!host(5000000, unset, json!({"EVENT_ID": "1.0:1"})));
        assert!(host(5000000, 0, json!({"EVENT_ID": "1.0:1"})) && host(5000000, unset, json!({"systemd_service": ["cron"]})) && host(5000000, unset, Value::Null) && host(1, unset, json!({})));
        // what lives is not believed, whatever it had before
        assert!(!may(std::process::id() as i64, json!([SERVICE])) && !may_be_the_watcher(&Map::new()));
    }

    #[test]
    fn in_an_event() {
        let is = |id: &str, owner| Some(Of { id: id.into(), owner });
        for (services, owner) in [(json!(["x"]), None), (json!(["user@1000", "x"]), Some(1000)), (json!(["containerd", "user@1000"]), None), (json!(["user@0"]), None), (json!(["user@x"]), None), (json!("user@1000"), None)] {
            assert_eq!(of(json!({"PID": {"EVENT_ID": "1.0:1", "container": {"id": "abc"}, "systemd_service": services}}).as_object().unwrap()), is("abc", owner));
        }
        assert_eq!((of(json!({"PID": {"container": {"id": "abc"}}}).as_object().unwrap()), of(json!({"PID": {"EVENT_ID": "1.0:1"}}).as_object().unwrap())), (is("abc", None), None));
        // the same from the path itself
        let id = "ab".repeat(32);
        assert_eq!(in_group(&format!("/user.slice/user-1000.slice/user@1000.service/app.slice/{}.scope", id)), is(&id, Some(1000)));
        assert_eq!(in_group(&format!("/system.slice/docker-{}.scope/user.slice/user-1000.slice/user@1000.service/init.scope", id)), is(&id, None));
    }
}
