//! EventIDs 171 to 176 and 178, and the events of files, mounts and namespaces in containers: the records of auditd-modular-contwatch as fields of
//! EVENT (EVENT.Container), with the detection and the techniques of each. What Kubernetes tells is in cluster.rs.

use serde_json::{Map, Value};
use auditd_modular::{laurel_decode, laurel_encode};
use super::Finding;

/// How the records of the container watcher begin
pub(crate) const TAG: &str = "auditd-modular-contwatch ";

type Of = (&'static str, &'static [&'static str]);

/// A container that starts: nothing special, control over the host, a step that builds an image
const START: Of = ("DET-183", &["T1610"]);
const STRONG: Of = ("DET-184", &["T1610", "T1611"]);
/// ... and that its engine starts again with the host
const LASTING: Of = ("DET-183", &["T1610", "T1543.005"]);
const LASTING_STRONG: Of = ("DET-184", &["T1610", "T1611", "T1543.005"]);
const ALWAYS: &[&str] = &["always", "unless-stopped"];
const BUILD: Of = ("DET-192", &["T1612"]);
const JOIN: Of = ("DET-185", &["T1609"]);
/// ... by the engine that was asked for it
const EXEC: Of = ("DET-185", &["T1609", "T1059.013"]);
/// ... with rights over the host that the container itself does not have: beside the one of these two
const STRONGER: Of = ("DET-184", &["T1611"]);
const ESCAPE: Of = ("DET-187", &["T1611"]);
/// ... by an error of the kernel (CVE-2026-31431)
const KERNEL_ERROR: Of = ("DET-187", &["T1611", "T1068"]);
const KERNEL: Of = ("DET-191", &["T1611"]);
/// A record for the audit trail that a process in a container wrote in the name of this project
const FORGED: Of = ("DET-193", &["T1685"]);

/// `from` of PROGRAM
const PROGRAMS: &[(&str, &[&str])] = &[("written", &["T1105"]), ("changed", &["T1105", "T1554"]), ("volume", &["T1105"]), ("unknown", &["T1105"]), ("memory", &["T1620"])];

/// `kind` of a file that was read, that was written, that is gone
const READ: &[(&str, &[&str])] = &[("hashes", &["T1003.008"]), ("secret", &["T1552.001"]), ("token", &["T1528"]), ("kubeconfig", &["T1552.001"])];
const WRITTEN: &[(&str, &[&str])] = &[("accounts", &["T1136.001"]), ("sudoers", &["T1548.003"]), ("login_keys", &["T1098.004"]), ("preload", &["T1574.006"]), ("cron", &["T1053.003"]), ("unit", &["T1543.002"]), ("shell", &["T1546.004"]),
                                         ("manifest", &["T1543.005", "T1610"])];
const GONE: &[(&str, &[&str])] = &[("log", &["T1685.006"]), ("history", &["T1070.003"])];

/// `act` of ENGINE: what an engine was asked for. Left out: what only shows with its object (asked(), below), and what is a fact without a technique: a new
/// name for an image or a container, files that were copied into a container, secrets, settings and nodes of a swarm.
const ACTS: &[(&str, Of)] = &[
    ("pull", ("DET-196", &["T1204.003", "T1059.013"])), ("load", ("DET-196", &["T1204.003"])),
    ("build", ("DET-197", &["T1612", "T1059.013"])), ("commit", ("DET-197", &["T1612"])), ("import", ("DET-197", &["T1612"])),
    ("push", ("DET-198", &["T1525"])),
    ("exec", ("DET-199", &["T1609", "T1059.013"])), ("attach", ("DET-199", &["T1609", "T1059.013"])),
    ("copy_out", TAKEN), ("export", TAKEN), ("save", TAKEN), ("mount", TAKEN), ("checkpoint", TAKEN),
    ("reload", LASTS), ("delete", REMOVED),
];
const TAKEN: Of = ("DET-200", &["T1005"]);
const LASTS: Of = ("DET-201", &["T1543.005"]);
const REMOVED: Of = ("DET-202", &["T1070"]);

/// A key of a record -> its field in EVENT. What the container is comes first, in the order of ../container.rs.
pub(super) struct Keys {
    pub(super) texts: &'static [(&'static str, &'static str)],
    /// words with a comma between them
    pub(super) lists: &'static [(&'static str, &'static str)],
    pub(super) numbers: &'static [(&'static str, &'static str)],
}

const FIELDS: &[(&str, &str)] = &[
    ("container", "Id"), ("engine", "Engine"), ("name", "Name"), ("image", "Image"), ("pod", "Pod"), ("namespace", "Namespace"), ("pod_uid", "PodUid"),
    ("kind", "Kind"), ("sign", "Sign"), ("device", "Device"), ("access", "Access"), ("result", "Result"), ("file", "File"), ("type", "Type"), ("source", "Source"), ("to", "To"),
    ("target_exe", "TargetImage"), ("way", "Way"), ("terminal", "Terminal"), ("from", "Origin"), ("joined", "Joined"), ("program", "ProgramOrigin"), ("seccomp", "Seccomp"), ("users", "UserNamespace"),
    ("text", "Record"), ("group", "ControlGroup"), ("restart", "RestartPolicy"), ("by", "StartedBy"), ("mounts", "Mounts"),
];
const LISTS: &[(&str, &str)] = &[("signs", "Signs"), ("caps", "Capabilities"), ("paths", "HostPaths"), ("spaces", "Namespaces")];
const NUMBERS: &[(&str, &str)] = &[("owner", "OwnerId"), ("seconds", "Seconds"), ("target", "TargetProcessId")];
const KEYS: Keys = Keys { texts: FIELDS, lists: LISTS, numbers: NUMBERS };
/// ENGINE has keys of its own: `target` is the name of a service or plugin there, and no process
const ENGINE: Keys = Keys {
    texts: &[
        ("container", "Id"), ("engine", "Engine"), ("name", "Name"), ("image", "Image"), ("act", "Act"), ("event", "EngineEvent"), ("image_id", "ImageId"), ("target", "Target"),
        ("cmd", "Command"), ("old_name", "OldName"), ("restart", "RestartPolicy"), ("replicas", "Replicas"), ("role", "NodeRole"), ("availability", "NodeAvailability"),
        ("insecure_registries", "InsecureRegistries"), ("registry_mirrors", "RegistryMirrors"), ("runtimes", "Runtimes"), ("default_runtime", "DefaultRuntime"),
    ],
    lists: &[],
    // who asked for it, as journald knows him; "unset" and "unknown" are no numbers
    numbers: &[("uid", "UserId"), ("auid", "LoginUserId")],
};

/// The words of a record, without what stands inside of quotes: `key=value`.
fn words(m: &str) -> impl Iterator<Item = (&str, &str)> {
    let mut rest = m;
    std::iter::from_fn(move || loop {
        rest = rest.trim_start_matches(' ');
        if rest.is_empty() {
            return None;
        }
        let key = rest.find([' ', '=']).unwrap_or(rest.len());
        let end = if rest[key..].starts_with("=\"") { rest[key + 2..].find('"').map_or(rest.len(), |n| key + 3 + n) } else { rest.find(' ').unwrap_or(rest.len()).max(key) };
        let word = &rest[..end];
        rest = &rest[end..];
        if let Some(x) = word.split_once('=') {
            return Some(x);
        }
    })
}

/// A value as Laurel writes text. The watcher writes it as the kernel does: in quotes, or as hexadecimal digits when it has odd characters. In quotes Laurel has written "+" and "%"
/// its own way already.
fn text(v: &str) -> String {
    if let Some(q) = v.strip_prefix('"') {
        return laurel_encode(&laurel_decode(q.trim_end_matches('"')));
    }
    if v.len() > 1 && v.len() % 2 == 0 && v.bytes().all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b)) {
        return laurel_encode(&(0..v.len()).step_by(2).filter_map(|i| u8::from_str_radix(&v[i..i + 2], 16).ok()).collect::<Vec<_>>());
    }
    laurel_encode(&laurel_decode(v))
}

/// The object of a record: its words that have a field.
pub(super) fn fields(m: &str, keys: &Keys) -> Map<String, Value> {
    let mut found: Map<String, Value> = Map::new();
    for (k, v) in words(m) {
        // what comes from the program itself is behind these; an engine tells who asked it before
        if matches!(k, "comm" | "exe" | "cmdline") {
            break;
        }
        if let Some(f) = keys.texts.iter().find(|f| f.0 == k) {
            found.insert(f.1.into(), Value::from(text(v)));
        } else if let Some(f) = keys.lists.iter().find(|f| f.0 == k) {
            found.insert(f.1.into(), Value::from(text(v).split(',').map(String::from).collect::<Vec<_>>()));
        } else if let Some((f, n)) = keys.numbers.iter().find(|f| f.0 == k).zip(v.parse::<u64>().ok()) {
            found.insert(f.1.into(), Value::from(n));
        }
    }
    found
}

/// The detection of what an engine was asked for.
fn asked(o: &Map<String, Value>) -> Option<Of> {
    let at = |k: &str| o.get(k).and_then(|v| v.as_str()).unwrap_or("");
    match (at("Act"), at("EngineEvent")) {
        ("update", _) if ALWAYS.contains(&at("RestartPolicy")) => Some(LASTS),
        // the daemon starts it on the host
        ("plugin", "plugin:create" | "plugin:pull" | "plugin:enable") => Some(LASTS),
        ("service", "service:create" | "service:update") => Some(("DET-201", &["T1610", "T1543.005"])),
        ("prune", "volume:prune") => Some(("DET-202", &["T1485"])),
        ("prune", "container:prune" | "image:prune") => Some(REMOVED),
        (act, _) => ACTS.iter().find(|a| a.0 == act).map(|a| a.1),
    }
}

/// The detection of a record, and EVENT.Container. None: it is a word of the watcher about itself.
pub(super) fn container(m: &str) -> Option<(Option<Of>, Map<String, Value>)> {
    let record = m.strip_prefix(TAG)?.split(' ').next()?;
    if record == "ENGINE" {
        let o = fields(m, &ENGINE);
        return Some((asked(&o), o));
    }
    let o = fields(m, &KEYS);
    let is = |k: &str, v: &str| o.get(k).and_then(|x| x.as_str()) == Some(v);
    let by = |det: &'static str, list: &'static [(&'static str, &'static [&'static str])], k: &str| Some((det, list.iter().find(|x| is(k, x.0)).map_or(&[][..], |x| x.1)));
    let lasts = ALWAYS.iter().any(|a| is("RestartPolicy", a));
    let of = match record {
        "START" if o.contains_key("Signs") => Some(if lasts { LASTING_STRONG } else { STRONG }),
        "START" if is("Kind", "build") => Some(BUILD),
        // it only holds the namespaces of a pod
        "START" if is("Kind", "sandbox") => None,
        "START" => Some(if lasts { LASTING } else { START }),
        "STOP" => None,
        "JOIN" => Some(if is("Way", "engine") { EXEC } else { JOIN }),
        "PROGRAM" => by("DET-186", PROGRAMS, "Origin"),
        "ESCAPE" => Some(if is("Sign", "kernel_crypto") { KERNEL_ERROR } else { ESCAPE }),
        "MOUNT" | "NAMESPACE" => Some(KERNEL),
        "FILE_READ" => by("DET-188", READ, "Kind"),
        "FILE_WRITE" => by("DET-189", WRITTEN, "Kind"),
        // the name is gone, or something else has it now
        "FILE_DELETE" | "FILE_CUT" | "FILE_RENAME" | "FILE_LINK" if GONE.iter().any(|g| is("Kind", g.0)) => by("DET-190", GONE, "Kind"),
        "FILE_RENAME" | "FILE_LINK" if READ.iter().any(|r| is("Kind", r.0)) => by("DET-188", READ, "Kind"),
        // something has a name now that the system starts, or trusts
        "FILE_RENAME" | "FILE_LINK" => by("DET-189", WRITTEN, "Kind"),
        "FORGED" => Some(FORGED),
        _ => return None,
    };
    Some((of, o))
}

/// The findings of a record of the watcher; the first object of the first one is EVENT.Container. Empty: a word of the watcher about itself.
pub(super) fn findings(m: &str) -> Vec<Finding> {
    let Some((of, o)) = container(m) else { return vec![] };
    let new = |(det, techniques): Of| Finding::new(det).mitre(techniques);
    let more = m[TAG.len()..].starts_with("JOIN ") && o.contains_key("Signs");
    let mut out = vec![of.map_or_else(Finding::fact, new).with("Container", o)];
    if more {
        out.push(new(STRONGER));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn of(t: &str) -> (&'static str, Vec<&'static str>, Value) {
        let (of, o) = container(&format!("{}{}", TAG, t)).unwrap();
        (of.map_or("", |x| x.0), of.map_or(vec![], |x| x.1.to_vec()), Value::Object(o))
    }

    #[test]
    fn records() {
        let id = "container=\"ab\" engine=\"docker\" name=\"web\" image=\"nginx:1\"";
        let who = |more: Value| {
            let mut o = json!({"Id": "ab", "Engine": "docker", "Name": "web", "Image": "nginx:1"});
            o.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            o
        };
        assert_eq!(of(&format!("START {} seccomp=on users=host pid=7 exe=\"/a\"", id)), ("DET-183", vec!["T1610"], who(json!({"Seccomp": "on", "UserNamespace": "host"}))));
        assert_eq!(of(&format!("START {} signs=\"host_pid,privileged\" caps=\"sys_admin\" paths=2F612062 seccomp=off users=host pid=7", id)),
                   ("DET-184", vec!["T1610", "T1611"], who(json!({"Signs": ["host_pid", "privileged"], "Capabilities": ["sys_admin"], "HostPaths": ["/a b"], "Seccomp": "off", "UserNamespace": "host"}))));
        // Docker starts it again with the host
        assert_eq!(of(&format!("START {} restart=\"unless-stopped\" pid=7", id)), ("DET-183", vec!["T1610", "T1543.005"], who(json!({"RestartPolicy": "unless-stopped"}))));
        assert_eq!((of(&format!("START {} restart=\"always\" signs=\"privileged\" pid=7", id)).1, of(&format!("START {} restart=\"on-failure\" pid=7", id)).1),
                   (vec!["T1610", "T1611", "T1543.005"], vec!["T1610"]));
        assert_eq!((of(&format!("START {} kind=build pid=7", id)).0, of(&format!("START {} kind=sandbox pid=7", id)).0, of(&format!("STOP {} seconds=4", id)).2["Seconds"].clone()), ("DET-192", "", json!(4)));
        assert_eq!(of(&format!("JOIN {} way=engine terminal=yes pid=7", id)), ("DET-185", vec!["T1609", "T1059.013"], who(json!({"Way": "engine", "Terminal": "yes"}))));
        // docker exec --privileged
        let f = findings(&format!("{}JOIN {} way=engine terminal=yes signs=privileged caps=\"sys_module,sys_admin\" pid=7", TAG, id));
        assert_eq!(f.iter().map(|f| (f.det, f.techniques.clone().unwrap(), f.objects.len())).collect::<Vec<_>>(), [("DET-185", vec!["T1609", "T1059.013"], 1), ("DET-184", vec!["T1611"], 0)]);
        assert_eq!((f[0].objects[0].1["Signs"].clone(), findings(&format!("{}JOIN {} way=engine terminal=yes pid=7", TAG, id)).len()), (json!(["privileged"]), 1));
        // a step of a build that has the rights of the host
        assert_eq!(of(&format!("START {} kind=build signs=\"privileged\" pid=7", id)).0, "DET-184");
        assert_eq!(of(&format!("PROGRAM {} from=written file=\"/tmp/x\" type=elf pid=7", id)), ("DET-186", vec!["T1105"], who(json!({"Origin": "written", "File": "/tmp/x", "Type": "elf"}))));
        assert_eq!(of(&format!("PROGRAM {} from=unknown file=\"/mnt/x\" pid=7", id)), ("DET-186", vec!["T1105"], who(json!({"Origin": "unknown", "File": "/mnt/x"}))));
        assert_eq!(of(&format!("ESCAPE {} sign=process_outside target=9 target_exe=\"/x\" program=image pid=7", id)),
                   ("DET-187", vec!["T1611"], who(json!({"Sign": "process_outside", "TargetProcessId": 9, "TargetImage": "/x", "ProgramOrigin": "image"}))));
        assert_eq!((of(&format!("ESCAPE {} sign=kernel_crypto program=image pid=7", id)).1, of(&format!("ESCAPE {} sign=runs_on_host file=\"/x\" by=\"kernel\" pid=7", id)).2["StartedBy"].clone()), (vec!["T1611", "T1068"], json!("kernel")));
        assert_eq!((of(&format!("FILE_READ {} kind=token file=\"/x\" pid=7", id)).1, of(&format!("FILE_WRITE {} kind=cron pid=7", id)).1), (vec!["T1528"], vec!["T1053.003"]));
        assert_eq!((of(&format!("FILE_RENAME {} kind=log pid=7", id)).0, of(&format!("FILE_RENAME {} kind=accounts pid=7", id)).0, of(&format!("FILE_LINK {} kind=hashes pid=7", id)).0), ("DET-190", "DET-189", "DET-188"));
        assert_eq!((of(&format!("FILE_LINK {} kind=cron file=\"/tmp/q\" to=\"/etc/cron.d/x\" pid=7", id)).0, of(&format!("FILE_WRITE {} kind=manifest pid=7", id)).1), ("DET-189", vec!["T1543.005", "T1610"]));
        // nobody named it: the group it is in is told
        assert_eq!(of("START container=\"mnt:[4026532290]\" engine=\"unknown\" group=\"/user.slice/a.scope\" signs=\"own_group\" pid=7"),
                   ("DET-184", vec!["T1610", "T1611"], json!({"Id": "mnt:[4026532290]", "Engine": "unknown", "ControlGroup": "/user.slice/a.scope", "Signs": ["own_group"]})));
        assert_eq!(of(&format!("FORGED {} text=612062 program=written pid=7", id)), ("DET-193", vec!["T1685"], who(json!({"Record": "a b", "ProgramOrigin": "written"}))));
        assert!(container(&format!("{}INFO started", TAG)).is_none() && container("auditd-modular-procwatch KILLED").is_none());
    }

    #[test]
    fn what_the_engines_tell() {
        assert_eq!(of("ENGINE act=exec container=\"ab\" engine=\"podman\" name=\"web\" image=\"alpine\" cmd=6964202D61 event=container:exec pid=42 uid=0 auid=1000 exe=\"/usr/bin/podman\" cmdline=61"),
                   ("DET-199", vec!["T1609", "T1059.013"], json!({"Id": "ab", "Engine": "podman", "Name": "web", "Image": "alpine", "Act": "exec", "Command": "id -a", "EngineEvent": "container:exec",
                                                                "UserId": 0, "LoginUserId": 1000})));
        assert!(of("ENGINE act=pull engine=\"podman\" event=image:pull pid=42 uid=0 auid=unset").2.get("LoginUserId").is_none());
        assert_eq!(of("ENGINE act=commit container=\"ab\" engine=\"docker\" name=\"web\" image=\"alpine\" target=\"mine:1\" image_id=\"sha256:1\" event=container:commit").2["Target"], "mine:1");
        // "+" and "%" as Laurel has written them, once and not twice
        assert_eq!(of("ENGINE act=pull engine=\"docker\" image=\"g%2b%2b:1%25\"").2["Image"], "g%2b%2b:1%25");
        let is = |act: &str, more: &str| { let x = of(&format!("ENGINE act={} engine=\"docker\" {}", act, more)); (x.0, x.1) };
        assert_eq!((is("pull", "image=\"a\"").0, is("build", "").0, is("push", "").1, is("save", "").1, is("delete", "").1), ("DET-196", "DET-197", vec!["T1525"], vec!["T1005"], vec!["T1070"]));
        // what counts is what is asked for, and of what
        assert_eq!((is("update", "restart=\"always\"").0, is("update", "restart=\"on-failure\"").0, is("update", "").0), ("DET-201", "", ""));
        assert_eq!((is("plugin", "event=plugin:enable").0, is("plugin", "event=plugin:disable").0), ("DET-201", ""));
        assert_eq!((is("service", "event=service:update").1, is("service", "event=service:remove").0), (vec!["T1610", "T1543.005"], ""));
        assert_eq!((is("prune", "event=volume:prune").1, is("prune", "event=container:prune").1, is("prune", "event=builder:prune").0), (vec!["T1485"], vec!["T1070"], ""));
        assert_eq!(is("checkpoint", "").0, "DET-200");
        assert_eq!(of("ENGINE act=rename container=\"ab\" engine=\"docker\" name=\"db\" old_name=\"web\" event=container:rename").2["OldName"], "web");
        for act in ["tag", "copy_in", "secret", "config", "node", "rename"] {
            assert_eq!(is(act, "").0, "", "{}", act);
        }
    }

    #[test]
    fn what_a_process_says_of_itself_is_not_read() {
        // a program that is called like a field, and a name with a space
        let (_, _, o) = of("START container=\"ab\" engine=\"docker\" name=\"x sign=host_root\" pid=7 comm=\"y\" exe=\"/tmp/ signs=z\" cmdline=61");
        assert_eq!(o, json!({"Id": "ab", "Engine": "docker", "Name": "x sign=host_root"}));
        assert_eq!(words("a b=1 c=\"d e=2\" f").collect::<Vec<_>>(), [("b", "1"), ("c", "\"d e=2\"")]);
        assert_eq!((text("\"a%b\""), text("6109"), text("yes"), text("docker")), ("a%25b".into(), "a%09".into(), "yes".into(), "docker".into()));
    }
}
