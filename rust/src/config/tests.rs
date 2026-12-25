//! Tests of the module.

use std::collections::HashSet;
use serde_json::{json, Map, Value};
use crate::pick::{pick, Pick};
use super::{Config, Decision, generic_tool, MAX_VALUE, Mode, OPS};
use super::explain::rule_from;
use super::load::parse;
use super::problems::did_you_mean;

fn known() -> HashSet<i64> {
    [0, 1, 2, 3, 4, 5, 11, 16, 106, 125, 140, 141, 142, 143, 171, 172, 174, 175, 176, 177].into_iter().collect()
}

fn ev(s: &str) -> Map<String, Value> {
    serde_json::from_str(s).unwrap()
}

impl Config {
    /// The decision on an event, which must be the same on the fields that `fields` names: the enricher decodes no others.
    fn both(&self, eid: i64, ev: &Map<String, Value>) -> Decision {
        let d = self.decide(eid, ev);
        if let Some(f) = self.fields(eid) {
            assert_eq!(self.decide(eid, &pick(&serde_json::to_vec(ev).unwrap(), f, |_| true).unwrap()), d);
        }
        let early = self.drops(eid, ev, |_| true).map(Decision::Drop);
        assert_eq!(early.as_ref(), Some(&d).filter(|d| matches!(d, Decision::Drop(_))));
        d
    }
}

fn watch(body: &str) -> Result<Config, String> {
    parse(&format!("version = 1\n[[watch]]\n{}\n", body), &known())
}

#[test]
fn watches() {
    let t = watch("name = \"app-secrets\"\npath = \"/opt/app/s.yml\"\naccess = [\"write\", \"read\"]").unwrap();
    assert_eq!(t.watches[0].perms, "rw");
    assert_eq!(t.watches[0].line, 4);
    let r = t.watch_rules("/x.toml").unwrap();
    assert!(r.ends_with("-w /opt/app/s.yml -p rw -k app-secrets\n"), "{}", r);
    assert!(parse("version = 1\n", &known()).unwrap().watch_rules("/x").is_none());
    // the form of the path
    for (p, want) in [("opt/x", "not absolute"), ("/", "top directory"), ("/opt/../etc/shadow", "plain form"),
                      ("/opt//x", "plain form"), ("/opt/x/", "plain form"), ("/opt/a b", "space"),
                      ("/opt/./x", "plain form")] {
        let e = watch(&format!("name = \"w\"\npath = \"{}\"\naccess = [\"read\"]", p)).err().unwrap();
        assert!(e.contains(want), "{}: {}", p, e);
    }
    // names: the project's keys and prefix, twice, characters
    for (nm, want) in [("tactic_cred_access", "key of this project"), ("fork_tracking", "key of this project"),
                       ("auditd_modular_skip", "key of this project"), ("a b", "letters, digits")] {
        let e = watch(&format!("name = \"{}\"\npath = \"/opt/x\"\naccess = [\"read\"]", nm)).err().unwrap();
        assert!(e.contains(want), "{}: {}", nm, e);
    }
    let e = watch("name = \"w\"\npath = \"/opt/x\"\naccess = [\"read\"]\n[[watch]]\nname = \"w\"\npath = \"/opt/y\"\n\
                   access = [\"read\"]").err().unwrap();
    assert!(e.contains("already used by watch 1"), "{}", e);
    // the same path again: refused when the earlier watch already records that access, kept when it adds some
    let two = |a: &str, b: &str| watch(&format!("name = \"w1\"\npath = \"/opt/x\"\naccess = {}\n[[watch]]\n\
                                                name = \"w2\"\npath = \"/opt/x\"\naccess = {}", a, b));
    assert!(two("[\"read\", \"write\"]", "[\"read\"]").err().unwrap().contains("already records this access"));
    assert!(two("[\"read\"]", "[\"read\"]").is_err());
    assert_eq!(two("[\"read\"]", "[\"read\", \"write\"]").unwrap().watches.len(), 2);
    assert_eq!(two("[\"write\"]", "[\"read\"]").unwrap().watches.len(), 2);
    // the access of several earlier watches together
    let e = watch("name = \"w1\"\npath = \"/opt/x\"\naccess = [\"read\"]\n[[watch]]\nname = \"w2\"\npath = \"/opt/x\"\n\
                   access = [\"write\"]\n[[watch]]\nname = \"w3\"\npath = \"/opt/x\"\naccess = [\"read\", \"write\"]")
        .err().unwrap();
    assert!(e.contains("w3") && e.contains("already records this access to /opt/x: events would carry"), "{}", e);
    // access
    for (a, want) in [("[\"exec\"]", "not known"), ("[]", "non-empty"), ("\"read\"", "must be a list"),
                      ("[\"read\", \"read\"]", "twice"), ("[\"reed\"]", "did you mean 'read'")] {
        let e = watch(&format!("name = \"w\"\npath = \"/opt/x\"\naccess = {}", a)).err().unwrap();
        assert!(e.contains(want), "{}: {}", a, e);
    }
    let e = watch("name = \"w\"\npath = \"/opt/x\"\naccess = [\"read\"]\nkeys = 1").err().unwrap();
    assert!(e.contains("unknown key 'keys'"), "{}", e);
    let e = parse("version = 1\n[watch]\nname = \"w\"\n", &known()).err().unwrap();
    assert!(e.contains("[[watch]]"), "{}", e);
    // a read watch on a busy directory warns; a write watch on it does not
    assert!(watch("name = \"w\"\npath = \"/etc\"\naccess = [\"read\"]").unwrap().warnings[0].contains("every read"));
    assert!(watch("name = \"w\"\npath = \"/etc\"\naccess = [\"write\"]").unwrap().warnings.is_empty());
}

#[test]
fn generic_tools() {
    for p in ["/usr/bin/nc", "/usr/bin/nc.openbsd", "/usr/bin/nc.traditional", "/usr/bin/python3.12", "/usr/bin/gawk",
              "/usr/bin/curl", "/usr/bin/rsync", "bash"] {
        assert!(generic_tool(p), "{}", p);
    }
    for p in ["/usr/sbin/chronyd", "/usr/lib/apt/methods/http", "/usr/sbin/sshd", "/usr/bin/snap", "/opt/ncx/agent"] {
        assert!(!generic_tool(p), "{}", p);
    }
}

#[test]
fn watch_host() {
    let d = std::env::temp_dir().join(format!("amw-{}", std::process::id()));
    let rd = d.join("rules.d");
    std::fs::create_dir_all(&rd).unwrap();
    std::fs::write(rd.join("40-x.rules"), "-w /etc/shadow -p rwa -k tactic_cred_access\n-w /opt/app/keys/ -p wa -k k\n").unwrap();
    std::fs::write(rd.join("36-y.rules"), "-a always,exit -F arch=b64 -S openat -F dir=/var/tmp -F a2&0x40 -k drop\n\
                                            -a never,exit -F arch=b64 -S openat -F dir=/srv\n").unwrap();
    std::fs::write(rd.join("98-config-watch.rules"), "-w /opt/app/s.yml -p r -k mine\n").unwrap();
    let f = d.join("exists");
    std::fs::write(&f, "x").unwrap();
    let t = parse(&format!("version = 1\n[[watch]]\nname = \"a\"\npath = \"{}\"\naccess = [\"read\"]\n\
                            [[watch]]\nname = \"b\"\npath = \"/etc/shadow\"\naccess = [\"read\"]\n\
                            [[watch]]\nname = \"c\"\npath = \"/opt/app\"\naccess = [\"write\"]\n\
                            [[watch]]\nname = \"d\"\npath = \"{}/no/such/file\"\naccess = [\"write\"]\n\
                            [[watch]]\nname = \"e\"\npath = \"{}/new-file\"\naccess = [\"write\"]\n\
                            [[watch]]\nname = \"f\"\npath = \"/var/tmp/app.log\"\naccess = [\"write\"]\n\
                            [[watch]]\nname = \"g\"\npath = \"/srv/app.log\"\naccess = [\"write\"]\n",
                           f.display(), d.display(), d.display()), &known()).unwrap();
    let w = t.watch_host_warnings(rd.to_str().unwrap());
    let all = w.join("\n");
    assert!(!all.contains("watch 'a'"), "{}", all);
    assert!(all.contains("watch 'b': /etc/shadow is already watched by 40-x.rules"), "{}", all);
    assert!(all.contains("watch 'c': /opt/app/keys below it is watched by 40-x.rules"), "{}", all);
    assert!(all.contains("watch 'd': the directory of"), "{}", all);
    assert!(all.contains("watch 'e':") && all.contains("does not exist on this host: the kernel records it once"), "{}", all);
    assert!(all.contains("watch 'f': /var/tmp/app.log is below /var/tmp, which 36-y.rules records"), "{}", all);
    assert!(!all.contains("watch 'g': /srv/app.log is below"), "{}", all); // a never rule records nothing
    // the generated file itself is not a project watch
    assert!(!all.contains("98-config-watch"), "{}", all);
    std::fs::remove_dir_all(&d).unwrap();
}

fn one(rule: &str) -> Config {
    parse(&format!("version = 1\n[[exclude]]\nname = \"r\"\neventid = [1, 3]\n[exclude.match]\n{}\n", rule), &known())
        .unwrap_or_else(|e| panic!("{}", e))
}

fn err(text: &str) -> String {
    match parse(text, &known()) {
        Ok(_) => panic!("accepted: {}", text),
        Err(e) => e,
    }
}

const EXEC: &str = r#"{"ID":"1.0:1","EVENT":{"EventID":1,"EventName":"ProcessCreate","DET":["DET-001","DET-002"]},
    "SYSCALL":{"key":"tactic_execution","exe":"/usr/bin/python3.14","comm":"python3","UID":"root","uid":0,
    "pid":7,"PPID":{"EVENT_ID":"1.0:0","comm":"bash","exe":"/usr/bin/bash","pid":5}},
    "EXECVE":{"ARGV":["tail","-n","%2b5"]},"PATH":[{"name":"/usr/bin/tail"},{"name":"/lib/ld.so"}]}"#;
const NET: &str = r#"{"ID":"1.0:2","EVENT":{"EventID":3,"Process":{"Image":"/opt/agent","User":"backup"},
    "Network":{"DestinationIp":"::ffff:192.0.2.77","DestinationPort":443}},"SYSCALL":{"key":"x","exe":"/opt/agent"}}"#;

#[test]
fn operators() {
    let e = ev(EXEC);
    let m = |r: &str| one(r).both(1, &e);
    assert_eq!(m(r#""SYSCALL.exe" = { is = "/usr/bin/python3.14" }"#), Decision::Drop(0));
    assert_eq!(m(r#""SYSCALL.exe" = { is = "/usr/bin/python3" }"#), Decision::Keep);
    assert_eq!(m(r#""SYSCALL.uid" = { is = 0 }"#), Decision::Drop(0));
    assert_eq!(m(r#""SYSCALL.uid" = { is = "0" }"#), Decision::Drop(0));
    assert_eq!(m(r#""SYSCALL.UID" = { in = ["tomcat", "root"] }"#), Decision::Drop(0));
    assert_eq!(m(r#""SYSCALL.exe" = { begins_with = "/usr/bin/", ends_with = "3.14" }"#), Decision::Drop(0));
    assert_eq!(m(r#""SYSCALL.exe" = { begins_with = "/usr/bin/", ends_with = "3.15" }"#), Decision::Keep);
    assert_eq!(m(r#""SYSCALL.exe" = { contains = "python" }"#), Decision::Drop(0));
    assert_eq!(m(r#""SYSCALL.exe" = { regex = '^/usr/bin/python3\.\d+$' }"#), Decision::Drop(0));
    assert_eq!(m(r#""SYSCALL.exe" = { regex = '^/opt/' }"#), Decision::Keep);
    assert_eq!(m(r#""SYSCALL.pid" = { lt = 8 }"#), Decision::Drop(0));
    assert_eq!(m(r#""SYSCALL.pid" = { gt = 7 }"#), Decision::Keep);
    assert_eq!(m(r#""SYSCALL.pid" = { ge = 7, le = 7.0 }"#), Decision::Drop(0));
    // strings are never compared as numbers
    assert_eq!(m(r#""SYSCALL.UID" = { gt = 0 }"#), Decision::Keep);
    // case-sensitive
    assert_eq!(m(r#""SYSCALL.UID" = { is = "Root" }"#), Decision::Keep);
}

#[test]
fn paths_arrays_missing() {
    let e = ev(EXEC);
    let m = |r: &str| one(r).both(1, &e);
    assert_eq!(m(r#""PATH.name" = { is = "/lib/ld.so" }"#), Decision::Drop(0));
    assert_eq!(m(r#""EVENT.DET" = { is = "DET-002" }"#), Decision::Drop(0));
    assert_eq!(m(r#""EXECVE.ARGV" = { is = "%2b5" }"#), Decision::Drop(0));
    assert_eq!(m(r#""SYSCALL.PPID.exe" = { is = "/usr/bin/bash" }"#), Decision::Drop(0));
    // unquoted dotted key = nested tables, same path
    assert_eq!(m(r#"SYSCALL.PPID.exe = { is = "/usr/bin/bash" }"#), Decision::Drop(0));
    // missing field, path ending at an object: false, event kept
    assert_eq!(m(r#""SYSCALL.nothere" = { contains = "x" }"#), Decision::Keep);
    assert_eq!(m(r#""SYSCALL.PPID" = { contains = "bash" }"#), Decision::Keep);
    // AND: one condition fails
    assert_eq!(m("\"SYSCALL.UID\" = { is = \"root\" }\n\"SYSCALL.comm\" = { is = \"bash\" }"), Decision::Keep);
    // a key written twice in one object: the last one counts (serde_json, as json.loads)
    let d = ev(r#"{"EVENT":{"EventID":1},"SYSCALL":{"pid":1,"pid":2}}"#);
    assert_eq!(one(r#""SYSCALL.pid" = { is = 2 }"#).both(1, &d), Decision::Drop(0));
    assert_eq!(one(r#""SYSCALL.pid" = { is = 1 }"#).both(1, &d), Decision::Keep);
}

#[test]
fn cidr_both_forms() {
    let e = ev(NET);
    let m = |r: &str| one(r).both(3, &e);
    assert_eq!(m(r#""EVENT.Network.DestinationIp" = { cidr = "192.0.2.0/24" }"#), Decision::Drop(0));
    assert_eq!(m(r#""EVENT.Network.DestinationIp" = { cidr = "192.0.3.0/24" }"#), Decision::Keep);
    assert_eq!(m(r#""EVENT.Network.DestinationIp" = { cidr = "::ffff:192.0.2.0/120" }"#), Decision::Drop(0));
    assert_eq!(m(r#""EVENT.Network.DestinationIp" = { cidr = ["10.0.0.0/8", "192.0.2.77"] }"#), Decision::Drop(0));
    assert_eq!(m(r#""EVENT.Network.DestinationIp" = { cidr = "0.0.0.0/0" }"#), Decision::Drop(0));
    let v4 = ev(r#"{"EVENT":{"EventID":3,"Network":{"DestinationIp":"192.0.2.9"}}}"#);
    assert_eq!(one(r#""EVENT.Network.DestinationIp" = { cidr = "192.0.2.0/24" }"#).both(3, &v4), Decision::Drop(0));
    assert_eq!(one(r#""EVENT.Network.DestinationIp" = { cidr = "::ffff:192.0.2.0/120" }"#).both(3, &v4), Decision::Drop(0));
    assert_eq!(one(r#""EVENT.Network.DestinationIp" = { cidr = "2001:db8::/32" }"#).both(3, &v4), Decision::Keep);
    let v6 = ev(r#"{"EVENT":{"EventID":3,"Network":{"DestinationIp":"2001:db8::5"}}}"#);
    assert_eq!(one(r#""EVENT.Network.DestinationIp" = { cidr = "2001:db8::/32" }"#).both(3, &v6), Decision::Drop(0));
    assert_eq!(one(r#""EVENT.Network.DestinationIp" = { cidr = "192.0.2.0/24" }"#).both(3, &v6), Decision::Keep);
    // not an address
    let s = ev(r#"{"EVENT":{"EventID":3,"Network":{"DestinationIp":"/run/x.sock"}}}"#);
    assert_eq!(one(r#""EVENT.Network.DestinationIp" = { cidr = "0.0.0.0/0" }"#).both(3, &s), Decision::Keep);
}

#[test]
fn eventid_modes_and_order() {
    let e = ev(EXEC);
    let t = parse(r#"version = 1
mode = "test"
[[exclude]]
name = "a"
eventid = [1]
[exclude.match]
"SYSCALL.UID" = { is = "root" }
[[exclude]]
name = "b"
eventid = [1]
mode = "drop"
[exclude.match]
"SYSCALL.comm" = { is = "python3" }
[[exclude]]
name = "c"
eventid = [5]
[exclude.match]
"SYSCALL.UID" = { is = "root" }
"#, &known()).unwrap();
    // a drop rule wins over an earlier test rule
    assert_eq!(t.both(1, &e), Decision::Drop(1));
    // only rules naming the EventID apply
    assert_eq!(t.both(11, &e), Decision::Keep);
    assert!(t.covers(1) && t.covers(5) && !t.covers(3));
    let only_test = ev(r#"{"EVENT":{"EventID":1},"SYSCALL":{"UID":"root","comm":"sh"}}"#);
    assert_eq!(t.both(1, &only_test), Decision::Mark(0));
}

#[test]
fn protected() {
    assert!(err("version = 1\n[[exclude]]\nname = \"x\"\neventid = [143]\n[exclude.match]\n\"USER.msg\" = { contains = \"a\" }")
        .contains("protected"));
    let t = one(r#""SYSCALL.exe" = { is = "/usr/bin/vi" }"#);
    let e = ev(r#"{"EVENT":{"EventID":1},"SYSCALL":{"exe":"/usr/bin/vi","key":"tactic_evasion_tamper"}}"#);
    assert_eq!(t.both(1, &e), Decision::Protected(0));
}

/// A connection is dropped before its command lines are there: only by a rule that `decide` comes to with what is known.
#[test]
fn dropped_early() {
    let rule = |name: &str, more: &str, cond: &str| format!("[[exclude]]\nname = \"{}\"\neventid = [3]\n{}\n[exclude.match]\n{}\n", name, more, cond);
    let t = parse(&["version = 1\n".to_string(), rule("marks", "mode = \"test\"", r#""SYSCALL.UID" = { is = "root" }"#),
                    rule("first-kept", "keep_first_per_process = true", r#""EVENT.Network.DestinationIp" = { cidr = "192.0.2.0/24" }"#),
                    rule("late", "", r#""EVENT.Process.CommandLine" = { contains = "x" }"#), rule("after", "", r#""SYSCALL.UID" = { is = "root" }"#)].concat(), &known()).unwrap();
    let early = |e: &str| t.drops(3, &ev(e), |p| p[0] != "EVENT" || p[1] == "Network");
    let e = r#"{"ID":"1.0:2","EVENT":{"EventID":3,"Network":{"DestinationIp":"192.0.2.7"}},"SYSCALL":{"UID":"root","PID":{"EVENT_ID":"1.0:1"},"key":"k"}}"#;
    // a rule in test mode does not stop it
    assert_eq!((early(e), t.decide(3, &ev(e))), (Some(1), Decision::Drop(1)));
    // the first event of its process, another address: the next rule reads what is not there yet
    for other in [e.replace("1.0:1", "1.0:2"), e.replace("192.0.2.7", "192.0.3.7")] {
        assert_eq!((early(&other), t.decide(3, &ev(&other))), (None, Decision::Drop(3)));
    }
    let tamper = e.replace("\"k\"", "\"tactic_evasion_tamper\"");
    assert_eq!((early(&tamper), t.decide(3, &ev(&tamper))), (None, Decision::Protected(0)));
    assert_eq!(t.drops(125, &ev(e), |_| true), None);
}

#[test]
fn a_program_in_a_container() {
    let t = |cond: &str| parse(&format!("version = 1\n[[exclude]]\nname = \"r\"\neventid = [3]\n[exclude.match]\n{}\n", cond), &known()).unwrap();
    let program = r#""SYSCALL.exe" = { is = "/usr/bin/dockerd" }"#;
    let host = r#"{"ID":"1.0:2","EVENT":{"EventID":3},"SYSCALL":{"exe":"/usr/bin/dockerd","UID":"root","PID":{"EVENT_ID":"1.0:1"},"key":"k"}}"#;
    let id = "a".repeat(64);
    let laurel = host.replace("\"1.0:1\"}", &format!("\"1.0:1\",\"container\":{{\"id\":\"{}\"}}}}", id));
    let enricher = host.replace("{\"EventID\":3}", &format!("{{\"EventID\":3,\"Container\":{{\"Id\":\"{}\",\"Image\":\"web\"}}}}", id));
    let dropped = |cond: &str| [host, &laurel, &enricher].map(|e| t(cond).both(3, &ev(e)) == Decision::Drop(0));
    // the same path is another file there, which whoever runs in the container has put in place
    assert_eq!(dropped(program), [true, false, false]);
    assert_eq!(dropped(r#""EVENT.Process.Image" = { is = "/x" }"#), [false; 3]);
    // no program: it holds everywhere; a rule for containers says so
    assert_eq!(dropped(r#""SYSCALL.UID" = { is = "root" }"#), [true; 3]);
    assert_eq!(dropped(&format!("{}\n\"EVENT.Container.Image\" = {{ is = \"web\" }}", program)), [false, false, true]);
    assert_eq!(dropped(&format!("{}\n\"SYSCALL.PID.container.id\" = {{ is = \"{}\" }}", program, id)), [false, true, false]);
    // the program under every name that a record has for it
    for (path, event) in [("EVENT.Program.Path", r#""EVENT":{"EventID":3,"Program":{"Path":"/x"}CONTAINER}"#), ("USER_LOGIN.msg.exe", r#""EVENT":{"EventID":3CONTAINER},"USER_LOGIN":{"msg":{"exe":"/x"}}"#),
                          ("ANOM_ABEND.exe", r#""EVENT":{"EventID":3CONTAINER},"ANOM_ABEND":{"exe":"/x"}"#), ("EVENT.Process.ParentImage", r#""EVENT":{"EventID":3,"Process":{"ParentImage":"/x"}CONTAINER}"#),
                          ("EVENT.Terminal.Exe", r#""EVENT":{"EventID":3,"Terminal":{"Exe":"/x"}CONTAINER}"#), ("EVENT.History.Program", r#""EVENT":{"EventID":3,"History":{"Program":"/x"}CONTAINER}"#),
                          ("EVENT.ChangedBy.Program", r#""EVENT":{"EventID":3,"ChangedBy":{"Program":"/x"}CONTAINER}"#), ("EVENT.Sudo.Program", r#""EVENT":{"EventID":3,"Sudo":{"Program":"/x"}CONTAINER}"#),
                          ("EVENT.Service.ParentProgram", r#""EVENT":{"EventID":3,"Service":{"ParentProgram":"/x"}CONTAINER}"#)] {
        let e = |of: &str| ev(&format!("{{\"ID\":\"1.0:2\",{}}}", event.replace("CONTAINER", of)));
        let rule = t(&format!("\"{}\" = {{ is = \"/x\" }}", path));
        assert_eq!((rule.decide(3, &e("")), rule.decide(3, &e(",\"Container\":{\"Id\":\"a\"}"))), (Decision::Drop(0), Decision::Keep), "{}", path);
    }
}

/// The container watcher's records have no system call: what happened, and to what, is in a rule made from one of them, not only the image.
#[test]
fn a_rule_from_a_record_of_the_container_watcher() {
    let from = |eid: i64, event: Value| {
        let e = |change: &[(&str, &str, Value)]| {
            let mut v = json!({"ID": "1.0:2", "EVENT": event, "USER": {"msg": "x"}});
            v["EVENT"]["EventID"] = json!(eid);
            for (object, field, value) in change {
                v["EVENT"][*object][*field] = value.clone();
            }
            ev(&v.to_string())
        };
        let text = rule_from(&e(&[])).unwrap();
        let rule = parse(&format!("version = 1\n{}", text.replace("\"test\"", "\"drop\"")), &known()).unwrap();
        let others = [("Container", "Kind", json!("x")), ("Container", "Sign", json!("x")), ("Container", "Act", json!("x")), ("Container", "Signs", json!(["x"])), ("Container", "Origin", json!("x")),
                      ("Process", "Image", json!("/x")), ("Kubernetes", "Verb", json!("x")), ("Kubernetes", "User", json!("x"))];
        (text, rule.decide(eid, &e(&[])), others.iter().filter(|o| event.get(o.0).map_or(false, |x| x.get(o.1).is_some())).map(|o| rule.decide(eid, &e(&[o.clone()])) == Decision::Keep).collect::<Vec<_>>())
    };
    let web = |more: Value| {
        let mut c = json!({"Id": "ab", "Name": "web", "Image": "shop/web:1"});
        c.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        c
    };
    let process = json!({"ProcessId": 7, "Image": "/usr/bin/cp"});
    for (eid, event, n) in [(175, json!({"Container": web(json!({"Sign": "kernel_crypto"})), "Process": process}), 2), (106, json!({"Container": web(json!({"Kind": "key"})), "Process": process}), 2),
                            (174, json!({"Container": web(json!({"Origin": "written"})), "Process": process}), 2), (176, json!({"Container": web(json!({"Act": "exec"}))}), 1),
                            (171, json!({"Container": web(json!({"Signs": ["host_pid", "privileged"]}))}), 1), (177, json!({"Kubernetes": {"User": "a", "Verb": "create", "Resource": "pods", "Signs": ["exec"]}}), 2)] {
        let (text, same, others) = from(eid, event);
        assert_eq!((same, others), (Decision::Drop(0), vec![true; n]), "{}", text);
        assert!(!text.contains("AUID"), "{}", text);
    }
    // nothing to tell it by but the image
    assert!(rule_from(&ev(r#"{"ID":"1.0:2","EVENT":{"EventID":172,"Container":{"Id":"ab","Image":"shop/web:1"}},"USER":{"msg":"x"}}"#)).unwrap().contains("EVENT.Container.Image"));
}

/// A rule made from an event holds for this event.
#[test]
fn a_rule_from_an_event_of_a_container() {
    for (of, more) in [("", vec![]), (",\"Container\":{\"Id\":\"ab\",\"Image\":\"web\",\"Namespace\":\"shop\"}", vec!["EVENT.Container.Namespace", "EVENT.Container.Image", "SYSCALL.AUID"]),
                       (",\"Container\":{\"Id\":\"ab\"}", vec!["EVENT.Container.Id", "SYSCALL.AUID"])] {
        let e = ev(&format!("{{\"ID\":\"1.0:2\",\"EVENT\":{{\"EventID\":1{}}},\"SYSCALL\":{{\"exe\":\"/usr/bin/curl\",\"UID\":\"root\",\"AUID\":\"unset\",\"key\":\"k\"}}}}", of));
        let text = rule_from(&e).unwrap();
        for f in ["EVENT.Container.Namespace", "EVENT.Container.Image", "EVENT.Container.Id", "SYSCALL.AUID"] {
            assert_eq!(text.contains(f), more.contains(&f), "{} {}", f, text);
        }
        assert_eq!(parse(&format!("version = 1\n{}", text.replace("\"test\"", "\"drop\"")), &known()).unwrap().decide(1, &e), Decision::Drop(0), "{}", text);
    }
}

#[test]
fn errors() {
    assert!(err("version = 2").contains("version = 2"));
    assert!(err("mode = \"drop\"").contains("version = 1"));
    assert!(err("version = 1\nverison = 1").contains("unknown key 'verison'"));
    assert!(err("version = 1\nversion = 1").contains("line 2"));
    let r = |body: &str| err(&format!("version = 1\n[[exclude]]\n{}", body));
    assert!(r("eventid = [1]\n[exclude.match]\n\"SYSCALL.exe\" = { is = \"x\" }").contains("'name' is missing"));
    assert!(r("name = \"a b\"\neventid = [1]").contains("may only hold"));
    assert!(r("name = \"a\"\neventid = 1").contains("eventid = [1]"));
    assert!(r("name = \"a\"\neventid = [999]").contains("does not exist"));
    assert!(r("name = \"a\"\neventid = [1]").contains("no condition"));
    assert!(r("name = \"a\"\neventids = [1]").contains("unknown key 'eventids'"));
    assert!(r("name = \"a\"\neventid = [1]\n[exclude.match]\n\"SYSCALL.exe\" = { is = \"x\", contians = \"y\" }")
        .contains("unknown operator 'contians'"));
    assert!(r("name = \"a\"\neventid = [1]\n[exclude.match]\n\"SYSCALL.exe\" = { contians = \"y\" }")
        .contains("did you mean 'contains'"));
    assert!(r("name = \"a\"\neventid = [1]\n[exclude.match]\n\"SYSCALL.exe\" = \"x\"").contains("needs an operator"));
    assert!(r("name = \"a\"\neventid = [1]\n[exclude.match]\n\"SYSCALL.exe\" = { regex = \"(\" }").contains("invalid regex"));
    assert!(r("name = \"a\"\neventid = [1]\n[exclude.match]\n\"X.ip\" = { cidr = \"300.1.1.1\" }").contains("not an address"));
    assert!(r("name = \"a\"\neventid = [1]\n[exclude.match]\n\"X.ip\" = { cidr = \"10.0.0.0/33\" }").contains("not an address"));
    assert!(r("name = \"a\"\neventid = [1]\n[exclude.match]\n\"X.p\" = { lt = \"5\" }").contains("needs a number"));
    assert!(r("name = \"a\"\neventid = [1]\n[exclude.match]\n\"X.p\" = { contains = \"\" }").contains("non-empty"));
    assert!(r("name = \"a\"\neventid = [1]\nmode = \"log\"\n[exclude.match]\n\"X.p\" = { is = 1 }").contains("mode"));
    let dup = "version = 1\n[[exclude]]\nname = \"a\"\neventid = [1]\n[exclude.match]\n\"X.p\" = { is = 1 }\n\
               [[exclude]]\nname = \"a\"\neventid = [1]\n[exclude.match]\n\"X.p\" = { is = 2 }";
    assert!(err(dup).contains("already used by rule 1"));
    let long = format!("version = 1\n[[exclude]]\nname = \"a\"\neventid = [1]\n[exclude.match]\n\"X.p\" = {{ is = \"{}\" }}",
                       "x".repeat(MAX_VALUE + 1));
    assert!(err(&long).contains("longer than"));
}

/// Every problem at once, each with its line, sorted; suggestions and hints (section 11).
#[test]
fn all_problems_with_lines() {
    let e = err("version = 1\nmode = \"dorp\"\n[[exclude]]\nname = \"a b\"\neventid = [3, 143, 999]\n[exclude.match]\n\
                 \"SYSCALL.exe\" = { contians = \"x\" }\n\"SYSCALL.uid\" = { gt = \"1000\" }\n\
                 [[exclude]]\nname = \"b\"\neventids = [1]\n[exclude.match]\n\"SYSCALL.UID\" = { equals = \"root\" }\n");
    let l: Vec<&str> = e.lines().collect();
    let want = [
        ("line 2:", "\"dorp\""), ("line 4:", "\"a-b\""), ("line 5:", "EventID 143 is protected"),
        ("line 5:", "EventID 999 does not exist"), ("line 7:", "did you mean 'contains'"), ("line 8:", "write gt = 1000"),
        ("line 9:", "'eventid' is missing"), ("line 11:", "did you mean 'eventid'"), ("line 13:", "did you mean 'is'"),
    ];
    assert_eq!(l.len(), want.len(), "{}", e);
    for (x, (at, has)) in l.iter().zip(want) {
        assert!(x.starts_with(at) && x.contains(has), "{} / {} {}", x, at, has);
    }
    // syntax: all errors, each explained
    assert!(err("version = 1\n[[exclude]]\nname = \"a\"\neventid = [1]\n[exclude.match]\n\
                 \"SYSCALL.exe\" = { regex = \"^/a\\d\" }").contains("line 6: ") );
    assert!(err("version = 1\n[[exclude]]\nname = \"a\"\neventid = [1]\n[exclude.match]\n\
                 \"SYSCALL.exe\" = { regex = \"^/a\\d\" }").contains("single quotes"));
    assert!(err("version = 1\n[[exclude]\n").contains("line 2: ") );
    assert!(err("version = 1\n[[exclude]]\nname = \"a\neventid = [1]\n").contains("quote is not closed"));
    assert!(err("version = 1\n[[exclude]]\nname = \"a\"\neventid = [1 3]\n").contains("separated by commas"));
    assert!(err("version = 1\n[exclude]\nname = \"a\"\n").contains("line 2: [exclude] has one bracket"));
    assert!(err("version = 1\n[match]\n\"SYSCALL.exe\" = { is = \"/x\" }\n").contains("line 2: 'match' is outside any rule"));
    assert!(err("version = 1\n[[exclude]]\nname = \"a\"\neventid = [1]\n[[exclude.match]]\n\"X.y\" = { is = 1 }\n")
        .contains("line 5: rule 'a': write [exclude.match] with one bracket"));
    assert!(err("version = 1\n[[exclude]]\nname = \"a\"\neventid = [1]\n[exclude.match]\n\"X.y\" = { is = 1 }\n\"X.y\" = { is = 2 }\n")
        .contains("line 7: duplicate key"));
    let dup = err("version = 1\n[[exclude]]\nname = \"a\"\neventid = [1]\n[exclude.match]\n\"X.p\" = { is = 1 }\n\
                   [[exclude]]\nname = \"a\"\neventid = [1]\n[exclude.match]\n\"X.p\" = { is = 2 }");
    assert!(dup.starts_with("line 8: rule 'a': the name is already used by rule 1"), "{}", dup);
}

#[test]
fn warnings_have_lines_and_fixes() {
    let t = parse("version = 1\n[[exclude]]\nname = \"a\"\neventid = [1]\n[exclude.match]\n\
                   \"SYSCAL.exe\" = { is = \"/usr/bin/y\" }\n\"EVENT.Proces.Image\" = { is = \"/usr/bin/x\" }\n\
                   \"EXECVE.ARGV\" = { contains = \"a+b\" }\n", &known()).unwrap();
    let w = &t.warnings;
    assert!(w[0].starts_with("line 6:") && w[0].contains("did you mean 'SYSCALL'"), "{:?}", w);
    assert!(w[1].starts_with("line 7:") && w[1].contains("did you mean 'Process'"), "{:?}", w);
    assert!(w[2].starts_with("line 8:") && w[2].contains("write 'a%2bb'"), "{:?}", w);
    assert_eq!(did_you_mean("begins", OPS), "; did you mean 'begins_with'?");
    assert_eq!(did_you_mean("starts_with", OPS), "; did you mean 'begins_with'?");
    assert_eq!(did_you_mean("xyz", OPS), "");
}

#[test]
fn empty_bom_crlf() {
    assert_eq!(parse("", &known()).unwrap().rules.len(), 0);
    assert_eq!(parse("# only a comment\n", &known()).unwrap().rules.len(), 0);
    let t = parse("\u{feff}version = 1\r\n[[exclude]]\r\nname = \"a\"\r\neventid = [1]\r\n[exclude.match]\r\n\
                   \"SYSCALL.UID\" = { is = \"root\" }\r\n", &known()).unwrap();
    assert_eq!(t.both(1, &ev(EXEC)), Decision::Drop(0));
}

#[test]
fn warnings() {
    let w = |r: &str| one(r).warnings.join("\n");
    assert!(w(r#""SYSCAL.exe" = { is = "/x" }"#).contains("not a record"));
    assert!(w(r#""EVENT.Process.Imgae" = { is = "/x" }"#).contains("no field 'Imgae'"));
    assert!(w(r#""EXECVE.ARGV" = { is = "+5" }"#).contains("%2b"));
    assert!(w(r#""EXECVE.ARGV" = { is = "100%" }"#).contains("%2b"));
    assert!(!w(r#""SYSCALL.exe" = { is = "/opt/x%2by" }"#).contains("%2b"));
    assert!(w(r#""EXECVE.ARGV" = { is = "x" }"#).contains("chooses itself"));
    assert!(!w("\"EXECVE.ARGV\" = { is = \"x\" }\n\"SYSCALL.exe\" = { is = \"/usr/bin/x\" }").contains("chooses itself"));
    assert!(w(r#""SYSCALL.exe" = { is = "/tmp/x" }"#).contains("any user can write"));
    assert!(w(r#""SYSCALL.exe" = { regex = 'java' }"#).contains("not anchored"));
    assert!(w(r#""PATH.name" = { ends_with = ".so" }"#).contains("relative"));
}

#[test]
fn literal_precheck() {
    let t = one("\"SYSCALL.exe\" = { is = \"/usr/bin/python3.14\" }\n\"SYSCALL.UID\" = { in = [\"tomcat\", \"root\"] }");
    assert!(t.may_match(1, EXEC.as_bytes()));
    assert!(!t.may_match(1, NET.as_bytes()));
    assert!(!t.may_match(11, EXEC.as_bytes()));
    // a value with characters JSON escapes: no literal, never pruned
    let q = one(r#""SYSCALL.comm" = { is = 'a"b' }"#);
    assert!(q.may_match(1, b"{}"));
    // regex/cidr/number conditions have no literal
    assert!(one(r#""SYSCALL.exe" = { regex = 'zzz' }"#).may_match(3, b"{}"));
}

#[test]
fn fields_needed() {
    let t = one("\"EVENT.Network.DestinationIp\" = { cidr = \"10.0.0.0/8\" }\n\"PATH.name\" = { is = \"/x\" }");
    assert_eq!(t.fields(1), Some(&Pick::new(&["SYSCALL.key", "EVENT.Network.DestinationIp", "PATH.name"])));
    assert!(t.fields(5).is_none());
}

#[test]
fn report_and_rule_from() {
    let mut t = one(r#""SYSCALL.UID" = { is = "root" }"#);
    assert_eq!(t.take_report(), None);
    let d = t.both(1, &ev(EXEC));
    t.count(&d);
    t.count(&d);
    assert_eq!(t.take_report().unwrap(), "total=2 rules=r:2");
    assert_eq!(t.take_report(), None);
    let r = rule_from(&ev(EXEC)).unwrap();
    let t2 = parse(&format!("version = 1\n{}", r), &known()).unwrap();
    assert_eq!(t2.rules[0].mode, Mode::Test);
    assert_eq!(t2.both(1, &ev(EXEC)), Decision::Mark(0));
    let r3 = rule_from(&ev(NET)).unwrap();
    let t3 = parse(&format!("version = 1\n{}", r3), &known()).unwrap();
    assert_eq!(t3.both(3, &ev(NET)), Decision::Mark(0));
}

#[test]
fn revision_label() {
    let t = parse("version = 1\nrevision = \"2026-12-21 web servers\"\n", &known()).unwrap();
    assert_eq!(t.revision.as_deref(), Some("2026-12-21 web servers"));
    assert_eq!(parse("version = 1\n", &known()).unwrap().revision, None);
    for bad in ["revision = 3", "revision = \"\"", "revision = \"a\\nb\""] {
        let e = parse(&format!("version = 1\n{}\n", bad), &known()).err().unwrap();
        assert!(e.contains("revision must be a text"), "{}: {}", bad, e);
    }
    let long = format!("version = 1\nrevision = \"{}\"\n", "x".repeat(101));
    assert!(parse(&long, &known()).is_err());
    assert!(parse("version = 1\nrevison = \"x\"\n", &known()).err().unwrap().contains("did you mean 'revision'"));
}

#[test]
fn load_gives_the_file_hash() {
    let dir = std::env::temp_dir().join(format!("amod-cfg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("c.toml");
    std::fs::write(&f, "version = 1\n").unwrap();
    let t = super::load::load(f.to_str().unwrap(), &known()).unwrap().unwrap();
    // sha256sum of "version = 1\n"
    assert_eq!(t.sha256, crate::sha256_hex(b"version = 1\n"));
    assert_eq!(t.sha256.len(), 64);
    std::fs::remove_dir_all(&dir).unwrap();
}
