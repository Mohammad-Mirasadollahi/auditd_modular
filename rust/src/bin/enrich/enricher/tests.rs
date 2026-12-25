//! The fast path gives the same bytes as the reference path.

use serde_json::Value;
use crate::json::{js_val, memfind};
use crate::test_corpus::{corpus, CREATED, PARENT};
use super::{Enricher, Res};

fn slow_line(en: &mut Enricher, ln: &[u8]) -> Vec<u8> {
    match serde_json::from_slice::<Value>(ln) {
        Ok(Value::Object(mut ev)) => {
            if en.enrich(&mut ev) {
                let mut o = Vec::new();
                js_val(&mut o, &Value::Object(ev));
                o
            } else {
                ln.to_vec()
            }
        }
        _ => ln.to_vec(),
    }
}

fn fast_line(en: &mut Enricher, ln: &[u8]) -> Vec<u8> {
    match en.enrich_line(ln, &[], None) {
        Res::New(v) => v,
        Res::Slow => slow_line(en, ln),
        Res::Drop(_) => panic!("dropped without a config"),
    }
}

#[test]
fn fast_path_equals_reference_path() {
    let (mut fast, mut slow) = (Enricher::new(1000, 64, 0.0), Enricher::new(1000, 64, 0.0));
    let mut found = std::collections::BTreeSet::new();
    let mut beside = 0;
    for ln in corpus() {
        let (a, b) = (fast_line(&mut fast, &ln), slow_line(&mut slow, &ln));
        if let Ok(v) = serde_json::from_slice::<Value>(&a) {
            beside += (v["EVENT"]["Program"]["Preload"] == true) as u32;
            found.extend(v["EVENT"]["DET"].as_array().into_iter().flatten().filter_map(|d| d.as_str().map(String::from)));
        }
        if a != b {
            // equal once parsed is accepted only where the input has a key twice (as in tests/enrich/compare.sh)
            // or a \u escape (the fast path keeps the input's bytes, the reference path writes the character)
            let pa: Value = serde_json::from_slice(&a).unwrap_or(Value::Null);
            let pb: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
            assert!(pa == pb && pa != Value::Null && (memfind(&ln, b"\"PATH\":[],\"PATH\":").is_some() || memfind(&ln, b"\\u00").is_some()),
                    "fast and reference path differ on\n{}\nfast: {}\nslow: {}",
                    String::from_utf8_lossy(&ln), String::from_utf8_lossy(&a), String::from_utf8_lossy(&b));
        }
    }
    // a process in a container is told as one, and does not leave the fast path for it
    let line = |place: &str| CREATED.replace("\"key\":\"tactic_exec_file_drop\"", "\"key\":null").replace("\"PID\":{\"EVENT_ID\":\"100.000:2\"}", &format!("\"PID\":{{\"EVENT_ID\":\"100.000:2\"{}}}", place));
    for (place, id) in [(",\"container\":{\"id\":\"0123456789abcdef\"}", Some("0123456789abcdef")), (",\"systemd_service\":[\"x\"]", None), ("", None)] {
        let Res::New(v) = fast.enrich_line(line(place).as_bytes(), &[], None) else { panic!("{}", place) };
        let v: Value = serde_json::from_slice(&v).unwrap();
        assert_eq!((v["EVENT"]["Container"]["Id"].as_str(), v["SYSCALL"]["PID"]["ARGV"].is_array()), (id, true), "{}", v);
    }
    // the fast path gives the detections only the fields of EXEC_FIELDS and FILE_FIELDS, the reference path the whole event:
    // each detection that reads them is among those compared
    for d in ["DET-077", "DET-098", "DET-100", "DET-106", "DET-107", "DET-109", "DET-111", "DET-112", "DET-113", "DET-114", "DET-115", "DET-117", "DET-118", "DET-129"] {
        assert!(found.contains(d), "{} not in {:?}", d, found);
    }
    // what comes to a script from the environment, and by the name of its interpreter
    assert_eq!(beside, 2);
}

/// The script of a shell with a long command line whose start is not known: it is told as long as it is in what the event shows, and
/// no other argument is taken for it.
#[test]
fn the_script_of_a_long_command_line() {
    let script = format!("/tmp/amod-long-{}", std::process::id());
    std::fs::write(&script, "read x\n").unwrap();
    let (long, many) = ("x".repeat(120_000), vec!["/usr/bin/lsb_release"; 1000]);
    let unknown = "<<< Skipped >>>";
    for (options, more, path) in [(vec!["-e"; 40], vec![&long[..]; 3], &script[..]), (vec!["-e"; 40], many.clone(), &script), (vec!["-e"; 4000], many, unknown),
                                  (vec!["-e"; 100_000], vec![], unknown)] {
        let mut c = std::process::Command::new("sh").args(&options).arg(&script).args(&more).stdin(std::process::Stdio::piped()).spawn().unwrap();
        // spawn() can return before the kernel has put the new command line in place
        while std::fs::read(format!("/proc/{}/cmdline", c.id())).unwrap().is_empty() {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let exe = std::fs::read_link(format!("/proc/{}/exe", c.id())).unwrap();
        let line = |of: &str| {
            CREATED.replace("tactic_exec_file_drop", "tactic_discovery_policy").replace("\"ID\":\"100.000:20\"", &format!("\"ID\":\"{:.3}:20\"", auditd_modular::now_s()))
                .replace("\"pid\":501", &format!("\"pid\":{}", c.id())).replace("\"comm\":\"cp\",\"exe\":\"/usr/bin/cp\"", &format!("\"comm\":\"sh\",\"exe\":\"{}\"", exe.display()))
                .replace("\"PID\":{\"EVENT_ID\":\"100.000:2\"}", &format!("\"PID\":{{{}}}", of))
        };
        let mut out = Vec::new();
        for of in ["\"EVENT_ID\":\"100.000:2\"", "\"START_TIME\":\"1.0\""] {
            let (mut fast, mut slow) = (Enricher::new(1000, 64, 60.0), Enricher::new(1000, 64, 60.0));
            let ln = line(of);
            out.push((fast_line(&mut fast, ln.as_bytes()), slow_line(&mut slow, ln.as_bytes())));
        }
        c.kill().unwrap();
        c.wait().unwrap();
        for (a, b) in out {
            assert_eq!(String::from_utf8_lossy(&a), String::from_utf8_lossy(&b));
            let v: Value = serde_json::from_slice(&a).unwrap();
            let line = v["SYSCALL"]["PID"]["ARGV_STR"].as_str().unwrap();
            assert!(line.len() < 10_100 && line.contains("<<< Skipped") && line.contains(&script) == (path == script), "{}", line);
            assert_eq!(v["EVENT"]["Program"]["Path"].as_str(), Some(path), "{}", v["EVENT"]);
        }
    }
    std::fs::remove_file(&script).unwrap();
}

/// Of a long list Laurel leaves out arguments in the middle and says so, or the last ones and says nothing: a later event has a mark there.
#[test]
fn what_laurel_left_out_of_a_program_start() {
    let start = String::from_utf8(corpus().swap_remove(0)).unwrap();
    let exec = &start[start.find("\"EXECVE\":{").unwrap()..];
    let exec = &exec[..exec.find('}').unwrap() + 1];
    let id = serde_json::from_str::<Value>(&start).unwrap()["ID"].as_str().unwrap().to_string();
    for (record, argv) in [
        (r#"{"argc":2,"ARGV":["bash","a"]}"#, serde_json::json!(["bash", "a"])),
        (r#"{"argc":9,"ARGV":["bash",{"skipped_args":7,"skipped_bytes":900},"a"]}"#, serde_json::json!(["bash", "<<< Skipped: args=7, bytes=900 >>>", "a"])),
        (r#"{"argc":9,"ARGV":["bash","a"]}"#, serde_json::json!(["bash", "a", "<<< Skipped: args=7 >>>"])),
        (r#"{"argc":9,"ARGV":["bash",{"skipped_args":2,"skipped_bytes":900},"a"]}"#, serde_json::json!(["bash", "<<< Skipped: args=2, bytes=900 >>>", "a", "<<< Skipped: args=5 >>>"])),
        (r#"{"ARGV":["bash","a"]}"#, serde_json::json!(["bash", "a"])),
        (r#"{"argc":2,"ARGV":["bash",5]}"#, Value::Null),
        (r#"{"argc":2,"ARGV":["bash",{"x":5}]}"#, Value::Null),
    ] {
        let start = start.replace(exec, &format!("\"EXECVE\":{}", record));
        let later = CREATED.replace("\"PID\":{\"EVENT_ID\":\"100.000:2\"}", &format!("\"PID\":{{\"EVENT_ID\":\"{}\"}}", id));
        for how in [fast_line, slow_line] {
            let mut en = Enricher::new(1000, 64, 0.0);
            how(&mut en, start.as_bytes());
            let v: Value = serde_json::from_slice(&how(&mut en, later.as_bytes())).unwrap();
            assert_eq!(v["SYSCALL"]["PID"]["ARGV"], argv, "{}", record);
        }
    }
}

#[test]
fn enrichment_adds_parent_command_line() {
    let mut en = Enricher::new(1000, 64, 0.0);
    let c = corpus();
    let out: Vec<Value> = c[..3].iter().map(|ln| serde_json::from_slice(&fast_line(&mut en, ln)).unwrap()).collect();
    // EVENT comes right after ID
    for o in &out {
        let keys: Vec<&String> = o.as_object().unwrap().keys().collect();
        assert_eq!(keys[..2], ["ID", "EVENT"]);
    }
    assert_eq!(out[0]["EVENT"]["EventID"], 1);
    let sc = &out[1]["SYSCALL"];
    assert_eq!(sc["PPID"]["ARGV"], serde_json::json!(["bash", "-c", "echo \"hi\" \\ خ\t"]));
    assert_eq!(sc["PPID"]["ARGV_STR"], "bash -c echo \"hi\" \\ خ\t");
    assert!(sc["PPID"].get("ARGV_SOURCE").is_none());
    // the open event: own command line (PID) and parent's; SPAWNED_BY = PPID is not repeated
    let sc = &out[2]["SYSCALL"];
    assert_eq!(sc["PID"]["ARGV_STR"], "ls -l");
    assert_eq!(sc["PPID"]["ARGV_STR"], "bash -c echo \"hi\" \\ خ\t");
    assert!(sc["SPAWNED_BY"].get("ARGV").is_none());
    // an unknown event id adds nothing and breaks nothing
    let ln = &c[8];
    let o: Value = serde_json::from_slice(&fast_line(&mut en, ln)).unwrap();
    assert!(o["SYSCALL"]["PPID"].get("ARGV").is_none());
}

#[test]
fn web_service_exec_gets_det_091() {
    let mut en = Enricher::new(1000, 64, 0.0);
    let c = corpus();
    let n = c.len();
    // the last lines of the corpus: web user, user in AUID only, label, server's own start, nginx with another key, open
    let det = |ln: &Vec<u8>, en: &mut Enricher| -> (Value, Value) {
        let o: Value = serde_json::from_slice(&fast_line(en, ln)).unwrap();
        (o["EVENT"]["DET"].clone(), o["EVENT"]["MITRE"].clone())
    };
    let tail: Vec<&Vec<u8>> = c[n - 15..].iter().filter(|l| memfind(l, b"web_server").is_some() || memfind(l, b"www-data").is_some() || memfind(l, b"\"nginx\"").is_some()).collect();
    assert!(tail.len() >= 6, "{}", tail.len());
    let mut got = Vec::new();
    for l in tail {
        let (d, m) = det(l, &mut en);
        got.push((d.to_string().contains("DET-091"), m.to_string().contains("T1505.003")));
    }
    // www-data UID, AUID only, label with sh, nginx exe (no), nginx user, open by www-data (no: not EventID 1)
    assert!(got.iter().any(|g| g.0 && g.1));
    assert!(got.iter().any(|g| !g.0 && !g.1));
    assert!(got.iter().all(|g| g.0 == g.1));
}

/// Program starts that are not written as Laurel does it: parsed as a whole, and the line keeps its bytes.
#[test]
fn program_starts_with_spaces() {
    let (mut fast, mut slow) = (Enricher::new(1000, 64, 0.0), Enricher::new(1000, 64, 0.0));
    let mut kept = 0;
    for ln in corpus().into_iter().filter(|l| memfind(l, b"\"EXECVE\":{").is_some()) {
        let ln = String::from_utf8_lossy(&ln).replace(",\"exe\":", " ,\"exe\" : ").into_bytes();
        let (a, b) = (fast_line(&mut fast, &ln), slow_line(&mut slow, &ln));
        let v = |l: &[u8]| serde_json::from_slice::<Value>(l).ok();
        assert!(a == b || v(&a).is_some() && v(&a) == v(&b), "{}\n{}", String::from_utf8_lossy(&a), String::from_utf8_lossy(&b));
        kept += usize::from(a != ln && memfind(&a, b" ,\"exe\" : ").is_some());
    }
    assert!(kept > 2, "{} on the fast path", kept);
}

/// Files that exist while the lines are read: the fast path keeps them all and says what the reference path says.
#[test]
fn created_files_stay_on_the_fast_path() {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::os::unix::fs::MetadataExt;
    let dir = std::path::PathBuf::from(format!("/tmp/.amod-created-{}", std::process::id())); // a hidden name: DET-117 for each
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("d")).unwrap();
    let mut elf = vec![0u8; 64];
    elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
    elf[16] = 2;
    let odd = dir.join(std::ffi::OsString::from_vec(b"o+\xff%.bin".to_vec()));
    for (f, b) in [("elf", &elf[..]), ("script", b"#!/bin/sh\n"), ("text", b"hello, a text"), ("empty", b""), ("gone", b"#!"), ("other", b"#!")] {
        std::fs::write(dir.join(f), b).unwrap();
    }
    std::fs::write(&odd, &elf).unwrap();
    std::os::unix::fs::symlink(dir.join("elf"), dir.join("link")).unwrap();
    let line = |path: &std::path::Path, name: &[u8], call: &str| {
        let m = std::fs::symlink_metadata(path).unwrap();
        let dev = m.dev() as libc::dev_t;
        CREATED.replace("\"SYSCALL\":\"openat\"", &format!("\"SYSCALL\":\"{}\"", call)).replace("\"cwd\":\"/tmp\"", &format!("\"cwd\":\"{}\"", dir.display()))
            .replace("\"inode\":77,\"dev\":\"00:2a\",\"mode\":\"0o100644\"",
                     &format!("\"inode\":{},\"dev\":\"{:02x}:{:02x}\",\"mode\":\"0o{:o}\"", m.ino(), libc::major(dev), libc::minor(dev), m.mode()))
            .replace("\"name\":\"/tmp/amod-none\"", &format!("\"name\":\"{}\"", auditd_modular::laurel_encode(name)))
    };
    let full = |f: &str| { let p = dir.join(f); line(&p, p.as_os_str().as_bytes(), "openat") };
    let gone = full("gone");
    std::fs::remove_file(dir.join("gone")).unwrap();
    let lines = [
        (full("elf"), 29, "ELF"), (full("script"), 29, "script"), (full("text"), 11, ""), (full("empty"), 11, ""), (gone, 11, ""),
        (line(&dir.join("elf"), b"./d/../elf", "openat"), 29, "ELF"), (line(&odd, b"o+\xff%.bin", "creat"), 29, "ELF"), (full("link"), 11, ""),
        (line(&dir.join("d"), dir.join("d").as_os_str().as_bytes(), "mkdir"), 11, ""),
        // the name is another file by now
        (full("other").replace(&dir.join("other").display().to_string(), &dir.join("elf").display().to_string()), 11, ""),
    ];
    let (mut fast, mut slow) = (Enricher::new(1000, 64, 0.0), Enricher::new(1000, 64, 0.0));
    for (ln, eid, kind) in &lines {
        let Res::New(a) = fast.enrich_line(ln.as_bytes(), &[], None) else { panic!("not on the fast path: {}", ln) };
        assert_eq!(String::from_utf8_lossy(&a), String::from_utf8_lossy(&slow_line(&mut slow, ln.as_bytes())));
        let v: Value = serde_json::from_slice(&a).unwrap();
        assert_eq!((v["EVENT"]["EventID"].as_i64(), v["EVENT"]["File"]["Type"].as_str().unwrap_or("")), (Some(*eid), *kind), "{}", ln);
        assert!(v["EVENT"]["DET"].to_string().contains("DET-117"));
    }
    // the files of the next lines are read with the first one: the same lines
    let text: String = lines.iter().map(|l| format!("{}\n", l.0)).collect();
    let (mut one, mut all, mut at) = (Enricher::new(1000, 64, 0.0), Enricher::new(1000, 64, 0.0), 0);
    for (ln, _, _) in &lines {
        at += ln.len() + 1;
        let (Res::New(a), Res::New(b)) = (one.enrich_line(ln.as_bytes(), &[], None), all.enrich_line(ln.as_bytes(), &text.as_bytes()[at..], None)) else { panic!() };
        assert_eq!(a, b);
    }
    // with a record that such an event does not have the reference path decides
    for record in ["\"EXECVE\":{\"ARGV\":[\"a\"]}", "\"KERN_MODULE\":{\"name\":\"x\"}"] {
        let ln = lines[0].0.replace("\"PROCTITLE\":", &format!("{},\"PROCTITLE\":", record));
        assert!(matches!(fast.enrich_line(ln.as_bytes(), &[], None), Res::Slow), "{}", ln);
    }
    // a first start learns the command lines of old events and opens no file
    fast.learning = true;
    let Res::New(a) = fast.enrich_line(lines[0].0.as_bytes(), &[], None) else { panic!() };
    assert!(memfind(&a, b"\"EventID\":11,").is_some());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The records of the watchers name a process, not its container: the start of its program told that.
#[test]
fn the_container_of_a_watched_process() {
    let id = "ab".repeat(32);
    let start = |pid: &str, place: &str| PARENT.replace("\"pid\":500", &format!("\"pid\":{}", pid)).replace("\"PID\":{\"EVENT_ID\":\"100.000:1\"}", &format!("\"PID\":{{\"EVENT_ID\":\"100.000:1\"{}}}", place));
    let inside = format!(",\"container\":{{\"id\":\"{}\"}}", id);
    let mut en = Enricher::new(1000, 64, 0.0);
    fast_line(&mut en, start("900001", &inside).as_bytes());
    let mut told = |rest: &str| {
        // no process has this number (PID_MAX_LIMIT is 4194304): of the sender there is what Laurel knew
        let ln = format!("{{\"ID\":\"101.000:2\",\"USER\":{{\"pid\":5000000,\"uid\":0,\"msg\":\"{}\",\"PID\":{{\"EVENT_ID\":\"1.0:1\",\"systemd_service\":[\"auditd-modular-contwatch\"]}}}}}}", rest);
        serde_json::from_slice::<Value>(&fast_line(&mut en, ln.as_bytes())).unwrap()["EVENT"].clone()
    };
    let e = told("auditd-modular-enumwatch PROCESS_LIST pid=900001 ppid=1 uid=0 exe=\\\"/x\\\"");
    assert_eq!((&e["Container"], &e["Process"]["ProcessId"]), (&serde_json::json!({"Id": id}), &Value::from(900001)));
    assert!(told("auditd-modular-enumwatch PROCESS_LIST pid=900002 ppid=1").get("Container").is_none() && told("someone else pid=900001").get("Container").is_none());
    // a record of the container watcher says it itself. Whether it was the watcher can only be seen as long as that one lives: later events do not take the name from it
    let e = told(&format!("auditd-modular-contwatch START container=\\\"{}\\\" engine=\\\"docker\\\" name=\\\"web\\\" signs=\\\"privileged\\\" pid=900001", id));
    assert_eq!((&e["Container"]["Name"], &e["Container"]["Signs"], &e["DET"]), (&Value::from("web"), &serde_json::json!(["privileged"]), &serde_json::json!(["DET-184"])));
    let v: Value = serde_json::from_slice(&fast_line(&mut en, start("900003", &inside).replace("100.000:1", "102.000:3").as_bytes())).unwrap();
    assert_eq!(v["EVENT"]["Container"], serde_json::json!({"Id": id}));
    // the pid is given to a program of the host
    fast_line(&mut en, start("900001", "").as_bytes());
    let ln = "{\"ID\":\"103.000:4\",\"USER\":{\"pid\":1,\"msg\":\"auditd-modular-enumwatch PROCESS_LIST pid=900001 ppid=1\"}}";
    assert!(serde_json::from_slice::<Value>(&fast_line(&mut en, ln.as_bytes())).unwrap()["EVENT"].get("Container").is_none());
}

/// CAP_AUDIT_WRITE is enough to send a record in the name of this project, and a container of Docker has it.
#[test]
fn records_that_a_container_sends() {
    let id = "ab".repeat(32);
    let mut en = Enricher::new(1000, 64, 0.0);
    let mut told = |user: Value| {
        let ln = serde_json::json!({"ID": "101.000:2", "USER": user, "NODE": "n"}).to_string();
        serde_json::from_slice::<Value>(&fast_line(&mut en, ln.as_bytes())).unwrap()
    };
    let start = "auditd-modular-contwatch START container=\"cd\" engine=\"docker\" name=\"kube-apiserver\" pid=1 uid=0";
    let place = serde_json::json!({"EVENT_ID": "100.000:1", "container": {"id": id}});
    // Laurel says where the sender was, also when it is gone
    let e = told(serde_json::json!({"pid": 900011, "uid": 33, "msg": start, "PID": place, "UID": "www-data"}));
    assert_eq!(e["EVENT"], serde_json::json!({"EventID": 178, "EventName": "AuditRecordForged", "DET": ["DET-193"], "MITRE": ["T1685"], "Container": {"Id": id},
        "Process": {"ProcessId": 900011, "User": "www-data"}}));
    assert_eq!(e.as_object().unwrap().keys().collect::<Vec<_>>(), ["ID", "EVENT", "USER", "NODE"]);
    // in the name of any program of this project, as text or as auditctl(8) sends it
    for msg in [Value::from("auditd-modular-integrity OK: all is well"), serde_json::json!({"text": "auditd-modular-procwatch KILLED pid=1", "exe": "/x"})] {
        assert_eq!(told(serde_json::json!({"pid": 900011, "msg": msg, "PID": place}))["EVENT"]["EventID"], 178);
    }
    // by auditctl(8) on the host: the container watcher does not use it, the integrity check does
    let by_hand = |t: &str| serde_json::json!({"pid": 900012, "msg": {"text": t, "exe": "/usr/sbin/auditctl"}, "PID": {"EVENT_ID": "100.000:1", "systemd_service": ["x"]}});
    let e = told(by_hand(start));
    assert_eq!((&e["EVENT"]["EventID"], e["EVENT"].get("Container")), (&Value::from(178), None));
    assert_ne!(told(by_hand("auditd-modular-integrity ALERT: x"))["EVENT"]["EventID"], 178);
    // a step of a build has no container for Laurel, and is gone when its record is read
    let step = |auid: i64| serde_json::json!({"pid": 5000001, "auid": auid, "msg": "auditd-modular-integrity OK: x", "PID": {"EVENT_ID": "100.000:1", "comm": "auditctl"}});
    assert_eq!((&told(step(4294967295))["EVENT"]["EventID"], &told(step(0))["EVENT"]["EventID"]), (&Value::from(178), &Value::from(140)));
    // what is not the service of the container watcher is not that one
    for (pid, services) in [(5000001, serde_json::json!(["docker"])), (5000001, Value::Null), (1, serde_json::json!(["auditd-modular-contwatch"]))] {
        let sender = |msg: &str| serde_json::json!({"pid": pid, "msg": msg, "PID": {"EVENT_ID": "100.000:1", "systemd_service": services}});
        let e = told(sender(start));
        assert_eq!((&e["EVENT"]["EventID"], e["EVENT"].get("Container")), (&Value::from(178), None), "{}", services);
        assert_ne!(told(sender("auditd-modular-integrity OK: x"))["EVENT"]["EventID"], 178);
    }
    assert_eq!(told(serde_json::json!({"pid": 5000001, "msg": start, "PID": {"EVENT_ID": "100.000:1", "systemd_service": ["auditd-modular-contwatch"]}}))["EVENT"]["EventID"], 171);
    // what else a container sends is its own
    assert_ne!(told(serde_json::json!({"pid": 900011, "msg": "backup done", "PID": place}))["EVENT"]["EventID"], 178);
    // which program it was, when its start is in the log
    let exec = serde_json::json!({"ID": "100.000:1", "SYSCALL": {"arch": 0xc000003eu32, "syscall": 59, "success": "yes", "exit": 0, "ppid": 1, "pid": 900013, "uid": 0, "ses": 4294967295u32,
        "comm": "logger", "exe": "/opt/logger", "key": "tactic_execution_exec", "PID": {"EVENT_ID": "100.000:1", "container": {"id": id}}, "ARCH": "x86_64", "SYSCALL": "execve"},
        "EXECVE": {"argc": 2, "ARGV": ["/opt/logger", "x"]}, "NODE": "n"}).to_string();
    fast_line(&mut en, exec.as_bytes());
    let mut told = |user: Value| serde_json::from_slice::<Value>(&fast_line(&mut en, serde_json::json!({"ID": "101.000:3", "USER": user, "NODE": "n"}).to_string().as_bytes())).unwrap();
    assert_eq!(told(serde_json::json!({"pid": 900013, "msg": start, "PID": place}))["EVENT"]["Process"],
        serde_json::json!({"ProcessId": 900013, "ProcessGuid": "100.000:1", "Image": "/opt/logger", "CommandLine": "/opt/logger x"}));
    // an event without an ID is left as it is
    assert!(!en.enrich(serde_json::json!({"USER": {"pid": 900011, "msg": start, "PID": place}}).as_object_mut().unwrap()));
}

/// The kernel writes the text of a user record between two ' as it is, so a ' in it ends the text for every reader, and the rest is taken for fields.
#[test]
fn a_text_that_ends_its_own_quotes() {
    let (id, mut en) = ("ab".repeat(32), Enricher::new(1000, 64, 0.0));
    let mut told = |name: &str, rest: &str| {
        let ln = format!("{{\"ID\":\"101.000:2\",\"{}\":{{\"pid\":900021,\"uid\":33,\"msg\":{}}},\"NODE\":\"n\"}}", name, rest);
        let mut out = Vec::new();
        assert!(crate::line::finish(&mut en, None, ln.as_bytes(), &[], false, &mut [0; 4], &mut out));
        serde_json::from_slice::<Value>(&out).unwrap()
    };
    let place = format!("{{\"EVENT_ID\":\"100.000:1\",\"container\":{{\"id\":\"{}\"}}}}", id);
    // the pid of the text is that of the first process, for which Laurel adds an object of its own
    let e = told("USER", &format!("\"x\",\"pid\":1,\"msg\":\"auditd-modular-integrity ALERT rules changed\",\"PID\":{},\"PID\":{{\"START_TIME\":\"1.0\"}},\"UID\":\"www-data\"", place));
    assert_eq!(e["EVENT"], serde_json::json!({"EventID": 178, "EventName": "AuditRecordForged", "DET": ["DET-193"], "MITRE": ["T1685"], "Container": {"Id": id},
        "Process": {"ProcessId": 900021, "User": "www-data"}, "Forged": {"pid": 1, "msg": "auditd-modular-integrity ALERT rules changed", "PID": {"START_TIME": "1.0"}}}));
    assert_eq!((e["USER"]["pid"].as_i64(), &e["USER"]["msg"], &e["NODE"]), (Some(900021), &Value::from("x"), &Value::from("n")));
    // any type of record: a login, a service that stopped, an account
    for (name, msg) in [("USER_LOGIN", r#"{"op":"login","acct":"root","res":"success"}"#), ("SERVICE_STOP", r#"{"unit":"auditd","res":"success"}"#), ("ADD_USER", r#"{"op":"add-user","acct":"x"}"#)] {
        let e = told(name, &format!("\"x\",\"pid\":1,\"msg\":{},\"PID\":{},\"PID\":{{\"START_TIME\":\"1.0\"}}", msg, place));
        assert_eq!((&e["EVENT"]["EventID"], &e["EVENT"]["Container"]["Id"], &e["EVENT"]["Process"]["ProcessId"]), (&Value::from(178), &Value::from(id.clone()), &Value::from(900021)), "{}", name);
    }
    // names that Laurel uses: the text comes first, and neither the container nor the user of the text is believed
    for (rest, of, user) in [(format!("\"PID\":7,\"UID\":\"root\",\"PID\":{},\"UID\":\"www-data\"", place), Some(&id), None),
                             (format!("\"PID\":7,\"pid\":5,\"PID\":{{\"EVENT_ID\":\"1.0:1\"}},\"PID\":{}", place), None, None),
                             (format!("\"pid\":5,\"PID\":{{\"EVENT_ID\":\"1.0:1\"}},\"PID\":{},\"UID\":\"www-data\"", place), None, Some("www-data"))] {
        let e = told("USER", &format!("\"x\",{}", rest));
        assert_eq!((e["EVENT"]["EventID"].as_i64(), e["EVENT"]["Container"]["Id"].as_str(), e["EVENT"]["Process"]["User"].as_str()), (Some(178), of.map(|i| &i[..]), user), "{}", rest);
    }
    // each field once: what it says is judged as before
    assert_eq!(told("USER_LOGIN", r#"{"op":"login","acct":"root","res":"success"},"PID":{"EVENT_ID":"100.000:1"}"#)["EVENT"]["EventID"], 132);
    // no word of the text makes it another kind of record
    for (name, rest) in [("USER", r#""x","syscall":1,"pid":1,"msg":"auditd-modular-integrity ALERT rules changed""#), ("USER_LOGIN", r#""x","syscall":"(null)","msg":{"op":"login","acct":"root","res":"success"}"#)] {
        assert_eq!(told(name, rest)["EVENT"]["EventID"], 178, "{}", rest);
    }
}

/// Logins, accounts, services and crashes have no system call: their record says itself which process it is about.
#[test]
fn the_container_of_a_record_without_a_system_call() {
    let (id, mut en) = ("ab".repeat(32), Enricher::new(1000, 64, 0.0));
    let mut told = |name: &str, place: &str| {
        let record = format!("{{\"pid\":900031,\"uid\":0,\"msg\":{{\"op\":\"x\",\"acct\":\"root\",\"res\":\"success\"}},\"PID\":{{\"EVENT_ID\":\"100.000:1\"{}}}}}", place);
        // Laurel writes the records of the kernel as lists (is_multipart(), linux-audit-parser, src/message_type.rs)
        let record = if name == "ANOM_ABEND" { format!("[{}]", record.replace("\"msg\":{", "\"exe\":\"/x\",\"sig\":11,\"x\":{")) } else { record };
        let ln = format!("{{\"ID\":\"101.000:2\",\"{}\":{}}}", name, record);
        serde_json::from_slice::<Value>(&fast_line(&mut en, ln.as_bytes())).unwrap()["EVENT"].clone()
    };
    for name in ["USER_LOGIN", "ADD_USER", "SERVICE_STOP", "ANOM_ABEND"] {
        assert_eq!(told(name, &format!(",\"container\":{{\"id\":\"{}\"}}", id))["Container"], serde_json::json!({"Id": id}), "{}", name);
        assert!(told(name, "").get("Container").is_none(), "{}", name);
    }
}

/// The packages of the host say nothing about the programs of a container.
#[test]
fn programs_of_containers_and_packages_of_the_host() {
    let id = "ab".repeat(32);
    let mut en = Enricher::new(1000, 64, 0.0);
    // the last one: a user of the host has called a scope of his own like a container (systemd-run --user --scope --unit=ID)
    for (pid, of) in [(900041, serde_json::json!({"EVENT_ID": "100.000:1", "container": {"id": id}})), (900042, serde_json::json!({"EVENT_ID": "100.000:1"})),
                      (900043, serde_json::json!({"EVENT_ID": "100.000:1", "container": {"id": id}, "systemd_service": ["user@1000"]}))] {
        let host = pid != 900041;
        let start = serde_json::json!({"ID": "100.000:1", "SYSCALL": {"arch": 0xc000003eu32, "syscall": 59, "success": "yes", "exit": 0, "ppid": 1, "pid": pid, "uid": 0, "ses": 4294967295u32,
            "comm": "nmap", "exe": "/tmp/nmap", "key": "tactic_execution_exec", "PID": of, "ARCH": "x86_64", "SYSCALL": "execve"},
            "EXECVE": {"argc": 2, "ARGV": ["/tmp/nmap", "-sS"]}, "NODE": "n"});
        let v: Value = serde_json::from_slice(&fast_line(&mut en, start.to_string().as_bytes())).unwrap();
        let dets = v["EVENT"]["DET"].as_array().unwrap().iter().filter_map(|d| d.as_str()).collect::<Vec<_>>();
        assert!(dets.contains(&"DET-118") && dets.contains(&"DET-129") == host, "{:?}", dets);
        let c = v["EVENT"].get("Container").cloned();
        assert_eq!(c, [(900041, serde_json::json!({"Id": id})), (900043, serde_json::json!({"Id": id, "OwnerId": 1000}))].into_iter().find(|x| x.0 == pid).map(|x| x.1));
        let ln = format!("{{\"ID\":\"101.000:2\",\"USER\":{{\"pid\":1,\"msg\":\"auditd-modular-flowwatch LARGE_UPLOAD pid={} uid=0 bytes=60000000 addr=192.0.2.7\"}}}}", pid);
        let e = serde_json::from_slice::<Value>(&fast_line(&mut en, ln.as_bytes())).unwrap()["EVENT"].clone();
        let want = if host { serde_json::json!({"Path": "/tmp/nmap", "Kind": "file", "Packaged": false}) } else { serde_json::json!({"Path": "/tmp/nmap", "Kind": "file"}) };
        assert_eq!(e["Program"], want, "{}", e);
    }
}
