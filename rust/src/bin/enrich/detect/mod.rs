//! Detections that need more than one event, or more than the rule key: the enricher adds them to the EVENT object of
//! the event that completes them (docs/event-ids.md, "After step 2: correlated detections").
//!
//! Both paths (fast.rs, reference.rs) end here with the same event, so a line gets the same result whichever path it
//! took. Nothing here runs while the old log is replayed at the first start. Limits: every table has a fixed number of
//! entries (window.rs), so memory stays below about 40 MB whatever the input.

mod agent;
mod auth;
mod cluster;
mod collect;
mod container;
mod discovery;
mod dns;
mod exec;
mod files;
mod flow;
mod netscan;
mod service;
mod stealth;
mod window;

use serde_json::{Map, Value};
use crate::file_drop::DROP_KEY;
use crate::history::{watcher_event, HISTORY_ID};
use auditd_modular::package::Packages;
use auditd_modular::program::{ran, Ran};
use auditd_modular::{laurel_encode, laurel_text};
use crate::argv_cache::MARK;
use crate::container::Of;
use crate::json::{js_val, py_int};
use crate::procfs::event_time;
pub(crate) use container::TAG as CONTAINERS;

pub(crate) const MINING_DET: &str = "DET-098";
/// Ports of the stratum protocol that mining pools publish (roadmap; DET-098)
const STRATUM_PORTS: &[i64] = &[3333, 4444, 5555, 14444];

/// One detection to add to an event, with the objects that explain it.
#[derive(Debug)]
pub(crate) struct Finding {
    pub(crate) det: &'static str,
    pub(crate) objects: Vec<(&'static str, Map<String, Value>)>,
    /// The techniques of this one, when the detection covers several (DET-118 to DET-120); None: those of the table
    pub(crate) techniques: Option<Vec<&'static str>>,
}

impl Finding {
    pub(crate) fn new(det: &'static str) -> Finding {
        Finding { det, objects: Vec::new(), techniques: None }
    }
    /// Only the objects: a fact, no detection.
    fn fact() -> Finding {
        Finding::new("")
    }
    pub(crate) fn mitre(mut self, m: &'static [&'static str]) -> Finding {
        self.techniques = Some(m.to_vec());
        self
    }
    pub(crate) fn with(mut self, name: &'static str, o: Map<String, Value>) -> Finding {
        self.objects.push((name, o));
        self
    }
}

/// EVENT.Burst: what was counted, how often, in how many seconds.
fn burst(kind: &str, n: usize, win: f64) -> Map<String, Value> {
    let mut b = Map::new();
    b.insert("Type".into(), Value::from(kind));
    b.insert("Count".into(), Value::from(n));
    b.insert("WindowSeconds".into(), Value::from(win as i64));
    b
}

pub(crate) struct Detector {
    execs: exec::Execs,
    files: files::Files,
    auth: auth::Auth,
    dns: dns::Dns,
    net: netscan::NetScan,
    packages: Packages,
    /// history file -> the last process that changed it (DET-060), for the watcher's record of what was lost
    history: window::Recent<String, Map<String, Value>>,
}

/// The watcher tells a change of a history file some seconds after it
const HISTORY_SECONDS: f64 = 10.0;

/// The fields that event() reads of a program start (EventID 1), and of a file that was created in a temporary directory or
/// renamed (EventIDs 11, 29 and 100): the fast path decodes no others, so a detection that needs one more adds it here.
pub(crate) const EXEC_FIELDS: &[&str] = &[
    "ID", "SYSCALL.success", "SYSCALL.pid", "SYSCALL.ppid", "SYSCALL.uid", "SYSCALL.auid", "SYSCALL.ses", "SYSCALL.exe", "SYSCALL.LABELS",
    "SYSCALL.SPAWNED_BY.pid", "SYSCALL.SPAWNED_BY.exe", "SYSCALL.PID.container", "SYSCALL.PID.systemd_service", "EXECVE.argc", "EXECVE.ARGV", "EXECVE.ENV.SSH_AUTH_SOCK", "CWD.cwd",
    // what comes to an interpreter beside its script (environ.rs)
    "EXECVE.ENV", "PATH.name",
];
pub(crate) const FILE_FIELDS: &[&str] = &["ID", "SYSCALL.success", "SYSCALL.key", "SYSCALL.exe", "SYSCALL.pid", "SYSCALL.ses", "SYSCALL.PID.container",
                                              "SYSCALL.PID.systemd_service", "PATH.nametype", "PATH.name", "CWD.cwd"];
/// The same for a connection (EventID 3): of one that a rule drops no others are decoded (connection.rs).
pub(crate) const CONNECT_FIELDS: &[&str] = &["ID", "EVENT.Network", "SYSCALL.pid", "SYSCALL.ppid", "SYSCALL.uid", "SYSCALL.comm", "SYSCALL.exe", "SYSCALL.PID.ARGV", "SYSCALL.PID.container",
                                                 "SYSCALL.PID.systemd_service"];

/// The rule keys of the files that discovery reads and of decoys (modules 32, 33, 41)
pub(crate) const DISCOVERY_KEYS: &str = "tactic_discovery_";
const UNPACKAGED_DET: &str = "DET-129";
/// A program that read the list of processes (enumwatch)
const PROCESS_LIST: &str = "auditd-modular-enumwatch PROCESS_LIST ";

/// What a program learned about the host (enumwatch, what.rs) -> the technique
const LEARNED: &[(&str, &[&str])] = &[
    ("processes", &["T1057"]), ("connections", &["T1049"]), ("neighbours", &["T1018"]), ("modules", &["T1652"]), ("hardware", &["T1082", "T1497.001"]),
    ("software", &["T1518"]), ("logs", &["T1654"]), ("logins", &["T1033"]), ("schedule", &["T1007"]), ("tree", &["T1083"]), ("network", &["T1016"]),
    ("mounts", &["T1680"]), ("system", &["T1082"]), ("users", &["T1087.001"]), ("groups", &["T1069.001"]),
];

/// The value of `name=` in a watcher's record: a quoted value, hex text, or a plain word.
fn record_field(msg: &str, name: &str) -> Option<String> {
    let v = msg.split(' ').find_map(|w| w.strip_prefix(name)?.strip_prefix('='))?;
    if let Some(q) = v.strip_prefix('"') {
        return Some(q.trim_end_matches('"').to_string());
    }
    let hex = v.len() % 2 == 0 && !v.is_empty() && v.bytes().all(|b| b.is_ascii_hexdigit());
    Some(match (hex, matches!(name, "comm" | "exe" | "cmdline")) {
        (true, true) => String::from_utf8_lossy(&(0..v.len()).step_by(2).filter_map(|i| u8::from_str_radix(&v[i..i + 2], 16).ok()).collect::<Vec<_>>()).into_owned(),
        _ => v.to_string(),
    })
}

/// EVENT.Program: what runs, how it was started, whether an installed package has it. None: that is not known.
fn program_object(r: &Ran, packages: &mut Packages) -> Option<Map<String, Value>> {
    let packaged = packages.ran(r)?;
    let mut o = Map::new();
    o.insert("Path".into(), Value::from(laurel_encode(r.path.as_bytes())));
    o.insert("Kind".into(), Value::from(r.kind));
    o.insert("Packaged".into(), Value::from(packaged));
    // the script is not all: code comes beside it, or only the script is of a package and not its interpreter
    if packages.loads(r) || r.kind == "script" && packages.has(&r.exe) == Some(false) && packages.itself(r) {
        o.insert("Preload".into(), Value::from(true));
    }
    Some(o)
}

pub(crate) fn user_text(ev: &Map<String, Value>) -> Option<&str> {
    let m = ev.get("USER")?.get("msg")?;
    m.as_str().or_else(|| m.get("text").and_then(|t| t.as_str()))
}

impl Detector {
    pub(crate) fn new() -> Detector {
        Detector { execs: exec::Execs::new(), files: files::Files::new(), auth: auth::Auth::new(), dns: dns::Dns::new(),
                   net: netscan::NetScan::new(), packages: Packages::new(), history: window::Recent::new(256, HISTORY_SECONDS) }
    }

    /// The EventIDs event() looks at: the fast path parses these lines.
    pub(crate) fn wants(eid: i64) -> bool {
        matches!(eid, 1 | 3 | 4 | 10 | 11 | 22 | 29 | 100 | 106 | 131 | 132 | 135 | 153 | 154 | HISTORY_ID | flow::FLOW_ID | flow::UPLOAD_ID | collect::FIRST_ID..=collect::LAST_ID | stealth::FIRST_ID..=stealth::LAST_ID)
    }

    /// One delete (EventID 26): counted on the raw line in the fast path, a delete-heavy load is not parsed.
    pub(crate) fn delete(&mut self, pid: i64, ses: Option<i64>, id: &str) -> Option<Finding> {
        self.files.delete(pid, ses, event_time(id))
    }

    /// The detections that this event completes. `ev` has its EVENT object.
    pub(crate) fn event(&mut self, eid: i64, ev: &Map<String, Value>, id: &str) -> Vec<Finding> {
        let t = event_time(id);
        let mut out = self.look(eid, ev, id, t);
        if let Some(f) = self.unpackaged(eid, ev, &out, t) {
            out.push(f);
        }
        out
    }

    /// What the process of an event runs: from its exec event, else from the event itself.
    fn runs(&self, ev: &Map<String, Value>, t: f64) -> Option<Ran> {
        let sc = ev.get("SYSCALL")?;
        let exe = laurel_text(sc.get("exe")?.as_str()?);
        // the same pid may run another program since (an exec before the enricher started)
        if let Some(r) = sc.get("pid").and_then(py_int).and_then(|p| self.execs.ran(p, t)).filter(|r| r.exe == exe) {
            return Some(r.clone());
        }
        let argv: Vec<String> = sc.get("PID").and_then(|p| p.get("ARGV")).and_then(|a| a.as_array()).map(|a| {
            a.iter().filter_map(|x| x.as_str()).map(laurel_text).collect()
        }).unwrap_or_default();
        Some(match argv.iter().position(|a| a.starts_with(MARK)) {
            // without a command line an interpreter says nothing about its script
            _ if argv.is_empty() => Ran { path: exe.clone(), exe, kind: "file", ..Ran::default() },
            Some(n) => exec::ran_as_far(&exe, &argv, n, None, ""),
            None => ran(&exe, &argv, None, ""),
        })
    }

    /// DET-129: one of the behaviours of discovery by a program that no installed package has.
    fn unpackaged(&mut self, eid: i64, ev: &Map<String, Value>, found: &[Finding], t: f64) -> Option<Finding> {
        let has = |d: &[&str]| found.iter().any(|f| d.contains(&f.det));
        let r = match eid {
            1 if has(&["DET-118"]) => {
                let r = self.runs(ev, t)?;
                // command-line tools of clouds and clusters are installed there by hand
                if r.path.starts_with("/usr/local/") || r.path.starts_with("/opt/") {
                    return None;
                }
                r
            }
            3 if has(&[netscan::SCAN_DET, netscan::DIRECTORY_DET]) => self.runs(ev, t)?,
            11 | 106 if ev.get("SYSCALL")?.get("key")?.as_str()?.starts_with(DISCOVERY_KEYS) => self.runs(ev, t)?,
            153 | 154 => self.recorded(user_text(ev)?, t)?,
            _ => return None,
        };
        if self.in_container(ev, t) || self.packages.ran(&r)? {
            return None;
        }
        Some(Finding::new(UNPACKAGED_DET).with("Program", program_object(&r, &mut self.packages)?))
    }

    /// DET-130, DET-131: what a program of no package, or a shell itself, learned about the host, whatever it is called.
    fn learned(&self, ev: &Map<String, Value>, t: f64) -> Option<Finding> {
        let m = user_text(ev)?;
        let what = record_field(m, "what")?;
        let known: Vec<_> = what.split(',').filter_map(|w| LEARNED.iter().find(|l| l.0 == w)).collect();
        let mitre: &[&[&'static str]] = &known.iter().map(|l| l.1).collect::<Vec<_>>();
        let survey = m.contains(" HOST_SURVEY ");
        let mut o = Map::new();
        o.insert("Information".into(), Value::from(known.iter().map(|l| l.0).collect::<Vec<_>>()));
        let mut f = Finding::new(if survey { "DET-131" } else { "DET-130" }).with("Discovery", o);
        f.techniques = Some(mitre.concat());
        if let Some(p) = self.process(m, t) {
            f.objects.push(("Process", p));
        }
        Some(f)
    }

    /// EVENT.Process of a record of the list watcher: the exec event of that process names its program also when the
    /// process was gone before the watcher looked.
    fn lister(&self, ev: &Map<String, Value>, t: f64) -> Option<Finding> {
        let m = user_text(ev).filter(|m| m.starts_with(PROCESS_LIST))?;
        Some(Finding::new("DET-128").with("Process", self.process(m, t)?))
    }

    fn process(&self, m: &str, t: f64) -> Option<Map<String, Value>> {
        self.exec_of(record_field(m, "pid")?.parse().ok()?, t)
    }

    /// EVENT.Process of who sent a record, whatever the record says of itself: the process that the kernel names (the caller has it from there).
    pub(crate) fn sender(&self, pid: i64, id: &str) -> Map<String, Value> {
        self.exec_of(pid, event_time(id)).unwrap_or_else(|| Map::from_iter([("ProcessId".into(), Value::from(pid))]))
    }

    fn exec_of(&self, pid: i64, t: f64) -> Option<Map<String, Value>> {
        let r = self.execs.ran(pid, t)?;
        let mut o = Map::new();
        o.insert("ProcessId".into(), Value::from(pid));
        o.insert("ProcessGuid".into(), Value::from(r.id.clone()));
        o.insert("Image".into(), Value::from(laurel_encode(r.exe.as_bytes())));
        o.insert("CommandLine".into(), Value::from(laurel_encode(r.cmd.as_bytes())));
        Some(o)
    }

    /// DET-135 to DET-150: data gathered on this host. The program is a fact beside it, as in moved().
    fn collected(&mut self, ev: &Map<String, Value>, t: f64) -> Option<Finding> {
        let m = user_text(ev)?;
        let mut f = collect::collect(m)?;
        if let Some(p) = self.process(m, t).or_else(|| flow::process(m)) {
            f = f.with("Process", p);
        }
        if let Some(o) = self.program(ev, m, t) {
            f = f.with("Program", o);
        }
        Some(f)
    }

    /// DET-156 to DET-175: what is done to stay unseen. The program is in the record; its exec event has the command line.
    fn hidden(&mut self, ev: &Map<String, Value>, t: f64) -> Vec<Finding> {
        let Some(m) = user_text(ev) else { return vec![] };
        let mut out = stealth::stealth(m);
        if let Some(f) = out.first_mut() {
            if let Some(p) = self.process(m, t).or_else(|| flow::process(m)) {
                f.objects.push(("Process", p));
            }
        }
        out
    }

    /// DET-183 to DET-202: what happens in containers, and what their engines were asked for. No package of the host has the programs of containers: whether
    /// one came with the image is in the record.
    fn contained(&self, m: &str, t: f64) -> Vec<Finding> {
        let mut out = container::findings(m);
        if let (Some(f), Some(p)) = (out.first_mut(), self.process(m, t).or_else(|| flow::process(m))) {
            f.objects.push(("Process", p));
        }
        out
    }

    /// The container of the process that a watcher's record names.
    pub(crate) fn container(&self, ev: &Map<String, Value>, id: &str) -> Option<Of> {
        let m = user_text(ev).filter(|m| m.starts_with("auditd-modular-"))?;
        self.inside(record_field(m, "pid")?.parse().ok()?, id)
    }

    /// The container of a process at the time of an event: from its exec event, else as long as it lives. A step that makes an image has an ID that Laurel does
    /// not take for one.
    pub(crate) fn inside(&self, pid: i64, id: &str) -> Option<Of> {
        self.inside_at(pid, event_time(id))
    }

    fn inside_at(&self, pid: i64, t: f64) -> Option<Of> {
        self.execs.inside(pid, t).ok().flatten().cloned().or_else(|| crate::container::of_process(pid))
    }

    /// Did a process in a container do it? The packages of this host say nothing about the programs there. In his own part of the tree a user of the host can call
    /// any group like a container, and would be without DET-129 and DET-181: nothing there counts as one, so his real containers are judged as the host is.
    fn in_container(&self, ev: &Map<String, Value>, t: f64) -> bool {
        match ev.get("SYSCALL").and_then(|s| s.as_object()) {
            Some(s) => crate::container::of(s),
            None => user_text(ev).and_then(|m| record_field(m, "pid")?.parse().ok()).and_then(|p| self.inside_at(p, t)),
        }.map_or(false, |of| of.owner.is_none())
    }

    /// DET-181: a program of no package that asks to be traced.
    fn traced(&mut self, ev: &Map<String, Value>, t: f64) -> Option<Finding> {
        let r = if stealth::traces_itself(ev) { self.runs(ev, t)? } else { return None };
        if self.in_container(ev, t) || self.packages.ran(&r)? {
            return None;
        }
        Some(Finding::new(stealth::TRACED_DET).with("Program", program_object(&r, &mut self.packages)?))
    }

    /// DET-132 to DET-134: bytes that left the host. An alert also says whether a package has the program, a fact beside it.
    fn moved(&mut self, eid: i64, ev: &Map<String, Value>, t: f64) -> Option<Finding> {
        let m = user_text(ev)?;
        let mut f = flow::flow(m)?;
        if let Some(p) = self.process(m, t).or_else(|| flow::process(m)) {
            f = f.with("Process", p);
        }
        if eid == flow::UPLOAD_ID {
            if let Some(o) = self.program(ev, m, t) {
                f = f.with("Program", o);
            }
        }
        Some(f)
    }

    /// EVENT.Program of the process that a watcher's record names: of one in a container only what it runs.
    fn program(&mut self, ev: &Map<String, Value>, m: &str, t: f64) -> Option<Map<String, Value>> {
        let r = self.recorded(m, t)?;
        if self.in_container(ev, t) {
            return Some(Map::from_iter([("Path".into(), Value::from(laurel_encode(r.path.as_bytes()))), ("Kind".into(), Value::from(r.kind))]));
        }
        program_object(&r, &mut self.packages)
    }

    /// What the process named in a watcher's record runs: from its exec event, else from the record.
    fn recorded(&self, m: &str, t: f64) -> Option<Ran> {
        let pid: i64 = record_field(m, "pid")?.parse().ok()?;
        if let Some(r) = self.execs.ran(pid, t) {
            return Some(r.clone());
        }
        let exe = record_field(m, "exe").filter(|e| !e.is_empty())?;
        let cmd = record_field(m, "cmdline").unwrap_or_default();
        Some(ran(&exe, &cmd.split(' ').map(String::from).collect::<Vec<_>>(), None, ""))
    }

    /// How the program of a process was started: "file", "script", "inline" or "stdin" (program.rs).
    pub(crate) fn kind(&self, pid: i64, t: f64) -> Option<&'static str> {
        self.execs.ran(pid, t).map(|r| r.kind)
    }

    /// A history file was changed by the process of this event.
    pub(crate) fn history_file(&mut self, ev: &Map<String, Value>, found: &Map<String, Value>, id: &str) {
        let (Some(sc), Some(file)) = (ev.get("SYSCALL"), found.get("File").and_then(|f| f.as_str())) else { return };
        let t = event_time(id);
        let mut o = Map::new();
        for (k, n) in [("ProcessId", "pid"), ("Image", "exe"), ("User", "UID"), ("LoginUser", "AUID"), ("Session", "ses")] {
            if let Some(v) = sc.get(n) {
                o.insert(k.into(), v.clone());
            }
        }
        if let Some(r) = sc.get("pid").and_then(py_int).and_then(|p| self.execs.ran(p, t)) {
            o.insert("CommandLine".into(), Value::from(laurel_encode(r.cmd.as_bytes())));
        }
        o.insert("Action".into(), found.get("Action").cloned().unwrap_or(Value::Null));
        o.insert("Event".into(), Value::from(id));
        // a shell that ends right after it does not hide who changed the file before
        if found.get("Action").and_then(|a| a.as_str()) == Some("Saved") && self.history.get(file, t).is_some() {
            return;
        }
        self.history.put(file.to_string(), t, o);
    }

    /// EventID 155: what a shell did with its history, or what a history file lost and which process had changed it.
    fn history(&mut self, ev: &Map<String, Value>, t: f64) -> Option<Finding> {
        let (det, o) = watcher_event(user_text(ev)?)?;
        let by = o.get("File").and_then(|f| f.as_str()).filter(|_| !o.contains_key("ProcessId")).and_then(|f| self.history.take(f, t));
        let mut f = Finding::new(det).with("History", o);
        if let Some(b) = by {
            f = f.with("ChangedBy", b);
        }
        Some(f)
    }

    fn look(&mut self, eid: i64, ev: &Map<String, Value>, id: &str, t: f64) -> Vec<Finding> {
        if let Some(m) = user_text(ev).filter(|m| m.starts_with(container::TAG)) {
            let asked = cluster::findings(m);
            return if asked.is_empty() { self.contained(m, t) } else { asked };
        }
        let sc = |k: &str| ev.get("SYSCALL").and_then(|s| s.get(k));
        let ses = sc("ses").and_then(py_int).and_then(session);
        match eid {
            1 => self.execs.event(ev, id, t),
            3 => {
                let mut out = self.net.event(ev, t);
                out.extend(stratum(ev));
                out.extend(ssh_port(ev));
                out.extend(self.execs.connected(ev, id, t));
                out
            }
            153 => self.lister(ev, t).into_iter().collect(),
            154 => self.learned(ev, t).into_iter().collect(),
            collect::FIRST_ID..=collect::LAST_ID => self.collected(ev, t).into_iter().collect(),
            stealth::FIRST_ID..=stealth::LAST_ID => self.hidden(ev, t),
            10 => self.traced(ev, t).into_iter().collect(),
            131 => stealth::crashed(ev).into_iter().collect(),
            flow::FLOW_ID | flow::UPLOAD_ID => self.moved(eid, ev, t).into_iter().collect(),
            HISTORY_ID => self.history(ev, t).into_iter().collect(),
            22 => self.dns.event(ev, t),
            4 | 135 => service::stopped(ev).into_iter().collect(),
            26 => sc("pid").and_then(py_int).and_then(|p| self.files.delete(p, ses, t)).into_iter().collect(),
            132 => self.auth.event(ev, t).into_iter().chain(auth::default_account(ev)).collect(),
            11 | 29 | 100 => {
                let mut out = Vec::new();
                if eid == 100 {
                    if sc("success").and_then(|s| s.as_str()) != Some("yes") {
                        return out;
                    }
                    out.extend(sc("pid").and_then(py_int).and_then(|p| self.files.rename(ev, p, ses, t)));
                    self.execs.file_renamed(ev, t);
                } else if sc("key").and_then(|k| k.as_str()) != Some(DROP_KEY) {
                    return out;
                } else {
                    self.execs.file_created(ev, id, t);
                }
                let exe = sc("exe").and_then(|e| e.as_str()).map(laurel_text).unwrap_or_default();
                let (inside, packages) = (self.in_container(ev, t), &mut self.packages);
                if files::created(ev).map_or(false, |p| files::hidden(&p, &exe, |e| !inside && packages.has(e) == Some(true))) {
                    out.push(Finding::new(files::HIDDEN_DET));
                }
                out
            }
            _ => Vec::new(),
        }
    }
}

/// The event as the fast path gives it to event(): every test of a detection takes this way, so one that reads a field that is
/// not in the list fails.
#[cfg(test)]
pub(crate) fn picked(ev: &Value, fields: &[&str]) -> Map<String, Value> {
    use auditd_modular::pick::{pick, Pick};
    pick(ev.to_string().as_bytes(), &Pick::new(fields), |_| true).unwrap()
}

/// A login session number; services have none (4294967295).
pub(crate) fn session(n: i64) -> Option<i64> {
    Some(n).filter(|n| *n >= 0 && *n != u32::MAX as i64)
}

/// Address and port of an outbound connection to another host.
fn outbound(ev: &Map<String, Value>) -> Option<(&str, i64)> {
    let n = ev.get("EVENT")?.get("Network")?;
    let port = n.get("DestinationPort").and_then(py_int)?;
    let ip = n.get("DestinationIp")?.as_str()?;
    let a = ip.strip_prefix("::ffff:").unwrap_or(ip);
    if n.get("Direction").and_then(|d| d.as_str()) != Some("outbound") || a.starts_with("127.") || a == "::1" || a == "0.0.0.0" || a == "::" {
        return None;
    }
    Some((ip, port))
}

/// DET-112: a connection to the port of SSH (22, IANA), by any program. A server at another port is found only by the start of
/// `ssh` itself (exec.rs).
fn ssh_port(ev: &Map<String, Value>) -> Option<Finding> {
    let (ip, _) = outbound(ev).filter(|x| x.1 == 22)?;
    let mut o = Map::new();
    o.insert("Destination".into(), Value::from(laurel_encode(ip.as_bytes())));
    o.insert("By".into(), Value::from("port"));
    Some(Finding::new("DET-112").with("Ssh", o))
}

/// A connection to a stratum port of another host.
fn stratum(ev: &Map<String, Value>) -> Option<Finding> {
    let (_, port) = outbound(ev).filter(|x| STRATUM_PORTS.contains(&x.1))?;
    let mut m = Map::new();
    m.insert("Indicator".into(), Value::from("StratumPort"));
    m.insert("Value".into(), Value::from(port));
    Some(Finding::new(MINING_DET).with("Mining", m))
}

/// Adds findings to the EVENT object: DET, MITRE (a technique's parent is left out once one of its sub-techniques is
/// there, as in tables.rs) and the objects. An object of that name already there stays.
pub(crate) fn add(ev: &mut Map<String, Value>, found: Vec<Finding>, mitre_of: impl Fn(&str) -> Vec<String>) {
    let Some(evo) = ev.get_mut("EVENT").and_then(|e| e.as_object_mut()) else { return };
    let list = |evo: &Map<String, Value>, k: &str| -> Vec<String> {
        evo.get(k).and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
    };
    let (mut dets, mut mitre) = (list(evo, "DET"), list(evo, "MITRE"));
    for f in &found {
        if !f.det.is_empty() && !dets.iter().any(|d| d == f.det) {
            dets.push(f.det.to_string());
        }
        for m in f.techniques.as_ref().map_or_else(|| mitre_of(f.det), |m| m.iter().map(|x| x.to_string()).collect()) {
            if !mitre.contains(&m) {
                mitre.push(m);
            }
        }
    }
    let all = mitre.clone();
    mitre.retain(|m| !all.iter().any(|x| x.strip_prefix(m.as_str()).map_or(false, |r| r.starts_with('.'))));
    if !dets.is_empty() {
        evo.insert("DET".into(), Value::from(dets));
    }
    if !mitre.is_empty() {
        evo.insert("MITRE".into(), Value::from(mitre));
    }
    for f in found {
        for (k, o) in f.objects {
            if !evo.contains_key(k) {
                evo.insert(k.into(), Value::Object(o));
            }
        }
    }
}

/// The event written as a line.
pub(crate) fn line(ev: Map<String, Value>) -> Vec<u8> {
    let mut o = Vec::new();
    js_val(&mut o, &Value::Object(ev));
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn findings_are_added_once() {
        let mut ev = json!({"ID": "1.0:1", "EVENT": {"EventID": 1, "DET": ["DET-001"], "MITRE": ["T1059"]}}).as_object().unwrap().clone();
        let f = |d| Finding::new(d).with("Burst", burst("x", 3, 10.0));
        add(&mut ev, vec![f("DET-097"), f("DET-097"), f("DET-001")], |d| if d == "DET-097" { vec!["T1059.004".into()] } else { vec!["T1059".into()] });
        assert_eq!(ev["EVENT"], json!({"EventID": 1, "DET": ["DET-001", "DET-097"], "MITRE": ["T1059.004"],
                                       "Burst": {"Type": "x", "Count": 3, "WindowSeconds": 10}}));
    }

    #[test]
    fn exact_techniques_replace_the_table() {
        let mut ev = json!({"EVENT": {"EventID": 1, "DET": ["DET-001"], "MITRE": ["T1059"]}}).as_object().unwrap().clone();
        add(&mut ev, vec![Finding::new("DET-118").mitre(&["T1082"])], |_| vec!["T9999".into()]);
        assert_eq!(ev["EVENT"]["MITRE"], json!(["T1059", "T1082"]));
    }

    #[test]
    fn record_fields() {
        let m = "auditd-modular-enumwatch PROCESS_LIST pid=42 uid=0 comm=\"x\" exe=\"/tmp/x\" cmdline=2F746D702F78202D61";
        assert_eq!(record_field(m, "pid").as_deref(), Some("42"));
        assert_eq!(record_field(m, "exe").as_deref(), Some("/tmp/x"));
        assert_eq!(record_field(m, "cmdline").as_deref(), Some("/tmp/x -a"));
        assert_eq!(record_field(m, "ppid"), None);
    }

    /// Of a long command line some arguments are left out: what stands behind them is not taken for the script.
    #[test]
    fn a_script_in_the_middle_of_a_long_line() {
        let mark = format!("{} >>>", MARK);
        let left_out = format!("{}: args=9, bytes=9000 >>>", MARK);
        // the arguments in front, the kind and the path; a directory of the system, where a host without dpkg has packaged files only
        for (exe, front, kind, path) in [
            ("/usr/bin/python3.14", &["python3", "-B"][..], "script", &mark[..]), ("/usr/bin/python3.14", &["python3", "-B", "/srv/a.py"], "script", "/srv/a.py"),
            ("/usr/bin/bash", &["bash", "-e"], "script", &mark), ("/usr/bin/bash", &["bash", "-e", "-o"], "script", &mark), ("/usr/bin/bash", &["bash", "--"], "script", &mark),
            ("/usr/bin/bash", &["bash", "--rcfile"], "script", &mark), ("/usr/bin/bash", &["bash", "-ec", "id"], "file", "/usr/bin/bash"), ("/usr/bin/bash", &["bash", "-s"], "file", "/usr/bin/bash"),
            ("/usr/bin/python3.14", &["python3", "-c", "x"], "inline", "/usr/bin/python3.14"), ("/usr/bin/ls", &["ls", "-l"], "file", "/usr/bin/ls"),
        ] {
            let list = |x: Value| Value::from(front.iter().map(|a| json!(a)).chain([x, json!("/usr/bin/lsb_release")]).collect::<Vec<_>>());
            let event = |argv: Option<Value>| {
                let mut e = json!({"SYSCALL": {"pid": 77, "exe": exe, "key": "tactic_discovery_policy", "PID": {}}});
                argv.map(|a| e["SYSCALL"]["PID"]["ARGV"] = a);
                e.as_object().unwrap().clone()
            };
            let ran = |d: &mut Detector, e: &Map<String, Value>| {
                let r = d.runs(e, 11.0).unwrap();
                let told = d.event(106, e, "11.0:2").first().map(|f| f.objects[0].1["Path"].as_str().unwrap().to_string());
                assert!(kind != "script" || told.as_deref() == Some(path), "{:?}: {:?}", front, told);
                (r.path, r.kind)
            };
            // a process whose start is not known
            assert_eq!(ran(&mut Detector::new(), &event(Some(list(json!(left_out))))), (path.to_string(), kind), "{:?}", front);
            // its start is known: Laurel says how many it left out, or it left out the last ones
            for execve in [json!({"argc": 20, "ARGV": list(json!({"skipped_args": 9, "skipped_bytes": 9000}))}), json!({"argc": 20, "ARGV": front})] {
                let mut d = Detector::new();
                d.event(1, &picked(&json!({"SYSCALL": {"success": "yes", "pid": 77, "ppid": 70, "uid": 0, "ses": 1, "exe": exe}, "EXECVE": execve, "CWD": {"cwd": "/usr/bin"}}), EXEC_FIELDS), "10.0:1");
                assert_eq!(ran(&mut d, &event(None)), (path.to_string(), kind), "{:?} {}", front, execve);
            }
        }
    }

    #[test]
    fn unpackaged_programs() {
        let mut d = Detector::new();
        let exec = |exe: &str, argv: Value| picked(&json!({"SYSCALL": {"success": "yes", "pid": 77, "ppid": 70, "uid": 0, "ses": 1, "exe": exe},
                                                           "EXECVE": {"ARGV": argv}, "CWD": {"cwd": "/root"}}), EXEC_FIELDS);
        d.event(1, &exec("/usr/bin/python3.14", json!(["python3", "scan.py"])), "10.0:1");
        let ev = json!({"SYSCALL": {"pid": 77, "exe": "/usr/bin/python3.14", "key": "tactic_discovery_policy"}});
        let r = d.runs(ev.as_object().unwrap(), 11.0).unwrap();
        assert_eq!((r.path.as_str(), r.kind, r.id.as_str()), ("/root/scan.py", "script", "10.0:1"));
        // the script, not a file of a package that is the value of an option; one of a package behind such a value; and other code beside one
        let python = installed("/usr/bin/python3");
        let (python, perl, node) = (python.as_str(), "/usr/bin/perl", "/usr/bin/node");
        for (exe, argv, path, preload) in [
            (python, json!(["python3", "-X", "/usr/bin/dpkg", "scan.py"]), Some("/root/scan.py"), false), (perl, json!(["perl", "-I", "/usr/bin/dpkg", "a.pl"]), Some("/root/a.pl"), true),
            (node, json!(["node", "--title", "/usr/bin/dpkg", "a.js"]), Some("/root/a.js"), false), ("/usr/bin/bash", json!(["bash", "-eo", "/usr/bin/dpkg", "a.sh"]), Some("/root/a.sh"), false),
            (perl, json!(["perl", "-S", "dpkg"]), Some(".../dpkg"), false), (python, json!(["python3", "-W", "ignore", "/usr/bin/dpkg"]), None, false),
            (node, json!(["node", "--require=/tmp/x.js", "/usr/bin/dpkg"]), Some("/usr/bin/dpkg"), true), (perl, json!(["perl", "-I/tmp/x", "-MEvil", "/usr/bin/dpkg"]), Some("/usr/bin/dpkg"), true),
        ] {
            d.event(1, &exec(exe, argv.clone()), "10.5:1");
            let f = d.event(106, json!({"SYSCALL": {"pid": 77, "exe": exe, "key": "tactic_discovery_policy"}}).as_object().unwrap(), "10.6:3");
            let told = f.iter().find(|x| x.det == UNPACKAGED_DET).map(|x| &x.objects[0].1);
            assert_eq!((told.map(|o| o["Path"].as_str().unwrap()), told.map_or(false, |o| o.contains_key("Preload"))), (path, preload), "{}", argv);
        }
        // another program in that pid, and no command line
        let ev = json!({"SYSCALL": {"pid": 77, "exe": "/usr/bin/cat"}});
        assert_eq!(d.runs(ev.as_object().unwrap(), 11.0).unwrap().path, "/usr/bin/cat");
        d.event(1, &exec("/usr/bin/python3.14", json!(["python3", "-c", "x"])), "12.0:2");
        let ev = json!({"SYSCALL": {"pid": 77, "exe": "/usr/bin/python3.14", "key": "tactic_discovery_policy"}});
        let f = d.event(106, ev.as_object().unwrap(), "13.0:3");
        assert_eq!((f[0].det, f[0].objects[0].1["Kind"].as_str()), (UNPACKAGED_DET, Some("inline")));
        let ev = json!({"USER": {"msg": "auditd-modular-enumwatch PROCESS_LIST pid=77 uid=0 comm=\"x\" exe=\"\" cmdline=\"\""}});
        let f = d.event(153, ev.as_object().unwrap(), "14.0:4");
        assert_eq!(f.iter().map(|x| x.det).collect::<Vec<_>>(), ["DET-128", UNPACKAGED_DET]);
        assert_eq!(f[0].objects[0].1["ProcessGuid"], "12.0:2");
        // files gathered: the same
        let ev = json!({"USER": {"msg": "auditd-modular-collectwatch BULK_READ by=process files=300 bytes=9 seconds=60 example=\"/x\" program=foreign pid=77 exe=\"\""}});
        let f = d.event(162, ev.as_object().unwrap(), "14.5:4");
        assert_eq!((f.len(), f[0].det, f[0].objects.iter().map(|o| o.0).collect::<Vec<_>>()), (1, "DET-143", vec!["Collection", "Process", "Program"]));
        // what hides: every detection of the record, the objects once
        let ev = json!({"USER": {"msg": "auditd-modular-stealthwatch PROGRAM signs=renamed_copy,hidden_path kind=file file=\"/tmp/.x\" program=foreign pid=77 exe=\"\""}});
        let f = d.event(166, ev.as_object().unwrap(), "14.5:4");
        assert_eq!((f.len(), f[0].objects.iter().map(|o| o.0).collect::<Vec<_>>(), f[1].det), (2, vec!["Stealth", "Process"], "DET-158"));
        let ev = json!({"SYSCALL": {"SYSCALL": "ptrace", "pid": 5, "exe": "/tmp/own", "ARGV": ["0x0", "0x0", "0x0", "0x0"], "key": "tactic_evasion_injection"}});
        assert_eq!(d.event(10, ev.as_object().unwrap(), "14.5:5")[0].det, stealth::TRACED_DET);
        // bytes sent: the program of the exec event
        let ev = json!({"USER": {"msg": "auditd-modular-flowwatch LARGE_UPLOAD proto=tcp raddr=192.0.2.7 rport=443 sent=60000000 received=0 seconds=3600 pid=77 exe=\"\""}});
        let f = d.event(159, ev.as_object().unwrap(), "14.5:4");
        assert_eq!((f.len(), f[0].det, f[0].objects.iter().map(|o| o.0).collect::<Vec<_>>()), (1, "DET-133", vec!["Network", "Process", "Program"]));
        assert_eq!((&f[0].objects[1].1["ProcessGuid"], &f[0].objects[2].1["Packaged"]), (&json!("12.0:2"), &json!(false)));
        // a survey of the host: the techniques of what was learned, and no others
        let ev = json!({"USER": {"msg": "auditd-modular-enumwatch HOST_SURVEY what=users,connections,x by=process pid=77 uid=0 comm=\"x\" exe=\"\" cmdline=\"\""}});
        let f = d.event(154, ev.as_object().unwrap(), "15.0:5");
        assert_eq!(f.iter().map(|x| x.det).collect::<Vec<_>>(), ["DET-131", UNPACKAGED_DET]);
        assert_eq!((f[0].techniques.clone().unwrap(), f[0].objects[0].1["Information"].clone(), f[0].objects[1].0), (vec!["T1087.001", "T1049"], json!(["users", "connections"]), "Process"));
    }

    /// The file that a name of this host leads to: python3 -> python3.14
    fn installed(name: &str) -> String {
        std::fs::canonicalize(name).ok().and_then(|p| p.into_os_string().into_string().ok()).unwrap_or_else(|| name.into())
    }

    /// The script is one of a package, and what runs is not: DET-129 and DET-181 tell it.
    #[test]
    fn what_comes_beside_a_script() {
        let python = installed("/usr/bin/python3");
        let ld = installed("/lib64/ld-linux-x86-64.so.2");
        let (python, ld) = (python.as_str(), ld.as_str());
        const DPKG: &str = "/usr/bin/dpkg";
        // files of a package with these names, for want of the programs
        const JAVA: &str = "/usr/share/bash-completion/completions/java";
        const JARSIGNER: &str = "/usr/share/bash-completion/completions/jarsigner";
        let mut d = Detector::new();
        let mut told = |exe: &str, argv: Value, env: Value, name: &str| {
            let start = json!({"SYSCALL": {"success": "yes", "pid": 77, "ppid": 70, "uid": 0, "ses": 1, "exe": exe}, "EXECVE": {"ARGV": argv, "ENV": env}, "CWD": {"cwd": "/srv"},
                               "PATH": [{"item": 0, "name": name, "nametype": "NORMAL"}, {"item": 1, "name": "/lib64/ld-linux-x86-64.so.2", "nametype": "NORMAL"}]});
            d.event(1, &picked(&start, EXEC_FIELDS), "10.0:1");
            let asked = d.event(106, json!({"SYSCALL": {"pid": 77, "exe": exe, "key": "tactic_discovery_policy"}}).as_object().unwrap(), "10.1:2");
            let traced = json!({"SYSCALL": {"SYSCALL": "ptrace", "pid": 77, "exe": exe, "ARGV": ["0x0", "0x0", "0x0", "0x0"], "key": "tactic_evasion_injection"}});
            let traced = d.event(10, traced.as_object().unwrap(), "10.2:3");
            let of = |f: &[Finding], det: &str| f.iter().find(|x| x.det == det).map(|x| {
                let o = &x.objects[0].1;
                format!("{} {}{}", o["Kind"].as_str().unwrap(), o["Path"].as_str().unwrap(), if o.contains_key("Preload") { " preload" } else { "" })
            });
            assert_eq!(of(&asked, UNPACKAGED_DET), of(&traced, stealth::TRACED_DET));
            of(&asked, UNPACKAGED_DET).unwrap_or_default()
        };
        let none = || json!({});
        for (exe, argv, env, name, want) in [
            (python, json!(["python3", DPKG]), none(), "/usr/bin/python3", ""),
            // a directory that a package has in its list
            (python, json!(["python3", "/var/tmp"]), none(), "/usr/bin/python3", "script /var/tmp"),
            (python, json!(["python3", "."]), none(), "/usr/bin/python3", "script /srv"),
            // the environment
            (python, json!(["python3", DPKG]), json!({"PYTHONPATH": "/tmp/x"}), "/usr/bin/python3", "script /usr/bin/dpkg preload"),
            (python, json!(["python3", DPKG]), json!({"PYTHONPATH": "/usr/share", "HISTSIZE": "0"}), "/usr/bin/python3", ""),
            (python, json!(["python3", "-E", DPKG]), json!({"PYTHONPATH": "/tmp/x"}), "/usr/bin/python3", ""),
            (python, json!(["python3", DPKG]), json!({"PYTHONPATH": "/tmp/a%20b"}), "/usr/bin/python3", "script /usr/bin/dpkg preload"),
            ("/usr/bin/perl", json!(["perl", DPKG]), json!({"PERL5OPT": "-MEvil"}), "/usr/bin/perl", "script /usr/bin/dpkg preload"),
            ("/usr/bin/bash", json!(["bash", DPKG]), json!({"BASH_ENV": "/tmp/x"}), "/usr/bin/bash", "script /usr/bin/dpkg preload"),
            ("/usr/bin/bash", json!(["bash", DPKG]), json!({"SSH_CONNECTION": "x"}), "/usr/bin/bash", ""),
            // called through a link in a directory of its own (a virtual environment), by its path or through PATH
            (python, json!(["/tmp/v/bin/python3", DPKG]), none(), "/tmp/v/bin/python3", "script /usr/bin/dpkg preload"),
            (python, json!(["python3", DPKG]), none(), "/tmp/v/bin/python3", "script /usr/bin/dpkg preload"),
            ("/usr/bin/perl", json!(["perl", DPKG]), none(), "/tmp/v/bin/perl", ""),
            // a program that has only the name of an interpreter, and one that no package brings
            ("/tmp/python3", json!(["python3", DPKG]), none(), "/tmp/python3", "script /usr/bin/dpkg preload"),
            ("/tmp/bash", json!(["bash", DPKG]), none(), "/tmp/bash", "script /usr/bin/dpkg preload"),
            // an interpreter that was in no list
            (python, json!(["python3", "/tmp/x.py"]), none(), "/usr/bin/python3", "script /tmp/x.py"),
            ("/usr/bin/luajit", json!(["luajit", "-e", "x()"]), none(), "/usr/bin/luajit", "inline /usr/bin/luajit"),
            // the loader, and one program that is many
            (ld, json!(["ld.so", DPKG]), none(), ld, ""),
            (ld, json!(["ld.so", "/tmp/x"]), none(), ld, "script /tmp/x"),
            (ld, json!(["ld.so", "/usr/bin/bash", "/tmp/x.sh"]), none(), ld, "script /tmp/x.sh"),
            ("/usr/bin/busybox", json!(["busybox", "sh", "/tmp/x.sh"]), none(), "/usr/bin/busybox", "script /tmp/x.sh"),
            // Java: a jar, a class, and what an agent, a list of places, a variable or an option of its tools brings to them
            (JAVA, json!(["java", "-jar", DPKG, "x"]), none(), JAVA, ""),
            (JAVA, json!(["java", "-jar", "/tmp/x.jar"]), none(), JAVA, "script /tmp/x.jar"),
            (JAVA, json!(["java", "-jar", "x.jar"]), none(), JAVA, "script /srv/x.jar"),
            (JAVA, json!(["java", "Who"]), none(), JAVA, "script /srv"),
            (JAVA, json!(["java", "-cp", "/etc/none:/usr/share/none/*:/usr/share", "Who"]), none(), JAVA, ""),
            (JAVA, json!(["java", "-cp", "/usr/share:/tmp/x", "Who"]), none(), JAVA, "script /usr/share preload"),
            (JAVA, json!(["java", "-javaagent:/tmp/x.jar=a", "-jar", DPKG]), none(), JAVA, "script /usr/bin/dpkg preload"),
            (JAVA, json!(["java", "-version"]), none(), JAVA, ""),
            (JAVA, json!(["java", "-version"]), json!({"JAVA_TOOL_OPTIONS": "-javaagent:/tmp/x.jar"}), JAVA, "file /usr/share/bash-completion/completions/java preload"),
            (JAVA, json!(["java", "-jar", DPKG]), json!({"JAVA_TOOL_OPTIONS": "-Xmx1g -Dx=/tmp/x", "CLASSPATH": "/tmp/x"}), JAVA, ""),
            (JAVA, json!(["java", "Who"]), json!({"CLASSPATH": "/usr/share"}), JAVA, ""),
            (JAVA, json!(["java", "Who"]), json!({"CLASSPATH": "/usr/share:lib%20a"}), JAVA, "script /usr/share preload"),
            (JARSIGNER, json!(["jarsigner", "-verify", "/tmp/x.jar"]), none(), JARSIGNER, ""),
            (JARSIGNER, json!(["jarsigner", "-verify", "/tmp/x.jar", "-J-javaagent:/tmp/x.jar"]), none(), JARSIGNER, "file /usr/share/bash-completion/completions/jarsigner preload"),
            (JARSIGNER, json!(["jarsigner", "-J-cp", "-J/tmp/x", "-JWho"]), none(), JARSIGNER, "script /tmp/x preload"),
            ("/opt/none/java", json!(["java", "-jar", DPKG]), none(), "/opt/none/java", "script /usr/bin/dpkg preload"),
        ] {
            if (exe == ld || exe == "/usr/bin/busybox" || exe == JAVA || exe == JARSIGNER) && !std::path::Path::new(exe).exists() {
                continue;
            }
            assert_eq!(told(exe, argv.clone(), env.clone(), name), want, "{} {} {}", exe, argv, env);
        }
    }

    #[test]
    fn stratum_ports() {
        let e = |ip: &str, port: i64, d: &str| json!({"EVENT": {"Network": {"Direction": d, "DestinationIp": ip, "DestinationPort": port}}});
        let s = |v: Value| stratum(&picked(&v, CONNECT_FIELDS)).is_some();
        assert!(s(e("192.0.2.1", 3333, "outbound")) && s(e("2001:db8::1", 14444, "outbound")));
        assert!(!s(e("127.0.0.1", 3333, "outbound")) && !s(e("::ffff:127.0.0.1", 3333, "outbound")) && !s(e("192.0.2.1", 443, "outbound")));
        assert!(!s(e("192.0.2.1", 3333, "listen")) && !s(json!({})));
        let h = |v: Value| ssh_port(&picked(&v, CONNECT_FIELDS)).map(|f| f.objects[0].1["Destination"].clone());
        assert_eq!(h(e("192.0.2.1", 22, "outbound")), Some(json!("192.0.2.1")));
        assert!(h(e("127.0.0.1", 22, "outbound")).is_none() && h(e("192.0.2.1", 2222, "outbound")).is_none());
    }
}
