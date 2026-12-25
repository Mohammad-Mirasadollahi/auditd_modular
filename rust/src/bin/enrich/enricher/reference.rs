//! Reference path: the event is parsed, changed and written again (--slow, and every line the fast path leaves).

use auditd_modular::now_s;
use serde_json::{Map, Value};
use crate::container;
use crate::file_drop::{dropped_executable, file_object, FILE_DROP_DET};
use crate::history::{file_event, FILE_DET};
use crate::host_tamper::{clock_event, helper_event, proc_write, HELPER_DET};
use crate::inject::inject_event;
use crate::module_load::module_event;
use crate::openhow::{self, Open};
use crate::json::{not_none, py_eq, py_int, py_str, truthy};
use crate::procfs::{comm_check, event_time, is_recent};
use crate::dns_enc::network_det;
use crate::sockcall::{sockcall_verdict, Verdict};
use crate::tamper::tamper_event;
use crate::tty::{terminal_event, tty_set, TAMPER_DET, TTY_DET};
use crate::web_exec::{web_exec, WEB_EXEC_DET};
use super::{put_event, Enricher, Lazy};

impl Enricher {
    /// Reference path on a parsed event; changes it, returns true when it changed.
    pub(super) fn reference(&mut self, ev: &mut Map<String, Value>) -> bool {
        self.drop_line = false; // set below for this event only (a caller that does not read it must not drop the next)
        let eid = match ev.get("ID") {
            Some(Value::String(s)) => s.clone(),
            _ => return false,
        };
        if !ev.contains_key("EVENT") {
            let mut c = self.t.classify_event(ev);
            // opens whose flags no rule could test
            match openhow::verdict(ev) {
                Open::AsKeyed => {}
                Open::Noise => {
                    self.drop_line = true;
                    *self.stats.entry("open_dropped".into()).or_insert(0) += 1;
                    return false;
                }
                Open::Found(eid, dets) => {
                    let mut m: Vec<String> = Vec::new();
                    m.extend(dets.iter().flat_map(|d| self.t.det_mitre.get(*d).cloned().unwrap_or_default()));
                    c = (eid, dets.iter().map(|d| d.to_string()).collect(), m);
                }
            }
            // after step 2 (docs/event-ids.md): process tampering (25), executable files dropped (29), the module of a
            // module load (6)
            let mut extra: Option<(&str, Map<String, Value>)> = None;
            // a 32-bit socket or setsockopt through socketcall(2): the EventID of the direct call, or dropped
            let sockcall = sockcall_verdict(ev);
            if let Some(v) = sockcall {
                match v {
                    Verdict::Det(eid, det) => {
                        c = (eid, vec![det.to_string()], self.t.det_mitre.get(det).cloned().unwrap_or_default());
                    }
                    Verdict::Noise => {
                        self.drop_line = true;
                        *self.stats.entry("sockcall_dropped".into()).or_insert(0) += 1;
                        return false;
                    }
                }
            } else if let Some(o) = inject_event(ev) {
                extra = Some(("Injection", o)); // EventID 8 and DET-089 come from the tables (step 2, by key)
            } else if let Some((det, o)) = tamper_event(ev) {
                c = (25, vec![det.to_string()], self.t.det_mitre.get(det).cloned().unwrap_or_default());
                extra = Some(("Tamper", o));
            } else if let Some(o) = file_event(ev, |pid| self.det.kind(pid, event_time(&eid))) {
                // a program that saves its own history is no detection; what a rewrite lost is told by the shell watcher
                if matches!(o.get("Action").and_then(|a| a.as_str()), Some("Saved" | "Rewritten")) {
                    c.1.retain(|d| d != FILE_DET);
                    c.2.clear();
                }
                if !self.learning {
                    self.det.history_file(ev, &o, &eid);
                }
                extra = Some(("History", o));
            } else if let Some(o) = helper_event(ev) {
                c = (152, vec![HELPER_DET.to_string()], self.t.det_mitre.get(HELPER_DET).cloned().unwrap_or_default());
                extra = Some(("KernelHelper", o));
            } else if let Some((eid, det, name, o)) = proc_write(ev) {
                c = (eid.unwrap_or(c.0), vec![det.to_string()], self.t.det_mitre.get(det).cloned().unwrap_or_default());
                extra = Some((name, o));
            } else if c.0 == 129 {
                match clock_event(ev) {
                    Some(o) => extra = Some(("Clock", o)),
                    None => {
                        self.drop_line = true; // the call only read the clock's state
                        *self.stats.entry("clock_read_dropped".into()).or_insert(0) += 1;
                        return false;
                    }
                }
            } else if c.0 == 6 {
                if let Some(o) = module_event(ev, !self.learning) {
                    extra = Some(("Module", o));
                }
            } else if c.0 == 11 && !self.learning {
                if let Some(f) = dropped_executable(ev, &mut self.drop, &[]) {
                    c = (29, vec![FILE_DROP_DET.to_string()], Vec::new());
                    extra = Some(("File", file_object(f)));
                }
            }
            // a program started by a web service: one more DET on the ProcessCreate event (any key)
            if c.0 == 1 && web_exec(ev) && !c.1.iter().any(|d| d == WEB_EXEC_DET) {
                c.1.push(WEB_EXEC_DET.to_string());
                for m in self.t.det_mitre.get(WEB_EXEC_DET).cloned().unwrap_or_default() {
                    if !c.2.contains(&m) {
                        c.2.push(m);
                    }
                }
            }
            // terminal input (134): the lines typed, and DET-095/DET-096 for those that hide or clear the shell history
            let mut terminal = None;
            if c.0 == 134 {
                let dm = &self.t.det_mitre;
                if let Some((o, dets)) = terminal_event(ev, |d| dm.get(d).cloned().unwrap_or_default()) {
                    for d in dets {
                        c.1.push(d.to_string());
                        for m in dm.get(d).cloned().unwrap_or_default() {
                            if !c.2.contains(&m) {
                                c.2.push(m);
                            }
                        }
                    }
                    terminal = Some(o);
                }
            }
            // TTY auditing turned on (pam_tty_audit at each login): DET-094 instead of the tampering alert DET-078
            if c.0 == 16 && tty_set(ev) == Some(true) {
                c.1.retain(|d| d != TAMPER_DET);
                if !c.1.iter().any(|d| d == TTY_DET) {
                    c.1.push(TTY_DET.to_string());
                }
                let dm = &self.t.det_mitre;
                c.2 = c.1.iter().flat_map(|d| dm.get(d).cloned().unwrap_or_default()).fold(Vec::new(), |mut v, m| {
                    if !v.contains(&m) {
                        v.push(m);
                    }
                    v
                });
            }
            let mut evo = self.t.event_object(c.0, &c.1, &c.2);
            if let (Some((name, x)), Some(o)) = (extra, evo.as_object_mut()) {
                o.insert(name.into(), Value::Object(x));
            }
            if let (Some(x), Some(o)) = (terminal, evo.as_object_mut()) {
                o.insert("Terminal".into(), Value::Object(x));
            }
            // the process of a system call, or the one that a record without one is about: a login, a service; a crash or what was typed, which Laurel writes as lists
            let of = ev.get("SYSCALL").or_else(|| ev.values().map(|r| r.get(0).unwrap_or(r)).find(|r| r.get("PID").is_some()));
            if let (Some(c), Some(o)) = (of.and_then(|r| container::of(r.as_object()?)), evo.as_object_mut()) {
                o.insert("Container".into(), Value::Object(self.containers.object(&c, !self.learning)));
            }
            put_event(ev, evo);
        }
        if !ev.get("SYSCALL").map_or(false, |s| s.is_object()) {
            return true;
        }
        let is_exec = ev.get("EXECVE").map_or(false, |e| e.is_object());
        if is_exec && !eid.is_empty() {
            if let Some(argv) = Self::own_argv(ev) {
                self.cache.put(&eid, argv, "exec");
            }
        }
        let updates = self.command_lines(&eid, ev["SYSCALL"].as_object().unwrap(), is_exec, true);
        let scm = ev.get_mut("SYSCALL").unwrap().as_object_mut().unwrap();
        for (field, f) in updates {
            if let Some(o) = scm.get_mut(field).and_then(|v| v.as_object_mut()) {
                for (k, v) in f {
                    o.insert(k, v);
                }
            }
        }
        let net = ev.get("EVENT").and_then(|e| e.as_object()).and_then(|e| e.get("EventID")).and_then(|n| n.as_f64())
            .and_then(|n| if n == 3.0 { Some(3) } else if n == 125.0 { Some(125) } else { None });
        if let Some(n) = net {
            let sc = ev["SYSCALL"].as_object().unwrap();
            let p = process_fields(ev, sc);
            let nf = network_fields(ev, sc, n);
            // an outbound connection to encrypted DNS: one more DET on the event (EventID stays 3)
            let dns_det = if n == 3 { network_det(&nf) } else { None };
            let det_mitre = dns_det.map(|d| self.t.det_mitre.get(d).cloned().unwrap_or_default());
            if let Some(evo) = ev.get_mut("EVENT").and_then(|e| e.as_object_mut()) {
                if let (Some(d), Some(m)) = (dns_det, det_mitre) {
                    let mut dets: Vec<Value> = evo.get("DET").and_then(|v| v.as_array()).cloned().unwrap_or_default();
                    if !dets.iter().any(|x| x.as_str() == Some(d)) {
                        dets.push(Value::from(d));
                    }
                    evo.insert("DET".into(), Value::Array(dets));
                    if !m.is_empty() {
                        let mut mm: Vec<Value> = evo.get("MITRE").and_then(|v| v.as_array()).cloned().unwrap_or_default();
                        for x in m {
                            if !mm.iter().any(|y| y.as_str() == Some(x.as_str())) {
                                mm.push(Value::from(x));
                            }
                        }
                        evo.insert("MITRE".into(), Value::Array(mm));
                    }
                }
                evo.insert("Process".into(), Value::Object(p));
                evo.insert("Network".into(), Value::Object(nf));
            }
        }
        true
    }

    /// The command lines that belong into SYSCALL.PPID, SPAWNED_BY and PID of an event; `add`: false when the event is not
    /// written, the cache and the statistics change all the same.
    pub(super) fn command_lines(&mut self, eid: &str, sc: &Map<String, Value>, is_exec: bool, add: bool) -> Vec<(&'static str, Map<String, Value>)> {
        let recent = is_recent(event_time(eid), now_s(), self.proc_max_age);
        let empty = Map::new();
        let sb = sc.get("SPAWNED_BY").and_then(|v| v.as_object()).unwrap_or(&empty);
        let pp = sc.get("PPID");
        let same = pp.and_then(|p| p.as_object()).map_or(false, |p| not_none(p.get("EVENT_ID")) && py_eq(p.get("EVENT_ID"), sb.get("EVENT_ID")));
        let fields: [(&'static str, Option<Value>, Option<Value>); 3] = [
            // PPID first: when SPAWNED_BY is the same process, its pid and comm guard the /proc read
            ("PPID", if same { sb.get("pid").cloned() } else { sc.get("ppid").cloned() },
             if same { sb.get("comm").cloned() } else { None }),
            ("SPAWNED_BY", sb.get("pid").cloned(), sb.get("comm").cloned()),
            ("PID", sc.get("pid").cloned(), sc.get("comm").cloned()),
        ];
        let mut updates = Vec::new();
        for (field, pid, comm) in fields {
            let o = match sc.get(field).and_then(|v| v.as_object()) {
                Some(o) if !o.contains_key("ARGV") => o,
                _ => continue,
            };
            let rf = if let Some(e) = o.get("EVENT_ID") {
                match e {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                }
            } else if o.contains_key("START_TIME") && not_none(pid.as_ref()) {
                // started before Laurel: no event to point to
                format!("start:{}:{}", py_str(&o["START_TIME"]), py_str(pid.as_ref().unwrap()))
            } else {
                continue;
            };
            if field == "SPAWNED_BY" && same {
                continue; // already in PPID.ARGV
            }
            if field == "PID" && is_exec {
                continue; // an exec event's own command line is EXECVE.ARGV
            }
            let pid_i = pid.as_ref().filter(|v| !v.is_null()).and_then(py_int);
            // a pid that int() refuses: no /proc read, like a TypeError/ValueError in the Python version
            let hit = self.lookup(&rf, &Lazy::Val(pid_i), &Lazy::Val(comm_check(comm.as_ref())), recent);
            self.stat(&format!("{}_{}", if hit { "hit" } else { "miss" }, field));
            if hit && add {
                if let Some(f) = self.cache.fields(&rf) {
                    updates.push((field, f));
                }
            }
        }
        updates
    }
}

/// EVENT.Process of a network event (docs/event-ids.md, "Process and network fields").
fn process_fields(ev: &Map<String, Value>, sc: &Map<String, Value>) -> Map<String, Value> {
    let empty = Map::new();
    let d = |v: Option<&Value>| v.and_then(|x| x.as_object()).cloned().unwrap_or_else(|| empty.clone());
    let (pid, ppid, sb) = (d(sc.get("PID")), d(sc.get("PPID")), d(sc.get("SPAWNED_BY")));
    let mut p = Map::new();
    p.insert("ProcessId".into(), sc.get("pid").cloned().unwrap_or(Value::Null));
    if truthy(pid.get("EVENT_ID")) {
        p.insert("ProcessGuid".into(), pid["EVENT_ID"].clone());
    } else if truthy(pid.get("START_TIME")) {
        p.insert("ProcessStartTime".into(), pid["START_TIME"].clone());
    }
    if not_none(sc.get("exe")) {
        p.insert("Image".into(), sc["exe"].clone());
    }
    let join = |a: &Vec<Value>| a.iter().map(|x| x.as_str().map(String::from).unwrap_or_else(|| py_str(x))).collect::<Vec<_>>().join(" ");
    let pt = d(ev.get("PROCTITLE")).get("ARGV").cloned();
    if let Some(Value::Array(a)) = pid.get("ARGV") {
        p.insert("CommandLine".into(), Value::from(join(a)));
        p.insert("CommandLineSource".into(), pid.get("ARGV_SOURCE").cloned().unwrap_or_else(|| Value::from("exec")));
    } else if let Some(Value::Array(a)) = &pt {
        p.insert("CommandLine".into(), Value::from(join(a)));
        p.insert("CommandLineSource".into(), Value::from("proctitle"));
    }
    if let Some(Value::String(h)) = sc.get("EXE_HASH") {
        p.insert("Hashes".into(), Value::from(format!("SHA256={}", h)));
    }
    for (k, f) in [("User", "UID"), ("LoginUser", "AUID")] {
        if let Some(Value::String(s)) = sc.get(f) {
            p.insert(k.into(), Value::from(s.clone()));
        }
    }
    if truthy(pid.get("systemd_service")) {
        p.insert("Service".into(), pid["systemd_service"].clone());
    }
    p.insert("ParentProcessId".into(), sc.get("ppid").cloned().unwrap_or(Value::Null));
    if truthy(ppid.get("EVENT_ID")) {
        p.insert("ParentProcessGuid".into(), ppid["EVENT_ID"].clone());
    }
    if not_none(sb.get("pid")) && py_eq(sb.get("pid"), sc.get("ppid")) && not_none(sb.get("exe")) {
        p.insert("ParentImage".into(), sb["exe"].clone());
    }
    if let Some(Value::String(s)) = ppid.get("ARGV_STR") {
        p.insert("ParentCommandLine".into(), Value::from(s.clone()));
    }
    p
}

/// EVENT.Network
pub(super) fn network_fields(ev: &Map<String, Value>, sc: &Map<String, Value>, eid: i64) -> Map<String, Value> {
    let (direction, side) = if eid == 3 { ("outbound", "Destination") } else { ("listen", "Local") };
    let mut n = Map::new();
    n.insert("Direction".into(), Value::from(direction));
    n.insert("Syscall".into(), sc.get("SYSCALL").cloned().unwrap_or(Value::Null));
    if let Some(Value::Array(list)) = ev.get("SOCKADDR") {
        for s in list {
            let sa = s.as_object().and_then(|s| s.get("SADDR")).and_then(|v| v.as_object());
            if let Some(sa) = sa {
                if let Some(addr) = sa.get("addr") {
                    n.insert("Family".into(), sa.get("saddr_fam").cloned().unwrap_or(Value::Null));
                    n.insert(format!("{}Ip", side), addr.clone());
                    if let Some(port) = sa.get("port") {
                        n.insert(format!("{}Port", side), port.clone());
                    }
                    break;
                }
            }
        }
    }
    n
}
