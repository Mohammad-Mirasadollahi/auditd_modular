//! The enricher: its state and the lookup of a command line, shared by the two paths:
//! fast.rs (the raw line, see main.rs) and reference.rs (the parsed event), and by connection.rs (connections that are dropped).

mod connection;
mod fast;
mod reference;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use serde_json::{Map, Value};
use auditd_modular::config::Config;
use auditd_modular::pick::Pick;
use crate::argv_cache::{ArgvCache, MARK};
use crate::container::{self, Containers};
use crate::detect::{self, Detector};
use crate::fastmap::FastMap;
use crate::file_drop::{DropReader, TARGET_FIELDS};
use crate::json::{memfind, py_int};
use crate::procfs::{CommCheck, read_proc};
use crate::tables::{load_tables, Tables};
use fast::{Fast, Search};

pub(crate) enum Res {
    /// a rule of the config file (its index) drops the line
    Drop(usize),
    New(Vec<u8>),
    Slow,
}

pub(crate) struct Enricher {
    t: Tables,
    search: std::rc::Rc<Search>,
    pub(crate) cache: ArgvCache,
    /// (syscall, key, flags) -> EventID and EVENT fragment
    ev_frags: FastMap<Vec<u8>, (i64, std::rc::Rc<Vec<u8>>)>,
    ck: Vec<u8>,
    proc_max_age: f64,
    pub(crate) stats: BTreeMap<String, u64>,
    drop: DropReader,
    /// EVENT.Container of each container
    containers: Containers,
    /// What the fast path reads of a program start, and of a created or renamed file
    start: Pick,
    created: Pick,
    /// ... and of a connection that a rule may drop (connection.rs)
    connection: Pick,
    /// Detections over several events (detect/)
    det: Detector,
    /// set by the reference path for a line the enricher itself drops (a 32-bit socketcall that is none of the cases)
    pub(crate) drop_line: bool,
    /// First start, learning the command lines of the old log: no file of an old event is opened (EventID 29)
    pub(crate) learning: bool,
}

/// ID, SYSCALL.pid and SYSCALL.ses of a fast-path line: SYSCALL is its first record after EVENT, and "pid" (after "ppid") comes
/// before any text a program chose (Laurel's field order, see fast.rs).
fn delete_of(v: &[u8]) -> Option<(&str, i64, Option<i64>)> {
    let id = v.strip_prefix(b"{\"ID\":\"")?;
    let id = std::str::from_utf8(&id[..memfind(id, b"\"")?]).ok()?;
    let sc = &v[memfind(v, b",\"SYSCALL\":{")?..];
    let num = |k: &[u8]| -> Option<i64> {
        let n = &sc[memfind(sc, k)? + k.len()..];
        std::str::from_utf8(&n[..n.iter().take_while(|b| b.is_ascii_digit()).count()]).ok()?.parse().ok()
    };
    // "ses" comes after "tty", which the kernel writes, and before "comm"
    Some((id, num(b"\"pid\":")?, num(b"\"ses\":").and_then(detect::session)))
}

/// How the records of this project begin
const PROJECT: &str = "auditd-modular";
/// AuditRecordForged
const FORGED_ID: i64 = 178;
const FORGED_DET: &str = "DET-193";

/// EVENT stands behind ID, before all records.
fn put_event(ev: &mut Map<String, Value>, event: Value) {
    let all = std::mem::take(ev);
    ev.insert("ID".into(), all["ID"].clone());
    ev.insert("EVENT".into(), event);
    ev.extend(all.into_iter().filter(|(k, _)| k != "ID"));
}

/// The start of the keys of detect::DISCOVERY_KEYS, as Laurel writes them.
const DISCOVERY_KEY: &[u8] = b"\"key\":\"tactic_discovery_";

/// A lazily computed lookup argument (pid or comm), like the Python version's callables.
enum Lazy<'a, T> {
    Val(T),
    F(Box<dyn Fn() -> T + 'a>),
}

impl<'a, T: Clone> Lazy<'a, T> {
    fn get(&self) -> T {
        match self {
            Lazy::Val(v) => v.clone(),
            Lazy::F(f) => f(),
        }
    }
}

impl Enricher {
    pub(crate) fn new(cache_entries: usize, cache_mb: usize, proc_max_age: f64) -> Enricher {
        Enricher {
            t: load_tables(),
            search: std::rc::Rc::new(Search::new()),
            cache: ArgvCache::new(cache_entries, cache_mb << 20),
            ev_frags: FastMap::default(),
            ck: Vec::new(),
            proc_max_age,
            stats: BTreeMap::new(),
            drop: DropReader::new(),
            containers: Containers::default(),
            start: Pick::new(&[detect::EXEC_FIELDS, &["PROCTITLE.ARGV"]].concat()),
            created: Pick::new(&[TARGET_FIELDS, detect::FILE_FIELDS, &["SYSCALL.SYSCALL", "SYSCALL.ARGV"]].concat()),
            connection: connection::wanted(),
            det: Detector::new(),
            drop_line: false,
            learning: false,
        }
    }

    /// Fast path on the raw line (fast.rs), then the detections over several events. Slow: the line goes to enrich().
    /// `next`: the lines that were read together with this one; `config`: its rules decide on some lines early.
    pub(crate) fn enrich_line(&mut self, ln: &[u8], next: &[u8], config: Option<&Config>) -> Res {
        let Some(Fast { line: v, eid, ev }) = self.fast(ln, next) else {
            return config.and_then(|t| self.dropped_connection(ln, t)).map_or(Res::Slow, Res::Drop);
        };
        if self.learning {
            return Res::New(v);
        }
        if eid == 26 {
            // counted on the line itself; parsed only when this delete crosses the limit
            let found = delete_of(&v).and_then(|(id, pid, ses)| self.det.delete(pid, ses, id));
            return Res::New(match found {
                Some(f) => self.add_to_line(v, vec![f]),
                None => v,
            });
        }
        // a file of a watched directory, read or written: parsed only for the keys the detections look at
        if !Detector::wants(eid) || (ev.is_none() && matches!(eid, 11 | 106) && memfind(&v, DISCOVERY_KEY).is_none()) {
            return Res::New(v);
        }
        let Some(ev) = ev.or_else(|| match serde_json::from_slice(&v) {
            Ok(Value::Object(e)) => Some(e),
            _ => None,
        }) else { return Res::New(v) };
        let id = ev.get("ID").and_then(|i| i.as_str()).unwrap_or("").to_string();
        let found = self.det.event(eid, &ev, &id);
        Res::New(if found.is_empty() { v } else { self.add_to_line(v, found) })
    }

    fn add_to_line(&self, v: Vec<u8>, found: Vec<detect::Finding>) -> Vec<u8> {
        match serde_json::from_slice::<Value>(&v) {
            Ok(Value::Object(mut ev)) => {
                detect::add(&mut ev, found, |d| self.t.det_mitre.get(d).cloned().unwrap_or_default());
                detect::line(ev)
            }
            _ => v,
        }
    }

    /// Reference path on a parsed event (reference.rs), then the detections over several events; changes the event,
    /// returns true when it changed.
    pub(crate) fn enrich(&mut self, ev: &mut Map<String, Value>) -> bool {
        if self.forged(ev) {
            return true;
        }
        let had_event = ev.contains_key("EVENT");
        let changed = self.reference(ev);
        if !changed || had_event || self.learning || self.drop_line {
            return changed;
        }
        let Some(eid) = ev.get("EVENT").and_then(|e| e.get("EventID")).and_then(|n| n.as_i64()) else { return changed };
        let id = ev.get("ID").and_then(|i| i.as_str()).unwrap_or("").to_string();
        let found = self.det.event(eid, ev, &id);
        let told: Vec<_> = found.iter().flat_map(|f| &f.objects).filter(|o| o.0 == "Container").collect();
        if !told.is_empty() && container::from_the_watcher(ev) {
            told.iter().for_each(|o| self.containers.learn(&o.1));
        }
        if !found.is_empty() {
            detect::add(ev, found, |d| self.t.det_mitre.get(d).cloned().unwrap_or_default());
        }
        // a watcher's record has no SYSCALL.PID: where is the process that it names?
        let of = if ev.contains_key("USER") { self.det.container(ev, &id) } else { None };
        if let (Some(c), Some(evo)) = (of, ev.get_mut("EVENT").and_then(|e| e.as_object_mut())) {
            if !evo.contains_key("Container") {
                evo.insert("Container".into(), Value::Object(self.containers.object(&c, true)));
            }
        }
        changed
    }

    /// A user record whose text has a ' in it and goes on with fields of its own: another sender, another text (json::broken_out). No program of a package
    /// writes one. `name`: its type; `later`: those fields.
    pub(crate) fn broken(&mut self, ev: &mut Map<String, Value>, name: &str, later: Map<String, Value>) -> bool {
        if self.learning || ev.contains_key("EVENT") {
            return false;
        }
        let Some(id) = ev.get("ID").and_then(|i| i.as_str()).map(String::from) else { return false };
        let Some(mut user) = ev.get(name).and_then(|u| u.as_object()).cloned() else { return false };
        // What Laurel adds comes after the text: PID and UID for the pid and the uid of the kernel, then for those of the text. A field of the text can have
        // the name of one of these too, and then stands before it
        let of = user.get("pid").and_then(py_int).and_then(|p| self.det.inside(p, &id)).or_else(|| {
            container::of(&user).or_else(|| container::of(&later).filter(|_| !user["PID"].is_object() && !later.contains_key("pid")))
        });
        if later.contains_key("UID") {
            match user.get("uid").and_then(py_int) {
                Some(0) => user.insert("UID".into(), "root".into()),
                _ => user.remove("UID"),
            };
        }
        let mut evo = self.not_genuine(&user, &id, of);
        if let Some(o) = evo.as_object_mut() {
            o.insert("Forged".into(), Value::Object(later));
        }
        put_event(ev, evo);
        true
    }

    /// A record in the name of this project that a process in a container or a step of a build has sent: none of its programs runs there. Or one in the name of
    /// the container watcher that somebody else has sent, or that came by way of auditctl(8), which the watcher does not use. It is told as what it is, and
    /// nothing in it is believed (DET-193).
    fn forged(&mut self, ev: &mut Map<String, Value>) -> bool {
        let Some(user) = ev.get("USER").and_then(|u| u.as_object()).filter(|_| !self.learning && !ev.contains_key("EVENT")) else { return false };
        let Some(text) = detect::user_text(ev).filter(|t| t.starts_with(PROJECT)) else { return false };
        let Some(id) = ev.get("ID").and_then(|i| i.as_str()) else { return false };
        let pid = user.get("pid").and_then(py_int);
        // Laurel knows it also when the process is gone
        let of = container::of(user).or_else(|| self.det.inside(pid?, id));
        let genuine = || if text.starts_with(detect::CONTAINERS) { user["msg"].is_string() && container::may_be_the_watcher(user) } else { container::may_be_of_the_host(user) };
        if of.is_none() && genuine() {
            return false;
        }
        let (user, id) = (user.clone(), id.to_string());
        let evo = self.not_genuine(&user, &id, of);
        put_event(ev, evo);
        true
    }

    /// EVENT of a forged record, with the process that sent it, whatever its text says. `of`: the container of that one.
    fn not_genuine(&mut self, user: &Map<String, Value>, id: &str, of: Option<container::Of>) -> Value {
        let mut evo = self.t.event_object(FORGED_ID, &[FORGED_DET.into()], &self.t.det_mitre.get(FORGED_DET).cloned().unwrap_or_default());
        if let Some(o) = evo.as_object_mut() {
            if let Some(c) = of {
                o.insert("Container".into(), Value::Object(self.containers.object(&c, true)));
            }
            if let Some(mut p) = user.get("pid").and_then(py_int).map(|p| self.det.sender(p, id)) {
                if let Some(name) = user.get("UID").cloned() {
                    p.insert("User".into(), name);
                }
                o.insert("Process".into(), Value::Object(p));
            }
        }
        evo
    }

    fn stat(&mut self, k: &str) {
        if let Some(v) = self.stats.get_mut(k) {
            *v += 1;
        } else {
            self.stats.insert(k.to_string(), 1);
        }
    }

    /// The command line in an exec event. Of a long one Laurel leaves out arguments in the middle and has an object with their number
    /// there, or it leaves out the last ones and has nothing there (lab): there is a mark at both places.
    fn own_argv(ev: &Map<String, Value>) -> Option<Vec<String>> {
        let list = |rec: &str| ev.get(rec)?.get("ARGV")?.as_array();
        let Some(all) = list("EXECVE") else {
            return list("PROCTITLE")?.iter().map(|x| x.as_str().map(String::from)).collect();
        };
        let mut left_out = 0;
        // a list with anything else is not a command line
        let mut argv = all.iter().map(|x| {
            x.as_str().map(String::from).or_else(|| {
                let n = x.get("skipped_args")?.as_u64()?;
                left_out += n;
                Some(format!("{}: args={}, bytes={} >>>", MARK, n, x.get("skipped_bytes")?))
            })
        }).collect::<Option<Vec<_>>>()?;
        let known = argv.len() as u64 - u64::from(left_out > 0) + left_out;
        if let Some(n) = ev["EXECVE"].get("argc").and_then(|n| n.as_u64()).filter(|n| *n > known) {
            argv.push(format!("{}: args={} >>>", MARK, n - known));
        }
        Some(argv)
    }

    /// Cache key of the entry for an event ID, after reading /proc if needed; None when unknown.
    fn lookup(&mut self, eid: &str, pid: &Lazy<Option<i64>>, comm: &Lazy<CommCheck>, recent: bool) -> bool {
        if self.cache.contains(eid) {
            return true;
        }
        if recent {
            if let Some(p) = pid.get() {
                let c = comm.get();
                if let Some(argv) = read_proc(p, &c) {
                    self.cache.put(eid, argv, "proc");
                    return self.cache.contains(eid);
                }
            }
        }
        false
    }
}
