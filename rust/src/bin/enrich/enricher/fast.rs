//! Fast path: cached JSON fragments spliced into Laurel's line. Of exec events and created files only the fields that are
//! needed are decoded (pick.rs).

use std::collections::HashMap;
use auditd_modular::now_s;
use regex::bytes::Regex;
use serde_json::{Map, Value};
use auditd_modular::pick::pick;
use crate::file_drop::{dropped_executable, file_object, DROP_KEY, FILE_DROP_DET};
use crate::history::HISTORY_KEY;
use crate::inject::INJECT_KEY;
use crate::openhow::{CONNECTIONS_KEY, LOG_WRITE_KEY};
use crate::json::{clearly_valid_json, memfind, py_int, trim_quotes};
use crate::procfs::{comm_check, CommCheck, event_time, is_recent};
use crate::tables::{event_fragment, Kind};
use crate::tamper::{EXE_BUSY_KEY, PROC_MEM_KEY};
use super::{Enricher, Lazy};

pub(super) struct Re {
    id: Regex,
    scfields: Regex,
    ppid: Regex,
    spawned: Regex,
    pid: Regex,
    scfields_lit: memchr::memmem::Finder<'static>,
    ppid_lit: memchr::memmem::Finder<'static>,
    spawned_lit: memchr::memmem::Finder<'static>,
    pid_lit: memchr::memmem::Finder<'static>,
    pidnum: Regex,
    ppidnum: Regex,
    comm: Regex,
    web: Regex,
}

impl Re {
    /// The patterns; (?-u): bytes, like Python's bytes patterns. Laurel's SYSCALL record starts with these
    /// fields in this order (lab-observed in 83 855 of 83 855 events).
    pub(super) fn new() -> Re {
        let r = |p: &str| Regex::new(&format!("(?-u){}", p)).unwrap();
        Re {
            id: r(r#"^\{"ID":"([^"\\]+)""#),
            scfields: r(r#"^"key":(null|"(?:[^"\\]|\\.)*"),"ARGV":\[([^\]]*)\],"ARCH":"[^"\\]*","SYSCALL":"([^"\\]*)""#),
            // anchored: tried only where the literal prefix is (find_anchored)
            ppid: r(r#"^"PPID":\{"EVENT_ID":"([^"\\]+)"\}"#),
            spawned: r(r#"^"SPAWNED_BY":\{"EVENT_ID":"([^"\\]+)"([^{}]*)\}"#),
            // "PID" cannot match inside "PPID": the key must start right after a quote
            pid: r(r#"^"PID":\{"EVENT_ID":"([^"\\]+)"\}"#),
            scfields_lit: memchr::memmem::Finder::new(b"\"key\":").into_owned(),
            ppid_lit: memchr::memmem::Finder::new(b"\"PPID\":{\"EVENT_ID\":\"").into_owned(),
            spawned_lit: memchr::memmem::Finder::new(b"\"SPAWNED_BY\":{\"EVENT_ID\":\"").into_owned(),
            pid_lit: memchr::memmem::Finder::new(b"\"PID\":{\"EVENT_ID\":\"").into_owned(),
            pidnum: r(r#""pid":(\d+)"#),
            ppidnum: r(r#""ppid":(\d+)"#),
            comm: r(r#""comm":("(?:[^"\\]|\\.)*")"#),
            web: r(crate::web_exec::HINT),
        }
    }
}

struct Obj<'h> {
    base: usize,
    c: regex::bytes::Captures<'h>,
}

#[derive(Clone, Copy)]
struct Span<'h> {
    s: &'h [u8],
    end: usize,
}

impl<'h> Span<'h> {
    fn as_bytes(&self) -> &'h [u8] {
        self.s
    }
    fn end(&self) -> usize {
        self.end
    }
}

impl<'h> Obj<'h> {
    fn span(&self, n: usize) -> Span<'h> {
        let m = self.c.get(n).unwrap();
        Span { s: m.as_bytes(), end: self.base + m.end() }
    }
}

/// The leftmost match of an anchored pattern at or after `from`, trying only where its literal prefix occurs:
/// the same match an unanchored search would find (every match starts with the literal).
fn find_anchored<'h>(rx: &Regex, lit: &memchr::memmem::Finder, ln: &'h [u8], from: usize) -> Option<Obj<'h>> {
    let mut at = from.min(ln.len());
    while let Some(p) = lit.find(&ln[at..]) {
        let base = at + p;
        if let Some(c) = rx.captures(&ln[base..]) {
            return Some(Obj { base, c });
        }
        at = base + 1;
    }
    None
}

const HIT: [&str; 3] = ["hit_PPID", "hit_SPAWNED_BY", "hit_PID"];
const MISS: [&str; 3] = ["miss_PPID", "miss_SPAWNED_BY", "miss_PID"];

fn field_ix(f: &str) -> usize {
    match f {
        "PPID" => 0,
        "SPAWNED_BY" => 1,
        _ => 2,
    }
}

/// A line enriched on the fast path.
pub(super) struct Fast {
    pub(super) line: Vec<u8>,
    pub(super) eid: i64,
    /// The fields of the event that the detections read, where they were decoded here
    pub(super) ev: Option<Map<String, Value>>,
}

const NET_SYSCALLS: &[&[u8]] = &[b"connect", b"bind", b"sendto", b"sendmsg", b"sendmmsg", b"socketcall"];

impl Enricher {
    /// Fast path on the raw line (see the module comment). None: the line is for the reference path; the cache, the counters
    /// and the file system are as before.
    pub(super) fn fast(&mut self, ln: &[u8], next: &[u8]) -> Option<Fast> {
        let re = self.re.clone();
        let m = match re.id.captures(ln) {
            Some(m) => m,
            // not Laurel's shape (ID first): an ID the pattern does not take, ID later in the line, a space before
            // it, or no JSON at all: the reference path decides (a line it cannot parse is written unchanged)
            None => return None,
        };
        let m_end = m.get(0).unwrap().end();
        // Cheap checks of Laurel's shape, instead of a full JSON check (that costs 25-35% more CPU, lab 2026-12-15):
        // a line that does not end with '}' (text after it, or a line cut short), a second "ID": (a cut line followed
        // by the next one, or ID twice: json.loads keeps the last), or an EVENT key already there. The reference path
        // decides; none of the 55 530 lab lines of 2026-12-15 has any of these. A line broken inside (a missing
        // brace, an extra comma) still takes the fast path: docs/design.md, "Lines of an unexpected shape".
        if ln.last() != Some(&b'}') || memfind(&ln[m_end..], b"\"ID\":").is_some() || memfind(ln, b"\"EVENT\":").is_some() {
            return None;
        }
        // a SYSCALL record twice at the top level: the full parse keeps the last; and a line that is not valid JSON
        // is written as it is, with no EVENT (docs/design.md)
        let sk = b"\"SYSCALL\":{";
        if let Some(p) = memfind(ln, sk) {
            if memfind(&ln[p + sk.len()..], sk).is_some() {
                return None;
            }
        }
        if !clearly_valid_json(ln) {
            return None;
        }
        let i = m_end + 1;
        if !ln.get(i..).map_or(false, |r| r.starts_with(b"\"SYSCALL\":{")) || memfind(ln, b"\"BPRM_FCAPS\":").is_some()
            || memfind(ln, b"\"TTY\":").is_some()
        {
            return None; // first record is not SYSCALL, BPRM_FCAPS, or terminal input (EventID 134): parse
        }
        let f = match find_anchored(&re.scfields, &re.scfields_lit, ln, i) {
            Some(f) => f,
            None => return None,
        };
        let keyb = f.span(1).as_bytes();
        let argsb = f.span(2).as_bytes();
        let name = f.span(3).as_bytes();
        if NET_SYSCALLS.contains(&name) {
            return None; // EVENT.Process/Network need the parsed event
        }
        if name == b"openat2" {
            return None; // its flags are in another record (openhow.rs)
        }
        let name_s = std::str::from_utf8(name).unwrap_or("");
        let pos = match self.t.syscall_ids.get(name_s) {
            Some(Kind::Open) => self.t.open_flags_arg.get(name_s).copied(),
            Some(Kind::Mknod) => self.t.mknod_mode_arg.get(name_s).copied(),
            _ => None,
        };
        let part = pos.and_then(|p| argsb.split(|&b| b == b',').nth(p));
        // key: (syscall, key, the one argument that matters), each with its length in front
        self.ck.clear();
        for x in [Some(name), Some(keyb), part] {
            match x {
                Some(x) => {
                    self.ck.extend_from_slice(&(x.len() as u32).to_le_bytes());
                    self.ck.extend_from_slice(x);
                }
                None => self.ck.extend_from_slice(&u32::MAX.to_le_bytes()),
            }
        }
        let (mut eid, mut ev_frag) = match self.ev_frags.get(&self.ck[..]) {
            Some(f) => f.clone(),
            None => {
                let name_s = String::from_utf8_lossy(name).into_owned();
                let key: Option<String> = if keyb == b"null" {
                    None
                } else {
                    match serde_json::from_slice::<Value>(keyb) {
                        Ok(Value::String(s)) => Some(s),
                        _ => return None,
                    }
                };
                let args: Vec<Value> = if argsb.is_empty() {
                    vec![]
                } else {
                    argsb.split(|&b| b == b',').map(|a| {
                        let a = trim_quotes(a);
                        Value::from(String::from_utf8_lossy(a).into_owned())
                    }).collect()
                };
                let (eid, dets, mitre) = self.t.classify(&[], Some(&name_s), key.as_deref(), Some(&args), None, None);
                let fr = (eid, std::rc::Rc::new(event_fragment(&self.t.event_object(eid, &dets, &mitre))));
                if self.ev_frags.len() < 20000 {
                    self.ev_frags.insert(self.ck.clone(), fr.clone());
                }
                fr
            }
        };
        // adjtimex(2) and clock_adjtime(2) that only read the clock are left out (129, reference.rs); module loads (6,
        // EVENT.Module), module 27 (25), the ptrace write rules of module 20 (8, EVENT.Injection), log writes and history
        // files: decided on the parsed event
        let key_is = |k: &str| keyb.len() == k.len() + 2 && &keyb[1..keyb.len() - 1] == k.as_bytes();
        if matches!(eid, 6 | 129) || [PROC_MEM_KEY, EXE_BUSY_KEY, LOG_WRITE_KEY, CONNECTIONS_KEY, INJECT_KEY, HISTORY_KEY].iter().any(|k| key_is(k)) {
            return None;
        }
        // a program started by a web user or by something a web server started (DET-091): decided on the parsed event
        if eid == 1 && re.web.is_match(ln) {
            return None;
        }
        // module 36 (EventID 11, or 29 by the file's first bytes)
        let mut ev = None;
        if eid == 11 && key_is(DROP_KEY) && !self.learning {
            let e = pick(ln, &self.created, |record| record == b"PROCTITLE")?;
            // what the EventID was made from is what a full parse finds (it takes the last of a field that comes twice)
            let sc = |k: &str| e.get("SYSCALL").and_then(|s| s.get(k));
            let flag = pos.and_then(|p| sc("ARGV")?.get(p)?.as_str()).map(|s| s.as_bytes());
            if sc("key").and_then(|k| k.as_str()) != Some(DROP_KEY) || sc("SYSCALL").and_then(|n| n.as_str()) != Some(name_s) || flag != part.map(trim_quotes) {
                return None;
            }
            ev = Some(e);
        }
        let id = String::from_utf8_lossy(m.get(1).unwrap().as_bytes()).into_owned();
        let is_exec = memfind(ln, b"\"EXECVE\":{").is_some();
        if is_exec {
            // the whole line must be valid JSON (as for the Python version's json.loads), but only EXECVE and
            // PROCTITLE are decoded; a key repeated in the line counts with its last value, as in json.loads
            let recs: HashMap<String, &serde_json::value::RawValue> = match serde_json::from_slice(ln) {
                Ok(r) => r,
                Err(_) => return None,
            };
            let mut ev = Map::new();
            for k in ["EXECVE", "PROCTITLE"] {
                if let Some(raw) = recs.get(k) {
                    match serde_json::from_str::<Value>(raw.get()) {
                        Ok(v) => {
                            ev.insert(k.into(), v);
                        }
                        Err(_) => return None,
                    }
                }
            }
            if let Some(argv) = Self::own_argv(&ev) {
                self.cache.put(&id, argv, "exec");
            }
        }
        let mut objs = Vec::with_capacity(3);
        for (rx, lit, key) in [(&re.ppid, &re.ppid_lit, &b"\"PPID\":{"[..]), (&re.spawned, &re.spawned_lit, &b"\"SPAWNED_BY\":{"[..]),
                               (&re.pid, &re.pid_lit, &b"\"PID\":{"[..])] {
            let mm = find_anchored(rx, lit, ln, i);
            if mm.is_none() && memfind(&ln[i.min(ln.len())..], key).is_some() {
                return None;
            }
            objs.push(mm);
        }
        // from here on the line stays on this path
        if let Some(f) = ev.as_ref().and_then(|e| dropped_executable(e, &mut self.drop, next)) {
            let mut o = self.t.event_object(29, &[FILE_DROP_DET.to_string()], &[]);
            o["File"] = Value::Object(file_object(f));
            (eid, ev_frag) = (29, std::rc::Rc::new(event_fragment(&o)));
        }
        let (pp, sb, pd) = (&objs[0], &objs[1], &objs[2]);
        fn g<'h>(c: &Option<Obj<'h>>, n: usize) -> Option<Span<'h>> {
            c.as_ref().map(|c| c.span(n))
        }
        let sb_obj = || -> Map<String, Value> {
            // decoded only when the cache misses; a bad shape gives {} (no /proc guard -> no /proc read)
            let (Some(a), Some(b)) = (g(sb, 1), g(sb, 2)) else { return Map::new() };
            let mut j = b"{\"EVENT_ID\":\"".to_vec();
            j.extend_from_slice(a.as_bytes());
            j.push(b'"');
            j.extend_from_slice(b.as_bytes());
            j.push(b'}');
            match serde_json::from_slice::<Value>(&j) {
                Ok(Value::Object(o)) => o,
                _ => Map::new(),
            }
        };
        let sb_pid = || sb.as_ref().and_then(|_| sb_obj().get("pid").and_then(py_int));
        let sb_comm = || if sb.is_some() { comm_check(sb_obj().get("comm")) } else { None };
        let same = matches!((g(pp, 1), g(sb, 1)), (Some(a), Some(b)) if a.as_bytes() == b.as_bytes());
        let recent = is_recent(event_time(&id), now_s(), self.proc_max_age);
        let num = |rx: &Regex| -> Option<i64> {
            rx.captures_at(ln, i).and_then(|c| std::str::from_utf8(c.get(1).unwrap().as_bytes()).ok()?.parse().ok())
        };
        let comm_of_syscall = || -> CommCheck {
            match re.comm.captures_at(ln, i) {
                None => None,
                Some(c) => match serde_json::from_slice::<Value>(c.get(1).unwrap().as_bytes()) {
                    Ok(v) => comm_check(Some(&v)),
                    Err(_) => Some(Some(String::new())),
                },
            }
        };
        let mut inserts: Vec<(usize, std::rc::Rc<Vec<u8>>)> = vec![(m_end, ev_frag)];
        // one field at a time, lookup then fragment, like the Python version (same LRU order and trimming)
        let mut jobs: Vec<(&str, String, Lazy<Option<i64>>, Lazy<CommCheck>, usize)> = Vec::new();
        if let Some(p) = g(pp, 0) {
            let e = String::from_utf8_lossy(g(pp, 1).unwrap().as_bytes()).into_owned();
            if same {
                jobs.push(("PPID", e, Lazy::F(Box::new(sb_pid)), Lazy::F(Box::new(sb_comm)), p.end() - 1));
            } else {
                jobs.push(("PPID", e, Lazy::F(Box::new(|| num(&re.ppidnum))), Lazy::Val(None), p.end() - 1));
            }
        }
        if let (Some(s), false) = (g(sb, 0), same) {
            let e = String::from_utf8_lossy(g(sb, 1).unwrap().as_bytes()).into_owned();
            jobs.push(("SPAWNED_BY", e, Lazy::F(Box::new(sb_pid)), Lazy::F(Box::new(sb_comm)), s.end() - 1));
        }
        if let (Some(p), false) = (g(pd, 0), is_exec) {
            // PID.EVENT_ID == ID: forked process, see enrich()
            let e = String::from_utf8_lossy(g(pd, 1).unwrap().as_bytes()).into_owned();
            jobs.push(("PID", e, Lazy::F(Box::new(|| num(&re.pidnum))), Lazy::F(Box::new(comm_of_syscall)), p.end() - 1));
        }
        for (field, e, pid, comm, at) in &jobs {
            let hit = self.lookup(e, pid, comm, recent);
            self.stat(if hit { HIT[field_ix(field)] } else { MISS[field_ix(field)] });
            if hit {
                if let Some(fr) = self.cache.fragment(e) {
                    inserts.push((*at, fr));
                }
            }
        }
        drop(jobs);
        inserts.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        let extra: usize = inserts.iter().map(|x| x.1.len()).sum();
        let mut out = Vec::with_capacity(ln.len() + extra);
        // apply from the end: ascending order on a copy is simpler and gives the same bytes
        let mut asc = inserts;
        asc.reverse();
        let mut last = 0;
        for (pos, frag) in &asc {
            out.extend_from_slice(&ln[last..*pos]);
            out.extend_from_slice(frag);
            last = *pos;
        }
        out.extend_from_slice(&ln[last..]);
        Some(Fast { line: out, eid, ev })
    }
}
