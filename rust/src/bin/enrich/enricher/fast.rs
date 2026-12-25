//! Fast path: cached JSON fragments spliced into Laurel's line. Of program starts and of created and renamed files only the
//! fields that are needed are decoded (pick.rs).

use auditd_modular::container::owner_of;
use auditd_modular::now_s;
use auditd_modular::pick::{fields, pick, text_end};
use memchr::{memchr, memchr2, memchr3, memmem::Finder};
use regex::bytes::Regex;
use serde_json::{Map, Value};
use crate::container::Of;
use crate::file_drop::{dropped_executable, file_object, DROP_KEY, FILE_DROP_DET};
use crate::history::HISTORY_KEY;
use crate::inject::INJECT_KEY;
use crate::openhow::{CONNECTIONS_KEY, LOG_WRITE_KEY};
use crate::json::{clearly_valid_json, memfind, py_int, trim_quotes};
use crate::procfs::{comm_check, CommCheck, event_time, is_recent};
use crate::tables::{event_fragment, Kind};
use crate::tamper::{EXE_BUSY_KEY, PROC_MEM_KEY};
use super::{Enricher, Lazy};

/// What fast() looks for in a line. Laurel's SYSCALL record has its fields in a fixed order (lab-observed in 83 855 of 83 855
/// events): each is taken where its name is, if it has the form that the patterns in the tests give.
pub(super) struct Search {
    key: Finder<'static>,
    ppid: Finder<'static>,
    spawned: Finder<'static>,
    pid: Finder<'static>,
    web: Regex,
}

impl Search {
    pub(super) fn new() -> Search {
        Search {
            key: Finder::new("\"key\":"),
            ppid: Finder::new("\"PPID\":{\"EVENT_ID\":\""),
            spawned: Finder::new("\"SPAWNED_BY\":{\"EVENT_ID\":\""),
            // not inside "PPID": the name starts right after a quote
            pid: Finder::new("\"PID\":{\"EVENT_ID\":\""),
            // (?-u): bytes
            web: Regex::new(&format!("(?-u){}", crate::web_exec::HINT)).unwrap(),
        }
    }
}

/// The first place at or after `from` that starts with `name` and where `take`, given what follows the name, finds its form.
fn find<'h, T>(name: &Finder, ln: &'h [u8], from: usize, take: impl Fn(&'h [u8], usize) -> Option<T>) -> Option<T> {
    let mut at = from;
    while let Some(p) = name.find(ln.get(at..)?) {
        let end = at + p + name.needle().len();
        if let Some(x) = take(&ln[end..], end) {
            return Some(x);
        }
        at += p + 1;
    }
    None
}

/// The text up to the quote that ends it; None when there is a backslash in it.
fn plain(b: &[u8]) -> Option<&[u8]> {
    memchr2(b'"', b'\\', b).filter(|n| b[*n] == b'"').map(|n| &b[..n])
}

/// The text that starts here, with its quotes.
fn quoted(b: &[u8]) -> Option<&[u8]> {
    b.first().filter(|c| **c == b'"').and_then(|_| text_end(b, 0)).map(|n| &b[..n])
}

/// The digits that start here, one at least.
fn digits(b: &[u8]) -> Option<&[u8]> {
    Some(b.iter().take_while(|c| c.is_ascii_digit()).count()).filter(|n| *n > 0).map(|n| &b[..n])
}

/// ID, and the place after it.
fn line_id(ln: &[u8]) -> Option<(&[u8], usize)> {
    const START: &[u8] = b"{\"ID\":\"";
    let id = plain(ln.strip_prefix(START)?).filter(|id| !id.is_empty())?;
    Some((id, START.len() + id.len() + 1))
}

/// The fields after "key": the key as it is written (a text with its quotes, or null), ARGV without its brackets, and SYSCALL.
fn call(b: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let key = if b.starts_with(b"null") { &b[..4] } else { quoted(b)? };
    let b = b[key.len()..].strip_prefix(b",\"ARGV\":[")?;
    let args = &b[..memchr(b']', b)?];
    let b = b[args.len()..].strip_prefix(b"],\"ARCH\":\"")?;
    let b = b[plain(b)?.len()..].strip_prefix(b"\",\"SYSCALL\":\"")?;
    Some((key, args, plain(b)?))
}

/// An object of SYSCALL that names a process: PPID, PID, or SPAWNED_BY, which has more fields than EVENT_ID.
#[derive(Debug, PartialEq)]
struct Process<'h> {
    id: &'h [u8],
    more: &'h [u8],
    /// where its closing brace is
    end: usize,
}

/// PPID or, with `more`, SPAWNED_BY. `b`: what follows `"EVENT_ID":"`, at `at` in the line.
fn process(b: &[u8], at: usize, more: bool) -> Option<Process<'_>> {
    let id = plain(b).filter(|id| !id.is_empty())?;
    let rest = &b[id.len() + 1..];
    let mut n = 0;
    loop {
        n += memchr3(b'"', b'{', b'}', &rest[n..])?;
        match rest[n] {
            // a brace inside a text is not the end: a program can have one in its name
            b'"' if more => n = text_end(rest, n)?,
            b'}' if more || n == 0 => break,
            _ => return None,
        }
    }
    Some(Process { id, more: &rest[..n], end: at + id.len() + 1 + n })
}

/// What Laurel writes of PID behind EVENT_ID: the container and the systemd services that the process is in, when it is in one
/// (`container` and `systemd` in laurel/config.toml): the ID of the container, and the place behind both.
fn place(b: &[u8]) -> (Option<&[u8]>, usize) {
    const CONTAINER: &[u8] = b",\"container\":{\"id\":\"";
    const SERVICES: &[u8] = b",\"systemd_service\":[";
    let container = b.strip_prefix(CONTAINER).and_then(plain).filter(|id| !id.is_empty() && b[CONTAINER.len() + id.len()..].starts_with(b"\"}"));
    let n = container.map_or(0, |id| CONTAINER.len() + id.len() + 2);
    // a list of texts, one at least
    let services = || {
        let mut at = n + b[n..].strip_prefix(SERVICES).map(|_| SERVICES.len())?;
        loop {
            at = b.get(at).filter(|c| **c == b'"').and_then(|_| text_end(b, at))?;
            match b.get(at)? {
                b',' => at += 1,
                b']' => return Some(at + 1),
                _ => return None,
            }
        }
    };
    (container, services().unwrap_or(n))
}

/// The first of the services there: whether a user of the host has named the container (container::Of).
fn first_service(b: &[u8]) -> Option<&str> {
    const SERVICES: &[u8] = b",\"systemd_service\":[\"";
    // the ID of a container has no quote in it, so what is found first is the field itself
    let at = memfind(b, SERVICES)? + SERVICES.len();
    std::str::from_utf8(plain(&b[at..])?).ok()
}

/// PID, `b` and `at` as for process().
fn own(b: &[u8], at: usize) -> Option<Process<'_>> {
    let id = plain(b).filter(|id| !id.is_empty())?;
    let rest = &b[id.len() + 1..];
    let n = place(rest).1;
    (rest.get(n) == Some(&b'}')).then(|| Process { id, more: &rest[..n], end: at + id.len() + 1 + n })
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
        let search = self.search.clone();
        // not Laurel's shape (ID first): an ID with a backslash or without text, ID later in the line, a space before
        // it, or no JSON at all: the reference path decides (a line it cannot parse is written unchanged)
        let (id, m_end) = line_id(ln)?;
        let i = m_end + 1;
        if !ln.get(i..).map_or(false, |r| r.starts_with(b"\"SYSCALL\":{")) {
            return None; // the first record is not SYSCALL
        }
        let (keyb, argsb, name) = find(&search.key, ln, i, |b, _| call(b))?;
        // Decided on the parsed event, so told before the checks that read the whole line: connections (EVENT.Process and
        // EVENT.Network), openat2 (its flags are in another record, openhow.rs), module 27 (25), the ptrace write rules of
        // module 20 (8, EVENT.Injection), log writes and history files
        let key_is = |k: &str| keyb.len() == k.len() + 2 && &keyb[1..keyb.len() - 1] == k.as_bytes();
        if NET_SYSCALLS.contains(&name) || name == b"openat2"
            || [PROC_MEM_KEY, EXE_BUSY_KEY, LOG_WRITE_KEY, CONNECTIONS_KEY, INJECT_KEY, HISTORY_KEY].iter().any(|k| key_is(k))
        {
            return None;
        }
        // Cheap checks of Laurel's shape, instead of a full JSON check (that costs 25-35% more CPU, lab 2026-12-15):
        // a line that does not end with '}' (text after it, or a line cut short), a second "ID": (a cut line followed
        // by the next one, or ID twice: json.loads keeps the last), or an EVENT key already there. The reference path
        // decides; none of the 55 530 lab lines of 2026-12-15 has any of these. A line broken inside (a missing
        // brace, an extra comma) still takes the fast path: docs/design.md, "Lines of an unexpected shape".
        if ln.last() != Some(&b'}') || memfind(&ln[m_end..], b"\"ID\":").is_some() || memfind(ln, b"\"EVENT\":").is_some() {
            return None;
        }
        // a SYSCALL record twice at the top level: the full parse keeps the last; BPRM_FCAPS, or terminal input (EventID
        // 134): parse
        if memfind(&ln[i + 1..], b"\"SYSCALL\":{").is_some() || memfind(ln, b"\"BPRM_FCAPS\":").is_some() || memfind(ln, b"\"TTY\":").is_some() {
            return None;
        }
        // a line that is not valid JSON is written as it is, with no EVENT (docs/design.md)
        if !clearly_valid_json(ln) {
            return None;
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
        // EVENT.Module): decided on the parsed event
        if matches!(eid, 6 | 129) {
            return None;
        }
        // a program started by a web user or by something a web server started (DET-091): decided on the parsed event
        if eid == 1 && search.web.is_match(ln) {
            return None;
        }
        // what the detections read of the event, decoded (a field that comes twice in the line counts with its last value)
        let is_exec = memfind(ln, b"\"EXECVE\":{").is_some();
        let mut ev = None;
        if eid == 11 && key_is(DROP_KEY) && !self.learning {
            // module 36 (EventID 11, or 29 by the file's first bytes)
            let e = pick(ln, &self.created, |record| record == b"PROCTITLE")?;
            // what the EventID was made from is what a full parse finds
            let sc = |k: &str| e.get("SYSCALL").and_then(|s| s.get(k));
            let flag = pos.and_then(|p| sc("ARGV")?.get(p)?.as_str()).map(|s| s.as_bytes());
            if sc("key").and_then(|k| k.as_str()) != Some(DROP_KEY) || sc("SYSCALL").and_then(|n| n.as_str()) != Some(name_s) || flag != part.map(trim_quotes) {
                return None;
            }
            ev = Some(e);
        } else if is_exec {
            ev = Some(fields(ln, &self.start)?);
        } else if eid == 100 && !self.learning {
            ev = Some(fields(ln, &self.created)?);
        }
        let id = String::from_utf8_lossy(id).into_owned();
        type Take = for<'h> fn(&'h [u8], usize) -> Option<Process<'h>>;
        let object = |name: &Finder, take: Take, key: &[u8]| {
            let p = find(name, ln, i, take);
            // such an object in another form: the reference path
            if p.is_none() && memfind(&ln[i..], key).is_some() { None } else { Some(p) }
        };
        let pp = object(&search.ppid, |b, at| process(b, at, false), b"\"PPID\":{")?;
        let sb = object(&search.spawned, |b, at| process(b, at, true), b"\"SPAWNED_BY\":{")?;
        let pd = object(&search.pid, own, b"\"PID\":{")?;
        // from here on the line stays on this path
        if is_exec {
            if let Some(argv) = ev.as_ref().and_then(Self::own_argv) {
                self.cache.put(&id, argv, "exec");
            }
            ev = ev.filter(|_| eid == 1);
        } else if let Some(f) = ev.as_ref().filter(|_| eid == 11).and_then(|e| dropped_executable(e, &mut self.drop, next)) {
            let mut o = self.t.event_object(29, &[FILE_DROP_DET.to_string()], &[]);
            o["File"] = Value::Object(file_object(f));
            (eid, ev_frag) = (29, std::rc::Rc::new(event_fragment(&o)));
        }
        if let Some((c, p)) = pd.as_ref().and_then(|p| Some((place(p.more).0?, p))) {
            // EVENT.Container, the last field of EVENT
            let of = Of { id: String::from_utf8_lossy(c).into_owned(), owner: first_service(p.more).and_then(owner_of) };
            let text = self.containers.text(&of, !self.learning);
            ev_frag = std::rc::Rc::new([&ev_frag[..ev_frag.len() - 1], &text[..], b"}"].concat());
        }
        let sb_obj = || -> Map<String, Value> {
            // decoded only when the cache misses; a bad shape gives {} (no /proc guard -> no /proc read)
            let Some(s) = &sb else { return Map::new() };
            match serde_json::from_slice::<Value>(&[&b"{\"EVENT_ID\":\""[..], s.id, b"\"", s.more, b"}"].concat()) {
                Ok(Value::Object(o)) => o,
                _ => Map::new(),
            }
        };
        let sb_pid = || sb.as_ref().and_then(|_| sb_obj().get("pid").and_then(py_int));
        let sb_comm = || if sb.is_some() { comm_check(sb_obj().get("comm")) } else { None };
        let same = matches!((&pp, &sb), (Some(a), Some(b)) if a.id == b.id);
        let recent = is_recent(event_time(&id), now_s(), self.proc_max_age);
        let num = |name: &str| find(&Finder::new(name), ln, i, |b, _| digits(b)).and_then(|n| std::str::from_utf8(n).ok()?.parse().ok());
        let comm_of_syscall = || -> CommCheck {
            let v = find(&Finder::new("\"comm\":"), ln, i, |b, _| quoted(b))?;
            match serde_json::from_slice::<Value>(v) {
                Ok(v) => comm_check(Some(&v)),
                Err(_) => Some(Some(String::new())),
            }
        };
        let mut inserts: Vec<(usize, std::rc::Rc<Vec<u8>>)> = vec![(m_end, ev_frag)];
        // one field at a time, lookup then fragment, like the Python version (same LRU order and trimming)
        let mut jobs: Vec<(&str, String, Lazy<Option<i64>>, Lazy<CommCheck>, usize)> = Vec::new();
        let text = |id: &[u8]| String::from_utf8_lossy(id).into_owned();
        if let Some(p) = &pp {
            if same {
                jobs.push(("PPID", text(p.id), Lazy::F(Box::new(sb_pid)), Lazy::F(Box::new(sb_comm)), p.end));
            } else {
                jobs.push(("PPID", text(p.id), Lazy::F(Box::new(|| num("\"ppid\":"))), Lazy::Val(None), p.end));
            }
        }
        if let Some(s) = sb.as_ref().filter(|_| !same) {
            jobs.push(("SPAWNED_BY", text(s.id), Lazy::F(Box::new(sb_pid)), Lazy::F(Box::new(sb_comm)), s.end));
        }
        if let Some(p) = pd.as_ref().filter(|_| !is_exec) {
            // PID.EVENT_ID == ID: forked process, see enrich()
            jobs.push(("PID", text(p.id), Lazy::F(Box::new(|| num("\"pid\":"))), Lazy::F(Box::new(comm_of_syscall)), p.end));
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_corpus::{corpus, mutations};

    /// Each matcher finds what its pattern finds, at the same place: in the lines of the corpus, and in lines with random changes.
    #[test]
    fn the_matchers_are_the_patterns() {
        let r = |p: &str| Regex::new(&format!("(?-u){}", p)).unwrap();
        let id = r(r#"^\{"ID":"([^"\\]+)""#);
        let key = r(r#""key":(null|"(?:[^"\\]|\\.)*"),"ARGV":\[([^\]]*)\],"ARCH":"[^"\\]*","SYSCALL":"([^"\\]*)""#);
        let spawned = r(r#""SPAWNED_BY":\{"EVENT_ID":"([^"\\]+)"((?:[^{}"]|"(?:[^"\\]|\\.)*")*)\}"#);
        let ppid = r(r#""PPID":\{"EVENT_ID":"([^"\\]+)"()\}"#);
        let pid = r(r#""PID":\{"EVENT_ID":"([^"\\]+)"((?:,"container":\{"id":"[^"\\]+"\})?(?:,"systemd_service":\["(?:[^"\\]|\\.)*"(?:,"(?:[^"\\]|\\.)*")*\])?)\}"#);
        let (ppidnum, pidnum) = (r(r#""ppid":(\d+)"#), r(r#""pid":(\d+)"#));
        let comm = r(r#""comm":("(?:[^"\\]|\\.)*")"#);
        let s = Search::new();
        let mut found = [0; 8];
        let mut same = |ln: &[u8]| {
            let first = line_id(ln);
            for from in [0, first.map_or(ln.len() / 2, |x| x.1)] {
                let c = |p: &Regex| p.captures_at(ln, from);
                let group = |p: &Regex| c(p).map(|c| c.get(1).unwrap().as_bytes());
                let object = |p: &Regex| c(p).map(|c| Process { id: c.get(1).unwrap().as_bytes(), more: c.get(2).unwrap().as_bytes(), end: c.get(0).unwrap().end() - 1 });
                let named = |name: &str, take: fn(&[u8]) -> Option<&[u8]>| find(&Finder::new(name), ln, from, |b, _| take(b));
                let ok = [
                    first == id.captures(ln).map(|c| (c.get(1).unwrap().as_bytes(), c.get(0).unwrap().end())),
                    find(&s.key, ln, from, |b, _| call(b)) == c(&key).map(|c| (c.get(1).unwrap().as_bytes(), c.get(2).unwrap().as_bytes(), c.get(3).unwrap().as_bytes())),
                    find(&s.spawned, ln, from, |b, at| process(b, at, true)) == object(&spawned),
                    find(&s.ppid, ln, from, |b, at| process(b, at, false)) == object(&ppid),
                    find(&s.pid, ln, from, own) == object(&pid),
                    named("\"ppid\":", digits) == group(&ppidnum),
                    named("\"pid\":", digits) == group(&pidnum),
                    named("\"comm\":", quoted) == group(&comm),
                ];
                assert!(ok.iter().all(|x| *x), "{:?} {}", ok, String::from_utf8_lossy(ln));
                for (n, p) in found.iter_mut().zip([&id, &key, &spawned, &ppid, &pid, &ppidnum, &pidnum, &comm]) {
                    *n += p.is_match_at(ln, from) as u32;
                }
            }
        };
        let short = r#"{"ID":"1.0:1","SYSCALL":{"ppid":5,"pid":6,"comm":"a\"b","key":"k\\","ARGV":["0x1","a"],"ARCH":"x","SYSCALL":"dup","PID":{"EVENT_ID":"1.0:1"},"PPID":{"EVENT_ID":"1.0:0"},"SPAWNED_BY":{"EVENT_ID":"1.0:0","pid":5}}}"#;
        let null = short.replace(r#""k\\""#, "null");
        let places = [r#","container":{"id":"ab"}"#, r#","systemd_service":["a","b\\\"]"]"#, r#","container":{"id":"ab"},"systemd_service":["c"]"#].map(|x| short.replace(r#""PID":{"EVENT_ID":"1.0:1""#, &format!(r#""PID":{{"EVENT_ID":"1.0:1"{}"#, x)));
        // the container of each, and none of a line without one
        let ids: Vec<_> = places.iter().map(|l| own(&l.as_bytes()[l.find(r#""PID":{"EVENT_ID":""#).unwrap() + 19..], 0).map(|p| place(p.more).0 == Some(b"ab"))).collect();
        assert_eq!(ids, [Some(true), Some(false), Some(true)]);
        let first = |s: &str| first_service(s.as_bytes()).map(String::from);
        assert_eq!((first(r#","container":{"id":"ab"},"systemd_service":["user@1000","x"]"#), first(r#","container":{"id":"ab"}"#), first("")), (Some("user@1000".into()), None, None));
        let places = places.map(Vec::from);
        let mut lines = corpus();
        lines.retain(|l| l.len() < 5000);
        lines.iter().for_each(|l| same(l));
        // a line has no line end inside
        for l in mutations(&lines, 4000).chain(mutations(&[short.into(), null.into()], 40000)).chain(mutations(&places, 60000)).filter(|l| !l.contains(&b'\n')) {
            same(&l);
        }
        assert!(found.iter().all(|n| *n > 1000), "{:?}", found);
    }
}
