//! auditd-modular-enrich: Auditd-Modular process command-line enricher.
//!
//! Laurel (v0.8.2) records a process's own command line (EXECVE.ARGV) but, for its parent, only the event ID,
//! pid, comm and exe (SYSCALL.PPID / SYSCALL.SPAWNED_BY). This service follows Laurel's JSON log and adds the
//! command line that each of those event IDs points to, so every event carries what Sysmon calls
//! ParentCommandLine (and, for non-exec events, the acting process's own CommandLine):
//!
//!   SYSCALL.PPID.ARGV / ARGV_STR         command line of the parent process (ppid)
//!   SYSCALL.SPAWNED_BY.ARGV / ARGV_STR   command line of the process that spawned this one; only when it is a
//!                                        different process than PPID (after an exec without fork)
//!   SYSCALL.PID.ARGV / ARGV_STR          command line of the acting process (non-exec events only)
//!   ...ARGV_SOURCE = "proc"              only when the value was read from /proc instead of a logged exec
//!   EVENT {EventID, EventName, DET, MITRE}  Sysmon-style event type, right after ID on every event
//!                                        (docs/event-ids.md is the specification; rust/tables.json follows it)
//!   EVENT.Process, EVENT.Network         for EventIDs 3 and 125 only (docs/event-ids.md)
//!
//! How an event ID is resolved:
//!   1. Laurel sets PID/PPID/SPAWNED_BY.EVENT_ID to the event in which that process was last exec'd (lab-observed,
//!      inferred: laurel(8) only says "the first event ID referring to the parent process or its start time").
//!      Every successful execve is logged (rules.d/10-process-tree.rules), so the ID is usually an exec event
//!      already read: its EXECVE.ARGV is the answer.
//!   2. A process that forked without exec or started before Laurel has an ID that is not an exec event, or no ID
//!      but a START_TIME (keyed "start:<START_TIME>:<pid>"). If the event is recent (default: < 10 s old) and the
//!      process is still alive, its /proc/<pid>/cmdline is read (proc(5)). For SPAWNED_BY the comm in
//!      /proc/<pid>/comm must match the logged comm (guards against pid reuse).
//!   3. Otherwise no ARGV is added.
//!
//! Two paths give the same bytes: the fast path splices cached JSON fragments into Laurel's line and parses only
//! exec events; the reference path (--slow, and any line the fast path does not cover) parses every event and
//! writes it again. Both reproduce the output of the earlier Python version byte for byte (docs/design.md,
//! "Implementation (Rust)").
//!
//! Input:  Laurel's log (default /var/log/laurel/audit.log), followed across Laurel's renaming rotation.
//! Output: the same events, one JSON object per line, with the fields above added (default
//!         /var/log/auditd-modular/audit.log, rotated by size like Laurel's log). The SIEM reads this file.
//! State:  read position (state.json) and recent command lines (state.json.argv) in
//!         /var/lib/auditd-modular-enrich, same format as the Python version.
//! Config: events the config file (/etc/auditd-modular/config.toml, docs/config.md) excludes are dropped (or, in
//!         test mode, marked with EVENT.ConfigTest) after enrichment; SIGHUP reloads the file.
//!
//! Sources: laurel(8) v0.8.2 https://github.com/threathunters-io/laurel/blob/v0.8.2/man/laurel.8.md
//!          proc(5) /proc/pid/cmdline, /proc/pid/comm https://man7.org/linux/man-pages/man5/proc.5.html
//!          Sysmon Event ID 1 ParentCommandLine https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon

use auditd_modular::config::{self, Decision, Config};
use auditd_modular::{audit_user, install_reload_signal, install_signals, laurel_decode, laurel_encode, now_s,
                     reload_pending, sleep_s, stop_signal, take_reload};
use regex::bytes::Regex;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
use std::time::Instant;

/// FxHash (rustc's hasher): the maps here are keyed by event IDs and syscall names from the kernel, so a
/// hash-flooding-resistant hasher (SipHash, the default) only costs time.
#[derive(Default, Clone, Copy)]
struct Fx(u64);

impl std::hash::Hasher for Fx {
    fn write(&mut self, bytes: &[u8]) {
        for c in bytes.chunks(8) {
            let mut w = [0u8; 8];
            w[..c.len()].copy_from_slice(c);
            self.0 = (self.0.rotate_left(5) ^ u64::from_le_bytes(w)).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
        }
    }
    fn write_u8(&mut self, i: u8) {
        self.write(&[i]);
    }
    fn write_usize(&mut self, i: usize) {
        self.0 = (self.0.rotate_left(5) ^ i as u64).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }
    fn finish(&self) -> u64 {
        self.0
    }
}

type FastMap<K, V> = HashMap<K, V, std::hash::BuildHasherDefault<Fx>>;

const SAVE_EVERY: f64 = 30.0; // read position (a few bytes)
const ARGV_SAVE_EVERY: f64 = 300.0; // command lines: only when changed
const POLL: f64 = 0.2;
const CONFIG_REPORT_EVERY: f64 = 3600.0; // config counters (docs/config.md section 9)
const TABLES: &str = include_str!("../../tables.json");

// ------------------------------------------------------------------ JSON as Python's json.dumps writes it

/// A JSON string as Python's json.dumps(s, ensure_ascii=False) writes it.
fn js_str(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    let bytes = s.as_bytes();
    let mut run = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if b >= 0x20 && b != b'"' && b != b'\\' {
            continue;
        }
        out.extend_from_slice(&bytes[run..i]);
        run = i + 1;
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0c => out.extend_from_slice(b"\\f"),
            _ => out.extend_from_slice(format!("\\u{:04x}", b).as_bytes()),
        }
    }
    out.extend_from_slice(&bytes[run..]);
    out.push(b'"');
}

/// A value as json.dumps(v, ensure_ascii=False, separators=(",", ":")) writes it (numbers keep their text).
fn js_val(out: &mut Vec<u8>, v: &Value) {
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => out.extend_from_slice(n.to_string().as_bytes()),
        Value::String(s) => js_str(out, s),
        Value::Array(a) => {
            out.push(b'[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                js_val(out, x);
            }
            out.push(b']');
        }
        Value::Object(m) => {
            out.push(b'{');
            for (i, (k, x)) in m.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                js_str(out, k);
                out.push(b':');
                js_val(out, x);
            }
            out.push(b'}');
        }
    }
}

fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::Number(n)) => n.as_f64().map_or(true, |f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
        Some(Value::Bool(true)) => true,
    }
}

fn not_none(v: Option<&Value>) -> bool {
    !matches!(v, None | Some(Value::Null))
}

/// Python's == for two JSON values (1 == 1.0).
fn py_eq(a: Option<&Value>, b: Option<&Value>) -> bool {
    let n = |v: Option<&Value>| v.cloned().unwrap_or(Value::Null);
    match (n(a), n(b)) {
        (Value::Number(x), Value::Number(y)) => x.to_string() == y.to_string() || x.as_f64() == y.as_f64(),
        (Value::Bool(x), Value::Number(y)) | (Value::Number(y), Value::Bool(x)) => y.as_f64() == Some(x as i64 as f64),
        (x, y) => x == y,
    }
}

/// Python's "%s" % v.
fn py_str(v: &Value) -> String {
    match v {
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Python's int(v), or None.
fn py_int(v: &Value) -> Option<i64> {
    match v {
        Value::Bool(b) => Some(*b as i64),
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().filter(|f| f.is_finite()).map(|f| f.trunc() as i64)),
        Value::String(s) => {
            let t = s.trim();
            let t = t.strip_prefix('+').unwrap_or(t);
            if t.starts_with('_') || t.ends_with('_') || t.contains("__") {
                return None;
            }
            t.replace('_', "").parse::<i64>().ok()
        }
        _ => None,
    }
}

/// Python's int(s, 16), or None.
fn hex_arg(v: Option<&Value>) -> Option<i128> {
    let s = match v {
        Some(Value::String(s)) => s.trim(),
        _ => return None,
    };
    let (neg, s) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if s.is_empty() || s.starts_with('_') || s.ends_with('_') || s.contains("__") {
        return None;
    }
    let n = i128::from_str_radix(&s.replace('_', ""), 16).ok()?;
    Some(if neg { -n } else { n })
}

// ------------------------------------------------------------------ EventID tables (rust/tables.json)

enum Cond {
    None,
    Unit(Vec<String>),
    UnitOther,
    Prefix(String),
}

#[derive(Clone, PartialEq)]
enum Kind {
    Id(i64),
    Open,
    Mknod,
    Key,
}

struct Tables {
    names: HashMap<i64, String>,
    audit_units: Vec<String>,
    record_rules: Vec<(Vec<String>, i64, Cond)>,
    syscall_ids: FastMap<String, Kind>,
    open_flags_arg: FastMap<String, usize>,
    mknod_mode_arg: FastMap<String, usize>,
    read_keys: FastMap<String, i64>,
    by_key: FastMap<String, FastMap<String, i64>>,
    key_dets: FastMap<String, Vec<String>>,
    key_det_by_syscall: FastMap<String, FastMap<String, Vec<String>>>,
    record_dets: Vec<(Vec<String>, String, Option<Vec<String>>)>,
    det_mitre: FastMap<String, Vec<String>>,
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
}

fn load_tables() -> Tables {
    let t: Value = serde_json::from_str(TABLES).expect("rust/tables.json");
    let obj = |k: &str| t[k].as_object().cloned().unwrap_or_default();
    let int_map = |k: &str| obj(k).into_iter().map(|(a, b)| (a, b.as_i64().unwrap())).collect::<FastMap<_, _>>();
    Tables {
        names: obj("event_names").into_iter().map(|(k, v)| (k.parse().unwrap(), v.as_str().unwrap().into())).collect(),
        audit_units: strs(&t["audit_units"]),
        record_rules: t["record_rules"].as_array().unwrap().iter().map(|r| {
            let c = match r[2].as_array() {
                None => Cond::None,
                Some(c) => match c[0].as_str().unwrap() {
                    "unit" => Cond::Unit(strs(&c[1])),
                    "unit_other" => Cond::UnitOther,
                    _ => Cond::Prefix(c[1].as_str().unwrap().into()),
                },
            };
            (strs(&r[0]), r[1].as_i64().unwrap(), c)
        }).collect(),
        syscall_ids: obj("syscall_ids").into_iter().map(|(k, v)| {
            let kind = match v.as_str() {
                Some("open") => Kind::Open,
                Some("mknod") => Kind::Mknod,
                Some("key") => Kind::Key,
                _ => Kind::Id(v.as_i64().unwrap()),
            };
            (k, kind)
        }).collect(),
        open_flags_arg: int_map("open_flags_arg").into_iter().map(|(k, v)| (k, v as usize)).collect(),
        mknod_mode_arg: int_map("mknod_mode_arg").into_iter().map(|(k, v)| (k, v as usize)).collect(),
        read_keys: int_map("read_keys"),
        by_key: obj("by_key").into_iter().map(|(k, v)| {
            (k, v.as_object().unwrap().iter().map(|(a, b)| (a.clone(), b.as_i64().unwrap())).collect())
        }).collect(),
        key_dets: obj("key_dets").into_iter().map(|(k, v)| (k, strs(&v))).collect(),
        key_det_by_syscall: obj("key_det_by_syscall").into_iter().map(|(k, v)| {
            (k, v.as_object().unwrap().iter().map(|(a, b)| (a.clone(), strs(b))).collect())
        }).collect(),
        record_dets: t["record_dets"].as_array().unwrap().iter().map(|r| {
            (strs(&r[0]), r[1].as_str().unwrap().into(), r[2].as_array().map(|_| strs(&r[2])))
        }).collect(),
        det_mitre: obj("det_mitre").into_iter().map(|(k, v)| (k, strs(&v))).collect(),
    }
}

const O_ACCMODE: i128 = 3;
const O_CREAT: i128 = 0x40;
const O_TRUNC: i128 = 0x200;
const O_TMPFILE_BIT: i128 = 0x400000;
const S_IFMT: i128 = 0xF000;
const S_IFIFO: i128 = 0x1000;

impl Tables {
    /// EventID, DET list and MITRE list of one event (docs/event-ids.md, "How the EventID is chosen").
    fn classify(&self, types: &[&str], sc_name: Option<&str>, key: Option<&str>, args: Option<&[Value]>,
                user_msg: Option<&str>, unit: Option<&str>) -> (i64, Vec<String>, Vec<String>) {
        let has = |t: &str| types.contains(&t);
        let mut eid: Option<i64> = None;
        for (recs, n, cond) in &self.record_rules {
            if !recs.iter().any(|t| has(t)) {
                continue;
            }
            let hit = match cond {
                Cond::None => true,
                Cond::Unit(units) => unit.map_or(false, |u| units.iter().any(|x| x == u)),
                Cond::UnitOther => !unit.map_or(false, |u| self.audit_units.iter().any(|x| x == u)),
                Cond::Prefix(p) => user_msg.map_or(false, |m| m.starts_with(p.as_str())),
            };
            if hit {
                eid = Some(*n);
                break;
            }
        }
        if eid.is_none() {
            if let Some(name) = sc_name {
                let arg = |n: usize| hex_arg(args.and_then(|a| a.get(n)));
                let n = match self.syscall_ids.get(name).cloned().unwrap_or(Kind::Id(0)) {
                    Kind::Id(n) => n,
                    Kind::Open => {
                        if name == "openat2" {
                            key.and_then(|k| self.read_keys.get(k).copied()).unwrap_or(11)
                        } else {
                            match arg(self.open_flags_arg[name]) {
                                None => 0,
                                Some(f) if f & O_TMPFILE_BIT != 0 => 107,
                                Some(f) if f & O_ACCMODE != 0 || f & (O_CREAT | O_TRUNC) != 0 => 11,
                                Some(_) => key.and_then(|k| self.read_keys.get(k).copied()).unwrap_or(106),
                            }
                        }
                    }
                    Kind::Mknod => match arg(self.mknod_mode_arg[name]) {
                        Some(m) if m & S_IFMT == S_IFIFO => 17,
                        _ => 108,
                    },
                    // by key; "*": any other key (or none); no "*": 0
                    Kind::Key => {
                        let t = &self.by_key[name];
                        key.and_then(|k| t.get(k)).or_else(|| t.get("*")).copied().unwrap_or(0)
                    }
                };
                eid = Some(n);
            }
        }
        let eid = eid.unwrap_or(0);
        let mut dets: Vec<String> = Vec::new();
        let mut mitre: Vec<String> = Vec::new();
        let user_text = if has("USER") { user_msg } else { None };
        let mitre_of = |d: &str| self.det_mitre.get(d).cloned().unwrap_or_default();
        for (recs, det, mt) in &self.record_dets {
            let hit = match recs[0].strip_prefix("USER:") {
                Some(p) => user_text.map_or(false, |u| u.starts_with(p)),
                None => recs.iter().any(|t| has(t)),
            };
            if hit && !dets.contains(det) {
                dets.push(det.clone());
                mitre.extend(mt.clone().unwrap_or_else(|| mitre_of(det)));
            }
        }
        if let Some(k) = key {
            if let Some(kd) = self.key_dets.get(k) {
                let by = self.key_det_by_syscall.get(k);
                let list = by.and_then(|b| sc_name.and_then(|s| b.get(s)).filter(|l| !l.is_empty()))
                    .or_else(|| by.and_then(|b| b.get("*")).filter(|l| !l.is_empty()))
                    .unwrap_or(kd);
                for det in list {
                    if !dets.contains(det) {
                        dets.push(det.clone());
                        mitre.extend(mitre_of(det));
                    }
                }
            }
        }
        let mut uniq: Vec<String> = Vec::new();
        for m in mitre {
            if !uniq.contains(&m) {
                uniq.push(m);
            }
        }
        let parents: Vec<String> = uniq.iter().filter(|t| uniq.iter().any(|u| u.starts_with(&format!("{}.", t))))
            .cloned().collect();
        uniq.retain(|t| !parents.contains(t));
        (eid, dets, uniq)
    }

    /// classify() for a parsed event (the reference path).
    fn classify_event(&self, ev: &Map<String, Value>) -> (i64, Vec<String>, Vec<String>) {
        let types: Vec<&str> = ev.keys().map(|k| k.as_str()).filter(|k| *k != "ID" && *k != "EVENT").collect();
        let empty = Map::new();
        let sc = ev.get("SYSCALL").and_then(|v| v.as_object()).unwrap_or(&empty);
        let sc_name = sc.get("SYSCALL").and_then(|v| v.as_str());
        let key = sc.get("key").and_then(|v| v.as_str());
        let args = sc.get("ARGV").and_then(|v| v.as_array()).map(|a| a.as_slice());
        let user_msg = ev.get("USER").and_then(|u| u.as_object()).and_then(|u| u.get("msg")).and_then(|m| match m {
            Value::String(s) => Some(s.as_str()),
            // Laurel splits "text: key: value" into an object; the text is in "text"
            Value::Object(o) => o.get("text").and_then(|t| t.as_str()),
            _ => None,
        });
        let mut unit = None;
        for t in ["SERVICE_START", "SERVICE_STOP"] {
            if let Some(m) = ev.get(t).and_then(|r| r.as_object()).and_then(|r| r.get("msg")).and_then(|m| m.as_object()) {
                unit = Some(m.get("unit").and_then(|u| u.as_str()));
            }
        }
        // a unit that is not a string is "not in" any list: like no unit for "unit", unlike it for "unit_other"
        let unit_s = unit.flatten();
        self.classify(&types, sc_name, key, args, user_msg, unit_s)
    }

    fn event_object(&self, eid: i64, dets: &[String], mitre: &[String]) -> Value {
        let mut o = Map::new();
        o.insert("EventID".into(), Value::from(eid));
        o.insert("EventName".into(), Value::from(self.names.get(&eid).cloned().unwrap_or_default()));
        if !dets.is_empty() {
            o.insert("DET".into(), Value::from(dets.to_vec()));
        }
        if !mitre.is_empty() {
            o.insert("MITRE".into(), Value::from(mitre.to_vec()));
        }
        Value::Object(o)
    }

    /// ',"EVENT":{...}' as bytes
    fn event_fragment(&self, c: (i64, Vec<String>, Vec<String>)) -> Vec<u8> {
        let mut f = b",\"EVENT\":".to_vec();
        js_val(&mut f, &self.event_object(c.0, &c.1, &c.2));
        f
    }
}

// ------------------------------------------------------------------ executable files dropped (EventID 29)

/// The key of rules.d/36-file-drop.rules: the kernel rules decide which created files are read (docs/event-ids.md,
/// EventID 29), so a path reached through a symlink or a relative name counts as well.
const DROP_KEY: &str = "tactic_exec_file_drop";
/// How long one file read may take before the check is paused (a FUSE or network file system that does not answer).
const DROP_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(200);

/// Absolute path without "." and ".." parts (no symlink resolution), as bytes: Laurel's names are decoded first.
fn normalize_path(p: &[u8]) -> Vec<u8> {
    let mut parts: Vec<&[u8]> = Vec::new();
    for c in p.split(|&b| b == b'/') {
        match c {
            b"" | b"." => {}
            b".." => {
                parts.pop();
            }
            x => parts.push(x),
        }
    }
    let mut out = Vec::with_capacity(p.len() + 1);
    for x in &parts {
        out.push(b'/');
        out.extend_from_slice(x);
    }
    if out.is_empty() {
        out.push(b'/');
    }
    out
}

/// Laurel's "dev" of a PATH item ("fc:00", major:minor in hex) as a kernel dev_t.
fn parse_dev(s: &str) -> Option<u64> {
    let (a, b) = s.split_once(':')?;
    Some(libc::makedev(u32::from_str_radix(a, 16).ok()?, u32::from_str_radix(b, 16).ok()?) as u64)
}

/// What the first bytes of a file say: Some("ELF") for an ELF program or shared object (e_type ET_EXEC or ET_DYN:
/// not the object files a compiler writes, not core dumps), Some("script") for "#!". Reads at most 18 bytes of a
/// regular file. A FIFO or a device is never read; the file must be the one the event names (same inode and
/// device): a program in another mount namespace (systemd PrivateTmp, a container) writes "/tmp/x" in its own
/// /tmp, and the host's "/tmp/x" is another file or none.
fn executable_kind(path: &[u8], ino: u64, dev: u64) -> Option<&'static str> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(std::ffi::OsStr::from_bytes(path))
        .ok()?;
    let m = f.metadata().ok()?;
    if !m.file_type().is_file() || m.ino() != ino || m.dev() != dev {
        return None;
    }
    let mut b = [0u8; 18];
    let mut n = 0;
    while n < b.len() {
        match f.read_at(&mut b[n..], n as u64) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(_) => return None,
        }
    }
    // elf(5): e_ident[EI_DATA] (byte 5) gives the byte order of e_type (bytes 16-17)
    if n >= 18 && b[..4] == [0x7f, b'E', b'L', b'F'] {
        let t = match b[5] {
            1 => u16::from_le_bytes([b[16], b[17]]),
            2 => u16::from_be_bytes([b[16], b[17]]),
            _ => return None,
        };
        if t == 2 || t == 3 { Some("ELF") } else { None }
    } else if n >= 2 && &b[..2] == b"#!" {
        Some("script")
    } else {
        None
    }
}

/// The file an EventID 11 event of module 36 created: (path, inode, dev). The target is the last PATH item that is a
/// created or existing file, not a parent directory; a relative name is joined with CWD (a name relative to another
/// directory descriptor then names another file, which the inode check refuses).
fn drop_target(ev: &Map<String, Value>) -> Option<(Vec<u8>, u64, u64)> {
    let sc = ev.get("SYSCALL")?.as_object()?;
    if sc.get("key").and_then(|k| k.as_str()) != Some(DROP_KEY) {
        return None;
    }
    let items = ev.get("PATH")?.as_array()?;
    let item = items.iter().rev().filter_map(|i| i.as_object()).find(|o| {
        matches!(o.get("nametype").and_then(|v| v.as_str()), Some("CREATE") | Some("NORMAL"))
    })?;
    let name = laurel_decode(item.get("name")?.as_str()?);
    let ino = item.get("inode")?.as_u64()?;
    let dev = parse_dev(item.get("dev")?.as_str()?)?;
    let full = if name.starts_with(b"/") {
        normalize_path(&name)
    } else {
        let mut p = laurel_decode(ev.get("CWD")?.as_object()?.get("cwd")?.as_str()?);
        p.push(b'/');
        p.extend_from_slice(&name);
        normalize_path(&p)
    };
    Some((full, ino, dev))
}

/// Reads files in a thread of its own, so that a file system that does not answer (FUSE, NFS) never stops the
/// enricher: after DROP_TIMEOUT the event stays EventID 11 and further checks are skipped until that read returns.
struct DropReader {
    tx: Option<std::sync::mpsc::Sender<(u64, Vec<u8>, u64, u64)>>,
    rx: Option<std::sync::mpsc::Receiver<(u64, Option<&'static str>)>>,
    seq: u64,
    busy: bool,
    skipped: u64,
    read: fn(&[u8], u64, u64) -> Option<&'static str>,
    report: fn(&str),
}

impl DropReader {
    fn new() -> DropReader {
        DropReader { tx: None, rx: None, seq: 0, busy: false, skipped: 0, read: executable_kind, report: alert }
    }

    fn check(&mut self, path: Vec<u8>, ino: u64, dev: u64) -> Option<&'static str> {
        if self.tx.is_none() {
            let (tq, rq) = std::sync::mpsc::channel::<(u64, Vec<u8>, u64, u64)>();
            let (ta, ra) = std::sync::mpsc::channel();
            let read = self.read;
            std::thread::Builder::new().name("drop-reader".into()).spawn(move || {
                for (n, p, i, d) in rq {
                    if ta.send((n, read(&p, i, d))).is_err() {
                        break;
                    }
                }
            }).ok()?;
            self.tx = Some(tq);
            self.rx = Some(ra);
        }
        let rx = self.rx.as_ref()?;
        if self.busy {
            // the stalled read may have returned: its answer is the last one sent
            match rx.try_recv() {
                Ok((n, _)) if n == self.seq => {
                    (self.report)(&format!("INFO executable_check_resumed: {} files not checked (EventID 11)", self.skipped));
                    self.busy = false;
                    self.skipped = 0;
                }
                _ => {
                    self.skipped += 1;
                    return None;
                }
            }
        }
        self.seq += 1;
        self.tx.as_ref()?.send((self.seq, path.clone(), ino, dev)).ok()?;
        loop {
            match rx.recv_timeout(DROP_TIMEOUT) {
                Ok((n, r)) if n == self.seq => return r,
                Ok(_) => continue,
                Err(_) => {
                    self.busy = true;
                    (self.report)(&format!("WARN executable_check_stalled: reading {} took more than {} ms (FUSE or network \
                                    file system?); EventID 29 is paused until it returns",
                                   laurel_encode(&path), DROP_TIMEOUT.as_millis()));
                    return None;
                }
            }
        }
    }
}

// ------------------------------------------------------------------ process tampering (EventID 25)

/// Keys of rules.d/27-process-tamper.rules.
const PROC_MEM_KEY: &str = "tactic_evasion_proc_mem";
const EXE_BUSY_KEY: &str = "tactic_evasion_exe_busy";

/// The path of the last PATH item that is not a parent directory, decoded, joined with CWD when relative, normalized.
fn target_path(ev: &Map<String, Value>) -> Option<Vec<u8>> {
    let items = ev.get("PATH")?.as_array()?;
    let item = items.iter().rev().filter_map(|i| i.as_object())
        .find(|o| o.get("nametype").and_then(|v| v.as_str()) != Some("PARENT"))?;
    let name = laurel_decode(item.get("name")?.as_str()?);
    Some(if name.starts_with(b"/") {
        normalize_path(&name)
    } else {
        let mut p = laurel_decode(ev.get("CWD")?.as_object()?.get("cwd")?.as_str()?);
        p.push(b'/');
        p.extend_from_slice(&name);
        normalize_path(&p)
    })
}

/// The process whose memory file "/proc/X/mem" or "/proc/X/task/T/mem" names: X as a number, or the writer's own pid
/// for "self" and "thread-self". None: another file under /proc.
fn proc_mem_target(path: &[u8], own: Option<i64>) -> Option<Option<i64>> {
    let parts: Vec<&[u8]> = path.split(|&b| b == b'/').skip(1).collect();
    let ok = match parts.as_slice() {
        [b"proc", _, b"mem"] => true,
        [b"proc", _, b"task", t, b"mem"] => !t.is_empty() && t.iter().all(|c| c.is_ascii_digit()),
        _ => false,
    };
    if !ok {
        return None;
    }
    let x = parts[1];
    if x == b"self" || x == b"thread-self" {
        Some(own)
    } else if !x.is_empty() && x.iter().all(|c| c.is_ascii_digit()) {
        Some(std::str::from_utf8(x).ok()?.parse().ok())
    } else {
        None
    }
}

/// EventID 25 for an event of module 27: (DET, EVENT.Tamper). /proc/PID/mem opened for writing (DET-084), a write
/// to a running executable refused with ETXTBSY (DET-085). Other writes under /proc: None (the event keeps its ID).
fn tamper_event(ev: &Map<String, Value>) -> Option<(&'static str, Map<String, Value>)> {
    let sc = ev.get("SYSCALL")?.as_object()?;
    let key = sc.get("key").and_then(|k| k.as_str())?;
    let mut o = Map::new();
    match key {
        PROC_MEM_KEY => {
            let path = target_path(ev)?;
            let own = sc.get("pid").and_then(|p| p.as_i64());
            let target = proc_mem_target(&path, own)?;
            o.insert("Type".into(), Value::from("ProcMemoryWrite"));
            o.insert("Path".into(), Value::from(laurel_encode(&path)));
            o.insert("TargetProcessId".into(), target.map_or(Value::Null, Value::from));
            o.insert("Self".into(), Value::from(target.is_some() && target == own));
            Some(("DET-084", o))
        }
        EXE_BUSY_KEY => {
            o.insert("Type".into(), Value::from("RunningImageWrite"));
            o.insert("Path".into(), target_path(ev).map_or(Value::Null, |p| Value::from(laurel_encode(&p))));
            Some(("DET-085", o))
        }
        _ => None,
    }
}

// ------------------------------------------------------------------ ptrace injection (EventID 8)

/// Key of the module 20 rules for ptrace requests that write into another process.
const INJECT_KEY: &str = "tactic_evasion_inject_write";

/// The name of a ptrace request that writes into the tracee (include/uapi/linux/ptrace.h).
fn ptrace_write_request(r: u64) -> Option<&'static str> {
    Some(match r {
        4 => "PTRACE_POKETEXT",
        5 => "PTRACE_POKEDATA",
        6 => "PTRACE_POKEUSER",
        13 => "PTRACE_SETREGS",
        15 => "PTRACE_SETFPREGS",
        0x4205 => "PTRACE_SETREGSET",
        _ => return None,
    })
}

/// EVENT.Injection for an event of the module 20 write rules: {Request, TargetProcessId, Address}. The arguments of
/// ptrace(request, pid, addr, data) are Laurel's SYSCALL.ARGV (hex). Address: where a word is written (POKE*;
/// for POKEUSER an offset in the USER area), the register set for SETREGSET; null for SETREGS and SETFPREGS.
fn inject_event(ev: &Map<String, Value>) -> Option<Map<String, Value>> {
    let sc = ev.get("SYSCALL")?.as_object()?;
    if sc.get("key").and_then(|k| k.as_str()) != Some(INJECT_KEY) {
        return None;
    }
    let args = sc.get("ARGV")?.as_array()?;
    let hex = |i: usize| args.get(i).and_then(|v| v.as_str())
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok());
    let req = hex(0)?;
    let mut o = Map::new();
    o.insert("Request".into(), ptrace_write_request(req).map_or_else(|| Value::from(format!("{:#x}", req)), Value::from));
    o.insert("TargetProcessId".into(), hex(1).map_or(Value::Null, |p| Value::from(p as u32 as i32 as i64)));
    o.insert("Address".into(), match req {
        13 | 15 => Value::Null,
        _ => hex(2).map_or(Value::Null, |a| Value::from(format!("{:#x}", a))),
    });
    Some(o)
}

/// (path as Laurel writes it, kind) of an executable file the event created (EventID 29), or None.
fn dropped_executable(ev: &Map<String, Value>, rd: &mut DropReader) -> Option<(String, &'static str)> {
    let (p, ino, dev) = drop_target(ev)?;
    let kind = rd.check(p.clone(), ino, dev)?;
    Some((laurel_encode(&p), kind))
}

// ------------------------------------------------------------------ command-line cache

/// Event ID -> [argv or None, source, JSON fragment or None]; least recently used entries are dropped first.
/// The fragment (',"ARGV":[...],"ARGV_STR":"..."[,"ARGV_SOURCE":".."]') is built on first use and spliced into
/// every event that refers to the process; once built, the list is dropped. Bounded by entries and by bytes.
struct Entry {
    argv: Option<Vec<String>>,
    source: String,
    frag: Option<std::rc::Rc<Vec<u8>>>,
    seq: u64,
}

struct ArgvCache {
    limit: usize,
    max_bytes: usize,
    d: FastMap<std::rc::Rc<str>, Entry>,
    order: BTreeMap<u64, std::rc::Rc<str>>,
    seq: u64,
    bytes: usize,
    changes: u64,
}

const OVERHEAD: usize = 250;

fn esize(e: &Entry) -> usize {
    match (&e.frag, &e.argv) {
        (Some(f), _) => f.len() + OVERHEAD,
        // characters, not bytes, as the Python version counted them (same eviction order)
        (None, Some(a)) => a.iter().map(|s| s.chars().count()).sum::<usize>() + 65 * a.len() + OVERHEAD,
        (None, None) => OVERHEAD,
    }
}

fn build_fragment(argv: &[String], src: &str) -> Vec<u8> {
    let mut f = b",\"ARGV\":[".to_vec();
    for (i, a) in argv.iter().enumerate() {
        if i > 0 {
            f.push(b',');
        }
        js_str(&mut f, a);
    }
    f.extend_from_slice(b"],\"ARGV_STR\":");
    js_str(&mut f, &argv.join(" "));
    if src != "exec" {
        f.extend_from_slice(b",\"ARGV_SOURCE\":");
        js_str(&mut f, src);
    }
    f
}

impl ArgvCache {
    fn new(limit: usize, max_bytes: usize) -> ArgvCache {
        ArgvCache { limit, max_bytes, d: FastMap::default(), order: BTreeMap::new(), seq: 0, bytes: 0, changes: 0 }
    }

    fn touch(&mut self, k: &str) {
        if let Some(e) = self.d.get_mut(k) {
            let key = self.order.remove(&e.seq).unwrap();
            self.seq += 1;
            e.seq = self.seq;
            self.order.insert(self.seq, key);
        }
    }

    fn trim(&mut self) {
        while !self.d.is_empty() && (self.d.len() > self.limit || self.bytes > self.max_bytes) {
            let (&s, _) = self.order.iter().next().unwrap();
            let k = self.order.remove(&s).unwrap();
            if let Some(e) = self.d.remove(&*k) {
                self.bytes -= esize(&e);
            }
        }
    }

    fn contains(&mut self, k: &str) -> bool {
        if self.d.contains_key(k) {
            self.touch(k);
            true
        } else {
            false
        }
    }

    fn put(&mut self, k: &str, argv: Vec<String>, source: &str) {
        if let Some(old) = self.d.remove(k) {
            self.bytes -= esize(&old);
            self.order.remove(&old.seq);
        }
        self.seq += 1;
        let e = Entry { argv: Some(argv), source: source.into(), frag: None, seq: self.seq };
        self.bytes += esize(&e);
        let key: std::rc::Rc<str> = k.into();
        self.order.insert(self.seq, key.clone());
        self.d.insert(key, e);
        self.changes += 1;
        self.trim();
    }

    /// The entry's fragment, built on first use (the list is then dropped).
    fn fragment(&mut self, k: &str) -> Option<std::rc::Rc<Vec<u8>>> {
        let e = self.d.get_mut(k)?;
        if let Some(f) = &e.frag {
            return Some(f.clone());
        }
        let before = esize(e);
        let f = std::rc::Rc::new(build_fragment(e.argv.as_ref().unwrap(), &e.source));
        e.frag = Some(f.clone());
        e.argv = None;
        let after = esize(e);
        self.bytes = self.bytes + after - before;
        self.trim();
        Some(f)
    }

    /// {"ARGV": [...], "ARGV_STR": "...", ["ARGV_SOURCE": ...]} of an entry.
    fn fields(&self, k: &str) -> Option<Map<String, Value>> {
        let e = self.d.get(k)?;
        if let Some(a) = &e.argv {
            let mut o = Map::new();
            o.insert("ARGV".into(), Value::from(a.clone()));
            o.insert("ARGV_STR".into(), Value::from(a.join(" ")));
            if e.source != "exec" {
                o.insert("ARGV_SOURCE".into(), Value::from(e.source.clone()));
            }
            return Some(o);
        }
        let f = e.frag.as_ref()?;
        let mut j = b"{".to_vec();
        j.extend_from_slice(&f[1..]);
        j.push(b'}');
        serde_json::from_slice::<Value>(&j).ok().and_then(|v| v.as_object().cloned())
    }

    /// Writes the last n entries as [[event id, argv, source], ...] straight to w: no copy of the cache is built
    /// (a JSON tree of 7 500 entries of 8 kB held twice the cache at every save). The ARGV array of a built entry
    /// is cut from its fragment: inside a JSON string every quote is escaped, so the first `],"ARGV_STR":` is the
    /// end of the array.
    fn dump_to<W: Write>(&mut self, n: usize, w: &mut W) -> std::io::Result<()> {
        self.changes = 0;
        let skip = self.order.len().saturating_sub(n);
        let mut row = Vec::with_capacity(16 << 10);
        w.write_all(b"[")?;
        let mut first = true;
        for k in self.order.values().skip(skip) {
            let e = &self.d[&**k];
            row.clear();
            row.extend_from_slice(if first { b"[" } else { b",[" });
            js_str(&mut row, k);
            row.push(b',');
            if let Some(a) = &e.argv {
                row.push(b'[');
                for (i, x) in a.iter().enumerate() {
                    if i > 0 {
                        row.push(b',');
                    }
                    js_str(&mut row, x);
                }
                row.push(b']');
            } else if let Some(f) = &e.frag {
                const HEAD: &[u8] = b",\"ARGV\":";
                match memchr::memmem::find(f, b"],\"ARGV_STR\":") {
                    Some(end) if f.starts_with(HEAD) => row.extend_from_slice(&f[HEAD.len()..end + 1]),
                    _ => continue,
                }
            } else {
                continue;
            }
            row.push(b',');
            js_str(&mut row, &e.source);
            row.push(b']');
            w.write_all(&row)?;
            first = false;
        }
        w.write_all(b"]")
    }

    fn load(&mut self, rows: &Value) {
        for r in rows.as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
            if let (Some(k), Some(argv), Some(src)) = (r.get(0).and_then(|v| v.as_str()), r.get(1).and_then(|v| v.as_array()),
                                                      r.get(2).and_then(|v| v.as_str())) {
                if argv.iter().all(|a| a.is_string()) {
                    self.put(k, argv.iter().map(|a| a.as_str().unwrap().to_string()).collect(), src);
                }
            }
        }
    }
}

// ------------------------------------------------------------------ /proc

/// comm check: None = no check; Some(None) = a logged comm that is not a string (never matches).
type CommCheck = Option<Option<String>>;

fn comm_check(v: Option<&Value>) -> CommCheck {
    match v {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(Some(s.clone())),
        Some(_) => Some(None),
    }
}

/// Command line of a live process from /proc, or None. comm, when given, must match /proc/<pid>/comm.
fn read_proc(pid: i64, comm: &CommCheck) -> Option<Vec<String>> {
    if pid <= 0 {
        return None;
    }
    if let Some(c) = comm {
        let c = c.as_ref()?;
        let mut raw = std::fs::read(format!("/proc/{}/comm", pid)).ok()?;
        while raw.last() == Some(&b'\n') {
            raw.pop();
        }
        // comm is at most 15 bytes (TASK_COMM_LEN 16); Laurel logs the same kernel value in its encoding
        // (g++ as g%2b%2b, docs/config.md section 17): compare the bytes behind it
        let want = laurel_decode(c);
        if raw[..] != want[..want.len().min(15)] {
            return None;
        }
    }
    let mut raw = std::fs::read(format!("/proc/{}/cmdline", pid)).ok()?;
    if raw.is_empty() {
        return None; // kernel threads and zombies have an empty cmdline
    }
    while raw.last() == Some(&0) {
        raw.pop();
    }
    // written as Laurel writes the command lines it logs, so a command line looks the same from both sources
    Some(raw.split(|&b| b == 0).map(laurel_encode).collect())
}

fn event_time(eid: &str) -> f64 {
    eid.split(':').next().and_then(|s| s.trim().parse::<f64>().ok()).unwrap_or(0.0)
}

/// An event is recent (its process may still be read in /proc) when it is less than max_age seconds away from now,
/// in either direction: an event time ahead of the clock (the clock was set back, or a crafted ID) is not "always
/// recent", and --proc-max-age 0 never reads /proc.
fn is_recent(t: f64, now: f64, max_age: f64) -> bool {
    (now - t).abs() < max_age
}

/// A line that is valid JSON beyond doubt (RFC 8259: structure, strings, numbers, UTF-8, at most 128 levels, as
/// serde_json allows). Anything doubtful is "not": the caller then takes the full parse, which decides. So it may say
/// no to a valid line (a lone surrogate escape, more than 128 levels), never yes to an invalid one. It is a plain scan
/// without a tree (a full serde parse of every line cost 25-35% of the run, this one a few percent).
fn clearly_valid_json(b: &[u8]) -> bool {
    #[derive(PartialEq, Clone, Copy)]
    enum S {
        Val,
        ValOrEnd,
        KeyOrEnd,
        Key,
        Colon,
        After,
    }
    // valid UTF-8, and no control character at all (not even a tab or a carriage return between tokens): Laurel
    // escapes them all, so a line that has one is "doubtful" and takes the full parse
    if b.iter().any(|&c| c < 0x20) || std::str::from_utf8(b).is_err() {
        return false;
    }
    let n = b.len();
    let mut i = 0;
    let mut stack = [0u8; 128];
    let mut d = 0usize;
    let mut st = S::Val;
    loop {
        while i < n && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') {
            i += 1;
        }
        if i >= n {
            return d == 0 && st == S::After;
        }
        let c = b[i];
        match st {
            S::Val | S::ValOrEnd => match c {
                b'{' | b'[' => {
                    if d >= 128 {
                        return false;
                    }
                    stack[d] = c;
                    d += 1;
                    i += 1;
                    st = if c == b'{' { S::KeyOrEnd } else { S::ValOrEnd };
                }
                b']' if st == S::ValOrEnd => {
                    d -= 1; // ValOrEnd is only entered right after a '[' pushed
                    i += 1;
                    st = S::After;
                }
                b'"' => match string_end(b, i) {
                    Some(e) => {
                        i = e;
                        st = S::After;
                    }
                    None => return false,
                },
                b'-' | b'0'..=b'9' => match number_end(b, i) {
                    Some(e) => {
                        i = e;
                        st = S::After;
                    }
                    None => return false,
                },
                b't' | b'f' | b'n' => {
                    let w: &[u8] = match c {
                        b't' => b"true",
                        b'f' => b"false",
                        _ => b"null",
                    };
                    if !b[i..].starts_with(w) {
                        return false;
                    }
                    i += w.len();
                    st = S::After;
                }
                _ => return false,
            },
            S::KeyOrEnd | S::Key => match c {
                b'}' if st == S::KeyOrEnd => {
                    d -= 1;
                    i += 1;
                    st = S::After;
                }
                b'"' => match string_end(b, i) {
                    Some(e) => {
                        i = e;
                        st = S::Colon;
                    }
                    None => return false,
                },
                _ => return false,
            },
            S::Colon => {
                if c != b':' {
                    return false;
                }
                i += 1;
                st = S::Val;
            }
            S::After => {
                if d == 0 {
                    return false; // something after the top-level value
                }
                let top = stack[d - 1];
                match c {
                    b',' => {
                        st = if top == b'{' { S::Key } else { S::Val };
                        i += 1;
                    }
                    b'}' if top == b'{' => {
                        d -= 1;
                        i += 1;
                    }
                    b']' if top == b'[' => {
                        d -= 1;
                        i += 1;
                    }
                    _ => return false,
                }
            }
        }
    }
}

/// The end (after the closing quote) of the string that starts at b[i] == '"'; None for anything not clearly valid.
/// Control characters were refused for the whole line before (clearly_valid_json), so only the quote and the
/// backslash are looked for here, with memchr.
fn string_end(b: &[u8], mut i: usize) -> Option<usize> {
    i += 1;
    loop {
        i += memchr::memchr2(b'"', b'\\', b.get(i..)?)?;
        if b[i] == b'"' {
            return Some(i + 1);
        }
        i += 1; // the backslash
        match *b.get(i)? {
            b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => i += 1,
            b'u' => {
                let h = b.get(i + 1..i + 5)?;
                if !h.iter().all(|x| x.is_ascii_hexdigit()) {
                    return None;
                }
                let v = u32::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()?;
                if (0xd800..=0xdfff).contains(&v) {
                    return None; // surrogates: left to the full parse
                }
                i += 5;
            }
            _ => return None,
        }
    }
}

/// The end of the number that starts at b[i] ('-' or a digit): -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?
fn number_end(b: &[u8], mut i: usize) -> Option<usize> {
    let digits = |mut j: usize| -> Option<usize> {
        let s = j;
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
        }
        if j > s { Some(j) } else { None }
    };
    if b[i] == b'-' {
        i += 1;
    }
    match *b.get(i)? {
        b'0' => i += 1,
        b'1'..=b'9' => i = digits(i)?,
        _ => return None,
    }
    if b.get(i) == Some(&b'.') {
        i = digits(i + 1)?;
    }
    if matches!(b.get(i), Some(b'e') | Some(b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'+') | Some(b'-')) {
            i += 1;
        }
        i = digits(i)?;
    }
    Some(i)
}

// ------------------------------------------------------------------ the enricher

enum Res {
    New(Vec<u8>),
    Slow,
}

struct Re {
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
}

/// A match of an object pattern: its groups, with offsets in the whole line.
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

const NET_SYSCALLS: &[&[u8]] = &[b"connect", b"bind", b"sendto", b"sendmsg", b"sendmmsg", b"socketcall"];

struct Enricher {
    t: Tables,
    re: std::rc::Rc<Re>,
    cache: ArgvCache,
    ev_frags: FastMap<Vec<u8>, std::rc::Rc<Vec<u8>>>,
    ck: Vec<u8>,
    proc_max_age: f64,
    stats: BTreeMap<String, u64>,
    drop: DropReader,
}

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
    fn new(cache_entries: usize, cache_mb: usize, proc_max_age: f64) -> Enricher {
        // (?-u): bytes, like Python's bytes patterns. Laurel's SYSCALL record starts with these fields in this order
        // (lab-observed in 83 855 of 83 855 events).
        let r = |p: &str| Regex::new(&format!("(?-u){}", p)).unwrap();
        Enricher {
            t: load_tables(),
            re: std::rc::Rc::new(Re {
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
            }),
            cache: ArgvCache::new(cache_entries, cache_mb << 20),
            ev_frags: FastMap::default(),
            ck: Vec::new(),
            proc_max_age,
            stats: BTreeMap::new(),
            drop: DropReader::new(),
        }
    }

    fn stat(&mut self, k: &str) {
        if let Some(v) = self.stats.get_mut(k) {
            *v += 1;
        } else {
            self.stats.insert(k.to_string(), 1);
        }
    }

    fn own_argv(ev: &Map<String, Value>) -> Option<Vec<String>> {
        for (rec, f) in [("EXECVE", "ARGV"), ("PROCTITLE", "ARGV")] {
            if let Some(a) = ev.get(rec).and_then(|r| r.as_object()).and_then(|r| r.get(f)).and_then(|a| a.as_array()) {
                // a list with anything but strings is not a command line (the Python version could not join it)
                return if a.iter().all(|x| x.is_string()) {
                    Some(a.iter().map(|x| x.as_str().unwrap().to_string()).collect())
                } else {
                    None
                };
            }
        }
        None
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

    /// Fast path on the raw line (see the module comment).
    fn enrich_line(&mut self, ln: &[u8]) -> Res {
        let re = self.re.clone();
        let m = match re.id.captures(ln) {
            Some(m) => m,
            // not Laurel's shape (ID first): an ID the pattern does not take, ID later in the line, a space before
            // it, or no JSON at all: the reference path decides (a line it cannot parse is written unchanged)
            None => return Res::Slow,
        };
        let m_end = m.get(0).unwrap().end();
        // Cheap checks of Laurel's shape, instead of a full JSON check (that costs 25-35% more CPU, lab 2026-12-15):
        // a line that does not end with '}' (text after it, or a line cut short), a second "ID": (a cut line followed
        // by the next one, or ID twice: json.loads keeps the last), or an EVENT key already there. The reference path
        // decides; none of the 55 530 lab lines of 2026-12-15 has any of these. A line broken inside (a missing
        // brace, an extra comma) still takes the fast path: docs/design.md, "Lines of an unexpected shape".
        if ln.last() != Some(&b'}') || memfind(&ln[m_end..], b"\"ID\":").is_some() || memfind(ln, b"\"EVENT\":").is_some() {
            return Res::Slow;
        }
        // a SYSCALL record twice at the top level: the full parse keeps the last; and a line that is not valid JSON
        // is written as it is, with no EVENT (docs/design.md)
        let sk = b"\"SYSCALL\":{";
        if let Some(p) = memfind(ln, sk) {
            if memfind(&ln[p + sk.len()..], sk).is_some() {
                return Res::Slow;
            }
        }
        if !clearly_valid_json(ln) {
            return Res::Slow;
        }
        let i = m_end + 1;
        if !ln.get(i..).map_or(false, |r| r.starts_with(b"\"SYSCALL\":{")) || memfind(ln, b"\"BPRM_FCAPS\":").is_some() {
            return Res::Slow; // first record is not SYSCALL, or BPRM_FCAPS: parse
        }
        let f = match find_anchored(&re.scfields, &re.scfields_lit, ln, i) {
            Some(f) => f,
            None => return Res::Slow,
        };
        let keyb = f.span(1).as_bytes();
        let argsb = f.span(2).as_bytes();
        let name = f.span(3).as_bytes();
        if NET_SYSCALLS.contains(&name) {
            return Res::Slow; // EVENT.Process/Network need the parsed event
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
        let ev_frag = match self.ev_frags.get(&self.ck[..]) {
            Some(f) => f.clone(),
            None => {
                let name_s = String::from_utf8_lossy(name).into_owned();
                let key: Option<String> = if keyb == b"null" {
                    None
                } else {
                    match serde_json::from_slice::<Value>(keyb) {
                        Ok(Value::String(s)) => Some(s),
                        _ => return Res::Slow,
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
                let fr = std::rc::Rc::new(self.t.event_fragment(self.t.classify(&[], Some(&name_s), key.as_deref(),
                                                                                 Some(&args), None, None)));
                if self.ev_frags.len() < 20000 {
                    self.ev_frags.insert(self.ck.clone(), fr.clone());
                }
                fr
            }
        };
        // module 36 (EventID 11 or 29: the file's first bytes), module 27 (25) and the ptrace write rules of module 20
        // (8, EVENT.Injection): decided on the parsed event
        let key_is = |k: &str| keyb.len() == k.len() + 2 && &keyb[1..keyb.len() - 1] == k.as_bytes();
        if (ev_frag.starts_with(b",\"EVENT\":{\"EventID\":11,") && key_is(DROP_KEY)) || key_is(PROC_MEM_KEY)
            || key_is(EXE_BUSY_KEY) || key_is(INJECT_KEY)
        {
            return Res::Slow;
        }
        let eid = String::from_utf8_lossy(m.get(1).unwrap().as_bytes()).into_owned();
        let is_exec = memfind(ln, b"\"EXECVE\":{").is_some();
        if is_exec {
            // the whole line must be valid JSON (as for the Python version's json.loads), but only EXECVE and
            // PROCTITLE are decoded; a key repeated in the line counts with its last value, as in json.loads
            let recs: HashMap<String, &serde_json::value::RawValue> = match serde_json::from_slice(ln) {
                Ok(r) => r,
                Err(_) => return Res::Slow,
            };
            let mut ev = Map::new();
            for k in ["EXECVE", "PROCTITLE"] {
                if let Some(raw) = recs.get(k) {
                    match serde_json::from_str::<Value>(raw.get()) {
                        Ok(v) => {
                            ev.insert(k.into(), v);
                        }
                        Err(_) => return Res::Slow,
                    }
                }
            }
            if let Some(argv) = Self::own_argv(&ev) {
                self.cache.put(&eid, argv, "exec");
            }
        }
        let mut objs = Vec::with_capacity(3);
        for (rx, lit, key) in [(&re.ppid, &re.ppid_lit, &b"\"PPID\":{"[..]), (&re.spawned, &re.spawned_lit, &b"\"SPAWNED_BY\":{"[..]),
                               (&re.pid, &re.pid_lit, &b"\"PID\":{"[..])] {
            let mm = find_anchored(rx, lit, ln, i);
            if mm.is_none() && memfind(&ln[i.min(ln.len())..], key).is_some() {
                return Res::Slow;
            }
            objs.push(mm);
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
        let recent = is_recent(event_time(&eid), now_s(), self.proc_max_age);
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
        Res::New(out)
    }

    /// Reference path on a parsed event; changes it, returns true when it changed.
    fn enrich(&mut self, ev: &mut Map<String, Value>) -> bool {
        let eid = match ev.get("ID") {
            Some(Value::String(s)) => s.clone(),
            _ => return false,
        };
        if !ev.contains_key("EVENT") {
            let mut c = self.t.classify_event(ev);
            // after step 2 (docs/event-ids.md): process tampering (25), executable files dropped (29)
            let mut extra: Option<(&str, Map<String, Value>)> = None;
            if let Some(o) = inject_event(ev) {
                extra = Some(("Injection", o)); // EventID 8 and DET-089 come from the tables (step 2, by key)
            } else if let Some((det, o)) = tamper_event(ev) {
                c = (25, vec![det.to_string()], self.t.det_mitre.get(det).cloned().unwrap_or_default());
                extra = Some(("Tamper", o));
            } else if c.0 == 11 {
                if let Some((path, kind)) = dropped_executable(ev, &mut self.drop) {
                    c = (29, vec!["DET-083".to_string()], Vec::new());
                    let mut f = Map::new();
                    f.insert("Path".into(), Value::from(path));
                    f.insert("Type".into(), Value::from(kind));
                    extra = Some(("File", f));
                }
            }
            let mut evo = self.t.event_object(c.0, &c.1, &c.2);
            if let (Some((name, x)), Some(o)) = (extra, evo.as_object_mut()) {
                o.insert(name.into(), Value::Object(x));
            }
            let rest: Vec<(String, Value)> = std::mem::take(ev).into_iter().filter(|(k, _)| k != "ID").collect();
            ev.insert("ID".into(), Value::from(eid.clone()));
            ev.insert("EVENT".into(), evo);
            for (k, v) in rest {
                ev.insert(k, v);
            }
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
        let recent = is_recent(event_time(&eid), now_s(), self.proc_max_age);
        let sc = ev.get("SYSCALL").unwrap().as_object().unwrap();
        let empty = Map::new();
        let sb = sc.get("SPAWNED_BY").and_then(|v| v.as_object()).unwrap_or(&empty);
        let pp = sc.get("PPID");
        let same = pp.and_then(|p| p.as_object()).map_or(false, |p| not_none(p.get("EVENT_ID")) && py_eq(p.get("EVENT_ID"), sb.get("EVENT_ID")));
        let fields: [(&str, Option<Value>, Option<Value>); 3] = [
            // PPID first: when SPAWNED_BY is the same process, its pid and comm guard the /proc read
            ("PPID", if same { sb.get("pid").cloned() } else { sc.get("ppid").cloned() },
             if same { sb.get("comm").cloned() } else { None }),
            ("SPAWNED_BY", sb.get("pid").cloned(), sb.get("comm").cloned()),
            ("PID", sc.get("pid").cloned(), sc.get("comm").cloned()),
        ];
        let mut updates: Vec<(&str, Map<String, Value>)> = Vec::new();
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
            if hit {
                if let Some(f) = self.cache.fields(&rf) {
                    updates.push((field, f));
                }
            }
        }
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
            if let Some(evo) = ev.get_mut("EVENT").and_then(|e| e.as_object_mut()) {
                evo.insert("Process".into(), Value::Object(p));
                evo.insert("Network".into(), Value::Object(nf));
            }
        }
        true
    }
}

fn trim_quotes(a: &[u8]) -> &[u8] {
    let mut s = 0;
    let mut e = a.len();
    while s < e && a[s] == b'"' {
        s += 1;
    }
    while e > s && a[e - 1] == b'"' {
        e -= 1;
    }
    &a[s..e]
}

fn memfind(h: &[u8], n: &[u8]) -> Option<usize> {
    memchr::memmem::find(h, n)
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

fn network_fields(ev: &Map<String, Value>, sc: &Map<String, Value>, eid: i64) -> Map<String, Value> {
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

// ------------------------------------------------------------------ files

/// Size-based rotation like Laurel's: file, file.1 ... file.(generations-1). Only a regular file is rotated
/// and has its mode set (--output /dev/null once had the device renamed to /dev/null.1 in the lab).
struct RotatingWriter {
    path: String,
    size: u64,
    gens: u32,
    f: std::io::BufWriter<File>,
    pos: u64,
    regular: bool,
}

impl RotatingWriter {
    fn new(path: &str, size: u64, gens: u32) -> std::io::Result<RotatingWriter> {
        let f = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
        let m = f.metadata()?;
        let regular = m.file_type().is_file();
        if regular {
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o640));
        }
        Ok(RotatingWriter { path: path.into(), size: if regular { size } else { u64::MAX }, gens,
                            f: std::io::BufWriter::with_capacity(1 << 16, f), pos: if regular { m.len() } else { 0 }, regular })
    }

    fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.f.write_all(data)?;
        self.pos += data.len() as u64;
        if self.pos >= self.size {
            self.rotate()?;
        }
        Ok(())
    }

    fn rotate(&mut self) -> std::io::Result<()> {
        self.f.flush()?;
        for i in (1..self.gens).rev() {
            let src = if i == 1 { self.path.clone() } else { format!("{}.{}", self.path, i - 1) };
            if std::path::Path::new(&src).exists() {
                std::fs::rename(&src, format!("{}.{}", self.path, i))?;
            }
        }
        // generations 0 or 1: no older file is kept; the file starts again (it was renamed away otherwise)
        let f = if self.gens <= 1 {
            std::fs::OpenOptions::new().create(true).write(true).truncate(true).open(&self.path)?
        } else {
            std::fs::OpenOptions::new().create(true).append(true).open(&self.path)?
        };
        self.f = std::io::BufWriter::with_capacity(1 << 16, f);
        self.pos = 0;
        let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o640));
        Ok(())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.f.flush()
    }

    fn sync(&mut self) -> std::io::Result<()> {
        self.f.flush()?;
        if self.regular {
            self.f.get_ref().sync_all()?;
        }
        Ok(())
    }
}

/// Report on stderr (journal) and as an audit USER record (EventID 143). Needs CAP_AUDIT_WRITE.
fn alert(text: &str) {
    let line = format!("auditd-modular-enrich {}", text);
    eprintln!("{}", line);
    if let Err(e) = audit_user(&line, 1) {
        eprintln!("enrich: audit write failed: {}", e);
    }
}

/// Reads complete lines from a file that is rotated by rename (file -> file.1 -> file.2 ...). After a file is
/// finished, the next one is the generation just newer than it; if the file is no longer among the generations,
/// Laurel deleted it (and maybe newer ones) before they were read: on_lost is called and reading goes on with
/// the oldest file left.
struct Follower {
    path: String,
    f: File,
    ino: u64,
    pos: u64,
    buf: Vec<u8>,
    chunk: Vec<u8>,
    lost: Vec<&'static str>,
    /// the saved offset was inside a line (the file is not the one the offset was saved for): skip to the next line
    partial: bool,
}

impl Follower {
    fn gen(&self, n: usize) -> String {
        if n == 0 { self.path.clone() } else { format!("{}.{}", self.path, n) }
    }

    fn ino_of(p: &str) -> Option<u64> {
        std::fs::metadata(p).ok().map(|m| m.ino())
    }

    fn index(&self, ino: u64) -> Option<usize> {
        for n in 0..1000 {
            match Self::ino_of(&self.gen(n)) {
                None if n > 0 => return None,
                Some(i) if i == ino => return Some(n),
                _ => {}
            }
        }
        None
    }

    fn oldest(&self) -> usize {
        let mut n = 0;
        while Self::ino_of(&self.gen(n + 1)).is_some() {
            n += 1;
        }
        n
    }

    fn open_at(&mut self, p: &str, offset: u64) -> std::io::Result<()> {
        let mut f = File::open(p)?;
        let m = f.metadata()?;
        self.pos = if offset <= m.len() { offset } else { 0 };
        // our offsets are always at the start of a line: a byte before it that is not a newline means another file
        // (the inode was reused): the rest of that line is skipped, not written as a line of its own
        self.partial = false;
        if self.pos > 0 {
            let mut b = [0u8; 1];
            if f.read_at(&mut b, self.pos - 1).map_or(true, |n| n == 1 && b[0] != b'\n') {
                self.partial = true;
            }
        }
        f.seek(SeekFrom::Start(self.pos))?;
        self.ino = m.ino();
        self.f = f;
        self.buf.clear();
        Ok(())
    }

    fn new(path: &str, ino: Option<u64>, offset: u64) -> std::io::Result<Follower> {
        let f = File::open(path)?;
        let ino0 = f.metadata()?.ino();
        let mut fw = Follower { path: path.into(), f, ino: ino0, pos: 0, buf: Vec::new(), chunk: Vec::new(), lost: Vec::new(),
                                partial: false };
        if let Some(ino) = ino {
            match fw.index(ino) {
                Some(n) => fw.open_at(&fw.gen(n), offset)?, // rotated while stopped: finish the older files first
                None => {
                    eprintln!("enrich: saved input file is gone; starting at the oldest file of {}", path);
                    let o = fw.gen(fw.oldest());
                    fw.open_at(&o, 0)?;
                    fw.lost.push("restart");
                }
            }
        }
        Ok(fw)
    }

    fn position(&self) -> (u64, u64) {
        (self.ino, self.pos)
    }

    /// Opens the file after the current one; false when the current one is still the newest.
    fn next(&mut self) -> bool {
        for _ in 0..10 {
            let n = self.index(self.ino);
            match n {
                Some(0) => return false,
                None => {
                    // rotated out while (or before) it was read to the end: newer files may be gone too
                    self.lost.push("behind");
                    let o = self.gen(self.oldest());
                    if self.open_at(&o, 0).is_ok() {
                        return true;
                    }
                }
                Some(n) => {
                    let f = match File::open(self.gen(n - 1)) {
                        Ok(f) => f,
                        Err(_) => continue,
                    };
                    if self.index(self.ino) == Some(n) {
                        // no rotation in between: f is the successor
                        self.ino = f.metadata().map(|m| m.ino()).unwrap_or(0);
                        self.f = f;
                        self.pos = 0;
                        self.buf.clear();
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Calls `each` for the complete lines available now.
    fn lines(&mut self, mut each: impl FnMut(&[u8]) -> bool) {
        if self.chunk.is_empty() {
            self.chunk = vec![0u8; 1 << 20];
        }
        loop {
            let n = self.f.read(&mut self.chunk).unwrap_or(0);
            if n > 0 {
                let mut buf = std::mem::take(&mut self.buf);
                buf.extend_from_slice(&self.chunk[..n]);
                let mut start = 0;
                let mut stopped = false;
                while let Some(p) = memchr::memchr(b'\n', &buf[start..]) {
                    let ln = &buf[start..start + p];
                    self.pos += (p + 1) as u64;
                    start += p + 1;
                    if self.partial {
                        self.partial = false;
                        self.lost.push("partial");
                        continue;
                    }
                    if !each(ln) {
                        stopped = true;
                        break;
                    }
                }
                buf.drain(..start);
                self.buf = buf;
                if stopped {
                    return;
                }
                continue;
            }
            match Self::ino_of(&self.path) {
                Some(i) if i == self.ino => return,
                None => return,
                _ => {}
            }
            // Laurel renamed the file and started a new one; the old one is complete (drained above)
            if !self.buf.is_empty() {
                let ln = std::mem::take(&mut self.buf);
                if !each(&ln) {
                    return;
                }
            }
            if !self.next() {
                return;
            }
        }
    }
}

// ------------------------------------------------------------------ main

struct Args {
    input: String,
    output: String,
    state: String,
    size: u64,
    generations: u32,
    cache_entries: usize,
    cache_mb: usize,
    state_entries: usize,
    proc_max_age: f64,
    once: bool,
    slow: bool,
    classify: bool,
    config: String,
    config_check: Option<String>,
    watch_rules: Option<String>,
    dry_run: Option<String>,
    samples: usize,
    explain: bool,
    rule: bool,
}

fn parse_args() -> Args {
    let mut a = Args { input: "/var/log/laurel/audit.log".into(), output: "/var/log/auditd-modular/audit.log".into(),
                       state: "/var/lib/auditd-modular-enrich/state.json".into(), size: 50_000_000, generations: 10,
                       cache_entries: 100_000, cache_mb: 128, state_entries: 20_000, proc_max_age: 10.0, once: false,
                       slow: false, classify: false, config: config::DEFAULT_PATH.into(), config_check: None,
                       watch_rules: None,
                       dry_run: None, samples: 3, explain: false, rule: false };
    let v: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    let usage = "usage: auditd-modular-enrich [--input F] [--output F] [--state F] [--size N] [--generations N] \
                 [--cache-entries N] [--cache-mb N] [--state-entries N] [--proc-max-age S] [--once] [--slow] [--classify] \
                 [--config FILE|none]\n       auditd-modular-enrich --config-check [FILE]\n       \
                 auditd-modular-enrich --config-watch-rules [FILE]\n       \
                 auditd-modular-enrich --config-dry-run FILE --input LOG [--samples N]\n       \
                 auditd-modular-enrich --explain [--rule]   (event lines on stdin)";
    while i < v.len() {
        let (k, inline) = match v[i].split_once('=') {
            Some((k, x)) if k.starts_with("--") => (k.to_string(), Some(x.to_string())),
            _ => (v[i].clone(), None),
        };
        let mut val = || -> String {
            if let Some(x) = &inline {
                return x.clone();
            }
            i += 1;
            v.get(i).cloned().unwrap_or_else(|| {
                eprintln!("{}\n{}: expected one argument", usage, k);
                std::process::exit(2)
            })
        };
        // a number: finite and not negative (a cast would turn -1 into 0 and 1e30 into the largest value)
        let num = |s: String| -> f64 {
            match s.trim().parse::<f64>() {
                Ok(x) if x.is_finite() && x >= 0.0 && x <= 1e15 => x,
                _ => {
                    eprintln!("{}\n{}: invalid value: {} (a number, 0 or more)", usage, k, s);
                    std::process::exit(2)
                }
            }
        };
        // a whole number
        let int = |s: String| -> u64 {
            let x = num(s.clone());
            if x.fract() != 0.0 {
                eprintln!("{}\n{}: invalid value: {} (a whole number)", usage, k, s);
                std::process::exit(2)
            }
            x as u64
        };
        // options without a value take none (--slow=false would have turned the option on)
        if inline.is_some() && matches!(k.as_str(), "--once" | "--slow" | "--classify" | "--explain" | "--rule" | "-h" | "--help") {
            eprintln!("{}\n{}: takes no value", usage, k);
            std::process::exit(2)
        }
        match k.as_str() {
            "--input" => a.input = val(),
            "--output" => a.output = val(),
            "--state" => a.state = val(),
            "--size" => a.size = int(val()),
            "--generations" => a.generations = int(val()).min(1000) as u32,
            "--cache-entries" => a.cache_entries = int(val()) as usize,
            // MB: kept below the size where << 20 would wrap
            "--cache-mb" => a.cache_mb = int(val()).min(1 << 30) as usize,
            "--state-entries" => a.state_entries = int(val()) as usize,
            "--proc-max-age" => a.proc_max_age = num(val()),
            "--once" => a.once = true,
            "--slow" => a.slow = true,
            "--classify" => a.classify = true,
            "--config" => a.config = val(),
            "--config-check" => {
                // the file is optional: the next argument, unless it is another option
                a.config_check = Some(match &inline {
                    Some(x) => x.clone(),
                    None if v.get(i + 1).is_some_and(|x| !x.starts_with("--")) => {
                        i += 1;
                        v[i].clone()
                    }
                    None => config::DEFAULT_PATH.into(),
                })
            }
            "--config-watch-rules" => {
                a.watch_rules = Some(match &inline {
                    Some(x) => x.clone(),
                    None if v.get(i + 1).is_some_and(|x| !x.starts_with("--")) => {
                        i += 1;
                        v[i].clone()
                    }
                    None => config::DEFAULT_PATH.into(),
                })
            }
            "--config-dry-run" => a.dry_run = Some(val()),
            "--samples" => a.samples = int(val()) as usize,
            "--explain" => a.explain = true,
            "--rule" => a.rule = true,
            "-h" | "--help" => {
                println!("{}", usage);
                std::process::exit(0)
            }
            other => {
                eprintln!("{}\nunrecognized argument: {}", usage, other);
                std::process::exit(2)
            }
        }
        i += 1;
    }
    a
}

/// The text of an ALERT input_lost record.
fn input_lost_text(why: &str, n: u64, input: &str) -> String {
    let what = match why {
        "partial" => "the saved position was inside a line: the input file is not the one it was saved for (inode \
                      reused); the rest of that line was skipped",
        "restart" => "the saved position or file is not usable: reading restarted at the oldest file of the input, \
                      so events may repeat",
        _ => "Laurel rotated away log files before they were read; events are missing: docs/design.md, Log storage",
    };
    format!("ALERT input_lost reason={} count={} input={} ({})", why, n, input, what)
}

/// --classify: one JSON event per input line -> [EventID, [DET...], [MITRE...]] (tests/event-ids/check.py).
fn classify_mode() {
    let t = load_tables();
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    for ln in stdin.lock().split(b'\n').map_while(Result::ok) {
        let r = match serde_json::from_slice::<Value>(&ln) {
            Ok(Value::Object(ev)) => {
                let (e, d, m) = t.classify_event(&ev);
                serde_json::json!([e, d, m]).to_string()
            }
            _ => "null".into(),
        };
        let _ = writeln!(out, "{}", r);
    }
}

/// Writes path.new through a buffer with f, then renames it into place (mode 0600).
fn write_with<F: FnOnce(&mut std::io::BufWriter<File>) -> std::io::Result<()>>(path: &str, f: F) -> std::io::Result<()> {
    let tmp = format!("{}.new", path);
    let mut w = std::io::BufWriter::with_capacity(1 << 16, File::create(&tmp)?);
    f(&mut w)?;
    w.flush()?;
    // on disk before the rename: after a power loss the old file or the new one, not an empty one
    w.get_ref().sync_all()?;
    drop(w);
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    std::fs::rename(&tmp, path)
}

fn write_json(path: &str, v: &Value) -> std::io::Result<()> {
    let tmp = format!("{}.new", path);
    {
        let mut f = File::create(&tmp)?;
        f.write_all(v.to_string().as_bytes())?;
        f.sync_all()?;
    }
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    std::fs::rename(&tmp, path)
}

/// The EventIDs of docs/event-ids.md (rust/tables.json).
fn known_eventids() -> HashSet<i64> {
    load_tables().names.keys().copied().collect()
}

/// Free text inside a USER record: Laurel may split " key=value" tokens into fields (docs/config.md section 4).
fn free(s: &str) -> String {
    s.replace('=', ":").replace('\n', " | ")
}

/// Problems or warnings of a config file, one per line, each followed by the text of the line it names.
fn print_problems(path: &str, list: &str, tag: &str) {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let lines: Vec<&str> = text.lines().collect();
    for p in list.lines() {
        println!("{}{}", tag, p);
        let n = p.strip_prefix("line ").and_then(|r| r.split(':').next()).and_then(|n| n.parse::<usize>().ok());
        if let Some(src) = n.and_then(|n| lines.get(n.wrapping_sub(1))) {
            println!("    {:>4} | {}", n.unwrap_or(0), src.trim_end_matches('\r'));
        }
    }
}

/// Config messages: an audit record (EventID 143) in the service, stderr only in --once runs (tests, tools).
fn config_msg(once: bool, text: &str) {
    if once {
        eprintln!("auditd-modular-enrich {}", text);
    } else {
        alert(text);
    }
}

/// Loads the config file. A file that cannot be used keeps `prev` (the rules in use) and is reported.
fn load_config(path: &str, known: &HashSet<i64>, prev: Option<Config>, once: bool) -> Option<Config> {
    if path == "none" {
        return None;
    }
    match config::load(path, known) {
        Ok(None) => {
            eprintln!("enrich: no config file {}: nothing is filtered", path);
            None
        }
        Ok(Some(t)) => {
            config_msg(once, &format!("INFO config_loaded rules={} mode={} watches={} file={}", t.rules.len(), t.mode.name(),
                                      t.watches.len(), path));
            for w in &t.warnings {
                config_msg(once, &format!("WARN config_warning file={} text={}", path, free(w)));
            }
            Some(t)
        }
        Err(e) => {
            let kept = match &prev {
                Some(t) => format!("the {} rules loaded before stay in use", t.rules.len()),
                None => "nothing is filtered".into(),
            };
            config_msg(once, &format!("ALERT config_invalid file={} kept={} error={}", path, free(&kept), free(&e)));
            prev
        }
    }
}

fn config_report(t: &mut Option<Config>, once: bool) {
    if let Some(r) = t.as_mut().and_then(|t| t.take_report()) {
        config_msg(once, &format!("INFO config_stats {}", r));
    }
}

/// EventID of a fast-path line: from the EVENT fragment the enricher put right after ID.
fn line_eventid(ln: &[u8]) -> Option<i64> {
    const K: &[u8] = b"\"EVENT\":{\"EventID\":";
    let at = memfind(ln, K)? + K.len();
    let digits = ln[at..].iter().take_while(|b| b.is_ascii_digit()).count();
    std::str::from_utf8(&ln[at..at + digits]).ok()?.parse().ok()
}

/// Fast path: when the rules read only ID, EVENT and SYSCALL, decode just those where they are: right
/// after ID come the EVENT fragment and then SYSCALL, the first record of the line (enrich_line takes only such
/// lines). Exec lines are long; this reads a small part of them. None: other records needed, or not that shape.
fn head_records(v: &[u8], recs: &[String]) -> Option<Map<String, Value>> {
    if !recs.iter().all(|r| r == "SYSCALL" || r == "EVENT" || r == "ID") {
        return None;
    }
    let mut ev = Map::new();
    if recs.iter().any(|r| r == "ID") {
        // the line starts with ID (enrich_line takes only such lines)
        let at = v.strip_prefix(b"{\"ID\":")?;
        let id = serde_json::Deserializer::from_slice(at).into_iter::<Value>().next()?.ok()?;
        ev.insert("ID".into(), id);
    }
    for (name, key) in [("EVENT", &b",\"EVENT\":"[..]), ("SYSCALL", &b",\"SYSCALL\":"[..])] {
        let at = memfind(v, key)? + key.len();
        // the first value only (an object ends itself; what follows is not read)
        let mut it = serde_json::Deserializer::from_slice(&v[at..]).into_iter::<Value>();
        let val = it.next()?.ok()?;
        if !val.is_object() {
            return None;
        }
        // the same record twice at the top level: a full parse keeps the last, so take that path (the SYSCALL
        // record has a key "SYSCALL":"name" of its own, which is a string, not an object)
        let mut again = key.to_vec();
        again.push(b'{');
        if memfind(&v[at + it.byte_offset()..], &again).is_some() {
            return None;
        }
        ev.insert(name.into(), val);
    }
    Some(ev)
}

/// --config-watch-rules [FILE]: the kernel rules of the file's [[watch]] entries (docs/config.md section 22), for
/// deploy.sh; nothing when there is none; exit 1 when the file has problems.
fn watch_rules_mode(path: &str) -> ! {
    match config::load(path, &known_eventids()) {
        Ok(None) => std::process::exit(0),
        Ok(Some(t)) => {
            if let Some(r) = t.watch_rules(path) {
                print!("{}", r);
            }
            std::process::exit(0)
        }
        Err(e) => {
            eprintln!("{} has problems (--config-check {}):\n{}", path, path, e);
            std::process::exit(1)
        }
    }
}

/// --config-check [FILE]
fn config_check_mode(path: &str) -> ! {
    match config::load(path, &known_eventids()) {
        Ok(None) => {
            println!("no file {}: nothing is filtered", path);
            std::process::exit(0)
        }
        Ok(Some(t)) => {
            let mut w = t.warnings.clone();
            w.extend(t.watch_host_warnings("/etc/audit/rules.d"));
            print_problems(path, &w.join("\n"), "WARN: ");
            let test = t.rules.iter().filter(|r| r.mode == config::Mode::Test).count();
            println!("OK: {}: {} rules ({} drop, {} test), {} watches, {} warnings", path, t.rules.len(),
                     t.rules.len() - test, test, t.watches.len(), w.len());
            std::process::exit(0)
        }
        Err(e) => {
            let n = e.lines().filter(|l| !l.starts_with("... and")).count();
            println!("ERROR: {}: {} problem{}; the file is not used (the enricher keeps the rules it has):", path, n,
                     if n == 1 { "" } else { "s" });
            print_problems(path, &e, "ERROR: ");
            std::process::exit(1)
        }
    }
}

/// --config-dry-run FILE --input LOG: what the file would do to a final log; writes nothing.
fn dry_run_mode(path: &str, input: &str, samples: usize) -> ! {
    let t = match config::load(path, &known_eventids()) {
        Ok(Some(t)) => t,
        Ok(None) => {
            println!("ERROR: no file {}", path);
            std::process::exit(1)
        }
        Err(e) => {
            println!("ERROR: {}: the file has problems (--config-check {}):", path, path);
            print_problems(path, &e, "ERROR: ");
            std::process::exit(1)
        }
    };
    let f = File::open(input).unwrap_or_else(|e| {
        println!("ERROR: cannot read {}: {}", input, e);
        std::process::exit(1)
    });
    let n = t.rules.len();
    let (mut hit, mut prot) = (vec![0u64; n], vec![0u64; n]);
    let mut ex: Vec<Vec<String>> = vec![Vec::new(); n];
    let mut total = 0u64;
    for ln in BufReader::new(f).split(b'\n').map_while(Result::ok) {
        let ev = match serde_json::from_slice::<Value>(&ln) {
            Ok(Value::Object(ev)) => ev,
            _ => continue,
        };
        total += 1;
        let eid = match config::event_id(&ev) {
            Some(e) => e,
            None => continue,
        };
        match t.decide(eid, &ev) {
            Decision::Drop(i) | Decision::Mark(i) => {
                hit[i] += 1;
                if ex[i].len() < samples {
                    let s = String::from_utf8_lossy(&ln);
                    ex[i].push(s.chars().take(400).collect());
                }
            }
            Decision::Protected(i) => prot[i] += 1,
            Decision::Keep => {}
        }
    }
    let pct = |x: u64| if total == 0 { 0.0 } else { 100.0 * x as f64 / total as f64 };
    println!("{} on {}: {} events", path, input, total);
    for (i, r) in t.rules.iter().enumerate() {
        let verb = if r.mode == config::Mode::Drop { "drops" } else { "marks (test)" };
        println!("rule {}: {} {} events ({:.2} %)", r.name, verb, hit[i], pct(hit[i]));
        for e in &ex[i] {
            println!("    {}", e);
        }
        if prot[i] > 0 {
            println!("    and matches {} protected events, which are kept", prot[i]);
        }
    }
    let all: u64 = hit.iter().sum();
    println!("all rules: {} events ({:.2} %)", all, pct(all));
    std::process::exit(0)
}

/// --explain [--rule]: event lines on stdin.
fn explain_mode(rule: bool) {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    for ln in stdin.lock().split(b'\n').map_while(Result::ok) {
        let ln = String::from_utf8_lossy(&ln).into_owned();
        let ev = match serde_json::from_str::<Value>(&ln) {
            Ok(Value::Object(ev)) => ev,
            _ => {
                let _ = writeln!(out, "# not a JSON event");
                continue;
            }
        };
        let text = if rule {
            config::rule_from(&ev).unwrap_or_else(|| "# no EVENT.EventID: not an event of the enricher's log\n".into())
        } else {
            let mut s = String::new();
            config::explain(&ev, &mut s);
            s
        };
        let _ = writeln!(out, "{}", text);
    }
}

fn main() {
    // Our process name starts with "auditd-modular-": a "pkill -HUP auditd" without -x must not kill us
    let a = parse_args();
    if a.classify {
        return classify_mode();
    }
    if let Some(p) = &a.watch_rules {
        watch_rules_mode(p);
    }
    if let Some(p) = &a.config_check {
        config_check_mode(p);
    }
    if let Some(p) = &a.dry_run {
        dry_run_mode(p, &a.input, a.samples);
    }
    if a.explain {
        return explain_mode(a.rule);
    }
    install_signals();
    install_reload_signal();
    let known = known_eventids();
    let mut tun = load_config(&a.config, &known, None, a.once);
    let mut last_report = Instant::now();
    let mut en = Enricher::new(a.cache_entries, a.cache_mb, a.proc_max_age);
    let argv_file = format!("{}.argv", a.state);
    let (mut ino, mut offset): (Option<u64>, u64) = (None, 0);
    let mut state_bad = false;
    match std::fs::read_to_string(&a.state) {
        Ok(s) => match serde_json::from_str::<Value>(&s) {
            Ok(st) if st.get("ino").is_some() && st.get("offset").is_some() => {
                ino = st["ino"].as_u64();
                offset = st["offset"].as_u64().unwrap_or(0);
                if let Some(rows) = st.get("argv") {
                    en.cache.load(rows); // state files written before the command lines had their own file
                }
            }
            _ => {
                eprintln!("enrich: unreadable state {}", a.state);
                state_bad = true;
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            eprintln!("enrich: unreadable state {}: {}", a.state, e);
            state_bad = true;
        }
    }
    // A state file that exists but cannot be used is not a first run: the position is lost, so reading starts at
    // the oldest file of the input (events may repeat, none is skipped) and input_lost reason=restart is written.
    // inode 0 never exists: Follower::new takes it as "the saved file is gone".
    if state_bad {
        ino = Some(0);
    }
    let have_argv_file = std::path::Path::new(&argv_file).exists();
    if have_argv_file {
        match std::fs::read_to_string(&argv_file).ok().and_then(|s| serde_json::from_str::<Value>(&s).ok()) {
            Some(rows) => en.cache.load(&rows),
            None => eprintln!("enrich: ignoring unreadable state {}", argv_file),
        }
    }
    // an old-format state: move its command lines to their own file at the first save
    en.cache.changes = if have_argv_file { 0 } else { en.cache.d.len() as u64 };

    let first_run = ino.is_none();
    let mut src = match Follower::new(&a.input, ino, offset) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("enrich: cannot read {}: {}", a.input, e);
            std::process::exit(1);
        }
    };
    let mut out = match RotatingWriter::new(&a.output, a.size, a.generations) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("enrich: cannot write {}: {}", a.output, e);
            std::process::exit(1);
        }
    };
    if first_run && !a.once {
        // First start: learn the command lines already logged (rotated files oldest first), but do not copy old
        // events (the SIEM has them)
        let learn = |en: &mut Enricher, ln: &[u8]| {
            if let Res::Slow = en.enrich_line(ln) {
                if let Ok(Value::Object(mut ev)) = serde_json::from_slice::<Value>(ln) {
                    en.enrich(&mut ev);
                }
            }
        };
        for i in (1..=a.generations).rev() {
            if let Ok(f) = File::open(format!("{}.{}", a.input, i)) {
                for ln in BufReader::new(f).split(b'\n').map_while(Result::ok) {
                    learn(&mut en, &ln);
                }
            }
        }
        src.lines(|ln| {
            learn(&mut en, ln);
            true
        });
        eprintln!("enrich: first start, learned {} command lines from {}", en.cache.d.len(), a.input);
    }

    let mut lost_n = 0u64;
    let mut lost_why = "behind";
    let mut lost_t: Option<Instant> = None;
    let mut last_save = Instant::now();
    let mut last_argv: Option<Instant> = if have_argv_file { Some(Instant::now()) } else { None };
    let mut save = |en: &mut Enricher, out: &mut RotatingWriter, src: &Follower, final_: bool| {
        // The read position is saved every SAVE_EVERY s; the command lines only when the cache changed, at most
        // every ARGV_SAVE_EVERY s, and at stop. They are written first, so a saved position never refers to
        // command lines that were not saved.
        // a failed write must not be followed by a saved position: that would skip the lines not written
        if let Err(e) = out.sync() {
            eprintln!("enrich: cannot write {}: {}", a.output, e);
            std::process::exit(1);
        }
        if en.cache.changes > 0 && (final_ || last_argv.map_or(true, |t| t.elapsed().as_secs_f64() >= ARGV_SAVE_EVERY)) {
            let n = a.state_entries;
            if let Err(e) = write_with(&argv_file, |w| en.cache.dump_to(n, w)) {
                eprintln!("enrich: cannot save {}: {}", argv_file, e);
            }
            last_argv = Some(Instant::now());
        }
        let (i, o) = src.position();
        if let Err(e) = write_json(&a.state, &serde_json::json!({"ino": i, "offset": o})) {
            eprintln!("enrich: cannot save {}: {}", a.state, e);
        }
    };
    let mut line_out = Vec::with_capacity(1 << 16);
    // config: fast-path lines parsed, dropped, marked, protected (added to the stats at stop)
    let mut tstat = [0u64; 4];
    loop {
        let mut n = 0u64;
        let slow = a.slow;
        let mut werr = None;
        src.lines(|ln| {
            n += 1;
            let res = if slow { Res::Slow } else { en.enrich_line(ln) };
            line_out.clear();
            // config decision after enrichment (docs/config.md section 2); Keep = write line_out as it is
            let mut decision = Decision::Keep;
            match res {
                Res::New(v) => {
                    let mut done = false;
                    if let Some(t) = &tun {
                        // fast path: EventID from the fragment, then the literal pre-check, then a parse
                        if let Some(eid) = line_eventid(&v).filter(|&e| t.covers(e) && t.may_match(e, &v)) {
                            tstat[0] += 1;
                            // only the records the rules read are decoded (exec lines are long); a key repeated
                            // in the line counts with its last value, as in a full parse
                            let part = head_records(&v, t.records(eid)).or_else(|| {
                                serde_json::from_slice::<HashMap<String, &serde_json::value::RawValue>>(&v).ok()
                                .and_then(|recs| {
                                    let mut ev = Map::new();
                                    for r in t.records(eid) {
                                        if let Some(raw) = recs.get(r.as_str()) {
                                            ev.insert(r.clone(), serde_json::from_str::<Value>(raw.get()).ok()?);
                                        }
                                    }
                                    Some(ev)
                                })
                            });
                            if let Some(ev) = part {
                                decision = t.decide(eid, &ev);
                            }

                            if let Decision::Mark(i) = decision {
                                if let Ok(Value::Object(mut ev)) = serde_json::from_slice::<Value>(&v) {
                                    config::mark(&mut ev, &t.rules[i].name);
                                    js_val(&mut line_out, &Value::Object(ev));
                                    done = true;
                                }
                            }
                        }
                    }
                    if !done {
                        line_out.extend_from_slice(&v);
                    }
                }
                Res::Slow => {
                    *en.stats.entry("slow".into()).or_insert(0) += 1;
                    match serde_json::from_slice::<Value>(ln) {
                        Ok(Value::Object(mut ev)) => {
                            let changed = en.enrich(&mut ev);
                            if let Some(t) = &tun {
                                if let Some(eid) = config::event_id(&ev).filter(|&e| t.covers(e)) {
                                    decision = t.decide(eid, &ev);
                                }
                            }
                            if let (Decision::Mark(i), Some(t)) = (&decision, &tun) {
                                config::mark(&mut ev, &t.rules[*i].name);
                                js_val(&mut line_out, &Value::Object(ev))
                            } else if changed {
                                js_val(&mut line_out, &Value::Object(ev))
                            } else {
                                line_out.extend_from_slice(ln)
                            }
                        }
                        _ => line_out.extend_from_slice(ln), // unchanged lines keep their original bytes
                    }
                }
            }
            match decision {
                Decision::Keep => {}
                Decision::Drop(_) => tstat[1] += 1,
                Decision::Mark(_) => tstat[2] += 1,
                Decision::Protected(_) => tstat[3] += 1,
            }
            if let Some(t) = tun.as_mut() {
                t.count(&decision);
            }
            if !matches!(decision, Decision::Drop(_)) {
                line_out.push(b'\n');
                if let Err(e) = out.write(&line_out) {
                    werr = Some(e);
                    return false;
                }
            }
            stop_signal() == 0 && !reload_pending()
        });
        if let Some(e) = werr {
            eprintln!("enrich: cannot write {}: {}", a.output, e);
            std::process::exit(1);
        }
        if n > 0 {
            if let Err(e) = out.flush() {
                eprintln!("enrich: cannot write {}: {}", a.output, e);
                std::process::exit(1);
            }
        }
        for why in std::mem::take(&mut src.lost) {
            // rate-limited: one record per 10 s, with the number of losses since the last one
            lost_n += 1;
            lost_why = why;
            if lost_t.map_or(true, |t| t.elapsed().as_secs_f64() >= 10.0) {
                alert(&input_lost_text(why, lost_n, &a.input));
                lost_n = 0;
                lost_t = Some(Instant::now());
            }
        }
        // losses held back by the rate limit are reported once the 10 s are over, not only at the next loss
        if lost_n > 0 && lost_t.map_or(false, |t| t.elapsed().as_secs_f64() >= 10.0) {
            alert(&input_lost_text(lost_why, lost_n, &a.input));
            lost_n = 0;
            lost_t = Some(Instant::now());
        }
        if last_save.elapsed().as_secs_f64() >= SAVE_EVERY {
            save(&mut en, &mut out, &src, false);
            last_save = Instant::now();
        }
        if take_reload() {
            // between two lines: counters of the old rules first; a file that cannot be used keeps the old rules
            config_report(&mut tun, a.once);
            tun = load_config(&a.config, &known, tun.take(), a.once);
            last_report = Instant::now();
        }
        if last_report.elapsed().as_secs_f64() >= CONFIG_REPORT_EVERY {
            config_report(&mut tun, a.once);
            last_report = Instant::now();
        }
        if a.once || stop_signal() != 0 {
            break;
        }
        if n == 0 {
            sleep_s(POLL);
        }
    }
    save(&mut en, &mut out, &src, true);
    config_report(&mut tun, a.once);
    for (k, v) in ["config_parse", "config_drop", "config_mark", "config_protected"].iter().zip(tstat) {
        if v > 0 {
            en.stats.insert(k.to_string(), v);
        }
    }
    eprintln!("enrich: stopped; {:?}; cache: {} entries, {} bytes accounted", en.stats, en.cache.d.len(), en.cache.bytes);
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    fn js(s: &str) -> String {
        let mut o = Vec::new();
        js_str(&mut o, s);
        String::from_utf8(o).unwrap()
    }

    /// json.dumps(s, ensure_ascii=False) of Python 3, written out by hand.
    #[test]
    fn js_str_like_python() {
        assert_eq!(js(""), r#""""#);
        assert_eq!(js("a b"), r#""a b""#);
        assert_eq!(js("q\"b\\"), r#""q\"b\\""#);
        assert_eq!(js("\n\r\t\u{8}\u{c}"), r#""\n\r\t\b\f""#);
        assert_eq!(js("\u{0}\u{1}\u{1f}"), r#""\u0000\u0001\u001f""#);
        assert_eq!(js("\u{7f}"), "\"\u{7f}\""); // DEL is not escaped by Python
        assert_eq!(js("خانه ✓ \u{2028}"), "\"خانه ✓ \u{2028}\"");
        // every output parses back to the same string
        let all: String = (0u32..0x300).filter_map(char::from_u32).collect();
        let back: String = serde_json::from_str(&js(&all)).unwrap();
        assert_eq!(back, all);
    }

    #[test]
    fn js_val_round_trip() {
        let src = r#"{"a":[1,-2,3.5,1.25e-7,null,true,false,"x"],"b":{"c":{}},"d":[],"e":"\u0000\"","n":18446744073709551616}"#;
        let v: Value = serde_json::from_str(src).unwrap();
        let mut o = Vec::new();
        js_val(&mut o, &v);
        // numbers keep their text, objects their order
        assert_eq!(serde_json::from_slice::<Value>(&o).unwrap(), v);
        assert_eq!(String::from_utf8(o).unwrap().replace("1.25e-7", ""), src.replace("1.25e-7", ""));
    }

    #[test]
    fn python_helpers() {
        let v = |s: &str| serde_json::from_str::<Value>(s).unwrap();
        // truthy = Python's bool()
        for (s, t) in [("null", false), ("0", false), ("0.0", false), ("\"\"", false), ("[]", false), ("{}", false),
                       ("false", false), ("1", true), ("-1", true), ("\"0\"", true), ("[0]", true), ("{\"a\":0}", true),
                       ("true", true)] {
            assert_eq!(truthy(Some(&v(s))), t, "{}", s);
        }
        assert!(!truthy(None));
        // == of Python: 1 == 1.0 == True, "1" != 1
        assert!(py_eq(Some(&v("1")), Some(&v("1.0"))));
        assert!(py_eq(Some(&v("true")), Some(&v("1"))));
        assert!(!py_eq(Some(&v("\"1\"")), Some(&v("1"))));
        assert!(py_eq(None, Some(&v("null"))));
        // int()
        for (s, n) in [("\"12\"", Some(12)), ("\" +7 \"", Some(7)), ("\"1_000\"", Some(1000)), ("\"_1\"", None),
                       ("\"1__0\"", None), ("\"0x10\"", None), ("3.9", Some(3)), ("-3.9", Some(-3)), ("true", Some(1)),
                       ("\"\"", None), ("[]", None), ("\"99999999999999999999\"", None)] {
            assert_eq!(py_int(&v(s)), n, "{}", s);
        }
        // int(s, 16)
        for (s, n) in [("\"0x41\"", Some(65)), ("\"41\"", Some(65)), ("\"-0x1\"", Some(-1)), ("\"0X_ff\"", None),
                       ("\"\"", None), ("\"0x\"", None), ("\"g\"", None), ("\"ffffffffffffffff\"", Some(u64::MAX as i128)),
                       ("1", None)] {
            assert_eq!(hex_arg(Some(&v(s))), n, "{}", s);
        }
        assert_eq!(py_str(&v("null")), "None");
        assert_eq!(py_str(&v("true")), "True");
        assert_eq!(trim_quotes(b"\"\"a\"\""), b"a");
        assert_eq!(trim_quotes(b"\"\"\""), b"");
    }

    #[test]
    fn cache_evicts_oldest_and_keeps_bytes_exact() {
        let mut c = ArgvCache::new(3, usize::MAX);
        for i in 0..5 {
            c.put(&format!("e{}", i), vec![format!("arg{}", i)], "exec");
        }
        assert_eq!(c.d.len(), 3);
        assert!(!c.contains("e0") && !c.contains("e1"));
        assert!(c.contains("e2")); // touched: e3 is now the oldest
        c.put("e5", vec!["x".into()], "proc");
        assert!(!c.contains("e3") && c.contains("e2"));
        // fragment replaces the list; bytes stay the sum of entry sizes
        let f = c.fragment("e5").unwrap();
        assert_eq!(&f[..], &b",\"ARGV\":[\"x\"],\"ARGV_STR\":\"x\",\"ARGV_SOURCE\":\"proc\""[..]);
        assert_eq!(c.bytes, c.d.values().map(esize).sum::<usize>());
        assert_eq!(c.fields("e5").unwrap().get("ARGV_SOURCE").unwrap(), "proc");
        // replacing a key does not leak its old size or order slot
        c.put("e5", vec!["y".into()], "exec");
        assert_eq!(c.d.len(), c.order.len());
        assert_eq!(c.bytes, c.d.values().map(esize).sum::<usize>());
        // a byte limit smaller than one entry empties the cache instead of looping
        let mut c = ArgvCache::new(10, 10);
        c.put("k", vec!["long argument".into()], "exec");
        assert_eq!(c.d.len(), 0);
        assert_eq!(c.bytes, 0);
        // limit 0
        let mut c = ArgvCache::new(0, usize::MAX);
        c.put("k", vec!["a".into()], "exec");
        assert!(c.fragment("k").is_none());
    }

    #[test]
    fn cache_dump_and_load_round_trip() {
        let mut c = ArgvCache::new(100, usize::MAX);
        c.put("1.0:1", vec!["sh".into(), "-c".into(), "echo \"],\\\"ARGV_STR\\\":\" ok".into()], "exec");
        c.put("1.0:2", vec!["خ".into(), "\n".into()], "proc");
        c.put("1.0:3", vec![], "exec");
        c.fragment("1.0:1"); // one entry as fragment, the others as lists
        let mut out = Vec::new();
        c.dump_to(2, &mut out).unwrap(); // the last two only
        let rows: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(rows.as_array().unwrap().len(), 2);
        let mut all = Vec::new();
        c.dump_to(100, &mut all).unwrap();
        let mut d = ArgvCache::new(100, usize::MAX);
        d.load(&serde_json::from_slice(&all).unwrap());
        for k in ["1.0:1", "1.0:2", "1.0:3"] {
            assert_eq!(d.fields(k), c.fields(k), "{}", k);
        }
        // rows of the wrong shape are skipped
        d.load(&serde_json::from_str(r#"[1, ["a"], ["b", [1], "exec"], ["c", ["x"], 5], null, ["d", ["x"], "exec"]]"#).unwrap());
        assert!(d.fields("b").is_none() && d.fields("c").is_none() && d.fields("d").is_some());
        d.load(&Value::Null);
    }

    #[test]
    fn writer_rotates_and_keeps_generations() {
        let dir = std::env::temp_dir().join(format!("acc-enrich-rot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("out.log");
        let ps = p.to_str().unwrap();
        let mut w = RotatingWriter::new(ps, 10, 3).unwrap();
        for i in 0..7 {
            w.write(format!("line{:05}\n", i).as_bytes()).unwrap(); // 10 bytes: one rotation per line
        }
        w.flush().unwrap();
        let read = |s: &str| std::fs::read_to_string(dir.join(s)).unwrap_or_default();
        assert_eq!(read("out.log"), "");
        assert_eq!(read("out.log.1"), "line00006\n");
        assert_eq!(read("out.log.2"), "line00005\n");
        assert!(!dir.join("out.log.3").exists());
        // appending to an existing file counts its size
        let mut w = RotatingWriter::new(ps, 25, 3).unwrap();
        w.write(b"0123456789\n").unwrap();
        w.flush().unwrap();
        assert_eq!(read("out.log"), "0123456789\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---------------------------------------------------------------- fast path = reference path

    const PARENT: &str = r#"{"ID":"100.000:1","SYSCALL":{"arch":"0xc000003e","syscall":59,"success":"yes","exit":0,"items":2,"ppid":1,"pid":500,"auid":1000,"uid":0,"tty":"pts0","ses":3,"comm":"bash","exe":"/usr/bin/bash","key":"tactic_execution","ARGV":["0x1","0x2","0x3","0x4"],"ARCH":"x86_64","SYSCALL":"execve","PID":{"EVENT_ID":"100.000:1"},"PPID":{"START_TIME":"1.0"},"UID":"root","AUID":"u"},"EXECVE":{"argc":3,"ARGV":["bash","-c","echo \"hi\" \\ خ\t"],"ARGV_STR":"x"},"CWD":{"cwd":"/"}}"#;

    /// Lines built from PARENT by text substitution: children of it, unusual values, broken lines.
    fn corpus() -> Vec<Vec<u8>> {
        let child = PARENT.replace("100.000:1\",\"SYSCALL", "100.000:2\",\"SYSCALL")
            .replace("\"PID\":{\"EVENT_ID\":\"100.000:1\"},\"PPID\":{\"START_TIME\":\"1.0\"}",
                     "\"PID\":{\"EVENT_ID\":\"100.000:2\"},\"PPID\":{\"EVENT_ID\":\"100.000:1\"}")
            .replace("[\"bash\",\"-c\",\"echo \\\"hi\\\" \\\\ خ\\t\"]", "[\"ls\",\"-l\"]");
        let open = r#"{"ID":"100.000:3","SYSCALL":{"arch":"0xc000003e","syscall":257,"success":"yes","exit":3,"items":1,"ppid":500,"pid":501,"auid":1000,"uid":0,"comm":"ls","exe":"/usr/bin/ls","key":null,"ARGV":["0xffffff9c","0x55","0x0","0x0"],"ARCH":"x86_64","SYSCALL":"openat","PID":{"EVENT_ID":"100.000:2"},"PPID":{"EVENT_ID":"100.000:1"},"SPAWNED_BY":{"EVENT_ID":"100.000:1","pid":500,"comm":"bash"}},"PATH":[{"name":"/etc/shadow"}]}"#;
        let mut v: Vec<String> = vec![
            PARENT.into(), child.clone(), open.into(),
            open.replace("\"0x0\",\"0x0\"]", "\"0x241\",\"0x1b6\"]"), // O_WRONLY|O_CREAT|O_TRUNC
            open.replace("\"key\":null", "\"key\":\"tactic_cred_access\""),
            open.replace("\"key\":null", "\"key\":\"a\\\"b\""),
            open.replace("\"SYSCALL\":\"openat\"", "\"SYSCALL\":\"connect\""),
            open.replace("\"SYSCALL\":\"openat\"", "\"SYSCALL\":\"no_such_call\""),
            open.replace("\"PPID\":{\"EVENT_ID\":\"100.000:1\"}", "\"PPID\":{\"EVENT_ID\":\"999.000:9\"}"),
            open.replace("\"PPID\":{\"EVENT_ID\":\"100.000:1\"}", "\"PPID\":5"),
            open.replace("\"PPID\":{\"EVENT_ID\":\"100.000:1\"}", "\"PPID\":{\"EVENT_ID\":\"100.000:1\",\"x\":1}"),
            open.replace("\"SPAWNED_BY\":{\"EVENT_ID\":\"100.000:1\"", "\"SPAWNED_BY\":{\"EVENT_ID\":\"100.000:2\""),
            open.replace(",\"SPAWNED_BY\":{\"EVENT_ID\":\"100.000:1\",\"pid\":500,\"comm\":\"bash\"}", ""),
            open.replace("\"comm\":\"ls\"", "\"comm\":\"l\\\"s\\u00e9\""),
            // a key twice (Laurel does this): the last one counts
            open.replace("\"PATH\":", "\"PATH\":[],\"PATH\":"),
            // records in another order, SYSCALL not first
            r#"{"ID":"100.000:4","CWD":{"cwd":"/"},"SYSCALL":{"syscall":"x","key":null,"ARGV":[],"ARCH":"x","SYSCALL":"openat","PPID":{"EVENT_ID":"100.000:1"}}}"#.into(),
            r#"{"ID":"100.000:5","SERVICE_START":{"pid":1,"msg":{"unit":"x"}}}"#.into(),
            r#"{"ID":"100.000:6","SYSCALL":"not an object"}"#.into(),
            r#"{"ID":"100.000:7","SYSCALL":{}}"#.into(),
            r#"{"ID":"100.000:8","SYSCALL":{"key":null,"ARGV":[],"ARCH":"x","SYSCALL":"execve"},"EXECVE":{"ARGV":[1,null,"a"]}}"#.into(),
            r#"{"ID":"100.000:9","SYSCALL":{"key":null,"ARGV":[],"ARCH":"x","SYSCALL":"execve"},"EXECVE":{"ARGV":"str"}}"#.into(),
            r#"{"ID":"100.000:10","SYSCALL":{"key":null,"ARGV":[],"ARCH":"x","SYSCALL":"execve"},"PROCTITLE":{"ARGV":["p","q"]}}"#.into(),
            r#"{"ID":"100.000:11","EVENT":{"EventID":1},"SYSCALL":{"key":null}}"#.into(),
            r#"{"ID":5,"SYSCALL":{}}"#.into(),
            r#"{"ID":"","SYSCALL":{"key":null,"ARGV":[],"ARCH":"x","SYSCALL":"execve"},"EXECVE":{"ARGV":["e"]}}"#.into(),
            r#"{"ID":"100.000:12","SYSCALL":{"key":null,"ARGV":[],"ARCH":"x","SYSCALL":"openat","PPID":{"EVENT_ID":"100.000:2"}},"BPRM_FCAPS":{}}"#.into(),
            "".into(), "   ".into(), "[1,2]".into(), "\"s\"".into(), "null".into(), "{".into(), "{\"ID\":\"1\"".into(),
            "not json".into(), "{\"ID\":\"1.0:1\"} trailing".into(),
            "{\"ID\":\"100.000:13\",\"SYSCALL\":{\"key\":null,\"ARGV\":[\"0x0\",".into(),
            // found by review (2026-12-15): text after the object, a cut line followed by the next one, ID twice,
            // an EVENT already there, ID not first, a space before it
            format!("{}GARBAGE", open),
            format!("{}{}", &open[..120], open),
            open.replace("\"PATH\":[{", "\"ID\":\"999.000:7\",\"PATH\":[{"),
            open.replace("\"PATH\":[{", "\"EVENT\":{\"EventID\":5},\"PATH\":[{"),
            open.replace("{\"ID\":\"100.000:3\",", "{").replace("]}", "],\"ID\":\"100.000:3\"}"),
            open.replacen("{", "{ ", 1),
            format!(" {}", open),
        ];
        // the same lines once more: the second time every reference is in the cache
        v.extend(v.clone());
        let mut out: Vec<Vec<u8>> = v.into_iter().map(String::into_bytes).collect();
        out.push(b"{\"ID\":\"1.0:1\",\"S\":\"\xff\xfe\"}".to_vec()); // invalid UTF-8
        out.push(b"\xff".to_vec());
        out.push(vec![b'['; 10_000]); // deep nesting: serde_json's limit, no stack overflow
        out
    }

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
        match en.enrich_line(ln) {
            Res::New(v) => v,
            Res::Slow => slow_line(en, ln),
        }
    }

    #[test]
    fn fast_path_equals_reference_path() {
        let (mut fast, mut slow) = (Enricher::new(1000, 64, 0.0), Enricher::new(1000, 64, 0.0));
        for ln in corpus() {
            let (a, b) = (fast_line(&mut fast, &ln), slow_line(&mut slow, &ln));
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
    fn recent_is_symmetric() {
        assert!(is_recent(100.0, 105.0, 10.0));
        assert!(!is_recent(100.0, 115.0, 10.0));
        assert!(!is_recent(9_999_999_999.0, 100.0, 10.0)); // ahead of the clock
        assert!(!is_recent(f64::INFINITY, 100.0, 10.0));
        assert!(!is_recent(100.0, 100.0, 0.0)); // --proc-max-age 0: never
        assert_eq!(event_time("inf:2"), f64::INFINITY);
        assert_eq!(event_time("x"), 0.0);
    }

    #[test]
    fn writer_with_one_generation_stays_bounded() {
        let dir = std::env::temp_dir().join(format!("acc-enrich-rot1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for gens in [0, 1] {
            let p = dir.join(format!("g{}.log", gens));
            let mut w = RotatingWriter::new(p.to_str().unwrap(), 100, gens).unwrap();
            for _ in 0..50 {
                w.write(b"0123456789012345678901234\n").unwrap();
            }
            w.flush().unwrap();
            assert!(std::fs::metadata(&p).unwrap().len() < 100, "generations {}", gens);
            assert!(!dir.join(format!("g{}.log.1", gens)).exists());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn json_check_never_says_yes_to_invalid() {
        let ok = |s: &str| clearly_valid_json(s.as_bytes());
        for good in ["{}", "[]", "  {\"a\":[1,-2.5e+3,0,true,false,null,\"x\\u00e9\\n\"],\"b\":{\"c\":{}}} ", "\"s\"", "-0.0", "1e5"] {
            assert!(ok(good), "{}", good);
        }
        for bad in ["", " ", "{", "}", "{\"a\":}", "{\"a\":1,}", "[1,]", "[,]", "[1 2]", "{\"a\" 1}", "{a:1}", "01", "1.", ".5",
                    "1e", "+1", "tru", "nulll", "\"a", "\"a\\x\"", "{} {}", "{}x", "[\"a\nb\"]", "{\"a\":1}}", "[[]",
                    "{\"a\":\"\\ud800\"}" /* doubtful: left to the full parse */] {
            assert!(!ok(bad), "{:?}", bad);
        }
        assert!(!clearly_valid_json(b"\"\xff\"")); // not UTF-8
        assert!(!ok(&"[".repeat(129)) && !ok(&format!("{}{}", "[".repeat(129), "]".repeat(129))));
        assert!(ok(&format!("{}{}", "[".repeat(128), "]".repeat(128))));
        // differential: mutations of real-shaped lines; a "yes" must be a "yes" of serde_json too
        let mut seeds: Vec<Vec<u8>> = corpus().into_iter().filter(|l| l.len() > 20 && l.len() < 5000).collect();
        seeds.push(br#"{"a":[1,2,{"b":"c\"d"}],"e":-1.5E+3,"f":null}"#.to_vec());
        let mut x: u64 = 0x2545F4914F6CDD1D;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut yes = 0;
        for _ in 0..40000 {
            let mut l = seeds[(rnd() % seeds.len() as u64) as usize].clone();
            for _ in 0..(1 + rnd() % 3) {
                if l.is_empty() {
                    break;
                }
                let at = (rnd() % l.len() as u64) as usize;
                match rnd() % 4 {
                    0 => { l.remove(at); }
                    1 => l.insert(at, b",:{}[]\"\\ 0aeE-+.\n"[(rnd() % 17) as usize]),
                    2 => l[at] = (rnd() % 256) as u8,
                    _ => l.truncate(at),
                }
            }
            if clearly_valid_json(&l) {
                yes += 1;
                assert!(serde_json::from_slice::<serde_json::Value>(&l).is_ok(), "yes for invalid: {}", String::from_utf8_lossy(&l));
            }
        }
        assert!(yes > 0);
        // and every valid line of the corpus is a "yes" (else the fast path would be lost for it)
        for l in corpus() {
            if serde_json::from_slice::<serde_json::Value>(&l).is_ok() && !l.contains(&0xed) {
                assert!(clearly_valid_json(&l), "no for valid: {}", String::from_utf8_lossy(&l));
            }
        }
    }

    #[test]
    fn dropped_executable_is_read_from_the_file() {
        use std::os::unix::ffi::OsStrExt;
        let dir = format!("/tmp/amod-drop-{}", std::process::id());
        std::fs::create_dir_all(&dir).unwrap();
        // ELF header up to e_type: 64-bit, little endian (EI_DATA 1) or big endian (2)
        let elf_hdr = |data: u8, t: u16| {
            let mut h = vec![0x7f, b'E', b'L', b'F', 2, data, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            h.extend_from_slice(&if data == 1 { t.to_le_bytes() } else { t.to_be_bytes() });
            h.extend_from_slice(&[0u8; 46]);
            h
        };
        let p = |n: &str| format!("{}/{}", dir, n);
        let files: Vec<(String, Vec<u8>)> = vec![
            (p("exec.bin"), elf_hdr(1, 2)), (p("lib.so"), elf_hdr(1, 3)), (p("be.bin"), elf_hdr(2, 2)),
            (p("obj.o"), elf_hdr(1, 1)), (p("core"), elf_hdr(1, 4)), (p("short.bin"), b"\x7fELF\x02\x01\x01\x00".to_vec()),
            (p("b.sh"), b"#!/bin/sh\necho\n".to_vec()), (p("c.txt"), b"hello".to_vec()),
            (p("x+y%z.bin"), elf_hdr(1, 2)),
        ];
        for (f, b) in &files {
            std::fs::write(f, b).unwrap();
        }
        let raw = { let mut v = p("r").into_bytes(); v.extend_from_slice(b"\xff\xfe.bin"); v };
        std::fs::write(std::ffi::OsStr::from_bytes(&raw), elf_hdr(1, 2)).unwrap();
        // a PATH item as Laurel writes it (name encoded); a name that is not there gets the inode of exec.bin
        let ev_k = |name: &[u8], cwd: &str, key: &str| -> Map<String, Value> {
            let full = if name.starts_with(b"/") { name.to_vec() } else { format!("{}/", cwd).into_bytes().into_iter().chain(name.iter().copied()).collect() };
            let m = std::fs::symlink_metadata(std::ffi::OsStr::from_bytes(&full)).or_else(|_| std::fs::metadata(p("exec.bin"))).unwrap();
            let dev = format!("{:02x}:{:02x}", libc::major(m.dev() as libc::dev_t), libc::minor(m.dev() as libc::dev_t));
            let item = serde_json::json!({"item": 1, "name": laurel_encode(name), "inode": m.ino(), "dev": dev, "nametype": "CREATE"});
            let v = serde_json::json!({"SYSCALL": {"key": key}, "PATH": [{"item": 0, "name": dir, "nametype": "PARENT"}, item],
                                       "CWD": {"cwd": cwd}});
            v.as_object().unwrap().clone()
        };
        let ev = |name: &str, cwd: &str| ev_k(name.as_bytes(), cwd, DROP_KEY);
        let mut rd = DropReader::new();
        let mut de = |e: &Map<String, Value>| dropped_executable(e, &mut rd);
        assert_eq!(de(&ev(&p("exec.bin"), "/")), Some((p("exec.bin"), "ELF")));
        assert_eq!(de(&ev(&p("lib.so"), "/")), Some((p("lib.so"), "ELF")));
        assert_eq!(de(&ev(&p("be.bin"), "/")), Some((p("be.bin"), "ELF")));
        assert_eq!(de(&ev(&p("b.sh"), "/")), Some((p("b.sh"), "script")));
        // object files, core dumps, a header cut short, text: not programs
        for n in ["obj.o", "core", "short.bin", "c.txt"] {
            assert_eq!(de(&ev(&p(n), "/")), None, "{}", n);
        }
        // names Laurel encodes ('+', '%', bytes that are not UTF-8) are decoded to open the file
        assert_eq!(de(&ev(&p("x+y%z.bin"), "/")), Some((laurel_encode(p("x+y%z.bin").as_bytes()), "ELF")));
        assert_eq!(de(&ev_k(&raw, "/", DROP_KEY)), Some((laurel_encode(&raw), "ELF")));
        // a relative name is joined with the working directory, "." and ".." are folded
        assert_eq!(de(&ev("./x/../exec.bin", &dir)), Some((p("exec.bin"), "ELF")));
        // another key (a [[watch]] or a log rule), missing, a directory, a symlink, a FIFO (never blocks): nothing
        assert_eq!(de(&ev_k(p("exec.bin").as_bytes(), "/", "tactic_evasion_log_wipe")), None);
        assert_eq!(de(&ev(&p("none"), "/")), None);
        assert_eq!(de(&ev(&dir, "/")), None);
        std::os::unix::fs::symlink(p("exec.bin"), p("l")).unwrap();
        assert_eq!(de(&ev(&p("l"), "/")), None);
        let fifo = std::ffi::CString::new(p("fifo")).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert_eq!(de(&ev(&p("fifo"), "/")), None);
        // the same name with another inode (a file of another mount namespace): nothing
        let mut other = ev(&p("exec.bin"), "/");
        other["PATH"][1]["inode"] = Value::from(1u64);
        assert_eq!(de(&other), None);
        assert_eq!(de(&Map::new()), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn inject_events() {
        let ev = |key: &str, args: &[&str]| -> Map<String, Value> {
            serde_json::json!({"SYSCALL": {"key": key, "SYSCALL": "ptrace", "ARGV": args}}).as_object().unwrap().clone()
        };
        let o = inject_event(&ev(INJECT_KEY, &["0x5", "0x3039", "0x7ffd1000", "0x90"])).unwrap();
        assert_eq!(o["Request"], "PTRACE_POKEDATA");
        assert_eq!(o["TargetProcessId"], 12345);
        assert_eq!(o["Address"], "0x7ffd1000");
        let o = inject_event(&ev(INJECT_KEY, &["0xd", "0x10", "0x0", "0x7ffd2000"])).unwrap();
        assert_eq!((o["Request"].as_str(), o["Address"].is_null()), (Some("PTRACE_SETREGS"), true));
        let o = inject_event(&ev(INJECT_KEY, &["0x4205", "0x10", "0x1", "0x7ffd2000"])).unwrap();
        assert_eq!((o["Request"].as_str(), o["Address"].as_str()), (Some("PTRACE_SETREGSET"), Some("0x1")));
        // a request the rules do not name (a rule added by hand with this key): its number
        assert_eq!(inject_event(&ev(INJECT_KEY, &["0x18", "0x10"])).unwrap()["Request"], "0x18");
        assert!(inject_event(&ev("tactic_evasion_injection", &["0x10", "0x10"])).is_none());
        assert!(inject_event(&ev(INJECT_KEY, &[])).is_none());
        // the tables: 8 with the write key, 10 with the attach key, with no key and with another key
        let t = load_tables();
        let a = [Value::from("0x5")];
        let c = |k: Option<&str>| t.classify(&[], Some("ptrace"), k, Some(&a[..]), None, None).0;
        assert_eq!((c(Some(INJECT_KEY)), c(Some("tactic_evasion_injection")), c(None), c(Some("mine"))), (8, 10, 10, 10));
    }

    #[test]
    fn tamper_events() {
        let ev = |key: &str, name: &str, cwd: &str| -> Map<String, Value> {
            serde_json::json!({"SYSCALL": {"key": key, "pid": 500},
                               "PATH": [{"item": 0, "name": name, "nametype": "NORMAL"}], "CWD": {"cwd": cwd}})
                .as_object().unwrap().clone()
        };
        let t = |e: &Map<String, Value>| tamper_event(e).map(|(d, o)| (d, Value::Object(o)));
        let (d, o) = t(&ev(PROC_MEM_KEY, "/proc/1234/mem", "/")).unwrap();
        assert_eq!((d, &o["Type"], &o["TargetProcessId"], &o["Self"]), ("DET-084", &Value::from("ProcMemoryWrite"), &Value::from(1234), &Value::from(false)));
        let (_, o) = t(&ev(PROC_MEM_KEY, "/proc/self/mem", "/")).unwrap();
        assert_eq!((&o["TargetProcessId"], &o["Self"]), (&Value::from(500), &Value::from(true)));
        let (_, o) = t(&ev(PROC_MEM_KEY, "/proc/thread-self/mem", "/")).unwrap();
        assert_eq!(o["Self"], true);
        let (_, o) = t(&ev(PROC_MEM_KEY, "/proc/77/task/78/mem", "/")).unwrap();
        assert_eq!(o["TargetProcessId"], 77);
        // a relative name in /proc/N, "." and "..": the joined path
        let (_, o) = t(&ev(PROC_MEM_KEY, "mem", "/proc/42")).unwrap();
        assert_eq!((&o["Path"], &o["TargetProcessId"]), (&Value::from("/proc/42/mem"), &Value::from(42)));
        assert!(t(&ev(PROC_MEM_KEY, "/proc/42/../43/./mem", "/")).is_some());
        // other files under /proc keep their EventID
        for n in ["/proc/1234/oom_score_adj", "/proc/self/attr/exec", "/proc/sys/kernel/x", "/proc/mem", "/proc/abc/mem",
                  "/proc/1/task/x/mem", "/proc/1/mem/x"] {
            assert!(t(&ev(PROC_MEM_KEY, n, "/")).is_none(), "{}", n);
        }
        let (d, o) = t(&ev(EXE_BUSY_KEY, "/usr/sbin/sshd", "/")).unwrap();
        assert_eq!((d, &o["Type"], &o["Path"]), ("DET-085", &Value::from("RunningImageWrite"), &Value::from("/usr/sbin/sshd")));
        assert!(t(&ev("tactic_other", "/proc/1/mem", "/")).is_none());
        assert!(t(&Map::new()).is_none());
    }

    #[test]
    fn drop_reader_does_not_wait_for_a_stalled_read() {
        fn slow(p: &[u8], _: u64, _: u64) -> Option<&'static str> {
            if p == b"/stall" {
                std::thread::sleep(std::time::Duration::from_millis(600));
            }
            Some("ELF")
        }
        let mut rd = DropReader::new();
        rd.read = slow;
        rd.report = |_| {};
        assert_eq!(rd.check(b"/a".to_vec(), 0, 0), Some("ELF"));
        let t = Instant::now();
        assert_eq!(rd.check(b"/stall".to_vec(), 0, 0), None);
        assert!(t.elapsed() < std::time::Duration::from_millis(500));
        // while the read is stalled, checks return at once
        let t = Instant::now();
        assert_eq!(rd.check(b"/b".to_vec(), 0, 0), None);
        assert!(t.elapsed() < std::time::Duration::from_millis(50));
        assert!(rd.busy && rd.skipped == 1);
        // once it returns, checks go on
        std::thread::sleep(std::time::Duration::from_millis(700));
        assert_eq!(rd.check(b"/c".to_vec(), 0, 0), Some("ELF"));
        assert!(!rd.busy);
    }

    #[test]
    fn head_records_takes_the_last_of_a_repeated_record() {
        let l = br#"{"ID":"1.0:1","EVENT":{"EventID":1},"SYSCALL":{"exe":"/a","SYSCALL":"openat"},"SYSCALL":{"exe":"/b","SYSCALL":"openat"}}"#;
        // a repeated top-level record: not decided on the head (None); the nested "SYSCALL":"openat" is no repeat
        assert!(head_records(l, &["SYSCALL".to_string()]).is_none());
        let one = br#"{"ID":"1.0:1","EVENT":{"EventID":1},"SYSCALL":{"exe":"/a","SYSCALL":"openat"},"PATH":[]}"#;
        let m = head_records(one, &["SYSCALL".to_string()]).unwrap();
        assert_eq!(m["SYSCALL"]["exe"], "/a");
    }

    #[test]
    fn follower_skips_rest_of_line_at_wrong_offset() {
        let dir = std::env::temp_dir().join(format!("acc-enrich-fol-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("audit.log");
        std::fs::write(&p, "{\"ID\":\"1\"}\n{\"ID\":\"2\"}\n{\"ID\":\"3\"}\n").unwrap();
        let ps = p.to_str().unwrap();
        let ino = std::fs::metadata(&p).unwrap().ino();
        let read = |offset: u64| {
            let mut f = Follower::new(ps, Some(ino), offset).unwrap();
            let mut got = Vec::new();
            f.lines(|ln| {
                got.push(String::from_utf8_lossy(ln).into_owned());
                true
            });
            (got, f.lost.clone())
        };
        // at a line start: every line from there, nothing lost
        assert_eq!(read(11), (vec!["{\"ID\":\"2\"}".to_string(), "{\"ID\":\"3\"}".to_string()], vec![]));
        assert_eq!(read(0).0.len(), 3);
        // inside line 2: its rest is skipped and reported
        assert_eq!(read(14), (vec!["{\"ID\":\"3\"}".to_string()], vec!["partial"]));
        // past the end: from the start (the file is shorter than the saved offset)
        assert_eq!(read(1000).0.len(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn classification_is_total() {
        // every syscall and key of the tables, and unknown ones, give an EventID without panic
        let t = load_tables();
        let mut names: Vec<String> = t.syscall_ids.keys().cloned().collect();
        names.push("no_such_call".into());
        let keys = [None, Some("tactic_execution"), Some("no_such_key"), Some("")];
        for n in &names {
            for k in keys {
                for args in [None, Some(&[][..]), Some(&[Value::from("0xzz"), Value::from(1)][..])] {
                    let c = t.classify(&["SYSCALL"], Some(n), k, args, None, None);
                    // 0 is a valid EventID: "else 0" in docs/event-ids.md
                    assert!(c.0 >= 0, "{} {:?}", n, k);
                }
            }
        }
        let c = t.classify(&[], None, None, None, Some("x"), Some("u"));
        assert!(c.0 >= 0);
    }
}
