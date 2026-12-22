//! EventID tables (rust/tables.json) and the classification of an event (docs/event-ids.md).

use std::collections::{HashMap, HashSet};
use serde_json::{Map, Value};
use crate::fastmap::FastMap;
use crate::json::{hex_arg, js_val};

const TABLES: &str = include_str!("../../../tables.json");

enum Cond {
    None,
    Unit(Vec<String>),
    UnitOther,
    Prefix(String),
}

#[derive(Clone, PartialEq)]
pub(crate) enum Kind {
    Id(i64),
    Open,
    Mknod,
    Key,
}

pub(crate) struct Tables {
    names: HashMap<i64, String>,
    audit_units: Vec<String>,
    record_rules: Vec<(Vec<String>, i64, Cond)>,
    pub(crate) syscall_ids: FastMap<String, Kind>,
    pub(crate) open_flags_arg: FastMap<String, usize>,
    pub(crate) mknod_mode_arg: FastMap<String, usize>,
    read_keys: FastMap<String, i64>,
    open_keys: FastMap<String, i64>,
    by_key: FastMap<String, FastMap<String, i64>>,
    key_dets: FastMap<String, Vec<String>>,
    key_det_by_syscall: FastMap<String, FastMap<String, Vec<String>>>,
    record_dets: Vec<(Vec<String>, String, Option<Vec<String>>)>,
    pub(crate) det_mitre: FastMap<String, Vec<String>>,
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
}

pub(crate) fn load_tables() -> Tables {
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
        open_keys: int_map("open_keys"),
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
pub(crate) const O_CREAT: i128 = 0x40;
pub(crate) const O_TRUNC: i128 = 0x200;
const O_TMPFILE_BIT: i128 = 0x400000;
const S_IFMT: i128 = 0xF000;
const S_IFIFO: i128 = 0x1000;

impl Tables {
    /// EventID, DET list and MITRE list of one event (docs/event-ids.md, "How the EventID is chosen").
    pub(crate) fn classify(&self, types: &[&str], sc_name: Option<&str>, key: Option<&str>, args: Option<&[Value]>,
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
                    // a key of open_keys decides whatever the flags (a FIFO is opened for reading or writing)
                    Kind::Open if key.map_or(false, |k| self.open_keys.contains_key(k)) => self.open_keys[key.unwrap()],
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
    pub(crate) fn classify_event(&self, ev: &Map<String, Value>) -> (i64, Vec<String>, Vec<String>) {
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
        // openat2 with its flags known (OPENAT2 record): as an openat with these flags
        if let Some(f) = crate::openhow::flags(ev).filter(|_| sc_name == Some("openat2")) {
            let args = [Value::Null, Value::Null, Value::from(format!("0x{:x}", f))];
            return self.classify(&types, Some("openat"), key, Some(&args), user_msg, unit_s);
        }
        self.classify(&types, sc_name, key, args, user_msg, unit_s)
    }

    pub(crate) fn event_object(&self, eid: i64, dets: &[String], mitre: &[String]) -> Value {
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
    pub(crate) fn event_fragment(&self, c: (i64, Vec<String>, Vec<String>)) -> Vec<u8> {
        let mut f = b",\"EVENT\":".to_vec();
        js_val(&mut f, &self.event_object(c.0, &c.1, &c.2));
        f
    }
}

/// The EventIDs of docs/event-ids.md (rust/tables.json).
pub(crate) fn known_eventids() -> HashSet<i64> {
    load_tables().names.keys().copied().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn pipe_open_key_ignores_flags() {
        let t = load_tables();
        let a = |f: &str| vec![Value::from("0xffffff9c"), Value::from("0x0"), Value::from(f), Value::from("0x0")];
        for f in ["0x0", "0x1", "0x241", "0x800"] {   // read, write, write+create+trunc, non-blocking read
            assert_eq!(t.classify(&[], Some("openat"), Some("tactic_execution_pipe_open"), Some(&a(f)[..]), None, None).0, 18, "{}", f);
        }
        assert_eq!(t.classify(&[], Some("openat2"), Some("tactic_execution_pipe_open"), Some(&a("0x0")[..]), None, None).0, 18);
        // other keys keep the flag rules
        assert_eq!(t.classify(&[], Some("openat"), Some("x"), Some(&a("0x0")[..]), None, None).0, 106);
        assert_eq!(t.classify(&[], Some("openat"), Some("x"), Some(&a("0x241")[..]), None, None).0, 11);
    }
}
