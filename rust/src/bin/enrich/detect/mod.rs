//! Detections that need more than one event, or more than the rule key: the enricher adds them to the EVENT object of
//! the event that completes them (docs/event-ids.md, "After step 2: correlated detections").
//!
//! Both paths (fast.rs, reference.rs) end here with the same event, so a line gets the same result whichever path it
//! took. Nothing here runs while the old log is replayed at the first start. Limits: every table has a fixed number of
//! entries (window.rs), so memory stays below about 40 MB whatever the input.

mod agent;
mod auth;
mod dns;
mod exec;
mod files;
mod window;

use serde_json::{Map, Value};
use crate::file_drop::DROP_KEY;
use crate::json::{js_val, py_int};
use crate::procfs::event_time;

pub(crate) const MINING_DET: &str = "DET-098";
/// Ports of the stratum protocol that mining pools publish (roadmap; DET-098)
const STRATUM_PORTS: &[i64] = &[3333, 4444, 5555, 14444];

/// One detection to add to an event, with the objects that explain it.
#[derive(Debug)]
pub(crate) struct Finding {
    pub(crate) det: &'static str,
    pub(crate) objects: Vec<(&'static str, Map<String, Value>)>,
}

impl Finding {
    pub(crate) fn new(det: &'static str) -> Finding {
        Finding { det, objects: Vec::new() }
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
}

impl Detector {
    pub(crate) fn new() -> Detector {
        Detector { execs: exec::Execs::new(), files: files::Files::new(), auth: auth::Auth::new(), dns: dns::Dns::new() }
    }

    /// The EventIDs event() looks at: the fast path parses these lines.
    pub(crate) fn wants(eid: i64) -> bool {
        matches!(eid, 1 | 3 | 11 | 22 | 29 | 100 | 132)
    }

    /// One delete (EventID 26): counted on the raw line in the fast path, a delete-heavy load is not parsed.
    pub(crate) fn delete(&mut self, pid: i64, id: &str) -> Option<Finding> {
        self.files.delete(pid, event_time(id))
    }

    /// The detections that this event completes. `ev` has its EVENT object.
    pub(crate) fn event(&mut self, eid: i64, ev: &Map<String, Value>, id: &str) -> Vec<Finding> {
        let t = event_time(id);
        let sc = |k: &str| ev.get("SYSCALL").and_then(|s| s.get(k));
        match eid {
            1 => self.execs.event(ev, id, t),
            3 => stratum(ev).into_iter().collect(),
            22 => self.dns.event(ev, t),
            26 => sc("pid").and_then(py_int).and_then(|p| self.files.delete(p, t)).into_iter().collect(),
            132 => self.auth.event(ev, t).into_iter().collect(),
            11 | 29 | 100 => {
                let mut out = Vec::new();
                if eid == 100 {
                    if sc("success").and_then(|s| s.as_str()) != Some("yes") {
                        return out;
                    }
                    out.extend(sc("pid").and_then(py_int).and_then(|p| self.files.rename(ev, p, t)));
                } else if sc("key").and_then(|k| k.as_str()) != Some(DROP_KEY) {
                    return out;
                } else {
                    self.execs.file_created(ev, id, t);
                }
                if files::created(ev).map_or(false, |p| files::hidden(&p)) {
                    out.push(Finding::new(files::HIDDEN_DET));
                }
                out
            }
            _ => Vec::new(),
        }
    }
}

/// A connection to a stratum port of another host.
fn stratum(ev: &Map<String, Value>) -> Option<Finding> {
    let n = ev.get("EVENT")?.get("Network")?;
    let port = n.get("DestinationPort").and_then(py_int)?;
    let ip = n.get("DestinationIp")?.as_str()?;
    if n.get("Direction").and_then(|d| d.as_str()) != Some("outbound") || !STRATUM_PORTS.contains(&port) {
        return None;
    }
    let a = ip.strip_prefix("::ffff:").unwrap_or(ip);
    if a.starts_with("127.") || a == "::1" || a == "0.0.0.0" || a == "::" {
        return None;
    }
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
        if !dets.iter().any(|d| d == f.det) {
            dets.push(f.det.to_string());
        }
        for m in mitre_of(f.det) {
            if !mitre.contains(&m) {
                mitre.push(m);
            }
        }
    }
    let all = mitre.clone();
    mitre.retain(|m| !all.iter().any(|x| x.strip_prefix(m.as_str()).map_or(false, |r| r.starts_with('.'))));
    evo.insert("DET".into(), Value::from(dets));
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
    fn stratum_ports() {
        let e = |ip: &str, port: i64, d: &str| json!({"EVENT": {"Network": {"Direction": d, "DestinationIp": ip, "DestinationPort": port}}});
        let s = |v: Value| stratum(v.as_object().unwrap()).is_some();
        assert!(s(e("192.0.2.1", 3333, "outbound")) && s(e("2001:db8::1", 14444, "outbound")));
        assert!(!s(e("127.0.0.1", 3333, "outbound")) && !s(e("::ffff:127.0.0.1", 3333, "outbound")) && !s(e("192.0.2.1", 443, "outbound")));
        assert!(!s(e("192.0.2.1", 3333, "listen")) && !s(json!({})));
    }
}
