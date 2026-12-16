//! --explain and --explain --rule: the paths of an event and a rule written from it.

use serde_json::{Map, Value};
use super::PROTECTED_EVENTIDS;
use super::matching::event_id;

/// "path = value" for every value of the event (arrays: one line per element, same path).
pub fn explain(ev: &Map<String, Value>, out: &mut String) {
    fn walk(v: &Value, path: &str, out: &mut String) {
        match v {
            Value::Object(m) => {
                for (k, x) in m {
                    let p = if path.is_empty() { k.clone() } else { format!("{}.{}", path, k) };
                    walk(x, &p, out);
                }
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, path, out)),
            other => {
                out.push_str(path);
                out.push_str(" = ");
                out.push_str(&other.to_string());
                out.push('\n');
            }
        }
    }
    for (k, v) in ev {
        walk(v, k, out);
    }
}

fn toml_str(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn get_path<'a>(ev: &'a Map<String, Value>, p: &str) -> Option<&'a Value> {
    let mut parts = p.split('.');
    let mut v = ev.get(parts.next()?)?;
    for k in parts {
        v = v.get(k)?;
    }
    Some(v)
}

/// A rule (in test mode) that matches this event by its program, user and parent: a start to narrow down.
pub fn rule_from(ev: &Map<String, Value>) -> Option<String> {
    let eid = event_id(ev)?;
    if PROTECTED_EVENTIDS.contains(&eid) {
        return Some(format!("# EventID {} is protected (docs/config.md section 8): no rule can drop it\n", eid));
    }
    let fields: &[(&str, &str)] = if eid == 3 || eid == 125 {
        &[("EVENT.Process.Image", "is"), ("EVENT.Process.User", "is"), ("EVENT.Process.ParentImage", "is"),
          ("EVENT.Network.DestinationIp", "cidr"), ("EVENT.Network.DestinationPort", "is"),
          ("EVENT.Network.LocalPort", "is")]
    } else {
        &[("SYSCALL.exe", "is"), ("SYSCALL.UID", "is"), ("SYSCALL.PPID.exe", "is"), ("SYSCALL.key", "is")]
    };
    let mut lines = Vec::new();
    let mut label = String::new();
    for (p, op) in fields {
        let v = match get_path(ev, p) {
            Some(v) => v,
            None => continue,
        };
        let val = match v {
            Value::String(s) => toml_str(s),
            Value::Number(n) => n.to_string(),
            _ => continue,
        };
        if label.is_empty() && (p.ends_with("exe") || p.ends_with("Image")) {
            label = v.as_str().unwrap_or("").rsplit('/').next().unwrap_or("").to_string();
        }
        lines.push(format!("{} = {{ {} = {} }}", toml_str(p), op, val));
    }
    if lines.is_empty() {
        return Some(format!("# EventID {}: no program, user or address field to start from; see --explain\n", eid));
    }
    let label: String = label.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
        .take(40).collect();
    let name = if label.is_empty() { format!("eventid-{}", eid) } else { format!("eventid-{}-{}", eid, label) };
    Some(format!("[[exclude]]\nname = \"{}\"\neventid = [{}]\nmode = \"test\"          # switch to \"drop\" after checking\n\
                  [exclude.match]\n{}\n", name, eid, lines.join("\n")))
}
