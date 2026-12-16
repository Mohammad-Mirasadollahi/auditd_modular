//! The config file at run time (docs/config.md): loading, reports, and the records the rules read.

use std::collections::HashSet;
use auditd_modular::config::{self, Config};
use serde_json::{Map, Value};
use crate::json::memfind;
use crate::output::alert;

/// Free text inside a USER record: Laurel may split " key=value" tokens into fields (docs/config.md section 4).
fn free(s: &str) -> String {
    s.replace('=', ":").replace('\n', " | ")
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
pub(crate) fn load_config(path: &str, known: &HashSet<i64>, prev: Option<Config>, once: bool) -> Option<Config> {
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

pub(crate) fn config_report(t: &mut Option<Config>, once: bool) {
    if let Some(r) = t.as_mut().and_then(|t| t.take_report()) {
        config_msg(once, &format!("INFO config_stats {}", r));
    }
}

/// EventID of a fast-path line: from the EVENT fragment the enricher put right after ID.
pub(crate) fn line_eventid(ln: &[u8]) -> Option<i64> {
    const K: &[u8] = b"\"EVENT\":{\"EventID\":";
    let at = memfind(ln, K)? + K.len();
    let digits = ln[at..].iter().take_while(|b| b.is_ascii_digit()).count();
    std::str::from_utf8(&ln[at..at + digits]).ok()?.parse().ok()
}

/// Fast path: when the rules read only ID, EVENT and SYSCALL, decode just those where they are: right
/// after ID come the EVENT fragment and then SYSCALL, the first record of the line (enrich_line takes only such
/// lines). Exec lines are long; this reads a small part of them. None: other records needed, or not that shape.
pub(crate) fn head_records(v: &[u8], recs: &[String]) -> Option<Map<String, Value>> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_records_takes_the_last_of_a_repeated_record() {
        let l = br#"{"ID":"1.0:1","EVENT":{"EventID":1},"SYSCALL":{"exe":"/a","SYSCALL":"openat"},"SYSCALL":{"exe":"/b","SYSCALL":"openat"}}"#;
        // a repeated top-level record: not decided on the head (None); the nested "SYSCALL":"openat" is no repeat
        assert!(head_records(l, &["SYSCALL".to_string()]).is_none());
        let one = br#"{"ID":"1.0:1","EVENT":{"EventID":1},"SYSCALL":{"exe":"/a","SYSCALL":"openat"},"PATH":[]}"#;
        let m = head_records(one, &["SYSCALL".to_string()]).unwrap();
        assert_eq!(m["SYSCALL"]["exe"], "/a");
    }
}
