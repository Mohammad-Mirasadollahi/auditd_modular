//! What becomes of a line of Laurel's log: enriched, and then written, marked or dropped as the config file says
//! (docs/config.md section 2).

use std::collections::HashMap;
use auditd_modular::config::{self, Config, Decision};
use serde_json::{Map, Value};
use crate::enricher::{Enricher, Res};
use crate::filter::{head_records, line_eventid};
use crate::json::js_val;

/// Puts the finished line into `out`; false: the line is dropped. `next`: the lines that were read together with this one;
/// `slow`: the reference path for every line; `counts`: lines of the fast path parsed for the config file, lines dropped,
/// marked, protected.
pub(crate) fn finish(en: &mut Enricher, config: Option<&mut Config>, ln: &[u8], next: &[u8], slow: bool, counts: &mut [u64; 4],
                     out: &mut Vec<u8>) -> bool {
    out.clear();
    let mut decision = Decision::Keep;
    match if slow { Res::Slow } else { en.enrich_line(ln, next, config.as_deref()) } {
        Res::Drop(i) => decision = Decision::Drop(i),
        Res::New(v) => {
            if let Some(t) = &config {
                // EventID from the fragment, then the literal pre-check, then a parse
                if let Some(eid) = line_eventid(&v).filter(|&e| t.covers(e) && t.may_match(e, &v)) {
                    counts[0] += 1;
                    // only the records the rules read are decoded (exec lines are long); a key repeated in the line
                    // counts with its last value, as in a full parse
                    let part = head_records(&v, t.records(eid)).or_else(|| {
                        let recs = serde_json::from_slice::<HashMap<String, &serde_json::value::RawValue>>(&v).ok()?;
                        let mut ev = Map::new();
                        for r in t.records(eid) {
                            if let Some(raw) = recs.get(r.as_str()) {
                                ev.insert(r.clone(), serde_json::from_str::<Value>(raw.get()).ok()?);
                            }
                        }
                        Some(ev)
                    });
                    if let Some(ev) = part {
                        decision = t.decide(eid, &ev);
                    }
                    if let Decision::Mark(i) = decision {
                        if let Ok(Value::Object(mut ev)) = serde_json::from_slice::<Value>(&v) {
                            config::mark(&mut ev, &t.rules[i].name);
                            js_val(out, &Value::Object(ev));
                        }
                    }
                }
            }
            if out.is_empty() && !matches!(decision, Decision::Drop(_)) {
                out.extend_from_slice(&v);
            }
        }
        Res::Slow => {
            *en.stats.entry("slow".into()).or_insert(0) += 1;
            match serde_json::from_slice::<Value>(ln) {
                Ok(Value::Object(mut ev)) => {
                    let changed = en.enrich(&mut ev);
                    // a line the enricher drops itself (sockcall.rs) is not one the config file decides on (nor counts)
                    if std::mem::take(&mut en.drop_line) {
                        return false;
                    }
                    if let Some(t) = &config {
                        if let Some(eid) = config::event_id(&ev).filter(|&e| t.covers(e)) {
                            decision = t.decide(eid, &ev);
                        }
                        if let Decision::Mark(i) = decision {
                            config::mark(&mut ev, &t.rules[i].name);
                        }
                    }
                    match decision {
                        Decision::Drop(_) => {} // not written
                        Decision::Mark(_) => js_val(out, &Value::Object(ev)),
                        _ if changed => js_val(out, &Value::Object(ev)),
                        _ => out.extend_from_slice(ln),
                    }
                }
                _ => out.extend_from_slice(ln), // unchanged lines keep their original bytes
            }
        }
    }
    match decision {
        Decision::Keep => {}
        Decision::Drop(_) => counts[1] += 1,
        Decision::Mark(_) => counts[2] += 1,
        Decision::Protected(_) => counts[3] += 1,
    }
    if let Some(t) = config {
        t.count(&decision);
    }
    !matches!(decision, Decision::Drop(_))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::memfind;
    use crate::tables::known_eventids;
    use crate::test_corpus::corpus;

    /// The rules of a real file: connections to this host, a program by its name and user, forks, files read, a program start.
    const RULES: &str = r#"
        version = 1
        [[exclude]]
        name = "own-host-first-kept"
        eventid = [3, 125]
        keep_first_per_process = true
        [exclude.match]
        "EVENT.Network.DestinationIp" = { cidr = ["127.0.0.0/8", "::1/128"] }
        "SYSCALL.exe" = { ends_with = "/ls" }
        [[exclude]]
        name = "own-host"
        eventid = [3, 125]
        [exclude.match]
        "EVENT.Network.DestinationIp" = { cidr = "127.0.0.0/8" }
        "SYSCALL.UID" = { is = "root" }
        [[exclude]]
        name = "listeners"
        eventid = [125]
        [exclude.match]
        "EVENT.Network.LocalPort" = { ge = 8000 }
        [[exclude]]
        name = "files"
        eventid = [106, 11]
        [exclude.match]
        "PATH.name" = { begins_with = "/etc/" }
        "SYSCALL.ARGV.1" = { is = "0x55" }
        [[exclude]]
        name = "lsmod"
        eventid = [1]
        [exclude.match]
        "EXECVE.ARGV" = { is = "lsmod" }
    "#;

    /// Both paths end alike with a config file: the same lines are written, dropped, marked and counted, and what a dropped
    /// event leaves behind is the same (command lines, statistics, what the detections remember).
    #[test]
    fn both_paths_end_alike() {
        // a rule that reads what only the finished event has: the ones after it are not asked before that
        let late = "[[exclude]]\nname = \"late\"\neventid = [3, 125]\n[exclude.match]\n\"EVENT.Process.CommandLine\" = { contains = \"none\" }\n";
        let top = |t: &str| RULES.replace("version = 1", &format!("version = 1\n{}", t));
        for (rules, cache, early) in [(top(""), 1000, true), (top(""), 3, true), (top("mode = \"test\""), 1000, false), (format!("{}{}", RULES, late), 1000, true),
                                      (top(late), 1000, false)] {
            let new = || (Enricher::new(cache, 64, 0.0), config::parse(&rules, &known_eventids()).unwrap(), [0u64; 4]);
            let (mut a, mut b) = (new(), new());
            let (mut dropped, mut before, mut run) = (0, 0, 0);
            for ln in corpus() {
                let slow = a.0.stats.get("slow").copied();
                let (mut x, mut y) = (b"old".to_vec(), Vec::new());
                let kept = finish(&mut a.0, Some(&mut a.1), &ln, &[], false, &mut a.2, &mut x);
                assert_eq!(kept, finish(&mut b.0, Some(&mut b.1), &ln, &[], true, &mut b.2, &mut y), "{}", String::from_utf8_lossy(&ln));
                if !kept {
                    // nothing is made for an event that is not written
                    assert!(x.is_empty() && y.is_empty());
                    dropped += 1;
                    before += (memfind(&ln, b"\"SOCKADDR\":").is_some() && a.0.stats.get("slow").copied() == slow) as u32;
                } else if x != y {
                    let v = |l: &[u8]| serde_json::from_slice::<Value>(l).unwrap();
                    assert_eq!(v(&x), v(&y));
                }
                run += (memfind(&x, b"/tmp/amod-got\"").is_some() && memfind(&x, b"\"DET-107\"").is_some()) as u32;
            }
            assert_eq!((a.2[1..].to_vec(), a.1.take_report()), (b.2[1..].to_vec(), b.1.take_report()));
            let left = |en: &mut Enricher| {
                en.stats.remove("slow");
                let mut k: Vec<String> = en.cache.d.keys().map(|k| k.to_string()).collect();
                k.sort();
                (k, en.stats.clone())
            };
            assert_eq!(left(&mut a.0), left(&mut b.0));
            assert!(run == 1 && (dropped > 10 || a.2[2] > 10), "{} {} {:?}", run, dropped, a.2);
            // connections are dropped before there is a finished event
            assert_eq!(before > 5, early, "{}", before);
        }
    }
}
