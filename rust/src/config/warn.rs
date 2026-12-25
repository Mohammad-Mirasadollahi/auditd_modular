//! Warnings for rules that are valid but likely wrong (section 11).

use std::collections::HashSet;
use super::{EVENT_KEYS, generic_tool, Mode, names_a_program, NET_EVENTIDS, NETWORK_KEYS, Op, PROCESS_KEYS, RECORDS, Rule,
            SELF_CHOSEN, USER_WRITABLE};
use super::problems::did_you_mean;

fn bad_encoding(s: &str) -> bool {
    let b = s.as_bytes();
    b.iter().enumerate().any(|(i, &c)| {
        c == b'+' || (c == b'%' && !(i + 2 < b.len() && is_lower_hex(b[i + 1]) && is_lower_hex(b[i + 2])))
    })
}

fn is_lower_hex(c: u8) -> bool {
    c.is_ascii_digit() || (b'a'..=b'f').contains(&c)
}

pub(crate) fn under(p: &str, list: &[&str]) -> bool {
    list.iter().any(|x| p == *x || p.starts_with(&format!("{}.", x)))
}

pub(crate) fn warn_rule(r: &Rule, w: &mut Vec<String>) {
    let line = std::cell::Cell::new(r.line);
    let mut say = |s: String| w.push(match line.get() {
        0 => format!("rule '{}': {}", r.name, s),
        l => format!("line {}: rule '{}': {}", l, r.name, s),
    });
    let mut seen_path = HashSet::new();
    for c in &r.conds {
        line.set(if c.line > 0 { c.line } else { r.line });
        let p = c.path.join(".");
        if seen_path.insert(p.clone()) {
            if let Some(why) = unknown_path(&c.path) {
                say(format!("field '{}': {}; the condition may never hold (see the event with --explain)", p, why));
            }
        }
        let texts: Vec<&String> = match &c.op {
            Op::Is(v) => v.iter().collect(),
            Op::Begins(s) | Op::Ends(s) | Op::Contains(s) => vec![s],
            _ => vec![],
        };
        for s in &texts {
            if bad_encoding(s) {
                say(format!("field '{}': value '{}' holds '+' or a '%' that Laurel writes as %2b / %25 (section 6); \
                             as written it can never match: write '{}'", p, s, crate::laurel_encode(s.as_bytes())));
            }
        }
        if names_a_program(&p) {
            match &c.op {
                Op::Is(v) => {
                    for s in v {
                        if let Some(t) = resolved(s).filter(|_| r.host) {
                            say(format!("field '{}': '{}' is a link to '{}' on this host; events hold '{}'", p, s, t, t));
                        }
                    }
                }
                Op::Begins(s) => {
                    if let Some(t) = resolved(s.trim_end_matches('/')).filter(|_| r.host) {
                        say(format!("field '{}': '{}' is a link to '{}' on this host; events hold '{}'", p, s, t, t));
                    }
                }
                Op::Regex(re) => {
                    let s = re.as_str();
                    if !s.starts_with('^') || !s.ends_with('$') {
                        say(format!("field '{}': regex '{}' is not anchored with ^ and $: it also matches longer paths, \
                                     for example in /tmp", p, s));
                    }
                }
                _ => {}
            }
            let starts: Vec<&String> = match &c.op {
                Op::Is(v) => v.iter().collect(),
                Op::Begins(s) => vec![s],
                _ => vec![],
            };
            for s in starts {
                if USER_WRITABLE.iter().any(|d| s.starts_with(d) || format!("{}/", s) == *d) {
                    say(format!("field '{}': '{}' is in a directory any user can write to; anyone can put a program there", p, s));
                }
            }
        }
        if r.mode == Mode::Drop && names_a_program(&p) && r.eventids.iter().any(|e| NET_EVENTIDS.contains(e)) {
            let named: Vec<&String> = match &c.op {
                Op::Is(v) => v.iter().collect(),
                Op::Begins(s) | Op::Ends(s) => vec![s],
                _ => vec![],
            };
            for s in named.into_iter().filter(|s| generic_tool(s)) {
                say(format!("field '{}': '{}' can connect anywhere for anyone; dropping its network events hides any \
                             use of it (the shipped trusted list refuses such programs, docs/network.md)", p, s));
            }
        }
        if p == "PATH.name" && matches!(c.op, Op::Contains(_) | Op::Ends(_)) {
            say("field 'PATH.name': contains/ends_with also matches relative names and the attacker's own files; \
                 prefer begins_with with a full path".into());
        }
    }
    line.set(r.line);
    if r.conds.iter().all(|c| under(&c.path.join("."), SELF_CHOSEN)) {
        say("every condition is on a field the program chooses itself (command line, process name, file name): \
             an attacker can shape it to match; add the program (SYSCALL.exe) and the user".into());
    }
}

fn unknown_path(path: &[String]) -> Option<String> {
    let first = path[0].as_str();
    if !RECORDS.contains(&first) {
        return Some(format!("'{}' is not a record of the events{}", first, did_you_mean(first, RECORDS)));
    }
    if first == "EVENT" {
        let second = path.get(1).map(|s| s.as_str());
        match second {
            Some(s) if !EVENT_KEYS.contains(&s) => return Some(format!("EVENT has no field '{}'{}", s, did_you_mean(s, EVENT_KEYS))),
            Some("Process") => {
                if let Some(t) = path.get(2) {
                    if !PROCESS_KEYS.contains(&t.as_str()) {
                        return Some(format!("EVENT.Process has no field '{}'{}", t, did_you_mean(t, PROCESS_KEYS)));
                    }
                }
            }
            Some("Network") => {
                if let Some(t) = path.get(2) {
                    if !NETWORK_KEYS.contains(&t.as_str()) {
                        return Some(format!("EVENT.Network has no field '{}'{}", t, did_you_mean(t, NETWORK_KEYS)));
                    }
                }
            }
            _ => {}
        }
    }
    if path.len() == 1 && first != "ID" {
        return Some(format!("'{}' is a whole record, not a field", first));
    }
    None
}

/// The resolved path when `p` (or a directory in it) is a symbolic link on this host.
fn resolved(p: &str) -> Option<String> {
    if !p.starts_with('/') || p.contains('%') {
        return None;
    }
    let path = std::path::Path::new(p);
    let real = std::fs::canonicalize(path).ok().or_else(|| {
        let parent = std::fs::canonicalize(path.parent()?).ok()?;
        Some(parent.join(path.file_name()?))
    })?;
    let real = real.to_string_lossy().into_owned();
    if real != p {
        Some(real)
    } else {
        None
    }
}
