//! Rules and their conditions: parsing and checking (sections 3 to 7).

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use super::{Cmp, Cond, CONTAINER, MAX_CONDS, MAX_REGEX, MAX_VALUE, Mode, Net, names_a_program, Op, OPS, PROTECTED_EVENTIDS, Rule, RULE_KEYS};
use super::problems::{did_you_mean, keys, Problems, with};
use super::warn::under;

pub(crate) fn mode_of(v: &toml::Value, at: &str) -> Result<Mode, String> {
    match v.as_str() {
        Some("drop") => Ok(Mode::Drop),
        Some("test") => Ok(Mode::Test),
        Some(s) => Err(format!("mode at {} is \"{}\"{}; write \"drop\" (leave matching events out) or \"test\" \
                                (keep them, marked EVENT.ConfigTest)", at, s, did_you_mean(s, &["drop", "test"]))),
        None => Err(format!("mode at {} must be \"drop\" or \"test\" in quotes, not {}", at, v)),
    }
}

pub(crate) fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// One rule; its problems go to `pr` (all of them, not only the first). None: the rule has a problem.
pub(crate) fn parse_rule(i: usize, r: &toml::Value, top: Mode, known: &HashSet<i64>, names: &mut HashMap<String, usize>,
              pr: &mut Problems) -> Option<Rule> {
    let n = i + 1;
    let base = keys(&["exclude", &i.to_string()]);
    let before = pr.list.len();
    let Some(tb) = r.as_table() else {
        pr.add(&base, format!("rule {} is not a table: start each rule with a [[exclude]] line", n));
        return None;
    };
    let name = match tb.get("name") {
        Some(toml::Value::String(s)) => s.clone(),
        Some(v) => {
            pr.add(&with(&base, "name"), format!("rule {}: name must be a text in quotes, for example name = \"backup-agent\", not {}", n, v));
            format!("#{}", n)
        }
        None => {
            pr.add(&base, format!("rule {}: 'name' is missing: give each rule a name, for example name = \"backup-agent\" \
                                   (it is written in the counters and in EVENT.ConfigTest)", n));
            format!("#{}", n)
        }
    };
    let at = format!("rule '{}'", name);
    if tb.get("name").is_some_and(|v| v.is_str()) {
        if !valid_name(&name) {
            pr.add(&with(&base, "name"), format!("{}: a name may only hold letters, digits, '_' and '-' (1 to 64), \
                                                  for example \"{}\"", at, suggest_name(&name)));
        } else if let Some(first) = names.get(&name) {
            pr.add(&with(&base, "name"), format!("{}: the name is already used by rule {}; each rule needs its own name", at, first));
        } else {
            names.insert(name.clone(), n);
        }
    }
    for k in tb.keys() {
        if !RULE_KEYS.contains(&k.as_str()) {
            pr.add(&with(&base, k), format!("{}: unknown key '{}'{} (a rule has: name, eventid, mode, \
                                              keep_first_per_process, and its conditions under [exclude.match])",
                                            at, k, did_you_mean(k, RULE_KEYS)));
        }
    }
    let keep_first = match tb.get("keep_first_per_process") {
        None => false,
        Some(toml::Value::Boolean(b)) => *b,
        Some(v) => {
            pr.add(&with(&base, "keep_first_per_process"), format!("{}: keep_first_per_process is true or false \
                                                                   (without quotes), not {}", at, v));
            false
        }
    };
    let mut eventids = Vec::new();
    match tb.get("eventid") {
        Some(toml::Value::Array(a)) if !a.is_empty() => {
            for (j, e) in a.iter().enumerate() {
                let here = with(&with(&base, "eventid"), &j.to_string());
                match e.as_integer() {
                    None => pr.add(&here, format!("{}: EventID {} is not a number; write EventIDs without quotes, for \
                                                   example eventid = [1, 3]", at, e)),
                    Some(e) if PROTECTED_EVENTIDS.contains(&e) => pr.add(&here, format!(
                        "{}: EventID {} is protected and cannot be filtered (4, 16, 140-143 report the auditing itself; \
                         docs/config.md section 8): remove it from the list", at, e)),
                    Some(e) if !known.contains(&e) => pr.add(&here, format!(
                        "{}: EventID {} does not exist (the list is in docs/event-ids.md; --explain shows an event's EventID)", at, e)),
                    Some(e) => {
                        if !eventids.contains(&e) {
                            eventids.push(e);
                        }
                    }
                }
            }
        }
        Some(toml::Value::Integer(e)) => pr.add(&with(&base, "eventid"), format!("{}: eventid is a list: write eventid = [{}]", at, e)),
        Some(v) => pr.add(&with(&base, "eventid"), format!("{}: eventid must be a non-empty list of EventIDs, for example \
                                                            eventid = [1] or [3, 125], not {}", at, v)),
        None => pr.add(&base, format!("{}: 'eventid' is missing: write the EventIDs the rule applies to, for example \
                                       eventid = [1]", at)),
    }
    let mode = match tb.get("mode").map(|m| mode_of(m, &at)) {
        Some(Ok(m)) => m,
        Some(Err(e)) => {
            pr.add(&with(&base, "mode"), e);
            top
        }
        None => top,
    };
    let mut conds = Vec::new();
    match tb.get("match") {
        Some(toml::Value::Table(m)) if !m.is_empty() => flatten(&at, m, &[], &with(&base, "match"), &mut conds, pr),
        Some(toml::Value::Table(_)) | None => pr.add(&base, format!(
            "{}: no condition: after the rule's lines add [exclude.match] and at least one line \
             \"PATH.TO.FIELD\" = {{ operator = value }}", at)),
        Some(toml::Value::Array(_)) => pr.add(&with(&base, "match"), format!(
            "{}: write [exclude.match] with one bracket (not [[exclude.match]]); a rule has one table of conditions", at)),
        Some(_) => pr.add(&with(&base, "match"), format!("{}: 'match' must be a table: write the conditions under an \
                                                           [exclude.match] line", at)),
    }
    if conds.len() > MAX_CONDS {
        pr.add(&with(&base, "match"), format!("{}: {} conditions; at most {}", at, conds.len(), MAX_CONDS));
    }
    if pr.list.len() > before {
        return None;
    }
    let line = pr.line(&with(&base, "name")).max(pr.line(&base));
    let lits = conds.iter().filter_map(|c| literals(&c.op)).collect();
    let paths: Vec<String> = conds.iter().map(|c| c.path.join(".")).collect();
    let host = paths.iter().any(|p| names_a_program(p)) && !paths.iter().any(|p| under(p, CONTAINER));
    Some(Rule { name, eventids, mode, conds, lits, line, keep_first, host })
}

fn suggest_name(s: &str) -> String {
    let mut out: String = s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '-' }).collect();
    out.truncate(64);
    if out.trim_matches('-').is_empty() {
        "my-rule".into()
    } else {
        out
    }
}

/// Conditions of [exclude.match]. `raw`: the key path in the file (for line numbers).
pub(crate) fn flatten(at: &str, t: &toml::Table, prefix: &[String], raw: &[String], out: &mut Vec<Cond>, pr: &mut Problems) {
    for (k, v) in t {
        let here = with(raw, k);
        let mut path = prefix.to_vec();
        path.extend(k.split('.').map(String::from));
        let p = path.join(".");
        if path.iter().any(|s| s.is_empty()) {
            pr.add(&here, format!("{}: field '{}' has an empty part (two dots, or a dot at the start or end)", at, p));
            continue;
        }
        match v {
            toml::Value::Table(ops) if ops.keys().any(|o| OPS.contains(&o.as_str())) => {
                for (o, x) in ops {
                    let line = pr.line(&with(&here, o));
                    if !OPS.contains(&o.as_str()) {
                        pr.add(&with(&here, o), format!("{}: field '{}': unknown operator '{}'{} (operators: {})", at, p, o,
                                                        did_you_mean(o, OPS), OPS.join(", ")));
                        continue;
                    }
                    match build(at, &p, o, x) {
                        Ok(op) => out.push(Cond { path: path.clone(), op, line }),
                        Err(e) => pr.add(&with(&here, o), e),
                    }
                }
            }
            toml::Value::Table(sub) if !sub.is_empty() && sub.values().all(|x| x.is_table()) => {
                flatten(at, sub, &path, &here, out, pr)
            }
            toml::Value::Table(sub) if !sub.is_empty() => {
                let o = sub.keys().next().map(|s| s.as_str()).unwrap_or("");
                pr.add(&with(&here, o), format!("{}: field '{}': unknown operator '{}'{} (operators: {})", at, p, o,
                                                did_you_mean(o, OPS), OPS.join(", ")));
            }
            toml::Value::String(s) => pr.add(&here, format!(
                "{}: field '{}': a condition needs an operator: write \"{}\" = {{ is = \"{}\" }} (operators: {})",
                at, p, p, s, OPS.join(", "))),
            _ => pr.add(&here, format!("{}: field '{}': write the condition as \"{}\" = {{ operator = value }}, for example \
                                        {{ is = \"...\" }} (operators: {})", at, p, p, OPS.join(", "))),
        }
    }
}

fn scalar_text(v: &toml::Value) -> Option<String> {
    match v {
        toml::Value::String(s) => Some(s.clone()),
        toml::Value::Integer(i) => Some(i.to_string()),
        toml::Value::Float(f) => Some(f.to_string()),
        toml::Value::Boolean(b) => Some(b.to_string()),
        _ => None,
    }
}

fn build(at: &str, p: &str, op: &str, v: &toml::Value) -> Result<Op, String> {
    let bad = |what: &str| format!("{}: field '{}': {} needs {}, not {}", at, p, op, what, v);
    let long = |s: &str| -> Result<(), String> {
        if s.len() > MAX_VALUE {
            Err(format!("{}: field '{}': value longer than {} bytes", at, p, MAX_VALUE))
        } else {
            Ok(())
        }
    };
    let text = |v: &toml::Value| -> Result<String, String> {
        match v.as_str() {
            Some("") => Err(format!("{}: field '{}': {} needs a non-empty text", at, p, op)),
            Some(s) => {
                long(s)?;
                Ok(s.to_string())
            }
            None if v.is_array() => Err(bad("one text; for a list of values use in = [\"a\", \"b\"], or a regex")),
            None => Err(bad("a text in quotes")),
        }
    };
    Ok(match op {
        "is" => {
            if v.is_array() {
                return Err(bad("one value; for a list write in = [...]"));
            }
            let s = scalar_text(v).ok_or_else(|| bad("a text or a number"))?;
            long(&s)?;
            Op::Is(vec![s])
        }
        "in" => {
            let a = v.as_array().filter(|a| !a.is_empty()).ok_or_else(|| bad("a non-empty list, for example [\"a\", \"b\"]"))?;
            let mut l = Vec::new();
            for x in a {
                let s = scalar_text(x).ok_or_else(|| bad("a list of texts or numbers"))?;
                long(&s)?;
                l.push(s);
            }
            Op::Is(l)
        }
        "begins_with" => Op::Begins(text(v)?),
        "ends_with" => Op::Ends(text(v)?),
        "contains" => Op::Contains(text(v)?),
        "regex" => {
            let s = text(v)?;
            let r = regex::RegexBuilder::new(&s).size_limit(MAX_REGEX).build()
                .map_err(|e| format!("{}: field '{}': invalid regex: {} (syntax: https://docs.rs/regex/latest/regex/#syntax)",
                                     at, p, e.to_string().replace('\n', " ").split_whitespace().collect::<Vec<_>>().join(" ")))?;
            Op::Regex(r)
        }
        "cidr" => {
            let items: Vec<&toml::Value> = match v {
                toml::Value::Array(a) if !a.is_empty() => a.iter().collect(),
                toml::Value::String(_) => vec![v],
                _ => return Err(bad("an address or network in quotes, or a list of them")),
            };
            let mut nets = Vec::new();
            for x in items {
                let s = x.as_str().ok_or_else(|| bad("addresses or networks in quotes"))?;
                nets.push(parse_net(s).ok_or_else(|| format!("{}: field '{}': '{}' is not an address or network \
                                                               (for example 192.0.2.0/24 or 2001:db8::/32)", at, p, s))?);
            }
            Op::Cidr(nets)
        }
        "lt" | "le" | "gt" | "ge" => {
            let n = match v {
                toml::Value::Integer(i) => *i as f64,
                toml::Value::Float(f) if f.is_finite() => *f,
                toml::Value::String(s) if s.trim().parse::<f64>().is_ok() => {
                    return Err(format!("{}: field '{}': {} needs a number without quotes: write {} = {}", at, p, op, op, s.trim()))
                }
                _ => return Err(bad("a number")),
            };
            let c = match op {
                "lt" => Cmp::Lt,
                "le" => Cmp::Le,
                "gt" => Cmp::Gt,
                _ => Cmp::Ge,
            };
            Op::Num(c, n)
        }
        _ => unreachable!(),
    })
}

fn parse_net(s: &str) -> Option<Net> {
    let (a, p) = match s.trim().split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s.trim(), None),
    };
    let addr: IpAddr = a.parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = match p {
        Some(p) => p.parse::<u8>().ok().filter(|&x| x <= max)?,
        None => max,
    };
    Some(Net { addr, prefix })
}

/// Only plain printable ASCII without '"' and '\': such text is written into the line as it is (section 12).
pub(crate) fn plain(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\')
}

fn literals(op: &Op) -> Option<Vec<memchr::memmem::Finder<'static>>> {
    let l: Vec<&String> = match op {
        Op::Is(v) => v.iter().collect(),
        Op::Begins(s) | Op::Ends(s) | Op::Contains(s) => vec![s],
        _ => return None,
    };
    if l.iter().all(|s| plain(s)) {
        Some(l.iter().map(|s| memchr::memmem::Finder::new(s.as_bytes()).into_owned()).collect())
    } else {
        None
    }
}
