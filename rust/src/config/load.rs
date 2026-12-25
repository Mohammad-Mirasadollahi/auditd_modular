//! Reading a config file and checking it (section 11).

use std::collections::{HashMap, HashSet};
use crate::pick::Pick;
use super::{Config, CONTAINER, MAX_FILE, MAX_RULES, MAX_WARNINGS, Mode};
use super::problems::{did_you_mean, keys, Problems, syntax_problem};
use super::rule::{mode_of, parse_rule};
use super::warn::warn_rule;
use super::watch::parse_watches;

/// Reads and checks a file. Ok(None): the file does not exist.
pub fn load(path: &str, known: &HashSet<i64>) -> Result<Option<Config>, String> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {}", path, e)),
    };
    if meta.len() > MAX_FILE as u64 {
        return Err(format!("{} is larger than {} bytes", path, MAX_FILE));
    }
    let text = std::fs::read(path).map_err(|e| format!("cannot read {}: {}", path, e))?;
    let sum = crate::sha256_hex(&text);
    let text = String::from_utf8(text).map_err(|_| format!("{} is not UTF-8 text", path))?;
    parse(&text, known).map(|mut c| {
        c.sha256 = sum;
        Some(c)
    })
}

/// Parses and checks the text of a config file (section 11). `known`: the EventIDs of docs/event-ids.md.
/// Err: every problem found, one per line ("line N: ..."), sorted by line.
pub fn parse(text: &str, known: &HashSet<i64>) -> Result<Config, String> {
    if text.len() > MAX_FILE {
        return Err(format!("the file is larger than {} bytes", MAX_FILE));
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // every syntax error at once, each with its line
    let (doc, syntax) = toml::de::DeTable::parse_recoverable(text);
    if !syntax.is_empty() {
        return Err(Problems::render(syntax.iter().map(|e| syntax_problem(text, e)).collect()));
    }
    let root: toml::Table = text.parse().map_err(|e: toml::de::Error| {
        Problems::render(vec![syntax_problem(text, &e)])
    })?;
    let mut t = Config { rules: Vec::new(), watches: Vec::new(), mode: Mode::Drop, by_eid: HashMap::new(), fields: HashMap::new(), warnings: Vec::new(), counts: Vec::new(), revision: None, sha256: String::new() };
    if root.is_empty() {
        return Ok(t); // nothing but comments: no rules
    }
    let mut pr = Problems::new(text, doc.get_ref());
    for k in root.keys() {
        if ["version", "revision", "mode", "exclude", "watch"].contains(&k.as_str()) {
            continue;
        }
        let msg = if k == "match" || k == "name" || k == "eventid" {
            format!("'{}' is outside any rule: write [[exclude]] first, then name, eventid and [exclude.match]{}", k,
                    if k == "match" { " (not [match])" } else { "" })
        } else {
            format!("unknown key '{}' at the top{} (known: version, revision, mode, exclude, watch)", k,
                    did_you_mean(k, &["version", "revision", "mode", "exclude", "watch"]))
        };
        pr.add(&keys(&[k]), msg);
    }
    match root.get("version") {
        Some(toml::Value::Integer(1)) => {}
        Some(v) => pr.add(&keys(&["version"]), format!("version = {} is not supported; write version = 1", v)),
        None => pr.add(&[], "'version = 1' is missing: write it on the first line of the file".into()),
    }
    match root.get("revision") {
        None => {}
        Some(toml::Value::String(s)) if !s.is_empty() && s.chars().count() <= 100 && !s.chars().any(char::is_control) => {
            t.revision = Some(s.clone())
        }
        Some(_) => pr.add(&keys(&["revision"]), "revision must be a text of 1 to 100 characters on one line, \
                                                for example revision = \"2026-12-21 web servers\"".into()),
    }
    if let Some(m) = root.get("mode") {
        match mode_of(m, "the top") {
            Ok(m) => t.mode = m,
            Err(e) => pr.add(&keys(&["mode"]), e),
        }
    }
    let empty = Vec::new();
    let rules = match root.get("exclude") {
        None => &empty,
        Some(toml::Value::Array(a)) => a,
        Some(toml::Value::Table(_)) => {
            pr.add(&keys(&["exclude"]), "[exclude] has one bracket: start each rule with [[exclude]] (two brackets) and \
                                         put its conditions under [exclude.match]".into());
            &empty
        }
        Some(_) => {
            pr.add(&keys(&["exclude"]), "'exclude' must be a list of rules, each starting with a [[exclude]] line".into());
            &empty
        }
    };
    if rules.len() > MAX_RULES {
        pr.add(&keys(&["exclude"]), format!("{} rules; at most {}", rules.len(), MAX_RULES));
    }
    let mut names = HashMap::new();
    for (i, r) in rules.iter().enumerate().take(MAX_RULES) {
        let Some(rule) = parse_rule(i, r, t.mode, known, &mut names, &mut pr) else { continue };
        for &e in &rule.eventids {
            let v = t.by_eid.entry(e).or_default();
            if !v.contains(&t.rules.len()) {
                v.push(t.rules.len());
            }
        }
        for &e in &rule.eventids {
            let f = t.fields.entry(e).or_insert_with(|| Pick::new(&["SYSCALL.key"]));
            rule.conds.iter().for_each(|c| f.add(&c.path));
            if rule.host {
                CONTAINER.iter().for_each(|c| f.add(&c.split('.').collect::<Vec<_>>()));
            }
            if rule.keep_first {
                f.add(&["ID"]);
                f.add(&["SYSCALL", "PID", "EVENT_ID"]);
            }
        }
        warn_rule(&rule, &mut t.warnings);
        t.rules.push(rule);
    }
    t.watches = parse_watches(&root, &mut pr, &mut t.warnings);
    if !pr.list.is_empty() {
        return Err(Problems::render(pr.list));
    }
    // in file order
    t.warnings.sort_by_key(|w| w.strip_prefix("line ").and_then(|r| r.split(':').next()?.parse::<usize>().ok()).unwrap_or(0));
    t.warnings.truncate(MAX_WARNINGS);
    t.counts = vec![0; t.rules.len()];
    Ok(t)
}
