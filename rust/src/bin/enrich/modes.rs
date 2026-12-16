//! One-shot modes: --classify, --config-check, --config-watch-rules, --config-dry-run, --explain.

use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use auditd_modular::config::{self, Decision};
use serde_json::Value;
use crate::tables::{known_eventids, load_tables};

/// --classify: one JSON event per input line -> [EventID, [DET...], [MITRE...]] (tests/event-ids/check.py).
pub(crate) fn classify_mode() {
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

/// --config-watch-rules [FILE]: the kernel rules of the file's [[watch]] entries (docs/config.md section 22), for
/// deploy.sh; nothing when there is none; exit 1 when the file has problems.
pub(crate) fn watch_rules_mode(path: &str) -> ! {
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
pub(crate) fn config_check_mode(path: &str) -> ! {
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
pub(crate) fn dry_run_mode(path: &str, input: &str, samples: usize) -> ! {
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
pub(crate) fn explain_mode(rule: bool) {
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
