//! The capacity records written to the audit log and to an optional file.

use std::fs::File;
use std::io::Write;
use auditd_modular::{audit_user, now_s, strftime};
use serde_json::{json, Map, Value};
use crate::{ADVICE, TFMT};
use crate::sources::token;

pub(crate) struct Emitter {
    pub(crate) out: Option<File>,
}

impl Emitter {
    pub(crate) fn emit(&mut self, level: &str, reasons: &[&str], stats: &[(&str, Value)], top: &[(String, String, i64, i64)]) {
        let mut rec = Map::new();
        rec.insert("time".into(), json!(strftime(TFMT, now_s() as i64)));
        rec.insert("level".into(), json!(level));
        rec.insert("reasons".into(), json!(reasons));
        for (k, v) in stats {
            if !v.is_null() {
                rec.insert((*k).into(), v.clone());
            }
        }
        if !top.is_empty() {
            rec.insert("top".into(), Value::Array(top.iter().map(|(e, k, n, p)| json!({
                "exe": e, "key": k, "events": n, "share_pct": p,
            })).collect()));
        }
        if level != "INFO" {
            rec.insert("advice".into(), json!(ADVICE));
        }
        let line = Value::Object(rec).to_string();
        if let Some(f) = self.out.as_mut() {
            let _ = writeln!(f, "{}", line);
        }
        println!("{}", line);
        // numbers only: free text with spaces or colons would be split into odd fields by the USER record parsers
        let mut kv: Vec<String> = stats.iter().filter(|(_, v)| v.is_i64() || v.is_u64())
            .map(|(k, v)| format!("{}={}", k, v)).collect();
        // the version (a token without spaces) goes in the start record too
        if let Some(v) = stats.iter().find(|(k, _)| *k == "version").and_then(|(_, v)| v.as_str()) {
            kv.insert(0, format!("version={}", token(v)));
        }
        for (i, (e, k, n, _)) in top.iter().enumerate() {
            kv.push(format!("top{}_exe={} top{}_key={} top{}_events={}", i + 1, token(e), i + 1, token(k), i + 1, n));
        }
        if let Err(e) = audit_user(&format!("auditd-modular-capacity {} {} {}", level, reasons.join(","), kv.join(" ")), 2) {
            eprintln!("USER record not sent: {}", e);
        }
    }
}
