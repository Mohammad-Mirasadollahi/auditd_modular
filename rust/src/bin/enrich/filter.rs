//! The config file at run time (docs/config.md): loading, reports, and the EventID that its rules are looked up by.

use std::collections::HashSet;
use auditd_modular::config::{self, Config};
use crate::json::memfind;
use crate::output::alert;

/// Free text inside a USER record: Laurel may split " key=value" tokens into fields (docs/config.md section 4).
fn free(s: &str) -> String {
    s.replace('=', ":").replace('\n', " | ")
}

/// The operator's text inside a record: one line, no "=" (field split) and no '"' (the quotes around it).
fn label(s: &str) -> String {
    free(s).replace('"', "'")
}

/// Written where Auditd-Modular records what deploy.sh installed (scripts/deploy/record.sh), readable by every user.
const DEPLOYED: &str = "/etc/auditd-modular/deployed";

/// The start record (EventID 143): the version of this enricher, of the last deploy (version and git commit) and the
/// config file in use (its own record, config_loaded, follows). The other daemons write their version in their own
/// start record: deploy.sh restarts them one after the other, so a version read here could be the one being replaced.
pub(crate) fn start_text(config: &str) -> String {
    let dep = std::fs::read_to_string(DEPLOYED).unwrap_or_default();
    let get = |k: &str| dep.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix('=').map(str::to_string))
        .filter(|v| !v.is_empty() && v.len() <= 80 && !v.contains(char::is_whitespace))
        .map(|v| free(&v)).unwrap_or_else(|| "unknown".into());
    format!("INFO started version={} deployed={} commit={} config={}", auditd_modular::version(), get("version"),
            get("commit"), config)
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
            // which file is in use: its SHA-256 (as sha256sum prints it), its time and the operator's revision label
            let modified = std::fs::metadata(path).ok().and_then(|m| m.modified().ok())
                .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or("unknown".to_string(), |d| auditd_modular::strftime("%Y-%m-%d_%H:%M:%S_%Z", d.as_secs() as i64));
            config_msg(once, &format!("INFO config_loaded rules={} mode={} watches={} file={} sha256={} modified={}{}",
                                      t.rules.len(), t.mode.name(), t.watches.len(), path, t.sha256, modified,
                                      t.revision.as_deref().map_or(String::new(), |r| format!(" revision=\"{}\"", label(r)))));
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
