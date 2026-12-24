//! Output: USER audit records, and with --print standard output.

use std::io::Write;
use auditd_modular::audit_user;
use crate::TAG;

/// --print: queries to standard output too (running it by hand)
pub(crate) static PRINT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A record to audit. Only the watcher's own state also goes to its standard output (the journal): queries are many
/// and name what users look up, so they go to the audit trail only.
pub(crate) fn emit(text: &str) {
    let line = format!("{} {}", TAG, text);
    if !text.starts_with("QUERY ") || PRINT.load(std::sync::atomic::Ordering::Relaxed) {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{}", line);
        let _ = out.flush();
    }
    if let Err(e) = audit_user(&line) {
        eprintln!("{}: audit write failed: {}", TAG, e);
    }
}
