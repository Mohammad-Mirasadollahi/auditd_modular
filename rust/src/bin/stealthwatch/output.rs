//! The records: one line in the journal and one USER record in the audit trail, at most MAX_PER_SEC a second for the whole watcher.

use std::collections::HashMap;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use auditd_modular::{audit_user, now_s};
use auditd_modular::process::Proc;
use auditd_modular::whose::Whose;

pub(crate) const TAG: &str = "auditd-modular-stealthwatch";
pub(crate) const DAY: Duration = Duration::from_secs(86400);
const MAX_PER_SEC: u64 = 50;
const MAX_KEPT: usize = 8192;

/// second * 1000 + records in it
static NOW: AtomicU64 = AtomicU64::new(0);
pub(crate) static DROPPED: AtomicU64 = AtomicU64::new(0);

pub(crate) fn emit(text: &str) {
    let line = format!("{} {}", TAG, text);
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{}", line);
    let _ = out.flush();
    if let Err(e) = audit_user(&line, 2) {
        eprintln!("{}: audit write failed: {}", TAG, e);
    }
}

pub(crate) fn report(text: &str) {
    let sec = now_s() as u64 * 1000;
    let n = NOW.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| Some(if v / 1000 * 1000 == sec { v + 1 } else { sec + 1 })).unwrap_or(0);
    if n / 1000 * 1000 == sec && n % 1000 >= MAX_PER_SEC {
        DROPPED.fetch_add(1, Ordering::Relaxed);
    } else {
        emit(text);
    }
}

/// What was told already: the same of the same object once a day.
#[derive(Default)]
pub(crate) struct Told(HashMap<String, Instant>);

impl Told {
    pub(crate) fn first(&mut self, key: String) -> bool {
        if self.0.get(&key).map_or(false, |t| t.elapsed() < DAY) {
            return false;
        }
        if self.0.len() >= MAX_KEPT {
            self.0.retain(|_, t| t.elapsed() < DAY);
            if self.0.len() >= MAX_KEPT {
                self.0.clear();
            }
        }
        self.0.insert(key, Instant::now());
        true
    }
}

/// A record about a process: what comes from the process itself is last.
pub(crate) fn by(what: &str, w: Whose, p: &Proc) -> String {
    format!("{} program={} {} {}", what, w.name(), p.fields(), p.names())
}
