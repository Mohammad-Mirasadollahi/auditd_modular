//! The records: one line in the journal and one USER record in the audit trail, at most MAX_PER_SEC a second for the whole watcher.

use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use auditd_modular::{audit_user, now_s, told};
use auditd_modular::process::Proc;
use auditd_modular::whose::Whose;

pub(crate) const TAG: &str = "auditd-modular-stealthwatch";
pub(crate) const DAY: Duration = Duration::from_secs(86400);
const MAX_PER_SEC: u64 = 50;

/// second * 1000 + records in it
static NOW: AtomicU64 = AtomicU64::new(0);
pub(crate) static DROPPED: AtomicU64 = AtomicU64::new(0);

pub(crate) fn emit(text: &str) {
    let line = format!("{} {}", TAG, text);
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{}", line);
    let _ = out.flush();
    if let Err(e) = audit_user(&line) {
        eprintln!("{}: audit write failed: {}", TAG, e);
    }
}

/// The second and how many records there were in it, in one number (`sec`: the second as such a number): with one record more. It stays at 999, for the next
/// number belongs to the next second, and the count would begin again.
fn one_more(v: u64, sec: u64) -> u64 {
    if v / 1000 * 1000 != sec { sec + 1 } else if v % 1000 < 999 { v + 1 } else { v }
}

pub(crate) fn report(text: &str) {
    let sec = now_s() as u64 * 1000;
    let n = NOW.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| Some(one_more(v, sec))).unwrap_or(0);
    if n / 1000 * 1000 == sec && n % 1000 >= MAX_PER_SEC {
        DROPPED.fetch_add(1, Ordering::Relaxed);
    } else {
        emit(text);
    }
}

/// What was told already: the same of the same object once a day.
#[derive(Default)]
pub(crate) struct Told(told::Told);

impl Told {
    pub(crate) fn first(&mut self, key: String) -> bool {
        self.0.first(key, DAY)
    }
}

/// A record about a process: what comes from the process itself is last.
pub(crate) fn by(what: &str, w: Whose, p: &Proc) -> String {
    format!("{} program={} {} {}", what, w.name(), p.fields(), p.names())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_share_of_each_second() {
        // the numbers that 5000 records of one second get: only the first ones are written
        let (mut v, mut all) = (7_000, Vec::new());
        for _ in 0..5000 {
            all.push(v);
            v = one_more(v, 7_000);
        }
        assert_eq!(all.iter().filter(|n| **n % 1000 < MAX_PER_SEC).count() as u64, MAX_PER_SEC);
        assert_eq!((v, one_more(v, 8_000), one_more(0, 8_000)), (7_999, 8_001, 8_001));
    }
}
