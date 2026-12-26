//! The records: one line in the journal and one USER record in the audit trail, at most MAX_PER_SEC a second of each kind.

use std::hash::Hash;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use auditd_modular::container::About;
use auditd_modular::process::{text, Proc};
use auditd_modular::{now_s, told};
use crate::table::Container;

pub(crate) const TAG: &str = "auditd-modular-contwatch";
const DAY: Duration = Duration::from_secs(86400);
const MAX_PER_SEC: u32 = 50;
/// ... of those that say one of several signs: there are some twenty of them
const MAX_OF_SIGN: u32 = 20;

/// How many records of each kind there were in the second that is given with it.
type Shares = Vec<(String, i64, u32)>;
pub(crate) static DROPPED: AtomicU64 = AtomicU64::new(0);

#[cfg(not(test))]
fn shares<T>(f: impl FnOnce(&mut Shares) -> T) -> T {
    static SHARES: std::sync::Mutex<Shares> = std::sync::Mutex::new(Vec::new());
    f(&mut SHARES.lock().unwrap_or_else(|e| e.into_inner()))
}

// Each test runs in a thread of its own: its shares, and what it has told. It says nothing in the audit trail of the host it runs on.
#[cfg(test)]
thread_local!(pub(crate) static SENT: std::cell::RefCell<(Shares, Vec<String>)> = Default::default());
#[cfg(test)]
fn shares<T>(f: impl FnOnce(&mut Shares) -> T) -> T {
    SENT.with_borrow_mut(|s| f(&mut s.0))
}

/// The kind of a record, and how many of it are told in a second: its first word, and of ESCAPE its sign. Each has a share of its own, so whoever does a
/// thousand things of one kind in a second hides nothing of another kind, and nothing of what Kubernetes tells.
fn share(text: &str) -> (&str, u32) {
    let mut words = text.split(' ');
    match words.next().unwrap_or("") {
        "ESCAPE" => (words.find_map(|w| w.strip_prefix("sign=")).unwrap_or("ESCAPE"), MAX_OF_SIGN),
        // it keeps the time itself (kube.rs, Pace), by seconds that can begin a moment earlier
        "KUBE" => ("KUBE", 2 * MAX_PER_SEC),
        first => (first, MAX_PER_SEC),
    }
}

/// Is there room for one more of this kind in this second?
fn room(shares: &mut Shares, kind: &str, most: u32, now: i64) -> bool {
    let i = shares.iter().position(|s| s.0 == kind).unwrap_or_else(|| {
        shares.push((kind.to_string(), now, 0));
        shares.len() - 1
    });
    let s = &mut shares[i];
    if s.1 != now {
        (s.1, s.2) = (now, 0);
    }
    s.2 += 1;
    s.2 <= most
}

pub(crate) fn emit(text: &str) {
    let line = format!("{} {}", TAG, text);
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{}", line);
    let _ = out.flush();
    #[cfg(test)]
    SENT.with_borrow_mut(|s| s.1.push(text.into()));
    #[cfg(not(test))]
    if let Err(e) = auditd_modular::audit_user(&line) {
        eprintln!("{}: audit write failed: {}", TAG, e);
    }
}

/// Whether it was told: there can be too many of its kind.
pub(crate) fn report(text: &str) -> bool {
    let (kind, most) = share(text);
    let ok = shares(|s| room(s, kind, most, now_s() as i64));
    if ok {
        emit(text);
    } else {
        DROPPED.fetch_add(1, Ordering::Relaxed);
    }
    ok
}

/// What was told already: the same of the same container once a day.
#[derive(Default)]
pub(crate) struct Told(told::Told);

impl Told {
    pub(crate) fn first(&mut self, key: impl Hash) -> bool {
        self.0.first(key, DAY)
    }

    pub(crate) fn has(&self, key: impl Hash) -> bool {
        self.0.has(key)
    }

    pub(crate) fn not_yet(&mut self, key: impl Hash) {
        self.0.not_yet(key)
    }

    /// Tells it, when the same was not told in the last day. What had no room is told the next time.
    pub(crate) fn once(&mut self, key: impl Hash, text: impl FnOnce() -> String) {
        self.write(key, text, report);
    }

    fn write(&mut self, key: impl Hash, text: impl FnOnce() -> String, by: impl FnOnce(&str) -> bool) {
        let key = told::number(key);
        if self.first(key) && !by(&text()) {
            self.0.not_yet(key);
        }
    }
}

/// What a record says of a container: what is not known is left out.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Who {
    pub(crate) id: String,
    pub(crate) engine: String,
    pub(crate) owner: Option<u32>,
    pub(crate) name: String,
    pub(crate) image: String,
    pub(crate) pod: String,
    pub(crate) namespace: String,
    pub(crate) uid: String,
}

impl Who {
    pub(crate) fn of(c: &Container) -> Who {
        let none = About::default();
        let a = c.about.as_deref().unwrap_or(&none);
        let engine = if a.engine.is_empty() { c.engine } else { a.engine };
        Who { id: c.id.clone(), engine: engine.into(), owner: c.owner, name: a.name.clone(), image: a.image.clone(), pod: a.pod.clone(), namespace: a.namespace.clone(), uid: if c.uid.is_empty() { a.uid.clone() } else { c.uid.clone() } }
    }

    pub(crate) fn fields(&self) -> String {
        let more: String = [("name", &self.name), ("image", &self.image), ("pod", &self.pod), ("namespace", &self.namespace), ("pod_uid", &self.uid)].iter().filter(|x| !x.1.is_empty()).map(|x| format!(" {}={}", x.0, text(x.1.as_bytes()))).collect();
        let owner = self.owner.map_or(String::new(), |n| format!(" owner={}", n));
        format!("container={} engine={}{}{}", text(self.id.as_bytes()), text(self.engine.as_bytes()), owner, more)
    }

    /// The same work in another container of the same kind: a job that runs every minute is not told each time.
    pub(crate) fn work(&self) -> (&str, &str, &str) {
        if self.image.is_empty() && self.name.is_empty() { (&self.id, "", "") } else { (&self.image, &self.name, &self.namespace) }
    }
}

/// A record about a process in a container: what comes from the process itself is last.
pub(crate) fn by(what: &str, who: &Who, more: &str, p: &Proc) -> String {
    let more = if more.is_empty() { String::new() } else { format!(" {}", more) };
    format!("{} {}{} {} {}", what, who.fields(), more, p.fields(), p.names())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_share_for_each_kind() {
        assert_eq!(share("ESCAPE container=\"a\" engine=\"docker\" sign=disk device=\"sda\""), ("disk", MAX_OF_SIGN));
        assert_eq!((share("JOIN container=\"a\" way=engine"), share("KUBE signs=exec"), share("")), (("JOIN", MAX_PER_SEC), ("KUBE", 2 * MAX_PER_SEC), ("", MAX_PER_SEC)));
        let mut s = Vec::new();
        assert_eq!((0..99).filter(|_| room(&mut s, "disk", 20, 7)).count(), 20);
        // another kind, and the next second
        assert!(room(&mut s, "host_root", 20, 7) && !room(&mut s, "disk", 20, 7) && room(&mut s, "disk", 20, 8) && s.len() == 2);
    }

    #[test]
    fn what_had_no_room_is_told_later() {
        let mut t = Told::default();
        let mut of = |room: bool| {
            let mut n = 0;
            t.write("a", || "TEST".into(), |_| { n += 1; room });
            n
        };
        assert_eq!([of(false), of(false), of(true), of(true)], [1, 1, 1, 0]);
    }
}
