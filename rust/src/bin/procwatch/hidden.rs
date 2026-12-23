//! Processes that a rootkit hides from /proc (DET-108): a pid that answers getpgid(2) but is not listed.
//!
//! The method of unhide(8) https://www.unhide-forensics.info/ (https://manpages.debian.org/bookworm/unhide/unhide.8.en.html):
//! a rootkit usually filters the directory listing only, and the system calls still know the pid. getpgid is used
//! rather than kill(pid, 0) (roadmap) because no audit rule matches it: a look at every pid costs the host no rule walk.
//! Sources: T1014 https://attack.mitre.org/techniques/T1014/, getpgid(2) https://man7.org/linux/man-pages/man2/getpgid.2.html,
//! proc_pid_status(5) https://man7.org/linux/man-pages/man5/proc_pid_status.5.html (Tgid).

use std::collections::HashSet;
use crate::hostwatch::{listed, who};
use crate::output::emit;

/// A pass over the pids up to the last one that the kernel gave takes this many looks (two seconds each: 15 minutes). It gives them in
/// order, so what started since boot, or since it began again at the bottom, is among these.
const LOOKS: i32 = 450;
/// ... and one over those above it: older processes, or a pid that someone chose (clone3(2), set_tid) (2 hours)
const LOOKS_ABOVE: i32 = 3600;
/// More "hidden" pids than this in one look: /proc does not show other users' processes (hidepid), not a rootkit
const TOO_MANY: usize = 20;

pub(crate) struct Hidden {
    /// where the next look begins: up to the last pid given, and above it
    next: i32,
    above: i32,
    max: i32,
    seen: HashSet<i32>,
    off: bool,
}

fn alive(pid: i32) -> bool {
    unsafe { libc::getpgid(pid) >= 0 }
}

/// Some(true): the main thread of a process; Some(false): another thread (never listed); None: /proc/PID is not there.
fn leader(pid: i32) -> Option<bool> {
    let s = std::fs::read_to_string(format!("/proc/{}/status", pid)).ok()?;
    let tgid: i32 = s.lines().find_map(|l| l.strip_prefix("Tgid:"))?.trim().parse().ok()?;
    Some(tgid == pid)
}

/// The pids of `range` that answer but are neither listed nor a thread.
fn candidates(range: std::ops::Range<i32>, list: &HashSet<i32>) -> Vec<i32> {
    range.filter(|p| !list.contains(p) && alive(*p) && leader(*p) != Some(false)).collect()
}

/// Looked at again: a process that started after the listing, or was ending, is not hidden.
fn confirm(mut c: Vec<i32>) -> Vec<i32> {
    for _ in 0..2 {
        if c.is_empty() {
            return c;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
        let list = listed();
        c.retain(|p| !list.contains(p) && alive(*p) && leader(*p) != Some(false));
    }
    c
}

fn text(pid: i32) -> String {
    let (uid, w) = who(pid);
    format!("HIDDEN_PROCESS pid={} uid={} proc={} {}", pid, uid, if leader(pid).is_some() { "yes" } else { "no" }, w)
}

fn pid_max() -> i32 {
    std::fs::read_to_string("/proc/sys/kernel/pid_max").ok().and_then(|s| s.trim().parse().ok()).unwrap_or(4_194_304)
}

/// The last pid that the kernel gave: the last field of /proc/loadavg (proc_loadavg(5)).
fn last_pid(loadavg: &str) -> Option<i32> {
    loadavg.split_ascii_whitespace().last()?.parse().ok()
}

/// The next part of the pids from `first` to `last`, of so many; moves `next`, and says whether this was the last part.
fn part(next: &mut i32, first: i32, last: i32, looks: i32) -> (std::ops::Range<i32>, bool) {
    if first > last {
        return (0..0, true);
    }
    let from = if (first..=last).contains(next) { *next } else { first };
    let end = from.saturating_add((last - first) / looks + 1).min(last.saturating_add(1));
    *next = end;
    (from..end, end > last)
}

impl Hidden {
    pub(crate) fn new() -> Hidden {
        Hidden { next: 1, above: 1, max: pid_max(), seen: HashSet::new(), off: false }
    }

    pub(crate) fn look(&mut self, list: &HashSet<i32>) -> Vec<String> {
        if self.off {
            return Vec::new();
        }
        let last = std::fs::read_to_string("/proc/loadavg").ok().and_then(|s| last_pid(&s)).unwrap_or(self.max).clamp(1, self.max);
        let (low, done) = part(&mut self.next, 1, last, LOOKS);
        let (high, _) = part(&mut self.above, last + 1, self.max, LOOKS_ABOVE);
        let mut c = candidates(low, list);
        c.extend(candidates(high, list));
        let c = confirm(c);
        if done {
            self.max = pid_max();
            self.seen.retain(|p| alive(*p));
        }
        if c.len() > TOO_MANY {
            emit(&format!("WARN hidden process check off: {} processes are not listed in /proc (hidepid? needs CAP_SYS_PTRACE)", c.len()));
            self.off = true;
            return Vec::new();
        }
        c.into_iter().filter(|p| self.seen.insert(*p)).map(text).collect()
    }
}

/// `--hidden-scan`: every pid once, the result on standard output; the exit status is 1 when a process is hidden.
pub(crate) fn scan_once() -> i32 {
    let c = confirm(candidates(1..pid_max().saturating_add(1), &listed()));
    c.iter().for_each(|p| println!("{}", text(*p)));
    println!("hidden processes: {}", c.len());
    !c.is_empty() as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_pid_has_its_turn() {
        assert_eq!((last_pid("0.05 0.34 1.10 1/354 555346\n"), last_pid("")), (Some(555346), None));
        let pass = |first: i32, last: i32, looks: i32| {
            let (mut next, mut all, mut n) = (1, Vec::new(), 0);
            loop {
                let (r, done) = part(&mut next, first, last, looks);
                all.extend(r);
                n += 1;
                if done { break }
            }
            assert!(all.iter().copied().eq(first..=last) && n <= looks, "{} looks", n);
            // and again from the start
            part(&mut next, first, last, looks).0.start
        };
        assert_eq!((pass(1, 100_000, 450), pass(100_001, 4_194_304, 3600), pass(1, 1, 450)), (1, 100_001, 1));
        // the kernel went on in the meantime: what is not looked at yet keeps its turn
        let mut next = 500;
        assert_eq!((part(&mut next, 1, 900, 450).0, next, part(&mut next, 901, 900, 450)), (500..502, 502, (0..0, true)));
    }

    #[test]
    fn a_process_missing_from_the_list() {
        let me = std::process::id() as i32;
        let mut l = listed();
        assert!(candidates(me..me + 1, &l).is_empty());
        l.remove(&me);
        assert_eq!(candidates(me..me + 1, &l), [me]);
        // it is listed when looked at again
        assert!(confirm(vec![me]).is_empty());
        // threads are not listed and are not hidden
        let (tx, rx) = std::sync::mpsc::channel();
        let (end, wait) = std::sync::mpsc::channel::<()>();
        let t = std::thread::spawn(move || { tx.send(unsafe { libc::gettid() }).unwrap(); let _ = wait.recv(); });
        let tid = rx.recv().unwrap();
        assert!(alive(tid) && candidates(tid..tid + 1, &l).is_empty());
        drop(end);
        t.join().unwrap();
    }
}
