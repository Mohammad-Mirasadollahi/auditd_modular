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

/// A whole pass over the pids takes this many looks (two seconds each: 15 minutes)
const LOOKS: i32 = 450;
/// More "hidden" pids than this in one look: /proc does not show other users' processes (hidepid), not a rootkit
const TOO_MANY: usize = 20;

pub(crate) struct Hidden {
    next: i32,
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

impl Hidden {
    pub(crate) fn new() -> Hidden {
        Hidden { next: 1, max: pid_max(), seen: HashSet::new(), off: false }
    }

    pub(crate) fn look(&mut self, list: &HashSet<i32>) -> Vec<String> {
        if self.off {
            return Vec::new();
        }
        let end = self.next.saturating_add(self.max / LOOKS + 1).min(self.max.saturating_add(1));
        let c = confirm(candidates(self.next..end, list));
        self.next = if end > self.max { 1 } else { end };
        if self.next == 1 {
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
