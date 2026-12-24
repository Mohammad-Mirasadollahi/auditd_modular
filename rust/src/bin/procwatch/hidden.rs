//! Processes that a rootkit hides from /proc (DET-108): a pid that answers getpgid(2) but is not listed.
//!
//! The method of unhide(8) https://www.unhide-forensics.info/ (https://manpages.debian.org/bookworm/unhide/unhide.8.en.html):
//! a rootkit usually filters the directory listing only, and the system calls still know the pid. getpgid is used
//! rather than kill(pid, 0) (roadmap) because no audit rule matches it: a look at every pid costs the host no rule walk.
//!
//! Most of the time one number is compared: the kernel counts its threads (/proc/loadavg), and those of the listed processes (the links of
//! /proc/PID/task) must be as many. When some are missing three times, every pid is asked at once. A rootkit that changes that number too is
//! left to a slow pass over all pids.
//! Sources: T1014 https://attack.mitre.org/techniques/T1014/, getpgid(2) https://man7.org/linux/man-pages/man2/getpgid.2.html,
//! proc_pid_status(5) https://man7.org/linux/man-pages/man5/proc_pid_status.5.html (Tgid), proc_loadavg(5)
//! https://man7.org/linux/man-pages/man5/proc_loadavg.5.html ("the number of kernel scheduling entities that currently exist"); that the links of
//! /proc/PID/task are the threads and two more is inferred from fs/proc/base.c (proc_task_getattr) and tested (lab).

use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};
use auditd_modular::process::{process_of, Again};
use crate::hostwatch::{listed, who};
use crate::output::emit;

/// The threads are counted this often, and more seldom on a host with so many processes that it would take more than one part in COST of the
/// time (lab: 3 ms for 250 processes)
const COUNT: Duration = Duration::from_secs(30);
const COST: u32 = 5000;
/// ... and again after so short a time when something began or ended meanwhile, for one part in COST_AGAIN at most
const COUNT_AGAIN: Duration = Duration::from_secs(2);
const COST_AGAIN: u32 = 1000;
/// So many counts one after the other with a thread too few start a pass over every pid ...
const MISSING: u32 = 3;
/// ... if there was none in the last hour: the reason may be one that no pass finds
const PASS: Duration = Duration::from_secs(3600);
/// ... of so many pids in one look (lab: 1 us each)
const AT_ONCE: i32 = 200_000;
/// A pass over the pids up to the last one that the kernel gave takes this many looks (two seconds each: 2 hours). It gives them in
/// order, so what started since boot, or since it began again at the bottom, is among these. The second number: while the threads cannot be
/// compared (15 minutes)
const LOOKS: [i32; 2] = [3600, 450];
/// ... and one over those above it: older processes, or a pid that someone chose (clone3(2), set_tid) (24 hours, 2 hours)
const LOOKS_ABOVE: [i32; 2] = [43200, 3600];
/// No quiet moment for so long: something begins or ends all the time, or somebody sees to that
const LATE: Duration = Duration::from_secs(300);
/// /proc/self/ns/pid of the host itself (PROC_PID_INIT_INO, include/linux/proc_ns.h): elsewhere the kernel's number is that of all
const FIRST_NAMESPACE: u64 = 0xEFFF_FFFC;
/// More "hidden" pids than this in one look: /proc does not show other users' processes (hidepid), not a rootkit
const TOO_MANY: usize = 20;

pub(crate) struct Hidden {
    /// where the next look begins: up to the last pid given, and above it
    next: i32,
    above: i32,
    max: i32,
    seen: HashSet<i32>,
    off: bool,
    loadavg: Again,
    /// when the threads are counted next, None: the kernel's number cannot be compared here; how often in a row some were missing
    count_at: Option<Instant>,
    missing: u32,
    /// the last count that nothing disturbed
    counted_at: Instant,
    /// the next pid of a pass over all, and when the last one began
    all: Option<i32>,
    passed: Option<Instant>,
}

fn alive(pid: i32) -> bool {
    unsafe { libc::getpgid(pid) >= 0 }
}

/// Some(true): the main thread of a process; Some(false): another thread (never listed); None: /proc/PID is not there.
fn leader(pid: i32) -> Option<bool> {
    Some(process_of(pid)? == pid)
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

/// So many are not listed because this process may not see them (hidepid of proc_pid(5)): then it does not see the first process either. One
/// that sees it has found what somebody hides.
fn may_not_see(found: usize, list: &HashSet<i32>) -> bool {
    found > TOO_MANY && !list.contains(&1)
}

fn text(pid: i32) -> String {
    let (uid, w) = who(pid);
    format!("HIDDEN_PROCESS pid={} uid={} proc={} {}", pid, uid, if leader(pid).is_some() { "yes" } else { "no" }, w)
}

pub(crate) fn pid_max() -> i32 {
    std::fs::read_to_string("/proc/sys/kernel/pid_max").ok().and_then(|s| s.trim().parse().ok()).unwrap_or(4_194_304)
}

/// (the number of threads that exist, the last pid that the kernel gave): "0.05 0.34 1.10 1/354 555346".
fn load(loadavg: &str) -> Option<(u64, i32)> {
    let mut f = loadavg.split_ascii_whitespace().skip(3);
    Some((f.next()?.split_once('/')?.1.parse().ok()?, f.next()?.parse().ok()?))
}

/// The threads of the listed processes.
fn threads(list: &HashSet<i32>) -> u64 {
    list.iter().filter_map(|p| std::fs::metadata(format!("/proc/{}/task", p)).ok()).map(|m| m.nlink().saturating_sub(2)).sum()
}

/// The next part of the pids from `first` to `last`, of so many; moves `next`, back to the first after the last, and says whether this
/// was the last part.
fn part(next: &mut i32, first: i32, last: i32, looks: i32) -> (std::ops::Range<i32>, bool) {
    if first > last {
        return (0..0, true);
    }
    let from = if (first..=last).contains(next) { *next } else { first };
    let end = from.saturating_add((last - first) / looks + 1).min(last.saturating_add(1));
    let done = end > last;
    *next = if done { first } else { end };
    (from..end, done)
}

impl Hidden {
    pub(crate) fn new() -> Hidden {
        let first = std::fs::metadata("/proc/self/ns/pid").map_or(false, |m| m.ino() == FIRST_NAMESPACE);
        Hidden { next: 1, above: 1, max: pid_max(), seen: HashSet::new(), off: false, loadavg: Again::new("/proc/loadavg"), count_at: first.then(Instant::now), missing: 0, counted_at: Instant::now(), all: None, passed: None }
    }

    fn load(&mut self) -> Option<(u64, i32)> {
        self.loadavg.read().and_then(|t| load(&String::from_utf8_lossy(&t)))
    }

    /// Whether threads exist that no listed process has, nor one that was told. None: something began or ended while they were counted.
    fn count(&mut self) -> Option<bool> {
        let before = self.load()?;
        let list = listed();
        // one that was told may be listed again
        let n = threads(&list) + threads(&(&self.seen - &list));
        (self.load()? == before).then_some(n < before.0)
    }

    /// Counts when it is time.
    fn compare(&mut self) {
        let start = Instant::now();
        if self.count_at.map_or(true, |t| t > start) {
            return;
        }
        let few = self.count();
        let (every, cost) = if few.is_some() { (COUNT, COST) } else { (COUNT_AGAIN, COST_AGAIN) };
        self.count_at = Some(start + every.max(start.elapsed() * cost));
        self.counted(few, start);
    }

    /// Threads that are missing again and again start a pass over all pids.
    fn counted(&mut self, few: Option<bool>, now: Instant) {
        if few.is_some() {
            self.counted_at = now;
        }
        self.missing = match few {
            Some(true) => self.missing + 1,
            Some(false) => 0,
            None => self.missing,
        };
        if self.missing >= MISSING && self.passed.map_or(true, |t| now - t >= PASS) {
            (self.missing, self.passed, self.all) = (0, Some(now), Some(1));
        }
    }

    /// 1 when the pass over the pids is all there is.
    fn alone(&self) -> usize {
        (self.count_at.is_none() || self.counted_at.elapsed() >= LATE) as usize
    }

    pub(crate) fn look(&mut self, list: &HashSet<i32>) -> Vec<String> {
        if self.off {
            return Vec::new();
        }
        self.compare();
        let last = self.load().map_or(self.max, |l| l.1).clamp(1, self.max);
        let pace = self.alone();
        let (low, done) = part(&mut self.next, 1, last, LOOKS[pace]);
        let (high, _) = part(&mut self.above, last + 1, self.max, LOOKS_ABOVE[pace]);
        let mut c = candidates(low, list);
        c.extend(candidates(high, list));
        if let Some(from) = self.all {
            let end = from.saturating_add(AT_ONCE).min(self.max.saturating_add(1));
            c.extend(candidates(from..end, list));
            self.all = (end <= self.max).then_some(end);
        }
        c.sort_unstable();
        c.dedup();
        let c = confirm(c);
        if done {
            self.max = pid_max();
            self.seen.retain(|p| alive(*p));
        }
        if may_not_see(c.len(), list) {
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
        assert_eq!((load("0.05 0.34 1.10 1/354 555346\n"), load("")), (Some((354, 555346)), None));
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
        // it gives a pid now and then: the pass begins again all the same
        let (mut next, mut last, mut first) = (1, 10_000, 0);
        for _ in 0..2000 {
            first += (part(&mut next, 1, last, 450).0.start == 1) as i32;
            last += 1;
        }
        assert!((4..=5).contains(&first), "{}", first);
    }

    #[test]
    fn a_thread_with_any_name() {
        let (tell, told) = std::sync::mpsc::channel();
        let (end, ended) = std::sync::mpsc::channel::<()>();
        let t = std::thread::spawn(move || {
            // its name is no text: /proc writes it as it is
            unsafe { libc::prctl(libc::PR_SET_NAME, b"\xff\xfe\n\0".as_ptr()) };
            tell.send(unsafe { libc::syscall(libc::SYS_gettid) } as i32).unwrap();
            let _ = ended.recv();
        });
        let tid = told.recv().unwrap();
        let hidden = candidates(tid..tid + 1, &listed());
        drop(end);
        t.join().unwrap();
        assert!(hidden.is_empty(), "{:?}", hidden);
        assert_eq!((leader(std::process::id() as i32), leader(i32::MAX)), (Some(true), None));
    }

    #[test]
    fn as_many_threads_as_the_kernel_says() {
        let mut h = Hidden::new();
        if h.count_at.is_none() {
            eprintln!("not tested: not in the first pid namespace");
            return;
        }
        // something begins or ends all the time while tests run: one quiet moment is enough
        let quiet = (0..2000).find_map(|_| h.count());
        assert_eq!(quiet, Some(false));
        let (a, l) = (h.load().unwrap(), listed());
        assert!(threads(&l) + 200 > a.0 && threads(&HashSet::new()) == 0 && threads(&[std::process::id() as i32].into()) >= 2);
        h.compare();
        assert!(h.count_at.unwrap() > Instant::now() && h.alone() == 0);
        // disturbed again and again, or in a container
        h.counted_at -= LATE;
        h.counted(None, Instant::now());
        assert_eq!(h.alone(), 1);
        h.counted(Some(false), Instant::now());
        assert_eq!(h.alone(), 0);
        h.count_at = None;
        assert_eq!(h.alone(), 1);
    }

    #[test]
    fn threads_that_stay_missing_start_a_pass() {
        let mut h = Hidden::new();
        h.count_at = None;
        h.max = 500_000;
        let t = Instant::now();
        // seen three times in a row, a disturbed count does not matter
        let mut look = |few: Option<bool>, after: u64| { h.counted(few, t + Duration::from_secs(after)); h.all.take() };
        assert_eq!([Some(true), Some(true), Some(false), Some(true), None, Some(true)].map(|f| look(f, 0)), [None; 6]);
        assert_eq!(look(Some(true), 0), Some(1));
        // the next pass an hour later
        assert_eq!(([Some(true); 4].map(|f| look(f, 60)), look(Some(true), 3601)), ([None; 4], Some(1)));
        // it is made of some looks and ends
        h.all = Some(1);
        let l = listed();
        let n = (0..10).take_while(|_| { h.look(&l); h.all.is_some() }).count();
        assert_eq!(n, 2);
    }

    #[test]
    fn many_that_are_not_listed() {
        let l = listed();
        assert!(l.contains(&1));
        assert_eq!([may_not_see(TOO_MANY, &HashSet::new()), may_not_see(TOO_MANY + 1, &HashSet::new()), may_not_see(200_000, &l)], [false, true, false]);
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
