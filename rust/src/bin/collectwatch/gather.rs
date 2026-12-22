//! How many different files a process, or the children of one parent, read and wrote within a minute: a tool that starts a
//! process for each file adds up like one that reads them all.

use std::collections::{HashMap, HashSet};
use crate::host::Kind;

/// Seconds
pub(crate) const WINDOW: u64 = 60;
/// Of each process; the limits lie below it
const MAX_FILES: usize = 4096;
const MAX_PROCESSES: usize = 8192;

/// Different files with the time each was seen last, and its size.
#[derive(Default)]
struct Set(HashMap<(u32, u64), (u64, u64)>);

impl Set {
    /// true: not seen within the window
    fn add(&mut self, f: (u32, u64), size: u64, t: u64) -> bool {
        if self.0.len() >= MAX_FILES && !self.0.contains_key(&f) {
            self.0.retain(|_, s| s.0 + WINDOW > t);
            if self.0.len() >= MAX_FILES {
                return true; // far above every limit: only the bytes still count
            }
        }
        self.0.insert(f, (t, size)).map_or(true, |s| s.0 + WINDOW <= t)
    }
    fn count(&self, t: u64) -> u64 {
        self.0.values().filter(|s| s.0 + WINDOW > t).count() as u64
    }
    fn last(&self) -> Option<(u32, u64)> {
        self.0.iter().max_by_key(|x| x.1 .0).map(|x| *x.0)
    }
}

/// The different files of several sets seen within the window, and their size: one file that a hundred processes open (a program's own
/// configuration, `known_hosts`) is one file.
fn union<'a>(sets: impl Iterator<Item = &'a Set>, t: u64) -> (u64, u64) {
    let mut all = HashSet::new();
    let bytes = sets.flat_map(|s| s.0.iter()).filter(|(f, s)| s.0 + WINDOW > t && all.insert(**f)).fold(0u64, |a, (_, s)| a.saturating_add(s.1));
    (all.len() as u64, bytes)
}

#[derive(Default)]
struct Did {
    parent: i32,
    /// private files read, with the sum of their sizes since the process began
    read: Set,
    bytes: u64,
    written: Set,
    /// mount -> its files read
    share: HashMap<u32, Set>,
    seen: u64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum What {
    /// private files, their bytes
    Read(u64, u64),
    /// files read of this mount
    Share(u32, u64),
    /// private files read, files written
    Copied(u64, u64),
}

/// What passed a limit: by the process itself, or by the children of this parent.
#[derive(Debug, PartialEq)]
pub(crate) struct Passed {
    pub(crate) pid: i32,
    pub(crate) children: bool,
    pub(crate) what: What,
    /// one of the files (device, inode): of a copy one that was written
    pub(crate) file: Option<(u32, u64)>,
}

pub(crate) struct Limits {
    pub(crate) bulk: u64,
    pub(crate) share: u64,
    pub(crate) copy: u64,
}

pub(crate) struct Gather {
    pub(crate) limits: Limits,
    all: HashMap<i32, Did>,
}

impl Gather {
    pub(crate) fn new(limits: Limits) -> Gather {
        Gather { limits, all: HashMap::new() }
    }

    /// `parent`: 0 when its children have nothing to do with each other (init, a service manager).
    fn of(&mut self, pid: i32, parent: i32, t: u64) -> &mut Did {
        if self.all.len() >= MAX_PROCESSES && !self.all.contains_key(&pid) {
            self.all.retain(|_, d| d.seen + WINDOW > t);
            if self.all.len() >= MAX_PROCESSES {
                self.all.clear();
            }
        }
        let d = self.all.entry(pid).or_default();
        (d.parent, d.seen) = (parent, t);
        d
    }

    pub(crate) fn read(&mut self, pid: i32, parent: i32, file: (u32, u64), size: u64, t: u64) {
        let d = self.of(pid, parent, t);
        if d.read.add(file, size, t) {
            d.bytes = d.bytes.saturating_add(size);
        }
    }

    pub(crate) fn share(&mut self, pid: i32, parent: i32, file: (u32, u64), t: u64) {
        self.of(pid, parent, t).share.entry(file.0).or_default().add(file, 0, t);
    }

    pub(crate) fn wrote(&mut self, pid: i32, parent: i32, file: (u32, u64), t: u64) {
        self.of(pid, parent, t).written.add(file, 0, t);
    }

    /// The number is given to a new process.
    pub(crate) fn born(&mut self, pid: i32) {
        self.all.remove(&pid);
    }

    /// What passed a limit now, for the processes seen at `t`; `kind` of a mount. A single process hides its parent.
    pub(crate) fn passed(&mut self, t: u64, kind: impl Fn(u32) -> Kind) -> Vec<Passed> {
        // a process that lives on without files is kept for its bytes until the next minute; those gone are of no use after it
        self.all.retain(|pid, d| d.seen + WINDOW > t || std::path::Path::new(&format!("/proc/{}", pid)).exists());
        let mut out = Vec::new();
        let mut sums: HashMap<i32, Sum> = HashMap::new();
        for (pid, d) in &self.all {
            if d.seen + WINDOW <= t {
                continue;
            }
            let (read, written) = (d.read.count(t), d.written.count(t));
            let shares: Vec<(u32, u64, Option<(u32, u64)>)> = d.share.iter().map(|(m, s)| (*m, s.count(t), s.last())).filter(|s| s.1 > 0).collect();
            let own = Sum { read, bytes: d.bytes, written, shares, last_read: d.read.last(), last_written: d.written.last() };
            if d.seen == t {
                self.judge(*pid, false, &own, &kind, &mut out);
            }
            if d.parent > 1 {
                sums.entry(d.parent).or_default().add(own);
            }
        }
        let told: Vec<i32> = out.iter().map(|p| p.pid).collect();
        let now: std::collections::HashSet<i32> = self.all.values().filter(|d| d.seen == t).map(|d| d.parent).collect();
        for (parent, s) in &sums {
            let child_told = told.iter().any(|p| self.all.get(p).map_or(false, |d| d.parent == *parent));
            if !now.contains(parent) || child_told {
                continue;
            }
            // the sum counts a file once for each child: it only tells when to look closer
            let mut near = Vec::new();
            self.judge(*parent, true, s, &kind, &mut near);
            if !near.is_empty() {
                self.judge(*parent, true, &self.different(*parent, s, t), &kind, &mut out);
            }
        }
        out
    }

    /// The sum of a parent's children with every file counted once.
    fn different(&self, parent: i32, s: &Sum, t: u64) -> Sum {
        let of = || self.all.values().filter(move |d| d.parent == parent && d.seen + WINDOW > t);
        let (read, bytes) = union(of().map(|d| &d.read), t);
        let written = union(of().map(|d| &d.written), t).0;
        let shares = s.shares.iter().map(|(m, _, f)| (*m, union(of().filter_map(|d| d.share.get(m)), t).0, *f)).collect();
        Sum { read, bytes, written, shares, last_read: s.last_read, last_written: s.last_written }
    }

    fn judge(&self, pid: i32, children: bool, d: &Sum, kind: &impl Fn(u32) -> Kind, out: &mut Vec<Passed>) {
        let mut say = |what, file| out.push(Passed { pid, children, what, file });
        if d.read >= self.limits.copy && d.written >= self.limits.copy {
            say(What::Copied(d.read, d.written), d.last_written);
        } else if d.read >= self.limits.bulk {
            say(What::Read(d.read, d.bytes), d.last_read);
        }
        for (m, n, f) in &d.shares {
            let limit = match kind(*m) {
                Kind::Network => self.limits.share,
                // the first file: such a disk is seldom there. By the process itself, not once more by its parent
                Kind::Removable if !children => 1,
                _ => continue,
            };
            if *n >= limit {
                say(What::Share(*m, *n), *f);
            }
        }
    }

    /// Private files and bytes behind a file that `pid` wrote: its own, and those of the processes that worked beside it under the same
    /// parent since `since` (a pipeline), or of the parent. `before`: the process was there when the file was closed.
    pub(crate) fn behind(&self, pid: i32, parent: i32, since: f64, before: impl Fn(i32) -> bool) -> (u64, u64) {
        let who: Vec<&Did> = self.all.iter().filter(|(p, d)| **p == pid || parent > 1 && (**p == parent || d.parent == parent) && d.seen as f64 + 1.0 >= since && before(**p))
            .map(|(_, d)| d).collect();
        let (files, bytes) = union(who.iter().map(|d| &d.read), 0);
        // of one process the bytes also hold what it read again
        (files, who.iter().map(|d| d.bytes).max().unwrap_or(0).max(bytes))
    }
}

/// The counts of one process, or the sum of several.
#[derive(Default)]
struct Sum {
    read: u64,
    bytes: u64,
    written: u64,
    shares: Vec<(u32, u64, Option<(u32, u64)>)>,
    last_read: Option<(u32, u64)>,
    last_written: Option<(u32, u64)>,
}

impl Sum {
    fn add(&mut self, o: Sum) {
        self.read += o.read;
        self.bytes = self.bytes.saturating_add(o.bytes);
        self.written += o.written;
        for s in o.shares {
            match self.shares.iter_mut().find(|m| m.0 == s.0) {
                Some(m) => m.1 += s.1,
                None => self.shares.push(s),
            }
        }
        self.last_read = self.last_read.or(o.last_read);
        self.last_written = self.last_written.or(o.last_written);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const L: Limits = Limits { bulk: 10, share: 5, copy: 4 };

    fn kind(d: u32) -> Kind {
        match d {
            2 => Kind::Network,
            3 => Kind::Removable,
            _ => Kind::Local,
        }
    }

    #[test]
    fn one_process_and_the_same_file_again() {
        let mut g = Gather::new(L);
        for _ in 0..50 {
            g.read(-7, 0, (1, 1), 10, 100); // a log read again and again
        }
        assert!(g.passed(100, kind).is_empty());
        (2..=10).for_each(|i| g.read(-7, 0, (1, i), 10, 101));
        assert_eq!(g.passed(101, kind).iter().map(|p| (p.pid, p.children, p.what)).collect::<Vec<_>>(), [(-7, false, What::Read(10, 100))]);
        assert!(g.passed(101 + WINDOW, kind).is_empty());
    }

    #[test]
    fn a_process_for_each_file() {
        let mut g = Gather::new(L);
        (0..10).for_each(|i| g.read(-20 - i, 50, (1, i as u64), 10, 100));
        assert_eq!(g.passed(100, kind).iter().map(|p| (p.pid, p.children, p.what)).collect::<Vec<_>>(), [(50, true, What::Read(10, 100))]);
        // each of them opens the same file of its own program: one file, for the limit and behind an archive
        let mut g = Gather::new(L);
        (0..50).for_each(|i| g.read(-20 - i, 50, (1, 1), 10, 100));
        (0..50).for_each(|i| g.share(-20 - i, 50, (2, 1), 100));
        assert!(g.passed(100, kind).is_empty());
        assert_eq!(g.behind(-20, 50, 99.0, |_| true), (1, 10));
        // children of init are strangers to each other
        let mut g = Gather::new(L);
        (0..10).for_each(|i| g.read(-20 - i, 0, (1, i as u64), 10, 100));
        assert!(g.passed(100, kind).is_empty());
    }

    #[test]
    fn copies_and_mounts() {
        let mut g = Gather::new(L);
        (0..4).for_each(|i| { g.read(-7, 0, (1, i), 1, 100); g.wrote(-7, 0, (1, 100 + i), 100) });
        assert_eq!(g.passed(100, kind)[0].what, What::Copied(4, 4));
        let mut g = Gather::new(L);
        (0..4).for_each(|i| g.share(-7, 9, (2, i), 100));
        assert!(g.passed(100, kind).is_empty());
        g.share(-7, 9, (2, 9), 100);
        g.share(-8, 9, (3, 9), 100);
        let mut w: Vec<_> = g.passed(100, kind).iter().map(|p| (p.pid, p.what)).collect();
        w.sort_by_key(|x| x.0);
        assert_eq!(w, [(-8, What::Share(3, 1)), (-7, What::Share(2, 5))]);
    }

    #[test]
    fn a_pipeline_and_not_what_was_before() {
        let mut g = Gather::new(L);
        g.read(-1, 50, (1, 1), 1000, 100); // grep, a while ago
        g.read(-2, 50, (1, 2), 700, 200); // tar
        g.wrote(-3, 50, (1, 9), 200); // gzip
        assert_eq!(g.behind(-3, 50, 199.0, |_| true), (1, 700));
        assert_eq!(g.behind(-3, 0, 199.0, |_| true), (0, 0));
        assert_eq!(g.behind(-2, 0, 199.0, |_| true), (1, 700));
        assert_eq!(g.behind(-3, 50, 199.0, |p| p != -2), (0, 0)); // tar began after gzip was done
        g.born(-2);
        assert_eq!(g.behind(-3, 50, 199.0, |_| true), (0, 0));
    }
}
