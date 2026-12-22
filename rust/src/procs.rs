//! The process of a thread that did something, also when it is gone: the kernel tells each new thread and child with its maker,
//! and each program that is started.

use std::collections::HashMap;
use std::time::{Duration, Instant};
use crate::process::{read_process, Proc};
use regex::bytes::Regex;

const MAX: usize = 16384;
/// A process is read again after this long, or when it runs another program
const FRESH: Duration = Duration::from_secs(5);
/// Reads of /proc right after an exec, at most this many a second: they name a process that lives for milliseconds
const READS: u32 = 100;
const CLONE_THREAD: u64 = 0x10000;

#[derive(Debug, PartialEq)]
pub enum Did {
    /// (new thread or process, its maker, is a thread of the maker's process)
    Born(i32, i32, bool),
    Exec(i32, Vec<u8>),
}

/// The lines of the trace_pipe. A comm can hold any character but a newline breaks a line: such a line is skipped.
pub fn parse(data: &[u8]) -> Vec<Did> {
    static R: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let r = R.get_or_init(|| {
        Regex::new(r"(?m-u)^ *.{0,64}?-(\d+) +(?:\( *[0-9-]+\) +)?\[\d+\] +\S+ +\d+\.\d+: (?:task: \([^)]*\) pid=(\d+) flags=0x([0-9a-f]+)|sched_process_exec: filename=(.*) pid=\d+ old_pid=\d+$)").unwrap()
    });
    r.captures_iter(data).filter_map(|c| {
        let s = |i: usize| c.get(i).and_then(|m| std::str::from_utf8(m.as_bytes()).ok());
        let tid = s(1)?.parse().ok()?;
        Some(match c.get(4) {
            Some(p) => Did::Exec(tid, p.as_bytes().to_vec()),
            None => Did::Born(s(2)?.parse().ok()?, tid, u64::from_str_radix(s(3)?, 16).ok()? & CLONE_THREAD != 0),
        })
    }).collect()
}

pub struct Procs {
    born: HashMap<i32, (i32, bool)>,
    /// pid -> the path it called execve with, and the process as it was then
    execs: HashMap<i32, (Vec<u8>, Option<Proc>)>,
    known: HashMap<i32, (Instant, Proc)>,
    reads: (Instant, u32),
}

fn gone(pid: i32) -> bool {
    !std::path::Path::new(&format!("/proc/{}", pid)).exists()
}

/// The file behind the path of an execve: /usr/bin/awk is a link that no package has, to a program that one has. "/proc/self/exe" of
/// a process that is gone says nothing.
fn resolved(path: &[u8]) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    if path.starts_with(b"/proc/") {
        return Vec::new();
    }
    let p = std::path::Path::new(std::ffi::OsStr::from_bytes(path));
    if !p.is_absolute() {
        return path.to_vec();
    }
    std::fs::canonicalize(p).map_or_else(|_| path.to_vec(), |c| c.as_os_str().as_bytes().to_vec())
}

impl Procs {
    pub fn new() -> Procs {
        Procs { born: HashMap::new(), execs: HashMap::new(), known: HashMap::new(), reads: (Instant::now(), 0) }
    }

    /// Some(pid): this process runs another program now.
    pub fn did(&mut self, d: Did) -> Option<i32> {
        match d {
            Did::Born(new, maker, thread) => {
                if self.born.len() >= MAX {
                    // what is gone longest cannot be told; those alive are found in /proc anyway
                    self.born.clear();
                }
                self.born.insert(new, (maker, thread));
                self.execs.remove(&new);
                self.known.remove(&new);
                None
            }
            Did::Exec(pid, path) => {
                if self.execs.len() >= MAX {
                    self.execs.retain(|p, _| !gone(*p));
                    if self.execs.len() >= MAX / 2 {
                        self.execs.clear();
                    }
                }
                if self.reads.0.elapsed() >= Duration::from_secs(1) {
                    self.reads = (Instant::now(), 0);
                }
                self.reads.1 += 1;
                let then = if self.reads.1 <= READS { read_process(pid) } else { None };
                self.known.remove(&pid);
                self.execs.insert(pid, (path, then));
                Some(pid)
            }
        }
    }

    /// The program this very process started last, as it was then: None after a fork.
    pub fn started(&self, pid: i32) -> Option<&Proc> {
        self.execs.get(&pid)?.1.as_ref()
    }

    pub fn look(&mut self, tid: i32) -> Proc {
        if let Some((t, p)) = self.known.get(&tid) {
            if t.elapsed() < FRESH {
                return p.clone();
            }
        }
        if self.known.len() >= 4096 {
            self.known.retain(|_, v| v.0.elapsed() < FRESH);
        }
        let p = self.find(tid);
        self.known.insert(tid, (Instant::now(), p.clone()));
        p
    }

    /// The process that a thread belongs to, as far as the births tell.
    fn process_of(&self, tid: i32) -> i32 {
        let mut pid = tid;
        for _ in 0..32 {
            match self.born.get(&pid) {
                Some((maker, true)) => pid = *maker,
                _ => break,
            }
        }
        pid
    }

    fn find(&self, tid: i32) -> Proc {
        if let Some(p) = read_process(tid) {
            return p;
        }
        // gone: its parent is the process that made it, also when that one is gone too
        let mut p = self.gone(tid);
        if let Some((maker, false)) = self.born.get(&p.pid) {
            p.ppid = self.process_of(*maker) as i64;
        }
        p
    }

    fn gone(&self, tid: i32) -> Proc {
        // a thread that is gone: its process
        let pid = self.process_of(tid);
        if pid != tid {
            if let Some(p) = read_process(pid) {
                return p;
            }
        }
        // the process is gone: its program, or that of the process it was forked from
        let mut from = pid;
        for _ in 0..32 {
            if let Some((path, then)) = self.execs.get(&from) {
                return match then {
                    Some(p) => Proc { pid, live: false, ..p.clone() },
                    None => Proc { exe: resolved(path), ..nobody(pid) },
                };
            }
            let Some((maker, _)) = self.born.get(&from) else { break };
            if let Some(p) = read_process(*maker) {
                return Proc { pid, ppid: p.pid as i64, live: false, ..p };
            }
            from = *maker;
        }
        // a thread of the kernel has a name and no program (NFS, tunnels)
        let mut comm = std::fs::read(format!("/proc/{}/comm", pid)).unwrap_or_default();
        while comm.last() == Some(&b'\n') {
            comm.pop();
        }
        Proc { live: !comm.is_empty(), comm, ..nobody(pid) }
    }
}

/// A process of which only the number is known.
pub fn nobody(pid: i32) -> Proc {
    Proc { pid, ppid: -1, uid: -1, auid: "unknown".into(), ses: "unknown".into(), comm: Vec::new(), exe: Vec::new(), file: None,
           cmd: Vec::new(), argv: Vec::new(), cwd: None, live: false }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines() {
        let t = b"          python3-96528   [001] ..... 11298.433792: task: (task_newtask+0x4/0x10) pid=96529 flags=0x3d0f00\n            bash-7 [000] ..... 1.5: sched_process_exec: filename=/tmp/a b pid=8 old_pid=8\n  a\nb-9 [000] ..... 1.6: task: (task_newtask+0x4/0x10) pid=10 flags=0x1200000\n";
        assert_eq!(parse(t), [Did::Born(96529, 96528, true), Did::Exec(7, b"/tmp/a b".to_vec()), Did::Born(10, 9, false)]);
    }

    #[test]
    fn a_thread_that_is_gone_belongs_to_its_process() {
        let me = std::process::id() as i32;
        let mut p = Procs::new();
        // numbers above the kernel's limit (4194304): never alive
        p.did(Did::Born(5_000_001, me, true));
        p.did(Did::Born(5_000_002, 5_000_001, true));
        assert_eq!(p.look(5_000_002).pid, me);
        assert!(p.look(5_000_002).live);
        // a child that is gone and ran no program of its own has its maker's
        p.did(Did::Born(5_000_003, me, false));
        let c = p.look(5_000_003);
        assert_eq!((c.pid, c.live, c.ppid), (5_000_003, false, me as i64));
        assert!(!c.exe.is_empty());
        // one that ran a program: that one
        p.did(Did::Born(5_000_004, me, false));
        assert_eq!(p.did(Did::Exec(5_000_004, b"/tmp/x".to_vec())), Some(5_000_004));
        assert_eq!(p.look(5_000_004).exe, b"/tmp/x");
        assert!(p.look(5_000_009).exe.is_empty());
        assert_eq!((resolved(b"/proc/self/exe"), resolved(b"./x"), resolved(b"/proc/../etc/../tmp/no such")), (vec![], b"./x".to_vec(), vec![]));
        assert_eq!(resolved(b"/dev/fd/../stdin/no such"), b"/dev/fd/../stdin/no such");
    }
}
