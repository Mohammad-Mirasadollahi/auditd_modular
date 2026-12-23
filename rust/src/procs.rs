//! The process of a thread that did something, also when it is gone: the kernel tells each new thread and child with its maker,
//! and each program that is started.

use std::collections::HashMap;
use std::time::{Duration, Instant};
use crate::process::{read_process, Proc};
use crate::tracefs::Births;
use regex::bytes::Regex;

const MAX: usize = 16384;
/// Programs that started: those that are gone are kept this long, the rest is found in /proc
const MAX_EXECS: usize = 4096;
const KEEP: Duration = Duration::from_secs(10);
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
    static R: std::sync::OnceLock<(Regex, Regex)> = std::sync::OnceLock::new();
    let (any, r) = R.get_or_init(|| {
        (Regex::new(r"(?-u): (?:task: \(|sched_process_exec: )").unwrap(), Regex::new(r"(?m-u)^ *.{0,64}?-(\d+) +(?:\( *[0-9-]+\) +)?\[\d+\] +\S+ +\d+\.\d+: (?:task: \([^)]*\) pid=(\d+) flags=0x([0-9a-f]+)|sched_process_exec: filename=(.*) pid=\d+ old_pid=\d+$)").unwrap())
    });
    // most reads have neither, and this is a fast search for two words
    if !any.is_match(data) {
        return Vec::new();
    }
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
    execs: HashMap<i32, (Vec<u8>, Option<Proc>, Instant)>,
    known: HashMap<i32, (Instant, Proc)>,
    /// so many programs, and those that are gone are looked for
    full: usize,
    reads: (Instant, u32),
    /// the kernel's table of new threads, and when it was read
    threads: Option<Births>,
    asked: Instant,
}

/// Still there, and not a zombie, which has no program any more. A kernel thread never had one.
fn runs(p: &Proc) -> bool {
    p.exe.is_empty() || std::fs::read_link(format!("/proc/{}/exe", p.pid)).is_ok()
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
        Procs { born: HashMap::new(), execs: HashMap::new(), known: HashMap::new(), full: MAX_EXECS, reads: (Instant::now(), 0), threads: None, asked: Instant::now() }
    }

    pub fn listen(&mut self, b: Births) {
        self.threads = Some(b);
    }

    /// Reads the new threads, so that the kernel's table does not fill: call it about once a second.
    pub fn tick(&mut self) {
        if self.asked.elapsed() >= Duration::from_secs(5) {
            self.ask();
        }
    }

    fn ask(&mut self) {
        self.asked = Instant::now();
        let new = self.threads.as_ref().map(|t| t.take()).unwrap_or_default();
        for (thread, maker) in new {
            self.did(Did::Born(thread, maker, true));
        }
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
                if self.execs.len() >= self.full {
                    self.execs.retain(|p, e| e.2.elapsed() < KEEP || !gone(*p));
                    // the next time when as many again have started, so that a look at all of them stays rare
                    self.full = (self.execs.len() * 2).clamp(MAX_EXECS, MAX);
                    if self.execs.len() >= MAX {
                        self.execs.clear();
                    }
                }
                if self.reads.0.elapsed() >= Duration::from_secs(1) {
                    self.reads = (Instant::now(), 0);
                }
                self.reads.1 += 1;
                let then = if self.reads.1 <= READS { read_process(pid) } else { None };
                // who asks for it next does not read it again
                match &then {
                    Some(p) => self.know(pid, p.clone()),
                    None => drop(self.known.remove(&pid)),
                }
                self.execs.insert(pid, (path, then, Instant::now()));
                Some(pid)
            }
        }
    }

    /// The program this very process started last, as it was then: None after a fork.
    pub fn started(&self, pid: i32) -> Option<&Proc> {
        self.execs.get(&pid)?.1.as_ref()
    }

    pub fn look(&mut self, tid: i32) -> Proc {
        if let Some((t, p)) = self.known.get_mut(&tid) {
            if t.elapsed() < FRESH {
                // it may have ended since: its files are then no longer under /proc/PID/root
                p.live = p.live && runs(p);
                return p.clone();
            }
        }
        let p = self.find(tid);
        self.know(tid, p.clone());
        p
    }

    fn know(&mut self, tid: i32, p: Proc) {
        if self.known.len() >= 4096 {
            self.known.retain(|_, v| v.0.elapsed() < FRESH);
        }
        self.known.insert(tid, (Instant::now(), p));
    }

    /// The number of the process that a thread belongs to: known without a look at /proc for what was born since the start.
    pub fn pid_of(&mut self, tid: i32) -> i32 {
        let pid = self.process_of(tid);
        if self.born.contains_key(&pid) { pid } else { self.look(pid).pid }
    }

    /// A process that lives, read not long ago or now.
    fn alive(&mut self, tid: i32) -> Option<Proc> {
        if let Some((_, p)) = self.known.get(&tid).filter(|k| k.0.elapsed() < FRESH) {
            return (p.live && runs(p)).then(|| p.clone());
        }
        let p = read_process(tid)?;
        self.know(tid, p.clone());
        Some(p)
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

    fn find(&mut self, tid: i32) -> Proc {
        if let Some(p) = read_process(tid) {
            return p;
        }
        // nothing is known of it: a thread of the last seconds
        if !self.born.contains_key(&tid) && self.asked.elapsed() >= Duration::from_millis(100) {
            self.ask();
        }
        // gone: its parent is the process that made it, also when that one is gone too
        let mut p = self.gone(tid);
        if let Some((maker, false)) = self.born.get(&p.pid) {
            p.ppid = self.process_of(*maker) as i64;
        }
        p
    }

    fn gone(&mut self, tid: i32) -> Proc {
        // a thread that is gone: its process
        let pid = self.process_of(tid);
        if pid != tid {
            if let Some(p) = self.alive(pid) {
                return p;
            }
        }
        // the process is gone: its program, or that of the process it was forked from
        let mut from = pid;
        for _ in 0..32 {
            if let Some((path, then, _)) = self.execs.get(&from) {
                return match then {
                    Some(p) => Proc { pid, live: false, ..p.clone() },
                    None => Proc { exe: resolved(path), ..nobody(pid) },
                };
            }
            let Some(maker) = self.born.get(&from).map(|b| b.0) else { break };
            if let Some(p) = self.alive(maker) {
                return Proc { pid, ppid: p.pid as i64, live: false, ..p };
            }
            from = maker;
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
    fn a_process_that_ended_after_it_was_read() {
        let mut c = std::process::Command::new("/bin/sleep").arg("60").spawn().unwrap();
        let pid = c.id() as i32;
        let mut p = Procs::new();
        while !read_process(pid).map_or(false, |q| q.exe.ends_with(b"sleep") || q.exe.ends_with(b"coreutils")) {
            std::thread::sleep(Duration::from_millis(5));
        }
        p.did(Did::Exec(pid, b"/bin/sleep".to_vec()));
        assert!(p.look(pid).live);
        c.kill().unwrap();
        // a zombie first (its program is gone, its number not), then nothing
        std::thread::sleep(Duration::from_millis(50));
        assert!(!p.look(pid).live);
        c.wait().unwrap();
        let q = p.look(pid);
        assert!(!q.live && !q.exe.is_empty() && q.pid == pid);
    }

    #[test]
    fn numbers_and_parents_without_a_second_look() {
        let me = std::process::id() as i32;
        let mut p = Procs::new();
        p.did(Did::Born(5_000_011, me, false));
        p.did(Did::Born(5_000_012, 5_000_011, true));
        assert_eq!((p.pid_of(5_000_012), p.pid_of(5_000_011)), (5_000_011, 5_000_011));
        assert!(p.known.is_empty());
        // a thread older than this table: /proc says whose it is
        let t = std::thread::spawn(|| (unsafe { libc::gettid() }, Procs::new().pid_of(unsafe { libc::gettid() }))).join().unwrap();
        assert!(t.0 != me && t.1 == me);
        // the parent of children that are gone is read once
        assert!(!p.look(5_000_011).live && p.known.contains_key(&me));
        p.known.get_mut(&me).unwrap().1.comm = b"kept".to_vec();
        p.did(Did::Born(5_000_013, me, false));
        assert_eq!(p.look(5_000_013).comm, b"kept");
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
