//! The process of a thread that did something, also when it is gone: the kernel tells each new thread and child with its maker,
//! and each program that is started (starts.rs).

use std::collections::{HashMap, HashSet};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::time::{Duration, Instant};
use crate::cmdline::Line;
use crate::environ;
use crate::identity::in_system;
use crate::interpreter::is_interpreter;
use crate::process::{self, is_file, read_process, At, Proc};
use crate::program::base;
use crate::starts::{now, Began, Did, Id};

const MAX: usize = 16384;
/// Programs that started: when there are so many, those are thrown out that have been gone this long, for the rest is found in /proc. What one
/// did last may be asked for a while after its end, and starting many programs must not be a way to hide it
const MAX_EXECS: usize = 1024;
const KEEP: Duration = Duration::from_secs(60);
/// The process of a thread stays the same as long as the thread lives, and its end is not told
const OLDER: Duration = Duration::from_secs(60);
/// A process is read again after this long, or when it runs another program
const FRESH: Duration = Duration::from_secs(5);
const MAX_KNOWN: usize = 256;
/// The programs that are remembered take no more bytes than this (16384 with ordinary names and arguments take less), and the processes that were
/// read no more than that: a name can have 4096
const MAX_BYTES: usize = 12 << 20;
const MAX_KNOWN_BYTES: usize = 4 << 20;
/// When the kernel tells only the path of a program: reads of /proc right after its start, at most this many a second
const READS: u32 = 100;

/// The program a process runs now.
struct Run {
    now: Box<Began>,
    /// what /proc said right after the start, when the kernel told only the path
    then: Option<Box<Proc>>,
    /// the program before it in the same process
    before: Option<Box<Began>>,
    /// when the process was first found gone
    gone: Option<Instant>,
}

/// What is known of the program that a process had at some time.
enum Had<'a> {
    Started(&'a Began),
    /// that of this process, which is older than the table and has started none since
    Older(i32),
    Unknown,
}

pub struct Procs {
    /// thread -> (its maker, it is a thread of the maker's process, when it was made)
    born: HashMap<i32, (i32, bool, u64)>,
    execs: HashMap<i32, Run>,
    known: HashMap<i32, (Instant, Proc)>,
    /// threads older than this table -> their process
    older: HashMap<i32, (Instant, i32)>,
    /// so many programs, and those that are gone are looked for; so many processes, and those read too long ago are
    full: usize,
    full_known: usize,
    /// the bytes of all that came in since the last look at them, and of those that were left then
    bytes: usize,
    known_bytes: usize,
    reads: (Instant, u32),
    /// how a process is read from /proc
    ask: fn(i32) -> Option<Proc>,
    /// how the file of a program is found on the host, by the path that it was started by
    find: Find,
    only_interpreters: bool,
    /// the kernel lost events, and what is known was not compared with /proc since; when that may be done again
    unsure: bool,
    compare_at: Instant,
    /// when that was heard the last time (starts::now())
    lost: u64,
}

/// Still there, and not a zombie, which has no program any more. A kernel thread never had one.
fn runs(p: &Proc) -> bool {
    p.exe.is_empty() || std::fs::read_link(format!("/proc/{}/exe", p.pid)).is_ok()
}

fn alive() -> HashSet<i32> {
    std::fs::read_dir("/proc").map(|d| d.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect()).unwrap_or_default()
}

/// Names a file only for the process itself.
fn private(path: &[u8]) -> bool {
    path.starts_with(b"/proc/") || path.starts_with(b"/dev/fd/")
}

/// The file behind the path of an execve, when the kernel tells no more than that: /usr/bin/awk is a link that no package has, to a program that
/// one has. A link that a user made may lead somewhere else by now: it stays. "/proc/self/exe" of a process that is gone says nothing.
fn resolved(path: &[u8]) -> Vec<u8> {
    if path.starts_with(b"/proc/") {
        return Vec::new();
    }
    std::str::from_utf8(path).ok().filter(|p| in_system(p)).and_then(|p| std::fs::canonicalize(p).ok()).map_or_else(|| path.to_vec(), |c| c.as_os_str().as_bytes().to_vec())
}

/// A path, and device and inode of the file there
type File = (Vec<u8>, (u64, u64));
/// Finds the file that a program was started by, as path_of() does
pub type Find = fn(&[u8], Option<&[u8]>, Id) -> Option<File>;

/// The path of the file that the kernel ran for `path`, called in the directory `cwd`: its links resolved. None: another file is there now,
/// or none (deleted, or the path is one of a container).
pub fn path_of(path: &[u8], cwd: Option<&[u8]>, id: Id) -> Option<File> {
    let full = if path.starts_with(b"/") { path.to_vec() } else { [cwd?, b"/", path].concat() };
    let is = |p: std::path::PathBuf, at: &std::path::Path| Some((p.as_os_str().as_bytes().to_vec(), is_file(at, id)?));
    if let Some(f) = std::fs::canonicalize(std::ffi::OsStr::from_bytes(&full)).ok().and_then(|c| is(c.clone(), &c)) {
        return Some(f);
    }
    // a service can have a /tmp of its own (PrivateTmp= of systemd.exec(5)): the one of the host. O_PATH opens nothing
    let host = [b"/proc/1/root", &full[..]].concat();
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH).open(std::ffi::OsStr::from_bytes(&host)).ok()?;
    let at = std::path::PathBuf::from(format!("/proc/self/fd/{}", f.as_raw_fd()));
    is(std::fs::read_link(&at).ok()?, &at)
}

/// The path of the directory of a process, when the kernel calls it `id`.
pub fn cwd_of(pid: i32, id: Id) -> Option<Vec<u8>> {
    // the number and the name of the same one: the process can go to another directory in between. O_PATH opens nothing
    let dir = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_CLOEXEC).open(format!("/proc/{}/cwd", pid)).ok()?;
    let p = format!("/proc/thread-self/fd/{}", dir.as_raw_fd());
    is_file(&p, id)?;
    Some(std::fs::read_link(p).ok()?.as_os_str().as_bytes().to_vec())
}

impl Run {
    fn weight(&self) -> usize {
        self.now.weight() + self.then.as_ref().map_or(0, |p| p.weight()) + self.before.as_ref().map_or(0, |b| b.weight())
    }
}

impl Began {
    /// The bytes that it takes in the memory, about.
    fn weight(&self) -> usize {
        std::mem::size_of::<Began>() + self.path.capacity() + self.then.as_ref().map_or(0, |t| t.args.capacity() + t.comm.capacity() + t.name.capacity() + t.dir.capacity())
    }

    /// The command line. One that is not known to its end has "..." there, so that it is no other file's name.
    pub fn line(&self) -> Option<Line> {
        self.then.as_ref().map(|t| Line::told(&t.args, t.cut))
    }

    /// The command line that a process was started with, when the one it shows now is another: any program can overwrite it.
    fn first_line(&self, now: &Line) -> Option<Line> {
        let t = self.then.as_ref().filter(|t| !t.args.is_empty())?;
        let first = Line::told(&t.args, t.cut);
        let same = if t.cut { now.starts_with(&t.args) } else { *now == first };
        (!same).then_some(first)
    }

    /// Its directory, when the process, with its next program, or its parent is still in the same one.
    fn cwd(&self) -> Option<Vec<u8>> {
        let t = self.then.as_ref()?;
        if !t.dir.is_empty() {
            return Some(t.dir.clone());
        }
        // (0, 0): not known
        if t.cwd == t.root && t.root != (0, 0) {
            return Some(b"/".to_vec());
        }
        [self.pid, t.ppid].into_iter().find_map(|pid| cwd_of(pid, t.cwd))
    }

    /// The process as it was then, for one that is gone. `same`: another path by which this file was run.
    fn process(&self, find: Find, same: impl FnOnce(Id) -> Option<File>) -> Proc {
        let Some(t) = &self.then else { return Proc { exe: resolved(&self.path), ..nobody(self.pid) } };
        let cwd = self.cwd();
        let line = self.line();
        // "/proc/self/exe" stays without a better name: the program of a package has one, and most give their own as the first argument
        let called = || line.as_ref().map(|l| l.first().into_owned()).unwrap_or_default();
        let found = if private(&self.path) { same(t.file).or_else(|| find(called().as_bytes(), cwd.as_deref(), t.file)) } else { find(&self.path, cwd.as_deref(), t.file) };
        let as_told = (libc::makedev(t.file.0 >> 20, t.file.0 & 0xfffff), t.file.1);
        let (exe, file, at) = match found {
            Some((p, f)) => (p, f, At::Exe),
            // as the kernel calls a file that was only in memory (memfd_create(2))
            None if t.name.starts_with(b"memfd:") => ([b"/", &t.name[..], b" (deleted)"].concat(), as_told, At::Elsewhere),
            // the file that ran is not at that path: it was deleted, a link was changed since, or the process had a mount of its own there. What is
            // there now did not run, and its name must not stand for this one
            None if private(&self.path) || process::kernel_id("/") == Some(t.root) => (self.path.clone(), as_told, At::Elsewhere),
            None => (self.path.clone(), as_told, At::Container),
        };
        let id = |n: u32| if n == u32::MAX { "unset".to_string() } else { n.to_string() };
        // its environment is gone with it. What it was called by is known from the start
        let bare = std::str::from_utf8(&exe).is_ok_and(|e| is_interpreter(base(e))) && !private(&self.path) && line.as_ref().is_some_and(|l| !l.first().contains('/'));
        let env = if bare { environ::called(&self.path) } else { Vec::new() };
        Proc { pid: self.pid, ppid: t.ppid as i64, uid: t.uid as i64, auid: id(t.auid), ses: id(t.ses), comm: t.comm.clone(), exe, file: Some(file), at, line, first: None, cwd, env, live: false }
    }
}

impl Procs {
    pub fn new() -> Procs {
        Procs { born: HashMap::new(), execs: HashMap::new(), known: HashMap::new(), older: HashMap::new(), full: MAX_EXECS, full_known: MAX_KNOWN, bytes: 0, known_bytes: 0, reads: (Instant::now(), 0), ask: read_process, find: path_of, only_interpreters: false, unsure: false, compare_at: Instant::now(), lost: 0 }
    }

    /// When the kernel tells only the path of a program (before 6.5), only an interpreter is read right after its start: its arguments
    /// name the script. Of any other program the path has to do.
    pub fn of_interpreters() -> Procs {
        Procs { only_interpreters: true, ..Procs::new() }
    }

    /// Processes are read by this instead of read_process(), which can wait for ever: the kernel takes the memory lock of a process for its command line,
    /// and a thread that maps a file holds that lock until the file system has answered. And their files are found by `find` instead of path_of(): of a
    /// container the path is one that it has chosen, and what the host has there can be a file system that does not answer.
    pub fn asking(self, ask: fn(i32) -> Option<Proc>, find: Find) -> Procs {
        Procs { ask, find, ..self }
    }

    /// What the kernel told, in any order: a birth that is heard of after the program that the new process started does not undo it.
    pub fn did(&mut self, d: Did) {
        if self.unsure && !matches!(d, Did::Lost) {
            self.compare();
        }
        match d {
            Did::Born { at, new, maker, thread } => {
                if self.born.len() >= MAX {
                    // threads that are gone long cannot be told; those alive are found in /proc anyway
                    let living = alive();
                    self.born.retain(|p, b| b.2 + KEEP.as_nanos() as u64 > at || living.contains(p));
                    // so many in so short a time: room for more than the next few, so that this look stays rare
                    if self.born.len() > MAX / 2 {
                        self.born.retain(|p, _| living.contains(p));
                    }
                    if self.born.len() > MAX / 16 * 15 {
                        self.born.clear();
                    }
                }
                self.born.insert(new, (maker, thread, at));
                match self.execs.get_mut(&new) {
                    Some(r) if r.now.at < at => drop(self.execs.remove(&new)),
                    Some(r) if r.before.as_ref().map_or(false, |b| b.at < at) => r.before = None,
                    _ => {}
                }
                self.known.remove(&new);
                self.older.remove(&new);
            }
            Did::Exec(now) => {
                self.bytes += now.weight();
                if self.execs.len() >= self.full || self.bytes >= MAX_BYTES {
                    self.prune();
                }
                let pid = now.pid;
                if self.born.get(&pid).map_or(false, |b| b.2 > now.at) {
                    // told late, by another processor than the birth: of the process that had this number before
                    return;
                }
                if let Some(r) = self.execs.get_mut(&pid).filter(|r| r.now.at > now.at) {
                    // ... or than the program that came after this one
                    if r.before.as_ref().map_or(true, |b| b.at < now.at) {
                        r.before = Some(now);
                    }
                    return;
                }
                self.known.remove(&pid);
                let wanted = || !self.only_interpreters || std::str::from_utf8(&now.path).map_or(false, |p| is_interpreter(base(p)));
                let then = if now.then.is_none() && wanted() { self.read(pid).map(Box::new) } else { None };
                let before = self.execs.remove(&pid).map(|r| r.now).filter(|b| b.at < now.at);
                self.execs.insert(pid, Run { now, then, before, gone: None });
            }
            Did::Lost => {
                self.known.clear();
                self.known_bytes = 0;
                self.unsure = true;
                self.lost = now();
                self.compare();
            }
        }
    }

    /// What is known of a process that lives stays only while it runs that program: when the kernel did not tell of the next one, it would be taken
    /// for one that goes on with the program of its maker, or with the one before. This takes a twentieth of the time at most: a flood goes on losing
    /// events, and with very many processes each look is long.
    fn compare(&mut self) {
        let begin = Instant::now();
        if begin < self.compare_at {
            return;
        }
        self.unsure = false;
        for pid in alive() {
            // a thread of the kernel or a zombie has none
            let Some(now) = process::command_at(pid) else { continue };
            let right = match self.had(pid, u64::MAX) {
                Had::Started(b) => b.then.as_ref().map_or_else(|| self.still(pid, b), |t| t.from == now),
                Had::Older(p) => p == pid || process::command_at(p) == Some(now),
                Had::Unknown => false,
            };
            if !right {
                self.execs.remove(&pid);
                self.born.remove(&pid);
            }
        }
        self.compare_at = Instant::now() + begin.elapsed() * 19;
    }

    /// Those from whom a process may have its program: who made it, who made that one ... up to one that started a program.
    fn makers(&self, pid: i32) -> Vec<i32> {
        let mut out = Vec::new();
        let mut from = pid;
        while let Some((maker, _, _)) = self.born.get(&from).filter(|_| out.len() < 32) {
            from = self.process_of(*maker);
            out.push(from);
            if self.execs.contains_key(&from) {
                break;
            }
        }
        out
    }

    fn prune(&mut self) {
        self.keep(alive())
    }

    /// Throws out what is not needed any more. `needed`: the processes that live.
    fn keep(&mut self, mut needed: HashSet<i32>) {
        // a child that runs no program of its own has that of its maker, also when the maker is gone
        let makers: Vec<i32> = needed.iter().filter(|p| !self.execs.contains_key(p)).flat_map(|p| self.makers(*p)).collect();
        needed.extend(makers);
        let had: Vec<i32> = self.execs.keys().copied().collect();
        // when one ended is not known, only that it is gone now
        let now = Instant::now();
        self.execs.retain(|p, r| {
            let there = needed.contains(p);
            r.gone = if there { None } else { r.gone.or(Some(now)) };
            r.gone.map_or(true, |g| now.duration_since(g) < KEEP)
        });
        let live = |e: &HashMap<i32, Run>| e.values().filter(|r| r.gone.is_none()).map(|r| r.weight()).sum::<usize>();
        self.bytes = live(&self.execs);
        // very many that live: /proc has them. First those with long names
        for most in [1024, 0] {
            if self.bytes >= MAX_BYTES / 4 * 3 {
                self.execs.retain(|_, r| r.gone.is_some() || r.weight() <= most);
                self.bytes = live(&self.execs);
            }
        }
        // of those that are gone the ones that started last, as many as leave room for the next: this look has to stay rare
        let mut gone: Vec<(u64, i32, usize)> = self.execs.iter().filter(|(_, r)| r.gone.is_some()).map(|(p, r)| (r.now.at, *p, r.weight())).collect();
        gone.sort_unstable();
        let mut left = (MAX_BYTES / 6 * 5 - self.bytes).min(MAX_BYTES / 3);
        for (_, pid, n) in gone.into_iter().rev() {
            if n > left {
                left = 0;
                self.execs.remove(&pid);
            } else {
                left -= n;
                self.bytes += n;
            }
        }
        // whose program is forgotten is not one that ran none of its own: with its birth it would have that of its maker
        for p in had {
            if !self.execs.contains_key(&p) {
                self.born.remove(&p);
            }
        }
        // the next time when as many again have started, so that a look at all of them stays rare
        self.full = (self.execs.len() * 2).max(MAX_EXECS).min(MAX.max(self.execs.len() + MAX / 4));
    }

    /// A process whose program has just started. Who asks for it next does not read it again.
    fn read(&mut self, pid: i32) -> Option<Proc> {
        if self.reads.0.elapsed() >= Duration::from_secs(1) {
            self.reads = (Instant::now(), 0);
        }
        self.reads.1 += 1;
        let p = if self.reads.1 <= READS { (self.ask)(pid) } else { None }?;
        self.know(pid, p.clone());
        Some(p)
    }

    /// What /proc said right after a start of which the kernel told only the path.
    fn read_then(&self, b: &Began) -> Option<&Proc> {
        self.execs.get(&b.pid).filter(|r| r.now.at == b.at)?.then.as_deref()
    }

    /// The program that this very process started last. None: it only was made (fork), or it is older than this table.
    pub fn started(&self, pid: i32) -> Option<&Began> {
        self.execs.get(&pid).map(|r| &*r.now)
    }

    /// Who made a process that is gone, and when; when its birth was not told, the parent it had at the start of its program. None: not known. With a
    /// loss of events since then another process can have had the same number.
    pub fn maker(&self, pid: i32) -> Option<(i32, u64)> {
        let born = self.born.get(&pid).filter(|b| !b.1).map(|b| (self.process_of(b.0), b.2));
        born.or_else(|| self.started(pid).and_then(|b| Some((b.then.as_ref()?.ppid, b.at)))).filter(|m| m.1 > self.lost)
    }

    /// The last two programs that a process started itself, the last one first.
    pub fn last_two(&self, pid: i32) -> impl Iterator<Item = &Began> {
        self.execs.get(&pid).into_iter().flat_map(|r| [Some(&*r.now), r.before.as_deref()]).flatten()
    }

    /// The process as it was when it started the program before that one. None: there was none, or it was made (fork) in between.
    pub fn before(&self, pid: i32) -> Option<Proc> {
        self.execs.get(&pid)?.before.as_ref().map(|b| self.then(b))
    }

    /// The process as it was when it started a program.
    pub fn then(&self, b: &Began) -> Proc {
        if let Some(p) = self.read_then(b) {
            return Proc { live: false, ..p.clone() };
        }
        b.process(self.find, |id| self.execs.values().flat_map(|r| r.before.as_deref().into_iter().chain([&*r.now]))
            .filter(|o| o.then.as_ref().map_or(false, |t| t.file == id) && o.path.starts_with(b"/") && !private(&o.path)).take(16)
            .find_map(|o| (self.find)(&o.path, None, id)))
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
        self.known_bytes += p.weight();
        if self.known.len() >= self.full_known || self.known_bytes >= MAX_KNOWN_BYTES {
            self.known.retain(|_, v| v.0.elapsed() < FRESH);
            self.known_bytes = self.known.values().map(|v| v.1.weight()).sum::<usize>() + p.weight();
            if self.known_bytes >= MAX_KNOWN_BYTES / 2 {
                self.known.clear();
                self.known_bytes = p.weight();
            }
            self.full_known = (self.known.len() * 2).max(MAX_KNOWN);
        }
        self.known.insert(tid, (Instant::now(), p));
    }

    /// The number of the process that a thread belongs to: known without a look at /proc for what was born since the start.
    pub fn pid_of(&mut self, tid: i32) -> i32 {
        let first = self.process_of(tid);
        if self.born.contains_key(&first) {
            return first;
        }
        if let Some(p) = self.older.get(&first).filter(|o| o.0.elapsed() < OLDER) {
            return p.1;
        }
        let pid = process::process_of(first).unwrap_or(first);
        if self.older.len() >= MAX {
            self.older.clear();
        }
        self.older.insert(first, (Instant::now(), pid));
        pid
    }

    /// A process that lives, read not long ago or now.
    fn alive(&mut self, tid: i32) -> Option<Proc> {
        if let Some((_, p)) = self.known.get(&tid).filter(|k| k.0.elapsed() < FRESH) {
            return (p.live && runs(p)).then(|| p.clone());
        }
        let p = (self.ask)(tid)?;
        self.know(tid, p.clone());
        Some(p)
    }

    /// The process that a thread belongs to, as far as the births tell.
    fn process_of(&self, tid: i32) -> i32 {
        let mut pid = tid;
        for _ in 0..32 {
            match self.born.get(&pid) {
                Some((maker, true, _)) => pid = *maker,
                _ => break,
            }
        }
        pid
    }

    fn find(&mut self, tid: i32) -> Proc {
        if let Some(mut p) = (self.ask)(tid) {
            if let (Had::Started(b), Some(l)) = (self.had(p.pid, u64::MAX), &p.line) {
                p.first = match (&b.then, self.read_then(b)) {
                    (Some(t), _) if p.file.map_or(false, |f| f.1 == t.file.1) => b.first_line(l),
                    (None, Some(t)) if t.file == p.file => t.line.clone().filter(|f| !f.is_empty() && f != l && !(f.is_cut() && f.looks_like(l))),
                    _ => None,
                };
            }
            // called by a name that nobody can resolve once it is gone: from now on by that of its file
            if let Some(r) = self.execs.get_mut(&p.pid).filter(|r| !r.now.path.starts_with(b"/") || private(&r.now.path)) {
                if r.now.then.as_ref().map_or(false, |t| (self.find)(&p.exe, None, t.file).is_some()) {
                    self.bytes += p.exe.len();
                    r.now.path = p.exe.clone();
                }
            }
            return p;
        }
        // gone: its parent is the process that made it, also when that one is gone too
        let mut p = self.gone(tid);
        if let Some((maker, false, _)) = self.born.get(&p.pid) {
            p.ppid = self.process_of(*maker) as i64;
        }
        p
    }

    /// The program that a process had at that time.
    fn had(&self, pid: i32, at: u64) -> Had<'_> {
        let (mut from, mut when) = (pid, at);
        for _ in 0..32 {
            if let Some(r) = self.execs.get(&from) {
                if let Some(b) = [Some(&*r.now), r.before.as_deref()].into_iter().flatten().find(|b| b.at <= when) {
                    return Had::Started(b);
                }
                // only the last two are known
                if r.before.is_some() {
                    return Had::Unknown;
                }
            }
            match self.born.get(&from) {
                // that of its maker
                Some((maker, _, t)) if *t <= when => (from, when) = (self.process_of(*maker), *t),
                _ if self.execs.contains_key(&from) => return Had::Unknown,
                _ => return Had::Older(from),
            }
        }
        Had::Unknown
    }

    /// The kernel told only the path of the program: whether this process, the same or a child that was only made, runs it now.
    fn still(&self, pid: i32, b: &Began) -> bool {
        let exe = format!("/proc/{}/exe", pid);
        if let Some(p) = self.read_then(b) {
            return p.file.is_some() && p.file == process::id_of(&exe);
        }
        let Ok(now) = std::fs::read_link(&exe) else { return false };
        // "/proc/self/exe" is the same file as before
        if private(&b.path) || now.as_os_str().as_bytes() == &resolved(&b.path)[..] {
            return true;
        }
        // called by a relative name or by a link, or in a container: what it finds there itself. Of a script the kernel tells the script, and
        // gives it to the interpreter as an argument (execve(2))
        let from = if b.path.starts_with(b"/") { "root" } else { "cwd" };
        let file = [format!("/proc/{}/{}/", pid, from).as_bytes(), &b.path[..]].concat();
        process::id_of(std::ffi::OsStr::from_bytes(&file)).map_or(false, |f| Some(f) == process::id_of(&exe))
            || (self.ask)(pid).and_then(|p| p.line).map_or(false, |l| l.args().skip(1).take(8).any(|a| a == &b.path[..]))
    }

    /// The process as it was at a time that the kernel told. What /proc says of it now may be a program that it started after that, and of
    /// which nothing was heard yet.
    pub fn at(&mut self, tid: i32, at: u64) -> Proc {
        let pid = self.pid_of(tid);
        let now = process::command_at(pid);
        let maker = self.born.get(&pid).map(|b| self.process_of(b.0));
        // two programs of one process can have their arguments at the same place: without address randomization (personality(2)) they have
        let last = self.started(pid).map_or(true, |s| s.at <= at);
        let (then, same) = match self.had(pid, at) {
            Had::Started(b) => {
                let same = last && match &b.then {
                    Some(t) => now == Some(t.from),
                    None => now.is_some() && self.still(pid, b),
                };
                // to find the names of one that is gone takes as long as to read it from /proc
                ((!same).then(|| self.then(b)), same)
            }
            Had::Older(p) if p == pid => (None, true),
            Had::Older(p) => match process::command_at(p) {
                Some(c) if now != Some(c) || self.started(pid).is_some() => (self.alive(p), false),
                // the same, or nobody can say more: its maker is gone
                _ => (None, now.is_some() && self.started(pid).is_none()),
            },
            Had::Unknown => (None, false),
        };
        if same {
            return self.look(tid);
        }
        let ids = then.or_else(|| {
            let b = self.started(pid)?;
            Some(Proc { comm: Vec::new(), exe: Vec::new(), file: None, line: None, first: None, ..self.then(b) })
        });
        let p = ids.unwrap_or_else(|| nobody(pid));
        Proc { ppid: maker.filter(|_| p.pid != pid || p.ppid < 0).map_or(p.ppid, |m| m as i64), pid, live: false, ..p }
    }

    /// What a process ran at a time before the program it runs now.
    fn earlier(&self, pid: i32, at: u64) -> Option<Proc> {
        let r = self.execs.get(&pid).filter(|r| r.now.at > at)?;
        Some(self.then(r.before.as_deref().unwrap_or(&r.now)))
    }

    fn gone(&mut self, tid: i32) -> Proc {
        // a thread that is gone: its process
        let pid = self.process_of(tid);
        if pid != tid {
            if let Some(p) = self.alive(pid) {
                return p;
            }
        }
        if let Some(b) = self.started(pid) {
            return self.then(b);
        }
        // it ran no program of its own: that of the process it was made by
        let mut from = pid;
        for _ in 0..32 {
            let Some((maker, _, at)) = self.born.get(&from).copied() else { break };
            let maker = self.process_of(maker);
            let p = self.earlier(maker, at).or_else(|| self.alive(maker)).or_else(|| self.started(maker).map(|b| self.then(b)));
            if let Some(p) = p {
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
    Proc { pid, ppid: -1, uid: -1, auid: "unknown".into(), ses: "unknown".into(), comm: Vec::new(), exe: Vec::new(), file: None, at: At::Exe,
           line: None, first: None, cwd: None, env: Vec::new(), live: false }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package::Packages;
    use crate::process::{id_of, kernel_dev};
    use crate::starts::Then;
    use crate::whose::{whose, Whose};

    fn born(at: u64, new: i32, maker: i32, thread: bool) -> Did {
        Did::Born { at, new, maker, thread }
    }

    /// A kernel that tells only the path.
    fn path(at: u64, pid: i32, path: &str) -> Did {
        Did::Exec(Box::new(Began { at, pid, path: path.into(), then: None }))
    }

    /// The file at `file` was run as `path` with these arguments, in the directory of this process.
    fn ran(at: u64, pid: i32, path: &str, file: &str, args: &str) -> Box<Began> {
        let id = |p: &str| id_of(p).map_or((1, 1), |i| (kernel_dev(i.0), i.1));
        Box::new(Began { at, pid, path: path.into(), then: Some(Then { ppid: std::process::id() as i32, uid: 1000, auid: u32::MAX, ses: 7, comm: b"x".to_vec(), file: id(file), root: id("/"), cwd: id("."),
                                                              from: at, args: args.into(), cut: false, name: b"x".to_vec(), dir: Vec::new() }) })
    }

    /// The environment is read from a process that lives; of one that is gone the start tells by what name it was called.
    #[test]
    fn code_beside_a_script_of_a_package() {
        let mut packages = Packages::new();
        let real = |p: &str| std::fs::canonicalize(p).ok().and_then(|p| p.into_os_string().into_string().ok()).filter(|p| std::path::Path::new(p).is_file());
        let (Some(python), Some(script)) = (real("/usr/bin/python3"), ["/usr/bin/lsb_release", "/usr/bin/pydoc3", "/usr/bin/py3compile"].iter().find_map(|s| real(s))) else { return };
        if [&python, &script].iter().any(|f| packages.has(f) != Some(true)) {
            eprintln!("not tested: no package has {} or {} here", python, script);
            return;
        }
        let d = std::env::temp_dir().join(format!("amod-beside-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        // it runs before the script
        std::fs::write(d.join("sitecustomize.py"), "import time\ntime.sleep(60)\n").unwrap();
        std::fs::write(d.join("pyvenv.cfg"), "home = /usr/bin\n").unwrap();
        std::fs::create_dir_all(d.join("bin")).unwrap();
        std::os::unix::fs::symlink(&python, d.join("bin/python3")).unwrap();
        let mut c = std::process::Command::new(&python).arg(&script).env("PYTHONPATH", &d).stdout(std::process::Stdio::null()).spawn().unwrap();
        let pid = c.id() as i32;
        while !read_process(pid).map_or(false, |q| q.exe == python.as_bytes() && !q.cmd().is_empty()) {
            std::thread::sleep(Duration::from_millis(5));
        }
        let p = Procs::new().look(pid);
        let w = whose(&p, &mut packages, &[], &[]);
        c.kill().unwrap();
        c.wait().unwrap();
        assert_eq!((p.ran(&python).beside, w), (vec![d.to_str().unwrap().to_string()], Whose::Foreign), "{:?}", p);
        assert_eq!(whose(&Proc { env: Vec::new(), ..p }, &mut packages, &[], &[]), Whose::Packaged);
        // gone: `python3`, found in the directory of a virtual environment
        let venv = d.join("bin/python3").to_str().unwrap().to_string();
        for (path, first, whose_is) in [(&venv, "python3", Whose::Foreign), (&venv, &venv[..], Whose::Foreign), (&python, "python3", Whose::Packaged), (&python, "/usr/bin/python3", Whose::Packaged)] {
            let mut p = Procs::new();
            p.did(Did::Exec(ran(1, i32::MAX, path, &python, &format!("{}\0{}\0", first, script))));
            let p = p.at(i32::MAX, 2);
            assert_eq!((whose(&p, &mut packages, &[], &[]), p.exe == python.as_bytes()), (whose_is, true), "{} {}", path, first);
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn two_programs_with_their_arguments_at_the_same_place() {
        let mut c = std::process::Command::new("/bin/sleep").arg("60").spawn().unwrap();
        let pid = c.id() as i32;
        while !read_process(pid).map_or(false, |q| q.exe.ends_with(b"sleep") || q.exe.ends_with(b"coreutils")) {
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut p = Procs::new();
        let mut start = |at, path: &str| {
            let mut b = ran(at, pid, path, "/no such", "x\0");
            b.then.as_mut().unwrap().from = process::command_at(pid).unwrap();
            p.did(Did::Exec(b));
            [5, 15].map(|at| (p.at(pid, at).exe.ends_with(b"scan"), p.at(pid, at).live))
        };
        let one = start(1, "/tmp/scan");
        let two = start(10, "/bin/sleep");
        c.kill().unwrap();
        c.wait().unwrap();
        // while nothing was told of the second it is the one that is there
        assert_eq!((one[0].1, two), (true, [(true, false), (false, true)]));
    }

    #[test]
    fn very_many_that_live() {
        let long = "x".repeat(400);
        for n in [9_000, 14_000, 20_000] {
            let mut p = Procs::new();
            // the first hundred have just ended
            let living: HashSet<i32> = (101..=n).collect();
            for pid in 1..=n {
                let now = ran(pid as u64, pid, "/usr/bin/x", "/no such", &long);
                p.execs.insert(pid, Run { now, then: None, before: None, gone: None });
            }
            // those that end between two looks are asked for as well
            (0..2).for_each(|_| p.keep(living.clone()));
            let (gone, live) = ((1..=100).filter(|i| p.execs.contains_key(i)).count(), p.execs.len() - 100);
            assert_eq!((gone, live), (100, if n == 20_000 { 0 } else { n as usize - 100 }), "{} of {}", p.execs.len(), n);
            assert_eq!(p.bytes, p.execs.values().map(|r| r.weight()).sum::<usize>());
            // room for more than the next few
            let (mut looks, mut bytes) = (0, p.bytes);
            for at in n..n + 5_000 {
                p.did(Did::Exec(ran(at as u64, 1_000_000 + at, "/usr/bin/x", "/no such", &long)));
                looks += (p.bytes < bytes) as usize;
                bytes = p.bytes;
            }
            assert!(looks <= 3 && bytes < MAX_BYTES, "{} looks, {} bytes", looks, bytes);
        }
        // the births
        let mut p = Procs::new();
        let me = std::process::id() as i32;
        (0..MAX as i32 + 10).for_each(|i| p.did(born(i as u64, 5_000_000 + i, me, false)));
        assert!(p.born.len() <= MAX / 16 * 15 + 10, "{}", p.born.len());
    }

    #[test]
    fn a_process_that_ended_after_it_was_read() {
        let mut c = std::process::Command::new("/bin/sleep").arg("60").spawn().unwrap();
        let pid = c.id() as i32;
        let mut p = Procs::new();
        while !read_process(pid).map_or(false, |q| q.exe.ends_with(b"sleep") || q.exe.ends_with(b"coreutils")) {
            std::thread::sleep(Duration::from_millis(5));
        }
        p.did(path(1, pid, "/bin/sleep"));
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
        p.did(born(1, 5_000_011, me, false));
        p.did(born(2, 5_000_012, 5_000_011, true));
        assert_eq!((p.pid_of(5_000_012), p.pid_of(5_000_011)), (5_000_011, 5_000_011));
        assert!(p.known.is_empty());
        // a thread older than this table: /proc says whose it is
        let t = std::thread::spawn(|| (unsafe { libc::gettid() }, Procs::new().pid_of(unsafe { libc::gettid() }))).join().unwrap();
        assert!(t.0 != me && t.1 == me);
        // the parent of children that are gone is read once
        assert!(!p.look(5_000_011).live && p.known.contains_key(&me));
        p.known.get_mut(&me).unwrap().1.comm = b"kept".to_vec();
        p.did(born(3, 5_000_013, me, false));
        assert_eq!(p.look(5_000_013).comm, b"kept");
    }

    #[test]
    fn a_thread_that_is_gone_belongs_to_its_process() {
        let me = std::process::id() as i32;
        let mut p = Procs::new();
        // numbers above the kernel's limit (4194304): never alive
        p.did(born(1, 5_000_001, me, true));
        p.did(born(2, 5_000_002, 5_000_001, true));
        assert_eq!(p.look(5_000_002).pid, me);
        assert!(p.look(5_000_002).live);
        // a child that is gone and ran no program of its own has its maker's
        p.did(born(3, 5_000_003, me, false));
        let c = p.look(5_000_003);
        assert_eq!((c.pid, c.live, c.ppid), (5_000_003, false, me as i64));
        assert!(!c.exe.is_empty());
        // one that ran a program: that one
        p.did(born(4, 5_000_004, me, false));
        p.did(path(5, 5_000_004, "/tmp/x"));
        assert_eq!(p.look(5_000_004).exe, b"/tmp/x");
        assert!(p.look(5_000_009).exe.is_empty());
        assert_eq!((resolved(b"/proc/self/exe"), resolved(b"./x"), resolved(b"/proc/../etc/../tmp/no such")), (vec![], b"./x".to_vec(), vec![]));
        assert_eq!((resolved(b"/bin/sh"), resolved(b"/bin/no such")), (std::fs::canonicalize("/bin/sh").unwrap().as_os_str().as_bytes().to_vec(), b"/bin/no such".to_vec()));
        // links that a user can change stay as they are
        for path in [&b"/dev/fd/../stdin/no such"[..], b"/dev/stdin", b"/usr/lib/../../bin/sh"] {
            assert_eq!(resolved(path), path);
        }
    }

    #[test]
    fn a_program_as_the_kernel_told_it() {
        let me = std::process::id() as i32;
        let mut p = Procs::new();
        let sh = std::fs::canonicalize("/bin/sh").unwrap();
        let of = |p: &mut Procs, pid| { let q = p.look(pid); (String::from_utf8(q.exe.clone()).unwrap(), q) };
        p.did(born(1, 5_000_021, me, false));
        p.did(Did::Exec(ran(2, 5_000_021, "/bin/sh", "/bin/sh", "sh\0-c\0a  b\0\0")));
        let (exe, q) = of(&mut p, 5_000_021);
        assert_eq!((exe.as_str(), q.file), (sh.to_str().unwrap(), id_of("/bin/sh")));
        assert_eq!((q.fields(), &q.cmd()[..], q.line.as_ref().unwrap().argv().len(), q.live), (format!("pid=5000021 ppid={} uid=1000 auid=unset ses=7", me), &b"sh -c a  b"[..], 3, false));
        assert_eq!(q.cwd.as_deref(), std::env::current_dir().ok().as_ref().map(|d| d.as_os_str().as_bytes()));
        // called by a relative name; by one that only the process itself can resolve; by the name of another file
        std::fs::create_dir_all("target").unwrap();
        let own = format!("target/own-{}", me);
        std::fs::write(&own, "").unwrap();
        let full = std::fs::canonicalize(&own).unwrap().to_str().unwrap().to_string();
        p.did(Did::Exec(ran(3, 5_000_022, &format!("./{}", own), &own, "x\0")));
        p.did(Did::Exec(ran(4, 5_000_023, "/proc/self/exe", &own, "x\0")));
        p.did(Did::Exec(ran(5, 5_000_024, "/proc/self/exe", "/bin/sh", "x\0")));
        p.did(Did::Exec(ran(6, 5_000_025, "/dev/fd/3", "/no such", "x\0")));
        p.did(Did::Exec(ran(7, 5_000_026, "/bin/sh", &own, "x\0")));
        assert_eq!(of(&mut p, 5_000_022).0, full);
        p.did(Did::Exec(ran(8, 5_000_022, &full, &own, "x\0")));
        assert_eq!((of(&mut p, 5_000_023).0, of(&mut p, 5_000_024).0), (full, sh.to_str().unwrap().to_string()));
        assert_eq!((of(&mut p, 5_000_025).0.as_str(), of(&mut p, 5_000_026).1.at), ("/dev/fd/3", At::Elsewhere));
        // ... or by its first argument
        p.did(Did::Exec(ran(8, 5_000_031, "/dev/fd/3", "/bin/true", "/bin/true\0")));
        assert_eq!((of(&mut p, 5_000_031).1.at, of(&mut p, 5_000_031).1.file), (At::Exe, id_of("/bin/true")));
        // called by a link that leads to a program of a package by now: not that one
        let link = format!("target/link-{}", me);
        std::os::unix::fs::symlink("/bin/sh", &link).unwrap();
        let mut b = ran(8, 5_000_028, &link, &own, "x\0");
        b.path = std::env::current_dir().unwrap().join(&link).as_os_str().as_bytes().to_vec();
        let called = b.path.clone();
        p.did(Did::Exec(b));
        let q = p.look(5_000_028);
        assert_eq!((&q.exe, q.at, whose(&q, &mut Packages::new(), &[&["/"]], &[])), (&called, At::Elsewhere, Whose::Foreign));
        std::fs::remove_file(&link).unwrap();
        // one of a container, whose paths are not those of this host
        let mut b = ran(8, 5_000_029, "/bin/sh", &own, "x\0");
        b.then.as_mut().unwrap().root = (1, 1);
        p.did(Did::Exec(b));
        let q = of(&mut p, 5_000_029).1;
        assert_eq!((&q.exe[..], q.at, whose(&q, &mut Packages::new(), &[&["/bin/sh"]], &[])), (&b"/bin/sh"[..], At::Container, Whose::Packaged));
        std::fs::remove_file(&own).unwrap();
        // the end of a long command line is not known: a script that begins with the name of a directory is not that one
        let mut b = ran(9, 5_000_027, "/bin/sh", "/bin/sh", "sh\0/usr/share");
        b.then.as_mut().unwrap().cut = true;
        p.did(Did::Exec(b));
        let q = of(&mut p, 5_000_027).1;
        assert_eq!((&q.cmd()[..], &q.ran("/bin/sh").path[..], whose(&q, &mut Packages::new(), &[], &[])), (&b"sh /usr/share..."[..], "/usr/share...", Whose::Foreign));
        // a program that was only in memory
        let mut b = ran(10, 5_000_030, "/dev/fd/4", "/no such", "x\0");
        b.then.as_mut().unwrap().name = b"memfd:run".to_vec();
        p.did(Did::Exec(b));
        assert_eq!(of(&mut p, 5_000_030).0, "/memfd:run (deleted)");
    }

    /// Of a container the path is one that it has chosen: only the way that was asked for looks at it on the host.
    #[test]
    fn how_a_file_is_found() {
        let dir = std::env::current_dir().unwrap().join(format!("target/find-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let link = dir.join("link").to_str().unwrap().to_string();
        std::os::unix::fs::symlink("/bin/sleep", &link).unwrap();
        let real = std::fs::canonicalize("/bin/sleep").unwrap().to_str().unwrap().to_string();
        let of = |mut p: Procs, path: &str| {
            p.did(Did::Exec(ran(1, i32::MAX, path, "/bin/sleep", &format!("{}\0", link))));
            String::from_utf8_lossy(&p.at(i32::MAX, 2).exe).into_owned()
        };
        let ways = ["/proc/self/exe", &link];
        let (usual, own) = (ways.map(|w| of(Procs::new(), w)), ways.map(|w| of(Procs::new().asking(|_| None, |_, _, _| None), w)));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!((usual, own), ([real.clone(), real], ways.map(String::from)));
    }

    /// A service with a /tmp of its own (PrivateTmp=).
    #[test]
    fn a_file_that_this_process_does_not_see() {
        std::fs::create_dir_all("target").unwrap();
        let dir = std::env::current_dir().unwrap().join(format!("target/private-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("x");
        std::fs::write(&file, "x").unwrap();
        let (id, own) = (process::kernel_id(&file).unwrap(), id_of(&file));
        let (d, f) = (dir.clone(), file.clone());
        let r = std::thread::spawn(move || {
            let c = |s: &str| std::ffi::CString::new(s).unwrap();
            let ok = unsafe {
                libc::unshare(libc::CLONE_NEWNS) == 0 && libc::mount(std::ptr::null(), c("/").as_ptr(), std::ptr::null(), libc::MS_REC | libc::MS_PRIVATE, std::ptr::null()) == 0
                    && libc::mount(c("tmpfs").as_ptr(), c(d.to_str().unwrap()).as_ptr(), c("tmpfs").as_ptr(), 0, std::ptr::null()) == 0
            };
            let path = f.as_os_str().as_bytes();
            ok.then(|| (id_of(&f), path_of(path, None, id), path_of(b"./x", Some(d.as_os_str().as_bytes()), id), path_of(path, None, (id.0, id.1 + 1))))
        }).join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let Some(r) = r else {
            eprintln!("not tested: needs root");
            return;
        };
        let is = own.map(|i| (file.as_os_str().as_bytes().to_vec(), i));
        assert_eq!(r, (None, is.clone(), is, None));
    }

    #[test]
    fn one_that_was_called_by_a_relative_name() {
        let mut c = std::process::Command::new("/bin/sh").args(["-c", "read x"]).stdin(std::process::Stdio::piped()).spawn().unwrap();
        let (pid, sh) = (c.id() as i32, std::fs::canonicalize("/bin/sh").unwrap());
        while !read_process(pid).map_or(false, |q| q.cmd() == b"/bin/sh -c read x") {
            std::thread::sleep(Duration::from_millis(5));
        }
        // in a directory that is not its parent's
        let mut p = Procs::new();
        p.did(Did::Exec(ran(1, pid, "./sh", "/bin/sh", "/bin/sh\0-c\0read x\0")));
        let before = p.then(p.started(pid).unwrap());
        p.look(pid);
        c.kill().unwrap();
        c.wait().unwrap();
        // it runs another program: what it was is known since somebody looked at it
        p.did(Did::Exec(ran(2, pid, "/bin/true", "/bin/true", "true\0")));
        assert_eq!((&before.exe[..], before.at, p.before(pid).unwrap().exe), (&b"./sh"[..], At::Elsewhere, sh.as_os_str().as_bytes().to_vec()));
    }

    #[test]
    fn a_command_line_that_was_overwritten() {
        let mut c = std::process::Command::new("/bin/sleep").arg("60").spawn().unwrap();
        let pid = c.id() as i32;
        while !read_process(pid).map_or(false, |q| q.exe.ends_with(b"sleep") || q.exe.ends_with(b"coreutils")) {
            std::thread::sleep(Duration::from_millis(5));
        }
        let args = |args: &str, file: &str, cut: bool| {
            let mut p = Procs::new();
            let mut b = ran(1, pid, "/bin/sleep", file, args);
            b.then.as_mut().unwrap().cut = cut;
            p.did(Did::Exec(b));
            let q = p.look(pid);
            assert_eq!(q.cmd(), b"/bin/sleep 60");
            String::from_utf8(q.started_with().unwrap().text()).unwrap()
        };
        let own = format!("/proc/{}/exe", pid);
        let told = [("/bin/sleep\x0060\0", &own[..], false), ("x\x0060\0", &own, false), ("x\x0060\0", "/no such", false), ("/bin/sleep\x006", &own, true), ("/bin/sleep\x007", &own, true)].map(|(a, f, c)| args(a, f, c));
        c.kill().unwrap();
        c.wait().unwrap();
        // the first one, unless it is of another program or not known to its end
        assert_eq!(told, ["/bin/sleep 60", "x 60", "/bin/sleep 60", "/bin/sleep 60", "/bin/sleep 7..."]);
    }

    #[test]
    fn one_that_ended_when_the_table_was_full() {
        let mut p = Procs::new();
        p.did(path(1, 5_000_051, "/tmp/job"));
        let more = |p: &mut Procs, from: i32, n: usize| (0..n as i32).for_each(|i| p.did(path(2 + (from + i) as u64, 5_300_000 + from + i, "/tmp/other")));
        // full several times: it is kept for a while after it was first found gone
        more(&mut p, 0, 7 * MAX_EXECS);
        assert!(p.started(5_000_051).is_some() && p.execs.len() == 7 * MAX_EXECS + 1);
        p.execs.values_mut().for_each(|r| r.gone = r.gone.map(|g| g - KEEP));
        more(&mut p, 7 * MAX_EXECS as i32, 2 * MAX_EXECS);
        assert!(p.started(5_000_051).is_none() && p.execs.len() < 6 * MAX_EXECS, "{}", p.execs.len());
        // more than there is room for: those that started last
        more(&mut p, 100_000, 2 * MAX);
        assert!(p.started(5_300_000 + 100_000).is_none() && (MAX..MAX + MAX / 2).contains(&p.execs.len()), "{}", p.execs.len());
        assert!((0..MAX as i32).all(|i| p.started(5_300_000 + 99_999 + 2 * MAX as i32 - i).is_some()));
    }

    #[test]
    fn a_start_that_the_kernel_did_not_tell() {
        use std::io::BufRead;
        // a child that goes on with the program of its maker, and one that runs its own
        let mut c = std::process::Command::new("/bin/sh").args(["-c", "exec 3<&0; (read x <&3) & echo $!; sleep 60 & echo $!; read x; kill $!"])
            .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().unwrap();
        let shell = c.id() as i32;
        let mut out = std::io::BufReader::new(c.stdout.take().unwrap());
        let mut number = || { let mut l = String::new(); out.read_line(&mut l).unwrap(); l.trim().parse::<i32>().unwrap() };
        let (copy, child) = (number(), number());
        let sleeps = |p: &Proc| p.live && (p.exe.ends_with(b"sleep") || p.exe.ends_with(b"coreutils"));
        while !read_process(child).map_or(false, |q| sleeps(&q)) {
            std::thread::sleep(Duration::from_millis(5));
        }
        let from = |pid| process::command_at(pid).unwrap();
        // both kinds of kernels: all is told of a program, or only its path
        for all in [true, false] {
            let start = |at: u64, pid: i32, name: &str, from: u64| {
                let mut b = ran(at, pid, name, name, "x\0");
                b.then.as_mut().unwrap().from = from;
                Did::Exec(if all { b } else { Box::new(Began { then: None, ..*b }) })
            };
            let mut p = Procs::new();
            p.did(start(1, shell, "/bin/sh", from(shell)));
            p.did(born(2, copy, shell, false));
            p.did(born(2, child, shell, false));
            // the first one of the child, then the next; of a program of which only the path is told the rest is read at once
            let first = p.at(child, 50);
            p.did(Did::Lost);
            let one = p.at(child, 50);
            p.did(start(10, child, "/tmp/before", 1));
            let before = p.at(child, 50);
            // lost again right after that: later, with the next that is told
            let next = p.compare_at;
            assert!(next > Instant::now());
            p.compare_at = Instant::now() + Duration::from_secs(60);
            p.did(Did::Lost);
            p.did(born(20, 5_000_081, shell, false));
            assert!(p.unsure && p.started(child).is_some());
            p.compare_at = next;
            std::thread::sleep(next.saturating_duration_since(Instant::now()));
            p.did(born(21, 5_000_082, shell, false));
            assert!(!p.unsure);
            let two = p.at(child, 50);
            assert!(!sleeps(&first) && sleeps(&one) && (before.exe == b"/tmp/before") == all && sleeps(&two), "{} {:?}", all, [first, one, before, two]);
            assert!(p.started(shell).is_some() && p.born.contains_key(&copy) && p.started(child).is_none() == all);
            assert_eq!(p.at(copy, 50).exe, p.at(shell, 50).exe);
        }
        drop(c.stdin.take());
        c.wait().unwrap();
    }

    #[test]
    fn whose_program_was_forgotten_does_not_have_that_of_its_maker() {
        let mut c = std::process::Command::new("/bin/sleep").arg("60").spawn().unwrap();
        let (child, gone) = (c.id() as i32, 5_000_072);
        let sleeps = |exe: &[u8]| exe.ends_with(b"sleep") || exe.ends_with(b"coreutils");
        while !read_process(child).map_or(false, |q| sleeps(&q.exe)) {
            std::thread::sleep(Duration::from_millis(5));
        }
        let long = |at, pid, path| ran(at, pid, path, "/no such", &"x".repeat(1100));
        let mut p = Procs::new();
        p.did(path(1, 5_000_071, "/tmp/maker"));
        for pid in [child, gone] {
            p.did(born(2, pid, 5_000_071, false));
            p.did(Did::Exec(long(10, pid, "/tmp/own")));
        }
        assert_eq!(p.look(gone).exe, b"/tmp/own");
        // that one is gone for long, and more live than there is room for
        p.execs.get_mut(&gone).unwrap().gone = Instant::now().checked_sub(KEEP);
        let living: HashSet<i32> = (5_600_000..5_610_000).chain([child]).collect();
        living.iter().filter(|i| **i != child).for_each(|i| drop(p.execs.insert(*i, Run { now: long(5, *i, "/usr/bin/x"), then: None, before: None, gone: None })));
        p.keep(living);
        p.known.clear();
        let told = [child, gone].map(|pid| (p.started(pid).is_some(), p.at(pid, 50).exe, p.look(pid).exe));
        c.kill().unwrap();
        c.wait().unwrap();
        assert!(!told[0].0 && sleeps(&told[0].1) && sleeps(&told[0].2), "{:?}", told[0]);
        assert_eq!(told[1], (false, vec![], vec![]));
    }

    #[test]
    fn long_names_take_no_more_room() {
        let me = std::process::id() as i32;
        let mut p = Procs::new();
        let name = |i: i32| format!("/tmp/{}{}", "a/".repeat(1500), i);
        for i in 0..3 * (MAX_BYTES / 3000) as i32 {
            p.did(path(i as u64, 5_400_000 + i, &name(i)));
            assert!(p.execs.values().map(|r| r.weight()).sum::<usize>() < MAX_BYTES + 4096);
        }
        // the last ones are there
        let n = 3 * (MAX_BYTES / 3000) as i32;
        assert!((1..500).all(|i| p.look(5_400_000 + n - i).exe == name(n - i).as_bytes()));
        // processes that were read: the same
        for i in 0..3 * (MAX_KNOWN_BYTES / 3000) as i32 {
            p.know(5_500_000 + i, Proc { exe: name(i).into_bytes(), ..nobody(me) });
            assert!(p.known.values().map(|k| k.1.weight()).sum::<usize>() < MAX_KNOWN_BYTES + 4096);
        }
        assert!(p.known.len() > 100);
    }

    #[test]
    fn programs_that_are_told_in_the_wrong_order() {
        let me = std::process::id() as i32;
        let mut p = Procs::new();
        p.did(born(5, 5_000_061, me, false));
        for (at, name) in [(20, "/tmp/b"), (10, "/tmp/a"), (3, "/tmp/of another process"), (8, "/tmp/too old")] {
            p.did(path(at, 5_000_061, name));
        }
        assert_eq!((p.look(5_000_061).exe, p.before(5_000_061).unwrap().exe), (b"/tmp/b".to_vec(), b"/tmp/a".to_vec()));
        // the number is used again: what the process before it ran is told after its birth
        p.did(born(30, 5_000_061, me, false));
        p.did(path(25, 5_000_061, "/tmp/c"));
        assert!(p.started(5_000_061).is_none());
    }

    #[test]
    fn the_program_of_a_child_that_outlives_its_maker() {
        let mut c = std::process::Command::new("/bin/sleep").arg("60").spawn().unwrap();
        let child = c.id() as i32;
        let mut p = Procs::new();
        p.did(path(1, 5_000_041, "/tmp/maker"));
        p.did(born(2, 5_000_042, 5_000_041, false));
        p.did(born(3, child, 5_000_042, false));
        (0..5).for_each(|n| {
            (0..MAX_EXECS as i32).for_each(|i| p.did(path(4, 5_100_000 + n * 10_000 + i, "/tmp/other")));
            p.execs.values_mut().for_each(|r| r.gone = r.gone.map(|g| g - KEEP));
        });
        p.prune();
        assert!(p.started(5_000_041).is_some() && p.started(5_100_000).is_none(), "{}", p.execs.len());
        // it ends right after it did something
        c.kill().unwrap();
        c.wait().unwrap();
        assert_eq!(p.look(child).exe, b"/tmp/maker");
        // many threads later as well
        p.did(born(6, std::process::id() as i32, 5_000_041, false));
        let later = 6 + KEEP.as_nanos() as u64;
        (0..MAX as i32).for_each(|i| p.did(born(later, 5_200_000 + i, 1, true)));
        assert!(p.born.contains_key(&(std::process::id() as i32)) && !p.born.contains_key(&5_000_042));
        assert!(p.born.len() < MAX / 2);
    }

    #[test]
    fn what_it_was_when_it_did_something() {
        let me = std::process::id() as i32;
        let mut p = Procs::new();
        let is = |q: Proc, live: bool, exe: &str| {
            assert_eq!((q.live, q.exe.ends_with(exe.as_bytes())), (live, true), "{} {}", exe, q.names());
            (q.pid, q.ppid)
        };
        let mut c = std::process::Command::new("/bin/sh").args(["-c", "read x; exec /usr/bin/env -u X /bin/sh -c 'read y; :'"]).stdin(std::process::Stdio::piped()).spawn().unwrap();
        let pid = c.id() as i32;
        let sh = std::fs::canonicalize("/bin/sh").unwrap().to_str().unwrap().to_string();
        while !read_process(pid).map_or(false, |q| q.cmd().starts_with(b"/bin/sh -c read x")) {
            std::thread::sleep(Duration::from_millis(5));
        }
        let first = process::command_at(pid).unwrap();
        let start = |at: u64, pid: i32, from: u64, args: &str| { let mut b = ran(at, pid, "/bin/sh", "/bin/sh", args); b.then.as_mut().unwrap().from = from; Did::Exec(b) };
        p.did(born(10, pid, me, false));
        p.did(start(20, pid, first, "sh\0-c\0read x\0"));
        assert_eq!(is(p.at(pid, 25), true, &sh), (pid, me as i64));
        // before it ran anything it was a copy of this process
        assert_eq!(is(p.at(pid, 15), false, std::env::current_exe().unwrap().to_str().unwrap()), (pid, me as i64));
        // it runs the same program again with other arguments: nobody has heard of it yet, then it is told
        std::io::Write::write_all(c.stdin.as_mut().unwrap(), b"\n").unwrap();
        // (not env(1), which has the same words at its end)
        while !read_process(pid).map_or(false, |q| q.cmd().starts_with(b"/bin/sh -c read y")) {
            std::thread::sleep(Duration::from_millis(5));
        }
        let q = p.at(pid, 25);
        assert_eq!((q.live, &q.cmd()[..], q.pid, q.ppid), (false, &b"sh -c read x"[..], pid, me as i64));
        p.did(start(30, pid, process::command_at(pid).unwrap(), "sh\0-c\0read y; :\0"));
        assert_eq!((p.at(pid, 25).cmd(), p.at(pid, 35).live), (b"sh -c read x".to_vec(), true));
        // one more: what was before the last two is not known, but who it was is
        p.did(start(40, pid, 1, "sh\0third\0"));
        let q = p.at(pid, 25);
        assert_eq!((q.exe.len(), q.cmd().len(), q.pid, q.uid), (0, 0, pid, 1000));
        drop(c.stdin.take());
        c.wait().unwrap();
        // gone
        assert_eq!((p.at(pid, 35).cmd(), p.at(pid, 45).cmd()), (b"sh -c read y; :".to_vec(), b"sh third".to_vec()));
    }

    /// Before Linux 6.5 the kernel tells no more than the path: of a script the script itself, and a name may be relative or that of a link.
    #[test]
    fn a_living_one_of_which_only_the_path_was_told() {
        use std::os::unix::fs::PermissionsExt;
        let me = std::process::id() as i32;
        let d = std::env::temp_dir().join(format!("amod-path-{}", me));
        std::fs::create_dir_all(&d).unwrap();
        let (script, link) = (d.join("x.sh"), d.join("link"));
        std::fs::write(&script, "#!/bin/sh\nread x\nexec sleep 60\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(std::fs::canonicalize("/bin/sh").unwrap(), &link).unwrap();
        let sh = id_of("/bin/sh");
        let mut found = Vec::new();
        // read right after its start, and not
        for new in [Procs::new, Procs::of_interpreters] {
            for name in [script.to_str().unwrap(), "./x.sh", link.to_str().unwrap(), "/bin/sh", "/proc/self/exe"] {
                let mut p = new();
                let mut c = std::process::Command::new(if name == "/proc/self/exe" { "/bin/sh" } else { name });
                let mut c = c.args(["-c", "read x; exec sleep 60"]).current_dir(&d).stdin(std::process::Stdio::piped()).spawn().unwrap();
                let pid = c.id() as i32;
                let exe = || id_of(format!("/proc/{}/exe", pid));
                while exe() != sh || read_process(pid).map_or(true, |q| q.line.map_or(true, |l| l.is_empty())) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                p.did(born(10, pid, me, false));
                p.did(path(20, pid, name));
                // it was started with another command line than the one that it shows now
                if let Some(t) = p.execs.get_mut(&pid).unwrap().then.as_mut() {
                    assert!(t.first.is_none() && t.line.replace(Line::told(b"sh\0/tmp/first.sh\0", false)).is_some());
                    p.known.clear();
                    assert_eq!(p.look(pid).first.unwrap().text(), b"sh /tmp/first.sh");
                    // not another one, but less of it
                    let now = read_process(pid).unwrap().line.unwrap();
                    p.execs.get_mut(&pid).unwrap().then.as_mut().unwrap().line = Some(Line::told(&now.text()[..2], true));
                    p.known.clear();
                    assert!(p.look(pid).first.is_none());
                }
                let q = p.at(pid, 25);
                // it runs another program, and nobody has heard of it yet
                std::io::Write::write_all(c.stdin.as_mut().unwrap(), b"\n").unwrap();
                while exe() == sh {
                    std::thread::sleep(Duration::from_millis(5));
                }
                found.push((name.to_string(), q.live && q.uid >= 0 && q.ppid == me as i64, p.at(pid, 25).live));
                c.kill().unwrap();
                c.wait().unwrap();
            }
        }
        std::fs::remove_dir_all(&d).unwrap();
        // only of the last one nothing can be said, when it was not read
        let last = found.pop().unwrap();
        assert!(found.iter().all(|f| f.1 && !f.2) && last.1, "{:?} {:?}", found, last);
    }

    #[test]
    fn what_a_child_was_when_it_did_something() {
        let me = std::process::id() as i32;
        let mut p = Procs::new();
        let exe = |q: &Proc| String::from_utf8(q.exe.clone()).unwrap();
        // a process, its child and its grandchild, which starts a program after it did something
        p.did(path(10, 5_000_061, "/tmp/a"));
        p.did(born(20, 5_000_062, 5_000_061, false));
        p.did(born(21, 5_000_063, 5_000_062, false));
        p.did(born(22, 5_000_064, 5_000_063, true));
        p.did(path(30, 5_000_063, "/tmp/b"));
        p.did(path(31, 5_000_061, "/tmp/c"));
        for (tid, at, want) in [(5_000_063, 25, "/tmp/a"), (5_000_064, 25, "/tmp/a"), (5_000_063, 35, "/tmp/b"), (5_000_062, 35, "/tmp/a"), (5_000_061, 35, "/tmp/c")] {
            assert_eq!(exe(&p.at(tid, at)), want, "{} {}", tid, at);
        }
        let q = p.at(5_000_063, 25);
        assert_eq!((q.pid, q.ppid), (5_000_063, 5_000_062));
        // a copy of this process that has started nothing: also when its maker is not known any more
        let child = unsafe { libc::fork() };
        if child == 0 {
            unsafe { libc::sleep(60); libc::_exit(0) };
        }
        for maker in [me, 5_000_099] {
            p.did(born(40, child, maker, false));
            let q = p.at(child, 50);
            assert_eq!((q.live, q.pid, q.exe.is_empty()), (true, child, false));
        }
        unsafe { libc::kill(child, libc::SIGKILL); libc::waitpid(child, std::ptr::null_mut(), 0) };
    }

    #[test]
    fn the_program_at_that_time() {
        let mut p = Procs::new();
        let exe = |p: &mut Procs, pid| String::from_utf8(p.look(pid).exe).unwrap();
        p.did(path(10, 5_000_031, "/tmp/a"));
        p.did(born(20, 5_000_032, 5_000_031, false));
        p.did(born(21, 5_000_033, 5_000_031, true));
        p.did(path(30, 5_000_031, "/tmp/b"));
        p.did(born(40, 5_000_034, 5_000_031, false));
        // a child made before its maker ran another program
        assert_eq!((exe(&mut p, 5_000_032), exe(&mut p, 5_000_034), exe(&mut p, 5_000_031)), ("/tmp/a".into(), "/tmp/b".into(), "/tmp/b".into()));
        // told late: the birth of a process whose program is known already, and the end of one that had its number
        p.did(path(60, 5_000_035, "/tmp/c"));
        p.did(born(50, 5_000_035, 5_000_031, false));
        assert_eq!((exe(&mut p, 5_000_035), p.look(5_000_035).ppid), ("/tmp/c".into(), 5_000_031));
        p.did(path(70, 5_000_036, "/tmp/old"));
        p.did(path(90, 5_000_036, "/tmp/new"));
        p.did(born(80, 5_000_036, 5_000_031, false));
        assert!(p.execs[&5_000_036].before.is_none() && p.started(5_000_036).unwrap().path == b"/tmp/new");
        // the number is given to another process
        p.did(born(100, 5_000_036, 5_000_031, false));
        assert!(p.started(5_000_036).is_none());
        assert_eq!(exe(&mut p, 5_000_036), "/tmp/b");
    }

    #[test]
    fn a_directory_never_gets_the_name_of_the_next_one() {
        // a thread that has a directory of its own, and goes to and fro
        let (id, tid) = std::sync::mpsc::channel();
        let (end, ended) = std::sync::mpsc::channel::<()>();
        let goer = std::thread::spawn(move || {
            assert_eq!(unsafe { libc::unshare(libc::CLONE_FS) }, 0);
            id.send(unsafe { libc::gettid() }).unwrap();
            while ended.try_recv() == Err(std::sync::mpsc::TryRecvError::Empty) {
                ["/usr", "/etc"].iter().for_each(|d| std::env::set_current_dir(d).unwrap());
            }
        });
        let (tid, ids) = (tid.recv().unwrap(), ["/usr", "/etc"].map(|d| (d, process::kernel_id(d).unwrap())));
        let names: Vec<_> = (0..6000).filter_map(|n| cwd_of(tid, ids[n % 2].1).map(|name| (ids[n % 2].0, name))).collect();
        drop(end);
        goer.join().unwrap();
        assert!(names.len() > 100 && names.iter().all(|(d, name)| d.as_bytes() == &name[..]), "{} {:?}", names.len(), names.iter().find(|(d, name)| d.as_bytes() != &name[..]));
    }
}
