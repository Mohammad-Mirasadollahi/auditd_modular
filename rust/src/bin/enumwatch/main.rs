//! auditd-modular-enumwatch: what programs learn about the host, seen in the kernel, not in a command line.
//!
//! `ps`, `ss` and `cat /etc/passwd` are recognised by their exec event (DET-118). A program of the attacker's own that
//! reads /proc and asks the kernel itself starts nothing, and no audit rule can tell it from the rest: procfs cannot be
//! watched for one reader, and an event for each open of /etc/passwd would be one for nearly every program. This watcher
//! looks at three places:
//! - kernel probes, through tracefs only (no eBPF program, no compiler), on functions that only print or dump a table
//!   (what.rs): the list of processes, connections, neighbours, routes, modules, the machine's DMI data;
//! - fanotify on a few files (files.rs): users, groups, logs, logins, the package list;
//! - a count in the kernel of the directories each thread reads: a walk through the file system.
//! It then asks whose program it was (process.rs): one of an installed package, or none.
//!
//! USER records:
//!   auditd-modular-enumwatch PROCESS_LIST pid=.. ppid=.. uid=.. auid=.. ses=.. how=list|lookup count=N state=live|gone comm=.. exe=.. cmdline=..
//!     (EventID 153, DET-128) any program but the known tools; lookup: 100 pids tried by name within 10 s, without a listing
//!   auditd-modular-enumwatch HOST_INFO what=connections pid=.. ... state=.. comm=.. exe=.. cmdline=..
//!     (EventID 154, DET-130) a program of no package, or a shell itself, read what hardly any program needs
//!   auditd-modular-enumwatch HOST_SURVEY what=a,b,c,d,e by=process|parent pid=.. ...
//!     (EventID 154, DET-131) five different kinds of information within 60 s, by one such program or the children of one parent
//!   auditd-modular-enumwatch NAMESPACE_CLONE|MEMORY_ACCESS|AGENT_CONNECT|LISTEN_UNBOUND ... pid=.. ... cmdline=..
//!     (EventIDs 114, 10, 109, 125) acts whose detail no audit rule can test (acts.rs), by any program
//! The same program, command line and user is reported once in 10 minutes for each kind.
//! KNOWN programs (process.rs) and --ignore PATH,... are left out, but only when the file that runs is the host's own file
//! at that path (device and inode). A process that is gone before the watcher looked is judged by the path it was
//! executed by, not by its comm; the enricher adds program and command line from its exec event.
//!
//! Not seen: what a program learns without the kernel's help in one of these places (uname(2), getuid(2), the clock, its
//! own environment), code injected into a packaged program, and a program that was installed as a package.
//!
//! Own state (EventID 142): INFO started / stopping, WARN not started, ALERT dropped=N (more than 50 records a second, or
//! events the kernel's buffers lost).
//!
//! Runs as root (tracefs is root's), with only CAP_SYS_PTRACE (/proc/PID/exe of other users' processes) and
//! CAP_AUDIT_WRITE; CAP_SYS_ADMIN is given up as soon as the fanotify group exists. See the systemd unit.
//! Sources: T1057 https://attack.mitre.org/techniques/T1057/, kprobetrace https://docs.kernel.org/trace/kprobetrace.html,
//!          fs/proc/base.c https://github.com/torvalds/linux/blob/master/fs/proc/base.c (proc_pid_readdir,
//!          proc_pid_lookup), proc(5) https://man7.org/linux/man-pages/man5/proc.5.html, capabilities(7)
//!          https://man7.org/linux/man-pages/man7/capabilities.7.html

mod acts;
mod files;
mod process;
mod what;

use std::collections::HashMap;
use std::io::Write;
use std::time::{Duration, Instant};
use auditd_modular::tracefs::{read_ready, Tracefs};
use auditd_modular::{audit_text, audit_user, install_signals, stop_signal};
use regex::bytes::Regex;
use files::Files;
use process::{text, Proc, Processes, Whose};
use what::{kind, strong, PROBES};

const TAG: &str = "auditd-modular-enumwatch";
const GROUP: &str = "auditd_modular_enumwatch";
/// The probe that counts directories (iterate_dir: each getdents call; a directory takes two or more)
const TREE: &str = "iterate_dir";
const TREE_CALLS: u64 = 600;
const LOOKUPS: u32 = 100;
const LOOKUP_WINDOW: Duration = Duration::from_secs(10);
const MAX_MUTE: usize = 64;
/// The filter is not written more often
const LISTEN: Duration = Duration::from_millis(100);
const SURVEY_KINDS: usize = 5;
const SURVEY_WINDOW: Duration = Duration::from_secs(60);
const QUIET: Duration = Duration::from_secs(600);
const MAX_PER_SEC: usize = 50;
const MAX_KEPT: usize = 4096;

fn emit(text: &str) {
    let line = format!("{} {}", TAG, text);
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{}", line);
    let _ = out.flush();
    if let Err(e) = audit_user(&line, 2) {
        eprintln!("{}: audit write failed: {}", TAG, e);
    }
}

#[derive(Debug, PartialEq)]
enum Did {
    /// the pid's directories listed in /proc
    List,
    /// one pid looked up by name
    Lookup,
    Learned(&'static str),
    Exec(Vec<u8>),
}

/// One line of the trace: the thread, its name as the trace has it, and what it did.
#[derive(Debug, PartialEq)]
struct Hit {
    tid: i32,
    comm: Vec<u8>,
    did: Did,
}

/// The hits of the trace_pipe text: "<comm>-<tid> [cpu] <flags> <seconds>: <event>: (<function>...)", a line each. A comm
/// can hold any character but a newline breaks a line: such a line is skipped, its process still has other hits.
fn parse(data: &[u8]) -> Vec<Hit> {
    static R: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let r = R.get_or_init(|| {
        Regex::new(r"(?m-u)^ *(.{0,64}?)-(\d+) +(?:\( *[0-9-]+\) +)?\[\d+\] +\S+ +\d+\.\d+: (?:(\w+): \((\w+)\+0x|sched_process_exec: filename=(.*) pid=\d+ old_pid=\d+$)").unwrap()
    });
    r.captures_iter(data).filter_map(|c| {
        let did = match (c.get(3), c.get(5)) {
            (_, Some(path)) => Did::Exec(path.as_bytes().to_vec()),
            (Some(e), _) => match std::str::from_utf8(e.as_bytes()).ok()? {
                "list" => Did::List,
                "lookup" => Did::Lookup,
                f => Did::Learned(PROBES.iter().find(|p| p.0 == f).map(|p| kind(p.1))?),
            },
            _ => return None,
        };
        Some(Hit { tid: std::str::from_utf8(&c[2]).ok()?.parse().ok()?, comm: c[1].to_vec(), did })
    }).collect()
}

type Told = (Vec<u8>, Vec<u8>, i64, &'static str);
/// An act is told again after this long: each is an act of its own, but a debugger reads the memory it looks at many times
const ACT_QUIET: Duration = Duration::from_secs(10);

struct State {
    procs: Processes,
    /// thread -> first lookup, how many
    lookups: HashMap<i32, (Instant, u32)>,
    /// threads whose lookups the kernel leaves out, and until when
    mute: HashMap<i32, Instant>,
    /// thread -> first directory of this minute, how many calls
    trees: HashMap<i32, (Instant, u64)>,
    /// (program, command line, uid, kind) -> when it was reported
    told: HashMap<Told, Instant>,
    /// "p<pid>" or "g<parent>" -> the kinds learned, with their time
    learned: HashMap<String, Vec<(&'static str, Instant)>>,
    /// (process, act and its object) -> when it was told
    acts: HashMap<(i32, String), Instant>,
}

/// Adds `n` to a count of `window`, and says whether it passed `limit` now.
fn passed<N: Copy + Default + PartialOrd + std::ops::AddAssign>(m: &mut HashMap<i32, (Instant, N)>, tid: i32, n: N, limit: N, window: Duration) -> bool {
    if m.len() >= MAX_KEPT {
        m.retain(|_, v| v.0.elapsed() < window);
        if m.len() >= MAX_KEPT {
            m.clear();
        }
    }
    let e = m.entry(tid).or_insert_with(|| (Instant::now(), N::default()));
    if e.0.elapsed() >= window {
        *e = (Instant::now(), N::default());
    }
    let before = e.1 < limit;
    e.1 += n;
    before && e.1 >= limit
}

impl State {
    fn new(ignore: Vec<String>) -> State {
        State { procs: Processes::new(ignore), lookups: HashMap::new(), mute: HashMap::new(), trees: HashMap::new(), told: HashMap::new(), learned: HashMap::new(), acts: HashMap::new() }
    }

    fn first(&mut self, p: &Proc, k: &'static str) -> bool {
        let (exe, cmd, uid) = p.same();
        self.untold((exe, cmd, uid, k))
    }

    fn untold(&mut self, key: Told) -> bool {
        if self.told.get(&key).map_or(false, |t| t.elapsed() < QUIET) {
            return false;
        }
        if self.told.len() >= MAX_KEPT {
            self.told.retain(|_, t| t.elapsed() < QUIET);
            if self.told.len() >= MAX_KEPT {
                self.told.clear();
            }
        }
        self.told.insert(key, Instant::now());
        true
    }

    /// The records of one hit.
    fn hit(&mut self, h: Hit) -> Vec<String> {
        let (how, count) = match h.did {
            Did::Exec(path) => {
                self.procs.exec(h.tid, path);
                // another program: it is counted anew
                if self.mute.remove(&h.tid).is_some() {
                    self.lookups.remove(&h.tid);
                }
                return Vec::new();
            }
            Did::Learned(k) => return self.learn(h.tid, &h.comm, k),
            Did::List => ("list", 1),
            Did::Lookup if passed(&mut self.lookups, h.tid, 1, LOOKUPS, LOOKUP_WINDOW) => {
                // nothing more to learn from it in this window: a scan of all pids is a line for each, 90 000 a second (lab)
                if self.mute.len() < MAX_MUTE {
                    self.mute.insert(h.tid, Instant::now() + LOOKUP_WINDOW);
                }
                ("lookup", LOOKUPS)
            }
            Did::Lookup => return Vec::new(),
        };
        let (p, whose) = self.procs.look(h.tid, &h.comm);
        let mut out = Vec::new();
        if whose != Whose::Known && self.first(&p, "") {
            out.push(format!("PROCESS_LIST {} how={} count={} {}", p.fields(), how, count, p.names()));
        }
        out.extend(self.survey(&p, whose, kind("processes")));
        out
    }

    /// The condition under which the kernel tells a lookup ("0": always).
    fn listen(&mut self) -> String {
        let now = Instant::now();
        let lookups = &mut self.lookups;
        self.mute.retain(|tid, until| {
            // counted from zero again, so that it is told again if it goes on
            let keep = *until > now;
            if !keep {
                lookups.remove(tid);
            }
            keep
        });
        let mut t: Vec<i32> = self.mute.keys().copied().collect();
        t.sort_unstable();
        if t.is_empty() { "0".into() } else { t.iter().map(|t| format!("common_pid != {}", t)).collect::<Vec<_>>().join(" && ") }
    }

    fn act(&mut self, tid: i32, act: acts::Act) -> Option<String> {
        let (what, p, object) = acts::record(tid, &act)?;
        let p = p.unwrap_or_else(|| self.procs.look(tid, b"").0);
        let key = (p.pid, format!("{} {}", what.split(' ').next().unwrap_or(""), object));
        if self.acts.len() >= MAX_KEPT {
            self.acts.retain(|_, t| t.elapsed() < ACT_QUIET);
            if self.acts.len() >= MAX_KEPT {
                self.acts.clear();
            }
        }
        if self.acts.get(&key).map_or(false, |t| t.elapsed() < ACT_QUIET) {
            return None;
        }
        self.acts.insert(key, Instant::now());
        Some(format!("{} {} {}", what, p.fields(), p.names()))
    }

    /// Directories a thread read, counted by the kernel since the last look.
    fn tree(&mut self, tid: i32, calls: u64) -> Vec<String> {
        if passed(&mut self.trees, tid, calls, TREE_CALLS, SURVEY_WINDOW) { self.learn(tid, b"", kind("tree")) } else { Vec::new() }
    }

    fn learn(&mut self, tid: i32, comm: &[u8], k: &'static str) -> Vec<String> {
        let (p, whose) = self.procs.look(tid, comm);
        if !matches!(whose, Whose::Foreign | Whose::Shell) {
            return Vec::new();
        }
        let mut out = Vec::new();
        if strong(k) && self.first(&p, k) {
            out.push(format!("HOST_INFO what={} {} {}", k, p.fields(), p.names()));
        }
        out.extend(self.survey(&p, whose, k));
        out
    }

    fn survey(&mut self, p: &Proc, whose: Whose, k: &'static str) -> Option<String> {
        if !matches!(whose, Whose::Foreign | Whose::Shell) {
            return None;
        }
        if self.learned.len() >= MAX_KEPT {
            self.learned.retain(|_, v| v.iter().any(|x| x.1.elapsed() < SURVEY_WINDOW));
            if self.learned.len() >= MAX_KEPT {
                self.learned.clear();
            }
        }
        let mut by = vec![("process", format!("p{}", p.pid))];
        // the children of init are unrelated services
        if p.ppid > 2 {
            by.push(("parent", format!("g{}", p.ppid)));
        }
        let mut full = None;
        for (who, key) in &by {
            let v = self.learned.entry(key.clone()).or_default();
            v.retain(|x| x.0 != k && x.1.elapsed() < SURVEY_WINDOW);
            v.push((k, Instant::now()));
            if v.len() >= SURVEY_KINDS && full.is_none() {
                full = Some((*who, v.iter().map(|x| x.0).collect::<Vec<_>>().join(",")));
            }
        }
        let (who, kinds) = full?;
        // once for the process and all children of its parent, and not again for each further kind
        let new = by.into_iter().fold(true, |new, (_, key)| self.untold((key.into_bytes(), Vec::new(), 0, "survey")) && new);
        new.then(|| format!("HOST_SURVEY what={} by={} {} {}", kinds, who, p.fields(), p.names()))
    }
}

fn start() -> std::io::Result<(Tracefs, i32, usize, Vec<&'static str>)> {
    let t = Tracefs::open("kprobe_events", GROUP, TAG)?;
    let mut probes = 0;
    let mut missing = Vec::new();
    let r = (|| {
        t.define(&format!("p:{}/list proc_pid_readdir\n", GROUP))?;
        t.define(&format!("p:{}/lookup proc_pid_lookup\n", GROUP))?;
        t.wake_at_once();
        t.enable_one("list")?;
        t.enable_one("lookup")?;
        // names a process that ends at once; a kernel without the tracepoint: the enricher's exec event still does
        let _ = t.enable_system("sched/sched_process_exec");
        // not every kernel has every function (another version, one the compiler inlined): the others still work
        for (f, _) in PROBES {
            if t.define(&format!("p:{}/{} {}\n", GROUP, f, f)).and_then(|_| t.enable_one(f)).is_ok() {
                probes += 1;
            }
        }
        if t.define(&format!("p:{}/{} {}\n", GROUP, TREE, TREE)).and_then(|_| t.count_by_thread(TREE)).is_ok() {
            probes += 1;
        }
        for (event, forms, filter) in acts::PROBES {
            let on = forms.iter().any(|f| t.define(&format!("p:{}/{} {}\n", GROUP, event, f)).is_ok())
                && t.filter(event, filter).and_then(|_| t.enable_one(event)).is_ok();
            if on { probes += 1 } else { missing.push(*event) }
        }
        t.pipe()
    })();
    match r {
        Ok(fd) => Ok((t, fd, probes + 2, missing)),
        Err(e) => {
            t.close();
            Err(e)
        }
    }
}

/// Gives up every capability but the two that are needed all the time (capset(2)
/// https://man7.org/linux/man-pages/man2/capset.2.html, version 3 of the structures).
fn drop_capabilities() -> std::io::Result<()> {
    const KEEP: u32 = 1 << 19 | 1 << 29; // CAP_SYS_PTRACE, CAP_AUDIT_WRITE
    let header: [u32; 2] = [0x2008_0522, 0];
    let mut data = [0u32; 6]; // effective, permitted, inheritable; low and high 32 bits
    if unsafe { libc::syscall(libc::SYS_capget, header.as_ptr(), data.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let data = [data[0] & KEEP, data[1] & KEEP, 0, 0, 0, 0];
    unsafe { libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) };
    if unsafe { libc::syscall(libc::SYS_capset, header.as_ptr(), data.as_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn main() {
    auditd_modular::version_flag(TAG);
    let args: Vec<String> = std::env::args().collect();
    let ignore: Vec<String> = args.iter().position(|a| a == "--ignore").and_then(|i| args.get(i + 1)).map_or("", |s| s.as_str()).split(',')
        .map(|s| s.trim().to_string()).filter(|s| s.starts_with('/')).collect();
    install_signals();
    let (tr, pipe, probes, missing) = match start() {
        Ok(x) => x,
        Err(e) => {
            emit(&format!("WARN not started: tracefs: {}", audit_text(e.to_string().as_bytes())));
            std::process::exit(1);
        }
    };
    let mut files = match Files::open() {
        Ok(f) => Some(f),
        Err(e) => {
            emit(&format!("WARN files not watched: fanotify: {}", audit_text(e.to_string().as_bytes())));
            None
        }
    };
    if let Err(e) = drop_capabilities() {
        emit(&format!("WARN capabilities kept: {}", audit_text(e.to_string().as_bytes())));
    }
    emit(&format!("INFO started version={} probes={} files={} ignore={}", auditd_modular::version(), probes, files.as_ref().map_or(0, |f| f.count()),
                  text(ignore.join(",").as_bytes())));
    if !missing.is_empty() {
        emit(&format!("WARN probes missing={} (arguments by name need kernel 6.6 with BTF)", missing.join(",")));
    }
    let mut st = State::new(ignore);
    let (mut sec, mut n_sec, mut dropped) = (Instant::now(), 0usize, 0u64);
    let (mut last_check, mut last_look) = (Instant::now(), Instant::now());
    let mut last_overrun = tr.overruns();
    let (mut listen, mut set) = ("0".to_string(), Instant::now());
    let mut buf = vec![0u8; 1 << 16];
    let mut fds = [libc::pollfd { fd: pipe, events: libc::POLLIN, revents: 0 },
                   libc::pollfd { fd: files.as_ref().map_or(-1, |f| f.fd), events: libc::POLLIN, revents: 0 }];
    while stop_signal() == 0 {
        unsafe { libc::poll(fds.as_mut_ptr(), 2, 500) };
        let mut out = Vec::new();
        // a read returns whole lines (ftrace hands out whole entries)
        let n = match read_ready(pipe, &mut buf, 0) {
            Ok(n) => n,
            Err(e) => {
                emit(&format!("ALERT trace_pipe: {}", audit_text(e.to_string().as_bytes())));
                break;
            }
        };
        // the pipe is read first, so what a program opened before a probe hit is here too; told in this order: programs
        // that started, files, probes. A survey then has the files read before its last kind.
        let (execs, hits): (Vec<Hit>, Vec<Hit>) = parse(&buf[..n]).into_iter().partition(|h| matches!(h.did, Did::Exec(_)));
        out.extend(execs.into_iter().flat_map(|h| st.hit(h)));
        if let Some(f) = files.as_mut() {
            let (opens, lost) = f.read();
            dropped += lost;
            out.extend(opens.into_iter().filter(|o| o.0 != std::process::id() as i32).flat_map(|(pid, k)| st.learn(pid, b"", k)));
        }
        out.extend(hits.into_iter().flat_map(|h| st.hit(h)));
        out.extend(acts::parse(&buf[..n]).into_iter().filter(|a| a.0 != std::process::id() as i32).filter_map(|(tid, a)| st.act(tid, a)));
        if set.elapsed() >= LISTEN {
            let l = st.listen();
            if l != listen && tr.filter("lookup", &l).is_ok() {
                (listen, set) = (l, Instant::now());
            }
        }
        if last_look.elapsed() >= Duration::from_secs(3) {
            last_look = Instant::now();
            out.extend(tr.take_counts(TREE).into_iter().flat_map(|(tid, n)| st.tree(tid, n)));
            if let Some(f) = files.as_mut() {
                f.mark();
            }
        }
        for r in out {
            if sec.elapsed() >= Duration::from_secs(1) {
                sec = Instant::now();
                n_sec = 0;
            }
            n_sec += 1;
            if n_sec > MAX_PER_SEC { dropped += 1 } else { emit(&r) }
        }
        if last_check.elapsed() >= Duration::from_secs(30) {
            last_check = Instant::now();
            let o = tr.overruns();
            dropped += o.saturating_sub(last_overrun);
            last_overrun = o;
            if dropped > 0 {
                emit(&format!("ALERT dropped={} (more than {} records a second, or a buffer of the kernel was full)", dropped, MAX_PER_SEC));
                dropped = 0;
            }
        }
    }
    unsafe { libc::close(pipe) };
    tr.close();
    emit(&format!("INFO stopping signal={}", stop_signal()));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn me(did: Did) -> Hit {
        Hit { tid: std::process::id() as i32, comm: b"t".to_vec(), did }
    }

    #[test]
    fn trace_lines() {
        // lab, kernel 7.0
        let d = b"          python3-4242    [001] ...1.  8861.486565: list: (proc_pid_readdir+0x0/0x2f0)\n my t-ool-7 [000] ..... 1.5: lookup: (proc_pid_lookup+0x0/0x140)\nCPU:1 [LOST 3 EVENTS]\n x-8 [000] ..... 1.5: tcp_seq_start: (tcp_seq_start+0x0/0x140)\n x-9 [000] ..... 1.5: sched_process_exec: filename=/tmp/a b pid=9 old_pid=9\n x-9 [000] ..... 1.5: other: (other+0x0/0x140)\n";
        let h = |tid, comm: &[u8], did| Hit { tid, comm: comm.to_vec(), did };
        assert_eq!(parse(d), [h(4242, b"python3", Did::List), h(7, b"my t-ool", Did::Lookup), h(8, b"x", Did::Learned("connections")),
                              h(9, b"x", Did::Exec(b"/tmp/a b".to_vec()))]);
        assert!(parse(b"").is_empty());
    }

    #[test]
    fn process_lists() {
        let mut s = State::new(vec![]);
        let r = s.hit(me(Did::List));
        assert!(r.len() == 1 && r[0].starts_with(&format!("PROCESS_LIST pid={} ", std::process::id())) && r[0].contains(" how=list count=1 state=live "), "{:?}", r);
        assert!(s.hit(me(Did::List)).is_empty()); // told
        s.told.clear();
        assert_eq!((0..250).flat_map(|_| s.hit(me(Did::Lookup))).count(), 1);
        s.procs.exec(i32::MAX, b"/usr/bin/ps".to_vec());
        assert!(s.hit(Hit { tid: i32::MAX, comm: b"ps".to_vec(), did: Did::List }).is_empty());
        s.procs.exec(i32::MAX, b"/tmp/ps".to_vec());
        let r = s.hit(Hit { tid: i32::MAX, comm: b"ps".to_vec(), did: Did::List });
        assert!(r[0].contains("state=gone comm=\"ps\" exe=\"/tmp/ps\""), "{:?}", r);
    }

    #[test]
    fn a_scan_is_not_heard_twice() {
        let mut s = State::new(vec![]);
        let t = std::process::id() as i32;
        assert_eq!(s.listen(), "0");
        (0..LOOKUPS - 1).for_each(|_| assert!(s.hit(me(Did::Lookup)).is_empty()));
        assert_eq!(s.listen(), "0");
        assert_eq!(s.hit(me(Did::Lookup)).len(), 1);
        assert_eq!(s.listen(), format!("common_pid != {}", t));
        // another program in the same process is heard at once
        s.hit(me(Did::Exec(b"/tmp/x".to_vec())));
        assert_eq!((s.listen(), s.lookups.len()), ("0".into(), 0));
        // and the same one when its time is over, counted from zero
        (0..LOOKUPS).for_each(|_| { s.hit(me(Did::Lookup)); });
        s.mute.insert(t, Instant::now());
        assert_eq!((s.listen(), s.lookups.len()), ("0".into(), 0));
    }

    #[test]
    fn surveys() {
        let mut s = State::new(vec![]);
        let r = s.hit(me(Did::Learned("connections")));
        assert!(r.len() == 1 && r[0].starts_with("HOST_INFO what=connections pid="), "{:?}", r);
        for k in ["users", "groups", "network", "connections"] {
            assert!(s.hit(me(Did::Learned(k))).is_empty()); // weak, or told
        }
        let r = s.hit(me(Did::Learned("system")));
        assert!(r.len() == 1 && r[0].starts_with("HOST_SURVEY what=users,groups,network,connections,system by=process pid="), "{:?}", r);
        assert!(s.hit(me(Did::Learned("mounts"))).is_empty()); // once
        let mut child = process::read_process(std::process::id() as i32).unwrap();
        child.pid = i32::MAX - 1;
        assert!(s.survey(&child, Whose::Foreign, "mounts").is_none()); // nor for another child of the same parent
        // many directories, counted over several looks
        let t = std::process::id() as i32;
        assert!(s.tree(t, TREE_CALLS - 1).is_empty());
        assert!(s.tree(t, 1)[0].starts_with("HOST_INFO what=tree "));
        // a packaged program says nothing
        s.procs.exec(i32::MAX, b"/usr/bin/ss".to_vec());
        assert!(s.hit(Hit { tid: i32::MAX, comm: b"ss".to_vec(), did: Did::Learned("connections") }).is_empty());
    }
}
