//! auditd-modular-enumwatch: what programs learn about the host, seen in the kernel, not in a command line.
//!
//! `ps`, `ss` and `cat /etc/passwd` are recognised by their exec event (DET-118). A program of the attacker's own that
//! reads /proc and asks the kernel itself starts nothing, and no audit rule can tell it from the rest: procfs cannot be
//! watched for one reader, and an event for each open of /etc/passwd would be one for nearly every program. This watcher
//! looks at three places:
//! - kernel probes, through tracefs only (no eBPF program, no compiler), on functions that only print or dump a table
//!   (what.rs): the list of processes, connections, neighbours, routes, modules, the machine's DMI data;
//! - fanotify on a few files (files.rs): users, groups, logs, logins, the package list;
//! - counts in the kernel for each thread (no event for each): of the directories it reads, a walk through the file system, and of the pids it
//!   tries by name in /proc.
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
//! Runs as root (tracefs is root's), with only CAP_SYS_PTRACE (/proc/PID/exe of other users' processes), CAP_DAC_READ_SEARCH (/proc/PID/environ
//! of theirs) and CAP_AUDIT_WRITE; CAP_SYS_ADMIN is given up as soon as the fanotify group exists. See the systemd unit.
//! Sources: T1057 https://attack.mitre.org/techniques/T1057/, kprobetrace https://docs.kernel.org/trace/kprobetrace.html,
//!          fs/proc/base.c https://github.com/torvalds/linux/blob/master/fs/proc/base.c (proc_pid_readdir,
//!          proc_pid_lookup), proc(5) https://man7.org/linux/man-pages/man5/proc.5.html, capabilities(7)
//!          https://man7.org/linux/man-pages/man7/capabilities.7.html

mod acts;
mod agents;
mod files;
mod leave;
mod process;
mod what;

use std::collections::HashMap;
use std::io::Write;
use std::time::{Duration, Instant};
use auditd_modular::process::{id_of, small};
use auditd_modular::starts::{self, Starts};
use auditd_modular::told::Told;
use auditd_modular::tracefs::{read_ready, Counts, Tracefs};
use auditd_modular::{audit_text, audit_user, install_signals, stop_signal};
use agents::Agents;
use files::{Files, Seen};
use leave::{Leave, MEMORY, OFTEN, START, WINDOW};
use process::{read_process, text, Proc, Processes, Whose};
use regex::bytes::Regex;
use what::{kind, shows, strong, PROBES};

const TAG: &str = "auditd-modular-enumwatch";
const GROUP: &str = "auditd_modular_enumwatch";
/// Who was made and what was started: read when a hit is told, or when a buffer is half full
const STARTS_GROUP: &str = "auditd_modular_enumwatch_starts";
const STARTS: &str = "auditd-modular-enumwatch-starts";
/// The probe that counts the pids tried by name
const LOOKUP: &str = "lookup";
const LOOKUPS: u64 = 100;
const LOOKUP_WINDOW: Duration = Duration::from_secs(10);
/// The probe that counts directories (iterate_dir: each getdents call; a directory takes two or more)
const TREE: &str = "iterate_dir";
const TREE_CALLS: u64 = 600;
/// The counts are read, the files that nearly every program opens are asked for, and those that were replaced are marked, this often
const TICK: Duration = Duration::from_secs(3);
const CHECK: Duration = Duration::from_secs(30);
/// A thread of an installed program that does the same all the time is not heard for so long, unless it runs another program
const LONG: Duration = Duration::from_secs(600);
/// So many programs from elsewhere than the installed ones within WINDOW: they wake this watcher no more for as long. What each then opens is mostly
/// known all the same (files.rs)
const STARTS_OFTEN: u32 = 50;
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
    if let Err(e) = audit_user(&line) {
        eprintln!("{}: audit write failed: {}", TAG, e);
    }
}

#[derive(Debug, PartialEq)]
enum Did {
    /// the pid's directories listed in /proc
    List,
    /// by one of PROBES
    Learned(&'static str),
    /// another program
    Exec,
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
        Regex::new(r"(?m-u)^ *(.{0,64}?)-(\d+) +(?:\( *[0-9-]+\) +)?\[\d+\] +\S+ +\d+\.\d+: (?:(\w+): \((\w+)\+0x|(sched_process_exec): )").unwrap()
    });
    r.captures_iter(data).filter_map(|c| {
        let did = match (c.get(3), c.get(5)) {
            (_, Some(_)) => Did::Exec,
            (Some(e), _) => match std::str::from_utf8(e.as_bytes()).ok()? {
                "list" => Did::List,
                START => Did::Exec,
                f => Did::Learned(PROBES.iter().find(|p| p.0 == f)?.0),
            },
            _ => return None,
        };
        Some(Hit { tid: std::str::from_utf8(&c[2]).ok()?.parse().ok()?, comm: c[1].to_vec(), did })
    }).collect()
}

/// An act is told again after this long: each is an act of its own, but a debugger reads the memory it looks at many times
const ACT_QUIET: Duration = Duration::from_secs(10);

struct State {
    starts: Option<Starts>,
    /// they were not asked yet in this round
    ask: bool,
    procs: Processes,
    leave: Leave,
    agents: Agents,
    /// thread -> first lookup, how many
    lookups: HashMap<i32, (Instant, u64)>,
    /// thread -> first directory of this minute, how many calls
    trees: HashMap<i32, (Instant, u64)>,
    /// (program, command line, uid, kind) -> when it was reported
    told: Told,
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

/// Those that a process learns for: "process" or "parent", and the key of State::learned.
fn who(p: &Proc) -> Vec<(&'static str, String)> {
    let mut by = vec![("process", format!("p{}", p.pid))];
    // the children of init are unrelated services
    if p.ppid > 2 {
        by.push(("parent", format!("g{}", p.ppid)));
    }
    by
}

impl State {
    fn new(ignore: Vec<String>, starts: Option<Starts>) -> State {
        State { starts, ask: true, procs: Processes::new(ignore), leave: Leave::default(), agents: Agents::default(), lookups: HashMap::new(), trees: HashMap::new(),
                told: Told::default(), learned: HashMap::new(), acts: HashMap::new() }
    }

    /// The processes made and the programs started since the last round: asked once in a round, after what they did was read.
    fn news(&mut self) {
        if !std::mem::take(&mut self.ask) {
            return;
        }
        for d in self.starts.as_mut().map_or(Vec::new(), |s| s.take()) {
            match &d {
                starts::Did::Born { new, maker, thread, .. } => {
                    self.other_program(*new);
                    if !thread {
                        self.agents.born(*new, *maker);
                    }
                }
                starts::Did::Exec(b) => {
                    self.other_program(b.pid);
                    if self.agents.ran(b.pid, [&b.path, b.then.as_ref().map_or(b"", |t| &t.name)]) {
                        self.leave.sockets_again();
                    }
                }
                starts::Did::Lost => self.agents.missed(),
            }
            self.procs.did(d);
        }
        if self.starts.as_ref().map_or(true, |s| !s.missing().is_empty()) {
            self.agents.missed();
        }
    }

    /// Its counts begin anew, and what it does, or what is done to it, is another act.
    fn other_program(&mut self, pid: i32) {
        let read = self.leave.other_program(pid);
        self.lookups.remove(&pid);
        if !self.acts.is_empty() {
            let target = if read { format!("MEMORY_ACCESS {}", pid) } else { String::new() };
            self.acts.retain(|k, t| k.0 != pid && k.1 != target && t.elapsed() < ACT_QUIET);
        }
    }

    /// The process of a thread and whose program it runs.
    fn look(&mut self, tid: i32, comm: &[u8]) -> (Proc, Whose) {
        self.news();
        self.procs.look(tid, comm)
    }

    fn first(&mut self, p: &Proc, k: &'static str) -> bool {
        self.told.first((p.same(), k), QUIET)
    }

    /// The records of one hit.
    fn hit(&mut self, h: Hit) -> Vec<String> {
        let event = match h.did {
            Did::Exec => {
                self.other_program(h.tid);
                if self.leave.heard(START, 0, 0) == STARTS_OFTEN {
                    self.leave.out(START, 0, 0, WINDOW, None);
                }
                return Vec::new();
            }
            Did::List => "list",
            Did::Learned(f) => f,
        };
        let out = if h.did == Did::List { self.list(h.tid, &h.comm, "list", 1) } else { self.learn(h.tid, &h.comm, shows(event)) };
        if self.leave.heard(event, h.tid, 0) == OFTEN {
            let installed = self.procs.installed(h.tid).is_some() || matches!(self.look(h.tid, &h.comm).1, Whose::Known | Whose::Packaged);
            match id_of(format!("/proc/{}/exe", h.tid)).filter(|_| installed) {
                // nothing more to learn of it as long as it runs this program
                file @ Some(_) => self.leave.out(event, h.tid, 0, LONG, file),
                // each minute counts for a survey: what it is not asked for meanwhile, it still learns
                None => {
                    self.leave.out(event, h.tid, 0, WINDOW, None);
                    let (p, _) = self.look(h.tid, &h.comm);
                    let k = if event == "list" { kind("processes") } else { shows(event) };
                    for (_, key) in who(&p) {
                        self.learned.get_mut(&key).into_iter().flatten().filter(|x| x.0 == k).for_each(|x| x.1 = Instant::now() + WINDOW);
                    }
                }
            }
        }
        out
    }

    /// The files that only count for a survey, opened between the last look at them, which was at `since`, and this one, at `now`: a while ago, when
    /// the process may have run another program. `tells`: Files::tells().
    fn opened(&mut self, queue: Vec<(i32, Vec<Seen>)>, since: u64, now: u64, tells: impl Fn(starts::Id) -> bool) -> Vec<String> {
        let mut out = Vec::new();
        for (pid, seen) in queue {
            self.news();
            for (k, p, whose) in self.procs.openers(pid, &seen, since, now, &tells) {
                out.extend(self.learned_by(&p, whose, k));
            }
        }
        self.procs.all_told(now);
        out
    }

    fn list(&mut self, tid: i32, comm: &[u8], how: &str, count: u64) -> Vec<String> {
        if self.procs.installed(tid) == Some(Whose::Known) {
            return Vec::new();
        }
        let (p, whose) = self.look(tid, comm);
        self.listed(&p, whose, how, count)
    }

    fn listed(&mut self, p: &Proc, whose: Whose, how: &str, count: u64) -> Vec<String> {
        let mut out = Vec::new();
        if whose != Whose::Known && self.first(p, "") {
            out.push(format!("PROCESS_LIST {} how={} count={} {}", p.fields(), how, count, p.names()));
        }
        out.extend(self.survey(p, whose, kind("processes")));
        out
    }

    /// Pids a thread tried by name, counted by the kernel since the last look, which was at `since`. `processes`: so many there are.
    fn tried(&mut self, tid: i32, n: u64, processes: u64, since: u64) -> Vec<String> {
        if !passed(&mut self.lookups, tid, n, LOOKUPS, LOOKUP_WINDOW) {
            return Vec::new();
        }
        let count = self.lookups.get(&tid).map_or(n, |x| x.1);
        // a program whose work it is tries those that it finds in /proc. If there were more than there are processes, somebody has tried
        // numbers, and has started such a program in the same process since then
        if n > processes + LOOKUPS && self.look(tid, b"").1 == Whose::Known {
            if let Some((p, whose)) = self.procs.before(tid, since) {
                return self.listed(&p, whose, LOOKUP, count);
            }
        }
        self.list(tid, b"", LOOKUP, count)
    }

    fn act(&mut self, tid: i32, act: acts::Act) -> Option<String> {
        match act {
            acts::Act::Agent(owner, ino) => {
                self.connected(tid, owner, ino);
                return None;
            }
            // a debugger reads the memory it looks at many times: judged once in a while
            acts::Act::Memory(target) => {
                // either may have started a program since
                self.news();
                let n = self.leave.heard(MEMORY, tid, target as u64);
                if n == OFTEN {
                    self.leave.out(MEMORY, tid, target as u64, ACT_QUIET, None);
                }
                if n > 1 {
                    return None;
                }
            }
            _ => {}
        }
        let p = read_process(tid).unwrap_or_else(|| self.look(tid, b"").0);
        let (what, object) = acts::record(&p, &act, &self.procs)?;
        self.tell(&p, what, object)
    }

    /// Somebody connected to a listening Unix socket of a user.
    fn connected(&mut self, tid: i32, owner: i64, ino: u64) {
        // an agent may have started just now
        self.news();
        let often = ino != 0 && self.leave.heard("act_agent", 0, ino) == OFTEN;
        if self.agents.none((owner, ino)) {
            if often {
                self.leave.out("act_agent", 0, ino, agents::NONE_FOR, None);
            }
            return;
        }
        // nearly always a program of the user, in a login session
        let login = small(&format!("/proc/{}/loginuid", tid)).and_then(|t| std::str::from_utf8(&t).ok()?.trim().parse::<i64>().ok());
        if login != Some(owner) {
            let p = read_process(tid).unwrap_or_else(|| self.look(tid, b"").0);
            if !acts::is_of(&p, owner) {
                self.agents.connected((owner, ino), Some(p));
                return;
            }
        }
        if often {
            self.agents.connected((owner, ino), None);
        }
    }

    /// The connections of this round that were made to agents.
    fn agents(&mut self) -> Vec<String> {
        self.agents.answers().into_iter().filter_map(|(p, owner, (pid, name))| {
            self.tell(&p, format!("AGENT_CONNECT agent_pid={} agent={} agent_uid={}", pid, name, owner), pid.to_string())
        }).collect()
    }

    fn tell(&mut self, p: &Proc, what: String, object: String) -> Option<String> {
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
        if self.procs.installed(tid).is_some() {
            return Vec::new();
        }
        let (p, whose) = self.look(tid, comm);
        self.learned_by(&p, whose, k)
    }

    fn learned_by(&mut self, p: &Proc, whose: Whose, k: &'static str) -> Vec<String> {
        if !matches!(whose, Whose::Foreign | Whose::Shell) {
            return Vec::new();
        }
        let mut out = Vec::new();
        if strong(k) && self.first(p, k) {
            out.push(format!("HOST_INFO what={} {} {}", k, p.fields(), p.names()));
        }
        out.extend(self.survey(p, whose, k));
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
        let (by, mut full) = (who(p), None);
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
        let new = by.into_iter().fold(true, |new, (_, key)| self.told.first(("survey", key), QUIET) && new);
        new.then(|| format!("HOST_SURVEY what={} by={} {} {}", kinds, who, p.fields(), p.names()))
    }
}

/// What the kernel tells, and the tables it counts in. The names of those it does not have.
struct Heard {
    pipe: i32,
    /// START is there
    starts: bool,
    probes: usize,
    missing: Vec<&'static str>,
    lookups: Option<Counts>,
    trees: Option<Counts>,
}

fn start() -> std::io::Result<(Tracefs, Heard)> {
    let t = Tracefs::open("dynamic_events", GROUP, TAG).or_else(|_| Tracefs::open("kprobe_events", GROUP, TAG))?;
    let on = |event: &str, forms: &[&str], filter: &str| {
        forms.iter().any(|f| t.define(&format!("p:{}/{} {}\n", GROUP, event, f)).is_ok())
            && (filter.is_empty() || t.filter(event, filter).is_ok()) && t.enable_one(event).is_ok()
    };
    let count = |event: &'static str, function: &str| t.define(&format!("p:{}/{} {}\n", GROUP, event, function)).and_then(|_| t.count_by_thread(event)).ok();
    let r = (|| {
        t.define(&format!("p:{}/list proc_pid_readdir\n", GROUP))?;
        t.wake_at_once();
        t.enable_one("list")?;
        let (lookups, trees) = (count(LOOKUP, "proc_pid_lookup"), count(TREE, TREE));
        // not every kernel has every function (another version, one the compiler inlined): the others still work
        let tables = PROBES.iter().filter(|(f, _)| on(f, &[f], "")).count();
        let mut missing: Vec<&str> = acts::PROBES.iter().filter(|(event, forms, filter)| !on(event, forms, filter)).map(|p| p.0).collect();
        let probes = 1 + lookups.is_some() as usize + trees.is_some() as usize + tables + acts::PROBES.len() - missing.len();
        if lookups.is_none() {
            missing.push(LOOKUP);
        }
        let starts = t.define(&format!("t:{}/{} {}\n", GROUP, START, leave::START_ARGS)).and_then(|_| t.filter(START, &leave::elsewhere())).and_then(|_| t.enable_one(START)).is_ok();
        Ok(Heard { pipe: t.pipe()?, starts, probes, missing, lookups, trees })
    })();
    if r.is_err() {
        t.close();
    }
    r.map(|h| (t, h))
}

/// So many processes there are, and some tens of other names in /proc (the link count of proc_root_getattr(),
/// https://github.com/torvalds/linux/blob/master/fs/proc/root.c).
fn processes() -> u64 {
    std::fs::metadata("/proc").map_or(u64::MAX / 2, |m| std::os::unix::fs::MetadataExt::nlink(&m))
}

/// Gives up every capability but the three that are needed all the time (capset(2)
/// https://man7.org/linux/man-pages/man2/capset.2.html, version 3 of the structures).
fn drop_capabilities() -> std::io::Result<()> {
    const KEEP: u32 = 1 << 2 | 1 << 19 | 1 << 29; // CAP_DAC_READ_SEARCH, CAP_SYS_PTRACE, CAP_AUDIT_WRITE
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
    auditd_modular::small_heap();
    let args: Vec<String> = std::env::args().collect();
    let ignore: Vec<String> = args.iter().position(|a| a == "--ignore").and_then(|i| args.get(i + 1)).map_or("", |s| s.as_str()).split(',')
        .map(|s| s.trim().to_string()).filter(|s| s.starts_with('/')).collect();
    install_signals();
    // names a process that ends at once; a kernel without it: the enricher's exec event still does
    let mut made = Tracefs::open("dynamic_events", STARTS_GROUP, STARTS).or_else(|_| Tracefs::open("kprobe_events", STARTS_GROUP, STARTS)).ok();
    let starts = made.as_ref().and_then(|t| Starts::on(t).ok());
    if starts.is_none() {
        made.take().iter().for_each(|t| t.close());
    }
    let (tr, mut heard) = match start() {
        Ok(x) => x,
        Err(e) => {
            emit(&format!("WARN not started: tracefs: {}", audit_text(e.to_string().as_bytes())));
            // an open buffer holds its instance
            drop(starts);
            made.iter().for_each(|t| t.close());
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
    emit(&format!("INFO started version={} probes={} files={} ignore={}", auditd_modular::version(), heard.probes, files.as_ref().map_or(0, |f| f.count()),
                  text(ignore.join(",").as_bytes())));
    if !heard.missing.is_empty() {
        emit(&format!("WARN probes missing={} (arguments by name need kernel 6.6 with BTF)", heard.missing.join(",")));
    }
    let mut st = State::new(ignore, starts);
    if heard.starts {
        st.leave = Leave::of_probe();
    }
    let (mut sec, mut n_sec, mut dropped) = (Instant::now(), 0usize, 0u64);
    let me = std::process::id() as i32;
    let (mut tick, mut check, mut looked, mut read) = (Instant::now() + TICK, Instant::now() + CHECK, starts::now(), starts::now());
    let overruns = || tr.overruns() + made.as_ref().map_or(0, |t| t.overruns());
    let mut last_overrun = overruns();
    let mut buf = vec![0u8; 1 << 16];
    let fds = [heard.pipe, files.as_ref().map_or(-1, |f| f.fd())];
    while stop_signal() == 0 {
        let due = st.leave.next().map_or(tick, |n| n.min(tick));
        // rounded up: not a moment too early
        let ms = due.saturating_duration_since(Instant::now()).as_micros().div_ceil(1000) as i32;
        let ready = match st.starts.as_mut() {
            Some(s) => s.wait(&fds, ms),
            None => auditd_modular::ring::wait(&fds, &mut [], ms),
        };
        st.ask = true;
        let mut out = Vec::new();
        // a read returns whole lines (ftrace hands out whole entries)
        let n = match if ready[0] { read_ready(heard.pipe, &mut buf, 0) } else { Ok(0) } {
            Ok(n) => n,
            Err(e) => {
                emit(&format!("ALERT trace_pipe: {}", audit_text(e.to_string().as_bytes())));
                break;
            }
        };
        // the pipe is read first, so what a program opened before a probe hit is here too; told in this order: programs
        // that started, files, probes. A survey then has the files read before its last kind.
        let (execs, hits): (Vec<Hit>, Vec<Hit>) = parse(&buf[..n]).into_iter().filter(|h| h.tid != me).partition(|h| h.did == Did::Exec);
        let (weak, strong, lost) = files.as_ref().map_or((Vec::new(), Vec::new(), 0), |f| f.read());
        let since = std::mem::replace(&mut read, starts::now());
        dropped += lost;
        out.extend(execs.into_iter().flat_map(|h| st.hit(h)));
        out.extend(st.opened(weak.into_iter().filter(|o| o.0 != me).collect(), since, read, |file| files.as_ref().map_or(false, |f| f.tells(file))));
        out.extend(strong.into_iter().filter(|o| o.0 != me).flat_map(|(pid, k)| st.learn(pid, b"", k)));
        out.extend(hits.into_iter().flat_map(|h| st.hit(h)));
        out.extend(acts::parse(&buf[..n]).into_iter().filter(|a| a.0 != me).filter_map(|(tid, a)| st.act(tid, a)));
        out.extend(st.agents());
        if Instant::now() >= tick {
            tick = Instant::now() + TICK;
            let [lookups, trees] = [&mut heard.lookups, &mut heard.trees].map(|c| c.as_mut().map_or(Vec::new(), |c| c.take(&tr)));
            dropped += [&mut heard.lookups, &mut heard.trees].into_iter().flatten().map(|c| c.lost()).sum::<u64>();
            st.news();
            let (since, processes) = (std::mem::replace(&mut looked, starts::now()), if lookups.is_empty() { 0 } else { processes() });
            out.extend(lookups.into_iter().filter(|c| c.0 != me).flat_map(|(tid, n)| st.tried(tid, n, processes, since)));
            out.extend(trees.into_iter().flat_map(|(tid, n)| st.tree(tid, n)));
            files.iter_mut().for_each(|f| f.mark());
            st.leave.tidy();
            st.leave.look();
        } else if st.starts.as_ref().map_or(false, |s| s.is_full()) || st.leave.next().map_or(false, |n| n <= Instant::now()) {
            // before a thread is left out: one that started another program meanwhile is not
            st.news();
        }
        st.leave.write(&tr, acts::condition);
        for r in out {
            if sec.elapsed() >= Duration::from_secs(1) {
                sec = Instant::now();
                n_sec = 0;
            }
            n_sec += 1;
            if n_sec > MAX_PER_SEC { dropped += 1 } else { emit(&r) }
        }
        if Instant::now() >= check {
            check = Instant::now() + CHECK;
            let o = overruns();
            dropped += o.saturating_sub(last_overrun);
            last_overrun = o;
            if dropped > 0 {
                emit(&format!("ALERT dropped={} (more than {} records a second, or a buffer of the kernel was full)", dropped, MAX_PER_SEC));
                dropped = 0;
            }
        }
    }
    unsafe { libc::close(heard.pipe) };
    // an open table or buffer holds its instance
    drop((heard.lookups, heard.trees, st.starts));
    tr.close();
    made.iter().for_each(|t| t.close());
    emit(&format!("INFO stopping signal={}", stop_signal()));
}

#[cfg(test)]
mod tests {
    use super::*;

    use process::tests::exec;

    fn me(did: Did) -> Hit {
        Hit { tid: std::process::id() as i32, comm: b"t".to_vec(), did }
    }

    #[test]
    fn trace_lines() {
        // lab, kernel 7.0
        let d = b"          python3-4242    [001] ...1.  8861.486565: list: (proc_pid_readdir+0x0/0x2f0)\n my t-ool-7 [000] ..... 1.5: mounts_open: (mounts_open+0x0/0x140)\nCPU:1 [LOST 3 EVENTS]\n x-8 [000] ..... 1.5: tcp_seq_start: (tcp_seq_start+0x0/0x140)\n x-9 [000] ..... 1.5: sched_process_exec: filename=/tmp/a b pid=9 old_pid=9\n x-9 [000] ..... 1.5: other: (other+0x0/0x140)\n x-10 [000] ..... 1.5: start: (__probestub_sched_process_exec+0x0/0x10) a=0x1 b=0x0\n";
        let h = |tid, comm: &[u8], did| Hit { tid, comm: comm.to_vec(), did };
        assert_eq!(parse(d), [h(4242, b"python3", Did::List), h(7, b"my t-ool", Did::Learned("mounts_open")), h(8, b"x", Did::Learned("tcp_seq_start")),
                              h(9, b"x", Did::Exec), h(10, b"x", Did::Exec)]);
        assert!(parse(b"").is_empty());
    }

    fn state() -> State {
        State::new(vec![], None)
    }

    #[test]
    fn process_lists() {
        let mut s = state();
        let r = s.hit(me(Did::List));
        assert!(r.len() == 1 && r[0].starts_with(&format!("PROCESS_LIST pid={} ", std::process::id())) && r[0].contains(" how=list count=1 state=live "), "{:?}", r);
        assert!(s.hit(me(Did::List)).is_empty()); // told
        s.told = Told::default();
        let t = std::process::id() as i32;
        assert!(s.tried(t, LOOKUPS - 1, 0, 0).is_empty());
        let r = s.tried(t, 51, 0, 0);
        assert!(r.len() == 1 && r[0].contains(" how=lookup count=150 "), "{:?}", r);
        s.told = Told::default();
        assert!(s.tried(t, 1000, 0, 0).is_empty()); // told in this window
        // another program in the same process is counted anew
        s.hit(me(Did::Exec));
        assert_eq!(s.tried(t, LOOKUPS, 0, 0).len(), 1);
        s.procs.did(exec("/usr/bin/ps", None));
        assert!(s.hit(Hit { tid: i32::MAX, comm: b"ps".to_vec(), did: Did::List }).is_empty());
        s.procs.did(exec("/tmp/ps", None));
        let r = s.hit(Hit { tid: i32::MAX, comm: b"ps".to_vec(), did: Did::List });
        assert!(r[0].contains("state=gone comm=\"ps\" exe=\"/tmp/ps\""), "{:?}", r);
    }

    #[test]
    fn a_scan_and_then_a_program_that_may() {
        // the process i32::MAX is never alive
        for (first, n, told) in [("/tmp/scan", 5000, true), ("/tmp/scan", 250, false), ("/usr/bin/ps", 5000, false)] {
            let mut s = state();
            s.procs.did(exec(first, None));
            let since = starts::now();
            s.procs.did(exec("/usr/bin/ps", None));
            let r = s.tried(i32::MAX, n, 200, since);
            assert!(r.len() == told as usize && r.iter().all(|r| r.contains(&format!(" how=lookup count={} state=gone ", n)) && r.contains("exe=\"/tmp/scan\"")), "{:?}", r);
            // it started long ago
            s.lookups.clear();
            assert!(s.tried(i32::MAX, n, 200, starts::now()).is_empty());
        }
        // the process that scanned is older than this one, and nobody knows what it ran
        let mut s = state();
        let since = starts::now();
        s.procs.did(exec("/usr/bin/ps", None));
        let r = s.tried(i32::MAX, 5000, 200, since);
        assert!(r.len() == 1 && r[0].contains(" how=lookup count=5000 state=gone ") && r[0].contains("exe=\"\""), "{:?}", r);
        assert!((10..100_000).contains(&processes()));
    }

    #[test]
    fn what_is_heard_often() {
        let path = std::env::current_exe().unwrap().to_str().unwrap().to_string();
        // a program of nobody: a while, for each minute counts for a survey; one that is known: as long as it runs
        for (ignore, long) in [(vec![], WINDOW), (vec![path], LONG)] {
            let mut s = State::new(ignore, None);
            (1..OFTEN).for_each(|_| drop(s.hit(me(Did::List))));
            assert!(s.leave.next().is_none());
            s.hit(me(Did::List));
            let next = s.leave.next().unwrap();
            assert!(next > Instant::now() && s.leave.until().unwrap() > next + long - Duration::from_secs(1) && s.leave.until().unwrap() <= next + long);
            s.hit(me(Did::Exec));
            assert!(s.leave.until().is_none());
        }
        // the memory of the same process: judged once, then left out, until one of the two starts another program
        let mut s = state();
        let t = std::process::id() as i32;
        for other in [t, 1] {
            assert!(s.act(t, acts::Act::Memory(1)).unwrap().starts_with("MEMORY_ACCESS target_pid=1 "));
            (2..OFTEN).for_each(|_| assert!(s.act(t, acts::Act::Memory(1)).is_none()));
            assert!(s.leave.until().is_none() && s.act(t, acts::Act::Memory(1)).is_none() && s.leave.until().is_some());
            s.other_program(i32::MAX);
            assert!(s.leave.until().is_some() && s.acts.len() == 1);
            s.other_program(other);
            assert!(s.leave.until().is_none() && s.acts.is_empty());
        }
    }

    #[test]
    fn sockets_of_no_agent() {
        let mut s = state();
        let me = read_process(std::process::id() as i32).unwrap();
        // somebody else's: whose it is is asked at once; the own one: only when there are many
        s.act(me.pid, acts::Act::Agent(me.uid + 1, 1));
        assert!(s.agents().is_empty() && s.agents.none((me.uid + 1, 1)));
        (1..OFTEN).for_each(|_| drop(s.act(me.pid, acts::Act::Agent(me.uid, 2))));
        assert!(s.agents().is_empty() && !s.agents.none((me.uid, 2)));
        s.act(me.pid, acts::Act::Agent(me.uid, 2));
        assert!(s.agents().is_empty() && s.agents.none((me.uid, 2)));
        // known, and often: the kernel leaves it out
        (2..OFTEN).for_each(|_| drop(s.act(me.pid, acts::Act::Agent(me.uid + 1, 1))));
        assert!(s.leave.until().is_none());
        s.act(me.pid, acts::Act::Agent(me.uid + 1, 1));
        assert!(s.leave.until().is_some());
    }

    #[test]
    fn surveys() {
        let mut s = state();
        let t = std::process::id() as i32;
        let r = s.hit(me(Did::Learned("tcp_seq_start")));
        assert!(r.len() == 1 && r[0].starts_with("HOST_INFO what=connections pid="), "{:?}", r);
        for k in ["users", "groups", "network", "connections"] {
            assert!(s.learn(t, b"", k).is_empty()); // weak, or told
        }
        let r = s.hit(me(Did::Learned("version_proc_show")));
        assert!(r.len() == 1 && r[0].starts_with("HOST_SURVEY what=users,groups,network,connections,system by=process pid="), "{:?}", r);
        assert!(s.hit(me(Did::Learned("mounts_open"))).is_empty()); // once
        let mut child = process::read_process(t).unwrap();
        child.pid = i32::MAX - 1;
        assert!(s.survey(&child, Whose::Foreign, "mounts").is_none()); // nor for another child of the same parent
        // what is not asked for during a pause counts until its end
        let of = |s: &State, k: &str| s.learned[&format!("p{}", t)].iter().find(|x| x.0 == k).map(|x| x.1);
        assert!(of(&s, "mounts").unwrap() <= Instant::now() && of(&s, "connections").unwrap() <= Instant::now());
        (1..OFTEN).for_each(|_| drop(s.hit(me(Did::Learned("mounts_open")))));
        assert!(of(&s, "mounts").unwrap() > Instant::now() + WINDOW / 2 && of(&s, "connections").unwrap() <= Instant::now());
        // many directories, counted over several looks
        assert!(s.tree(t, TREE_CALLS - 1).is_empty());
        assert!(s.tree(t, 1)[0].starts_with("HOST_INFO what=tree "));
        // a packaged program says nothing
        s.procs.did(exec("/usr/bin/ss", None));
        assert!(s.hit(Hit { tid: i32::MAX, comm: b"ss".to_vec(), did: Did::Learned("tcp_seq_start") }).is_empty());
    }

    /// Those of files that nearly every program opens
    const KINDS: [&str; 5] = ["users", "groups", "network", "system", "mounts"];

    /// `$(</proc/net/tcp)`: each child of the shell reads one file, starts no program, and is gone when it is asked for.
    #[test]
    fn a_survey_by_children_that_only_fork() {
        let mut s = state();
        s.procs.did(exec("/tmp/x", None));
        let kinds = ["tcp_seq_start", "version_proc_show", "mounts_open", "arp_seq_start", "fib_route_seq_start"];
        let mut out = Vec::new();
        for (i, k) in kinds.into_iter().enumerate() {
            let new = i32::MAX - 1 - i as i32;
            s.procs.did(starts::Did::Born { at: starts::now(), new, maker: i32::MAX, thread: false });
            out.extend(s.hit(Hit { tid: new, comm: b"x".to_vec(), did: Did::Learned(k) }));
        }
        let survey = format!("HOST_SURVEY what=connections,system,mounts,neighbours,network by=parent pid={} ppid={} ", i32::MAX - 5, i32::MAX);
        assert!(out.iter().any(|r| r.starts_with(&survey) && r.contains("exe=\"/tmp/x\"")), "{:?}", out);
        // files that are asked for later, when all of them are gone
        let mut s = state();
        s.procs.did(exec("/tmp/x", None));
        let since = starts::now();
        let opens = KINDS.into_iter().enumerate().map(|(i, k)| {
            let new = i32::MAX - 1 - i as i32;
            s.procs.did(starts::Did::Born { at: starts::now(), new, maker: i32::MAX, thread: false });
            (new, vec![Seen::Opened(k)])
        }).collect();
        let r = s.opened(opens, since, starts::now(), |_| true);
        assert!(r.len() == 1 && r[0].starts_with("HOST_SURVEY what=users,groups,network,system,mounts by=parent pid=") && r[0].contains("exe=\"/tmp/x\""), "{:?}", r);
    }

    #[test]
    fn a_survey_and_then_another_program() {
        // the process i32::MAX is never alive; `after`: the numbers of the files that were opened to start a program in it after that
        let opens = |after: &[u32]| vec![(i32::MAX, KINDS.map(Seen::Opened).into_iter().chain(after.iter().map(|n| Seen::Started(*n))).collect::<Vec<_>>())];
        let ss = auditd_modular::process::kernel_id("/usr/bin/ss").unwrap().1 as u32;
        for (first, told) in [("/tmp/x", true), ("/usr/bin/id", false), ("/usr/bin/sh", true)] {
            let mut s = state();
            s.procs.did(exec(first, None));
            let since = starts::now();
            s.procs.did(exec("/usr/bin/ss", None));
            // by the second one, that has just started or long ago; by nobody that is known
            let now = starts::now();
            assert!(s.opened(opens(&[]), since, now, |_| true).is_empty() && s.opened(opens(&[]), now, now, |_| true).is_empty());
            assert!(state().opened(opens(&[ss]), since, now, |_| true).is_empty());
            let r = s.opened(opens(&[1, ss, 1]), since, now, |_| true);
            let exe = format!("exe={:?}", std::fs::canonicalize(first).unwrap_or(first.into()));
            let of = |r: &String| r.starts_with("HOST_SURVEY what=users,groups,network,system,mounts by=process ") && r.contains(&exe);
            assert!(r.len() == told as usize && r.iter().all(of), "{:?}", r);
            // the kernel was in the middle of that start when the queue was read, or it came after that
            for after in [&[ss][..], &[]] {
                let mut s = state();
                s.procs.did(exec(first, None));
                let now = starts::now();
                s.procs.did(exec("/usr/bin/ss", None));
                assert_eq!(s.opened(opens(after), 0, now, |_| true).iter().filter(|r| of(r)).count(), told as usize);
            }
        }
    }

    /// A program that changes to the user of a service opens /etc/passwd and /etc/group, and starts the service, at last by a script.
    #[test]
    fn a_service_and_who_started_it() {
        let started = |path: &str, comm: &str, file: u64| {
            let starts::Did::Exec(mut b) = exec(path, Some("x")) else { unreachable!() };
            b.then = b.then.map(|t| starts::Then { comm: comm.into(), name: comm.into(), file: (1, file), ..t });
            starts::Did::Exec(b)
        };
        let [users, groups, others @ ..] = KINDS.map(Seen::Opened);
        // the script is the file 5, its interpreter the file 2
        let queue = [&[Seen::Started(1), users, groups, Seen::Started(5), Seen::Started(2), Seen::Started(3)], &others[..]].concat();
        // it is read when the script starts, or not before the service itself has run for a while
        for at_once in [true, false] {
            let mut s = state();
            let since = starts::now();
            s.procs.did(started("/usr/bin/setpriv", "setpriv", 1));
            s.procs.did(started("/bin/sh", "start.sh", 2));
            let now = starts::now();
            let (first, rest) = queue.split_at(if at_once { 5 } else { 0 });
            let mut out = s.opened(vec![(i32::MAX, first.to_vec())], since, now, |_| true);
            s.procs.did(started("/opt/app/server", "server", 3));
            std::thread::sleep(Duration::from_millis(20));
            let end = starts::now();
            out.extend(s.opened(vec![(i32::MAX, rest.to_vec())], if at_once { now } else { since }, end, |_| true));
            assert!(out.is_empty(), "{:?}", out);
            // that one asks for all five itself
            out.extend(s.opened(vec![(i32::MAX, vec![users, groups])], end, starts::now(), |_| true));
            assert!(out.len() == 1 && out[0].starts_with("HOST_SURVEY what=network,system,mounts,users,groups by=process ") && out[0].contains("exe=\"/opt/app/server\""), "{:?}", out);
        }
    }

    /// `x=$(while read l; do :; done </etc/passwd; ...; id -u)`: a child that was only made opens the files and then starts one program.
    #[test]
    fn a_survey_by_a_child_and_then_another_program() {
        let child = |i: i32| i32::MAX - 1 - i;
        let exec_in = |pid: i32, path: &str| match exec(path, None) { starts::Did::Exec(mut b) => { b.pid = pid; starts::Did::Exec(b) } d => d };
        let id = auditd_modular::process::kernel_id("/usr/bin/id").unwrap().1 as u32;
        for (n, by) in [(1, "process"), (5, "parent")] {
            // by the children themselves (`cat </etc/passwd`: the child of the shell opens it), or by the programs that they start (`cat /etc/passwd`)
            for before in [true, false] {
                let mut s = state();
                s.procs.did(exec("/tmp/x", None));
                let since = starts::now();
                for i in 0..n {
                    s.procs.did(starts::Did::Born { at: starts::now(), new: child(i), maker: i32::MAX, thread: false });
                    s.procs.did(exec_in(child(i), "/usr/bin/id"));
                }
                let queue = |i| {
                    let own = KINDS.into_iter().enumerate().filter(|(j, _)| *j as i32 % n == i).map(|(_, k)| Seen::Opened(k));
                    let id = Some(Seen::Started(id));
                    if before { own.chain(id).collect() } else { id.into_iter().chain(own).collect() }
                };
                let r = s.opened((0..n).map(|i| (child(i), queue(i))).collect(), since, starts::now(), |_| true);
                let start = format!("HOST_SURVEY what=users,groups,network,system,mounts by={} pid={} ppid={} ", by, child(n - 1), i32::MAX);
                assert!(r.len() == before as usize && r.iter().all(|r| r.starts_with(&start) && r.contains("exe=\"/tmp/x\"")), "{:?}", r);
            }
        }
    }
}
