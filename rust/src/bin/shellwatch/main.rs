//! auditd-modular-shellwatch: every line typed into an interactive bash, as soon as Enter is pressed (EventID 134,
//! DET-094; the enricher adds DET-095/DET-096 for lines that hide a command from the history or clear it).
//!
//! The kernel's TTY auditing (pam_tty_audit, deploy.sh --tty-audit) records all terminal input, but bash and zsh read
//! the terminal in character mode, and the kernel writes that input only when its 4 096-byte buffer is full or the
//! shell exits (drivers/tty/tty_audit.c): a session left open is not seen. This watcher hooks the function bash calls
//! to read a line, readline(), with a kernel return probe (uprobe), through tracefs only (no eBPF program, no
//! compiler): the probe copies the returned line into a trace buffer of its own (an ftrace instance), which this
//! watcher reads as it fills and writes, for each line, a USER record:
//!   auditd-modular-shellwatch LINE pid=.. ppid=.. uid=.. auid=.. ses=.. tty=pts/0 user="root" login_user="alice"
//!     comm="bash" exe="/usr/bin/bash" line=<text>
//! (the values a user controls come last and are written as audit writes untrusted text: hex when they hold a space).
//! The line is what bash got from readline: the editing keys already applied, a leading space kept. Lines of users
//! not in --users (patterns, as pam_tty_audit's enable=; default root) are not written.
//!
//! The same probes tell what a bash does with its history (history.rs), for every user, --users or not, without the text of
//! the line unless its user is in --users:
//!   auditd-modular-shellwatch HISTORY action=not_kept|cleared|deleted|not_saved|saved_elsewhere ... pid=.. ... exe=..
//! and the history files of all login users are compared with what they held before (files.rs): HISTORY_FILE (EventID 155,
//! DET-095, DET-096). A bash at another path (a copy) is probed once a process of it has a terminal (terminals.rs).
//!
//! Not seen: shells that do not call bash's readline (zsh, fish, dash, ksh; TTY auditing has them when they exit:
//! lab, dash -i wrote nothing while it was open), up to the first second of a copy of bash or of the bash
//! of a container, the text of lines of a bash started with --noediting (it does not call readline).
//! A bash replaced by a package update is probed again (checked every 30 s); shells still running the old file keep
//! the old probe.
//!
//! Own state (EventID 142): auditd-modular-shellwatch INFO started / stopping, WARN, ALERT dropped=N (more than 200
//! lines a second, or lines the trace buffer lost).
//!
//! Runs as root (tracefs is root's: /sys/kernel/tracing is mode 0700), with only CAP_SYS_PTRACE (/proc/PID/exe of
//! other users' shells), CAP_DAC_READ_SEARCH (their history files, in directories closed to others) and CAP_AUDIT_WRITE
//! (USER record); see the systemd unit.
//! Sources: uprobetracer https://docs.kernel.org/trace/uprobetracer.html (r[:[GRP/]EVENT] PATH:OFFSET [FETCHARGS],
//!          $retval, +0($retval):string), ftrace instances https://docs.kernel.org/trace/ftrace.html ("instances"),
//!          readline(3) https://man7.org/linux/man-pages/man3/readline.3.html ("readline returns the text of the line
//!          read"), drivers/tty/tty_audit.c https://github.com/torvalds/linux/blob/master/drivers/tty/tty_audit.c,
//!          proc_pid_stat(5) https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html (tty_nr).

mod elf;
mod files;
mod history;
mod output;
mod terminals;
mod trace;

use std::collections::HashMap;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant, SystemTime};
use auditd_modular::{audit_text, install_signals, stop_signal};
use auditd_modular::cmdline::Begin;
use auditd_modular::process::read_text;
use auditd_modular::program::{program_in, Program};
use auditd_modular::tracefs::{read_ready, Tracefs};
use crate::output::{emit, PRINT};
use crate::history::{Facts, History, Who, FUNCTIONS, NEEDED, ORDER};
use crate::terminals::{all, Judge, Terminals};
use crate::trace::parse_records;

const TAG: &str = "auditd-modular-shellwatch";
const MAX_PER_SEC: usize = 200;
/// The shells probed by default; the same file under two names (/bin is a link to /usr/bin) is probed once.
const DEFAULT_BINARIES: &[&str] = &["/usr/bin/bash", "/bin/bash"];

const CHECK: Duration = Duration::from_secs(30);
/// All processes are looked at once more after this long, whatever the kernel told (lab: 3 ms)
const SCAN: Duration = Duration::from_secs(30);

/// A probed file: its path, and its device and inode (to notice a replaced file).
struct Probe {
    path: String,
    id: (u64, u64),
}

/// Of the 1024 files that a service may have open
const MAX_FDS: usize = 512;

/// The ends of the shells that have a history: the kernel tells each (pidfd_open(2)
/// https://man7.org/linux/man-pages/man2/pidfd_open.2.html), nobody has to ask for them.
struct Ends {
    fds: HashMap<u32, Option<OwnedFd>>,
    /// the condition of the exit probes
    heard: String,
    probes: usize,
    /// without pidfds (before Linux 5.3, or more than MAX_FDS shells) they are asked for once a second
    asked: Instant,
}

impl Default for Ends {
    fn default() -> Ends {
        Ends { fds: HashMap::new(), heard: String::new(), probes: 0, asked: Instant::now() }
    }
}

impl Ends {
    fn fds(&self) -> impl Iterator<Item = (u32, i32)> + '_ {
        self.fds.iter().filter_map(|(p, f)| Some((*p, f.as_ref()?.as_raw_fd())))
    }

    fn next(&self) -> Option<Instant> {
        self.fds.values().any(|f| f.is_none()).then(|| self.asked + Duration::from_secs(1))
    }

    /// The shells as they are now. Every bash calls exit_shell(), also each script: only those of these shells are heard.
    fn follow(&mut self, tr: &Tracefs, h: &History, probes: usize) {
        let now: std::collections::HashSet<u32> = h.shells().collect();
        if now.len() == self.fds.len() && self.probes == probes && now.iter().all(|p| self.fds.contains_key(p)) {
            return;
        }
        self.fds.retain(|p, _| now.contains(p));
        for p in &now {
            let room = self.fds.len() < MAX_FDS;
            self.fds.entry(*p).or_insert_with(|| {
                let fd = if room { unsafe { libc::syscall(libc::SYS_pidfd_open, *p as libc::pid_t, 0) as i32 } } else { -1 };
                (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) })
            });
        }
        let mut pids: Vec<&u32> = now.iter().collect();
        pids.sort_unstable();
        let heard = only(&pids);
        if heard != self.heard || self.probes != probes {
            (0..probes).for_each(|n| drop(tr.filter(&format!("exit_{}", n), &heard)));
            (self.heard, self.probes) = (heard, probes);
        }
    }
}

/// The filter of an event for these processes. "0": every one, when there are more than a filter can name (a page of text).
fn only(pids: &[&u32]) -> String {
    match pids.len() {
        0 => "common_pid == 0".into(), // the idle task: nobody
        1..=128 => pids.iter().map(|p| format!("common_pid == {}", p)).collect::<Vec<_>>().join(" || "),
        _ => "0".into(),
    }
}

fn main() {
    auditd_modular::version_flag(TAG);
    auditd_modular::small_heap();
    let args: Vec<String> = std::env::args().collect();
    PRINT.store(args.iter().any(|a| a == "--print"), std::sync::atomic::Ordering::Relaxed);
    let opt = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let users: Vec<String> = opt("--users").unwrap_or_else(|| "root".into()).split(',')
        .map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    let mut binaries: Vec<String> = args.iter().enumerate().filter(|(i, _)| *i > 0 && args[i - 1] == "--binary")
        .map(|(_, a)| a.clone()).collect();
    if binaries.is_empty() {
        binaries = DEFAULT_BINARIES.iter().map(|s| s.to_string()).collect();
    }
    install_signals();
    let tr = match trace::open() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{}: tracefs: {} (needs root and a kernel with CONFIG_UPROBE_EVENTS)", TAG, e);
            emit(&format!("WARN not started: tracefs: {}", audit_text(e.to_string().as_bytes())));
            std::process::exit(1);
        }
    };
    let mut probes: Vec<Probe> = Vec::new();
    let mut history = History::default();
    attach(&tr, &binaries, &mut probes, &mut history);
    if probes.is_empty() {
        emit("WARN not started: no bash to probe");
        tr.close();
        std::process::exit(1);
    }
    if let Err(e) = tr.enable() {
        emit(&format!("WARN not started: enable: {}", audit_text(e.to_string().as_bytes())));
        tr.close();
        std::process::exit(1);
    }
    emit(&format!("INFO started version={} users={} probes={}", auditd_modular::version(),
                  audit_text(users.join(",").as_bytes()),
                  audit_text(probes.iter().map(|p| p.path.as_str()).collect::<Vec<_>>().join(",").as_bytes())));
    let pipe = match tr.pipe() {
        Ok(p) => p,
        Err(e) => {
            emit(&format!("WARN not started: trace_pipe: {}", audit_text(e.to_string().as_bytes())));
            tr.close();
            std::process::exit(1);
        }
    };
    let mut sys = System { users, names: HashMap::new(), known: HashMap::new() };
    std::thread::spawn(|| files::watch(emit));
    // without it (before Linux 6.5) all processes are looked at each second
    let mut terminals = Terminals::open().ok();
    let mut judge = Judge::default();
    let mut ends = Ends::default();
    let (mut scan, mut check) = (Instant::now(), Instant::now() + CHECK);
    let (mut sec, mut n_sec, mut dropped, mut lines) = (Instant::now(), 0usize, 0u64, 0u64);
    let mut last_overrun = tr.overruns();
    let mut buf = vec![0u8; 1 << 16];
    let mut rest: Vec<u8> = Vec::new();
    while stop_signal() == 0 {
        // the programs that start in a terminal are waited for once their rest is over
        let resting = terminals.as_ref().and_then(|t| t.next());
        let due = [Some(check), Some(scan), resting, history.next(), ends.next()].into_iter().flatten().min().unwrap_or(check);
        let ms = due.saturating_duration_since(Instant::now()).as_micros().div_ceil(1000) as i32;
        let (shells, fds): (Vec<u32>, Vec<i32>) = [(0, pipe)].into_iter().chain(ends.fds()).unzip();
        let ready = match terminals.as_mut().filter(|_| resting.is_none()) {
            Some(t) => auditd_modular::ring::wait(&fds, &mut [&mut t.ring], ms),
            None => auditd_modular::ring::wait(&fds, &mut [], ms),
        };
        match if ready[0] { read_ready(pipe, &mut buf, 0) } else { Ok(0) } {
            Ok(0) => {}
            Ok(n) => {
                rest.extend_from_slice(&buf[..n]);
                // whole records only: a record ends at a newline that the next header follows, or at the end of
                // what was read (ftrace writes whole entries per read)
                let (recs, used) = parse_records(&rest, true);
                rest.drain(..used);
                for r in recs {
                    if sec.elapsed() >= Duration::from_secs(1) {
                        sec = Instant::now();
                        n_sec = 0;
                    }
                    // the state of a shell is kept for every call; only records are limited
                    for h in history.hit(&r, Instant::now(), &mut sys) {
                        n_sec += 1;
                        if n_sec > MAX_PER_SEC {
                            dropped += 1;
                        } else {
                            emit(&h);
                        }
                    }
                    let Some(line) = r.text.as_deref().filter(|_| r.func == "rl") else { continue };
                    let Some(text) = sys.line(r.pid, line) else { continue };
                    n_sec += 1;
                    if n_sec > MAX_PER_SEC {
                        dropped += 1;
                        continue;
                    }
                    lines += 1;
                    emit(&text);
                }
            }
            Err(e) => {
                eprintln!("{}: read trace_pipe: {}", TAG, e);
                break;
            }
        }
        let now = Instant::now();
        shells.iter().zip(&ready).skip(1).filter(|x| *x.1).for_each(|x| history.ended(*x.0, now));
        if [history.next(), ends.next()].into_iter().flatten().any(|t| t <= now) {
            for h in history.tick(now, &sys) {
                emit(&h);
            }
            ends.asked = now;
        }
        ends.follow(&tr, &history, probes.len());
        let before = probes.len();
        let new = match terminals.as_mut() {
            _ if scan <= now => all(),
            Some(t) if t.ring.is_full() => match t.take() {
                terminals::Who::Pids(p) => p,
                terminals::Who::All => all(),
            },
            _ => Vec::new(),
        };
        if scan <= now {
            // the kernel tells those that come after this one
            scan = now + if terminals.is_some() { SCAN } else { Duration::from_secs(1) };
        }
        for pid in new {
            if let Some(path) = judge.bash(pid, |id| probes.iter().any(|p| p.id == id)) {
                attach_one(&tr, &format!("/proc/{}/exe", pid), &path, &mut probes, &mut history);
            }
        }
        if check <= now {
            check = now + CHECK;
            sys.names.clear();
            sys.known.retain(|p, _| history.shells().any(|s| s == *p));
            // a bash replaced by an update: probe the new file (shells still running the old one keep its probe)
            attach(&tr, &binaries, &mut probes, &mut history);
            let o = tr.overruns();
            if o > last_overrun {
                dropped += o - last_overrun;
            }
            last_overrun = o;
            if dropped > 0 {
                emit(&format!("ALERT dropped={} (lines not recorded: more than {} a second, or the trace buffer was full)",
                              dropped, MAX_PER_SEC));
                dropped = 0;
            }
        }
        if probes.len() > before {
            let _ = tr.enable();
        }
    }
    if let Some(t) = terminals {
        t.close();
    }
    unsafe { libc::close(pipe) };
    tr.close();
    emit(&format!("INFO stopping signal={} lines={}", stop_signal(), lines));
}

/// Probes the readline() of each binary not yet probed (by device and inode).
fn attach(tr: &Tracefs, binaries: &[String], probes: &mut Vec<Probe>, history: &mut History) {
    for path in binaries {
        let Ok(real) = std::fs::canonicalize(path) else { continue };
        let Ok(md) = std::fs::metadata(&real) else { continue };
        if probes.iter().any(|p| p.id == (md.dev(), md.ino())) {
            continue;
        }
        let real = real.to_string_lossy().into_owned();
        if real.bytes().any(|c| c.is_ascii_whitespace()) {
            emit(&format!("WARN not probed: a space in the path {}", audit_text(real.as_bytes())));
            continue;
        }
        attach_one(tr, &real, &real, probes, history);
    }
}

/// Probes one program: opened at `open` (a path, or /proc/PID/exe), called `name` in the records.
fn attach_one(tr: &Tracefs, open: &str, name: &str, probes: &mut Vec<Probe>, history: &mut History) {
    let (Ok(md), Ok(file)) = (std::fs::metadata(open), std::fs::read(open)) else { return };
    let n = probes.len();
    // a program that is not bash has none of these; not looked at again
    probes.push(Probe { path: name.to_string(), id: (md.dev(), md.ino()) });
    let told = elf::calls(&file, "readline").map_or(false, |c| history.calls(n, &c));
    let functions: Vec<_> = FUNCTIONS.iter().filter(|f| !(told && ORDER.contains(&f.0))).collect();
    let mut failed = Vec::new();
    for (event, function, args, ret) in &functions {
        let done = match elf::func_offset(&file, function) {
            Some(off) => trace::add_probe(tr, &format!("{}_{}", event, n), open, off, args, *ret).map_err(|e| e.to_string()),
            None => Err("no such function".into()),
        };
        if let Err(e) = done {
            failed.push((*event, format!("{}: {}", function, e)));
        }
    }
    if let Some((_, why)) = failed.iter().find(|(e, _)| NEEDED.contains(e)).or(failed.first()) {
        emit(&format!("WARN {}: {} {}", if failed.len() == functions.len() { "not probed" } else { "history partly probed" }, audit_text(name.as_bytes()), audit_text(why.as_bytes())));
    }
}

/// A number of /proc/PID/stat after "pid (comm)" (comm may hold spaces and parentheses): 0 state, 4 tty_nr, 19 starttime.
fn stat_field(pid: u32, n: usize) -> Option<u64> {
    let stat = std::fs::read(format!("/proc/{}/stat", pid)).ok()?;
    let i = stat.iter().rposition(|&c| c == b')')?;
    std::str::from_utf8(&stat[i + 1..]).ok()?.split_whitespace().nth(n)?.parse().ok()
}

struct System {
    users: Vec<String>,
    names: HashMap<u32, Option<String>>,
    /// what describe() told while the shell was alive: its last line (`exit`) is often read when it is gone
    known: HashMap<u32, (String, String)>,
}

impl System {
    fn describe(&mut self, pid: u32) -> Option<(String, String)> {
        match describe(pid, &mut self.names) {
            Some((d, true)) => {
                self.known.insert(pid, d.clone());
                Some(d)
            }
            ended => self.known.get(&pid).cloned().or(ended.map(|e| e.0)),
        }
    }

    /// The LINE record of a line read by process `pid`, or None when its user is not watched (or it is gone and its
    /// user unknown).
    fn line(&mut self, pid: u32, line: &[u8]) -> Option<String> {
        let (user, text) = self.describe(pid)?;
        user_matches(&user, &self.users).then(|| format!("LINE {} line={}", text, audit_text(line)))
    }
}

impl Facts for System {
    fn who(&mut self, pid: u32) -> Option<Who> {
        let (user, text) = self.describe(pid)?;
        // twice, for a line can be some megabytes long
        let args = || Some(Begin::read(pid as i32)?.args().skip(1).filter(|a| !a.is_empty()));
        let asked = args()?.any(|a| a.starts_with(b"-") && !a.starts_with(b"--") && a.contains(&b'i'));
        let stdin = program_in("bash", args()?) == Program::Stdin;
        let home = files::accounts(&read_text("/etc/passwd").unwrap_or_default(), false).into_iter().find(|h| h.0 == user).map_or(String::new(), |h| h.1);
        Some(Who { pid, text, file: format!("{}/.bash_history", home), script: !asked && !stdin,
                   lines: user_matches(&user, &self.users) })
    }
    fn alive(&self, pid: u32) -> bool {
        // a zombie has ended
        std::fs::read_link(format!("/proc/{}/exe", pid)).is_ok()
    }
    fn watched(&self, file: &[u8]) -> bool {
        files::homes(&read_text("/etc/passwd").unwrap_or_default()).iter().any(|h| format!("{}/.bash_history", h.1).as_bytes() == file)
    }
    fn written_since(&self, pid: u32, file: &str, t: SystemTime) -> bool {
        // as the shell sees it (a mount namespace of its own); the host's when it has ended
        let own = format!("/proc/{}/root{}", pid, file);
        std::fs::metadata(&own).or_else(|_| std::fs::metadata(file)).and_then(|m| m.modified()).map_or(false, |m| m + Duration::from_millis(20) >= t)
    }
    fn last_line(&self, file: &str) -> Option<Vec<u8>> {
        files::last_line(file)
    }
}

/// Does the user name match one of the patterns (pam_tty_audit's: a name, or a pattern with * and ?)?
fn user_matches(name: &str, pats: &[String]) -> bool {
    fn glob(p: &[u8], s: &[u8]) -> bool {
        match (p.first(), s.first()) {
            (None, None) => true,
            (Some(b'*'), _) => glob(&p[1..], s) || (!s.is_empty() && glob(p, &s[1..])),
            (Some(b'?'), Some(_)) => glob(&p[1..], &s[1..]),
            (Some(a), Some(b)) if a == b => glob(&p[1..], &s[1..]),
            _ => false,
        }
    }
    pats.iter().any(|p| glob(p.as_bytes(), name.as_bytes()))
}

/// The user name of a uid (/etc/passwd through NSS), cached.
fn user_name(uid: u32, cache: &mut HashMap<u32, Option<String>>) -> Option<String> {
    cache.entry(uid).or_insert_with(|| {
        let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
        let mut out: *mut libc::passwd = std::ptr::null_mut();
        let mut buf = vec![0 as libc::c_char; 4096];
        let r = unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut out) };
        if r != 0 || out.is_null() {
            return None;
        }
        Some(unsafe { std::ffi::CStr::from_ptr(pw.pw_name) }.to_string_lossy().into_owned())
    }).clone()
}

/// The terminal of /proc/PID/stat's tty_nr: pts/N (major 136-143), ttyN (major 4), or major:minor.
fn tty_name(nr: u64) -> String {
    let major = (nr >> 8) & 0xfff;
    let minor = (nr & 0xff) | ((nr >> 12) & 0xfff00);
    match major {
        0 => "(none)".into(),
        136..=143 => format!("pts/{}", (major - 136) * 256 + minor),
        4 if minor < 64 => format!("tty{}", minor),
        _ => format!("{}:{}", major, minor),
    }
}

/// The user of a process, and its fields as every record has them; None when it is gone. False: it ended meanwhile, some fields are empty.
fn describe(pid: u32, names: &mut HashMap<u32, Option<String>>) -> Option<((String, String), bool)> {
    let p = format!("/proc/{}", pid);
    let status = read_text(format!("{}/status", p)).unwrap_or_default();
    let field = |k: &str| status.lines().find_map(|l| l.strip_prefix(k)).and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse::<u32>().ok());
    let uid = field("Uid:")?;
    let ppid = field("PPid:").map_or(-1, |v| v as i64);
    let auid: u32 = std::fs::read_to_string(format!("{}/loginuid", p)).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(u32::MAX);
    let ses: u32 = std::fs::read_to_string(format!("{}/sessionid", p)).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(u32::MAX);
    let user = user_name(uid, names).unwrap_or_else(|| uid.to_string());
    let login = if auid == u32::MAX { "unset".to_string() } else { user_name(auid, names).unwrap_or_else(|| auid.to_string()) };
    let tty = stat_field(pid, 4).map_or("(none)".to_string(), tty_name);
    let comm = std::fs::read(format!("{}/comm", p)).map(|mut c| {
        while c.last() == Some(&b'\n') {
            c.pop();
        }
        c
    }).unwrap_or_default();
    // the last one read: a process that has ended has no program
    let exe = std::fs::read_link(format!("{}/exe", p)).map(|e| e.as_os_str().as_encoded_bytes().to_vec());
    let alive = exe.is_ok();
    let ses = if ses == u32::MAX { "unset".to_string() } else { ses.to_string() };
    let auid = if auid == u32::MAX { "unset".to_string() } else { auid.to_string() };
    let text = format!("pid={} ppid={} uid={} auid={} ses={} tty={} user={} login_user={} comm={} exe={}", pid, ppid, uid, auid, ses, tty,
                       audit_text(user.as_bytes()), audit_text(login.as_bytes()), audit_text(&comm), audit_text(&exe.unwrap_or_default()));
    Some(((user, text), alive))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn users() {
        let p = |s: &str| s.split(',').map(String::from).collect::<Vec<_>>();
        assert!(user_matches("root", &p("root")));
        assert!(!user_matches("rooty", &p("root")));
        assert!(user_matches("alice", &p("root,ali*")));
        assert!(user_matches("bob", &p("*")));
        assert!(user_matches("ab", &p("a?")));
        assert!(!user_matches("abc", &p("a?")));
    }

    #[test]
    fn the_exit_of_a_shell() {
        assert_eq!((only(&[]), only(&[&7, &12])), ("common_pid == 0".into(), "common_pid == 7 || common_pid == 12".into()));
        let many: Vec<u32> = (4_000_000..4_000_129).collect();
        assert_eq!(only(&many.iter().collect::<Vec<_>>()), "0");
        assert!(only(&many.iter().skip(1).collect::<Vec<_>>()).len() < 4000);
    }

    /// On the running kernel, when the test may (root): a bash of its own is probed, and what it does is told. Its history is in a directory of the test.
    #[test]
    fn a_shell() {
        if !auditd_modular::tracefs::testable() || !std::path::Path::new("/usr/bin/bash").exists() {
            return;
        }
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("amod-shell-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bash = dir.join("copy");
        std::fs::copy("/usr/bin/bash", &bash).unwrap();
        let tr = Tracefs::open("uprobe_events", "amod_test_shell", "amod-test-shell").unwrap();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let (mut probes, mut history) = (Vec::new(), History::default());
            attach_one(&tr, bash.to_str().unwrap(), "copy", &mut probes, &mut history);
            tr.enable().unwrap();
            let pipe = tr.pipe().unwrap();
            let mut ends = Ends::default();
            ends.follow(&tr, &history, 1);
            let mut sys = System { users: vec!["*".into()], names: HashMap::new(), known: HashMap::new() };
            let run = |text: &str, args: &[&str]| {
                let mut c = std::process::Command::new(&bash).args(args).env("HOME", &dir).env("HISTFILE", "/dev/null").env("TERM", "dumb").stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap();
                c.stdin.as_mut().unwrap().write_all(text.as_bytes()).unwrap();
                (c.id(), c)
            };
            let mut buf = vec![0u8; 65536];
            let mut hear = |history: &mut History| {
                let n = read_ready(pipe, &mut buf, 200).unwrap();
                parse_records(&buf[..n], true).0.into_iter().map(|h| {
                    history.hit(&h, Instant::now(), &mut sys);
                    (h.pid, h.func)
                }).collect::<Vec<_>>()
            };
            // a script says nothing, however often it reads
            let (_, mut c) = run("a\nb\nc\n", &["-c", "while read x; do :; done; set -x; :"]);
            drop(c.stdin.take());
            c.wait().unwrap();
            let script = hear(&mut history);
            // an interactive one: its lines, and its end
            let (pid, mut c) = run("true one\n", &["--norc", "--noprofile", "-i"]);
            let mut told = Vec::new();
            for _ in 0..20 {
                told.extend(hear(&mut history));
                if told.iter().any(|t| t.1 == "add") {
                    break;
                }
            }
            ends.follow(&tr, &history, 1);
            let alive = (history.shells().collect::<Vec<_>>(), ends.fds().count(), ends.heard.clone(), ends.next());
            let fds: Vec<i32> = ends.fds().map(|f| f.1).collect();
            let quiet = auditd_modular::ring::wait(&fds, &mut [], 0);
            drop(c.stdin.take());
            c.wait().unwrap();
            let ended = auditd_modular::ring::wait(&fds, &mut [], 1000);
            told.extend(hear(&mut history));
            unsafe { libc::close(pipe) };
            assert!(script.is_empty(), "{:?}", script);
            assert_eq!(alive, (vec![pid], 1, format!("common_pid == {}", pid), None));
            assert_eq!((quiet, ended), (vec![false], vec![true]));
            assert!(["init", "may", "add", "exit", "save"].iter().all(|f| told.contains(&(pid, f.to_string()))), "{:?}", told);
        }));
        tr.close();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(r.is_ok());
    }

    #[test]
    fn ttys() {
        assert_eq!(tty_name(34816), "pts/0"); // 136 << 8
        assert_eq!(tty_name((136 << 8) | 5), "pts/5");
        assert_eq!(tty_name((137 << 8) | 1), "pts/257");
        assert_eq!(tty_name((4 << 8) | 2), "tty2");
        assert_eq!(tty_name(0), "(none)");
    }

    #[test]
    fn own_line_record() {
        // this test process: its own user is in "*"; the line is written as untrusted text
        let mut sys = System { users: vec!["*".into()], names: HashMap::new(), known: HashMap::new() };
        let r = sys.line(std::process::id(), b" unset HISTFILE").unwrap();
        assert!(r.starts_with(&format!("LINE pid={} ", std::process::id())));
        assert!(r.ends_with(&format!(" line={}", audit_text(b" unset HISTFILE"))));
        assert!(r.ends_with(" line=20756E736574204849535446494C45"));
        assert!(sys.line(u32::MAX - 1, b"x").is_none()); // gone
        sys.users = vec!["nobody-such".into()];
        assert!(sys.line(std::process::id(), b"x").is_none());
    }

    /// The last line of a shell is told with its terminal and program, though it has ended (also while nobody has waited for it).
    #[test]
    fn the_last_line() {
        let mut sys = System { users: vec!["*".into()], names: HashMap::new(), known: HashMap::new() };
        let mut c = std::process::Command::new("/bin/sh").args(["-c", "read x"]).stdin(std::process::Stdio::piped()).spawn().unwrap();
        let pid = c.id();
        let own = std::fs::read_link("/proc/self/exe").unwrap();
        while std::fs::read_link(format!("/proc/{}/exe", pid)).map_or(true, |e| e == own) {
            std::thread::sleep(Duration::from_millis(1));
        }
        let alive = sys.line(pid, b"exit").unwrap();
        drop(c.stdin.take());
        while std::fs::read_link(format!("/proc/{}/exe", pid)).is_ok() {
            std::thread::sleep(Duration::from_millis(1));
        }
        let ended = sys.line(pid, b"exit");
        c.wait().unwrap();
        assert_eq!((ended.as_ref(), sys.line(pid, b"exit").as_ref()), (Some(&alive), Some(&alive)));
        sys.known.clear();
        assert!(sys.line(pid, b"exit").is_none());
    }
}
