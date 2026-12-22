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
//! DET-095, DET-096). A bash at another path (a copy) is probed once a process of it with a terminal is seen (2 s).
//!
//! Not seen: shells that do not call bash's readline (zsh, fish, dash, ksh; TTY auditing has them when they exit:
//! lab, dash -i wrote nothing while it was open), the first two seconds of a copy of bash or of the bash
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
mod trace;

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant, SystemTime};
use auditd_modular::{audit_text, install_signals, stop_signal};
use crate::output::{emit, PRINT};
use auditd_modular::tracefs::{read_ready, Tracefs};
use crate::history::{Facts, History, Who, FUNCTIONS, NEEDED};
use crate::trace::parse_records;

const TAG: &str = "auditd-modular-shellwatch";
const MAX_PER_SEC: usize = 200;
/// The shells probed by default; the same file under two names (/bin is a link to /usr/bin) is probed once.
const DEFAULT_BINARIES: &[&str] = &["/usr/bin/bash", "/bin/bash"];

/// A probed file: its path, and its device and inode (to notice a replaced file).
struct Probe {
    path: String,
    dev: u64,
    ino: u64,
}

fn main() {
    auditd_modular::version_flag(TAG);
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
    attach(&tr, &binaries, &mut probes);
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
    let mut sys = System { users, names: HashMap::new() };
    let mut history = History::default();
    let (tx, from_files) = std::sync::mpsc::channel();
    std::thread::spawn(move || files::watch(tx));
    let mut last_tick = Instant::now();
    let mut known_pids: HashMap<i32, u64> = HashMap::new();
    let (mut sec, mut n_sec, mut dropped, mut lines) = (Instant::now(), 0usize, 0u64, 0u64);
    let mut last_check = Instant::now();
    let mut last_overrun = tr.overruns();
    let mut buf = vec![0u8; 1 << 16];
    let mut rest: Vec<u8> = Vec::new();
    while stop_signal() == 0 {
        match read_ready(pipe, &mut buf, 500) {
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
                    let Some(text) = line_record(r.pid, line, &sys.users, &mut sys.names) else { continue };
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
        from_files.try_iter().for_each(|r| emit(&r));
        if last_tick.elapsed() >= Duration::from_secs(1) {
            last_tick = Instant::now();
            for h in history.tick(Instant::now(), &sys) {
                emit(&h);
            }
            let before = probes.len();
            for (pid, path) in other_shells(&mut known_pids, &probes) {
                attach_one(&tr, &format!("/proc/{}/exe", pid), &path, &mut probes);
            }
            if probes.len() > before {
                let _ = tr.enable();
            }
        }
        if last_check.elapsed() >= Duration::from_secs(30) {
            last_check = Instant::now();
            sys.names.clear();
            // a bash replaced by an update: probe the new file (shells still running the old one keep its probe)
            let before = probes.len();
            attach(&tr, &binaries, &mut probes);
            if probes.len() > before {
                let _ = tr.enable();
            }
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
    }
    unsafe { libc::close(pipe) };
    tr.close();
    emit(&format!("INFO stopping signal={} lines={}", stop_signal(), lines));
}

/// Probes the readline() of each binary not yet probed (by device and inode).
fn attach(tr: &Tracefs, binaries: &[String], probes: &mut Vec<Probe>) {
    for path in binaries {
        let Ok(real) = std::fs::canonicalize(path) else { continue };
        let Ok(md) = std::fs::metadata(&real) else { continue };
        if probes.iter().any(|p| p.dev == md.dev() && p.ino == md.ino()) {
            continue;
        }
        let real = real.to_string_lossy().into_owned();
        if real.bytes().any(|c| c.is_ascii_whitespace()) {
            emit(&format!("WARN not probed: a space in the path {}", audit_text(real.as_bytes())));
            continue;
        }
        attach_one(tr, &real, &real, probes);
    }
}

/// Probes one program: opened at `open` (a path, or /proc/PID/exe), called `name` in the records.
fn attach_one(tr: &Tracefs, open: &str, name: &str, probes: &mut Vec<Probe>) {
    let (Ok(md), Ok(file)) = (std::fs::metadata(open), std::fs::read(open)) else { return };
    let n = probes.len();
    // a program that is not bash has none of these; not looked at again
    probes.push(Probe { path: name.to_string(), dev: md.dev(), ino: md.ino() });
    let mut failed = Vec::new();
    for (event, function, args, ret) in FUNCTIONS {
        let done = match elf::func_offset(&file, function) {
            Some(off) => trace::add_probe(tr, &format!("{}_{}", event, n), open, off, args, *ret).map_err(|e| e.to_string()),
            None => Err("no such function".into()),
        };
        if let Err(e) = done {
            failed.push((*event, format!("{}: {}", function, e)));
        }
    }
    if let Some((_, why)) = failed.iter().find(|(e, _)| NEEDED.contains(e)).or(failed.first()) {
        emit(&format!("WARN {}: {} {}", if failed.len() == FUNCTIONS.len() { "not probed" } else { "history partly probed" }, audit_text(name.as_bytes()), audit_text(why.as_bytes())));
    }
}

/// Programs with a terminal that are a bash and are not probed yet: a copy under another name or at another place, one
/// that was deleted after its start, or the bash of a container. (process, path as that process sees it)
fn other_shells(seen: &mut HashMap<i32, u64>, probes: &[Probe]) -> Vec<(i32, String)> {
    let Ok(d) = std::fs::read_dir("/proc") else { return Vec::new() };
    let pids: Vec<i32> = d.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect();
    let (mut out, mut files): (Vec<(i32, String)>, Vec<(u64, u64)>) = (Vec::new(), Vec::new());
    let mut now = HashMap::with_capacity(pids.len());
    for pid in pids {
        // the inode of the program: the same pid may run another one now
        let Ok(m) = std::fs::metadata(format!("/proc/{}/exe", pid)) else { continue };
        now.insert(pid, m.ino());
        if seen.get(&pid) == Some(&m.ino()) || probes.iter().any(|p| p.dev == m.dev() && p.ino == m.ino()) || !(200_000..16 << 20).contains(&m.len()) {
            continue;
        }
        let Some(tty) = stat_field(pid as u32, 4) else { continue };
        let Ok(path) = std::fs::read_link(format!("/proc/{}/exe", pid)) else { continue };
        let path = path.to_string_lossy().into_owned();
        if tty != 0 && !files.contains(&(m.dev(), m.ino())) && std::fs::read(format!("/proc/{}/exe", pid)).map_or(false, |b| elf::func_offset(&b, "bash_add_history").is_some()) {
            files.push((m.dev(), m.ino()));
            out.push((pid, path));
        }
    }
    *seen = now;
    out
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
}

impl Facts for System {
    fn who(&mut self, pid: u32) -> Option<Who> {
        let (user, text) = describe(pid, &mut self.names)?;
        let cmd = std::fs::read(format!("/proc/{}/cmdline", pid)).ok()?;
        let args: Vec<String> = cmd.split(|c| *c == 0).skip(1).filter(|a| !a.is_empty()).map(|a| String::from_utf8_lossy(a).into_owned()).collect();
        use auditd_modular::program::{program_of, Program};
        let asked = args.iter().any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('i'));
        let home = files::accounts(&std::fs::read_to_string("/etc/passwd").unwrap_or_default(), false).into_iter().find(|h| h.0 == user).map_or(String::new(), |h| h.1);
        Some(Who { pid, text, file: format!("{}/.bash_history", home), script: !asked && program_of("bash", &args) != Program::Stdin,
                   lines: user_matches(&user, &self.users) })
    }
    fn alive(&self, pid: u32) -> bool {
        // a zombie has ended
        std::fs::read_link(format!("/proc/{}/exe", pid)).is_ok()
    }
    fn watched(&self, file: &[u8]) -> bool {
        files::homes(&std::fs::read_to_string("/etc/passwd").unwrap_or_default()).iter().any(|h| format!("{}/.bash_history", h.1).as_bytes() == file)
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

/// The user of a process, and its fields as every record has them; None when it is gone.
fn describe(pid: u32, names: &mut HashMap<u32, Option<String>>) -> Option<(String, String)> {
    let p = format!("/proc/{}", pid);
    let status = std::fs::read_to_string(format!("{}/status", p)).unwrap_or_default();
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
    let exe = std::fs::read_link(format!("{}/exe", p)).map(|e| e.as_os_str().as_encoded_bytes().to_vec()).unwrap_or_default();
    let ses = if ses == u32::MAX { "unset".to_string() } else { ses.to_string() };
    let auid = if auid == u32::MAX { "unset".to_string() } else { auid.to_string() };
    let text = format!("pid={} ppid={} uid={} auid={} ses={} tty={} user={} login_user={} comm={} exe={}", pid, ppid, uid, auid, ses, tty,
                       audit_text(user.as_bytes()), audit_text(login.as_bytes()), audit_text(&comm), audit_text(&exe));
    Some((user, text))
}

/// The LINE record of a line read by process `pid`, or None when its user is not watched (or it is gone and its
/// user unknown).
fn line_record(pid: u32, line: &[u8], users: &[String], names: &mut HashMap<u32, Option<String>>) -> Option<String> {
    let (user, text) = describe(pid, names)?;
    user_matches(&user, users).then(|| format!("LINE {} line={}", text, audit_text(line)))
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
        let mut names = HashMap::new();
        let r = line_record(std::process::id(), b" unset HISTFILE", &["*".into()], &mut names).unwrap();
        assert!(r.starts_with(&format!("LINE pid={} ", std::process::id())));
        assert!(r.ends_with(&format!(" line={}", audit_text(b" unset HISTFILE"))));
        assert!(r.ends_with(" line=20756E736574204849535446494C45"));
        assert!(line_record(std::process::id(), b"x", &["nobody-such".into()], &mut names).is_none());
        assert!(line_record(u32::MAX - 1, b"x", &["*".into()], &mut names).is_none()); // gone
    }
}
