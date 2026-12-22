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
//! Not seen: shells that do not call bash's readline (zsh, fish, dash, ksh; TTY auditing has them when they exit:
//! lab, dash -i wrote nothing while it was open), a copy of bash outside the paths probed (its exec is recorded,
//! DET-001), a bash started with --noediting (it does not call readline).
//! A bash replaced by a package update is probed again (checked every 30 s); shells still running the old file keep
//! the old probe.
//!
//! Own state (EventID 142): auditd-modular-shellwatch INFO started / stopping, WARN, ALERT dropped=N (more than 200
//! lines a second, or lines the trace buffer lost).
//!
//! Runs as root (tracefs is root's: /sys/kernel/tracing is mode 0700), with only CAP_SYS_PTRACE (/proc/PID/exe of
//! other users' shells) and CAP_AUDIT_WRITE (USER record); see the systemd unit.
//! Sources: uprobetracer https://docs.kernel.org/trace/uprobetracer.html (r[:[GRP/]EVENT] PATH:OFFSET [FETCHARGS],
//!          $retval, +0($retval):string), ftrace instances https://docs.kernel.org/trace/ftrace.html ("instances"),
//!          readline(3) https://man7.org/linux/man-pages/man3/readline.3.html ("readline returns the text of the line
//!          read"), drivers/tty/tty_audit.c https://github.com/torvalds/linux/blob/master/drivers/tty/tty_audit.c,
//!          proc_pid_stat(5) https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html (tty_nr).

mod elf;
mod output;
mod trace;

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};
use auditd_modular::{audit_text, install_signals, stop_signal};
use crate::output::{emit, PRINT};
use auditd_modular::tracefs::{read_ready, Tracefs};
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
        emit("WARN not started: no bash with a readline function to probe");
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
    let mut names: HashMap<u32, Option<String>> = HashMap::new();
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
                    let Some(text) = line_record(r.pid, &r.line, &users, &mut names) else { continue };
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
        if last_check.elapsed() >= Duration::from_secs(30) {
            last_check = Instant::now();
            names.clear();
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
        let off = match std::fs::read(&real) {
            Ok(b) => elf::func_offset(&b, "readline"),
            Err(_) => None,
        };
        let Some(off) = off else {
            emit(&format!("WARN not probed: no readline function in {}", audit_text(real.as_bytes())));
            probes.push(Probe { path: real, dev: md.dev(), ino: md.ino() }); // not again every 30 s
            continue;
        };
        let event = format!("bash_{}", probes.len());
        match trace::add_probe(tr, &event, &real, off) {
            Ok(()) => probes.push(Probe { path: real, dev: md.dev(), ino: md.ino() }),
            Err(e) => emit(&format!("WARN not probed: {} {}", audit_text(real.as_bytes()),
                                    audit_text(e.to_string().as_bytes()))),
        }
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

/// The LINE record of a line read by process `pid`, or None when its user is not watched (or it is gone and its
/// user unknown).
fn line_record(pid: u32, line: &[u8], users: &[String], names: &mut HashMap<u32, Option<String>>) -> Option<String> {
    let p = format!("/proc/{}", pid);
    let status = std::fs::read_to_string(format!("{}/status", p)).unwrap_or_default();
    let field = |k: &str| status.lines().find_map(|l| l.strip_prefix(k)).and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse::<u32>().ok());
    let uid = field("Uid:")?;
    let ppid = field("PPid:").map_or(-1, |v| v as i64);
    let auid: u32 = std::fs::read_to_string(format!("{}/loginuid", p)).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(u32::MAX);
    let ses: u32 = std::fs::read_to_string(format!("{}/sessionid", p)).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(u32::MAX);
    let user = user_name(uid, names).unwrap_or_else(|| uid.to_string());
    if !user_matches(&user, users) {
        return None;
    }
    let login = if auid == u32::MAX { "unset".to_string() } else { user_name(auid, names).unwrap_or_else(|| auid.to_string()) };
    // /proc/PID/stat: "pid (comm) state ppid pgrp session tty_nr ..." (comm may hold spaces and parentheses)
    let stat = std::fs::read(format!("{}/stat", p)).unwrap_or_default();
    let tty = stat.iter().rposition(|&c| c == b')').and_then(|i| {
        std::str::from_utf8(&stat[i + 1..]).ok()?.split_whitespace().nth(4)?.parse::<u64>().ok()
    }).map_or("(none)".to_string(), tty_name);
    let comm = std::fs::read(format!("{}/comm", p)).map(|mut c| {
        while c.last() == Some(&b'\n') {
            c.pop();
        }
        c
    }).unwrap_or_default();
    let exe = std::fs::read_link(format!("{}/exe", p)).map(|e| e.as_os_str().as_encoded_bytes().to_vec()).unwrap_or_default();
    let ses = if ses == u32::MAX { "unset".to_string() } else { ses.to_string() };
    let auid = if auid == u32::MAX { "unset".to_string() } else { auid.to_string() };
    Some(format!("LINE pid={} ppid={} uid={} auid={} ses={} tty={} user={} login_user={} comm={} exe={} line={}",
                 pid, ppid, uid, auid, ses, tty, audit_text(user.as_bytes()), audit_text(login.as_bytes()),
                 audit_text(&comm), audit_text(&exe), audit_text(line)))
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
