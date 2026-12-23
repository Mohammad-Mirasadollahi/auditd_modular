//! auditd-modular-flowwatch: how many bytes leave the host, by which process, to where.
//!
//! An audit rule sees that a connection was opened, not what was sent through it. This watcher keeps the sums in the kernel (kernel.rs:
//! hist triggers through tracefs, no eBPF program) and reads them once a second. A send by write, sendfile, splice or io_uring, by a
//! program of any name, is counted; nothing here looks at a command.
//!
//! USER records:
//!   auditd-modular-flowwatch FLOW dir=out|in proto=tcp raddr=.. rport=N|lport=N sent=N received=N connections=N seconds=N pid=.. ppid=.. uid=.. auid=.. ses=.. state=live|gone comm=.. exe=.. cmdline=..
//!     (EventID 158, DET-132) what a process moved to and from one peer and service, when it is quiet for 10 s, runs another
//!     program, or every 5 minutes; from --min-bytes sent (10k) on. Counts of smaller flows go on for an hour.
//!   auditd-modular-flowwatch LARGE_UPLOAD proto=.. raddr=.. rport=N sent=N received=N seconds=3600 pid=.. ...
//!     (EventID 159, DET-133) a program sent --large bytes (50M) more to one host than it got from there, within an hour
//!   auditd-modular-flowwatch NEW_SENDER net=198.51.100.0/24 proto=.. raddr=.. rport=N sent=N program=package|file|script|code|kernel|unknown pid=.. ...
//!     (EventID 159, DET-134) a program sent --new bytes (1M) to a network it never sent as much to; not told in the first --learn-days (7)
//!
//! Not counted: loopback and the host's own addresses (another process of this host; what that one sends is counted), Unix sockets,
//! packets that no socket call sends (AF_XDP, a kernel module's), and what is sent while a full table is emptied.
//!
//! Own state (EventID 142): INFO started / stopping, WARN (a part is missing, or the counters of the socket table are used:
//! diag.rs), ALERT dropped=N (records above 100 a second, or bytes the kernel's tables had no room for).
//!
//! Runs as root (tracefs is root's) with CAP_SYS_PTRACE and CAP_DAC_READ_SEARCH (program files of other users' processes) and CAP_AUDIT_WRITE.
//! Sources: T1041 https://attack.mitre.org/techniques/T1041/, T1048 https://attack.mitre.org/techniques/T1048/, T1567
//!          https://attack.mitre.org/techniques/T1567/; the kernel's part: kernel.rs. The limits are this project's choice.

mod diag;
mod flows;
mod kernel;
mod senders;
mod uploads;

use std::collections::HashSet;
use std::io::Write;
use std::net::IpAddr;
use std::time::{Duration, Instant};
use auditd_modular::tracefs::read_ready;
use auditd_modular::{audit_text, audit_user, install_signals, now_s, stop_signal};
use flows::{peer, proto, Flows};
use kernel::{Kernel, Moved, Way, Who};
use auditd_modular::procs::{self, Procs};
use senders::Senders;
use uploads::Uploads;

const TAG: &str = "auditd-modular-flowwatch";
const LOOK: Duration = Duration::from_secs(1);
const OWN: Duration = Duration::from_secs(30);
const MAX_PER_SEC: usize = 100;

fn emit(text: &str) {
    let line = format!("{} {}", TAG, text);
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{}", line);
    let _ = out.flush();
    if let Err(e) = audit_user(&line, 2) {
        eprintln!("{}: audit write failed: {}", TAG, e);
    }
}

/// "10000", "10k", "50M", "2G"
fn bytes(s: &str) -> Option<u64> {
    let (n, f) = match s.as_bytes().last()? {
        b'k' | b'K' => (&s[..s.len() - 1], 1000),
        b'm' | b'M' => (&s[..s.len() - 1], 1_000_000),
        b'g' | b'G' => (&s[..s.len() - 1], 1_000_000_000),
        _ => (s, 1),
    };
    n.parse::<u64>().ok()?.checked_mul(f).filter(|n| *n > 0)
}

/// The addresses of this host (getifaddrs(3) https://man7.org/linux/man-pages/man3/getifaddrs.3.html).
fn own_addresses() -> HashSet<IpAddr> {
    let mut out = HashSet::new();
    let mut first: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut first) } != 0 {
        return out;
    }
    let mut p = first;
    while !p.is_null() {
        let a = unsafe { &*p };
        if !a.ifa_addr.is_null() {
            match unsafe { (*a.ifa_addr).sa_family } as i32 {
                libc::AF_INET => {
                    let s = unsafe { &*(a.ifa_addr as *const libc::sockaddr_in) };
                    out.insert(IpAddr::from(s.sin_addr.s_addr.to_ne_bytes()));
                }
                libc::AF_INET6 => {
                    let s = unsafe { &*(a.ifa_addr as *const libc::sockaddr_in6) };
                    out.insert(IpAddr::from(s.sin6_addr.s6_addr));
                }
                _ => {}
            }
        }
        p = a.ifa_next;
    }
    unsafe { libc::freeifaddrs(first) };
    out
}

fn stays_here(m: &Moved, own: &HashSet<IpAddr>) -> bool {
    m.peer.map_or(false, |p| p.is_loopback() || p.is_unspecified() || own.contains(&p))
}

enum Source {
    Trace(Kernel),
    Table(diag::Diag),
}

struct Watch {
    procs: Procs,
    flows: Flows,
    uploads: Uploads,
    senders: Senders,
    own: HashSet<IpAddr>,
    own_at: Instant,
}

impl Watch {
    /// The alerts of what moved.
    fn moved(&mut self, all: Vec<Moved>) -> Vec<String> {
        if self.own_at.elapsed() >= OWN {
            self.own = own_addresses();
            self.own_at = Instant::now();
        }
        let (now, t) = (Instant::now(), now_s() as u64);
        let mut out = Vec::new();
        for m in all {
            if stays_here(&m, &self.own) {
                continue;
            }
            let p = match m.who {
                Who::Thread(tid) => self.procs.look(tid),
                Who::Owner(Some(pid)) => self.procs.look(pid),
                Who::Owner(None) => procs::nobody(-1),
            };
            self.flows.add(&m, &p, now);
            if m.way == Way::In {
                continue;
            }
            let (r, what) = senders::program(&p);
            let name = proto(m.family, m.proto);
            let to = m.peer.map_or(name.clone(), |p| p.to_string());
            let who = format!("{} {}", p.fields(), p.names());
            let port = peer(m.way, m.peer, m.rport);
            if let Some((sent, received)) = self.uploads.add(&what, &to, m.sent, m.received, t) {
                out.push(format!("LARGE_UPLOAD proto={} {} sent={} received={} seconds=3600 {}", name, port, sent, received, who));
            }
            if m.sent > 0 {
                let net = m.peer.map_or(name.clone(), senders::network);
                if let Some((kind, sent)) = self.senders.add(&p, &r, &what, &net, m.sent, t) {
                    out.push(format!("NEW_SENDER net={} proto={} {} sent={} program={} {}", net, name, port, sent, kind, who));
                }
            }
        }
        out
    }
}

fn main() {
    auditd_modular::version_flag(TAG);
    let args: Vec<String> = std::env::args().collect();
    let arg = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let size = |k: &str, or: u64| match arg(k) {
        None => or,
        Some(s) => bytes(&s).unwrap_or_else(|| {
            eprintln!("{}: {} needs a number of bytes (10000, 10k, 50M)", TAG, k);
            std::process::exit(2);
        }),
    };
    let (min, large, new) = (size("--min-bytes", 10_000), size("--large", 50_000_000), size("--new", 1_000_000));
    let days = arg("--learn-days").map_or(Some(7), |s| s.parse().ok()).unwrap_or_else(|| {
        eprintln!("{}: --learn-days needs a number", TAG);
        std::process::exit(2);
    });
    let state = arg("--state").unwrap_or_else(|| "/var/lib/auditd-modular-flowwatch".into());
    install_signals();
    let mut source = if args.iter().any(|a| a == "--socket-table") { Source::Table(diag::Diag::default()) } else {
        match Kernel::open(kernel::connections()) {
            Ok(k) => Source::Trace(k),
            Err(e) => {
                emit(&format!("WARN only TCP connections of a second or longer are counted: no probes on tracepoints: {}", audit_text(e.to_string().as_bytes())));
                Source::Table(diag::Diag::default())
            }
        }
    };
    let t = now_s() as u64;
    let mut w = Watch { procs: Procs::new(), flows: Flows::default(), uploads: Uploads::new(large), senders: Senders::open(&state, new, days, t),
                        own: own_addresses(), own_at: Instant::now() };
    if let Source::Trace(k) = &source {
        if !k.missing.is_empty() {
            emit(&format!("WARN not counted or not named: this kernel has no probe for {}", k.missing.join(",")));
        }
    }
    emit(&format!("INFO started: source={} min_bytes={} large={} new={} {}", if matches!(source, Source::Trace(_)) { "kernel" } else { "socket-table" }, min, large, new,
                  w.senders.learning_until(t).map_or("learned".into(), |u| format!("learning_until={}", u))));

    if let Source::Trace(k) = &mut source {
        k.births.take().into_iter().for_each(|b| w.procs.listen(b));
    }
    let mut buf = vec![0u8; 262144];
    // the end of the last read that had no newline yet
    let mut rest: Vec<u8> = Vec::new();
    let mut next = Instant::now() + LOOK;
    let (mut dropped, mut lost, mut told) = (0u64, 0u64, Instant::now());
    let (mut failed, mut unsaved) = (false, false);
    while stop_signal() == 0 {
        let mut ran = HashSet::new();
        while stop_signal() == 0 && Instant::now() < next {
            let left = next.saturating_duration_since(Instant::now()).as_millis() as i32 + 1;
            let Source::Trace(k) = &source else {
                std::thread::sleep(Duration::from_millis(left.min(200) as u64));
                continue;
            };
            let n = read_ready(k.pipe, &mut buf, left).unwrap_or_else(|_| {
                std::thread::sleep(Duration::from_millis(100));
                0
            });
            rest.extend_from_slice(&buf[..n]);
            let end = rest.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
            ran.extend(procs::parse(&rest[..end]).into_iter().filter_map(|d| w.procs.did(d)));
            rest.drain(..end);
            if rest.len() > 65536 {
                rest.clear();
            }
        }
        next = Instant::now() + LOOK;
        w.procs.tick();
        let mut out = w.flows.due(Instant::now(), min, &ran, false);
        let sample = match &mut source {
            Source::Trace(k) => k.sample(),
            Source::Table(d) => d.sample(),
        };
        match sample {
            Ok(m) => {
                failed = false;
                for a in w.moved(m) {
                    emit(&a);
                }
            }
            Err(e) if !failed => {
                failed = true;
                emit(&format!("WARN bytes not read: {}", audit_text(e.to_string().as_bytes())));
            }
            Err(_) => {}
        }
        dropped += out.len().saturating_sub(MAX_PER_SEC) as u64;
        out.truncate(MAX_PER_SEC);
        out.iter().for_each(|r| emit(r));
        if told.elapsed() >= Duration::from_secs(10) {
            let now = w.flows.forgotten + if let Source::Trace(k) = &source { k.lost + k.overruns() } else { 0 };
            if dropped > 0 || now > lost {
                emit(&format!("ALERT dropped={} uncounted={}", dropped, now - lost.min(now)));
                (dropped, lost) = (0, now);
                told = Instant::now();
            }
        }
        if let Err(e) = w.senders.save(false) {
            if !unsaved {
                emit(&format!("WARN the known senders are not saved: {}", audit_text(e.to_string().as_bytes())));
            }
            unsaved = true;
        }
    }
    if let Source::Trace(k) = &mut source {
        if let Ok(m) = k.sample() {
            w.moved(m).iter().for_each(|a| emit(a));
        }
    }
    w.flows.due(Instant::now(), min, &HashSet::new(), true).iter().take(MAX_PER_SEC).for_each(|r| emit(r));
    if let Err(e) = w.senders.save(true) {
        eprintln!("{}: {}", TAG, e);
    }
    if let Source::Trace(k) = &source {
        k.close();
    }
    emit("INFO stopping");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!([bytes("10000"), bytes("10k"), bytes("50M"), bytes("2G")], [Some(10_000), Some(10_000), Some(50_000_000), Some(2_000_000_000)]);
        for s in ["", "k", "-1", "1.5M", "0", "x"] {
            assert_eq!(bytes(s), None, "{}", s);
        }
    }

    #[test]
    fn own_addresses_stay_here() {
        let own = own_addresses();
        assert!(own.contains(&"127.0.0.1".parse().unwrap()));
        let m = |p: &str| Moved { who: Who::Thread(1), family: 2, proto: 6, peer: Some(p.parse().unwrap()), lport: 1, rport: 2, way: Way::Out, sent: 1, received: 0 };
        assert!(stays_here(&m("127.0.0.9"), &own) && stays_here(&m("::1"), &own) && !stays_here(&m("192.0.2.7"), &own));
        assert!(!stays_here(&Moved { peer: None, ..m("127.0.0.1") }, &own));
    }
}
