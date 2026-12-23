//! Processor time taken for a long time by a program of nobody's package that talks to another host (DET-098): what a miner
//! does, whatever it is called, whatever its pool's name and port are.
//!
//! Every ten seconds the processor time of each process is read (proc_pid_stat(5), utime and stime). One that used half a
//! core or more in every look for five minutes is reported once, if
//! - its program, script or inline code belongs to no installed package (or its file is deleted, or in memory), and
//! - it holds a connection to another host that it opened itself (its own port is not one it listens on: a client of a server
//!   of one's own does not count, its database does).
//! Not found: a miner that stays below half a core, one that connects through a local proxy, one split into processes that
//! end sooner, one installed as a package. A long computation that fetches its input is reported too. The limits are this
//! project's choice.
//! Sources: T1496.001 https://attack.mitre.org/techniques/T1496/001/ ("may consume enough resources to negatively impact and/or
//! cause affected machines to become unresponsive"), proc_pid_stat(5) https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use auditd_modular::package::Packages;
use auditd_modular::process::small;
use auditd_modular::program::ran;
use crate::hostwatch::{exe_path, who};
use crate::stdio::{connections, Conn};

const EVERY: Duration = Duration::from_secs(10);
pub(crate) const LONG: Duration = Duration::from_secs(300);
/// Share of one core
const SHARE: f64 = 0.5;

struct Use {
    ticks: u64,
    since: Instant,
    /// ticks when the present busy time began
    from: u64,
    told: bool,
}

pub(crate) struct Busy {
    long: Duration,
    every: Duration,
    last: Option<Instant>,
    /// (pid, start time)
    procs: HashMap<(i32, u64), Use>,
    hz: f64,
}

/// (start time, ticks of processor time) of a process.
fn times(pid: i32) -> Option<(u64, u64)> {
    let s = String::from_utf8_lossy(&small(&format!("/proc/{}/stat", pid))?).into_owned();
    let f: Vec<&str> = s[s.rfind(')')? + 1..].split_ascii_whitespace().collect();
    Some((f.get(19)?.parse().ok()?, f.get(11)?.parse::<u64>().ok()? + f.get(12)?.parse::<u64>().ok()?))
}

fn loopback(peer: &str) -> bool {
    peer.starts_with("127.") || peer.starts_with("[::1]") || peer.starts_with("0.0.0.0") || peer.starts_with("[::]")
}

fn port(address: &str) -> &str {
    address.rsplit(':').next().unwrap_or("")
}

/// A connection to another host that the process opened: the local port is not one it listens on.
fn abroad(conns: &[Conn]) -> Option<&Conn> {
    conns.iter().find(|c| !c.listening && !loopback(&c.peer) && !conns.iter().any(|l| l.listening && l.proto == c.proto && port(&l.local) == port(&c.local)))
}

/// Whether what the process runs is of an installed package.
pub(crate) fn packaged(pid: i32, exe: &str, packages: &mut Packages) -> bool {
    if exe.starts_with("/memfd:") || exe.ends_with(" (deleted)") {
        // replaced by an upgrade while it runs, or never an installed file
        return !exe.starts_with("/memfd:") && packages.has(exe) == Some(true);
    }
    let cmd = std::fs::read(format!("/proc/{}/cmdline", pid)).unwrap_or_default();
    let argv: Vec<String> = cmd.strip_suffix(b"\0").unwrap_or(&cmd).split(|b| *b == 0).map(|a| String::from_utf8_lossy(a).into_owned()).collect();
    let cwd = std::fs::read_link(format!("/proc/{}/cwd", pid)).ok().map(|c| c.as_os_str().as_encoded_bytes().to_vec());
    packages.ran(&ran(exe, &argv, cwd.as_deref(), "")) != Some(false)
}

impl Busy {
    pub(crate) fn new(long: Duration) -> Busy {
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        Busy { long, every: EVERY.min(long / 4), last: None, procs: HashMap::new(), hz: if hz > 0 { hz as f64 } else { 100.0 } }
    }

    pub(crate) fn look(&mut self, pids: &HashSet<i32>, packages: &mut Packages) -> Vec<String> {
        let now = Instant::now();
        let Some(dt) = self.last.map(|l| now - l) else {
            self.last = Some(now);
            for (p, (s, t)) in pids.iter().filter_map(|p| Some((*p, times(*p)?))) {
                self.procs.insert((p, s), Use { ticks: t, since: now, from: t, told: false });
            }
            return Vec::new();
        };
        if dt < self.every {
            return Vec::new();
        }
        self.last = Some(now);
        let mut next = HashMap::with_capacity(self.procs.len());
        let mut out = Vec::new();
        for (pid, (start, ticks)) in pids.iter().filter_map(|p| Some((*p, times(*p)?))) {
            let mut u = self.procs.remove(&(pid, start)).unwrap_or(Use { ticks, since: now, from: ticks, told: false });
            if (ticks.saturating_sub(u.ticks)) as f64 / self.hz < SHARE * dt.as_secs_f64() {
                (u.since, u.from) = (now, ticks);
            }
            u.ticks = ticks;
            let long = now - u.since;
            if !u.told && long >= self.long {
                if let Some(t) = exe_path(pid).and_then(|exe| self.tell(pid, &exe, &u, long, packages)) {
                    u.told = true;
                    out.push(t);
                }
            }
            next.insert((pid, start), u);
        }
        self.procs = next;
        out
    }

    fn tell(&self, pid: i32, exe: &str, u: &Use, long: Duration, packages: &mut Packages) -> Option<String> {
        if packaged(pid, exe, packages) {
            return None;
        }
        let all = connections(pid);
        let c = abroad(&all)?;
        let (uid, w) = who(pid);
        let percent = (u.ticks - u.from) as f64 / self.hz / long.as_secs_f64() * 100.0;
        Some(format!("CPU_NETWORK pid={} uid={} seconds={} percent={:.0} proto={} local={} peer={} exe={} {}", pid, uid, long.as_secs(), percent,
                     c.proto, c.local, c.peer, crate::output::enc_cap(exe.as_bytes()), w))
    }
}

/// `--busy-scan SECONDS`: the same look once, with another limit, on standard output (for tests).
pub(crate) fn scan_once(seconds: u64) -> i32 {
    let mut b = Busy::new(Duration::from_secs(seconds.clamp(2, 3600)));
    let mut p = Packages::new();
    let start = Instant::now();
    while start.elapsed() < b.long + b.every * 2 {
        b.look(&crate::hostwatch::listed(), &mut p).iter().for_each(|t| println!("{}", t));
        std::thread::sleep(Duration::from_millis(200));
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connections_that_count() {
        let c = |peer: &str, listening| Conn { proto: "tcp", local: "10.0.0.5:4000".into(), peer: peer.into(), listening };
        assert_eq!(abroad(&[c("127.0.0.1:5432", false), c("192.0.2.1:443", false)]).unwrap().peer, "192.0.2.1:443");
        assert!(abroad(&[c("192.0.2.1:50000", false), c("0.0.0.0:0", true)]).is_none()); // a client of its own port
        let other = Conn { proto: "tcp", local: "0.0.0.0:81".into(), peer: "0.0.0.0:0".into(), listening: true };
        assert!(abroad(&[other, c("192.0.2.1:443", false)]).is_some()); // a port opened beside it hides nothing
        assert!(abroad(&[c("[::1]:9050", false)]).is_none() && abroad(&[]).is_none());
    }

    #[test]
    fn a_busy_process_is_followed() {
        let me = std::process::id() as i32;
        let mut b = Busy::new(Duration::from_millis(400));
        let (pids, mut p) = (HashSet::from([me]), Packages::new());
        let start = Instant::now();
        let mut x = 0u64;
        while start.elapsed() < Duration::from_millis(900) {
            for i in 0..100_000u64 {
                x = std::hint::black_box(x.wrapping_mul(31).wrapping_add(i));
            }
            b.look(&pids, &mut p);
        }
        let u = b.procs.values().next().unwrap();
        assert!(u.since.elapsed() >= Duration::from_millis(400), "{:?}", u.since.elapsed());
        assert!(!packaged(me, &exe_path(me).unwrap(), &mut p)); // the test binary
        assert!(packaged(me, "/usr/bin/env", &mut p) && !packaged(me, "/memfd:x (deleted)", &mut p));
    }
}
