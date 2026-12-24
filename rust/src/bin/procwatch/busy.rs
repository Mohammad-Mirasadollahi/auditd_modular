//! Processor time taken for a long time by a program of nobody's package that talks to another host (DET-098): what a miner
//! does, whatever it is called, whatever its pool's name and port are.
//!
//! Every ten seconds, when the whole host used half a core or more since the last look (/proc/uptime), and once a minute in any case, the
//! processor time of each program that runs is read (proc_pid_stat(5), utime and stime). One that used half a core or more from look to look
//! for five minutes is reported once, if
//! - its program, script or inline code belongs to no installed package (or its file is deleted, or in memory), and
//! - it holds a connection to another host that it opened itself (its own port is not one it listens on: a client of a server
//!   of one's own does not count, its database does).
//! Not found: a miner that stays below half a core, one that connects through a local proxy, one split into processes that
//! end sooner, one installed as a package. A long computation that fetches its input is reported too. The limits are this
//! project's choice.
//! Sources: T1496.001 https://attack.mitre.org/techniques/T1496/001/ ("may consume enough resources to negatively impact and/or
//! cause affected machines to become unresponsive"), proc_pid_stat(5) https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html,
//! proc_uptime(5) https://man7.org/linux/man-pages/man5/proc_uptime.5.html ("the sum of how much time each core has spent idle"; time in which a
//! core waits for a disk is not in it, inferred from fs/proc/uptime.c).

use std::collections::HashMap;
use std::time::{Duration, Instant};
use auditd_modular::cmdline::Begin;
use auditd_modular::environ;
use auditd_modular::package::Packages;
use auditd_modular::process::{small, Again};
use crate::hostwatch::{exe_path, who};
use crate::stdio::{connections, Conn};

const EVERY: Duration = Duration::from_secs(10);
/// The processes are read this often on a host that rests
const NET: Duration = Duration::from_secs(60);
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
    /// the last look, and the time since boot and the idle time of all cores by then, in seconds
    last: Option<(Instant, Option<(f64, f64)>)>,
    /// when the processes were read
    read: Option<Instant>,
    uptime: Again,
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

/// The time since boot and the idle time of all cores together, in seconds.
fn idle(uptime: &str) -> Option<(f64, f64)> {
    let mut n = uptime.split_ascii_whitespace().map(|n| n.parse().ok());
    Some((n.next()??, n.next()??))
}

/// All cores together used less than the share that counts for one process. A number that cannot be (cores that came or went) says nothing.
fn nobody(cores: f64, seconds: f64, idle: f64) -> bool {
    let used = cores * seconds - idle;
    (-0.1 * cores * seconds..0.9 * SHARE * seconds).contains(&used)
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
    let cwd = std::fs::read_link(format!("/proc/{}/cwd", pid)).ok().map(|c| c.as_os_str().as_encoded_bytes().to_vec());
    let line = Begin::read(pid).map(|b| b.line(exe.as_bytes(), cwd.as_deref())).unwrap_or_default();
    let mut r = line.ran(exe, cwd.as_deref());
    environ::add(&mut r, cwd.as_deref(), environ::entries(&environ::read(pid, exe.as_bytes(), &line.first(), cwd.as_deref())));
    packages.ran(&r) != Some(false)
}

impl Busy {
    pub(crate) fn new(long: Duration) -> Busy {
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        Busy { long, every: EVERY.min(long / 4), last: None, read: None, uptime: Again::new("/proc/uptime"), procs: HashMap::new(), hz: if hz > 0 { hz as f64 } else { 100.0 } }
    }

    /// `pids`: the processes that run a program.
    pub(crate) fn look(&mut self, pids: impl Iterator<Item = i32>, packages: &mut Packages) -> Vec<String> {
        let now = Instant::now();
        if self.last.map_or(false, |l| now - l.0 < self.every) {
            return Vec::new();
        }
        let idle = self.uptime.read().and_then(|t| idle(&String::from_utf8_lossy(&t)));
        let was = self.last.replace((now, idle)).and_then(|l| l.1);
        let cores = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) } as f64;
        // a kernel that counts idle time by its clock ticks (nohz=off) takes a program that sleeps at each of them for idle time
        if self.read.map_or(false, |r| now - r < NET) && was.zip(idle).map_or(false, |(a, b)| nobody(cores, b.0 - a.0, b.1 - a.1)) {
            return Vec::new();
        }
        let dt = self.read.replace(now).map_or(Duration::ZERO, |r| now - r);
        // of a process that was not read then this is the start
        let mut next = HashMap::with_capacity(self.procs.len());
        let mut out = Vec::new();
        for (pid, (start, ticks)) in pids.filter_map(|p| Some((p, times(p)?))) {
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
        b.look(crate::hostwatch::listed().into_iter(), &mut p).iter().for_each(|t| println!("{}", t));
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
    fn a_host_at_rest() {
        assert_eq!((idle("350735.47 234388.90\n"), idle("x")), (Some((350735.47, 234388.9)), None));
        // two cores for ten seconds: 0.4 seconds used, 4, 5; more idle time than there was
        assert_eq!([19.6, 16.0, 15.0, 20.01, 25.0].map(|i| nobody(2.0, 10.0, i)), [true, true, false, true, false]);
    }

    #[test]
    fn a_busy_process_is_followed() {
        let me = std::process::id() as i32;
        let mut b = Busy::new(Duration::from_millis(400));
        let mut p = Packages::new();
        let start = Instant::now();
        let mut x = 0u64;
        // other programs may leave less than half a core to this one for a while: then it begins again
        while start.elapsed() < Duration::from_secs(20) && b.procs.values().next().map_or(true, |u| u.since.elapsed() < Duration::from_millis(400)) {
            for i in 0..100_000u64 {
                x = std::hint::black_box(x.wrapping_mul(31).wrapping_add(i));
            }
            b.look([me].into_iter(), &mut p);
        }
        let u = b.procs.values().next().unwrap();
        assert!(u.since.elapsed() >= Duration::from_millis(400), "{:?}", u.since.elapsed());
        // the host rests: nobody is read until a minute has passed, and what did little in that time begins again
        let quiet = std::env::temp_dir().join(format!("amod-uptime-{}", me));
        std::fs::write(&quiet, "1000.00 1000000.00\n").unwrap();
        let cores = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) } as f64;
        b.uptime = Again::new(Box::leak(quiet.to_str().unwrap().to_string().into_boxed_str()));
        let mut rest = |seconds: u64| {
            b.last = Some((Instant::now() - Duration::from_secs(1), Some((999.0, 1_000_000.0 - cores))));
            b.read = Some(Instant::now() - Duration::from_secs(seconds));
            assert!(b.look([me].into_iter(), &mut p).is_empty());
            (b.read.unwrap().elapsed() < Duration::from_secs(1), b.procs.values().next().unwrap().since.elapsed() < Duration::from_millis(400))
        };
        assert_eq!((rest(59), rest(60)), ((false, false), (true, true)));
        std::fs::remove_file(&quiet).unwrap();
        assert!(!packaged(me, &exe_path(me).unwrap(), &mut p)); // the test binary
        assert!(packaged(me, "/usr/bin/env", &mut p) && !packaged(me, "/memfd:x (deleted)", &mut p));
    }
}
