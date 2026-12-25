//! auditd-modular-contwatch: what happens in containers, and which container it was: Docker, containerd, CRI-O, Podman, the pods of Kubernetes, LXC and
//! systemd-nspawn. Known by the control group, the namespaces and the files of a process, not by a command.
//!
//! The audit rules of the host hear the system calls of a container too, but not all of them: many ask for a login (auid), which a container does not
//! have, and a rule about a file means the file of the host. This watcher adds what is missing:
//! - sensor.rs: where the acts of processes in containers come from: probes in the kernel (kernel.rs), or Tetragon on an older one (tetragon.rs);
//! - table.rs: which containers there are, and which process is in which one;
//! - watch.rs: what is told: START, STOP, JOIN, PROGRAM, ESCAPE and acts on files (EventIDs 171 to 175 and others);
//! - posture.rs: what a container may do to the host; image.rs: whether a program came with the image; files.rs: the files that matter;
//! - engine.rs: what the engines tell of themselves: images, copies, commands (EventID 176);
//! - kube.rs: what is asked of the API server of Kubernetes, from its audit log (EventID 177).
//!
//! The records are described in each file and in docs/event-ids.md. The same act of the same program is told once a day.
//!
//! Not seen: containers with a kernel of their own (gVisor, Kata Containers), and what a program does without a trace outside itself.
//!
//! Own state (EventID 142): INFO started / stopping, WARN probes missing, ALERT dropped=N lost=N, ALERT stuck, ALERT no answer, ALERT probes switched off or
//! gone, WARN or ALERT laurel blind.
//! Runs as root (tracefs is root's) with CAP_SYS_PTRACE, CAP_DAC_READ_SEARCH and CAP_AUDIT_WRITE only. See the systemd unit.
//! Sources: https://attack.mitre.org/matrices/enterprise/containers/, docs/container-roadmap.md, and those named in each file.

mod engine;
mod files;
mod http;
mod image;
mod kernel;
mod kube;
mod output;
mod posture;
mod sensor;
mod table;
mod tetragon;
mod watch;
mod writer;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::sync_channel;
use std::time::{Duration, Instant};
use auditd_modular::process::{small, text};
use auditd_modular::starts;
use auditd_modular::tracefs::off_for_all;
use auditd_modular::{install_signals, now_s, stop_signal};
use output::{emit, DROPPED, TAG};
use watch::Watch;

const USAGE: &str = "usage: auditd-modular-contwatch [--sensor auto|kernel|tetragon|off] [--tetragon-log FILE] [--engines auto|off|SOCKET,...,journal] [--kube-audit auto|off|FILE]";
const LOOK: Duration = Duration::from_secs(1);
const WAITING: usize = 1024;

/// What the unit gives from /etc/auditd-modular/contwatch.conf. An empty value is "auto".
struct Options {
    sensor: String,
    tetragon: String,
    engines: String,
    kube: String,
}

fn options(args: impl Iterator<Item = String>) -> Result<Options, String> {
    let mut o = Options { sensor: "auto".into(), tetragon: tetragon::LOG.into(), engines: "auto".into(), kube: "auto".into() };
    let mut args = args.peekable();
    while let Some(a) = args.next() {
        let to = match a.as_str() {
            "--sensor" => &mut o.sensor,
            "--tetragon-log" => &mut o.tetragon,
            "--engines" => &mut o.engines,
            "--kube-audit" => &mut o.kube,
            _ => return Err(format!("unknown option: {}", a)),
        };
        // an empty value in the file is an empty word here, and left out on a command line
        if let Some(v) = args.next_if(|v| !v.starts_with("--")).filter(|v| !v.is_empty()) {
            *to = v;
        }
    }
    if !["auto", "kernel", "tetragon", "off"].contains(&o.sensor.as_str()) {
        return Err(format!("unknown sensor: {}", o.sensor));
    }
    Ok(o)
}

/// When the main loop has last gone on, in seconds since the start
static TURN: AtomicU64 = AtomicU64::new(0);
/// An event takes a moment, or as long as it takes to look at every process of the host
const STUCK: u64 = 120;
/// So often the watcher looks after itself
const CARE: Duration = Duration::from_secs(30);

/// Something in /proc can wait for ever: the arguments of a process may lie in a file of a file system that is a program (FUSE) and does not answer. Then the
/// watcher says so and is started anew by systemd, and is not silent while it looks alive.
fn watched(began: Instant) {
    loop {
        std::thread::sleep(Duration::from_secs(10));
        let still = began.elapsed().as_secs().saturating_sub(TURN.load(Ordering::Relaxed));
        if still > STUCK && stop_signal() == 0 {
            emit(&format!("ALERT stuck seconds={}", still));
            kube::stop();
            std::process::exit(1);
        }
    }
}

/// Says to systemd that the watcher is alive: WatchdogSec= in the unit, sd_notify(3). A thread that waits for a file system may not even end when the program does
/// (fs/fuse/dev.c, request_wait_answer()): then nothing else would tell systemd that it is to be started anew.
fn alive() {
    if let (Some(to), Ok(s)) = (std::env::var_os("NOTIFY_SOCKET"), std::os::unix::net::UnixDatagram::unbound()) {
        let _ = s.set_nonblocking(true).and_then(|_| s.send_to(b"WATCHDOG=1", to));
    }
}

/// Laurel takes the first line of /proc/PID/cgroup only (https://github.com/threathunters-io/laurel/blob/v0.8.2/src/procfs.rs, parse_cgroup_buf). Before the
/// tree with the services and containers there can be one of version 1 that nothing is put into, as "1:name=systemd:/", which is mounted for containers with
/// an old systemd: then no event says which container it came from, and a rule about a program of the host holds in containers too. Who may mount
/// control groups can do that on purpose. `groups`: of this process, a service.
fn blind(groups: &str) -> Option<&str> {
    let path = |l: &str| l.splitn(3, ':').nth(2).map_or(true, |p| p == "/");
    groups.lines().next().filter(|l| path(l) && !groups.lines().all(path))
}

/// The main loop, for those who look whether it is stuck.
struct Pace {
    began: Instant,
    /// when systemd was told last
    said: Instant,
}

impl Pace {
    /// Thousands of events that each take a while are more than two minutes, and still nothing is stuck: whoever makes them must not get the watcher started anew.
    fn goes_on(&mut self) {
        TURN.store(self.began.elapsed().as_secs(), Ordering::Relaxed);
        if self.said.elapsed() >= CARE {
            self.said = Instant::now();
            alive();
        }
    }
}

fn tell(w: &mut Watch, all: Vec<kernel::Event>, pace: &mut Pace) {
    // from the clock of the trace to the time of the day
    let boot = now_s() - starts::now() as f64 / 1e9;
    for e in all {
        pace.goes_on();
        let t = boot + e.at as f64 / 1e9;
        w.event(e, t);
    }
}

fn main() {
    auditd_modular::version_flag(TAG);
    let o = options(std::env::args().skip(1)).unwrap_or_else(|e| {
        eprintln!("{}\n{}", e, USAGE);
        std::process::exit(2);
    });
    auditd_modular::small_heap();
    install_signals();
    let engines = engine::start(&o.engines);
    let kube = kube::start(&o.kube);
    let mut s = match sensor::open(&o.sensor, &o.tetragon) {
        Ok(s) => s,
        Err(e) => {
            emit(&format!("WARN no sensor: {}", e));
            // what the engines and Kubernetes tell does not need one, and they may come later
            Box::new(sensor::Nothing)
        }
    };
    let (tx, rx) = sync_channel(WAITING);
    std::thread::spawn(move || watch::check(rx));
    // from here on: also the first look at all processes can wait for ever
    let began = Instant::now();
    std::thread::spawn(move || watched(began));
    let mut w = Watch::new(s.host(), tx);
    w.look();
    emit(&format!("INFO started version={} sensor={} containers={} engines={} kube_audit={}", auditd_modular::version(), s.name(), w.running(), engines, if kube > 0 { "yes" } else { "no" }));
    if !s.missing().is_empty() {
        let why = if s.name() == "tetragon" { "journalctl -u auditd-modular-tetragon says why" } else { "arguments by name need Linux 6.6 with BTF" };
        emit(&format!("WARN probes missing={} ({})", s.missing().join(","), why));
    }
    let groups = || small("/proc/self/cgroup").map_or(String::new(), |g| String::from_utf8_lossy(&g).into_owned());
    let mut first = blind(&groups()).map(String::from);
    if let Some(tree) = &first {
        emit(&format!("WARN laurel blind tree={}", text(tree.as_bytes())));
    }
    let (mut lost, mut checked, mut pace) = (0u64, Instant::now(), Pace { began, said: Instant::now() });
    let mut next = Instant::now() + LOOK;
    // the files that stop the probes of all, and whether own ones are gone
    let (mut stopped, mut anew) = (Vec::new(), false);
    while stop_signal() == 0 {
        pace.goes_on();
        let full = s.wait(next.saturating_duration_since(Instant::now()).as_millis() as i32 + 1);
        let mut all = s.heard();
        if full || !all.is_empty() || Instant::now() >= next {
            // what these processes did before, and who made them
            s.rest(&mut all);
            next = Instant::now() + LOOK;
        }
        let missed = s.missed();
        if missed {
            w.lost();
        }
        tell(&mut w, all, &mut pace);
        if missed {
            w.lost();
        }
        if missed || w.is_due() {
            w.look_again();
        }
        w.resumed();
        engine::renamed().iter().for_each(|id| w.renamed(id));
        if checked.elapsed() >= CARE {
            checked = Instant::now();
            w.tidy();
            let (dropped, now, untold) = (DROPPED.swap(0, Ordering::Relaxed), s.overruns(), w.untold());
            if dropped > 0 || now > lost || untold > 0 {
                emit(&format!("ALERT dropped={} lost={}", dropped, now.saturating_sub(lost) + untold));
            }
            lost = now;
            let refused = image::REFUSED.swap(0, Ordering::Relaxed);
            if refused > 0 {
                emit(&format!("ALERT no answer from the files of containers, not asked={}", refused));
            }
            let (changed, off) = (s.restore(), off_for_all());
            s.notes().iter().for_each(|n| emit(n));
            if !changed.again.is_empty() {
                emit(&format!("ALERT probes were switched off={} (on again)", changed.again.join(",")));
            }
            if off != stopped {
                emit(&if off.is_empty() { "INFO probes of this host are on again".to_string() } else { format!("ALERT probes of this host are switched off={}", off.join(",")) });
                stopped = off;
            }
            if !changed.gone.is_empty() {
                emit(&format!("ALERT probes are gone={} (starting anew)", changed.gone.join(",")));
                anew = true;
                break;
            }
            let tree = blind(&groups()).map(String::from);
            if tree != first {
                emit(&tree.as_ref().map_or("INFO laurel sees containers again".into(), |t| format!("ALERT laurel blind tree={}", text(t.as_bytes()))));
                first = tree;
            }
        }
    }
    if !anew {
        let mut all = s.heard();
        s.last(&mut all);
        tell(&mut w, all, &mut pace);
    }
    s.close();
    kube::stop();
    if anew {
        std::process::exit(1);
    }
    emit(&format!("INFO stopping signal={}", stop_signal()));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each event is a step, however many there are; and systemd hears of it not more often than it has to.
    #[test]
    fn a_long_turn_is_not_stuck() {
        let mut w = Watch::new(kernel::Spaces::default(), sync_channel(1).0);
        let ago = |s: u64| Instant::now().checked_sub(Duration::from_secs(s)).unwrap();
        let mut p = Pace { began: ago(100), said: ago(20) };
        let said = p.said;
        tell(&mut w, Vec::new(), &mut p);
        assert_eq!(TURN.load(Ordering::Relaxed), 0);
        tell(&mut w, vec![kernel::Event { at: 1, tid: 1, what: kernel::What::Untold }], &mut p);
        assert_eq!((TURN.load(Ordering::Relaxed), p.said), (100, said));
        p.said = ago(31);
        p.goes_on();
        assert!(p.said.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn what_laurel_sees() {
        let own = "0::/system.slice/auditd-modular-contwatch.service\n";
        assert_eq!((blind(own), blind(""), blind("0::/\n")), (None, None, None));
        assert_eq!(blind(&format!("1:name=systemd:/\n{}", own)), Some("1:name=systemd:/"));
        // version 1: every tree has the service
        assert_eq!(blind("12:pids:/system.slice/x.service\n1:name=systemd:/system.slice/x.service\n"), None);
        assert_eq!(blind("13:misc:/\n12:pids:/system.slice/x.service\n"), Some("13:misc:/"));
    }

    #[test]
    fn what_the_unit_gives() {
        let of = |l: &[&str]| options(l.iter().map(|x| x.to_string())).map(|o| [o.sensor, o.tetragon, o.engines, o.kube].join(" "));
        assert_eq!(of(&[]).unwrap(), format!("auto {} auto auto", tetragon::LOG));
        assert_eq!(of(&["--sensor", "kernel", "--tetragon-log", "/a", "--engines", "", "--kube-audit", "off"]).unwrap(), "kernel /a auto off");
        assert_eq!(of(&["--sensor", "", "--tetragon-log", "--engines", "off", "--kube-audit"]).unwrap(), format!("auto {} off auto", tetragon::LOG));
        assert!(of(&["--sensor", "none"]).is_err() && of(&["x"]).is_err());
    }
}
