//! auditd-modular-stealthwatch: what is done to stay unseen on this host (ATT&CK TA0005), known by the file, the process and the kernel's
//! state, not by a command.
//!
//! A program can be called anything; this watcher looks at what it is: whose file runs, what the file holds, who wrote it, what the
//! process does with its parent, its name, its signals and its memory, and what the kernel has been made to do. Five parts:
//! - programs.rs: each start of a program or script of no package (EventID 166);
//! - processes.rs: running processes, every five seconds, and long sleeps (EventID 167);
//! - host.rs, and disk, firmware and virtual machine devices opened: the state of the host (EventID 168);
//! - impostors.rs: accounts and services (EventID 169);
//! - host.rs (PACKET_LISTENER), knock.rs: ways in without an open port (EventID 170).
//!
//! The records are described in each file and in docs/event-ids.md. The same finding is told once a day.
//!
//! Not seen: what a program does without a trace outside itself (junk code, a key made of the host's name, a check of its own memory),
//! what runs inside a container (its packages are not known here), and a file changed by the owner of its package.
//!
//! Own state (EventID 142): INFO started / stopping, WARN probes missing, ALERT dropped=N lost=N.
//! Runs as root (tracefs is root's) with CAP_SYS_PTRACE, CAP_DAC_READ_SEARCH and CAP_AUDIT_WRITE only. See the systemd unit.
//! Sources: https://attack.mitre.org/tactics/TA0005/, docs/stealth-roadmap.md, and those named in each file.

mod content;
mod host;
mod impostors;
mod installed;
mod kernel;
mod knock;
mod made;
mod names;
mod output;
mod processes;
mod programs;
mod quick;

use std::sync::atomic::Ordering;
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use auditd_modular::package::Packages;
use auditd_modular::process::text;
use auditd_modular::procs::Procs;
use auditd_modular::starts::{self, Did};
use auditd_modular::whose::{whose, Whose};
use auditd_modular::{audit_text, install_signals, now_s, stop_signal};
use kernel::{Event, Kernel, What};
use output::{by, emit, report, Told, DROPPED, TAG};
use processes::{Changed, Processes};
use programs::{Programs, Start};
use quick::Quick;

pub(crate) const OWN: &[&str] = &["/usr/local/sbin/auditd-modular-", "/usr/local/sbin/laurel"];
/// Installed programs whose work is to write to disks as devices
const DISKS: &[&str] = &["/usr/lib/systemd/", "/usr/bin/udevadm", "/usr/sbin/lvm", "/usr/sbin/dmsetup", "/usr/sbin/mdadm", "/usr/sbin/multipathd", "/usr/libexec/udisks2/", "/usr/sbin/fsck",
                         "/usr/sbin/e2fsck", "/usr/sbin/tune2fs", "/usr/sbin/resize2fs", "/usr/sbin/xfs_repair", "/usr/sbin/swapon", "/usr/sbin/blkid", "/usr/bin/qemu-", "/usr/sbin/zfs", "/usr/sbin/zpool"];
const MACHINES: &[&str] = &["/usr/sbin/libvirtd", "/usr/sbin/virtqemud", "/usr/lib/systemd/", "/usr/bin/udevadm"];
const LOOK: Duration = Duration::from_secs(1);
const STATE: Duration = Duration::from_secs(10);
const WAITING: usize = 1024;

struct Watch {
    procs: Procs,
    packages: Packages,
    quick: Quick,
    ignore: Vec<String>,
    made: Arc<Mutex<made::Made>>,
    news: Changed,
    starts: SyncSender<Start>,
    knocks: knock::Knocks,
    delay: u64,
    told: Told,
}

/// The name of a device number: /sys/dev/block/8:0 is a link to ".../block/sda".
fn device(kind: &str, rdev: u32) -> String {
    let (a, b) = (rdev >> 20, rdev & 0xfffff);
    std::fs::read_link(format!("/sys/dev/{}/{}:{}", kind, a, b)).ok().and_then(|l| Some(l.file_name()?.to_string_lossy().into_owned())).unwrap_or(format!("{}:{}", a, b))
}

impl Watch {
    /// A program that no package has, or something rare: what happened before it has to be known.
    fn asks(&mut self, e: &Event) -> bool {
        match &e.what {
            What::Did(Did::Exec(b)) => !self.quick.says_nothing(b),
            _ => true,
        }
    }

    /// `asked`: what asks() said of the start of a program.
    fn did(&mut self, d: Did, asked: bool) -> Option<Start> {
        let (pid, at) = match &d {
            Did::Born { at, new, thread, .. } => {
                if !thread {
                    self.made.lock().unwrap().began(*new, *at);
                }
                self.procs.did(d);
                return None;
            }
            Did::Exec(b) => (b.pid, b.at),
            Did::Lost => {
                self.procs.did(d);
                return None;
            }
        };
        self.procs.did(d);
        // the kernel, or the shell for a "<", has opened files for it
        self.made.lock().unwrap().runs(pid, at);
        if !asked {
            return None;
        }
        // it may run another program by now
        let p = self.procs.at(pid, at);
        if let Some(l) = p.line.as_ref().filter(|l| p.live && !l.is_empty()) {
            self.news.lock().unwrap().started(pid, p.file, l.clone());
        }
        // the program before this one in the same process, and only while no fork lies between them
        let before = self.procs.before(pid);
        Some(Start { p, before })
    }

    /// `t`: the time of the day when it happened.
    fn event(&mut self, e: Event, t: f64) -> Option<String> {
        let at = e.at;
        match e.what {
            What::Port { from, port, refused } => return self.knocks.hit(from, port, refused, t),
            What::Read => {
                let pid = self.procs.pid_of(e.tid);
                // told after the start of the program that runs now, done before it
                if self.procs.started(pid).map_or(true, |b| b.at < at) {
                    self.made.lock().unwrap().reads(pid, at);
                }
                return None;
            }
            What::Connected => {
                let pid = self.procs.pid_of(e.tid);
                self.made.lock().unwrap().connects(pid, at);
                return None;
            }
            // shorter than the filter's, which is behind by up to some seconds
            What::Sleep { ns } if ns.saturating_add(500_000_000) / 1_000_000_000 < self.delay => return None,
            _ => {}
        }
        // one that sleeps runs nothing else; any other may have started another program right after this
        let p = if matches!(e.what, What::Sleep { .. }) { self.procs.look(e.tid) } else { self.procs.at(e.tid, at) };
        match e.what {
            What::Wrote { file } => {
                let w = whose(&p, &mut self.packages, &[OWN], &self.ignore);
                self.made.lock().unwrap().writes(file, &p, w, at);
                None
            }
            What::Sleep { ns } => {
                let parent = (p.ppid > 1).then(|| self.procs.look(p.ppid as i32));
                let q = processes::delay(&p, parent.as_ref(), &mut self.packages, &self.ignore)?;
                let n = ns.saturating_add(500_000_000) / 1_000_000_000;
                self.told.first(format!("delay {}", q.same())).then(|| by(&format!("PROCESS signs=delay seconds={}", n), Whose::Foreign, &q))
            }
            What::Device { rdev } => {
                let kvm = rdev == kernel::KVM;
                let w = whose(&p, &mut self.packages, &[OWN, MACHINES], &self.ignore);
                let what = if kvm { "VIRTUAL_MACHINE device=kvm".into() } else { format!("FIRMWARE_OPEN device={}", device("char", rdev)) };
                (w != Whose::Known && self.told.first(format!("{} {}", what, p.same()))).then(|| by(&what, w, &p))
            }
            What::Disk { rdev } => {
                // memory, loop and compressed memory devices, and optical disks: nothing starts from them
                if matches!(rdev >> 20, 1 | 7 | 11 | 43) || device("block", rdev).starts_with("zram") {
                    return None;
                }
                let w = whose(&p, &mut self.packages, &[OWN, DISKS], &self.ignore);
                let what = format!("DISK_WRITE device={}", device("block", rdev));
                (w != Whose::Known && self.told.first(format!("{} {}", what, p.same()))).then(|| by(&what, w, &p))
            }
            _ => None,
        }
    }

    /// In the order of time: what a process opened before it ran a program is not of that program.
    fn batch(&mut self, all: Vec<Event>, asked: &[u64]) {
        let me = std::process::id() as i32;
        // from the clock of the trace to the time of the day
        let began = now_s() - starts::now() as f64 / 1e9;
        {
            let mut n = self.news.lock().unwrap();
            for e in &all {
                match &e.what {
                    What::Did(Did::Born { new, thread: false, .. }) => n.changed(*new),
                    What::Did(Did::Exec(b)) => n.changed(b.pid),
                    _ => {}
                }
            }
        }
        for e in all {
            if let What::Did(d) = e.what {
                let start = self.did(d, asked.contains(&e.at));
                if start.map_or(false, |s| !s.send(&self.starts)) {
                    DROPPED.fetch_add(1, Ordering::Relaxed);
                }
            } else if e.tid != me {
                let t = began + e.at as f64 / 1e9;
                if let Some(r) = self.event(e, t) {
                    report(&r);
                }
            }
        }
    }
}

fn main() {
    auditd_modular::version_flag(TAG);
    auditd_modular::small_heap();
    let args: Vec<String> = std::env::args().collect();
    let arg = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).map(|s| s.trim().to_string()).filter(|s| !s.is_empty() && !s.starts_with("--"));
    let ignore: Vec<String> = arg("--ignore").unwrap_or_default().split(',').map(|s| s.trim().to_string()).filter(|s| s.starts_with('/')).collect();
    let delay = match arg("--delay") {
        None => 60,
        Some(s) => s.parse().ok().filter(|n| (5..=86400).contains(n)).unwrap_or_else(|| {
            eprintln!("{}: --delay needs a number of seconds from 5 to 86400", TAG);
            std::process::exit(2);
        }),
    };
    install_signals();
    let mut k = match Kernel::open(delay) {
        Ok(k) => k,
        Err(e) => {
            emit(&format!("WARN not started: tracefs: {}", audit_text(e.to_string().as_bytes())));
            std::process::exit(1);
        }
    };
    let list = if ignore.is_empty() { String::new() } else { format!(" ignore={}", text(ignore.join(",").as_bytes())) };
    emit(&format!("INFO started version={} delay={}{}", auditd_modular::version(), delay, list));
    if !k.missing.is_empty() {
        emit(&format!("WARN probes missing={} (arguments by name need kernel 6.6 with BTF)", k.missing.join(",")));
    }
    let made: Arc<Mutex<made::Made>> = Default::default();
    let news: Changed = Default::default();
    let tells = !k.missing.iter().any(|m| matches!(*m, "task" | "exec"));
    let (starts, rx) = sync_channel(WAITING);
    let (ig, md) = (ignore.clone(), made.clone());
    std::thread::spawn(move || Programs::new(ig, md).run(rx));
    let own: processes::Own = Default::default();
    let (ig, ne, ow) = (ignore.clone(), news.clone(), own.clone());
    std::thread::spawn(move || Processes::new(ig, ne, tells, ow).run());
    let ig = ignore.clone();
    std::thread::spawn(move || {
        let (mut host, mut impostors, mut packages) = (host::Host::default(), impostors::Impostors::default(), Packages::new());
        while stop_signal() == 0 {
            let t = Instant::now();
            host.look(&mut packages, &ig).into_iter().chain(impostors.look(&mut packages)).for_each(|r| report(&r));
            // a stop signal ends the main thread, and with it this one
            std::thread::sleep(STATE.saturating_sub(t.elapsed()));
        }
    });
    let mut w = Watch { procs: Procs::new(), packages: Packages::new(), quick: Quick::new(ignore.clone()), ignore, made, news, starts, knocks: Default::default(), delay, told: Told::default() };
    let (mut lost, mut checked, mut followed) = (0u64, Instant::now(), Instant::now());
    let mut next = Instant::now() + LOOK;
    while stop_signal() == 0 {
        let full = k.wait(next.saturating_duration_since(Instant::now()).as_millis() as i32 + 1);
        let mut all = k.heard();
        // the times of those that need more
        let asked: Vec<u64> = all.iter().filter(|e| w.asks(e)).map(|e| e.at).collect();
        if full || !asked.is_empty() || Instant::now() >= next {
            k.rest(&mut all);
            next = Instant::now() + LOOK;
        }
        // before what was read is looked at: a process whose start was lost has no story
        let missed = k.missed();
        if missed {
            w.news.lock().unwrap().lost();
            w.procs.did(Did::Lost);
        }
        w.batch(all, &asked);
        if missed {
            // what was read may be older than what was lost, by another processor
            w.procs.did(Did::Lost);
        }
        if followed.elapsed() >= Duration::from_secs(5) {
            followed = Instant::now();
            k.follow(&own.lock().unwrap());
        }
        if checked.elapsed() >= Duration::from_secs(30) {
            checked = Instant::now();
            let (dropped, now) = (DROPPED.swap(0, Ordering::Relaxed), k.overruns());
            if now > lost {
                w.news.lock().unwrap().lost();
            }
            if dropped > 0 || now > lost {
                emit(&format!("ALERT dropped={} lost={}", dropped, now.saturating_sub(lost)));
            }
            lost = now;
        }
    }
    k.close();
    emit(&format!("INFO stopping signal={}", stop_signal()));
}
