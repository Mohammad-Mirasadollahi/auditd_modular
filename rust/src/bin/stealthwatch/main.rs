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

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use auditd_modular::package::Packages;
use auditd_modular::process::text;
use auditd_modular::procs::{self, Did, Procs};
use auditd_modular::tracefs::read_ready;
use auditd_modular::whose::{whose, Whose};
use auditd_modular::{audit_text, install_signals, now_s, stop_signal};
use kernel::{Kernel, Line};
use output::{by, emit, report, Told, DROPPED, TAG};
use processes::{Processes, Started};
use programs::{Programs, Start};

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
    ignore: Vec<String>,
    made: Arc<Mutex<made::Made>>,
    started: Started,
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
    fn did(&mut self, d: Did) -> Option<Start> {
        // the program before this one in the same process, and only while no fork lies between them
        let before = if let Did::Exec(pid, _) = &d { self.procs.started(*pid).cloned() } else { None };
        if let Did::Born(pid, _, false) = d {
            self.made.lock().unwrap().began(pid);
        }
        let pid = self.procs.did(d)?;
        // the kernel, or the shell for a "<", has opened files for it
        self.made.lock().unwrap().runs(pid);
        let p = self.procs.look(pid);
        if p.live && !p.cmd.is_empty() {
            self.started.lock().unwrap().insert(pid, p.cmd.clone());
        }
        Some(Start { p, before })
    }

    fn line(&mut self, l: &Line, t: f64) -> Option<String> {
        match l.event.as_str() {
            "tcp_send_reset" | "inet_sock_set_state" => {
                let (from, port, refused) = kernel::port(l)?;
                return self.knocks.hit(from, port, refused, t);
            }
            "s_open" | "s_conn" => {
                let pid = self.procs.pid_of(l.tid);
                let mut m = self.made.lock().unwrap();
                if l.event == "s_open" { m.reads(pid) } else { m.connects(pid) }
                return None;
            }
            _ => {}
        }
        let p = self.procs.look(l.tid);
        match l.event.as_str() {
            "s_write" => {
                let w = whose(&p, &mut self.packages, &[OWN], &self.ignore);
                self.made.lock().unwrap().writes((l.num("dev") as u32, l.num("ino")), &p, w);
                None
            }
            "s_sleep" => {
                let n = kernel::seconds(l, kernel::monotonic_ns());
                if n < self.delay {
                    return None;
                }
                let parent = (p.ppid > 1).then(|| self.procs.look(p.ppid as i32));
                let q = processes::delay(&p, parent.as_ref(), &mut self.packages, &self.ignore)?;
                self.told.first(format!("delay {:?}", q.same())).then(|| by(&format!("PROCESS signs=delay seconds={}", n), Whose::Foreign, &q))
            }
            "s_dev" => {
                let rdev = l.num("rdev") as u32;
                let kvm = rdev == kernel::KVM;
                let w = whose(&p, &mut self.packages, &[OWN, MACHINES], &self.ignore);
                let what = if kvm { "VIRTUAL_MACHINE device=kvm".into() } else { format!("FIRMWARE_OPEN device={}", device("char", rdev)) };
                (w != Whose::Known && self.told.first(format!("{} {:?}", what, p.same()))).then(|| by(&what, w, &p))
            }
            "s_disk" => {
                let rdev = l.num("rdev") as u32;
                // memory, loop and compressed memory devices, and optical disks: nothing starts from them
                if matches!(rdev >> 20, 1 | 7 | 11 | 43) || device("block", rdev).starts_with("zram") {
                    return None;
                }
                let w = whose(&p, &mut self.packages, &[OWN, DISKS], &self.ignore);
                let what = format!("DISK_WRITE device={}", device("block", rdev));
                (w != Whose::Known && self.told.first(format!("{} {:?}", what, p.same()))).then(|| by(&what, w, &p))
            }
            _ => None,
        }
    }

    fn batch(&mut self, data: &[u8]) {
        let t = now_s();
        let me = std::process::id() as i32;
        let mut starts = Vec::new();
        // in the order of the trace: what a process opened before it ran a program is not of that program
        for one in data.split_inclusive(|b| *b == b'\n') {
            for d in procs::parse(one) {
                starts.extend(self.did(d));
            }
            for l in kernel::parse(one).iter().filter(|l| l.tid != me) {
                if let Some(r) = self.line(l, t) {
                    report(&r);
                }
            }
        }
        for s in starts {
            if let Err(TrySendError::Full(_)) = self.starts.try_send(s) {
                DROPPED.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

fn main() {
    auditd_modular::version_flag(TAG);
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
    let started: Started = Arc::new(Mutex::new(HashMap::new()));
    let (starts, rx) = sync_channel(WAITING);
    let (ig, md) = (ignore.clone(), made.clone());
    std::thread::spawn(move || Programs::new(ig, md).run(rx));
    let own: processes::Own = Default::default();
    let (ig, st, ow) = (ignore.clone(), started.clone(), own.clone());
    std::thread::spawn(move || Processes::new(ig, st, ow).run());
    let ig = ignore.clone();
    std::thread::spawn(move || {
        let (mut host, mut impostors, mut packages) = (host::Host::default(), impostors::Impostors::default(), Packages::new());
        while stop_signal() == 0 {
            let t = Instant::now();
            host.look(&mut packages, &ig).into_iter().chain(impostors.look(&mut packages)).for_each(|r| report(&r));
            while t.elapsed() < STATE && stop_signal() == 0 {
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    });
    let mut w = Watch { procs: Procs::new(), packages: Packages::new(), ignore, made, started, starts, knocks: Default::default(), delay, told: Told::default() };
    k.births.take().into_iter().for_each(|b| w.procs.listen(b));
    let mut buf = vec![0u8; 262144];
    // the end of the last read that had no newline yet
    let mut rest: Vec<u8> = Vec::new();
    let (mut lost, mut checked, mut followed) = (0u64, Instant::now(), Instant::now());
    while stop_signal() == 0 {
        let n = read_ready(k.pipe, &mut buf, LOOK.as_millis() as i32).unwrap_or_else(|_| {
            std::thread::sleep(Duration::from_millis(100));
            0
        });
        rest.extend_from_slice(&buf[..n]);
        let end = rest.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        w.batch(&rest[..end]);
        rest.drain(..end);
        if rest.len() > 65536 {
            rest.clear();
        }
        w.procs.tick();
        if followed.elapsed() >= Duration::from_secs(5) {
            followed = Instant::now();
            k.follow(&own.lock().unwrap());
        }
        if checked.elapsed() >= Duration::from_secs(30) {
            checked = Instant::now();
            let (dropped, now) = (DROPPED.swap(0, Ordering::Relaxed), k.overruns());
            if dropped > 0 || now > lost {
                emit(&format!("ALERT dropped={} lost={}", dropped, now.saturating_sub(lost)));
            }
            lost = now;
        }
    }
    k.close();
    emit(&format!("INFO stopping signal={}", stop_signal()));
}
