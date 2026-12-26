//! What is told of what the kernel's side has seen: which container it was, and what the act means.
//!
//! | record | when | EventID |
//! | :--- | :--- | :--- |
//! | START | the first program of a container runs; with `signs` of what it may do to the host (posture.rs); `group`: of one without a name of an engine; `restart`: Docker starts it again; `kind=running`: it ran already when the watcher was started, or events had been lost, for `seconds`; `kind=restored`: criu(8) has made its processes from files, and no program started; `mounts=unknown`: not all of its mounts are known (it was gone before they were read) | 171 |
//! | STOP | its control group is gone, or its last process | 172 |
//! | JOIN | a program starts in a container that runs, and its maker is outside: `docker exec`, `kubectl exec`, nsenter(1); with `signs` and `caps` when it has rights over the host that the container does not have | 173 |
//! | PROGRAM | a program or script that did not come with the image (image.rs) | 174 |
//! | ESCAPE | something that leads out of the container, by its `sign` | 175 |
//! | MOUNT, NAMESPACE | a mount, a new namespace, made in a container | 115, 114 |
//! | FILE_READ, _WRITE, _DELETE, _RENAME, _LINK, _CUT | a file that matters (files.rs), by its `kind` | 106, 11, 26, 100, 101, 102 |
//! | FORGED | a process in a container sends an audit record in the name of this project, as it is, in hexadecimal digits, or several records at once (Docker gives CAP_AUDIT_WRITE to each container) | 178 |
//!
//! | `sign` of ESCAPE | what the process did |
//! | :--- | :--- |
//! | host_namespace | it entered a namespace of the host (`spaces`), or the mounts of one of the host's services, which show the same files |
//! | other_container | it entered a namespace of another container (`spaces`, `to`) |
//! | host_root | it made the root directory of the host its own |
//! | left_cgroup | it moved a process out of the control group of its container, to `to` |
//! | disk | it opened a disk of the host as a device, or by another device that leads to it (`device`: sda, sg0, nvme0) |
//! | disk_mounted | it mounted a file system from a disk |
//! | cgroup_mounted | it mounted a tree of control groups version 1, or gave one other options: its release_agent runs on the host |
//! | kernel_fs_mounted | it mounted a file system of the kernel that shows or changes the whole host |
//! | file_handle | it opened a file by its number: that finds any file of the disk that the container is on |
//! | fanotify | it had whatever is opened on a mount, in a file system or in a directory handed over to it: a directory that the host opens leads to all of its files |
//! | process_outside | it took hold of a process that is not in the container, went to its files, or read its environment |
//! | host_terminal | it typed into the terminal `device` of the host: who came in from there has a shell of the host behind it, which reads that (TIOCSTI) |
//! | kernel_file | it wrote a file by which the kernel starts a program on the host, or stops it |
//! | host_file | it touched a file of accounts, keys, units or logs of the host itself, or wrote any file by way of a mount of the host |
//! | host_memory | it opened the memory or the ports of the host |
//! | host_directory | it began in a directory of the host that is mounted nowhere in the container |
//! | runtime_socket | it connected to the socket `to` of an engine: who can do that makes any container. Not to one of a daemon of its own: somebody of the container listens there, or it lies in a file system that nobody else has |
//! | service_socket | it connected as root to the socket `to` of the host's service manager or system bus: who can do that starts any program on the host |
//! | kernel_crypto | it opened a socket to the cryptography of the kernel (AF_ALG), which the seccomp profile of Docker refuses: by one of its errors a container changed files that it can only read (CVE-2026-31431) |
//! | runs_on_host | a `file` of the container runs on the host itself, as a process of the host: the kernel started it (`by="kernel"`: core_pattern, release_agent), or a daemon of the engine that was misled, or somebody on the host, as with a setuid program that waits in a container. The process that is told is this one |
//!
//! Sources: https://attack.mitre.org/techniques/T1611/, T1610, T1609, T1552/007, T1070/002; the ways out:
//! https://man7.org/linux/man-pages/man7/namespaces.7.html, setns(2), open_by_handle_at(2), ptrace(2), cgroups(7) ("release_agent"), core(5) ("Piping
//! core dumps to a program"), https://docs.kernel.org/admin-guide/devices.html, https://docs.docker.com/engine/security/, descriptors and a working
//! directory that the runtime left open: https://github.com/opencontainers/runc/security/advisories/GHSA-xr7r-f8xq-vfvv (CVE-2024-21626);
//! fanotify(7) (`fd`: "an open file descriptor for the object being accessed"), TIOCSTI(2const); a runtime's own proc: newPrivateProcMount(),
//! https://github.com/opencontainers/runc/blob/v1.6.1/vendor/github.com/cyphar/filepath-securejoin/pathrs-lite/internal/procfs/procfs_linux.go

use std::collections::{HashSet, VecDeque};
use std::hash::Hash;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::mpsc::SyncSender;
use std::sync::Arc;
use std::time::{Duration, Instant};
use auditd_modular::container::{about, given};
use auditd_modular::identity::LOADER;
use auditd_modular::process::{lines, read_process, read_text, small, stat_field, text, At, Proc};
use auditd_modular::procs::{cwd_of, path_of, Procs};
use auditd_modular::program::{main_of, resolved};
use auditd_modular::starts::{self, Began, Did as Life, Id};
use auditd_modular::now_s;
use auditd_modular::told::number;
use crate::files::{self, Kind, Names};
use crate::image::{self, below, covering, on_its_disk, patient, Eyes, Facts, From, Itself, Look, Mount, View, PATIENCE};
use crate::kernel::{bits, Did, Event, Is, Spaces, What, CLONE_THREAD, INTO_CGROUP, NEW_SPACES, ONLY_TOLD, OVERLAY, TMPFS};
use crate::output::{by, report, Told, Who, DROPPED};
use crate::posture::{self, places, posture, real, usual, ANY};
use crate::table::{began, mnt_of, nanos, plain, spaces_of, Came, Container, Key, Ran, Table, Task};

/// linux/mount.h: MS_REMOUNT, MS_BIND, MS_MOVE; and what only says how a mount is shared
const REMOUNT: u64 = 0x20;
const BIND: u64 = 0x1000;
const MOVE: u64 = 0x2000;
/// File systems that show or change the whole host, not only what is of the container
const KERNEL_FS: &[&str] = &["devtmpfs", "debugfs", "tracefs", "securityfs", "bpf", "efivarfs", "configfs", "pstore"];
/// Directories of the host that hold what files.rs names more than two directories down: of a longer path the kernel tells the last three names only
const ABOVE: &[&str] = &["/etc", "/home", "/run", "/usr/lib", "/usr/local/lib", "/var", "/var/lib", "/var/spool", "/var/lib/rancher/k3s", "/var/lib/rancher/rke2"];
/// File systems that answer for themselves. Of any other one another machine does, or a program, and may keep the watcher waiting
const LOCAL: &[&str] = &["ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "bcachefs", "tmpfs", "ramfs", "devtmpfs", "overlay", "squashfs", "erofs", "vfat", "proc", "sysfs"];
/// Memory, loop devices, optical disks, network block devices: no disk of the host (docs.kernel.org/admin-guide/devices.html)
const NO_DISK: &[u32] = &[1, 7, 11, 43];

/// A program that may not have come with the image: its file is looked at by another thread.
pub(crate) struct Check {
    who: Who,
    view: Option<Arc<View>>,
    started: i64,
    eyes: Eyes,
    p: Proc,
    ran: Ran,
}

pub(crate) struct Watch {
    pub(crate) table: Table,
    procs: Procs,
    host: Spaces,
    /// all capabilities that there are
    all: u64,
    mounts: (Instant, Vec<Mount>),
    told: Told,
    checks: SyncSender<Check>,
    /// the thread that did something with a file on an overlay last, the old and the new name of that, and when
    overlay: (i32, [Names; 2], u64),
    /// the thread that made a file system last, and the number of that; None: not known
    made: (i32, Option<u32>),
    /// the thread that asked mount(2) for other options of a file system last, and when; 0: what the kernel says of that has come
    asked: (i32, u64),
    /// events were lost, and since then not everything was looked at again
    due: bool,
    /// when the first look at all processes began: what happened before is in what that has found
    from: u64,
    /// programs that have started in containers, and the sensor has told nothing of them
    untold: u64,
    /// containers that run and whose start was not seen: the first process, what it may do, and why. Not told yet; and when the last ones were
    found: VecDeque<Found>,
    told_at: Option<Instant>,
}

/// So many of those that ran already are told in a second: they do not take the place of those that start (output.rs, MAX_PER_SEC).
const FEW: usize = 20;
/// So long the first program is waited for in one of them in which nothing but something like the runtime was seen
const WAITS: Duration = Duration::from_secs(60);
/// So long after it was found by what it does one that is being restored gets its rights
const SETTLES: Duration = Duration::from_secs(1);

/// What overlayfs does with the file in its layer, in the course of an act on the overlay itself, comes directly after that; so do two steps of one mount
const INNER: u64 = 1_000_000_000;
/// The mounts of a container are read again when it has mounted something, but not more often than this
const VIEW: Duration = Duration::from_secs(1);
/// So old can the list of the mounts of the host be
const LISTED: Duration = Duration::from_secs(10);
/// ... when a container starts, whose own file system was mounted a moment ago. An ordinary user can start a hundred of them in a second
const JUST: Duration = Duration::from_millis(50);

fn join(l: impl IntoIterator<Item = impl AsRef<str>>) -> String {
    l.into_iter().map(|s| s.as_ref().to_string()).collect::<Vec<_>>().join(",")
}

/// The name of a device: /sys/dev/block/8:0 is a link to ".../block/sda", /sys/dev/char/21:0 one to ".../scsi_generic/sg0".
fn device(rdev: u32, block: bool) -> String {
    let (a, b) = (rdev >> 20, rdev & 0xfffff);
    std::fs::read_link(format!("/sys/dev/{}/{}:{}", if block { "block" } else { "char" }, a, b)).ok().and_then(|l| Some(l.file_name()?.to_string_lossy().into_owned())).unwrap_or(format!("{}:{}", a, b))
}

/// A process as /proc has it, unless it lets nobody look (Procs::asking()): then what the kernel told of its start has to do.
fn patiently(tid: i32) -> Option<Proc> {
    patient(mnt_of(tid), PATIENCE, move || read_process(tid)).flatten()
}

/// The mounts of the host, as they were not longer than this ago. When they cannot be read now, the old ones have to do.
fn of_the_host(mounts: &mut (Instant, Vec<Mount>), ago: Duration) -> &[Mount] {
    if mounts.0.elapsed() > ago {
        let now = posture::mounts_of_host();
        *mounts = (Instant::now(), now.unwrap_or_else(|| std::mem::take(&mut mounts.1)));
    }
    &mounts.1
}

/// What a container has mounted since its list was `old`, as Tetragon does not tell the number of a file system: the overlays last (Table::made()). What has the number of one that is gone is mostly of
/// another kind. What was not in a part of the list was given to the container when the host has it, too; and `root`, the overlay that is its root directory, was there first.
fn new_ones<'a>(now: &'a View, old: &View, host: &[Mount], root: u32) -> Vec<&'a Mount> {
    let had: HashSet<(u32, &str)> = old.mounts.iter().chain(host).map(|m| (m.dev, &m.kind[..])).chain([(root, "overlay")]).collect();
    let (over, under): (Vec<&Mount>, Vec<&Mount>) = now.mounts.iter().filter(|m| !had.contains(&(m.dev, &m.kind[..]))).partition(|m| m.kind == "overlay");
    under.into_iter().chain(over).collect()
}

/// The file on the host by the path that a program was started by (Procs::asking()).
fn found_patiently(path: &[u8], cwd: Option<&[u8]>, id: Id) -> Option<(Vec<u8>, (u64, u64))> {
    /// No mount namespace has this number: such questions are counted by themselves (patient())
    const NAMES: u32 = 1;
    let (path, cwd) = (path.to_vec(), cwd.map(<[u8]>::to_vec));
    patient(NAMES, PATIENCE, move || path_of(&path, cwd.as_deref(), id)).flatten()
}

/// Is it one that this container can take from the host? Compressed memory has a number that is given out as they come (/proc/devices), and so has a disk of
/// the device mapper.
fn of_host(rdev: u32) -> bool {
    !NO_DISK.contains(&(rdev >> 20)) && !device(rdev, true).starts_with("zram")
}

/// Does this group of fanotify(7), an open file of a thread, only get told what happened? "fanotify flags:200 event-flags:0" (proc_pid_fdinfo(5)). It may be
/// gone: then nobody knows.
fn only_told(tid: i32, group: i32) -> bool {
    let flags = |l: String| u32::from_str_radix(l.strip_prefix("fanotify flags:")?.split(' ').next()?, 16).ok();
    lines(format!("/proc/{}/fdinfo/{}", tid, group)).find_map(flags).map_or(false, |f| f & ONLY_TOLD != 0)
}

/// Is one of the four users of this thread root ("Uid", proc_pid_status(5))? Then it has its rights, or can take them at any time (credentials(7)).
fn can_be_root(tid: i32) -> bool {
    lines(format!("/proc/{}/status", tid)).find_map(|l| Some(l.strip_prefix("Uid:")?.split_ascii_whitespace().any(|u| u == "0"))).unwrap_or(false)
}

/// What /proc says of a process that started no program, as far as posture() asks for it. `root`: its root directory.
fn is_now(pid: i32, root: Id) -> Is {
    let users = |p: i32| std::fs::metadata(format!("/proc/{}/ns/user", p)).map_or(0, |m| m.ino());
    let seccomp = lines(format!("/proc/{}/status", pid)).find_map(|l| l.strip_prefix("Seccomp:")?.trim().parse().ok()).unwrap_or(0);
    Is { spaces: spaces_of(pid), users: (users(pid) != users(1)) as u32, bound: bits(pid, "CapBnd:"), seccomp, root, ..Is::default() }
}

/// A path that begins with a link of proc(5) by which a process calls its own directories: they are gone with it, and it can have changed them since. With whether that was the directory it works in.
fn by_itself(path: &str, cwd: Option<&[u8]>) -> Option<(String, bool)> {
    let (link, rest) = ["/proc/self/", "/proc/thread-self/"].iter().find_map(|d| path.strip_prefix(d))?.split_once('/')?;
    let dir = match link {
        "root" => String::new(),
        "cwd" => String::from_utf8_lossy(cwd?).trim_end_matches('/').to_string(),
        _ => return None,
    };
    Some((format!("{}/{}", dir, rest.trim_start_matches('/')), link == "cwd"))
}

/// The mark of the kernel behind the name of a file that was removed (d_path(), fs/d_path.c)
const REMOVED: &str = " (deleted)";
/// A longer package.json is not read to its end, and so it says nothing
const PACKAGE: usize = 1 << 20;

/// Where a program that runs came from, and its file. `is`: what the sensor told of the program file when it started, and the time of that; for a script
/// its file is looked at. With its path, and whether that is a script.
fn origin(view: Option<&View>, started: i64, eyes: Eyes, p: &Proc, is: Option<&Ran>) -> (From, String, bool) {
    let none = View::default();
    let asks = Origin { v: view.unwrap_or(&none), started, eyes, p, is };
    let exe = String::from_utf8_lossy(&p.exe).into_owned();
    let Some(name) = exe.strip_suffix(REMOVED) else { return asks.of(&exe, false) };
    // the path that it was started by has no such mark, only that of a program in memory (Began::process())
    if p.at != At::Exe && !exe.starts_with("/memfd:") {
        return asks.of(&exe, false);
    }
    // a file can be called like that, too: then it is the one that runs, and one of the image without the mark says nothing of it
    match p.file.and_then(|f| image::is_at(eyes.from_top(), &exe, f.1, !p.live)) {
        Some(true) => asks.of(&exe, false),
        Some(false) => asks.of(name, true),
        None => match (asks.of(name, true), asks.of(&exe, false)) {
            ((From::Image | From::Unknown, ..), o) if !matches!(o.0, From::Image | From::Unknown) => o,
            (o, _) => o,
        },
    }
}

/// What is known of a program that runs in a container, for the question where its file and its script came from.
struct Origin<'a> {
    /// the mounts of the container, and when it was started
    v: &'a View,
    started: i64,
    eyes: Eyes,
    p: &'a Proc,
    is: Option<&'a Ran>,
}

/// By the time when a file was changed. `started`: when the container was, `path`: how that one calls it.
fn by_time(v: &View, started: i64, file: Facts, path: &str) -> From {
    // whatever time it has, also none
    let own = v.on_its_own(path, &file);
    match (file.changed, started) {
        (0, _) | (_, 0) if !own => From::Unknown,
        (c, s) if c <= s && !own => From::Image,
        _ if file.magic == TMPFS => From::Memory,
        // a root directory that is no overlay: what the image had is older. (When nobody knows what the container is made of, an overlay will be its own)
        _ if v.mount_of(path).map_or(file.magic == OVERLAY, |m| m.point == "/" && m.kind != "overlay") => From::Written,
        _ => From::Volume,
    }
}

impl Origin<'_> {
    /// `removed`: `exe` was the name of its file, which is none any more.
    fn of(&self, exe: &str, removed: bool) -> (From, String, bool) {
        let r = self.p.ran(exe);
        let (from, path) = match (self.program(exe, removed), self.is) {
            // it had no name when it was started: no file of the image, whatever is at its path now
            ((From::Image | From::Unknown, path), Some(is)) if is.unlinked => (if is.magic == TMPFS { From::Memory } else { From::Written }, path),
            (p, _) => p,
        };
        if from != From::Image || r.kind != "script" || !r.path.starts_with('/') {
            return (from, path, false);
        }
        let (from, path) = self.script(&r);
        // what the loader of the libraries starts is a program
        (from, path, r.by != LOADER)
    }

    fn by_time(&self, file: Facts, path: &str) -> From {
        by_time(self.v, self.started, file, path)
    }

    /// What is gone by now, or is no file any more: nobody can say when it was written.
    fn by_place(&self, m: Option<&Mount>) -> From {
        match m {
            Some(m) if m.kind == "tmpfs" => From::Memory,
            Some(m) if m.point != "/" => From::Volume,
            _ => From::Written,
        }
    }

    /// What lies on the overlay that is the root directory of the container, as far as the list of its mounts says. That can be too long: then it can lie on a volume that is not in it, and was there before.
    fn by_layers(&self, path: &str, own: Option<Facts>, itself: impl Fn() -> Itself) -> From {
        let of_image = |path: &str| self.by_time(own.unwrap_or_default(), path) == From::Image;
        let by = |path: &str| self.v.shown(path, None, own, itself(), self.eyes.mnt).unwrap_or_else(|other| if of_image(path) { From::Image } else { other });
        let from = by(path);
        let Some(file) = own.filter(|_| matches!(from, From::Changed | From::Written)) else { return from };
        // ... or its process has another directory of the image there, or, in a container in this one, another overlay. (The layers of this one can lie on several file systems: then stat(2) does not say it)
        let is_image = match image::lies_at(self.eyes, file, itself()) {
            Some((dev, there)) if dev == self.v.overlay() => there != path && by(&there) == From::Image,
            there => there.is_some() && of_image(path),
        };
        if is_image { From::Image } else { from }
    }

    fn program(&self, exe: &str, removed: bool) -> (From, String) {
        let (v, p) = (self.v, self.p);
        // that of one that has ended is the path that it was started by, as its process called it; or, with Tetragon, what the link to it said while it ran
        let by_link = p.at == At::Exe || self.is.map_or(false, |i| !i.known) && p.file.map_or(false, |f| f.1 != 0);
        let eyes = if by_link { self.eyes.from_top() } else { self.eyes };
        // What is at its path now can be another one than the one that ran, when that has no name any more; or it has ended, and the kernel has not said which file of the layer it was
        let lost = removed || !p.live && self.is.map_or(true, |i| i.own == 0);
        let another = |path: &str| lost && v.ran_another(eyes, p.live.then_some(&p.exe), p.file.map_or(0, |f| f.1), path);
        match self.is {
            Some(is) if is.magic == OVERLAY && is.known && !is.upper => (From::Image, exe.into()),
            // the kernel has seen it in the layer that is written to
            Some(is) if is.magic == OVERLAY && is.known => {
                let found = v.find(eyes, exe, &[]);
                let from = match v.mount_of(&found.path) {
                    None => From::Written,
                    Some(_) => v.shown(&found.path, Some(*is), None, if p.live { eyes.program(&p.exe) } else { eyes.file(&found.name) }, eyes.mnt).unwrap_or_else(|other| other),
                };
                (if from == From::Image && another(&found.path) { From::Changed } else { from }, found.path)
            }
            // of a file system that the container has mounted itself, maybe a moment ago: the list of its mounts can be older
            Some(is) if is.magic != OVERLAY && is.magic != TMPFS && is.changed == i64::MAX => (From::Volume, exe.into()),
            Some(is) if is.magic != OVERLAY => (self.by_time(Facts::told(is.changed, is.magic), exe), exe.into()),
            // as the kernel calls a file that was only in memory (memfd_create(2))
            None if removed && exe.starts_with("/memfd:") => (From::Memory, exe.into()),
            _ => {
                let found = v.find(eyes, exe, &[]);
                let found = if found.is == Look::Nobody { self.of_container(eyes).map_or(found, |eyes| v.find(eyes, exe, &[])) } else { found };
                let from = match v.mount_of(&found.path) {
                    _ if found.path.starts_with("/memfd:") && found.is == Look::Gone => From::Memory,
                    Some(m) if m.point == "/" && m.kind == "overlay" => {
                        let own = (p.live && !removed).then(|| image::running(eyes, &p.exe)).flatten();
                        let from = self.by_layers(&found.path, own, || eyes.program(&p.exe));
                        if from == From::Image && another(&found.path) { From::Changed } else { from }
                    }
                    m if matches!(found.is, Look::Gone | Look::NoFile) => self.by_place(m),
                    _ => self.by_time(found.file, &found.path),
                };
                (from, found.path)
            }
        }
    }

    /// Nobody has the mounts any more that the process had at its start: then it is what the container itself has there. None: not even that is known.
    fn of_container(&self, eyes: Eyes) -> Option<Eyes> {
        (eyes.mnt != 0 && !eyes.apart()).then_some(Eyes { at: (eyes.mnt, eyes.home), ..eyes })
    }

    fn script(&self, r: &auditd_modular::program::Ran) -> (From, String) {
        if r.serves() {
            return (From::Unknown, r.path.clone());
        }
        // a process calls its files by its own root directory; but where it works the links of proc(5) say, from the top of its mount namespace on
        let (own, top) = (self.eyes, self.eyes.from_top());
        // (Node.js takes ".." off a path by itself, and asks nobody where the name before it leads)
        let (mut path, mut eyes) = (if r.by == "node" { resolved("/", &r.path) } else { r.path.clone() }, if r.relative { top } else { own });
        // `/proc/self/root/proc/self/cwd/x` is one too. But a directory can itself be called /proc/self/cwd: what is not shorter begins with the real one
        while let Some((next, works)) = by_itself(&path, self.p.cwd.as_deref()) {
            let more = next.len() < path.len();
            (path, eyes) = (next, if works { top } else { own });
            if !more {
                break;
            }
        }
        let (v, ends) = (self.v, r.ends());
        let mut found = v.find(eyes, &path, &ends);
        // (a place for classes can be the directory that the process works in, too)
        if r.is_place() && found.is != Look::There && eyes.apart() {
            (found, eyes) = (v.find(top, &path, &ends), top);
        }
        let (alone, own_mounts) = (found.is == Look::Nobody, eyes.at.0 != 0 && eyes.at.0 != eyes.mnt);
        if let Some(all) = self.of_container(eyes).filter(|_| alone) {
            (found, eyes) = (v.find(all, &path, &ends), all);
        }
        // what package.json names goes before index.js (https://nodejs.org/api/modules.html#folders-as-modules)
        if r.by == "node" && (found.file.is_dir() && found.is == Look::NoFile || found.name.len() > path.len() && found.name.contains("/index.")) {
            match self.main(eyes, &path) {
                Ok(None) => {}
                Ok(Some(main)) => {
                    eyes = if main.starts_with('/') { own } else { eyes };
                    found = v.find(eyes, &resolved(&path, &main), &ends);
                    // nothing is there: an older Node.js takes index.js then, or it was there and has run
                    if matches!(found.is, Look::Gone | Look::NoFile) {
                        return (From::Hidden, found.path);
                    }
                }
                Err(()) => return (From::Hidden, format!("{}/package.json", path)),
            }
        }
        let from = match v.mount_of(&found.path) {
            // as the kernel calls a file that was only in memory
            _ if found.path.starts_with("/memfd:") && found.is == Look::Gone => From::Memory,
            // the class can come from another place
            _ if r.is_place() && matches!(found.is, Look::Gone | Look::NoFile | Look::Nobody) => From::Unknown,
            // It reads what it was given: that is no file. Or there is a directory in which it finds nothing that it can run. (What ran can have put one there in its own place)
            _ if found.is == Look::NoFile && (image::is_open(&found.name) || v.kept(&found.path, &found.file, eyes.mnt)) => From::Unknown,
            // nobody is left who had the same root directory, and the others call another file by this name, or none
            _ if found.is == Look::Nobody && eyes.apart() => From::Hidden,
            // its file system does not answer: that of the image does
            Some(m) if found.is == Look::Silent && m.point == "/" => From::Unknown,
            // ... and it lets the watcher look, unless all of the container lies on one of a user (fuse-overlayfs)
            Some(m) if found.is == Look::Refused => if m.point != "/" { From::Hidden } else if m.kind == "overlay" { From::Volume } else { From::Unknown },
            Some(m) if m.point == "/" && m.kind == "overlay" => match self.by_layers(&found.path, Some(found.file), || eyes.file(&found.name)) {
                // It ran, so it was there, and nothing is there now, or no file: another one than that of the image, which only this process had
                From::Image if matches!(found.is, Look::Gone | Look::NoFile) && !found.file.is_file() => From::Changed,
                from => from,
            },
            m if matches!(found.is, Look::Gone | Look::NoFile) => self.by_place(m),
            _ => self.by_time(found.file, &found.path),
        };
        // ... but the process goes on, and has changed them since (unshare(2), and then chroot(2)): that a file of the image has this name says nothing about the one that it ran. Not one that had those of
        // the container: the first program of many a container is a script that ends with `exec chroot /host ..`
        let hides = alone && own_mounts && matches!(from, From::Image | From::Unknown) && !r.is_place() && eyes.lives();
        (if hides { From::Hidden } else { from }, found.path)
    }

    /// The file that package.json names in this directory. Err: nobody can say it.
    fn main(&self, eyes: Eyes, dir: &str) -> Result<Option<String>, ()> {
        let name = format!("{}/package.json", dir);
        match self.v.find(eyes, &name, &[]).is {
            Look::Gone | Look::Nobody => Ok(None),
            Look::There => image::read(eyes, &name, PACKAGE, main_of).unwrap_or(Err(())),
            // it can come through a pipe
            _ => Err(()),
        }
    }
}

/// Runs in a thread of its own: files are compared.
pub(crate) fn check(rx: std::sync::mpsc::Receiver<Check>) {
    // whole files are compared here, and nothing else waits for it
    image::may_wait(Duration::from_secs(20));
    let mut told = Told::default();
    rx.into_iter().for_each(|c| c.tell(&mut told));
}

impl Check {
    /// Tells it when it did not come with the image. When all of the container is gone nobody can say it; but a file system that does not answer in time can hide something.
    fn tell(&self, told: &mut Told) {
        let before = image::silent();
        let (from, path, script) = origin(self.view.as_deref(), self.started, self.eyes, &self.p, Some(&self.ran));
        if from == From::Image || from == From::Unknown && image::silent() == before {
            return;
        }
        told.once((&self.who.id, &path, from.name()), || {
            // What the file is: a program of its own, or a script. That one can have deleted itself by now
            let begin = image::begins(self.eyes.from_top(), &path, 4).filter(|_| from != From::Hidden).unwrap_or_default();
            let kind = if begin.starts_with(b"\x7fELF") { " type=elf" } else if script || begin.starts_with(b"#!") { " type=script" } else { "" };
            by("PROGRAM", &self.who, &format!("from={} file={}{}", from.name(), text(path.as_bytes()), kind), &self.p)
        });
    }
}

/// A container that runs, one of its processes with what is known of it, why it was not told as a start, and since when that is known
type Found = (Key, i32, Is, &'static str, Instant);

/// Where the program of a process in a container came from.
fn origin_in(table: &Table, k: Key, p: &Proc) -> From {
    let Some(c) = table.containers.get(&k) else { return From::Unknown };
    let ran = table.task(p.pid).filter(|t| t.of == k && t.ran.at != 0).map(|t| t.ran);
    // who has gone into the mounts of the host has the files of that one now
    let pid = if ran.is_none() && table.in_host(p.pid) { 0 } else { p.pid };
    origin(c.view.as_deref(), c.started.map_or(0, |s| s.1), table.eyes(k, pid, p.ppid as i32, ran.as_ref()), p, ran.as_ref()).0
}

impl Watch {
    pub(crate) fn new(host: Spaces, checks: SyncSender<Check>) -> Watch {
        Watch { table: Table::new(host), procs: Procs::new().asking(patiently, found_patiently), host, all: bits(1, "CapBnd:"), mounts: (Instant::now(), posture::mounts_of_host().unwrap_or_default()), told: Told::default(), checks, overlay: Default::default(), made: (0, None),
                asked: (0, 0), due: false, from: 0, untold: 0, found: VecDeque::new(), told_at: None }
    }

    /// The containers that run already. All probes are on by now, which takes some seconds: what they have heard until then is not looked at, for of a container
    /// that was made in that time only a part was heard.
    pub(crate) fn look(&mut self) {
        let (at, clock) = (starts::now(), nanos(now_s()));
        self.from = at;
        let found = self.table.look(at, clock);
        self.runs_already(&found, at, clock, "running");
    }

    /// Events were lost: who came and went is only known when everything was looked at again. To be called until that is done: is_due().
    pub(crate) fn look_again(&mut self) {
        let (at, clock) = (starts::now(), nanos(now_s()));
        let found = self.table.lost(at, clock);
        self.due = found.is_none();
        if let Some(found) = found {
            self.table.ended(true).iter().for_each(|c| stopped(c, at));
            self.runs_already(&found, at, clock, "running");
        }
    }

    pub(crate) fn is_due(&self) -> bool {
        self.due
    }

    /// How many starts of programs in containers were lost since the last call.
    pub(crate) fn untold(&mut self) -> u64 {
        std::mem::take(&mut self.untold)
    }

    fn runs_already(&mut self, found: &[(Key, i32)], at: u64, clock: i64, why: &'static str) {
        for (k, pid) in found {
            let ppid = small(&format!("/proc/{}/stat", pid)).and_then(|s| stat_field(&s, 4)).map(|n| n as i32);
            // it is gone by now, and that was told
            let Some(c) = self.table.containers.get_mut(k) else { continue };
            let began = began(*pid).unwrap_or(clock).min(clock);
            c.started = Some((at.saturating_sub((clock - began) as u64), began));
            c.about = about(&c.id, ppid, c.owner).map(Arc::new);
            c.mounted = None;
            self.found.push_back((*k, *pid, is_now(*pid, c.root), why, Instant::now()));
            let view = self.listed(*k, *pid, VIEW);
            self.sees(*k, view);
        }
    }

    /// Containers that run, and no program was seen to start in them: those that were restored, and those that were found. To be called about once a second.
    pub(crate) fn resumed(&mut self) {
        let (at, clock) = (starts::now(), nanos(now_s()));
        let restored = self.table.resumed(at, clock);
        let before = self.found.len();
        self.runs_already(&restored, at, clock, "restored");
        // these have been there for longer than that already
        let settled = Instant::now().checked_sub(SETTLES);
        self.found.iter_mut().skip(before).for_each(|f| f.4 = settled.unwrap_or(f.4));
        if self.found.is_empty() || self.told_at.map_or(false, |t| t.elapsed() < Duration::from_secs(1)) {
            return;
        }
        self.told_at = Some(Instant::now());
        let few = self.found.drain(..self.found.len().min(FEW)).collect::<Vec<_>>();
        few.into_iter().for_each(|f| self.found(f, at));
    }

    fn found(&mut self, (k, pid, mut is, why, since): Found, at: u64) {
        // it has ended by now
        let Some(c) = self.table.containers.get_mut(&k).filter(|c| c.started.is_some()) else { return };
        // criu(8) puts the filter back and takes the rights away as the last thing (restore_seccomp(), restore_creds(),
        // https://github.com/checkpoint-restore/criu/blob/v4.1/criu/pie/restorer.c). Until then every container looks like one that may do everything: so of such a one it is read again
        if why == "restored" && self.all != 0 && is.bound & self.all == self.all {
            if since.elapsed() < SETTLES {
                return self.found.push_back((k, pid, is, why, since));
            }
            if mnt_of(pid) == is.spaces.mnt {
                is = is_now(pid, c.root);
                c.bound = is.bound;
            }
        }
        // Its first program is still to come, it seems, and that is told then. When none comes, it was none that waits: after chroot(2) one looks the same.
        if c.waits && since.elapsed() < WAITS {
            return self.found.push_back((k, pid, is, why, since));
        }
        let (id, owner, part) = (c.id.clone(), c.owner, c.view.as_ref().map_or(true, |v| v.part.is_some()));
        let p = self.procs.at(pid, at);
        let given = if part { given(&id, Some(p.ppid as i32), owner) } else { None };
        self.begun(k, &is, given.as_deref().unwrap_or_default(), Some(why), &p);
    }

    /// One that was restored is told before what it does; one that may do everything as soon as it is sure.
    fn restored(&mut self, found: Option<(Key, i32)>, at: u64, clock: i64) {
        self.runs_already(found.as_slice(), at, clock, "restored");
        if self.found.back().is_some_and(|f| found.is_some_and(|x| x.0 == f.0)) {
            let f = self.found.pop_back().unwrap();
            self.found(f, at);
        }
    }

    /// `ago`: so old can the list of the mounts of the host be, where the container's own file system is looked for.
    fn listed(&mut self, k: Key, pid: i32, ago: Duration) -> Option<View> {
        let mounts = &mut self.mounts;
        self.table.listed(k, pid, || of_the_host(mounts, ago))
    }

    /// The mounts that a container begins with. None: whoever they were read from is gone, and soon another one is asked.
    fn sees(&mut self, k: Key, v: Option<View>) {
        match v {
            Some(v) => {
                // (it can be that the host has the overlay since a moment ago, and the list of its mounts does not)
                let again = Some(Instant::now()).filter(|_| v.part.is_some() && v.overlay() == 0);
                self.table.containers.entry(k).and_modify(|c| (c.view, c.mounted) = (None, again));
                self.table.sees(k, v)
            }
            None => {
                self.table.containers.entry(k).and_modify(|c| (c.viewed, c.mounted) = (Instant::now(), Some(Instant::now())));
            }
        }
    }

    /// The mounts of a container after it has changed them.
    fn fresh(&mut self, k: Key, pid: i32) {
        let Some(c) = self.table.containers.get_mut(&k).filter(|c| c.mounted.is_some() && c.viewed.elapsed() > VIEW) else { return };
        let (mnt, all) = (c.spaces.mnt, [Some(c.first), Some(pid).filter(|p| *p != c.first)]);
        // one that has changed its root directory has a part of them only
        let mut v: Option<View> = None;
        for p in all.into_iter().flatten().filter(|p| mnt_of(*p) == mnt) {
            v = self.listed(k, p, VIEW).or(v);
            if v.as_ref().map_or(false, |v| v.part.is_none()) {
                break;
            }
        }
        // what was asked for a moment ago may not be done yet: once more. So when there was no time to read them
        let Some(c) = self.table.containers.get_mut(&k) else { return };
        (c.viewed, c.mounted) = (Instant::now(), c.mounted.filter(|t| v.is_none() || t.elapsed() < VIEW));
        if let Some(v) = v {
            if let (Some(old), root) = (c.view.clone(), c.root.0) {
                let host = if old.part.is_some() { of_the_host(&mut self.mounts, VIEW) } else { &[] };
                new_ones(&v, &old, host, root).into_iter().for_each(|m| self.table.made(k, Some(m.dev), &m.kind));
            }
            self.table.sees(k, v);
        }
    }

    /// Its engine says that it has another name now: what it wrote is read again.
    pub(crate) fn renamed(&mut self, id: &str) {
        for k in self.table.with_id(id) {
            if let Some(c) = self.table.containers.get_mut(&k) {
                if let Some(a) = about(id, None, c.owner) {
                    c.about = Some(Arc::new(a));
                }
            }
        }
    }

    fn mounts(&mut self) -> &[Mount] {
        self.mounts_since(LISTED)
    }

    /// The mounts of the host, as they were not longer than this ago.
    fn mounts_since(&mut self, ago: Duration) -> &[Mount] {
        of_the_host(&mut self.mounts, ago)
    }

    /// The number of containers that run.
    pub(crate) fn running(&self) -> usize {
        self.table.containers.values().filter(|c| c.started.is_some()).count()
    }

    fn who(&self, k: Key) -> Who {
        self.table.containers.get(&k).map(Who::of).unwrap_or_default()
    }

    fn escape(&mut self, k: Key, sign: &str, more: String, p: &Proc) {
        self.escape_as(k, sign, &more, &more, p);
    }

    /// `same`: what makes it the same as one that was told already, together with the sign and the program.
    fn escape_as(&mut self, k: Key, sign: &str, same: impl Hash, more: &str, p: &Proc) {
        let (who, table) = (self.who(k), &self.table);
        self.told.once(("escape", &who.id, sign, same, p.same()), || {
            let more = if more.is_empty() { String::new() } else { format!(" {}", more) };
            by("ESCAPE", &who, &format!("sign={}{} program={}", sign, more, origin_in(table, k, p).name()), p)
        });
    }

    /// A program of the host's own processes: is it one of a container? What leads there has many ways and errors, this last step is the same in all of them.
    /// Of a script the kernel runs the interpreter, which can be the host's own: then it is the name that it was started by. And what the kernel starts can have
    /// arguments, as core_pattern has them: `|/bin/sh /proc/%P/root/x`.
    fn ran_on_host(&mut self, b: Began, is: &Is) {
        let (pid, at, dev) = (b.pid, b.at, b.then.as_ref().map_or(0, |t| t.file.0));
        let path = plain(&String::from_utf8_lossy(&b.path));
        let script = Some(is.name()).filter(|s| s.starts_with('/')).map(|s| plain(&s)).filter(|s| *s != path);
        self.mounts_since(if self.table.doubts(dev) { Duration::ZERO } else { LISTED });
        let (table, host) = (&self.table, &self.mounts.1);
        let holding = |p: &str, dev: Option<u32>| {
            let dev = dev.unwrap_or_else(|| covering(host, p).map_or(0, |m| m.dev));
            table.holding(dev, p, host, is.by_kernel).map(|k| (k, p.to_string()))
        };
        let args: Vec<String> = b.then.iter().filter(|_| is.by_kernel).flat_map(|t| t.args.split(|c| *c == 0).skip(1)).filter_map(|a| Some(plain(&String::from_utf8_lossy(&a[a.iter().position(|c| *c == b'/')?..])))).collect();
        let found = holding(&path, Some(dev)).or_else(|| holding(script.as_ref()?, None)).or_else(|| args.iter().find_map(|a| holding(a, None))).or_else(|| {
            // it can be a link; what stands there may not answer
            let name = script.clone().or_else(|| is.by_kernel.then(|| path.clone()))?;
            holding(patient(0, PATIENCE, move || std::fs::canonicalize(name).ok()).flatten()?.to_str()?, None)
        });
        let Some((k, own)) = found else { return };
        // the link to a file that lies below no directory of the host says only where it is on its own file system: the name that it was started by says more, when it leads to the same one
        let own = script.filter(|s| is.mount != 0 && self.table.inside_of(k, s) == Some(&own)).unwrap_or(own);
        // what the kernel says of a file is meant for the program that it has started, and not for the script, or the argument, of that
        let told = Some(Facts::told(is.changed, is.magic).on(dev)).filter(|f| !matches!(f.changed, 0 | i64::MAX) && own == path);
        let (path, seen, beside) = (own.clone(), Some(is).filter(|is| is.known && is.magic == OVERLAY && own == path), Some(is.magic).filter(|m| is.known && *m != OVERLAY && own == path));
        self.procs.did(Life::Exec(Box::new(b)));
        let (p, who) = (self.procs.at(pid, at), self.who(k));
        let more = format!("file={}{}", text(path.as_bytes()), if is.by_kernel { " by=\"kernel\"" } else { "" });
        let (table, host) = (&self.table, &self.mounts.1);
        self.told.once(("escape", &who.id, "runs_on_host", &more, p.same()), || {
            // of the file, which the container has by another path; that one is not always known
            let from = |c: &Container| {
                let v = c.view.as_ref()?;
                let inside = table.inside_of(k, &path);
                match (seen.filter(|_| dev == v.overlay()), beside.filter(|_| inside.is_some() && v.overlay() != 0)) {
                    (Some(is), _) if !is.upper => Some(From::Image),
                    // for the container it does not lie on its overlay: on something that was mounted there a moment ago, or on a volume
                    (_, Some(magic)) => Some(if magic == TMPFS { From::Memory } else { From::Volume }),
                    (seen, _) => {
                        // (Tetragon does not say what it lies on)
                        let asks = !is.known && inside.is_some() && v.overlay() != 0;
                        let beside = if asks { image::beside(c.spaces.mnt, &path) } else { None };
                        // it lies in the root directory of the container, and that is no overlay
                        let on_plain = || Some(by_time(v, c.started?.1, told.or_else(|| image::on_host(c.spaces.mnt, &path))?, "/"));
                        beside.or_else(|| v.from_host(&path, inside, seen.map(|is| Ran::of(is, 0)), host, c.spaces.mnt)).or(seen.map(|_| From::Written)).or_else(|| if v.overlay() == 0 { on_plain() } else { None })
                    }
                }
            };
            by("ESCAPE", &who, &format!("sign=runs_on_host {} program={}", more, table.containers.get(&k).and_then(from).unwrap_or(From::Unknown).name()), &p)
        });
    }

    /// `t`: the time of the day when it happened.
    pub(crate) fn event(&mut self, e: Event, t: f64) {
        if e.at < self.from {
            return;
        }
        // who does something in a container where nothing has started, or on its way into one, can be one that was restored
        let new_spaces = NEW_SPACES.iter().fold(INTO_CGROUP, |all, s| all | s.0);
        let by = match &e.what {
            What::Born { maker, flags, .. } if flags & new_spaces != 0 => *maker,
            What::Born { .. } | What::Group { .. } | What::Gone { .. } | What::Leads { .. } | What::Ran(_) | What::Untold => 0,
            _ => e.tid,
        };
        let restored = self.table.acts(by, e.at, nanos(t));
        self.restored(restored, e.at, nanos(t));
        match e.what {
            What::Group { id, path, made, one } => {
                if let Some(c) = self.table.group(id, &path, made, one, e.tid).filter(|c| c.started.is_some()) {
                    stopped(&c, e.at);
                }
            }
            What::Born { new, maker, flags, group, mnt } => {
                self.table.born(new, maker, group, mnt);
                if self.table.task(new).is_some() {
                    self.procs.did(Life::Born { at: e.at, new, maker, thread: flags & CLONE_THREAD != 0 });
                }
                if flags & new_spaces != 0 {
                    if let Some(task) = self.table.task(maker).filter(|t| !t.enters) {
                        self.made_with(task.of, new, maker, flags, group, e.at);
                    }
                }
            }
            What::Gone { tid } => self.table.gone(tid).iter().for_each(|c| stopped(c, e.at)),
            What::Leads { pid } => self.table.renumbered(e.tid, pid),
            What::Ran(b) => self.ran(b.0, b.1, t),
            // of one in the mount namespace of the host, as the runtime on its way in, Tetragon says nothing by our own wish (conf.d/export-allowlist)
            // Who came in from outside is asked where it is now: the line that was to say so is the one that is missing.
            What::Untold => {
                let mnt = self.table.task(e.tid).map_or(0, |t| if t.mnt != 0 { t.mnt } else { mnt_of(e.tid) });
                self.untold += (mnt != 0 && mnt != self.host.mnt) as u64;
            }
            what => {
                if self.due {
                    let clock = nanos(t);
                    let found = self.table.find(e.tid, e.at, clock);
                    self.runs_already(found.as_slice(), e.at, clock, "running");
                }
                match &what {
                    What::Spaces { to, .. } => self.table.moved(e.tid, to.mnt),
                    What::System { dev: Some(dev), .. } => self.table.numbered(*dev, e.at),
                    _ => {}
                }
                match (self.table.task(e.tid), what) {
                    (Some(task), what) => {
                        let p = self.procs.at(e.tid, e.at);
                        self.fresh(task.of, p.pid);
                        self.act(what, e.tid, e.at, task, p);
                    }
                    // a process of the host, or the runtime before the container runs
                    (None, What::Moved { pid, id, path, one }) => self.table.came(pid, id, &path, one),
                    _ => {}
                }
            }
        }
    }

    fn ran(&mut self, mut b: Began, mut is: Is, t: f64) {
        // stat(2) can have said the number of a layer, which is none of the overlay's: better none than that one
        if let Some(then) = b.then.as_mut().filter(|_| is.mount != 0) {
            let (dev, magic) = self.table.mount_at(is.mount).unwrap_or((0, OVERLAY));
            then.file.0 = dev;
            (is.magic, is.upper) = (magic, magic == OVERLAY);
        }
        let (pid, at, maker, dev) = (b.pid, b.at, b.then.as_ref().map(|t| t.ppid), b.then.as_ref().map_or(0, |t| t.file.0));
        let dir = b.then.as_ref().map(|t| t.cwd).filter(|d| d.1 != 0);
        self.table.renumbered(is.was, pid);
        // none: a program of the host, a service with its own mounts, or it left its container and runs a program of the host
        let Some((mut k, mut came)) = self.table.started(pid, maker.unwrap_or(0), &is) else { return self.ran_on_host(b, &is) };
        if self.table.containers[&k].started.is_none() {
            if self.table.hooked(pid, came, &is) {
                return self.table.hook(k, pid, is.spaces.mnt);
            }
            let restored = self.table.restored(k, Some((maker.unwrap_or(0), maker.unwrap_or(pid))), at, nanos(t));
            if restored.is_some() {
                self.restored(restored, at, nanos(t));
                let Some(now) = self.table.started(pid, maker.unwrap_or(0), &is) else { return self.ran_on_host(b, &is) };
                (k, came) = now;
            }
        }
        if came == Came::Behind && self.table.made_inside(k, maker.unwrap_or(0)) {
            came = Came::Inside;
        }
        let c = &self.table.containers[&k];
        // a hook that the runtime starts at the very end ("startContainer") is a program of the container, and was told as its first one
        let after_hook = is.init && came != Came::Inside && is.spaces.pid != self.host.pid && is.spaces.pid == c.spaces.pid && is.spaces.mnt == c.spaces.mnt;
        let first = c.started.is_none() || c.waits && pid == c.first || after_hook;
        let mut written = None;
        if first {
            // it is told by this
            self.found.retain(|f| f.0 != k);
            self.table.begins(k, at, nanos(t), pid, is.spaces, is.bound, is.root);
            // it can end at any moment: this first
            let view = self.listed(k, pid, JUST);
            let c = self.table.containers.get_mut(&k).unwrap();
            written = if view.as_ref().map_or(true, |v| v.part.is_some()) { given(&c.id, maker, c.owner) } else { Some(Vec::new()) };
            c.about = about(&c.id, maker, c.owner).map(Arc::new);
            self.sees(k, view);
        }
        // only the overlay that is the root directory of the container has the image below it: one that was mounted later is a file system like any other
        let c = &self.table.containers[&k];
        let (root, overlay) = (c.root, c.view.as_ref().map_or(0, |v| v.overlay()));
        let is = if is.magic == OVERLAY && dev != 0 && root.0 != 0 && dev != root.0 { Is { magic: 0, upper: false, ..is } } else { is };
        // its file system did not say when it was changed. Where all of the container lies on one like that (fuse-overlayfs of a user) this means nothing
        let is = if is.changed == i64::MAX && overlay == 0 { Is { changed: 0, ..is } } else { is };
        // on a file system that somebody in there has mounted: the time of the file is what they like
        let own = came == Came::Inside && self.table.has_space(k, is.spaces.mnt);
        let is = if is.magic != OVERLAY && self.table.is_made(k, dev, is.magic, own) { Is { changed: i64::MAX, ..is } } else { is };
        self.table.runs(pid, k, is.spaces.mnt, !first && came != Came::Inside);
        // Tetragon, and the process runs its next program by now (tetragon.rs, seen()): it can have gone to another root directory in between, as chroot(1) does
        let next = !is.known && !first && b.then.as_ref().map_or(false, |t| t.file == (0, 0));
        let ran = Ran { root: if next { (0, 0) } else { is.root }, ..Ran::of(&is, nanos(t)) };
        self.table.has(pid, ran);
        self.procs.did(Life::Exec(Box::new(b)));
        let mut p = self.procs.at(pid, at);
        self.fresh(k, pid);
        let who = self.who(k);
        let c = &self.table.containers[&k];
        // it is gone, and its maker works in another directory: what an engine starts in a container begins where the first process did
        if p.cwd.is_none() {
            p.cwd = dir.and_then(|d| cwd_of(c.first, d));
        }
        // the paths of one that has gone into the mounts of the host are those of that one
        let view = c.view.clone().filter(|_| is.spaces.mnt != self.host.mnt);
        let (started, build) = (c.started.map_or(0, |s| s.1), c.builds());
        // `docker exec --privileged`: more than the container itself may
        let beyond = if first || came == Came::Inside { None } else { posture::beyond(&is, c.bound, self.all) };
        let eyes = self.table.eyes(k, pid, maker.unwrap_or(0), Some(&ran));
        if first {
            self.begun(k, &is, written.as_deref().unwrap_or_default(), None, &p);
        } else if came != Came::Inside {
            // a check of the container's health runs the same each time; what somebody types does not
            let always = is.terminal || beyond.is_some();
            // an engine puts whom it starts into the control group of the container
            let engine = self.table.is_group_of(k, is.group);
            let line = || {
                let more = beyond.map_or(String::new(), |(sign, caps)| format!(" signs={} caps={}", sign, join(caps)));
                by("JOIN", &who, &format!("way={} terminal={}{}", if engine { "engine" } else { "namespaces" }, if is.terminal { "yes" } else { "no" }, more), &p)
            };
            if always {
                report(&line());
            } else {
                self.told.once(("join", &who.id, p.same()), line);
            }
        } else if is.root == self.table.root && !self.table.home(k) && self.table.got_out(pid) {
            // by whatever way it got there: nothing else has told it
            self.escape(k, "host_root", String::new(), &p);
        }
        if !first && came != Came::Inside && View::works_outside(pid, &self.mounts.1) {
            self.escape(k, "host_directory", String::new(), &p);
        }
        // a step that makes an image runs what it has just written: that is its work
        let exe = String::from_utf8_lossy(&p.exe);
        let script = p.ran(exe.strip_suffix(REMOVED).unwrap_or(&exe)).kind == "script";
        let suspect = is.magic == OVERLAY && is.upper || is.magic != OVERLAY && is.changed > started || script;
        if !build && suspect && self.checks.try_send(Check { who, view, started, eyes, p, ran }).is_err() {
            DROPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// A container runs. `p`: its first process. `given`: when there are no mounts of it to look at, what its engine wrote down. `why`: its start was not seen.
    fn begun(&mut self, k: Key, is: &Is, given: &[(String, bool)], why: Option<&str>, p: &Proc) {
        let (host, all, who) = (self.host, self.all, self.who(k));
        let c = &self.table.containers[&k];
        let (view, restart, named, pod) = (c.view.clone(), c.about.as_ref().map_or(String::new(), |a| a.restart.clone()), !c.path.is_empty(), pod_of(c).to_string());
        let kind = if c.about.as_ref().map_or(false, |a| a.sandbox) { Some("sandbox") } else if c.builds() { Some("build") } else { why };
        let mut more: Vec<String> = kind.map(|k| format!("kind={}", k)).into_iter().collect();
        if why == Some("running") {
            more.push(format!("seconds={}", starts::now().saturating_sub(c.started.map_or(0, |s| s.0)) / 1_000_000_000));
        }
        // the kubelet has made mounts for it a moment ago
        let q = posture(is, &host, all, view.as_deref(), given, self.mounts_since(Duration::from_secs(1)), &pod);
        // the group of one that was started by hand: a session, a service, or the name that its maker gave it
        let group = if named { Vec::new() } else { small(&format!("/proc/{}/cgroup", p.pid)).unwrap_or_default() };
        let group = String::from_utf8_lossy(&group).lines().last().and_then(|l| l.splitn(3, ':').nth(2)).unwrap_or("").to_string();
        let mounts = if q.late || given.is_empty() && view.as_ref().map_or(true, |v| v.part.is_some()) { "unknown" } else { "" };
        for (name, l) in [("group", group), ("restart", restart), ("mounts", mounts.into()), ("signs", join(&q.signs)), ("caps", join(&q.caps)), ("paths", join(q.paths.iter().take(10)))] {
            if !l.is_empty() {
                more.push(format!("{}={}", name, text(l.as_bytes())));
            }
        }
        more.push(format!("seccomp={} users={}", if is.seccomp == 0 { "off" } else { "on" }, if is.users == 0 { "host" } else { "own" }));
        report(&by("START", &who, &more.join(" "), p));
        if View::works_outside(p.pid, &self.mounts.1) {
            self.escape(k, "host_directory", String::new(), p);
        }
    }

    fn act(&mut self, what: What, tid: i32, at: u64, task: Task, p: Proc) {
        let k = task.of;
        let build = self.table.containers.get(&k).map_or(false, |c| c.builds());
        match what {
            What::Moved { pid, path, .. } => {
                if self.table.task(pid).map_or(false, |t| t.of == k) && !self.table.within(k, &path) {
                    self.escape(k, "left_cgroup", format!("to={}", text(path.as_bytes())), &p);
                }
            }
            // the runtime, or nsenter(1), on its way in
            What::Spaces { .. } | What::Way { .. } | What::Trace { .. } | What::File { outside: true, .. } if task.enters => {}
            What::Spaces { from, to, root } => self.spaces(k, *from, *to, root, tid, task, &p),
            What::Root { .. } => {
                self.table.got_out(tid);
                self.escape(k, "host_root", String::new(), &p);
            }
            What::Disk { rdev, block, write, error } if !block || of_host(rdev) => {
                self.escape(k, "disk", format!("device={} access={}{}", text(device(rdev, block).as_bytes()), if write { "write" } else { "read" }, result(error)), &p);
            }
            What::Handle { error } => self.escape(k, "file_handle", result(error).trim_start().to_string(), &p),
            // (without an outcome it counts as done)
            What::Listens { error } => {
                if let Some(c) = self.table.containers.get_mut(&k).filter(|_| error.unwrap_or(0) == 0) {
                    c.listens = true;
                }
            }
            // which group this number stands for can be changed at once (dup2(2)): it is asked for only when the container has none that gets open files
            What::Notify { group, path, error } if group < 0 || self.table.containers.get(&k).map_or(false, |c| c.listens) || !only_told(tid, group) => {
                let file = if path.is_empty() { String::new() } else { format!("file={}", text(path.as_bytes())) };
                self.escape(k, "fanotify", format!("{}{}", file, result(error)).trim_start().to_string(), &p);
            }
            // the terminals of a container lie in a file system of its own
            What::Typed { name, pts } if pts.map_or(true, |d| self.mounts().iter().any(|m| m.dev == d && m.kind == "devpts")) => {
                self.escape(k, "host_terminal", format!("device={}", text(name.as_bytes())), &p);
            }
            What::Trace { child, mnt } => {
                if let Some(whose) = self.outside(k, child, mnt, &p) {
                    self.escape(k, "process_outside", whose, &p);
                }
            }
            // of a program that goes through all processes one is told, not each
            What::Way { of, name, error } => {
                let mnt = mnt_of(of);
                if let Some(whose) = self.outside(k, of, mnt, &p) {
                    self.escape_as(k, "process_outside", &name, &format!("way={} {}{}", text(name.as_bytes()), whose, result(error)), &p);
                }
            }
            What::Users => self.tell(k, "NAMESPACE", "spaces=user".into(), &p),
            What::Record { text: t } => {
                let (who, table) = (self.who(k), &self.table);
                // the kind of the record, not each one
                self.told.once(("record", &who.id, t.splitn(3, ' ').take(2).collect::<Vec<_>>(), p.same()), || {
                    by("FORGED", &who, &format!("text={} program={}", text(t.as_bytes()), origin_in(table, k, &p).name()), &p)
                });
            }
            // Each time runc(8) starts something in a container it makes a proc for itself, for that of the container can be another one than it seems, and puts it nowhere. One
            // that is put somewhere is told then
            What::System { kind, from, .. } if task.enters && kind == "proc" && from.is_empty() => self.made = (0, None),
            What::System { kind, from, error, dev } => {
                self.made = if error.unwrap_or(0) == 0 { (tid, dev) } else { (0, None) };
                if self.made.0 != 0 {
                    self.table.made(k, dev, &kind);
                }
                self.mounted(k, task, &kind, &from, error, dev, &p);
            }
            // a mount of a file system is told by the event for the file system
            What::Mount { from, to, flags } if flags & (BIND | MOVE | REMOUNT) != 0 => {
                // of a single mount (MS_REMOUNT | MS_BIND) the kernel says no more
                if flags & (REMOUNT | BIND) == REMOUNT {
                    self.asked = (tid, at);
                }
                let how = if flags & REMOUNT != 0 { "remount" } else if flags & BIND != 0 { "bind" } else { "move" };
                self.placed(k, task, how, (&from, 0), &to.path(), None, &p);
            }
            What::Attach { from, to, dev, mnt } => {
                // the new file system that this thread has just made, from its root directory on; none that the host has too
                let new = |d: Option<u32>, host: &[Mount]| d.map_or_else(|| from.name == "/" && !host.iter().any(|m| m.dev == dev), |d| d == dev);
                if self.made.0 == tid && new(self.made.1, self.mounts()) {
                    self.made.0 = 0;
                    self.table.mounted(task);
                } else {
                    self.placed(k, task, if mnt != 0 && mnt == task.mnt { "move" } else { "bind" }, (&from.path(), dev), &to.path(), None, &p);
                }
            }
            What::Attributes { path, error } => self.placed(k, task, "remount", ("", 0), &path, error, &p),
            What::Again { kind, from } => {
                // mount(2) has told it itself: this one, and none after it
                let told = self.asked.0 == tid && at.saturating_sub(self.asked.1) <= INNER;
                self.asked.0 = 0;
                if kind == "cgroup" {
                    self.escape(k, "cgroup_mounted", "type=\"cgroup\" way=\"remount\"".into(), &p);
                } else if !told {
                    self.placed(k, task, "remount", (&from, 0), "", None, &p);
                }
            }
            What::Socket { path, by, dev, root } => {
                // The daemon that listens there is one of the container itself. One that has gone into the background after that has another number now; its
                // socket is on a file system that only the container has.
                let own = by != 0 && self.table.task(by).map_or(false, |t| t.of == k) || self.only_there(k, dev);
                match files::socket(&path) {
                    Some(rights) if !own && (!rights || root || p.uid == 0 || can_be_root(tid)) => self.escape(k, if rights { "service_socket" } else { "runtime_socket" }, format!("to={}", text(path.as_bytes())), &p),
                    _ => {}
                }
            }
            What::Memory => self.escape(k, "host_memory", String::new(), &p),
            What::Crypto => self.escape(k, "kernel_crypto", String::new(), &p),
            What::File { did, file, id, outside: true, .. } => {
                let path = self.of_host(k, &file, id, true, did == Did::Read).unwrap_or_else(|| file.path());
                self.escape(k, "host_file", format!("access={} file={}", access(did), text(path.as_bytes())), &p);
            }
            What::File { did, file, to, id, magic, dir, .. } => {
                // Overlayfs puts something of the image into its layer that is changed or deleted there: nobody has renamed a file. One that has the host's files can
                // begin in the same directory, but where it ends is a file of the host then. (A sensor that does not know the file system tells its number.)
                let view = self.table.containers.get(&k).and_then(|c| c.view.as_ref());
                let on_overlay = if magic != 0 { magic == OVERLAY } else { view.map_or(false, |v| v.is_overlay(id.0)) };
                let own = !on_overlay && file.name.starts_with('#') && view.map_or(false, |v| v.works_in(dir, &file));
                if own && self.of_host(k, &to, id, true, false).is_none() {
                    return;
                }
                let Some(kind) = files::kind(did, &file, &to, magic) else { return };
                let path = file.path();
                match kind {
                    Kind::Kernel => return self.escape(k, "kernel_file", format!("file={}", text(path.as_bytes())), &p),
                    Kind::Memory => return self.escape(k, "host_memory", format!("file={}", text(path.as_bytes())), &p),
                    _ => {}
                }
                // the file that has the new name now is the one with this number; of two that changed their names the other one has none here
                let old = to.name.is_empty() || files::by_old(did, &file, &to) && (did == Did::Exchange || self.of_host(k, &file, id, true, false).is_some());
                if let Some(h) = self.of_host(k, if old { &file } else { &to }, id, !matches!(did, Did::Delete | Did::Symlink) && !(old && did == Did::Exchange), did == Did::Read) {
                    return self.escape(k, "host_file", format!("access={} file={}", access(did), text(h.as_bytes())), &p);
                }
                if on_overlay {
                    self.overlay = (tid, [file.clone(), to.clone()], at);
                } else if self.overlay.0 == tid && self.overlay.1.iter().any(|n| in_layer(n, if to.name.is_empty() { &file } else { &to })) && at.saturating_sub(self.overlay.2) < INNER {
                    return;
                }
                if build {
                    return;
                }
                let who = self.who(k);
                let what = match did {
                    Did::Read => "FILE_READ",
                    Did::Write => "FILE_WRITE",
                    Did::Delete => "FILE_DELETE",
                    Did::Rename | Did::Exchange => "FILE_RENAME",
                    Did::Link | Did::Symlink => "FILE_LINK",
                    Did::Cut => "FILE_CUT",
                };
                // what an application does by itself is the same in each container of its kind; who came in from outside is told for each
                let joined = task.joined || task.enters;
                let same = if joined { number((&who.id, p.same())) } else { number((who.work(), &p.exe)) };
                let table = &self.table;
                self.told.once((what, same, file.steady(), to.steady()), || {
                    let to = if to.name.is_empty() { String::new() } else { format!(" to={}", text(to.path().as_bytes())) };
                    by(what, &who, &format!("kind={} file={}{} joined={} program={}", kind.name(), text(path.as_bytes()), to, if joined { "yes" } else { "no" }, origin_in(table, k, &p).name()), &p)
                });
            }
            _ => {}
        }
    }

    /// The path of a file on the host, when it is one of the host's own that a container should not have. It is the same file by its number; one that is
    /// gone, or not there yet (`there` false), or whose number the sensor does not tell, is one of the host when the container has its directory. `reads`: nothing is changed there.
    fn of_host(&mut self, k: Key, file: &Names, (dev, ino): Id, there: bool, reads: bool) -> Option<String> {
        let path = file.path();
        let names = path.trim_start_matches("...");
        self.mounts();
        let host = &self.mounts.1;
        let Some(c) = self.table.containers.get(&k).filter(|_| names.starts_with('/')) else { return None };
        let (view, pod, known, whole) = (c.view.clone(), pod_of(c), there && ino != 0, names == path);
        let all = places(dev, names, host);
        let all: Vec<String> = real(&all).into_iter().map(|p| p.1.clone()).collect();
        let there = |p: &String| {
            let Some((m, at)) = on_its_disk(host, p).filter(|m| m.0.dev == dev) else { return false };
            let file = p.clone();
            let asks = move || if known { std::fs::symlink_metadata(&file).map_or(false, |m| m.ino() == ino) } else { Path::new(&file).parent().map_or(false, |d| d.is_dir()) };
            // the path and the file system say it already
            let is = if LOCAL.contains(&&m.kind[..]) { asks() } else { patient(c.spaces.mnt, PATIENCE, asks).unwrap_or(whole) };
            is && (known || view.iter().flat_map(|v| &v.mounts).any(|m| m.dev == dev && below(&at, &m.root)))
        };
        // the same file at a place where the engine or the kubelet has what it gives to the container
        if all.iter().any(|p| usual(p, pod, reads) && (whole || there(p))) {
            return None;
        }
        // of a longer path only the last names are known
        all.into_iter().chain(ABOVE.iter().map(|a| format!("{}{}", a, names))).filter(|p| !usual(p, pod, reads)).find(there)
    }

    /// Is it a file system of this container that the host does not have, but for the directory of the engine where it was put together?
    fn only_there(&mut self, k: Key, dev: u32) -> bool {
        let root = self.table.root.0;
        let Some((own, view)) = self.table.containers.get(&k).filter(|_| dev != 0 && dev != root).and_then(|c| Some((c.root.0, c.view.clone()?))) else { return false };
        dev == own && view.is_overlay(dev) || view.mounts.iter().any(|m| m.dev == dev) && !self.mounts().iter().any(|m| m.dev == dev)
    }

    fn tell(&mut self, k: Key, what: &str, more: String, p: &Proc) {
        self.tell_as(k, what, &more, &more, p);
    }

    /// `same`: as for escape_as().
    fn tell_as(&mut self, k: Key, what: &str, same: impl Hash, more: &str, p: &Proc) {
        let (who, table) = (self.who(k), &self.table);
        self.told.once((what, &who.id, same, &p.exe), || by(what, &who, &format!("{} program={}", more, origin_in(table, k, p).name()), p));
    }

    /// What is told of a process that `p` took hold of, or whose files it went to. None: it is one of the container itself. The runtime on its way in is none
    /// yet: who gets to its program file can change that of the host (CVE-2019-5736).
    fn outside(&mut self, k: Key, pid: i32, mnt: u32, p: &Proc) -> Option<String> {
        let task = self.table.task(pid);
        let of = task.map(|t| t.of).or_else(|| self.table.of_space(mnt));
        if pid == p.pid || of == Some(k) && !task.map_or(false, |t| t.enters) {
            return None;
        }
        let exe = self.procs.look(pid).exe;
        let whose = of.filter(|o| *o != k).map_or(String::new(), |o| format!(" to={}", text(self.who(o).id.as_bytes())));
        Some(format!("target={} target_exe={}{}", pid, text(&exe), whose))
    }

    /// A process of a container is made with new namespaces, or in another control group: clone(2), clone3(2).
    fn made_with(&mut self, k: Key, new: i32, maker: i32, flags: u64, group: u64, at: u64) {
        let p = self.procs.at(maker, at);
        let spaces: Vec<&str> = NEW_SPACES.iter().filter(|s| flags & s.0 != 0).map(|s| s.1).collect();
        if !spaces.is_empty() {
            self.tell(k, "NAMESPACE", format!("spaces={}", join(spaces)), &p);
        }
        if flags & INTO_CGROUP != 0 {
            let path = small(&format!("/proc/{}/cgroup", new)).and_then(|c| String::from_utf8_lossy(&c).lines().find_map(|l| l.strip_prefix("0::").map(String::from)));
            // it may be gone already
            if path.as_ref().map_or_else(|| self.table.elsewhere(k, group), |p| !self.table.within(k, p)) {
                let path = path.or_else(|| self.table.path_of(group));
                self.escape(k, "left_cgroup", path.map_or(String::new(), |p| format!("to={}", text(p.as_bytes()))), &p);
            }
        }
    }

    /// Something is put into a place in a container, or is there with other rights than before. `from`: its name, and the file system that has it: the root
    /// directory of each one is "/".
    #[allow(clippy::too_many_arguments)]
    fn placed(&mut self, k: Key, task: Task, how: &str, (from, dev): (&str, u32), to: &str, error: Option<i32>, p: &Proc) {
        if error.unwrap_or(0) == 0 {
            self.table.mounted(task);
        }
        let came = result(error);
        let fields: String = [("source", from), ("to", to)].iter().filter(|x| !x.1.is_empty()).map(|x| format!(" {}={}", x.0, text(x.1.as_bytes()))).collect();
        // the service manager of a whole system in a container mounts the same thing at many places
        self.tell_as(k, "MOUNT", (how, dev, if from.is_empty() { to } else { from }, &came), &format!("type={}{}{}", how, fields, came), p);
    }

    /// `root`: the root directory that it has now. That of the host can be seen in many mount namespaces: each service with mounts of its own has one, and
    /// who is in there has all files of the host. A snap has another root directory, but a program of the host is in there.
    #[allow(clippy::too_many_arguments)]
    fn spaces(&mut self, k: Key, from: Spaces, to: Spaces, root: Id, tid: i32, task: Task, p: &Proc) {
        let kept = from.shared(&to);
        let changed: Vec<&str> = ["mnt", "pid", "net", "ipc", "uts", "cgroup"].into_iter().filter(|s| !kept.contains(s)).collect();
        let mut host: Vec<&str> = to.shared(&self.host).into_iter().filter(|s| changed.contains(s)).collect();
        if changed.contains(&"mnt") && !host.contains(&"mnt") {
            // one that had it before has it in a new namespace too
            let files = root == self.table.root && !self.table.home(k) && !task.out;
            if files || self.table.side(to.mnt) {
                host.insert(0, "mnt");
            }
        }
        if !host.is_empty() {
            if host[0] == "mnt" {
                self.table.got_out(tid);
            }
            return self.escape(k, "host_namespace", format!("spaces={}", join(host)), p);
        }
        match self.table.of_space(to.mnt).filter(|o| *o != k && changed.contains(&"mnt")).or_else(|| self.table.sharing(&to, &changed, k)) {
            Some(o) => {
                let id = self.who(o).id;
                self.escape(k, "other_container", format!("spaces={} to={}", join(&changed), text(id.as_bytes())), p);
            }
            None if changed.is_empty() => {}
            None => self.tell(k, "NAMESPACE", format!("spaces={}", join(changed)), p),
        }
    }

    /// A new file system in a container. `dev`: its number, when it is known.
    #[allow(clippy::too_many_arguments)]
    fn mounted(&mut self, k: Key, task: Task, kind: &str, from: &str, error: Option<i32>, dev: Option<u32>, p: &Proc) {
        if error.unwrap_or(0) == 0 {
            self.table.mounted(task);
        }
        let more = format!("type={} source={}{}", text(kind.as_bytes()), text(from.as_bytes()), result(error));
        if kind == "cgroup" {
            return self.escape(k, "cgroup_mounted", more, p);
        }
        if KERNEL_FS.contains(&kind) {
            return self.escape(k, "kernel_fs_mounted", more, p);
        }
        // one that needs a device, which the first column of /proc/filesystems does not call "nodev" (proc_filesystems(5))
        if read_text("/proc/filesystems").map_or(false, |f| f.lines().any(|l| l.trim_start() == kind && !l.starts_with("nodev"))) {
            // which device it is, its number says and not its name
            let dev = dev.or_else(|| Some(p.pid).filter(|_| error.unwrap_or(0) == 0).and_then(|pid| image::mounted_from(pid, kind, from)));
            if dev.map_or(true, of_host) {
                return self.escape(k, "disk_mounted", format!("{}{}", more, dev.map_or(String::new(), |d| format!(" device={}", text(device(d, true).as_bytes())))), p);
            }
        }
        self.tell(k, "MOUNT", more, p);
    }

    /// Once in a while.
    pub(crate) fn tidy(&mut self) {
        let (at, clock) = (starts::now(), nanos(now_s()));
        let found = self.table.tidy(at, clock);
        self.runs_already(&found, at, clock, "running");
        self.table.ended(false).iter().for_each(|c| stopped(c, starts::now()));
    }

    /// Before the processes of a batch are asked for: none of them is known for sure.
    pub(crate) fn lost(&mut self) {
        self.procs.did(Life::Lost);
    }
}

/// Whose directory of the kubelet a container has as its own: that of its pod, by its control group or by what the engine of the cluster has noted. Of a group of pods that does not say of
/// which, and has no such note, that of any.
fn pod_of(c: &Container) -> &str {
    let noted = c.about.as_ref().map_or("", |a| &a.uid);
    match (&c.uid[..], noted) {
        ("", "") if c.path.contains("kubepods") => ANY,
        ("", noted) => noted,
        (uid, _) => uid,
    }
}

fn stopped(c: &Container, at: u64) {
    let ran = at.saturating_sub(c.started.map_or(at, |s| s.0)) / 1_000_000_000;
    report(&format!("STOP {} seconds={}", Who::of(c).fields(), ran));
}

/// Is `below` the file `on` of an overlay, in the layer of that? The directories are the same, up to the top of the overlay: there the layer has others.
fn in_layer(on: &Names, below: &Names) -> bool {
    on.name == below.name && (on.up == "/" || on.up == below.up && (on.up2 == "/" || on.up2 == below.up2))
}

/// What came of it, when the kernel tells: an attempt that failed is told too, and says so.
fn result(error: Option<i32>) -> String {
    match error {
        None => String::new(),
        Some(0) => " result=done".into(),
        Some(libc::EPERM | libc::EACCES) => " result=denied".into(),
        Some(e) => format!(" result=error{}", e),
    }
}

fn access(d: Did) -> &'static str {
    match d {
        Did::Read => "read",
        Did::Write => "write",
        Did::Delete => "delete",
        Did::Rename | Did::Exchange => "rename",
        Did::Link | Did::Symlink => "link",
        Did::Cut => "cut",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_things() {
        // this process: some moments ago
        let ago = nanos(now_s()) - began(std::process::id() as i32).unwrap();
        assert!(began(1).unwrap() > nanos(1.6e9) && (-20_000_000..600_000_000_000).contains(&ago), "{}", ago);
        assert_eq!(join(["a", "b"]), "a,b");
        assert!(bits(1, "CapBnd:") != 0);
    }

    use std::ffi::CString;
    use crate::image::mount;
    use crate::output::SENT;
    use auditd_modular::container::About;
    use auditd_modular::process::kernel_id;
    use auditd_modular::starts::Then;

    /// The root directory of the host is (1, 2) here (Table::empty())
    const HOST: Spaces = Spaces { mnt: 1, pid: 2, net: 3, ipc: 4, uts: 5, cgroup: 6 };
    /// Numbers that no process of this machine has
    const P: i32 = 0x3fff_0000;

    /// What containers do, as the kernel would tell it.
    struct Try {
        w: Watch,
        at: u64,
        /// who starts the next programs
        uid: u32,
        /// the time of the day
        time: f64,
        _checks: std::sync::mpsc::Receiver<Check>,
    }

    fn is(group: u64, mnt: u32) -> Is {
        Is { group, spaces: Spaces { mnt, pid: 9, net: 13, ipc: 14, uts: 15, cgroup: 16 }, magic: OVERLAY, bound: 0xa804_25fb, seccomp: 2, root: (50, 1), ..Is::default() }
    }

    fn on_host() -> Is {
        Is { group: 10, spaces: HOST, magic: 0xef53, root: (1, 2), by_kernel: true, ..Is::default() }
    }

    impl Try {
        /// ... from now on, for processes that there are
        fn now() -> Try {
            Try { time: now_s(), at: starts::now(), ..Try::new() }
        }

        fn new() -> Try {
            let (tx, rx) = std::sync::mpsc::sync_channel(1024);
            let mut w = Watch::new(HOST, tx);
            w.table = Table::empty(HOST);
            Try { w, at: 0, uid: 0, time: 1.0, _checks: rx }
        }

        /// ... with one container, whose first process is P.
        fn one() -> Try {
            let mut t = Try::new();
            t.container(11, "a", P, 70);
            t.told();
            t
        }

        /// What is told of it: without the fields of the container and the process.
        fn does(&mut self, tid: i32, what: What) -> Vec<String> {
            self.at += 10;
            self.w.event(Event { at: self.at, tid, what }, self.time);
            self.told()
        }

        fn told(&self) -> Vec<String> {
            let all = SENT.with_borrow_mut(|s| {
                s.0.clear();
                std::mem::take(&mut s.1)
            });
            all.iter().map(|l| {
                let (what, rest) = l.split_once(' ').unwrap();
                let rest = rest.split_once(" engine=").map_or(rest, |x| x.1.split_once(' ').map_or("", |y| y.1));
                format!("{} {}", what, rest.split(" pid=").next().unwrap().split(" program=").next().unwrap())
            }).collect()
        }

        fn runs(&mut self, pid: i32, ppid: i32, path: &str, args: &str, dev: u32, is: Is) -> Vec<String> {
            let name = path.rsplit('/').next().unwrap().as_bytes().to_vec();
            let then = Then { ppid, uid: self.uid, auid: u32::MAX, ses: u32::MAX, comm: name.clone(), file: (dev, if dev == 0 { 0 } else { 7 }), root: is.root, cwd: is.root, from: 4096, args: args.replace(' ', "\0").into_bytes(), cut: false, name, dir: Vec::new() };
            let b = Began { at: self.at + 10, pid, path: path.into(), then: Some(then) };
            self.does(pid, What::Ran(Box::new((b, is))))
        }

        /// A process of the host does: where the program came from, as it is told.
        fn on_host(&mut self, path: &str, is: Is) -> String {
            self.at += 10;
            let (at, pid) = (self.at, P + 500 + self.at as i32 / 10);
            let what = What::Ran(Box::new((Began { at, pid, path: path.into(), then: Some(Then { ppid: 1, uid: 0, auid: u32::MAX, ses: u32::MAX, comm: b"x".to_vec(), file: (50, 7), root: is.root, cwd: is.root, from: 4096, args: b"x".to_vec(), cut: false, name: b"x".to_vec(), dir: Vec::new() }) }, is)));
            self.w.event(Event { at, tid: pid, what }, self.time);
            let all = SENT.with_borrow_mut(|s| {
                s.0.clear();
                std::mem::take(&mut s.1)
            });
            all.iter().map(|l| l.split("program=").nth(1).unwrap().split(' ').next().unwrap().to_string()).collect()
        }

        fn container(&mut self, group: u64, c: &str, pid: i32, mnt: u32) {
            self.does(1, What::Group { id: group, path: format!("/system.slice/docker-{}.scope", c.repeat(64)), made: true, one: true });
            self.does(pid - 1, What::Born { new: pid, maker: pid - 1, flags: 0, group, mnt });
            self.runs(pid, pid - 1, "/usr/bin/app", "app", 50, Is { init: true, ..is(group, mnt) });
        }

        fn child(&mut self, new: i32, maker: i32, mnt: u32) -> Vec<String> {
            self.does(maker, What::Born { new, maker, flags: 0, group: 11, mnt })
        }

        /// The container's mounts, as the watcher has read them.
        fn sees(&mut self, l: &[&str]) {
            let k = self.w.table.of_space(70).unwrap();
            self.w.table.containers.get_mut(&k).unwrap().view = Some(Arc::new(View::from(l.iter().map(|l| mount(l).unwrap()).collect())));
        }
    }

    fn none() -> Vec<String> {
        Vec::new()
    }

    fn names(path: &str) -> Names {
        let mut p = path.rsplit('/').map(String::from).chain(std::iter::repeat("/".into()));
        Names { name: p.next().unwrap(), up: p.next().unwrap(), up2: p.next().unwrap() }
    }

    fn file(did: Did, a: &str, b: &str) -> What {
        What::File { did, file: names(a), to: if b.is_empty() { Names::default() } else { names(b) }, id: (50, 100), magic: OVERLAY, dir: 0, outside: false }
    }

    /// The number of the file system that this directory lies on, as the list of the mounts has it. The files of some tests lie in the layers only: there it is that of the overlay, too.
    fn on(dir: &str) -> String {
        let dev = auditd_modular::process::kernel_dev(std::os::unix::fs::MetadataExt::dev(&std::fs::metadata(dir).unwrap()));
        format!("{}:{}", dev >> 20, dev & 0xfffff)
    }

    const UPPER: &str = "/var/lib/docker/overlay2/x/diff";

    fn overlay() -> String {
        format!("36 35 0:50 / / rw - overlay overlay rw,lowerdir=/l,upperdir={},workdir=/w", UPPER)
    }

    /// What a process does is told with what the kernel said of its program, also when nobody is left to look with: of `docker run --rm` all is gone by then.
    #[test]
    fn the_program_of_who_is_gone() {
        let mut t = Try::one();
        t.sees(&[&overlay()]);
        let from = |t: &Try, pid: i32| {
            let k = t.w.table.task(pid).unwrap().of;
            origin_in(&t.w.table, k, &Proc { exe: b"/bin/head".to_vec(), ..auditd_modular::procs::nobody(pid) })
        };
        let of = |upper: bool, magic: u64, changed: i64| Is { known: true, upper, magic, changed, ..is(11, 70) };
        t.child(P + 1, P, 70);
        t.runs(P + 1, P, "/bin/head", "head", 50, of(false, OVERLAY, 0));
        // what it makes runs the same program, until it starts another one: one that was written, one from a file system in memory
        t.child(P + 2, P + 1, 70);
        assert_eq!((from(&t, P + 1), from(&t, P + 2)), (From::Image, From::Image));
        t.runs(P + 2, P + 1, "/bin/head", "head", 50, of(true, OVERLAY, 2_000_000_000));
        assert_eq!((from(&t, P + 1), from(&t, P + 2)), (From::Image, From::Written));
        t.runs(P + 2, P + 1, "/bin/head", "head", 51, of(false, TMPFS, 2_000_000_000));
        assert_eq!(from(&t, P + 2), From::Memory);
        // nobody saw it start
        t.w.table.has(P + 2, Ran::default());
        assert_eq!(from(&t, P + 2), From::Unknown);
    }

    #[test]
    fn a_flood_hides_nothing_of_another_kind() {
        let mut t = Try::one();
        // each of the first ones would be told; the seconds of the shares are those of now
        for n in 0..200 {
            t.w.event(Event { at: 100 + n, tid: P, what: file(Did::Write, &format!("etc/cron.d/x{}", n), "") }, 1.0);
            t.w.event(Event { at: 100 + n, tid: P, what: What::Mount { from: format!("/x{}", n), to: names("mnt"), flags: BIND } }, 1.0);
        }
        t.w.event(Event { at: 400, tid: P, what: What::Root { pivot: false } }, 1.0);
        let l = t.told();
        let n = |s: &str| l.iter().filter(|x| x.starts_with(s)).count();
        assert!((1..200).contains(&n("FILE_WRITE")) && (1..200).contains(&n("MOUNT")) && n("ESCAPE sign=host_root") == 1, "{:?}", l);
        // What had no room is told when it comes again, and what was told is not. A second can end in the middle: then the last ones had room
        let left = (0..200).map(|n| format!("etc/cron.d/x{}", n)).find(|f| !l.iter().any(|x| x.starts_with("FILE_WRITE") && x.contains(&format!("/{}\"", f)))).unwrap();
        assert_eq!((t.does(P, file(Did::Write, &left, "")).len(), t.does(P, file(Did::Write, &left, "")).len(), t.does(P, What::Root { pivot: false })), (1, 0, none()), "{}", left);
    }

    /// `service dbus start` in a container: who listens makes the daemon and ends, and the socket has his number (SO_PEERCRED, unix(7)).
    #[test]
    fn a_daemon_that_goes_into_the_background() {
        let mut t = Try::one();
        let host = ["30 1 8:2 / / rw - ext4 /dev/sda2 rw", "31 30 0:50 / /var/lib/docker/overlay2/x/merged rw - overlay overlay rw", "32 30 0:24 / /run rw - tmpfs tmpfs rw", "33 30 0:1 / /x rw - tmpfs tmpfs rw"];
        t.w.mounts = (Instant::now(), host.iter().map(|l| mount(l).unwrap()).collect());
        t.sees(&[&overlay(), "37 36 0:61 / /run/lock rw - tmpfs tmpfs rw", "38 36 0:24 /dbus /run/dbus rw - tmpfs tmpfs rw", "39 36 0:1 / /x rw - tmpfs tmpfs rw"]);
        t.child(P + 1, P, 70);
        t.child(P + 2, P + 1, 70);
        t.does(P + 1, What::Gone { tid: P + 1 });
        let mut to = |name: &str, dev| t.does(P, What::Socket { path: format!("/run/{}/{}", dev, name), by: P + 1, dev, root: true }).len();
        // in the layer of the container, and on a file system that only it has
        assert_eq!(["docker.sock", "system_bus_socket"].map(|n| [50, 61].map(|dev| to(n, dev))), [[0; 2]; 2]);
        // on one of the host; on the root of the host, on one that nobody has, and where it is not known
        assert_eq!([24, 1, 77, 0].map(|dev| to("docker.sock", dev)), [1; 4]);
    }

    #[test]
    fn a_container_and_its_number_used_again() {
        let mut t = Try::one();
        t.container(12, "b", P + 100, 71);
        t.told();
        // in b a program with mounts of its own (unshare -m, bwrap), which ends
        let own = Spaces { mnt: 90, ..is(12, 71).spaces };
        t.does(P + 100, What::Born { new: P + 110, maker: P + 100, flags: 0, group: 12, mnt: 71 });
        assert_eq!(t.does(P + 110, What::Spaces { from: Box::new(is(12, 71).spaces), to: Box::new(own), root: (50, 1) }), ["NAMESPACE spaces=mnt"]);
        assert_eq!(t.runs(P + 110, P + 100, "/usr/bin/job", "job", 50, is(12, 90)), none());
        t.does(P + 110, What::Gone { tid: P + 110 });
        // the first one does the same, and the kernel gives it the number that is free again
        assert_eq!(t.does(P, What::Spaces { from: Box::new(is(11, 70).spaces), to: Box::new(Spaces { mnt: 90, ..is(11, 70).spaces }), root: (50, 1) }), ["NAMESPACE spaces=mnt"]);
        // while it is in there, whoever enters it from the other one is in another container
        assert_eq!(t.does(P + 100, What::Spaces { from: Box::new(is(12, 71).spaces), to: Box::new(Spaces { mnt: 90, ..is(12, 71).spaces }), root: (50, 1) }).len(), 1);
    }

    #[test]
    fn sockets_of_engines() {
        let mut t = Try::one();
        t.child(P + 1, P, 70);
        let to = |path: &str, by: i32| What::Socket { path: path.into(), by, dev: 0, root: false };
        // kind, k3d, docker:dind: the engine that listens is one of the container itself
        assert_eq!(t.does(P, to("/run/containerd/containerd.sock", P + 1)), none());
        assert_eq!(t.does(P, to("/run/containerd/containerd.sock", 4711)), ["ESCAPE sign=runtime_socket to=\"/run/containerd/containerd.sock\""]);
        assert_eq!(t.does(P, to("/var/run/docker.sock", 0)).len(), 1);
        assert_eq!(t.does(P, to("/run/dbus/system_bus_socket", 1)), ["ESCAPE sign=service_socket to=\"/run/dbus/system_bus_socket\""]);
        assert_eq!(t.does(P, to("/run/systemd/private", P + 1)), none());
        assert_eq!(t.does(P, to("/run/mysqld/mysqld.sock", 1)), none());
        // the service asks for the effective user, whatever the others are: here the program was started by another one
        let bus = |root| What::Socket { path: "/run/dbus/system_bus_socket".into(), by: 1, dev: 0, root };
        let mut as_user = |n: i32, what| {
            t.child(P + n, P, 70);
            t.uid = 1000;
            t.runs(P + n, P, "/usr/bin/x", "x", 50, is(11, 70));
            t.does(P + n, what)
        };
        assert_eq!((as_user(4, bus(false)), as_user(5, bus(true)).len(), as_user(6, to("/run/docker.sock", 1)).len()), (none(), 1, 1));
        // this thread is asked for as it is now
        let me = unsafe { libc::gettid() };
        let ids = std::thread::spawn(|| {
            let (tid, set) = (unsafe { libc::gettid() }, |r: i32, e: i32, s: i32| unsafe { libc::syscall(libc::SYS_setresuid, r, e, s) } == 0);
            [can_be_root(tid), set(1000, 0, 0) && can_be_root(tid), set(1000, 1000, 0) && can_be_root(tid), set(1000, 1000, 1000) && can_be_root(tid)]
        }).join().unwrap();
        assert!(!can_be_root(me) || ids == [true, true, true, false], "{:?}", ids);
    }

    #[test]
    fn into_a_service_of_the_host() {
        let mut t = Try::one();
        // nsenter -t PID -m, PID: a service with PrivateTmp=yes or ProtectSystem=yes. It has mounts of its own, and the root directory of the host
        let to = Spaces { mnt: 333, ..is(11, 70).spaces };
        assert_eq!(t.does(P, What::Spaces { from: Box::new(is(11, 70).spaces), to: Box::new(to), root: (1, 2) }), ["ESCAPE sign=host_namespace spaces=mnt"]);
        // ... and the shell of the host there is no second one
        let shell = Is { magic: 0xef53, root: (1, 2), changed: 5, spaces: to, ..is(11, 333) };
        assert_eq!(t.runs(P, P - 1, "/bin/bash", "bash", 8 << 20 | 2, shell), none());
        // the same by a way that nobody has seen
        let mut t = Try::one();
        t.child(P + 1, P, 70);
        assert_eq!(t.runs(P + 1, P, "/bin/bash", "bash", 8 << 20 | 2, shell), ["ESCAPE sign=host_root"]);
        t.child(P + 2, P + 1, 333);
        assert_eq!(t.runs(P + 2, P + 1, "/bin/ls", "ls", 8 << 20 | 2, shell), none());
        // a container that has the root directory of the host from the start says so at its start
        let mut t = Try::new();
        t.does(1, What::Group { id: 11, path: format!("/system.slice/docker-{}.scope", "a".repeat(64)), made: true, one: true });
        t.does(P - 1, What::Born { new: P, maker: P - 1, flags: 0, group: 11, mnt: 70 });
        let l = t.runs(P, P - 1, "/bin/bash", "bash", 8 << 20 | 2, Is { init: true, root: (1, 2), ..is(11, 70) });
        assert!(l.len() == 1 && l[0].starts_with("START "), "{:?}", l);
        t.child(P + 1, P, 70);
        assert_eq!(t.runs(P + 1, P, "/bin/ls", "ls", 8 << 20 | 2, Is { root: (1, 2), ..is(11, 70) }), none());
    }

    #[test]
    fn after_a_loss() {
        let mut t = Try::one();
        t.w.table.looked_now();
        // among what was lost is the birth of P + 5, and its maker ends: it is too early to look at everything again
        t.w.lost();
        t.does(P, What::Gone { tid: P });
        t.w.look_again();
        assert_eq!((t.told(), t.w.is_due(), t.w.running()), (none(), true, 1));
        let l = t.runs(P + 5, 1, "/bin/sh", "sh", 50, is(11, 70));
        assert!(l.len() == 1 && l[0].starts_with("JOIN way=engine"), "it is still the same container: {:?}", l);
        assert_eq!(t.does(P + 5, What::Root { pivot: false }), ["ESCAPE sign=host_root"]);
        // a process that nobody knows is looked for by itself: this one, in mounts that are not those of HOST
        let me = std::process::id() as i32;
        let l = t.does(me, What::Disk { rdev: 8 << 20, block: true, write: true, error: Some(0) });
        assert!(l.len() == 1 && l[0].starts_with("ESCAPE sign=disk device="), "{:?}", l);
        t.w.due = false;
        assert_eq!(t.does(1, What::Root { pivot: false }), none());
    }

    #[test]
    fn what_the_kernel_starts_for_a_container() {
        let mut t = Try::one();
        t.sees(&[&overlay()]);
        // release_agent=UPPER/cmd: a child of a thread of the kernel, in the host's own namespaces and control group
        let cmd = format!("{}/cmd", UPPER);
        let told = [format!("ESCAPE sign=runs_on_host file=\"{}\" by=\"kernel\"", cmd)];
        assert_eq!(t.runs(P + 500, 2, &cmd, &format!("{} /x", cmd), 8 << 20 | 2, on_host()), told);
        // the same as a script "#!/bin/sh": the kernel runs the interpreter
        assert_eq!(t.runs(P + 600, 2, "/bin/sh", &format!("/bin/sh {} /x", cmd), 8 << 20 | 2, Is { called: crate::kernel::words(cmd.as_bytes()), ..on_host() }), told);
        assert_eq!(t.runs(P + 700, 2, "/sbin/modprobe", "modprobe x", 8 << 20 | 2, on_host()), none());
        // core_pattern=|/bin/sh /proc/%P/root/x: the program is the host's own, and what it runs is the container's
        for (n, (args, file)) in [(format!("/proc/{}/root/x", P), format!("/proc/{}/root/x", P)), (format!("-c exec=/{}/x", UPPER), format!("{}/x", UPPER))].into_iter().enumerate() {
            let line = format!("/bin/sh {}", args);
            assert_eq!(t.runs(P + 800 + n as i32, 2, "/bin/sh", &line, 8 << 20 | 2, on_host()), [format!("ESCAPE sign=runs_on_host file=\"{}\" by=\"kernel\"", file)]);
            // somebody on the host looks at a file of a container
            assert_eq!(t.runs(P + 900 + n as i32, 1, "/bin/sh", &line, 8 << 20 | 2, Is { by_kernel: false, ..on_host() }), none());
        }
        // dockerd unpacks an archive in a mount namespace of its own whose root directory is that of the container, with a program that it finds there
        // (CVE-2026-41567, https://github.com/moby/moby/security/advisories/GHSA-x86f-5xw2-fm2r)
        let unpacks = Is { spaces: Spaces { mnt: 77, ..HOST }, root: (50, 5), by_kernel: false, ..on_host() };
        assert_eq!((t.runs(P + 940, 1, "/usr/bin/xz", "xz -d -c -q", 50, unpacks), t.runs(P + 941, 1, "/usr/bin/xz", "xz -d -c -q", 8 << 20 | 2, unpacks)), (vec!["ESCAPE sign=runs_on_host file=\"/usr/bin/xz\"".to_string()], none()));
        // a program of the image, by the name that the container reads in its own list of mounts (lowerdir=)
        assert_eq!(t.runs(P + 950, 2, "/l/usr/bin/python3", "/l/usr/bin/python3 /x", 8 << 20 | 2, on_host()), ["ESCAPE sign=runs_on_host file=\"/l/usr/bin/python3\" by=\"kernel\""]);
    }

    /// The kernel gives the number of an overlay to the next one when it is gone. runc(8) makes one for its own program each time it runs.
    #[test]
    fn the_number_of_an_overlay_that_is_gone() {
        let run = |t: &mut Try, n: i32| t.runs(P + 500 + n, 1, "/proc/self/fd/6", &format!("runc {}", n), 50, Is { by_kernel: false, ..on_host() });
        let told = ["ESCAPE sign=runs_on_host file=\"/proc/self/fd/6\""];
        let system = |error, dev| What::System { kind: "overlay".into(), from: "x".into(), error, dev };
        let mut t = Try::one();
        t.sees(&[&overlay()]);
        assert_eq!(run(&mut t, 0), told);
        // one that was not made, one with another number, and that of the container itself, which was made before it started
        for s in [system(Some(1), None), system(Some(0), Some(51))] {
            t.does(1, s);
        }
        t.w.table.numbered(50, 1);
        assert_eq!(run(&mut t, 1), told);
        t.does(1, system(Some(0), Some(50)));
        assert_eq!(run(&mut t, 2), none());
        // what lies in its layers is still its own
        assert_eq!(t.runs(P + 510, 2, &format!("{}/cmd", UPPER), "x", 8 << 20 | 2, on_host()).len(), 1);

        // The sensor does not tell of new file systems: the container has nobody any more; somebody is there; the host has it mounted
        let me = std::process::id() as i32;
        for (first, mnt, l) in [(P, 70, 0), (P, mnt_of(me), 0), (me, mnt_of(me), 1), (me, 70, 0)] {
            let mut t = Try::new();
            t.container(11, "a", first, mnt);
            t.told();
            let k = t.w.table.of_space(mnt).unwrap();
            let view = View::from(vec![mount(&overlay()).unwrap()]);
            t.w.table.containers.get_mut(&k).unwrap().view = Some(Arc::new(view));
            t.w.table.numbers = false;
            // the list of the host is read again when the number could be that of a container, and only then
            t.w.mounts = (Instant::now(), Vec::new());
            assert_eq!((t.w.table.doubts(50), t.w.table.doubts(51), t.w.table.doubts(0)), (true, false, false));
            t.runs(P + 520, 1, "/usr/bin/x", "x", 51, Is { by_kernel: false, ..on_host() });
            assert!(t.w.mounts.1.is_empty());
            assert_eq!((run(&mut t, 0).len(), t.w.mounts.1.is_empty()), (l, false), "{} {}", first, mnt);
            let on = |text: &str| t.w.table.holding(50, "/proc/self/fd/6", &[mount(text).unwrap()], false).is_some();
            let host = overlay().replacen(" / / ", " / /run/x/merged ", 1);
            assert_eq!([host.clone(), host.replacen("0:50", "0:51", 1), host.replacen("upperdir=", "upperdir=/other", 1), host.replacen("overlay", "tmpfs", 1)].map(|m| on(&m)), [true, l == 1, l == 1, l == 1], "{}", host);
            // from the first one that is told on nothing else is asked
            t.does(1, system(Some(0), Some(51)));
            assert_eq!((t.w.table.doubts(50), run(&mut t, 3).len()), (false, 1));
        }
    }

    /// What the kernel hands over to a program that asks for it (fanotify(7)), and what it types for it (TIOCSTI).
    #[test]
    fn handed_over_and_typed() {
        let mut t = Try::one();
        let notify = |group, path: &str, error| What::Notify { group, path: path.into(), error };
        assert_eq!(t.does(P, notify(3, "/host", Some(0))), ["ESCAPE sign=fanotify file=\"/host\" result=done"]);
        assert_eq!((t.does(P, notify(3, "/host", Some(1))), t.does(P, notify(-1, "", None))), (vec!["ESCAPE sign=fanotify file=\"/host\" result=denied".to_string()], vec!["ESCAPE sign=fanotify".to_string()]));
        // a group that is told of files by their numbers, which any user can have (fanotify_init(2), FAN_REPORT_FID); one that gets them open is for root
        let me = std::process::id() as i32;
        let [told, open] = [0x200, 0].map(|flags| unsafe { libc::fanotify_init(flags, 0) });
        assert!((told < 0 || only_told(me, told)) && (open < 0 || !only_told(me, open)) && !only_told(me, 9999));
        // its number is that of a group which only gets names, says /proc now: whose that was when the mark was made, nobody knows if the container has another
        if told >= 0 {
            let mut other = Try::one();
            other.child(me, P, 70);
            let mut mark = |made: Option<i32>| {
                if let Some(error) = made {
                    other.does(P, What::Listens { error: Some(error) });
                }
                other.does(me, notify(told, "/host", Some(0))).len()
            };
            assert_eq!((mark(None), mark(Some(1)), mark(Some(0))), (0, 0, 1));
        }
        [told, open].into_iter().filter(|f| *f >= 0).for_each(|f| _ = unsafe { libc::close(f) });
        // its own terminal, one of the host, and a console
        let typed = |name: &str, pts| What::Typed { name: name.into(), pts };
        t.w.mounts.1 = vec![mount("9 8 0:26 / /dev/pts rw - devpts devpts rw").unwrap(), mount("9 8 0:27 / /dev/shm rw - tmpfs tmpfs rw").unwrap()];
        assert_eq!((t.does(P, typed("pts0", Some(77))), t.does(P, typed("pts0", Some(27)))), (none(), none()));
        assert_eq!((t.does(P, typed("pts0", Some(26))), t.does(P, typed("tty1", None))), (vec!["ESCAPE sign=host_terminal device=\"pts0\"".to_string()], vec!["ESCAPE sign=host_terminal device=\"tty1\"".to_string()]));
        assert_eq!(t.does(P, What::Way { of: 4711 << 10, name: "environ".into(), error: None }), [format!("ESCAPE sign=process_outside way=\"environ\" target={} target_exe=\"\"", 4711 << 10)]);
    }

    /// criu(8): this process stands for the first one of a container that it has made.
    #[test]
    fn restored() {
        let mut t = Try::new();
        let me = std::process::id() as i32;
        let path = format!("/system.slice/docker-{}.scope", "a".repeat(64));
        t.does(1, What::Group { id: 11, path: path.clone(), made: true, one: true });
        // the runtime puts it into the group, and it makes the others there
        t.does(1, What::Moved { pid: P, id: 11, path, one: true });
        t.does(P, What::Born { new: me, maker: P, flags: 0x2002_0000, group: 11, mnt: mnt_of(me) });
        t.w.resumed();
        assert_eq!((t.told(), t.w.table.arrived_now(), t.w.running()), (none(), 1, 0));
        t.w.resumed();
        let l = t.told();
        assert!(l.len() == 1 && l[0].starts_with("START kind=restored ") && l[0].contains(" seccomp="), "{:?}", l);
        t.w.told_at = None;
        t.w.resumed();
        assert_eq!(t.told(), none());
        assert_eq!((t.w.running(), t.does(me, What::Handle { error: Some(0) })), (1, vec!["ESCAPE sign=file_handle result=done".to_string()]));
        // one whose first program Tetragon has lost is found in the same way, and then that is counted
        assert_eq!((t.does(me, What::Untold), t.w.untold()), (none(), 1));
        // what it starts from now on is the container's
        t.does(me, What::Born { new: P + 1, maker: me, flags: 0, group: 11, mnt: mnt_of(me) });
        assert_eq!(t.runs(P + 1, me, "/bin/sh", "sh", 50, is(11, mnt_of(me))), none());
        assert_eq!(t.does(P + 1, What::Handle { error: Some(0) }).len(), 1);
    }

    /// Those that run when the watcher is started: each is told once, some in each second, and not before those that start now.
    #[test]
    fn ran_already() {
        let mut t = Try::new();
        let me = std::process::id() as i32;
        let clock = nanos(now_s());
        let mut found = Vec::new();
        for i in 0..FEW as u64 + 3 {
            t.does(1, What::Group { id: 100 + i, path: format!("/docker/{:064x}", i), made: true, one: true });
            found.push((i as Key + 1, me));
        }
        for (k, pid) in &found {
            t.w.table.begins(*k, 0, clock, *pid, is(100, 70).spaces, u64::MAX, (5, 2));
        }
        t.w.runs_already(&found, starts::now(), clock, "running");
        // it ran for a second or two before, and of one the first program is still to come; one is gone when it is told
        t.w.table.containers.get_mut(&1).unwrap().waits = true;
        t.does(1, What::Group { id: 101, path: format!("/docker/{:064x}", 1), made: false, one: true });
        t.w.resumed();
        let l = t.told();
        assert!(l.len() == FEW - 2 && l.iter().all(|l| l.starts_with("START kind=running seconds=") && l.contains("privileged")), "{:?}", l);
        t.w.resumed();
        assert_eq!((t.told(), t.w.found.len()), (none(), 4));
        t.w.told_at = None;
        t.w.resumed();
        assert_eq!((t.told().len(), t.w.found.len()), (3, 1));
        // no program came: it was none that waits. One that comes after all is told as the first one
        t.w.found[0].4 = Instant::now().checked_sub(WAITS).unwrap();
        t.w.told_at = None;
        t.w.resumed();
        assert_eq!((t.told().len(), t.w.found.len()), (1, 0));
        t.w.runs_already(&[(1, me)], starts::now(), clock, "running");
        let l = t.runs(me, 1, "/usr/bin/app", "app", 50, Is { init: true, ..is(100, 70) });
        assert!(l.len() == 1 && l[0].starts_with("START ") && t.w.found.is_empty(), "{:?}", l);
        // one that is gone from the table before it is told
        t.w.runs_already(&[(9999, P)], starts::now(), clock, "running");
        assert!(t.w.found.is_empty());
        // what was heard before everything was looked at is in there
        t.w.from = t.at + 1000;
        assert_eq!((t.does(P, What::Group { id: 500, path: format!("/docker/{}", "f".repeat(64)), made: true, one: true }), t.w.table.containers.len()), (none(), FEW + 2));
        t.at += 1000;
        t.does(P, What::Group { id: 500, path: format!("/docker/{}", "f".repeat(64)), made: true, one: true });
        assert_eq!(t.w.table.containers.len(), FEW + 3);
    }

    /// What the runtime starts in a container before the first program of that ("hooks") can take its time.
    #[test]
    fn a_hook_is_not_the_container() {
        use std::os::unix::process::CommandExt;
        let own = || if unsafe { libc::unshare(libc::CLONE_NEWNS) } == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) };
        // it stands for the hook: its program is on one of its mounts, and nobody else is in there
        let Ok(mut sleep) = (unsafe { std::process::Command::new("/bin/sleep").arg("60").pre_exec(own).spawn() }) else {
            eprintln!("not tested: needs root");
            return;
        };
        let me = sleep.id() as i32;
        let there = mnt_of(me);
        let mut t = Try::new();
        let path = format!("/system.slice/docker-{}.scope", "a".repeat(64));
        t.does(1, What::Group { id: 11, path: path.clone(), made: true, one: true });
        t.does(1, What::Moved { pid: P, id: 11, path, one: true });
        t.does(1, What::Born { new: P, maker: 1, flags: 0, group: 11, mnt: there });
        t.does(P, What::Born { new: me, maker: P, flags: 0, group: 11, mnt: there });
        let hook = Is { magic: 0xef53, root: (1, 2), ..is(11, there) };
        assert_eq!(t.runs(me, P, "/usr/bin/nvidia-ctk", "nvidia-ctk hook", 8 << 20 | 2, hook), none());
        let later = |t: &mut Try| {
            t.w.table.arrived_now();
            t.w.told_at = None;
            t.w.resumed();
            t.told()
        };
        // also after a loss of events
        assert_eq!(later(&mut t), none());
        t.w.look_again();
        SENT.with_borrow_mut(|s| s.1.clear());
        t.w.found.clear();
        let known = t.w.table.task(me);
        assert_eq!((known, later(&mut t)), (None, none()));
        // the first program of the container
        t.does(me, What::Gone { tid: me });
        let l = t.runs(P, 1, "/usr/bin/app", "app", 50, Is { init: true, ..is(11, there) });
        assert!(l.len() == 1 && l[0].starts_with("START "), "{:?}", l);

        // what runs there for longer than any hook does is the container
        let mut t = Try::new();
        t.does(1, What::Group { id: 11, path: format!("/docker/{}", "a".repeat(64)), made: true, one: true });
        t.does(1, What::Born { new: P, maker: 1, flags: 0, group: 11, mnt: there });
        t.does(P, What::Born { new: me, maker: P, flags: 0, group: 11, mnt: there });
        t.runs(me, P, "/usr/bin/app", "app", 50, Is { root: (1, 2), ..is(11, there) });
        for told in [false, true] {
            t.w.tidy();
            assert_eq!(later(&mut t).iter().any(|l| l.starts_with("START kind=running ")), told);
        }
        sleep.kill().and_then(|_| sleep.wait()).unwrap();
    }

    /// What a runtime starts in a container before the first program: by the order in which crun(1) and runc(8) do it, with one and with several trees of groups.
    #[test]
    fn hooks_of_runtimes() {
        let made = |old: bool| {
            let mut t = Try::new();
            t.w.table.older(old);
            let path = format!("/machine.slice/libpod-{}.scope", "a".repeat(64));
            t.does(1, What::Group { id: 11, path: path.clone(), made: true, one: !old });
            // the first process is made in the group of the runtime, and in the mounts of the host
            t.does(P - 1, What::Born { new: P, maker: P - 1, flags: 0, group: 10, mnt: 1 });
            t.does(1, What::Moved { pid: P, id: if old { 0 } else { 11 }, path, one: !old });
            t.does(P, What::Spaces { from: Box::new(HOST), to: Box::new(is(11, 70).spaces), root: (1, 2) });
            t
        };
        let of = |old: bool| is(if old { 10 } else { 11 }, 70);
        let app = |t: &mut Try, old| t.runs(P, P - 1, "/usr/bin/app", "app", 50, Is { init: true, ..of(old) });
        for old in [false, true] {
            let mut t = made(old);
            let hook = |root| Is { magic: 0xef53, root, maker_mnt: 70, bound: u64::MAX, seccomp: 0, ..of(old) };
            t.does(P, What::Born { new: P + 1, maker: P, flags: 0, group: of(old).group, mnt: 70 });
            assert_eq!(t.runs(P + 1, P, "/usr/bin/nvidia-cdi-hook", "nvidia-cdi-hook update-ldcache", 8 << 20 | 2, hook((1, 2))), none());
            // it starts itself once more, as the first process of namespaces of its own, and changes its root directory
            t.does(P + 1, What::Born { new: P + 2, maker: P + 1, flags: 0x2002_0000, group: of(old).group, mnt: 71 });
            assert_eq!(t.runs(P + 2, P + 1, "/proc/self/exe", "ldconfig", 8 << 20 | 2, Is { init: true, spaces: Spaces { mnt: 71, pid: 90, ..of(old).spaces }, ..hook((50, 1)) }), none());
            t.does(P + 2, What::Gone { tid: P + 2 });
            t.does(P + 1, What::Gone { tid: P + 1 });
            let l = app(&mut t, old);
            assert!(l.len() == 1 && l[0].starts_with("START ") && !l[0].contains("privileged"), "{} {:?}", old, l);
            if old {
                // runc(8) puts the stage before it into the group (P - 1), and what that one makes in the mounts of the host is not told: neither is the birth of the hook then
                let mut t = Try::new();
                t.w.table.older(true);
                let path = format!("/docker/{}", "a".repeat(64));
                t.does(1, What::Group { id: 11, path: path.clone(), made: true, one: false });
                t.does(1, What::Moved { pid: P - 1, id: 0, path: path.clone(), one: false });
                // its control group is only told by /proc: this one stands for the process of the hook
                let k = t.w.table.container_at(&path);
                t.w.table.hook(k, P + 1, 70);
                t.does(P + 1, What::Born { new: P + 2, maker: P + 1, flags: 0x2002_0000, group: 10, mnt: 71 });
                assert_eq!(t.runs(P + 2, P + 1, "/proc/self/exe", "ldconfig", 8 << 20 | 2, Is { init: true, spaces: Spaces { mnt: 71, pid: 90, ..of(old).spaces }, ..hook((50, 1)) }), none());
            }
            // its root directory is its own: who has that of the host is out
            assert_eq!(t.does(P, What::Spaces { from: Box::new(of(old).spaces), to: Box::new(Spaces { mnt: 333, ..of(old).spaces }), root: (1, 2) }), ["ESCAPE sign=host_namespace spaces=mnt"], "{}", old);
            // `podman run --rootfs / --pid host`: the first program looks like a hook, but its maker is outside
            let mut t = made(old);
            let l = t.runs(P, P - 1, "/usr/bin/app", "app", 8 << 20 | 2, Is { maker_mnt: 1, ..hook((1, 2)) });
            assert!(l.len() == 1 && l[0].starts_with("START ") && l[0].contains("privileged"), "{} {:?}", old, l);
        }
        // crun(1) that has made the control group itself: the first process is made in it, and in the mounts of the host, so nothing is told of it
        let mut t = Try::new();
        t.does(1, What::Group { id: 11, path: format!("/libpod_parent/libpod-{}", "a".repeat(64)), made: true, one: true });
        t.does(P, What::Born { new: P + 1, maker: P, flags: 0, group: 11, mnt: 70 });
        assert_eq!(t.runs(P + 1, P, "/usr/bin/nvidia-cdi-hook", "nvidia-cdi-hook update-ldcache", 8 << 20 | 2, Is { magic: 0xef53, root: (1, 2), maker_mnt: 70, bound: u64::MAX, seccomp: 0, ..of(false) }), none());
        t.does(P + 1, What::Gone { tid: P + 1 });
        let l = app(&mut t, false);
        assert!(l.len() == 1 && l[0].starts_with("START ") && !l[0].contains("host_root"), "{:?}", l);
        // ... for a container that has the root directory of the host
        let mut t = Try::new();
        t.does(1, What::Group { id: 11, path: format!("/libpod_parent/libpod-{}", "a".repeat(64)), made: true, one: true });
        let l = t.runs(P, P - 1, "/usr/bin/app", "app", 8 << 20 | 2, Is { magic: 0xef53, root: (1, 2), maker_mnt: 1, ..of(false) });
        assert!(l.len() == 1 && l[0].starts_with("START "), "{:?}", l);
        // the engine is a service with a root directory of its own (a snap)
        let mut t = made(false);
        t.runs(P + 50, 1, "/snap/docker/1/bin/dockerd", "dockerd", 7, Is { spaces: Spaces { mnt: 80, ..HOST }, root: (7, 9), ..on_host() });
        t.does(P, What::Born { new: P + 1, maker: P, flags: 0, group: 11, mnt: 70 });
        assert_eq!(t.runs(P + 1, P, "/usr/bin/hook", "hook", 7, Is { root: (7, 9), ..of(false) }), none());
        // it is gone before anybody could look at it (Tetragon)
        t.does(P, What::Born { new: P + 2, maker: P, flags: 0, group: 11, mnt: 70 });
        assert_eq!(t.runs(P + 2, P, "/usr/bin/hook", "hook", 7, Is { root: (0, 0), ..of(false) }), none());
        assert_eq!(app(&mut t, false).len(), 1);
        // a program of the container that is not its first process: systemd-nspawn(1) --as-pid2, or the process numbers of the host
        let mut t = made(false);
        t.does(P, What::Born { new: P + 1, maker: P, flags: 0, group: 11, mnt: 70 });
        assert!(t.runs(P + 1, P, "/usr/bin/app", "app", 50, of(false))[0].starts_with("START "));
        // a hook of the last kind is one too ("startContainer"), and the real one is told after it
        let l = app(&mut t, false);
        assert!(l.len() == 1 && l[0].starts_with("START "), "{:?}", l);
        assert_eq!(t.runs(P, P - 1, "/usr/bin/app2", "app2", 50, Is { init: true, ..of(false) }), none());
        // the first process was put into the group by mistake
        let mut t = made(false);
        let known = |t: &Try| t.w.table.containers.len();
        t.does(1, What::Moved { pid: P, id: 10, path: "/system.slice".into(), one: true });
        assert_eq!((t.does(P, What::Handle { error: Some(0) }), t.runs(P, 1, "/usr/bin/x", "x", 8 << 20 | 2, on_host()), known(&t)), (none(), none(), 1));
        // what it starts while it is still in the mounts of the host is a program of the host
        let mut t = made(false);
        t.does(P, What::Born { new: P + 1, maker: P, flags: 0, group: 11, mnt: 1 });
        assert_eq!(t.runs(P + 1, P, "/usr/bin/x", "x", 8 << 20 | 2, Is { group: 11, ..on_host() }), none());
        assert!(t.w.table.none_is_hook());
    }

    /// A shell in mounts of its own, a process that it has made without starting a program, and what that one has made in the same way. The last two are like those that
    /// criu(8) makes: their program lies on their mounts, and they never called execve(2).
    fn restored_ones() -> Option<(std::process::Child, i32, i32)> {
        let (sh, _, first) = in_mounts_of_its_own("exec 3<&0; ( ( read x <&3 ) & read x <&3 ) & wait")?;
        let second = child(first);
        std::thread::sleep(Duration::from_millis(50));
        Some((sh, first, second))
    }

    /// A shell in mounts of its own, which ends with its standard input; its number, and that of its first child.
    fn in_mounts_of_its_own(script: &str) -> Option<(std::process::Child, i32, i32)> {
        use std::os::unix::process::CommandExt;
        let own = || if unsafe { libc::unshare(libc::CLONE_NEWNS) } == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) };
        let sh = unsafe { std::process::Command::new("/bin/sh").args(["-c", script]).stdin(std::process::Stdio::piped()).pre_exec(own).spawn() };
        let Ok(sh) = sh else {
            eprintln!("not tested: needs root");
            return None;
        };
        let shell = sh.id() as i32;
        let first = child(shell);
        std::thread::sleep(Duration::from_millis(50));
        Some((sh, shell, first))
    }

    fn child(p: i32) -> i32 {
        (0..500).find_map(|_| {
            std::thread::sleep(Duration::from_millis(10));
            read_text(format!("/proc/{0}/task/{0}/children", p)).ok()?.split_whitespace().next()?.parse::<i32>().ok()
        }).unwrap()
    }

    /// Waits for what such a shell has to do first: beside other work of the host that can take a while.
    fn until(done: impl Fn() -> bool) {
        assert!((0..1500).any(|_| done() || {
            std::thread::sleep(Duration::from_millis(10));
            false
        }));
    }

    /// What a container that was restored does in its first moments.
    #[test]
    fn restored_and_busy() {
        let Some((mut sh, first, second)) = restored_ones() else { return };
        let shell = sh.id() as i32;
        let there = mnt_of(first);
        // criu itself is in the group, and has made the first one; `all`: the second one was made later
        let made = || {
            let mut t = Try::now();
            let path = format!("/system.slice/docker-{}.scope", "a".repeat(64));
            t.does(1, What::Group { id: 11, path: path.clone(), made: true, one: true });
            t.does(1, What::Moved { pid: P, id: 11, path, one: true });
            t.does(P, What::Born { new: first, maker: P, flags: 0x2002_0000, group: 11, mnt: there });
            t.does(first, What::Born { new: second, maker: first, flags: 0, group: 11, mnt: there });
            t
        };
        let to_host = || What::Spaces { from: Box::new(is(11, there).spaces), to: Box::new(HOST), root: (1, 2) };
        let start = |l: &[String]| l.first().is_some_and(|l| l.starts_with("START kind=restored "));
        // criu may not have taken the rights away yet: these are read again, and it is told then
        let settled = |t: &mut Try| {
            t.w.resumed();
            assert_eq!((t.told(), t.w.found.len()), (none(), 1));
            t.w.found[0].4 = Instant::now().checked_sub(SETTLES).unwrap();
            t.w.found[0].2.bound = u64::MAX;
            t.w.table.containers.values_mut().for_each(|c| c.bound = u64::MAX);
            t.w.told_at = None;
            t.w.resumed();
            let l = t.told();
            assert!(l.len() == 1 && start(&l) && t.w.found.is_empty(), "{:?}", l);
            assert!(t.w.table.containers.values().all(|c| c.bound == bits(first, "CapBnd:")));
        };
        for by in [first, second] {
            let mut t = made();
            let l = t.does(by, to_host());
            assert!(l.len() == 1 && l[0].starts_with("ESCAPE sign=host_namespace "), "{:?}", l);
            settled(&mut t);
            // the others are the container's too, and it is told once
            assert_eq!([first, second].map(|p| t.w.table.task(p).map(|t| (t.enters, t.joined))), [Some((false, false)); 2]);
            t.w.table.arrived_now();
            t.w.resumed();
            assert_eq!(t.told(), none());
        }
        // it starts a program, and somebody comes in: also when they are the first that is heard of
        for joins in [false, true] {
            let mut t = made();
            let maker = if joins { P - 5 } else { second };
            t.does(maker, What::Born { new: P + 7, maker, flags: 0, group: 11, mnt: there });
            let l = t.runs(P + 7, maker, "/bin/x", "x", 50, is(11, there));
            assert!(l.len() == joins as usize && (!joins || l[0].starts_with("JOIN way=engine ")), "{:?}", l);
            settled(&mut t);
            assert_eq!(t.does(P + 7, What::Way { of: 4711 << 10, name: "root".into(), error: Some(0) }).len(), 1);
        }
        // an ordinary one, whose program has started by now and has made others, while what its runtime did before is still to be heard of
        let mut t = Try::new();
        t.time = now_s() - 1.0;
        let path = format!("/system.slice/docker-{}.scope", "a".repeat(64));
        t.does(1, What::Group { id: 11, path, made: true, one: true });
        t.does(1, What::Born { new: shell, maker: 1, flags: 0, group: 11, mnt: there });
        assert_eq!(t.does(shell, to_host()), none());
        // also where the first one is gone, and who is left never started a program
        t.does(1, What::Born { new: first, maker: 1, flags: 0, group: 11, mnt: there });
        assert_eq!(t.does(first, to_host()), none());
        let l = t.runs(shell, 1, "/bin/sh", "sh", 50, Is { init: true, ..is(11, there) });
        assert!(l.len() == 1 && l[0].starts_with("START ") && !l[0].contains("kind="), "{:?}", l);
        // it runs already, and one of those that came with it was not found at once
        let mut t = made();
        t.time = now_s();
        t.does(first, to_host());
        t.w.table.runtime(second, there);
        assert_eq!(t.does(second, What::Way { of: 4711 << 10, name: "root".into(), error: Some(0) }).len(), 1);
        // the start of the first program was lost: who has made another one, and runs one of the container itself, is in there
        let mut t = Try::new();
        t.time = now_s();
        t.does(1, What::Group { id: 11, path: format!("/docker/{}", "a".repeat(64)), made: true, one: true });
        t.does(1, What::Born { new: shell, maker: 1, flags: 0, group: 11, mnt: there });
        let l = [P + 7, P + 8].map(|pid| {
            t.does(shell, What::Born { new: pid, maker: shell, flags: 0, group: 11, mnt: there });
            t.runs(pid, shell, "/bin/x", "x", 50, is(11, there))
        });
        assert!(l.iter().all(Vec::is_empty) && t.does(shell, to_host()).len() == 1, "{:?}", l);
        settled(&mut t);
        // the engine is a service with mounts of its own, and what it has made for the container is still in these; `ran`: who was the first there that was heard of
        let mounts = Spaces { mnt: there, ..HOST };
        let in_group = |ran: i32, moved: i32| {
            let mut t = Try::new();
            t.time = now_s();
            t.runs(ran, 1, "/snap/docker/1/bin/dockerd", "dockerd", 7, Is { spaces: mounts, root: (7, 9), ..on_host() });
            let path = format!("/docker/{}", "a".repeat(64));
            t.does(1, What::Group { id: 11, path: path.clone(), made: true, one: true });
            t.does(1, What::Moved { pid: moved, id: 11, path, one: true });
            t
        };
        for ran in [shell, first] {
            let mut t = in_group(ran, first);
            assert_eq!(t.does(first, What::Spaces { from: Box::new(mounts), to: Box::new(is(11, 70).spaces), root: (7, 9) }), none());
            t.w.table.arrived_now();
            t.w.resumed();
            assert_eq!((t.told(), t.w.running()), (none(), 0));
        }
        // the program of a container began before it was put into its group, and was taken for such a service
        let mut t = in_group(shell, shell);
        t.w.table.arrived_now();
        t.w.resumed();
        assert!(start(&t.told()) && t.does(shell, to_host()).len() == 1);
        // and before that is seen it starts another one
        let mut t = in_group(shell, shell);
        t.does(shell, What::Born { new: P + 7, maker: shell, flags: 0, group: 11, mnt: there });
        let l = t.runs(P + 7, shell, "/bin/x", "x", 50, Is { root: (7, 9), ..is(11, there) });
        assert!(l.is_empty() && t.does(shell, to_host()).len() == 1, "{:?}", l);
        settled(&mut t);
        drop(sh.stdin.take());
        sh.wait().unwrap();
    }

    /// They came when the container was told already, one made by the other: what the second one starts is a program of the container, and nobody has come in from outside. When a
    /// runtime does it, whose program lies nowhere in there, somebody has.
    #[test]
    fn restored_one_by_one() {
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::process::CommandExt;
        let Some((mut sh, first, second)) = restored_ones() else { return };
        let (shell, there) = (sh.id() as i32, mnt_of(first));
        let memory = unsafe { std::fs::File::from_raw_fd(libc::memfd_create(c"runc".as_ptr(), libc::MFD_CLOEXEC)) };
        std::io::Write::write_all(&mut &memory, &std::fs::read("/bin/sh").unwrap()).unwrap();
        let own = || if unsafe { libc::unshare(libc::CLONE_NEWNS) } == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) };
        let program = format!("/proc/{}/fd/{}", std::process::id(), memory.as_raw_fd());
        let mut runtime = unsafe { std::process::Command::new(program).args(["-c", "read x"]).stdin(std::process::Stdio::piped()).pre_exec(own).spawn() }.unwrap();
        for (maker, joins) in [(second, 0), (runtime.id() as i32, 1)] {
            let mut t = Try::now();
            t.does(1, What::Group { id: 11, path: format!("/docker/{}", "a".repeat(64)), made: true, one: true });
            t.does(1, What::Born { new: shell, maker: 1, flags: 0, group: 11, mnt: there });
            assert_eq!(t.runs(shell, 1, "/bin/sh", "sh", 50, Is { init: true, ..is(11, there) }).len(), 1);
            t.does(1, What::Born { new: first, maker: 1, flags: 0, group: 11, mnt: there });
            t.does(first, What::Born { new: maker, maker: first, flags: 0, group: 11, mnt: mnt_of(maker) });
            t.does(maker, What::Born { new: P + 7, maker, flags: 0, group: 11, mnt: there });
            let l = t.runs(P + 7, maker, "/bin/x", "x", 50, is(11, there));
            assert_eq!(l.iter().filter(|l| l.starts_with("JOIN ")).count(), joins, "{:?}", l);
            assert_eq!([first, maker].map(|p| t.w.table.task(p).unwrap().enters), [joins == 1; 2]);
        }
        drop((sh.stdin.take(), runtime.stdin.take()));
        (sh.wait().unwrap(), runtime.wait().unwrap());
    }

    /// A tool of the host that is a file of the container, started by a mount of that: it goes in later, and makes others there before one of them starts a program. Somebody has come in
    /// from outside all the same, as with a tool that lies anywhere else.
    #[test]
    fn a_file_of_the_container_that_comes_in() {
        use std::os::fd::AsRawFd;
        use std::os::unix::process::CommandExt;
        let wait = "exec 3<&0; ( ( read x <&3 ) & read x <&3 ) & wait";
        let Some((mut sh, shell, _)) = in_mounts_of_its_own(wait) else { return };
        let there = mnt_of(shell);
        let mut t = Try::now();
        t.does(1, What::Group { id: 11, path: format!("/docker/{}", "a".repeat(64)), made: true, one: true });
        t.does(1, What::Born { new: shell, maker: 1, flags: 0, group: 11, mnt: there });
        assert_eq!(t.runs(shell, 1, "/bin/sh", "sh", 50, Is { init: true, ..is(11, there) }).len(), 1);
        std::thread::sleep(Duration::from_millis(30));
        // its program lies on the mounts that it has gone to
        let mounts = std::fs::File::open(format!("/proc/{}/ns/mnt", shell)).unwrap();
        let to = mounts.as_raw_fd();
        let enters = move || if unsafe { libc::setns(to, libc::CLONE_NEWNS) } == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) };
        let mut tool = unsafe { std::process::Command::new("/bin/sh").args(["-c", wait]).stdin(std::process::Stdio::piped()).pre_exec(enters).spawn() }.unwrap();
        let first = child(tool.id() as i32);
        let second = child(first);
        assert_eq!((mnt_of(second), View::runs_inside(second)), (there, Some(true)));
        for group in [10, 11] {
            let way = if group == 10 { "namespaces" } else { "engine" };
            t.does(tool.id() as i32, What::Born { new: first, maker: tool.id() as i32, flags: 0, group, mnt: there });
            t.does(first, What::Born { new: second, maker: first, flags: 0, group, mnt: there });
            // what it does itself, and what the program does that it starts
            let reads = |t: &mut Try, by: i32| t.does(by, file(Did::Read, "etc/shadow", ""));
            t.w.told = Told::default();
            assert_eq!(reads(&mut t, second), ["FILE_READ kind=hashes file=\"/etc/shadow\" joined=yes"]);
            t.does(second, What::Born { new: P + 7, maker: second, flags: 0, group, mnt: there });
            assert_eq!(t.runs(P + 7, second, "/bin/x", "x", 50, is(group, there)), [format!("JOIN way={} terminal=no", way)]);
            t.w.told = Told::default();
            assert_eq!(reads(&mut t, P + 7), ["FILE_READ kind=hashes file=\"/etc/shadow\" joined=yes"]);
        }
        drop((sh.stdin.take(), tool.stdin.take()));
        (sh.wait().unwrap(), tool.wait().unwrap());
    }

    /// The older hook of NVIDIA's toolkit starts ldconfig(8) with namespaces of its own in the root directory of a container that is still being made: that is no other container.
    #[test]
    fn who_helps_to_make_a_container() {
        let d = std::env::temp_dir().join(format!("amod-helps-{}", std::process::id()));
        ["l", "u", "w", "m", "o"].iter().for_each(|x| std::fs::create_dir_all(d.join(x)).unwrap());
        // as runc(8) and crun(1) have it before they go in there: mounted on itself. Another one, "o", is only one of the mounts of the host
        let script = format!("cd '{}' && mount --make-rprivate / && mount -t overlay -o lowerdir=l,upperdir=u,workdir=w overlay m && mount --bind m m && mount -t overlay -o lowerdir=l:u overlay o && echo done > l/done; exec 3<&0; (read x <&3) & wait", d.display());
        let Some((mut sh, shell, _)) = in_mounts_of_its_own(&script) else { return };
        until(|| d.join("l/done").exists());
        let there = mnt_of(shell);
        let root = |x: &str| kernel_id(format!("/proc/{}/root{}", shell, d.join(x).display())).unwrap();
        let (own, other) = (root("m"), root("o"));
        assert!(own.0 != other.0);
        let helper = |root: Id| Is { root, spaces: Spaces { mnt: 80, pid: 81, ipc: 82, ..HOST }, ..is(10, 80) };
        // the trees of control groups: the one, and an older one
        let path = format!("/docker/{}", "a".repeat(64));
        for t in ["one", "old"] {
            std::fs::create_dir_all(d.join(t).join(&path[1..])).unwrap();
        }
        std::fs::write(d.join("old").join(&path[1..]).join("cgroup.procs"), format!("{}\n", shell)).unwrap();
        let id = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(d.join("one").join(&path[1..])).unwrap());
        for (root, known, before, after) in [(own, "born", 0, 1), (other, "born", 1, 1), (own, "moved", 0, 1), (other, "moved", 1, 1), (own, "", 0, 1), (other, "", 1, 1)] {
            let mut t = Try::now();
            // of others that are still to come 40 are older, and 31 newer: 32 are looked at
            let other = |i: u64| What::Group { id: 1 << 50 | i, path: format!("/docker/{:064x}", i), made: true, one: true };
            (0..40).for_each(|i| assert!(t.does(1, other(i)).is_empty()));
            t.does(1, What::Group { id, path: path.clone(), made: true, one: true });
            (40..71).for_each(|i| assert!(t.does(1, other(i)).is_empty()));
            if known == "born" {
                t.does(1, What::Born { new: shell, maker: 1, flags: 0, group: id, mnt: there });
            } else {
                // nothing has told how it was made, perhaps that something was put into the group: it is there
                if known == "moved" {
                    t.does(1, What::Moved { pid: P + 90, id, path: path.clone(), one: true });
                }
                t.w.table.trees(d.join("one"), d.join("old"));
            }
            let starts = |t: &mut Try, pid: i32| {
                t.does(1, What::Gone { tid: pid - 1 });
                t.runs(pid, 1, "/usr/sbin/ldconfig", "ldconfig", 50, helper(root)).iter().filter(|l| l.starts_with("START ")).count()
            };
            assert_eq!(starts(&mut t, P + 1), before, "{:?} {}", root, known);
            assert_eq!(t.runs(shell, 1, "/bin/sh", "sh", 50, Is { init: true, ..is(id, there) }).len(), 1);
            assert_eq!(starts(&mut t, P + 2), after, "{:?} {}", root, known);
        }
        drop(sh.stdin.take());
        sh.wait().unwrap();
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// One that has gone into other mounts before it was looked at: its program is still one of the container.
    #[test]
    fn restored_and_left() {
        let Some((mut sh, shell, one)) = in_mounts_of_its_own("exec 3<&0; unshare --mount --fork sh -c 'read x' <&3 & read x <&3; wait") else { return };
        until(|| mnt_of(one) != mnt_of(shell));
        for (first, tells) in [(shell, 1), (0, 0)] {
            let mut t = Try::new();
            t.time = now_s();
            let path = format!("/system.slice/docker-{}.scope", "a".repeat(64));
            t.does(1, What::Group { id: 11, path: path.clone(), made: true, one: true });
            for pid in [first, one] {
                t.does(1, What::Moved { pid, id: 11, path: path.clone(), one: true });
            }
            t.w.table.arrived_now();
            t.w.resumed();
            // alone it says nothing about what is the container's
            assert_eq!((t.told().len(), t.does(one, What::Way { of: 4711 << 10, name: "root".into(), error: Some(0) }).len()), (tells, tells));
        }
        drop(sh.stdin.take());
        sh.wait().unwrap();
    }

    /// It ran before the watcher, all its processes have a root directory of their own (chroot(2)), and then a check of its health comes in.
    #[test]
    fn found_and_joined() {
        let Some((mut sh, me, _)) = restored_ones() else { return };
        let there = mnt_of(me);
        let mut t = Try::new();
        let clock = nanos(now_s());
        t.does(1, What::Group { id: 11, path: format!("/docker/{}", "a".repeat(64)), made: true, one: true });
        t.w.table.begins(1, 0, clock, P, is(11, there).spaces, 0xa804_25fb, (50, 1));
        t.w.table.containers.get_mut(&1).unwrap().waits = true;
        t.w.runs_already(&[(1, P)], starts::now(), clock, "running");
        t.does(1, What::Born { new: me, maker: 1, flags: 0, group: 11, mnt: there });
        assert_eq!(t.runs(me, 1, "/bin/sleep", "sleep 60", 50, Is { bound: u64::MAX, seccomp: 0, ..is(11, there) }).len(), 1);
        for _ in 0..2 {
            t.w.table.arrived_now();
            t.w.told_at = None;
            t.w.resumed();
        }
        assert_eq!((t.told(), t.w.table.containers[&1].first, t.w.table.containers[&1].bound), (none(), P, 0xa804_25fb));
        drop(sh.stdin.take());
        sh.wait().unwrap();
    }

    /// Only the overlay that is the root directory has the image below it.
    #[test]
    fn an_overlay_of_its_own() {
        let mut t = Try::one();
        t.sees(&[&overlay(), "40 36 0:61 / /m rw - overlay overlay rw"]);
        while t._checks.try_recv().is_ok() {}
        // in the layer of the container, and in that of the image; on an overlay that it has mounted, wherever the file lies there; one that was there before
        let mut of = |n: i32, dev, upper, changed| {
            t.child(P + n, P, 70);
            t.runs(P + n, P, "/m/payload", "/m/payload", dev, Is { upper, known: true, changed, ..is(11, 70) });
            let looked = t._checks.try_recv().ok();
            looked.map(|c| origin(c.view.as_deref(), c.started, c.eyes, &c.p, Some(&c.ran)).0)
        };
        assert_eq!((of(1, 50, true, i64::MAX / 2).is_some(), of(2, 50, false, i64::MAX / 2)), (true, None));
        assert_eq!((of(3, 61, true, i64::MAX / 2), of(4, 61, false, i64::MAX / 2), of(5, 61, false, 5)), (Some(From::Volume), Some(From::Volume), None));
    }

    /// Tetragon: a process below another root directory does not have the mount of its program in its list, and stat(2) says the number of a layer. Nobody has mounted anything there.
    #[test]
    fn a_mount_that_is_not_in_the_list() {
        let mut t = Try::one();
        t.sees(&[&overlay(), "40 36 0:61 / /mem rw - tmpfs x rw"]);
        while t._checks.try_recv().is_ok() {}
        let mut of = |n: i32, id: u64| {
            t.child(P + n, P, 70);
            t.runs(P + n, P, "/own/sh", "/sh x", 57, Is { upper: true, changed: 5, mount: id, ..is(11, 70) });
            let c = t._checks.try_recv().unwrap();
            c.ran.magic
        };
        assert_eq!([of(1, 0), of(2, 36), of(3, 99), of(4, 40)], [0, OVERLAY, OVERLAY, TMPFS]);
        // chroot(1) has gone there and runs the next program: what is told of the first one is not meant for the root directory of now
        let mut from = |n: i32, dev: u32| {
            t.child(P + n, P, 70);
            t.runs(P + n, P, "/usr/bin/chroot", "chroot /own /sh", dev, Is { upper: true, root: (50, 22), ..is(11, 70) });
            t._checks.try_recv().unwrap().ran.root
        };
        assert_eq!([from(10, 0), from(11, 50)], [(0, 0), (50, 22)]);
        // a process of the host that runs a file of the container
        let mut on = |n: i32, id: u64| t.runs(P + n, 1, "/own", "x", 57, Is { by_kernel: false, magic: OVERLAY, mount: id, ..on_host() });
        assert_eq!([on(20, 0), on(21, 99), on(22, 36)], [none(), none(), vec!["ESCAPE sign=runs_on_host file=\"/own\"".to_string()]]);
    }

    #[test]
    fn a_secret_under_another_name() {
        let mut t = Try::one();
        for (from, to, kind) in [("a/root/.kube", "a/tmp/k", "kubeconfig"), ("a/root/.aws", "a/tmp/a", "secret"), ("root/.ssh/id_rsa", "a/tmp/i", "secret"), ("a/tmp/x", "var/log/auth.log", "log"), ("a/tmp/y", "a/root/.bash_history", "history")] {
            let l = t.does(P, file(Did::Rename, from, to));
            assert!(l.len() == 1 && l[0].starts_with(&format!("FILE_RENAME kind={} file=", kind)), "{:?}", l);
        }
    }

    /// Overlayfs makes a file ready in a directory of its own, and gives it the place of one that was changed or deleted: who did that is told by that.
    #[test]
    fn what_overlayfs_does_itself() {
        let mut t = Try::one();
        let d = std::env::temp_dir().join(format!("amod-work-{}", std::process::id()));
        std::fs::create_dir_all(d.join("work/work")).unwrap();
        t.sees(&[&format!("36 35 0:50 / / rw - overlay overlay rw,lowerdir=/l,upperdir={0}/diff,workdir={0}/work", d.display()), "37 36 0:51 / /m rw - overlay overlay rw,lowerdir=/a,upperdir=/b,workdir=/c"]);
        let number = std::fs::metadata(d.join("work/work")).unwrap().ino();
        let mut n = 0;
        let mut moved = |did, from: &str, id, magic, dir| {
            n += 1;
            t.does(P, What::File { did, file: names(from), to: names(&format!("etc/cron.d/x{}", n)), id, magic, dir, outside: false }).len()
        };
        let own = "work/work/#1f";
        assert_eq!((moved(Did::Rename, own, (43, 9), 0xef53, number), moved(Did::Rename, own, (43, 9), 0xef53, number + 1)), (0, 1));
        // a sensor that has no number for the directory, and none for the kind of the file system: by the names, but not on the overlay itself
        assert_eq!((moved(Did::Rename, own, (43, 0), 0, 0), moved(Did::Exchange, own, (43, 0), 0, 0)), (0, 0));
        assert_eq!((moved(Did::Rename, own, (50, 0), 0, 0), moved(Did::Rename, "tmp/work/#1f", (43, 0), 0, 0), moved(Did::Rename, "work/work/1f", (43, 0), 0, 0)), (1, 1, 1));
        // what somebody does on the overlay it does once more in the layer, with the same names: told is the first
        let mut on = |did, from: &str, to: &str, dev| t.does(P, What::File { did, file: names(from), to: if to.is_empty() { Names::default() } else { names(to) }, id: (dev, 0), magic: 0, dir: 0, outside: false }).len();
        assert_eq!((on(Did::Rename, "tmp/p", "etc/cron.d/p", 50), on(Did::Rename, "u/tmp/p", "u/etc/cron.d/p", 43)), (1, 0));
        assert_eq!((on(Did::Delete, "var/log/a.log", "", 50), on(Did::Delete, "u/var/log/a.log", "", 43), on(Did::Delete, "u/var/log/b.log", "", 43)), (1, 0, 1));
        // the same on another overlay in there, as the containers in a container have them
        assert_eq!((on(Did::Rename, "in/x", "in/etc/cron.d/q", 51), on(Did::Rename, "up/in/x", "up/in/etc/cron.d/q", 43)), (1, 0));
        // from there into the place of a file of the host
        let id = auditd_modular::process::kernel_id("/etc/passwd").unwrap();
        assert_eq!(t.does(P, What::File { did: Did::Rename, file: names(own), to: Names { name: "passwd".into(), up: "etc".into(), up2: "/".into() }, id, magic: 0xef53, dir: number, outside: false }), ["ESCAPE sign=host_file access=rename file=\"/etc/passwd\""]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// What the kubelet and engines have made for the container itself is none of the host's, wherever they keep it; what they have for another one is.
    #[test]
    fn files_that_a_pod_was_given() {
        let d = std::env::temp_dir().join(format!("amod-kubelet-{}", std::process::id()));
        // a directory of the kubelet that no list has ("--root-dir")
        let volume = d.join("kubelet/pods/0a1b/volumes/kubernetes.io~projected/kube-api-access-x");
        let token = volume.join("..2026_12_25_10_00_00.1/token");
        std::fs::create_dir_all(token.parent().unwrap()).unwrap();
        std::fs::write(&token, "x").unwrap();
        let ino = std::fs::metadata(&token).unwrap().ino();
        let shadow = std::fs::metadata("/etc/shadow").unwrap().ino();
        let of = |pod: &str, kind: &str, file: &str, (dev, ino): Id| {
            let mut t = Try::one();
            let k = t.w.table.of_space(70).unwrap();
            // by its control group, or by what the engine has noted
            let c = t.w.table.containers.get_mut(&k).unwrap();
            match pod.split_once(' ') {
                Some((group, noted)) => (c.path, c.about) = (group.into(), Some(Arc::new(About { uid: noted.into(), ..About::default() }))),
                None => c.uid = pod.into(),
            }
            let host = ["1 0 8:2 / / rw - ext4 /dev/sda2 rw".to_string(), format!("2 1 0:77 / {} rw - {} x rw", volume.display(), kind), "3 1 8:2 /etc /var/lib/docker/volumes/evil/_data rw - ext4 /dev/sda2 rw".into(),
                        "4 1 8:4 / /home rw - ext4 /dev/sda4 rw".into(), "5 1 8:4 /docker /var/lib/docker rw - ext4 /dev/sda4 rw".into()];
            t.w.mounts = (Instant::now(), host.iter().map(|l| mount(l).unwrap()).collect());
            t.sees(&[&overlay(), "40 36 0:77 / /var/run/secrets/kubernetes.io/serviceaccount ro - tmpfs tmpfs rw", "41 36 8:2 /etc /data rw - ext4 /dev/sda2 rw", "42 36 8:4 /docker/volumes/v/_data /v rw - ext4 /dev/sda4 rw"]);
            let l = t.does(P, What::File { did: Did::Read, file: names(file), to: Names::default(), id: (dev, ino), magic: 0xef53, dir: 0, outside: false });
            l.into_iter().filter(|l| l.starts_with("ESCAPE")).map(|l| l[l.find("sign=").unwrap()..].replace(&d.display().to_string(), "")).collect::<String>()
        };
        let own = "..2026_12_25_10_00_00.1/token";
        for kind in ["tmpfs", "fuse.sshfs"] {
            assert_eq!(of("0a1b", kind, own, (77, ino)), "", "{}", kind);
            let other = "sign=host_file access=read file=\"/kubelet/pods/0a1b/volumes/kubernetes.io~projected/kube-api-access-x/..2026_12_25_10_00_00.1/token\"";
            assert_eq!([of("0a1b2", kind, own, (77, ino)), of("", kind, own, (77, ino)), of("9", kind, own, (77, ino + 1))], [other, other, ""], "{}", kind);
            // the kubelet does not know it (of the list only the usual places count), the engine has noted it
            assert_eq!([of("/k8s.io/x 0a1b", kind, own, (77, ino)), of("/k8s.io/x 9", kind, own, (77, ino)), of("/kubepods/x ", kind, own, (77, ino))], ["", other, other], "{}", kind);
        }
        // a volume that is a directory of the host; and one of Docker, whose directory lies on another disk
        assert_eq!((of("", "tmpfs", "etc/shadow", (8 << 20 | 2, shadow)), of("", "tmpfs", "docker/volumes/v/_data/shadow", (8 << 20 | 4, 1))), ("sign=host_file access=read file=\"/etc/shadow\"".into(), String::new()));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A disk with the volumes of Docker, which has another place on the host too: that is no file of the host by its other name.
    #[test]
    fn a_volume_that_has_two_places_on_the_host() {
        let d = std::env::temp_dir().join(format!("amod-places-{}", std::process::id()));
        let own = d.join(".local/share/docker/volumes");
        std::fs::create_dir_all(own.join("v/_data")).unwrap();
        ["one", "two"].iter().for_each(|n| std::os::unix::fs::symlink(&own, d.join(n)).unwrap());
        // of the longer path the last three names are known, and not that there are no more
        for file in ["v/authorized_keys", "v/_data/authorized_keys"] {
            std::fs::write(own.join(file), "x").unwrap();
            let ino = std::fs::metadata(own.join(file)).unwrap().ino();
            let told = |first: &Path| {
                let mut t = Try::one();
                let host = ["1 0 8:2 / / rw - ext4 /dev/sda2 rw".to_string(), format!("2 1 8:17 / {} rw - ext4 /dev/sdb1 rw", first.display()), format!("3 1 8:17 / {} rw - ext4 /dev/sdb1 rw", d.join("two").display())];
                t.w.mounts = (Instant::now(), host.iter().map(|l| mount(l).unwrap()).collect());
                t.sees(&[&overlay(), "41 36 8:17 /v /data rw - ext4 /dev/sdb1 rw"]);
                let l = t.does(P, What::File { did: Did::Write, file: names(file), to: Names::default(), id: (8 << 20 | 17, ino), magic: 0xef53, dir: 0, outside: false });
                l.iter().filter(|l| l.contains("sign=host_file")).count()
            };
            assert_eq!((told(&own), told(&d.join("one"))), (0, 1), "{}", file);
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// One that no engine named is known by its mounts only: who has gone into others from there still is its process, also in the control group of another one.
    #[test]
    fn whose_process_it_still_is() {
        let mut t = Try::one();
        let table = &mut t.w.table;
        let named = table.of_space(70).unwrap();
        let (unnamed, gone) = (named + 1000, named + 2000);
        let mut other = table.containers[&named].clone();
        (other.path, other.spaces.mnt) = (String::new(), 71);
        table.containers.insert(unnamed, other);
        let of = |same, group| table.still(same, group, 72);
        assert_eq!([of(Some(unnamed), Some(named)), of(Some(named), Some(unnamed)), of(Some(named), None), of(Some(gone), None), of(None, Some(named))], [Some(unnamed), Some(unnamed), Some(named), None, Some(named)]);
    }

    /// The runtime that comes in opens files of the host: that is its work. Who is in the container and reaches one has a descriptor that was left open.
    #[test]
    fn a_descriptor_that_was_left_open() {
        let mut t = Try::one();
        let open = |did| What::File { did, file: names("etc/shadow"), to: Names::default(), id: (3, 5), magic: 0xef53, dir: 0, outside: true };
        t.does(P + 200, What::Born { new: P + 201, maker: P + 200, flags: 0, group: 11, mnt: 70 });
        assert_eq!(t.does(P + 201, open(Did::Write)), none());
        assert_eq!([Did::Write, Did::Read].map(|d| t.does(P, open(d))), [["ESCAPE sign=host_file access=write file=\"/etc/shadow\""], ["ESCAPE sign=host_file access=read file=\"/etc/shadow\""]]);
    }

    #[test]
    fn other_names_of_a_file_of_a_container() {
        let mut t = Try::one();
        t.sees(&[&overlay(), "37 36 0:51 / /dev rw - tmpfs tmpfs rw"]);
        // on its overlay, on its /dev, and on something that was mounted after its start
        for (n, (way, dev)) in [("root/x", 50), ("cwd/x", 50), ("cwd/x", 51), ("cwd/x", 52), ("fd/7", 52), ("root/m/x", 52), ("exe", 52), ("task/4711/root/x", 52)].into_iter().enumerate() {
            let path = format!("/proc/{}/{}", P, way.replace("4711", &P.to_string()));
            assert_eq!(t.runs(P + 500 + n as i32, 2, &path, &format!("{} {}", path, n), dev, on_host()).len(), 1, "{}", path);
        }
        assert_eq!(t.runs(P + 520, 2, "/proc/self/exe", "x", 8 << 20 | 2, on_host()), none());
    }

    #[test]
    fn the_files_of_other_processes() {
        let mut t = Try::one();
        t.child(P + 1, P, 70);
        t.container(12, "b", P + 100, 71);
        t.told();
        let way = |of, name: &str, error| What::Way { of, name: name.into(), error };
        assert_eq!((t.does(P, way(P, "root", None)), t.does(P, way(P + 1, "root", Some(0)))), (none(), none()));
        // a program that goes through all processes of the host is told once for each way
        assert_eq!(t.does(P, way(4711 << 10, "root", Some(0))), [format!("ESCAPE sign=process_outside way=\"root\" target={} target_exe=\"\" result=done", 4711 << 10)]);
        assert_eq!((t.does(P, way(4712 << 10, "root", Some(0))), t.does(P, way(4712 << 10, "cwd", Some(13))).len()), (none(), 1));
        assert!(t.does(P, way(P + 100, "fd", Some(0)))[0].ends_with(&format!(" to=\"{}\" result=done", "b".repeat(64))));
        // the runtime that is on its way in is none of the container: its program file is one of the host. And what it does there itself is its work
        t.does(P + 200, What::Born { new: P + 201, maker: P + 200, flags: 0, group: 11, mnt: 70 });
        assert_eq!((t.does(P, way(P + 201, "exe", Some(0))).len(), t.does(P + 201, way(4713 << 10, "exe", Some(0)))), (1, none()));
        assert_eq!(t.does(P, What::Trace { child: 4711 << 10, mnt: 1 }).len(), 1);
        assert_eq!(t.does(P, What::Trace { child: 4713 << 10, mnt: 70 }), none());
    }

    #[test]
    fn mounts_by_the_new_calls() {
        let mut t = Try::one();
        let attach = |from: &str, dev, mnt| What::Attach { from: names(from), to: names("a/mnt/x"), dev, mnt };
        let system = |error, dev| What::System { kind: "tmpfs".into(), from: "none".into(), error, dev };
        // fsopen(2) to move_mount(2) is one mount
        assert_eq!(t.does(P, system(Some(0), Some(77))), ["MOUNT type=\"tmpfs\" source=\"none\" result=done"]);
        assert_eq!(t.does(P, attach("/", 77, 0)), none());
        // open_tree(2): a part of something that is there
        assert_eq!(t.does(P, attach("etc/cron.d", 8 << 20 | 2, 0)), ["MOUNT type=bind source=\"/etc/cron.d\" to=\".../a/mnt/x\""]);
        t.does(P, system(Some(0), Some(78)));
        assert_eq!(t.does(P, attach("/", 8 << 20 | 2, 0)).len(), 1);
        assert_eq!(t.does(P, attach("b", 9, 70)), ["MOUNT type=move source=\"/b\" to=\".../a/mnt/x\""]);
        // a remount tells itself, and what the kernel says of it besides is not told
        assert_eq!(t.does(P, What::Mount { from: String::new(), to: names("mnt"), flags: REMOUNT }), ["MOUNT type=remount to=\"/mnt\""]);
        assert_eq!(t.does(P, What::Again { kind: "ext4".into(), from: "sda2".into() }), none());
        t.at += 2 * INNER;
        assert_eq!(t.does(P, What::Again { kind: "ext4".into(), from: "sda2".into() }), ["MOUNT type=remount source=\"sda2\""]);
        assert_eq!(t.does(P, What::Again { kind: "cgroup".into(), from: "cgroup".into() }), ["ESCAPE sign=cgroup_mounted type=\"cgroup\" way=\"remount\""]);
        assert_eq!(t.does(P, What::Attributes { path: "/sys".into(), error: None }), ["MOUNT type=remount to=\"/sys\""]);
        // one that the kernel has refused says so, and is another one
        assert_eq!([Some(1), Some(0)].map(|error| t.does(P, What::Attributes { path: "/sys".into(), error })), [["MOUNT type=remount to=\"/sys\" result=denied"], ["MOUNT type=remount to=\"/sys\" result=done"]]);
        // the runtime on its way in has a proc that nobody else gets to see, until it puts it somewhere
        t.does(P + 200, What::Born { new: P + 201, maker: P + 200, flags: 0, group: 11, mnt: 70 });
        let proc = |from: &str| What::System { kind: "proc".into(), from: from.into(), error: Some(0), dev: Some(79) };
        assert_eq!((t.does(P + 201, proc("")), t.does(P + 201, attach("/", 79, 0)).len(), t.does(P + 201, proc("proc")).len(), t.does(P, proc("")).len()), (none(), 1, 1, 1));
        // one that was not made has no place
        assert_eq!(t.does(P, What::System { kind: "cgroup".into(), from: "x".into(), error: Some(1), dev: None }), ["ESCAPE sign=cgroup_mounted type=\"cgroup\" source=\"x\" result=denied"]);
        assert_eq!(t.does(P, attach("/", 9, 0)).len(), 1);
    }

    #[test]
    fn made_with_new_namespaces() {
        let mut t = Try::one();
        let born = |new, flags| What::Born { new, maker: P, flags, group: 11, mnt: 71 };
        assert_eq!(t.does(P, born(P + 1, CLONE_THREAD | 0x100)), none());
        assert_eq!(t.does(P, born(P + 2, 0x2000_0000 | 0x2_0000 | 0x4000_0000)), ["NAMESPACE spaces=mnt,pid,net"]);
        // the group is known, and not one of the container
        t.does(1, What::Group { id: 99, path: "/system.slice/x.service".into(), made: true, one: true });
        assert_eq!(t.does(P, What::Born { new: P + 3, maker: P, flags: INTO_CGROUP, group: 99, mnt: 70 }), ["ESCAPE sign=left_cgroup"]);
        assert_eq!(t.does(P, What::Born { new: P + 4, maker: P, flags: INTO_CGROUP, group: 11, mnt: 70 }), none());
    }

    #[test]
    fn devices_and_names() {
        let mut t = Try::one();
        // no disk has this number: a memory disk; the same number of another kind of device is one that leads to disks
        assert_eq!(t.does(P, What::Disk { rdev: 1 << 20, block: true, write: true, error: None }), none());
        assert_eq!(t.does(P, What::Disk { rdev: 4000 << 20 | 5, block: false, write: true, error: Some(0) }), ["ESCAPE sign=disk device=\"4000:5\" access=write result=done"]);
        // two files change their names: whichever name says what it is
        assert_eq!(t.does(P, file(Did::Exchange, "etc/passwd", "etc/x")), ["FILE_RENAME kind=accounts file=\"/etc/passwd\" to=\"/etc/x\" joined=no"]);
        assert_eq!(t.does(P, file(Did::Exchange, "etc/y", "etc/passwd")), ["FILE_RENAME kind=accounts file=\"/etc/y\" to=\"/etc/passwd\" joined=no"]);
        assert_eq!(t.does(P, file(Did::Link, "etc/passwd", "a/tmp/p")).len(), 1);
        assert_eq!(t.does(P, file(Did::Rename, "a/tmp/d", "a/etc/cron.d")).len(), 1);
        assert_eq!(t.does(P, file(Did::Rename, "a/tmp/d", "a/etc/e")), none());
    }

    /// The layer that is written to is "/" here, so that the files of this test are at the same path for this process and in the layer.
    #[test]
    fn where_a_program_comes_from() {
        use auditd_modular::cmdline::Line;
        use std::os::fd::AsRawFd;
        let d = std::env::temp_dir().join(format!("amod-origin-{}", std::process::id()));
        let own = d.to_str().unwrap();
        let low = format!("{0}/l{0}", own);
        for x in [own, &low] {
            std::fs::create_dir_all(format!("{}/usr-bin", x)).unwrap();
            std::os::unix::fs::symlink("usr-bin", format!("{}/bin", x)).unwrap();
        }
        for (f, t) in [(format!("{}/usr-bin/evil.sh", own), "evil"), (format!("{}/usr-bin/own.sh", own), "own"), (format!("{}/usr-bin/own.sh", low), "own"), (format!("{}/usr-bin/was.sh", low), "was")] {
            std::fs::write(f, t).unwrap();
        }
        // a pipe stands for the mark of a file that was removed, which is a device
        let pipe = |path: String| assert_eq!(unsafe { libc::mkfifo(CString::new(path).unwrap().as_ptr(), 0o600) }, 0);
        pipe(format!("{}/usr-bin/was.sh", own));
        std::os::unix::fs::symlink("usr-bin/evil.sh", d.join("link")).unwrap();
        let v = View::from([&format!("36 35 {} / / rw - overlay overlay rw,lowerdir={}/l,upperdir=/,workdir=/w", on(own), own)[..], "37 36 0:51 / /dev/shm rw - tmpfs shm rw", "38 36 8:1 / /boot rw - ext4 /dev/sda1 rw"].iter().map(|l| mount(l).unwrap()).collect());
        let (me, now) = (std::process::id() as i32, nanos(now_s()));
        let (eyes, nobody) = (Eyes::of(me, me, mnt_of(me)), Eyes::of(0, 0, 0));
        let of = |eyes: Eyes, exe: &str, args: &str, is: Option<(&Is, i64)>| {
            let p = Proc { exe: exe.into(), line: Some(Line::told(args.replace(' ', "\0").as_bytes(), false)), cwd: Some(b"/".to_vec()), ..auditd_modular::procs::nobody(7) };
            let (from, path, _) = origin(Some(&v), now - 60_000_000_000, eyes, &p, is.map(|(i, at)| Ran::of(i, at)).as_ref());
            (from, path.strip_prefix(own).map_or(path.clone(), str::to_string))
        };
        fn seen(upper: bool, changed: i64) -> Is {
            Is { magic: OVERLAY, known: true, upper, changed, ..Is::default() }
        }
        let of_image = seen(false, 0);
        let script = |eyes, path: &str| of(eyes, "/usr/bin/dash", &format!("/bin/sh {}{}", if path.starts_with("/dev") || path.starts_with("/boot") { "" } else { own }, path), Some((&of_image, now)));
        for (path, real, from, unseen) in [
            ("/usr-bin/evil.sh", "/usr-bin/evil.sh", From::Written, From::Written),
            // links on the way, and to it
            ("/link", "/usr-bin/evil.sh", From::Written, From::Written),
            ("/bin/evil.sh", "/usr-bin/evil.sh", From::Written, From::Unknown),
            ("/bin/own.sh", "/usr-bin/own.sh", From::Image, From::Unknown),
            // it has removed itself; the image had another one of this name
            ("/bin/gone.sh", "/usr-bin/gone.sh", From::Written, From::Unknown),
            ("/usr-bin/gone.sh", "/usr-bin/gone.sh", From::Written, From::Written),
            ("/usr-bin/was.sh", "/usr-bin/was.sh", From::Changed, From::Changed),
            ("/dev/shm/amod-gone.sh", "/dev/shm/amod-gone.sh", From::Memory, From::Unknown),
            ("/boot/amod-gone.sh", "/boot/amod-gone.sh", From::Volume, From::Unknown),
        ] {
            assert_eq!((script(eyes, path), script(nobody, path).0), ((from, real.into()), unseen), "{}", path);
        }
        // by a descriptor: a file, one that is gone, one that is only in memory, and something that is no file
        let (file, gone) = (std::fs::File::open(d.join("usr-bin/evil.sh")).unwrap(), std::fs::File::create(d.join("gone")).unwrap());
        std::fs::remove_file(d.join("gone")).unwrap();
        let memory = unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(libc::memfd_create(c"run".as_ptr(), 0)) };
        let (pipe, _to) = std::io::pipe().unwrap();
        let by = |fd: i32| script(eyes, &format!("/dev/fd/{}", fd));
        assert_eq!([by(file.as_raw_fd()), by(gone.as_raw_fd()), by(memory.as_raw_fd())], [(From::Written, "/usr-bin/evil.sh".into()), (From::Written, "/gone".into()), (From::Memory, "/memfd:run".to_string())]);
        assert_eq!(by(pipe.as_raw_fd()).0, From::Unknown);
        // by the links of proc(5): of the process, and as it calls them itself, which nobody has to be there for
        let dir = std::fs::File::open(d.join("usr-bin")).unwrap();
        let by = |eyes, link: &str| of(eyes, "/usr/bin/dash", &format!("/bin/sh {}", link), Some((&of_image, now)));
        for (link, unseen) in [(format!("/proc/self/root{}/usr-bin/evil.sh", own), From::Written), (format!("/proc/thread-self/cwd{}/link", own), From::Written), (format!("/proc/self/root/proc/self/cwd/{}/usr-bin/evil.sh", own), From::Written),
                               (format!("/proc/{}/root{}/usr-bin/evil.sh", me, own), From::Unknown), (format!("/dev/fd/{}/evil.sh", dir.as_raw_fd()), From::Unknown), (format!("/proc/self/fd/{}/../link", dir.as_raw_fd()), From::Unknown)] {
            assert_eq!((by(eyes, &link), by(nobody, &link).0), ((From::Written, "/usr-bin/evil.sh".into()), unseen), "{}", link);
        }
        // a directory that is itself called like the link: no answer would be the end of the watcher
        let odd = |cwd: &str| {
            let p = Proc { exe: "/usr/bin/dash".into(), line: Some(Line::told(b"/bin/sh\0/proc/self/cwd/x.sh\0", false)), cwd: Some(cwd.into()), ..auditd_modular::procs::nobody(7) };
            origin(Some(&v), now, nobody, &p, Some(&Ran::of(&of_image, now))).1
        };
        assert_eq!(["/proc/self/cwd", "/proc/self/cwd/a", "/proc/self/root/proc/self/cwd/", "/"].map(odd), ["/proc/self/cwd/x.sh", "/proc/self/cwd/a/x.sh", "/proc/self/root/proc/self/cwd/x.sh", "/x.sh"]);
        assert_eq!((by_itself("/proc/self/cwd/x", None), by_itself("/proc/self/cwd/x", Some(b"/a/")), by_itself("/proc/self/fd/3", Some(b"/a")), by_itself("/proc/7/cwd/x", Some(b"/a"))), (None, Some(("/a/x".to_string(), true)), None, None));
        // programs: the kernel has seen it in the layer
        let changed = image::seen_by(eyes, &format!("{}/usr-bin/own.sh", own)).unwrap().0;
        let upper = |changed| seen(true, changed);
        let program = |path: &str, is: &Is, at: i64| of(eyes, &format!("{}{}", own, path), "x", Some((is, at))).0;
        assert_eq!(["/usr-bin/evil.sh", "/usr-bin/gone (deleted)", "/usr-bin/was.sh"].map(|p| program(p, &upper(5), now)), [From::Written, From::Written, From::Changed]);
        // its owner was changed before; it has put the one of the image back since it was started
        assert_eq!((program("/usr-bin/own.sh", &upper(changed), changed), program("/usr-bin/own.sh", &upper(5), changed + 1_000_000_000), program("/usr-bin/own.sh", &upper(5), changed - 1000)), (From::Image, From::Image, From::Changed));
        // ... an older one, by its number
        let number = std::fs::metadata(d.join("usr-bin/own.sh")).unwrap().ino();
        assert_eq!([number, number + 1].map(|own| program("/usr-bin/own.sh", &Is { own, ..upper(5) }, changed + 1_000_000_000)), [From::Image, From::Changed]);
        // with Tetragon, and gone before its line was read: nobody saw the file
        let told = Is { magic: OVERLAY, upper: true, ..Is::default() };
        let told = |path: &str| of(eyes, path, "x", Some((&told, now))).0;
        assert_eq!((told("/dev/shm/amod-gone"), told("/boot/amod-gone"), told(&format!("{}/bin/evil.sh", own)), told(&format!("{}/bin/own.sh", own))), (From::Memory, From::Volume, From::Written, From::Image));
        // it had no name when it was started: gone, or at its path is a file of the image now
        let nameless = |magic, changed| Is { magic, upper: magic == OVERLAY, changed, unlinked: true, ..Is::default() };
        std::os::unix::fs::symlink("bin/own.sh", d.join("back")).unwrap();
        let of_it = |path: &str, is: &Is| of(nobody, path, "x", Some((is, now))).0;
        assert_eq!((of_it("/dev/fd/4", &nameless(TMPFS, i64::MAX)), of_it("/dev/fd/4", &nameless(OVERLAY, 0)), told(&format!("{}/back", own))), (From::Memory, From::Written, From::Image));
        assert_eq!(of(eyes, &format!("{}/back", own), "x", Some((&nameless(OVERLAY, 0), now))).0, From::Written);
        // asked for by something that the process does
        assert_eq!((of(eyes, "/memfd:run (deleted)", "x", None).0, of(eyes, &format!("{}/usr-bin/gone (deleted)", own), "x", None).0), (From::Memory, From::Written));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Somebody puts the one of the image back to the place of the program that they have started, with its directory: no file in there gets a new time by that, so it is as old
    /// as before. The layer is "/" here, as above.
    #[test]
    fn a_program_that_is_put_back() {
        use auditd_modular::cmdline::Line;
        let d = std::env::temp_dir().join(format!("amod-back-{}", std::process::id()));
        let own = d.to_str().unwrap();
        let (tool, low, now) = (format!("{}/app/bin/tool", own), format!("{0}/l{0}/app/bin", own), nanos(now_s()));
        for x in [&low, &format!("{}/kept/bin", own), &format!("{}/app/bin", own)] {
            std::fs::create_dir_all(x).unwrap();
        }
        [&low, &format!("{}/kept/bin", own)].iter().for_each(|x| std::fs::write(format!("{}/tool", x), "genuine").unwrap());
        let v = View::from(vec![mount(&format!("36 35 {} / / rw - overlay overlay rw,lowerdir={}/l,upperdir=/,workdir=/w", on(own), own)).unwrap()]);
        // `with`: what is started, before it is another file with the content of the first, or nothing (`back`)
        let ends = |with: &str, back: bool| {
            std::fs::copy(with, &tool).unwrap();
            let number = std::fs::metadata(&tool).unwrap().ino();
            let mut c = std::process::Command::new(&tool).args(["-c", "read x"]).stdin(std::process::Stdio::piped()).spawn().unwrap();
            std::fs::remove_dir_all(format!("{}/app", own)).unwrap();
            if back {
                std::fs::rename(format!("{}/kept", own), format!("{}/app", own)).unwrap();
            }
            let me = std::process::id() as i32;
            // it runs; it has ended, and the container is there; all are gone
            let eyes = [Eyes::of(c.id() as i32, 0, 1), Eyes::of(0, me, mnt_of(me)), Eyes::of(0, 0, 0)];
            let of = |eyes: Eyes, is: Option<Is>| {
                let p = Proc { exe: format!("{} (deleted)", tool).into(), file: Some((0, number)), live: eyes.pid != 0, line: Some(Line::told(b"x", false)), cwd: Some(b"/".to_vec()), ..auditd_modular::procs::nobody(7) };
                origin(Some(&v), now - 60_000_000_000, eyes, &p, is.map(|i| Ran::of(&i, nanos(now_s()) + 1_000_000_000)).as_ref()).0
            };
            // the kernel has seen it in the layer, by its number and without; what Tetragon tells; nobody has seen its start
            let seen = Is { magic: OVERLAY, known: true, upper: true, changed: now, own: number, ..Is::default() };
            let all = [Some(seen), Some(Is { own: 0, ..seen }), Some(Is { known: false, own: 0, ..seen }), None];
            let told = eyes.map(|e| all.map(|is| of(e, is)));
            // it ends, and the next one has its number
            drop(c.stdin.take());
            c.wait().unwrap();
            told
        };
        // what has ended is only known by its number
        assert_eq!(ends("/bin/sh", true), [[From::Changed; 4]; 3]);
        // it was removed and installed again: what runs is what the image has
        std::fs::remove_dir_all(format!("{}/app", own)).unwrap();
        for x in [&low, &format!("{}/kept/bin", own)] {
            std::fs::create_dir_all(x).unwrap();
            std::fs::copy("/bin/sh", format!("{}/tool", x)).unwrap();
        }
        std::fs::create_dir_all(format!("{}/app/bin", own)).unwrap();
        assert_eq!(ends("/bin/sh", true)[0], [From::Changed, From::Image, From::Image, From::Image]);
        // it has removed itself, and all is gone that was made around it: no mark is left in the layer
        std::fs::write(format!("{}/tool", low), "genuine").unwrap();
        for x in [format!("{}/app/bin", own), format!("{}/kept/bin", own)] {
            std::fs::create_dir_all(x).unwrap();
        }
        assert_eq!(ends("/bin/sh", false), [[From::Changed; 4]; 3]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Who serves a file system or has made its image chooses the time of each file: of one that was mounted by what runs in the container that time says nothing.
    #[test]
    fn a_file_system_of_its_own() {
        // overlays that are not the root directory: one by itself, and one that can have a layer on such a file system
        // `numbered`: else nobody tells which number it has, and the list of the mounts is older (Tetragon, and a kernel without probes on the end of a function)
        for (magic, kind) in [(0x6573_5546, "fuse"), (0x7371_7368, "squashfs"), (0xef53, "ext4"), (0x6969, "nfs4"), (OVERLAY, "overlay"), (OVERLAY, "overlay "), (TMPFS, "tmpfs")] {
            for (made, error, numbered) in [(true, 0, true), (true, 1, true), (false, 0, true), (true, 0, false), (true, 1, false), (false, 0, false)] {
                let mut t = Try::one();
                let k = t.w.table.of_space(70).unwrap();
                let system = |kind: &str, error: i32, dev: u32| What::System { kind: kind.into(), from: "/dev/loop0".into(), error: if numbered || error != 0 { Some(error) } else { None }, dev: numbered.then_some(dev) };
                if kind == "overlay " {
                    t.does(P, system("erofs", 0, 76));
                }
                if made {
                    t.does(P, system(kind.trim(), error, 77));
                }
                let (started, first) = (t.w.table.containers[&k].started.unwrap().1, t.w.table.containers[&k].first);
                let v = View::from([&overlay()[..], "40 36 0:77 / /m rw - x x rw"].iter().take(1 + numbered as usize).map(|l| mount(l).unwrap()).collect());
                t.w.table.sees(k, v);
                // programs that are older and newer than the start of the container, and one without a time
                let from = [-1, 1, 0].map(|n| {
                    t.child(P + 2 + n, P, 70);
                    t.runs(P + 2 + n, P, "/m/tool", "/m/tool", 77, Is { magic, known: true, changed: if n == 0 { 0 } else { started + n as i64 }, ..is(11, 70) });
                    let c = t._checks.try_iter().last();
                    c.map(|c| origin(c.view.as_deref(), c.started, Eyes::of(0, first, 0), &c.p, Some(&c.ran)).0)
                });
                // without numbers it can as well be the one that the overlay was to have a layer on
                let told = (made && error == 0 && !["overlay", "tmpfs"].contains(&kind) || kind == "overlay " && !numbered).then_some(From::Volume);
                // what is newer than the container is told anyway
                let newer = if kind == "tmpfs" { From::Memory } else { From::Volume };
                // a time that is not known says nothing where the list has no such mount
                let by_time = |f: Option<From>| f.filter(|f| *f != From::Unknown);
                assert_eq!(from.map(by_time), [told, Some(newer), told], "{} {} {} {}", kind, made, error, numbered);
                // a program of the host that comes in lies on a file system that is not in the list either
                t.does(1, What::Born { new: P + 9, maker: 1, flags: 0, group: 11, mnt: 1 });
                t.runs(P + 9, 1, "/usr/bin/tool", "/usr/bin/tool", 3, Is { magic: 0xef53, known: true, changed: started - 1, ..is(11, 70) });
                let c = t._checks.try_iter().last();
                assert_eq!(c.map_or(From::Image, |c| origin(c.view.as_deref(), c.started, Eyes::of(0, first, 0), &c.p, Some(&c.ran)).0), From::Image, "{} {} {} {}", kind, made, error, numbered);
            }
        }
        // the runtime has mounted it, before the first program ran: what lies there came with it
        let mut t = Try::new();
        t.does(1, What::Group { id: 11, path: format!("/system.slice/docker-{}.scope", "a".repeat(64)), made: true, one: true });
        t.does(P - 1, What::Born { new: P, maker: P - 1, flags: 0, group: 11, mnt: 70 });
        t.does(P, What::System { kind: "nfs4".into(), from: "a:/x".into(), error: Some(0), dev: Some(77) });
        t.runs(P, P - 1, "/usr/bin/app", "app", 50, Is { init: true, ..is(11, 70) });
        let k = t.w.table.of_space(70).unwrap();
        assert!(t.w.table.containers[&k].made.none());
        // whoever mounts many others does not push one out
        t.w.table.made(k, Some(77), "nfs4");
        (0..5000).for_each(|n| t.w.table.made(k, Some(100 + n), if n % 2 == 0 { "fuse" } else { "tmpfs" }));
        assert_eq!(t.w.table.containers[&k].made.len(), 2501);
        // a script on one, whose time is older, or none: this file of the host stands for it
        let v = View::from([&overlay()[..], "40 36 0:77 / /etc rw - x x rw"].iter().map(|l| mount(l).unwrap()).collect());
        t.w.table.sees(k, v);
        let v = t.w.table.containers[&k].view.clone().unwrap();
        assert!(v.on_its_own("/etc/x.sh", &Facts::default()) && !v.on_its_own("/x.sh", &Facts::default()) && v.cut().is_none());
        let me = std::process::id() as i32;
        let p = Proc { exe: b"/etc/passwd".to_vec(), live: true, line: Some(auditd_modular::cmdline::Line::told(b"x", false)), cwd: Some(b"/".to_vec()), ..auditd_modular::procs::nobody(7) };
        let of = |v: &View, started: i64| origin(Some(v), started, Eyes::of(me, me, mnt_of(me)), &p, None).0;
        let other = View::from([&overlay()[..], "40 36 0:77 / /etc rw - x x rw"].iter().map(|l| mount(l).unwrap()).collect());
        let late = nanos(now_s()) + 1_000_000_000;
        assert_eq!([of(&v, late), of(&v, 0), of(&other, late), of(&other, 0)], [From::Volume, From::Volume, From::Image, From::Unknown]);
        // With Tetragon only the list of mounts has the numbers, and in any order
        t.w.table.containers[&k].made.clear();
        t.w.table.sees(k, View::from(vec![mount(&overlay()).unwrap()]));
        let c = t.w.table.containers.get_mut(&k).unwrap();
        (c.first, c.spaces.mnt, c.mounted, c.viewed) = (me, mnt_of(me), Some(Instant::now()), Instant::now() - VIEW * 2);
        t.w.fresh(k, me);
        let c = &t.w.table.containers[&k];
        let there = &c.view.as_ref().unwrap().mounts;
        assert!(there.len() > 1 && there.iter().filter(|m| m.kind == "ext4").all(|m| c.made.has(m.dev)) && !there.iter().any(|m| m.kind == "tmpfs" && c.made.has(m.dev)));
        // by its number together with its kind: that of a tmpfs that is gone can be the one of the next file system
        for (kind, made) in [("", false), ("tmpfs", true)] {
            let c = t.w.table.containers.get_mut(&k).unwrap();
            c.made.clear();
            (c.mounted, c.viewed) = (Some(Instant::now()), Instant::now() - VIEW * 2);
            let mut old = View::of(me).unwrap();
            old.mounts.iter_mut().filter(|_| !kind.is_empty()).for_each(|m| m.kind = kind.into());
            c.view = Some(Arc::new(old));
            t.w.fresh(k, me);
            assert_eq!(t.w.table.containers[&k].made.none(), !made, "{}", kind);
        }
        // there was no time to read them: that is done later
        for (time, again) in [(false, true), (true, false)] {
            let c = t.w.table.containers.get_mut(&k).unwrap();
            (c.mounted, c.viewed) = (Some(Instant::now() - VIEW * 2), Instant::now() - VIEW * 2);
            image::no_time_for(if time { 0 } else { mnt_of(me) });
            t.w.fresh(k, me);
            assert_eq!(t.w.table.containers[&k].mounted.is_some(), again);
        }
    }

    #[test]
    fn what_a_container_has_mounted_since() {
        let list = |l: &[&str]| l.iter().map(|l| mount(l).unwrap()).collect::<Vec<_>>();
        let (own, volume, mine) = (overlay(), "37 36 8:1 /v /data rw - ext4 /dev/a rw", ["60 36 0:60 / /o rw - overlay overlay rw", "61 36 0:61 / /f rw - fuse x rw"]);
        let now = View::from(list(&[&own, volume, "38 36 8:2 /etc /etc rw - ext4 /dev/b rw", "39 36 0:33 / /nfs rw - nfs4 a:/x rw", mine[0], mine[1]]));
        let host = list(&["1 0 8:2 / / rw - ext4 /dev/b rw", "2 1 0:33 / /mnt rw - nfs4 a:/x rw"]);
        let new = |old: &[&str], host: &[Mount], root: u32| new_ones(&now, &View::from(list(old)), host, root).into_iter().map(|m| m.dev).collect::<Vec<_>>();
        assert_eq!(new(&[&own, volume], &host, 0), [61, 60]);
        // its root directory was not in the list of a quick first program, nor in that of the host
        assert_eq!((new(&[volume], &host, 50), new(&[volume], &host, 0)), (vec![61, 60], vec![61, 50, 60]));
        // another kind, with the number of one that is gone; and what nobody had
        assert_eq!(new(&[&own, "37 36 8:1 /v /data rw - xfs /dev/a rw", mine[1]], &[], 50), [8 << 20 | 1, 8 << 20 | 2, 33, 60]);
    }

    /// `mount -t tmpfs x /` in a container that may do it, and an overlay of its own there: its processes have the root directory that they had, and the kernel starts its files on the host as before.
    #[test]
    fn a_mount_on_the_root_directory() {
        let (memory, other) = ("40 36 0:70 / / rw - tmpfs x rw", "41 40 0:71 / / rw - overlay overlay rw,lowerdir=/x,upperdir=/usr/bin,workdir=/y");
        let system = |kind: &str, dev| What::System { kind: kind.into(), from: "x".into(), error: Some(0), dev: Some(dev) };
        for l in [&[memory][..], &[memory, other], &["41 36 0:71 / / rw - overlay overlay rw,lowerdir=/x,upperdir=/usr/bin,workdir=/y"]] {
            let mut t = Try::one();
            let k = t.w.table.of_space(70).unwrap();
            t.w.table.sees(k, View::from(vec![mount(&overlay()).unwrap()]));
            [("tmpfs", 70), ("overlay", 71)].into_iter().for_each(|(kind, dev)| _ = t.does(P, system(kind, dev)));
            t.w.table.sees(k, View::from([&overlay()[..]].iter().chain(l).map(|l| mount(l).unwrap()).collect()));
            let cmd = format!("{}/cmd", UPPER);
            assert_eq!(t.runs(P + 500, 2, &cmd, "x", 8 << 20 | 2, on_host()), [format!("ESCAPE sign=runs_on_host file=\"{}\" by=\"kernel\"", cmd)], "{:?}", l);
            // a program of the host does not lie in the layer that somebody in there says he has
            assert_eq!(t.runs(P + 501, 2, "/usr/bin/x", "x", 8 << 20 | 2, on_host()), none(), "{:?}", l);
            // that overlay is gone, and the next one has its number: that says nothing of the one of the container
            t.does(1, system("overlay", 71));
            assert_eq!(t.runs(P + 502, 1, "/proc/self/fd/6", "x", 50, Is { by_kernel: false, ..on_host() }), ["ESCAPE sign=runs_on_host file=\"/proc/self/fd/6\""], "{:?}", l);
            // what was written into its layer, and what lies on these mounts, is told (another overlay is a volume like any other file system)
            let from = [(50, OVERLAY), (70, TMPFS), (71, OVERLAY)].map(|(dev, magic)| {
                t.child(P + 1, P, 70);
                t.runs(P + 1, P, "/bin/evil", "evil", dev, Is { magic, known: true, upper: magic == OVERLAY, changed: 2_000_000_000, ..is(11, 70) });
                t._checks.try_iter().last().map(|c| origin(c.view.as_deref(), c.started, Eyes::of(0, 0, 0), &c.p, Some(&c.ran)).0)
            });
            assert_eq!(from, [Some(From::Written), Some(From::Memory), Some(From::Volume)], "{:?}", l);
        }
    }

    /// The first program of a container has another root directory by the time that somebody looks. What the container lies on the list of the mounts of the host says, if it is new enough: that was
    /// mounted a moment ago. And it is asked again a second later.
    #[test]
    fn a_first_program_that_is_quick() {
        let (me, second) = (std::process::id() as i32, Duration::from_secs(1));
        let of = |pid: i32, read: Instant| {
            let mut t = Try::new();
            t.w.mounts = (read, Vec::new());
            t.container(11, "a", pid, mnt_of(pid));
            let k = t.w.table.of_space(mnt_of(pid)).unwrap();
            let c = &t.w.table.containers[&k];
            let part = c.view.as_ref().unwrap().part.clone();
            (!t.w.mounts.1.is_empty(), c.mounted.is_some(), part)
        };
        // (one that goes on for so long that it is not over before the question)
        let (old, new) = (Instant::now() - second + second / 10, Instant::now() + second * 60);
        let there = image::below_root("/usr", |pid| [of(pid, old), of(pid, new)]);
        // (that of this machine is no overlay, so nobody knows what is above "/usr")
        let part = || Some("/usr".to_string());
        assert!(there.as_ref().map_or(true, |t| *t == [(true, true, part()), (false, true, part())]), "{:?}", there);
        let mut t = Try::new();
        t.w.mounts = (old, Vec::new());
        let k = { t.container(11, "a", me, mnt_of(me)); t.w.table.of_space(mnt_of(me)).unwrap() };
        t.w.sees(k, View::of(me));
        assert_eq!((t.w.table.containers[&k].mounted.is_some(), t.w.table.containers[&k].view.as_ref().unwrap().part.clone()), (false, None));
        // a part of them, but with the overlay
        let mut v = View::from(vec![mount(&overlay()).unwrap()]);
        v.part = Some("/jail".into());
        t.w.sees(k, Some(v));
        assert!(t.w.table.containers[&k].mounted.is_none());
    }

    /// The host runs a file of a container by a way that does not say how the container calls it.
    #[test]
    fn what_the_host_has_run() {
        let d = std::env::temp_dir().join(format!("amod-host-ran-{}", std::process::id()));
        let own = d.to_str().unwrap();
        for f in ["l/bin/tool", "u/bin/evil"] {
            std::fs::create_dir_all(d.join(f).parent().unwrap()).unwrap();
            std::fs::write(d.join(f), f).unwrap();
        }
        let mut t = Try::one();
        let k = t.w.table.of_space(70).unwrap();
        t.w.table.sees(k, View::from(vec![mount(&format!("36 35 0:50 / / rw - overlay overlay rw,lowerdir={0}/l,upperdir={0}/u,workdir={0}/w", own)).unwrap()]));
        let of = Try::on_host;
        fn on_overlay(known: bool, own: u64) -> Is {
            Is { by_kernel: false, magic: OVERLAY, known, upper: own != 0, own, ..on_host() }
        }
        // a descriptor, and what is mounted somewhere else in other mounts: the kernel says in which layer the file is, or nobody does
        for (n, is, from) in [(6, on_overlay(true, 0), "image"), (7, on_overlay(true, 9), "written"), (8, on_overlay(false, 0), "unknown")] {
            assert_eq!([format!("/proc/self/fd/{}", n), format!("/mnt/{}/bin/tool", n)].map(|p| of(&mut t, &p, is)), [from; 2], "{}", n);
        }
        // (the host has a file at this path, too: that one says nothing)
        assert_eq!(of(&mut t, &std::env::current_exe().unwrap().to_string_lossy(), on_overlay(false, 0)), "unknown");
        // through a process of the container, but it lies on something else than its overlay: on a tmpfs, on a volume, or on another overlay
        let me = std::process::id() as i32;
        let c = t.w.table.containers.get_mut(&k).unwrap();
        (c.first, c.spaces.mnt, c.root) = (me, mnt_of(me), kernel_id("/proc/self/root").unwrap());
        t.w.table.runs(me, k, mnt_of(me), false);
        let dev = kernel_id("/proc/self/root").unwrap().0;
        t.w.sees(k, Some(View::from(vec![mount(&format!("36 35 {1}:{2} / / rw - overlay overlay rw,lowerdir={0}/l,upperdir={0}/u,workdir={0}/w", own, dev >> 20, dev & 0xfffff)).unwrap()])));
        let by = |magic: u64, dev: u32| What::Ran(Box::new((Began { at: 0, pid: P + 400, path: format!("/proc/{}/root/run/x", me).into(), then: Some(Then { ppid: 1, uid: 0, auid: u32::MAX, ses: u32::MAX, comm: b"x".to_vec(), file: (dev, 7), root: (1, 2), cwd: (1, 2), from: 4096, args: b"x".to_vec(), cut: false, name: b"x".to_vec(), dir: Vec::new() }) }, Is { magic, known: true, by_kernel: false, ..on_host() })));
        for (magic, dev, from) in [(TMPFS, 77, "memory"), (0xef53, 78, "volume"), (OVERLAY, dev, "image")] {
            t.w.told = Told::default();
            t.w.event(Event { at: t.at + 1, tid: P + 400, what: by(magic, dev) }, t.time);
            let all = SENT.with_borrow_mut(|s| std::mem::take(&mut s.1));
            assert!(all.len() == 1 && all[0].contains(&format!(" program={} ", from)), "{} {:?}", from, all);
        }
        // Tetragon does not say what it lies on, and the list of the mounts, which can be older, has only the overlay: then the file is asked. What is gone is one of the overlay
        let on = if image::seen_by(Eyes::of(me, me, mnt_of(me)), &format!("{}/l/bin/tool", own)).unwrap().1 == TMPFS { "memory" } else { "volume" };
        assert_eq!(["l/bin/tool", "l/bin/none"].map(|f| of(&mut t, &format!("/proc/{}/root{}/{}", me, own, f), Is { by_kernel: false, known: false, ..on_host() })), [on, "written"]);
        // ... or the link to it says where it lies on its own file system; the name that it was started by leads there, or to another one
        for (name, from) in [("l/bin/tool", on), ("l/bin/none", "image")] {
            t.w.told = Told::default();
            let called = crate::kernel::words(format!("/proc/{}/root{}/{}", me, own, name).as_bytes());
            assert_eq!(of(&mut t, &format!("{}/l/bin/tool", own), Is { mount: 36, called, ..on_overlay(false, 0) }), from, "{}", name);
        }
        t.w.told = Told::default();
        t.w.sees(k, Some(View::from(vec![mount(&format!("36 35 0:50 / / rw - overlay overlay rw,lowerdir={0}/l,upperdir={0}/u,workdir={0}/w", own)).unwrap()])));
        // by the directory of its layer: that is no overlay for the kernel
        let (tool, evil) = (format!("{}/l/bin/tool", own), format!("{}/u/bin/evil", own));
        let plain = Is { by_kernel: false, known: true, ..on_host() };
        assert_eq!([of(&mut t, &tool, plain), of(&mut t, &evil, plain)], ["image", "written"]);
        t.w.told = Told::default();
        assert_eq!(of(&mut t, &tool, Is { known: false, ..plain }), "image");
        // that of the container is gone, and the interpreter lies on another one that has its number now: what the kernel says of that is not meant for the script
        t.does(1, What::System { kind: "overlay".into(), from: "x".into(), error: Some(0), dev: Some(50) });
        let script = Is { called: crate::kernel::words(evil.as_bytes()), by_kernel: true, ..on_overlay(true, 0) };
        assert_eq!(of(&mut t, "/usr/bin/sh", script), "written");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// The root directory of a container can be one of the host (LXC, systemd-nspawn, an engine without overlayfs): what is older than the container came with it.
    #[test]
    fn what_the_host_has_run_out_of_a_directory() {
        let d = std::env::temp_dir().join(format!("amod-host-dir-{}", std::process::id()));
        let own = d.to_str().unwrap();
        std::fs::create_dir_all(d.join("r/bin")).unwrap();
        std::fs::write(d.join("r/bin/old"), "").unwrap();
        // (the time of a file can be a tick of the clock behind)
        let clock = nanos(now_s());
        std::thread::sleep(Duration::from_millis(30));
        std::fs::write(d.join("r/bin/new"), "").unwrap();
        let mut t = Try::one();
        let k = t.w.table.of_space(70).unwrap();
        t.w.table.containers.get_mut(&k).unwrap().started = Some((1, clock));
        t.w.table.sees(k, View::from(vec![mount(&format!("36 35 8:7 {}/r / rw - ext4 /dev/sda7 rw", own)).unwrap()]));
        t.w.mounts = (Instant::now(), vec![mount("1 0 8:7 / / rw - ext4 /dev/sda7 rw").unwrap()]);
        let me = std::process::id() as i32;
        let late = if image::seen_by(Eyes::of(me, me, mnt_of(me)), &format!("{}/r/bin/new", own)).unwrap().1 == TMPFS { "memory" } else { "written" };
        // the kernel starts it, or a process of the host; and nobody says when the file was changed, or the kernel does
        for by_kernel in [true, false] {
            for (known, changed) in [(false, 0), (true, 0), (true, i64::MAX)] {
                let is = Is { by_kernel, known, changed, ..on_host() };
                t.w.told = Told::default();
                assert_eq!(["old", "new", "none"].map(|f| t.on_host(&format!("{}/r/bin/{}", own, f), is)), ["image", late, "unknown"], "{:?}", (by_kernel, known, changed));
            }
            for known in [true, false] {
                t.w.told = Told::default();
                assert_eq!([("none", clock), ("other", clock + 1)].map(|(f, changed)| t.on_host(&format!("{}/r/bin/{}", own, f), Is { by_kernel, known, changed, ..on_host() })), ["image", "written"]);
            }
            // a script: what the kernel says is meant for its interpreter
            t.w.told = Told::default();
            let script = |f: &str, changed| Is { by_kernel, known: true, changed, called: crate::kernel::words(format!("{}/r/bin/{}", own, f).as_bytes()), ..on_host() };
            assert_eq!([script("old", clock + 1), script("new", clock)].map(|is| t.on_host("/usr/bin/sh", is)), ["image", late]);
        }
        // on a file system that the container has mounted it is as old as somebody likes
        t.does(P, What::System { kind: "fuse.x".into(), from: "x".into(), error: Some(0), dev: Some(50) });
        t.w.told = Told::default();
        assert_eq!(t.on_host(&format!("{}/r/bin/none", own), Is { known: true, changed: clock, ..on_host() }), "written");
        // when the container was started is not known
        (t.w.told, t.w.table.containers.get_mut(&k).unwrap().started) = (Told::default(), Some((1, 0)));
        assert_eq!(t.on_host(&format!("{}/r/bin/new", own), on_host()), "unknown");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Nobody tells the numbers of new file systems: a program on one that is not in the list lies on one that the container has made. Not one of the host, or of another container, that a process has
    /// gone to.
    #[test]
    fn in_the_mounts_of_another() {
        let mut t = Try::one();
        t.container(12, "b", P + 100, 71);
        t.told();
        let k = t.w.table.of_space(70).unwrap();
        t.w.table.sees(k, View::from(vec![mount(&overlay()).unwrap()]));
        t.does(P, What::System { kind: "nfs4".into(), from: "a:/x".into(), error: None, dev: None });
        let started = t.w.table.containers[&k].started.unwrap().1;
        // of the container; made by one of its processes; of a service of the host, where that is known; of the host; of the other container
        let me = std::process::id() as i32;
        t.w.table.host_too(mnt_of(me), me);
        for (n, (mnt, from)) in [(70, Some(From::Volume)), (90, Some(From::Volume)), (mnt_of(me), None), (HOST.mnt, None), (71, None)].into_iter().enumerate() {
            let pid = P + 1 + n as i32;
            t.child(pid, P, 70);
            if mnt != 70 {
                t.does(pid, What::Spaces { from: Box::new(is(11, 70).spaces), to: Box::new(Spaces { mnt, ..is(11, 70).spaces }), root: (1, 2) });
            }
            while t._checks.try_recv().is_ok() {}
            t.runs(pid, P, "/usr/bin/tool", "tool", 3, Is { magic: 0xef53, known: true, changed: started - 1, ..is(11, mnt) });
            let c = t._checks.try_iter().last();
            assert_eq!(c.map(|c| origin(c.view.as_deref(), c.started, Eyes::of(0, 0, 0), &c.p, Some(&c.ran)).0), from, "{}", mnt);
        }
        // what is newer than the container is told also of one of the host, with a view of nothing: the paths there are others
        t.child(P + 20, P, 70);
        t.does(P + 20, What::Spaces { from: Box::new(is(11, 70).spaces), to: Box::new(HOST), root: (1, 2) });
        t.runs(P + 20, P, "/usr/bin/tool", "tool", 3, Is { magic: 0xef53, known: true, changed: started + 1, ..is(11, HOST.mnt) });
        let c = t._checks.try_iter().last().unwrap();
        assert!(c.view.is_none() && c.p.exe == b"/usr/bin/tool");
    }

    /// A service with BindPaths= has a directory of the image at another place, and a container in this one an overlay of its own: that the image has another file at this path, or none, says nothing of
    /// their scripts.
    #[test]
    fn a_directory_at_another_place() {
        use auditd_modular::cmdline::Line;
        let d = std::fs::canonicalize(std::env::temp_dir()).unwrap().join(format!("amod-place-{}", std::process::id()));
        let own = d.to_str().unwrap().to_string();
        // the layers can lie on two file systems: then stat(2) has the number of one of these for a file, and not that of the overlay
        let other = std::path::Path::new("/dev/shm").join(d.file_name().unwrap());
        for f in ["l/opt/app/run.sh", "l/opt/app2/run.sh", "l/opt/app3/run.sh", "in/l/x/inner.sh"] {
            std::fs::create_dir_all(d.join(f).parent().unwrap()).unwrap();
            std::fs::write(d.join(f), f).unwrap();
        }
        let two = std::fs::create_dir_all(other.join("x")).is_ok() && std::fs::metadata(&other).unwrap().dev() != std::fs::metadata(&d).unwrap().dev();
        let now = nanos(now_s());
        for lower in [Some(format!("{}/l", own)), Some(format!("{}:{}/l", other.display(), own)).filter(|_| two)].into_iter().flatten() {
            let seen = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
            let ask = |pid: i32, home: Id, started: i64, path: &str| {
                let dev = home.0;
                let v = View::from(vec![mount(&format!("36 35 {}:{} / / rw - overlay overlay rw,lowerdir={2},upperdir={3}/u,workdir={3}/w", dev >> 20, dev & 0xfffff, lower, own)).unwrap()]);
                let p = Proc { exe: b"/usr/bin/dash".to_vec(), line: Some(Line::told(format!("/bin/sh\0{}\0", path).as_bytes(), false)), cwd: Some(b"/".to_vec()), ..auditd_modular::procs::nobody(7) };
                // (no mount namespace has the number 1: that of the container is another one than that of this process)
                let eyes = Eyes { mnt: 1, home, ..Eyes::told(pid, pid, [0, pid]) };
                origin(Some(&v), started, eyes, &p, Some(&Ran::of(&Is { magic: OVERLAY, known: true, ..Is::default() }, now))).0
            };
            for x in ["u", "w", "m", "in/u", "in/w", "in/m"] {
                _ = std::fs::remove_dir_all(d.join(x));
                std::fs::create_dir_all(d.join(x)).unwrap();
            }
            let (at, low, dev) = (own.clone(), lower.clone(), seen.clone());
            let there = image::apart(move || if image::overlays(&at, &low) {
                let m = format!("{}/m", at);
                for dir in ["opt/new", "opt/none", "tmp/evil"] {
                    std::fs::create_dir_all(format!("{}/{}", m, dir)).unwrap();
                }
                std::fs::write(format!("{}/tmp/evil/run.sh", m), "evil").unwrap();
                for (from, to) in [("app2", "app"), ("app2", "new"), ("../tmp/evil", "app3"), ("../tmp/evil", "none")] {
                    image::puts("", &format!("{}/opt/{}", m, from), &format!("{}/opt/{}", m, to), libc::MS_BIND);
                }
                image::turns_to(&m);
                dev.store(kernel_id("/").unwrap().0, std::sync::atomic::Ordering::Relaxed);
            }, |pid| ["app", "new", "app3", "none"].map(|n| ask(pid, image::root_id(pid).unwrap(), now, &format!("/opt/{}/run.sh", n))));
            // (not every file system can have a layer)
            if there.is_none() || seen.load(std::sync::atomic::Ordering::Relaxed) == 0 {
                eprintln!("not tested: needs root, and layers on this file system");
                break;
            }
            assert_eq!(there, Some([From::Image, From::Image, From::Changed, From::Written]), "{}", lower);
            // the first process of the container is gone, and its number belongs to nobody: the one that was asked for has its own root directory
            let (at, low, dev) = (own.clone(), lower.clone(), seen.clone());
            let there = image::apart(move || {
                assert!(image::overlays(&at, &low));
                dev.store(kernel_id(&format!("{}/m", at)).unwrap().0, std::sync::atomic::Ordering::Relaxed);
                assert!(image::overlays(&format!("{}/in", at), &format!("{}/in/l", at)));
                image::turns_to(&format!("{}/in/m", at));
            }, |pid| [now + 60_000_000_000, now - 60_000_000_000].map(|started| ask(pid, (seen.load(std::sync::atomic::Ordering::Relaxed), 1), started, "/x/inner.sh")));
            let late = if lower.contains(':') { From::Written } else { From::Volume };
            assert_eq!(there, Some([From::Image, late]), "{}", lower);
            // a file of the run before, which is older than this start of the container: it is on its own overlay, by the path where it was written
            let (at, low) = (own.clone(), lower.clone());
            let there = image::apart(move || {
                assert!(image::overlays(&at, &low));
                image::turns_to(&format!("{}/m", at));
                std::fs::create_dir_all("/tmp/evil").unwrap();
                std::fs::write("/tmp/evil/run.sh", "evil").unwrap();
                image::puts("", "/tmp/evil", "/opt/app3", libc::MS_BIND);
            }, |pid| {
                let all = || ["/tmp/evil/run.sh", "/opt/app3/run.sh"].map(|f| ask(pid, image::root_id(pid).unwrap(), nanos(now_s()) + 60_000_000_000, f));
                // ... also when a thread has no time any more for the mounts of its process
                let late = std::thread::scope(|s| s.spawn(|| {
                    image::no_time_for(mnt_of(pid));
                    all()
                }).join().unwrap());
                [all(), late]
            });
            assert_eq!(there, Some([[From::Written, From::Changed]; 2]), "{}", lower);
        }
        _ = std::fs::remove_dir_all(&other);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A script, or a program that nobody but Tetragon has seen, under a mount that only its process has, or in a root directory of its own: the container has another file at this path, or none.
    #[test]
    fn a_file_that_only_one_process_has() {
        use auditd_modular::cmdline::Line;
        let d = std::fs::canonicalize(std::env::temp_dir()).unwrap().join(format!("amod-only-{}", std::process::id()));
        let own = d.to_str().unwrap().to_string();
        for f in ["bin/a.sh", "etc/b.sh", "jail/data/x.sh", "evil"] {
            for x in [&own, &format!("{0}/l{0}", own)] {
                std::fs::create_dir_all(std::path::Path::new(&format!("{}/{}", x, f)).parent().unwrap()).unwrap();
                std::fs::write(format!("{}/{}", x, f), "genuine").unwrap();
            }
        }
        std::fs::write(d.join("evil"), "evil").unwrap();
        let (me, now) = (std::process::id() as i32, nanos(now_s()));
        let lines = [format!("36 35 {} / / rw - overlay overlay rw,lowerdir={}/l,upperdir=/,workdir=/w", on(&own), own), format!("37 36 8:1 / {}/jail/data rw - ext4 /dev/sda1 rw", own)];
        let v = View::from(lines.iter().map(|l| mount(l).unwrap()).collect());
        let of_image = Ran::of(&Is { magic: OVERLAY, known: true, ..Is::default() }, now);
        let by = |eyes: Eyes, path: String, cwd: &str| {
            let p = Proc { exe: b"/usr/bin/dash".to_vec(), line: Some(Line::told(format!("/bin/sh\0{}\0", path).as_bytes(), false)), cwd: Some(cwd.into()), ..auditd_modular::procs::nobody(7) };
            let (from, path, _) = origin(Some(&v), now - 60_000_000_000, eyes, &p, Some(&of_image));
            (from, path.replacen(&own, "", 1))
        };
        let script = |pid: i32, path: String| by(Eyes::told(pid, if pid == 0 { me } else { pid }, [0, me]), path, "/");
        let all = |pid: i32| ["bin/a.sh", "etc/b.sh"].map(|f| script(pid, format!("{}/{}", own, f)));
        let image = [(From::Image, "/bin/a.sh".to_string()), (From::Image, "/etc/b.sh".to_string())];
        assert_eq!(all(me), image);
        let at = own.clone();
        let there = image::apart(move || {
            image::puts("", &format!("{}/evil", at), &format!("{}/bin/a.sh", at), libc::MS_BIND);
            image::puts("tmpfs", "x", &format!("{}/etc", at), 0);
            std::fs::write(format!("{}/etc/b.sh", at), "genuine").unwrap();
        }, all);
        assert!(there.as_ref().map_or(true, |t| *t == [(From::Changed, "/bin/a.sh".to_string()), (From::Memory, "/etc/b.sh".to_string())]), "{:?}", there);
        // it has deleted itself while it runs, on a mount of its own or with its directory: the first process of the container still has that of the image
        let at = own.clone();
        let there = image::apart(move || image::puts("tmpfs", "x", &format!("{}/etc", at), 0), all);
        assert!(there.as_ref().map_or(true, |t| *t == [(From::Image, "/bin/a.sh".to_string()), (From::Memory, "/etc/b.sh".to_string())]), "{:?}", there);
        std::fs::rename(d.join("bin"), d.join("was")).unwrap();
        assert_eq!([me, 0].map(|pid| script(pid, format!("{}/bin/a.sh", own))), [(From::Changed, "/bin/a.sh".to_string()), (From::Changed, "/bin/a.sh".to_string())]);
        assert_eq!(by(Eyes::default(), format!("{}/bin/a.sh", own), "/"), (From::Image, "/bin/a.sh".to_string()));
        std::fs::rename(d.join("was"), d.join("bin")).unwrap();
        // its file system lets nobody else look
        let shut = std::thread::scope(|s| s.spawn(|| {
            std::fs::set_permissions(d.join("etc"), std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
            unsafe { libc::setfsuid(65534) };
            all(me)
        }).join().unwrap());
        assert!(unsafe { libc::geteuid() } != 0 || shut == [(From::Image, "/bin/a.sh".to_string()), (From::Volume, "/etc/b.sh".to_string())], "{:?}", shut);
        // after chroot(2) it calls it by another path. That one is on a volume, which can be a tmpfs here, and it was written after the container was started
        let at = CString::new(format!("{}/jail", own)).unwrap();
        let volume = if image::seen_by(Eyes::of(me, me, mnt_of(me)), &format!("{}/evil", own)).unwrap().1 == TMPFS { From::Memory } else { From::Volume };
        let there = image::apart(move || assert_eq!(unsafe { libc::chroot(at.as_ptr()) }, 0), |pid| script(pid, "/data/x.sh".into()));
        assert!(there.as_ref().map_or(true, |t| *t == (volume, "/jail/data/x.sh".to_string())), "{:?}", there);

        // It had the root directory and the mounts of the container when it was started, and has others by now: another file is there by the same name, or none. And so it is for a name that begins in
        // the directory that it works in: that is known by the links of proc(5), from the top on
        std::fs::write(d.join("jail/evil"), "genuine").unwrap();
        for f in ["etc/new.sh", "etc/in", "jail/new.sh", "jail/bin/a.sh"] {
            std::fs::create_dir_all(d.join(f).parent().unwrap()).unwrap();
            std::fs::write(d.join(f), "evil").unwrap();
        }
        let changed = |at: String, how: fn(String)| image::apart(move || how(at), |pid| {
            let (own_now, was) = (Eyes::told(pid, pid, [0, me]), Eyes::told(pid, me, [0, me]));
            ([was, own_now].map(|e| ["etc/new.sh", "bin/a.sh"].map(|f| by(e, format!("{}/{}", own, f), "/").0)), [was, own_now].map(|e| by(e, "new.sh".into(), &format!("{}/etc", own))))
        });
        let new = || (From::Written, "/etc/new.sh".to_string());
        // (as if it had been there from the start: nobody has such a file in there)
        let there = changed(format!("{}/jail", own), |at| {
            let at = CString::new(at).unwrap();
            assert_eq!(unsafe { libc::chroot(at.as_ptr()) }, 0);
        });
        assert!(there.as_ref().map_or(true, |t| *t == ([[From::Written, From::Image], [From::Written, From::Written]], [new(), new()])), "{:?}", there);
        let there = changed(format!("{}/etc", own), |at| image::puts("tmpfs", "x", &at, 0));
        assert!(there.as_ref().map_or(true, |t| *t == ([[From::Written, From::Image], [From::Memory, From::Image]], [new(), (From::Memory, "/etc/new.sh".into())])), "{:?}", there);
        // it has ended, and had a root directory of its own: who has made it still has that; or nobody has, and it is told that nobody knows it
        let (at, first) = (CString::new(format!("{}/jail", own)).unwrap(), image::Another::new());
        let ended = |pid: i32| [pid, 0].map(|maker| ["/new.sh", "/bin/a.sh"].map(|f| by(Eyes::told(0, pid, [maker, first.0]), f.into(), "/")));
        let there = image::apart(move || assert_eq!(unsafe { libc::chroot(at.as_ptr()) }, 0), ended);
        // (with the mounts of the container it is the same)
        let same = image::below_root(&format!("{}/jail", own), ended);
        assert_eq!(same, there);
        let hidden = |f: &str| (From::Hidden, f.to_string());
        assert!(there.as_ref().map_or(true, |t| *t == [[(From::Written, "/jail/new.sh".to_string()), (From::Written, "/jail/bin/a.sh".to_string())], [hidden("/new.sh"), hidden("/bin/a.sh")]]), "{:?}", there);
        std::fs::remove_dir_all(d.join("jail/bin")).unwrap();
        // ... and when it has ended that name says nothing: nobody can say which file it was, and that is told
        let of_the_image = format!("{}/bin/a.sh", own);
        let ended = |(apart, path): (bool, &str)| {
            let p = Proc { exe: b"/usr/bin/dash".to_vec(), line: Some(Line::told(format!("/bin/sh\0{}\0", path).as_bytes(), false)), cwd: Some(b"/".to_vec()), ..auditd_modular::procs::nobody(7) };
            let eyes = Eyes { home: (50, 1), at: (0, if apart { (50, 7) } else { (50, 1) }), ..Eyes::default() };
            origin(Some(&v), now - 60_000_000_000, eyes, &p, Some(&of_image)).0
        };
        assert_eq!([(false, "/data/x.sh"), (true, "/data/x.sh"), (false, &of_the_image), (true, &of_the_image)].map(ended), [From::Written, From::Hidden, From::Image, From::Hidden]);

        // It had mounts of its own, and nobody has those any more: it has ended, and then it counts what the container has by this name; or it has changed them itself, and then nobody can say that it was
        // the file of the image. (No mount namespace has the number 1)
        let was = |pid: i32, file: &str| by(Eyes { at: (1, image::root_id(me).unwrap()), ..Eyes::told(pid, me, [0, me]) }, format!("{}/{}", own, file), "/").0;
        let files = ["jail/data/x.sh", "jail/data/none.sh", "etc/new.sh", "etc/none.sh", "etc/b.sh"];
        assert_eq!(files.map(|f| was(0, f)), [volume, From::Volume, From::Written, From::Written, From::Image]);
        assert_eq!(files.map(|f| was(me, f)), [volume, From::Volume, From::Written, From::Written, From::Hidden]);
        // so it is for the program itself, which can be called by a link
        std::os::unix::fs::symlink("a.sh", d.join("bin/link")).unwrap();
        let ended = |file: &str| {
            let p = Proc { exe: format!("{}/bin/{}", own, file).into(), live: false, line: Some(Line::told(b"x", false)), ..auditd_modular::procs::nobody(7) };
            let eyes = Eyes { at: (1, image::root_id(me).unwrap()), ..Eyes::told(0, me, [0, me]) };
            origin(Some(&v), now - 60_000_000_000, eyes, &p, Some(&Ran::of(&Is { magic: OVERLAY, ..Is::default() }, now))).0
        };
        assert_eq!(["a.sh", "link", "new"].map(ended), [From::Image, From::Image, From::Written]);
        // what the link to it has said (then the number of the file is known) begins at the top of its mounts, wherever its root directory was
        let ino = kernel_id(&format!("{}/bin/a.sh", own)).unwrap().1;
        let there = image::below_root(&format!("{}/jail", own), |pid| [ino, 0].map(|ino| {
            let p = Proc { exe: format!("{}/bin/a.sh", own).into(), live: false, at: At::Container, file: Some((0, ino)), line: Some(Line::told(b"x", false)), ..auditd_modular::procs::nobody(7) };
            origin(Some(&v), now - 60_000_000_000, Eyes::told(pid, pid, [0, me]), &p, Some(&Ran::of(&Is { magic: OVERLAY, ..Is::default() }, now))).0
        }));
        assert!(there.as_ref().map_or(true, |t| *t == [From::Image, From::Written]), "{:?}", there);
        // the first program of the container is a script of the image, which has gone on in another root directory
        let there = image::below_root(&format!("{}/jail", own), |pid| [pid, 0].map(|p| by(Eyes::alone(p, me), format!("{}/etc/b.sh", own), "/").0));
        assert!(there.as_ref().map_or(true, |t| *t == [From::Image; 2]), "{:?}", there);
        // (which mounts the container has is not known; and a class can always come from somewhere else)
        let eyes = Eyes { at: (1, image::root_id(me).unwrap()), ..Eyes::told(me, me, [0, me]) };
        assert_eq!(by(Eyes { mnt: 0, ..eyes }, format!("{}/jail/data/x.sh", own), "/").0, From::Hidden);
        let class = Proc { exe: b"/usr/bin/java".to_vec(), line: Some(Line::told(format!("java\0-cp\0{}/etc\0Main\0", own).as_bytes(), false)), cwd: Some(b"/".to_vec()), ..auditd_modular::procs::nobody(7) };
        assert_eq!(origin(Some(&v), now - 60_000_000_000, eyes, &class, Some(&of_image)).0, From::Unknown);

        // This program stands for one that is mounted over that of the image. The kernel has not said what it is: while it runs its file is asked
        let exe = std::fs::read_link("/proc/self/exe").unwrap().to_str().unwrap().to_string();
        let low = format!("{}/l{}", own, exe);
        std::fs::create_dir_all(std::path::Path::new(&low).parent().unwrap()).unwrap();
        std::fs::write(&low, "genuine").unwrap();
        let program = |dev: &str, live: bool, started: i64, is: Option<Is>| {
            let v = View::from(vec![mount(&format!("36 35 {} / / rw - overlay overlay rw,lowerdir={1}/l,upperdir={1}/u,workdir={1}/w", dev, own)).unwrap()]);
            let p = Proc { exe: exe.clone().into(), live, line: Some(Line::told(b"x", false)), cwd: Some(b"/".to_vec()), ..auditd_modular::procs::nobody(7) };
            origin(Some(&v), started, Eyes::of(me, me, mnt_of(me)), &p, is.map(|i| Ran::of(&i, now)).as_ref()).0
        };
        std::fs::create_dir_all(d.join("u")).unwrap();
        for is in [Some(Is { magic: OVERLAY, ..Is::default() }), None] {
            // on another file system it is new, or older than the container: a volume that the list of the mounts lacks
            assert_eq!((program(&on(&exe), true, now, is), program("0:50", true, 1, is), program("0:50", true, now, is)), (From::Changed, From::Volume, From::Image), "{:?}", is);
            // it has ended: only its name is left
            assert_eq!(program("0:50", false, 1, is), From::Image, "{:?}", is);
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A program that is called like the mark of the kernel, beside one of the image without that. The layer is "/" here, as above.
    #[test]
    fn a_name_that_ends_like_the_mark() {
        use auditd_modular::cmdline::Line;
        let d = std::env::temp_dir().join(format!("amod-mark-{}", std::process::id()));
        let own = d.to_str().unwrap();
        let low = format!("{0}/l{0}", own);
        for x in [own, &low] {
            std::fs::create_dir_all(format!("{}/bin", x)).unwrap();
        }
        for f in [format!("{}/bin/ls", low), format!("{}/bin/ls (deleted)", own), format!("{}/bin/gone (deleted)", low)] {
            std::fs::write(f, "x").unwrap();
        }
        let v = View::from([&format!("36 35 {} / / rw - overlay overlay rw,lowerdir={}/l,upperdir=/,workdir=/w", on(own), own)[..]].iter().map(|l| mount(l).unwrap()).collect());
        let (me, now) = (std::process::id() as i32, nanos(now_s()));
        let (eyes, nobody) = (Eyes::of(me, me, mnt_of(me)), Eyes::of(0, 0, 0));
        let number = std::fs::metadata(format!("{}/bin/ls (deleted)", own)).unwrap().ino();
        let of_image = std::fs::metadata(format!("{}/bin/ls", low)).unwrap().ino();
        let of = |eyes: Eyes, ino: u64, live: bool, is: Option<&Is>| {
            let p = Proc { exe: format!("{}/bin/ls (deleted)", own).into(), file: Some((0, ino)), live, line: Some(Line::told(b"x", false)), cwd: Some(b"/".to_vec()), ..auditd_modular::procs::nobody(7) };
            let (from, path, _) = origin(Some(&v), now - 60_000_000_000, eyes, &p, is.map(|i| Ran::of(i, now)).as_ref());
            (from, path.strip_prefix(own).map_or(path.clone(), str::to_string))
        };
        let (upper, lower) = (Is { magic: OVERLAY, known: true, upper: true, changed: now, ..Is::default() }, Is { magic: OVERLAY, known: true, ..Is::default() });
        // what the kernel has seen, what Tetragon tells, and when something is asked later
        let ways = [Some(&upper), Some(&Is { known: false, ..upper }), None];
        let evil = || (From::Written, "/bin/ls (deleted)".to_string());
        assert_eq!(ways.map(|is| of(eyes, number, true, is)), [evil(), evil(), evil()]);
        // it has ended, also with another number than the kernel has; and nobody is left to look with
        let changed = || (From::Changed, "/bin/ls".to_string());
        assert_eq!((ways.map(|is| of(eyes, number, false, is)), ways.map(|is| of(eyes, 1, false, is))), ([evil(), evil(), evil()], [changed(), changed(), changed()]));
        assert_eq!((ways.map(|is| of(nobody, number, false, is)), ways.map(|is| of(nobody, of_image, false, is))), ([changed(), changed(), changed()], [changed(), evil(), evil()]));
        // it had ended before it could be read: this is how it was called when it started; and its file is gone, too
        let told = |is: Option<&Is>, exe: String| {
            let p = Proc { exe: exe.into(), file: Some((0, 1)), at: At::Container, live: false, line: Some(Line::told(b"x", false)), cwd: Some(b"/".to_vec()), ..auditd_modular::procs::nobody(7) };
            origin(Some(&v), now - 60_000_000_000, eyes, &p, is.map(|i| Ran::of(i, now)).as_ref())
        };
        assert_eq!(ways.map(|is| told(is, format!("{}/bin/ls (deleted)", own)).0), [From::Written; 3]);
        std::fs::remove_file(format!("{}/bin/ls (deleted)", own)).unwrap();
        assert_eq!((ways.map(|is| told(is, format!("{}/bin/ls (deleted)", own)).0), told(None, "/memfd:x (deleted)".into())), ([From::Written; 3], (From::Memory, "/memfd:x".into(), false)));
        // the one of the image, which was removed; and the file of that name beside it is another one
        assert_eq!((of(eyes, 1, true, Some(&lower)), of(eyes, of_image, true, None), of(eyes, of_image | 3 << 60, false, None)), ((From::Image, "/bin/ls".into()), (From::Image, "/bin/ls".into()), (From::Image, "/bin/ls".into())));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// `python3 DIR`, `node dist/main`, `java -cp DIR MAIN`: what the command line has is no file, and the one that runs is found with an end behind that. The layer is "/" here, as above.
    #[test]
    fn a_directory_and_a_name_without_its_end() {
        use auditd_modular::cmdline::Line;
        let d = std::fs::canonicalize(std::env::temp_dir()).unwrap().join(format!("amod-ends-{}", std::process::id()));
        let own = d.to_str().unwrap();
        let put = |of_image: bool, f: &str, text: &str| {
            for x in [own.to_string(), format!("{0}/l{0}", own)].into_iter().take(1 + of_image as usize) {
                let f = format!("{}/{}", x, f);
                std::fs::create_dir_all(std::path::Path::new(&f).parent().unwrap()).unwrap();
                std::fs::write(f, text).unwrap();
            }
        };
        for image in [true, false] {
            let at = if image { "app" } else { "evil" };
            for f in ["py/__main__.py", "dist/main.js", "dist/data.json", "one/index.js", "two/package.json", "two/lib/start.js", "two/index.js", "three/package.json", "three/index.json", "four/package.json", "four/index.js", "classes/org/x/Main.class", "a/B.class", "app.jar"] {
                let text = match f {
                    "two/package.json" => r#"{"name": "x", "main": "lib/start"}"#,
                    "three/package.json" => r#"{"name": "x"}"#,
                    "four/package.json" => r#"{"main": "gone"}"#,
                    _ => "x",
                };
                put(image, &format!("{}/{}", at, f), text);
            }
        }
        let v = View::from(vec![mount(&format!("36 35 {} / / rw - overlay overlay rw,lowerdir={}/l,upperdir=/,workdir=/w", on(own), own)).unwrap()]);
        let (me, now) = (std::process::id() as i32, nanos(now_s()));
        let of = |exe: &str, args: &str, cwd: &str| {
            let p = Proc { exe: exe.into(), line: Some(Line::told(args.replace('@', own).replace(' ', "\0").as_bytes(), false)), cwd: Some(cwd.replace('@', own).into()), ..auditd_modular::procs::nobody(7) };
            let is = Ran::of(&Is { magic: OVERLAY, known: true, ..Is::default() }, now);
            let (from, path, _) = origin(Some(&v), now - 60_000_000_000, Eyes::told(me, me, [0, me]), &p, Some(&is));
            (from, path.replacen(own, "", 1))
        };
        let (python, node, java) = ("/usr/bin/python3", "/usr/local/bin/node", "/usr/lib/jvm/bin/java");
        for (exe, args, file) in [
            (python, "python3 @/~/py", "py/__main__.py"), (python, "python3 @/~/py/", "py/__main__.py"), (python, "python3 py", "py/__main__.py"),
            (node, "node @/~/dist/main", "dist/main.js"), (node, "node dist/main", "dist/main.js"), (node, "node dist/data", "dist/data.json"), (node, "node one", "one/index.js"), (node, "node .", "~"),
            (node, "node two", "two/lib/start.js"), (node, "node two/", "two/lib/start.js"), (node, "node @/~/three", "three/index.json"),
            (java, "java -cp @/~/classes:@/~/lib/* org.x.Main", "classes/org/x/Main.class"), (java, "java -cp classes:lib org.x.Main", "classes/org/x/Main.class"), (java, "java a.B", "a/B.class"), (java, "java -jar @/~/app.jar", "app.jar"),
        ] {
            for (at, from) in [("app", From::Image), ("evil", From::Written)] {
                // nothing is there that can run: something was there, for the directory is in the layer that is written to
                let is = if file == "~" { (From::Written, format!("/{}", at)) } else { (from, format!("/{}/{}", at, file)) };
                assert_eq!(of(exe, &args.replace('~', at), &format!("@/{}", at)), is, "{} {}", args, at);
            }
        }
        // one that was put into a directory of the image
        put(false, "app/a/__main__.py", "x");
        assert_eq!(of(python, "python3 a", "@/app"), (From::Written, "/app/a/__main__.py".into()));
        // What package.json names is there no more: it has run, or an older Node.js has taken index.js
        assert_eq!(of(node, "node four", "@/app"), (From::Hidden, "/app/four/gone".into()));
        // ... by its whole name, and where ".." leads for Node.js: that is not where the link does. Of a list nothing is taken, and an empty text is none
        std::os::unix::fs::symlink(d.join("evil/two/lib"), d.join("app/link")).unwrap();
        let start = format!("{}/evil/two/lib/start.js", own);
        for (text, file) in [(format!(r#"{{"main": "{}"}}"#, start), (From::Written, "/evil/two/lib/start.js")), (r#"{"main": "../link/../dist/main"}"#.into(), (From::Image, "/app/dist/main.js")),
                             (r#"{"main": ["lib/start"], "x": {"main": 5}}"#.into(), (From::Image, "/app/two/index.js")), (r#"{"main": ""}"#.into(), (From::Image, "/app/two/index.js"))] {
            put(false, "app/two/package.json", &text);
            assert_eq!(of(node, "node two", "@/app"), (file.0, file.1.to_string()), "{}", text);
        }
        assert_eq!(of(node, "node link/../dist/main.js", "@/app"), (From::Image, "/app/dist/main.js".into()));
        // nobody can say what it has named: it is no JSON, one version of Node.js reads it so and the next one does not, it is too long, or came through a pipe
        for text in ["{", r#"{"main": "lib/start", "main": "gone"}"#, r#"{"ma\u0069n": "lib/start"}"#, &format!(r#"{{"main": "lib/start", "x": "{}"}}"#, "x".repeat(PACKAGE))] {
            put(false, "app/two/package.json", text);
            assert_eq!(of(node, "node two", "@/app"), (From::Hidden, "/app/two/package.json".into()), "{:.60}", text);
        }
        std::fs::remove_file(d.join("app/two/package.json")).unwrap();
        assert_eq!(unsafe { libc::mkfifo(CString::new(d.join("app/two/package.json").to_str().unwrap()).unwrap().as_ptr(), 0o600) }, 0);
        assert_eq!(of(node, "node two", "@/app"), (From::Hidden, "/app/two/package.json".into()));
        // a class that is not in the first place can be in another one
        assert_eq!((of(java, "java -cp @/app/lib:@/app/classes org.x.Main", "/").0, of(java, "java org.x.Gone", "@/app").0), (From::Unknown, From::Unknown));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// What ran puts something else into its own place, so that it looks as if nothing had run there.
    #[test]
    fn no_file_is_there_any_more() {
        use auditd_modular::cmdline::Line;
        let d = std::fs::canonicalize(std::env::temp_dir()).unwrap().join(format!("amod-none-{}", std::process::id()));
        let own = d.to_str().unwrap();
        for x in ["u", "l/bin", "l/kept", "data/dir", "data/kept"] {
            std::fs::create_dir_all(d.join(x)).unwrap();
        }
        std::fs::write(d.join("l/bin/of-image"), "x").unwrap();
        let pipe = |path: &str| assert_eq!(unsafe { libc::mkfifo(CString::new(d.join(path).to_str().unwrap()).unwrap().as_ptr(), 0o600) }, 0);
        pipe("data/pipe");
        // this directory stands for the root directory of the container, for what is there now, and the layers lie beside that
        let line = |dev: &str| format!("36 35 {0} / / rw - overlay overlay rw,lowerdir={1}/l,upperdir={1}/u,workdir={1}/w", dev, own);
        let (me, now) = (std::process::id() as i32, nanos(now_s()));
        let of = |lines: &[&str], by: &str, path: &str| {
            let v = View::from(lines.iter().map(|l| mount(&l.replace('@', own)).unwrap()).collect());
            let p = Proc { exe: by.into(), line: Some(Line::told(format!("x\0{}\0", path.replace('@', own)).as_bytes(), false)), cwd: Some(b"/".to_vec()), ..auditd_modular::procs::nobody(7) };
            let is = Ran::of(&Is { magic: OVERLAY, known: true, ..Is::default() }, now);
            origin(Some(&v), now, Eyes::told(me, me, [0, me]), &p, Some(&is)).0
        };
        // where the image has nothing, or a file, or the same directory; and in the last one something was changed
        let low = format!("{0}/l{0}/data", own);
        std::fs::create_dir_all(format!("{}/kept", low)).unwrap();
        ["dir", "pipe"].iter().for_each(|f| std::fs::write(format!("{}/{}", low, f), "x").unwrap());
        let root = line(&on(own));
        for by in ["/usr/bin/dash", "/usr/bin/python3", "/usr/local/bin/node"] {
            assert_eq!(["@/data", "@/data/dir", "@/data/pipe", "@/data/kept"].map(|p| of(&[&root], by, p)), [From::Unknown, From::Changed, From::Changed, From::Unknown], "{}", by);
        }
        std::fs::create_dir_all(format!("{0}/u{0}/data/kept", own)).unwrap();
        assert_eq!(["@/data", "@/data/kept"].map(|p| of(&[&root], "/usr/bin/dash", p)), [From::Written; 2]);
        // on a volume, in the memory, on a root directory that is no overlay, and when nobody knows what that is
        let ways = [("37 36 8:1 / @/data rw - ext4 /dev/b rw", From::Volume), ("37 36 0:51 / @/data rw - tmpfs x rw", From::Memory)];
        for (more, from) in ways {
            assert_eq!(["@/data/dir", "@/data/pipe", "@/data/gone"].map(|p| of(&[&root, more], "/usr/bin/dash", p)), [from; 3], "{}", more);
        }
        let plain = format!("36 35 {} /x / rw - ext4 /dev/b rw", on(own));
        assert_eq!([&[&plain[..]][..], &[]].map(|l| ["@/data/dir", "@/data/pipe", "@/data/gone"].map(|p| of(l, "/usr/bin/dash", p))), [[From::Written; 3]; 2]);
        // the standard input, as this process has it, and other descriptors: whatever they are, that is no file
        let (reads, _to) = std::io::pipe().unwrap();
        let fd = std::os::fd::AsRawFd::as_raw_fd(&reads);
        assert_eq!([format!("/dev/fd/{}", fd), format!("/proc/self/fd/{}", fd)].map(|p| of(&[&root, "37 36 0:51 / /dev rw - tmpfs x rw"], "/usr/bin/bash", &p)), [From::Unknown; 2]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Its file system lets nobody else look (FUSE, NFS). An overlay is none of these; and a user can have a whole container on one.
    #[test]
    fn a_file_that_nobody_may_see() {
        use auditd_modular::cmdline::Line;
        if unsafe { libc::geteuid() } != 0 {
            return eprintln!("not tested: needs root");
        }
        let d = std::fs::canonicalize(std::env::temp_dir()).unwrap().join(format!("amod-shut-{}", std::process::id()));
        std::fs::create_dir_all(d.join("data")).unwrap();
        std::fs::write(d.join("data/x.sh"), "x").unwrap();
        std::fs::set_permissions(d.join("data"), std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let own = d.to_str().unwrap();
        let (root, volume) = ("36 35 0:50 / / rw - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w", format!("37 36 0:61 / {}/data rw - nfs4 a:/x rw", own));
        let me = std::process::id() as i32;
        let of = |lines: &[&str]| {
            let v = View::from(lines.iter().map(|l| mount(l).unwrap()).collect());
            let p = Proc { exe: b"/usr/bin/dash".to_vec(), line: Some(Line::told(format!("sh\0{}/data/x.sh\0", own).as_bytes(), false)), cwd: Some(b"/".to_vec()), ..auditd_modular::procs::nobody(7) };
            // (the thread that asks begins with the rights of this one)
            std::thread::scope(|s| s.spawn(|| {
                unsafe { libc::setfsuid(65534) };
                origin(Some(&v), 1, Eyes::of(me, me, mnt_of(me)), &p, Some(&Ran::of(&Is { magic: OVERLAY, known: true, ..Is::default() }, 1))).0
            }).join().unwrap())
        };
        assert_eq!([of(&[root]), of(&[root, &volume]), of(&["36 35 0:50 / / rw - fuse.fuse-overlayfs fuse-overlayfs rw"])], [From::Volume, From::Hidden, From::Unknown]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// The time for the files of a container is used up: nobody knows when a file on a volume was changed. That is no reason to call it new, but it is told; and not when nobody is left to look with.
    #[test]
    fn a_file_that_nobody_asked_for() {
        use auditd_modular::cmdline::Line;
        let d = std::env::temp_dir().join(format!("amod-volume-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("check.sh"), "#!/bin/sh\n").unwrap();
        let of = |most: Option<Duration>, me: i32| {
            let own = d.to_str().unwrap().to_string();
            // each thread has a time of its own
            std::thread::spawn(move || {
                most.into_iter().for_each(image::may_wait);
                let v = View::from(["36 35 0:50 / / rw - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w", &format!("37 36 8:1 / {} rw - ext4 /dev/sda1 rw", own)[..]].iter().map(|l| mount(l).unwrap()).collect());
                let p = Proc { exe: b"/usr/bin/dash".to_vec(), line: Some(Line::told(format!("/bin/sh\0{}/check.sh\0", own).as_bytes(), false)), cwd: Some(b"/".to_vec()), ..auditd_modular::procs::nobody(7) };
                let now = nanos(now_s());
                // the container was started a minute after the script was written
                let c = Check { who: Who::default(), view: Some(Arc::new(v)), started: now + 60_000_000_000, eyes: Eyes::of(me, me, mnt_of(me)), p,
                                ran: Ran { magic: OVERLAY, known: true, at: now, ..Ran::default() } };
                c.tell(&mut Told::default());
                let from = origin(c.view.as_deref(), c.started, c.eyes, &c.p, Some(&c.ran)).0;
                (from, SENT.with_borrow(|s| s.1.iter().map(|l| l[l.find("from=").unwrap()..].split(' ').take(2).collect::<Vec<_>>().join(" ").replace(&own, "")).collect::<String>()))
            }).join().unwrap()
        };
        let me = std::process::id() as i32;
        assert_eq!((of(None, me), of(Some(Duration::ZERO), me)), ((From::Image, String::new()), (From::Unknown, "from=unknown file=\"/check.sh\"".into())));
        assert_eq!(of(None, i32::MAX), (From::Unknown, String::new()));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Is it a script or a program of its own? One that is gone by now cannot be read any more.
    #[test]
    fn what_kind_of_file() {
        use auditd_modular::cmdline::Line;
        let d = std::env::temp_dir().join(format!("amod-kind-{}", std::process::id()));
        let own = d.to_str().unwrap().to_string();
        std::fs::create_dir_all(d.join("l")).unwrap();
        [("marked", &b"#!/bin/sh\n"[..]), ("plain", b"echo x\n"), ("tool", b"\x7fELF")].into_iter().for_each(|(f, text)| std::fs::write(d.join(f), text).unwrap());
        let v = Arc::new(View::from(vec![mount(&format!("36 35 {} / / rw - overlay overlay rw,lowerdir={}/l,upperdir=/,workdir=/w", on(&own), own)).unwrap()]));
        let me = std::process::id() as i32;
        // `by`: what starts it, and with which arguments; its own program file is one of the image, unless that is itself the file
        let kind = |by: &str, args: &str, f: &str| {
            let (path, now) = (format!("{}/{}", own, f), nanos(now_s()));
            let exe = if by.is_empty() { path.clone() } else { by.to_string() };
            let p = Proc { exe: exe.into(), line: Some(Line::told(format!("x\0{}{}\0", args, path).as_bytes(), false)), cwd: Some(b"/".to_vec()), ..auditd_modular::procs::nobody(7) };
            let ran = Ran { magic: OVERLAY, known: true, upper: by.is_empty(), at: now, ..Ran::default() };
            SENT.with_borrow_mut(|s| s.1.clear());
            Check { who: Who::default(), view: Some(v.clone()), started: now, eyes: Eyes::of(me, me, mnt_of(me)), p, ran }.tell(&mut Told::default());
            SENT.with_borrow(|s| s.1.iter().map(|l| l[l.find("from=").unwrap()..].split(' ').take(3).collect::<Vec<_>>().join(" ").replace(&own, "")).collect::<String>())
        };
        let (sh, ld) = ("/usr/bin/dash", "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2");
        let of = |f: &str| [kind(sh, "", f), kind(ld, "", f), kind("", "", f)].map(|l| l.replacen("from=written ", "", 1).split(" pid=").next().unwrap().to_string());
        assert_eq!(of("marked"), ["file=\"/marked\" type=script"; 3]);
        assert_eq!(of("plain")[0], "file=\"/plain\" type=script");
        assert_eq!(of("tool"), ["file=\"/tool\" type=elf"; 3]);
        assert_eq!(of("gone")[0], "file=\"/gone\" type=script");
        assert!(["plain", "gone"].iter().all(|f| of(f)[1..].iter().all(|l| l.starts_with(&format!("file=\"/{}\"", f)) && !l.contains("type="))), "{:?} {:?}", of("plain"), of("gone"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// `docker exec -w DIR c sh x.sh`, and it has ended: its directory is known by that of the first process of the container, or by nobody.
    #[test]
    fn a_script_of_the_directory_of_another() {
        let mut t = Try::one();
        let me = std::process::id() as i32;
        let k = t.w.table.of_space(70).unwrap();
        t.w.table.containers.get_mut(&k).unwrap().first = me;
        let mut of = |n: i32, cwd: Id| {
            while t._checks.try_recv().is_ok() {}
            t.child(P + n, P, 70);
            let i = is(11, 70);
            let then = Then { ppid: P, uid: 0, auid: u32::MAX, ses: u32::MAX, comm: b"sh".to_vec(), file: (50, 7), root: i.root, cwd, from: 4096, args: b"sh\0x.sh\0".to_vec(), cut: false, name: b"sh".to_vec(), dir: Vec::new() };
            t.does(P + n, What::Ran(Box::new((Began { at: t.at + 10, pid: P + n, path: b"/bin/sh".to_vec(), then: Some(then) }, i))));
            t._checks.try_recv().ok().map(|c| c.p.ran("/bin/sh").path)
        };
        let own = auditd_modular::process::kernel_id("/proc/self/cwd").unwrap();
        assert_eq!((of(1, own), of(2, (50, 99))), (Some(format!("{}/x.sh", std::env::current_dir().unwrap().display())), Some("x.sh".into())));
    }

    /// Tetragon has not told that a program was started. That counts only in a container.
    #[test]
    fn a_start_that_is_not_told() {
        let mut t = Try::one();
        t.does(P, What::Born { new: P + 1, maker: P, flags: 0, group: 11, mnt: 0 });
        // the runtime on its way in: the control group is the container's, and the mounts are those of the host
        t.does(1, What::Born { new: P + 2, maker: 1, flags: 0, group: 11, mnt: HOST.mnt });
        // two that came in, and nothing has told where they are: this process, which runs, and one that is gone
        let own = std::process::id() as i32;
        for new in [own, 4711 << 10] {
            t.does(1, What::Born { new, maker: 1, flags: 0, group: 11, mnt: 0 });
        }
        for (pid, n) in [(P, 1), (P + 1, 1), (P + 2, 0), (1, 0), (P + 9, 0), (own, 1), (4711 << 10, 0)] {
            assert_eq!((t.does(pid, What::Untold), t.w.untold(), t.w.untold()), (none(), n, 0), "{}", pid);
        }
    }

    /// A program is started by a thread that is not the first of its process: the number of the thread is free then, and nothing says so.
    #[test]
    fn a_thread_that_starts_a_program() {
        let mut t = Try::one();
        t.does(P, What::Born { new: P + 1, maker: P, flags: 0, group: 11, mnt: 70 });
        t.does(P + 1, What::Born { new: P + 2, maker: P + 1, flags: CLONE_THREAD, group: 11, mnt: 70 });
        t.does(P + 1, What::Gone { tid: P + 1 });
        assert_eq!(t.runs(P + 1, P, "/usr/bin/x", "x", 50, Is { was: P + 2, ..is(11, 70) }), none());
        assert_eq!((t.w.table.task(P + 1).is_some(), t.w.table.task(P + 2)), (true, None));
        // a kernel that tells the numbers on their own, just before
        t.does(P + 1, What::Born { new: P + 3, maker: P + 1, flags: CLONE_THREAD, group: 11, mnt: 70 });
        t.does(P + 1, What::Gone { tid: P + 1 });
        assert_eq!((t.does(P + 3, What::Leads { pid: P + 1 }), t.runs(P + 1, P, "/usr/bin/y", "y", 50, is(11, 70))), (none(), none()));
        assert_eq!((t.w.table.task(P + 1).is_some(), t.w.table.task(P + 3)), (true, None));
        // the first process of the container does it: its maker is not in there, and nobody has come in. Also in one that is known by its mounts only
        for named in [true, false] {
            let mut t = Try::new();
            if named {
                t.container(11, "a", P, 70);
            } else {
                t.runs(P, P - 1, "/usr/bin/app", "app", 50, Is { init: true, ..is(0, 70) });
            }
            t.told();
            t.does(P, What::Born { new: P + 2, maker: P, flags: CLONE_THREAD, group: if named { 11 } else { 0 }, mnt: 70 });
            assert_eq!(t.does(P, What::Gone { tid: P }), none());
            assert_eq!(t.runs(P, P - 1, "/usr/bin/x", "x", 50, Is { was: P + 2, init: true, ..is(if named { 11 } else { 0 }, 70) }), none(), "{}", named);
            assert_eq!(t.does(P, What::Root { pivot: false }), ["ESCAPE sign=host_root"], "{}", named);
        }
    }

    /// docker:dind, kind: the engine that is in a container makes the groups of its own ones, and what runs there is of the outer one.
    #[test]
    fn an_engine_in_a_container() {
        let mut t = Try::one();
        t.does(P, What::Group { id: 12, path: format!("/system.slice/docker-{}.scope/docker/{}", "a".repeat(64), "b".repeat(64)), made: true, one: true });
        let born = |new, maker, mnt| What::Born { new, maker, flags: INTO_CGROUP, group: 12, mnt };
        assert_eq!((t.does(P, born(P + 1, P, 70)), t.runs(P + 1, P, "/usr/bin/runc", "runc init", 50, is(12, 70))), (none(), none()));
        let own = Spaces { mnt: 71, pid: 29, net: 23, ..is(12, 70).spaces };
        assert_eq!(t.does(P + 1, What::Spaces { from: Box::new(is(12, 70).spaces), to: Box::new(own), root: (50, 1) }), ["NAMESPACE spaces=mnt,pid,net"]);
        assert_eq!(t.runs(P + 1, P, "/usr/bin/app", "app", 50, Is { spaces: own, root: (50, 9), init: true, ..is(12, 71) }), none());
        // docker exec in there, and the files of its processes
        t.does(P, born(P + 2, P, 70));
        assert!(!t.does(P + 2, What::Spaces { from: Box::new(is(12, 70).spaces), to: Box::new(own), root: (50, 9) }).iter().any(|l| l.starts_with("ESCAPE")));
        assert_eq!(t.runs(P + 2, P, "/bin/sh", "sh", 50, Is { spaces: own, root: (50, 9), ..is(12, 71) }), none());
        assert_eq!(t.does(P, What::Way { of: P + 1, name: "root".into(), error: Some(0) }), none());
    }

    /// A process with the control groups of the host puts itself into the group of another container: what it makes there is still of its own one, and is told.
    #[test]
    fn in_the_group_of_another_one() {
        let mut t = Try::one();
        t.container(12, "b", P + 100, 71);
        t.told();
        let b = format!("/system.slice/docker-{}.scope", "b".repeat(64));
        assert_eq!(t.does(P, What::Moved { pid: P, id: 12, path: b.clone(), one: true }), [format!("ESCAPE sign=left_cgroup to=\"{}\"", b)]);
        t.does(P, What::Born { new: P + 1, maker: P, flags: 0, group: 12, mnt: 70 });
        // it starts a program, or not
        assert_eq!(t.runs(P + 1, P, "/usr/bin/x", "x", 50, is(12, 70)), none());
        t.does(P, What::Born { new: P + 2, maker: P, flags: 0, group: 12, mnt: 70 });
        for pid in [P + 1, P + 2] {
            assert_eq!(t.w.table.task(pid).map(|t| (t.of, t.enters)), t.w.table.task(P).map(|t| (t.of, false)));
            t.w.told = Told::default();
            assert_eq!(t.does(pid, What::Way { of: 4711 << 10, name: "root".into(), error: Some(0) }).len(), 1);
            assert_eq!(t.does(pid, What::Spaces { from: Box::new(is(12, 70).spaces), to: Box::new(Spaces { mnt: 333, ..is(12, 70).spaces }), root: (1, 2) }), ["ESCAPE sign=host_namespace spaces=mnt"]);
        }
    }

    /// Something harmless that hides the next act: only what really follows from it is left out.
    #[test]
    fn decoys() {
        let mut t = Try::one();
        let again = || What::Again { kind: "ext4".into(), from: "sda2".into() };
        let mount = |flags| What::Mount { from: "/x".into(), to: names("mnt"), flags };
        // a bind mount, and one mount of a file system: nothing follows from these
        assert_eq!((t.does(P, mount(BIND)), t.does(P, again())), (vec!["MOUNT type=bind source=\"/x\" to=\"/mnt\"".to_string()], vec!["MOUNT type=remount source=\"sda2\"".to_string()]));
        t.at += 2 * INNER;
        assert_eq!((t.does(P, mount(BIND | REMOUNT)).len(), t.does(P, What::Again { kind: "ext4".into(), from: "sdb2".into() }).len()), (1, 1));
        // one follows from a remount, and not two
        let other = |n: &str| What::Again { kind: "ext4".into(), from: n.into() };
        assert_eq!((t.does(P, What::Mount { from: String::new(), to: names("srv"), flags: REMOUNT }).len(), t.does(P, other("sdc2")), t.does(P, other("sdc3")).len()), (1, none(), 1));
        // on the overlay, in its layer, and a file of the same name somewhere else
        let on = |path: &str, magic, id| What::File { did: Did::Write, file: names(path), to: Names::default(), id, magic, dir: 0, outside: false };
        assert_eq!(t.does(P, on("etc/cron.d/x", OVERLAY, (50, 100))).len(), 1);
        assert_eq!((t.does(P, on("diff/etc/cron.d/x", 0xef53, (8 << 20 | 2, 5))), t.does(P, on("vol/etc/cron.d/x", 0xef53, (8 << 20 | 3, 5)))), (none(), none()));
        assert_eq!(t.does(P, on("vol/y/cron.d/x", 0xef53, (8 << 20 | 3, 6))).len(), 1);
        for (a, b, same) in [("passwd", "diff/passwd", true), ("etc/passwd", "a/etc/passwd", true), ("a/etc/passwd", "b/etc/passwd", false), ("a/b/etc/passwd", "a/etc/passwd", false), ("etc/passwd", "passwd", false), ("etc/passwd", "etc/shadow", false)] {
            assert_eq!(in_layer(&names(a), &names(b)), same, "{} {}", a, b);
        }
    }
}
