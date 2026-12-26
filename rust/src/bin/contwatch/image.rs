//! What a container is made of, and whether a program that runs in it came with its image.
//!
//! The files of an image never change: overlayfs shows them from layers that are only read, and puts what the container writes into a layer of its own.
//! A program from that layer was written, or changed, after the container was made. On any other file system the time of the last change of the file
//! (ctime, which no program can set) says whether it was there before the container started; but not on one that was mounted by what runs in the container, for
//! whoever serves a file system (FUSE, NFS) or has made its image (squashfs) chooses this time. This is the same question as "which package has this program?" on
//! the host, and it does not depend on a name.
//!
//! Whoever is in the container can have a file system of his own there that answers late, or never (FUSE). So another thread asks (patient()), each question has a time limit, and of
//! each minute only so much is waited for one container, and for all together. Where a program came from is `unknown` then, and that is told; what is not asked is counted, too
//! (`ALERT no answer`).
//! Sources: https://docs.kernel.org/filesystems/overlayfs.html ("Upper and Lower", "Metadata only copy up"), https://attack.mitre.org/techniques/T1610/,
//! mountinfo: proc_pid_mountinfo(5) https://man7.org/linux/man-pages/man5/proc_pid_mountinfo.5.html, openat2(2) (RESOLVE_BENEATH, RESOLVE_IN_ROOT),
//! inode(7) (ctime); the links of a process to its directories and files: proc_pid_cwd(5), proc_pid_root(5), proc_pid_fd(5); relative layers: https://github.com/containerd/containerd/blob/main/core/mount/mount_linux.go (compactLowerdirOption),
//! https://github.com/moby/moby/blob/master/daemon/graphdriver/overlay2/overlay.go (Get).

use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{CStr, CString};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use auditd_modular::process::{kernel_dev, lines, mount_point};
use auditd_modular::starts::Id;
use auditd_modular::told::number;
use crate::files::Names;
use crate::kernel::{BTRFS, OVERLAY, TMPFS};
use crate::posture::places;
use crate::table::{mnt_of, threads_of, Ran};

/// So far can the time of a file be behind, in nanoseconds: one hundredth of a second, the longest tick of the kernel's clock (time(7))
const TICK: i64 = 10_000_000;

/// The answer for a file that is larger is kept: it is compared as a whole, which can take a second
const LARGE: u64 = 8 << 20;
/// ... for so many of them
const KEPT: usize = 64;

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Mount {
    /// its own number, and that of the mount that it lies on
    pub(crate) id: u64,
    above: u64,
    /// the number of its file system, as the kernel has it
    pub(crate) dev: u32,
    /// the directory of the file system that is mounted
    pub(crate) root: String,
    pub(crate) point: String,
    pub(crate) kind: String,
    pub(crate) from: String,
    pub(crate) read_only: bool,
    /// of an overlay only
    options: String,
}

impl Mount {
    /// As statfs(2) has it; 0: neither overlay nor tmpfs.
    pub(crate) fn magic(&self) -> u64 {
        match &self.kind[..] {
            "overlay" => OVERLAY,
            "tmpfs" => TMPFS,
            _ => 0,
        }
    }
}

/// The mounts of a container, the later ones last.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct View {
    pub(crate) mounts: Vec<Mount>,
    /// The one that was its root directory when its first program started, and what that is made of. Something in there can mount another one on it, which the processes that are there do not notice,
    /// or put one in its place (pivot_root(2)): that is not what the container came with
    root: Option<Mount>,
    layers: Option<Layers>,
    /// Its root directory, as the links of /proc have it: "/", unless the runtime used chroot(2) in place of pivot_root(2)
    top: String,
    /// The list was read from a process with another root directory: it has only what is mounted below this one, and not what is beside it
    pub(crate) part: Option<String>,
    pub(crate) made: Made,
    /// about so many bytes of memory, see Table::sees()
    pub(crate) size: usize,
}

/// File systems that have no programs, or where the time of a file is the clock of this kernel. On all others it is what somebody likes: who serves it (FUSE, NFS), or has made the disk or the image
pub(crate) const TIMELY: &[&str] = &["tmpfs", "ramfs", "hugetlbfs", "devtmpfs", "devpts", "mqueue", "proc", "sysfs", "cgroup", "cgroup2", "debugfs", "tracefs", "securityfs", "bpf", "efivarfs", "configfs", "pstore", "fusectl", "binfmt_misc",
                                     "autofs", "rpc_pipefs", "selinuxfs", "nsfs", "pidfs"];

/// The numbers of the file systems that were mounted by what runs in a container, and on which the time of a file is what somebody likes; and whether there is one whose number was not told. The kernel has
/// a million numbers. A container has one such set, which all lists of its mounts share: also those that another thread still has.
#[derive(Clone, Debug, Default)]
pub(crate) struct Made(Arc<Mutex<(HashSet<u32>, bool)>>);

impl Made {
    fn set(&self) -> std::sync::MutexGuard<'_, (HashSet<u32>, bool)> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `dev`: its number, when that is known.
    pub(crate) fn adds(&self, dev: Option<u32>) {
        let mut s = self.set();
        s.1 |= dev.is_none();
        s.0.extend(dev);
    }

    pub(crate) fn has(&self, dev: u32) -> bool {
        self.set().0.contains(&dev)
    }

    pub(crate) fn unnumbered(&self) -> bool {
        self.set().1
    }

    pub(crate) fn none(&self) -> bool {
        let s = self.set();
        s.0.is_empty() && !s.1
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.set().0.len()
    }

    #[cfg(test)]
    pub(crate) fn clear(&self) {
        *self.set() = Default::default();
    }
}

impl PartialEq for Made {
    fn eq(&self, other: &Made) -> bool {
        Arc::ptr_eq(&self.0, &other.0) || *self.set() == *other.set()
    }
}

/// What a file is known by, as stat(2) and statfs(2) tell it.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Facts {
    /// When it was changed last, in nanoseconds of the time of the day. 0: nobody knows it. i64::MAX: its file system did not say so in time. It could be hiding something, so that counts as a moment ago
    pub(crate) changed: i64,
    len: u64,
    ino: u64,
    /// the kind of its file system, and the number of that; 0: not known
    pub(crate) magic: u64,
    dev: u32,
    /// whether it is a file, a directory, a pipe or something else (inode(7), S_IFMT); 0: not known
    kind: u32,
}

impl Facts {
    /// What the kernel has told of a program.
    pub(crate) fn told(changed: i64, magic: u64) -> Facts {
        Facts { changed, magic, ..Facts::default() }
    }

    /// ... which lies on the file system with this number.
    pub(crate) fn on(self, dev: u32) -> Facts {
        Facts { dev, ..self }
    }

    pub(crate) fn is_file(&self) -> bool {
        self.kind == libc::S_IFREG
    }

    pub(crate) fn is_dir(&self) -> bool {
        self.kind == libc::S_IFDIR
    }

    /// Of a directory, a pipe or a device only where it lies.
    fn of(f: &std::fs::File) -> Option<Facts> {
        let m = f.metadata().ok()?;
        let mut s: libc::statfs = unsafe { std::mem::zeroed() };
        let told = unsafe { libc::fstatfs(f.as_raw_fd(), &mut s) } == 0;
        let (len, changed) = if m.is_file() { moment(&m) } else { (0, 0) };
        Some(Facts { changed, len, ino: m.ino(), magic: if told { s.f_type as u64 } else { 0 }, dev: kernel_dev(m.dev()), kind: m.mode() & libc::S_IFMT })
    }
}

/// The length of a file, and when it was changed last.
fn moment(m: &std::fs::Metadata) -> (u64, i64) {
    (m.len(), m.ctime().saturating_mul(1_000_000_000).saturating_add(m.ctime_nsec()))
}

/// What came of it when somebody looked at a path.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Look {
    There,
    /// a directory, a pipe or a device
    NoFile,
    /// nothing is there any more
    Gone,
    /// its file system does not say what is there (FUSE). That of an image says it to the watcher, which may read all files
    Refused,
    /// there is nobody left to look with
    Nobody,
    /// there was no answer in time, or it was not asked for any more
    Silent,
}

/// What a process finds at a path.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Found {
    /// where it is, as the container calls it, with the links on the way resolved
    pub(crate) path: String,
    /// the name that it was found by
    pub(crate) name: String,
    pub(crate) is: Look,
    /// what it is known by; of one that is gone those of its directory
    pub(crate) file: Facts,
}

impl Found {
    /// Only its name is known.
    fn named(path: &str, is: Look) -> Found {
        Found { path: path.to_string(), name: path.to_string(), is, file: Facts::default() }
    }
}

/// Directories of the host.
#[derive(Clone, Debug, PartialEq)]
struct Layers {
    upper: PathBuf,
    /// the one on top first
    lower: Vec<PathBuf>,
    /// all of them were found
    all: bool,
    /// the number of the directory in which overlayfs makes a file ready before it gets its place ("work" in the one that `workdir` names); 0: not known
    work: u64,
    /// the name of the one that `workdir` names
    place: String,
}

/// Where the system has its own programs. A file there is not that of a container, although it can have such a directory, or all of the host, as a layer.
const SYSTEM: [&str; 6] = ["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64"];

/// What a layer has at a path.
enum There {
    File(std::fs::File),
    /// a directory, a link, or the device 0/0: what the layers below it have there does not count
    Other,
    Nothing,
    Unknown,
}

/// Where a program came from.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum From {
    Image,
    /// it is in no layer of the image
    Written,
    /// the image has another file there
    Changed,
    /// put into a volume, or a directory of the host, while the container runs
    Volume,
    /// in the memory only: tmpfs, memfd_create(2)
    Memory,
    /// nobody can tell
    Unknown,
    /// ... and that can be by intention
    Hidden,
}

impl From {
    pub(crate) fn name(self) -> &'static str {
        match self {
            From::Image => "image",
            From::Written => "written",
            From::Changed => "changed",
            From::Volume => "volume",
            From::Memory => "memory",
            From::Unknown | From::Hidden => "unknown",
        }
    }
}

/// So many mounts are looked at, and so many bytes of their names: of a container, and of the host. A process can make a hundred thousand of them in a
/// namespace of its own (/proc/sys/fs/mount-max, https://docs.kernel.org/admin-guide/sysctl/fs.html), with names of 4096 bytes.
const MOUNTS: (usize, usize) = (4096, 1 << 20);
pub(crate) const MOUNTS_OF_HOST: (usize, usize) = (32768, 8 << 20);
/// ... and so many are left to a container when the lists of all containers together take too much
const FEW: usize = 64;

/// Of each second so much time of the processor may it take to read the mounts of one namespace, and those of all; and for one list there is always so much, unless its own namespace has used up what it may.
/// An ordinary user can make very many mounts, and a thousand processes that have them, and each of these is asked for.
const LISTS: Duration = Duration::from_millis(50);
const ALL_LISTS: Duration = Duration::from_millis(250);
const ONE_LIST: Duration = Duration::from_millis(5);

/// Who reads a list has to wait for whoever makes mounts, or a copy of a mount namespace, in any other namespace of the host, too (namespace_sem, fs/namespace.c). An ordinary user can keep all others
/// waiting with that, for seconds, again and again. So the lists are read as a file of a container is (patient()), and all of them count as those of one: no mount namespace has this number.
const LISTED: u32 = 2;

/// How long the lists were read since then: that of each namespace, and all.
#[derive(Default)]
struct Reads {
    since: Option<Instant>,
    of: HashMap<u32, Duration>,
    all: Duration,
}

thread_local!(static READS: RefCell<Reads> = RefCell::default());

impl Reads {
    /// So long may a list of this namespace be read now.
    fn left(&mut self, mnt: u32) -> Duration {
        if self.since.map_or(true, |t| t.elapsed() >= Duration::from_secs(1)) {
            *self = Reads { since: Some(Instant::now()), ..Reads::default() };
        }
        let own = LISTS.saturating_sub(self.of.get(&mnt).copied().unwrap_or_default());
        if own.is_zero() { own } else { own.min(ALL_LISTS.saturating_sub(self.all).max(ONE_LIST)) }
    }

    fn took(&mut self, mnt: u32, time: Duration) {
        *self.of.entry(mnt).or_default() += time;
        self.all += time;
    }
}

/// A container begins with these mounts. Until then its runtime was in there, with all those of the host: what it took to read them does not count any more.
pub(crate) fn begins_anew(mnt: u32) {
    READS.with_borrow_mut(|r| r.of.remove(&mnt));
}

/// The time of the processor that this thread has used (clock_gettime(2)). What else the host has to do does not count.
pub(crate) fn used() -> Duration {
    let mut t: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) };
    Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
}

/// The mounts of a process line by line, for as long as this thread may work on them, and may wait for them.
struct List {
    lines: Option<Box<dyn Iterator<Item = String>>>,
    since: Instant,
    began: Duration,
    may: Duration,
    n: usize,
    /// the time is over: what was not found can be in the rest
    cut: bool,
}

impl List {
    /// None of them: there is no time.
    fn none() -> List {
        List { lines: None, since: Instant::now(), began: Duration::ZERO, may: Duration::ZERO, n: 0, cut: true }
    }

    /// For a thread that somebody waits for (patient()); the others have ask_list().
    fn of(pid: i32, may: Duration) -> List {
        List { lines: Some(Box::new(lines(format!("/proc/{}/mountinfo", pid)))), since: Instant::now(), began: used(), may, n: 0, cut: false }
    }
}

impl Iterator for List {
    type Item = String;

    fn next(&mut self) -> Option<String> {
        self.n += 1;
        self.cut |= self.n % 64 == 0 && (used().saturating_sub(self.began) >= self.may || self.since.elapsed() >= PATIENCE);
        if self.cut { None } else { self.lines.as_mut()?.next() }
    }
}

/// Asks something of the mounts of a process. When there is no time for them, or they do not come in time, `f` is asked with a list that has none and was cut.
fn ask_list<T: Send + 'static>(pid: i32, f: impl Fn(&mut List) -> T + Clone + Send + 'static) -> T {
    // for those of the host there is always time
    let (mnt, host) = (mnt_of(pid), pid == 1);
    let may = if host { Duration::MAX } else { READS.with_borrow_mut(|r| r.left(mnt)) };
    let read = f.clone();
    let got = Some(may).filter(|m| !m.is_zero()).and_then(|may| patient(LISTED, PATIENCE, move || {
        let mut l = List::of(pid, may);
        (read(&mut l), used().saturating_sub(l.began))
    }));
    if !host {
        READS.with_borrow_mut(|r| r.took(mnt, got.as_ref().map_or(may, |g| g.1)));
    }
    got.map_or_else(|| f(&mut List::none()), |g| g.0)
}

/// The mounts of a process. Of too many the root directory is still looked for: what lies on that is asked for most. None: there was no time for them.
pub(crate) fn mounts(pid: i32, most: (usize, usize)) -> Option<Vec<Mount>> {
    ask_list(pid, move |list| {
        let (mut all, mut size, mut root) = (Vec::new(), 0, false);
        for l in list.by_ref() {
            let is_root = l.split(' ').nth(4) == Some("/");
            if all.len() >= most.0 || size >= most.1 {
                if root {
                    break;
                }
                if !is_root {
                    continue;
                }
            }
            (size, root) = (size + l.len(), root || is_root);
            all.extend(mount(&l));
        }
        Some(all).filter(|all| !all.is_empty() || !list.cut)
    })
}

/// Those with these numbers, as far as a process has them.
pub(crate) fn mounts_with(pid: i32, mut ids: Vec<u64>) -> Vec<Mount> {
    ids.sort_unstable();
    ids.dedup();
    ask_list(pid, move |list| {
        let is = |l: &String| l.split(' ').next().and_then(|n| n.parse().ok()).map_or(false, |n| ids.contains(&n));
        list.filter(is).take(ids.len()).filter_map(|l| mount(&l)).collect()
    })
}

/// The number of the file system of this kind that a process has mounted last from there. None: it is not known.
pub(crate) fn mounted_from(pid: i32, kind: &str, from: &str) -> Option<u32> {
    let (kind, from) = (kind.to_string(), from.to_string());
    ask_list(pid, move |list| {
        let last = list.by_ref().filter(|l| l.contains(&kind)).filter_map(|l| mount(&l)).filter(|m| m.kind == kind && m.from == from).last();
        last.filter(|_| !list.cut).map(|m| m.dev)
    })
}

/// Does a process have an overlay with this number twice at the same place?
pub(crate) fn on_itself(pid: i32, dev: u32) -> bool {
    let dev = format!("{}:{}", dev >> 20, dev & 0xfffff);
    ask_list(pid, move |list| {
        let mut places = HashSet::new();
        list.filter(|l| l.split(' ').nth(2) == Some(&dev) && l.contains(" - overlay ")).any(|l| !places.insert(number(l.split(' ').nth(4))))
    })
}

/// The root directory of a process as the kernel names it. Of a btrfs stat(2) has another number than that; it is in the list of the mounts (proc_pid_mountinfo(5)). For a thread that somebody waits for
/// (patient()).
pub(crate) fn root_id(pid: i32) -> Option<Id> {
    let root = format!("/proc/{}/root", pid);
    let f = Facts::of(&held(&root, libc::O_DIRECTORY).ok()?)?;
    let listed = || { let id = mount_id(&root)?; List::of(pid, LISTS).filter_map(|l| mount(&l)).find(|m| m.id == id) };
    Some((Some(f.magic).filter(|m| *m == BTRFS).and_then(|_| listed()).map_or(f.dev, |m| m.dev), f.ino))
}

/// The number of the mount that a file lies on. The file system is not asked: it may not answer. statx(2) has it since Linux 5.8, this one since 3.15
/// (proc_pid_fdinfo(5)).
pub(crate) fn mount_id(path: &str) -> Option<u64> {
    mount_below(&held(path, 0).ok()?)
}

fn mount_below(f: &std::fs::File) -> Option<u64> {
    let info = std::fs::read_to_string(format!("/proc/thread-self/fdinfo/{}", f.as_raw_fd())).ok()?;
    info.lines().find_map(|l| l.strip_prefix("mnt_id:"))?.trim().parse().ok()
}

/// `36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw,errors=continue`
pub(crate) fn mount(line: &str) -> Option<Mount> {
    let (a, b) = line.split_once(" - ")?;
    let a: Vec<&str> = a.split(' ').collect();
    let mut b = b.splitn(3, ' ');
    let (major, minor) = a.get(2)?.split_once(':')?;
    let text = |s: &str| mount_point(s).to_string_lossy().into_owned();
    let kind = b.next()?.to_string();
    Some(Mount { id: a.first()?.parse().ok()?, above: a.get(1)?.parse().ok()?, dev: major.parse::<u32>().ok()? << 20 | minor.parse::<u32>().ok()?, root: text(a.get(3)?), point: text(a.get(4)?), read_only: a.get(5)?.split(',').any(|o| o == "ro"),
                 from: text(b.next()?), options: b.next().filter(|_| kind == "overlay").unwrap_or("").to_string(), kind })
}

/// The one that a path leads to: the deepest, and of two on the same directory the later one.
pub(crate) fn covering<'a>(mounts: &'a [Mount], path: &str) -> Option<&'a Mount> {
    mounts.iter().filter(|m| below(path, &m.point)).max_by_key(|m| m.point.len())
}

/// ... and how the file system that is mounted there calls it.
pub(crate) fn on_its_disk<'a>(mounts: &'a [Mount], path: &str) -> Option<(&'a Mount, String)> {
    let m = covering(mounts, path)?;
    Some((m, format!("{}{}", m.root.trim_end_matches('/'), path[m.point.trim_end_matches('/').len()..].trim_end_matches('/'))))
}

/// Is it this directory, or in it?
pub(crate) fn below(path: &str, dir: &str) -> bool {
    dir == "/" || path.strip_prefix(dir).map_or(false, |r| r.is_empty() || r.starts_with('/'))
}

/// The directories that an overlay is made of, as they were named when it was mounted.
#[derive(Default)]
struct Named {
    upper: Option<PathBuf>,
    lower: Vec<PathBuf>,
    work: Option<PathBuf>,
}

/// "lowerdir=/a:/b,upperdir=/c": a colon or a comma that belongs to a name has a backslash before it. A kernel that was given each layer by itself writes
/// "lowerdir+=/a,lowerdir+=/b" (overlayfs.rst, "Specifying layers via lowerdir+ and datadir+").
fn named(options: &str) -> Option<Named> {
    let mut parts = vec![String::new()];
    let mut it = options.chars();
    while let Some(c) = it.next() {
        match c {
            '\\' => parts.last_mut()?.extend(['\\', it.next()?]),
            ',' => parts.push(String::new()),
            c => parts.last_mut()?.push(c),
        }
    }
    let plain = |s: &str| {
        let mut out = String::new();
        let mut it = s.chars();
        while let Some(c) = it.next() {
            out.push(if c == '\\' { it.next().unwrap_or('\\') } else { c });
        }
        mount_point(&out)
    };
    let Named { mut upper, mut lower, mut work } = Named::default();
    for p in &parts {
        // a \ooo of mountinfo is written once more by overlayfs, so a name is made plain twice
        if let Some(u) = p.strip_prefix("upperdir=") {
            upper = Some(plain(u));
        } else if let Some(w) = p.strip_prefix("workdir=") {
            work = Some(plain(w));
        } else if let Some(l) = p.strip_prefix("lowerdir+=") {
            lower.push(plain(l));
        } else if let Some(l) = p.strip_prefix("lowerdir=") {
            let mut one = String::new();
            let mut it = l.chars().peekable();
            while let Some(c) = it.next() {
                match c {
                    '\\' => one.extend(['\\', it.next()?]),
                    ':' => {
                        // "::" begins the layers that hold only data
                        if !one.is_empty() {
                            lower.push(plain(&std::mem::take(&mut one)));
                        }
                    }
                    c => one.push(c),
                }
            }
            lower.push(plain(&one));
        }
    }
    Some(Named { upper, lower, work })
}

/// The directories of the host that this overlay shows, without the links on the way, and whether files there are only read. `root`: the directory of the overlay that is meant.
/// A name that does not begin with "/" is meant from the directory of the engine, which is that one for a service.
pub(crate) fn made_of(m: &Mount, root: &str) -> Vec<(String, bool)> {
    let Some(n) = named(&m.options) else { return Vec::new() };
    let all = n.upper.into_iter().map(|d| (d, false)).chain(n.lower.into_iter().map(|d| (d, true)));
    let all: Vec<(PathBuf, bool)> = all.map(|(d, reads)| (Path::new("/").join(d).join(root.trim_start_matches('/')), reads)).collect();
    let real = { let all = all.clone(); move || all.into_iter().map(|(d, reads)| (std::fs::canonicalize(&d).unwrap_or(d), reads)).collect() };
    patient(0, PATIENCE, real).unwrap_or(all).into_iter().map(|(d, reads)| (d.to_string_lossy().into_owned(), reads)).collect()
}

fn layers(options: &str) -> Option<Layers> {
    let Named { upper, lower, work } = named(options)?;
    let upper = upper?;
    // relative ones: the engine was in the directory that has all layers
    let homes = upper.ancestors().skip(1).take(3).map(Path::to_path_buf).chain(["/var/lib/docker/overlay2", "/var/lib/containers/storage/overlay"].map(PathBuf::from)).collect::<Vec<_>>();
    let whole = |p: PathBuf| if p.is_absolute() { Some(p) } else { homes.iter().map(|h| h.join(&p)).find(|x| x.is_dir()) };
    let n = lower.len();
    let lower: Vec<PathBuf> = lower.into_iter().filter_map(whole).collect();
    let work = work.and_then(whole).unwrap_or_default();
    let place = work.file_name().map_or(String::new(), |n| n.to_string_lossy().into_owned());
    let work = std::fs::symlink_metadata(work.join("work")).map_or(0, |m| m.ino());
    Some(Layers { upper: whole(upper)?, all: n > 0 && lower.len() == n, lower, work, place })
}

/// A file below a directory, whatever links a container has put on the way (RESOLVE_BENEATH, RESOLVE_NO_SYMLINKS: a link at the end is itself what is
/// found), or, with `inside`, as a process sees it that has the directory as its root. Never a pipe or a device: they are opened without waiting, and
/// looked at first. `of`: whose `/proc/self` it is, for the links of proc(5) are followed then; 0: nobody's.
fn open_below(dir: &Path, path: &str, inside: bool, of: Option<i32>) -> std::io::Result<std::fs::File> {
    open_from(held(dir, libc::O_DIRECTORY)?, path, inside, of)
}

/// ... below this one.
fn open_from(d: std::fs::File, path: &str, inside: bool, of: Option<i32>) -> std::io::Result<std::fs::File> {
    let path = path.trim_start_matches('/');
    let p = CString::new(if path.is_empty() { "." } else { path })?;
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_CLOEXEC | if inside { 0 } else { libc::O_NOFOLLOW }) as u64;
    how.resolve = if inside { libc::RESOLVE_IN_ROOT | libc::RESOLVE_NO_MAGICLINKS } else { libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS };
    let fd = unsafe { libc::syscall(libc::SYS_openat2, d.as_raw_fd(), p.as_ptr(), &how, std::mem::size_of::<libc::open_how>()) };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        return match e.raw_os_error() {
            // EAGAIN: something was renamed or mounted while a ".." was followed, and whoever is in there can do that all the time
            Some(libc::ENOSYS | libc::EAGAIN) => walk(d, path, inside, of),
            // with another root directory openat2(2) follows no link of proc(5), and `self` is nothing for one that has no number in there
            Some(libc::ELOOP | libc::ENOENT) if of.is_some() => walk(d, path, inside, of),
            _ => Err(e),
        };
    }
    Ok(unsafe { std::fs::File::from(OwnedFd::from_raw_fd(fd as i32)) })
}

/// The same part by part, for a kernel that has no openat2(2) (before Linux 5.6), for a path that it does not follow to the end, and for the links of proc(5).
fn walk(dir: std::fs::File, path: &str, inside: bool, of: Option<i32>) -> std::io::Result<std::fs::File> {
    let refused = |e: i32| Err(std::io::Error::from_raw_os_error(e));
    let parts = |p: &[u8]| p.split(|b| *b == b'/').rev().map(<[u8]>::to_vec).collect::<Vec<_>>();
    let open = |at: &std::fs::File, name: &CStr, how: i32| {
        let fd = unsafe { libc::openat(at.as_raw_fd(), name.as_ptr(), libc::O_PATH | libc::O_CLOEXEC | how) };
        if fd < 0 { Err(std::io::Error::last_os_error()) } else { Ok(unsafe { std::fs::File::from(OwnedFd::from_raw_fd(fd)) }) }
    };
    let number = |f: &std::fs::File| f.metadata().map(|m| (m.dev(), m.ino()));
    let on_proc = |f: &std::fs::File| {
        let mut s: libc::statfs = unsafe { std::mem::zeroed() };
        unsafe { libc::fstatfs(f.as_raw_fd(), &mut s) == 0 && s.f_type as i64 == libc::PROC_SUPER_MAGIC as i64 }
    };
    // the way from the root directory, or from where a link of proc(5) has led to
    let root = dir.try_clone()?;
    let (mut way, mut todo, mut links) = (vec![dir], parts(path.as_bytes()), 0);
    while let Some(part) = todo.pop() {
        match &part[..] {
            b"" | b"." => continue,
            b".." if !inside && way.len() == 1 => return refused(libc::EXDEV),
            b".." => {
                if way.len() > 1 {
                    way.pop();
                } else if of.is_some() && number(&way[0])? != number(&root)? {
                    way[0] = open(&way[0], c"..", libc::O_DIRECTORY)?;
                }
                // above the root directory there is only itself
                continue;
            }
            _ => {}
        }
        let (own, name, last) = (part == b"self" || part == b"thread-self", CString::new(part)?, todo.iter().all(|p| p.is_empty() || p == b"."));
        let at = &way[way.len() - 1];
        let f = open(at, &name, libc::O_NOFOLLOW)?;
        if !f.metadata()?.is_symlink() || last && !inside {
            way.push(f);
            continue;
        }
        links += 1;
        if !inside || links > 40 {
            return refused(libc::ELOOP);
        }
        if let Some(pid) = of.filter(|_| on_proc(at)) {
            // only the links in the root directory of proc(5) have a path as others have: PROC_ROOT_INO of linux/proc_ns.h
            if number(at)?.1 != 1 {
                way = vec![open(at, &name, 0)?];
                continue;
            }
            if own {
                if pid == 0 {
                    return Err(std::io::Error::other("nobody's"));
                }
                way.push(held(format!("/proc/{}", pid), libc::O_DIRECTORY)?);
                continue;
            }
        }
        let mut to = vec![0u8; libc::PATH_MAX as usize];
        let n = unsafe { libc::readlinkat(f.as_raw_fd(), c"".as_ptr(), to.as_mut_ptr().cast(), to.len()) };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        to.truncate(n as usize);
        if to.starts_with(b"/") {
            way = vec![root.try_clone()?];
        }
        todo.extend(parts(&to));
    }
    let f = way.pop().unwrap();
    if path.ends_with('/') && !f.metadata()?.is_dir() {
        return refused(libc::ENOTDIR);
    }
    Ok(f)
}

/// Holds what is at a path of the host, or behind a link of proc(5), without asking its file system for it (open(2), O_PATH). `how`: also O_DIRECTORY.
fn held(path: impl AsRef<Path>, how: i32) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_CLOEXEC | how).open(path)
}

fn is_file(f: &std::fs::File) -> bool {
    f.metadata().map_or(false, |m| m.is_file())
}

/// A regular file that was found by open_below(), for reading.
fn readable(f: &std::fs::File) -> Option<std::fs::File> {
    f.metadata().ok().filter(|m| m.is_file())?;
    // the open files are those of the thread that asks (patient())
    std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC).open(format!("/proc/thread-self/fd/{}", f.as_raw_fd())).ok()
}

/// A file at a moment: its file system, its number, its length and when it was changed last, which nobody can set.
type Moment = (u64, u64, u64, i64);

/// What was found of two large files.
static KNOWN: Mutex<VecDeque<([Moment; 2], bool)>> = Mutex::new(VecDeque::new());

/// The same content. `sure`: the first one lies where nobody chooses its number and its time.
fn same(a: &std::fs::File, b: &std::fs::File, sure: bool) -> Option<bool> {
    let now = (auditd_modular::now_s() * 1e9) as i64;
    let both = [a.metadata().ok()?, b.metadata().ok()?].map(|m| (m.dev(), m.ino(), m.len(), m.ctime().saturating_mul(1_000_000_000).saturating_add(m.ctime_nsec())));
    if both[0].2 != both[1].2 {
        return Some(false);
    }
    // a time says no more of a change in the last moments: the clock of the files goes on by steps
    let keep = sure && both[0].2 > LARGE && both.iter().all(|m| m.3 < now - 1_000_000_000);
    if keep {
        if let Some(k) = KNOWN.lock().ok()?.iter().find(|k| k.0 == both) {
            return Some(k.1);
        }
    }
    let (mut a, mut b) = (readable(a)?, readable(b)?);
    let (mut x, mut y) = (vec![0; 64 << 10], vec![0; 64 << 10]);
    let equal = loop {
        let n = a.read(&mut x).ok()?;
        if n == 0 {
            break true;
        }
        b.read_exact(&mut y[..n]).ok()?;
        if x[..n] != y[..n] {
            break false;
        }
    };
    if keep {
        let mut k = KNOWN.lock().ok()?;
        k.push_front((both, equal));
        k.truncate(KEPT);
    }
    Some(equal)
}

/// About how much memory they take: each text is a piece of its own.
fn size<'a>(mounts: impl Iterator<Item = &'a Mount>) -> usize {
    mounts.map(|m| std::mem::size_of::<Mount>() + 5 * 16 + m.root.len() + m.point.len() + m.kind.len() + m.from.len() + 2 * m.options.len()).sum()
}

impl View {
    /// Those that are there, and the root directory that was there first.
    fn all(&self) -> impl Iterator<Item = &Mount> {
        self.mounts.iter().chain(&self.root)
    }

    /// The mount with this number.
    pub(crate) fn numbered(&self, id: u64) -> Option<&Mount> {
        self.all().find(|m| m.id == id)
    }

    /// Is the file system with this number an overlay that is mounted in there?
    pub(crate) fn is_overlay(&self, dev: u32) -> bool {
        self.all().any(|m| m.dev == dev && m.kind == "overlay")
    }

    /// Does this file lie in the directory that overlayfs keeps for itself? By the number of that; when it is not told (`dir` 0) by the names.
    pub(crate) fn works_in(&self, dir: u64, file: &Names) -> bool {
        self.layers.as_ref().map_or(false, |l| if dir != 0 { l.work == dir } else { file.up == "work" && file.up2 == l.place })
    }

    /// As a process of the container has it. None: it is gone, or there was no time to read it.
    pub(crate) fn of(pid: i32) -> Option<View> {
        let all = mounts(pid, MOUNTS)?;
        // after the list: a root directory that it gets in between is not taken for that of the container (Table::listed())
        let top = std::fs::read_link(format!("/proc/{}/root", pid)).map(|l| l.to_string_lossy().into_owned());
        // nothing is mounted below the one that it has by now
        let none = all.is_empty() && !matches!(top.as_deref(), Ok(t) if t != "/");
        (!none).then(|| View { top: top.unwrap_or("/".into()), ..View::from(all) })
    }

    pub(crate) fn from(mounts: Vec<Mount>) -> View {
        // what was mounted on the root directory is called "/" too, but it lies on that one, or on another one like itself
        let on: HashSet<u64> = mounts.iter().filter(|m| m.point == "/").map(|m| m.id).collect();
        let root = mounts.iter().find(|m| m.point == "/" && (m.above == m.id || !on.contains(&m.above))).cloned();
        View::with(root, mounts)
    }

    fn with(root: Option<Mount>, mounts: Vec<Mount>) -> View {
        let layers = root.as_ref().filter(|m| m.kind == "overlay").and_then(|m| layers(&m.options));
        View { size: size(mounts.iter().chain(&root)), mounts, root, layers, top: "/".into(), part: None, made: Made::default() }
    }

    /// Does this list begin with the root directory of the container? `dev`: the file system of that; 0: not known.
    pub(crate) fn begins_on(&self, dev: u32) -> bool {
        self.root.as_ref().map_or(false, |r| dev == 0 || r.dev == dev)
    }

    /// Does it have the root directory that the links of /proc call "/"? Or that one, which a runtime has used that has only chroot(2)
    pub(crate) fn is_top(&self, link: &Path) -> bool {
        link == Path::new(&self.top)
    }

    /// The list of a process that has another root directory by now than the container (chroot(2), pivot_root(2)): it begins there. `dev`: the overlay that was the root directory of the container when its
    /// first program started, which the host mostly has as well.
    pub(crate) fn seen_from(self, dev: u32, host: &[Mount]) -> View {
        let is = |m: &&Mount| dev != 0 && m.dev == dev && m.kind == "overlay";
        let on_host = host.iter().find(is);
        // it began with that one all the same: the list was read just before
        let whole = self.root.iter().any(|m| is(&m) && m.root == "/");
        // the path of the host is in front of those of the container when its runtime has used chroot(2)
        let top = on_host.map_or("", |m| &m.point).trim_end_matches('/');
        let top = if below(&self.top, top) { top.to_string() } else { String::new() };
        let at = if whole { "" } else { self.top[top.len()..].trim_end_matches('/') };
        // (a list that begins somewhere else, and nobody has that directory mounted: then it is not known what the container is made of)
        let own = || self.root.clone().filter(|r| at.is_empty() && (dev == 0 || r.dev == dev));
        let root = self.mounts.iter().find(is).or(on_host).map(|m| Mount { point: "/".into(), ..m.clone() }).or_else(own);
        let part = (!at.is_empty() || !whole && root != self.root).then(|| at.to_string());
        let point = |p: &str| if at.is_empty() { p.to_string() } else { format!("{}{}", at, p.trim_end_matches('/')) };
        let mounts = self.mounts.iter().map(|m| Mount { point: point(&m.point), ..m.clone() }).collect();
        View { top: if top.is_empty() { "/".into() } else { top }, part, ..View::with(root, mounts) }
    }

    /// A list that was read after this one: what was the root directory first stays that, and so does what a part does not say.
    pub(crate) fn after(mut self, first: &View) -> View {
        if let Some(at) = &self.part {
            let beside = first.mounts.iter().filter(|m| !below(&m.point, at)).cloned();
            self.mounts = beside.chain(std::mem::take(&mut self.mounts)).collect();
            self.part = self.part.filter(|_| first.part.is_some());
        }
        if first.root.is_some() {
            (self.root, self.layers, self.top) = (first.root.clone(), first.layers.clone(), first.top.clone());
        }
        View { size: size(self.mounts.iter().chain(&self.root)), ..self }
    }

    /// The first ones only, and the root directory. None: there are no more.
    pub(crate) fn cut(&self) -> Option<View> {
        let root = self.root.as_ref().map(|m| m.id);
        let few = || self.mounts.iter().enumerate().filter(|(i, m)| *i < FEW || Some(m.id) == root).map(|(_, m)| m.clone()).collect();
        (self.mounts.len() > FEW + 1).then(|| View { made: self.made.clone(), part: self.part.clone(), ..View::from(few()).after(self) })
    }

    /// Does the program of a process lie on one of the mounts that it has? A runtime that has made a container and waits in there is still the program of the
    /// host, whatever it calls itself, for only execve(2) changes that, or criu(8), which gives a process that it restores the program it had. None: it has none.
    pub(crate) fn runs_inside(pid: i32) -> Option<bool> {
        View::runs_in(pid, pid)
    }

    /// ... on one of those that this other process has? After chroot(2) the list of one has only those below its new root directory, and not what that lies on.
    pub(crate) fn runs_in(pid: i32, other: i32) -> Option<bool> {
        View::has(other, mount_id(&format!("/proc/{}/exe", pid))?)
    }

    /// Does this process have the mount with this number? None: there are too many of them to say it.
    pub(crate) fn has(pid: i32, id: u64) -> Option<bool> {
        let (there, cut) = ask_list(pid, move |list| (list.any(|l| l.split(' ').next().and_then(|n| n.parse().ok()) == Some(id)), list.cut));
        let there = there || mount_id(&format!("/proc/{}/root", pid)) == Some(id);
        Some(there).filter(|t| *t || !cut)
    }

    /// The directory that a process works in lies on none of the mounts that it has: it was given one of the host, and all others are above that one.
    /// Of a process with a root directory below that of the container (chroot(2)) the list has only what is mounted in there, and not what that one lies on.
    /// `host`: the mounts of the host. They say it of a process that has more mounts than there is time for.
    pub(crate) fn works_outside(pid: i32, host: &[Mount]) -> bool {
        let of = |what: &str| mount_id(&format!("/proc/{}/{}", pid, what));
        let Some(id) = of("cwd").filter(|id| of("root") != Some(*id)) else { return false };
        let (there, n, cut) = ask_list(pid, move |list| {
            let mut n = 0;
            let there = list.any(|l| {
                n += 1;
                l.split(' ').next().and_then(|n| n.parse().ok()) == Some(id)
            });
            (there, n, list.cut)
        });
        !there && if cut { host.iter().any(|m| m.id == id) } else { n > 0 }
    }

    /// Is this the root directory of the container, by the link of proc(5) and the number of its file system?
    pub(crate) fn is_root(&self, link: &Path, dev: u32) -> bool {
        self.is_top(link) && self.root.as_ref().map_or(false, |r| r.dev == dev)
    }

    /// The number of the overlay that is its root directory; 0: that is none.
    pub(crate) fn overlay(&self) -> u32 {
        self.root.as_ref().filter(|m| m.kind == "overlay").map_or(0, |m| m.dev)
    }

    /// Does the host have the same overlay mounted? Another one with this number has other layers. The first word can be changed: "rw", "ro".
    pub(crate) fn overlay_on(&self, host: &[Mount]) -> bool {
        let made = |m: &Mount| m.options.split_once(',').map(|o| o.1.to_string());
        self.root.as_ref().map_or(false, |r| host.iter().any(|m| m.dev == r.dev && made(m) == made(r)))
    }

    /// Is this file, that a process of the host runs, one of the container? On its overlay it is by whatever way it was reached (/proc/PID/root, the directory
    /// of the engine); or it lies in one of its layers, or in the directory of the host that is its root. A layer of an image is one of each container that is
    /// made from it, and of those that only read there one is as good as another: a process can see the names of its layers in its own list of mounts.
    pub(crate) fn holds(&self, dev: u32, path: &str, host: &[Mount]) -> bool {
        let Some(root) = &self.root else { return false };
        if root.kind == "overlay" {
            return dev != 0 && dev == root.dev || self.layers.as_ref().map_or(false, |l| l.have(Path::new(path)));
        }
        places(root.dev, &root.root, host).iter().any(|(_, d)| d != "/" && below(path, d))
    }

    /// Is it in a directory of the host that was given to the container to write to? Where the system has its own programs does not count, nor who has it all.
    pub(crate) fn shares(&self, path: &str, host: &[Mount]) -> bool {
        let Some((on, at)) = on_its_disk(host, path).filter(|_| !SYSTEM.iter().any(|d| below(path, d))) else { return false };
        let all = on_its_disk(host, "/").filter(|r| r.0.dev == on.dev);
        let has_all = |m: &Mount| all.as_ref().map_or(false, |r| below(if r.1.is_empty() { "/" } else { &r.1 }, &m.root));
        self.mounts.iter().any(|m| m.dev == on.dev && !m.read_only && m.point != "/" && below(&at, &m.root) && !has_all(m))
    }

    /// Where a file of this container came from that a process of the host runs, as far as its path says which one it is: by the directory where the host has the same
    /// overlay, by that of a layer, or by a directory of the host that the container has. `inside`: it leads through a process of the container, and this is what that one calls it.
    /// `known`, `whose`: as for shown().
    pub(crate) fn from_host(&self, path: &str, inside: Option<&str>, known: Option<Ran>, host: &[Mount], whose: u32) -> Option<From> {
        let below = |dir: &str| path.strip_prefix(dir.trim_end_matches('/')).filter(|r| r.starts_with('/'));
        let mounted = covering(host, path).filter(|m| m.dev == self.overlay() && m.root == "/").and_then(|m| below(&m.point));
        let own = mounted.or_else(|| below(self.layers.as_ref()?.upper.to_str()?));
        match own.or(inside) {
            Some(file) => match self.mount_of(file).filter(|m| own.is_none() && m.point != "/") {
                Some(m) => Some(if m.kind == "tmpfs" { From::Memory } else { From::Volume }),
                None => self.layers.as_ref().map(|_| self.from_layers(file, known, whose)),
            },
            None if self.layers.as_ref().map_or(false, |l| l.of_image().any(|d| is_in(d, Path::new(path)))) => Some(From::Image),
            None => self.shares(path, host).then_some(From::Volume),
        }
    }

    /// What is mounted where this file lies, for one that has the root directory of the container.
    pub(crate) fn mount_of(&self, path: &str) -> Option<&Mount> {
        covering(&self.mounts, path).filter(|m| m.point != "/").or(self.root.as_ref())
    }

    /// Was the file system with this number mounted by what runs in the container? One whose number was not told is not in the list of the mounts: that is older, or the mount is in a mount namespace of
    /// its own. The number can also be that of one that is gone by now: a mount without files that somebody likes to be old says nothing of a file on another kind of file system (`magic`).
    pub(crate) fn is_made(&self, dev: u32, magic: u64) -> bool {
        let listed = || self.all().any(|m| m.dev == dev && (magic == TMPFS || !TIMELY.contains(&&m.kind[..])));
        self.made.has(dev) || dev != 0 && self.made.unnumbered() && !listed()
    }

    /// Does this file lie on such a one?
    pub(crate) fn on_its_own(&self, path: &str, file: &Facts) -> bool {
        let own = match file.magic {
            // An overlay of a process alone (it is in no list) can show the files of such a one
            OVERLAY => self.made.has(file.dev) || file.dev != 0 && !self.made.none() && !self.is_overlay(file.dev),
            // stat(2) has the number of a part of it, and not that of the list of the mounts
            BTRFS => !self.made.none() && !self.all().any(|m| m.kind == "btrfs"),
            _ => self.is_made(file.dev, file.magic),
        };
        own || self.mount_of(path).map_or(false, |m| self.made.has(m.dev))
    }

    /// What a file on the overlay that is the root of the container is, by its path: the file in the layer that is written to, compared with that of the image.
    pub(crate) fn from_layers(&self, path: &str, known: Option<Ran>, whose: u32) -> From {
        self.shown(path, known, None, Box::new(|| None), whose).unwrap_or_else(|other| other)
    }

    /// The same. `known`: the kernel has seen it in that layer when it ran. `own`: what is known of the file that a process runs, or has at this path, and `itself`: how that is opened. One that has mounts of
    /// its own, or another root directory than the container, can have another file there than the overlay: then Err says where that one came from. So can the container itself, when the list of its mounts
    /// is a moment older. `whose`: as for patient().
    pub(crate) fn shown(&self, path: &str, known: Option<Ran>, own: Option<Facts>, itself: Itself, whose: u32) -> Result<From, From> {
        let Some(l) = self.layers.clone() else { return Ok(From::Unknown) };
        let (path, dev, alone) = (path.to_string(), self.overlay(), self.made.none());
        let ask = move || {
            let Some(own) = own.filter(|o| o.dev != 0) else { return Ok(l.from(&path, known, itself)) };
            // where the layers lie on several file systems a file has the number of its layer (overlayfs.rst, "Inode properties")
            if own.dev != dev && (own.magic != OVERLAY || l.on_one()) {
                return Err(if own.magic == TMPFS { From::Memory } else { From::Volume });
            }
            let of_image = match l.image(&path) {
                There::File(f) if own.is_file() => f,
                _ => return Ok(l.from(&path, known, itself)),
            };
            // On the overlay itself nobody chooses the number of a file, or its time. That of the image has those that it has in its layer. A copy that was changed can have the same number, but not
            // the same time.
            let sure = own.dev == dev || alone;
            if sure && of_image.metadata().map_or(false, |m| is_number(m.ino(), own.ino) && moment(&m) == (own.len, own.changed)) {
                return Ok(From::Image);
            }
            // whatever it was called before, and whatever is mounted there: what counts is the content
            Ok(itself().and_then(|f| same(&f, &of_image, sure)).map_or(From::Hidden, |same| if same { From::Image } else { From::Changed }))
        };
        // the layers of an image can be on a file system that fetches them from the registry as they are needed
        patient(whose, COMPARE, ask).unwrap_or(Ok(From::Unknown))
    }

    /// Is this directory one of the image, and nothing in it was changed? Then it was there all the time: for what is put somewhere its directory is copied into the layer that is written to, and
    /// for what is removed there is a mark.
    pub(crate) fn kept(&self, path: &str, dir: &Facts, whose: u32) -> bool {
        let Some(l) = self.layers.clone().filter(|_| dir.is_dir() && dir.dev == self.overlay()) else { return false };
        let path = path.to_string();
        patient(whose, COMPARE, move || matches!((l.at(&l.upper, &path), l.image(&path)), (There::Nothing, There::Other))).unwrap_or(false)
    }

    /// Something else may be at the path of a program by now: is what ran another file than the one that the image has there? By its content as long as it runs (`exe`: the link to
    /// it, as it was read before), after that by its number (`ran`; 0: not known). On an overlay that is the number of the file in the layer below, or of its copy.
    pub(crate) fn ran_another(&self, eyes: Eyes, exe: Option<&[u8]>, ran: u64, path: &str) -> bool {
        let Some(l) = self.layers.clone() else { return false };
        let (exe, path) = (exe.map(<[u8]>::to_vec), path.to_string());
        let ask = move || {
            let There::File(of_image) = l.image(&path) else { return false };
            let runs = |exe: Vec<u8>| same(&runs(eyes.pid, &exe)?, &of_image, false);
            let is = |f: &std::fs::File| f.metadata().map_or(true, |m| is_number(m.ino(), ran));
            exe.and_then(runs).map_or_else(|| ran != 0 && !is(&of_image) && !matches!(l.at(&l.upper, &path), There::File(f) if is(&f)), |same| !same)
        };
        patient(eyes.mnt, COMPARE, ask).unwrap_or(false)
    }

    /// What a process finds at this path, or, where no file is, with one of the `ends` behind it (program::Ran::ends()). A name alone is known when nobody is left to look with.
    pub(crate) fn find(&self, eyes: Eyes, path: &str, ends: &[String]) -> Found {
        let (name, top) = (path.to_string(), self.top.clone());
        let others: Vec<String> = ends.iter().map(|e| format!("{}{}", path.trim_end_matches('/'), e)).collect();
        let look = move || {
            let inside = |name: &str| name.strip_prefix(top.trim_end_matches('/')).filter(|p| p.starts_with('/')).unwrap_or(name).to_string();
            // as the kernel calls it, with a mark behind it when its name was removed: it can have another one still. A pipe has no name
            let of = |f: &std::fs::File| {
                let l = std::fs::read_link(format!("/proc/thread-self/fd/{}", f.as_raw_fd())).ok()?.to_string_lossy().into_owned();
                // a file can be called so, too: then it is there under the whole name
                let called = |name: &str| eyes.from_top().open(&inside(name)).and_then(|o| Some((o.metadata().ok()?, f.metadata().ok()?))).map_or(false, |(a, b)| (a.dev(), a.ino()) == (b.dev(), b.ino()));
                let gone = l.strip_suffix(" (deleted)").filter(|_| !called(&l)).map(|l| (l.to_string(), false));
                Some(gone.unwrap_or((l, true))).filter(|l| l.0.starts_with('/'))
            };
            let what = |f: std::fs::File, name: &str| {
                let (file, link) = (Facts::of(&f), of(&f));
                let is = match (&file, &link) {
                    (None, _) => Look::Refused,
                    (_, Some((_, false))) => Look::Gone,
                    (Some(f), Some(_)) if f.is_file() => Look::There,
                    _ => Look::NoFile,
                };
                Found { path: inside(link.as_ref().map_or(name, |l| &l.0)), name: name.to_string(), is, file: file.filter(|_| link.is_some()).unwrap_or_default() }
            };
            // the file that is open there, for a script that was started by its descriptor (fexecve(3)): the container need not have the path for that
            if descriptor(&name).is_some() {
                return eyes.open(&name).map(|f| what(f, &name));
            }
            let mut gone = None;
            for root in eyes.roots() {
                let first = root.open(&name);
                // (of one that is there and says nothing no other one is taken)
                let seeks = first.as_ref().map_or_else(|e| *e == Look::Gone, |f| f.metadata().map_or(false, |m| m.is_dir()));
                let other = others.iter().filter(|_| seeks).find_map(|o| Some((root.open(o).ok().filter(is_file)?, o)));
                match other.map_or(first.map(|f| (f, &name)), Ok) {
                    Ok((f, name)) => return Some(what(f, name)),
                    Err(Look::Gone) => {}
                    // it has just ended
                    Err(Look::Nobody) => continue,
                    Err(look) => return Some(Found::named(&inside(&name), look)),
                }
                gone = gone.or_else(|| {
                    let (dir, last) = name.rsplit_once('/')?;
                    let (dir, is, file) = match root.open(dir) {
                        Ok(d) => (of(&d)?.0, Look::Gone, Facts::of(&d).unwrap_or_default()),
                        // the directory is gone, too: then only the way to the root directory is known
                        Err(Look::Gone) => (format!("{}{}", of(&root.dir)?.0.trim_end_matches('/'), dir), Look::Gone, Facts::default()),
                        Err(look) => (dir.to_string(), look, Facts::default()),
                    };
                    Some(Found { path: inside(&format!("{}/{}", dir.trim_end_matches('/'), last)), name: name.clone(), is, file })
                });
            }
            gone
        };
        match ask(eyes.mnt, PATIENCE, look) {
            Ok(found) => found.unwrap_or_else(|| Found::named(path, Look::Nobody)),
            Err(why) => Found { file: Facts { changed: if why == Silent::Late { i64::MAX } else { 0 }, ..Facts::default() }, ..Found::named(path, Look::Silent) },
        }
    }
}

/// Names for what a process has open, as the runtime puts them into /dev. (Where a name leads to can be changed after it was used: so only these)
pub(crate) fn is_open(path: &str) -> bool {
    path == "/dev/stdin" || descriptor(path).is_some()
}

/// Is this the number that an overlay shows for a file that has the other one in its layer? The highest bits can say on which of the file systems of the layers it is; where the numbers of all of them have only
/// 32 bits (ext4), the ones above those do (overlayfs.rst, "Inode properties"; ovl_map_dev_ino(), fs/overlayfs/inode.c: the lowest one is kept for the numbers of the overlay itself).
fn is_number(in_layer: u64, shown: u64) -> bool {
    (in_layer ^ shown) << 16 == 0 || in_layer >> 32 == 0 && (in_layer ^ shown) << 31 == 0
}

/// The number of an open file, when the links of proc(5) lead to it.
fn descriptor(path: &str) -> Option<u32> {
    ["/dev/fd/", "/proc/self/fd/", "/proc/thread-self/fd/"].iter().find_map(|d| path.strip_prefix(d)?.parse().ok())
}

/// The file that a process runs. None: it is gone, or it runs another one by now (`exe`: the link to it, as it was read before).
fn runs(pid: i32, exe: &[u8]) -> Option<std::fs::File> {
    let link = format!("/proc/{}/exe", pid);
    held(&link, 0).ok().filter(|_| std::fs::read_link(&link).map_or(false, |l| l.as_os_str().as_bytes() == exe))
}

/// What is known of that file.
pub(crate) fn running(eyes: Eyes, exe: &[u8]) -> Option<Facts> {
    let exe = exe.to_vec();
    patient(eyes.mnt, PATIENCE, move || Facts::of(&runs(eyes.pid, &exe)?))?
}

/// Does this file lie in the layer? Docker names one by a short link: .../overlay2/l/ABC, which leads to .../overlay2/ID/diff.
fn is_in(layer: &Path, path: &Path) -> bool {
    let near = || layer.ancestors().nth(2).map_or(false, |home| home.parent().is_some() && path.starts_with(home));
    path.starts_with(layer) || near() && std::fs::canonicalize(layer).map_or(false, |r| path.starts_with(r))
}

impl Layers {
    /// Those that the host does not run its own programs from.
    fn of_image(&self) -> impl Iterator<Item = &PathBuf> {
        self.lower.iter().filter(|l| l.parent().is_some() && !SYSTEM.iter().any(|d| l.starts_with(d)))
    }

    fn have(&self, path: &Path) -> bool {
        path.starts_with(&self.upper) || self.of_image().any(|l| is_in(l, path))
    }

    fn at(&self, dir: &Path, path: &str) -> There {
        match open_below(dir, path, false, None) {
            Ok(f) if f.metadata().map_or(false, |m| m.is_file()) => There::File(f),
            // Nobody was left who could follow the links: this one of the image (/bin/sh) leads to another file of it, or to one that was written
            Ok(f) if *dir != self.upper && f.metadata().map_or(false, |m| m.is_symlink()) => There::Unknown,
            Ok(_) => There::Other,
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => There::Nothing,
            Err(_) => There::Unknown,
        }
    }

    fn image(&self, path: &str) -> There {
        self.lower.iter().map(|d| self.at(d, path)).find(|t| !matches!(t, There::Nothing)).unwrap_or(There::Nothing)
    }

    /// Do all layers lie on the same file system?
    fn on_one(&self) -> bool {
        let of = |d: &PathBuf| std::fs::metadata(d).ok().map(|m| m.dev());
        let own = of(&self.upper);
        own.is_some() && self.lower.iter().all(|d| of(d) == own)
    }

    /// By what is at the path. `known`: the kernel has seen a program in the layer that is written to; `itself`: how that one is opened as long as it is there.
    fn from(&self, path: &str, known: Option<Ran>, itself: Itself) -> From {
        let number = known.map_or(0, |k| k.own);
        let time = |f: &std::fs::File| f.metadata().map_or(0, |m| moment(&m).1);
        match (self.at(&self.upper, path), self.image(path)) {
            (_, _) if self.lower.is_empty() => From::Unknown,
            // another one than the one that ran, which was in this layer as well: the image had none like that, whatever is there now
            (There::File(own), There::File(_)) if number != 0 && own.metadata().map_or(false, |m| m.ino() != number) => From::Changed,
            // a file whose owner or mode was changed is copied, and of some kernels only what is known of it: then it is empty there
            (There::File(own), There::File(f)) => match same(&own, &f, true) {
                // It was changed since it was started, and is that of the image again. The time of a file can be a tick of the clock behind
                Some(true) if known.map_or(false, |k| k.at != 0 && time(&own) != k.changed && time(&own) > k.at - TICK) => From::Changed,
                Some(true) => From::Image,
                Some(false) if metadata_only(&own) => From::Image,
                Some(false) => From::Changed,
                None => From::Unknown,
            },
            // Of a file with several names one was copied, and overlayfs shows the copy under all of them (`index=on`: overlayfs.rst, "Non-standard behavior")
            (There::Nothing, There::File(f)) if known.is_some() && f.metadata().map_or(false, |m| m.nlink() > 1) => {
                let own = itself().filter(|own| known.map_or(false, |k| time(own) == k.changed));
                if own.and_then(|own| same(&own, &f, false)) == Some(true) { From::Image } else { From::Changed }
            }
            (There::File(_), _) => From::Written,
            // It ran, and it is gone: what the image has there is another one. When nobody saw it in the layer, a mark of what was removed says the same.
            (own, There::File(_)) if known.is_some() || matches!(own, There::Other) => From::Changed,
            // the layer that was written to is deleted with the container: nobody can say any more whether it had another one
            (There::Nothing, There::File(_)) => if self.upper.is_dir() { From::Image } else { From::Unknown },
            _ if known.is_some() => From::Written,
            // no layer has it, and all are there: an image can be removed right after its container
            (There::Nothing | There::Other, There::Nothing | There::Other) if self.all && self.lower.iter().all(|l| l.is_dir()) => From::Written,
            _ => From::Unknown,
        }
    }
}

/// A copy of which only the owner, the mode or the times were changed (overlayfs.rst, "Metadata only copy up"): the content is still that of the image. The
/// attribute that says so (trusted.overlay.metacopy) is for CAP_SYS_ADMIN only (xattr(7)), but such a copy is one hole of the whole length: lseek(2),
/// SEEK_DATA. A program that somebody has written is no hole.
fn metadata_only(f: &std::fs::File) -> bool {
    let hole = |f: std::fs::File| unsafe { libc::lseek(f.as_raw_fd(), 0, libc::SEEK_DATA) } < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENXIO);
    f.metadata().map_or(false, |m| m.len() > 0) && readable(f).map_or(false, hole)
}

/// Through whom the files of a container are looked at. A name says which file it is only together with the mounts and the root directory of who uses it, and a process can change both at any time.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Eyes {
    /// the process that did something; 0: it is not asked
    pub(crate) pid: i32,
    /// who has made it, and the first process of the container: they find the same files as long as they have the same mounts and the same root directory
    pub(crate) others: [i32; 2],
    /// the mount namespace of the container, and its root directory; (0, 0): not known
    pub(crate) mnt: u32,
    pub(crate) home: Id,
    /// those that the process had when its program was started; 0 and (0, 0): not known
    pub(crate) at: (u32, Id),
}

/// How a file is opened, by the thread that asks
pub(crate) type Itself = Box<dyn FnOnce() -> Option<std::fs::File> + Send>;

/// So many threads of a process whose first one has ended are asked for its root directory
const THREADS: usize = 16;

/// The root directory of a process, who that is, and whose /proc/self is meant below it; 0: nobody's.
struct Root {
    dir: std::fs::File,
    who: i32,
    own: i32,
}

impl Eyes {
    /// ... for a path that begins at the top of a mount namespace, as those do that the links of /proc have. That is the root directory of the container.
    pub(crate) fn from_top(self) -> Eyes {
        Eyes { at: (self.at.0, self.home), ..self }
    }

    /// Had the process another root directory than the container (chroot(2))? Then it calls files by other names.
    pub(crate) fn apart(self) -> bool {
        self.at.1.0 != 0 && self.home.0 != 0 && self.at.1 != self.home
    }

    /// Does the process go on?
    pub(crate) fn lives(self) -> bool {
        self.pid != 0 && Root::of(self.pid, 0, (0, 0)).is_some()
    }

    /// The root directories of those who find the same files as the process did. Where it is not known what that had, it is what it has now, and then what the container has.
    fn roots(self) -> impl Iterator<Item = Root> {
        let (mnt, dir) = self.at;
        let own = Root::of(self.pid, mnt, dir).map(|r| Root { own: self.pid, ..r });
        let (mnt, dir) = (if mnt != 0 { mnt } else { self.mnt }, if dir.0 != 0 { dir } else { self.home });
        own.into_iter().chain(self.others.into_iter().filter(move |_| mnt != 0).filter_map(move |p| Root::of(p, mnt, dir)))
    }

    fn open(self, path: &str) -> Option<std::fs::File> {
        match descriptor(path) {
            Some(n) => held(format!("/proc/{}/fd/{}", self.pid, n), 0).ok(),
            None => self.roots().find_map(|r| r.open(path).ok()),
        }
    }

    /// The file that find() has found by this name.
    pub(crate) fn file(self, name: &str) -> Itself {
        let name = name.to_string();
        Box::new(move || self.open(&name))
    }

    /// The one that the process runs. `exe`: as for running().
    pub(crate) fn program(self, exe: &[u8]) -> Itself {
        let exe = exe.to_vec();
        Box::new(move || runs(self.pid, &exe))
    }

    #[cfg(test)]
    pub(crate) fn of(pid: i32, first: i32, mnt: u32) -> Eyes {
        Eyes { pid, others: [0, first], mnt, ..Eyes::default() }
    }

    /// As the kernel tells it. `at`: the one that has the mounts and the root directory by now that `pid` had when its program was started; `others`: its maker and the first process of the container.
    #[cfg(test)]
    pub(crate) fn told(pid: i32, at: i32, others: [i32; 2]) -> Eyes {
        let has = |p: i32| (mnt_of(p), root_id(p).unwrap());
        let (mnt, home) = has(others[1]);
        Eyes { pid, others, mnt, home, at: has(at) }
    }

    /// ... for a process of a container that nobody else is in: `like` has the mounts and the root directory that it began with.
    #[cfg(test)]
    pub(crate) fn alone(pid: i32, like: i32) -> Eyes {
        Eyes { others: [0, pid], ..Eyes::told(pid, like, [0, like]) }
    }
}

impl Root {
    /// That of a process, if it is in this mount namespace and has this root directory; what is 0 is not known.
    fn of(pid: i32, mnt: u32, id: Id) -> Option<Root> {
        let of = |who: i32| {
            let dir = Some(who).filter(|w| mnt == 0 || mnt_of(*w) == mnt).and_then(|w| held(format!("/proc/{}/root", w), libc::O_DIRECTORY).ok())?;
            // of a btrfs stat(2) has another number than the kernel
            let is = id.0 == 0 || Facts::of(&dir).map_or(false, |f| f.ino == id.1 && (f.dev == id.0 || f.magic == BTRFS));
            is.then_some(Root { dir, who, own: 0 })
        };
        // the first thread can have ended while the others go on, and each one can have a root directory of its own (unshare(2), CLONE_FS)
        (pid != 0).then(|| of(pid).or_else(|| threads_of(pid).take(THREADS).find_map(of))).flatten()
    }

    /// What is at a path below it, or why nobody can say it. A file system can give any error for an answer (FUSE), also one that is mostly a trouble of the watcher, or says that the process has just ended:
    /// that is only true when the process is gone. A file system that has an image says to the watcher what is there, which may read all files.
    fn open(&self, path: &str) -> Result<std::fs::File, Look> {
        let gone = || held(format!("/proc/{}/root", self.who), libc::O_DIRECTORY).is_err();
        open_from(self.dir.try_clone().map_err(|_| Look::Nobody)?, path, true, Some(self.own)).map_err(|e| why(e.raw_os_error(), gone))
    }
}

fn why(error: Option<i32>, gone: impl Fn() -> bool) -> Look {
    match error {
        Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP | libc::ENAMETOOLONG) => Look::Gone,
        // it leads to what a process has at whom nobody can look any more
        None => Look::Nobody,
        Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM | libc::EINTR | libc::EAGAIN | libc::ESRCH) if gone() => Look::Nobody,
        _ => Look::Refused,
    }
}

/// So long an answer about a file of a container is waited for, and so long the comparison with that of its image may take.
pub(crate) const PATIENCE: Duration = Duration::from_millis(500);
const COMPARE: Duration = Duration::from_secs(5);
/// So many threads may wait for one that never comes: of one container, so that it does not keep the watcher from the others, and of all.
const SLOW: usize = 4;
const ALL_SLOW: usize = 64;

/// Each answer can come a little too late, and then nobody waits any more for a thread, but for the next answer. So of a minute this much is waited at most for those
/// about one container, and ALL times as much for all together, but never more than two thirds of it. The first moment of each question does not count, for the host can have much to do. But thousands of
/// answers can come just before it is over: with these moments it is WHOLE times as much for one container, and two thirds of the minute for all, unless the thread has more time than the others.
const MOST: Duration = Duration::from_secs(3);
const ALL: u32 = 8;
const WHOLE: u32 = 3;
const MOMENT: Duration = Duration::from_millis(50);
const MINUTE: Duration = Duration::from_secs(60);

/// Why there is no answer: none came in time, or nothing was asked because there were too many of these
#[derive(Debug, PartialEq)]
pub(crate) enum Silent {
    Late,
    Refused,
}

/// Questions that were not asked any more, since the last time that somebody looked here
pub(crate) static REFUSED: AtomicU64 = AtomicU64::new(0);

/// A thread that asks, and those that got no answer so far, with whose they are.
#[derive(Default)]
struct Helper {
    to: Option<(mpsc::Sender<Box<dyn FnOnce() + Send>>, JoinHandle<()>)>,
    slow: Vec<(u32, JoinHandle<()>)>,
    /// how long was waited since then, and for whom; and what is the most here, if not MOST
    since: Option<Instant>,
    waited: HashMap<u32, Duration>,
    /// the same with the first moments
    whole: HashMap<u32, Duration>,
    most: Option<Duration>,
    /// questions without an answer
    silent: u64,
}

thread_local!(static HELPER: RefCell<Helper> = RefCell::default());

/// This thread has more time than the others for the files of a container: for `most` of each minute it waits. Containers whose files have always answered in time do not suffer from
/// what others do: it asks them also when there is no time left for all together.
pub(crate) fn may_wait(most: Duration) {
    HELPER.with_borrow_mut(|h| h.most = Some(most));
}

/// How many questions of this thread had no answer so far.
pub(crate) fn silent() -> u64 {
    HELPER.with_borrow(|h| h.silent)
}

/// Asks something of a file system of a container, or of the memory of a process. That can be a program (FUSE) that does not answer: one of an attacker, or
/// one that has lost its network. The watcher must not wait for it, so another thread does. None: there is no answer yet, and it is not waited for any more.
/// `whose`: the mount namespace of the container.
pub(crate) fn patient<T: Send + 'static>(whose: u32, time: Duration, f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    ask(whose, time, f).ok()
}

/// ... for who has to know why.
fn ask<T: Send + 'static>(whose: u32, time: Duration, f: impl FnOnce() -> T + Send + 'static) -> Result<T, Silent> {
    HELPER.with_borrow_mut(|h| {
        h.slow.retain(|t| !t.1.is_finished());
        if h.since.map_or(true, |t| t.elapsed() >= MINUTE) {
            (h.since, h.waited, h.whole) = (Some(Instant::now()), HashMap::new(), HashMap::new());
        }
        let one = h.most.unwrap_or(MOST);
        // the lists of the mounts of all containers are asked for with one number
        let most = if whose == LISTED { one * 4 } else { one };
        let (own, slow) = (h.waited.get(&whose).copied().unwrap_or_default(), h.slow.iter().filter(|t| t.0 == whose).count());
        let left = (one * ALL).min(MINUTE * 2 / 3).saturating_sub(h.waited.values().sum());
        let all = left.is_zero() || h.slow.len() >= ALL_SLOW;
        let asks_on = h.most.is_some() && own.is_zero() && slow == 0;
        let moments = h.most.is_none() && (h.whole.get(&whose).map_or(false, |w| *w >= most * WHOLE) || h.whole.values().sum::<Duration>() >= MINUTE * 2 / 3);
        if own >= most || slow >= SLOW || all && !asks_on || moments {
            REFUSED.fetch_add(1, Ordering::Relaxed);
            h.silent += 1;
            return Err(Silent::Refused);
        }
        let (to, _) = h.to.get_or_insert_with(|| {
            let (to, jobs) = mpsc::channel::<Box<dyn FnOnce() + Send>>();
            (to, std::thread::spawn(move || {
                // One that waits for a file system cannot always be ended (request_wait_answer(), fs/fuse/dev.c). It holds no file of the others, so that the
                // probes can be removed when the watcher ends, and the next one can have them (close_range(2), Linux 5.9)
                unsafe { libc::syscall(libc::SYS_close_range, 3, u32::MAX, libc::CLOSE_RANGE_UNSHARE) };
                jobs.into_iter().for_each(|job| job())
            }))
        });
        let (answer, got) = mpsc::channel();
        let began = Instant::now();
        to.send(Box::new(move || _ = answer.send(f()))).map_err(|_| Silent::Refused)?;
        // not longer than what is left of this minute
        let left = most.saturating_sub(own).min(if all { most } else { left });
        let a = got.recv_timeout(time.min(left + MOMENT)).map_err(|_| Silent::Late);
        let took = began.elapsed();
        *h.whole.entry(whose).or_default() += took;
        if let Some(more) = took.checked_sub(MOMENT) {
            *h.waited.entry(whose).or_default() += more;
        }
        if a.is_err() {
            h.silent += 1;
            // it ends by itself when the answer comes after all
            h.slow.extend(h.to.take().map(|t| (whose, t.1)));
        }
        a
    })
}

/// Where a file of a container came from that lies beside its overlay, as this path of the host says it (/proc/PID/root/x): the list of the mounts can be a moment older. None: it lies on that, or it is gone.
pub(crate) fn beside(whose: u32, path: &str) -> Option<From> {
    let path = path.to_string();
    match patient(whose, PATIENCE, move || Some(Facts::of(&held(&path, 0).ok()?).map_or(0, |f| f.magic))) {
        Some(m) => m.filter(|m| *m != OVERLAY).map(|m| if m == TMPFS { From::Memory } else { From::Volume }),
        // no answer in time
        None => Some(From::Unknown),
    }
}

/// What is known of a file of a container that has this path on the host. None: it is gone, or there was no answer in time.
pub(crate) fn on_host(whose: u32, path: &str) -> Option<Facts> {
    let path = path.to_string();
    patient(whose, PATIENCE, move || Facts::of(&held(&path, 0).ok()?)).flatten()
}

/// The number of the file system that this file (`own`) of a process lies on, and its path there. A process that has mounts of its own can have a directory of an overlay at another place (`mount --bind`,
/// BindPaths= of systemd.exec(5)), or another overlay; and what stat(2) says can be the number of a layer. None: nobody can say it.
pub(crate) fn lies_at(eyes: Eyes, own: Facts, itself: Itself) -> Option<(u32, String)> {
    let link = |l: String| Some(std::fs::read_link(l).ok()?.to_string_lossy().into_owned());
    let look = move || {
        let f = itself()?;
        Facts::of(&f).filter(|f| (f.dev, f.ino) == (own.dev, own.ino))?;
        let who = eyes.roots().next()?.who;
        Some((mount_below(&f)?, link(format!("/proc/thread-self/fd/{}", f.as_raw_fd()))?, who, link(format!("/proc/{}/root", who))?))
    };
    let (id, path, who, top) = patient(eyes.mnt, PATIENCE, look).flatten()?;
    let m = mounts_with(who, vec![id]).pop()?;
    // the list begins at the root directory of the process, and the link at the top of its mounts
    let point = format!("{}{}", top.trim_end_matches('/'), m.point);
    Some((m.dev, format!("{}{}", m.root.trim_end_matches('/'), path.strip_prefix(point.trim_end_matches('/'))?)))
}

/// For a test: when a file was changed last, as the process sees it, and the kind of its file system.
#[cfg(test)]
pub(crate) fn seen_by(eyes: Eyes, path: &str) -> Option<(i64, u64)> {
    let path = path.to_string();
    patient(eyes.mnt, PATIENCE, move || Facts::of(&eyes.open(&path)?).filter(|f| f.is_file()).map(|f| (f.changed, f.magic)))?
}

/// Is the file that a process sees at this path the one with this number? None: nobody can say it. `told`: the kernel has told the number, and that of some file
/// systems is another one than stat(2) has.
pub(crate) fn is_at(eyes: Eyes, path: &str, ino: u64, told: bool) -> Option<bool> {
    let path = path.to_string();
    patient(eyes.mnt, PATIENCE, move || {
        let mut none = None;
        for root in eyes.roots() {
            match root.open(&path) {
                Ok(f) => return f.metadata().ok().map(|m| m.ino() == ino).filter(|same| *same || !told),
                Err(Look::Nobody) => {}
                // it is not there
                Err(_) => none = Some(false),
            }
        }
        none
    })?
}

/// The beginning of a file of a container.
pub(crate) fn begins(eyes: Eyes, path: &str, n: usize) -> Option<Vec<u8>> {
    read(eyes, path, n, <[u8]>::to_vec)
}

/// ... and what `with` makes of it: that takes its time, too.
pub(crate) fn read<T: Send + 'static>(eyes: Eyes, path: &str, n: usize, with: impl FnOnce(&[u8]) -> T + Send + 'static) -> Option<T> {
    let path = path.to_string();
    patient(eyes.mnt, PATIENCE, move || {
        let f = readable(&eyes.open(&path)?)?;
        let mut b = Vec::new();
        f.take(n as u64).read_to_end(&mut b).ok()?;
        Some(with(&b))
    })?
}

/// For a test: a thread that has mounts of its own and has done `does` there, for as long as `with` runs. None: not root.
#[cfg(test)]
pub(crate) fn apart<T>(does: impl FnOnce() + Send + 'static, with: impl FnOnce(i32) -> T) -> Option<T> {
    thread(libc::CLONE_NEWNS, move || {
        puts("", "", "/", libc::MS_REC | libc::MS_PRIVATE);
        does();
    }, with)
}

/// ... that has the same mounts, and this root directory.
#[cfg(test)]
pub(crate) fn below_root<T>(dir: &str, with: impl FnOnce(i32) -> T) -> Option<T> {
    let dir = CString::new(dir).unwrap();
    // (an ordinary user may do the first of these two)
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("not tested: needs root");
        return None;
    }
    thread(libc::CLONE_FS, move || assert_eq!(unsafe { libc::chroot(dir.as_ptr()) }, 0), with)
}

#[cfg(test)]
fn thread<T>(own: i32, does: impl FnOnce() + Send + 'static, with: impl FnOnce(i32) -> T) -> Option<T> {
    let ((tell, told), (go, wait)) = (mpsc::channel(), mpsc::channel::<()>());
    let t = std::thread::spawn(move || {
        if unsafe { libc::unshare(own) } != 0 {
            return eprintln!("not tested: needs root");
        }
        does();
        tell.send(unsafe { libc::gettid() }).unwrap();
        _ = wait.recv();
    });
    let all = told.recv().ok().map(with);
    drop(go);
    t.join().unwrap();
    all
}

/// For a test: another process, with the mounts and the root directory of this one. (Those above are threads of this one, and of a process it is asked for all of them)
#[cfg(test)]
pub(crate) struct Another(pub(crate) i32);

#[cfg(test)]
impl Another {
    pub(crate) fn new() -> Another {
        // SAFETY: after fork() the child only makes system calls
        match unsafe { libc::fork() } {
            0 => loop {
                unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL); libc::pause(); }
            },
            pid => Another(pid),
        }
    }
}

#[cfg(test)]
impl Drop for Another {
    fn drop(&mut self) {
        unsafe { libc::kill(self.0, libc::SIGKILL); libc::waitpid(self.0, std::ptr::null_mut(), 0); }
    }
}

/// ... mount(2) in there.
#[cfg(test)]
pub(crate) fn puts(kind: &str, from: &str, at: &str, flags: libc::c_ulong) {
    let [kind, from, at] = [kind, from, at].map(|s| CString::new(s).unwrap());
    let done = unsafe { libc::mount(from.as_ptr(), at.as_ptr(), kind.as_ptr(), flags, std::ptr::null()) };
    assert_eq!(done, 0, "{:?} {:?}: {}", from, at, std::io::Error::last_os_error());
}

/// ... pivot_root(2): this directory, on which a file system is mounted, is the root directory of all from now on.
#[cfg(test)]
pub(crate) fn turns_to(dir: &str) {
    let (dir, here) = (CString::new(dir).unwrap(), c".".as_ptr());
    let done = unsafe { libc::chdir(dir.as_ptr()) == 0 && libc::syscall(libc::SYS_pivot_root, here, here) == 0 && libc::umount2(here, libc::MNT_DETACH) == 0 && libc::chdir(c"/".as_ptr()) == 0 };
    assert!(done, "{:?}: {}", dir, std::io::Error::last_os_error());
}

/// ... an overlay on DIR/m. `lower`: its layers of an image. False: not every file system can have a layer.
#[cfg(test)]
pub(crate) fn overlays(dir: &str, lower: &str) -> bool {
    let [kind, at, layers] = ["overlay".to_string(), format!("{}/m", dir), format!("lowerdir={1},upperdir={0}/u,workdir={0}/w", dir, lower)].map(|s| CString::new(s).unwrap());
    unsafe { libc::mount(kind.as_ptr(), at.as_ptr(), kind.as_ptr(), 0, layers.as_ptr().cast()) == 0 }
}

/// For a test: the time of this second for the lists of this mount namespace is used up.
#[cfg(test)]
pub(crate) fn no_time_for(mnt: u32) {
    READS.with_borrow_mut(|r| *r = Reads { since: Some(Instant::now()), of: HashMap::from([(mnt, LISTS)]), all: LISTS });
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: i64 = 1_000_000_000;

    /// An ordinary user can make a hundred thousand mounts in a namespace of his own, and thousands of processes that have them: each of them is asked for.
    #[test]
    fn so_much_time_for_lists_of_mounts() {
        let (me, none) = (std::process::id() as i32, Duration::ZERO);
        let space = |pid: i32| std::fs::metadata(format!("/proc/{}/ns/mnt", pid)).unwrap().ino() as u32;
        let used_up = |mnt: u32, ago: u64, own: Duration, all: Duration| READS.with_borrow_mut(|r| *r = Reads { since: Instant::now().checked_sub(Duration::from_millis(ago)), of: HashMap::from([(mnt, own)]), all });
        let root = mount_id("/proc/self/root").unwrap();
        let look = |ago: u64, own: Duration, all: Duration| {
            used_up(space(me), ago, own, all);
            (View::of(me).is_some(), View::has(me, u64::MAX), View::has(me, root))
        };
        // of the namespace, of all, and a second later: where the time is over nobody can say that it is not there
        let (read, not) = ((true, Some(false), Some(true)), (false, None, Some(true)));
        assert_eq!([look(0, none, none), look(0, LISTS, none), look(0, none, ALL_LISTS), look(0, LISTS, ALL_LISTS), look(1000, LISTS, ALL_LISTS)], [read, not, read, not, read]);
        // that of the host is always read; and what it takes counts
        used_up(space(me), 0, LISTS, ALL_LISTS);
        assert!(mounts(1, MOUNTS_OF_HOST).map_or(false, |all| !all.is_empty()));
        assert!(mounts(me, MOUNTS).is_none() && mounts_with(me, vec![root]).is_empty() && !on_itself(me, 1));
        used_up(7, 0, none, none);
        mounts(me, MOUNTS);
        assert!(READS.with_borrow(|r| r.of[&space(me)] > none && r.of[&space(me)] == r.all));
        // a long one is left in the middle
        let endless = |may: Duration, since: Instant| List { lines: Some(Box::new(std::iter::repeat_with(|| "x".to_string()))), since, began: used(), may, n: 0, cut: false };
        let (began, mut long) = (used(), endless(Duration::from_millis(3), Instant::now()));
        assert!(long.by_ref().count() > 64 && long.cut);
        let took = used() - began;
        assert!((3..100).contains(&took.as_millis()), "{:?}", took);
        // ... and so is one that only comes slowly
        let mut slow = endless(Duration::MAX, Instant::now().checked_sub(PATIENCE).unwrap());
        assert!(slow.by_ref().count() < 64 && slow.cut);
        // when a container begins it has all of its time again
        used_up(space(me), 0, LISTS, LISTS);
        begins_anew(space(me));
        assert!(mounts(me, MOUNTS).is_some());
        // who works in a directory that lies on none of his mounts: not when there was no time to look for it
        let d = std::env::temp_dir().join(format!("amod-lists-{}", me));
        std::fs::create_dir_all(&d).unwrap();
        let at = d.clone();
        let outside = apart(move || {
            puts("tmpfs", "x", at.to_str().unwrap(), 0);
            std::env::set_current_dir(&at).unwrap();
            let at = CString::new(at.to_str().unwrap()).unwrap();
            assert_eq!(unsafe { libc::umount2(at.as_ptr(), libc::MNT_DETACH) }, 0);
        }, |pid| {
            // ... unless the host has that mount
            let there = Mount { id: mount_id(&format!("/proc/{}/cwd", pid)).unwrap(), ..mount("1 0 0:9 / /x rw - tmpfs x rw").unwrap() };
            [(none, &[][..]), (LISTS, &[]), (LISTS, &[there.clone()]), (LISTS, &[Mount { id: there.id + 1, ..there.clone() }])].map(|(own, host)| {
                used_up(space(pid), 0, own, own);
                View::works_outside(pid, host)
            })
        });
        assert!(outside.map_or(true, |o| o == [true, false, true, false]), "{:?}", outside);
        std::fs::remove_dir(&d).unwrap();
    }

    /// Something in a container mounts on its root directory, which the processes there do not notice, or puts another one in its place (pivot_root(2)). What the container is made of stays the same.
    #[test]
    fn another_root_directory() {
        let all = |l: &[&str]| View::from(l.iter().map(|l| mount(l).unwrap()).collect());
        let (own, data) = ("36 35 0:50 / / rw - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w", "37 36 0:61 / /data rw - ext4 /dev/b rw");
        let (memory, other) = ("40 36 0:70 / / rw - tmpfs x rw", "41 40 0:71 / / rw - overlay overlay rw,lowerdir=/x,upperdir=/usr/bin,workdir=/y");
        let first = all(&[own, data]);
        // the overlay, the mounts of two files, and whose files the host has there: on the overlay by its number, and in the layers of the one and the other
        let of = |v: &View| (v.overlay(), v.mount_of("/x").map(|m| (m.dev, m.point.clone())), v.mount_of("/data/x").unwrap().dev, [(50, "/x"), (71, "/x"), (8, "/u/x"), (8, "/usr/bin/x")].map(|(dev, p)| v.holds(dev, p, &[])));
        let same = (50, Some((50, "/".to_string())), 61, [true, false, true, false]);
        // the older kernels have them in another order
        for l in [[own, data, memory, other], [other, memory, data, own], [memory, own, other, data]] {
            assert_eq!((of(&all(&l)), of(&all(&l).after(&first))), (same.clone(), same.clone()), "{:?}", l);
        }
        // in its place: the list alone says nothing of it, but the first one does, or the number that the first program had
        let turned = || all(&["41 35 0:71 / / rw - overlay overlay rw,lowerdir=/x,upperdir=/usr/bin,workdir=/y", "36 41 0:50 / /old rw - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w", "37 36 0:61 / /data rw - ext4 /dev/b rw"]);
        assert_eq!((of(&turned().after(&first)), of(&turned().seen_from(50, &[]))), (same.clone(), same));
        assert_eq!([turned(), turned().seen_from(0, &[]), turned().after(&View::default())].map(|v| (v.overlay(), v.part)), [71; 3].map(|n| (n, None)));
        // the first program has done that at once, and the host does not have the one that it had: then nobody knows what the container is made of
        assert_eq!([77, 61].map(|dev| turned().seen_from(dev, &[])).map(|v| (v.overlay(), v.root, v.part, v.mounts.len())), [0; 2].map(|n| (n, None, Some(String::new()), 3)));
        // a root directory that is no overlay
        let plain = all(&["9 8 8:3 /lxc/a/rootfs / rw - ext4 /dev/b rw"]);
        let v = turned().after(&plain);
        assert_eq!((v.overlay(), v.root, v.layers, v.mounts.len()), (0, plain.root, None, 3));
        // of a list that is too long the first ones are left, with this one
        let many: Vec<String> = (0..200).map(|n| format!("{} 41 0:{} / /m{} rw - tmpfs x rw", 100 + n, 100 + n, n)).collect();
        let v = all(&["41 35 0:71 / / rw - tmpfs x rw"].into_iter().chain(many.iter().map(|l| &l[..])).collect::<Vec<_>>()).after(&first);
        v.made.adds(Some(99));
        let few = v.cut().unwrap();
        assert_eq!((few.mounts.len(), few.overlay(), few.holds(8, "/u/x", &[]), few.made.has(99), few.cut().is_none()), (FEW, 50, true, true, true));
    }

    /// The kernel gives the number of a file system that is gone to the next one. Where the numbers of new ones are not told, one that has the number of a tmpfs in the list can be made by the container.
    #[test]
    fn made_by_the_container() {
        let v = View::from(["36 35 0:50 / / rw - overlay o rw", "37 36 0:61 / /tmp rw - tmpfs x rw", "38 36 0:62 / /data rw - nfs4 a:/x rw", "39 36 0:63 / /sub rw - btrfs /dev/b rw"].iter().map(|l| mount(l).unwrap()).collect());
        const FUSE: u64 = 0x6573_5546;
        let made = || [(61, FUSE), (61, TMPFS), (62, FUSE), (64, FUSE), (0, FUSE)].map(|(dev, magic)| v.is_made(dev, magic));
        // files at these paths, on file systems with these numbers
        let lies = || [("/tmp/x", 61, TMPFS), ("/data/x", 62, FUSE), ("/x", 64, FUSE), ("/x", 64, OVERLAY), ("/sub/x", 64, BTRFS)].map(|(p, dev, magic)| v.on_its_own(p, &Facts { dev, magic, ..Facts::default() }));
        assert_eq!((made(), lies()), ([false; 5], [false; 5]));
        v.made.adds(Some(62));
        // (an overlay that is in no list can show the files of such a one)
        assert_eq!((made(), lies(), v.made.none(), v.made.unnumbered()), ([false, false, true, false, false], [false, true, false, true, false], false, false));
        v.made.clear();
        assert!(v.made.none());
        // a container and all lists of its mounts have the same set
        v.clone().made.adds(None);
        assert_eq!((made(), lies(), v.made.none(), v.made.unnumbered()), ([true, false, false, true, false], [false, false, true, true, false], false, true));
        // of a btrfs nobody can say it when none is in the list
        let none = View { made: v.made.clone(), ..View::from(vec![mount("36 35 0:50 / / rw - overlay o rw").unwrap()]) };
        let on = |v: &View, magic| v.on_its_own("/x", &Facts { dev: 64, magic, ..Facts::default() });
        assert_eq!((on(&v, BTRFS), on(&none, BTRFS), none.on_its_own("/x", &Facts { dev: 50, magic: OVERLAY, ..Facts::default() })), (false, true, false));
    }

    /// With mounts of its own, or another root directory, a process has another file at a path than the overlay of its container.
    /// `docker run -v /:/host IMAGE chroot /host sh`: before anybody could read the list the first program has another root directory, and the list begins there.
    #[test]
    fn from_another_root_directory() {
        let all = |top: &str, l: &[&str]| View { top: top.into(), ..View::from(l.iter().map(|l| mount(l).unwrap()).collect()) };
        let (own, data) = ("36 35 0:50 / / rw - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w", "37 36 0:61 / /data rw - ext4 /dev/b rw");
        let host = ["22 1 8:1 / / rw - ext4 /dev/a rw", "90 22 0:50 / /x/merged rw - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w"].map(|l| mount(l).unwrap());
        // the root directory of the container and which part of it the list has; the overlay, whether its layers are known, and what is mounted where
        let of = |v: View| {
            let points = v.mounts.iter().map(|m| (m.point.clone(), m.dev)).collect::<Vec<_>>();
            (v.top.clone(), v.part.clone(), v.overlay(), v.holds(8, "/u/x", &[]), points)
        };
        let is = |top: &str, part: Option<&str>, dev: u32, points: &[(&str, u32)]| (top.to_string(), part.map(String::from), dev, dev != 0, points.iter().map(|p| (p.0.to_string(), p.1)).collect::<Vec<_>>());
        let (disk, dev) = ("40 36 8:1 / / rw - ext4 /dev/a rw", "41 40 0:5 / /dev rw - devtmpfs x rw");
        for (n, (v, what)) in [
            (all("/jail", &[]), is("/", Some("/jail"), 50, &[])),
            (all("/host", &[disk, dev]), is("/", Some("/host"), 50, &[("/host", 8 << 20 | 1), ("/host/dev", 5)])),
            // the runtime itself has used chroot(2)
            (all("/x/merged/jail", &[dev]), is("/x/merged", Some("/jail"), 50, &[("/jail/dev", 5)])),
            (all("/x/merged-not", &[]), is("/", Some("/x/merged-not"), 50, &[])),
            // the list was read just before that
            (all("/jail", &[own, data]), is("/", None, 50, &[("/", 50), ("/data", 61)])),
            (all("/x/merged/jail", &[own]), is("/x/merged", None, 50, &[("/", 50)])),
            // pivot_root(2), and the old one is unmounted, or not
            (all("/", &["41 35 0:71 / / rw - tmpfs x rw"]), is("/", Some(""), 50, &[("/", 71)])),
            (all("/", &["41 35 0:71 / / rw - tmpfs x rw", "36 41 0:50 / /old rw - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w"]), is("/", Some(""), 50, &[("/", 71), ("/old", 50)])),
        ].into_iter().enumerate() {
            assert_eq!(of(v.seen_from(50, &host)), what, "{}", n);
        }
        // the host does not have it, or nobody knows which one it was
        assert_eq!([of(all("/jail", &[]).seen_from(50, &[])), of(all("/jail", &[dev]).seen_from(0, &host))], [is("/", Some("/jail"), 0, &[]), is("/", Some("/jail"), 0, &[("/jail/dev", 5)])]);
        // The list that is read next says what is beside it. One that is a part again takes nothing away from that
        let (whole, part) = (|| all("/", &[own, data, "38 36 0:62 / /host/x rw - tmpfs x rw"]), || all("/host", &[disk, dev]).seen_from(50, &host));
        assert_eq!(of(whole().after(&part())), is("/", None, 50, &[("/", 50), ("/data", 61), ("/host/x", 62)]));
        let both = part().after(&whole());
        assert_eq!((both.size, of(both.clone())), (View::from(both.mounts.clone()).size, is("/", None, 50, &[("/", 50), ("/data", 61), ("/host", 8 << 20 | 1), ("/host/dev", 5)])));
        assert_eq!(part().after(&part()).part.as_deref(), Some("/host"));
        // where a script of the host lies, that something in there runs
        assert_eq!([&both, &whole()].map(|v| v.mount_of("/host/usr/bin/x").unwrap().dev), [8 << 20 | 1, 50]);
        assert_eq!((part().begins_on(50), whole().begins_on(50), whole().begins_on(51), whole().begins_on(0), all("/jail", &[]).begins_on(0)), (true, true, false, true, false));
    }

    #[test]
    fn numbers_on_an_overlay() {
        // the same; ext4 on ext4 (fsid 1, 2); xfs with xino=on
        let same = [(7, 7), (31, 1 << 33 | 31), (31, 2 << 33 | 31), (0xffff_ffff, 1 << 33 | 0xffff_ffff), (5 << 40 | 9, 1 << 62 | 5 << 40 | 9)];
        // another one; one of the overlay itself; numbers of more than 32 bits have nothing above those
        let other = [(7, 8), (31, 1 << 32 | 31), (31, 1 << 33 | 32), (5 << 40 | 9, 1 << 33 | 9), (5 << 40 | 9, 5 << 40 | 1 << 33 | 9)];
        assert!(same.iter().all(|n| is_number(n.0, n.1)) && !other.iter().any(|n| is_number(n.0, n.1)));
    }

    /// What a file of a container lies on, when only its path on the host is known.
    #[test]
    fn what_it_lies_on() {
        let d = std::env::temp_dir().join(format!("amod-lies-{}", std::process::id()));
        let own = d.to_str().unwrap().to_string();
        for f in ["l/run", "u", "w", "m"] {
            std::fs::create_dir_all(d.join(f)).unwrap();
        }
        std::fs::write(d.join("l/x"), "image").unwrap();
        let (at, done) = (own.clone(), std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)));
        let mounted = done.clone();
        let there = apart(move || {
            if overlays(&at, &format!("{}/l", at)) {
                puts("tmpfs", "x", &format!("{}/m/run", at), 0);
                std::fs::write(format!("{}/m/run/x", at), "").unwrap();
                mounted.store(true, Ordering::Relaxed);
            }
        }, |pid| ["m/x", "m/run/x", "m/none", "l/x"].map(|f| beside(1, &format!("/proc/{}/root{}/{}", pid, own, f))));
        let on = if seen_by(Eyes::of(std::process::id() as i32, 0, 0), &format!("{}/l/x", own)).unwrap().1 == TMPFS { From::Memory } else { From::Volume };
        assert!(!done.load(Ordering::Relaxed) || there == Some([None, Some(From::Memory), None, Some(on)]), "{:?}", there);
        // no answer in time
        let (go, wait) = mpsc::channel::<()>();
        let wait = Arc::new(Mutex::new(wait));
        for _ in 0..SLOW {
            let w = wait.clone();
            assert_eq!(patient(2, Duration::from_millis(1), move || _ = w.lock().map(|w| w.recv())), None);
        }
        assert_eq!(beside(2, "/etc/passwd"), Some(From::Unknown));
        drop(go);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// ... and by which path, for a process that has mounts and a root directory of its own.
    #[test]
    fn where_it_lies() {
        let d = std::fs::canonicalize(std::env::temp_dir()).unwrap().join(format!("amod-where-{}", std::process::id()));
        let own = d.to_str().unwrap().to_string();
        for f in ["t", "b", "bb", "r/x"] {
            std::fs::create_dir_all(d.join(f)).unwrap();
        }
        let at = own.clone();
        let there = apart(move || {
            puts("tmpfs", "x", &format!("{}/t", at), 0);
            for f in ["t/a/in", "t/c"] {
                std::fs::create_dir_all(format!("{}/{}", at, f)).unwrap();
                std::fs::write(format!("{}/{}/x", at, f), "").unwrap();
            }
            puts("", &format!("{}/t/a", at), &format!("{}/b", at), libc::MS_BIND);
            puts("", &format!("{}/t/a/in/x", at), &format!("{}/t/c/x", at), libc::MS_BIND);
            let root = CString::new(at).unwrap();
            assert_eq!(unsafe { libc::chroot(root.as_ptr()) }, 0);
        }, |pid| {
            let eyes = Eyes::told(pid, pid, [0, pid]);
            let facts = |f: &str| Facts::of(&eyes.open(f).unwrap()).unwrap();
            let of = |f: &str| lies_at(eyes, facts(f), eyes.file(f));
            let dev = facts("/t").dev;
            // (what the root directory itself lies on is not in the list of a process that has gone into it by chroot(2))
            assert_eq!(["/t/a/in/x", "/b/in/x", "/b", "/t/c/x", "/bb", "/r/x"].map(of), [Some((dev, "/a/in/x".to_string())), Some((dev, "/a/in/x".into())), Some((dev, "/a".into())), Some((dev, "/a/in/x".into())), None, None]);
            // it is another file by now, or gone
            assert_eq!([lies_at(eyes, facts("/t/c"), eyes.file("/b")), lies_at(eyes, facts("/b"), eyes.file("/none"))], [None, None]);
            no_time_for(eyes.mnt);
            of("/b")
        });
        assert!(there.map_or(true, |none| none.is_none()));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// What a process has at a path, or runs, against what the image has there. On the overlay itself the number and the times say it, and everywhere the content.
    #[test]
    fn another_file_at_the_same_path() {
        let d = std::env::temp_dir().join(format!("amod-another-{}", std::process::id()));
        for (f, t) in [("l/bin/x", "image"), ("l/bin/y", "image"), ("u/bin/y", "other"), ("l/bin/z", "image"), ("u/bin/z", "image"), ("own", "image"), ("evil", "IMAGE")] {
            std::fs::create_dir_all(d.join(f).parent().unwrap()).unwrap();
            std::fs::write(d.join(f), t).unwrap();
        }
        let view = |low: &str| View::from(vec![mount(&format!("36 35 0:50 / / rw - overlay o rw,lowerdir={0}/l{1},upperdir={0}/u,workdir={0}/w", d.display(), low)).unwrap()]);
        let facts = |p: &str, dev: u32, magic: u64| Facts { dev, magic, ..Facts::of(&std::fs::File::open(d.join(p)).unwrap()).unwrap() };
        // "": it cannot be opened, or must not be
        let of = |v: &View, path: &str, own: Facts, itself: &str| {
            let itself = Some(d.join(itself)).filter(|_| !itself.is_empty());
            v.shown(path, None, Some(own), Box::new(move || held(itself?, 0).ok()), 0)
        };
        let (v, x) = (view(""), facts("l/bin/x", 50, OVERLAY));
        // that of the image, by its number and its times: nobody has to read it. The highest bits can say which layer it is
        assert_eq!([x, Facts { ino: x.ino | 1 << 60, ..x }].map(|own| of(&v, "/bin/x", own, "")), [Ok(From::Image); 2]);
        // another file of the overlay is mounted there, or this one was called something else and got other content: with the content of the image, with another one, and one that nobody can read
        for own in [Facts { len: 6, ..x }, Facts { changed: x.changed + 1, ..x }, Facts { ino: x.ino + 1, ..x }] {
            assert_eq!(["own", "evil", ""].map(|f| of(&v, "/bin/x", own, f)), [Ok(From::Image), Ok(From::Changed), Ok(From::Hidden)]);
        }
        // copied into the layer that is written to: changed there, or not
        assert_eq!([("/bin/y", "u/bin/y"), ("/bin/z", "u/bin/z")].map(|(p, f)| of(&v, p, facts(f, 50, OVERLAY), f)), [Ok(From::Changed), Ok(From::Image)]);
        // it is gone, and nobody has seen more than its directory, or nothing; somebody has put a pipe there; nobody could look
        assert_eq!([facts("l/bin", 50, OVERLAY), Facts { kind: libc::S_IFIFO, ..x }, Facts::default()].map(|own| of(&v, "/bin/x", own, "")), [Ok(From::Image); 3]);
        assert_eq!((v.from_layers("/bin/x", None, 0), v.from_layers("/bin/y", None, 0)), (From::Image, From::Changed));
        // the image has nothing there
        assert_eq!(of(&v, "/own", facts("own", 50, OVERLAY), "own"), Ok(From::Written));
        // a file of another file system
        assert_eq!([TMPFS, 0xef53, OVERLAY].map(|magic| of(&v, "/bin/x", Facts { dev: 61, magic, ..x }, "own")), [Err(From::Memory), Err(From::Volume), Err(From::Volume)]);
        // ... which it seems to be on an overlay whose layers lie on several of them. As soon as somebody in there has mounted one the number and the times can be theirs
        let two = view(":/proc");
        let there = |own: Facts, f: &str| of(&two, "/bin/x", Facts { dev: 61, ..own }, f);
        assert_eq!([there(Facts { magic: 0xef53, ..x }, "own"), there(x, ""), there(Facts { ino: x.ino + 1, ..x }, "evil")], [Err(From::Volume), Ok(From::Image), Ok(From::Changed)]);
        two.made.adds(Some(77));
        assert_eq!([there(x, ""), there(x, "own"), there(x, "evil")], [Ok(From::Hidden), Ok(From::Image), Ok(From::Changed)]);
        assert_eq!(of(&two, "/bin/x", x, ""), Ok(From::Image));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn nobody_waits_for_ever() {
        let time = Duration::from_millis(100);
        assert_eq!((patient(1, COMPARE, || 7), patient(1, COMPARE, || Some("x"))), (Some(7), Some(Some("x"))));
        let (go, wait) = mpsc::channel::<()>();
        let wait = std::sync::Arc::new(std::sync::Mutex::new(wait));
        let (began, before) = (std::time::Instant::now(), silent());
        for _ in 0..SLOW {
            let w = wait.clone();
            assert_eq!(patient(1, time, move || _ = w.lock().map(|w| w.recv())), None);
        }
        // nobody is sent any more for this container, and it costs no time; another one is asked
        let all = began.elapsed();
        assert!(all >= time * SLOW as u32 && patient(1, COMPARE, || 7).is_none() && began.elapsed() - all < COMPARE);
        assert_eq!(silent() - before, SLOW as u64 + 1);
        assert_eq!((patient(2, COMPARE, || 7), REFUSED.load(Ordering::Relaxed) > 0), (Some(7), true));
        drop(go);
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while patient(1, COMPARE, || 7).is_none() && std::time::Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(patient(1, COMPARE, || 7), Some(7));
    }

    /// Whoever keeps the lock of the kernel for all mounts lets every list come late. That says nothing of a mount, costs no more than so much of a minute, and nothing of the time for the files of a container.
    #[test]
    fn lists_that_come_late() {
        let me = std::process::id() as i32;
        let slow = |l: &mut List| {
            // (it is asked with an empty list when no answer came)
            if !l.cut {
                std::thread::sleep(PATIENCE + MOMENT);
            }
            l.cut
        };
        let began = Instant::now();
        assert!(ask_list(me, slow) && began.elapsed() >= PATIENCE && began.elapsed() < PATIENCE * 3);
        assert!(ask_list(1, slow));
        // none of these was read, so nobody knows how long that would have taken
        assert_eq!(READS.with_borrow(|r| (r.of[&mnt_of(me)], r.of.len())), (LISTS, 1));
        let list = |own: Duration, others: Duration| {
            READS.with_borrow_mut(|r| *r = Reads::default());
            HELPER.with_borrow_mut(|h| (h.since, h.slow, h.whole, h.waited) = (Some(Instant::now()), Vec::new(), HashMap::new(), HashMap::from([(LISTED, own), (9, others)])));
            (mounts(me, MOUNTS).is_some(), mounts(1, MOUNTS_OF_HOST).is_some(), View::of(me).is_some(), patient(5, COMPARE, || 7))
        };
        let none = Duration::ZERO;
        assert_eq!([list(MOST * 4 - MOMENT, none), list(MOST * 4, none), list(none, MOST * ALL)], [(true, true, true, Some(7)), (false, false, false, Some(7)), (false, false, false, None)]);
    }

    /// Each answer comes just before the moment that is free is over: a thousand of these would take a minute.
    #[test]
    fn moments_count_too() {
        let of = |most: Option<Duration>, own: Duration, others: Duration| {
            HELPER.with_borrow_mut(|h| (h.most, h.since, h.waited, h.whole) = (most, Some(Instant::now()), HashMap::new(), HashMap::from([(3, own), (4, others)])));
            patient(3, COMPARE, || std::thread::sleep(MOMENT / 5)).is_some()
        };
        let (none, one, all, step) = (Duration::ZERO, MOST * WHOLE, MINUTE * 2 / 3, Duration::from_millis(1));
        assert_eq!([of(None, one - step, none), of(None, one, none), of(None, none, all - step), of(None, none, all)], [true, false, true, false]);
        assert!(HELPER.with_borrow(|h| h.waited.is_empty()));
        // each one adds what it took
        assert!(of(None, none, none) && HELPER.with_borrow(|h| h.whole[&3] >= MOMENT / 5));
        // nobody waits for the thread that has more time
        assert_eq!([of(Some(MOST * 7), all, none), of(Some(MOST * 7), none, all)], [true, true]);
    }

    /// Each answer comes, and always a little too late: then there is always a thread free for the next question.
    #[test]
    fn late_answers_cost_no_more_than_so_much() {
        may_wait(Duration::from_millis(300));
        let ask = |whose| patient(whose, Duration::from_millis(100), || std::thread::sleep(Duration::from_millis(130)));
        let (began, before) = (Instant::now(), REFUSED.load(Ordering::Relaxed));
        for _ in 0..40 {
            assert_eq!(ask(1), None);
            std::thread::sleep(Duration::from_millis(35));
        }
        let took = began.elapsed() - Duration::from_millis(40 * 35);
        assert!(took < Duration::from_millis(3000) && REFUSED.load(Ordering::Relaxed) >= before + 20, "{:?}", took);
        // others are still asked, and after a minute this one is too
        assert_eq!((patient(2, COMPARE, || 7), patient(1, COMPARE, || 7)), (Some(7), None));
        HELPER.with_borrow_mut(|h| h.since = Instant::now().checked_sub(MINUTE));
        assert_eq!(patient(1, COMPARE, || 7), Some(7));
        // and all together have a limit. The thread that has more time asks who was always in time even then
        let of = |most: Option<Duration>, own: u64, others: Duration, slow: usize| {
            let end = || std::thread::sleep(Duration::from_millis(300));
            // the last one waits for an answer of its own since the minute before
            let whose = |i: usize| if i == ALL_SLOW { 3 } else { 99 };
            HELPER.with_borrow_mut(|h| {
                h.most = most;
                h.waited = (10..10 + ALL).map(|w| (w, others)).chain([(3, Duration::from_millis(own))]).collect();
                h.slow = (0..slow).map(|i| (whose(i), std::thread::spawn(end))).collect();
            });
            patient(3, COMPARE, || 7)
        };
        let (more, little) = (Some(Duration::from_millis(300)), Duration::from_millis(1));
        assert_eq!((of(more, 0, more.unwrap(), 0), of(more, 1, more.unwrap(), 0), of(None, 0, MOST, 0)), (Some(7), None, None));
        assert_eq!((of(more, 1, little, 0), of(None, 1, little, 0)), (Some(7), Some(7)));
        assert_eq!((of(more, 0, little, ALL_SLOW), of(more, 1, little, ALL_SLOW), of(None, 0, little, ALL_SLOW), of(more, 0, little, ALL_SLOW + 1)), (Some(7), None, None, None));
        // a question that may take longer waits only for what is left
        let took = |most: u64, own: u64, others: u64| {
            HELPER.with_borrow_mut(|h| (h.most, h.slow, h.waited) = (Some(Duration::from_millis(most)), Vec::new(), HashMap::from([(3, Duration::from_millis(own)), (4, Duration::from_millis(others))])));
            let began = Instant::now();
            assert_eq!(patient(3, COMPARE, || std::thread::sleep(Duration::from_millis(1500))), None);
            began.elapsed().as_millis()
        };
        let (own, others) = (took(4000, 3900, 0), took(4000, 1, 4000 * ALL as u64 - 101));
        assert!((100..1400).contains(&own) && (100..1400).contains(&others), "{} {}", own, others);
        // never all of the minute
        assert_eq!((of(Some(MOST * 7), 1, MINUTE * 2 / 3 / ALL, 0), of(Some(MOST * 7), 1, MINUTE / 2 / ALL, 0)), (None, Some(7)));
    }

    /// After chroot(2) the list of the mounts of a process has only those below its new root directory, and not what that one lies on.
    #[test]
    fn a_program_in_another_root() {
        // the /usr of a distribution that has all its programs there can be a root directory
        let sh = std::process::Command::new("chroot").args(["/usr", "/bin/sh", "-c", "echo; read x"]).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).spawn();
        let Ok(mut sh) = sh else { return eprintln!("not tested: no chroot(8)") };
        if std::io::Read::read(sh.stdout.as_mut().unwrap(), &mut [0]).unwrap_or(0) == 1 {
            assert_eq!(View::runs_inside(sh.id() as i32), Some(true));
            // ... and this program is another one's
            assert_eq!(View::runs_in(1, sh.id() as i32).is_some(), std::fs::read_link("/proc/1/exe").is_ok());
        } else {
            eprintln!("not tested: needs root, and /bin in /usr");
        }
        drop(sh.stdin.take());
        sh.wait().unwrap();
    }

    #[test]
    fn mounts_and_layers() {
        let m = mount(r"36 35 8:17 /mnt\0401 /a\040b ro,noatime master:1 - ext3 /dev/sda1 rw,errors=continue").unwrap();
        assert_eq!((m.dev, &m.root[..], &m.point[..], &m.kind[..], &m.from[..], m.read_only), (8 << 20 | 17, "/mnt 1", "/a b", "ext3", "/dev/sda1", true));
        assert_eq!((m.id, mount("nothing")), (36, None));
        let l = ["1 0 8:2 / / rw - ext4 /dev/a rw", "2 1 8:3 / /usr rw - ext4 /dev/b rw", "3 2 0:9 / /usr rw - tmpfs x rw"].map(|l| mount(l).unwrap());
        assert_eq!(["/etc/x", "/usr", "/usr/bin/x", "/usrx"].map(|p| covering(&l, p).unwrap().id), [1, 3, 3, 1]);
        // the options are kept only of an overlay
        assert_eq!((&mount("1 0 0:9 / /x rw - overlay o rw,lowerdir=/a").unwrap().options[..], &mount("1 0 8:2 / / rw - ext4 /dev/a rw,data=x").unwrap().options[..]), ("rw,lowerdir=/a", ""));
        // more of them than are kept: the first ones, and the root directory
        let [all, two] = [MOUNTS, (2, 1 << 20)].map(|most| mounts(std::process::id() as i32, most).unwrap());
        assert!(all.len() > 3 && two.len() <= 3 && two[..1] == all[..1] && two.iter().rfind(|m| m.point == "/") == all.iter().rfind(|m| m.point == "/"));
        // this process works in a place of its own, and its program lies in one
        assert!(mount_id("/proc/self/cwd").is_some() && !View::works_outside(std::process::id() as i32, &all) && !View::works_outside(0, &all) && View::runs_inside(std::process::id() as i32) == Some(true));
        let l = layers("rw,lowerdir=/l/a:/l/b,upperdir=/l/u,workdir=/l/w,uuid=on").unwrap();
        assert_eq!((l.upper, l.lower), ("/l/u".into(), vec!["/l/a".into(), "/l/b".into()]));
        let l = layers(r"rw,lowerdir+=/l/a\:1,lowerdir+=/l/b\,2,upperdir=/l/u,workdir=/l/w").unwrap();
        assert_eq!(l.lower, [PathBuf::from("/l/a:1"), "/l/b,2".into()]);
        assert_eq!((l.work, layers("rw,lowerdir=/a:/b"), layers("rw,size=1k").is_none()), (0, None, true));
    }

    #[test]
    fn of_a_container() {
        let d = std::env::temp_dir().join(format!("amod-layers-{}", std::process::id()));
        let put = |p: &str, t: &str| {
            std::fs::create_dir_all(d.join(p).parent().unwrap()).unwrap();
            std::fs::write(d.join(p), t).unwrap();
        };
        put("snapshots/1/fs/usr/bin/tool", "one");
        put("snapshots/1/fs/usr/bin/old", "one");
        put("snapshots/1/fs/usr/bin/other", "one");
        put("snapshots/2/fs/usr/bin/tool", "two");
        put("snapshots/9/fs/usr/bin/tool", "two");
        put("snapshots/9/fs/usr/bin/old", "ONE");
        // chmod(1) on an overlay with metacopy=on: a copy of the length only
        put("snapshots/1/fs/usr/bin/mode", "one and more");
        put("snapshots/9/fs/usr/bin/mode", "");
        std::fs::OpenOptions::new().write(true).open(d.join("snapshots/9/fs/usr/bin/mode")).unwrap().set_len(12).unwrap();
        put("snapshots/9/fs/tmp/x", "x");
        std::os::unix::fs::symlink("/etc", d.join("snapshots/9/fs/link")).unwrap();
        std::os::unix::fs::symlink("tool", d.join("snapshots/1/fs/usr/bin/sh")).unwrap();
        // where overlayfs makes ready what gets a place in the layer
        std::fs::create_dir_all(d.join("snapshots/9/work/work")).unwrap();
        let number = |p: &str| std::fs::metadata(d.join(p)).unwrap().ino();
        let line = |low: &str| format!("36 35 0:50 / / rw - overlay overlay rw,lowerdir={},upperdir={}/snapshots/9/fs,workdir={}/snapshots/9/work", low, d.display(), d.display());
        let other = "37 36 0:51 / /tmp/v rw - tmpfs tmpfs rw".to_string();
        // relative to the directory of all snapshots, as containerd writes them
        for low in [format!("{0}/snapshots/2/fs:{0}/snapshots/1/fs", d.display()), "2/fs:1/fs".into()] {
            let v = View::from(vec![mount(&line(&low)).unwrap(), mount(&other).unwrap()]);
            let of = |p: &str| v.from_layers(p, None, 0);
            let names = |up2: &str| Names { name: "#1f".into(), up: "work".into(), up2: up2.into() };
            assert_eq!((v.works_in(number("snapshots/9/work/work"), &Names::default()), v.works_in(number("snapshots/9/work"), &names("work"))), (true, false));
            assert_eq!((v.works_in(0, &names("work")), v.works_in(0, &names("tmp")), v.works_in(0, &Names::default())), (true, false, false));
            // copied when its mode was changed; changed; new; of the image; a link that leads out of the layer
            assert_eq!(of("/usr/bin/mode"), From::Image);
            assert_eq!((of("/usr/bin/tool"), of("/usr/bin/old"), of("/tmp/x"), of("/usr/bin/other"), of("/link/passwd")), (From::Image, From::Changed, From::Written, From::Image, From::Unknown), "{}", low);
            let known = |own: u64| Some(Ran { own, known: true, ..Ran::default() });
            // gone, and no layer has it; the kernel has seen it in the layer that is written to: it was no file of the image
            assert_eq!((of("/tmp/gone"), v.from_layers("/usr/bin/other", known(0), 0), v.from_layers("/tmp/gone", known(0), 0)), (From::Written, From::Changed, From::Written));
            // nobody could follow a link: one of the image, one that the container has made
            assert_eq!((of("/usr/bin/sh"), v.from_layers("/usr/bin/sh", known(0), 0), of("/link")), (From::Unknown, From::Written, From::Written));
            // like that of the image, and it is the one that ran, or it is not
            let ran = |p: &str, n: u64| v.from_layers(p, known(n), 0);
            let own = number("snapshots/9/fs/usr/bin/tool");
            assert_eq!((ran("/usr/bin/tool", own), ran("/usr/bin/tool", own + 1), ran("/usr/bin/tool", 0), ran("/tmp/x", own)), (From::Image, From::Changed, From::Image, From::Written));
            assert_eq!((v.mount_of("/tmp/v/x").unwrap().dev, v.mount_of("/tmp/vx").unwrap().dev), (51, 50));
            // run on the host: on the overlay, by its place in one of the layers; not what only begins like it
            let own = |dev: u32, p: &str| v.holds(dev, &format!("{}/snapshots/{}", d.display(), p), &[]);
            assert_eq!((v.holds(50, "/proc/7/root/tmp/x", &[]), own(8, "9/fs/tmp/x"), own(8, "9/fs2/x"), own(0, "1/fs/usr/bin/tool"), own(8, "3/fs/x"), v.holds(51, "/x", &[])), (true, true, false, true, false, false));
            // ... and where it came from: by the place where the host has the overlay, by a layer, by a process
            let there = [mount("1 0 8:2 / / rw - ext4 /dev/a rw").unwrap(), mount("40 1 0:50 / /m/merged rw - overlay overlay rw").unwrap()];
            let from = |p: &str| v.from_host(&p.replace("~", &format!("{}/snapshots", d.display())), p.strip_prefix("/proc/7/root"), None, &there, 0);
            assert_eq!(["/m/merged/usr/bin/other", "/m/merged/usr/bin/old", "/m/merged/tmp/x", "/m/merged/tmp/v/x"].map(from), [Some(From::Image), Some(From::Changed), Some(From::Written), Some(From::Written)]);
            assert_eq!(["~/9/fs/usr/bin/tool", "~/9/fs/usr/bin/old", "~/9/fs/tmp/x", "~/1/fs/usr/bin/old", "~/2/fs/usr/bin/tool", "~/3/fs/x"].map(from), [Some(From::Image), Some(From::Changed), Some(From::Written), Some(From::Image), Some(From::Image), None]);
            assert_eq!(["/proc/7/root/usr/bin/other", "/proc/7/root/tmp/x", "/proc/7/root/tmp/v/x", "/proc/7/cwd/x", "/bin/x"].map(from), [Some(From::Image), Some(From::Written), Some(From::Memory), None, None]);
        }
        // A file with two names: one was changed, and there overlayfs shows the copy under both of them (index=on), although the layer has it under one name only
        put("snapshots/1/fs/usr/bin/a", "both");
        std::fs::hard_link(d.join("snapshots/1/fs/usr/bin/a"), d.join("snapshots/1/fs/usr/bin/b")).unwrap();
        put("snapshots/9/fs/usr/bin/a", "both");
        put("evil", "evil");
        let v = View::from(vec![mount(&line(&format!("{}/snapshots/1/fs", d.display()))).unwrap()]);
        let facts = |f: &str| moment(&std::fs::metadata(d.join(f)).unwrap()).1;
        let copy = || Ran { own: number("snapshots/9/fs/usr/bin/a"), known: true, changed: facts("snapshots/9/fs/usr/bin/a"), ..Ran::default() };
        let of = |path: &str, ran: Ran, itself: &str| {
            let itself = Some(d.join(itself)).filter(|_| !itself.is_empty());
            v.shown(path, Some(ran), None, Box::new(move || held(itself?, 0).ok()), 0).unwrap()
        };
        assert_eq!([("/usr/bin/a", ""), ("/usr/bin/b", "snapshots/9/fs/usr/bin/a"), ("/usr/bin/b", "evil"), ("/usr/bin/b", "")].map(|(p, itself)| of(p, copy(), itself)), [From::Image, From::Image, From::Changed, From::Changed]);
        // ... it has another content since it was started; the image has only one name for it: then it was there, and is not any more
        assert_eq!((of("/usr/bin/b", Ran { changed: 1, ..copy() }, "snapshots/9/fs/usr/bin/a"), of("/usr/bin/other", copy(), "snapshots/1/fs/usr/bin/other")), (From::Changed, From::Changed));
        // That of the image again, in the layer: the time says that it was put there after the start, or before
        let (now, started) = (facts("snapshots/9/fs/usr/bin/a"), |at: i64, changed: i64| Ran { at, changed, ..copy() });
        assert_eq!([started(now + SECOND, 5), started(now - SECOND, 5), started(now - SECOND, now), started(0, 5)].map(|r| of("/usr/bin/a", r, "")), [From::Image, From::Changed, From::Image, From::Image]);
        // a layer by the link that Docker gives it
        std::fs::create_dir_all(d.join("snapshots/l")).unwrap();
        std::os::unix::fs::symlink("../1/fs", d.join("snapshots/l/ABC")).unwrap();
        let v = View::from(vec![mount(&line(&format!("{}/snapshots/l/ABC", d.display()))).unwrap()]);
        assert_eq!(["snapshots/1/fs/usr/bin/tool", "snapshots/l/ABC/usr/bin/tool", "snapshots/2/fs/usr/bin/tool"].map(|p| v.holds(8, d.join(p).to_str().unwrap(), &[])), [true, true, false]);
        assert_eq!(v.from_host(d.join("snapshots/1/fs/usr/bin/tool").to_str().unwrap(), None, None, &[], 0), Some(From::Image));
        // a directory of the host as root (LXC, vfs), and the host's own root directory
        let host = [mount("1 0 8:2 / / rw - ext4 /dev/a rw").unwrap(), mount("2 1 8:3 / /var/lib rw - ext4 /dev/b rw").unwrap()];
        let of = |l: &str| View::from(vec![mount(l).unwrap()]);
        let lxc = of("9 8 8:3 /lxc/a/rootfs / rw - ext4 /dev/b rw");
        assert_eq!((lxc.holds(8 << 20 | 3, "/var/lib/lxc/a/rootfs/x", &host), lxc.holds(8 << 20 | 3, "/var/lib/lxc/b", &host), of("9 8 8:2 / / rw - ext4 /dev/a rw").holds(8 << 20 | 2, "/bin/ls", &host)), (true, false, false));
        assert_eq!(View::from(vec![mount(&other).unwrap()]).from_layers("/x", None, 0), From::Unknown);
        // a layer of the image that is not found can be the one that has it
        assert_eq!(View::from(vec![mount(&line("no such/fs:1/fs")).unwrap()]).from_layers("/tmp/gone", None, 0), From::Unknown);
        // the image is removed
        assert_eq!(View::from(vec![mount(&line(&format!("{0}/snapshots/7/fs:{0}/snapshots/1/fs", d.display()))).unwrap()]).from_layers("/tmp/gone", None, 0), From::Unknown);
        // the container is removed, and with it the layer that it wrote to: a file of the image can have been changed there
        let v = View::from(vec![mount(&line("1/fs").replace("snapshots/9/fs", "snapshots/8/fs")).unwrap()]);
        assert_eq!([("/usr/bin/tool", None), ("/tmp/x", None), ("/usr/bin/tool", Some(0)), ("/tmp/x", Some(7))].map(|(p, own)| v.from_layers(p, own.map(|own| Ran { own, known: true, ..Ran::default() }), 0)), [From::Unknown, From::Written, From::Changed, From::Written]);
        // a volume, but neither the whole host nor its own programs
        let v = View::from(["9 8 0:50 / / rw - overlay o rw", "10 9 8:3 /vol /data rw - ext4 /dev/b rw", "11 9 8:2 / /host rw - ext4 /dev/a rw", "12 9 8:3 /ro /ro ro - ext4 /dev/b rw"].iter().map(|l| mount(l).unwrap()).collect());
        assert_eq!(["/var/lib/vol/x", "/var/lib/vol2/x", "/opt/x", "/usr/sbin/modprobe", "/var/lib/ro/x"].map(|p| v.shares(p, &host)), [true, false, false, false, false]);
        assert_eq!(["/var/lib/vol/x", "/proc/7/root/data/x", "/proc/7/root/x", "/opt/x"].map(|p| v.from_host(p, p.strip_prefix("/proc/7/root"), None, &host, 0)), [Some(From::Volume), Some(From::Volume), None, None]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// By hand, as the kernel does it.
    #[test]
    fn part_by_part() {
        let d = std::env::temp_dir().join(format!("amod-walk-{}", std::process::id()));
        std::fs::create_dir_all(d.join("a/b")).unwrap();
        std::fs::write(d.join("a/b/f"), "f").unwrap();
        for (l, to) in [("up", "../../a/b"), ("top", "/a"), ("file", "a/b/f"), ("a/loop", "loop"), ("a/out", "/etc/passwd"), ("gone", "nothing")] {
            std::os::unix::fs::symlink(to, d.join(l)).unwrap();
        }
        let open = || std::fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH).open(&d).unwrap();
        let of = |r: std::io::Result<std::fs::File>| r.map(|f| f.metadata().unwrap().ino()).map_err(|e| e.raw_os_error());
        for p in ["/", "", "a/b/f", "//a/./b//f", "up/f", "top/b/f", "file", "a/loop", "a/out", "gone", "a/../../../a/b", "a/b/f/x", "no/such", "../a", "file/", "a/b/f/", "a/b/", "a/.."] {
            for inside in [true, false] {
                for links in [None, Some(0)] {
                    let (kernel, own) = (of(open_below(&d, p, inside, None)), of(walk(open(), p.trim_start_matches('/'), inside, links)));
                    assert!(kernel == own || kernel.is_err() && own.is_err() && !inside, "{} {}: {:?} {:?}", p, inside, kernel, own);
                }
            }
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Names that lead to a file through a link of proc(5), as the process has them: here a thread with a directory of its own.
    #[test]
    fn by_the_links_of_proc() {
        let d = std::fs::canonicalize(std::env::temp_dir()).unwrap().join(format!("amod-links-{}", std::process::id()));
        std::fs::create_dir_all(d.join("a/b")).unwrap();
        for f in ["x.sh", "a/x.sh", "a/b/x.sh", "a/gone (deleted)"] {
            std::fs::write(d.join(f), f).unwrap();
        }
        std::os::unix::fs::symlink("/proc/self/cwd", d.join("here")).unwrap();
        let (open, root) = (std::fs::File::open(d.join("a/b")).unwrap(), View::from(vec![mount("1 0 8:2 / / rw - ext4 /dev/a rw").unwrap()]));
        let ((tell, tid), (go, wait)) = (mpsc::channel(), mpsc::channel::<()>());
        let there = d.join("a");
        let t = std::thread::spawn(move || {
            let own = unsafe { libc::unshare(libc::CLONE_FS) } == 0 && std::env::set_current_dir(there).is_ok();
            tell.send((unsafe { libc::gettid() }, own)).unwrap();
            _ = wait.recv();
        });
        let (pid, own) = tid.recv().unwrap();
        assert!(own);
        let eyes = Eyes::of(pid, 0, 0);
        let of = |eyes: Eyes, p: &str| Some(root.find(eyes, p, &[])).filter(|f| f.is != Look::Nobody).map(|f| (f.path.strip_prefix(d.to_str().unwrap()).unwrap_or(&f.path).to_string(), f.is == Look::There));
        let me = std::process::id();
        for (p, to) in [
            ("/proc/self/cwd/x.sh".into(), "/a/x.sh"),
            ("/proc/thread-self/cwd/./b/x.sh".into(), "/a/b/x.sh"),
            ("/proc/self/cwd/../x.sh".into(), "/x.sh"),
            (format!("/proc/self/root{}/x.sh", d.display()), "/x.sh"),
            (format!("/proc/self/root/../..{}/x.sh", d.display()), "/x.sh"),
            (format!("{}/here/x.sh", d.display()), "/a/x.sh"),
            (format!("/proc/{}/task/{}/cwd/x.sh", me, pid), "/a/x.sh"),
            (format!("/proc/{}/fd/{}/x.sh", me, open.as_raw_fd()), "/a/b/x.sh"),
            (format!("/dev/fd/{}/../x.sh", open.as_raw_fd()), "/a/x.sh"),
            (format!("/proc/self/fd/{}/../../x.sh", open.as_raw_fd()), "/x.sh"),
            // a name that only looks like the mark of the kernel
            (format!("{}/a/gone (deleted)", d.display()), "/a/gone (deleted)"),
        ] {
            assert_eq!(of(eyes, &p), Some((to.to_string(), true)), "{}", p);
        }
        // one of two names is removed: the file is still there, but not under the name that it was started by
        let was = std::fs::File::open(d.join("a/b/x.sh")).unwrap();
        std::fs::hard_link(d.join("a/b/x.sh"), d.join("other")).unwrap();
        std::fs::remove_file(d.join("a/b/x.sh")).unwrap();
        let by = |f: &std::fs::File| of(Eyes { pid: me as i32, ..eyes }, &format!("/dev/fd/{}", f.as_raw_fd()));
        assert_eq!(by(&was), Some(("/a/b/x.sh".into(), false)));
        // ... and what is called like the mark is another file
        std::fs::write(d.join("a/b/x.sh (deleted)"), "").unwrap();
        assert_eq!((by(&was), by(&std::fs::File::open(d.join("a/b/x.sh (deleted)")).unwrap())), (Some(("/a/b/x.sh".into(), false)), Some(("/a/b/x.sh (deleted)".into(), true))));
        // nothing is there: the directory is known. Nobody has seen the process: its `self` is that of nobody
        assert_eq!(of(eyes, "/proc/self/cwd/no.sh"), Some(("/a/no.sh".into(), false)));
        // nor is the directory
        assert_eq!((root.find(eyes, "/no/no.sh", &[]), root.find(Eyes { pid: 0, ..eyes }, "/no/no.sh", &[])), (Found::named("/no/no.sh", Look::Gone), Found::named("/no/no.sh", Look::Nobody)));
        let mnt = std::fs::metadata("/proc/self/ns/mnt").unwrap().ino() as u32;
        assert_eq!((of(Eyes::of(0, pid, mnt), "/proc/self/cwd/x.sh"), of(Eyes::of(0, pid, mnt), &format!("/proc/{}/task/{}/cwd/x.sh", me, pid))), (None, Some(("/a/x.sh".into(), true))));
        drop(go);
        t.join().unwrap();
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// What a process has is not what the first one of its container has, when it has mounts or a root directory of its own.
    #[test]
    fn by_who_has_it() {
        let d = std::fs::canonicalize(std::env::temp_dir()).unwrap().join(format!("amod-who-{}", std::process::id()));
        let own = d.to_str().unwrap().to_string();
        for f in ["bin/x.sh", "jail/bin/x.sh", "jail/bin/y.sh", "shut/z.sh"] {
            std::fs::create_dir_all(d.join(f).parent().unwrap()).unwrap();
            std::fs::write(d.join(f), f).unwrap();
        }
        std::fs::set_permissions(d.join("shut"), std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let (me, root) = (std::process::id() as i32, View::from(vec![mount("1 0 8:2 / / rw - ext4 /dev/a rw").unwrap()]));
        let mnt = std::fs::metadata("/proc/self/ns/mnt").unwrap().ino() as u32;
        let of = |pid: i32, p: String| {
            let f = root.find(Eyes::of(pid, me, mnt), &p, &[]);
            (f.path.replacen(&own, "", 1), f.is)
        };
        let all = |pid: i32| ["bin/x.sh", "bin/y.sh", "no/x.sh"].map(|f| of(pid, format!("{}/{}", own, f)));
        let is = |l: [(&str, Look); 3]| l.map(|(p, is)| (p.to_string(), is));
        // the process is there, or has ended
        let (home, none) = (is([("/bin/x.sh", Look::There), ("/bin/y.sh", Look::Gone), ("/no/x.sh", Look::Gone)]), is([("/bin/x.sh", Look::Nobody), ("/bin/y.sh", Look::Nobody), ("/no/x.sh", Look::Nobody)]));
        assert_eq!([all(me), all(0)], [home.clone(), home.clone()]);
        // with an empty directory of its own over that one
        let at = format!("{}/bin", own);
        let by = |eyes: Eyes, p: String| {
            let f = root.find(eyes, &p, &[]);
            (f.path.replacen(&own, "", 1), f.is)
        };
        let of_all = |eyes: Eyes| ["bin/x.sh", "bin/y.sh", "no/x.sh"].map(|f| by(eyes, format!("{}/{}", own, f)));
        let first = Another::new();
        let there = apart(move || puts("tmpfs", "x", &at, 0), |pid| {
            // as it was when its program was started; it has gone there since then, or come back; it has ended, and the one that has made it is still there, or nobody
            [(pid, pid, 0), (pid, me, 0), (first.0, pid, 0), (0, pid, pid), (0, pid, 0)].map(|(p, at, maker)| of_all(Eyes::told(p, at, [maker, first.0])))
        });
        let empty = is([("/bin/x.sh", Look::Gone), ("/bin/y.sh", Look::Gone), ("/no/x.sh", Look::Gone)]);
        assert!(there.as_ref().map_or(true, |t| *t == [empty.clone(), home.clone(), none.clone(), empty, none.clone()]), "{:?}", there);
        // After chroot(2) a file has another name there than the links of /proc say: what is not found by such a one may be there
        let at = CString::new(format!("{}/jail", own)).unwrap();
        let there = apart(move || assert_eq!(unsafe { libc::chroot(at.as_ptr()) }, 0), |pid| ["/bin/y.sh".to_string(), "/bin/z.sh".into(), format!("{}/jail/bin/x.sh", own)].map(|p| of(pid, p)));
        // (nobody has said which one it had when its program was started: then what it does not find is looked for in that of the container)
        assert!(there.as_ref().map_or(true, |t| *t == is([("/jail/bin/y.sh", Look::There), ("/jail/bin/z.sh", Look::Gone), ("/jail/bin/x.sh", Look::There)])), "{:?}", there);
        // As above: it has it from the start, or since then, or no more; it has ended, and its maker has it, or nobody
        let ways = |pid: i32| {
            let all = [(pid, pid, 0), (pid, me, 0), (first.0, pid, 0), (0, pid, pid), (0, pid, 0)].map(|(p, at, maker)| Eyes::told(p, at, [maker, first.0]));
            // what it calls so itself, and what the links of proc(5) call so
            (all.map(|e| by(e, "/amod-in/y.sh".into())), all.map(|e| by(e.from_top(), format!("{}/bin/x.sh", own)).1), all.map(Eyes::apart))
        };
        std::fs::create_dir_all(d.join("jail/amod-in")).unwrap();
        std::fs::write(d.join("jail/amod-in/y.sh"), "").unwrap();
        let (jailed, other) = (("/jail/amod-in/y.sh".to_string(), Look::There), |is| ("/amod-in/y.sh".to_string(), is));
        let (names, own_root) = ([jailed.clone(), other(Look::Gone), other(Look::Nobody), jailed, other(Look::Nobody)], [true, false, true, true, true]);
        let there = below_root(&format!("{}/jail", own), ways);
        assert!(there.as_ref().map_or(true, |t| *t == (names.clone(), [Look::There; 5], own_root)), "{:?}", there);
        // ... and with mounts of its own nobody else can stand for it, whatever the name begins with
        let at = CString::new(format!("{}/jail", own)).unwrap();
        let there = apart(move || assert_eq!(unsafe { libc::chroot(at.as_ptr()) }, 0), ways);
        assert!(there.as_ref().map_or(true, |t| *t == (names, [Look::Nobody, Look::There, Look::Nobody, Look::Nobody, Look::Nobody], own_root)), "{:?}", there);
        // who may not look there. The thread that asks for this one begins with its rights
        if unsafe { libc::geteuid() } == 0 {
            let shut = std::thread::scope(|s| s.spawn(|| {
                unsafe { libc::setfsuid(65534) };
                ["shut/z.sh", "bin/x.sh"].map(|f| of(me, format!("{}/{}", own, f)))
            }).join().unwrap());
            assert_eq!(shut, [("/shut/z.sh".to_string(), Look::Refused), ("/bin/x.sh".to_string(), Look::There)]);
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A file system can give any error for an answer. That is not the end of the process.
    #[test]
    fn why_nobody_knows_it() {
        let of = |gone: bool| [None, Some(libc::ENOENT), Some(libc::ENOTDIR), Some(libc::EACCES), Some(libc::EIO), Some(libc::ESRCH), Some(libc::EMFILE), Some(libc::ENOMEM), Some(libc::EINTR), Some(libc::EAGAIN), Some(libc::ESTALE)].map(|e| why(e, || gone));
        let (n, g, r) = (Look::Nobody, Look::Gone, Look::Refused);
        assert_eq!((of(false), of(true)), ([n, g, g, r, r, r, r, r, r, r, r], [n, g, g, r, r, n, n, n, n, n, r]));
    }

    extern "C" fn waits(_: *mut libc::c_void) -> i32 {
        loop { unsafe { libc::pause(); } }
    }

    /// The first thread of a process has another root directory than the others (unshare(2), CLONE_FS): it is the one that has that of the process at its start who is asked.
    #[test]
    fn threads_with_other_root_directories() {
        let mut stack = vec![0u128; 4096];
        let top = unsafe { stack.as_mut_ptr().add(stack.len()) };
        let flags = libc::CLONE_VM | libc::CLONE_FILES | libc::CLONE_SIGHAND | libc::CLONE_THREAD;
        // SAFETY: as below
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            unsafe {
                libc::clone(waits, top.cast(), flags, std::ptr::null_mut());
                libc::chroot(c"/usr".as_ptr());
                libc::chdir(c"/".as_ptr());
                libc::pause();
            }
        }
        let me = std::process::id() as i32;
        let (mnt, all, usr) = (mnt_of(me), root_id(me).unwrap(), auditd_modular::process::kernel_id("/usr").unwrap());
        let end = Instant::now() + Duration::from_secs(5);
        while std::fs::read_link(format!("/proc/{}/cwd", pid)).map_or(true, |l| l != Path::new("/usr")) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
        let who = [all, usr, (0, 0), (1, 2)].map(|id| Root::of(pid, mnt, id).map(|r| r.who == pid));
        let lives = [pid, 0].map(|pid| Eyes { pid, ..Eyes::default() }.lives());
        unsafe { libc::kill(pid, libc::SIGKILL); libc::waitpid(pid, std::ptr::null_mut(), 0); }
        assert!(unsafe { libc::geteuid() } != 0 || who == [Some(false), Some(true), Some(true), None], "{:?}", who);
        assert_eq!((lives, Eyes { pid, ..Eyes::default() }.lives()), ([true, false], false));
    }

    /// The first thread of a process ends, and the others go on: what the links of proc(5) say of the process is gone, and not what they say of its threads.
    #[test]
    fn a_process_without_its_first_thread() {
        let mut stack = vec![0u128; 4096];
        let top = unsafe { stack.as_mut_ptr().add(stack.len()) };
        let flags = libc::CLONE_VM | libc::CLONE_FS | libc::CLONE_FILES | libc::CLONE_SIGHAND | libc::CLONE_THREAD;
        // SAFETY: after fork() the child only makes system calls, and its thread has a stack of its own
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            unsafe {
                libc::clone(waits, top.cast(), flags, std::ptr::null_mut());
                libc::syscall(libc::SYS_exit, 0);
            }
        }
        let first = |pid: i32| held(format!("/proc/{}/root", pid), libc::O_DIRECTORY).is_ok();
        let end = Instant::now() + Duration::from_secs(5);
        while first(pid) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
        let me = std::process::id() as i32;
        let seen = (first(pid), Root::of(pid, mnt_of(me), root_id(me).unwrap()).map(|r| r.who != pid), begins(Eyes::told(pid, me, [0, me]), "/etc/passwd", 4), begins(Eyes { others: [0, 0], ..Eyes::told(pid, me, [0, me]) }, "/etc/passwd", 4));
        unsafe { libc::kill(pid, libc::SIGKILL); libc::waitpid(pid, std::ptr::null_mut(), 0); }
        assert_eq!(seen, (false, Some(true), Some(b"root".to_vec()), Some(b"root".to_vec())));
        assert!(Root::of(pid, 0, (0, 0)).is_none() && Root::of(0, 0, (0, 0)).is_none() && Root::of(me, mnt_of(me) + 1, (0, 0)).is_none() && Root::of(me, 0, (1, 2)).is_none());
    }

    #[test]
    fn through_the_first_process() {
        let me = std::process::id() as i32;
        let mnt = std::fs::metadata("/proc/self/ns/mnt").unwrap().ino() as u32;
        // no process has the number 0
        assert_eq!(begins(Eyes::of(0, me, mnt), "/etc/passwd", 4).as_deref(), Some(&b"root"[..]));
        assert!(begins(Eyes::of(0, me, mnt + 1), "/etc/passwd", 4).is_none() && seen_by(Eyes::of(me, 0, 0), "/etc/passwd").is_some());
    }

    #[test]
    fn contents() {
        let d = std::env::temp_dir().join(format!("amod-same-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let file = |n: &str, b: &[u8]| {
            std::fs::write(d.join(n), b).unwrap();
            open_below(&d, n, false, None).unwrap()
        };
        let mut big = vec![7u8; 9 << 20];
        let (a, b) = (file("a", &big), file("b", &big));
        // wherever they differ
        let others = [0, 5 << 20, (9 << 20) - 1].map(|at| {
            big[at] = 8;
            let f = file(&format!("c{}", at), &big);
            big[at] = 7;
            f
        });
        let look = |sure: bool| (same(&a, &b, sure), others.iter().map(|o| same(&a, o, sure)).collect::<Vec<_>>());
        let known = || KNOWN.lock().unwrap().iter().filter(|k| k.0[0].1 == a.metadata().unwrap().ino()).count();
        let right = || (Some(true), vec![Some(false); 3]);
        assert_eq!((look(true), known()), (right(), 0));
        // that is kept, but not for one that was changed just now, or whose number and time somebody chooses
        std::thread::sleep(Duration::from_millis(1100));
        assert_eq!((look(false), known()), (right(), 0));
        assert_eq!((look(true), known(), look(true), known()), (right(), 4, right(), 4));
        std::fs::write(d.join("b"), vec![6u8; 9 << 20]).unwrap();
        assert_eq!((same(&a, &b, true), known()), (Some(false), 4));
        assert_eq!((same(&file("d", b""), &file("e", b""), true), same(&file("f", b"1"), &file("g", b"2"), true)), (Some(true), Some(false)));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
