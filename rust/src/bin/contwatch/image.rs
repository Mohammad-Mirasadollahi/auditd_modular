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
use auditd_modular::told::number;
use crate::files::Names;
use crate::kernel::{BTRFS, OVERLAY, TMPFS};
use crate::posture::places;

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
    pub(crate) made: Made,
    /// about so many bytes of memory, see Table::sees()
    pub(crate) size: usize,
}

/// File systems that have no programs, or where the time of a file is the clock of this kernel. On all others it is what somebody likes: who serves it (FUSE, NFS), or has made the disk or the image
pub(crate) const TIMELY: &[&str] = &["tmpfs", "ramfs", "hugetlbfs", "devtmpfs", "devpts", "mqueue", "proc", "sysfs", "cgroup", "cgroup2", "debugfs", "tracefs", "securityfs", "bpf", "efivarfs", "configfs", "pstore", "fusectl", "binfmt_misc",
                                     "autofs", "rpc_pipefs", "selinuxfs"];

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
    /// the kind of its file system, and the number of that; 0: not known
    pub(crate) magic: u64,
    dev: u32,
}

impl Facts {
    /// What the kernel has told of a program.
    pub(crate) fn told(changed: i64, magic: u64) -> Facts {
        Facts { changed, magic, ..Facts::default() }
    }

    /// Of a directory, a pipe or a device only where it lies.
    fn of(f: &std::fs::File) -> Option<Facts> {
        let m = f.metadata().ok()?;
        let mut s: libc::statfs = unsafe { std::mem::zeroed() };
        let told = unsafe { libc::fstatfs(f.as_raw_fd(), &mut s) } == 0;
        let (len, changed) = if m.is_file() { moment(&m) } else { (0, 0) };
        Some(Facts { changed, len, magic: if told { s.f_type as u64 } else { 0 }, dev: kernel_dev(m.dev()) })
    }
}

/// The length of a file, and when it was changed last.
fn moment(m: &std::fs::Metadata) -> (u64, i64) {
    (m.len(), m.ctime().saturating_mul(1_000_000_000).saturating_add(m.ctime_nsec()))
}

/// What a process finds at a path.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Found {
    /// where it is, as the container calls it, with the links on the way resolved
    pub(crate) path: String,
    /// it is still there; also when nobody can say it
    pub(crate) there: bool,
    /// ... else these are those of its directory
    pub(crate) file: Facts,
    /// there was no answer in time, or it was not asked for any more
    pub(crate) silent: bool,
}

impl Found {
    /// Nobody has looked.
    pub(crate) fn named(path: &str) -> Found {
        Found { path: path.to_string(), there: true, file: Facts::default(), silent: false }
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
}

impl From {
    pub(crate) fn name(self) -> &'static str {
        match self {
            From::Image => "image",
            From::Written => "written",
            From::Changed => "changed",
            From::Volume => "volume",
            From::Memory => "memory",
            From::Unknown => "unknown",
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

/// How long the lists were read since then: that of each namespace, and all.
#[derive(Default)]
struct Reads {
    since: Option<Instant>,
    of: HashMap<u32, Duration>,
    all: Duration,
}

thread_local!(static READS: RefCell<Reads> = RefCell::default());

/// The time of the processor that this thread has used (clock_gettime(2)). What else the host has to do does not count.
pub(crate) fn used() -> Duration {
    let mut t: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) };
    Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
}

/// The mounts of a process line by line, as long as there is time for those of its namespace.
struct List {
    lines: Option<Box<dyn Iterator<Item = String>>>,
    mnt: u32,
    began: Duration,
    may: Duration,
    n: usize,
    /// the time is over: what was not found can be in the rest
    cut: bool,
}

impl List {
    fn of(pid: i32) -> List {
        let (mnt, began) = (std::fs::metadata(format!("/proc/{}/ns/mnt", pid)).map_or(0, |m| m.ino() as u32), used());
        let may = READS.with_borrow_mut(|r| {
            if r.since.map_or(true, |t| t.elapsed() >= Duration::from_secs(1)) {
                *r = Reads { since: Some(Instant::now()), ..Reads::default() };
            }
            let own = LISTS.saturating_sub(r.of.get(&mnt).copied().unwrap_or_default());
            if own.is_zero() { own } else { own.min(ALL_LISTS.saturating_sub(r.all).max(ONE_LIST)) }
        });
        let lines = (!may.is_zero()).then(|| Box::new(lines(format!("/proc/{}/mountinfo", pid))) as Box<dyn Iterator<Item = String>>);
        List { cut: lines.is_none(), lines, mnt, began, may, n: 0 }
    }
}

impl Iterator for List {
    type Item = String;

    fn next(&mut self) -> Option<String> {
        self.n += 1;
        self.cut |= self.n % 64 == 0 && used().saturating_sub(self.began) >= self.may;
        if self.cut { None } else { self.lines.as_mut()?.next() }
    }
}

impl Drop for List {
    fn drop(&mut self) {
        let took = used().saturating_sub(self.began);
        READS.with_borrow_mut(|r| {
            *r.of.entry(self.mnt).or_default() += took;
            r.all += took;
        });
    }
}

/// The mounts of a process. Of too many the root directory is still looked for: what lies on that is asked for most.
pub(crate) fn mounts(pid: i32, most: (usize, usize)) -> Vec<Mount> {
    let (mut all, mut size, mut root) = (Vec::new(), 0, false);
    // for those of the host there is always time
    let list: Box<dyn Iterator<Item = String>> = if pid == 1 { Box::new(lines("/proc/1/mountinfo")) } else { Box::new(List::of(pid)) };
    for l in list {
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
    all
}

/// Does a process have an overlay with this number twice at the same place?
pub(crate) fn on_itself(pid: i32, dev: u32) -> bool {
    let (dev, mut places) = (format!("{}:{}", dev >> 20, dev & 0xfffff), HashSet::new());
    let mut all = List::of(pid).filter(|l| l.split(' ').nth(2) == Some(&dev) && l.contains(" - overlay "));
    all.any(|l| !places.insert(number(l.split(' ').nth(4))))
}

/// The number of the mount that a file lies on. The file system is not asked: it may not answer. statx(2) has it since Linux 5.8, this one since 3.15
/// (proc_pid_fdinfo(5)).
pub(crate) fn mount_id(path: &str) -> Option<u64> {
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_CLOEXEC).open(path).ok()?;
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
    let d = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC).open(dir)?;
    let path = path.trim_start_matches('/');
    let p = CString::new(if path.is_empty() { "." } else { path })?;
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_CLOEXEC | if inside { 0 } else { libc::O_NOFOLLOW }) as u64;
    how.resolve = if inside { libc::RESOLVE_IN_ROOT | libc::RESOLVE_NO_MAGICLINKS } else { libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS };
    let fd = unsafe { libc::syscall(libc::SYS_openat2, d.as_raw_fd(), p.as_ptr(), &how, std::mem::size_of::<libc::open_how>()) };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        return match e.raw_os_error() {
            Some(libc::ENOSYS) => walk(d, path, inside, of),
            // with another root directory openat2(2) follows no link of proc(5), and `self` is nothing for one that has no number in there
            Some(libc::ELOOP | libc::ENOENT) if of.is_some() => walk(d, path, inside, of),
            _ => Err(e),
        };
    }
    Ok(unsafe { std::fs::File::from(OwnedFd::from_raw_fd(fd as i32)) })
}

/// The same part by part, for a kernel that has no openat2(2) (before Linux 5.6), and for the links of proc(5).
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
                way.push(std::fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC).open(format!("/proc/{}", pid))?);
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

/// The same content.
fn same(a: &std::fs::File, b: &std::fs::File) -> Option<bool> {
    let now = (auditd_modular::now_s() * 1e9) as i64;
    let both = [a.metadata().ok()?, b.metadata().ok()?].map(|m| (m.dev(), m.ino(), m.len(), m.ctime().saturating_mul(1_000_000_000).saturating_add(m.ctime_nsec())));
    if both[0].2 != both[1].2 {
        return Some(false);
    }
    // a time says no more of a change in the last moments: the clock of the files goes on by steps
    let keep = both[0].2 > LARGE && both.iter().all(|m| m.3 < now - 1_000_000_000);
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

impl View {
    /// Those that are there, and the root directory that was there first.
    fn all(&self) -> impl Iterator<Item = &Mount> {
        self.mounts.iter().chain(&self.root)
    }

    /// Is the file system with this number an overlay that is mounted in there?
    pub(crate) fn is_overlay(&self, dev: u32) -> bool {
        self.all().any(|m| m.dev == dev && m.kind == "overlay")
    }

    /// Does this file lie in the directory that overlayfs keeps for itself? By the number of that; when it is not told (`dir` 0) by the names.
    pub(crate) fn works_in(&self, dir: u64, file: &Names) -> bool {
        self.layers.as_ref().map_or(false, |l| if dir != 0 { l.work == dir } else { file.up == "work" && file.up2 == l.place })
    }

    /// As a process of the container has it. None: it is gone.
    pub(crate) fn of(pid: i32) -> Option<View> {
        let top = std::fs::read_link(format!("/proc/{}/root", pid)).map_or("/".into(), |l| l.to_string_lossy().into_owned());
        Some(mounts(pid, MOUNTS)).filter(|m| !m.is_empty()).map(|m| View { top, ..View::from(m) })
    }

    pub(crate) fn from(mounts: Vec<Mount>) -> View {
        // what was mounted on the root directory is called "/" too, but it lies on that one, or on another one like itself
        let on: HashSet<u64> = mounts.iter().filter(|m| m.point == "/").map(|m| m.id).collect();
        let root = mounts.iter().find(|m| m.point == "/" && (m.above == m.id || !on.contains(&m.above))).cloned();
        View::with(root, mounts)
    }

    fn with(root: Option<Mount>, mounts: Vec<Mount>) -> View {
        let layers = root.as_ref().filter(|m| m.kind == "overlay").and_then(|m| layers(&m.options));
        // each text is a piece of memory of its own
        let size = mounts.iter().chain(&root).map(|m| std::mem::size_of::<Mount>() + 5 * 16 + m.root.len() + m.point.len() + m.kind.len() + m.from.len() + 2 * m.options.len()).sum();
        View { mounts, root, layers, top: "/".into(), made: Made::default(), size }
    }

    /// The first list of a container. `dev`: the overlay that was its root directory when its first program started: that one can have put another one in its place before the list was read. 0: not known.
    pub(crate) fn first(self, dev: u32) -> View {
        match self.mounts.iter().find(|m| m.dev == dev && m.kind == "overlay") {
            Some(m) if dev != 0 && self.overlay() != dev => View { top: self.top, ..View::with(Some(Mount { point: "/".into(), ..m.clone() }), self.mounts) },
            _ => self,
        }
    }

    /// A list that was read after this one: what was the root directory first stays that.
    pub(crate) fn after(self, first: &View) -> View {
        if first.root.is_none() {
            return self;
        }
        View { root: first.root.clone(), layers: first.layers.clone(), top: first.top.clone(), ..self }
    }

    /// The first ones only, and the root directory. None: there are no more.
    pub(crate) fn cut(&self) -> Option<View> {
        let root = self.root.as_ref().map(|m| m.id);
        let few = || self.mounts.iter().enumerate().filter(|(i, m)| *i < FEW || Some(m.id) == root).map(|(_, m)| m.clone()).collect();
        (self.mounts.len() > FEW + 1).then(|| View { made: self.made.clone(), ..View::from(few()).after(self) })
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
        let mut all = List::of(pid);
        let there = all.any(|l| l.split(' ').next().and_then(|n| n.parse().ok()) == Some(id)) || mount_id(&format!("/proc/{}/root", pid)) == Some(id);
        Some(there).filter(|t| *t || !all.cut)
    }

    /// The directory that a process works in lies on none of the mounts that it has: it was given one of the host, and all others are above that one.
    /// Of a process with a root directory below that of the container (chroot(2)) the list has only what is mounted in there, and not what that one lies on.
    pub(crate) fn works_outside(pid: i32) -> bool {
        let of = |what: &str| mount_id(&format!("/proc/{}/{}", pid, what));
        let Some(id) = of("cwd").filter(|id| of("root") != Some(*id)) else { return false };
        let (mut own, mut n) = (List::of(pid), 0);
        let there = own.any(|l| {
            n += 1;
            l.split(' ').next().and_then(|n| n.parse().ok()) == Some(id)
        });
        n > 0 && !there && !own.cut
    }

    /// Is this the root directory of the container, by the link of proc(5) and the number of its file system?
    pub(crate) fn is_root(&self, link: &Path, dev: u32) -> bool {
        link == Path::new(&self.top) && self.root.as_ref().map_or(false, |r| r.dev == dev)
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
        !SYSTEM.iter().any(|d| below(path, d)) && self.mounts.iter().filter(|m| !m.read_only && m.point != "/").flat_map(|m| places(m.dev, &m.root, host)).any(|(_, d)| d != "/" && below(path, &d))
    }

    /// Where a file of this container came from that a process of the host runs, as far as its path says which one it is: by the directory where the host has the same
    /// overlay, by that of a layer, or by a directory of the host that the container has. `inside`: it leads through a process of the container, and this is what that one calls it. `whose`: as for patient().
    pub(crate) fn from_host(&self, path: &str, inside: Option<&str>, host: &[Mount], whose: u32) -> Option<From> {
        let below = |dir: &str| path.strip_prefix(dir.trim_end_matches('/')).filter(|r| r.starts_with('/'));
        let mounted = covering(host, path).filter(|m| m.dev == self.overlay() && m.root == "/").and_then(|m| below(&m.point));
        let own = mounted.or_else(|| below(self.layers.as_ref()?.upper.to_str()?));
        match own.or(inside) {
            Some(file) => match self.mount_of(file).filter(|m| own.is_none() && m.point != "/") {
                Some(m) => Some(if m.kind == "tmpfs" { From::Memory } else { From::Volume }),
                None => self.layers.as_ref().map(|_| self.from_layers(file, None, whose)),
            },
            None if self.layers.as_ref().map_or(false, |l| l.lower.iter().any(|d| is_in(d, Path::new(path)))) => Some(From::Image),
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
        // of these stat(2) can have another number than the list of the mounts
        let dev = if matches!(file.magic, OVERLAY | BTRFS) { 0 } else { file.dev };
        self.mount_of(path).map_or(false, |m| self.made.has(m.dev)) || self.is_made(dev, file.magic)
    }

    /// What a file on the overlay that is the root of the container is: the file in the layer that is written to, compared with that of the image.
    /// `known`: the kernel has seen it in that layer when it ran, by this number there (0: not known). `whose`: as for patient().
    pub(crate) fn from_layers(&self, path: &str, known: Option<u64>, whose: u32) -> From {
        self.shown(path, known, None, whose).unwrap_or_else(|other| other)
    }

    /// The same of the file that a process runs, or has at this path (`own`). One that has mounts of its own, or another root directory than the container, can have another file there than the overlay: then
    /// Err says where that one came from. So can the container itself, when the list of its mounts is a moment older.
    pub(crate) fn shown(&self, path: &str, known: Option<u64>, own: Option<Facts>, whose: u32) -> Result<From, From> {
        let Some(l) = self.layers.clone() else { return Ok(From::Unknown) };
        let (path, dev) = (path.to_string(), self.overlay());
        let ask = move || {
            let Some(own) = own.filter(|o| o.dev != 0) else { return Ok(l.from(&path, known)) };
            // where the layers lie on several file systems a file has the number of its layer (overlayfs.rst, "Inode properties")
            if own.dev != dev && (own.magic != OVERLAY || l.on_one()) {
                return Err(if own.magic == TMPFS { From::Memory } else { From::Volume });
            }
            match l.from(&path, known) {
                // another file of the overlay is mounted on that of the image
                From::Image if own.changed != 0 && l.shows(&path).map_or(false, |f| f != (own.len, own.changed)) => Err(From::Changed),
                from => Ok(from),
            }
        };
        // the layers of an image can be on a file system that fetches them from the registry as they are needed
        patient(whose, COMPARE, ask).unwrap_or(Ok(From::Unknown))
    }

    /// Something else may be at the path of a program by now: is what ran another file than the one that the image has there? By its content as long as it runs (`exe`: the link to
    /// it, as it was read before), after that by its number (`ran`; 0: not known). On an overlay that is the number of the file in the layer below, or of its copy, and the highest
    /// bits can say which layer it is (overlayfs.rst, "Inode properties").
    pub(crate) fn ran_another(&self, eyes: Eyes, exe: Option<&[u8]>, ran: u64, path: &str) -> bool {
        let Some(l) = self.layers.clone() else { return false };
        let (link, exe, path) = (format!("/proc/{}/exe", eyes.pid), exe.map(<[u8]>::to_vec), path.to_string());
        let ask = move || {
            let There::File(of_image) = l.image(&path) else { return false };
            let runs = |exe: Vec<u8>| {
                let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_CLOEXEC).open(&link).ok()?;
                // another process can have this number by now
                let still = std::fs::read_link(&link).ok()?.as_os_str().as_bytes() == exe;
                if still { same(&f, &of_image) } else { None }
            };
            let is = |f: &std::fs::File| f.metadata().map_or(true, |m| (m.ino() ^ ran) << 16 == 0);
            exe.and_then(runs).map_or_else(|| ran != 0 && !is(&of_image) && !matches!(l.at(&l.upper, &path), There::File(f) if is(&f)), |same| !same)
        };
        patient(eyes.mnt, COMPARE, ask).unwrap_or(false)
    }

    /// What a process finds at this path. A name alone is known when nobody is left to look with.
    pub(crate) fn find(&self, eyes: Eyes, path: &str) -> Found {
        let (name, top) = (path.to_string(), self.top.clone());
        let look = move || {
            let path = name;
            let inside = |name: &str| name.strip_prefix(top.trim_end_matches('/')).filter(|p| p.starts_with('/')).unwrap_or(name).to_string();
            // as the kernel calls it, with a mark behind it when its name was removed: it can have another one still. A pipe has no name
            let of = |f: std::fs::File| {
                let l = std::fs::read_link(format!("/proc/thread-self/fd/{}", f.as_raw_fd())).ok()?.to_string_lossy().into_owned();
                // a file can be called so, too: then it is there under the whole name
                let called = |name: &str| eyes.open(&inside(name)).and_then(|o| Some((o.metadata().ok()?, f.metadata().ok()?))).map_or(false, |(a, b)| (a.dev(), a.ino()) == (b.dev(), b.ino()));
                let gone = l.strip_suffix(" (deleted)").filter(|_| !called(&l)).map(|l| (l.to_string(), false));
                Some(gone.unwrap_or((l, true))).filter(|l| l.0.starts_with('/'))
            };
            // the file that is open there, for a script that was started by its descriptor (fexecve(3)): the container need not have the path for that
            let open = ["/dev/fd/", "/proc/self/fd/", "/proc/thread-self/fd/"].iter().find_map(|d| path.strip_prefix(d)?.parse::<u32>().ok());
            let facts = |f: &std::fs::File| Facts::of(f).unwrap_or_default();
            let (file, (found, there)) = if let Some(n) = open {
                let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_CLOEXEC).open(format!("/proc/{}/fd/{}", eyes.pid, n)).ok()?;
                (facts(&f), of(f)?)
            } else if let Some(f) = eyes.open(&path) {
                (facts(&f), of(f)?)
            } else {
                let (dir, name) = path.rsplit_once('/')?;
                let d = eyes.open(dir)?;
                (facts(&d), (format!("{}/{}", of(d)?.0.trim_end_matches('/'), name), false))
            };
            Some(Found { path: inside(&found), there, file, silent: false })
        };
        match ask(eyes.mnt, PATIENCE, look) {
            Ok(found) => found.unwrap_or_else(|| Found::named(path)),
            Err(why) => Found { silent: true, file: Facts { changed: if why == Silent::Late { i64::MAX } else { 0 }, ..Facts::default() }, ..Found::named(path) },
        }
    }
}

/// The file that a process runs. None: it is gone, or it runs another one by now (`exe`: the link to it, as it was read before).
pub(crate) fn running(eyes: Eyes, exe: &[u8]) -> Option<Facts> {
    let (link, exe) = (format!("/proc/{}/exe", eyes.pid), exe.to_vec());
    patient(eyes.mnt, PATIENCE, move || {
        let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_CLOEXEC).open(&link).ok()?;
        Facts::of(&f).filter(|_| std::fs::read_link(&link).map_or(false, |l| l.as_os_str().as_bytes() == exe))
    })?
}

/// Does this file lie in the layer? Docker names one by a short link: .../overlay2/l/ABC, which leads to .../overlay2/ID/diff.
fn is_in(layer: &Path, path: &Path) -> bool {
    let near = || layer.ancestors().nth(2).map_or(false, |home| home.parent().is_some() && path.starts_with(home));
    path.starts_with(layer) || near() && std::fs::canonicalize(layer).map_or(false, |r| path.starts_with(r))
}

impl Layers {
    fn have(&self, path: &Path) -> bool {
        let own = |l: &Path| l.parent().is_none() || SYSTEM.iter().any(|d| l.starts_with(d));
        path.starts_with(&self.upper) || self.lower.iter().any(|l| !own(l) && is_in(l, path))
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

    /// The length and the time of the file that the overlay has at this path.
    fn shows(&self, path: &str) -> Option<(u64, i64)> {
        let here = match self.at(&self.upper, path) {
            There::Nothing => self.image(path),
            here => here,
        };
        if let There::File(f) = here { f.metadata().ok().map(|m| moment(&m)) } else { None }
    }

    /// Do all layers lie on the same file system?
    fn on_one(&self) -> bool {
        let of = |d: &PathBuf| std::fs::metadata(d).ok().map(|m| m.dev());
        let own = of(&self.upper);
        own.is_some() && self.lower.iter().all(|d| of(d) == own)
    }

    fn from(&self, path: &str, known: Option<u64>) -> From {
        match (self.at(&self.upper, path), self.image(path)) {
            (_, _) if self.lower.is_empty() => From::Unknown,
            // another one than the one that ran, which was in this layer as well: the image had none like that, whatever is there now
            (There::File(own), There::File(_)) if known.map_or(false, |n| n != 0 && own.metadata().map_or(false, |m| m.ino() != n)) => From::Changed,
            // a file whose owner or mode was changed is copied, and of some kernels only what is known of it: then it is empty there
            (There::File(own), There::File(f)) => match same(&own, &f) {
                Some(true) => From::Image,
                Some(false) if metadata_only(&own) => From::Image,
                Some(false) => From::Changed,
                None => From::Unknown,
            },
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

/// Through whom the files of a container are looked at: the process that did something, or, when it is gone, the first one of the container (as long as
/// that number is still in the same mount namespace).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Eyes {
    pub(crate) pid: i32,
    pub(crate) first: i32,
    pub(crate) mnt: u32,
}

impl Eyes {
    fn open(self, path: &str) -> Option<std::fs::File> {
        let by = |pid: i32, own: i32| open_below(Path::new(&format!("/proc/{}/root", pid)), path, true, Some(own)).ok();
        let same = || std::fs::metadata(format!("/proc/{}/ns/mnt", self.first)).map_or(false, |m| m.ino() as u32 == self.mnt);
        by(self.pid, self.pid).or_else(|| if same() { by(self.first, 0) } else { None })
    }
}

/// So long an answer about a file of a container is waited for, and so long the comparison with that of its image may take.
pub(crate) const PATIENCE: Duration = Duration::from_millis(500);
const COMPARE: Duration = Duration::from_secs(5);
/// So many threads may wait for one that never comes: of one container, so that it does not keep the watcher from the others, and of all.
const SLOW: usize = 4;
const ALL_SLOW: usize = 64;

/// Each answer can come a little too late, and then nobody waits any more for a thread, but for the next answer. So of a minute this much is waited at most for those
/// about one container, and ALL times as much for all together, but never more than two thirds of it. The first moment of each question does not count.
const MOST: Duration = Duration::from_secs(3);
const ALL: u32 = 8;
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
            (h.since, h.waited) = (Some(Instant::now()), HashMap::new());
        }
        let most = h.most.unwrap_or(MOST);
        let (own, slow) = (h.waited.get(&whose).copied().unwrap_or_default(), h.slow.iter().filter(|t| t.0 == whose).count());
        let left = (most * ALL).min(MINUTE * 2 / 3).saturating_sub(h.waited.values().sum());
        let all = left.is_zero() || h.slow.len() >= ALL_SLOW;
        let asks_on = h.most.is_some() && own.is_zero() && slow == 0;
        if own >= most || slow >= SLOW || all && !asks_on {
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
        if let Some(more) = began.elapsed().checked_sub(MOMENT) {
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

/// A file as the process sees it: when it was changed last, in nanoseconds of the time of the day, and the kind of its file system. For scripts: the kernel
/// tells this only of the program that it runs. A file system that does not say so in time could be hiding something: then it was changed just now. Of what is not
/// asked any more nobody knows it. The kind is 0 when it is not told: it is a program (FUSE) that answers.
pub(crate) fn seen_by(eyes: Eyes, path: &str) -> Option<(i64, u64)> {
    let path = path.to_string();
    ask(eyes.mnt, PATIENCE, move || {
        let f = eyes.open(&path)?;
        f.metadata().ok().filter(|m| m.is_file())?;
        Facts::of(&f).map(|f| (f.changed, f.magic))
    }).unwrap_or_else(|why| (why == Silent::Late).then_some((i64::MAX, 0)))
}

/// Is the file that a process sees at this path the one with this number? None: nobody can say it. `told`: the kernel has told the number, and that of some file
/// systems is another one than stat(2) has.
pub(crate) fn is_at(eyes: Eyes, path: &str, ino: u64, told: bool) -> Option<bool> {
    let path = path.to_string();
    patient(eyes.mnt, PATIENCE, move || match eyes.open(&path) {
        Some(f) => f.metadata().ok().map(|m| m.ino() == ino).filter(|same| *same || !told),
        // it is not there, or there is nobody left to look with
        None => eyes.open("/").map(|_| false),
    })?
}

/// The beginning of a file of a container.
pub(crate) fn begins(eyes: Eyes, path: &str, n: usize) -> Option<Vec<u8>> {
    let path = path.to_string();
    patient(eyes.mnt, PATIENCE, move || {
        let f = readable(&eyes.open(&path)?)?;
        let mut b = Vec::new();
        f.take(n as u64).read_to_end(&mut b).ok()?;
        Some(b)
    })?
}

/// For a test: a thread that has mounts of its own and has done `does` there, for as long as `with` runs. None: not root.
#[cfg(test)]
pub(crate) fn apart<T>(does: impl FnOnce() + Send + 'static, with: impl FnOnce(i32) -> T) -> Option<T> {
    let ((tell, told), (go, wait)) = (mpsc::channel(), mpsc::channel::<()>());
    let t = std::thread::spawn(move || {
        if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
            return eprintln!("not tested: needs root");
        }
        puts("", "", "/", libc::MS_REC | libc::MS_PRIVATE);
        does();
        tell.send(unsafe { libc::gettid() }).unwrap();
        _ = wait.recv();
    });
    let all = told.recv().ok().map(with);
    drop(go);
    t.join().unwrap();
    all
}

/// ... mount(2) in there.
#[cfg(test)]
pub(crate) fn puts(kind: &str, from: &str, at: &str, flags: libc::c_ulong) {
    let [kind, from, at] = [kind, from, at].map(|s| CString::new(s).unwrap());
    let done = unsafe { libc::mount(from.as_ptr(), at.as_ptr(), kind.as_ptr(), flags, std::ptr::null()) };
    assert_eq!(done, 0, "{:?} {:?}: {}", from, at, std::io::Error::last_os_error());
}

/// For a test: the time of this second for the lists of this mount namespace is used up.
#[cfg(test)]
pub(crate) fn no_time_for(mnt: u32) {
    READS.with_borrow_mut(|r| *r = Reads { since: Some(Instant::now()), of: HashMap::from([(mnt, LISTS)]), all: LISTS });
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(!mounts(1, MOUNTS_OF_HOST).is_empty());
        used_up(7, 0, none, none);
        mounts(me, MOUNTS);
        assert!(READS.with_borrow(|r| r.of[&space(me)] > none && r.of[&space(me)] == r.all));
        // a long one is left in the middle
        let mut long = List { lines: Some(Box::new(std::iter::repeat_with(|| "x".to_string()))), mnt: 8, began: used(), may: Duration::from_millis(3), n: 0, cut: false };
        assert!(long.by_ref().count() > 64 && long.cut);
        drop(long);
        let took = READS.with_borrow(|r| r.of[&8]);
        assert!((3..100).contains(&took.as_millis()), "{:?}", took);
        // who works in a directory that lies on none of his mounts: not when there was no time to look for it
        let d = std::env::temp_dir().join(format!("amod-lists-{}", me));
        std::fs::create_dir_all(&d).unwrap();
        let at = d.clone();
        let outside = apart(move || {
            puts("tmpfs", "x", at.to_str().unwrap(), 0);
            std::env::set_current_dir(&at).unwrap();
            let at = CString::new(at.to_str().unwrap()).unwrap();
            assert_eq!(unsafe { libc::umount2(at.as_ptr(), libc::MNT_DETACH) }, 0);
        }, |pid| [none, LISTS].map(|own| {
            used_up(space(pid), 0, own, own);
            View::works_outside(pid)
        }));
        assert!(outside.map_or(true, |o| o == [true, false]), "{:?}", outside);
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
        assert_eq!((of(&turned().after(&first)), of(&turned().first(50))), (same.clone(), same));
        assert_eq!([turned(), turned().first(0), turned().first(77), turned().first(61), turned().after(&View::default())].map(|v| v.overlay()), [71; 5]);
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
        assert_eq!((made(), lies(), v.made.none(), v.made.unnumbered()), ([false, false, true, false, false], [false, true, false, false, false], false, false));
        v.made.clear();
        assert!(v.made.none());
        // a container and all lists of its mounts have the same set
        v.clone().made.adds(None);
        assert_eq!((made(), lies(), v.made.none(), v.made.unnumbered()), ([true, false, false, true, false], [false, false, true, false, false], false, true));
    }

    /// With mounts of its own, or another root directory, a process has another file at a path than the overlay of its container.
    #[test]
    fn another_file_at_the_same_path() {
        let d = std::env::temp_dir().join(format!("amod-another-{}", std::process::id()));
        for (f, t) in [("l/bin/x", "image"), ("l/bin/y", "image"), ("u/bin/y", "other")] {
            std::fs::create_dir_all(d.join(f).parent().unwrap()).unwrap();
            std::fs::write(d.join(f), t).unwrap();
        }
        let view = |low: &str| View::from(vec![mount(&format!("36 35 0:50 / / rw - overlay o rw,lowerdir={0}/l{1},upperdir={0}/u,workdir={0}/w", d.display(), low)).unwrap()]);
        let facts = |p: &str, dev: u32, magic: u64| {
            let (len, changed) = moment(&std::fs::metadata(d.join(p)).unwrap());
            Facts { changed, len, magic, dev }
        };
        let (v, x) = (view(""), facts("l/bin/x", 50, OVERLAY));
        let shown = |v: &View, own: Facts| v.shown("/bin/x", None, Some(own), 0);
        assert_eq!((v.shown("/bin/x", None, None, 0), shown(&v, x), v.shown("/bin/y", None, Some(facts("u/bin/y", 50, OVERLAY)), 0)), (Ok(From::Image), Ok(From::Image), Ok(From::Changed)));
        // another file of the overlay is mounted there; it is gone, and nobody has seen more than its directory; nobody could look
        assert_eq!([Facts { len: 6, ..x }, Facts { changed: x.changed + 1, ..x }, Facts { len: 0, changed: 0, ..x }, Facts::default()].map(|own| shown(&v, own)), [Err(From::Changed), Err(From::Changed), Ok(From::Image), Ok(From::Image)]);
        // a file of another file system
        assert_eq!([TMPFS, 0xef53, OVERLAY].map(|magic| shown(&v, Facts { dev: 61, magic, ..x })), [Err(From::Memory), Err(From::Volume), Err(From::Volume)]);
        // ... which it seems to be on an overlay whose layers lie on several of them
        assert_eq!([0xef53, OVERLAY].map(|magic| shown(&view(":/proc"), Facts { dev: 61, magic, ..x })), [Err(From::Volume), Ok(From::Image)]);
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
        let (all, two) = (mounts(std::process::id() as i32, MOUNTS), mounts(std::process::id() as i32, (2, 1 << 20)));
        assert!(all.len() > 3 && two.len() <= 3 && two[..1] == all[..1] && two.iter().rfind(|m| m.point == "/") == all.iter().rfind(|m| m.point == "/"));
        // this process works in a place of its own, and its program lies in one
        assert!(mount_id("/proc/self/cwd").is_some() && !View::works_outside(std::process::id() as i32) && !View::works_outside(0) && View::runs_inside(std::process::id() as i32) == Some(true));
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
            // gone, and no layer has it; the kernel has seen it in the layer that is written to: it was no file of the image
            assert_eq!((of("/tmp/gone"), v.from_layers("/usr/bin/other", Some(0), 0), v.from_layers("/tmp/gone", Some(0), 0)), (From::Written, From::Changed, From::Written));
            // nobody could follow a link: one of the image, one that the container has made
            assert_eq!((of("/usr/bin/sh"), v.from_layers("/usr/bin/sh", Some(0), 0), of("/link")), (From::Unknown, From::Written, From::Written));
            // like that of the image, and it is the one that ran, or it is not
            let ran = |p: &str, n: u64| v.from_layers(p, Some(n), 0);
            let own = number("snapshots/9/fs/usr/bin/tool");
            assert_eq!((ran("/usr/bin/tool", own), ran("/usr/bin/tool", own + 1), ran("/usr/bin/tool", 0), ran("/tmp/x", own)), (From::Image, From::Changed, From::Image, From::Written));
            assert_eq!((v.mount_of("/tmp/v/x").unwrap().dev, v.mount_of("/tmp/vx").unwrap().dev), (51, 50));
            // run on the host: on the overlay, by its place in one of the layers; not what only begins like it
            let own = |dev: u32, p: &str| v.holds(dev, &format!("{}/snapshots/{}", d.display(), p), &[]);
            assert_eq!((v.holds(50, "/proc/7/root/tmp/x", &[]), own(8, "9/fs/tmp/x"), own(8, "9/fs2/x"), own(0, "1/fs/usr/bin/tool"), own(8, "3/fs/x"), v.holds(51, "/x", &[])), (true, true, false, true, false, false));
            // ... and where it came from: by the place where the host has the overlay, by a layer, by a process
            let there = [mount("1 0 8:2 / / rw - ext4 /dev/a rw").unwrap(), mount("40 1 0:50 / /m/merged rw - overlay overlay rw").unwrap()];
            let from = |p: &str| v.from_host(&p.replace("~", &format!("{}/snapshots", d.display())), p.strip_prefix("/proc/7/root"), &there, 0);
            assert_eq!(["/m/merged/usr/bin/other", "/m/merged/usr/bin/old", "/m/merged/tmp/x", "/m/merged/tmp/v/x"].map(from), [Some(From::Image), Some(From::Changed), Some(From::Written), Some(From::Written)]);
            assert_eq!(["~/9/fs/usr/bin/tool", "~/9/fs/usr/bin/old", "~/9/fs/tmp/x", "~/1/fs/usr/bin/old", "~/2/fs/usr/bin/tool", "~/3/fs/x"].map(from), [Some(From::Image), Some(From::Changed), Some(From::Written), Some(From::Image), Some(From::Image), None]);
            assert_eq!(["/proc/7/root/usr/bin/other", "/proc/7/root/tmp/x", "/proc/7/root/tmp/v/x", "/proc/7/cwd/x", "/bin/x"].map(from), [Some(From::Image), Some(From::Written), Some(From::Memory), None, None]);
        }
        // a layer by the link that Docker gives it
        std::fs::create_dir_all(d.join("snapshots/l")).unwrap();
        std::os::unix::fs::symlink("../1/fs", d.join("snapshots/l/ABC")).unwrap();
        let v = View::from(vec![mount(&line(&format!("{}/snapshots/l/ABC", d.display()))).unwrap()]);
        assert_eq!(["snapshots/1/fs/usr/bin/tool", "snapshots/l/ABC/usr/bin/tool", "snapshots/2/fs/usr/bin/tool"].map(|p| v.holds(8, d.join(p).to_str().unwrap(), &[])), [true, true, false]);
        assert_eq!(v.from_host(d.join("snapshots/1/fs/usr/bin/tool").to_str().unwrap(), None, &[], 0), Some(From::Image));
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
        assert_eq!([("/usr/bin/tool", None), ("/tmp/x", None), ("/usr/bin/tool", Some(0)), ("/tmp/x", Some(7))].map(|(p, known)| v.from_layers(p, known, 0)), [From::Unknown, From::Written, From::Changed, From::Written]);
        // a volume, but neither the whole host nor its own programs
        let v = View::from(["9 8 0:50 / / rw - overlay o rw", "10 9 8:3 /vol /data rw - ext4 /dev/b rw", "11 9 8:2 / /host rw - ext4 /dev/a rw", "12 9 8:3 /ro /ro ro - ext4 /dev/b rw"].iter().map(|l| mount(l).unwrap()).collect());
        assert_eq!(["/var/lib/vol/x", "/var/lib/vol2/x", "/opt/x", "/usr/sbin/modprobe", "/var/lib/ro/x"].map(|p| v.shares(p, &host)), [true, false, false, false, false]);
        assert_eq!(["/var/lib/vol/x", "/proc/7/root/data/x", "/proc/7/root/x", "/opt/x"].map(|p| v.from_host(p, p.strip_prefix("/proc/7/root"), &host, 0)), [Some(From::Volume), Some(From::Volume), None, None]);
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
        let eyes = Eyes { pid, first: 0, mnt: 0 };
        let of = |eyes: Eyes, p: &str| Some(root.find(eyes, p)).filter(|f| *f != Found::named(p)).map(|f| (f.path.strip_prefix(d.to_str().unwrap()).unwrap_or(&f.path).to_string(), f.there));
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
        let mnt = std::fs::metadata("/proc/self/ns/mnt").unwrap().ino() as u32;
        assert_eq!((of(Eyes { pid: 0, first: pid, mnt }, "/proc/self/cwd/x.sh"), of(Eyes { pid: 0, first: pid, mnt }, &format!("/proc/{}/task/{}/cwd/x.sh", me, pid))), (None, Some(("/a/x.sh".into(), true))));
        drop(go);
        t.join().unwrap();
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn through_the_first_process() {
        let me = std::process::id() as i32;
        let mnt = std::fs::metadata("/proc/self/ns/mnt").unwrap().ino() as u32;
        // no process has the number 0
        assert_eq!(begins(Eyes { pid: 0, first: me, mnt }, "/etc/passwd", 4).as_deref(), Some(&b"root"[..]));
        assert!(begins(Eyes { pid: 0, first: me, mnt: mnt + 1 }, "/etc/passwd", 4).is_none() && seen_by(Eyes { pid: me, first: 0, mnt: 0 }, "/etc/passwd").is_some());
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
        let look = || (same(&a, &b), others.iter().map(|o| same(&a, o)).collect::<Vec<_>>());
        let known = || KNOWN.lock().unwrap().iter().filter(|k| k.0[0].1 == a.metadata().unwrap().ino()).count();
        assert_eq!((look(), known()), ((Some(true), vec![Some(false); 3]), 0));
        // that is kept, but not for one that was changed just now
        std::thread::sleep(Duration::from_millis(1100));
        assert_eq!((look(), known(), look(), known()), ((Some(true), vec![Some(false); 3]), 4, (Some(true), vec![Some(false); 3]), 4));
        std::fs::write(d.join("b"), vec![6u8; 9 << 20]).unwrap();
        assert_eq!((same(&a, &b), known()), (Some(false), 4));
        assert_eq!((same(&file("d", b""), &file("e", b"")), same(&file("f", b"1"), &file("g", b"2"))), (Some(true), Some(false)));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
