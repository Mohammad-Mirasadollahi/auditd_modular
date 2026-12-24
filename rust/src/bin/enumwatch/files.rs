//! Opens of the files in what.rs (fanotify): by inode, so by any path, link or relative name, with the process that did it.
//!
//! No audit rule: nearly every program reads /etc/passwd through its C library, and each would be an audit event. Here
//! only the watcher looks at it, and says nothing unless the program belongs to no package.
//!
//! Two groups. A file of a strong kind (what.rs) wakes the watcher. The others only count for a survey, and are what nearly every program opens:
//! the kernel keeps their events until something else has to be done, or for TICK. By then the process may run another program: one that a script
//! starts must not be taken for the script, nor a service for the program that changed to its user and started it. So the same queue tells which files
//! were opened to start a program (FAN_OPEN_EXEC, on every local file system), and its order says who opened what (openers() in process.rs). Several
//! opens of one file by one process are one event, also when the process ran another program in between: what was opened before a program from elsewhere
//! than the installed ones starts is asked for at that moment (START in leave.rs), and those that it opens itself are new events.
//! This group names files by their handles, which have the number of the inode: a descriptor for each start costs six times as much (15 us, lab). A
//! kernel before 5.1 or a file system without handles (btrfs subvolumes, ENODEV and EXDEV in fanotify_mark(2)) cannot do that: there the first group
//! has all of them.
//! CAP_SYS_ADMIN is needed once, to make the groups (without it the kernel hides the pid of other processes) and to mark a file system; main.rs
//! gives it up at once after that. A file that was replaced (useradd writes a new one) is marked again.
//! Sources: fanotify(7) https://man7.org/linux/man-pages/man7/fanotify.7.html, fanotify_init(2)
//! https://man7.org/linux/man-pages/man2/fanotify_init.2.html, fanotify_mark(2)
//! https://man7.org/linux/man-pages/man2/fanotify_mark.2.html, name_to_handle_at(2)
//! https://man7.org/linux/man-pages/man2/open_by_handle_at.2.html, proc_pid_mountinfo(5)
//! https://man7.org/linux/man-pages/man5/proc_pid_mountinfo.5.html; what is in a handle: enum fid_type in
//! https://github.com/torvalds/linux/blob/master/include/linux/exportfs.h, shmem_encode_fh() in mm/shmem.c.

use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString, OsStr};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime};
use auditd_modular::process::{kernel_id, mount_point, read_text};
use auditd_modular::starts;
use crate::what::{kind, strong, FILES};

/// All files are marked again after this long, also those that look the same: a file system that was unmounted took its marks with it
const ALL: Duration = Duration::from_secs(15);
/// Where the installed programs are
const PROGRAMS: &str = "/usr/bin";
/// The file systems of the host itself that no disk holds, or that have numbers of their own
const LOCAL: &[&str] = &["tmpfs", "ramfs", "overlay", "btrfs", "bcachefs", "zfs"];
/// The kernel opens it for nearly every program in the same way, which says nothing more
const LOADERS: &[&str] = &["/lib64/ld-linux-x86-64.so.2", "/lib/ld-linux-aarch64.so.1"];

type Id = (u64, u64);
/// What stands for a file in the events of a group: its device and inode, or the number of its file system and its handle
type Key = Vec<u8>;

/// What the queue tells of one process, in its order
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Seen {
    /// a file of this kind was opened
    Opened(&'static str),
    /// a file with this inode number (the lower half of it) was opened to start a program: the program, or a script and its interpreter
    Started(u32),
}

pub(crate) struct Files {
    /// that of the strong kinds, and that of the others (-1: the first one has them)
    groups: [i32; 2],
    /// path -> the inode that is marked, when that file was made, and what stands for it
    marked: HashMap<String, (Id, Option<SystemTime>, Key)>,
    /// a file in a marked directory is found by its directory's kind, a strong one
    kinds: HashMap<Key, &'static str>,
    in_dirs: &'static str,
    all: Option<Instant>,
    /// the file systems whose programs the second group tells when they are started, and the files there that it leaves out
    programs: HashSet<u32>,
    loaders: Vec<starts::Id>,
}

fn number(id: Id) -> Key {
    [id.0.to_ne_bytes(), id.1.to_ne_bytes()].concat()
}

fn bytes<T>(x: &T) -> &[u8] {
    unsafe { std::slice::from_raw_parts(x as *const T as *const u8, std::mem::size_of::<T>()) }
}

/// The lower half of the inode number that is in a handle with its length and type (struct file_handle). None: a type that this does not know.
fn inode(handle: &[u8]) -> Option<u32> {
    let word = |i: usize| Some(u32::from_ne_bytes(handle.get(i * 4..i * 4 + 4)?.try_into().ok()?));
    match (word(1)?, word(0)?) {
        // FILEID_INO32_GEN: most file systems; tmpfs has the generation first
        (1, 8) => word(2),
        (1, 12) => word(3),
        // FILEID_INO64_GEN (xfs), FILEID_BTRFS_WITHOUT_PARENT: 64 bits
        (0x81, 12) | (0x4d, _) => Some(u64::from_ne_bytes(handle.get(8..16)?.try_into().ok()?) as u32),
        _ => None,
    }
}

/// As an event names the file (struct fanotify_event_info_fid): f_fsid of statfs(2), and its handle.
fn handle(path: &CStr) -> Option<Key> {
    let (mut fs, mut mount): (libc::statfs, i32) = (unsafe { std::mem::zeroed() }, 0);
    let mut h = [0u32; 2 + libc::MAX_HANDLE_SZ as usize / 4];
    h[0] = libc::MAX_HANDLE_SZ as u32;
    let ok = unsafe {
        libc::statfs(path.as_ptr(), &mut fs) == 0
            && libc::name_to_handle_at(libc::AT_FDCWD, path.as_ptr(), h.as_mut_ptr() as *mut libc::file_handle, &mut mount, libc::AT_SYMLINK_FOLLOW) == 0
    };
    ok.then(|| [bytes(&fs.f_fsid), &bytes(&h)[..8 + h[0] as usize]].concat())
}

fn mark(group: i32, how: u32, what: u64, path: &CStr) -> bool {
    unsafe { libc::fanotify_mark(group, libc::FAN_MARK_ADD | how, what, libc::AT_FDCWD, path.as_ptr()) == 0 }
}

/// The local file systems with programs, as (number inside the kernel, where it is mounted). Not those that a server or a program answers for: to look
/// at one that is dead takes for ever.
fn local(mountinfo: &str) -> Vec<(u32, PathBuf)> {
    let mut out: Vec<(u32, PathBuf)> = Vec::new();
    for l in mountinfo.lines() {
        let Some((a, b)) = l.split_once(" - ") else { continue };
        let a: Vec<&str> = a.split(' ').collect();
        let (Some((major, minor)), Some(at), Some(how), Some(fs)) = (a.get(2).and_then(|d| d.split_once(':')), a.get(4), a.get(5), b.split(' ').next()) else { continue };
        let (Ok(major), Ok(minor), at) = (major.parse::<u32>(), minor.parse::<u32>(), mount_point(at)) else { continue };
        // it covers what was mounted there before
        out.retain(|o| !o.1.starts_with(&at));
        if (major != 0 && !fs.starts_with("fuse") || LOCAL.contains(&fs)) && !how.split(',').any(|o| o == "noexec") {
            out.push((major << 20 | minor, at));
        }
    }
    out
}

/// What a queue tells of each process that opened a file.
fn by_process(queue: Vec<(i32, Seen)>) -> Vec<(i32, Vec<Seen>)> {
    let (mut at, mut out): (HashMap<i32, usize>, Vec<(i32, Vec<Seen>)>) = (HashMap::new(), Vec::new());
    for (pid, seen) in queue {
        let i = *at.entry(pid).or_insert_with(|| {
            out.push((pid, Vec::new()));
            out.len() - 1
        });
        out[i].1.push(seen);
    }
    out.retain(|(_, seen)| seen.iter().any(|s| matches!(s, Seen::Opened(_))));
    out
}

impl Files {
    pub(crate) fn open() -> io::Result<Files> {
        let group = |how: u32| unsafe {
            libc::fanotify_init(libc::FAN_CLASS_NOTIF | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK | how, (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as u32)
        };
        let mut groups = [group(0), -1];
        if groups[0] < 0 {
            return Err(io::Error::last_os_error());
        }
        groups[1] = group(libc::FAN_REPORT_FID);
        // as the host has them: this service has a /home and a /tmp of its own
        let (mounts, root) = read_text("/proc/1/mountinfo").map(|m| (m, "/proc/1/root")).or_else(|_| read_text("/proc/self/mountinfo").map(|m| (m, ""))).unwrap_or_default();
        let mut programs = HashSet::new();
        for (dev, at) in local(&mounts) {
            let at = CString::new([root.as_bytes(), at.as_os_str().as_bytes()].concat()).unwrap_or_default();
            // its handles are of use when they have the number that stat(2) tells
            let read = || inode(&handle(&at)?[8..]).filter(|i| std::fs::metadata(OsStr::from_bytes(at.as_bytes())).map_or(false, |m| m.ino() as u32 == *i));
            if !programs.contains(&dev) && read().is_some() && mark(groups[1], libc::FAN_MARK_FILESYSTEM, libc::FAN_OPEN_EXEC, &at) {
                programs.insert(dev);
            }
        }
        if groups[1] >= 0 && !kernel_id(PROGRAMS).map_or(false, |f| programs.contains(&f.0)) {
            unsafe { libc::close(std::mem::replace(&mut groups[1], -1)) };
        }
        let mut f = Files { groups, marked: HashMap::new(), kinds: HashMap::new(), in_dirs: "", all: None, programs, loaders: Vec::new() };
        f.mark();
        Ok(f)
    }

    /// What tells that a file of a strong kind was opened.
    pub(crate) fn fd(&self) -> i32 {
        self.groups[0]
    }

    /// Whether Seen::Started tells of this file. Not on a file system that was mounted later.
    pub(crate) fn tells(&self, file: starts::Id) -> bool {
        self.programs.contains(&file.0) && !self.loaders.contains(&file)
    }

    /// Marks the files that exist and are not marked. A file that is replaced twice (group, by groupadd and groupdel) may get the number of the
    /// first one back, whose mark went with it: the time when it was made tells them apart (statx(2), stx_btime). Where the file system
    /// has none, it is marked every time: marking twice is one mark.
    pub(crate) fn mark(&mut self) {
        let all = self.all.map_or(true, |t| t.elapsed() >= ALL);
        if all {
            self.all = Some(Instant::now());
            self.loaders = LOADERS.iter().filter(|l| {
                mark(self.groups[1], libc::FAN_MARK_IGNORED_MASK | libc::FAN_MARK_IGNORED_SURV_MODIFY, libc::FAN_OPEN_EXEC, &CString::new(**l).unwrap_or_default())
            }).filter_map(kernel_id).collect();
        }
        for (path, k) in FILES {
            let k = kind(k);
            if let Some(parent) = path.strip_suffix("*/") {
                self.in_dirs = k;
                for e in std::fs::read_dir(parent).into_iter().flatten().flatten() {
                    if e.path().is_dir() {
                        self.add(&e.path().to_string_lossy(), k, libc::FAN_EVENT_ON_CHILD, all);
                    }
                }
            } else {
                self.add(path, k, 0, all);
            }
        }
    }

    fn add(&mut self, path: &str, k: &'static str, flag: u64, again: bool) {
        let Ok(m) = std::fs::metadata(path) else { return };
        let (id, made) = ((m.dev(), m.ino()), m.created().ok());
        if !again && made.is_some() && self.marked.get(path).map_or(false, |m| (m.0, m.1) == (id, made)) {
            return;
        }
        let Ok(p) = CString::new(path) else { return };
        let what = libc::FAN_OPEN | flag;
        let key = if strong(k) { None } else { handle(&p).filter(|_| mark(self.groups[1], 0, what, &p)) };
        if let Some(key) = key.or_else(|| mark(self.groups[0], 0, what, &p).then(|| number(id))) {
            if let Some((_, _, old)) = self.marked.insert(path.to_string(), (id, made, key.clone())) {
                // another of the files may have its number by now
                if !self.marked.values().any(|m| m.2 == old) {
                    self.kinds.remove(&old);
                }
            }
            self.kinds.insert(key, k);
        }
    }

    pub(crate) fn count(&self) -> usize {
        self.marked.len()
    }

    /// What happened since the last call: of each process that opened files which only count for a survey, what the queue tells; who opened a file of
    /// which other kind; and how often a queue of the kernel was full.
    pub(crate) fn read(&self) -> (Vec<(i32, Vec<Seen>)>, Vec<(i32, &'static str)>, u64) {
        let mut lost = 0;
        let weak = by_process(self.group(1, &mut lost));
        let strong = self.group(0, &mut lost).into_iter().filter_map(|(pid, s)| if let Seen::Opened(k) = s { Some((pid, k)) } else { None }).collect();
        (weak, strong, lost)
    }

    /// What one queue has, in its order.
    fn group(&self, group: usize, lost: &mut u64) -> Vec<(i32, Seen)> {
        const META: usize = std::mem::size_of::<libc::fanotify_event_metadata>();
        // what follows it is struct fanotify_event_info_fid: 4 bytes that say so, and then a Key, whose bytes 8 to 12 are the length of the handle
        const KEY: usize = META + 4;
        let key = |event: &[u8]| {
            let len = u32::from_ne_bytes(event.get(KEY + 8..KEY + 12)?.try_into().ok()?) as usize;
            Some(event.get(KEY..KEY + 16 + len)?.to_vec())
        };
        let mut out = Vec::new();
        let mut buf = [0u64; 1024]; // aligned for the structures
        loop {
            let n = unsafe { libc::read(self.groups[group], buf.as_mut_ptr() as *mut libc::c_void, std::mem::size_of_val(&buf)) };
            if n <= 0 {
                return out;
            }
            let mut rest = &bytes(&buf)[..n as usize];
            while rest.len() >= META {
                let e = unsafe { std::ptr::read_unaligned(rest.as_ptr() as *const libc::fanotify_event_metadata) };
                if (e.event_len as usize) < META || e.event_len as usize > rest.len() {
                    break;
                }
                let (event, others) = rest.split_at(e.event_len as usize);
                rest = others;
                if e.mask & libc::FAN_Q_OVERFLOW != 0 {
                    *lost += 1;
                } else if e.mask & libc::FAN_OPEN_EXEC != 0 {
                    out.extend(key(event).and_then(|k| inode(&k[8..])).map(|i| (e.pid, Seen::Started(i))));
                } else if e.fd >= 0 {
                    let mut st: libc::stat = unsafe { std::mem::zeroed() };
                    let ok = unsafe { libc::fstat(e.fd, &mut st) } == 0;
                    unsafe { libc::close(e.fd) };
                    let kind = self.kinds.get(&number((st.st_dev as u64, st.st_ino as u64))).copied().unwrap_or(self.in_dirs);
                    if ok && st.st_mode & libc::S_IFMT == libc::S_IFREG {
                        out.push((e.pid, Seen::Opened(kind)));
                    }
                } else if let Some(k) = key(event).and_then(|k| self.kinds.get(&k)) {
                    out.push((e.pid, Seen::Opened(k)));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Seen::*;
    use super::*;
    use std::path::Path;

    #[test]
    fn numbers_in_handles() {
        let h = |kind: u32, words: &[u32]| [&[words.len() as u32 * 4, kind], words].concat().iter().flat_map(|w| w.to_ne_bytes()).collect::<Vec<u8>>();
        let long = |n: u64| { let b = n.to_ne_bytes(); [u32::from_ne_bytes(b[..4].try_into().unwrap()), u32::from_ne_bytes(b[4..].try_into().unwrap())] };
        let [a, b] = long(5 << 32 | 77);
        let of = [h(1, &[77, 9]), h(1, &[9, 77, 5]), h(0x81, &[a, b, 9]), h(0x4d, &[a, b, 1, 0, 9]), h(0xfb, &[77, 9]), h(1, &[77]), vec![], vec![8, 0, 0, 0, 1, 0, 0, 0, 1]];
        assert_eq!(of.map(|h| inode(&h)), [Some(77), Some(77), Some(77), Some(77), None, None, None, None]);
        // the file systems of this host
        for p in ["/usr/bin/env", "/dev/shm", "/run"] {
            let Ok(m) = std::fs::metadata(p) else { continue };
            let known = local(&read_text("/proc/self/mountinfo").unwrap()).iter().any(|l| Some(l.0) == kernel_id(p).map(|i| i.0));
            let i = handle(&CString::new(p).unwrap()).and_then(|k| inode(&k[8..]));
            assert!(i == Some(m.ino() as u32) || !known, "{} {:?} {}", p, i, m.ino());
        }
    }

    #[test]
    fn what_was_opened() {
        let Ok(f) = Files::open() else {
            eprintln!("not tested: this needs CAP_SYS_ADMIN");
            return;
        };
        let me = std::process::id() as i32;
        let mine = || {
            let (weak, strong, _) = f.read();
            let weak = weak.into_iter().filter(|p| p.0 == me).flat_map(|p| p.1).filter_map(|s| if let Seen::Opened(k) = s { Some(k) } else { None });
            weak.chain(strong.into_iter().filter(|o| o.0 == me).map(|o| o.1)).collect::<Vec<_>>()
        };
        let open = |path: &str| drop(std::fs::File::open(path).unwrap());
        // others may open such a file at any time: only the first group tells it at once
        let told = || auditd_modular::ring::wait(&[f.fd()], &mut [], 0)[0];
        mine();
        assert!(f.groups[1] >= 0, "no handles, or no starts of programs");
        (0..5).for_each(|_| open("/etc/passwd"));
        open("/etc/hosts");
        let quiet = !told();
        assert_eq!(mine(), ["users", "network"]);
        let Some((path, k)) = FILES.iter().find(|x| strong(x.1) && std::path::Path::new(x.0).is_file()) else { return };
        open(path);
        open("/etc/passwd");
        assert!(told());
        assert_eq!(mine(), ["users", *k]);
        assert!(quiet || told() || mine().is_empty());
    }

    #[test]
    fn who_opened_it_when_programs_are_started() {
        let queue = [(1, Opened("a")), (2, Started(7)), (1, Opened("b")), (4, Started(9)), (1, Started(8)), (2, Opened("c")), (1, Opened("d"))];
        assert_eq!(by_process(queue.to_vec()), [(1, vec![Opened("a"), Opened("b"), Started(8), Opened("d")]), (2, vec![Started(7), Opened("c")])]);
        let Ok(f) = Files::open() else { return };
        let number = |p: &Path| Started(kernel_id(p).unwrap().1 as u32);
        let of = |pid: i32| f.read().0.into_iter().filter(|p| p.0 == pid).flat_map(|p| p.1).filter(|s| *s != Opened("users")).collect::<Vec<_>>();
        // a child of a shell opens a file itself, and then starts a program that opens two
        let c = std::process::Command::new("/bin/sh").args(["-c", "(read l </etc/os-release; exec /bin/cat /etc/group /etc/hosts >/dev/null) & echo $!; wait"]).output().unwrap();
        let pid: i32 = String::from_utf8(c.stdout).unwrap().trim().parse().unwrap();
        assert_eq!(of(pid), [Opened("system"), number("/bin/cat".as_ref()), Opened("groups"), Opened("network")]);
        // on another file system than the installed ones, and a script there
        let mut out = Vec::new();
        for dir in ["/dev/shm", "/var/tmp"].map(|d| Path::new(d).join(format!("amod-order-{}", std::process::id()))) {
            if std::fs::create_dir_all(&dir).is_err() {
                continue;
            }
            let [program, script] = ["x", "s"].map(|n| dir.join(n));
            std::fs::copy(std::fs::canonicalize("/bin/sh").unwrap(), &program).unwrap();
            std::fs::write(&script, "#!/bin/cat\n").unwrap();
            std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
            for p in [&program, &script] {
                let mut c = std::process::Command::new("/bin/sh").args(["-c", "read l </etc/os-release; exec \"$0\" </dev/null >/dev/null", p.to_str().unwrap()]).spawn().unwrap();
                c.wait().unwrap();
                let told = f.tells(kernel_id(p).unwrap());
                let want = [Path::new("/bin/sh")].into_iter().map(|p| vec![number(p), Opened("system")]).chain([vec![number(p)]])
                    .chain((*p == script).then(|| vec![number("/bin/cat".as_ref())])).flatten().collect::<Vec<_>>();
                out.push((told, of(c.id() as i32), want));
            }
            std::fs::remove_dir_all(&dir).unwrap();
        }
        assert!(out.len() >= 2 && out.iter().all(|o| o.0 && o.1 == o.2), "{:?}", out);
        assert!(!f.tells(kernel_id("/proc/version").unwrap()) && !LOADERS.iter().any(|l| kernel_id(l).map_or(false, |l| f.tells(l))));
    }

    #[test]
    fn file_systems_with_programs() {
        let i = "1 0 252:0 / / rw - ext4 /dev/dm-0 rw\n2 1 0:50 / /mnt/a\\040b rw shared:1 - nfs4 h:/x rw\n3 1 8:17 / /media/a\\040b rw - vfat /dev/sdb1 rw\n\
                 4 1 252:0 /srv /mnt/bind rw - ext4 /dev/dm-0 rw\n5 1 0:60 / /run/user/0 rw,nosuid - tmpfs tmpfs rw\n6 1 0:61 / /dev/shm rw,noexec - tmpfs tmpfs rw\n\
                 7 1 8:33 / /u rw - fuseblk /dev/sdc1 rw\n8 1 0:62 / /home/a/s rw - fuse.sshfs h:/ rw\n9 1 0:4 / /proc rw - proc proc rw\n10 1 8:49 / /srv/x rw - xfs /dev/sdd1 rw\n\
                 11 1 0:63 / /srv rw - nfs4 h:/y rw\n12 1 7:3 / /snap/x/1 ro - squashfs /dev/loop3 ro\n";
        let d = |a: u32, b: u32| a << 20 | b;
        // what is below /srv is behind the server now
        let want = [(d(252, 0), "/"), (d(8, 17), "/media/a b"), (d(252, 0), "/mnt/bind"), (d(0, 60), "/run/user/0"), (d(7, 3), "/snap/x/1")];
        assert_eq!(local(i), want.map(|(d, p)| (d, PathBuf::from(p))));
    }

    /// As groupadd and then useradd do it: a new group file, and then a new passwd file that gets the number of the group file before.
    #[test]
    fn files_that_change_numbers() {
        let Ok(mut f) = Files::open() else { return };
        let dir = std::env::temp_dir().join(format!("amod-numbers-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let [a, b, new] = ["passwd", "group", "new"].map(|n| dir.join(n).to_str().unwrap().to_string());
        // its handle, or its number where a file system has none
        let kind_of = |f: &Files, p: &str| {
            let m = std::fs::metadata(p).unwrap();
            handle(&CString::new(p).unwrap()).and_then(|h| f.kinds.get(&h)).or(f.kinds.get(&number((m.dev(), m.ino())))).copied()
        };
        [&a, &b].iter().for_each(|p| std::fs::write(p, "x").unwrap());
        for _ in 0..3 {
            f.add(&a, "users", 0, false);
            f.add(&b, "groups", 0, false);
            assert_eq!([&a, &b].map(|p| kind_of(&f, p)), [Some("users"), Some("groups")]);
            for file in [&b, &a] {
                std::fs::write(&new, "x").unwrap();
                std::fs::rename(&new, file).unwrap();
            }
        }
        assert!(f.kinds.len() <= f.marked.len());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
