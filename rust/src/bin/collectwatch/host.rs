//! What the host has: its capture devices, the sockets of its display, sound and database servers, its mounts and addresses.
//!
//! Sources: device numbers https://www.kernel.org/doc/Documentation/admin-guide/devices.txt, /sys/dev
//! https://www.kernel.org/doc/Documentation/ABI/testing/sysfs-dev, HID report descriptors https://docs.kernel.org/hid/hidintro.html,
//! proc_pid_mountinfo(5) https://man7.org/linux/man-pages/man5/proc_pid_mountinfo.5.html, proc_pid_mounts(5)
//! https://man7.org/linux/man-pages/man5/proc_pid_mounts.5.html ("this file is pollable"; the same function serves mountinfo, fs/proc_namespace.c), unix(7)
//! https://man7.org/linux/man-pages/man7/unix.7.html (/proc/net/unix), block device attribute "removable"
//! https://www.kernel.org/doc/Documentation/ABI/stable/sysfs-block, open_by_handle_at(2)
//! https://man7.org/linux/man-pages/man2/open_by_handle_at.2.html.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use auditd_modular::process::{mount_point, read_text};

pub(crate) fn major(d: u32) -> u32 {
    d >> 20
}
pub(crate) fn minor(d: u32) -> u32 {
    d & 0xf_ffff
}

/// The majors of the kinds of device that capture, as this kernel has them now ("input", "hidraw", ...).
const DRIVERS: &[&str] = &["input", "hidraw", "fb", "vcs", "alsa", "sound", "video4linux", "drm", "/dev/vc/0", "tty", "pts"];

fn drivers(devices: &str) -> Vec<(u32, String)> {
    devices.lines().take_while(|l| !l.starts_with("Block")).filter_map(|l| {
        let (n, name) = l.trim().split_once(' ')?;
        DRIVERS.contains(&name).then(|| (n.parse().ok(), name.to_string())).and_then(|(n, s)| Some((n?, s)))
    }).collect()
}

/// The filter for the opens worth a look: reads of these majors.
pub(crate) fn device_filter() -> String {
    let mut m: Vec<u32> = drivers(&std::fs::read_to_string("/proc/devices").unwrap_or_default()).iter().map(|d| d.0).collect();
    m.sort();
    m.dedup();
    if m.is_empty() {
        return String::new();
    }
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    for n in m {
        match ranges.last_mut() {
            Some(r) if r.1 == n => r.1 = n + 1,
            _ => ranges.push((n, n + 1)),
        }
    }
    let r: Vec<String> = ranges.iter().map(|(a, b)| format!("(rdev >= {} && rdev < {})", a << 20, b << 20)).collect();
    format!("mode & 1 && ({})", r.join(" || "))
}

#[derive(Debug, PartialEq)]
pub(crate) enum Device {
    /// what it captures, its name
    Capture(&'static str, String),
    /// a terminal: capture only when another session uses it
    Terminal(String),
    /// a graphics card: every program that draws opens one
    Card(String),
}

/// A bit of /sys/.../capabilities/key: words of 64 bits, the highest first.
fn has_key(bits: &str, key: usize) -> bool {
    bits.split_whitespace().rev().nth(key / 64).and_then(|w| u64::from_str_radix(w, 16).ok()).map_or(false, |w| w >> (key % 64) & 1 == 1)
}

pub(crate) fn device(rdev: u32) -> Option<Device> {
    let sys = PathBuf::from(format!("/sys/dev/char/{}:{}", major(rdev), minor(rdev)));
    let name = std::fs::read_to_string(sys.join("uevent")).unwrap_or_default().lines().find_map(|l| l.strip_prefix("DEVNAME=").map(String::from));
    let driver = drivers(&std::fs::read_to_string("/proc/devices").unwrap_or_default()).into_iter().find(|d| d.0 == major(rdev))?.1;
    classify(&driver, rdev, name, &sys)
}

fn classify(driver: &str, rdev: u32, name: Option<String>, sys: &Path) -> Option<Device> {
    let n = minor(rdev);
    let path = name.as_ref().map_or(format!("char:{}:{}", major(rdev), n), |s| format!("/dev/{}", s));
    let last = path.rsplit('/').next().unwrap_or("").to_string();
    match driver {
        // KEY_A (30): a power button or a mouse has no letters
        "input" if last.starts_with("event") || name.is_none() => {
            let keys = std::fs::read_to_string(sys.join("device/capabilities/key"));
            keys.map_or(true, |k| has_key(&k, 30)).then_some(Device::Capture("keyboard", path))
        }
        // usage page Generic Desktop, usage Keyboard: a security key or a joystick is hidraw as well
        "hidraw" => {
            let d = std::fs::read(sys.join("device/report_descriptor")).unwrap_or_default();
            (d.is_empty() || d.windows(4).any(|w| w == [5, 1, 9, 6])).then_some(Device::Capture("keyboard", path))
        }
        "fb" | "vcs" => Some(Device::Capture("screen", path)),
        // pcmC0D0c: capture, pcmC0D0p: playback
        "alsa" => (last.starts_with("pcm") && last.ends_with('c')).then_some(Device::Capture("microphone", path)),
        // OSS: minors 3, 4 and 5 (dsp, audio, dspW) of each card
        "sound" => matches!(n % 16, 3..=5).then_some(Device::Capture("microphone", path)),
        "video4linux" => (last.starts_with("video") || name.is_none()).then_some(Device::Capture("camera", path)),
        "drm" => (n < 64).then_some(Device::Card(path)),
        "pts" => Some(Device::Terminal(format!("/dev/pts/{}", (major(rdev) - 136) * 256 + n))),
        // the consoles; 4:64 and up are serial ports
        "tty" | "/dev/vc/0" if major(rdev) == 4 && (1..64).contains(&n) => Some(Device::Terminal(format!("/dev/tty{}", n))),
        _ => None,
    }
}

/// (parent, session, controlling terminal) of /proc/PID/stat
fn session(stat: &str) -> Option<(i32, i64, i64)> {
    let mut f = stat.rsplit_once(')')?.1.split_whitespace();
    let parent = f.nth(1)?.parse().ok()?;
    let s = f.nth(1)?.parse().ok()?;
    Some((parent, s, f.next()?.parse().ok()?))
}

/// A process of another session that has this terminal: whoever opens it now reads what is typed there. Its own session, and a
/// terminal nobody has yet (login, sshd, tmux make theirs), are no capture; nor is one that a program made for its own child (script,
/// expect).
pub(crate) fn used_by_other(rdev: u32, pid: i32) -> Option<i32> {
    let stat = |p: &str| read_text(format!("/proc/{}/stat", p)).ok().and_then(|s| session(&s));
    let own = stat(&pid.to_string()).map(|s| s.1);
    let made_by = |mut p: i32| (0..32).any(|_| {
        p = stat(&p.to_string()).map_or(0, |s| s.0);
        p == pid
    });
    // new_encode_dev(), include/linux/kdev_t.h
    let tty = (minor(rdev) & 0xff | major(rdev) << 8 | (minor(rdev) & !0xff) << 12) as i64;
    std::fs::read_dir("/proc").ok()?.flatten().filter_map(|e| {
        let n = e.file_name();
        let n = n.to_str().filter(|n| n.bytes().all(|b| b.is_ascii_digit()))?;
        let (_, s, t) = stat(n)?;
        (t == tty && s != 0 && Some(s) != own).then(|| n.parse().ok()).flatten().filter(|p| !made_by(*p))
    }).min()
}

/// Whose socket: "display", "sound", or "database:<kind>".
pub(crate) fn server(path: &str) -> Option<&'static str> {
    let last = path.rsplit('/').next().unwrap_or("");
    Some(match last {
        _ if path.contains("/.X11-unix/X") || last.starts_with("wayland-") => "display",
        _ if last.starts_with("pipewire-") || path.ends_with("/pulse/native") => "sound",
        _ if last.starts_with(".s.PGSQL.") => "database:postgresql",
        _ if last.starts_with("mongodb-") => "database:mongodb",
        _ if last.starts_with("redis") || last.starts_with("valkey") => "database:redis",
        _ if last.starts_with("mysql") || last.starts_with("mariadb") => "database:mysql",
        _ => return None,
    })
}

/// inode -> (kind, path)
type Sockets = HashMap<u64, (&'static str, String)>;

/// The listening sockets of such servers, now and at the look before: a connection that came while the last look was made is read after it,
/// and its server can be gone by then.
#[derive(Default)]
pub(crate) struct Servers {
    now: Sockets,
    before: Sockets,
}

impl Servers {
    pub(crate) fn look(&mut self, table: impl Iterator<Item = impl AsRef<str>>) {
        self.before = std::mem::replace(&mut self.now, servers(table));
    }

    pub(crate) fn get(&self, ino: u64) -> Option<&(&'static str, String)> {
        self.now.get(&ino).or_else(|| self.before.get(&ino))
    }

    /// The kernel's filter for connections to them.
    pub(crate) fn filter(&self) -> String {
        socket_filter(&self.now)
    }
}

/// From /proc/net/unix. An abstract name begins with "@".
fn servers(table: impl Iterator<Item = impl AsRef<str>>) -> Sockets {
    table.filter_map(|l| {
        let l = l.as_ref();
        let mut f = l.split_whitespace();
        // Num RefCount Protocol Flags Type St Inode Path; flags 00010000: listens
        let flags = f.nth(3)?;
        let ino = f.nth(2)?.parse().ok()?;
        let path = l.split_once(&format!(" {} ", ino))?.1.trim_start();
        (flags == "00010000").then(|| server(path)).flatten().map(|k| (ino, (k, path.to_string())))
    }).collect()
}

fn socket_filter(s: &Sockets) -> String {
    let mut i: Vec<u64> = s.keys().copied().collect();
    i.sort();
    // the kernel takes a filter of a page: a host with more servers than this has them on TCP as well
    i.iter().take(64).map(|i| format!("ino == {}", i)).collect::<Vec<_>>().join(" || ")
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Kind {
    Local,
    Network,
    Removable,
}

impl Kind {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Kind::Local => "local",
            Kind::Network => "network",
            Kind::Removable => "removable",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Mount {
    pub(crate) at: PathBuf,
    /// the whole file system is mounted here, not a directory of it
    whole: bool,
    pub(crate) fs: String,
    pub(crate) kind: Kind,
}

const NETWORK: &[&str] = &["nfs", "nfs4", "cifs", "smb3", "smbfs", "9p", "ceph", "afs", "ncpfs", "glusterfs", "lustre", "beegfs", "ocfs2", "gfs2", "virtiofs"];
/// FUSE file systems of this host's own: not a share
const LOCAL_FUSE: &[&str] = &["fuse.portal", "fuse.gvfsd-fuse", "fuse.lxcfs", "fuse.snapfuse", "fuse.squashfuse", "fuse.fuse-overlayfs"];

/// The mounts by device number. `shares` and `media`: mount points the administrator calls so.
pub(crate) fn mounts(info: &str, shares: &[String], media: &[String], removable: impl Fn(u32) -> bool) -> HashMap<u32, Mount> {
    let mut out: HashMap<u32, Mount> = HashMap::new();
    for l in info.lines() {
        let Some((a, b)) = l.split_once(" - ") else { continue };
        let a: Vec<&str> = a.split(' ').collect();
        let (Some(dev), Some(root), Some(at), Some(fs)) = (a.get(2), a.get(3), a.get(4), b.split(' ').next()) else { continue };
        let Some(dev) = dev.split_once(':').and_then(|(x, y)| Some(x.parse::<u32>().ok()? << 20 | y.parse::<u32>().ok()?)) else { continue };
        let at = mount_point(at);
        let named = |l: &[String]| l.iter().any(|m| Path::new(m) == at);
        let kind = if named(shares) || NETWORK.contains(&fs) || fs.starts_with("fuse.") && !LOCAL_FUSE.contains(&fs) {
            Kind::Network
        } else if named(media) || removable(dev) {
            Kind::Removable
        } else {
            Kind::Local
        };
        let m = Mount { at, whole: *root == "/", fs: fs.to_string(), kind };
        match out.get_mut(&dev) {
            Some(o) => {
                if m.whole && !o.whole {
                    (o.at, o.whole) = (m.at, true);
                }
                if o.kind == Kind::Local {
                    o.kind = m.kind;
                }
            }
            None => {
                out.insert(dev, m);
            }
        }
    }
    out
}

/// The mounts of the host's first process, read again only when they changed.
pub(crate) struct Mountinfo {
    file: Option<File>,
    /// when it was read last. None: that failed, or was never done
    read: Option<Instant>,
}

/// It is read after this long also when the kernel tells no change
const ANYWAY: Duration = Duration::from_secs(60);

impl Mountinfo {
    pub(crate) fn open() -> Mountinfo {
        Mountinfo { file: ["/proc/1/mountinfo", "/proc/self/mountinfo"].iter().find_map(|p| File::open(p).ok()), read: None }
    }

    /// None: as at the last call.
    pub(crate) fn changed(&mut self) -> Option<Vec<u8>> {
        let f = self.file.as_mut()?;
        let mut p = libc::pollfd { fd: f.as_raw_fd(), events: libc::POLLPRI, revents: 0 };
        let told = unsafe { libc::poll(&mut p, 1, 0) } > 0 && p.revents & (libc::POLLPRI | libc::POLLERR) != 0;
        if self.read.map_or(false, |r| r.elapsed() < ANYWAY) && !told {
            return None;
        }
        let mut t = Vec::new();
        self.read = f.seek(SeekFrom::Start(0)).and_then(|_| f.read_to_end(&mut t)).ok().map(|_| Instant::now());
        self.read.map(|_| t)
    }
}

/// A disk that can be taken away: on USB, or the kernel says its medium is removable.
pub(crate) fn removable(dev: u32) -> bool {
    let Ok(p) = std::fs::canonicalize(format!("/sys/dev/block/{}:{}", major(dev), minor(dev))) else { return false };
    let yes = |d: &Path| std::fs::read_to_string(d.join("removable")).map_or(false, |s| s.trim() == "1");
    p.components().any(|c| c.as_os_str().to_string_lossy().starts_with("usb")) || yes(&p) || p.parent().map_or(false, yes)
}

/// Opens a file by its inode: ext4 and XFS take the number and generation as a handle (FILEID_INO32_GEN, linux/exportfs.h).
/// Generation 0 is any on ext4.
fn by_inode(at: &Path, ino: u64, gen: u32) -> Option<File> {
    #[repr(C)]
    struct Handle {
        bytes: u32,
        kind: i32,
        ino: u32,
        gen: u32,
    }
    let dir = File::open(at).ok()?;
    let h = Handle { bytes: 8, kind: 1, ino: u32::try_from(ino).ok()?, gen };
    let fd = unsafe { libc::syscall(libc::SYS_open_by_handle_at, dir.as_raw_fd(), &h, libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOFOLLOW) };
    (fd >= 0).then(|| unsafe { File::from_raw_fd(fd as i32) })
}

fn open_path(p: &Path) -> Option<File> {
    std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW).open(p).ok()
}

/// A file named by its inode, and by its last names if they are known: opened, checked to be that inode, with its path.
pub(crate) fn find(m: &Mount, ino: u64, gen: u32, names: &[&[u8]]) -> Option<(File, PathBuf)> {
    let is = |f: &File| f.metadata().map_or(false, |x| x.ino() == ino && x.is_file());
    if let Some(top) = names.iter().position(|n| *n == b"/") {
        let mut p = m.at.clone();
        names[..top].iter().rev().for_each(|n| p.push(std::ffi::OsStr::from_bytes(n)));
        if let Some(f) = open_path(&p).filter(|f| is(f)) {
            return Some((f, p));
        }
    }
    let f = by_inode(&m.at, ino, gen).filter(is)?;
    let p = std::fs::read_link(format!("/proc/self/fd/{}", f.as_raw_fd())).ok()?;
    Some((f, p))
}

/// The IPv4 addresses of a process's network namespace: "|-- 192.0.2.7" and below it "/32 host LOCAL".
fn local(trie: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    let mut last: Option<Ipv4Addr> = None;
    for l in trie.lines() {
        if let Some((_, a)) = l.split_once("|-- ") {
            last = a.trim().parse().ok();
        } else if l.contains("/32 host LOCAL") {
            out.extend(last);
        }
    }
    out
}

pub(crate) fn has_address(pid: i32, a: Ipv4Addr) -> bool {
    let t = std::fs::read_to_string(format!("/proc/{}/net/fib_trie", pid)).or_else(|_| std::fs::read_to_string("/proc/net/fib_trie")).unwrap_or_default();
    local(&t).contains(&a)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> String {
        v.into()
    }

    #[test]
    fn mounts_that_change() {
        // in a mount namespace of its own, so that nobody else sees them
        let r = std::thread::spawn(|| {
            if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
                eprintln!("not tested: needs root");
                return;
            }
            let c = |s: &str| std::ffi::CString::new(s).unwrap();
            let (none, root, dir) = (c("none"), c("/"), c("/mnt"));
            assert_eq!(unsafe { libc::mount(none.as_ptr(), root.as_ptr(), std::ptr::null(), libc::MS_REC | libc::MS_PRIVATE, std::ptr::null()) }, 0);
            let mut m = Mountinfo { file: File::open("/proc/thread-self/mountinfo").ok(), read: None };
            let has = |t: Option<Vec<u8>>| t.map(|t| String::from_utf8_lossy(&t).contains(" /mnt "));
            let first = has(m.changed());
            let still = m.changed().is_none();
            let tmpfs = c("tmpfs");
            assert_eq!(unsafe { libc::mount(tmpfs.as_ptr(), dir.as_ptr(), tmpfs.as_ptr(), 0, std::ptr::null()) }, 0);
            let on = (has(m.changed()), m.changed().is_none());
            assert_eq!(unsafe { libc::umount(dir.as_ptr()) }, 0);
            assert_eq!((first, still, on, has(m.changed())), (Some(false), true, (Some(true), true), Some(false)));
        }).join();
        assert!(r.is_ok());
    }

    #[test]
    fn devices() {
        assert_eq!(drivers("Character devices:\n  1 mem\n 13 input\n240 hidraw\n\nBlock devices:\n 29 fb\n"), [(13, s("input")), (240, s("hidraw"))]);
        let c = |d, r, n: Option<&str>| classify(d, r, n.map(s), Path::new("/nonexistent"));
        let cap = |k, p| Some(Device::Capture(k, s(p)));
        assert_eq!(c("input", 13 << 20 | 64, Some("input/event0")), cap("keyboard", "/dev/input/event0"));
        assert_eq!(c("input", 13 << 20 | 32, Some("input/mouse0")), None);
        assert_eq!(c("vcs", 7 << 20 | 1, Some("vcs1")), cap("screen", "/dev/vcs1"));
        assert_eq!((c("alsa", 116 << 20 | 9, Some("snd/pcmC0D0c")), c("alsa", 116 << 20 | 8, Some("snd/pcmC0D0p"))), (cap("microphone", "/dev/snd/pcmC0D0c"), None));
        assert_eq!((c("video4linux", 81 << 20, Some("video0")), c("video4linux", 81 << 20 | 1, Some("vbi0"))), (cap("camera", "/dev/video0"), None));
        assert_eq!(c("video4linux", 81 << 20, None), cap("camera", "char:81:0"));
        assert_eq!(c("pts", 137 << 20 | 2, None), Some(Device::Terminal(s("/dev/pts/258"))));
        assert_eq!((c("tty", 4 << 20 | 2, None), c("tty", 4 << 20 | 64, None)), (Some(Device::Terminal(s("/dev/tty2"))), None));
        // a keyboard's and a power button's key bits (lab)
        assert!(has_key("402000000 3803078f800d001 feffffdfffefffff fffffffffffffffe", 30) && !has_key("10000000000000 0", 30));
        assert!(device_filter().starts_with("mode & 1 && ((rdev >= "));
    }

    #[test]
    fn sessions() {
        assert_eq!(session("42 (a ) b) S 1 42 40 34816 42 4194304"), Some((1, 40, 34816)));
    }

    #[test]
    fn sockets() {
        let t = "Num       RefCount Protocol Flags    Type St Inode Path\n0000: 00000002 00000000 00010000 0001 01 23562 /run/mysqld/mysqld.sock\n0000: 00000002 00000000 00010000 0001 01 7 @/tmp/.X11-unix/X0\n0000: 00000003 00000000 00000000 0001 03 8 /run/mysqld/mysqld.sock\n0000: 00000002 00000000 00010000 0001 01 9 /run/dbus/system_bus_socket\n0000: 00000002 00000000 00010000 0001 01 10\n";
        let m = servers(t.lines());
        assert_eq!((m.len(), m[&23562].clone(), m[&7].clone()), (2, ("database:mysql", s("/run/mysqld/mysqld.sock")), ("display", s("@/tmp/.X11-unix/X0"))));
        assert_eq!(socket_filter(&m), "ino == 7 || ino == 23562");
        assert_eq!((server("/run/user/1000/wayland-0"), server("/run/user/1000/pulse/native"), server("/run/postgresql/.s.PGSQL.5432"), server("/run/x")),
                   (Some("display"), Some("sound"), Some("database:postgresql"), None));
        // a server that is gone when the connection to it is read
        let mut s = Servers::default();
        s.look(t.lines());
        s.look(t.lines().filter(|l| !l.contains("mysqld")));
        assert_eq!((s.get(23562).map(|x| x.0), s.get(7).map(|x| x.0), s.filter()), (Some("database:mysql"), Some("display"), "ino == 7".to_string()));
        s.look(t.lines().filter(|l| !l.contains("mysqld")));
        assert!(s.get(23562).is_none() && s.get(7).is_some());
    }

    #[test]
    fn mount_table() {
        let i = "1 0 252:0 / / rw - ext4 /dev/dm-0 rw\n2 1 0:50 / /mnt/a\\040b rw shared:1 - nfs4 h:/x rw\n3 1 8:17 / /media/u rw - vfat /dev/sdb1 rw\n4 1 252:0 /srv /mnt/bind rw - ext4 /dev/dm-0 rw\n5 1 0:60 / /mnt/t rw - tmpfs t rw\n6 1 0:61 / /r rw - fuse.sshfs h: rw\n7 1 0:62 / /d rw - fuse.portal p rw\n";
        let m = mounts(i, &[s("/mnt/t")], &[], |d| d == 8 << 20 | 17);
        let k = |d: u32| (m[&d].at.to_str().unwrap(), m[&d].kind);
        assert_eq!((k(252 << 20), k(50), k(8 << 20 | 17)), (("/", Kind::Local), ("/mnt/a b", Kind::Network), ("/media/u", Kind::Removable)));
        assert_eq!((k(60).1, k(61).1, k(62).1), (Kind::Network, Kind::Network, Kind::Local));
    }

    #[test]
    fn addresses() {
        let t = "Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 192.0.2.0\n        /24 link UNICAST\n     |-- 192.0.2.7\n        /32 host LOCAL\n     |-- 192.0.2.255\n        /32 link BROADCAST\n";
        assert_eq!(local(t), ["192.0.2.7".parse::<Ipv4Addr>().unwrap()]);
        assert!(has_address(std::process::id() as i32, Ipv4Addr::LOCALHOST) && !has_address(1, "192.0.2.9".parse().unwrap()));
    }

    #[test]
    fn a_file_by_its_names() {
        let p = std::env::temp_dir().join(format!("amod-find-{}", std::process::id()));
        std::fs::write(&p, "x").unwrap();
        let ino = std::fs::metadata(&p).unwrap().ino();
        let m = Mount { at: std::env::temp_dir(), whole: true, fs: s("x"), kind: Kind::Local };
        let n = p.file_name().unwrap().as_bytes();
        assert_eq!(find(&m, ino, 0, &[n, b"/", b"/"]).unwrap().1, p);
        assert!(find(&m, ino + 1, 1, &[n, b"/"]).map_or(true, |f| f.1 != p));
        std::fs::remove_file(&p).unwrap();
    }
}
