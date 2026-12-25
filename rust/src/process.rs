//! A process as the watchers write it in their records: read from /proc, untrusted text encoded as audit does.
//! Source: proc(5) https://man7.org/linux/man-pages/man5/proc.5.html.

use std::borrow::Cow;
use std::path::Path;
use crate::audit_text;
use crate::cmdline::{Begin, Line};
use crate::environ;
use crate::program::Ran;
use crate::told::number;

/// Untrusted text for a record; long text is cut (the kernel cuts a USER record at 8 560 bytes).
pub fn text(raw: &[u8]) -> String {
    const MAX: usize = 1024;
    if raw.len() <= MAX { audit_text(raw) } else { audit_text(&[&raw[..MAX - 3], b"..."].concat()) }
}

/// Where the program file of a process is.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum At {
    /// at Proc::exe, or the process lives
    Exe,
    /// the process is gone, and another file is there, or none
    Elsewhere,
    /// ... and `exe` is a path below a root directory of its own (a container, chroot(2))
    Container,
}

#[derive(Clone, Debug)]
pub struct Proc {
    pub pid: i32,
    pub ppid: i64,
    pub uid: i64,
    pub auid: String,
    pub ses: String,
    pub comm: Vec<u8>,
    pub exe: Vec<u8>,
    /// device and inode of the program file
    pub file: Option<(u64, u64)>,
    pub at: At,
    /// its command line. None: not known
    pub line: Option<Line>,
    /// the one it was started with, when it shows another one now
    pub first: Option<Line>,
    pub cwd: Option<Vec<u8>>,
    /// what its environment has for the interpreter that it runs (environ.rs)
    pub env: Vec<u8>,
    pub live: bool,
}

/// Device, inode and the number of names of a file; `dir`: a directory that `path` begins at, or AT_FDCWD. A server that does not answer (NFS, a
/// user's own file system) is not asked for what the kernel knows already, so it does not hold up a watcher (statx(2), AT_STATX_DONT_SYNC).
pub fn stat_at(dir: i32, path: &std::ffi::CStr) -> Option<(u64, u64, u64)> {
    let mut x: libc::statx = unsafe { std::mem::zeroed() };
    if unsafe { libc::statx(dir, path.as_ptr(), libc::AT_STATX_DONT_SYNC, libc::STATX_INO | libc::STATX_NLINK, &mut x) } == 0 {
        return Some((libc::makedev(x.stx_dev_major, x.stx_dev_minor), x.stx_ino, x.stx_nlink as u64));
    }
    if std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS) {
        return None;
    }
    let mut s: libc::stat = unsafe { std::mem::zeroed() };
    (unsafe { libc::fstatat(dir, path.as_ptr(), &mut s, 0) } == 0).then(|| (s.st_dev as u64, s.st_ino as u64, s.st_nlink as u64))
}

pub fn stat(path: impl AsRef<Path>) -> Option<(u64, u64, u64)> {
    stat_at(libc::AT_FDCWD, &std::ffi::CString::new(path.as_ref().as_os_str().as_encoded_bytes()).ok()?)
}

/// Device and inode of a file.
pub fn id_of(path: impl AsRef<Path>) -> Option<(u64, u64)> {
    stat(path).map(|s| (s.0, s.1))
}

/// A device number as the kernel has it (https://github.com/torvalds/linux/blob/master/include/linux/kdev_t.h).
pub fn kernel_dev(dev: u64) -> u32 {
    libc::major(dev) << 20 | libc::minor(dev)
}

/// The number of the file system that has a file. Of a btrfs stat(2) tells the number of the subvolume (inferred from fs/btrfs/inode.c,
/// btrfs_getattr), the kernel and the third column of mountinfo that of the file system (proc_pid_mountinfo(5)).
fn mount_dev(path: &Path) -> Option<u32> {
    let p = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).ok()?;
    let mut x: libc::statx = unsafe { std::mem::zeroed() };
    if unsafe { libc::statx(libc::AT_FDCWD, p.as_ptr(), libc::AT_STATX_DONT_SYNC, libc::STATX_MNT_ID, &mut x) } != 0 || x.stx_mask & libc::STATX_MNT_ID == 0 {
        return None;
    }
    let id = x.stx_mnt_id.to_string();
    let all = std::fs::read("/proc/self/mountinfo").ok()?;
    let line = all.split(|b| *b == b'\n').map(|l| String::from_utf8_lossy(l.get(..64).unwrap_or(l))).find(|l| l.split(' ').next() == Some(&id))?;
    let (a, b) = line.split(' ').nth(2)?.split_once(':')?;
    Some(a.parse::<u32>().ok()? << 20 | b.parse::<u32>().ok()?)
}

/// A path as mountinfo writes it, with \040 for a space and the like.
pub fn mount_point(s: &str) -> std::path::PathBuf {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match (b[i], s.get(i + 1..i + 4).and_then(|o| u8::from_str_radix(o, 8).ok())) {
            (b'\\', Some(c)) => {
                out.push(c);
                i += 4;
            }
            (c, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    <std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(out).into()
}

/// A file as the events of the kernel name it: the number of its file system, and its inode.
pub fn kernel_id(path: impl AsRef<Path>) -> Option<(u32, u64)> {
    let (dev, ino) = id_of(&path)?;
    // the list of all mounts need not be read where stat(2) has the number of the file system (statfs(2))
    let p = std::ffi::CString::new(path.as_ref().as_os_str().as_encoded_bytes()).ok()?;
    let mut s: libc::statfs = unsafe { std::mem::zeroed() };
    let same = unsafe { libc::statfs(p.as_ptr(), &mut s) } == 0 && !matches!(s.f_type as i64, 0x9123_683e /* btrfs */ | 0x794c_7630 /* overlay */);
    Some((if same { None } else { mount_dev(path.as_ref()) }.unwrap_or(kernel_dev(dev)), ino))
}

/// Device and inode of the file at `path` as stat(2) tells them, when it is the one that the kernel calls `id`.
pub fn is_file(path: impl AsRef<Path>, id: (u32, u64)) -> Option<(u64, u64)> {
    let (dev, ino) = id_of(&path)?;
    (ino == id.1 && (kernel_dev(dev) == id.0 || mount_dev(path.as_ref()) == Some(id.0))).then_some((dev, ino))
}

/// So much of a small file: the longest one of /proc, the status of a process in 65536 groups, has 700 kB
const SMALL: usize = 1 << 20;

/// A small file of /proc, whole. These files give all they have in one read, and std::fs::read makes six system calls for one:
/// the watchers do this for every program that starts on the host. Not more than SMALL: a process can say that all of its memory is its arguments
/// (PR_SET_MM_MAP, https://man7.org/linux/man-pages/man2/PR_SET_MM.2const.html). Another file, as the one with the number of a daemon, can be a pipe by now: nobody waits for that.
pub fn small(path: &str) -> Option<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(path).ok()?;
    let mut buf = [0u8; 4096];
    let n = f.read(&mut buf).ok()?;
    let mut out = buf[..n].to_vec();
    if n == buf.len() {
        f.take((SMALL - n) as u64).read_to_end(&mut out).ok()?;
    }
    Some(out)
}

/// A field of /proc/PID/stat by its number in proc_pid_stat(5), from the third on. `stat`: all of it.
pub fn stat_field(stat: &[u8], n: usize) -> Option<u64> {
    let end = stat.iter().rposition(|b| *b == b')')?;
    std::str::from_utf8(&stat[end + 1..]).ok()?.split_ascii_whitespace().nth(n - 3)?.parse().ok()
}

/// Where the command line of the program that a process runs begins in its memory. The kernel chooses the place at random for each program that
/// is started, and a child has that of its maker until it starts one: so it tells one start from another.
pub fn command_at(pid: i32) -> Option<u64> {
    stat_field(&small(&format!("/proc/{}/stat", pid))?, 48).filter(|a| *a > 0)
}

/// The kernel is in the middle of starting the program of this process: its file is there, and /proc/PID/cmdline is empty until the end of the
/// environment is known too (fs/proc/base.c, get_mm_cmdline), before the program runs and before the kernel tells of the start. (Also true for a
/// thread of the kernel.)
pub fn starts_now(stat: &[u8]) -> bool {
    stat_field(stat, 51) == Some(0)
}

/// A file as text. Some bytes in it are of users: the name of a process, of a directory where something is mounted, a real name in Latin-1 in
/// /etc/passwd. One that is no text must not hide the rest.
pub fn read_text(path: impl AsRef<Path>) -> std::io::Result<String> {
    std::fs::read(path).map(|b| String::from_utf8(b).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

/// A small file of /proc or /sys that is read again and again, opened once: each read from its start gives what it says then. For files
/// that the kernel writes in one piece (their reads stop short only at the end).
pub struct Again {
    path: &'static str,
    file: Option<std::fs::File>,
}

impl Again {
    pub const fn new(path: &'static str) -> Again {
        Again { path, file: None }
    }

    pub fn read(&mut self) -> Option<Vec<u8>> {
        use std::os::unix::fs::FileExt;
        let whole = |f: &std::fs::File| {
            let (mut out, mut n) = (vec![0u8; 4096], 0);
            loop {
                n += f.read_at(&mut out[n..], n as u64).ok()?;
                if n < out.len() {
                    out.truncate(n);
                    return Some(out);
                }
                out.resize(n * 2, 0);
            }
        };
        if let Some(t) = self.file.as_ref().and_then(whole) {
            return Some(t);
        }
        self.file = std::fs::File::open(self.path).ok();
        self.file.as_ref().and_then(whole)
    }
}

/// The name in /proc/PID/status: "\\n" and "\\\\" stand for a newline and a backslash (proc_pid_status(5)).
fn unescape(name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len());
    let mut it = name.iter().copied().peekable();
    while let Some(b) = it.next() {
        out.push(match (b, it.peek().copied()) {
            (b'\\', Some(b'n')) => { it.next(); b'\n' }
            (b'\\', Some(b'\\')) => { it.next(); b'\\' }
            _ => b,
        });
    }
    out
}

/// The process of a thread that lives.
pub fn process_of(tid: i32) -> Option<i32> {
    let s = small(&format!("/proc/{}/status", tid))?;
    std::str::from_utf8(s.split(|b| *b == b'\n').find_map(|l| l.strip_prefix(b"Tgid:"))?).ok()?.trim().parse().ok()
}

pub fn read_process(tid: i32) -> Option<Proc> {
    let status = small(&format!("/proc/{}/status", tid))?;
    let field = |k: &str| status.split(|b| *b == b'\n').find_map(|l| l.strip_prefix(k.as_bytes()))
        .and_then(|v| std::str::from_utf8(v).ok()).and_then(|v| v.split_whitespace().next()).and_then(|v| v.parse::<i64>().ok());
    let pid = field("Tgid:")? as i32;
    let p = format!("/proc/{}", pid);
    let id = |f: &str| match small(&format!("{}/{}", p, f)).and_then(|s| std::str::from_utf8(&s).ok()?.trim().parse::<u32>().ok()) {
        Some(u32::MAX) | None => "unset".to_string(),
        Some(n) => n.to_string(),
    };
    // the first line; of a thread it has the thread's name
    let comm = match status.split(|b| *b == b'\n').next().and_then(|l| l.strip_prefix(b"Name:\t")).filter(|_| pid == tid) {
        Some(n) => unescape(n),
        None => {
            let c = small(&format!("{}/comm", p)).unwrap_or_default();
            c.strip_suffix(b"\n").unwrap_or(&c).to_vec()
        }
    };
    let link = format!("{}/exe", p);
    // all of it from one program: the process may start another one in the middle of this
    for _ in 0..3 {
        let file = id_of(&link);
        let line = Begin::read(pid)?;
        // a process that ended between two of these reads has no program any more: gone
        let exe = std::fs::read_link(&link).ok()?.as_os_str().as_encoded_bytes().to_vec();
        let cwd = std::fs::read_link(format!("{}/cwd", p)).ok().map(|c| c.as_os_str().as_encoded_bytes().to_vec());
        let line = line.line(&exe, cwd.as_deref());
        let env = environ::read(pid, &exe, &line.first(), cwd.as_deref());
        if id_of(&link) == file {
            return Some(Proc { env, pid, ppid: field("PPid:").unwrap_or(-1), uid: field("Uid:").unwrap_or(-1), auid: id("loginuid"), ses: id("sessionid"), comm, exe, file, at: At::Exe, line: Some(line), first: None, cwd, live: true });
        }
    }
    None
}

/// The lines of a file of /proc that a user can make as long as they like (sockets, mounts, locks, memory maps): one at a time in the memory.
pub fn lines(path: impl AsRef<Path>) -> impl Iterator<Item = String> {
    use std::io::BufRead;
    std::fs::File::open(path).ok().into_iter().flat_map(|f| std::io::BufReader::with_capacity(32 << 10, f).split(b'\n').map_while(Result::ok))
        .map(|l| String::from_utf8(l).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

impl Proc {
    pub fn fields(&self) -> String {
        let n = |v: i64| if self.live || v >= 0 { v.to_string() } else { "unknown".into() };
        format!("pid={} ppid={} uid={} auid={} ses={}", self.pid, n(self.ppid), n(self.uid), self.auid, self.ses)
    }
    pub fn names(&self) -> String {
        format!("state={} comm={} exe={} cmdline={}", if self.live { "live" } else { "gone" }, text(&self.comm), text(&self.exe), text(&self.cmd()))
    }
    /// The same program doing the same: reported once in a while. Without a command line, two scripts of one interpreter
    /// look the same and one would hide the other: then each process is its own. When only the beginning of the line is known, sixteen of them
    /// are, so that a long line which is started again and again is not reported each time; which ones nobody can tell (told.rs).
    pub fn same(&self) -> u64 {
        match &self.line {
            None if !self.live => number((&self.exe, self.pid)),
            Some(l) if l.is_cut() => number((&self.exe, l, self.uid, number(self.pid) % 16)),
            l => number((&self.exe, l, self.uid)),
        }
    }

    /// Its command line as `ps` shows it.
    pub fn cmd(&self) -> Vec<u8> {
        self.line.as_ref().map_or(Vec::new(), |l| l.text())
    }

    /// The command line that it was started with, as far as that is known.
    pub fn started_with(&self) -> Option<&Line> {
        self.first.as_ref().or(self.line.as_ref())
    }

    /// The name that its program was called by.
    pub fn called(&self) -> Cow<'_, str> {
        self.started_with().map_or("".into(), |l| l.first())
    }

    /// What it runs (program.rs). `exe`: the path of its program.
    pub fn ran(&self, exe: &str) -> Ran {
        let cwd = self.cwd.as_deref();
        let mut r = self.started_with().unwrap_or(&Line::default()).ran(exe, cwd);
        environ::add(&mut r, cwd, environ::entries(&self.env));
        r
    }

    /// The bytes that it takes in the memory, about: each of the texts can have 4096.
    pub fn weight(&self) -> usize {
        let lines = [&self.line, &self.first].into_iter().flatten().map(|l| l.weight()).sum::<usize>();
        std::mem::size_of::<Proc>() + self.comm.capacity() + self.exe.capacity() + self.cwd.as_ref().map_or(0, |c| c.capacity()) + self.env.capacity() + lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_again() {
        let long = format!("python3\0{}", "-u\0".repeat(83));
        let p = |pid, live, line| Proc { pid, live, line, exe: b"/usr/bin/python3".to_vec(), ..crate::procs::nobody(pid) }.same();
        let all = |live, cut: Option<bool>| (1000..2000).map(|pid| p(pid, live, cut.map(|c| Line::told(long.as_bytes(), c)))).collect::<std::collections::HashSet<_>>().len();
        // the whole line is known; nothing is; the beginning
        assert_eq!((all(true, Some(false)), all(false, Some(false)), all(false, None), all(false, Some(true)), all(true, Some(true))), (1, 1, 1000, 16, 16));
    }

    #[test]
    fn files_as_the_kernel_calls_them() {
        let (dev, ino) = id_of("/usr").unwrap();
        // on btrfs the two numbers differ
        let of = mount_dev(Path::new("/usr")).unwrap();
        assert_eq!((is_file("/usr", (of, ino)), is_file("/usr", (kernel_dev(dev), ino))), (Some((dev, ino)), Some((dev, ino))));
        assert_eq!((is_file("/usr", (of, ino + 1)), is_file("/usr", (of + 1, ino)), is_file("/usr/no such", (of, ino))), (None, None, None));
        assert_eq!(kernel_dev(libc::makedev(259, 70_000)), 259 << 20 | 70_000);
        let me = std::process::id() as i32;
        assert_eq!((std::thread::spawn(|| process_of(unsafe { libc::gettid() })).join().unwrap(), process_of(me), process_of(i32::MAX)), (Some(me), Some(me), None));
        assert_eq!((kernel_id("/usr"), kernel_id("/usr/no such")), (Some((of, ino)), None));
    }

    #[test]
    fn a_byte_that_is_no_text() {
        let f = std::env::temp_dir().join(format!("amod-text-{}", std::process::id()));
        std::fs::write(&f, b"root:x:0:0:root:/root:/bin/bash\nj:x:1000:1000:J\xfcrgen:/home/j:/bin/bash\n").unwrap();
        let t = read_text(&f);
        std::fs::remove_file(&f).unwrap();
        assert_eq!(t.unwrap().lines().map(|l| l.split(':').nth(5).unwrap()).collect::<Vec<_>>(), ["/root", "/home/j"]);
        assert!(read_text("/proc/no such").is_err());
    }

    #[test]
    fn read_again() {
        let mut u = Again::new("/proc/uptime");
        let a = u.read().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(30));
        let b = u.read().unwrap();
        assert!(a != b && b.ends_with(b"\n") && u.file.is_some());
        assert_eq!(Again::new("/proc/version").read(), std::fs::read("/proc/version").ok());
        assert_eq!(Again::new("/proc/no such").read(), None);
    }

    /// All of its memory is its arguments, and the file with the number of a daemon is a pipe.
    #[test]
    fn a_small_file_that_is_none() {
        const LEN: usize = 256 << 20;
        let shared = unsafe { libc::mmap(std::ptr::null_mut(), 4096, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED | libc::MAP_ANONYMOUS, -1, 0) };
        assert!(shared != libc::MAP_FAILED);
        let answer = unsafe { &*(shared as *const std::sync::atomic::AtomicI32) };
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            // nothing but system calls: the other threads of the tests are not here
            unsafe {
                let all = libc::mmap(std::ptr::null_mut(), LEN, libc::PROT_READ, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE, -1, 0) as u64;
                // struct prctl_mm_map, https://github.com/torvalds/linux/blob/v7.0/include/uapi/linux/prctl.h: from there to there five times and the stack, no auxv, the same program
                let end = all + LEN as u64;
                let map: [u64; 13] = [all, end, all, end, all, end, all, all, end, end, end, 0, (u32::MAX as u64) << 32];
                let r = libc::prctl(libc::PR_SET_MM, 14, map.as_ptr(), std::mem::size_of_val(&map), 0);
                answer.store(if r == 0 { 1 } else { -*libc::__errno_location() }, std::sync::atomic::Ordering::Release);
                loop {
                    libc::pause();
                }
            }
        }
        while answer.load(std::sync::atomic::Ordering::Acquire) == 0 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let said = answer.load(std::sync::atomic::Ordering::Acquire);
        let all = small(&format!("/proc/{}/cmdline", pid)).map(|b| b.len());
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, std::ptr::null_mut(), 0);
            libc::munmap(shared, 4096);
        }
        // a kernel without CONFIG_CHECKPOINT_RESTORE does not let it say so
        assert!(said == -libc::EINVAL || all == Some(SMALL), "{} {:?}", said, all);
        let pipe = std::env::temp_dir().join(format!("amod-small-{}", std::process::id()));
        let _ = std::fs::remove_file(&pipe);
        assert_eq!(unsafe { libc::mkfifo(std::ffi::CString::new(pipe.to_str().unwrap()).unwrap().as_ptr(), 0o600) }, 0);
        let nothing = small(pipe.to_str().unwrap());
        std::fs::remove_file(&pipe).unwrap();
        assert_eq!(nothing, Some(Vec::new()));
    }

    #[test]
    fn a_process_as_proc_says() {
        assert_eq!(unescape(b"a\\nb\\\\n c"), b"a\nb\\n c");
        let me = std::process::id() as i32;
        let p = read_process(me).unwrap();
        let read = |f: &str| std::fs::read(format!("/proc/{}/{}", me, f)).unwrap();
        assert_eq!([&p.comm[..], b"\n"].concat(), read("comm"));
        assert_eq!(p.line.as_ref().unwrap().argv().join("\0") + "\0", String::from_utf8(read("cmdline")).unwrap());
        assert!(p.ppid > 0 && p.file.is_some() && p.cwd.is_some());
        // a thread: its process, with the name of the process
        let t = std::thread::Builder::new().name("other".into()).spawn(move || (unsafe { libc::gettid() }, read_process(unsafe { libc::gettid() }).unwrap())).unwrap().join().unwrap();
        assert!(t.0 != me && t.1.pid == me && t.1.comm == p.comm);
        // more than one read
        let long = "x".repeat(10_000);
        let mut c = std::process::Command::new("/usr/bin/bash").args(["-c", "read x; :", &long]).stdin(std::process::Stdio::piped()).spawn().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        let q = read_process(c.id() as i32).unwrap();
        let _ = c.kill();
        let _ = c.wait();
        assert_eq!((q.cmd().len(), q.ran("/usr/bin/bash").kind, q.weight() < 2000), (1027, "file", true));
        assert_eq!(lines("/proc/self/status").collect::<Vec<_>>().len(), std::fs::read_to_string("/proc/self/status").unwrap().lines().count());
        assert_eq!(lines("/proc/no such").count(), 0);
    }

    #[test]
    fn a_script_behind_many_options() {
        let Some(python) = ["/usr/bin/python3"].iter().find_map(|p| std::fs::canonicalize(p).ok()) else { return };
        let mut c = std::process::Command::new(&python).args(vec!["-u"; 40_000]).args(["-", "x"]).stdin(std::process::Stdio::piped()).spawn().unwrap();
        let mut d = std::process::Command::new(&python).args(vec!["-u"; 40_000]).args(["/proc/self/fd/0/no such", "x"]).stdin(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).spawn().unwrap();
        let (exe, pid) = (python.to_str().unwrap(), d.id() as i32);
        let runs = |pid: i32| (0..200).find_map(|_| { std::thread::sleep(std::time::Duration::from_millis(1)); read_process(pid).filter(|p| p.exe == exe.as_bytes()).map(|p| p.ran(exe)) });
        let (a, b) = (runs(pid), runs(c.id() as i32));
        c.kill().unwrap();
        (c.wait().unwrap(), d.wait().unwrap());
        assert_eq!(b.unwrap().kind, "stdin");
        // it ends at once: seen or not
        assert!(a.map_or(true, |r| (r.kind, &r.path[..]) == ("script", "/proc/self/fd/0/no such")));
    }
}
