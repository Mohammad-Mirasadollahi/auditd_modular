//! What running processes hide, looked for in /proc every five seconds: in those that are new or run another program, which the kernel tells,
//! and again later in all that are no known program. Once a minute, and after something was lost, in every process of the host.
//!
//! PROCESS signs=a,b,.. [was=..] [lock=..] [library=..] [seconds=..], for a program of no package unless said otherwise:
//! - orphan: its parent is gone and init has it, while it still belongs to a login session, or to the service of another program;
//! - ignores_hangup, ignores_stop: SIGHUP or SIGTERM do nothing to it, in a login session;
//! - arguments_changed: its command line is not the one it was started with;
//! - kernel_thread, other_program (any program): it has the name of a kernel thread, or of an installed program that it is not;
//! - single_instance: it holds a lock on a whole file, the way a program sees to it that it runs once;
//! - memory_code: it runs code that is in no file; in an installed program: one that has no reason to;
//! - foreign_library (an installed program): it runs code of a file that no package has;
//! - delay: it went to sleep for long soon after its start (kernel.rs).
//! A process that lives less than five seconds is missed here; its start is seen by programs.rs.
//! Sources: T1036.009 https://attack.mitre.org/techniques/T1036/009/, T1036.011 https://attack.mitre.org/techniques/T1036/011/, T1564.011
//! https://attack.mitre.org/techniques/T1564/011/, T1480.002 https://attack.mitre.org/techniques/T1480/002/, T1620
//! https://attack.mitre.org/techniques/T1620/, T1055 https://attack.mitre.org/techniques/T1055/, proc_pid_status(5) (SigIgn)
//! https://man7.org/linux/man-pages/man5/proc_pid_status.5.html, proc_pid_maps(5)
//! https://man7.org/linux/man-pages/man5/proc_pid_maps.5.html, proc_locks(5) https://man7.org/linux/man-pages/man5/proc_locks.5.html,
//! cgroups(7) https://man7.org/linux/man-pages/man7/cgroups.7.html.

use std::collections::{HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use auditd_modular::package::Packages;
use auditd_modular::cmdline::Line;
use auditd_modular::process::{id_of, lines, read_process, small, starts_now, stat_field, text, Proc};
use auditd_modular::program::{base, program, stem, INTERPRETERS};
use auditd_modular::stop_signal;
use auditd_modular::told::number;
use auditd_modular::whose::{listed, whose, Whose};
use crate::installed::Installed;
use crate::names::kernel_thread;
use crate::output::{by, report, Told};
use crate::programs::here;
use crate::OWN;

const EVERY: Duration = Duration::from_secs(5);
/// Every process of the host is looked at after this long
const ALL: Duration = Duration::from_secs(60);
/// A process of a package is read again after this long: it can take another name at any time, but few do
const AGAIN: Duration = Duration::from_secs(60);
/// ... and one of no package after this long, and one that has another root directory: it may come to the directories of the host
const AGAIN_FOREIGN: Duration = Duration::from_secs(15);
/// ... and both at every look while they are this young, in seconds
const YOUNG: f64 = 20.0;
/// The memory map is read when a process is this old, and again after that
const MAPS: Duration = Duration::from_secs(300);
/// So many files with code of one process are looked at: browsers have some hundred
const MAX_FILES: usize = 1024;
/// So many lines of /proc/locks are read. For each page of it the kernel goes through the locks from the first one again, and lets no other lock be
/// made meanwhile (fs/locks.c, locks_start()): 20 000 locks, which any user can have, took half a second (lab)
const MAX_LOCKS: usize = 4096;
const SIGHUP: u64 = 1;
const SIGTERM: u64 = 1 << 14;
/// Installed programs that translate code while they run, and libraries that do it for others
const TRANSLATORS: &[&str] = &["java", "node", "chrome", "chromium", "firefox", "msedge", "electron", "code", "qemu", "gnome-shell", "gjs", "gjs-console", "dotnet", "mono", "luajit", "julia",
                               "php", "php-fpm", "erl", "beam", "postgres", "wine", "polkitd", "pwsh"];
const JIT: &[&str] = &["libffi", "libpcre", "libjavascriptcoregtk", "libmozjs", "libluajit", "libLLVM", "libjvm", "libgallium", "libv8", "liborc", "libnode", "libcoreclr", "libGL", "libruby", "libasmjit"];

/// What the kernel told since the last look
#[derive(Default)]
pub(crate) struct News {
    /// processes that are new or run another program
    changed: HashSet<i32>,
    /// the file and the command line of programs of no package as they were started, and the bytes of the lines
    started: HashMap<i32, (File, Line)>,
    bytes: usize,
    /// something was not told
    lost: bool,
}

impl News {
    pub(crate) fn changed(&mut self, pid: i32) {
        // that of another process, or of the program it ran before
        self.bytes -= self.started.remove(&pid).map_or(0, |l| l.1.weight());
        self.changed.insert(pid);
        if self.changed.len() > MAX {
            self.lost();
        }
    }

    pub(crate) fn started(&mut self, pid: i32, file: File, line: Line) {
        self.bytes -= self.started.remove(&pid).map_or(0, |l| l.1.weight());
        if self.started.len() >= MAX || self.bytes + line.weight() > MAX_BYTES {
            // nearly all of so many are gone, and a flood of them must not hide how one that lives was started
            self.started.retain(|p, _| std::path::Path::new(&format!("/proc/{}", p)).exists());
            self.bytes = self.started.values().map(|l| l.1.weight()).sum();
            if self.started.len() > MAX / 2 || self.bytes > MAX_BYTES / 2 {
                self.started.clear();
                self.bytes = 0;
            }
        }
        self.bytes += line.weight();
        self.started.insert(pid, (file, line));
    }

    pub(crate) fn lost(&mut self) {
        self.changed.clear();
        self.lost = true;
    }
}

const MAX: usize = 4096;
const MAX_BYTES: usize = 4 << 20;

/// Device and inode, as stat(2) tells them
type File = Option<(u64, u64)>;

pub(crate) type Changed = Arc<Mutex<News>>;

/// The threads of Laurel and of this project's programs (kernel.rs, open_filter)
pub(crate) type Own = Arc<Mutex<Vec<i32>>>;

struct Seen {
    start: u64,
    file: Option<(u64, u64)>,
    /// where its arguments begin: another place after another start of the same file
    from: u64,
    whose: Whose,
    /// it has another root directory (a container)
    elsewhere: bool,
    own: bool,
    read: Instant,
    maps: Option<Instant>,
    /// the command line it was started with
    first: Line,
    told: HashSet<&'static str>,
}

impl Seen {
    /// To be read again at this look: the next one may come too late by some milliseconds. `up`: seconds since boot.
    fn due(&self, up: f64) -> bool {
        let again = if self.elsewhere || self.whose == Whose::Foreign { AGAIN_FOREIGN } else { AGAIN };
        let young = !self.elsewhere && since(self.start, up) <= YOUNG;
        (self.elsewhere || self.whose != Whose::Known) && (self.read.elapsed() + EVERY / 2 >= again || young)
    }
}

/// Parent and start time (in clock ticks after boot) of /proc/PID/stat, and all of it.
fn stat(pid: i32) -> Option<(i32, u64, Vec<u8>)> {
    let s = small(&format!("/proc/{}/stat", pid))?;
    Some((stat_field(&s, 4)? as i32, stat_field(&s, 22)?, s))
}

/// Seconds since boot.
fn uptime() -> Option<f64> {
    std::str::from_utf8(&small("/proc/uptime")?).ok()?.split(' ').next()?.parse().ok()
}

fn since(start: u64, up: f64) -> f64 {
    up - start as f64 / unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as f64
}

/// Seconds that a process has lived.
pub(crate) fn age(pid: i32) -> Option<f64> {
    Some(since(stat(pid)?.1, uptime()?))
}

fn threads(pid: i32) -> Vec<i32> {
    std::fs::read_dir(format!("/proc/{}/task", pid)).into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect()
}

fn ignored(pid: i32) -> u64 {
    small(&format!("/proc/{}/status", pid)).map(|s| String::from_utf8_lossy(&s).into_owned())
        .and_then(|s| u64::from_str_radix(s.lines().find_map(|l| l.strip_prefix("SigIgn:"))?.trim(), 16).ok()).unwrap_or(0)
}

/// The control group that systemd put the process in: "/user.slice/user-0.slice/session-3.scope".
fn group(pid: i32) -> String {
    let s = std::fs::read_to_string(format!("/proc/{}/cgroup", pid)).unwrap_or_default();
    s.lines().find_map(|l| l.strip_prefix("0::").or_else(|| l.split_once(":name=systemd:").map(|x| x.1))).unwrap_or("").to_string()
}

/// The major number of a device, and an inode there
type Place = (u32, u64);
type Locks = HashMap<i32, HashSet<Place>>;

/// Locks on whole files for writing: process -> files.
fn locks(t: impl Iterator<Item = impl AsRef<str>>) -> Locks {
    let mut out = Locks::new();
    for l in t {
        let f: Vec<&str> = l.as_ref().split_ascii_whitespace().filter(|w| *w != "->").collect();
        if f.len() < 8 || !matches!(f[1], "FLOCK" | "POSIX") || f[3] != "WRITE" || f[6] != "0" || f[7] != "EOF" {
            continue;
        }
        let mut n = f[5].split(':');
        if let (Ok(pid), Some(Ok(major)), Some(Ok(ino))) = (f[4].parse(), n.next().map(|a| u32::from_str_radix(a, 16)), n.nth(1).map(|i| i.parse())) {
            out.entry(pid).or_default().insert((major, ino));
        }
    }
    out
}

/// The name of the first of these files that a process has open.
fn open_file(pid: i32, files: &HashSet<Place>) -> Option<Vec<u8>> {
    std::fs::read_dir(format!("/proc/{}/fd", pid)).ok()?.flatten().take(4096)
        .find(|e| std::fs::metadata(e.path()).map_or(false, |m| files.contains(&(libc::major(m.dev()), m.ino())) && m.is_file()))
        .and_then(|e| Some(std::fs::read_link(e.path()).ok()?.as_os_str().as_encoded_bytes().to_vec()))
}

/// Code that a process can run: (anonymous memory or a memfd, files). A process can have 65530 parts of memory.
fn code(maps: impl Iterator<Item = impl AsRef<str>>) -> (bool, Vec<String>) {
    let mut none = false;
    let mut files = Vec::new();
    let mut seen = HashSet::new();
    for l in maps {
        let mut f = l.as_ref().splitn(6, ' ');
        let (_, mode, _, _, _, name) = (f.next(), f.next().unwrap_or(""), f.next(), f.next(), f.next(), f.next().unwrap_or("").trim_start());
        if mode.as_bytes().get(2) != Some(&b'x') {
            continue;
        }
        if name.is_empty() || name.starts_with("/memfd:") || name == "[heap]" || name == "[stack]" || name.starts_with("[anon:") || name.starts_with("/dev/zero") {
            none = true;
        } else if name.starts_with('/') && files.last().map_or(true, |x| x != name) && files.len() < MAX_FILES && seen.insert(number(name)) {
            files.push(name.to_string());
        }
    }
    (none, files)
}

pub(crate) struct Processes {
    packages: Packages,
    installed: Installed,
    ignore: Vec<String>,
    news: Changed,
    /// the kernel tells what is new
    tells: bool,
    /// News::started, of this look
    started: HashMap<i32, (File, Line)>,
    /// the last look at every process
    all: Option<Instant>,
    /// of this look, when they were needed
    locks: Option<Locks>,
    /// of this look: the control group of a service -> when the first program of a package began that init has there
    services: HashMap<String, Option<u64>>,
    own: Own,
    /// the processes whose threads `own` has
    own_pids: Vec<i32>,
    seen: HashMap<i32, Seen>,
    /// threads of the kernel: pid -> start time
    kernel: HashMap<i32, u64>,
    told: Told,
}

impl Processes {
    pub(crate) fn new(ignore: Vec<String>, news: Changed, tells: bool, own: Own) -> Processes {
        Processes { packages: Packages::new(), installed: Installed::new(), ignore, news, tells, started: HashMap::new(), all: None, locks: None, services: HashMap::new(), own, own_pids: Vec::new(), seen: HashMap::new(), kernel: HashMap::new(),
                    told: Told::default() }
    }

    pub(crate) fn run(mut self) {
        while stop_signal() == 0 {
            let t = Instant::now();
            self.look().iter().for_each(|r| report(r));
            // a stop signal ends the main thread, and with it this one
            std::thread::sleep(EVERY.saturating_sub(t.elapsed()));
        }
    }

    pub(crate) fn look(&mut self) -> Vec<String> {
        self.installed.refresh(&mut self.packages);
        let up = uptime().unwrap_or(0.0);
        let News { changed: mut pids, started, lost, .. } = std::mem::take(&mut *self.news.lock().unwrap());
        self.started = started;
        let (news, sure) = (pids.clone(), self.tells && !lost);
        let all = lost || !self.tells || self.all.map_or(true, |t| t.elapsed() >= ALL);
        // most new processes are gone: one listing of /proc instead of a look for each
        if all || pids.len() > 64 {
            let now: HashSet<i32> = std::fs::read_dir("/proc").map(|d| d.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect()).unwrap_or_default();
            pids.retain(|p| now.contains(p));
            if all {
                self.all = Some(Instant::now());
                self.seen.retain(|p, _| now.contains(p));
                self.kernel.retain(|p, _| now.contains(p));
                pids = now;
            }
        }
        pids.extend(self.seen.iter().filter(|s| s.1.due(up)).map(|s| *s.0));
        let me = std::process::id() as i32;
        let mut out = Vec::new();
        for pid in pids {
            if pid != me && pid != 1 {
                out.extend(self.process(pid, up, news.contains(&pid), sure));
            }
        }
        self.locks = None;
        self.services.clear();
        self.started = HashMap::new();
        let mut own: Vec<i32> = self.seen.iter().filter(|s| s.1.own).map(|s| *s.0).chain([me]).collect();
        own.sort_unstable();
        if all || own != self.own_pids {
            let mut t: Vec<i32> = own.iter().flat_map(|p| threads(*p)).collect();
            t.sort_unstable();
            t.truncate(64);
            *self.own.lock().unwrap() = t;
            self.own_pids = own;
        }
        out
    }

    /// `news`: it is new or has started a program since the last look. `sure`: that would have been told.
    fn process(&mut self, pid: i32, up: f64, news: bool, sure: bool) -> Option<String> {
        let Some((ppid, start, stat)) = stat(pid) else {
            self.seen.remove(&pid);
            self.kernel.remove(&pid);
            return None;
        };
        let file = id_of(&format!("/proc/{}/exe", pid));
        // a thread of the kernel, as long as it has no program: a helper that the kernel starts is one until its execve
        if file.is_none() && self.kernel.get(&pid) == Some(&start) {
            return None;
        }
        // the news of this start comes when it is done
        if starts_now(&stat) && file.is_some() {
            return None;
        }
        let from = stat_field(&stat, 48).unwrap_or(0);
        // of the program that it runs now, for it may have started another one that was not told yet
        let first = self.started.remove(&pid).filter(|l| l.0 == file).map(|l| l.1);
        // the same file started again can be another script: only a process that nothing was told of is the one that was looked at. (It can move
        // its arguments itself, prctl(2) PR_SET_MM: another place alone says nothing, unless some news was lost.)
        let same = |s: &Seen| s.start == start && s.file == file && !news && first.is_none() && (sure || s.from == from);
        let known = self.seen.get(&pid).map_or(false, same);
        // nothing but these two reads for it
        if let Some(s) = self.seen.get_mut(&pid).filter(|_| known) {
            if !s.due(up) {
                return None;
            }
            // a container's own, until it comes to the directories of the host (setns(2))
            if s.elsewhere && !here(pid) {
                s.read = Instant::now();
                return None;
            }
        }
        let Some(mut p) = read_process(pid) else {
            if file.is_none() && ppid <= 2 {
                self.kernel.insert(pid, start);
            }
            return None;
        };
        if !known || self.seen.get(&pid).map_or(true, |s| s.file != p.file || s.elsewhere) {
            // the command line it was started with; of one that comes back from another root directory, what it was before
            let before = self.seen.get(&pid).filter(|s| known && s.file == p.file).map(|s| s.first.clone());
            let first = first.or(before).or_else(|| p.line.clone()).unwrap_or_default();
            let elsewhere = !here(pid);
            // whose it is says the script that was started, not the one that it shows; its name is the one that it shows
            p.first = Some(first.clone());
            let w = if elsewhere { Whose::Known } else { whose(&p, &mut self.packages, &[OWN], &self.ignore) };
            p.first = None;
            let own = w == Whose::Known && std::str::from_utf8(&p.exe).map_or(false, |e| listed(e, &[OWN], &[]));
            self.seen.insert(pid, Seen { start, file: p.file, from, whose: w, elsewhere, own, read: Instant::now(), maps: None, first, told: HashSet::new() });
        }
        let old = since(start, up);
        let s = self.seen.get_mut(&pid)?;
        s.read = Instant::now();
        let (w, was, orphan) = (s.whose, s.first.clone(), s.told.contains("orphan"));
        if w == Whose::Known {
            return None;
        }
        let maps = old >= 3.0 && s.maps.map_or(true, |t| t.elapsed() >= MAPS);
        let foreign = w == Whose::Foreign;
        let mut signs = Vec::new();
        let mut more = String::new();
        signs.extend(self.name(&p, foreign));
        if foreign {
            if !orphan && self.orphan(pid, ppid, start, &p) {
                signs.push("orphan");
            }
            let i = ignored(pid);
            if p.auid != "unset" {
                signs.extend([(SIGHUP, "ignores_hangup"), (SIGTERM, "ignores_stop")].iter().filter(|s| i & s.0 != 0).map(|s| s.1));
            }
            if p.line.as_ref().map_or(false, |l| !was.is_empty() && !l.is_empty() && !l.looks_like(&was)) {
                signs.push("arguments_changed");
                more += &format!(" was={}", text(&was.text()));
            }
            let all = self.locks.get_or_insert_with(|| locks(lines("/proc/locks").take(MAX_LOCKS)));
            if let Some(f) = all.get(&pid).and_then(|l| open_file(pid, l)) {
                signs.push("single_instance");
                more += &format!(" lock={}", text(&f));
            }
        }
        if maps {
            if let Some(s) = self.seen.get_mut(&pid) {
                s.maps = Some(Instant::now());
            }
            let (none, files) = code(lines(format!("/proc/{}/maps", pid)));
            let exe = String::from_utf8_lossy(&p.exe).into_owned();
            let name = program(&exe, &p.called()).to_string();
            let jit = files.iter().any(|f| JIT.iter().any(|j| base(f).starts_with(j))) || TRANSLATORS.contains(&stem(&name)) && self.packages.has(&exe) == Some(true);
            // the program of a memfd itself: DET-087
            if none && !jit && !exe.starts_with("/memfd:") {
                signs.push("memory_code");
            }
            if !foreign && !INTERPRETERS.contains(&name.as_str()) {
                let own = &mut self.packages;
                if let Some(f) = files.iter().find(|f| **f != exe && own.has(f.trim_end_matches(" (deleted)")) == Some(false)) {
                    signs.push("foreign_library");
                    more += &format!(" library={}", text(f.trim_end_matches(" (deleted)").as_bytes()));
                }
            }
        }
        let seen = self.seen.get_mut(&pid)?;
        signs.retain(|s| seen.told.insert(s));
        // the same of another process of this program, today
        let told = &mut self.told;
        signs.retain(|s| told.first(format!("{} {}", s, p.same())));
        (!signs.is_empty()).then(|| by(&format!("PROCESS signs={}{}", signs.join(","), more), w, &p))
    }

    /// The name that `ps` shows, first word or short form, belongs to something else.
    fn name(&self, p: &Proc, foreign: bool) -> Option<&'static str> {
        let exe = String::from_utf8_lossy(&p.exe).trim_end_matches(" (deleted)").to_string();
        let first = p.called();
        let comm = String::from_utf8_lossy(&p.comm).into_owned();
        // "[" is a program as well (test)
        if (kernel_thread(first.split(' ').next().unwrap_or("")) || kernel_thread(&comm)) && !kernel_thread(base(&exe)) {
            return Some("kernel_thread");
        }
        let shown = base(first.trim_start_matches('-'));
        let file = p.ran(&exe).kind == "file";
        let is = |n: &str| self.installed.named(n).map_or(false, |f| f.to_str() != Some(&exe)) && n != base(&exe) && stem(n) != stem(base(&exe));
        (is(shown) && file || foreign && file && is(&comm) && !base(&exe).starts_with(&comm)).then_some("other_program")
    }

    fn orphan(&mut self, pid: i32, ppid: i32, start: u64, p: &Proc) -> bool {
        let manager = ppid == 1 || std::fs::read_link(format!("/proc/{}/exe", ppid)).map_or(false, |e| e.as_os_str() == "/usr/lib/systemd/systemd");
        if !manager {
            return false;
        }
        let g = group(pid);
        if p.auid != "unset" {
            return !g.contains(".service"); // "session-3.scope", or no systemd here
        }
        // in the service of an installed program that is older than this one
        if !g.ends_with(".service") {
            return false;
        }
        let packages = &mut self.packages;
        self.services.entry(g).or_insert_with_key(|g| {
            let mut all: Vec<(u64, i32)> = lines(format!("/sys/fs/cgroup{}/cgroup.procs", g)).filter_map(|l| l.parse().ok())
                .filter_map(|q| stat(q).filter(|s| s.0 == 1).map(|s| (s.1, q))).collect();
            all.sort_unstable();
            all.into_iter().find(|q| read_process(q.1).map_or(false, |x| whose(&x, packages, &[OWN], &[]) != Whose::Foreign)).map(|q| q.0)
        }).map_or(false, |t| t < start)
    }
}

/// A long sleep: the program of no package that sleeps, or that has started an installed one to sleep for it (`sleep 600`), if it began
/// not long ago. A service that wakes up from time to time does so all its life.
pub(crate) fn delay(p: &Proc, parent: Option<&Proc>, packages: &mut Packages, ignore: &[String]) -> Option<Proc> {
    const YOUNG: f64 = 60.0;
    [Some(p), parent].into_iter().flatten()
        .find(|q| q.live && here(q.pid) && whose(q, packages, &[OWN], ignore) == Whose::Foreign && age(q.pid).map_or(false, |a| a < YOUNG)).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables() {
        let t = "1: POSIX  ADVISORY  WRITE 703 00:1c:1069 0 EOF\n2: FLOCK  ADVISORY  WRITE 2565 fc:00:552662 0 EOF\n3: POSIX  ADVISORY  READ 9 fc:00:1 0 EOF\n4: POSIX  ADVISORY  WRITE 9 fc:00:1 1073741824 1073741825\n2: -> FLOCK  ADVISORY  WRITE 7 fc:00:552662 0 EOF\n5: FLOCK  ADVISORY  WRITE -1 fc:00:5 0 EOF\n";
        assert_eq!(locks(t.lines()), [(703, 0, 1069), (2565, 0xfc, 552662), (7, 0xfc, 552662), (-1, 0xfc, 5)].map(|l| (l.0, HashSet::from([(l.1, l.2)]))).into());
        let m = "00400000-00401000 r-xp 00000000 fc:00 12  /tmp/a b\n7f00-7f01 rw-p 00000000 00:00 0 \n7f01-7f02 r-xp 00000000 fc:00 13                         /usr/lib/x.so\nff-ff r-xp 00000000 00:00 0                  [vdso]\n";
        assert_eq!(code(m.lines()), (false, vec!["/tmp/a b".to_string(), "/usr/lib/x.so".to_string()]));
        assert!(code("7f00-7f01 r-xp 00000000 00:00 0 \n".lines()).0 && code("7f00-7f01 rwxp 00000000 00:01 5   /memfd:x (deleted)\n".lines()).0);
    }

    #[test]
    fn a_locked_file() {
        let path = std::env::temp_dir().join(format!("amod-lock-{}", std::process::id()));
        let f = std::fs::File::create(&path).unwrap();
        assert_eq!(unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&f), libc::LOCK_EX) }, 0);
        let me = std::process::id() as i32;
        let found = locks(lines("/proc/locks")).get(&me).and_then(|l| open_file(me, l));
        drop(f);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(found, Some(path.into_os_string().into_encoded_bytes()));
    }

    #[test]
    fn a_program_of_our_own() {
        let me = std::process::id() as i32;
        assert!(age(me).unwrap() >= 0.0 && stat(me).unwrap().1 > 0);
        let mut w = Processes::new(vec![], Default::default(), false, Default::default());
        w.installed.refresh(&mut w.packages);
        // a shell called like a thread of the kernel, and like another program
        use std::os::unix::process::CommandExt;
        let look = |a0: &str| {
            let mut c = std::process::Command::new("/usr/bin/bash").arg0(a0).args(["-c", "read x"]).stdin(std::process::Stdio::piped()).spawn().unwrap();
            std::thread::sleep(Duration::from_millis(100));
            let p = read_process(c.id() as i32).unwrap();
            let r = w.name(&p, false);
            let _ = c.kill();
            let _ = c.wait();
            r
        };
        assert_eq!((look("[kworker/0:1]"), look("sort"), look("-bash"), look("bash")), (Some("kernel_thread"), Some("other_program"), None, None));
    }

    #[test]
    fn the_same_interpreter_with_another_script() {
        use std::io::{BufRead, Write};
        let Ok(python) = std::fs::canonicalize("/usr/bin/python3") else { return };
        let news: Changed = Default::default();
        let mut w = Processes::new(vec![], news.clone(), true, Default::default());
        w.installed.refresh(&mut w.packages);
        // a script of a package that runs what it reads: it starts the same interpreter with a script of no package, in the same process
        let console = std::process::Command::new(&python).args(["-c", "import code; print(code.__file__)"]).output().unwrap().stdout;
        let console = String::from_utf8(console).unwrap().trim().to_string();
        if w.packages.has(&console) != Some(true) {
            return;
        }
        let dir = std::env::temp_dir().join(format!("amod-again-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("other.py");
        std::fs::write(&script, "import sys\nprint('second', flush=True)\nsys.stdin.read()\n").unwrap();
        let mut c = std::process::Command::new(&python).args(["-u", &console]).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).spawn().unwrap();
        let pid = c.id() as i32;
        let (mut to, mut from) = (c.stdin.take().unwrap(), std::io::BufReader::new(c.stdout.take().unwrap()));
        let mut said = |what: &str| {
            let mut l = String::new();
            while !l.contains(what) {
                l.clear();
                assert!(from.read_line(&mut l).unwrap() > 0);
            }
        };
        writeln!(to, "print('first')").unwrap();
        said("first");
        let mut look = || {
            news.lock().unwrap().changed(pid);
            w.look();
            (w.seen[&pid].whose, w.seen[&pid].file, w.seen[&pid].start)
        };
        let first = look();
        writeln!(to, "import os; os.execv({:?}, ['python3', {:?}])", python, script).unwrap();
        said("second");
        let second = look();
        c.kill().unwrap();
        c.wait().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!((first.0, second), (Whose::Packaged, (Whose::Foreign, first.1, first.2)));
    }

    #[test]
    fn only_what_changed() {
        let news: Changed = Default::default();
        let mut w = Processes::new(vec![], news.clone(), true, Default::default());
        w.look();
        let (n, first) = (w.seen.len(), w.all);
        let sleep = || std::process::Command::new("/usr/bin/sleep").arg("60").spawn().unwrap();
        let mut c = [sleep(), sleep()];
        std::thread::sleep(Duration::from_millis(100));
        let pid = |c: &std::process::Child| c.id() as i32;
        // one that was not told is not looked at before the next minute
        news.lock().unwrap().changed(pid(&c[0]));
        w.look();
        assert!(n > 0 && w.all == first && w.seen.contains_key(&pid(&c[0])) && !w.seen.contains_key(&pid(&c[1])));
        // unless something was lost
        news.lock().unwrap().lost();
        w.look();
        assert!(w.all != first && w.seen.contains_key(&pid(&c[1])));
        // the third look after the last one is a little less than 15 s later
        let s = w.seen.get_mut(&pid(&c[1])).unwrap();
        s.whose = Whose::Foreign;
        assert_eq!([10_050, 14_990].map(|ms| { s.read = Instant::now() - Duration::from_millis(ms); s.due(1e9) }), [false, true]);
        c.iter_mut().for_each(|c| { c.kill().unwrap(); c.wait().unwrap(); });
        // it was due (young), and is gone
        w.look();
        assert!(!w.seen.contains_key(&pid(&c[0])));
        // too many to remember
        (0..=MAX as i32 + 1).for_each(|p| news.lock().unwrap().changed(p));
        let n = news.lock().unwrap();
        assert!(n.lost && n.changed.len() <= 1);
    }

    #[test]
    fn how_they_were_started() {
        let me = std::process::id() as i32;
        let line = |n: usize| Line::told(&[b"/tmp/x\0", &vec![b'a'; n][..]].concat(), false);
        // a flood of starts between two looks: one that lives stays known, and there is a limit
        for long in [20, 1000] {
            let mut n = News::default();
            n.changed(me);
            n.started(me, None, line(7));
            for p in 0..20_000 {
                n.changed(5_000_000 + p);
                n.started(5_000_000 + p, None, line(long));
                assert!(n.started.len() <= MAX && n.bytes <= MAX_BYTES && n.started.contains_key(&(5_000_000 + p)));
            }
            assert!(n.started.get(&me).map_or(false, |l| l.1 == line(7)), "{}", long);
            assert_eq!(n.bytes, n.started.values().map(|l| l.1.weight()).sum::<usize>());
        }
        // one process that starts a program again and again
        let mut n = News::default();
        n.started(me, None, line(7));
        (0..20_000).for_each(|_| { n.changed(5_000_000); n.started(5_000_000, None, line(1000)); });
        assert!(n.started.len() == 2 && n.bytes < 5000, "{} {}", n.started.len(), n.bytes);
    }

    /// `#!/bin/sh` and then `exec sleep 60`: the start of the script was told, that of the program not yet.
    #[test]
    fn the_line_of_the_program_before() {
        let news: Changed = Default::default();
        let mut w = Processes::new(vec![], news.clone(), true, Default::default());
        w.installed.refresh(&mut w.packages);
        let mut c = std::process::Command::new("/usr/bin/sleep").arg("60").spawn().unwrap();
        let pid = c.id() as i32;
        while id_of(&format!("/proc/{}/exe", pid)) == id_of("/proc/self/exe") {
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut first = |file: &str| {
            let mut n = news.lock().unwrap();
            n.changed(pid);
            n.started(pid, id_of(file), Line::told(b"/bin/sh\0/tmp/x.sh\0", false));
            drop(n);
            w.look();
            w.seen[&pid].first.first().into_owned()
        };
        let r = [first("/bin/sh"), first(&format!("/proc/{}/exe", pid))];
        c.kill().unwrap();
        c.wait().unwrap();
        assert_eq!(r, ["/usr/bin/sleep", "/bin/sh"]);
    }
}
