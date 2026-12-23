//! What running processes hide, looked for in /proc every five seconds.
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
use auditd_modular::process::{id_of, read_process, small, text, Proc};
use auditd_modular::program::{base, program, ran, stem, INTERPRETERS};
use auditd_modular::stop_signal;
use auditd_modular::whose::{listed, whose, Whose};
use crate::installed::Installed;
use crate::names::kernel_thread;
use crate::output::{by, report, Told};
use crate::programs::here;
use crate::OWN;

const EVERY: Duration = Duration::from_secs(5);
/// A process of a package is read again after this long: it can take another name at any time, but few do
const AGAIN: Duration = Duration::from_secs(60);
/// ... and one of no package after this long
const AGAIN_FOREIGN: Duration = Duration::from_secs(15);
/// ... and both at every look while they are this young, in seconds
const YOUNG: f64 = 20.0;
/// The memory map is read when a process is this old, and again after that
const MAPS: Duration = Duration::from_secs(300);
const SIGHUP: u64 = 1;
const SIGTERM: u64 = 1 << 14;
/// Installed programs that translate code while they run, and libraries that do it for others
const TRANSLATORS: &[&str] = &["java", "node", "chrome", "chromium", "firefox", "msedge", "electron", "code", "qemu", "gnome-shell", "gjs", "gjs-console", "dotnet", "mono", "luajit", "julia",
                               "php", "php-fpm", "erl", "beam", "postgres", "wine", "polkitd", "pwsh"];
const JIT: &[&str] = &["libffi", "libpcre", "libjavascriptcoregtk", "libmozjs", "libluajit", "libLLVM", "libjvm", "libgallium", "libv8", "liborc", "libnode", "libcoreclr", "libGL", "libruby", "libasmjit"];

/// The command lines of new processes as they were started: pid -> text
pub(crate) type Started = Arc<Mutex<HashMap<i32, Vec<u8>>>>;

/// The threads of Laurel and of this project's programs (kernel.rs, open_filter)
pub(crate) type Own = Arc<Mutex<Vec<i32>>>;

struct Seen {
    start: u64,
    file: Option<(u64, u64)>,
    whose: Whose,
    own: bool,
    read: Instant,
    maps: Option<Instant>,
    first: Vec<u8>,
    told: HashSet<&'static str>,
}

/// Parent and start time (in clock ticks after boot) of /proc/PID/stat.
fn stat(pid: i32) -> Option<(i32, u64)> {
    let s = small(&format!("/proc/{}/stat", pid))?;
    let at = s.iter().rposition(|b| *b == b')')?;
    let f: Vec<&str> = std::str::from_utf8(&s[at + 1..]).ok()?.split_ascii_whitespace().collect();
    Some((f.get(1)?.parse().ok()?, f.get(19)?.parse().ok()?))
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

/// Locks on whole files for writing: process -> (device, inode).
fn locks(t: &str) -> Vec<(i32, (u64, u64))> {
    t.lines().filter_map(|l| {
        let f: Vec<&str> = l.split_ascii_whitespace().filter(|w| *w != "->").collect();
        if f.len() < 8 || !matches!(f[1], "FLOCK" | "POSIX") || f[3] != "WRITE" || f[6] != "0" || f[7] != "EOF" {
            return None;
        }
        let mut n = f[5].split(':');
        let (a, b, i) = (n.next()?, n.next()?, n.next()?);
        Some((f[4].parse().ok()?, (libc::makedev(u32::from_str_radix(a, 16).ok()?, u32::from_str_radix(b, 16).ok()?), i.parse().ok()?)))
    }).collect()
}

/// The name of an open file of a process.
fn open_file(pid: i32, id: (u64, u64)) -> Option<Vec<u8>> {
    std::fs::read_dir(format!("/proc/{}/fd", pid)).ok()?.flatten().take(4096)
        .find(|e| std::fs::metadata(e.path()).map_or(false, |m| m.ino() == id.1 && m.is_file() && (m.dev() == id.0 || libc::major(m.dev()) == libc::major(id.0))))
        .and_then(|e| Some(std::fs::read_link(e.path()).ok()?.as_os_str().as_encoded_bytes().to_vec()))
}

/// Code that a process can run: (anonymous memory or a memfd, files).
fn code(maps: &str) -> (bool, Vec<String>) {
    let mut none = false;
    let mut files = Vec::new();
    for l in maps.lines() {
        let mut f = l.splitn(6, ' ');
        let (_, mode, _, _, _, name) = (f.next(), f.next().unwrap_or(""), f.next(), f.next(), f.next(), f.next().unwrap_or("").trim_start());
        if mode.as_bytes().get(2) != Some(&b'x') {
            continue;
        }
        if name.is_empty() || name.starts_with("/memfd:") || name == "[heap]" || name == "[stack]" || name.starts_with("[anon:") || name.starts_with("/dev/zero") {
            none = true;
        } else if name.starts_with('/') && files.last().map_or(true, |x| x != name) {
            files.push(name.to_string());
        }
    }
    (none, files)
}

pub(crate) struct Processes {
    packages: Packages,
    installed: Installed,
    ignore: Vec<String>,
    started: Started,
    own: Own,
    seen: HashMap<i32, Seen>,
    /// threads of the kernel: pid -> start time
    kernel: HashMap<i32, u64>,
    told: Told,
}

impl Processes {
    pub(crate) fn new(ignore: Vec<String>, started: Started, own: Own) -> Processes {
        Processes { packages: Packages::new(), installed: Installed::new(), ignore, started, own, seen: HashMap::new(), kernel: HashMap::new(), told: Told::default() }
    }

    pub(crate) fn run(mut self) {
        while stop_signal() == 0 {
            let t = Instant::now();
            self.look().iter().for_each(|r| report(r));
            while t.elapsed() < EVERY && stop_signal() == 0 {
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }

    pub(crate) fn look(&mut self) -> Vec<String> {
        self.installed.refresh(&mut self.packages);
        let pids: HashSet<i32> = std::fs::read_dir("/proc").map(|d| d.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect()).unwrap_or_default();
        self.seen.retain(|p, _| pids.contains(p));
        self.kernel.retain(|p, _| pids.contains(p));
        self.started.lock().unwrap().retain(|p, _| pids.contains(p));
        let locks = locks(&std::fs::read_to_string("/proc/locks").unwrap_or_default());
        let me = std::process::id() as i32;
        let up = uptime().unwrap_or(0.0);
        let mut out = Vec::new();
        for pid in pids {
            if pid != me && pid != 1 {
                out.extend(self.process(pid, up, &locks));
            }
        }
        let mut own: Vec<i32> = self.seen.iter().filter(|s| s.1.own).flat_map(|s| threads(*s.0)).chain(threads(me)).collect();
        own.sort_unstable();
        own.truncate(64);
        *self.own.lock().unwrap() = own;
        out
    }

    fn process(&mut self, pid: i32, up: f64, locks: &[(i32, (u64, u64))]) -> Option<String> {
        let (ppid, start) = stat(pid)?;
        let file = id_of(&format!("/proc/{}/exe", pid));
        // a thread of the kernel, as long as it has no program: a helper that the kernel starts is one until its execve
        if file.is_none() && self.kernel.get(&pid) == Some(&start) {
            return None;
        }
        // one that was looked at already and still runs the same file: nothing but these two reads
        if let Some(s) = self.seen.get(&pid).filter(|s| s.start == start && s.file == file) {
            let again = if s.whose == Whose::Foreign { AGAIN_FOREIGN } else { AGAIN };
            if s.whose == Whose::Known || s.read.elapsed() < again && since(start, up) > YOUNG {
                return None;
            }
        }
        let Some(p) = read_process(pid) else {
            if file.is_none() && ppid <= 2 {
                self.kernel.insert(pid, start);
            }
            return None;
        };
        if self.seen.get(&pid).map_or(true, |s| s.start != start || s.file != p.file) {
            if !here(pid) {
                return None;
            }
            let w = whose(&p, &mut self.packages, &[OWN], &self.ignore);
            let own = w == Whose::Known && std::str::from_utf8(&p.exe).map_or(false, |e| listed(e, &[OWN], &[]));
            let first = self.started.lock().unwrap().remove(&pid).unwrap_or_else(|| p.cmd.clone());
            self.seen.insert(pid, Seen { start, file: p.file, whose: w, own, read: Instant::now(), maps: None, first, told: HashSet::new() });
        }
        let old = since(start, up);
        let s = self.seen.get_mut(&pid)?;
        s.read = Instant::now();
        let (w, was) = (s.whose, s.first.clone());
        if w == Whose::Known {
            return None;
        }
        let maps = old >= 3.0 && s.maps.map_or(true, |t| t.elapsed() >= MAPS);
        let foreign = w == Whose::Foreign;
        let mut signs = Vec::new();
        let mut more = String::new();
        signs.extend(self.name(&p, foreign));
        if foreign {
            if self.orphan(pid, ppid, start, &p) {
                signs.push("orphan");
            }
            let i = ignored(pid);
            if p.auid != "unset" {
                signs.extend([(SIGHUP, "ignores_hangup"), (SIGTERM, "ignores_stop")].iter().filter(|s| i & s.0 != 0).map(|s| s.1));
            }
            if !was.is_empty() && !p.cmd.is_empty() && was != p.cmd {
                signs.push("arguments_changed");
                more += &format!(" was={}", text(&was));
            }
            if let Some(f) = locks.iter().filter(|l| l.0 == pid).find_map(|l| open_file(pid, l.1)) {
                signs.push("single_instance");
                more += &format!(" lock={}", text(&f));
            }
        }
        if maps {
            if let Some(s) = self.seen.get_mut(&pid) {
                s.maps = Some(Instant::now());
            }
            let (none, files) = code(&std::fs::read_to_string(format!("/proc/{}/maps", pid)).unwrap_or_default());
            let exe = String::from_utf8_lossy(&p.exe).into_owned();
            let name = program(&exe, p.argv.first().map_or("", |a| a)).to_string();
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
        signs.retain(|s| told.first(format!("{} {} {} {}", s, String::from_utf8_lossy(&p.exe), String::from_utf8_lossy(&p.cmd), p.uid)));
        (!signs.is_empty()).then(|| by(&format!("PROCESS signs={}{}", signs.join(","), more), w, &p))
    }

    /// The name that `ps` shows, first word or short form, belongs to something else.
    fn name(&self, p: &Proc, foreign: bool) -> Option<&'static str> {
        let exe = String::from_utf8_lossy(&p.exe).trim_end_matches(" (deleted)").to_string();
        let first = p.argv.first().map_or("", |a| a.as_str());
        let comm = String::from_utf8_lossy(&p.comm).into_owned();
        // "[" is a program as well (test)
        if (kernel_thread(first.split(' ').next().unwrap_or("")) || kernel_thread(&comm)) && !kernel_thread(base(&exe)) {
            return Some("kernel_thread");
        }
        let shown = base(first.trim_start_matches('-'));
        let file = ran(&exe, &p.argv, p.cwd.as_deref(), "").kind == "file";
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
        let all = std::fs::read_to_string(format!("/sys/fs/cgroup{}/cgroup.procs", g)).unwrap_or_default();
        all.lines().filter_map(|l| l.parse::<i32>().ok()).filter(|q| *q != pid).any(|q| {
            stat(q).map_or(false, |(pp, t)| pp == 1 && t < start) && read_process(q).map_or(false, |x| whose(&x, &mut self.packages, &[OWN], &[]) != Whose::Foreign)
        })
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
        assert_eq!(locks(t).iter().map(|l| (l.0, l.1.1)).collect::<Vec<_>>(), [(703, 1069), (2565, 552662), (7, 552662), (-1, 5)]);
        let m = "00400000-00401000 r-xp 00000000 fc:00 12  /tmp/a b\n7f00-7f01 rw-p 00000000 00:00 0 \n7f01-7f02 r-xp 00000000 fc:00 13                         /usr/lib/x.so\nff-ff r-xp 00000000 00:00 0                  [vdso]\n";
        assert_eq!(code(m), (false, vec!["/tmp/a b".to_string(), "/usr/lib/x.so".to_string()]));
        assert!(code("7f00-7f01 r-xp 00000000 00:00 0 \n").0 && code("7f00-7f01 rwxp 00000000 00:01 5   /memfd:x (deleted)\n").0);
    }

    #[test]
    fn a_program_of_our_own() {
        let me = std::process::id() as i32;
        assert!(age(me).unwrap() >= 0.0 && stat(me).unwrap().1 > 0);
        let mut w = Processes::new(vec![], Default::default(), Default::default());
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
}
