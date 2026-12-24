//! Opens of /proc/PID/mem of processes that hold credentials (DET-114): sshd, SSH and GPG agents, keyrings, password
//! managers. No audit rule can select such a read: `dir=/proc -p r` matches every ps and top, and a rule cannot test the
//! file's name.
//!
//! inotify(7) reports each open of a watched file. An entry of /proc is made anew when it is looked up again, so a
//! descriptor of the file (O_PATH: no permission check of the target, nothing is read) keeps it, and its watch, in
//! place while the process lives (lab). inotify does not say who opened the file: the processes' descriptors are
//! searched at once, and a reader that is already gone is reported as pid=unknown (its exec event has the command line).
//! A program can open such a file again and again: the searches take a twentieth of the time at most, so the second reader
//! within a moment may be unknown too. A failed open is not reported, nor one through another
//! instance of procfs (a container's own /proc, or that of a systemd service with a mount namespace of its own).
//!
//! Sources: T1003.007 https://attack.mitre.org/techniques/T1003/007/, proc_pid_mem(5)
//! https://man7.org/linux/man-pages/man5/proc_pid_mem.5.html, inotify(7) https://man7.org/linux/man-pages/man7/inotify.7.html,
//! open(2) O_PATH https://man7.org/linux/man-pages/man2/open.2.html.

use std::collections::HashMap;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use crate::hostwatch::{listed, report, who};

/// Program names (hostwatch::program: without a version).
const TARGETS: &[&str] = &["sshd", "sshd-session", "sshd-auth", "ssh-agent", "gpg-agent", "gnome-keyring-daemon", "kwalletd", "keepassxc",
                           "1password", "bitwarden", "bw", "vault", "sssd", "sssd_be", "sssd_nss", "sssd_pam", "krb5kdc", "login"];
const MAX_WATCHES: usize = 512;
/// The same target and reader are reported again after this long
const QUIET: Duration = Duration::from_secs(10);
/// A search takes no longer, whatever number of descriptors a process has
const SEARCH: Duration = Duration::from_millis(100);
/// The next one begins after so many times what the last one took
const REST: u32 = 20;

struct Watch {
    wd: i32,
    program: String,
    /// keeps the /proc entry, so that the watch stays on the file others open
    hold: File,
}

pub(crate) struct MemOpen {
    fd: Option<OwnedFd>,
    watches: HashMap<i32, Watch>,
    last: HashMap<(i32, i32), Instant>,
    next: Option<Instant>,
}

/// An open of the memory of this process and program, and who has it open.
type Opened = (i32, String, Option<i32>);

/// Which of these processes' memory files are open: process -> reader.
fn readers(targets: &[i32], me: i32) -> HashMap<i32, i32> {
    let start = Instant::now();
    let want: HashMap<PathBuf, i32> = targets.iter().flat_map(|t| [(format!("/proc/{}/mem", t).into(), *t), (format!("/proc/{}/task/{}/mem", t, t).into(), *t)]).collect();
    let mut out = HashMap::new();
    let mut pids: Vec<i32> = listed().into_iter().filter(|p| *p != me).collect();
    pids.sort_unstable_by(|a, b| b.cmp(a)); // a program just started has a high pid
    for p in pids {
        for e in std::fs::read_dir(format!("/proc/{}/fd", p)).into_iter().flatten().flatten() {
            if out.len() == targets.len() || start.elapsed() > SEARCH {
                return out;
            }
            if let Some(t) = std::fs::read_link(e.path()).ok().and_then(|l| want.get(&l)) {
                out.entry(*t).or_insert(p);
            }
        }
    }
    out
}

impl MemOpen {
    pub(crate) fn new() -> MemOpen {
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            eprintln!("auditd-modular-procwatch: inotify: {}", std::io::Error::last_os_error());
        }
        MemOpen { fd: if fd < 0 { None } else { Some(unsafe { OwnedFd::from_raw_fd(fd) }) }, watches: HashMap::new(), last: HashMap::new(), next: None }
    }

    /// The next open of this file is told, and no other one until this is asked again (IN_ONESHOT): a program that opens such files all the
    /// time does not fill the queue, where the open of another file would be lost.
    fn arm(&self, hold: &File) -> Option<i32> {
        let path = std::ffi::CString::new(format!("/proc/self/fd/{}", hold.as_raw_fd())).ok()?;
        let wd = unsafe { libc::inotify_add_watch(self.fd.as_ref()?.as_raw_fd(), path.as_ptr(), libc::IN_OPEN | libc::IN_ONESHOT) };
        (wd >= 0).then_some(wd)
    }

    fn add(&mut self, pid: i32, program: &str) -> Option<()> {
        // the /proc that everyone else uses: a systemd service may have a procfs mount of its own, with other inodes (lab)
        let path = format!("{}/{}/mem", if std::path::Path::new("/proc/1/root/proc/1").exists() { "/proc/1/root/proc" } else { "/proc" }, pid);
        let hold = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_CLOEXEC).open(path).ok()?;
        let wd = self.arm(&hold)?;
        self.watches.insert(pid, Watch { wd, program: program.to_string(), hold });
        Some(())
    }

    /// Watches the credential processes that run now, forgets those that ended.
    pub(crate) fn update(&mut self, names: &HashMap<i32, String>) {
        let Some(fd) = self.fd.as_ref().map(|f| f.as_raw_fd()) else { return };
        self.watches.retain(|pid, w| {
            let keep = names.get(pid) == Some(&w.program);
            if !keep {
                unsafe { libc::inotify_rm_watch(fd, w.wd) };
            }
            keep
        });
        self.last.retain(|_, t| t.elapsed() < QUIET);
        for (pid, n) in names {
            if TARGETS.contains(&n.as_str()) && !self.watches.contains_key(pid) && self.watches.len() < MAX_WATCHES {
                let _ = self.add(*pid, n);
            }
        }
    }

    /// Waits up to `t` for opens and reports them.
    pub(crate) fn wait(&mut self, t: Duration) {
        for (pid, program, r) in self.news(t) {
            let (uid, w) = r.map_or((-1, "comm=\"\" cmdline=\"\"".into()), who);
            report(&format!("MEMORY_OPEN target_pid={} target={} pid={} uid={} {}", pid, program,
                            r.map_or("unknown".into(), |p| p.to_string()), uid, w));
        }
    }

    fn news(&mut self, t: Duration) -> Vec<Opened> {
        // what is opened during the rest waits in inotify's queue, each file once
        let rest = self.next.map_or(Duration::ZERO, |n| n.saturating_duration_since(Instant::now())).min(t);
        std::thread::sleep(rest);
        let Some(fd) = self.fd.as_ref().map(|f| f.as_raw_fd()) else {
            std::thread::sleep(t - rest);
            return Vec::new();
        };
        let wds = opened(fd, t - rest);
        // the queue was full (a host may have set it to hold little): any of them may have been opened. Then those are told that somebody has open
        let full = wds.contains(&-1);
        let told: Vec<(i32, String, bool)> = self.watches.iter().map(|(p, w)| (*p, w.program.clone(), wds.contains(&w.wd))).filter(|t| full || t.2).collect();
        if told.is_empty() {
            return Vec::new();
        }
        // before the search: what is opened from now on is told the next time. A file that cannot be watched again is one that update() takes anew
        for (p, ..) in &told {
            match self.arm(&self.watches[p].hold) {
                Some(wd) => self.watches.get_mut(p).unwrap().wd = wd,
                None => drop(self.watches.remove(p)),
            }
        }
        let start = Instant::now();
        let by = readers(&told.iter().map(|t| t.0).collect::<Vec<_>>(), std::process::id() as i32);
        self.next = Some(Instant::now() + start.elapsed() * REST);
        let quiet = |last: &mut HashMap<_, _>, k| last.contains_key(&k) || last.insert(k, start).is_some();
        told.into_iter().filter(|(p, _, sure)| *sure || by.contains_key(p)).filter_map(|(p, program, _)| {
            let r = by.get(&p).copied();
            (!quiet(&mut self.last, (p, r.unwrap_or(0)))).then_some((p, program, r))
        }).collect()
    }
}

/// The watch descriptors of the files opened within `t`, each once; -1: the queue was full, and some are not told.
fn opened(fd: i32, t: Duration) -> Vec<i32> {
    let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    // rounded up: with the rest of a millisecond this would come back at once, again and again
    if unsafe { libc::poll(&mut p, 1, t.as_micros().div_ceil(1000) as i32) } <= 0 {
        return Vec::new();
    }
    let mut buf = [0u8; 4096];
    let mut out = Vec::new();
    // all that waits: two events of each file, its open and the end of its watch
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n <= 0 {
            break;
        }
        let mut at = 0usize;
        // struct inotify_event: wd, mask, cookie, len, name[len]
        while at + 16 <= n as usize {
            let u = |o: usize| u32::from_ne_bytes([buf[at + o], buf[at + o + 1], buf[at + o + 2], buf[at + o + 3]]);
            if u(4) & (libc::IN_OPEN | libc::IN_Q_OVERFLOW) != 0 && !out.contains(&(u(0) as i32)) {
                out.push(u(0) as i32);
            }
            at += 16 + u(12) as usize;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_open_of_a_memory_file_is_seen() {
        let mut m = MemOpen::new();
        let me = std::process::id() as i32;
        m.add(me, "x").unwrap();
        let fd = m.fd.as_ref().unwrap().as_raw_fd();
        assert!(opened(fd, Duration::from_millis(20)).is_empty()); // the watcher's own descriptor makes no event
        let f = File::open(format!("/proc/{}/mem", me)).unwrap();
        assert_eq!(opened(fd, Duration::from_millis(500)), [m.watches[&me].wd]);
        assert_eq!(readers(&[me, 1], 0), HashMap::from([(me, me)]));
        drop(f);
        m.update(&HashMap::new());
        assert!(m.watches.is_empty());
    }

    #[test]
    fn opens_of_two_files_in_turn_hide_no_other() {
        let mut m = MemOpen::new();
        let sleep = |stdin: std::process::Stdio| std::process::Command::new("sleep").arg("60").stdin(stdin).spawn().unwrap();
        let mut one = sleep(std::process::Stdio::null());
        let pid = one.id() as i32;
        m.add(pid, "x").unwrap();
        // other files of that process stand for the memory of other processes: these have the numbers -1, -2 and -3
        // (new files in /tmp do not do: the enricher of the host opens them to see whether they are programs)
        let file = |n: i32| format!("/proc/{}/{}", pid, ["limits", "auxv", "oom_score_adj", "pagemap", "oom_adj"][n as usize - 1]);
        let held = |n: i32| std::fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH).open(file(n)).unwrap();
        for n in 1..=3 {
            let hold = held(n);
            let wd = m.arm(&hold).unwrap();
            m.watches.insert(-n, Watch { wd, program: "x".to_string(), hold });
        }
        let _others = [held(4), held(5)];
        let open = |n: i32| drop(File::open(file(n)).unwrap());
        let told = |m: &mut MemOpen| {
            m.last.clear();
            m.next = None;
            let mut v: Vec<_> = m.news(Duration::ZERO).into_iter().map(|o| (o.0, o.2)).collect();
            v.sort_unstable();
            v
        };
        let most: i32 = std::fs::read_to_string("/proc/sys/fs/inotify/max_queued_events").unwrap().trim().parse().unwrap();
        if most <= 16384 {
            // more often than the queue has places, and then one that is closed at once
            (0..most + 10).for_each(|i| open(1 + i % 2));
            open(3);
            assert_eq!(told(&mut m), [(-3, None), (-2, None), (-1, None)]);
            assert!(told(&mut m).is_empty());
            open(2);
            assert_eq!(told(&mut m), [(-2, None)]);
            // where it gets full all the same (here by two other files), those are told that somebody has open, and all are watched as before
            let fd = m.fd.as_ref().unwrap().as_raw_fd();
            for n in [4, 5] {
                let c = std::ffi::CString::new(file(n)).unwrap();
                assert!(unsafe { libc::inotify_add_watch(fd, c.as_ptr(), libc::IN_OPEN) } > 0);
            }
            (0..most + 10).for_each(|i| open(4 + i % 2));
            let mut reader = sleep(File::open(format!("/proc/{}/mem", pid)).unwrap().into());
            assert_eq!(told(&mut m), [(pid, Some(reader.id() as i32))]);
            reader.kill().unwrap();
            reader.wait().unwrap();
            drop(File::open(format!("/proc/{}/mem", pid)).unwrap());
            open(1);
            assert_eq!(told(&mut m), [(-1, None), (pid, None)]);
        }
        one.kill().unwrap();
        one.wait().unwrap();
    }

    /// Processor time of this thread
    fn worked() -> Duration {
        let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) };
        Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
    }

    #[test]
    fn opens_again_and_again_do_not_keep_it_busy() {
        let mut m = MemOpen::new();
        // not this process: the other test has a watch on that
        let mut child = std::process::Command::new("sleep").arg("60").spawn().unwrap();
        let pid = child.id() as i32;
        m.add(pid, "x").unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let s = stop.clone();
        let other = std::thread::spawn(move || while !s.load(std::sync::atomic::Ordering::Relaxed) {
            drop(File::open(format!("/proc/{}/mem", pid)).unwrap());
            std::thread::sleep(Duration::from_micros(100));
        });
        let (begin, before) = (Instant::now(), worked());
        let mut told = Vec::new();
        while begin.elapsed() < Duration::from_secs(2) {
            told.extend(m.news(Duration::from_millis(500)));
        }
        let took = worked() - before;
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        other.join().unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        // this process is left out of the search: nobody else has the file open
        assert_eq!(told, [(pid, "x".to_string(), None)]);
        assert!(took < Duration::from_millis(200), "{:?}", took);
    }
}
