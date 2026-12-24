//! Opens of /proc/PID/mem of processes that hold credentials (DET-114): sshd, SSH and GPG agents, keyrings, password
//! managers. No audit rule can select such a read: `dir=/proc -p r` matches every ps and top, and a rule cannot test the
//! file's name.
//!
//! inotify(7) reports each open of a watched file. An entry of /proc is made anew when it is looked up again, so a
//! descriptor of the file (O_PATH: no permission check of the target, nothing is read) keeps it, and its watch, in
//! place while the process lives (lab). inotify does not say who opened the file: the processes' descriptors are
//! searched at once, and a reader that is already gone is reported as pid=unknown (its exec event has the command line).
//! A failed open is not reported, nor one through another
//! instance of procfs (a container's own /proc, or that of a systemd service with a mount namespace of its own).
//!
//! Sources: T1003.007 https://attack.mitre.org/techniques/T1003/007/, proc_pid_mem(5)
//! https://man7.org/linux/man-pages/man5/proc_pid_mem.5.html, inotify(7) https://man7.org/linux/man-pages/man7/inotify.7.html,
//! open(2) O_PATH https://man7.org/linux/man-pages/man2/open.2.html.

use std::collections::HashMap;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::time::{Duration, Instant};
use crate::hostwatch::{listed, report, who};

/// Program names (hostwatch::program: without a version).
const TARGETS: &[&str] = &["sshd", "sshd-session", "sshd-auth", "ssh-agent", "gpg-agent", "gnome-keyring-daemon", "kwalletd", "keepassxc",
                           "1password", "bitwarden", "bw", "vault", "sssd", "sssd_be", "sssd_nss", "sssd_pam", "krb5kdc", "login"];
const MAX_WATCHES: usize = 512;
/// The same target and reader are reported again after this long
const QUIET: Duration = Duration::from_secs(10);

struct Watch {
    wd: i32,
    program: String,
    /// keeps the /proc entry, so that the watch stays on the file others open
    _hold: File,
}

pub(crate) struct MemOpen {
    fd: Option<OwnedFd>,
    watches: HashMap<i32, Watch>,
    last: HashMap<(i32, i32), Instant>,
}

/// The process that has /proc/`target`/mem open.
fn reader(target: i32, me: i32) -> Option<i32> {
    let start = Instant::now();
    let want = format!("/proc/{}/mem", target);
    let task = format!("/proc/{}/task/{}/mem", target, target);
    let mut pids: Vec<i32> = listed().into_iter().filter(|p| *p != me).collect();
    pids.sort_unstable_by(|a, b| b.cmp(a)); // a program just started has a high pid
    pids.into_iter().take_while(|_| start.elapsed() < Duration::from_millis(100)).find(|p| {
        std::fs::read_dir(format!("/proc/{}/fd", p)).map_or(false, |d| d.flatten().any(|e| {
            std::fs::read_link(e.path()).map_or(false, |l| l.as_os_str() == want.as_str() || l.as_os_str() == task.as_str())
        }))
    })
}

impl MemOpen {
    pub(crate) fn new() -> MemOpen {
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            eprintln!("auditd-modular-procwatch: inotify: {}", std::io::Error::last_os_error());
        }
        MemOpen { fd: if fd < 0 { None } else { Some(unsafe { OwnedFd::from_raw_fd(fd) }) }, watches: HashMap::new(), last: HashMap::new() }
    }

    fn add(&mut self, pid: i32, program: &str) -> Option<()> {
        // the /proc that everyone else uses: a systemd service may have a procfs mount of its own, with other inodes (lab)
        let path = format!("{}/{}/mem", if std::path::Path::new("/proc/1/root/proc/1").exists() { "/proc/1/root/proc" } else { "/proc" }, pid);
        let hold = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_CLOEXEC).open(&path).ok()?;
        let c = std::ffi::CString::new(path).ok()?;
        let wd = unsafe { libc::inotify_add_watch(self.fd.as_ref()?.as_raw_fd(), c.as_ptr(), libc::IN_OPEN) };
        if wd < 0 {
            return None;
        }
        self.watches.insert(pid, Watch { wd, program: program.to_string(), _hold: hold });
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
        let Some(fd) = self.fd.as_ref().map(|f| f.as_raw_fd()) else {
            std::thread::sleep(t);
            return;
        };
        for wd in opened(fd, t) {
            let Some((pid, program)) = self.watches.iter().find(|w| w.1.wd == wd).map(|(p, w)| (*p, w.program.clone())) else { continue };
            let r = reader(pid, std::process::id() as i32);
            let k = (pid, r.unwrap_or(0));
            if self.last.contains_key(&k) {
                continue;
            }
            self.last.insert(k, Instant::now());
            let (uid, w) = r.map_or((-1, "comm=\"\" cmdline=\"\"".into()), who);
            report(&format!("MEMORY_OPEN target_pid={} target={} pid={} uid={} {}", pid, program,
                            r.map_or("unknown".into(), |p| p.to_string()), uid, w));
        }
    }
}

/// The watch descriptors of the files opened within `t`, each once.
fn opened(fd: i32, t: Duration) -> Vec<i32> {
    let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    // rounded up: with the rest of a millisecond this would come back at once, again and again
    if unsafe { libc::poll(&mut p, 1, t.as_micros().div_ceil(1000) as i32) } <= 0 {
        return Vec::new();
    }
    let mut buf = [0u8; 4096];
    let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
    let mut out = Vec::new();
    let mut at = 0usize;
    // struct inotify_event: wd, mask, cookie, len, name[len]
    while n > 0 && at + 16 <= n as usize {
        let u = |o: usize| u32::from_ne_bytes([buf[at + o], buf[at + o + 1], buf[at + o + 2], buf[at + o + 3]]);
        if u(4) & libc::IN_OPEN != 0 && !out.contains(&(u(0) as i32)) {
            out.push(u(0) as i32);
        }
        at += 16 + u(12) as usize;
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
        assert_eq!(reader(me, 0), Some(me));
        drop(f);
        m.update(&HashMap::new());
        assert!(m.watches.is_empty());
    }
}
