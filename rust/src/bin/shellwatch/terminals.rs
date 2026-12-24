//! Programs with a terminal, as the kernel tells them when they start or get one: a copy of bash under any name can be among them. Without it
//! the program of every process has to be looked at each second.
//!
//! Sources: https://docs.kernel.org/trace/fprobetrace.html (probes on tracepoints, "BTF arguments"; Linux 6.5),
//! https://github.com/torvalds/linux/blob/master/drivers/tty/tty_jobctrl.c (__proc_set_tty: the process gets its controlling terminal; the
//! name is inferred from there).

use std::collections::HashMap;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant, SystemTime};
use auditd_modular::ring::{kind, thread, Field, Ring};
use auditd_modular::tracefs::Tracefs;
use crate::elf;

const GROUP: &str = "auditd_modular_shellwatch_tty";
const INSTANCE: &str = "auditd-modular-shellwatch-tty";
/// Looked at once in this time: a build in a terminal starts hundreds of programs in a second
const REST: Duration = Duration::from_secs(1);
/// Some hundreds of events; more of them in a second are noticed (all())
const BUFFER_KB: i64 = 64;

pub(crate) struct Terminals {
    t: Tracefs,
    pub(crate) ring: Ring,
    start: u16,
    pid: Field,
    read: Option<Instant>,
}

pub(crate) enum Who {
    Pids(Vec<i32>),
    /// some were lost
    All,
}

impl Terminals {
    pub(crate) fn open() -> io::Result<Terminals> {
        Terminals::named(GROUP, INSTANCE)
    }

    fn named(group: &'static str, instance: &'static str) -> io::Result<Terminals> {
        let t = Tracefs::open("dynamic_events", group, instance)?;
        t.buffer(BUFFER_KB);
        let r = (|| {
            t.define(&format!("t:{}/start sched_process_exec tty=p->signal->tty:x64 pid=p->tgid:s32\n", group))?;
            t.filter("start", "tty != 0")?;
            // it starts another program first, or is one that opens a terminal itself
            t.define(&format!("p:{}/set __proc_set_tty\n", group))?;
            let f = t.format("start")?;
            let ring = t.ring(0)?;
            t.enable()?;
            Ok((ring, f.id, f.field("pid").unwrap_or_default()))
        })();
        match r {
            Ok((ring, start, pid)) => Ok(Terminals { t, ring, start, pid, read: None }),
            Err(e) => {
                t.close();
                Err(e)
            }
        }
    }

    /// From when on they are waited for.
    pub(crate) fn next(&self) -> Option<Instant> {
        self.read.map(|r| r + REST).filter(|r| *r > Instant::now())
    }

    pub(crate) fn take(&mut self) -> Who {
        self.read = Some(Instant::now());
        self.ring.read();
        if self.ring.missed() {
            return Who::All;
        }
        let mut pids: Vec<i32> = self.ring.events().map(|(_, e)| if kind(e) == self.start { self.pid.num(e) as i32 } else { thread(e) }).collect();
        pids.sort_unstable();
        pids.dedup();
        Who::Pids(pids)
    }

    /// An open buffer holds its instance.
    pub(crate) fn close(mut self) {
        self.ring.close();
        self.t.close();
    }
}

/// Which program files are a bash.
#[derive(Default)]
pub(crate) struct Judge {
    /// those that are not: (device, inode) -> size and time of the last change, which no program can set back
    not: HashMap<(u64, u64), (u64, i64, i64)>,
}

const MAX_JUDGED: usize = 4096;
/// Of two changes in one moment only the first may show in the times of a file
const SETTLED: Duration = Duration::from_secs(1);
/// File systems where the kernel itself sets the time of the last change: ext2/3/4, XFS, Btrfs, tmpfs, overlayfs, F2FS, ZFS, bcachefs, and those
/// that are only read: SquashFS, EROFS, ISO 9660 (statfs(2) https://man7.org/linux/man-pages/man2/statfs.2.html and linux/magic.h). Elsewhere
/// (FUSE, a network) somebody else tells it.
const LOCAL: &[i64] = &[0xef53, 0x5846_5342, 0x9123_683e, 0x0102_1994, 0x794c_7630, 0xf2f5_2010, 0x2fc1_2fc1, 0xca45_1a4e, 0x7371_7368, 0xe0f5_e1e2, 0x9660];

/// A file that looks the same is the same.
fn is_settled(path: &str, m: &std::fs::Metadata) -> bool {
    let changed = Duration::new(m.ctime().max(0) as u64, m.ctime_nsec() as u32);
    let settled = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(false, |now| now > changed + SETTLED);
    let mut s: libc::statfs = unsafe { std::mem::zeroed() };
    settled && std::ffi::CString::new(path).map_or(false, |p| unsafe { libc::statfs(p.as_ptr(), &mut s) } == 0) && LOCAL.contains(&(s.f_type as i64))
}

impl Judge {
    /// The path, as the process sees it, of a program that is a bash and is none of `probed` (device, inode).
    pub(crate) fn bash(&mut self, pid: i32, probed: impl Fn((u64, u64)) -> bool) -> Option<String> {
        let exe = format!("/proc/{}/exe", pid);
        let m = std::fs::metadata(&exe).ok()?;
        let (id, sign) = ((m.dev(), m.ino()), (m.len(), m.ctime(), m.ctime_nsec()));
        if probed(id) || !(200_000..16 << 20).contains(&m.len()) || self.not.get(&id) == Some(&sign) {
            return None;
        }
        let settled = is_settled(&exe, &m);
        if elf::func_offset(&std::fs::read(&exe).ok()?, "bash_add_history").is_some() {
            return Some(std::fs::read_link(&exe).ok()?.to_string_lossy().into_owned());
        }
        if settled {
            if self.not.len() >= MAX_JUDGED {
                self.not.clear();
            }
            self.not.insert(id, sign);
        }
        None
    }
}

/// The processes that have a terminal now.
pub(crate) fn all() -> Vec<i32> {
    std::fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.parse().ok())
        .filter(|p: &i32| crate::stat_field(*p as u32, 4).map_or(false, |t| t != 0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_a_bash() {
        let mut j = Judge::default();
        let me = std::process::id() as i32;
        assert!(j.bash(me, |_| false).is_none() && j.bash(-1, |_| false).is_none());
        let known = j.not.len(); // unless the test is larger than a shell can be
        assert!(j.bash(me, |_| false).is_none() && j.not.len() == known);
        // one that was changed just now may change again without a trace, and /proc is no file system that keeps files
        let f = std::env::temp_dir().join(format!("amod-settled-{}", me));
        std::fs::write(&f, "x").unwrap();
        assert!(!is_settled(f.to_str().unwrap(), &std::fs::metadata(&f).unwrap()));
        std::fs::remove_file(f).unwrap();
        assert!(!is_settled("/proc/version", &std::fs::metadata("/").unwrap()) && is_settled("/bin/sh", &std::fs::metadata("/bin/sh").unwrap()));
        let Ok(mut c) = std::process::Command::new("/bin/bash").args(["-c", "read x"]).stdin(std::process::Stdio::piped()).spawn() else { return };
        let pid = c.id() as i32;
        while std::fs::read_link(format!("/proc/{}/exe", pid)).map_or(false, |e| !e.ends_with("bash")) {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(j.bash(pid, |_| true).is_none());
        assert!(j.bash(pid, |_| false).unwrap().ends_with("/bash"));
        drop(c.stdin.take());
        c.wait().unwrap();
    }

    /// On the running kernel, when the test may (root): programs that start in a terminal of their own (script(1)), and none without one.
    #[test]
    fn programs_in_a_terminal() {
        if !auditd_modular::tracefs::testable() || !std::path::Path::new("/usr/bin/script").exists() {
            return;
        }
        let mut t = Terminals::named("amod_test_tty", "amod-test-tty").unwrap();
        let run = |args: &[&str]| std::process::Command::new(args[0]).args(&args[1..]).stdin(std::process::Stdio::null()).output().unwrap().stdout;
        assert!(t.next().is_none());
        let out = run(&["/usr/bin/script", "-qec", "/bin/sh -c 'echo $$'", "/dev/null"]);
        let with: i32 = String::from_utf8_lossy(&out).trim().parse().unwrap();
        let without: i32 = String::from_utf8_lossy(&run(&["/usr/bin/setsid", "-w", "/bin/sh", "-c", "echo $$"])).trim().parse().unwrap();
        let r = t.take();
        let rest = t.next();
        t.close();
        let Who::Pids(p) = r else { panic!("lost") };
        assert!(p.contains(&with) && !p.contains(&without) && rest.is_some(), "{} {} {:?}", with, without, p);
    }
}
