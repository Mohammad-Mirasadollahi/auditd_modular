//! The process behind a hit, and whether its program belongs to the system.

use std::collections::HashMap;
use std::time::{Duration, Instant};
pub(crate) use auditd_modular::process::{read_process, text, Proc};
pub(crate) use auditd_modular::whose::{whose, Whose};
use auditd_modular::package::Packages;
use auditd_modular::program::INTERPRETERS;

/// Programs that list processes as their work; a path that ends with "/" or "-" is the start of several.
const KNOWN: &[&str] = &[
    "/usr/bin/ps", "/usr/bin/top", "/usr/bin/htop", "/usr/bin/atop", "/usr/bin/btop", "/usr/bin/pgrep", "/usr/bin/pkill", "/usr/bin/pidwait",
    "/usr/bin/pidof", "/usr/sbin/killall5", "/usr/bin/pstree", "/usr/bin/pstree.x11", "/usr/bin/killall", "/usr/bin/fuser", "/usr/bin/lsof",
    "/usr/sbin/lsof", "/usr/bin/ss", "/usr/sbin/ss", "/usr/bin/w", "/usr/bin/w.procps", "/usr/bin/uptime", "/usr/bin/vmstat", "/usr/bin/lsns",
    "/usr/bin/pidstat", "/usr/sbin/iotop", "/usr/lib/systemd/", "/usr/bin/systemctl", "/usr/bin/systemd-cgls", "/usr/bin/systemd-cgtop",
    "/usr/sbin/laurel", "/usr/local/sbin/laurel", "/usr/local/sbin/auditd-modular-",
];
const MAX_EXECS: usize = 16384;
/// A process is looked at again after this long, or when it runs another program
const FRESH: Duration = Duration::from_secs(5);

pub(crate) struct Processes {
    ignore: Vec<String>,
    packages: Packages,
    /// pid -> the path it called execve with (sched_process_exec), and for an interpreter the process as it was then: its
    /// arguments name the script. They tell what a process was that is gone
    execs: HashMap<i32, (Vec<u8>, Option<Proc>)>,
    looked: HashMap<i32, (Instant, Proc, Whose)>,
}

impl Processes {
    pub(crate) fn new(ignore: Vec<String>) -> Processes {
        Processes { ignore, packages: Packages::new(), execs: HashMap::new(), looked: HashMap::new() }
    }

    pub(crate) fn exec(&mut self, pid: i32, path: Vec<u8>) {
        if self.execs.len() >= MAX_EXECS {
            // those that ended; the pids of the rest are found in /proc anyway
            self.execs.retain(|p, _| std::path::Path::new(&format!("/proc/{}", p)).exists());
            if self.execs.len() >= MAX_EXECS / 2 {
                self.execs.clear();
            }
        }
        self.looked.remove(&pid);
        // an interpreter takes some milliseconds to start; shells are too many and too short to be looked at each time
        let name = std::str::from_utf8(&path).map_or("", |p| auditd_modular::program::program(p, ""));
        let then = if INTERPRETERS.contains(&name) { read_process(pid) } else { None };
        self.execs.insert(pid, (path, then));
    }

    /// The process of a thread and whose program it runs.
    pub(crate) fn look(&mut self, tid: i32, comm: &[u8]) -> (Proc, Whose) {
        if let Some((t, p, w)) = self.looked.get(&tid) {
            if t.elapsed() < FRESH {
                return (p.clone(), *w);
            }
        }
        if self.looked.len() >= 1024 {
            self.looked.retain(|_, v| v.0.elapsed() < FRESH);
        }
        let p = read_process(tid).unwrap_or_else(|| match self.execs.get(&tid) {
            Some((_, Some(then))) => Proc { live: false, ..then.clone() },
            e => Proc { pid: tid, ppid: -1, uid: -1, auid: "unknown".into(), ses: "unknown".into(), comm: comm.to_vec(),
                        exe: e.map(|x| x.0.clone()).unwrap_or_default(), file: None, cmd: Vec::new(), argv: Vec::new(), cwd: None, live: false },
        });
        let w = self.whose(&p);
        self.looked.insert(tid, (Instant::now(), p.clone(), w));
        (p, w)
    }

    pub(crate) fn whose(&mut self, p: &Proc) -> Whose {
        whose(p, &mut self.packages, &[KNOWN], &self.ignore)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whose_program() {
        let me = read_process(std::process::id() as i32).unwrap();
        let mut s = Processes::new(vec![]);
        assert_eq!(s.whose(&me), Whose::Foreign); // the test binary
        let path = String::from_utf8(me.exe.clone()).unwrap();
        assert_eq!(Processes::new(vec![path.clone()]).whose(&me), Whose::Known);
        // the path of a known program with another file behind it
        let mut p = me.clone();
        p.exe = b"/usr/bin/ps".to_vec();
        assert_eq!(s.whose(&p), Whose::Foreign);
        p.file = None; // ending
        assert_eq!(s.whose(&p), Whose::Known);
        // gone: the path of its exec, never its comm (a program can be called ps)
        let (g, w) = s.look(i32::MAX, b"ps");
        assert_eq!((w, g.fields().contains("ppid=unknown uid=unknown")), (Whose::Packaged, true));
        s.exec(i32::MAX, b"/tmp/ps".to_vec());
        assert_eq!(s.look(i32::MAX, b"ps").1, Whose::Foreign);
        s.exec(i32::MAX, b"./ps".to_vec());
        assert_eq!(s.look(i32::MAX, b"ps").1, Whose::Foreign);
        s.exec(i32::MAX, b"/usr/bin/ps".to_vec());
        assert_eq!(s.look(i32::MAX, b"ps").1, Whose::Known);
        s.exec(i32::MAX, b"/bin/sh".to_vec());
        assert_eq!(s.look(i32::MAX, b"sh").1, Whose::Shell);
        // an interpreter that is gone: the script of its exec, one for each script
        let then = |script: &str| Some(Proc { exe: b"/usr/bin/python3".to_vec(), cmd: script.into(), argv: vec!["python3".into(), script.into()], cwd: Some(b"/tmp".to_vec()), ..me.clone() });
        let mut look = |script: &str| { s.looked.clear(); s.execs.insert(i32::MAX, (b"/usr/bin/python3".to_vec(), then(script))); s.look(i32::MAX, b"") };
        let (a, b) = (look("a.py"), look("b.py"));
        assert_eq!((a.1, b.1), (Whose::Foreign, Whose::Foreign));
        assert!(a.0.same() != b.0.same() && a.0.names().starts_with("state=gone "));
    }
}
