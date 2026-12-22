//! The process behind a hit, and whether its program belongs to the system.

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};
use auditd_modular::audit_text;
use auditd_modular::package::Packages;
use auditd_modular::program::{ran, Ran, INTERPRETERS, SHELLS};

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

/// Untrusted text for a record; long text is cut (the kernel cuts a USER record at 8 560 bytes).
pub(crate) fn text(raw: &[u8]) -> String {
    const MAX: usize = 1024;
    if raw.len() <= MAX { audit_text(raw) } else { audit_text(&[&raw[..MAX - 3], b"..."].concat()) }
}

#[derive(Clone, Debug)]
pub(crate) struct Proc {
    pub(crate) pid: i32,
    pub(crate) ppid: i64,
    pub(crate) uid: i64,
    pub(crate) auid: String,
    ses: String,
    comm: Vec<u8>,
    pub(crate) exe: Vec<u8>,
    /// device and inode of the program file
    pub(crate) file: Option<(u64, u64)>,
    cmd: Vec<u8>,
    argv: Vec<String>,
    cwd: Option<Vec<u8>>,
    live: bool,
}

/// Whose program it is.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Whose {
    /// ps, this project's programs, --ignore
    Known,
    Packaged,
    /// a packaged shell without a script: what it reads itself (`while read ... < /proc/net/tcp`), someone typed or passed to it
    Shell,
    /// a program, script or inline code of no package
    Foreign,
}

fn id_of(path: &str) -> Option<(u64, u64)> {
    std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

pub(crate) fn read_process(tid: i32) -> Option<Proc> {
    let status = std::fs::read(format!("/proc/{}/status", tid)).ok()?;
    let field = |k: &str| status.split(|b| *b == b'\n').find_map(|l| l.strip_prefix(k.as_bytes()))
        .and_then(|v| std::str::from_utf8(v).ok()).and_then(|v| v.split_whitespace().next()).and_then(|v| v.parse::<i64>().ok());
    let pid = field("Tgid:")? as i32;
    let p = format!("/proc/{}", pid);
    let id = |f: &str| match std::fs::read_to_string(format!("{}/{}", p, f)).ok().and_then(|s| s.trim().parse::<u32>().ok()) {
        Some(u32::MAX) | None => "unset".to_string(),
        Some(n) => n.to_string(),
    };
    let mut comm = std::fs::read(format!("{}/comm", p)).unwrap_or_default();
    while comm.last() == Some(&b'\n') {
        comm.pop();
    }
    let mut cmd = std::fs::read(format!("{}/cmdline", p)).unwrap_or_default();
    while cmd.last() == Some(&0) {
        cmd.pop();
    }
    let argv = cmd.split(|b| *b == 0).map(|a| String::from_utf8_lossy(a).into_owned()).collect();
    cmd.iter_mut().filter(|b| **b == 0).for_each(|b| *b = b' ');
    // a process that ended between two of these reads has no program any more: gone
    let exe = std::fs::read_link(format!("{}/exe", p)).ok()?.as_os_str().as_encoded_bytes().to_vec();
    Some(Proc { pid, ppid: field("PPid:").unwrap_or(-1), uid: field("Uid:").unwrap_or(-1), auid: id("loginuid"), ses: id("sessionid"), comm, exe,
                file: id_of(&format!("{}/exe", p)), cmd, argv,
                cwd: std::fs::read_link(format!("{}/cwd", p)).ok().map(|c| c.as_os_str().as_encoded_bytes().to_vec()), live: true })
}

impl Proc {
    pub(crate) fn fields(&self) -> String {
        let n = |v: i64| if self.live || v >= 0 { v.to_string() } else { "unknown".into() };
        format!("pid={} ppid={} uid={} auid={} ses={}", self.pid, n(self.ppid), n(self.uid), self.auid, self.ses)
    }
    pub(crate) fn names(&self) -> String {
        format!("state={} comm={} exe={} cmdline={}", if self.live { "live" } else { "gone" }, text(&self.comm), text(&self.exe), text(&self.cmd))
    }
    /// The same program doing the same: reported once in a while. Without a command line, two scripts of one interpreter
    /// look the same and one would hide the other: then each process is its own.
    pub(crate) fn same(&self) -> (Vec<u8>, Vec<u8>, i64) {
        if !self.live && self.argv.is_empty() {
            return (self.exe.clone(), self.pid.to_string().into_bytes(), -1);
        }
        (self.exe.clone(), self.cmd.clone(), self.uid)
    }
}

fn listed(path: &str, ignore: &[String]) -> bool {
    KNOWN.iter().copied().chain(ignore.iter().map(|s| s.as_str()))
        .any(|k| if k.ends_with('/') || k.ends_with('-') { path.starts_with(k) } else { path == k })
}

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
        let Ok(path) = std::str::from_utf8(&p.exe) else { return Whose::Foreign };
        // the path as a mount namespace has it: a container's /usr/bin/ps, or a file mounted over it, is another file
        // (a process that is ending has given its program file up already, but not its root: its path has to do)
        let other = p.live && p.file.is_some() && id_of(path) != p.file && !path.ends_with(" (deleted)");
        if listed(path, &self.ignore) && !other {
            return Whose::Known;
        }
        if path.is_empty() {
            return Whose::Packaged; // gone, and nothing says what it was: a kernel thread's child, or older than the watcher
        }
        if !path.starts_with('/') {
            return Whose::Foreign; // gone, started as ./tool: an installed program is found through PATH, by its full path
        }
        let r: Ran = ran(path, &p.argv, p.cwd.as_deref(), "");
        if other {
            if id_of(&format!("/proc/{}/root", p.pid)) == id_of("/") {
                return Whose::Foreign; // the host's own tree, with another file at this path
            }
            // a container: its packages are not known here, its directories have to do
            let system = ["/usr/bin/", "/usr/sbin/", "/usr/lib", "/bin/", "/sbin/", "/lib"].iter().any(|d| r.path.starts_with(d));
            return if system && r.kind != "inline" && r.kind != "stdin" { Whose::Packaged } else { Whose::Foreign };
        }
        let name = auditd_modular::program::program(path, p.argv.first().map_or("", |a| a.as_str()));
        if !p.live && p.argv.is_empty() && (SHELLS.contains(&name) || INTERPRETERS.contains(&name)) {
            return Whose::Shell; // which script is not known here; the enricher's exec event says it
        }
        match self.packages.ran(&r) {
            Some(false) => Whose::Foreign,
            _ if SHELLS.contains(&name) && r.kind == "file" => Whose::Shell,
            _ => Whose::Packaged,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_programs() {
        assert!(listed("/usr/bin/ps", &[]) && listed("/usr/lib/systemd/systemd", &[]) && listed("/usr/local/sbin/auditd-modular-procwatch", &[]));
        assert!(!listed("/tmp/ps", &[]) && !listed("/usr/bin/psx", &[]) && listed("/opt/agent/x", &["/opt/agent/".into()]));
    }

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
