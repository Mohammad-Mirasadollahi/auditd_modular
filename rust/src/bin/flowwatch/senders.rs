//! DET-134: a program that never sent more than a little to a network does so now. What was seen is kept in a file, so a restart
//! asks nothing again; in the first days all of it is learned and nothing told.
//!
//! The program is known by what it is: a file of an installed package by its path (an upgrade is no new program), any other file or
//! script by the hash of its content, code from the command line by its text. So a copy of a known tool under another name is
//! not new, and another program at a known path is. A class of Java is known by its name and the places it can come from: its other arguments can be new
//! ones at each start.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use auditd_modular::java::{is_jvm, CLASSES};
use auditd_modular::package::Packages;
use auditd_modular::process::{At, Proc};
use auditd_modular::program::{program_of, Program, Ran};
use auditd_modular::told::number;
use auditd_modular::{sha256_hex, sha256_reader};

const MAX_KNOWN: usize = 50_000;
const MAX_TOTALS: usize = 16384;
/// Of a larger file the first part and the size
const MAX_HASHED: u64 = 64 << 20;
/// A file system that does not answer (FUSE, NFS) must not stop the watcher
const TIMEOUT: Duration = Duration::from_secs(3);
const SAVE: Duration = Duration::from_secs(60);

/// "198.51.100.0/24", "2001:db8:1::/48": a service moves between the addresses of its network.
pub(crate) fn network(p: IpAddr) -> String {
    match p {
        IpAddr::V4(a) => {
            let o = a.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            format!("{}/48", std::net::Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0))
        }
    }
}

/// The class that Java was given, when the line is not too long for that.
fn class(p: &Proc, r: &Ran) -> String {
    let argv = p.line.as_ref().filter(|_| r.options.any(&[CLASSES])).map(|l| l.argv()).unwrap_or_default();
    match program_of(r.by, argv.get(1..).unwrap_or(&[])) {
        Program::Class(c) => c.to_string(),
        _ => String::new(),
    }
}

/// What the process runs, and a text that is another one as soon as a file of it changed (the change time cannot be set).
pub(crate) fn program(p: &Proc) -> (Ran, String) {
    let exe = String::from_utf8_lossy(&p.exe).into_owned();
    let r = p.ran(&exe);
    let changed = |path: &str| std::fs::metadata(path).map(|m| format!("{}:{}:{}.{}", m.dev(), m.ino(), m.ctime(), m.ctime_nsec())).unwrap_or_default();
    let what = if exe.is_empty() {
        format!("{} {}", if p.live { "kernel" } else { "unknown" }, String::from_utf8_lossy(&p.comm).split('/').next().unwrap_or(""))
    } else {
        let own = if p.live { changed(&format!("/proc/{}/exe", p.pid)) } else { format!("{:?}", p.file) };
        match r.kind {
            "file" if !r.preload && r.beside.is_empty() => format!("{} {}", exe, own),
            "script" if !r.preload && r.path.starts_with('/') => format!("{} {} {} {} {} {}", exe, own, r.path, changed(&inside(p, &r.path)), class(p, &r), r.beside.join(" ")),
            _ => format!("{} {} {} {}", exe, own, r.cmd, r.beside.join(" ")),
        }
    };
    (r, what)
}

/// A path as the process sees it: its own root directory (a container, a private /tmp), or init's when it is gone. /proc/self is the process
/// itself, not this one: nothing when it is gone.
fn inside(p: &Proc, path: &str) -> String {
    let own = ["/proc/self/", "/proc/thread-self/"].iter().find_map(|d| path.strip_prefix(d)).map(|r| r.to_string()).or_else(|| Some(format!("fd/{}", path.strip_prefix("/dev/fd/")?)));
    match own {
        Some(r) if p.live => format!("/proc/{}/{}", p.pid, r),
        Some(_) => String::new(),
        None => format!("/proc/{}/root{}", if p.live { p.pid } else { 1 }, path),
    }
}

fn content(path: String) -> Option<String> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let hash = || -> Option<String> {
            // O_NONBLOCK: a FIFO in the place of the file does not hold the thread
            let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC).open(path).ok()?;
            let m = f.metadata().ok()?;
            // a file without a size may be one of the kernel's (a link to /proc/self/fd/N leads to one of this watcher): what is read of
            // a trace buffer is gone from it
            let h = (m.is_file() && m.len() > 0).then(|| sha256_reader(f.take(MAX_HASHED)).ok())??;
            Some(if m.len() > MAX_HASHED { format!("{}+{}", h, m.len()) } else { h })
        };
        let _ = tx.send(hash());
    });
    rx.recv_timeout(TIMEOUT).ok().flatten()
}

/// (what it is known by, "package", "file", "script", "code", "kernel" or "unknown")
fn known_by(p: &Proc, r: &Ran, packages: &mut Packages) -> (String, &'static str) {
    if r.exe.is_empty() {
        let name = String::from_utf8_lossy(&p.comm).split('/').next().unwrap_or("").to_string();
        return if p.live { (format!("kernel:{}", name), "kernel") } else { ("unknown".into(), "unknown") };
    }
    // the file that runs is the one at that path: not one of a container or a deleted one
    let same = || p.file.is_some() && auditd_modular::process::id_of(&r.exe) == p.file;
    if packages.ran(r) == Some(true) && same() {
        return (format!("package:{}", r.path), "package");
    }
    let own = || content(if p.live { format!("/proc/{}/exe", p.pid) } else { inside(p, &r.exe) });
    // an interpreter of no package can do anything with a script
    let by = |packages: &mut Packages| if packages.has(&r.exe) == Some(false) { format!("+{}", own().unwrap_or_default()) } else { String::new() };
    let beside = || r.beside.iter().map(|b| format!(" {}", b)).collect::<String>();
    if is_jvm(r.by) && matches!(r.kind, "file" | "script") && r.path.starts_with('/') && (r.options.any(&[CLASSES]) || packages.loads(r)) {
        let code = content(inside(p, &r.path)).unwrap_or_default();
        return (format!("code:{}{}:{} {}+{}{}", r.exe, by(packages), class(p, r), r.path, code, beside()), "code");
    }
    match r.kind {
        // what is at that path now did not run
        "file" if p.at != At::Exe => (format!("path:{}", r.exe), "unknown"),
        "file" => own().map_or((format!("path:{}", r.exe), "unknown"), |h| (format!("file:{}", h), "file")),
        // (of one whose place is not known only the command line can be told from others)
        "script" if r.path.starts_with('/') && !packages.loads(r) => {
            let by = by(packages);
            content(inside(p, &r.path)).map_or((format!("path:{}{}", r.path, by), "unknown"), |h| (format!("file:{}{}", h, by), "script"))
        }
        _ => (format!("code:{}:{}{}", r.exe, r.cmd, beside()), "code"),
    }
}

pub(crate) struct Senders {
    file: PathBuf,
    enough: u64,
    learn: u64,
    /// when the learning began, seconds since 1970
    pub(crate) started: u64,
    /// hash of program and network -> day it was last seen
    known: HashMap<String, u64>,
    /// number of (program, network) -> bytes since the watcher started; None: asked already
    totals: HashMap<u64, Option<u64>>,
    packages: Packages,
    saved: Instant,
    changed: bool,
}

impl Senders {
    pub(crate) fn open(dir: &str, enough: u64, learn_days: u64, now: u64) -> Senders {
        let file = PathBuf::from(dir).join("senders");
        let text = std::fs::read_to_string(&file).unwrap_or_default();
        let mut started = None;
        let mut known = HashMap::new();
        for l in text.lines() {
            match l.split_once(' ') {
                Some(("started", n)) => started = n.parse().ok(),
                Some((h, day)) if h.len() == 32 && known.len() < MAX_KNOWN => {
                    known.insert(h.to_string(), day.parse().unwrap_or(0));
                }
                _ => {}
            }
        }
        // a start in the future (the clock was set back) would learn for ever
        let started = started.filter(|s| *s <= now);
        Senders { file, enough, learn: learn_days * 86400, started: started.unwrap_or(now), known, totals: HashMap::new(), packages: Packages::new(),
                  saved: Instant::now(), changed: started.is_none() }
    }

    pub(crate) fn learning_until(&self, now: u64) -> Option<u64> {
        Some(self.started + self.learn).filter(|t| now < *t)
    }

    /// Some(kind of program, bytes): a new sender. `what`: program().1, `net`: network() or the protocol.
    pub(crate) fn add(&mut self, p: &Proc, r: &Ran, what: &str, net: &str, sent: u64, now: u64) -> Option<(&'static str, u64)> {
        if self.totals.len() >= MAX_TOTALS {
            // what was asked is in the file; the small ones start again
            self.totals.retain(|_, v| v.map_or(false, |n| n >= self.enough / 10));
            if self.totals.len() >= MAX_TOTALS / 2 {
                self.totals.clear();
            }
        }
        let k = number((what, net));
        let t = self.totals.entry(k).or_insert(Some(0)).as_mut()?;
        *t += sent;
        let total = *t;
        if total < self.enough {
            return None;
        }
        self.totals.insert(k, None);
        let (by, kind) = known_by(p, r, &mut self.packages);
        let key = sha256_hex(format!("{}\0{}", by, net).as_bytes())[..32].to_string();
        let new = self.known.insert(key, now / 86400).is_none();
        self.changed = true;
        if self.known.len() > MAX_KNOWN {
            let mut days: Vec<u64> = self.known.values().copied().collect();
            days.sort_unstable();
            let old = days[days.len() / 10];
            self.known.retain(|_, d| *d > old);
        }
        (new && self.learning_until(now).is_none()).then_some((kind, total))
    }

    /// Writes the file when something changed, once a minute at most.
    pub(crate) fn save(&mut self, at_once: bool) -> std::io::Result<()> {
        if !self.changed || (!at_once && self.saved.elapsed() < SAVE) {
            return Ok(());
        }
        self.saved = Instant::now();
        let new = self.file.with_extension("new");
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&new)?;
        let mut text = format!("started {}\n", self.started);
        for (k, d) in &self.known {
            text.push_str(&format!("{} {}\n", k, d));
        }
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&new, &self.file)?;
        self.changed = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use auditd_modular::process::read_process;

    fn dir(tag: &str) -> String {
        let d = std::env::temp_dir().join(format!("amod-senders-{}-{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.to_str().unwrap().to_string()
    }

    #[test]
    fn told_once_and_remembered() {
        let d = dir("a");
        let me = read_process(std::process::id() as i32).unwrap();
        let (r, what) = program(&me);
        let mut s = Senders::open(&d, 1000, 0, 100_000);
        assert!(s.add(&me, &r, &what, "192.0.2.0/24", 999, 100_000).is_none());
        assert_eq!(s.add(&me, &r, &what, "192.0.2.0/24", 1, 100_000), Some(("file", 1000)));
        assert!(s.add(&me, &r, &what, "192.0.2.0/24", 5000, 100_000).is_none());
        assert!(s.add(&me, &r, &what, "198.51.100.0/24", 5000, 100_000).is_some());
        s.save(true).unwrap();
        // after a restart, and under another name: the same content
        let mut s = Senders::open(&d, 1000, 0, 200_000);
        assert_eq!(s.started, 100_000);
        assert!(s.add(&me, &r, "other name", "192.0.2.0/24", 5000, 200_000).is_none());
        assert!(s.add(&me, &r, &what, "203.0.113.0/24", 5000, 200_000).is_some());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn files_of_the_watcher_are_not_read() {
        let mut me = read_process(std::process::id() as i32).unwrap();
        let own = format!("/proc/{}/", me.pid);
        assert_eq!(["/proc/self/cwd/x.py", "/dev/fd/7", "/tmp/x"].map(|f| inside(&me, f)), [own.clone() + "cwd/x.py", own.clone() + "fd/7", own + "root/tmp/x"]);
        // one of the kernel's says nothing of its size
        assert_eq!((content("/proc/self/status".into()), content("/proc/self/exe".into()).is_some()), (None, true));
        me.live = false;
        assert_eq!(["/proc/self/fd/7", "/tmp/x"].map(|f| inside(&me, f)), ["", "/proc/1/root/tmp/x"]);
        // it ran by a name that says nothing now
        me.exe = b"/proc/self/exe".to_vec();
        me.at = At::Elsewhere;
        let (r, _) = program(&me);
        assert_eq!(known_by(&me, &r, &mut Packages::new()), ("path:/proc/self/exe".into(), "unknown"));
    }

    /// `perl -I/tmp -MNAME` with a script of a package is not that package's sender.
    #[test]
    fn code_beside_a_script() {
        use auditd_modular::cmdline::Line;
        let me = read_process(std::process::id() as i32).unwrap();
        let of = |line: &[u8]| {
            let p = Proc { exe: b"/usr/bin/perl".to_vec(), file: auditd_modular::process::id_of("/usr/bin/perl"), line: Some(Line::told(line, false)), first: None, ..me.clone() };
            let (r, what) = program(&p);
            (known_by(&p, &r, &mut Packages::new()), what)
        };
        let (alone, other) = (of(b"perl\0/usr/bin/perl\0"), of(b"perl\0-I/tmp\0-MNAME\0/usr/bin/perl\0"));
        assert_eq!(other.0, ("code:/usr/bin/perl:perl -I/tmp -MNAME /usr/bin/perl".into(), "code"));
        assert!(alone.1 != other.1 && alone.0 .1 != "code");
        // without perl on this host nothing is of a package
        assert!(alone.0 == ("package:/usr/bin/perl".into(), "package") || !std::path::Path::new("/usr/bin/perl").exists(), "{:?}", alone.0);
        // scripts that nobody can find by their names
        let (a, b) = (of(b"perl\0-S\0a\0"), of(b"perl\0-S\0b\0"));
        assert!(a.0 == ("code:/usr/bin/perl:perl -S a".into(), "code") && b.0 != a.0 && b.1 != a.1, "{:?} {:?}", a, b);
    }

    /// The same script with something else in the environment, or run by another program with the name of its interpreter, is another sender.
    #[test]
    fn what_runs_with_a_script() {
        use auditd_modular::cmdline::Line;
        let d = dir("c");
        let (script, own) = (format!("{}/x.pl", d), format!("{}/perl", d));
        std::fs::write(&script, "1;\n").unwrap();
        std::fs::write(&own, "own").unwrap();
        let me = read_process(std::process::id() as i32).unwrap();
        let mut packages = Packages::new();
        let mut of = |exe: &str, env: &str| {
            let line = Line::told(format!("perl\0{}\0", script).as_bytes(), false);
            let p = Proc { exe: exe.into(), file: auditd_modular::process::id_of(exe), line: Some(line), first: None, live: false, env: env.into(), ..me.clone() };
            let (r, what) = program(&p);
            (known_by(&p, &r, &mut packages), what)
        };
        let (alone, beside, there) = (of("/usr/bin/perl", ""), of("/usr/bin/perl", "PERL5LIB=/tmp/a\0"), of("/usr/bin/perl", "PERL5LIB=/tmp/b\0"));
        assert_eq!(beside.0, (format!("code:/usr/bin/perl:perl {} /tmp/a", script), "code"));
        assert!(alone.1 != beside.1 && beside.1 != there.1 && beside.0 != there.0);
        let hash = content(script.clone()).unwrap();
        assert_eq!(of(&own, "").0, (format!("file:{}+{}", hash, content(own.clone()).unwrap()), "script"));
        // (a host without perl: no package has that program)
        assert!(alone.0 == (format!("file:{}", hash), "script") || !std::path::Path::new("/usr/bin/perl").exists(), "{:?}", alone.0);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The class, and where it comes from: its other arguments can be new ones at each start.
    #[test]
    fn a_class_of_java() {
        use auditd_modular::cmdline::Line;
        let d = dir("j");
        for f in ["java", "x.jar", "y.jar"] {
            std::fs::write(format!("{}/{}", d, f), f).unwrap();
        }
        let me = read_process(std::process::id() as i32).unwrap();
        let mut packages = Packages::new();
        // one of no package; and a file of a package with this name, for want of the program
        for exe in [format!("{}/java", d), "/usr/share/bash-completion/completions/java".to_string()] {
            let own = match packages.has(&exe) {
                Some(true) => String::new(),
                _ if exe.starts_with("/usr/") => continue,
                _ => format!("+{}", content(exe.clone()).unwrap()),
            };
            let mut of = |line: &str| {
                let line = Line::told(format!("{} ", line).replace(' ', "\0").as_bytes(), false);
                let p = Proc { exe: exe.clone().into(), file: auditd_modular::process::id_of(&exe), line: Some(line), first: None, cwd: Some(d.clone().into()), live: false, env: Vec::new(), ..me.clone() };
                let (r, what) = program(&p);
                (known_by(&p, &r, &mut packages), what)
            };
            let class = of("java -cp /a:/b Who 1");
            assert_eq!(class.0, (format!("code:{}{}:Who /a+ /b", exe, own), "code"));
            assert_eq!(of("java -Dx=2 -cp /a:/b Who 2"), class);
            for other in ["java -cp /a:/b Other", "java -cp /a:/c Who", "java -cp /a:/b -javaagent:/c Who", "java -cp /a Who /b"] {
                let other = (of(other), other);
                assert!(other.0 .1 != class.1 && other.0 .0 != class.0, "{:?}", other);
            }
            // a jar by its content
            let hash = content(format!("{}/x.jar", d)).unwrap();
            assert_eq!(of("java -jar x.jar 1").0, (format!("file:{}{}", hash, own), "script"));
            assert_eq!(of("java -jar x.jar 1"), of("java -jar x.jar 2"));
            assert_eq!(of("java -javaagent:y.jar -jar x.jar 1").0, (format!("code:{}{}: {}/x.jar+{} {}/y.jar", exe, own, d, hash, d), "code"));
            assert!(of("java -jar y.jar").0 != of("java -jar x.jar").0);
            if own.is_empty() {
                assert_eq!(of("java -version").0, (format!("package:{}", exe), "package"));
                assert_eq!(of("java -javaagent:/tmp/a -version").0, (format!("code:{}: {}+{} /tmp/a", exe, exe, content(exe.clone()).unwrap()), "code"));
            }
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn learns_first() {
        let d = dir("b");
        let me = read_process(std::process::id() as i32).unwrap();
        let (r, what) = program(&me);
        let mut s = Senders::open(&d, 1000, 7, 0);
        assert_eq!(s.learning_until(5), Some(7 * 86400));
        assert!(s.add(&me, &r, &what, "192.0.2.0/24", 5000, 5).is_none());
        assert!(s.learning_until(7 * 86400).is_none());
        assert!(s.add(&me, &r, "again", "192.0.2.0/24", 5000, 8 * 86400).is_none()); // learned
        assert!(s.add(&me, &r, &what, "198.51.100.0/24", 5000, 8 * 86400).is_some());
        s.save(true).unwrap();
        // the clock was set back: learning starts now, not in the future
        assert_eq!(Senders::open(&d, 1, 7, 0).started, 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn networks() {
        assert_eq!(network("198.51.100.77".parse().unwrap()), "198.51.100.0/24");
        assert_eq!(network("2001:db8:1:2::3".parse().unwrap()), "2001:db8:1::/48");
    }
}
