//! Each start of a program or script that no package installed: its name, its place, its content, where it came from. A thread of its
//! own: a file system that does not answer stops only this.
//!
//! PROGRAM signs=a,b,.. file=.. [original=..] [maker=.. maker_pid=..] [earlier=..] [through=..]
//! The signs and what they stand for are in docs/event-ids.md (EventID 166). The same signs of the same file and user are told once a day.
//! Sources: T1036.003 https://attack.mitre.org/techniques/T1036/003/, T1036.005 https://attack.mitre.org/techniques/T1036/005/, T1070.006
//! https://attack.mitre.org/techniques/T1070/006/, T1070.010 https://attack.mitre.org/techniques/T1070/010/, T1218
//! https://attack.mitre.org/techniques/T1218/, T1574.007 https://attack.mitre.org/techniques/T1574/007/, statx(2) (stx_btime)
//! https://man7.org/linux/man-pages/man2/statx.2.html.

use std::collections::HashMap;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use auditd_modular::identity::{in_system, open};
use auditd_modular::java::{is_jvm, CLASSES};
use auditd_modular::package::Packages;
use auditd_modular::process::{id_of, kernel_id, text, At, Proc};
use auditd_modular::program::Ran;
use auditd_modular::starts::now;
use auditd_modular::whose::{listed, whose, Whose};
use crate::content::{self, Content, Print};
use crate::installed::Installed;
use crate::made::Made;
use crate::names;
use crate::output::{by, report, Told};
use crate::OWN;

const MAX: usize = 4096;
const MAX_BYTES: usize = 4 << 20;
/// What waits for this thread takes no more bytes than this
const MAX_WAITING: usize = 8 << 20;
static WAITING_BYTES: AtomicUsize = AtomicUsize::new(0);
/// Of the environment and of PATH in it so much is read: a user can make them megabytes long
const MAX_ENVIRON: u64 = 256 << 10;
const MAX_DIRS: usize = 256;
/// Programs whose work is to start others for users and services
const STARTERS: &[&str] = &["/usr/bin/sudo", "/usr/bin/sudo-rs", "/usr/bin/su", "/usr/bin/login", "/usr/sbin/runuser", "/usr/bin/doas", "/usr/sbin/cron", "/usr/sbin/crond", "/usr/sbin/sshd",
                            "/usr/lib/openssh/", "/usr/libexec/openssh/", "/usr/lib/systemd/", "/usr/bin/systemd-", "/usr/bin/pkexec", "/usr/bin/tmux", "/usr/bin/screen"];

pub(crate) struct Start {
    pub(crate) p: Proc,
    /// what this process ran just before, without a fork in between
    pub(crate) before: Option<Proc>,
}

impl Start {
    fn weight(&self) -> usize {
        self.p.weight() + self.before.as_ref().map_or(0, |b| b.weight())
    }

    /// Leaves it to the other thread. false: too many wait there.
    pub(crate) fn send(self, to: &SyncSender<Start>) -> bool {
        let n = self.weight();
        if WAITING_BYTES.fetch_add(n, Ordering::Relaxed) < MAX_WAITING && to.try_send(self).is_ok() {
            return true;
        }
        WAITING_BYTES.fetch_sub(n, Ordering::Relaxed);
        false
    }
}

#[derive(Clone)]
struct Facts {
    content: Rc<(Content, Print)>,
    original: Option<PathBuf>,
}

type Id = (u64, u64, i64, i64, u64);

pub(crate) struct Programs {
    packages: Packages,
    installed: Installed,
    ignore: Vec<String>,
    made: Arc<Mutex<Made>>,
    known: HashMap<Id, Facts>,
    /// content -> where a program with it ran first: path, device, inode
    ran: HashMap<Print, (String, u64, u64)>,
    ran_bytes: usize,
    told: Told,
}

/// The same host, not a container: what its files are called and who owns them is known here.
pub(crate) fn here(pid: i32) -> bool {
    id_of(&format!("/proc/{}/root", pid)).map_or(true, |r| Some(r) == id_of("/"))
}

/// The directories where the shell looks for commands, as the process has them.
fn search(pid: i32) -> Vec<String> {
    let mut e = Vec::new();
    let _ = std::fs::File::open(format!("/proc/{}/environ", pid)).and_then(|f| f.take(MAX_ENVIRON).read_to_end(&mut e));
    let p = e.split(|b| *b == 0).find_map(|v| v.strip_prefix(b"PATH=")).unwrap_or(b"");
    String::from_utf8_lossy(p).split(':').take(MAX_DIRS).map(|d| d.trim_end_matches('/').to_string()).collect()
}

/// The directory comes before the one of the installed program in PATH.
fn first_in_path(path: &[String], dir: &str, installed: &str) -> bool {
    let at = |d: &str| path.iter().position(|p| p == d || std::fs::canonicalize(p).map_or(false, |c| c.as_os_str() == d));
    match (at(dir), at(installed)) {
        (Some(a), Some(b)) => a < b,
        _ => false,
    }
}

impl Programs {
    pub(crate) fn new(ignore: Vec<String>, made: Arc<Mutex<Made>>) -> Programs {
        Programs { packages: Packages::new(), installed: Installed::new(), ignore, made, known: HashMap::new(), ran: HashMap::new(), ran_bytes: 0, told: Told::default() }
    }

    pub(crate) fn run(mut self, rx: Receiver<Start>) {
        self.installed.refresh(&mut self.packages);
        for s in rx {
            WAITING_BYTES.fetch_sub(s.weight(), Ordering::Relaxed);
            if let Some(r) = self.start(&s) {
                report(&r);
            }
        }
    }

    pub(crate) fn start(&mut self, s: &Start) -> Option<String> {
        let p = &s.p;
        if whose(p, &mut self.packages, &[OWN], &self.ignore) != Whose::Foreign || !here(p.pid) {
            return None;
        }
        let exe = std::str::from_utf8(&p.exe).ok()?;
        let r = p.ran(exe);
        // an interpreter of no package is a program like any other: a copy of `id` can have the name python3
        let own = r.kind != "file" && self.packages.has(exe) == Some(false);
        let own = own.then(|| Ran { path: exe.to_string(), kind: "file", ..Ran::default() });
        let given = match r.kind {
            // (of a package, when only what comes beside it is not: that can be a tool of Java, too)
            "file" => !(is_jvm(r.by) && self.packages.has(exe) == Some(true) && id_of(exe) == p.file),
            "script" => !self.packages.itself(&r),
            _ => false,
        };
        let given = given.then_some(r);
        [own, given].into_iter().flatten().find_map(|r| self.signs(s, &r))
    }

    /// `r`: what of it is looked at, the program file or the script.
    fn signs(&mut self, s: &Start, r: &Ran) -> Option<String> {
        let p = &s.p;
        // (".../NAME": a path that is too long to be told, starts.rs)
        if !["/", ".../"].iter().any(|s| r.path.starts_with(s)) {
            return None;
        }
        self.installed.refresh(&mut self.packages);
        let path = r.path.trim_end_matches(" (deleted)").to_string();
        // these three dots are no directory
        let mut signs = names::odd(path.strip_prefix(".../").unwrap_or(&path).as_bytes());
        let mut more = String::new();
        let (dir, name) = path.rsplit_once('/')?;
        // an ending that says data is wrong only when a program is in the file; and Java takes a .zip for what it is
        let data = |signs: &mut Vec<&str>| signs.retain(|s| *s != "false_type");
        if is_jvm(r.by) && name.ends_with(".zip") {
            data(&mut signs);
        }
        // the file that runs, also when another one is at its path by now; of a process that is gone not that other one
        let there = (r.kind != "file" || p.at == At::Exe).then(|| path.clone());
        let link = format!("/proc/{}/exe", p.pid);
        let runs = r.kind == "file" && p.file.is_some() && id_of(&link) == p.file;
        // its number first: the process may end, or run another program, while its file is read
        let (id, facts) = [runs.then_some(link), there].into_iter().flatten().find_map(|f| {
            std::fs::metadata(&f).ok().filter(|m| m.is_file())?;
            let id = kernel_id(&f)?;
            Some((id, self.facts(&f, name, r.kind == "file")?))
        }).unzip();
        let original = facts.as_ref().and_then(|f| f.0.original.clone());
        if let Some(o) = &original {
            let same = self.installed.named(name).map_or(false, |n| n == o) || o.file_name().map_or(false, |n| n == name);
            signs.push(if same { "copy" } else { "renamed_copy" });
            more += &format!(" original={}", text(o.as_os_str().as_encoded_bytes()));
        } else if in_system(&path) {
            signs.push("system_directory");
        }
        // (a directory where Java looks for a class has no name of a program)
        if let Some(o) = self.installed.named(name).filter(|o| o.to_str() != Some(&path) && !r.options.any(&[CLASSES])).cloned() {
            if original.is_none() {
                signs.push("installed_name");
                more += &format!(" original={}", text(o.as_os_str().as_encoded_bytes()));
            }
            // gone already: what its parent has, which is the same but for `PATH=.. tool`
            let mut path = search(p.pid);
            if path.iter().all(|d| d.is_empty()) {
                path = search(p.ppid as i32);
            }
            if ["/usr/bin", "/usr/sbin"].iter().any(|d| first_in_path(&path, dir, d)) {
                signs.push("first_in_path");
            }
        }
        if let Some((f, m)) = &facts {
            signs.extend(f.content.0.signs.iter());
            if f.content.0.kind.is_empty() && r.kind == "file" {
                data(&mut signs);
            }
            let born = m.created().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs() as i64);
            if original.is_none() && born > m.mtime() + 86400 && self.installed.time(m.mtime(), m.mtime_nsec()) {
                signs.push("borrowed_time");
            }
            let began = m.created().ok().and_then(|t| t.elapsed().ok()).map_or(0, |age| now().saturating_sub(age.as_nanos() as u64));
            if let Some(k) = id.and_then(|id| self.made.lock().unwrap().maker(id, &path, began)).filter(|k| k.how != "copied") {
                signs.push(match k.how { "decoded" => "made_decoded", "compiled" => "made_compiled", "received" => "made_received", "itself" => "made_itself", _ => "made_dropped" });
                more += &format!(" maker={} maker_pid={}", text(&k.exe), k.pid);
            }
            if original.is_none() {
                if let Some(old) = self.moved(f.content.1, &path, m, p) {
                    signs.push("moved_copy");
                    more += &format!(" earlier={}", text(old.as_bytes()));
                }
            }
        }
        if let Some(b) = s.before.as_ref().filter(|_| r.kind == "file") {
            let e = String::from_utf8_lossy(&b.exe).into_owned();
            if b.pid == p.pid && !listed(&e, &[STARTERS], &[]) && whose(b, &mut self.packages, &[OWN], &[]) == Whose::Packaged 
                && b.ran(&e).kind == "file" {
                signs.push("through");
                more += &format!(" through={}", text(&b.exe));
            }
        }
        if signs.is_empty() || !self.told.first(format!("{} {} {}", signs.join(","), path, p.uid)) {
            return None;
        }
        Some(by(&format!("PROGRAM signs={} kind={} file={}{}", signs.join(","), r.kind, text(path.as_bytes()), more), Whose::Foreign, p))
    }

    /// What the file at `path` holds. One that is known is not opened.
    fn facts(&mut self, path: &str, name: &str, program: bool) -> Option<(Facts, std::fs::Metadata)> {
        let id = |m: &std::fs::Metadata| (m.dev(), m.ino(), m.ctime(), m.ctime_nsec(), m.len());
        let m = std::fs::metadata(path).ok()?;
        if let Some(k) = self.known.get(&id(&m)) {
            return Some((k.clone(), m));
        }
        let f = open(path)?;
        let m = f.metadata().ok()?;
        if self.known.len() >= MAX {
            self.known.clear();
        }
        let k = Facts { content: Rc::new(content::look(&f, m.len())), original: if program { self.installed.original(&f, name) } else { None } };
        self.known.insert(id(&m), k.clone());
        Some((k, m))
    }

    /// The same content ran from another place before, and that file is gone or has started this one.
    fn moved(&mut self, print: Print, path: &str, m: &std::fs::Metadata, p: &Proc) -> Option<String> {
        if self.ran.len() >= MAX || self.ran_bytes >= MAX_BYTES {
            self.ran.clear();
            self.ran_bytes = 0;
        }
        let Some((old, dev, ino)) = self.ran.get(&print).cloned() else {
            self.ran_bytes += path.len();
            self.ran.insert(print, (path.into(), m.dev(), m.ino()));
            return None;
        };
        if old == path {
            return None;
        }
        let gone = id_of(&old) != Some((dev, ino));
        let parent = p.ppid > 0 && id_of(&format!("/proc/{}/exe", p.ppid)) == Some((dev, ino));
        if gone {
            self.ran_bytes += path.len();
            self.ran.insert(print, (path.into(), m.dev(), m.ino()));
        }
        (gone || parent).then_some(old)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use auditd_modular::process::read_process;

    #[test]
    fn starts() {
        let d = PathBuf::from(format!("/var/tmp/amod-start-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let made = Arc::new(Mutex::new(Made::default()));
        let mut w = Programs::new(vec![], made.clone());
        let sleep = ["/usr/bin/gnusleep", "/usr/bin/sleep"].iter().find_map(|p| std::fs::canonicalize(p).ok()).unwrap();
        // decoded: so many nanoseconds ago
        let mut go = |name: &str, decoded: Option<u64>| {
            let f = d.join(name);
            if !f.exists() {
                std::fs::copy(&sleep, &f).unwrap();
            }
            if let Some(ago) = decoded {
                let by = Proc { exe: b"/usr/bin/base64".to_vec(), ..auditd_modular::procs::nobody(1) };
                made.lock().unwrap().writes(kernel_id(&f).unwrap(), &by, Whose::Packaged, now() - ago);
            }
            let mut c = std::process::Command::new(&f).arg("5").spawn().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(100));
            let r = read_process(c.id() as i32).and_then(|p| w.start(&Start { p, before: None }));
            let _ = c.kill();
            let _ = c.wait();
            r
        };
        // a multi-call program refuses another name: then there is no process, and nothing to test here
        if let Some(r) = go("kworker", Some(0)) {
            assert!(r.contains("signs=renamed_copy,made_decoded kind=file") && r.contains(" original=") && r.contains(" maker=\"/usr/bin/base64\" maker_pid=1 "), "{}", r);
            assert!(go("kworker", Some(0)).is_none(), "told twice");
            assert!(go("photo.jpg", None).unwrap().contains("signs=false_type,renamed_copy kind"));
            // what was decoded then had this number, and is deleted
            assert!(go("ksoftirqd", Some(1_000_000_000)).unwrap().contains("signs=renamed_copy kind"));
            // the name of an interpreter does not make it one: "5" is no script of it, and no class
            for name in ["python3", "sh", "gawk", "java", "jshell"] {
                let r = go(name, None).unwrap_or_default();
                assert!(r.contains("renamed_copy") && r.contains(&format!(" kind=file file=\"{}\" ", d.join(name).display())), "{}: {}", name, r);
            }
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_path_that_was_too_long_to_be_told() {
        use auditd_modular::cmdline::Line;
        let mut w = Programs::new(vec![], Default::default());
        let mut go = |exe: &str| {
            let p = Proc { exe: exe.into(), file: Some((1, 1)), at: At::Elsewhere, line: Some(Line::told(b"x\0", false)), ..auditd_modular::procs::nobody(5_000_040) };
            w.start(&Start { p, before: None })
        };
        // it is gone, and only the name of its file is known
        let r = go(".../sort").unwrap_or_default();
        assert!(r.starts_with("PROGRAM signs=installed_name kind=file file=\".../sort\" "), "{}", r);
        assert!(go("sort").is_none() && go(".../x").is_none());
    }

    /// A jar is looked at as a script is, and a directory with classes by its path alone.
    #[test]
    fn what_java_runs() {
        use auditd_modular::cmdline::Line;
        // a file of a package with the name, for want of the program
        let exe = "/usr/share/bash-completion/completions/java";
        let mut w = Programs::new(vec![], Default::default());
        if w.packages.has(exe) != Some(true) {
            eprintln!("not tested: no package has {} here", exe);
            return;
        }
        for (line, says) in [
            ("java -cp /var/tmp/.x:/a Who", "signs=hidden_path kind=script file=\"/var/tmp/.x\""), ("java -jar /var/tmp/.x/a.jar", "signs=hidden_path kind=script file=\"/var/tmp/.x/a.jar\""),
            ("java -jar /var/tmp/none/sort", "signs=installed_name kind=script file=\"/var/tmp/none/sort\""), ("java --source 21 /var/tmp/none/x.txt", "signs=false_type kind=script file=\"/var/tmp/none/x.txt\""),
            // the directory with a class can be called as it likes; a jar is a .zip; of the program that runs, or of a jar of a package, only what comes beside it is of none
            ("java -cp /var/tmp/none/sort Who", ""), ("java -jar /var/tmp/none/x.zip", ""), ("java -javaagent:/var/tmp/.x/a.jar -version", ""), ("java -javaagent:/var/tmp/.x/a.jar -jar /usr/bin/env", ""),
            ("java -version", ""), ("java -jar /usr/bin/env", ""),
        ] {
            let p = Proc { exe: exe.into(), file: id_of(exe), cwd: Some(b"/".to_vec()), line: Some(Line::told(format!("{} ", line).replace(' ', "\0").as_bytes(), false)), ..auditd_modular::procs::nobody(5_000_041) };
            let r = w.start(&Start { p, before: None }).unwrap_or_default();
            assert!(if says.is_empty() { r.is_empty() } else { r.starts_with(&format!("PROGRAM {} ", says)) }, "{}: {}", line, r);
        }
    }

    #[test]
    fn order_of_directories() {
        let p: Vec<String> = ["/usr/local/bin", "/usr/bin"].iter().map(|s| s.to_string()).collect();
        assert!(first_in_path(&p, "/usr/local/bin", "/usr/bin") && !first_in_path(&p, "/usr/bin", "/usr/bin") && !first_in_path(&p, "/tmp", "/usr/bin"));
    }
}
