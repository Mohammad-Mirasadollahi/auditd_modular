//! The process behind a hit, and whether its program belongs to the system.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::time::{Duration, Instant};
pub(crate) use auditd_modular::process::{read_process, text, Proc};
pub(crate) use auditd_modular::whose::{listed, whose, Whose};
use auditd_modular::package::Packages;
use auditd_modular::process::{id_of, kernel_id};
use auditd_modular::program::by_arguments;
use auditd_modular::procs::{nobody, Procs};
use auditd_modular::starts::{Began, Did, Id};
use crate::files::Seen;
use crate::SURVEY_KINDS;

/// Programs that list processes as their work; a path that ends with "/" or "-" is the start of several.
const KNOWN: &[&str] = &[
    "/usr/bin/ps", "/usr/bin/top", "/usr/bin/htop", "/usr/bin/atop", "/usr/bin/btop", "/usr/bin/pgrep", "/usr/bin/pkill", "/usr/bin/pidwait",
    "/usr/bin/pidof", "/usr/sbin/killall5", "/usr/bin/pstree", "/usr/bin/pstree.x11", "/usr/bin/killall", "/usr/bin/fuser", "/usr/bin/lsof",
    "/usr/sbin/lsof", "/usr/bin/ss", "/usr/sbin/ss", "/usr/bin/w", "/usr/bin/w.procps", "/usr/bin/uptime", "/usr/bin/vmstat", "/usr/bin/lsns",
    "/usr/bin/pidstat", "/usr/sbin/iotop", "/usr/lib/systemd/", "/usr/bin/systemctl", "/usr/bin/systemd-cgls", "/usr/bin/systemd-cgtop",
    "/usr/sbin/laurel", "/usr/local/sbin/laurel", "/usr/local/sbin/auditd-modular-",
];
/// A process is looked at again after this long, or when it runs another program
const FRESH: Duration = Duration::from_secs(5);
/// Nanoseconds after its start, when this watcher is woken for it: 0.2 to 2 ms (lab), more on a busy host
const AT_ONCE: u64 = 20_000_000;
/// Of so many processes, so many programs before the last two are kept until the queue of opens is read (a name has up to 4 096 bytes)
const MANY: usize = 256;
const MORE: usize = 8;

/// What such a program opens is not told.
fn installed(w: Whose) -> bool {
    matches!(w, Whose::Known | Whose::Packaged)
}

pub(crate) struct Processes {
    ignore: Vec<String>,
    packages: Packages,
    procs: Procs,
    looked: HashMap<i32, (Instant, Whose)>,
    /// process -> the programs it had before the last two, which Procs knows, the first one first
    more: HashMap<i32, Vec<Began>>,
}

impl Processes {
    pub(crate) fn new(ignore: Vec<String>) -> Processes {
        Processes { ignore, packages: Packages::new(), procs: Procs::of_interpreters(), looked: HashMap::new(), more: HashMap::new() }
    }

    /// Who was made and what was started: it tells what a process was that is gone.
    pub(crate) fn did(&mut self, d: Did) {
        match &d {
            Did::Born { new, .. } => {
                self.looked.remove(new);
                self.more.remove(new);
            }
            Did::Exec(b) => {
                self.looked.remove(&b.pid);
                if let Some(old) = self.procs.last_two(b.pid).nth(1).filter(|_| self.more.len() < MANY || self.more.contains_key(&b.pid)) {
                    let more = self.more.entry(b.pid).or_default();
                    if more.len() >= MORE {
                        more.remove(0);
                    }
                    more.push(old.clone());
                }
            }
            Did::Lost => {
                self.looked.clear();
                self.more.clear();
            }
        }
        self.procs.did(d);
    }

    /// The process of a thread and whose program it runs.
    pub(crate) fn look(&mut self, tid: i32, comm: &[u8]) -> (Proc, Whose) {
        let mut p = self.procs.look(tid);
        if p.comm.is_empty() {
            p.comm = comm.to_vec();
        }
        if let Some((_, w)) = self.looked.get(&tid).filter(|l| l.0.elapsed() < FRESH) {
            return (p, *w);
        }
        if self.looked.len() >= 1024 {
            self.looked.retain(|_, v| v.0.elapsed() < FRESH);
            if self.looked.len() >= 8192 {
                self.looked.clear();
            }
        }
        let w = self.whose(&p);
        self.looked.insert(tid, (Instant::now(), w));
        (p, w)
    }

    /// Who made a process that is gone, and whether that one runs the same program since. None: not known.
    pub(crate) fn maker(&self, pid: i32) -> Option<(i32, bool)> {
        let (maker, at) = self.procs.maker(pid)?;
        Some((maker, self.procs.started(maker).map_or(true, |b| b.at < at)))
    }

    /// What a process was before it started the program that it runs now, if that was after `since` (starts::now()). Without a program: it is older than
    /// this one.
    pub(crate) fn before(&mut self, tid: i32, since: u64) -> Option<(Proc, Whose)> {
        let pid = self.procs.pid_of(tid);
        let at = self.procs.started(pid).map(|b| b.at).filter(|at| *at > since)?;
        Some(self.at(pid, at - 1))
    }

    /// What a process was at a time (starts::now()).
    pub(crate) fn at(&mut self, pid: i32, at: u64) -> (Proc, Whose) {
        let p = self.procs.at(pid, at);
        let w = self.whose(&p);
        (p, w)
    }

    /// The queue of opens was read at `now`, and all of it was told: what a process was before that does not matter any more. Some starts that are
    /// known by now came after it.
    pub(crate) fn all_told(&mut self, now: u64) {
        let procs = &self.procs;
        self.more.retain(|pid, more| {
            let mut last = procs.last_two(*pid).peekable();
            if last.peek().is_none() || last.any(|b| b.at <= now) {
                return false;
            }
            more.drain(..more.iter().rposition(|b| b.at <= now).unwrap_or(0));
            true
        });
    }

    /// Who opened the files of which a queue tells for this process. It was read at `now`, and before that at `since`; `tells`: Files::tells(). Each
    /// program that the process started since then has its place in the queue. What came before the last ten of them is of nobody.
    pub(crate) fn openers(&mut self, pid: i32, queue: &[Seen], since: u64, now: u64, tells: impl Fn(Id) -> bool) -> Vec<(&'static str, Proc, Whose)> {
        // the last one first: when it started, and how much of the queue came before that (None: not known)
        let more = self.more.get(&pid).into_iter().flatten().rev();
        let mut starts: Vec<(u64, Option<usize>)> = self.procs.last_two(pid).chain(more).take_while(|b| b.at > since).map(|b| {
            let file = b.then.as_ref().map(|t| t.file).or_else(|| kernel_id(OsStr::from_bytes(&b.path)).filter(|_| b.path.starts_with(b"/")));
            let told = file.map_or(true, &tells);
            let place = queue.iter().rposition(|s| matches!(s, Seen::Started(n) if told && file.map_or(true, |f| f.1 as u32 == *n)));
            (b.at, match place {
                Some(i) => Some(i + 1),
                // it was opened after the queue was read, or before that was read the last time
                None if b.at > now => Some(queue.len()),
                None => told.then_some(0),
            })
        }).collect();
        // several starts of one file (env and printf can be one: the coreutils) are one event, where the first was
        let mut last = 0;
        for (_, place) in starts.iter_mut().rev() {
            *place = place.filter(|p| last == 0 || *p > last);
            last = place.unwrap_or(last);
        }
        // the last moment of the program that starts[n] began
        let until = |n: usize| starts[..n].last().map_or(now, |s| s.0 - 1);
        let mut was = Vec::new();
        // (kind, by whom, and how many programs were started after that one)
        let mut out: Vec<(&'static str, usize, usize)> = Vec::new();
        for (i, s) in queue.iter().enumerate() {
            let Seen::Opened(k) = s else { continue };
            // before these it was, and after starts[by]
            let mut by = starts.iter().rposition(|s| s.1.map_or(false, |p| i < p)).map_or(0, |n| n + 1);
            let mut who = self.was(pid, until(by), now, &mut was);
            // where the queue does not tell when that was, it may have been the program before it
            while let Some((at, None)) = starts.get(by) {
                let before = self.was(pid, at - 1, now, &mut was);
                // that of an installed program says nothing. One that changes to another user, and then starts a program of that user, opens these two
                if !(installed(was[who].2) || matches!(*k, "users" | "groups") && now.saturating_sub(*at) < AT_ONCE && installed(was[before].2)) {
                    break;
                }
                (who, by) = (before, by + 1);
            }
            out.push((k, who, by));
        }
        // a program from elsewhere that started just now may have asked for what the installed one before it had opened: that is no event of its own. All
        // kinds together are a survey
        for n in (0..starts.len()).filter(|n| starts[*n].0 <= now && now - starts[*n].0 < AT_ONCE) {
            if out.iter().filter(|o| o.2 >= n).map(|o| o.0).collect::<HashSet<_>>().len() >= SURVEY_KINDS {
                let who = self.was(pid, until(n), now, &mut was);
                if was[who].2 == Whose::Foreign {
                    out.iter_mut().filter(|o| o.2 > n && installed(was[o.1].2)).for_each(|o| (o.1, o.2) = (who, n));
                }
            }
        }
        out.into_iter().map(|(k, i, _)| (k, was[i].1.clone(), was[i].2)).collect()
    }

    /// What a process was at a time, as an index into `known`.
    fn was(&mut self, pid: i32, at: u64, now: u64, known: &mut Vec<(u64, Proc, Whose)>) -> usize {
        if let Some(i) = known.iter().position(|k| k.0 == at) {
            return i;
        }
        // nearly all are installed programs that still run, and not one that was started after that
        let same = |s: &Processes| s.procs.started(pid).map_or(true, |b| {
            b.at <= now && b.then.as_ref().map_or(true, |t| id_of(format!("/proc/{}/exe", pid)).map(|f| f.1) == Some(t.file.1))
        });
        let (p, w) = if let Some(w) = (at == now).then(|| self.installed(pid)).flatten().filter(|_| same(self)) {
            (nobody(pid), w)
        } else if let Some(b) = self.more.get(&pid).filter(|_| !self.procs.last_two(pid).any(|b| b.at <= at)).and_then(|m| m.iter().rev().find(|b| b.at <= at)) {
            let p = self.procs.then(b);
            let w = self.whose(&p);
            (p, w)
        } else {
            self.at(pid, at)
        };
        known.push((at, p, w));
        known.len() - 1
    }

    /// Whose program a thread runs, when it is an installed one and its arguments do not matter: nearly always, and a tenth of the work of look().
    /// None: look() has to tell it.
    pub(crate) fn installed(&mut self, tid: i32) -> Option<Whose> {
        let link = format!("/proc/{}/exe", tid);
        let path = std::fs::read_link(&link).ok()?;
        let path = path.to_str()?;
        // the host's own file at this path
        if by_arguments(path) || id_of(&link)? != id_of(path)? {
            return None;
        }
        if listed(path, &[KNOWN], &self.ignore) {
            return Some(Whose::Known);
        }
        (self.packages.has(path) == Some(true)).then_some(Whose::Packaged)
    }

    pub(crate) fn whose(&mut self, p: &Proc) -> Whose {
        whose(p, &mut self.packages, &[KNOWN], &self.ignore)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use auditd_modular::starts::{now, Then};

    /// The process i32::MAX, which is never alive, started this program, as a kernel tells it that knows only the path, or that knows
    /// the arguments too.
    pub(crate) fn exec(path: &str, script: Option<&str>) -> Did {
        let then = script.map(|s| Then { ppid: 1, uid: 1000, auid: 1000, ses: 3, comm: b"python3".to_vec(), file: (1, 1), root: (1, 2), cwd: (1, 3), from: 1,
                                         args: format!("python3\0{}\0", s).into_bytes(), cut: false, name: Vec::new(), dir: Vec::new() });
        Did::Exec(Box::new(Began { at: now(), pid: i32::MAX, path: path.into(), then }))
    }

    #[test]
    fn who_opened_a_file() {
        use crate::files::Seen::{Opened as O, Started as S};
        const P: i32 = i32::MAX;
        // the queue tells the file system 1
        fn ask(s: &mut Processes, queue: &[Seen], since: u64, now: u64) -> Vec<String> {
            let short = |p: Proc| String::from_utf8(p.exe.rsplit(|b| *b == b'/').next().unwrap().to_vec()).unwrap();
            s.openers(P, queue, since, now, |f| f.0 == 1).into_iter().map(|(k, p, _)| format!("{} {}", k, short(p))).collect()
        }
        let started = |path: &str, file: Id| {
            let Did::Exec(mut b) = exec(path, Some("x")) else { unreachable!() };
            b.then = b.then.map(|t| Then { file, ..t });
            Did::Exec(b)
        };
        let at = |s: &Processes| s.procs.started(P).unwrap().at;
        let two = [O("users"), O("groups")];
        let mut s = Processes::new(vec![]);
        let since = now();
        assert_eq!(ask(&mut s, &two, since, now()), ["users ", "groups "]); // it started none: nobody knows it
        // one that changes to another user, and then starts a script
        s.did(started("/usr/bin/setpriv", (1, 1)));
        let between = now();
        s.did(started("/bin/bash", (1, 2)));
        let end = now();
        let queue = [S(1), O("users"), O("groups"), S(9), S(2), O("network"), O("users")];
        assert_eq!(ask(&mut s, &queue, since, end), ["users setpriv", "groups setpriv", "network bash", "users bash"]);
        // a part of it was read before: the start of the script, of both, or nothing that is known now
        assert_eq!(ask(&mut s, &queue[1..], between, end), ["users setpriv", "groups setpriv", "network bash", "users bash"]);
        assert_eq!((ask(&mut s, &two, since, end), ask(&mut s, &two, end, end)), (vec!["users bash".to_string(), "groups bash".into()], vec!["users bash".into(), "groups bash".into()]));
        // read while the script was being started, and after a program that could not be started
        assert_eq!(ask(&mut s, &queue[..5], since, between), ["users setpriv", "groups setpriv"]);
        assert_eq!(ask(&mut s, &[O("users"), S(8), O("groups"), S(7)], since, between), ["users setpriv", "groups setpriv"]);
        assert_eq!(ask(&mut s, &[S(1), O("users"), S(8), S(2), O("groups"), S(8)], since, end), ["users setpriv", "groups bash"]);
        // a third one, and many more
        s.did(started("/usr/bin/id", (1, 3)));
        let queue = [S(1), O("users"), S(2), O("groups"), S(3), O("network")];
        assert_eq!(ask(&mut s, &queue, since, now()), ["users setpriv", "groups bash", "network id"]);
        for n in 10..11 + MORE as u64 {
            s.did(started("/usr/bin/id", (1, n)));
        }
        assert_eq!(ask(&mut s, &queue, since, now()), ["users ", "groups ", "network id"]);
        assert_eq!(s.more[&P].len(), MORE);
        // what was started after the reading is for the next one, and what the process was then too
        let times: Vec<u64> = s.more[&P].iter().map(|b| b.at).collect();
        s.all_told(times[3]);
        assert_eq!(s.more[&P].iter().map(|b| b.at).collect::<Vec<_>>(), times[3..]);
        s.all_told(now());
        assert!(s.more.is_empty());
        assert_eq!(ask(&mut s, &[O("users"), S(9 + MORE as u32), O("groups"), S(10 + MORE as u32), O("network")], since, now()), ["users ", "groups id", "network id"]);
        // the same file as before that: its start is no event of its own. The program of nobody is told
        s.did(started("/tmp/app", (1, 4)));
        let since = now();
        s.did(started("/usr/bin/printf", (1, 3)));
        assert_eq!(ask(&mut s, &[S(3), S(4), O("users"), O("network")], between, now()), ["users app", "network app"]);
        assert_eq!(ask(&mut s, &[O("users"), S(3), O("network")], since, now()), ["users app", "network printf"]);
        // one that the queue does not tell, and which is installed
        s.did(started("/tmp/app", (1, 4)));
        let (since, after) = (now(), at(&s));
        s.did(started("/usr/bin/true", (2, 5)));
        assert_eq!((ask(&mut s, &two, since, now()), ask(&mut s, &two, since, after)), (vec!["users app".to_string(), "groups app".into()], vec!["users app".into(), "groups app".into()]));
        // ... which is of nobody: soon after its start, users and groups are what the installed one before it wanted
        s.did(started("/usr/bin/setpriv", (1, 1)));
        let since = now();
        s.did(started("/mnt/new/app", (2, 6)));
        let of = |s: &mut Processes, after: u64| ask(s, &[O("users"), O("groups"), O("network")], since, at(s) + after);
        assert_eq!(of(&mut s, 1000), ["users setpriv", "groups setpriv", "network app"]);
        assert_eq!(of(&mut s, AT_ONCE), ["users app", "groups app", "network app"]);
        // a kernel that tells only the path
        s.did(exec("/usr/bin/true", None));
        let mine = kernel_id("/usr/bin/true").unwrap().1 as u32;
        let end = now();
        assert_eq!(s.openers(P, &[O("users"), S(mine), O("groups")], since, end, |_| true).into_iter().map(|o| o.1.exe.ends_with(b"/app")).collect::<Vec<_>>(), [true, false]);
        // all kinds together, and a program of nobody that has just started: what it opens as well is no event of its own
        s.did(started("/usr/bin/setpriv", (1, 1)));
        let since = now();
        s.did(started("/tmp/survey", (1, 7)));
        let all = [O("users"), O("groups"), S(7), O("network"), O("system"), O("mounts")];
        let of = |s: &mut Processes, n: usize, after: u64| ask(s, &all[..n], since, at(s) + after).into_iter().filter(|o| o.ends_with(" survey")).count();
        assert_eq!([(6, 1000), (6, AT_ONCE), (5, 1000)].map(|(n, after)| of(&mut s, n, after)), [5, 3, 2]);
        // ... which has ended by then
        s.did(started("/usr/bin/id", (1, 3)));
        let end = at(&s) + 1000;
        assert_eq!(ask(&mut s, &[&all[..], &[S(3), O("logs")]].concat(), since, end), ["users survey", "groups survey", "network survey", "system survey", "mounts survey", "logs id"]);
        assert_eq!(ask(&mut s, &[&all[..5], &[S(3), O("mounts")]].concat(), since, end)[..3], ["users setpriv", "groups setpriv", "network survey"]);
    }

    #[test]
    fn whose_program() {
        let me = read_process(std::process::id() as i32).unwrap();
        let mut s = Processes::new(vec![]);
        assert_eq!(s.whose(&me), Whose::Foreign); // the test binary
        let path_of_me = String::from_utf8(me.exe.clone()).unwrap();
        assert_eq!(Processes::new(vec![path_of_me.clone()]).whose(&me), Whose::Known);
        // the path of a known program with another file behind it
        let mut p = me.clone();
        p.exe = b"/usr/bin/ps".to_vec();
        assert_eq!(s.whose(&p), Whose::Foreign);
        p.file = None; // ending
        assert_eq!(s.whose(&p), Whose::Known);
        // gone: the path of its exec, never its comm (a program can be called ps)
        let (g, w) = s.look(i32::MAX, b"ps");
        assert_eq!((w, g.fields().contains("ppid=unknown uid=unknown")), (Whose::Packaged, true));
        for (path, w) in [("/tmp/ps", Whose::Foreign), ("./ps", Whose::Foreign), ("/usr/bin/ps", Whose::Known), ("/bin/sh", Whose::Shell)] {
            s.did(exec(path, None));
            assert_eq!(s.look(i32::MAX, b"ps").1, w, "{}", path);
        }
        // the short way: the same answer, or none
        assert_eq!((s.installed(me.pid), s.installed(i32::MAX)), (None, None));
        assert_eq!(Processes::new(vec![path_of_me.clone()]).installed(me.pid), Some(Whose::Known));
        for (exe, w) in [("/bin/sh", None), ("/usr/bin/tail", Some(Whose::Packaged)), ("/usr/bin/top", Some(Whose::Known))] {
            let Ok(mut c) = std::process::Command::new(exe).args(if exe == "/usr/bin/tail" { &["-f", "/dev/null"][..] } else { &[] })
                .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn() else { continue };
            // spawn() returns while the kernel is still in the middle of the exec
            let mut p = read_process(c.id() as i32);
            while p.as_ref().map_or(!exe.ends_with("top"), |p| p.file == me.file) {
                std::thread::sleep(Duration::from_millis(1));
                p = read_process(c.id() as i32);
            }
            let got = (s.installed(c.id() as i32), p.map(|p| s.whose(&p)));
            let _ = c.kill();
            let _ = c.wait();
            // top ends without a terminal, perhaps before it was looked at
            assert!(got == (w, w) || (w.is_none() && got == (None, Some(Whose::Shell))) || exe.ends_with("top"), "{} {:?}", exe, got);
        }
        // an interpreter that is gone: the script of its exec, one for each script
        let mut look = |script: &str| { s.did(exec("/usr/bin/python3", Some(script))); s.look(i32::MAX, b"") };
        let (a, b) = (look("a.py"), look("b.py"));
        assert_eq!((a.1, b.1), (Whose::Foreign, Whose::Foreign));
        assert!(a.0.same() != b.0.same() && a.0.names().starts_with("state=gone "));
        assert_eq!(look("/usr/share/no such script").1, Whose::Foreign);
    }
}
