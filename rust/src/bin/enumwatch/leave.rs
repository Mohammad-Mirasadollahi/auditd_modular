//! What the kernel leaves out of an event for a while. A program that asks for the same all the time (a monitoring agent that lists the
//! processes, a debugger that reads the memory of a program, a service that connects to its database) has said with the first few what there is
//! to say; each further one would wake this watcher for nothing.
//!
//! It ends by itself after a while, and at once when the thread starts another program.
//! The probe for that wakes the watcher for the programs from elsewhere than the installed ones as well: files.rs has to know then what the same
//! process has opened before.
//! Sources: https://docs.kernel.org/trace/fprobetrace.html (probes on tracepoints, Linux 6.5), https://docs.kernel.org/trace/events.html (filters).

use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};
use auditd_modular::process::id_of;
use auditd_modular::tracefs::Tracefs;

/// Heard so many times within WINDOW: often
pub(crate) const OFTEN: u32 = 5;
pub(crate) const WINDOW: Duration = Duration::from_secs(10);
/// In one event, and in all (one of MEMORY counts twice there): the kernel takes a filter of a page
const MAX: usize = 48;
const MAX_ALL: usize = 128;
const MAX_HEARD: usize = 4096;
/// Most programs end sooner: for them no filter is written. Nor is one written more often: the kernel waits for all processors each time
const APART: Duration = Duration::from_millis(200);
/// The probe for a program that starts, with the first 8 bytes of its path. Not the path: a newline in it would begin a line of the trace, with all that
/// somebody wants to have told there
pub(crate) const START: &str = "start";
pub(crate) const START_ARGS: &str = "sched_process_exec a=+0(bprm->filename):x32 b=+4(bprm->filename):x32";
/// The kernel's own event, where that probe cannot be had
const EXEC: &str = "sched/sched_process_exec";
/// The event of a thread that reads the memory of a process
pub(crate) const MEMORY: &str = "act_mem";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    /// 0: any thread
    thread: i32,
    event: &'static str,
    /// the process whose memory it reads, or the inode of a socket; 0: the event alone
    object: u64,
}

impl Key {
    fn condition(&self) -> String {
        match (self.thread, self.object) {
            (t, 0) => format!("common_pid != {}", t),
            (0, ino) => format!("ino != {}", ino),
            (t, p) => format!("(common_pid != {} || target != {})", t, p),
        }
    }
}

/// All keys of a thread.
fn of(thread: i32) -> std::ops::RangeInclusive<Key> {
    Key { thread, event: "", object: 0 }..=Key { thread, event: "\u{10ffff}", object: u64::MAX }
}

struct Out {
    from: Instant,
    until: Instant,
    on: bool,
    /// only as long as the thread runs this program
    file: Option<(u64, u64)>,
}

/// The condition of START for a program from elsewhere than the installed ones. The loader is one that fanotify does not tell when it is started itself.
pub(crate) fn elsewhere() -> String {
    let n = |s: &[u8; 4]| format!("0x{:x}", u32::from_ne_bytes(*s));
    let (a, b) = (|s| format!("a != {}", n(s)), |s| format!("b == {}", n(s)));
    format!("(({} || {}) && {} && {} && ({} || {} || {}))", a(b"/usr"), b(b"/loc"), a(b"/bin"), a(b"/sbi"), a(b"/lib"), b(b"64/l"), b(b"/ld-"))
}

#[derive(Default)]
pub(crate) struct Leave {
    heard: BTreeMap<Key, (Instant, u32)>,
    out: BTreeMap<Key, Out>,
    /// the processes whose memory was read: when one of them starts a program, it holds something else
    read: HashSet<i32>,
    /// event -> the condition it has now beside its own; START -> the whole of it
    set: BTreeMap<&'static str, String>,
    /// START is there, and tells the programs from elsewhere
    probe: bool,
    /// one was taken back before its time
    back: bool,
    written: Option<Instant>,
}

impl Leave {
    /// START is on, with the condition elsewhere().
    pub(crate) fn of_probe() -> Leave {
        Leave { probe: true, set: BTreeMap::from([(START, elsewhere())]), ..Leave::default() }
    }

    /// It was heard: how many times within WINDOW.
    pub(crate) fn heard(&mut self, event: &'static str, thread: i32, object: u64) -> u32 {
        if self.heard.len() >= MAX_HEARD {
            self.tidy();
            if self.heard.len() >= MAX_HEARD {
                self.heard.clear();
            }
        }
        if event == MEMORY {
            self.read.insert(object as i32);
        }
        let e = self.heard.entry(Key { thread, event, object }).or_insert((Instant::now(), 0));
        if e.0.elapsed() >= WINDOW {
            *e = (Instant::now(), 0);
        }
        e.1 += 1;
        e.1
    }

    pub(crate) fn tidy(&mut self) {
        self.heard.retain(|_, v| v.0.elapsed() < WINDOW);
        if !self.read.is_empty() {
            self.read = self.heard.keys().chain(self.out.keys()).filter(|k| k.event == MEMORY).map(|k| k.object as i32).collect();
        }
    }

    /// To be left out for so long.
    pub(crate) fn out(&mut self, event: &'static str, thread: i32, object: u64, long: Duration, file: Option<(u64, u64)>) {
        let count = |event: &str| self.out.keys().filter(|k| k.event == event).count();
        if self.out.len() + count(MEMORY) < MAX_ALL && count(event) < MAX {
            let from = Instant::now() + APART;
            self.out.insert(Key { thread, event, object }, Out { from, until: from + long, on: false, file });
        }
    }

    /// The thread runs another program, or its number belongs to another one. True: somebody read the memory of the one before.
    pub(crate) fn other_program(&mut self, thread: i32) -> bool {
        // hardly ever anything: this is asked for each program that starts on the host
        for k in self.heard.range(of(thread)).map(|x| *x.0).collect::<Vec<_>>() {
            self.heard.remove(&k);
        }
        for k in self.out.range(of(thread)).map(|x| *x.0).collect::<Vec<_>>() {
            self.out.remove(&k);
            self.back = true;
        }
        let read = self.read.remove(&thread);
        if read {
            let other = |k: &Key| k.event != MEMORY || k.object != thread as u64;
            self.heard.retain(|k, _| other(k));
            self.only(|k, _| other(k));
        }
        read
    }

    /// All sockets are heard again.
    pub(crate) fn sockets_again(&mut self) {
        let other = |k: &Key| k.thread != 0 || k.object == 0;
        self.heard.retain(|k, _| other(k));
        self.only(|k, _| other(k));
    }

    /// Those that are left out as long as a thread runs a program: it may run another one although nobody said so.
    pub(crate) fn look(&mut self) {
        self.only(|k, o| o.file.is_none() || id_of(format!("/proc/{}/exe", k.thread)) == o.file);
    }

    fn only(&mut self, keep: impl Fn(&Key, &Out) -> bool) {
        let n = self.out.len();
        self.out.retain(|k, o| keep(k, o));
        self.back |= self.out.len() != n;
    }

    /// (event, condition) of those that have to be written.
    fn news(&mut self) -> Vec<(&'static str, String)> {
        let now = Instant::now();
        let heard = &mut self.heard;
        self.out.retain(|k, o| {
            if o.until <= now {
                // counted from zero again
                heard.remove(k);
                return false;
            }
            if !o.on && o.from <= now {
                o.on = true;
                return k.thread == 0 || std::path::Path::new(&format!("/proc/{}", k.thread)).exists();
            }
            true
        });
        let mut all: BTreeMap<&'static str, Vec<String>> = self.set.keys().filter(|e| **e != START).map(|e| (*e, Vec::new())).collect();
        let mut threads: Vec<i32> = Vec::new();
        let mut elsewhere = self.probe.then(elsewhere);
        for (k, _) in self.out.iter().filter(|x| x.1.on) {
            if k.event == START {
                elsewhere = None;
                continue;
            }
            all.entry(k.event).or_default().push(k.condition());
            if k.thread != 0 {
                threads.push(k.thread);
            }
            if k.event == MEMORY {
                threads.push(k.object as i32);
            }
        }
        threads.sort_unstable();
        threads.dedup();
        let starts: Vec<String> = threads.iter().map(|t| format!("common_pid == {}", t)).chain(elsewhere).collect();
        // first the starts of programs of the threads that are not heard from now on
        let mut want = vec![(START, starts.join(" || "))];
        want.extend(all.into_iter().map(|(e, c)| (e, c.join(" && "))));
        want.retain(|(e, c)| self.set.get(e).map_or(!c.is_empty(), |s| s != c));
        want
    }

    /// Writes the filters that changed. `own`: the condition that an event has anyway.
    pub(crate) fn write(&mut self, t: &Tracefs, own: impl Fn(&str) -> &'static str) {
        if self.next().map_or(true, |n| n > Instant::now()) {
            return;
        }
        self.back = false;
        for (event, c) in self.news() {
            self.written = Some(Instant::now());
            let done = if event != START { t.filter(event, &condition(own(event), &c)) } else { self.starts(t, &c) };
            if done.is_ok() {
                self.set.insert(event, c);
                continue;
            }
            if event == START {
                // then nobody can be left out. The kernel lets everything pass after a condition that it does not take
                let _ = self.starts(t, "");
                self.set.insert(START, String::new());
                self.only(|_, _| false);
                break;
            }
            // the kernel lets everything pass after a condition that it does not take
            let _ = t.filter(event, &condition(own(event), ""));
            self.set.insert(event, String::new());
            self.only(|k, _| k.event != event);
        }
    }

    /// The starts of programs that are told from now on: "" none.
    fn starts(&self, t: &Tracefs, c: &str) -> std::io::Result<()> {
        match (self.probe, c) {
            (true, "") => t.disable_one(START),
            (true, c) => t.filter(START, c).and_then(|_| t.enable_one(START)),
            (false, "") => t.disable_system(EXEC),
            (false, c) => t.filter_system(EXEC, c).and_then(|_| t.enable_system(EXEC)),
        }
    }

    /// When write() has something to do. None: nothing is left out.
    pub(crate) fn next(&self) -> Option<Instant> {
        let due = if self.back { Some(Instant::now()) } else { self.out.values().map(|o| if o.on { o.until } else { o.from }).min() }?;
        Some(self.written.map_or(due, |w| due.max(w + APART)))
    }
}

#[cfg(test)]
impl Leave {
    /// When the last one ends.
    pub(crate) fn until(&self) -> Option<Instant> {
        self.out.values().map(|o| o.until).max()
    }
}

/// "0": none
fn condition(own: &str, more: &str) -> String {
    let all: Vec<&str> = [own, more].into_iter().filter(|c| !c.is_empty()).collect();
    if all.is_empty() { "0".into() } else { all.join(" && ") }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LONG: Duration = Duration::from_secs(600);

    /// As if APART had passed
    fn on(l: &mut Leave) {
        l.out.values_mut().for_each(|o| o.from = Instant::now());
        l.written = None;
    }

    #[test]
    fn often_and_out() {
        let me = std::process::id() as i32;
        let mut l = Leave::default();
        assert_eq!([l.heard("list", me, 0), l.heard("list", me, 0), l.heard("list", 1, 0), l.heard("mounts_open", me, 0), l.heard("act_mem", me, 5)], [1, 2, 1, 1, 1]);
        assert!(l.next().is_none() && l.news().is_empty());
        l.out("list", me, 0, LONG, None);
        l.out("list", i32::MAX, 0, LONG, None); // ends before a filter is written
        l.out("act_mem", 1, 5, LONG, None);
        l.out("act_agent", 0, 77, LONG, None);
        l.out("act_agent", 0, 5, LONG, None);
        assert!(l.news().is_empty() && l.next().unwrap() > Instant::now());
        on(&mut l);
        // that of a reader, and that of the one whose memory it reads
        let threads = format!("common_pid == 1 || common_pid == 5 || common_pid == {}", me);
        let want = [(START, threads), ("act_agent", "ino != 5 && ino != 77".into()), ("act_mem", "(common_pid != 1 || target != 5)".into()),
                    ("list", format!("common_pid != {}", me))];
        assert_eq!(l.news(), want);
        want.into_iter().for_each(|(e, c)| drop(l.set.insert(e, c)));
        assert!(l.news().is_empty() && l.next().unwrap() > Instant::now() + LONG / 2 && l.out.len() == 4);
        // another program in one of them: heard again at once, and counted from zero
        l.other_program(me);
        assert!(l.next().unwrap() <= Instant::now());
        assert_eq!(l.news(), [(START, "common_pid == 1 || common_pid == 5".into()), ("list", "".into())]);
        assert_eq!((l.heard("list", me, 0), l.heard("act_mem", me, 5)), (1, 1));
        l.sockets_again();
        assert_eq!(l.out.len(), 1);
        // the same for the one whose memory is read, and only for that
        l.back = false;
        assert!(!l.other_program(6) && !l.back && l.other_program(5) && l.back && l.out.is_empty());
        assert_eq!((l.heard("act_mem", me, 5), l.heard("act_mem", me, 5)), (1, 2));
        l.tidy();
        assert_eq!(l.read, HashSet::from([5]));
        // its time is over
        l.out("list", 1, 0, LONG, None);
        l.out.values_mut().filter(|o| !o.on).for_each(|o| o.until = Instant::now());
        l.news();
        assert_eq!((l.out.len(), l.heard("list", 1, 0)), (0, 1));
        (2..200).for_each(|i| l.out("list", i, 0, LONG, None));
        assert_eq!(l.out.len(), MAX);
    }

    #[test]
    fn programs_from_elsewhere() {
        let me = std::process::id() as i32;
        let mut l = Leave::of_probe();
        // nothing to write as long as nobody is left out
        assert!(l.next().is_none() && l.news().is_empty());
        l.out("list", me, 0, LONG, None);
        on(&mut l);
        assert_eq!(l.news(), [(START, format!("common_pid == {} || {}", me, elsewhere())), ("list", format!("common_pid != {}", me))]);
        // too many of them: those of the threads that are left out are still told
        l.out(START, 0, 0, LONG, None);
        l.sockets_again();
        on(&mut l);
        assert_eq!(l.news()[0], (START, format!("common_pid == {}", me)));
        // and all again when that is over
        l.out.values_mut().for_each(|o| o.until = Instant::now());
        l.set = BTreeMap::from([(START, String::new())]);
        assert_eq!(l.news(), [(START, elsewhere())]);
    }

    #[test]
    fn a_thread_that_runs_another_program() {
        let mut l = Leave::default();
        let me = std::process::id() as i32;
        l.out("list", me, 0, LONG, id_of(format!("/proc/{}/exe", me)));
        l.look();
        assert!(!l.back && l.out.len() == 1);
        l.out("list", 1, 0, LONG, Some((1, 1)));
        l.look();
        assert!(l.back && l.out.len() == 1);
    }

    /// On the running kernel, when the test may (root): with the kernel's own event for a program that starts, and with the probe.
    #[test]
    fn the_kernel_takes_these_conditions() {
        if auditd_modular::tracefs::testable() {
            [false, true].into_iter().for_each(conditions);
        }
    }

    fn conditions(probe: bool) {
        let t = Tracefs::open("dynamic_events", "amod_test_leave", "amod-test-leave").unwrap();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            t.define("p:amod_test_leave/list proc_pid_readdir\n").unwrap();
            t.define("p:amod_test_leave/act_mem mm_access target=task->tgid:s32 mode=mode:x32\n").unwrap();
            t.filter("act_mem", "mode & 2").unwrap();
            t.enable_one("list").unwrap();
            if probe {
                t.define(&format!("t:amod_test_leave/{} {}\n", START, START_ARGS)).unwrap();
                t.filter(START, &elsewhere()).unwrap();
                t.enable_one(START).unwrap();
            }
            let pipe = t.pipe().unwrap();
            let mut buf = vec![0; 65536];
            let me = unsafe { libc::gettid() };
            // whether this thread listed the processes, and whether process `pid` started a program (others on the host may do so meanwhile)
            let mut heard = |pid: i32| {
                std::fs::read_dir("/proc").unwrap().count();
                let n = auditd_modular::tracefs::read_ready(pipe, &mut buf, 0).unwrap();
                let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                let has = |pid: i32, event: &str| text.lines().any(|l| l.contains(&format!("-{} ", pid)) && l.contains(event));
                (has(me, ": list: "), has(pid, if probe { ": start: " } else { ": sched_process_exec: " }))
            };
            let own = |e: &str| if e == "act_mem" { "mode & 2" } else { "" };
            let mut l = if probe { Leave::of_probe() } else { Leave::default() };
            let before = heard(me);
            // as many as there can be, with the longest numbers
            l.out("list", me, 0, LONG, None);
            (0..MAX as i32 - 1).for_each(|i| l.out("list", 4_000_000 + i, 0, LONG, None));
            (0..MAX as i32).for_each(|i| l.out("act_mem", 4_000_100 + i, 4_100_000 + i as u64, LONG, None));
            on(&mut l);
            // the others do not run
            l.out.iter_mut().for_each(|(k, o)| o.on = k.thread != me);
            l.write(&t, own);
            assert_eq!(l.out.len(), MAX + (MAX_ALL - MAX) / 2);
            let out = heard(me);
            // one that is left out starts another program
            l.only(|k, _| k.thread == me);
            let mut c = std::process::Command::new("/bin/sh").args(["-c", "read x; exec /bin/sh -c :"]).stdin(std::process::Stdio::piped()).spawn().unwrap();
            let pid = c.id() as i32;
            l.out("list", pid, 0, LONG, None);
            on(&mut l);
            l.write(&t, own);
            let still = heard(pid);
            drop(c.stdin.take());
            c.wait().unwrap();
            let ran = heard(pid);
            // not so soon after the last time
            l.other_program(me);
            l.write(&t, own);
            assert!(l.back && l.next().unwrap() > Instant::now());
            std::thread::sleep(APART);
            l.write(&t, own);
            let again = heard(me);
            l.only(|_, _| false);
            l.written = None;
            l.write(&t, own);
            let left = if probe { elsewhere() } else { String::new() };
            assert!(l.next().is_none() && l.news().is_empty() && l.set.iter().all(|(e, c)| if *e == START { *c == left } else { c.is_empty() }));
            assert_eq!([before, out, still, ran, again], [(true, false), (false, false), (false, false), (false, true), (true, false)]);
            // a program from elsewhere, and when there are too many of them
            let dir = std::env::temp_dir().join(format!("amod-elsewhere-{}", me));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::copy(std::fs::canonicalize("/bin/sh").unwrap(), dir.join("x")).unwrap();
            let mut run = |program: &str| {
                let mut c = std::process::Command::new(program).args(["-c", ":"]).current_dir(&dir).spawn().unwrap();
                c.wait().unwrap();
                heard(c.id() as i32).1
            };
            let own_path = dir.join("x").to_str().unwrap().to_string();
            let told = [run(&own_path), run("./x"), run("/bin/sh"), run("/usr/bin/sh"), {
                l.out(START, 0, 0, LONG, None);
                on(&mut l);
                l.write(&t, own);
                run(&own_path)
            }];
            std::fs::remove_dir_all(&dir).unwrap();
            unsafe { libc::close(pipe) };
            assert_eq!(told, [probe, probe, false, false, false]);
        }));
        t.close();
        assert!(r.is_ok());
    }
}
