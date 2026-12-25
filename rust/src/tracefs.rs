//! tracefs without eBPF: probes of a group of one's own (uprobe_events, kprobe_events, dynamic_events), an ftrace instance (its buffer
//! holds only these probes, and the system's main trace buffer is left alone), and its trace_pipe.
//! Sources: https://docs.kernel.org/trace/uprobetracer.html, https://docs.kernel.org/trace/kprobetrace.html,
//! https://docs.kernel.org/trace/ftrace.html ("instances", "buffer_percent").

use std::collections::HashMap;
use std::hash::Hash;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use crate::ring::{Format, Ring};

/// For all CPUs together, and the least and the most for one; events are short and read soon (ftrace's default for an instance is larger). A host
/// with many CPUs would otherwise spend a quarter of a megabyte for each of them in each instance.
const BUFFER_KB: (i64, i64, i64) = (1024, 64, 256);

/// Kilobytes for each of so many CPUs.
fn buffer_kb(cpus: i64) -> i64 {
    (BUFFER_KB.0 / cpus.max(1)).clamp(BUFFER_KB.1, BUFFER_KB.2)
}

pub struct Tracefs {
    root: PathBuf,
    /// "uprobe_events", "kprobe_events", or "dynamic_events" (every kind, also probes on tracepoints)
    file: &'static str,
    group: &'static str,
    instance: &'static str,
    /// the directory of the instance, locked (flock(2)) for as long as this program runs
    own: Option<std::fs::File>,
}

/// Is this directory one of nobody else? Then it is locked now.
fn locked(d: &std::fs::File) -> bool {
    unsafe { libc::flock(d.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 || *libc::__errno_location() != libc::EWOULDBLOCK }
}

/// Files that stop every probe of the host, and what they say when they do not (https://docs.kernel.org/trace/kprobes.html, "/sys/kernel/debug/kprobes/enabled";
/// https://docs.kernel.org/trace/ftrace.html, "ftrace_enabled": a probe at the beginning of a function is one of ftrace)
const FOR_ALL: [(&str, &str); 2] = [("/sys/kernel/debug/kprobes/enabled", "1"), ("/proc/sys/kernel/ftrace_enabled", "1")];

/// Files of an instance that decide what comes into its buffer and when its reader hears of it, besides those of its events: chosen processes only, or all but
/// these; the clock; chosen CPUs; the room (https://docs.kernel.org/trace/ftrace.html, "The File System"; the size of a part of the buffer: Linux 6.8)
const SETTINGS: [&str; 8] = ["set_event_pid", "set_event_notrace_pid", "trace_clock", "tracing_cpumask", "buffer_size_kb", "buffer_subbuf_size_kb", "buffer_percent", "options/overwrite"];

/// What is on in an instance.
#[derive(Debug, Default, PartialEq)]
pub struct Switched {
    /// each event ("GROUP/EVENT") with its condition
    pub events: Vec<(String, String)>,
    settings: Vec<(&'static str, String)>,
}

/// What was changed since the probes were switched on.
#[derive(Debug, Default, PartialEq)]
pub struct Changed {
    /// put right again
    pub again: Vec<String>,
    /// gone: the watcher has to begin anew
    pub gone: Vec<String>,
}

impl Changed {
    fn put(&mut self, what: &str, right: bool) {
        (if right { &mut self.again } else { &mut self.gone }).push(what.into());
    }
}

/// The probes of all watchers are switched off by one of these files.
pub fn off_for_all() -> Vec<&'static str> {
    FOR_ALL.iter().filter(|f| std::fs::read_to_string(f.0).map_or(false, |v| v.trim() != f.1)).map(|f| f.0).collect()
}

impl Tracefs {
    /// tracefs (/sys/kernel/tracing, or under debugfs), the probes and instance a stopped watcher left removed, and a
    /// new instance. Those of one that still runs stay: a second one that somebody starts by hand would make the first one deaf without a word.
    pub fn open(file: &'static str, group: &'static str, instance: &'static str) -> io::Result<Tracefs> {
        let root = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"].iter().map(PathBuf::from)
            .find(|p| p.join(file).exists())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no {} in /sys/kernel/tracing", file)))?;
        let mut t = Tracefs { root, file, group, instance, own: None };
        if std::fs::File::open(t.inst()).map_or(false, |d| !locked(&d)) {
            return Err(io::Error::new(io::ErrorKind::AddrInUse, format!("{} is in use by another process", instance)));
        }
        t.close();
        std::fs::create_dir(t.inst())?;
        t.own = std::fs::File::open(t.inst()).ok().filter(locked);
        t.buffer(buffer_kb(unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) }));
        Ok(t)
    }

    /// Kilobytes of the buffer of each CPU.
    pub fn buffer(&self, kb: i64) {
        let _ = std::fs::write(self.inst().join("buffer_size_kb"), kb.to_string());
    }

    /// On a host with many CPUs each has less than this at the start.
    pub fn at_least(&self, kb: i64) {
        if buffer_kb(unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) }) < kb {
            self.buffer(kb);
        }
    }

    fn inst(&self) -> PathBuf {
        self.root.join("instances").join(self.instance)
    }

    pub fn group(&self) -> &str {
        self.group
    }

    /// Wakes a reader at the first event, not when the buffer is half full (buffer_percent; absent in older kernels).
    pub fn wake_at_once(&self) {
        self.wake(0);
    }

    fn wake(&self, percent: u32) {
        let _ = std::fs::write(self.inst().join("buffer_percent"), percent.to_string());
    }

    /// What the records of an event look like.
    pub fn format(&self, event: &str) -> io::Result<Format> {
        self.format_system(&format!("{}/{}", self.group, event))
    }

    /// The same of an event of the kernel's own ("sched/sched_process_exec").
    pub fn format_system(&self, event: &str) -> io::Result<Format> {
        let f = std::fs::read_to_string(self.inst().join("events").join(event).join("format"))?;
        Format::parse(&f).ok_or_else(|| io::Error::other(format!("{}: format not understood", event)))
    }

    /// The buffers of this instance, read as the kernel has them. Their reader is woken when one is so full, in percent; 0: at the first
    /// event. (A reader of pipe() is always woken at the first event.)
    pub fn ring(&self, percent: u32) -> io::Result<Ring> {
        self.wake(percent);
        Ring::open(&self.root, &self.inst(), percent)
    }

    /// The clock of the instance's time stamps (ftrace.rst, "trace_clock").
    pub fn clock(&self, name: &str) -> io::Result<()> {
        std::fs::write(self.inst().join("trace_clock"), name)
    }

    /// One probe definition. Appends to the file (never truncates it: that would remove every probe of the system).
    pub fn define(&self, line: &str) -> io::Result<()> {
        let mut f = std::fs::OpenOptions::new().append(true).open(self.root.join(self.file))?;
        f.write_all(line.as_bytes())
    }

    /// The probes on, in this instance only.
    pub fn enable(&self) -> io::Result<()> {
        std::fs::write(self.inst().join("events").join(self.group).join("enable"), "1")
    }

    /// One probe of the group on, in this instance only.
    pub fn enable_one(&self, event: &str) -> io::Result<()> {
        std::fs::write(self.inst().join("events").join(self.group).join(event).join("enable"), "1")
    }

    pub fn disable_one(&self, event: &str) -> io::Result<()> {
        std::fs::write(self.inst().join("events").join(self.group).join(event).join("enable"), "0")
    }

    /// A condition the kernel checks before it writes an event (https://docs.kernel.org/trace/events.html, "Event filtering").
    pub fn filter(&self, event: &str, condition: &str) -> io::Result<()> {
        std::fs::write(self.inst().join("events").join(self.group).join(event).join("filter"), condition)
    }

    /// An event of the kernel's own on, in this instance only ("sched/sched_process_exec").
    pub fn enable_system(&self, event: &str) -> io::Result<()> {
        std::fs::write(self.inst().join("events").join(event).join("enable"), "1")
    }

    pub fn disable_system(&self, event: &str) -> io::Result<()> {
        std::fs::write(self.inst().join("events").join(event).join("enable"), "0")
    }

    /// The condition of an event of the kernel's own, in this instance only.
    pub fn filter_system(&self, event: &str, condition: &str) -> io::Result<()> {
        std::fs::write(self.inst().join("events").join(event).join("filter"), condition)
    }

    /// A file of an event ("GROUP/EVENT") in this instance: "enable", "filter".
    pub fn of_event(&self, event: &str, file: &str) -> String {
        std::fs::read_to_string(self.inst().join("events").join(event).join(file)).unwrap_or_default()
    }

    /// What is on in this instance now: the events of its own group, these of the kernel's own, and the settings.
    pub fn switched(&self, systems: &[&str]) -> Switched {
        let own = std::fs::read_dir(self.inst().join("events").join(self.group)).into_iter().flatten().flatten().map(|e| format!("{}/{}", self.group, e.file_name().to_string_lossy()));
        let events = own.chain(systems.iter().map(|s| s.to_string())).filter(|e| self.of_event(e, "enable").starts_with('1')).map(|e| (e.clone(), self.of_event(&e, "filter"))).collect();
        Switched { events, settings: SETTINGS.iter().filter_map(|s| Some((*s, std::fs::read_to_string(self.inst().join(s)).ok()?))).collect() }
    }

    /// Puts right what somebody has changed since switched(): one line written into a file of tracefs makes a watcher deaf. For one that uses no triggers itself.
    pub fn restore(&self, was: &Switched) -> Changed {
        let mut c = Changed::default();
        let on = self.inst().join("tracing_on");
        let off = || std::fs::read_to_string(&on).map_or(false, |o| o.trim() == "0");
        was.events.iter().for_each(|e| self.no_triggers(&e.0, &mut c));
        // At another event, or at a function, it does the same. There are thousands of them: they are looked at when something was found switched off.
        if off() || was.events.iter().any(|e| !self.of_event(&e.0, "enable").starts_with('1')) {
            self.no_others(&mut c);
        }
        for (name, value) in &was.settings {
            let (path, right) = (self.inst().join(name), || std::fs::read_to_string(self.inst().join(name)).map_or(false, |v| v == *value));
            if !right() {
                // of several words the one in brackets is the one that is chosen. A list is emptied when it is opened for that
                let _ = std::fs::write(&path, value.split_once('[').and_then(|v| v.1.split_once(']')).map_or(value.trim(), |v| v.0));
                c.put(name, right());
            }
        }
        if off() {
            c.put("tracing_on", std::fs::write(&on, "1").is_ok());
        }
        for (event, condition) in &was.events {
            let right = || self.of_event(event, "enable").starts_with('1') && self.of_event(event, "filter") == *condition;
            if !right() {
                // "none": there is no condition, and 0 takes one away
                let text = Some(condition.trim()).filter(|t| *t != "none").unwrap_or("0");
                let _ = std::fs::write(self.inst().join("events").join(event).join("filter"), text);
                let _ = self.enable_system(event);
                c.put(event.rsplit('/').next().unwrap_or(event), right());
            }
        }
        c
    }

    /// Counts the hits of a probe for each thread in the kernel instead of a line for each
    /// (https://docs.kernel.org/trace/histogram.html). The probe itself stays off.
    pub fn count_by_thread(&self, event: &'static str) -> io::Result<Counts> {
        let table = Places::on(self, event, "keys=common_pid:size=4096", 1024)?;
        Ok(Counts { table, sums: self.sums(event)?, seen: Growth::default(), dropped: 0, lost: 0 })
    }

    /// One of them stops all events of the instance at the next one of its own ("traceoff", https://docs.kernel.org/trace/events.html, "Event triggers").
    fn no_triggers(&self, event: &str, c: &mut Changed) {
        let theirs = || self.of_event(event, "trigger").lines().filter(|l| !l.is_empty() && !l.starts_with('#')).map(String::from).collect::<Vec<_>>();
        let l = theirs();
        if !l.is_empty() {
            l.iter().for_each(|t| _ = trigger(&self.inst().join("events").join(event), &format!("!{}", t)));
            c.put(&format!("{}/trigger", event.rsplit('/').next().unwrap_or(event)), theirs().is_empty());
        }
    }

    /// All events of the instance, and what is done when a function is called ("FUNCTION:COMMAND:unlimited", https://docs.kernel.org/trace/ftrace.html, "Filter commands").
    fn no_others(&self, c: &mut Changed) {
        let below = |p: PathBuf| std::fs::read_dir(p).into_iter().flatten().flatten().filter(|e| e.file_type().map_or(false, |t| t.is_dir()));
        for group in below(self.inst().join("events")) {
            for event in below(group.path()) {
                self.no_triggers(&format!("{}/{}", group.file_name().to_string_lossy(), event.file_name().to_string_lossy()), c);
            }
        }
        let file = self.inst().join("set_ftrace_filter");
        let theirs = || std::fs::read_to_string(&file).unwrap_or_default().lines().filter(|l| !l.starts_with('#')).filter_map(|l| Some(l.rsplit_once(':')?.0.to_string())).collect::<Vec<_>>();
        for t in theirs() {
            let _ = std::fs::OpenOptions::new().append(true).open(&file).and_then(|mut f| f.write_all(format!("!{}\n", t).as_bytes()));
            c.put(&t, !theirs().contains(&t));
        }
    }

    /// Sums in the kernel, kept until clear_hist(): `spec` is a hist trigger without "hist:" ("keys=..:vals=..:size=N if ..").
    /// An event can have several.
    pub fn hist(&self, event: &str, spec: &str) -> io::Result<()> {
        trigger(&self.inst().join("events").join(self.group).join(event), &format!("hist:{}", spec))
    }

    /// The tables of all sums of an event. An open one holds the instance: before close().
    pub fn sums(&self, event: &str) -> io::Result<Sums> {
        let p = self.inst().join("events").join(self.group).join(event).join("hist");
        Ok(Sums { asked: std::fs::File::open(&p)?, file: std::fs::File::open(&p)?, path: p, unknown: true, at: Instant::now() })
    }

    /// The kernel finds the table by its keys, values and condition, not by its size, but before that it makes one of the size in this text:
    /// 128 is the smallest.
    pub fn clear_hist(&self, event: &str, spec: &str) -> io::Result<()> {
        let spec = with_size(spec, 128);
        let (table, cond) = spec.split_once(" if ").map_or((&spec[..], String::new()), |(t, c)| (t, format!(" if {}", c)));
        trigger(&self.inst().join("events").join(self.group).join(event), &format!("hist:{}:clear{}", table, cond))
    }

    pub fn remove_hist(&self, event: &str, spec: &str) -> io::Result<()> {
        trigger(&self.inst().join("events").join(self.group).join(event), &format!("!hist:{}", spec))
    }

    /// The instance's trace_pipe, non-blocking.
    pub fn pipe(&self) -> io::Result<i32> {
        let p = std::ffi::CString::new(self.inst().join("trace_pipe").as_os_str().as_encoded_bytes()).unwrap();
        let fd = unsafe { libc::open(p.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if fd < 0 { Err(io::Error::last_os_error()) } else { Ok(fd) }
    }

    /// Events the instance's buffer lost (per_cpu/cpuN/stats): old ones that new ones were written over, or new ones that had no room.
    pub fn overruns(&self) -> u64 {
        const LOST: [&str; 3] = ["overrun:", "commit overrun:", "dropped events:"];
        let mut n = 0;
        if let Ok(d) = std::fs::read_dir(self.inst().join("per_cpu")) {
            for e in d.flatten() {
                if let Ok(s) = std::fs::read_to_string(e.path().join("stats")) {
                    n += s.lines().filter_map(|l| LOST.iter().find_map(|k| l.strip_prefix(k))).filter_map(|v| v.trim().parse::<u64>().ok()).sum::<u64>();
                }
            }
        }
        n
    }

    /// Disables and removes this watcher's probes and instance (also those a killed watcher left).
    pub fn close(&self) {
        let inst = self.inst();
        if inst.exists() {
            let _ = std::fs::write(inst.join("events").join(self.group).join("enable"), "0");
            // a histogram holds its probe
            for e in std::fs::read_dir(inst.join("events").join(self.group)).into_iter().flatten().flatten() {
                for l in std::fs::read_to_string(e.path().join("trigger")).unwrap_or_default().lines().filter(|l| l.starts_with("hist:")) {
                    let _ = trigger(&e.path(), &format!("!{}", l.trim_end_matches(" [active]").trim_end_matches(" [paused]")));
                }
            }
        }
        if let Ok(all) = std::fs::read_to_string(self.root.join(self.file)) {
            // the last first: a probe on another probe (eprobe) holds that one
            for l in all.lines().collect::<Vec<_>>().into_iter().rev() {
                if let Some(name) = l.split_whitespace().next().and_then(|d| d.split_once(':')).map(|x| x.1) {
                    if name.starts_with(&format!("{}/", self.group)) {
                        let _ = self.define(&format!("-:{}\n", name));
                    }
                }
            }
        }
        if inst.exists() {
            let _ = std::fs::remove_dir(&inst);
        }
    }
}

/// The trigger of a table with another number of places.
fn with_size(spec: &str, n: usize) -> String {
    spec.split_once(":size=").map_or(spec.to_string(), |(a, b)| format!("{}:size={}{}", a, n, b.trim_start_matches(|c: char| c.is_ascii_digit())))
}

/// A table that did not need many places for so long gets fewer again
const QUIET: Duration = Duration::from_secs(3600);

/// A table that begins with few places and gets all of them once it was half full. The kernel makes every place together with the table, some 250
/// bytes each that count for no cgroup and cannot be swapped, and looks at every place when it writes the table's text (lab).
pub struct Places {
    event: &'static str,
    /// the trigger with all its places
    spec: String,
    few: usize,
    all: usize,
    /// 0: the kernel had no memory for the table
    now: usize,
    /// when `few` were not enough the last time
    needed: Instant,
}

impl Places {
    /// The table on, with `few` places.
    pub fn on(t: &Tracefs, event: &'static str, spec: &str, few: usize) -> io::Result<Places> {
        let all = spec.split_once(":size=").and_then(|(_, n)| n.split(' ').next()?.parse().ok()).unwrap_or(2048);
        t.hist(event, &with_size(spec, few.min(all)))?;
        Ok(Places { event, spec: spec.into(), few: few.min(all), all, now: few.min(all), needed: Instant::now() })
    }

    /// So many rows at one look are a reason for more places.
    pub fn half(&self) -> usize {
        self.now / 2
    }

    /// It is not there: clear() tries again.
    pub fn is_off(&self) -> bool {
        self.now == 0
    }

    /// Empties the table, which had `rows`. What comes meanwhile is not counted (lab: 1 to 13 ms, 30 to 80 when its size changes).
    pub fn clear(&mut self, t: &Tracefs, rows: usize) -> io::Result<()> {
        if rows >= self.few / 2 {
            self.needed = Instant::now();
        }
        let want = if self.is_off() { self.few } else if rows >= self.half() { self.all } else if self.needed.elapsed() >= QUIET { self.few } else { self.now };
        if want == self.now {
            return t.clear_hist(self.event, &self.spec);
        }
        if !self.is_off() {
            t.remove_hist(self.event, &self.spec)?;
            self.now = 0;
        }
        let on = |n: usize| t.hist(self.event, &with_size(&self.spec, n)).map(|_| n);
        self.now = on(want).or_else(|_| on(self.few))?;
        Ok(())
    }

    pub fn off(&self, t: &Tracefs) -> io::Result<()> {
        t.remove_hist(self.event, &self.spec)
    }
}

/// What the rows of a table grew by since the last look: so it is emptied only when it has many, not at each look.
pub struct Growth<K, const N: usize>(HashMap<K, [u64; N]>);

/// So many rows are looked at again at each look; with more, the table is emptied
pub const KEPT: usize = 256;

impl<K, const N: usize> Default for Growth<K, N> {
    fn default() -> Self {
        Growth(HashMap::new())
    }
}

impl<K: Hash + Eq, const N: usize> Growth<K, N> {
    /// None: the row is as it was. One whose first number (its hits) is smaller than before is another row.
    pub fn of(&mut self, key: K, now: [u64; N]) -> Option<[u64; N]> {
        let was = self.0.insert(key, now).filter(|was| was[0] <= now[0]).unwrap_or([0; N]);
        (now != was).then(|| std::array::from_fn(|i| now[i].wrapping_sub(was[i])))
    }

    /// The table was emptied.
    pub fn clear(&mut self) {
        self.0.clear();
    }
}

/// Hits of an event for each thread.
pub struct Counts {
    table: Places,
    sums: Sums,
    seen: Growth<i32, 1>,
    /// what the table had no place for: as it says now, and what is not told yet
    dropped: u64,
    lost: u64,
}

impl Counts {
    /// The counts since the last call: (thread, hits).
    pub fn take(&mut self, t: &Tracefs) -> Vec<(i32, u64)> {
        let text = self.sums.read().ok().flatten();
        if let Some(n) = text.as_ref().and_then(|h| h.lines().find_map(|l| l.trim().strip_prefix("Dropped:")?.trim().parse::<u64>().ok())) {
            self.lost += n.saturating_sub(std::mem::replace(&mut self.dropped, n));
        }
        let all = text.map(|h| parse_counts(&h)).unwrap_or_default();
        let rows = all.len();
        let new = all.into_iter().filter_map(|(tid, n)| self.seen.of(tid, [n]).map(|n| (tid, n[0]))).collect();
        // before it is half full: what many threads fill one after the other needs no more places
        if rows >= KEPT.min(self.table.half() / 2) && (self.table.clear(t, rows).is_ok() || self.table.is_off()) {
            self.sums.cleared();
            self.seen.clear();
            self.dropped = 0;
        }
        new
    }

    /// Hits that were not counted since the last call: more threads came between two looks than the table has places.
    pub fn lost(&mut self) -> u64 {
        std::mem::take(&mut self.lost)
    }
}

/// A text of a table that is as long as this one is rare
const BIG: usize = 256 << 10;

/// The histograms of one event, as the text the kernel makes of them.
pub struct Sums {
    path: PathBuf,
    file: std::fs::File,
    /// a second one that is never read. The kernel notes for each open file the count at its last read or its last poll(2): this one tells
    /// also what was counted while the text was made
    asked: std::fs::File,
    /// at the start, or after a table was cleared: the count may be the same as before by chance
    unknown: bool,
    /// when it was read last
    at: Instant,
}

/// ... and it is read after this long whatever the kernel says of it
const ANYWAY: Duration = Duration::from_secs(30);

impl Sums {
    /// Something was counted since the last call. Always true before the kernel could tell: a file without a poll of its own can also be
    /// written (POLLPRI of a "hist" file, inferred from kernel/trace/trace_events_hist.c, event_hist_poll(), since Linux 6.14).
    fn changed(&mut self) -> bool {
        let mut p = libc::pollfd { fd: self.asked.as_raw_fd(), events: libc::POLLPRI | libc::POLLOUT, revents: 0 };
        let r = unsafe { libc::poll(&mut p, 1, 0) };
        std::mem::take(&mut self.unknown) || r != 0 || self.at.elapsed() >= ANYWAY
    }

    /// None: nothing was counted since the last call. The kernel sorts and prints a table each time it is read, and looks at every one of its
    /// places, also when nothing is in it: for a table of 16384 that takes 0.12 ms (lab).
    pub fn read(&mut self) -> io::Result<Option<String>> {
        if !self.changed() {
            return Ok(None);
        }
        self.at = Instant::now();
        let mut t = String::new();
        self.file.seek(SeekFrom::Start(0))?;
        self.file.read_to_string(&mut t)?;
        if t.len() > BIG {
            // the kernel keeps its text of one storm, as large as this one, as long as the file is open
            self.file = std::fs::File::open(&self.path)?;
        }
        Ok(Some(t))
    }

    /// To be called after clear_hist().
    pub fn cleared(&mut self) {
        self.unknown = true;
    }
}

/// For tests on the running kernel: root, and a kernel that has probes on tracepoints with arguments by name. Then they must work.
#[doc(hidden)]
pub fn testable() -> bool {
    let readme = std::fs::read_to_string("/sys/kernel/tracing/README").unwrap_or_default();
    let can = unsafe { libc::geteuid() } == 0 && readme.contains("<tracepoint>") && readme.contains("<argname>[->field") && std::path::Path::new("/sys/kernel/btf/vmlinux").exists();
    if !can {
        eprintln!("not tested: needs root, and a kernel with probes on tracepoints and BTF");
    }
    can
}

/// Reads what the pipe has, waiting up to `ms` for it: 0 when nothing came.
pub fn read_ready(fd: i32, buf: &mut [u8], ms: i32) -> io::Result<usize> {
    let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    let r = unsafe { libc::poll(&mut p, 1, ms) };
    if r <= 0 {
        return Ok(0); // timeout, or EINTR (a stop signal)
    }
    let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
    if n < 0 {
        let e = io::Error::last_os_error();
        return match e.raw_os_error() {
            Some(libc::EAGAIN) | Some(libc::EINTR) => Ok(0),
            _ => Err(e),
        };
    }
    Ok(n as usize)
}

/// Writes to an event's trigger file without truncating it: opened with O_TRUNC, it loses all its triggers.
fn trigger(event: &std::path::Path, text: &str) -> io::Result<()> {
    std::fs::OpenOptions::new().write(true).open(event.join("trigger"))?.write_all(text.as_bytes())
}

/// "{ common_pid:       4242 } hitcount:         12"
fn parse_counts(h: &str) -> Vec<(i32, u64)> {
    h.lines().filter_map(|l| {
        let (k, n) = l.strip_prefix("{ common_pid:")?.split_once("} hitcount:")?;
        Some((k.trim().parse().ok()?, n.trim().parse().ok()?))
    }).collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn sizes_and_growth() {
        assert_eq!([0, 1, 2, 4, 8, 16, 512].map(super::buffer_kb), [256, 256, 256, 256, 128, 64, 64]);
        assert_eq!(super::with_size("keys=a:vals=n:size=16384 if n > 0", 128), "keys=a:vals=n:size=128 if n > 0");
        assert_eq!((super::with_size("keys=a:size=4096", 512), super::with_size("keys=a", 512)), ("keys=a:size=512".into(), "keys=a".into()));
        let mut g = super::Growth::default();
        assert_eq!([g.of(7, [2, 100]), g.of(7, [2, 100]), g.of(7, [3, 160]), g.of(8, [1, 0])], [Some([2, 100]), None, Some([1, 60]), Some([1, 0])]);
        g.clear();
        assert_eq!(g.of(7, [1, 5]), Some([1, 5]));
    }

    #[test]
    fn counts() {
        let h = "# event histogram\n#\n# trigger info: hist:keys=common_pid:vals=hitcount:sort=hitcount:size=4096 [active]\n#\n\n{ common_pid:       4242 } hitcount:         12\n{ common_pid:          7 } hitcount:          1\n\nTotals:\n    Hits: 13\n";
        assert_eq!(super::parse_counts(h), [(4242, 12), (7, 1)]);
    }

    /// On the running kernel, when the test may (root).
    #[test]
    fn what_somebody_switches_off() {
        if !super::testable() {
            return;
        }
        let open = || super::Tracefs::open("dynamic_events", "amod_test_switch", "amod-test-switch");
        let t = open().unwrap();
        // somebody starts the same watcher once more: the probes stay with the first one
        assert_eq!(open().err().map(|e| e.kind()), Some(std::io::ErrorKind::AddrInUse));
        for e in ["one", "two"] {
            t.define(&format!("t:amod_test_switch/{} sched_process_exit pid=p->pid:s32\n", e)).unwrap();
        }
        t.filter("one", "pid == 1").unwrap();
        t.enable_one("one").unwrap();
        t.enable_system("sched/sched_process_exit").unwrap();
        t.clock("mono").unwrap();
        let was = t.switched(&["sched/sched_process_exit", "sched/sched_process_exec"]);
        assert_eq!(was.events, [("amod_test_switch/one".into(), "pid == 1\n".into()), ("sched/sched_process_exit".into(), "none\n".into())]);
        assert_eq!(t.restore(&was), super::Changed::default());
        // each setting, and an event that stops all others
        for (name, value) in [("set_event_pid", "1"), ("set_event_notrace_pid", "1"), ("trace_clock", "counter"), ("buffer_size_kb", "16"), ("buffer_percent", "100"), ("options/overwrite", "0"), ("events/amod_test_switch/one/trigger", "traceoff if pid == 1"), ("tracing_cpumask", "1")] {
            if name == "tracing_cpumask" && unsafe { libc::sysconf(libc::_SC_NPROCESSORS_CONF) } < 2 {
                continue;
            }
            std::fs::write(t.inst().join(name), value).unwrap();
            let name = name.strip_prefix("events/amod_test_switch/").unwrap_or(name);
            assert_eq!((t.restore(&was), t.restore(&was)), (super::Changed { again: vec![name.into()], gone: Vec::new() }, super::Changed::default()), "{}", name);
        }
        assert_eq!(t.switched(&["sched/sched_process_exit"]), was);
        t.filter("one", "pid == 0").unwrap();
        t.disable_system("sched/sched_process_exit").unwrap();
        std::fs::write(t.inst().join("tracing_on"), "0").unwrap();
        assert_eq!(t.restore(&was), super::Changed { again: ["tracing_on", "one", "sched_process_exit"].map(String::from).to_vec(), gone: Vec::new() });
        assert_eq!((t.restore(&was), std::fs::read_to_string(t.inst().join("tracing_on")).unwrap().trim()), (super::Changed::default(), "1"));
        // an event or a function that is not one of ours stops ours when it happens
        let write = |f: &str, text: &str| std::fs::OpenOptions::new().append(true).open(t.inst().join(f)).and_then(|mut f| std::io::Write::write_all(&mut f, text.as_bytes()));
        let mut found = vec!["sched_switch/trigger".to_string()];
        if write("set_ftrace_filter", "cpuinfo_open:traceoff").is_ok() {
            found.push("cpuinfo_open:traceoff".into());
        }
        found.push("tracing_on".into());
        write("events/sched/sched_switch/trigger", "traceoff").unwrap();
        std::fs::read("/proc/cpuinfo").unwrap();
        while std::fs::read_to_string(t.inst().join("tracing_on")).unwrap().trim() == "1" {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert_eq!((t.restore(&was), t.restore(&was)), (super::Changed { again: found, gone: Vec::new() }, super::Changed::default()));
        t.disable_one("one").unwrap();
        t.define("-:amod_test_switch/one\n").unwrap();
        assert_eq!(t.restore(&was), super::Changed { again: Vec::new(), gone: vec!["one".into()] });
        t.close();
        assert!(!t.inst().exists());
        // what a killed one left belongs to nobody
        drop(t);
        std::fs::create_dir("/sys/kernel/tracing/instances/amod-test-switch").unwrap();
        open().unwrap().close();
    }

    /// On the running kernel, when the test may (root).
    #[test]
    fn a_table_that_gets_more_places() {
        if !super::testable() {
            return;
        }
        let t = super::Tracefs::open("dynamic_events", "amod_test_places", "amod-test-places").unwrap();
        let me = unsafe { libc::gettid() };
        t.define("t:amod_test_places/task task_newtask pid=task->pid:s32\n").unwrap();
        let spec = format!("keys=pid:size=1024 if common_pid == {}", me);
        let r = (|| {
            let mut p = super::Places::on(&t, "task", &spec, 128)?;
            let mut s = t.sums("task")?;
            let mut look = |new: usize| {
                (0..new).for_each(|_| std::thread::spawn(|| ()).join().unwrap());
                let h = s.read().unwrap().unwrap();
                s.cleared();
                let of = |k: &str| h.lines().find_map(|l| l.trim().strip_prefix(k)?.trim().parse::<usize>().ok()).unwrap();
                (of("Entries:"), of("Dropped:"), h.split(":size=").nth(1).unwrap().split(' ').next().unwrap().parse::<usize>().unwrap())
            };
            let first = look(150);
            p.clear(&t, first.0)?;
            let more = look(150);
            // emptied, with as many places as it has; with few when it did not need more for long
            p.clear(&t, more.0)?;
            let again = look(1);
            p.needed -= super::QUIET;
            p.clear(&t, again.0)?;
            let few = look(1);
            p.off(&t)?;
            let gone = !t.sums("task")?.read()?.unwrap().contains("hist:keys");
            // as if the kernel had refused it
            p.now = 0;
            p.clear(&t, 0)?;
            Ok::<_, std::io::Error>((first, more, again, few, gone, look(3)))
        })();
        t.close();
        assert_eq!(r.unwrap(), ((128, 22, 128), (150, 0, 1024), (1, 0, 1024), (1, 0, 128), true, (3, 0, 128)));
    }

    /// On the running kernel, when the test may (root).
    #[test]
    fn threads_one_after_the_other() {
        if !super::testable() {
            return;
        }
        let t = super::Tracefs::open("dynamic_events", "amod_test_counts", "amod-test-counts").unwrap();
        t.define("p:amod_test_counts/dir iterate_dir\n").unwrap();
        let r = t.count_by_thread("dir").map(|mut c| {
            let mut look = |threads: usize| {
                let all: Vec<i32> = (0..threads).map(|_| std::thread::spawn(|| {
                    std::fs::read_dir("/proc/sys/fs").unwrap().count();
                    unsafe { libc::gettid() }
                }).join().unwrap()).collect();
                let new = c.take(&t);
                // two calls for a directory: its names, and that there are no more
                (all.iter().filter(|t| new.iter().any(|n| n.0 == **t && n.1 == 2)).count(), c.table.now, c.lost())
            };
            [look(100), look(100), look(100), look(1100), look(1100)]
        });
        t.close();
        let r = r.unwrap();
        assert_eq!([r[0], r[1], r[2], r[4]], [(100, 1024, 0), (100, 1024, 0), (100, 1024, 0), (1100, 4096, 0)]);
        // more than it had places for: told, and once
        assert!(r[3].0 <= 1024 && r[3].0 + r[3].2 as usize >= 1100 && r[3].1 == 4096, "{:?}", r[3]);
    }

    /// On the running kernel, when the test may (root).
    #[test]
    fn a_table_that_did_not_change() {
        const TABLE: &str = "keys=common_pid:size=128";
        if !super::testable() {
            return;
        }
        let t = super::Tracefs::open("dynamic_events", "amod_test_sums", "amod-test-sums").unwrap();
        let me = unsafe { libc::gettid() };
        let on = t.define("t:amod_test_sums/task task_newtask pid=task->pid:s32\n").and_then(|_| t.hist("task", &format!("{} if common_pid == {}", TABLE, me)));
        let s = on.and_then(|_| t.sums("task"));
        let r = s.map(|mut s| {
            let mut look = |new: bool| {
                if new {
                    std::thread::spawn(|| ()).join().unwrap();
                }
                s.read().unwrap().map(|h| super::parse_counts(&h))
            };
            // the first read has all, one without news nothing (or the same, on a kernel that cannot tell)
            let all = [look(false), look(true), look(false), look(true)];
            t.clear_hist("task", &format!("{} if common_pid == {}", TABLE, me)).unwrap();
            // as many as before the table was cleared
            (0..2).for_each(|_| std::thread::spawn(|| ()).join().unwrap());
            s.cleared();
            (all, s.read().unwrap().map(|h| super::parse_counts(&h)), s.read().unwrap().is_none())
        });
        t.close();
        let (all, again, still) = r.unwrap();
        assert_eq!((&all[0], &all[1], &all[3], again), (&Some(vec![]), &Some(vec![(me, 1)]), &Some(vec![(me, 2)]), Some(vec![(me, 2)])));
        assert_eq!(all[2].is_none(), still);
        eprintln!("this kernel tells whether a table changed: {}", still);
    }
}
