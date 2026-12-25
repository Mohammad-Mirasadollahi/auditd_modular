//! The events of a tracefs instance as the kernel stores them (per_cpu/cpuN/trace_pipe_raw): the kernel makes no text of them, nothing
//! here takes a text apart, and a file name with a newline in it cannot pass for an event of its own.
//! Unlike trace_pipe these files wake a reader when their buffer is as full as `buffer_percent` says (inferred from
//! kernel/trace/trace.c, trace_poll; since Linux 6.2).
//! Sources: https://docs.kernel.org/trace/ftrace.html ("trace_pipe_raw", "buffer_percent"), https://docs.kernel.org/trace/events.html
//! ("Event formats"), the kernel's own description of its pages in events/header_page and events/header_event,
//! https://github.com/torvalds/linux/blob/master/include/linux/ring_buffer.h (the types of a header).

use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use crate::process::Again;

/// Pages read of one CPU before the next one has its turn: a writer that is faster than this reader must not hold it forever
const PAGES: usize = 1024;
/// A kernel that wakes the reader of a buffer that is not full for each event (before 6.2) is not asked more often than this
const REST: Duration = Duration::from_millis(50);
/// What was needed for one storm is given back after it
const BIG: usize = 1 << 20;

/// Where a field of an event lies.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Field {
    offset: usize,
    size: usize,
    signed: bool,
    /// the field says where the text is ("__data_loc")
    text: bool,
}

impl Field {
    pub fn num(&self, event: &[u8]) -> u64 {
        let Some(b) = event.get(self.offset..self.offset + self.size) else { return 0 };
        macro_rules! n {
            ($u:ty, $i:ty) => { { let v = <$u>::from_ne_bytes(b.try_into().unwrap()); if self.signed { v as $i as i64 as u64 } else { v as u64 } } };
        }
        match self.size {
            1 => n!(u8, i8),
            2 => n!(u16, i16),
            4 => n!(u32, i32),
            8 => n!(u64, i64),
            _ => 0,
        }
    }

    /// How many bytes it takes in an event, without a text that it points to.
    pub fn size(&self) -> usize {
        self.size
    }

    /// The numbers of an array of x64, or the one number of any other field.
    pub fn nums(&self, event: &[u8]) -> Vec<u64> {
        if self.text || self.size <= 8 {
            return vec![self.num(event)];
        }
        self.bytes(event).chunks_exact(8).map(|b| u64::from_ne_bytes(b.try_into().unwrap())).collect()
    }

    /// A text up to its end, or an array as it is. Empty: the kernel could not read it.
    pub fn bytes<'a>(&self, event: &'a [u8]) -> &'a [u8] {
        if !self.text {
            return event.get(self.offset..self.offset + self.size).unwrap_or(b"");
        }
        let at = Field { text: false, signed: false, ..*self }.num(event) as usize;
        let b = event.get(at & 0xffff..(at & 0xffff) + (at >> 16)).unwrap_or(b"");
        &b[..b.iter().position(|c| *c == 0).unwrap_or(b.len())]
    }
}

/// What events/GROUP/EVENT/format says of an event.
#[derive(Clone, Debug)]
pub struct Format {
    pub id: u16,
    fields: Vec<(String, Field)>,
}

/// "field:__data_loc char[] path; offset:8; size:4; signed:0;" -> its name and place. Also the lines of events/header_page.
fn field(line: &str) -> Option<(String, Field)> {
    let mut part = line.trim().strip_prefix("field:")?.split(';').map(str::trim);
    let decl = part.next()?;
    let name = decl.rsplit([' ', '*']).next()?;
    let mut f = Field { text: decl.starts_with("__data_loc"), ..Field::default() };
    for p in part {
        match p.split_once(':') {
            Some(("offset", n)) => f.offset = n.parse().ok()?,
            Some(("size", n)) => f.size = n.parse().ok()?,
            Some(("signed", n)) => f.signed = n == "1",
            _ => {}
        }
    }
    // "char comm[16]"
    Some((name.split('[').next()?.to_string(), f))
}

impl Format {
    pub fn parse(text: &str) -> Option<Format> {
        let id = text.lines().find_map(|l| l.strip_prefix("ID:"))?.trim().parse().ok()?;
        Some(Format { id, fields: text.lines().filter_map(field).collect() })
    }

    pub fn field(&self, name: &str) -> Option<Field> {
        self.fields.iter().find(|f| f.0 == name).map(|f| f.1)
    }

    pub fn num(&self, event: &[u8], name: &str) -> u64 {
        self.field(name).map_or(0, |f| f.num(event))
    }

    pub fn bytes<'a>(&self, event: &'a [u8], name: &str) -> &'a [u8] {
        self.field(name).map_or(b"", |f| f.bytes(event))
    }
}

/// The type of an event, and the thread that was running.
pub fn kind(event: &[u8]) -> u16 {
    event.get(..2).map_or(0, |b| u16::from_ne_bytes(b.try_into().unwrap()))
}

pub fn thread(event: &[u8]) -> i32 {
    event.get(4..8).map_or(0, |b| i32::from_ne_bytes(b.try_into().unwrap()))
}

/// How a page begins (events/header_page): its time, how much of it is used, then the events.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Page {
    time: Field,
    used: Field,
    data: Field,
}

impl Page {
    fn parse(text: &str) -> Option<Page> {
        let f = |name: &str| text.lines().filter_map(field).find(|f| f.0 == name).map(|f| f.1);
        Some(Page { time: f("timestamp")?, used: f("commit")?, data: f("data")? }).filter(|p| p.data.size >= 1024)
    }

    /// The writer came round and overwrote events before this page (ring_buffer.c, RB_MISSED_EVENTS).
    fn missed(&self, page: &[u8]) -> bool {
        self.used.num(page) & 1 << 31 != 0
    }

    /// Calls `each` with the time and the bytes of every event of a page.
    fn events(&self, page: &[u8], mut each: impl FnMut(u64, &[u8])) {
        const PADDING: u32 = 29;
        const TIME_EXTEND: u32 = 30;
        const TIME_STAMP: u32 = 31;
        let word = |at: usize| page.get(at..at + 4).map(|b| u32::from_ne_bytes(b.try_into().unwrap()));
        let mut time = self.time.num(page);
        let mut at = self.data.offset;
        // above the length: flags for lost events
        let end = (at + (self.used.num(page) & 0x07ff_ffff) as usize).min(page.len());
        while at + 4 <= end {
            let Some(head) = word(at) else { return };
            let (kind, delta) = if cfg!(target_endian = "big") { (head >> 27, head & 0x07ff_ffff) } else { (head & 31, head >> 5) };
            let more = word(at + 4).unwrap_or(0) as usize;
            match kind {
                // the rest of the page is empty; with a time: an event that was taken back
                PADDING if delta == 0 => return,
                PADDING => at += 4 + more,
                TIME_EXTEND => {
                    time += (more as u64) << 27 | delta as u64;
                    at += 8;
                    continue;
                }
                // the lower 59 bits of a time
                TIME_STAMP => {
                    time = time & 0xf8 << 56 | (more as u64) << 27 | delta as u64;
                    at += 8;
                    continue;
                }
                0 => {
                    time += delta as u64;
                    if let Some(e) = page.get(at + 8..at + 4 + more) {
                        each(time, e);
                    }
                    at += 4 + more;
                    continue;
                }
                n => {
                    time += delta as u64;
                    if let Some(e) = page.get(at + 4..at + 4 + n as usize * 4) {
                        each(time, e);
                    }
                    at += 4 + n as usize * 4;
                    continue;
                }
            }
            time += delta as u64;
        }
    }
}

/// "0-1,4" -> 0, 1, 4 (/sys/devices/system/cpu/online)
fn cpus(list: &str) -> Vec<u32> {
    list.trim().split(',').filter_map(|r| {
        let (a, b) = r.split_once('-').unwrap_or((r, r));
        Some(a.parse::<u32>().ok()?..=b.parse::<u32>().ok()?)
    }).flatten().collect()
}

/// The buffers of all CPUs of an instance.
pub struct Ring {
    dir: PathBuf,
    layout: Page,
    cpus: Vec<(u32, i32)>,
    online: Again,
    /// ... as it was when the buffers in `cpus` were opened
    list: Vec<u8>,
    page: Vec<u8>,
    /// what the last read() found: (time, start, end) in `data`
    data: Vec<u8>,
    events: Vec<(u64, u32, u32)>,
    /// its reader waits until a buffer is so full, in percent
    percent: u32,
    woken: bool,
    missed: bool,
    rest: Instant,
}

/// Waits until one of `first` can be read, one of the rings wants to be read (is_full()), or `ms` are over: which of `first` can be read.
pub fn wait(first: &[i32], rings: &mut [&mut Ring], ms: i32) -> Vec<bool> {
    let now = Instant::now();
    let mut ms = ms;
    let mut p: Vec<libc::pollfd> = first.iter().map(|fd| libc::pollfd { fd: *fd, events: libc::POLLIN, revents: 0 }).collect();
    let mut ends = Vec::with_capacity(rings.len());
    for r in rings.iter() {
        if r.rest > now {
            ms = ms.min((r.rest - now).as_millis() as i32 + 1);
        } else {
            p.extend(r.cpus.iter().map(|c| libc::pollfd { fd: c.1, events: libc::POLLIN, revents: 0 }));
        }
        ends.push(p.len());
    }
    let n = unsafe { libc::poll(p.as_mut_ptr(), p.len() as libc::nfds_t, ms) };
    let ready = |p: &libc::pollfd| n > 0 && p.revents != 0;
    let mut start = first.len();
    for (r, end) in rings.iter_mut().zip(ends) {
        r.woken = p[start..end].iter().any(ready);
        start = end;
    }
    p[..first.len()].iter().map(ready).collect()
}

impl Ring {
    pub(crate) fn open(root: &Path, instance: &Path, percent: u32) -> io::Result<Ring> {
        // this file gives nothing to a second read(2): std::fs::read_to_string() would have the first 32 bytes of it
        let page = crate::process::small(&root.join("events/header_page").to_string_lossy()).ok_or_else(io::Error::last_os_error)?;
        let layout = Page::parse(&String::from_utf8_lossy(&page)).ok_or_else(|| io::Error::other("events/header_page is not understood"))?;
        let now = Instant::now();
        let mut r = Ring { dir: instance.join("per_cpu"), layout, cpus: Vec::new(), online: Again::new("/sys/devices/system/cpu/online"), list: Vec::new(),
                           page: vec![0; layout.data.offset + layout.data.size], data: Vec::new(), events: Vec::new(), percent, woken: false, missed: false, rest: now };
        r.follow();
        if r.cpus.is_empty() { Err(io::Error::last_os_error()) } else { Ok(r) }
    }

    /// The last wait() ended because this one should be read.
    pub fn is_full(&self) -> bool {
        self.woken
    }

    /// Events were lost since the last call, for they were not read in time.
    pub fn missed(&mut self) -> bool {
        std::mem::take(&mut self.missed)
    }

    /// Opens the buffers of the CPUs that came since the last call: the CPUs that are gone.
    fn follow(&mut self) -> Vec<u32> {
        let Some(list) = self.online.read().filter(|l| *l != self.list) else { return Vec::new() };
        let now = cpus(&String::from_utf8_lossy(&list));
        if now.is_empty() {
            return Vec::new();
        }
        let mut all = true;
        for n in &now {
            if self.cpus.iter().any(|c| c.0 == *n) {
                continue;
            }
            let p = std::ffi::CString::new(self.dir.join(format!("cpu{}/trace_pipe_raw", n)).as_os_str().as_encoded_bytes()).unwrap();
            let fd = unsafe { libc::open(p.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC) };
            if fd >= 0 {
                self.cpus.push((*n, fd));
            }
            all &= fd >= 0;
        }
        // one that could not be opened is tried again at the next look
        if all {
            self.list = list;
        }
        self.cpus.iter().map(|c| c.0).filter(|c| !now.contains(c)).collect()
    }

    /// The buffers to read now. When a reader is woken at the first event, poll(2) says which have one, for a tenth of what the read of an
    /// empty one costs (7 us, lab); of a buffer that is not full enough it says nothing.
    fn waiting(&self) -> Vec<i32> {
        if self.percent > 0 {
            return self.cpus.iter().map(|c| c.1).collect();
        }
        let mut p: Vec<libc::pollfd> = self.cpus.iter().map(|c| libc::pollfd { fd: c.1, events: libc::POLLIN, revents: 0 }).collect();
        unsafe { libc::poll(p.as_mut_ptr(), p.len() as libc::nfds_t, 0) };
        p.iter().filter(|p| p.revents != 0).map(|p| p.fd).collect()
    }

    /// Takes all events that are there, of every CPU, in the order of time: `events()` has them until the next call.
    /// What a thread did on another CPU while this was reading may come with the next call, before what is here in time.
    pub fn read(&mut self) -> usize {
        let gone = self.follow();
        if self.data.capacity() > BIG {
            (self.data, self.events) = (Vec::new(), Vec::new());
        }
        self.data.clear();
        self.events.clear();
        let waiting = self.waiting();
        let (data, events) = (&mut self.data, &mut self.events);
        for fd in waiting {
            for _ in 0..PAGES {
                let n = unsafe { libc::read(fd, self.page.as_mut_ptr() as *mut libc::c_void, self.page.len()) };
                if n <= 0 {
                    break;
                }
                self.missed |= self.layout.missed(&self.page[..n as usize]);
                self.layout.events(&self.page[..n as usize], |t, e| {
                    let start = data.len();
                    data.extend_from_slice(e);
                    events.push((t, start as u32, data.len() as u32));
                });
            }
        }
        events.sort_by_key(|e| e.0);
        // a poll for the buffer of a CPU that is gone never waits: closed after this last read
        self.cpus.retain(|c| {
            let there = !gone.contains(&c.0);
            if !there {
                unsafe { libc::close(c.1) };
            }
            there
        });
        let n = events.len();
        if std::mem::take(&mut self.woken) && self.percent > 0 && n < 32 {
            self.rest = Instant::now() + REST;
        }
        n
    }

    pub fn events(&self) -> impl Iterator<Item = (u64, &[u8])> {
        self.events.iter().map(|e| (e.0, &self.data[e.1 as usize..e.2 as usize]))
    }

    pub fn close(&mut self) {
        self.cpus.drain(..).for_each(|c| { unsafe { libc::close(c.1) }; });
    }
}

impl Drop for Ring {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    // lab, kernel 7.0
    const PAGE: &str = "\tfield: u64 timestamp;\toffset:0;\tsize:8;\tsigned:0;\n\tfield: local_t commit;\toffset:8;\tsize:8;\tsigned:1;\n\tfield: int overwrite;\toffset:8;\tsize:1;\tsigned:1;\n\tfield: char data;\toffset:16;\tsize:4080;\tsigned:0;\n";
    const EXEC: &str = "name: sched_process_exec\nID: 303\nformat:\n\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;\n\tfield:unsigned char common_flags;\toffset:2;\tsize:1;\tsigned:0;\n\tfield:unsigned char common_preempt_count;\toffset:3;\tsize:1;\tsigned:0;\n\tfield:int common_pid;\toffset:4;\tsize:4;\tsigned:1;\n\n\tfield:__data_loc char[] filename;\toffset:8;\tsize:4;\tsigned:0;\n\tfield:pid_t pid;\toffset:12;\tsize:4;\tsigned:1;\n\tfield:pid_t old_pid;\toffset:16;\tsize:4;\tsigned:1;\n\nprint fmt: \"filename=%s pid=%d old_pid=%d\", __get_str(filename), REC->pid, REC->old_pid\n";

    /// One event with its header, as the kernel writes it.
    fn put(page: &mut Vec<u8>, delta: u32, event: &[u8]) {
        let mut e = event.to_vec();
        e.resize(event.len().div_ceil(4) * 4, 0);
        let head = |kind: u32| if cfg!(target_endian = "big") { kind << 27 | delta } else { delta << 5 | kind }.to_ne_bytes();
        if e.len() > 112 {
            page.extend(head(0));
            page.extend((e.len() as u32 + 4).to_ne_bytes());
        } else {
            page.extend(head(e.len() as u32 / 4));
        }
        page.extend(e);
    }

    #[test]
    fn a_page() {
        let l = Page::parse(PAGE).unwrap();
        assert_eq!((l.data.offset, l.data.size), (16, 4080));
        let mut p = [1000u64.to_ne_bytes(), [0; 8]].concat();
        put(&mut p, 5, b"abcd");
        // a time that needs more than 27 bits, an event that was taken back, a long event, an absolute time
        let word = |kind: u32, delta: u32| if cfg!(target_endian = "big") { kind << 27 | delta } else { delta << 5 | kind }.to_ne_bytes();
        p.extend([word(30, 1), 2u32.to_ne_bytes()].concat());
        p.extend([word(29, 3), 8u32.to_ne_bytes(), *b"gone"].concat());
        put(&mut p, 1, &[7; 200]);
        p.extend([word(31, 9), 1u32.to_ne_bytes()].concat());
        put(&mut p, 0, b"12345678");
        let used = p.len() - 16;
        p.extend([word(29, 0), [0; 4]].concat());
        assert!(!l.missed(&p));
        // the flag of lost events
        p[8..16].copy_from_slice(&(used as u64 | 1 << 31).to_ne_bytes());
        assert!(l.missed(&p));
        let mut v = Vec::new();
        l.events(&p, |t, e| v.push((t, e.to_vec())));
        let t = 1005 + (2 << 27) + 1 + 3 + 1;
        assert_eq!(v, [(1005, b"abcd".to_vec()), (t, vec![7; 200]), ((1 << 27) + 9, b"12345678".to_vec())]);
        // half a page, an empty one
        for n in [0, 7, 16, 19, 40] {
            l.events(&p[..n], |_, _| ());
        }
    }

    /// On the running kernel, when the test may (root): a CPU that comes, one that goes, and nothing is lost of either.
    #[test]
    fn processors_that_come_and_go() {
        if !crate::tracefs::testable() {
            return;
        }
        let t = crate::tracefs::Tracefs::open("dynamic_events", "amod_test_cpus", "amod-test-cpus").unwrap();
        t.define("t:amod_test_cpus/task task_newtask pid=task->pid:s32\n").unwrap();
        t.filter("task", &format!("common_pid == {}", unsafe { libc::gettid() })).unwrap();
        t.enable_one("task").unwrap();
        let r = [0, 50].map(|percent| t.ring(percent).map(|mut r| {
            let new = || std::thread::spawn(|| ()).join().unwrap();
            let all = r.cpus.len();
            // as if none was there at the start: the next look opens them
            r.close();
            r.list.clear();
            new();
            let came = (r.read(), r.cpus.len() == all);
            // as if one that has an event were gone since: read once more
            new();
            let mut online = r.online.read().unwrap();
            let last = r.cpus.len() as u32 + 4000;
            r.cpus[0].0 = last;
            r.cpus.iter_mut().skip(1).for_each(|c| c.0 += last);
            online.push(b' ');
            r.list = online;
            let gone = (r.read(), r.cpus.len() == all, r.cpus.iter().all(|c| c.0 < last));
            // and nothing is there now
            (came, gone, r.read())
        }));
        t.close();
        for x in r {
            assert_eq!(x.unwrap(), ((1, true), (1, true, true), 0));
        }
    }

    #[test]
    fn fields() {
        let f = Format::parse(EXEC).unwrap();
        let e = [&303u16.to_ne_bytes()[..], &[0, 0], &77i32.to_ne_bytes(), &(20u32 | 9 << 16).to_ne_bytes(), &(-5i32).to_ne_bytes(), &[0; 4], b"/tmp/a\nb\0"].concat();
        assert_eq!((f.id, kind(&e), thread(&e)), (303, 303, 77));
        assert_eq!((f.bytes(&e, "filename"), f.num(&e, "pid") as i32, f.num(&e, "none")), (&b"/tmp/a\nb"[..], -5, 0));
        // cut off
        assert_eq!((f.bytes(&e[..22], "filename"), f.num(&e[..13], "pid")), (&b""[..], 0));
        assert_eq!(field("\tfield:__u8 saddr_v6[16];\toffset:28;\tsize:16;\tsigned:0;").unwrap(), ("saddr_v6".into(), Field { offset: 28, size: 16, signed: false, text: false }));
        assert_eq!(cpus("0-2,5\n"), [0, 1, 2, 5]);
        assert!(cpus("").is_empty());
    }
}
