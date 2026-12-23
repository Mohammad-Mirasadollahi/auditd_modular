//! Executable files dropped in /tmp, /var/tmp, /dev/shm (EventID 29, DET-083).

use auditd_modular::pick::{pick, Pick};
use auditd_modular::program::normalize_path;
use std::collections::VecDeque;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};
use auditd_modular::{audit_text, laurel_decode, laurel_encode, now_s, stop_signal};
use serde_json::{Map, Value};
use crate::json::memfind;
use crate::output::alert;
use crate::procfs::event_time;

/// The key of rules.d/36-file-drop.rules: the kernel rules decide which created files are read (docs/event-ids.md,
/// EventID 29), so a path reached through a symlink or a relative name counts as well.
pub(crate) const DROP_KEY: &str = "tactic_exec_file_drop";
pub(crate) const FILE_DROP_DET: &str = "DET-083";
/// How long one file read may take before the check is paused (a FUSE or network file system that does not answer).
const DROP_TIMEOUT: Duration = Duration::from_millis(200);
/// Files read ahead (DropReader): at most this many at once. An answer counts this long; after it the file is read again, as it
/// may be written by then.
const AHEAD: usize = 64;
const AHEAD_FOR: Duration = Duration::from_millis(100);
/// A file that is still empty (or shorter than an ELF header) when it is read is read again once its event is this
/// many seconds old: the program that created it writes right after its open, but the enricher can see the event
/// within a millisecond of the open (lab: `cat /usr/bin/true > /tmp/f`, 9 of 80 files were still empty).
const RECHECK_AFTER: f64 = 1.0;

/// What the first bytes of a file say.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Look {
    /// an ELF program or shared object ("ELF"), or a script ("script")
    Exec(&'static str),
    /// too few bytes yet to tell, and those there may begin a program: nothing, or the start of the ELF magic or "#!"
    Short,
    /// not a program, or not the file of the event, or it cannot be read
    Other,
}

/// Laurel's "dev" of a PATH item ("fc:00", major:minor in hex) as a kernel dev_t.
fn parse_dev(s: &str) -> Option<u64> {
    let (a, b) = s.split_once(':')?;
    Some(libc::makedev(u32::from_str_radix(a, 16).ok()?, u32::from_str_radix(b, 16).ok()?) as u64)
}

/// What the first bytes of a file say: Some("ELF") for an ELF program or shared object (e_type ET_EXEC or ET_DYN:
/// not the object files a compiler writes, not core dumps), Some("script") for "#!". Reads at most 18 bytes of a
/// regular file. A FIFO or a device is never opened for reading; the file must be the one the event names (same
/// inode and device): a program in another mount namespace (systemd PrivateTmp, a container) writes "/tmp/x" in its
/// own /tmp, and the host's "/tmp/x" is another file or none.
/// The path is first opened with O_PATH, which calls no driver's open (open(2)): the user who created the file can
/// swap a directory of the path for a symlink before this runs ("/tmp/d" -> "/dev"), and an open for reading of
/// "/dev/watchdog" as root would arm the watchdog. Only a regular file with the event's inode and device is then
/// opened for reading, through its O_PATH descriptor (/proc/self/fd/N names that same file, proc(5)).
fn executable_kind(path: &[u8], ino: u64, dev: u64) -> Look {
    executable_look(path, ino, dev).unwrap_or(Look::Other)
}

fn executable_look(path: &[u8], ino: u64, dev: u64) -> Option<Look> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    let p = std::fs::OpenOptions::new()
        .read(true) // ignored with O_PATH (open(2): only O_CLOEXEC, O_DIRECTORY and O_NOFOLLOW are used)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(std::ffi::OsStr::from_bytes(path))
        .ok()?;
    let m = p.metadata().ok()?; // fstat works on an O_PATH descriptor (open(2))
    if !m.file_type().is_file() || m.ino() != ino || m.dev() != dev {
        return None;
    }
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(format!("/proc/self/fd/{}", p.as_raw_fd()))
        .ok()?;
    let m2 = f.metadata().ok()?;
    if m2.ino() != ino || m2.dev() != dev {
        return None;
    }
    let mut b = [0u8; 18];
    let mut n = 0;
    while n < b.len() {
        match f.read_at(&mut b[n..], n as u64) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(_) => return None,
        }
    }
    const MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
    // elf(5): e_ident[EI_DATA] (byte 5) gives the byte order of e_type (bytes 16-17)
    Some(if n >= 18 && b[..4] == MAGIC {
        let t = match b[5] {
            1 => u16::from_le_bytes([b[16], b[17]]),
            2 => u16::from_be_bytes([b[16], b[17]]),
            _ => return None,
        };
        if t == 2 || t == 3 { Look::Exec("ELF") } else { Look::Other }
    } else if n >= 2 && &b[..2] == b"#!" {
        Look::Exec("script")
    } else if n < 18 && (b[..n.min(4)] == MAGIC[..n.min(4)] || (n == 1 && b[0] == b'#')) {
        Look::Short
    } else {
        Look::Other
    })
}

/// A file to look at: path, inode, device.
type Target = (Vec<u8>, u64, u64);

/// The fields of an event that drop_target reads.
pub(crate) const TARGET_FIELDS: &[&str] = &["ID", "SYSCALL.key", "PATH.nametype", "PATH.name", "PATH.inode", "PATH.dev", "PATH.mode", "CWD.cwd"];

/// The type in an item's "mode" says that it is no regular file (mkdir(2), a FIFO, a socket). Laurel writes the mode as
/// "0o40700" (lab); the bits: inode(7) https://man7.org/linux/man-pages/man7/inode.7.html.
fn other_type(mode: Option<&Value>) -> bool {
    let m = mode.and_then(|m| m.as_str()).and_then(|m| u32::from_str_radix(m.strip_prefix("0o")?, 8).ok()).unwrap_or(0) & libc::S_IFMT;
    m != 0 && m != libc::S_IFREG
}

/// The file an EventID 11 event of module 36 created: (path, inode, dev). The target is the last PATH item that is a
/// created or existing file, not a parent directory; a relative name is joined with CWD (a name relative to another
/// directory descriptor then names another file, which the inode check refuses). None for a directory and everything else
/// that is no regular file: there is nothing to read.
fn drop_target(ev: &Map<String, Value>) -> Option<Target> {
    let sc = ev.get("SYSCALL")?.as_object()?;
    if sc.get("key").and_then(|k| k.as_str()) != Some(DROP_KEY) {
        return None;
    }
    let items = ev.get("PATH")?.as_array()?;
    let item = items.iter().rev().filter_map(|i| i.as_object()).find(|o| {
        matches!(o.get("nametype").and_then(|v| v.as_str()), Some("CREATE") | Some("NORMAL"))
    }).filter(|o| !other_type(o.get("mode")))?;
    let name = laurel_decode(item.get("name")?.as_str()?);
    let ino = item.get("inode")?.as_u64()?;
    let dev = parse_dev(item.get("dev")?.as_str()?)?;
    let full = if name.starts_with(b"/") {
        normalize_path(&name)
    } else {
        let mut p = laurel_decode(ev.get("CWD")?.as_object()?.get("cwd")?.as_str()?);
        p.push(b'/');
        p.extend_from_slice(&name);
        normalize_path(&p)
    };
    Some((full, ino, dev))
}

/// Adds the files that the complete lines of `text` created, until there are AHEAD of them. A line that is not as Laurel
/// writes it may give none or another one: an answer counts only for a line whose own file it is (DropReader::ask). The file
/// of an openat2 is left to its own line: most of them only read, and that is told by the flags (openhow.rs).
fn read_ahead(text: &[u8], fields: &Pick, files: &mut Vec<Target>) {
    let key = format!("\"key\":\"{}\"", DROP_KEY);
    let mut end = 0;
    for k in memchr::memmem::find_iter(text, key.as_bytes()) {
        if k < end {
            continue; // the same line again
        }
        let Some(n) = memchr::memchr(b'\n', &text[k..]).filter(|_| files.len() < AHEAD) else { break };
        let start = memchr::memrchr(b'\n', &text[..k]).map_or(0, |n| n + 1);
        end = k + n;
        let line = &text[start..end];
        if memfind(line, b"\"SYSCALL\":\"openat2\"").is_none() {
            files.extend(pick(line, fields, |_| true).and_then(|ev| drop_target(&ev)));
        }
    }
}

/// Reads files in a thread of its own, so that a file system that does not answer (FUSE, NFS) never stops the
/// enricher: after DROP_TIMEOUT the event stays EventID 11 and further checks are skipped until that read returns.
///
/// Each handover wakes the thread and then the enricher, which costs more than the read. So the files of the next lines, as
/// far as they were read together with this one, go with it. Their answers come one by one, in the order of the lines, so
/// a file waits only for those of the lines before it.
pub(crate) struct DropReader {
    tx: Option<Sender<Vec<(u64, Target)>>>,
    rx: Option<Receiver<(u64, Look)>>,
    /// number of the last file handed over
    seq: u64,
    /// the files handed over whose line had no turn yet: number, file, the answer once it came
    ahead: VecDeque<(u64, Target, Option<Look>)>,
    /// no answer in it is older than this
    since: Instant,
    /// the thread leaves out the files up to this number: they were handed over before a read stalled
    leave: Arc<AtomicU64>,
    /// reads a file that must not wait for those of later lines
    alone: Option<Box<DropReader>>,
    fields: Pick,
    busy: bool,
    skipped: u64,
    read: fn(&[u8], u64, u64) -> Look,
    report: fn(&str),
    /// RECHECK_AFTER (seconds) and AHEAD_FOR (other values in tests)
    recheck: f64,
    ahead_for: Duration,
}

impl DropReader {
    pub(crate) fn new() -> DropReader {
        DropReader { tx: None, rx: None, seq: 0, ahead: VecDeque::new(), since: Instant::now(), leave: Arc::default(), alone: None,
                     fields: Pick::new(TARGET_FIELDS), busy: false, skipped: 0, read: executable_kind, report: alert,
                     recheck: RECHECK_AFTER, ahead_for: AHEAD_FOR }
    }

    /// The file read again when it was too short: once the event (at time `at`, seconds) is `recheck` old. The wait
    /// is to a point in time, not a pause per file: once the enricher is that far behind the events, it does not wait
    /// at all, so its rate does not drop; the events keep their order. A stop request ends the wait (the event stays
    /// EventID 11). `next`: the lines read together with this one.
    fn check_written(&mut self, file: &Target, at: Option<f64>, next: &[u8]) -> Look {
        let recheck = self.recheck;
        let left = || at.map_or(f64::NEG_INFINITY, |at| (at + recheck - now_s()).min(recheck));
        // had the file its time already when the answers that are there were given?
        let mut look = || self.check(file, next, left() + self.since.elapsed().as_secs_f64() <= 0.0);
        let first = look();
        let wait = left();
        if first != Look::Short || wait <= 0.0 {
            return first;
        }
        let until = Instant::now() + Duration::from_secs_f64(wait);
        loop {
            if stop_signal() != 0 {
                return Look::Other;
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            std::thread::sleep(left.min(Duration::from_millis(50)));
        }
        look()
    }

    fn check(&mut self, file: &Target, next: &[u8], written: bool) -> Look {
        self.ask(file, next, written).unwrap_or(Look::Other)
    }

    /// Has a read stalled that did not return yet? Nothing was handed over since then, so any answer says that it returned.
    fn paused(&mut self) -> bool {
        if self.busy && self.rx.as_ref().map_or(true, |rx| rx.try_recv().is_err()) {
            self.skipped += 1;
            return true;
        }
        if self.busy {
            (self.report)(&format!("INFO executable_check_resumed: {} files not checked (EventID 11)", self.skipped));
            self.busy = false;
            self.skipped = 0;
        }
        false
    }

    /// `written`: the file had its time to be written; if not, one that was too short when it was read ahead is read again.
    fn ask(&mut self, file: &Target, next: &[u8], written: bool) -> Option<Look> {
        if self.tx.is_none() {
            let (tq, rq) = channel::<Vec<(u64, Target)>>();
            let (ta, ra) = channel();
            let (read, leave) = (self.read, self.leave.clone());
            std::thread::Builder::new().name("drop-reader".into()).spawn(move || {
                for (n, (p, i, d)) in rq.into_iter().flatten() {
                    let look = if n <= leave.load(Ordering::Relaxed) { Look::Other } else { read(&p, i, d) };
                    if ta.send((n, look)).is_err() {
                        break;
                    }
                }
            }).ok()?;
            self.tx = Some(tq);
            self.rx = Some(ra);
        }
        if self.paused() || self.alone.as_mut().map_or(false, |a| a.paused()) {
            return None;
        }
        if self.since.elapsed() >= self.ahead_for {
            while let Ok(a) = self.rx.as_ref()?.try_recv() {
                self.note(a);
            }
            // the answers come in order: the files without one are read from now on
            while self.ahead.front().map_or(false, |a| a.2.is_some()) {
                self.ahead.pop_front();
            }
            self.since = Instant::now();
        }
        if let Some(i) = self.ahead.iter().position(|a| a.1 == *file) {
            let look = self.answer(i)?;
            self.ahead.drain(..=i);
            if look != Look::Short || written {
                return Some(look);
            }
        }
        if !self.ahead.is_empty() {
            // the thread is still at the files of later lines, and one of them may hang
            let (read, report) = (self.read, self.report);
            let alone = self.alone.get_or_insert_with(|| Box::new(DropReader { read, report, ..DropReader::new() }));
            return alone.ask(file, &[], true);
        }
        let mut files = vec![file.clone()];
        read_ahead(next, &self.fields, &mut files);
        self.since = Instant::now();
        let files: Vec<(u64, Target)> = (self.seq + 1..).zip(files).collect();
        self.seq += files.len() as u64;
        self.ahead.extend(files.iter().map(|(n, f)| (*n, f.clone(), None)));
        self.tx.as_ref()?.send(files).ok()?;
        let look = self.answer(0)?;
        self.ahead.pop_front();
        Some(look)
    }

    /// Waits for the answer to the file at place `i` of `ahead`.
    fn answer(&mut self, i: usize) -> Option<Look> {
        loop {
            if let Some(look) = self.ahead.get(i)?.2 {
                return Some(look);
            }
            if stop_signal() != 0 && self.since.elapsed() >= DROP_TIMEOUT {
                return None; // many slow reads before this one
            }
            let Ok(a) = self.rx.as_ref()?.recv_timeout(DROP_TIMEOUT) else { break };
            self.note(a);
        }
        let stalled = self.ahead.iter().find(|a| a.2.is_none()).map(|a| audit_text(&a.1.0)).unwrap_or_default();
        self.busy = true;
        self.ahead.clear();
        self.leave.store(self.seq, Ordering::Relaxed);
        (self.report)(&format!("WARN executable_check_stalled: reading {} took more than {} ms (FUSE or network \
                        file system?); EventID 29 is paused until it returns",
                       stalled, DROP_TIMEOUT.as_millis()));
        None
    }

    /// An answer to a file from before a stall has no place any more.
    fn note(&mut self, (n, look): (u64, Look)) {
        if let Ok(i) = self.ahead.binary_search_by_key(&n, |a| a.0) {
            self.ahead[i].2 = Some(look);
        }
    }
}

/// EVENT.File of EventID 29.
pub(crate) fn file_object((path, kind): (String, &str)) -> Map<String, Value> {
    [("Path", Value::from(path)), ("Type", Value::from(kind))].into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

/// (path as Laurel writes it, kind) of an executable file the event created (EventID 29), or None. `next`: the lines that
/// were read together with this one.
pub(crate) fn dropped_executable(ev: &Map<String, Value>, rd: &mut DropReader, next: &[u8]) -> Option<(String, &'static str)> {
    let file = drop_target(ev)?;
    let at = ev.get("ID").and_then(|v| v.as_str()).map(event_time).filter(|&t| t > 0.0);
    match rd.check_written(&file, at, next) {
        Look::Exec(kind) => Some((laurel_encode(&file.0), kind)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dropped_executable_is_read_from_the_file() {
        use std::os::unix::ffi::OsStrExt;
        let dir = format!("/tmp/amod-drop-{}", std::process::id());
        std::fs::create_dir_all(&dir).unwrap();
        // ELF header up to e_type: 64-bit, little endian (EI_DATA 1) or big endian (2)
        let elf_hdr = |data: u8, t: u16| {
            let mut h = vec![0x7f, b'E', b'L', b'F', 2, data, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            h.extend_from_slice(&if data == 1 { t.to_le_bytes() } else { t.to_be_bytes() });
            h.extend_from_slice(&[0u8; 46]);
            h
        };
        let p = |n: &str| format!("{}/{}", dir, n);
        let files: Vec<(String, Vec<u8>)> = vec![
            (p("exec.bin"), elf_hdr(1, 2)), (p("lib.so"), elf_hdr(1, 3)), (p("be.bin"), elf_hdr(2, 2)),
            (p("obj.o"), elf_hdr(1, 1)), (p("core"), elf_hdr(1, 4)), (p("short.bin"), b"\x7fELF\x02\x01\x01\x00".to_vec()),
            (p("b.sh"), b"#!/bin/sh\necho\n".to_vec()), (p("c.txt"), b"hello".to_vec()),
            (p("x+y%z.bin"), elf_hdr(1, 2)),
        ];
        for (f, b) in &files {
            std::fs::write(f, b).unwrap();
        }
        let raw = { let mut v = p("r").into_bytes(); v.extend_from_slice(b"\xff\xfe.bin"); v };
        std::fs::write(std::ffi::OsStr::from_bytes(&raw), elf_hdr(1, 2)).unwrap();
        // a PATH item as Laurel writes it (name encoded); a name that is not there gets the inode of exec.bin
        let ev_k = |name: &[u8], cwd: &str, key: &str| -> Map<String, Value> {
            let full = if name.starts_with(b"/") { name.to_vec() } else { format!("{}/", cwd).into_bytes().into_iter().chain(name.iter().copied()).collect() };
            let m = std::fs::symlink_metadata(std::ffi::OsStr::from_bytes(&full)).or_else(|_| std::fs::metadata(p("exec.bin"))).unwrap();
            let dev = format!("{:02x}:{:02x}", libc::major(m.dev() as libc::dev_t), libc::minor(m.dev() as libc::dev_t));
            let item = serde_json::json!({"item": 1, "name": laurel_encode(name), "inode": m.ino(), "dev": dev, "nametype": "CREATE"});
            let v = serde_json::json!({"SYSCALL": {"key": key}, "PATH": [{"item": 0, "name": dir, "nametype": "PARENT"}, item],
                                       "CWD": {"cwd": cwd}});
            v.as_object().unwrap().clone()
        };
        let ev = |name: &str, cwd: &str| ev_k(name.as_bytes(), cwd, DROP_KEY);
        let mut rd = DropReader::new();
        let mut de = |e: &Map<String, Value>| dropped_executable(e, &mut rd, &[]);
        assert_eq!(de(&ev(&p("exec.bin"), "/")), Some((p("exec.bin"), "ELF")));
        assert_eq!(de(&ev(&p("lib.so"), "/")), Some((p("lib.so"), "ELF")));
        assert_eq!(de(&ev(&p("be.bin"), "/")), Some((p("be.bin"), "ELF")));
        assert_eq!(de(&ev(&p("b.sh"), "/")), Some((p("b.sh"), "script")));
        // object files, core dumps, a header cut short, text: not programs
        for n in ["obj.o", "core", "short.bin", "c.txt"] {
            assert_eq!(de(&ev(&p(n), "/")), None, "{}", n);
        }
        // names Laurel encodes ('+', '%', bytes that are not UTF-8) are decoded to open the file
        assert_eq!(de(&ev(&p("x+y%z.bin"), "/")), Some((laurel_encode(p("x+y%z.bin").as_bytes()), "ELF")));
        assert_eq!(de(&ev_k(&raw, "/", DROP_KEY)), Some((laurel_encode(&raw), "ELF")));
        // a relative name is joined with the working directory, "." and ".." are folded
        assert_eq!(de(&ev("./x/../exec.bin", &dir)), Some((p("exec.bin"), "ELF")));
        // another key (a [[watch]] or a log rule), missing, a directory, a symlink, a FIFO (never blocks): nothing
        assert_eq!(de(&ev_k(p("exec.bin").as_bytes(), "/", "tactic_evasion_log_wipe")), None);
        assert_eq!(de(&ev(&p("none"), "/")), None);
        assert_eq!(de(&ev(&dir, "/")), None);
        std::os::unix::fs::symlink(p("exec.bin"), p("l")).unwrap();
        assert_eq!(de(&ev(&p("l"), "/")), None);
        let fifo = std::ffi::CString::new(p("fifo")).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert_eq!(de(&ev(&p("fifo"), "/")), None);
        // a directory swapped for a symlink to /dev: the device is never opened for reading (only O_PATH), nothing
        std::os::unix::fs::symlink("/dev", p("d")).unwrap();
        assert_eq!(de(&ev(&format!("{}/null", p("d")), "/")), None);
        // an executable reached through a directory symlink is read through its O_PATH descriptor
        std::os::unix::fs::symlink(&dir, p("s")).unwrap();
        assert_eq!(de(&ev(&format!("{}/exec.bin", p("s")), "/")).map(|x| x.1), Some("ELF"));
        // the kernel says it is no regular file: nothing to read; a mode without a type, or none, decides nothing
        let mode = |m: Value| { let mut e = ev(&p("exec.bin"), "/"); e["PATH"][1]["mode"] = m; drop_target(&e).is_some() };
        assert!(!mode("0o40700".into()) && !mode("0o10644".into()) && !mode("0o140755".into()));
        assert!(mode("0o100755".into()) && mode("0o755".into()) && mode("40700".into()) && mode("0oz".into()) && mode(Value::from(16832)) && mode(Value::Null));
        // the same name with another inode (a file of another mount namespace): nothing
        let mut other = ev(&p("exec.bin"), "/");
        other["PATH"][1]["inode"] = Value::from(1u64);
        assert_eq!(de(&other), None);
        assert_eq!(de(&Map::new()), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The line of an event that created a file with inode 1 on device 0.
    fn line(name: &str) -> String {
        format!("{{\"ID\":\"1.000:1\",\"SYSCALL\":{{\"key\":\"{}\"}},\"CWD\":{{\"cwd\":\"/\"}},\"PATH\":[{{\"name\":\"{}\",\"inode\":1,\"dev\":\"00:00\",\
                 \"nametype\":\"CREATE\"}}]}}\n", DROP_KEY, name)
    }

    fn file(name: &str) -> Target {
        (name.as_bytes().to_vec(), 1, 0)
    }

    #[test]
    fn drop_reader_does_not_wait_for_a_stalled_read() {
        use std::sync::Mutex;
        static SAID: Mutex<Vec<String>> = Mutex::new(Vec::new());
        fn slow(p: &[u8], _: u64, _: u64) -> Look {
            if p.starts_with(b"/stall") {
                std::thread::sleep(Duration::from_millis(600));
            }
            Look::Exec("ELF")
        }
        // the file alone, and read ahead with the files of the next lines: the same answers, messages and times
        let next = ["/x", "/stall", "/b", "/stall2", "/stall3", "/c", "/d"].map(line).concat();
        for next in [&b""[..], next.as_bytes()] {
            let mut rd = DropReader::new();
            rd.read = slow;
            rd.report = |s| SAID.lock().unwrap().push(s.into());
            assert_eq!(rd.check(&file("/a"), next, true), Look::Exec("ELF"));
            assert_eq!(rd.check(&file("/x"), next, true), Look::Exec("ELF"));
            let t = Instant::now();
            assert_eq!(rd.check(&file("/stall"), next, true), Look::Other);
            assert!(t.elapsed() < Duration::from_millis(500));
            // while the read is stalled, checks return at once
            let t = Instant::now();
            assert_eq!(rd.check(&file("/b"), next, true), Look::Other);
            assert!(t.elapsed() < Duration::from_millis(50));
            assert!(rd.busy && rd.skipped == 1);
            // once it returns, checks go on: the other files from before the stall are not read any more
            std::thread::sleep(Duration::from_millis(700));
            assert_eq!(rd.check(&file("/c"), &[], true), Look::Exec("ELF"));
            assert_eq!(rd.check(&file("/d"), &[], true), Look::Exec("ELF"));
            assert!(!rd.busy && rd.ahead.is_empty());
            let said = std::mem::take(&mut *SAID.lock().unwrap());
            assert!(said.len() == 2 && said[0].starts_with("WARN executable_check_stalled: reading \"/stall\" took more than 200 ms ("), "{:?}", said);
            assert_eq!(said[1], "INFO executable_check_resumed: 1 files not checked (EventID 11)");
        }
    }

    #[test]
    fn the_files_of_the_next_lines_are_read_with_this_one() {
        // what the file name says; "late": too short at the first look
        fn by_name(p: &[u8], _: u64, _: u64) -> Look {
            use std::sync::atomic::AtomicBool;
            static LATE: AtomicBool = AtomicBool::new(false);
            match &p[..2] {
                b"/e" => Look::Exec("ELF"),
                b"/s" => Look::Short,
                b"/l" if !LATE.swap(true, Ordering::Relaxed) => Look::Short,
                b"/l" => Look::Exec("script"),
                _ => Look::Other,
            }
        }
        let new = || { let mut rd = DropReader::new(); rd.read = by_name; rd.ahead_for = Duration::from_secs(60); rd };
        let mut rd = new();
        // a line that created no file, one that is cut inside, an openat2, a file that comes twice, and the start of the last line
        let next = format!("{{\"ID\":\"1.000:2\"}}\n{}{}\n{}{}{}{}{}{}", line("/o1"), &line("/x")[..100], line("/y"),
                           line("/z").replace("\"key\"", "\"SYSCALL\":\"openat2\",\"key\""), line("/e2"), line("/o1"), line("/late"), &line("/e3")[..100]);
        let ask = |rd: &mut DropReader, name: &str, written: bool| (rd.check(&file(name), next.as_bytes(), written), rd.seq, rd.ahead.len());
        assert_eq!(ask(&mut rd, "/e1", true), (Look::Exec("ELF"), 6, 5));
        // no file is handed over again; each answer belongs to its line, also when a line in between has no turn
        assert_eq!(ask(&mut rd, "/o1", true), (Look::Other, 6, 4));
        assert_eq!(ask(&mut rd, "/o1", true), (Look::Other, 6, 1));
        // too short when it was read ahead: read again, unless it had its time
        assert_eq!(ask(&mut rd, "/late", false), (Look::Exec("script"), 12, 5));
        // the same name with another inode is another file, read apart from those of the later lines
        assert_eq!(rd.check(&(b"/e2".to_vec(), 2, 0), &[], true), Look::Exec("ELF"));
        assert_eq!((rd.seq, rd.ahead.len(), rd.alone.as_ref().map(|r| r.seq)), (12, 5, Some(1)));
        assert_eq!(ask(&mut rd, "/o1", true), (Look::Other, 12, 4));
        // an answer does not count for long
        while rd.ahead.iter().any(|a| a.2.is_none()) {
            let a = rd.rx.as_ref().unwrap().recv().unwrap();
            rd.note(a);
        }
        rd.ahead_for = Duration::ZERO;
        assert_eq!(ask(&mut rd, "/e2", true), (Look::Exec("ELF"), 18, 5));
        // at most AHEAD files at once, the next ones with the next line that asks
        let next: String = (0..200).map(|i| line(&format!("/e{}", i))).collect();
        let mut rd = new();
        let at: Vec<usize> = next.match_indices('\n').map(|(i, _)| i + 1).collect();
        for i in 0..200 {
            assert_eq!(rd.check(&file(&format!("/e{}", i)), &next.as_bytes()[at[i]..], true), Look::Exec("ELF"));
            assert_eq!(rd.seq as usize, ((i / AHEAD + 1) * AHEAD).min(200), "{}", i);
        }
        let mut rd = new();
        assert_eq!(rd.check(&file("/short"), line("/short").as_bytes(), true), Look::Short);
        assert_eq!((rd.check(&file("/short"), &[], true), rd.seq), (Look::Short, 2));
    }

    /// A file that is read again waits for no file of a later line: one of them may be on a file system that does not answer.
    /// When it stalls itself, all checks pause as ever.
    #[test]
    fn a_file_is_read_again_apart_from_those_of_later_lines() {
        use std::sync::{atomic::AtomicBool, Mutex};
        static SAID: Mutex<Vec<String>> = Mutex::new(Vec::new());
        static HANG: AtomicBool = AtomicBool::new(true);
        // "/late" and "/again" are too short at the first look; "/stall" hangs, and "/again" does at the second look
        fn read(p: &[u8], _: u64, _: u64) -> Look {
            static SEEN: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());
            let first = !SEEN.lock().unwrap().iter().any(|x| x == p);
            SEEN.lock().unwrap().push(p.to_vec());
            while (p == b"/stall" || (p == b"/again" && !first)) && HANG.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(5));
            }
            if first && matches!(p, b"/late" | b"/again") { Look::Short } else { Look::Exec("ELF") }
        }
        let new = || { let mut rd = DropReader::new(); rd.read = read; rd.report = |s| SAID.lock().unwrap().push(s.into()); rd };
        let next = ["/b", "/stall", "/c"].map(line).concat();
        let mut rd = new();
        assert_eq!(rd.check(&file("/late"), next.as_bytes(), false), Look::Short);
        std::thread::sleep(AHEAD_FOR);
        // the first file is written by now, and the answer to the second one is too old
        assert_eq!(rd.check(&file("/late"), next.as_bytes(), true), Look::Exec("ELF"));
        assert_eq!(rd.check(&file("/b"), next.as_bytes(), true), Look::Exec("ELF"));
        assert!(SAID.lock().unwrap().is_empty());
        assert_eq!(rd.check(&file("/stall"), next.as_bytes(), true), Look::Other);
        let next = ["/x", "/y"].map(line).concat();
        let mut rd = new();
        assert_eq!(rd.check(&file("/again"), next.as_bytes(), false), Look::Short);
        assert_eq!(rd.check(&file("/again"), next.as_bytes(), true), Look::Other);
        assert_eq!(rd.check(&file("/x"), next.as_bytes(), true), Look::Other);
        HANG.store(false, Ordering::Relaxed);
        let mut returned = || { std::thread::sleep(Duration::from_millis(5)); rd.check(&file("/y"), next.as_bytes(), true) == Look::Exec("ELF") };
        assert!((0..400).any(|_| returned()));
        let said = SAID.lock().unwrap();
        let starts = ["WARN executable_check_stalled: reading \"/stall\" ", "WARN executable_check_stalled: reading \"/again\" ", "INFO executable_check_resumed: "];
        assert!(said.len() == 3 && said.iter().zip(starts).all(|(s, t)| s.starts_with(t)), "{:?}", said);
    }

    /// Too short when it was read ahead, and its event is old enough only now: that look does not count.
    #[test]
    fn a_file_read_ahead_too_early_is_read_again() {
        fn read(p: &[u8], _: u64, _: u64) -> Look {
            static LOOKS: AtomicU64 = AtomicU64::new(0);
            if p == b"/late" && LOOKS.fetch_add(1, Ordering::Relaxed) == 0 { Look::Short } else { Look::Exec("ELF") }
        }
        let mut rd = DropReader::new();
        (rd.read, rd.ahead_for) = (read, Duration::from_secs(60));
        let at = now_s() - RECHECK_AFTER + 0.4;
        assert_eq!(rd.check_written(&file("/a"), None, line("/late").as_bytes()), Look::Exec("ELF"));
        std::thread::sleep(Duration::from_millis(450));
        assert_eq!(rd.check_written(&file("/late"), Some(at), &[]), Look::Exec("ELF"));
    }

    #[test]
    fn a_file_written_after_its_event_is_read_again() {
        let dir = format!("/tmp/amod-late-{}", std::process::id());
        std::fs::create_dir_all(&dir).unwrap();
        let f = format!("{}/late.bin", dir);
        std::fs::write(&f, b"").unwrap();
        let m = std::fs::metadata(&f).unwrap();
        let late = (f.clone().into_bytes(), m.ino(), m.dev());
        // the first bytes: still empty, the start of the magic or "#": too short; anything else: not a program
        for (b, want) in [(&b""[..], Look::Short), (b"\x7fE", Look::Short), (b"\x7fELF\x02\x01", Look::Short),
                          (b"#", Look::Short), (b"#!", Look::Exec("script")), (b"MZ", Look::Other),
                          (b"\x7fELX", Look::Other), (b"hello world, a long text", Look::Other)] {
            std::fs::write(&f, b).unwrap();
            assert_eq!(executable_kind(&late.0, late.1, late.2), want, "{:?}", b);
        }
        std::fs::write(&f, b"").unwrap();
        let mut rd = DropReader::new();
        rd.recheck = 0.4;
        // written 0.1 s after the event: found on the second read, 0.4 s after the event
        let w = f.clone();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            std::fs::write(&w, b"#!/bin/sh\n").unwrap();
        });
        let t = Instant::now();
        assert_eq!(rd.check_written(&late, Some(now_s()), &[]), Look::Exec("script"));
        assert!(t.elapsed() >= Duration::from_millis(350) && t.elapsed() < Duration::from_millis(800));
        writer.join().unwrap();
        // still empty after the wait: not a program; an event already old enough: no wait
        std::fs::write(&f, b"").unwrap();
        assert_eq!(rd.check_written(&late, Some(now_s()), &[]), Look::Short);
        let t = Instant::now();
        assert_eq!(rd.check_written(&late, Some(now_s() - 5.0), &[]), Look::Short);
        assert_eq!(rd.check_written(&late, None, &[]), Look::Short);
        assert!(t.elapsed() < Duration::from_millis(100));
        // a clock that jumped back (an event "in the future"): at most `recheck`
        let t = Instant::now();
        rd.check_written(&late, Some(now_s() + 3600.0), &[]);
        assert!(t.elapsed() < Duration::from_millis(800));
        // a program: no second read, no wait
        std::fs::write(&f, b"#!/bin/sh\n").unwrap();
        let t = Instant::now();
        assert_eq!(rd.check_written(&late, Some(now_s()), &[]), Look::Exec("script"));
        assert!(t.elapsed() < Duration::from_millis(100));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
