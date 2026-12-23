//! Executable files dropped in /tmp, /var/tmp, /dev/shm (EventID 29, DET-083).

use auditd_modular::program::normalize_path;
use std::os::unix::fs::{FileExt, MetadataExt};
use auditd_modular::{audit_text, laurel_decode, laurel_encode, now_s, stop_signal};
use serde_json::{Map, Value};
use crate::output::alert;
use crate::procfs::event_time;

/// The key of rules.d/36-file-drop.rules: the kernel rules decide which created files are read (docs/event-ids.md,
/// EventID 29), so a path reached through a symlink or a relative name counts as well.
pub(crate) const DROP_KEY: &str = "tactic_exec_file_drop";
pub(crate) const FILE_DROP_DET: &str = "DET-083";
/// How long one file read may take before the check is paused (a FUSE or network file system that does not answer).
const DROP_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(200);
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
fn drop_target(ev: &Map<String, Value>) -> Option<(Vec<u8>, u64, u64)> {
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

/// Reads files in a thread of its own, so that a file system that does not answer (FUSE, NFS) never stops the
/// enricher: after DROP_TIMEOUT the event stays EventID 11 and further checks are skipped until that read returns.
pub(crate) struct DropReader {
    tx: Option<std::sync::mpsc::Sender<(u64, Vec<u8>, u64, u64)>>,
    rx: Option<std::sync::mpsc::Receiver<(u64, Look)>>,
    seq: u64,
    busy: bool,
    skipped: u64,
    read: fn(&[u8], u64, u64) -> Look,
    report: fn(&str),
    /// RECHECK_AFTER (seconds; shorter in tests)
    recheck: f64,
}

impl DropReader {
    pub(crate) fn new() -> DropReader {
        DropReader { tx: None, rx: None, seq: 0, busy: false, skipped: 0, read: executable_kind, report: alert,
                     recheck: RECHECK_AFTER }
    }

    fn check(&mut self, path: Vec<u8>, ino: u64, dev: u64) -> Look {
        self.ask(path, ino, dev).unwrap_or(Look::Other)
    }

    /// The file read again when it was too short: once the event (at time `at`, seconds) is `recheck` old. The wait
    /// is to a point in time, not a pause per file: once the enricher is that far behind the events, it does not wait
    /// at all, so its rate does not drop; the events keep their order. A stop request ends the wait (the event stays
    /// EventID 11).
    fn check_written(&mut self, path: Vec<u8>, ino: u64, dev: u64, at: Option<f64>) -> Look {
        let first = self.check(path.clone(), ino, dev);
        let Some(at) = at else { return first };
        let wait = (at + self.recheck - now_s()).min(self.recheck);
        if first != Look::Short || wait <= 0.0 {
            return first;
        }
        let until = std::time::Instant::now() + std::time::Duration::from_secs_f64(wait);
        loop {
            if stop_signal() != 0 {
                return Look::Other;
            }
            let left = until.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                break;
            }
            std::thread::sleep(left.min(std::time::Duration::from_millis(50)));
        }
        self.check(path, ino, dev)
    }

    fn ask(&mut self, path: Vec<u8>, ino: u64, dev: u64) -> Option<Look> {
        if self.tx.is_none() {
            let (tq, rq) = std::sync::mpsc::channel::<(u64, Vec<u8>, u64, u64)>();
            let (ta, ra) = std::sync::mpsc::channel();
            let read = self.read;
            std::thread::Builder::new().name("drop-reader".into()).spawn(move || {
                for (n, p, i, d) in rq {
                    if ta.send((n, read(&p, i, d))).is_err() {
                        break;
                    }
                }
            }).ok()?;
            self.tx = Some(tq);
            self.rx = Some(ra);
        }
        let rx = self.rx.as_ref()?;
        if self.busy {
            // the stalled read may have returned: its answer is the last one sent
            match rx.try_recv() {
                Ok((n, _)) if n == self.seq => {
                    (self.report)(&format!("INFO executable_check_resumed: {} files not checked (EventID 11)", self.skipped));
                    self.busy = false;
                    self.skipped = 0;
                }
                _ => {
                    self.skipped += 1;
                    return None;
                }
            }
        }
        self.seq += 1;
        self.tx.as_ref()?.send((self.seq, path.clone(), ino, dev)).ok()?;
        loop {
            match rx.recv_timeout(DROP_TIMEOUT) {
                Ok((n, r)) if n == self.seq => return Some(r),
                Ok(_) => continue,
                Err(_) => {
                    self.busy = true;
                    (self.report)(&format!("WARN executable_check_stalled: reading {} took more than {} ms (FUSE or network \
                                    file system?); EventID 29 is paused until it returns",
                                   audit_text(&path), DROP_TIMEOUT.as_millis()));
                    return None;
                }
            }
        }
    }
}

/// EVENT.File of EventID 29.
pub(crate) fn file_object((path, kind): (String, &str)) -> Map<String, Value> {
    [("Path", Value::from(path)), ("Type", Value::from(kind))].into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

/// (path as Laurel writes it, kind) of an executable file the event created (EventID 29), or None.
pub(crate) fn dropped_executable(ev: &Map<String, Value>, rd: &mut DropReader) -> Option<(String, &'static str)> {
    let (p, ino, dev) = drop_target(ev)?;
    let at = ev.get("ID").and_then(|v| v.as_str()).map(event_time).filter(|&t| t > 0.0);
    match rd.check_written(p.clone(), ino, dev, at) {
        Look::Exec(kind) => Some((laurel_encode(&p), kind)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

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
        let mut de = |e: &Map<String, Value>| dropped_executable(e, &mut rd);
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

    #[test]
    fn drop_reader_does_not_wait_for_a_stalled_read() {
        fn slow(p: &[u8], _: u64, _: u64) -> Look {
            if p == b"/stall" {
                std::thread::sleep(std::time::Duration::from_millis(600));
            }
            Look::Exec("ELF")
        }
        let mut rd = DropReader::new();
        rd.read = slow;
        rd.report = |_| {};
        assert_eq!(rd.check(b"/a".to_vec(), 0, 0), Look::Exec("ELF"));
        let t = Instant::now();
        assert_eq!(rd.check(b"/stall".to_vec(), 0, 0), Look::Other);
        assert!(t.elapsed() < std::time::Duration::from_millis(500));
        // while the read is stalled, checks return at once
        let t = Instant::now();
        assert_eq!(rd.check(b"/b".to_vec(), 0, 0), Look::Other);
        assert!(t.elapsed() < std::time::Duration::from_millis(50));
        assert!(rd.busy && rd.skipped == 1);
        // once it returns, checks go on
        std::thread::sleep(std::time::Duration::from_millis(700));
        assert_eq!(rd.check(b"/c".to_vec(), 0, 0), Look::Exec("ELF"));
        assert!(!rd.busy);
    }

    #[test]
    fn a_file_written_after_its_event_is_read_again() {
        use std::time::Duration;
        let dir = format!("/tmp/amod-late-{}", std::process::id());
        std::fs::create_dir_all(&dir).unwrap();
        let f = format!("{}/late.bin", dir);
        std::fs::write(&f, b"").unwrap();
        let m = std::fs::metadata(&f).unwrap();
        let (ino, dev) = (m.ino(), m.dev());
        // the first bytes: still empty, the start of the magic or "#": too short; anything else: not a program
        for (b, want) in [(&b""[..], Look::Short), (b"\x7fE", Look::Short), (b"\x7fELF\x02\x01", Look::Short),
                          (b"#", Look::Short), (b"#!", Look::Exec("script")), (b"MZ", Look::Other),
                          (b"\x7fELX", Look::Other), (b"hello world, a long text", Look::Other)] {
            std::fs::write(&f, b).unwrap();
            assert_eq!(executable_kind(f.as_bytes(), ino, dev), want, "{:?}", b);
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
        assert_eq!(rd.check_written(f.as_bytes().to_vec(), ino, dev, Some(now_s())), Look::Exec("script"));
        assert!(t.elapsed() >= Duration::from_millis(350) && t.elapsed() < Duration::from_millis(800));
        writer.join().unwrap();
        // still empty after the wait: not a program; an event already old enough: no wait
        std::fs::write(&f, b"").unwrap();
        assert_eq!(rd.check_written(f.as_bytes().to_vec(), ino, dev, Some(now_s())), Look::Short);
        let t = Instant::now();
        assert_eq!(rd.check_written(f.as_bytes().to_vec(), ino, dev, Some(now_s() - 5.0)), Look::Short);
        assert_eq!(rd.check_written(f.as_bytes().to_vec(), ino, dev, None), Look::Short);
        assert!(t.elapsed() < Duration::from_millis(100));
        // a clock that jumped back (an event "in the future"): at most `recheck`
        let t = Instant::now();
        rd.check_written(f.as_bytes().to_vec(), ino, dev, Some(now_s() + 3600.0));
        assert!(t.elapsed() < Duration::from_millis(800));
        // a program: no second read, no wait
        std::fs::write(&f, b"#!/bin/sh\n").unwrap();
        let t = Instant::now();
        assert_eq!(rd.check_written(f.as_bytes().to_vec(), ino, dev, Some(now_s())), Look::Exec("script"));
        assert!(t.elapsed() < Duration::from_millis(100));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
