//! What a program file is, whatever it is called: a copy of an installed shell, interpreter or of the dynamic loader keeps
//! the build ID that its linker wrote (`cp /usr/bin/bash /tmp/worker`). A name is what the user gives a file; this is not.
//!
//! Not recognised: a program compiled anew, or with its note changed. Such a file is a program of nobody's package, which the
//! detections treat as that (package.rs).
//! Sources: ld(1) --build-id https://man7.org/linux/man-pages/man1/ld.1.html, elf(5) (PT_NOTE, NT_GNU_BUILD_ID)
//! https://man7.org/linux/man-pages/man5/elf.5.html, ld.so(8) https://man7.org/linux/man-pages/man8/ld.so.8.html.

use std::collections::HashMap;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};

/// The name of the dynamic loader as a program
pub const LOADER: &str = "ld.so";
const INSTALLED: &[(&str, &str)] = &[
    ("/usr/bin/bash", "bash"), ("/usr/bin/dash", "dash"), ("/usr/bin/sh", "sh"), ("/usr/bin/zsh", "zsh"), ("/usr/bin/ksh", "ksh"),
    ("/usr/bin/ksh93", "ksh"), ("/usr/bin/mksh", "mksh"), ("/usr/bin/fish", "fish"), ("/usr/bin/tcsh", "tcsh"), ("/usr/bin/yash", "yash"),
    ("/usr/bin/busybox", "busybox"), ("/usr/bin/python3", "python"), ("/usr/bin/perl", "perl"), ("/usr/bin/ruby", "ruby"),
    ("/usr/bin/php", "php"), ("/usr/bin/node", "node"), ("/usr/bin/lua", "lua"),
    ("/lib64/ld-linux-x86-64.so.2", LOADER), ("/lib/ld-linux-aarch64.so.1", LOADER), ("/lib/ld-linux.so.2", LOADER),
    ("/lib/ld-musl-x86_64.so.1", LOADER), ("/lib/ld-musl-aarch64.so.1", LOADER),
];
/// The directories of installed programs: there the name says what a file is, and no user can change a link
const SYSTEM_DIRS: &[&str] = &["/usr/bin/", "/usr/sbin/", "/usr/lib", "/bin/", "/sbin/", "/lib"];
const REREAD: Duration = Duration::from_secs(300);
/// A file system that does not answer (FUSE, NFS) must not stop the caller
const TIMEOUT: Duration = Duration::from_millis(200);
const MAX_KEPT: usize = 4096;

/// "ld-linux-x86-64.so.2", "ld-musl-x86_64.so.1", "ld-2.31.so": the loader's own file names.
pub fn loader_name(base: &str) -> bool {
    base.starts_with("ld-") && (base.contains(".so.") || base.ends_with(".so"))
}

pub fn in_system(path: &str) -> bool {
    SYSTEM_DIRS.iter().any(|d| path.starts_with(d)) && !path.contains("/../")
}

/// Opens a regular file for reading and nothing else: O_PATH first, which calls no driver's open.
pub fn open(path: &str) -> Option<File> {
    let p = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_CLOEXEC).open(path).ok()?;
    if !p.metadata().ok()?.is_file() {
        return None;
    }
    std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(format!("/proc/self/fd/{}", p.as_raw_fd())).ok()
}

/// The GNU build ID of a 64-bit ELF file of this machine's byte order.
pub fn build_id(f: &File) -> Option<Vec<u8>> {
    let read = |at: u64, n: usize| -> Option<Vec<u8>> {
        let mut b = vec![0u8; n];
        f.read_exact_at(&mut b, at).ok().map(|_| b)
    };
    let u16at = |b: &[u8], o: usize| Some(u16::from_ne_bytes(b.get(o..o + 2)?.try_into().ok()?));
    let u32at = |b: &[u8], o: usize| Some(u32::from_ne_bytes(b.get(o..o + 4)?.try_into().ok()?));
    let u64at = |b: &[u8], o: usize| Some(u64::from_ne_bytes(b.get(o..o + 8)?.try_into().ok()?));
    let h = read(0, 64)?;
    if h[..5] != [0x7f, b'E', b'L', b'F', 2] {
        return None;
    }
    let (off, size, n) = (u64at(&h, 32)?, u16at(&h, 54)? as usize, u16at(&h, 56)? as usize);
    if size < 56 || n > 64 {
        return None;
    }
    let ph = read(off, size.checked_mul(n)?)?;
    for p in ph.chunks_exact(size).filter(|p| u32at(p, 0) == Some(4)) {
        let notes = read(u64at(p, 8)?, (u64at(p, 32)? as usize).min(4096))?;
        let mut at = 0;
        // namesz, descsz, type, name, desc: each padded to 4 bytes
        while let (Some(ns), Some(ds), Some(t)) = (u32at(&notes, at), u32at(&notes, at + 4), u32at(&notes, at + 8)) {
            let (ns, ds) = (ns as usize, ds as usize);
            if ns > 4096 || ds > 4096 {
                break;
            }
            let desc = at + 12 + ns.div_ceil(4) * 4;
            if t == 3 && notes.get(at + 12..at + 12 + ns) == Some(b"GNU\0") {
                return notes.get(desc..desc + ds).filter(|d| !d.is_empty()).map(|d| d.to_vec());
            }
            at = desc + ds.div_ceil(4) * 4;
        }
    }
    None
}

type Answer = Option<Vec<u8>>;

pub struct Identity {
    /// build ID -> name
    known: HashMap<Vec<u8>, &'static str>,
    read: Option<Instant>,
    /// path -> the name found, for a short time (the file may be replaced)
    seen: HashMap<String, (Instant, Option<&'static str>)>,
    stalled: Option<Receiver<Answer>>,
}

const FRESH: Duration = Duration::from_secs(10);

impl Default for Identity {
    fn default() -> Identity {
        Identity::new()
    }
}

impl Identity {
    pub fn new() -> Identity {
        Identity { known: HashMap::new(), read: None, seen: HashMap::new(), stalled: None }
    }

    fn refresh(&mut self) {
        if self.read.map_or(false, |t| t.elapsed() < REREAD) {
            return;
        }
        self.read = Some(Instant::now());
        self.known = INSTALLED.iter().filter_map(|(p, n)| Some((build_id(&open(p)?)?, *n))).collect();
    }

    /// The installed shell, interpreter or loader that the file `path` is a copy of; None for the installed files themselves,
    /// for any other program and for one that cannot be read.
    pub fn copy_of(&mut self, path: &str) -> Option<&'static str> {
        if !path.starts_with('/') || in_system(path) {
            return None;
        }
        self.look(path)
    }

    /// The same for a running process's file (/proc/PID/exe), wherever it is and also when it was deleted.
    pub fn look(&mut self, path: &str) -> Option<&'static str> {
        if let Some((_, n)) = self.seen.get(path).filter(|s| s.0.elapsed() < FRESH) {
            return *n;
        }
        self.refresh();
        if let Some(rx) = &self.stalled {
            if rx.try_recv().is_err() {
                return None;
            }
            self.stalled = None;
        }
        let (tx, rx) = channel();
        let p = path.to_string();
        std::thread::Builder::new().name("identity".into()).stack_size(1 << 16).spawn(move || {
            let _ = tx.send(open(&p).and_then(|f| build_id(&f)));
        }).ok()?;
        let name = match rx.recv_timeout(TIMEOUT) {
            Ok(a) => a.and_then(|a| self.known.get(&a).copied()),
            Err(_) => {
                self.stalled = Some(rx);
                return None;
            }
        };
        if self.seen.len() >= MAX_KEPT {
            self.seen.clear();
        }
        self.seen.insert(path.to_string(), (Instant::now(), name));
        name
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies() {
        let mut i = Identity::new();
        let d = std::env::temp_dir().join(format!("amod-id-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = |n: &str| d.join(n).to_str().unwrap().to_string();
        std::fs::copy("/usr/bin/bash", p("worker")).unwrap();
        std::fs::copy("/usr/bin/env", p("bash")).unwrap();
        std::fs::write(p("text"), "#!/bin/sh\n").unwrap();
        assert_eq!(i.copy_of(&p("worker")), Some("bash"));
        assert_eq!((i.copy_of(&p("bash")), i.copy_of(&p("text")), i.copy_of(&p("none"))), (None, None, None)); // the name does not count
        assert_eq!((i.copy_of("/usr/bin/bash"), i.copy_of("worker"), i.copy_of("/dev/zero")), (None, None, None));
        std::fs::remove_dir_all(&d).unwrap();
        assert!(loader_name("ld-linux-x86-64.so.2") && loader_name("ld-2.31.so") && !loader_name("ld") && !loader_name("ld-x"));
    }
}
