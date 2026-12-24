//! Where a program file on this host came from: which process wrote it, and how. Asked when the file is run.
//!
//! The kernel tells each write of an ELF header into a file (kernel.rs). A process that opened an executable file before is copying; one
//! that has a connection received it; a linker of a package compiled it; a packaged program that did neither made it out of something
//! else: it decoded, decrypted or unpacked it. A program of no package that writes a program carries it inside or made it itself.
//! A copy that the kernel makes for the program (copy_file_range(2), sendfile(2), a clone) shows no write: nothing is known then, and
//! nothing is told. The same holds for a file filled through mmap(2) or io_uring.
//! Sources: T1140 https://attack.mitre.org/techniques/T1140/, T1027.004 https://attack.mitre.org/techniques/T1027/004/, T1027.009
//! https://attack.mitre.org/techniques/T1027/009/, T1027.014 https://attack.mitre.org/techniques/T1027/014/, T1105 https://attack.mitre.org/techniques/T1105/.

use std::collections::HashMap;
use auditd_modular::process::Proc;
use auditd_modular::program::base;
use auditd_modular::starts::now;
use auditd_modular::told::number;
use auditd_modular::whose::Whose;

/// All times are those of the kernel's events, in nanoseconds: what is told late does not count as done late
const KEEP: u64 = 3600 * 1_000_000_000;
const MAX: usize = 8192;

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Maker {
    pub(crate) how: &'static str,
    pub(crate) pid: i32,
    /// as much of it as a record shows
    pub(crate) exe: Vec<u8>,
    /// the number of all of it
    path: u64,
}

const SHOWN: usize = 1024;

/// A file that began so much later than a write is not the one that was written: the kernel gave it the number of one that was deleted. (The time
/// that a file system notes can be a tick of the kernel's clock early, never late)
const LATER: u64 = 20_000_000;

fn path(exe: &str) -> u64 {
    number(exe.trim_end_matches(" (deleted)"))
}

#[derive(Default)]
pub(crate) struct Made {
    /// process -> it read an executable file; it connected
    read: HashMap<i32, u64>,
    connected: HashMap<i32, u64>,
    files: HashMap<(u32, u64), (u64, Maker)>,
}

/// Programs that turn objects into a program: their package says what they are.
fn linker(exe: &str) -> bool {
    let n = base(exe);
    ["ld", "bfd", "gold", "lld", "mold", "strip", "objcopy", "tcc", "rustc", "patchelf"].iter().any(|s| n == *s || n.ends_with(&format!("-{}", s)) || n.ends_with(&format!(".{}", s)))
        || exe.ends_with("/link") && exe.contains("/go")
}

/// Programs that get files from another host over a connection of their parent.
fn receiver(exe: &str) -> bool {
    matches!(base(exe), "sftp-server" | "scp" | "sshd" | "sshd-session" | "rsync")
}

fn prune<K: std::hash::Hash + Eq, V>(m: &mut HashMap<K, V>, at: impl Fn(&V) -> u64) {
    if m.len() >= MAX {
        let old = now().saturating_sub(KEEP);
        m.retain(|_, v| at(v) > old);
        if m.len() >= MAX {
            m.clear();
        }
    }
}

impl Made {
    /// A new process has this number: what was done before, another one did.
    pub(crate) fn began(&mut self, pid: i32, at: u64) {
        self.runs(pid, at);
        if self.connected.get(&pid).map_or(false, |t| *t < at) {
            self.connected.remove(&pid);
        }
    }

    /// It runs another program now; a connection stays open.
    pub(crate) fn runs(&mut self, pid: i32, at: u64) {
        if self.read.get(&pid).map_or(false, |t| *t < at) {
            self.read.remove(&pid);
        }
    }

    pub(crate) fn reads(&mut self, pid: i32, at: u64) {
        prune(&mut self.read, |v| *v);
        self.read.insert(pid, at);
    }

    pub(crate) fn connects(&mut self, pid: i32, at: u64) {
        prune(&mut self.connected, |v| *v);
        self.connected.insert(pid, at);
    }

    pub(crate) fn writes(&mut self, file: (u32, u64), p: &Proc, w: Whose, at: u64) {
        let exe = String::from_utf8_lossy(&p.exe);
        let how = if self.connected.contains_key(&p.pid) || receiver(&exe) && w == Whose::Packaged {
            "received"
        } else if w == Whose::Packaged && linker(&exe) {
            "compiled"
        } else if self.read.contains_key(&p.pid) {
            "copied"
        } else if w == Whose::Packaged {
            "decoded"
        } else {
            "dropped"
        };
        prune(&mut self.files, |v| v.0);
        self.files.insert(file, (at, Maker { how, pid: p.pid, exe: p.exe[..p.exe.len().min(SHOWN + 1)].to_vec(), path: path(&exe) }));
    }

    /// Who made the program that runs `from` a path now; `born`: when its file began, 0 when no one knows.
    pub(crate) fn maker(&self, file: (u32, u64), from: &str, born: u64) -> Option<Maker> {
        let (t, m) = self.files.get(&file)?;
        if t + KEEP < now() || born > t + LATER {
            return None;
        }
        // a program that puts another in its own place
        Some(if m.path == path(from) { Maker { how: "itself", ..m.clone() } } else { m.clone() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use auditd_modular::procs::nobody;

    #[test]
    fn how_a_program_was_made() {
        let p = |pid: i32, exe: &str| Proc { exe: exe.as_bytes().to_vec(), ..nobody(pid) };
        let mut m = Made::default();
        let how = |m: &mut Made, p: &Proc, w| { m.writes((1, 7), p, w, now()); m.maker((1, 7), "/tmp/new", 0).unwrap().how };
        assert_eq!(how(&mut m, &p(1, "/usr/bin/base64"), Whose::Packaged), "decoded");
        m.reads(2, 20);
        // the beginning of this very program is told after what it did
        m.runs(2, 10);
        assert_eq!(how(&mut m, &p(2, "/usr/bin/cp"), Whose::Packaged), "copied");
        m.began(2, 30);
        assert_eq!(how(&mut m, &p(2, "/usr/bin/gzip"), Whose::Packaged), "decoded");
        assert_eq!(how(&mut m, &p(3, "/usr/bin/x86_64-linux-gnu-ld.bfd"), Whose::Packaged), "compiled");
        assert_eq!(how(&mut m, &p(3, "/tmp/ld"), Whose::Foreign), "dropped");
        assert_eq!(how(&mut m, &p(4, "/usr/lib/openssh/sftp-server"), Whose::Packaged), "received");
        m.connects(5, 20);
        m.began(5, 10);
        assert_eq!(how(&mut m, &p(5, "/usr/bin/curl"), Whose::Packaged), "received");
        assert_eq!(how(&mut m, &p(6, "/tmp/new (deleted)"), Whose::Foreign), "itself");
        let long = format!("/tmp/{}x", "a/".repeat(2000));
        m.writes((1, 9), &p(7, &long), Whose::Foreign, now());
        assert_eq!((m.maker((1, 9), &long, 0).unwrap().how, m.maker((1, 9), &long[..3000], 0).unwrap()), ("itself", Maker { how: "dropped", pid: 7, exe: long.as_bytes()[..SHOWN + 1].to_vec(), path: path(&long) }));
        assert_eq!(m.maker((1, 8), "/tmp/new", 0), None);
        // written right after it began; one that began later has the number of a file that was deleted
        let t = now();
        m.writes((1, 9), &p(8, "/usr/bin/base64"), Whose::Packaged, t);
        assert!(m.maker((1, 9), "/tmp/new", t - 1000).is_some() && m.maker((1, 9), "/tmp/new", t + LATER).is_some());
        assert_eq!(m.maker((1, 9), "/tmp/new", t + 2 * LATER), None);
    }
}
