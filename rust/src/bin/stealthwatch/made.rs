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
use std::time::{Duration, Instant};
use auditd_modular::process::Proc;
use auditd_modular::program::base;
use auditd_modular::whose::Whose;

const KEEP: Duration = Duration::from_secs(3600);
const MAX: usize = 8192;

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Maker {
    pub(crate) how: &'static str,
    pub(crate) pid: i32,
    pub(crate) exe: Vec<u8>,
}

#[derive(Default)]
pub(crate) struct Made {
    /// process -> it read an executable file; it connected
    read: HashMap<i32, Instant>,
    connected: HashMap<i32, Instant>,
    files: HashMap<(u32, u64), (Instant, Maker)>,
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

fn prune<K: std::hash::Hash + Eq, V>(m: &mut HashMap<K, V>, at: impl Fn(&V) -> Instant) {
    if m.len() >= MAX {
        m.retain(|_, v| at(v).elapsed() < KEEP);
        if m.len() >= MAX {
            m.clear();
        }
    }
}

impl Made {
    pub(crate) fn began(&mut self, pid: i32) {
        self.read.remove(&pid);
        self.connected.remove(&pid);
    }

    /// It runs another program now; a connection stays open.
    pub(crate) fn runs(&mut self, pid: i32) {
        self.read.remove(&pid);
    }

    pub(crate) fn reads(&mut self, pid: i32) {
        prune(&mut self.read, |v| *v);
        self.read.insert(pid, Instant::now());
    }

    pub(crate) fn connects(&mut self, pid: i32) {
        prune(&mut self.connected, |v| *v);
        self.connected.insert(pid, Instant::now());
    }

    pub(crate) fn writes(&mut self, file: (u32, u64), p: &Proc, w: Whose) {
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
        self.files.insert(file, (Instant::now(), Maker { how, pid: p.pid, exe: p.exe.clone() }));
    }

    /// Who made the program that runs from `path` now.
    pub(crate) fn maker(&self, file: (u32, u64), path: &str) -> Option<Maker> {
        let (t, m) = self.files.get(&file)?;
        if t.elapsed() >= KEEP {
            return None;
        }
        // a program that puts another in its own place
        let own = String::from_utf8_lossy(&m.exe).trim_end_matches(" (deleted)") == path;
        Some(if own { Maker { how: "itself", ..m.clone() } } else { m.clone() })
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
        let how = |m: &mut Made, p: &Proc, w| { m.writes((1, 7), p, w); m.maker((1, 7), "/tmp/new").unwrap().how };
        assert_eq!(how(&mut m, &p(1, "/usr/bin/base64"), Whose::Packaged), "decoded");
        m.reads(2);
        assert_eq!(how(&mut m, &p(2, "/usr/bin/cp"), Whose::Packaged), "copied");
        m.began(2);
        assert_eq!(how(&mut m, &p(2, "/usr/bin/gzip"), Whose::Packaged), "decoded");
        assert_eq!(how(&mut m, &p(3, "/usr/bin/x86_64-linux-gnu-ld.bfd"), Whose::Packaged), "compiled");
        assert_eq!(how(&mut m, &p(3, "/tmp/ld"), Whose::Foreign), "dropped");
        assert_eq!(how(&mut m, &p(4, "/usr/lib/openssh/sftp-server"), Whose::Packaged), "received");
        m.connects(5);
        assert_eq!(how(&mut m, &p(5, "/usr/bin/curl"), Whose::Packaged), "received");
        assert_eq!(how(&mut m, &p(6, "/tmp/new (deleted)"), Whose::Foreign), "itself");
        assert_eq!(m.maker((1, 8), "/tmp/new"), None);
    }
}
