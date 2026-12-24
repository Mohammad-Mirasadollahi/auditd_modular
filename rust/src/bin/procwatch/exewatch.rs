//! Executables deleted or replaced while they run. hostwatch.rs knows which file each process runs; here each file is asked for its names,
//! by way of one of the processes that run it.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::Instant;
use auditd_modular::process::{stat, stat_at};
use crate::hostwatch::changed;
use crate::output::{emit, emit_as, enc, enc_cap};
use crate::proc_info::read_proc;

const EXE_TAG: &str = "auditd-modular-exewatch";
const EXE_MAX_PER_SCAN: usize = 100;

/// Device and inode of a program file
pub(crate) type File = (u64, u64);

/// The executable of a running process: (link text, dev, inode, link count). Read relative to /proc/<pid>, so both
/// come from one process. None: a kernel thread, a process that ended, or no permission.
fn exe_of(pid: i32) -> Option<(Vec<u8>, u64, u64, u64)> {
    let dir = std::ffi::CString::new(format!("/proc/{}", pid)).unwrap();
    let d = unsafe { libc::open(dir.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if d < 0 {
        return None;
    }
    let r = (|| {
        let mut buf = [0u8; 4096];
        let n = unsafe { libc::readlinkat(d, c"exe".as_ptr(), buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
        if n < 0 {
            return None;
        }
        // stat through the link: the file the process runs, also when its name is gone
        stat_at(d, c"exe").map(|(dev, ino, links)| (buf[..n as usize].to_vec(), dev, ino, links))
    })();
    unsafe { libc::close(d) };
    r
}

/// "DELETED" for a program file that has no name left (deleted, or replaced by rename: link count 0), "MEMFD" for a
/// program run from a memfd_create file; None for a normal file. The kernel adds " (deleted)" to the link text of a
/// file with no name; the link count decides, not the text (a file may be named "x (deleted)").
fn exe_kind(link: &[u8], nlink: u64) -> Option<&'static str> {
    if link.starts_with(b"/memfd:") {
        Some("MEMFD")
    } else if nlink == 0 {
        Some("DELETED")
    } else {
        None
    }
}

/// The path of a link text without the " (deleted)" the kernel adds.
fn exe_path(link: &[u8]) -> &[u8] {
    link.strip_suffix(b" (deleted)").unwrap_or(link)
}

/// Reports each program file that running processes use and that has no name left, once while processes run it, with the first process and
/// the number of processes that run it. A file run only by processes that did not run it at the last look is reported again (its inode number
/// may have been reused).
#[derive(Default)]
pub(crate) struct Deleted {
    /// reported -> the processes that ran it at the last look
    seen: HashMap<File, BTreeSet<i32>>,
    /// a look was made: what is found now was not there when the watcher started
    started: bool,
    dropped: usize,
    last_alert: Option<Instant>,
}

/// The first of the processes that still runs this file, when it has no name left: (kind, pid, link text).
fn nameless(file: File, pids: &BTreeSet<i32>, memfds: &HashSet<File>) -> Option<(&'static str, i32, Vec<u8>)> {
    let me = std::process::id() as i32;
    // the answer of one process holds for all of them
    let (pid, links) = pids.iter().filter(|p| **p != me).find_map(|p| {
        let (dev, ino, links) = stat(format!("/proc/{}/exe", p))?;
        if (dev, ino) != file {
            // another file without a start (prctl(2), PR_SET_MM_EXE_FILE): it is read again at the next look
            changed(Some(*p));
            return None;
        }
        Some((*p, links))
    })?;
    if links > 0 && !memfds.contains(&file) {
        return None;
    }
    let (link, dev, ino, links) = exe_of(pid)?;
    Some((exe_kind(&link, links).filter(|_| (dev, ino) == file)?, pid, link))
}

impl Deleted {
    /// `files`: what runs, by whom; `memfds`: those of them that were made in memory (memfd_create(2)).
    pub(crate) fn look(&mut self, files: &HashMap<File, BTreeSet<i32>>, memfds: &HashSet<File>) {
        let found: BTreeMap<File, (&'static str, i32, Vec<u8>, &BTreeSet<i32>)> =
            files.iter().filter_map(|(f, pids)| nameless(*f, pids, memfds).map(|(k, p, l)| (*f, (k, p, l, pids)))).collect();
        // A file is new when none of the processes that run it ran it at the last look: an inode number is reused
        // once the file is gone, also between two looks (a process ends, another file gets its inode and is run).
        // Processes that fork keep some of the same pids, so a running service is reported once.
        let new = found.iter().filter(|(f, v)| self.seen.get(*f).map_or(true, |old| old.is_disjoint(v.3)));
        for (i, ((dev, ino), (kind, pid, link, pids))) in new.enumerate() {
            if i >= EXE_MAX_PER_SCAN {
                self.dropped += 1;
                continue;
            }
            let info = read_proc(*pid);
            let (uid, comm, cmd) = match &info {
                Some(x) => (x.uid, enc(&x.comm), enc_cap(&x.cmd)),
                None => (-1, "\"\"".into(), "\"\"".into()),
            };
            emit_as(EXE_TAG, &format!("{} pid={} uid={} dev={}:{} inode={} processes={} at={} exe={} comm={} cmdline={}",
                                      kind, pid, uid, libc::major(*dev as libc::dev_t), libc::minor(*dev as libc::dev_t),
                                      ino, pids.len(), if self.started { "scan" } else { "start" }, enc_cap(exe_path(link)), comm, cmd));
        }
        self.seen = found.into_iter().map(|(f, v)| (f, v.3.clone())).collect();
        if self.dropped > 0 && self.last_alert.map_or(true, |t| t.elapsed().as_secs_f64() >= 10.0) {
            emit(&format!("ALERT exe watch dropped={}", self.dropped));
            self.last_alert = Some(Instant::now());
            self.dropped = 0;
        }
        self.started = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exe_kinds() {
        assert_eq!(exe_kind(b"/usr/sbin/sshd", 1), None);
        assert_eq!(exe_kind(b"/usr/sbin/sshd (deleted)", 0), Some("DELETED"));
        // the link count decides, not the text
        assert_eq!(exe_kind(b"/tmp/x (deleted)", 1), None);
        assert_eq!(exe_kind(b"/memfd:payload (deleted)", 1), Some("MEMFD"));
        assert_eq!(exe_path(b"/usr/sbin/sshd (deleted)"), b"/usr/sbin/sshd");
        assert_eq!(exe_path(b"/usr/sbin/sshd"), b"/usr/sbin/sshd");
        // this process: a normal file
        let (link, _, _, n) = exe_of(std::process::id() as i32).unwrap();
        assert!(n > 0 && exe_kind(&link, n).is_none());
    }

    #[test]
    fn a_file_without_a_name() {
        let f = std::env::temp_dir().join(format!("amod-exe-{}", std::process::id()));
        std::fs::copy(std::fs::canonicalize("/bin/sh").unwrap(), &f).unwrap();
        // a shell that waits for a line
        let start = || std::process::Command::new(&f).args(["-c", "read x"]).stdin(std::process::Stdio::piped()).spawn().unwrap();
        let mut c = [start(), start()];
        std::thread::sleep(std::time::Duration::from_millis(100));
        let pids: BTreeSet<i32> = c.iter().map(|c| c.id() as i32).collect();
        let (dev, ino, links) = stat(&f).unwrap();
        let (file, none) = ((dev, ino), HashSet::new());
        assert_eq!(links, 1);
        let first = *pids.first().unwrap();
        assert_eq!(nameless(file, &pids, &none), None);
        std::fs::remove_file(&f).unwrap();
        let link = format!("{} (deleted)", f.display()).into_bytes();
        assert_eq!(nameless(file, &pids, &none), Some(("DELETED", first, link)));
        // another file now, by that number; then nobody runs it any more
        assert_eq!(nameless((file.0, file.1 + 1), &pids, &none), None);
        c.iter_mut().for_each(|c| { c.kill().unwrap(); c.wait().unwrap(); });
        assert_eq!(nameless(file, &pids, &none), None);
    }
}
