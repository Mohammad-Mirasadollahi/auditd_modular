//! Executables deleted or replaced while they run.

use std::collections::HashMap;
use std::time::Instant;
use auditd_modular::stop_signal;
use crate::output::{emit, emit_as, enc, enc_cap};
use crate::proc_info::read_proc;

const EXE_TAG: &str = "auditd-modular-exewatch";
const EXE_EVERY: std::time::Duration = std::time::Duration::from_secs(5);
const EXE_MAX_PER_SCAN: usize = 100;

/// The executable of a running process: (link text, dev, inode, link count). Read relative to /proc/<pid>, so both
/// come from one process. None: a kernel thread, a process that ended, or no permission (Err(errno) for that).
fn exe_of(pid: i32) -> Result<Option<(Vec<u8>, u64, u64, u64)>, i32> {
    let dir = std::ffi::CString::new(format!("/proc/{}", pid)).unwrap();
    let d = unsafe { libc::open(dir.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if d < 0 {
        return Ok(None);
    }
    let r = (|| {
        let mut buf = [0u8; 4096];
        let n = unsafe { libc::readlinkat(d, c"exe".as_ptr(), buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
        if n < 0 {
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            return if e == libc::EACCES || e == libc::EPERM { Err(e) } else { Ok(None) };
        }
        // stat through the link: the file the process runs, also when its name is gone
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(d, c"exe".as_ptr(), &mut st, 0) } != 0 {
            return Ok(None);
        }
        Ok(Some((buf[..n as usize].to_vec(), st.st_dev as u64, st.st_ino as u64, st.st_nlink as u64)))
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

/// Every EXE_EVERY: report each program file (device, inode) that running processes use and that has no name left,
/// once while processes run it, with the first process seen and the number of processes that run it. A file run only
/// by processes that did not run it at the last look is reported again (its inode number may have been reused).
pub(crate) fn exe_watch() {
    let me = std::process::id() as i32;
    // (dev, inode) reported -> the processes that ran it at the last look
    let mut seen: HashMap<(u64, u64), std::collections::HashSet<i32>> = HashMap::new();
    let mut warned = false;
    let mut dropped = 0usize;
    let mut last_alert: Option<Instant> = None;
    let mut first = true;
    while stop_signal() == 0 {
        // (dev, inode) -> (kind, first pid, link text, the processes), in pid order
        let mut found: std::collections::BTreeMap<(u64, u64), (&'static str, i32, Vec<u8>, std::collections::HashSet<i32>)> =
            Default::default();
        let mut pids: Vec<i32> = std::fs::read_dir("/proc").map(|rd| rd.flatten()
            .filter_map(|e| e.file_name().to_str().and_then(|s| s.parse::<i32>().ok())).collect()).unwrap_or_default();
        pids.sort_unstable();
        let mut denied = 0usize;
        for pid in pids {
            if pid == me {
                continue;
            }
            match exe_of(pid) {
                Ok(Some((link, dev, ino, nlink))) => {
                    if let Some(kind) = exe_kind(&link, nlink) {
                        let e = found.entry((dev, ino)).or_insert((kind, pid, link, Default::default()));
                        e.3.insert(pid);
                    }
                }
                Ok(None) => {}
                Err(_) => denied += 1,
            }
        }
        if denied > 0 && !warned {
            emit(&format!("WARN exe watch cannot read the executable of {} processes (needs CAP_SYS_PTRACE)", denied));
            warned = true;
        }
        // A file is new when none of the processes that run it ran it at the last look: an inode number is reused
        // once the file is gone, also between two looks (a process ends, another file gets its inode and is run).
        // Processes that fork keep some of the same pids, so a running service is reported once.
        let new: Vec<_> = found.iter().filter(|(k, v)| seen.get(*k).map_or(true, |old| old.is_disjoint(&v.3)))
            .map(|(k, v)| (*k, (v.0, v.1, v.2.clone(), v.3.len()))).collect();
        seen = found.into_iter().map(|(k, v)| (k, v.3)).collect();
        for (i, ((dev, ino), (kind, pid, link, n))) in new.iter().enumerate() {
            if i >= EXE_MAX_PER_SCAN {
                dropped += 1;
                continue;
            }
            let info = read_proc(*pid);
            let (uid, comm, cmd) = match &info {
                Some(x) => (x.uid, enc(&x.comm), enc_cap(&x.cmd)),
                None => (-1, "\"\"".into(), "\"\"".into()),
            };
            emit_as(EXE_TAG, &format!("{} pid={} uid={} dev={}:{} inode={} processes={} at={} exe={} comm={} cmdline={}",
                                      kind, pid, uid, libc::major(*dev as libc::dev_t), libc::minor(*dev as libc::dev_t),
                                      ino, n, if first { "start" } else { "scan" }, enc_cap(exe_path(link)), comm, cmd));
        }
        if dropped > 0 && last_alert.map_or(true, |t| t.elapsed().as_secs_f64() >= 10.0) {
            emit(&format!("ALERT exe watch dropped={}", dropped));
            last_alert = Some(Instant::now());
            dropped = 0;
        }
        first = false;
        // sleep in short steps: a stop signal ends the thread soon
        let t = Instant::now();
        while t.elapsed() < EXE_EVERY && stop_signal() == 0 {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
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
        let (link, _, _, n) = exe_of(std::process::id() as i32).unwrap().unwrap();
        assert!(n > 0 && exe_kind(&link, n).is_none());
    }
}
