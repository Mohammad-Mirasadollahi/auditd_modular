//! Opens of the files in what.rs (fanotify): by inode, so by any path, link or relative name, with the process that did it.
//!
//! No audit rule: nearly every program reads /etc/passwd through its C library, and each would be an audit event. Here
//! only the watcher looks at it, and says nothing unless the program belongs to no package.
//! CAP_SYS_ADMIN is needed once, to make the group (without it the kernel hides the pid of other processes); main.rs gives
//! it up at once after that. A file that was replaced (useradd writes a new one) is marked again.
//! Sources: fanotify(7) https://man7.org/linux/man-pages/man7/fanotify.7.html, fanotify_init(2)
//! https://man7.org/linux/man-pages/man2/fanotify_init.2.html, fanotify_mark(2)
//! https://man7.org/linux/man-pages/man2/fanotify_mark.2.html.

use std::collections::HashMap;
use std::ffi::CString;
use std::io;
use std::os::unix::fs::MetadataExt;
use crate::what::{kind, FILES};

pub(crate) struct Files {
    pub(crate) fd: i32,
    /// path -> the inode that is marked
    marked: HashMap<String, (u64, u64)>,
    /// inode -> kind; a file in a marked directory is found by its directory's kind
    kinds: HashMap<(u64, u64), &'static str>,
    in_dirs: &'static str,
}

impl Files {
    pub(crate) fn open() -> io::Result<Files> {
        let fd = unsafe {
            libc::fanotify_init(libc::FAN_CLASS_NOTIF | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK, (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as u32)
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut f = Files { fd, marked: HashMap::new(), kinds: HashMap::new(), in_dirs: "" };
        f.mark();
        Ok(f)
    }

    /// Marks the files that exist. Every time, not only when the inode has another number: a file that is replaced twice (group,
    /// by groupadd and groupdel) may get the number of the first one back, whose mark went with it. Marking twice is one mark.
    pub(crate) fn mark(&mut self) {
        for (path, k) in FILES {
            let k = kind(k);
            if let Some(parent) = path.strip_suffix("*/") {
                self.in_dirs = k;
                for e in std::fs::read_dir(parent).into_iter().flatten().flatten() {
                    if e.path().is_dir() {
                        self.add(&e.path().to_string_lossy(), k, libc::FAN_EVENT_ON_CHILD);
                    }
                }
            } else {
                self.add(path, k, 0);
            }
        }
    }

    fn add(&mut self, path: &str, k: &'static str, flag: u64) {
        let Ok(m) = std::fs::metadata(path) else { return };
        let id = (m.dev(), m.ino());
        let Ok(p) = CString::new(path) else { return };
        if unsafe { libc::fanotify_mark(self.fd, libc::FAN_MARK_ADD, libc::FAN_OPEN | flag, libc::AT_FDCWD, p.as_ptr()) } == 0 {
            if let Some(old) = self.marked.insert(path.to_string(), id) {
                self.kinds.remove(&old);
            }
            self.kinds.insert(id, k);
        }
    }

    pub(crate) fn count(&self) -> usize {
        self.marked.len()
    }

    /// (pid, kind) of each open since the last call; the second value: opens the kernel's queue lost.
    pub(crate) fn read(&self) -> (Vec<(i32, &'static str)>, u64) {
        const META: usize = std::mem::size_of::<libc::fanotify_event_metadata>();
        let (mut out, mut lost) = (Vec::new(), 0);
        let mut buf = [0u64; 1024]; // aligned for the structures
        loop {
            let n = unsafe { libc::read(self.fd, buf.as_mut_ptr() as *mut libc::c_void, std::mem::size_of_val(&buf)) };
            if n <= 0 {
                return (out, lost);
            }
            let mut at = 0;
            while at + META <= n as usize {
                let e = unsafe { std::ptr::read_unaligned((buf.as_ptr() as *const u8).add(at) as *const libc::fanotify_event_metadata) };
                if (e.event_len as usize) < META {
                    break;
                }
                at += e.event_len as usize;
                if e.mask & libc::FAN_Q_OVERFLOW != 0 {
                    lost += 1;
                }
                if e.fd >= 0 {
                    let mut st: libc::stat = unsafe { std::mem::zeroed() };
                    let ok = unsafe { libc::fstat(e.fd, &mut st) } == 0;
                    unsafe { libc::close(e.fd) };
                    if ok && st.st_mode & libc::S_IFMT == libc::S_IFREG {
                        out.push((e.pid, self.kinds.get(&(st.st_dev as u64, st.st_ino as u64)).copied().unwrap_or(self.in_dirs)));
                    }
                }
            }
        }
    }
}
