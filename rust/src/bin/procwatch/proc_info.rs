//! What /proc says about a process (proc(5)): uid, comm, exe, command line.

use std::collections::HashMap;

#[derive(Clone)]
pub(crate) struct Info {
    pub(crate) uid: i64,
    pub(crate) comm: Vec<u8>,
    pub(crate) cmd: Vec<u8>,
    pub(crate) src: &'static str,
}

/// Up to max (<= 4096) bytes of a file under dir. Read into the stack: one exact allocation per file, no zeroed
/// 4 kB buffer per call (this runs at every program start on the host).
fn read_fd(dir: i32, name: &std::ffi::CStr, max: usize) -> Option<Vec<u8>> {
    let fd = unsafe { libc::openat(dir, name.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    let mut buf = [0u8; 4096];
    let max = max.min(buf.len());
    let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, max) };
    unsafe { libc::close(fd) };
    if n < 0 {
        return None;
    }
    Some(buf[..n as usize].to_vec())
}

/// (uid, comm, cmdline) of a live process. The files are opened relative to the /proc/<pid> directory, so all
/// three come from the same process even if the pid is reused meanwhile.
pub(crate) fn read_proc(pid: i32) -> Option<Info> {
    // "/proc/<pid>\0" without a heap allocation
    let mut path = [0u8; 24];
    path[..6].copy_from_slice(b"/proc/");
    let mut digits = [0u8; 11];
    let (mut v, mut k) = (pid as u32, digits.len());
    loop {
        k -= 1;
        digits[k] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    let nd = digits.len() - k;
    path[6..6 + nd].copy_from_slice(&digits[k..]);
    let d = unsafe { libc::open(path.as_ptr() as *const libc::c_char, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if d < 0 {
        return None;
    }
    let r = (|| {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(d, &mut st) } != 0 {
            return None;
        }
        let mut comm = read_fd(d, c"comm", 64)?;
        while comm.last() == Some(&b'\n') {
            comm.pop();
        }
        let mut cmd = read_fd(d, c"cmdline", 4096)?;
        while cmd.last() == Some(&0) {
            cmd.pop();
        }
        for b in cmd.iter_mut() {
            if *b == 0 {
                *b = b' ';
            }
        }
        cmd.truncate(256);
        Some(Info { uid: st.st_uid as i64, comm, cmd, src: "start" })
    })();
    unsafe { libc::close(d) };
    r
}

pub(crate) fn scan() -> HashMap<i32, Info> {
    let mut t = HashMap::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            if let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) {
                if let Some(i) = read_proc(pid) {
                    t.insert(pid, i);
                }
            }
        }
    }
    t
}
