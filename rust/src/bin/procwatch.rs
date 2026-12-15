//! auditd-modular-procwatch: records every process that was killed by a signal (DET-080, EventID 5).
//!
//! A killed process runs no more code, so no audit rule can record its end (exit_group is never called). The
//! kernel still sends an exit event for every task from its exit path (do_exit -> proc_exit_connector) to the
//! process events connector (NETLINK_CONNECTOR, CN_IDX_PROC; linux/cn_proc.h). This watcher reads those events, so
//! it sees a kill whatever ended the process: kill/tkill/tgkill/pidfd_send_signal from any program, user,
//! container or ABI, systemctl kill, cgroup.kill, the OOM killer, faults, SIGPIPE, timers.
//!
//! For each killed process (main thread only) it writes one USER record into the audit trail:
//!   auditd-modular-procwatch KILLED pid=.. ppid=.. uid=.. signal=9 signame=SIGKILL core=no info=exec comm=".." cmdline=".."
//! (comm and cmdline come from the process, so they are last: a quoted value cannot be read as an earlier field;
//! a value with a quote, backslash, control or non-ASCII character is written in hex, as audit writes untrusted
//! text) and the same line to the journal. Its own state goes out the same way (EventID 142):
//!   auditd-modular-procwatch INFO started tracked=N        (also after a restart: someone may have killed it)
//!   auditd-modular-procwatch INFO stopping signal=15
//!   auditd-modular-procwatch ALERT events lost             (the kernel queue overflowed, ENOBUFS)
//!
//! uid, comm and cmdline are read from /proc when the process executes a program (PROC_EVENT_EXEC) and when the
//! watcher starts: after the kill the process is gone. A forked child that never executed a program is reported
//! with its parent's (info=parent).
//!
//! Spec: docs/event-ids.md, "Killed processes". Needs CAP_NET_ADMIN (connector) and CAP_AUDIT_WRITE (USER
//! record); see the systemd unit.
//! Sources: linux/cn_proc.h, linux/connector.h https://github.com/torvalds/linux/blob/master/include/uapi/linux/cn_proc.h
//!          proc(5) https://man7.org/linux/man-pages/man5/proc.5.html

use auditd_modular::{audit_user, install_signals, nlmsg, stop_signal, Netlink};
use std::collections::HashMap;
use std::io::Write;
use std::time::Instant;

const NETLINK_CONNECTOR: i32 = 11;
const CN_IDX_PROC: u32 = 1;
const CN_VAL_PROC: u32 = 1;
const PROC_CN_MCAST_LISTEN: u32 = 1;
const PROC_EVENT_EXEC: u32 = 0x2;
const PROC_EVENT_EXIT: u32 = 0x8000_0000;
const NLMSG_DONE: u16 = 3;
const RCVBUF: i32 = 8 << 20;
const SO_RCVBUFFORCE: i32 = 33;
const TAG: &str = "auditd-modular-procwatch";

#[derive(Clone)]
struct Info {
    uid: i64,
    comm: Vec<u8>,
    cmd: Vec<u8>,
    src: &'static str,
}

/// Untrusted text as audit writes it: quoted when it is printable ASCII without space, " ' or backslash, else hex.
/// A space is hex too, as in the kernel (audit_string_contains_control: < 0x21): auparse splits a record at spaces,
/// also inside quotes, so cmdline="sleep 30 res=failed" would add a field res=failed.
fn enc(raw: &[u8]) -> String {
    let safe = |b: u8| matches!(b, 0x21 | 0x23..=0x26 | 0x28..=0x5b | 0x5d..=0x7e);
    if !raw.is_empty() && raw.iter().all(|&b| safe(b)) {
        return format!("\"{}\"", String::from_utf8_lossy(raw));
    }
    if raw.is_empty() {
        return "\"\"".into();
    }
    raw.iter().map(|b| format!("{:02X}", b)).collect()
}

fn emit(text: &str) {
    let line = format!("{} {}", TAG, text);
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{}", line);
    let _ = out.flush();
    if let Err(e) = audit_user(&line, 2) {
        eprintln!("{}: audit write failed: {}", TAG, e);
    }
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
fn read_proc(pid: i32) -> Option<Info> {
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

fn scan() -> HashMap<i32, Info> {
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

fn connector(op: u32) -> std::io::Result<Netlink> {
    let s = Netlink::open(NETLINK_CONNECTOR, libc::SOCK_DGRAM, 0)?;
    let sz = std::mem::size_of::<i32>() as u32;
    unsafe {
        if libc::setsockopt(s.0, libc::SOL_SOCKET, SO_RCVBUFFORCE, &RCVBUF as *const i32 as *const libc::c_void, sz) != 0 {
            libc::setsockopt(s.0, libc::SOL_SOCKET, libc::SO_RCVBUF, &RCVBUF as *const i32 as *const libc::c_void, sz);
        }
        let mut sa: libc::sockaddr_nl = std::mem::zeroed();
        sa.nl_family = libc::AF_NETLINK as u16;
        sa.nl_groups = CN_IDX_PROC;
        if libc::bind(s.0, &sa as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_nl>() as u32) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    // struct proc_input {mcast_op, event_type}: the kernel drops other event types (cn_proc.c cn_filter)
    let mut payload = Vec::new();
    payload.extend_from_slice(&op.to_ne_bytes());
    payload.extend_from_slice(&(PROC_EVENT_EXEC | PROC_EVENT_EXIT).to_ne_bytes());
    let mut msg = Vec::new();
    for v in [CN_IDX_PROC, CN_VAL_PROC, 0, 0] {
        msg.extend_from_slice(&v.to_ne_bytes());
    }
    msg.extend_from_slice(&(payload.len() as u16).to_ne_bytes());
    msg.extend_from_slice(&0u16.to_ne_bytes());
    msg.extend_from_slice(&payload);
    s.send(&nlmsg(NLMSG_DONE, 0, 0, &msg))?;
    Ok(s)
}

fn signame(sig: u32) -> String {
    const N: [&str; 32] = ["", "SIGHUP", "SIGINT", "SIGQUIT", "SIGILL", "SIGTRAP", "SIGABRT", "SIGBUS", "SIGFPE",
        "SIGKILL", "SIGUSR1", "SIGSEGV", "SIGUSR2", "SIGPIPE", "SIGALRM", "SIGTERM", "SIGSTKFLT", "SIGCHLD",
        "SIGCONT", "SIGSTOP", "SIGTSTP", "SIGTTIN", "SIGTTOU", "SIGURG", "SIGXCPU", "SIGXFSZ", "SIGVTALRM",
        "SIGPROF", "SIGWINCH", "SIGIO", "SIGPWR", "SIGSYS"];
    match sig {
        1..=31 => N[sig as usize].to_string(),
        34 => "SIGRTMIN".into(),
        64 => "SIGRTMAX".into(),
        _ => format!("SIG{}", sig),
    }
}

fn u32at(d: &[u8], o: usize) -> u32 {
    u32::from_ne_bytes(d[o..o + 4].try_into().unwrap())
}

fn i32at(d: &[u8], o: usize) -> i32 {
    i32::from_ne_bytes(d[o..o + 4].try_into().unwrap())
}

fn main() {
    install_signals();
    // listen first, then scan: no process falls between the two
    let sock = match connector(PROC_CN_MCAST_LISTEN) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{}: process events connector: {} (needs CAP_NET_ADMIN)", TAG, e);
            std::process::exit(1);
        }
    };
    let mut table = scan();
    emit(&format!("INFO started tracked={}", table.len()));
    let mut lost = 0u64;
    let mut last_alert: Option<Instant> = None;
    let mut data = vec![0u8; 65536];
    while stop_signal() == 0 {
        let n = match sock.recv(&mut data) {
            Ok(n) => n,
            Err(e) => match e.raw_os_error() {
                Some(libc::ENOBUFS) => {
                    // queue overflowed: events are missing
                    lost += 1;
                    if last_alert.map_or(true, |t| t.elapsed().as_secs_f64() >= 10.0) {
                        emit(&format!("ALERT events lost overflows={} (process events were dropped by the kernel; table reread)", lost));
                        last_alert = Some(Instant::now());
                        lost = 0;
                        table = scan();
                    }
                    continue;
                }
                Some(libc::EINTR) | Some(libc::EAGAIN) => continue,
                _ => {
                    eprintln!("{}: {}", TAG, e);
                    std::process::exit(1);
                }
            },
        };
        let d = &data[..n];
        let mut off = 0usize;
        while off + 16 <= d.len() {
            let nl_len = u32at(d, off) as usize;
            if nl_len < 16 {
                break;
            }
            let ev = off + 16 + 20; // nlmsghdr, cn_msg
            if ev + 16 <= off + nl_len && off + nl_len <= d.len() {
                let what = u32at(d, ev);
                if what == PROC_EVENT_EXEC && ev + 24 <= d.len() {
                    let tgid = i32at(d, ev + 20);
                    if let Some(mut info) = read_proc(tgid) {
                        info.src = "exec";
                        table.insert(tgid, info);
                    }
                } else if what == PROC_EVENT_EXIT && ev + 40 <= d.len() {
                    let pid = i32at(d, ev + 16);
                    let tgid = i32at(d, ev + 20);
                    let code = u32at(d, ev + 24);
                    let ptgid = i32at(d, ev + 36);
                    if pid == tgid {
                        // the main thread: the process
                        let info = table.remove(&tgid);
                        let sig = code & 0x7f;
                        if sig != 0 {
                            let (info, src) = match info {
                                Some(i) => {
                                    let s = i.src;
                                    (Some(i), s)
                                }
                                None => {
                                    // forked, never executed a program: it is a copy of its parent
                                    let p = table.get(&ptgid).cloned();
                                    let s = if p.is_some() { "parent" } else { "none" };
                                    (p, s)
                                }
                            };
                            let (uid, comm, cmd) = match &info {
                                Some(i) => (i.uid, i.comm.as_slice(), i.cmd.as_slice()),
                                None => (-1, &b""[..], &b""[..]),
                            };
                            emit(&format!(
                                "KILLED pid={} ppid={} uid={} signal={} signame={} core={} info={} comm={} cmdline={}",
                                tgid, ptgid, uid, sig, signame(sig), if code & 0x80 != 0 { "yes" } else { "no" },
                                src, enc(comm), enc(cmd)));
                        }
                    }
                }
            }
            off += (nl_len + 3) & !3;
        }
    }
    emit(&format!("INFO stopping signal={}", stop_signal()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enc_like_audit() {
        assert_eq!(enc(b"sleep"), "\"sleep\"");
        assert_eq!(enc(b""), "\"\"");
        assert_eq!(enc(b"sleep 30"), "736C656570203330");
        assert_eq!(enc(b"a\"b"), "612262");
        assert_eq!(enc(b"a'b"), "612762");
        assert_eq!(enc(b"a\\b"), "615C62");
        assert_eq!(enc(b"\xc3\xa9"), "C3A9");
        // every byte the kernel writes in hex (" or < 0x21 or > 0x7e) is hex here too
        for b in 0u8..=255 {
            if b == b'"' || b < 0x21 || b > 0x7e {
                assert!(!enc(&[b'x', b]).starts_with('"'), "{:#x}", b);
            }
        }
    }

    #[test]
    fn signal_names() {
        assert_eq!(signame(9), "SIGKILL");
        assert_eq!(signame(31), "SIGSYS");
        assert_eq!(signame(34), "SIGRTMIN");
        assert_eq!(signame(0), "SIG0");
        assert_eq!(signame(40), "SIG40");
    }
}
