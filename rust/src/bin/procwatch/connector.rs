//! The kernel's process events connector (linux/cn_proc.h) and signal names.

use auditd_modular::{Netlink, nlmsg};
use crate::{CN_IDX_PROC, CN_VAL_PROC, NETLINK_CONNECTOR, NLMSG_DONE, PROC_EVENT_EXEC, PROC_EVENT_EXIT, RCVBUF,
            SO_RCVBUFFORCE};

/// Classic BPF (socket(7), SO_ATTACH_FILTER) that leaves in the kernel the end of a process that no signal ended, and that of a thread which
/// is not the main one: main.rs does nothing with them, and most programs that start on a host end so a moment later. Offsets: nlmsghdr 16,
/// cn_msg 20, then struct proc_event: what 0, and of an exit the thread 16, its process 20 and the exit code 24 (its lowest seven bits are
/// the signal, as in wait(2)). A load gives the bytes in network order, so the constants are turned instead.
fn filter() -> Vec<libc::sock_filter> {
    let f = |code: u16, jt: u8, jf: u8, k: u32| libc::sock_filter { code, jt, jf, k };
    vec![
        f(0x20, 0, 0, 36),                       // 0 ld what
        f(0x15, 0, 6, PROC_EVENT_EXIT.to_be()),  // 1 another event -> 8
        f(0x20, 0, 0, 52),                       // 2 ld the thread
        f(0x07, 0, 0, 0),                        // 3 tax
        f(0x20, 0, 0, 56),                       // 4 ld its process
        f(0x1d, 0, 3, 0),                        // 5 not the same -> 9
        f(0x20, 0, 0, 60),                       // 6 ld the exit code
        f(0x45, 0, 1, 0x7fu32.to_be()),          // 7 a signal -> 8, else 9
        f(0x06, 0, 0, 0x40000),                  // 8 accept
        f(0x06, 0, 0, 0),                        // 9 leave out
    ]
}

/// Without it (an error) every event comes, and main.rs sorts them out.
fn attach(fd: i32, prog: &mut [libc::sock_filter]) -> bool {
    let p = libc::sock_fprog { len: prog.len() as u16, filter: prog.as_mut_ptr() };
    unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &p as *const _ as *const libc::c_void, std::mem::size_of_val(&p) as u32) == 0 }
}

pub(crate) fn connector(op: u32) -> std::io::Result<Netlink> {
    // a 1 s receive timeout: Netlink::recv retries EINTR, so without it a SIGTERM on a quiet host waited for the next
    // process event (systemctl stop then killed the watcher before its "INFO stopping" record); EAGAIN lets the main
    // loop look at the stop flag and at lost events every second
    let s = Netlink::open(NETLINK_CONNECTOR, libc::SOCK_DGRAM, 1)?;
    let sz = std::mem::size_of::<i32>() as u32;
    unsafe {
        if libc::setsockopt(s.0, libc::SOL_SOCKET, SO_RCVBUFFORCE, &RCVBUF as *const i32 as *const libc::c_void, sz) != 0 {
            libc::setsockopt(s.0, libc::SOL_SOCKET, libc::SO_RCVBUF, &RCVBUF as *const i32 as *const libc::c_void, sz);
        }
        attach(s.0, &mut filter());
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

pub(crate) fn signame(sig: u32) -> String {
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

pub(crate) fn u32at(d: &[u8], o: usize) -> u32 {
    u32::from_ne_bytes(d[o..o + 4].try_into().unwrap())
}

pub(crate) fn i32at(d: &[u8], o: usize) -> i32 {
    i32::from_ne_bytes(d[o..o + 4].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_end_of_a_process_by_a_signal() {
        let mut s = [0i32; 2];
        assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK, 0, s.as_mut_ptr()) }, 0);
        assert!(attach(s[1], &mut filter()));
        let comes = |what: u32, pid: i32, tgid: i32, code: u32| {
            let mut m = [0u8; 76];
            m[36..40].copy_from_slice(&what.to_ne_bytes());
            m[52..56].copy_from_slice(&pid.to_ne_bytes());
            m[56..60].copy_from_slice(&tgid.to_ne_bytes());
            m[60..64].copy_from_slice(&code.to_ne_bytes());
            let mut b = [0u8; 80];
            unsafe {
                libc::send(s[0], m.as_ptr() as *const _, m.len(), 0);
                libc::recv(s[1], b.as_mut_ptr() as *mut _, b.len(), 0) == m.len() as isize
            }
        };
        assert!(comes(PROC_EVENT_EXIT, 70000, 70000, 9) && comes(PROC_EVENT_EXIT, 70000, 70000, 0x8b) && !comes(PROC_EVENT_EXIT, 70001, 70000, 9));
        // exit(0), exit(1), exit(127)
        assert!([0, 0x100, 0x7f00].iter().all(|c| !comes(PROC_EVENT_EXIT, 70000, 70000, *c)));
        assert!(comes(PROC_EVENT_EXEC, 70001, 70000, 0) && comes(0, 1, 2, 0)); // the answer to the subscription
        for f in s {
            unsafe { libc::close(f) };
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
