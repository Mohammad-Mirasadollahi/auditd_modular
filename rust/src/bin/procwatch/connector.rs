//! The kernel's process events connector (linux/cn_proc.h) and signal names.

use auditd_modular::{Netlink, nlmsg};
use crate::{CN_IDX_PROC, CN_VAL_PROC, NETLINK_CONNECTOR, NLMSG_DONE, PROC_EVENT_EXEC, PROC_EVENT_EXIT, RCVBUF,
            SO_RCVBUFFORCE};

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
    fn signal_names() {
        assert_eq!(signame(9), "SIGKILL");
        assert_eq!(signame(31), "SIGSYS");
        assert_eq!(signame(34), "SIGRTMIN");
        assert_eq!(signame(0), "SIG0");
        assert_eq!(signame(40), "SIG40");
    }
}
