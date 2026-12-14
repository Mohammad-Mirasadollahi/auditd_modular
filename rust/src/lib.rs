//! Shared helpers of the Auditd-Modular daemons: the kernel audit netlink socket (status and USER records),
//! signal flags and local time formatting.
//!
//! Sources: linux/audit.h (AUDIT_GET, AUDIT_USER, struct audit_status)
//!          https://github.com/torvalds/linux/blob/master/include/uapi/linux/audit.h
//!          netlink(7) https://man7.org/linux/man-pages/man7/netlink.7.html

use std::io;
use std::sync::atomic::{AtomicI32, Ordering};

pub const NETLINK_AUDIT: i32 = 9;
pub const AUDIT_GET: u16 = 1000;
pub const AUDIT_USER: u16 = 1005;
pub const NLM_F_REQUEST: u16 = 1;
pub const NLM_F_ACK: u16 = 4;
const NLMSG_ERROR: u16 = 2;

/// A raw netlink socket with a receive timeout; closed on drop.
pub struct Netlink(pub i32);

impl Netlink {
    pub fn open(proto: i32, kind: i32, timeout_s: i64) -> io::Result<Netlink> {
        let fd = unsafe { libc::socket(libc::AF_NETLINK, kind | libc::SOCK_CLOEXEC, proto) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let s = Netlink(fd);
        if timeout_s > 0 {
            let tv = libc::timeval { tv_sec: timeout_s, tv_usec: 0 };
            unsafe {
                libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &tv as *const _ as *const libc::c_void,
                                 std::mem::size_of::<libc::timeval>() as u32);
                libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDTIMEO, &tv as *const _ as *const libc::c_void,
                                 std::mem::size_of::<libc::timeval>() as u32);
            }
        }
        Ok(s)
    }

    pub fn send(&self, buf: &[u8]) -> io::Result<usize> {
        let n = unsafe { libc::send(self.0, buf.as_ptr() as *const libc::c_void, buf.len(), 0) };
        if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
    }

    pub fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let n = unsafe { libc::recv(self.0, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
            if n >= 0 {
                return Ok(n as usize);
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }
}

impl Drop for Netlink {
    fn drop(&mut self) {
        unsafe { libc::close(self.0) };
    }
}

/// struct nlmsghdr followed by the payload.
pub fn nlmsg(typ: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(16 + payload.len());
    m.extend_from_slice(&((16 + payload.len()) as u32).to_ne_bytes());
    m.extend_from_slice(&typ.to_ne_bytes());
    m.extend_from_slice(&flags.to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(payload);
    m
}

/// Kernel audit status: (enabled, failure, pid, rate_limit, backlog_limit, lost, backlog).
#[derive(Clone, Copy, Debug, Default)]
pub struct AuditStatus {
    pub enabled: u32,
    pub failure: u32,
    pub pid: u32,
    pub rate_limit: u32,
    pub backlog_limit: u32,
    pub lost: u32,
    pub backlog: u32,
}

/// AUDIT_GET over netlink (needs CAP_AUDIT_CONTROL); no exec of auditctl, which would itself be audited.
pub fn audit_status() -> io::Result<AuditStatus> {
    let s = Netlink::open(NETLINK_AUDIT, libc::SOCK_RAW, 2)?;
    s.send(&nlmsg(AUDIT_GET, NLM_F_REQUEST, 1, &[]))?;
    let mut buf = [0u8; 8192];
    loop {
        let n = s.recv(&mut buf)?;
        if n < 16 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "short netlink reply"));
        }
        let typ = u16::from_ne_bytes([buf[4], buf[5]]);
        if typ == AUDIT_GET && n >= 16 + 32 {
            let f = |i: usize| u32::from_ne_bytes(buf[16 + 4 * i..20 + 4 * i].try_into().unwrap());
            // struct audit_status: mask enabled failure pid rate_limit backlog_limit lost backlog
            return Ok(AuditStatus { enabled: f(1), failure: f(2), pid: f(3), rate_limit: f(4), backlog_limit: f(5),
                                    lost: f(6), backlog: f(7) });
        }
        if typ == NLMSG_ERROR {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "AUDIT_GET refused (needs CAP_AUDIT_CONTROL)"));
        }
    }
}

/// Writes one USER record into the audit trail (needs CAP_AUDIT_WRITE) and waits for the kernel's ack.
pub fn audit_user(text: &str, seq: u32) -> io::Result<()> {
    let s = Netlink::open(NETLINK_AUDIT, libc::SOCK_RAW, 2)?;
    let mut body = text.as_bytes().to_vec();
    body.push(0);
    s.send(&nlmsg(AUDIT_USER, NLM_F_REQUEST | NLM_F_ACK, seq, &body))?;
    let mut buf = [0u8; 8192];
    s.recv(&mut buf)?;
    Ok(())
}

static SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_signal(sig: libc::c_int) {
    SIGNAL.store(sig, Ordering::SeqCst);
}

/// SIGTERM and SIGINT set a flag (read with `stop_signal`); SIGHUP is ignored. No SA_RESTART, so a blocking
/// read or sleep returns early.
pub fn install_signals() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_signal as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
    }
}

/// The signal that asked us to stop, or 0.
pub fn stop_signal() -> i32 {
    SIGNAL.load(Ordering::SeqCst)
}

/// Local time as strftime(fmt), like Python's time.strftime.
pub fn strftime(fmt: &str, t: i64) -> String {
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let tt: libc::time_t = t as libc::time_t;
    unsafe { libc::localtime_r(&tt, &mut tm) };
    let cfmt = std::ffi::CString::new(fmt).unwrap();
    let mut buf = [0u8; 128];
    let n = unsafe { libc::strftime(buf.as_mut_ptr() as *mut libc::c_char, buf.len(), cfmt.as_ptr(), &tm) };
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

pub fn now_s() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// Sleep that returns early when a stop signal arrives.
pub fn sleep_s(s: f64) {
    let ts = libc::timespec { tv_sec: s as libc::time_t, tv_nsec: ((s.fract()) * 1e9) as libc::c_long };
    unsafe { libc::nanosleep(&ts, std::ptr::null_mut()) };
}
