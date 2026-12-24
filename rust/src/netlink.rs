//! The kernel audit netlink socket: status requests and USER records (linux/audit.h, netlink(7)).

use std::io;
use std::sync::Mutex;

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
        self.receive(buf, 0)
    }

    /// Only what is there already: EAGAIN when nothing is.
    pub fn recv_now(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.receive(buf, libc::MSG_DONTWAIT)
    }

    fn receive(&self, buf: &mut [u8], flags: i32) -> io::Result<usize> {
        loop {
            let n = unsafe { libc::recv(self.0, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), flags) };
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

/// AUDIT_GET over netlink (needs CAP_AUDIT_CONTROL); no exec of auditctl, which would itself be audited. One socket for all requests.
/// The kernel starts a thread of its own for each answer (kernel/audit.c, audit_send_reply): with all that follows it a request costs the
/// host 0.4 ms (lab), so ask no more often than the answer is needed.
pub fn audit_status() -> io::Result<AuditStatus> {
    /// the socket, and the number of the last request
    static KEPT: Mutex<(Option<Netlink>, u32)> = Mutex::new((None, 0));
    let mut kept = KEPT.lock().unwrap_or_else(|e| e.into_inner());
    kept.1 = kept.1.wrapping_add(1);
    let s = match kept.0.take() {
        Some(s) => s,
        None => Netlink::open(NETLINK_AUDIT, libc::SOCK_RAW, 2)?,
    };
    s.send(&nlmsg(AUDIT_GET, NLM_F_REQUEST, kept.1, &[]))?;
    let mut buf = [0u8; 8192];
    loop {
        let n = s.recv(&mut buf)?;
        if n < 16 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "short netlink reply"));
        }
        if u32::from_ne_bytes(buf[8..12].try_into().unwrap()) != kept.1 {
            continue; // an answer that came too late for an earlier one
        }
        let typ = u16::from_ne_bytes([buf[4], buf[5]]);
        if typ == AUDIT_GET && n >= 16 + 32 {
            let f = |i: usize| u32::from_ne_bytes(buf[16 + 4 * i..20 + 4 * i].try_into().unwrap());
            kept.0 = Some(s);
            // struct audit_status: mask enabled failure pid rate_limit backlog_limit lost backlog
            return Ok(AuditStatus { enabled: f(1), failure: f(2), pid: f(3), rate_limit: f(4), backlog_limit: f(5),
                                    lost: f(6), backlog: f(7) });
        }
        if typ == NLMSG_ERROR {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "AUDIT_GET refused (needs CAP_AUDIT_CONTROL)"));
        }
    }
}

/// The text of a USER record stands between two ' (audit_receive_msg() in kernel/audit.c). For Laurel one inside ends it: it writes an error and no
/// event (lab), so an alert that repeats a name with a ' would not reach the SIEM.
fn in_quotes(text: &str) -> Vec<u8> {
    text.bytes().map(|b| if b == b'\'' { b'`' } else { b }).collect()
}

/// Writes one USER record into the audit trail (needs CAP_AUDIT_WRITE) and waits for the kernel's ack. One socket for all records of the
/// process: a new one for each costs more than the record (lab: 15 us).
pub fn audit_user(text: &str) -> io::Result<()> {
    /// the socket, and the number of the last request
    static KEPT: Mutex<(Option<Netlink>, u32)> = Mutex::new((None, 0));
    let mut kept = KEPT.lock().unwrap_or_else(|e| e.into_inner());
    kept.1 = kept.1.wrapping_add(1);
    let mut body = in_quotes(text);
    body.push(0);
    let m = nlmsg(AUDIT_USER, NLM_F_REQUEST | NLM_F_ACK, kept.1, &body);
    let s = match kept.0.take().filter(|s| s.send(&m).is_ok()) {
        Some(s) => s,
        None => {
            let s = Netlink::open(NETLINK_AUDIT, libc::SOCK_RAW, 2)?;
            s.send(&m)?;
            s
        }
    };
    let mut buf = [0u8; 8192];
    loop {
        // an error here: the record may be written, and the next one gets a new socket
        let n = s.recv(&mut buf)?;
        if n >= 12 && u32::from_ne_bytes(buf[8..12].try_into().unwrap()) != kept.1 {
            continue; // an answer that came too late for an earlier one
        }
        kept.0 = Some(s);
        return ack_status(&buf[..n]);
    }
}

/// The kernel's answer to a request with NLM_F_ACK: NLMSG_ERROR with error 0 is the ack, a negative error is the
/// errno (EPERM when the process has no CAP_AUDIT_WRITE: the record was not written).
pub fn ack_status(reply: &[u8]) -> io::Result<()> {
    if reply.len() >= 20 && u16::from_ne_bytes([reply[4], reply[5]]) == NLMSG_ERROR {
        let e = i32::from_ne_bytes([reply[16], reply[17], reply[18], reply[19]]);
        if e < 0 {
            return Err(io::Error::from_raw_os_error(-e));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On the running kernel, when the test may (CAP_AUDIT_CONTROL).
    #[test]
    fn status_again_and_again() {
        if let Ok(a) = audit_status() {
            let b = audit_status().unwrap();
            assert!(a.backlog_limit > 0 && a.backlog_limit == b.backlog_limit && b.lost >= a.lost);
        }
    }

    #[test]
    fn a_quote_does_not_end_the_text() {
        assert_eq!(in_quotes("rule 'x': \"é' = {\""), "rule `x`: \"é` = {\"".as_bytes());
    }

    #[test]
    fn ack_errors_are_reported() {
        let mut ok = vec![0u8; 36];
        ok[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        assert!(ack_status(&ok).is_ok()); // error 0 = ack
        ok[16..20].copy_from_slice(&(-1i32).to_ne_bytes());
        assert_eq!(ack_status(&ok).unwrap_err().raw_os_error(), Some(1)); // EPERM
        assert!(ack_status(&[]).is_ok());
    }
}
