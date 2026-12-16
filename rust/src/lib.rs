//! Shared helpers of the Auditd-Modular daemons: the kernel audit netlink socket (status and USER records),
//! signal flags, local time formatting, Laurel's text encoding and the config file (module `config`).
//!
//! Sources: linux/audit.h (AUDIT_GET, AUDIT_USER, struct audit_status)
//!          https://github.com/torvalds/linux/blob/master/include/uapi/linux/audit.h
//!          netlink(7) https://man7.org/linux/man-pages/man7/netlink.7.html

use std::io;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

pub mod config;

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
    let n = s.recv(&mut buf)?;
    ack_status(&buf[..n])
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

static RELOAD: AtomicBool = AtomicBool::new(false);

extern "C" fn on_reload(_sig: libc::c_int) {
    RELOAD.store(true, Ordering::SeqCst);
}

/// SIGHUP sets a reload flag (read and cleared with `take_reload`) instead of being ignored. Call after
/// `install_signals`. No SA_RESTART, so a blocking read or sleep returns early.
pub fn install_reload_signal() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_reload as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        libc::sigaction(libc::SIGHUP, &sa, std::ptr::null_mut());
    }
}

/// True once after each SIGHUP.
pub fn take_reload() -> bool {
    RELOAD.swap(false, Ordering::SeqCst)
}

/// Is a SIGHUP waiting (without clearing it)?
pub fn reload_pending() -> bool {
    RELOAD.load(Ordering::SeqCst)
}

/// Text as Laurel v0.8.2 writes the strings it decodes (exe, comm, cwd, path names, ARGV, PROCTITLE): `%` as
/// `%25`, `+` as `%2b`, control characters (below 0x20, and 0x7f) and bytes that are not valid UTF-8 as `%xx`
/// (two lowercase hex digits); everything else, valid non-ASCII UTF-8 included, unchanged (lab, docs/config.md
/// section 6).
pub fn laurel_encode(raw: &[u8]) -> String {
    fn push(out: &mut String, s: &str) {
        for c in s.chars() {
            match c {
                '%' => out.push_str("%25"),
                '+' => out.push_str("%2b"),
                c if (c as u32) < 0x20 || c as u32 == 0x7f => out.push_str(&format!("%{:02x}", c as u32)),
                // measured on Laurel 0.8.2 (echo with each of these in an argument): the byte order mark is
                // written as %ef%bb%bf; U+2028, U+0085, U+200B, U+00AD, U+FFFE, U+202E and others stay as they are
                '\u{feff}' => out.push_str("%ef%bb%bf"),
                c => out.push(c),
            }
        }
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    loop {
        match std::str::from_utf8(rest) {
            Ok(s) => {
                push(&mut out, s);
                return out;
            }
            Err(e) => {
                let (ok, bad) = rest.split_at(e.valid_up_to());
                push(&mut out, std::str::from_utf8(ok).unwrap());
                let n = e.error_len().unwrap_or(bad.len());
                for b in &bad[..n] {
                    out.push_str(&format!("%{:02x}", b));
                }
                rest = &bad[n..];
            }
        }
    }
}

/// Untrusted text in a USER record, as audit writes it: quoted when it is printable ASCII without space, " ' or
/// backslash, else hex. A space is hex too, as in the kernel (audit_string_contains_control: < 0x21): auparse splits
/// a record at spaces, also inside quotes, so cmdline="sleep 30 res=failed" would add a field res=failed.
pub fn audit_text(raw: &[u8]) -> String {
    let safe = |b: u8| matches!(b, 0x21 | 0x23..=0x26 | 0x28..=0x5b | 0x5d..=0x7e);
    if raw.is_empty() {
        return "\"\"".into();
    }
    if raw.iter().all(|&b| safe(b)) {
        return format!("\"{}\"", String::from_utf8_lossy(raw));
    }
    raw.iter().map(|b| format!("{:02X}", b)).collect()
}

/// The bytes behind a string Laurel encoded (inverse of `laurel_encode`; a `%` not followed by two hex digits
/// stays as it is).
pub fn laurel_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push(h << 4 | l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ack_errors_are_reported() {
        let mut ok = vec![0u8; 36];
        ok[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        assert!(ack_status(&ok).is_ok()); // error 0 = ack
        ok[16..20].copy_from_slice(&(-1i32).to_ne_bytes());
        assert_eq!(ack_status(&ok).unwrap_err().raw_os_error(), Some(1)); // EPERM
        assert!(ack_status(&[]).is_ok());
    }

    #[test]
    fn encode_like_laurel() {
        // lab: Laurel v0.8.2 output for the same bytes (docs/config.md section 6)
        assert_eq!(laurel_encode(b"tail -n +5 %x"), "tail -n %2b5 %25x");
        assert_eq!(laurel_encode(b"a\x7fb\tc\x00d"), "a%7fb%09c%00d");
        assert_eq!(laurel_encode(b"x\xff\x01y"), "x%ff%01y");
        assert_eq!(laurel_encode("caf\u{e9} \u{a0}".as_bytes()), "caf\u{e9} \u{a0}");
        assert_eq!(laurel_encode(b"g\xc3h"), "g%c3h");
        assert_eq!(laurel_encode("a\u{feff}b".as_bytes()), "a%ef%bb%bfb");
        assert_eq!(laurel_encode("\u{2028}\u{85}\u{200b}\u{ad}\u{fffe}\u{202e}".as_bytes()), "\u{2028}\u{85}\u{200b}\u{ad}\u{fffe}\u{202e}");
    }

    #[test]
    fn decode_inverts_encode() {
        for raw in [&b"g++"[..], b"100%", b"a\tb\xff", b"plain"] {
            assert_eq!(laurel_decode(&laurel_encode(raw)), raw);
        }
        assert_eq!(laurel_decode("50%"), b"50%");
        assert_eq!(laurel_decode("%zz"), b"%zz");
    }
}
