//! Output: USER audit records through a kept socket, or stdout with --print.

use std::io::Write;
use auditd_modular::{ack_status, Netlink, nlmsg};
use crate::TAG;

thread_local! {
    /// The audit socket the records are written to, kept open (a socket per record costs more than the record);
    /// opened again after an error.
    static AUDIT_OUT: std::cell::RefCell<(Option<Netlink>, u32)> = const { std::cell::RefCell::new((None, 0)) };
}

/// One USER record through a kept socket; the kernel's acknowledgement is read (EPERM without CAP_AUDIT_WRITE).
fn audit_write(text: &str) -> std::io::Result<()> {
    const NETLINK_AUDIT: i32 = 9;
    const AUDIT_USER: u16 = 1005;
    AUDIT_OUT.with(|a| {
        let mut a = a.borrow_mut();
        if a.0.is_none() {
            a.0 = Some(Netlink::open(NETLINK_AUDIT, libc::SOCK_RAW, 2)?);
        }
        a.1 = a.1.wrapping_add(1);
        let seq = a.1;
        let mut body = text.as_bytes().to_vec();
        body.push(0);
        let r = (|| {
            let s = a.0.as_ref().unwrap();
            s.send(&nlmsg(AUDIT_USER, 1 | 4, seq, &body))?; // NLM_F_REQUEST | NLM_F_ACK
            let mut buf = [0u8; 1024];
            loop {
                let n = s.recv(&mut buf)?;
                // the acknowledgement of this record (an older one, after a timeout, is skipped)
                if n >= 16 && u32::from_ne_bytes(buf[8..12].try_into().unwrap()) == seq {
                    return ack_status(&buf[..n]);
                }
            }
        })();
        if r.as_ref().is_err_and(|e| e.raw_os_error() != Some(libc::EPERM)) {
            a.0 = None;
        }
        r
    })
}

/// --print: lines to standard output too (running it by hand)
pub(crate) static PRINT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A record to audit. Only the watcher's own state also goes to its standard output (the journal): lines are what
/// users type, so they go to the audit trail only.
pub(crate) fn emit(text: &str) {
    let line = format!("{} {}", TAG, text);
    if !(text.starts_with("LINE ") || text.starts_with("HISTORY ")) || PRINT.load(std::sync::atomic::Ordering::Relaxed) {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{}", line);
        let _ = out.flush();
    }
    if let Err(e) = audit_write(&line) {
        eprintln!("{}: audit write failed: {}", TAG, e);
    }
}
