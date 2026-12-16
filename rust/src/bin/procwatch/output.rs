//! Records: untrusted text encoded as audit writes it, written to stdout and the audit log.

use std::io::Write;
use auditd_modular::{audit_text, audit_user};
use crate::TAG;

/// Untrusted text as audit writes it (lib: audit_text).
pub(crate) fn enc(raw: &[u8]) -> String {
    audit_text(raw)
}

pub(crate) fn emit(text: &str) {
    emit_as(TAG, text)
}

pub(crate) fn emit_as(tag: &str, text: &str) {
    let line = format!("{} {}", tag, text);
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{}", line);
    let _ = out.flush();
    if let Err(e) = audit_user(&line, 2) {
        eprintln!("{}: audit write failed: {}", TAG, e);
    }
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
}
