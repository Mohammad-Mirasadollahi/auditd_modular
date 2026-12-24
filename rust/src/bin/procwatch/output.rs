//! Records: untrusted text encoded as audit writes it, written to stdout (the journal) and the audit log.

use std::io::Write;
use auditd_modular::{audit_text, audit_user};
use crate::TAG;

/// Untrusted text as audit writes it (lib: audit_text).
pub(crate) fn enc(raw: &[u8]) -> String {
    audit_text(raw)
}

/// As enc, for a path or a command line: at most 1024 bytes, a longer value cut and ended with "...". The kernel cuts
/// the text of a USER record at AUDIT_MESSAGE_TEXT_MAX (8560, linux/audit.h); a path of 4095 bytes written in hex
/// (two characters a byte) took the fields after it out of the record (review 2026-12-17).
pub(crate) fn enc_cap(raw: &[u8]) -> String {
    const MAX: usize = 1024;
    if raw.len() <= MAX {
        return audit_text(raw);
    }
    let mut c = raw[..MAX - 3].to_vec();
    c.extend_from_slice(b"...");
    audit_text(&c)
}

pub(crate) fn emit(text: &str) {
    emit_as(TAG, text)
}

pub(crate) fn emit_as(tag: &str, text: &str) {
    print(tag, text);
    if let Err(e) = audit_user(&format!("{} {}", tag, text)) {
        eprintln!("{}: audit write failed: {}", TAG, e);
    }
}

/// To the audit trail, and to the journal only when audit did not take it: what comes with each connection of a server.
pub(crate) fn record_as(tag: &str, text: &str) {
    if let Err(e) = audit_user(&format!("{} {}", tag, text)) {
        print(tag, text);
        eprintln!("{}: audit write failed: {}", TAG, e);
    }
}

fn print(tag: &str, text: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{} {}", tag, text);
    let _ = out.flush();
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
