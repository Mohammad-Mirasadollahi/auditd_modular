//! Laurel's text encoding and the kernel audit's hex encoding of untrusted text.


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

#[cfg(test)]
mod tests {
    use super::*;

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
