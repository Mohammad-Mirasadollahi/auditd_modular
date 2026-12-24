//! Laurel's text encoding and the kernel audit's hex encoding of untrusted text.

use memchr::memchr;

/// Text as Laurel v0.8.2 writes the strings it decodes (exe, comm, cwd, path names, ARGV, PROCTITLE): `%` as
/// `%25`, `+` as `%2b`, control characters (below 0x20, and 0x7f) and bytes that are not valid UTF-8 as `%xx`
/// (two lowercase hex digits); everything else, valid non-ASCII UTF-8 included, unchanged (lab, docs/config.md
/// section 6).
pub fn laurel_encode(raw: &[u8]) -> String {
    fn hex(out: &mut String, b: u8) {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        out.extend(['%', DIGITS[usize::from(b >> 4)] as char, DIGITS[usize::from(b & 15)] as char]);
    }
    fn push(out: &mut String, s: &str) {
        for c in s.chars() {
            match c {
                '%' => out.push_str("%25"),
                '+' => out.push_str("%2b"),
                c if (c as u32) < 0x20 || c as u32 == 0x7f => hex(out, c as u8),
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
                bad[..n].iter().for_each(|b| hex(&mut out, *b));
                rest = &bad[n..];
            }
        }
    }
}

/// The length of what laurel_encode() makes of it.
pub fn laurel_len(raw: &[u8]) -> usize {
    let (mut n, mut rest) = (0, raw);
    while !rest.is_empty() {
        let (ok, bad) = match std::str::from_utf8(rest) {
            Ok(_) => (rest.len(), 0),
            Err(e) => (e.valid_up_to(), e.error_len().unwrap_or(rest.len() - e.valid_up_to())),
        };
        let marks = rest[..ok].windows(3).filter(|w| w == b"\xef\xbb\xbf").count();
        n += ok + 2 * rest[..ok].iter().filter(|b| matches!(b, b'%' | b'+' | 0..=0x1f | 0x7f)).count() + 6 * marks + 3 * bad;
        rest = &rest[ok + bad..];
    }
    n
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
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(s.len());
    let mut rest = s.as_bytes();
    // what lies between two "%" is copied in one piece
    while let Some(n) = memchr(b'%', rest) {
        out.extend_from_slice(&rest[..n]);
        rest = &rest[n..];
        match rest.get(1..3).and_then(|d| hex(d[0]).zip(hex(d[1]))) {
            Some((h, l)) => {
                out.push(h << 4 | l);
                rest = &rest[3..];
            }
            None => {
                out.push(b'%');
                rest = &rest[1..];
            }
        }
    }
    out.extend_from_slice(rest);
    out
}

/// The text behind a string Laurel encoded; what is not UTF-8 is replaced (String::from_utf8_lossy).
pub fn laurel_text(s: &str) -> String {
    String::from_utf8(laurel_decode(s)).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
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
    fn the_length_of_encoded_text() {
        let parts = [&b"plain text"[..], b"%", b"+", b"\0", b"\x1f", b"\x7f", b" ", "\u{e9}".as_bytes(), "\u{feff}".as_bytes(), "\u{10ffff}".as_bytes(), b"\xff", b"\xc3", b"\xe2\x82", b"\xef\xbb", b"\xbf"];
        let mut x = 7u64;
        for n in 0..20_000 {
            let raw: Vec<u8> = (0..n % 9).flat_map(|_| {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                parts[(x >> 33) as usize % parts.len()]
            }).copied().collect();
            assert_eq!(laurel_len(&raw), laurel_encode(&raw).len(), "{:?}", raw);
        }
    }

    #[test]
    fn decode_inverts_encode() {
        for raw in [&b"g++"[..], b"100%", b"a\tb\xff", b"plain"] {
            assert_eq!(laurel_decode(&laurel_encode(raw)), raw);
        }
        assert_eq!(laurel_decode("50%"), b"50%");
        assert_eq!(laurel_decode("%zz"), b"%zz");
        for (s, want) in [("", &b""[..]), ("%", b"%"), ("%4", b"%4"), ("%41", b"A"), ("%%41%", b"%A%"), ("%4%41", b"%4A"), ("%2B%2b%c3%A9x", b"++\xc3\xa9x"), ("a%\u{e9}1", b"a%\xc3\xa91")] {
            assert_eq!(laurel_decode(s), want, "{}", s);
            assert_eq!(laurel_text(s), String::from_utf8_lossy(want));
        }
        assert_eq!(laurel_text("a%ffb%c3"), "a\u{fffd}b\u{fffd}");
    }
}
