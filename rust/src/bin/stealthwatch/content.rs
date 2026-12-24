//! What a program file holds, without running it: is its code packed, was its section table taken away, is it filled up, does it carry
//! another program? Facts of the file: no name and no command plays a part.
//!
//! Sources: elf(5) https://man7.org/linux/man-pages/man5/elf.5.html, T1027.001 https://attack.mitre.org/techniques/T1027/001/,
//! T1027.002 https://attack.mitre.org/techniques/T1027/002/, T1027.008 https://attack.mitre.org/techniques/T1027/008/, T1027.009
//! https://attack.mitre.org/techniques/T1027/009/, UPX's mark "UPX!" https://github.com/upx/upx/blob/devel/src/conf.h (UPX_MAGIC_LE32).
//! Limits (this project's choice): machine code has 5.5 to 6.6 bits of information a byte, compressed or encrypted data nearly 8.

use std::fs::File;
use std::hash::{BuildHasher, RandomState};
use std::os::unix::fs::FileExt;
use std::sync::OnceLock;
use memchr::memmem;
use super::names::{turns, unseen};

const PACKED: f64 = 7.2;
const RANDOM: f64 = 7.5;
/// Filling: this much at the end of a file, or half of a file of at least that size
const FILLED: u64 = 1 << 20;
/// Read of a file at most
const MAX: usize = 32 << 20;
const SCRIPT: usize = 4 << 20;

#[derive(Debug, Default, PartialEq)]
pub(crate) struct Content {
    /// "elf", "script", or "" for anything else
    pub(crate) kind: &'static str,
    pub(crate) signs: Vec<&'static str>,
}

/// Bits of information per byte.
pub(crate) fn entropy(b: &[u8]) -> f64 {
    let mut n = [0u64; 256];
    b.iter().for_each(|x| n[*x as usize] += 1);
    let all = b.len() as f64;
    n.iter().filter(|c| **c > 0).map(|c| *c as f64 / all).map(|p| -p * p.log2()).sum()
}

/// The start of a program, an archive or a disk image.
fn payload(b: &[u8]) -> bool {
    program(b) || [&b"\x1f\x8b\x08"[..], b"\xfd7zXZ\0", b"PK\x03\x04", b"\x28\xb5\x2f\xfd", b"BZh9", b"hsqs", b"7z\xbc\xaf\x27\x1c"].iter().any(|m| b.starts_with(m))
}

/// The header of an ELF program or library, not only its four letters: tools that read such files have those in them.
fn program(b: &[u8]) -> bool {
    b.len() >= 24 && b.starts_with(b"\x7fELF") && matches!(b[4], 1 | 2) && matches!(b[5], 1 | 2) && b[6] == 1 && matches!((b[16], b[17]), (2 | 3, 0) | (0, 2 | 3))
        && matches!((b[20], b[23]), (1, 0) | (0, 1))
}

struct Elf {
    /// (offset, size, may be executed) of each part that is loaded
    parts: Vec<(u64, u64, bool)>,
    sections: bool,
    /// where the last part that the headers know of ends
    end: u64,
}

fn elf(b: &[u8]) -> Option<Elf> {
    if b.len() < 52 || !b.starts_with(b"\x7fELF") {
        return None;
    }
    let (wide, big) = (b[4] == 2, b[5] == 2);
    let n = |at: usize, len: usize| -> Option<u64> {
        let s = b.get(at..at + len)?;
        let add = |v: u64, x: &u8| v << 8 | *x as u64;
        Some(if big { s.iter().fold(0, add) } else { s.iter().rev().fold(0, add) })
    };
    let (phoff, shoff, tail) = if wide { (n(32, 8)?, n(40, 8)?, 52) } else { (n(28, 4)?, n(32, 4)?, 40) };
    let (ehsize, phsize, phnum, shsize, shnum) = (n(tail, 2)?, n(tail + 2, 2)?, n(tail + 4, 2)?, n(tail + 6, 2)?, n(tail + 8, 2)?);
    let mut e = Elf { parts: Vec::new(), sections: shoff > 0 && shnum > 0 && (shoff as usize) < b.len().max(1) || shoff as usize >= MAX, end: ehsize };
    for i in 0..phnum.min(64) {
        let p = (phoff + i * phsize) as usize;
        let (kind, flags, off, size) = if wide { (n(p, 4)?, n(p + 4, 4)?, n(p + 8, 8)?, n(p + 32, 8)?) } else { (n(p, 4)?, n(p + 24, 4)?, n(p + 4, 4)?, n(p + 16, 4)?) };
        if kind == 1 {
            e.parts.push((off, size, flags & 1 != 0));
        }
        e.end = e.end.max(off.saturating_add(size));
    }
    e.end = e.end.max(phoff + phnum * phsize);
    if shoff > 0 && shnum > 0 {
        e.end = e.end.max(shoff.saturating_add(shnum * shsize));
        for i in 0..shnum.min(4096) {
            let s = (shoff + i * shsize) as usize;
            let (kind, off, size) = if wide { (n(s + 4, 4), n(s + 24, 8), n(s + 32, 8)) } else { (n(s + 4, 4), n(s + 16, 4), n(s + 20, 4)) };
            if let (Some(k), Some(o), Some(z)) = (kind, off, size) {
                if k != 8 && k != 0 {
                    e.end = e.end.max(o.saturating_add(z)); // SHT_NOBITS and SHT_NULL take no room in the file
                }
            }
        }
    }
    Some(e)
}

/// The longest run of base64 text, line breaks inside it left out, that is the start of a payload once decoded.
fn encoded(b: &[u8]) -> bool {
    let letter = |c: u8| c.is_ascii_alphanumeric() || c == b'+' || c == b'/';
    let mut i = 0;
    while i < b.len() {
        if !letter(b[i]) {
            i += 1;
            continue;
        }
        let start = i;
        let mut text = Vec::new();
        while i < b.len() && (letter(b[i]) || matches!(b[i], b'\n' | b'\r' | b'\\')) {
            if letter(b[i]) {
                text.push(b[i]);
            }
            i += 1;
        }
        if text.len() >= 512 {
            // the text may follow a word on the line before: from each of its first lines
            let lines = b[start..i].split(|c| *c == b'\n').take(3).map(|l| l.iter().copied().filter(|c| letter(*c)).take(64).collect::<Vec<u8>>());
            if lines.into_iter().any(|l| payload(&decode(&l))) || payload(&decode(&text[..64])) {
                return true;
            }
        }
    }
    [&b"7f454c46"[..], b"7F454C46", b"\\x7fELF", b"\\x7f\\x45\\x4c\\x46", b"\\x7F\\x45\\x4C\\x46", b"\\177ELF", b"\\177\\105\\114\\106"]
        .iter().any(|m| memmem::find(b, m).map_or(false, |at| b.len() - at > 512))
}

fn decode(t: &[u8]) -> Vec<u8> {
    let v = |c: u8| match c { b'A'..=b'Z' => c - b'A', b'a'..=b'z' => c - b'a' + 26, b'0'..=b'9' => c - b'0' + 52, b'+' => 62, _ => 63 } as u32;
    t.chunks_exact(4).flat_map(|q| {
        let n = v(q[0]) << 18 | v(q[1]) << 12 | v(q[2]) << 6 | v(q[3]);
        [(n >> 16) as u8, (n >> 8) as u8, n as u8]
    }).collect()
}

fn script(b: &[u8]) -> Vec<&'static str> {
    let mut out = Vec::new();
    // a script followed by an archive or a program
    if memchr::memchr_iter(b'\n', b).any(|i| payload(&b[i + 1..])) || encoded(b) {
        out.push("embedded");
    }
    let s = String::from_utf8_lossy(b);
    // one mark at the start of a file is the byte order mark; a joiner within a word is part of some languages
    let hidden = s.chars().skip(1).filter(|c| unseen(*c) && !matches!(c, '\u{200C}' | '\u{200D}' | '\u{FE0E}' | '\u{FE0F}')).count();
    if s.chars().any(turns) || hidden >= 8 {
        out.push("invisible_text");
    }
    out
}

/// `size` is that of the file, `b` its content up to MAX.
fn judge(b: &[u8], size: u64) -> Content {
    if b.starts_with(b"#!") {
        return Content { kind: "script", signs: script(&b[..b.len().min(SCRIPT)]) };
    }
    let Some(e) = elf(b) else { return Content::default() };
    let mut signs = Vec::new();
    let upx = memmem::find(&b[..b.len().min(4096)], b"UPX!").is_some() || memmem::find(&b[b.len().saturating_sub(1024)..], b"UPX!").is_some();
    let dense = e.parts.iter().filter(|p| p.2 && p.1 >= 4096).any(|p| {
        let (from, to) = (p.0 as usize, (p.0.saturating_add(p.1) as usize).min(b.len()));
        from < to && entropy(&b[from..to]) > PACKED
    });
    if upx || dense {
        signs.push("packed");
    }
    if !e.sections {
        signs.push("no_sections");
    }
    let tail = &b[(e.end as usize).min(b.len())..];
    let more = size.saturating_sub(e.end);
    let start = tail.iter().position(|c| *c != 0).map_or(tail.len(), |p| p);
    let carries = memmem::find_iter(&b[1.min(b.len())..], b"\x7fELF").any(|i| program(&b[i + 1..]));
    if carries || (more >= 64 && payload(&tail[start.min(tail.len())..])) {
        signs.push("embedded");
    } else if tail.len() >= 4096 && entropy(tail) > RANDOM {
        signs.push("encrypted_data");
    }
    if more >= FILLED && !signs.contains(&"embedded") && !signs.contains(&"encrypted_data") || more >= FILLED && more > size / 2 && entropy(tail) < 1.0 {
        signs.push("padded");
    }
    Content { kind: "elf", signs }
}

/// What content is known by: its size and two hashes with keys that this process chose at random, so nobody can make another file for it.
pub(crate) type Print = (u64, u64, u64);

fn print(b: &[u8], size: u64) -> Print {
    static KEYS: OnceLock<[RandomState; 2]> = OnceLock::new();
    let k = KEYS.get_or_init(Default::default);
    (size, k[0].hash_one(b), k[1].hash_one(b))
}

/// The facts, and what the same content is known by.
pub(crate) fn look(f: &File, size: u64) -> (Content, Print) {
    let mut b = vec![0u8; (size as usize).min(MAX)];
    let mut n = 0;
    while n < b.len() {
        match f.read_at(&mut b[n..], n as u64) {
            Ok(0) | Err(_) => break,
            Ok(k) => n += k,
        }
    }
    (judge(&b[..n], size), print(&b[..n], size))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noise(n: usize) -> Vec<u8> {
        let mut x = 88172645463325252u64;
        (0..n).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; (x >> 24) as u8 }).collect()
    }

    #[test]
    fn programs() {
        let own = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let env = std::fs::read(std::fs::canonicalize("/usr/bin/dash").unwrap()).unwrap();
        let j = |b: &[u8]| judge(b, b.len() as u64);
        let s = |b: &[u8]| j(b).signs;
        assert_eq!(j(&env), Content { kind: "elf", signs: vec![] });
        assert_eq!(j(&own).kind, "elf");
        let with = |t: &[u8]| [&env[..], t].concat();
        assert_eq!(s(&with(&vec![0; 2 << 20])), ["padded"]);
        assert_eq!(s(&with(&noise(2 << 20))), ["encrypted_data"]);
        assert_eq!(s(&with(&env)), ["embedded"]);
        assert_eq!(s(&with(&[&b"\x1f\x8b\x08"[..], &noise(500)].concat())), ["embedded"]);
        assert!(s(&with(b"a few bytes")).is_empty());
        let mut bare = env.clone();
        bare[40..48].fill(0);
        bare[60..64].fill(0);
        assert!(s(&bare).contains(&"no_sections"));
        let mut upx = env.clone();
        upx[600..604].copy_from_slice(b"UPX!");
        assert!(s(&upx).contains(&"packed"));
        // its code made unreadable
        let e = elf(&env).unwrap();
        let p = *e.parts.iter().find(|p| p.2).unwrap();
        let mut dense = env.clone();
        dense[p.0 as usize..(p.0 + p.1) as usize].copy_from_slice(&noise(p.1 as usize));
        assert!(s(&dense).contains(&"packed"));
        // cut short, or not a program at all
        for n in [0, 3, 16, 60, 70, 200] {
            let _ = j(&env[..n]);
        }
        assert_eq!(j(b"hello").kind, "");
    }

    #[test]
    fn scripts() {
        let j = |b: &[u8]| judge(b, b.len() as u64);
        let elf = std::fs::read(std::fs::canonicalize("/usr/bin/dash").unwrap()).unwrap();
        let base64 = |b: &[u8], width: usize| -> String {
            let a = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let t: Vec<u8> = b.chunks_exact(3).flat_map(|c| {
                let n = (c[0] as usize) << 16 | (c[1] as usize) << 8 | c[2] as usize;
                [a[n >> 18], a[n >> 12 & 63], a[n >> 6 & 63], a[n & 63]]
            }).collect();
            t.chunks(width).map(|l| String::from_utf8_lossy(l).into_owned()).collect::<Vec<_>>().join("\n")
        };
        assert_eq!(j(b"#!/bin/sh\necho hello\n"), Content { kind: "script", signs: vec![] });
        for w in [76, 1 << 20] {
            let t = format!("#!/bin/sh\nbase64 -d > /tmp/x <<E\n{}\nE\n", base64(&elf[..3000], w));
            assert_eq!(j(t.as_bytes()).signs, ["embedded"], "{}", w);
        }
        assert_eq!(j(&[&b"#!/bin/sh\ntail -c +20 $0\nexit\n"[..], &elf].concat()).signs, ["embedded"]);
        // a key or a certificate is base64 as well
        assert!(j(format!("#!/bin/sh\nK=\"{}\"\n", base64(&noise(3000), 76)).as_bytes()).signs.is_empty());
        let zero = "\u{200B}".repeat(9);
        assert_eq!(j(format!("#!/bin/sh\nx='{}'\n", zero).as_bytes()).signs, ["invisible_text"]);
        assert_eq!(j("#!/bin/sh\n# \u{202E}txet\n".as_bytes()).signs, ["invisible_text"]);
        assert!(j("#!/bin/sh\necho می\u{200C}شود می\u{200C}شود می\u{200C}شود می\u{200C}شود می\u{200C}شود می\u{200C}شود می\u{200C}شود می\u{200C}شود می\u{200C}شود\n".as_bytes()).signs.is_empty());
    }
}
