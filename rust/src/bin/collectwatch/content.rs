//! What a written file is, from its first bytes and a sample from its middle: an archive, an encrypted file, or content that looks random.
//! Only the format is told; no content is kept or recorded.
//!
//! Sources: file signatures: gzip RFC 1952 https://www.rfc-editor.org/rfc/rfc1952, zstd RFC 8878
//! https://www.rfc-editor.org/rfc/rfc8878, OpenPGP RFC 9580 https://www.rfc-editor.org/rfc/rfc9580, tar(5)
//! https://man.freebsd.org/cgi/man.cgi?query=tar&sektion=5, zip https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT, magic(5) database
//! https://github.com/file/file/tree/master/magic/Magdir (archive, compress, gnu, images). Entropy: Shannon.

use std::fs::File;
use std::os::unix::fs::FileExt;

const HEAD: usize = 512;
const SAMPLE: usize = 65536;
/// Bits a byte. 64 KB of random bytes have 7.997; text about 5, programs about 6
const RANDOM: f64 = 7.95;

const ARCHIVES: &[(&[u8], &str)] = &[
    (b"\x1f\x8b", "gzip"), (b"PK\x03\x04", "zip"), (b"PK\x05\x06", "zip"), (b"7z\xbc\xaf\x27\x1c", "7z"), (b"\xfd7zXZ\x00", "xz"), (b"BZh", "bzip2"),
    (b"\x28\xb5\x2f\xfd", "zstd"), (b"\x04\x22\x4d\x18", "lz4"), (b"Rar!\x1a\x07", "rar"), (b"LZIP", "lzip"), (b"\x89LZO", "lzop"), (b"070701", "cpio"),
    (b"070702", "cpio"), (b"070707", "cpio"), (b"hsqs", "squashfs"), (b"Salted__", "openssl"), (b"age-encryption.org/", "age"), (b"LUKS\xba\xbe", "luks"),
    (b"-----BEGIN PGP MESSAGE", "pgp"), (b"BORG_SEG", "borg"),
];
/// Formats that look random and are what they say
const MEDIA: &[&[u8]] = &[b"\xff\xd8\xff", b"\x89PNG", b"GIF8", b"RIFF", b"OggS", b"fLaC", b"ID3", b"\x1aE\xdf\xa3", b"%PDF", b"!<arch>", b"\x7fELF", b"wOF2", b"wOFF"];

fn entropy(b: &[u8]) -> f64 {
    let mut n = [0u32; 256];
    b.iter().for_each(|b| n[*b as usize] += 1);
    n.iter().filter(|n| **n > 0).map(|n| *n as f64 / b.len() as f64).map(|p| -p * p.log2()).sum()
}

/// "gzip", "openssl", ..., "random", or None: something else.
pub(crate) fn format(head: &[u8], sample: &[u8]) -> Option<&'static str> {
    if let Some(a) = ARCHIVES.iter().find(|a| head.starts_with(a.0)) {
        return Some(a.1);
    }
    if head.get(257..262) == Some(b"ustar") {
        return Some("tar");
    }
    if MEDIA.iter().any(|m| head.starts_with(m)) || head.get(4..8) == Some(b"ftyp") {
        return None;
    }
    // OpenPGP packets for a key (tag 1) or a password (tag 3), in the old and new form: then the content is random as well
    let random = sample.len() >= 4096 && entropy(sample) >= RANDOM - if sample.len() < SAMPLE { 0.1 } else { 0.0 };
    match head.first() {
        Some(0x84..=0x86 | 0x8c..=0x8e | 0xc1 | 0xc3) if random && matches!(head.get(2..4), Some([3 | 4 | 6, _]) | Some([_, 3 | 6])) => Some("pgp"),
        _ if random => Some("random"),
        _ => None,
    }
}

pub(crate) fn look(f: &File, size: u64) -> Option<&'static str> {
    let read = |n: usize, at: u64| {
        let mut b = vec![0u8; n];
        let n = f.read_at(&mut b, at).unwrap_or(0);
        b.truncate(n);
        b
    };
    let head = read(HEAD, 0);
    let half = SAMPLE as u64 / 2;
    format(&head, &read(SAMPLE, (size / 2).saturating_sub(half)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noise(n: usize) -> Vec<u8> {
        let mut x = 88172645463325252u64;
        (0..n).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; (x >> 24) as u8 }).collect()
    }

    #[test]
    fn formats() {
        let r = noise(SAMPLE);
        let text = b"the quick brown fox 0123456789\n".repeat(3000);
        assert_eq!(format(b"\x1f\x8b\x08", &r), Some("gzip"));
        assert_eq!(format(b"Salted__abcdefgh", &r), Some("openssl"));
        let mut t = vec![0u8; 512];
        t[257..262].copy_from_slice(b"ustar");
        assert_eq!(format(&t, &text), Some("tar"));
        assert_eq!((format(&r[..512], &r), format(&text[..512], &text), format(b"\xff\xd8\xff\xe0", &r)), (Some("random"), None, None));
        assert_eq!((format(&r[..512], &r[..8192]), format(&r[..512], &r[..100])), (Some("random"), None));
        // an own cipher that only shifts the bytes keeps their pattern
        assert!(entropy(&text) < 6.0 && entropy(&r) > 7.99);
    }
}
