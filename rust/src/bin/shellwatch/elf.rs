//! The file offset of a function in an ELF64 little-endian program (x86_64, aarch64), as a uprobe needs it: the
//! symbol's address from .dynsym (or .symtab), turned into a file offset with the PT_LOAD segment that holds it. And the places
//! in its code that call a function.
//! Source: the ELF format, elf(5) https://man7.org/linux/man-pages/man5/elf.5.html; uprobetracer
//! https://docs.kernel.org/trace/uprobetracer.html ("PATH:OFFSET ... OFFSET: Instrumentation offset"); the instructions: CALL and JMP rel32,
//! Intel 64 and IA-32 Architectures Software Developer's Manual, volume 2 https://www.intel.com/sdm; BL and B, Arm A64 instruction set
//! https://developer.arm.com/documentation/ddi0602/latest/.

const SHT_SYMTAB: u32 = 2;
const SHT_DYNSYM: u32 = 11;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const STT_FUNC: u8 = 2;
/// Calls of one function; bash has three of the one that is asked for
const MAX_SITES: usize = 64;
/// Longer names are left out; none that is asked for is that long
const MAX_NAME: usize = 256;

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

fn is_elf64(b: &[u8]) -> bool {
    b.get(0..6).map_or(false, |h| h == b"\x7fELF\x02\x01")
}

/// Calls `each` with the name and the address of the defined functions of .dynsym, then of .symtab, until it returns false.
fn functions<'a>(b: &'a [u8], mut each: impl FnMut(&'a [u8], u64) -> bool) -> Option<()> {
    let shoff = u64_at(b, 0x28)? as usize;
    let shentsize = u16_at(b, 0x3a)? as usize;
    let shnum = u16_at(b, 0x3c)? as usize;
    let sec = |i: usize| -> Option<(u32, usize, usize, usize)> {
        let o = shoff.checked_add(i.checked_mul(shentsize)?)?;
        Some((u32_at(b, o + 4)?, u64_at(b, o + 0x18)? as usize, u64_at(b, o + 0x20)? as usize, u32_at(b, o + 0x28)? as usize))
    };
    // no table of symbols is in a real file twice. In this one all sections may be the same table, and all names the whole file: a file of
    // some megabytes, made for this, would keep the watcher busy for years
    let mut left = b.len();
    for want in [SHT_DYNSYM, SHT_SYMTAB] {
        for i in 0..shnum {
            let (typ, off, size, link) = sec(i)?;
            if typ != want {
                continue;
            }
            let (_, stroff, strsize, _) = sec(link)?;
            let strs = b.get(stroff..stroff.checked_add(strsize)?)?;
            let syms = b.get(off..off.checked_add(size)?)?;
            left = left.checked_sub(size)?;
            for s in syms.chunks_exact(24) {
                let n = u32_at(s, 0)? as usize;
                let info = s[4];
                let shndx = u16_at(s, 6)?;
                let value = u64_at(s, 8)?;
                if info & 0xf != STT_FUNC || shndx == 0 || value == 0 {
                    continue;
                }
                let rest = strs.get(n..)?;
                let Some(end) = rest.iter().take(MAX_NAME).position(|&c| c == 0) else { continue };
                if !each(&rest[..end], value) {
                    return Some(());
                }
            }
        }
    }
    Some(())
}

/// The address of the function `name`, or None.
fn symbol(b: &[u8], name: &str) -> Option<u64> {
    let mut found = None;
    functions(b, |n, at| {
        if n == name.as_bytes() {
            found = Some(at);
        }
        found.is_none()
    })?;
    found
}

/// What is loaded of the file: (offset, address, size, flags).
fn loaded(b: &[u8]) -> Option<Vec<(u64, u64, u64, u32)>> {
    let phoff = u64_at(b, 0x20)? as usize;
    let phentsize = u16_at(b, 0x36)? as usize;
    let mut out = Vec::new();
    for i in 0..u16_at(b, 0x38)? as usize {
        let o = phoff.checked_add(i.checked_mul(phentsize)?)?;
        if u32_at(b, o)? == PT_LOAD {
            out.push((u64_at(b, o + 8)?, u64_at(b, o + 0x10)?, u64_at(b, o + 0x20)?, u32_at(b, o + 4)?));
        }
    }
    Some(out)
}

/// The file offset of the function `name` in the ELF file `b`; None when the file is not ELF64 little-endian or has
/// no such function.
pub(crate) fn func_offset(b: &[u8], name: &str) -> Option<u64> {
    if !is_elf64(b) {
        return None;
    }
    let va = symbol(b, name)?;
    let (off, vaddr, _, _) = loaded(b)?.into_iter().find(|s| va >= s.1 && va - s.1 < s.2)?;
    off.checked_add(va - vaddr)
}

/// A direct call or jump at the start of `code`, which lies at the address `at`: (it is a call, where it goes, where a call returns to).
fn branch(code: &[u8], at: u64, arm: bool) -> Option<(bool, u64, u64)> {
    if arm {
        let i = u32_at(code, 0)?;
        let call = i >> 31 == 1;
        return (i & 0x7c00_0000 == 0x1400_0000).then(|| (call, at.wrapping_add(((((i & 0x03ff_ffff) << 6) as i32) >> 4) as u64), at + 4));
    }
    let call = *code.first()? == 0xe8;
    (call || code[0] == 0xe9).then_some(())?;
    Some((call, at.wrapping_add(5).wrapping_add(u32_at(code, 1)? as i32 as u64), at + 5))
}

/// The calls of the function `name` in the program: where each returns to, relative to the function's start (as a return probe tells it), and the
/// function before it that has a name. None: no such function, or it is also jumped to, and then the address a probe tells is that of
/// a call of another function.
pub(crate) fn calls(b: &[u8], name: &str) -> Option<Vec<(i64, String)>> {
    if !is_elf64(b) {
        return None;
    }
    let arm = match u16_at(b, 0x12)? { 62 => false, 183 => true, _ => return None };
    let to = symbol(b, name)?;
    let (mut sites, mut left) = (Vec::new(), b.len());
    for (off, vaddr, size, flags) in loaded(b)? {
        if flags & PF_X == 0 {
            continue;
        }
        let code = b.get(off as usize..off.checked_add(size)? as usize)?;
        // the same with the code
        left = left.checked_sub(code.len())?;
        for i in (0..code.len()).step_by(if arm { 4 } else { 1 }) {
            if let Some((call, _, back)) = branch(&code[i..], vaddr + i as u64, arm).filter(|x| x.1 == to) {
                if !call || sites.len() >= MAX_SITES {
                    return None;
                }
                sites.push(back);
            }
        }
    }
    let mut before: Vec<(u64, &[u8])> = vec![(0, b""); sites.len()];
    functions(b, |n, at| {
        sites.iter().zip(&mut before).filter(|(s, f)| at < **s && at > f.0).for_each(|(_, f)| *f = (at, n));
        true
    })?;
    Some(sites.into_iter().zip(before).map(|(s, f)| (s.wrapping_sub(to) as i64, String::from_utf8_lossy(f.1).into_owned())).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal ELF64: header, one PT_LOAD (vaddr 0x401000 at file offset 0x1000), .dynsym with "other" (an object)
    /// and "readline" (a function at 0x401234), and .dynstr.
    fn elf() -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        let put16 = |b: &mut Vec<u8>, o: usize, v: u16| b[o..o + 2].copy_from_slice(&v.to_le_bytes());
        let put32 = |b: &mut Vec<u8>, o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
        let put64 = |b: &mut Vec<u8>, o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());
        put64(&mut b, 0x20, 0x40); // e_phoff
        put64(&mut b, 0x28, 0x200); // e_shoff
        put16(&mut b, 0x36, 56);
        put16(&mut b, 0x38, 1);
        put16(&mut b, 0x3a, 64);
        put16(&mut b, 0x3c, 3);
        // PT_LOAD
        put32(&mut b, 0x40, PT_LOAD);
        put64(&mut b, 0x48, 0x1000);
        put64(&mut b, 0x50, 0x401000);
        put64(&mut b, 0x60, 0x2000);
        // .dynstr at 0x100: "\0other\0readline\0"
        b[0x100..0x110].copy_from_slice(b"\0other\0readline\0");
        // .dynsym at 0x140: null, other (object), readline (func)
        put32(&mut b, 0x140 + 24, 1);
        b[0x140 + 24 + 4] = 1;
        put16(&mut b, 0x140 + 24 + 6, 1);
        put64(&mut b, 0x140 + 24 + 8, 0x401100);
        put32(&mut b, 0x140 + 48, 7);
        b[0x140 + 48 + 4] = 0x12; // STB_GLOBAL, STT_FUNC
        put16(&mut b, 0x140 + 48 + 6, 1);
        put64(&mut b, 0x140 + 48 + 8, 0x401234);
        // section 1: .dynsym (link 2), section 2: .dynstr
        put32(&mut b, 0x200 + 64 + 4, SHT_DYNSYM);
        put64(&mut b, 0x200 + 64 + 0x18, 0x140);
        put64(&mut b, 0x200 + 64 + 0x20, 72);
        put32(&mut b, 0x200 + 64 + 0x28, 2);
        put32(&mut b, 0x200 + 128 + 4, 3);
        put64(&mut b, 0x200 + 128 + 0x18, 0x100);
        put64(&mut b, 0x200 + 128 + 0x20, 0x10);
        b
    }

    #[test]
    fn offset_of_a_function() {
        let b = elf();
        assert_eq!(func_offset(&b, "readline"), Some(0x1234));
        assert_eq!(func_offset(&b, "other"), None); // not a function
        assert_eq!(func_offset(&b, "missing"), None);
        assert_eq!(func_offset(b"#!/bin/sh\n", "readline"), None);
        assert_eq!(func_offset(&b[..0x30], "readline"), None); // cut short: no panic
    }

    #[test]
    fn calls_of_a_function() {
        // x86_64: the code at 0x401000 calls 0x401234 from 0x401240 (behind it) and from 0x401010 (nothing with a name before it)
        let mut b = elf();
        b.resize(0x3000, 0x90);
        b[0x12] = 62;
        b[0x44] = PF_X as u8 | 4;
        let call = |b: &mut Vec<u8>, at: usize, op: u8| {
            b[at] = op;
            b[at + 1..at + 5].copy_from_slice(&(0x1234i32 - at as i32 - 5).to_le_bytes());
        };
        call(&mut b, 0x1240, 0xe8);
        call(&mut b, 0x1010, 0xe8);
        assert_eq!(calls(&b, "readline").unwrap(), [(0x1015 - 0x1234, String::new()), (0x1245 - 0x1234, "readline".to_string())]);
        assert!(calls(&b, "missing").is_none() && calls(&b[..0x2000], "readline").is_none());
        call(&mut b, 0x1300, 0xe9); // a jump: who called is not known
        assert!(calls(&b, "readline").is_none());
        // aarch64: bl backwards, b forwards
        let bl = |from: i64, to: i64, op: u32| (op | ((to - from) >> 2) as u32 & 0x03ff_ffff).to_le_bytes();
        assert_eq!(branch(&bl(0x2000, 0x1234, 0x9400_0000), 0x2000, true), Some((true, 0x1234, 0x2004)));
        assert_eq!(branch(&bl(0x1000, 0x1234, 0x1400_0000), 0x1000, true), Some((false, 0x1234, 0x1004)));
        assert_eq!(branch(&[0x1f, 0x20, 0x03, 0xd5], 0x1000, true), None); // nop
    }

    #[test]
    fn a_file_made_to_take_long() {
        let set = |b: &mut Vec<u8>, o: usize, v: &[u8]| b[o..o + v.len()].copy_from_slice(v);
        // 65 535 sections that are all the same table of symbols, and the names of these are all its last megabyte
        let mut b = elf();
        let (from, names, end) = (0x400, 3 << 20, 4 << 20);
        while b.len() < names {
            b.extend([&((names - from + 24) as u32).to_le_bytes()[..], &[STT_FUNC, 0, 1, 0], &1u64.to_le_bytes(), &[0; 8]].concat());
        }
        b.resize(end - 1, b'x');
        b.push(0);
        set(&mut b, 0x3a, &0u16.to_le_bytes());
        set(&mut b, 0x3c, &u16::MAX.to_le_bytes());
        set(&mut b, 0x204, &SHT_DYNSYM.to_le_bytes());
        set(&mut b, 0x218, &(from as u64).to_le_bytes());
        set(&mut b, 0x220, &((end - from) as u64).to_le_bytes());
        let t = std::time::Instant::now();
        assert!(func_offset(&b, "missing").is_none());
        // 65 535 parts of the program that are all the same code, without a call in it
        let mut b = elf();
        b.resize(4 << 20, 0x90);
        set(&mut b, 0x12, &[62]);
        set(&mut b, 0x36, &0u16.to_le_bytes());
        set(&mut b, 0x38, &u16::MAX.to_le_bytes());
        set(&mut b, 0x44, &[PF_X as u8 | 4]);
        set(&mut b, 0x48, &0x400u64.to_le_bytes());
        set(&mut b, 0x60, &((4u64 << 20) - 0x400).to_le_bytes());
        assert!(calls(&b, "readline").is_none());
        // a program that calls it at every place
        let mut b = elf();
        b.resize(0x3000, 0x90);
        set(&mut b, 0x12, &[62]);
        set(&mut b, 0x44, &[PF_X as u8 | 4]);
        for at in (0x1400..0x1400 + 5 * (MAX_SITES + 1)).step_by(5) {
            set(&mut b, at, &[&[0xe8][..], &(0x1234i32 - at as i32 - 5).to_le_bytes()].concat());
        }
        assert!(calls(&b, "readline").is_none());
        assert!(t.elapsed() < std::time::Duration::from_secs(5), "{:?}", t.elapsed());
    }

    /// The bash of this host, if there is one.
    #[test]
    fn readline_in_bash() {
        let Ok(b) = std::fs::read("/usr/bin/bash") else { return };
        if func_offset(&b, "readline").is_none() || func_offset(&b, "read_builtin").is_none() {
            return;
        }
        let c = calls(&b, "readline");
        println!("{:?}", c);
        if let Some(c) = c {
            assert!(c.iter().any(|x| x.1 == "read_builtin") && c.iter().any(|x| x.1 != "read_builtin"), "{:?}", c);
        }
    }
}
