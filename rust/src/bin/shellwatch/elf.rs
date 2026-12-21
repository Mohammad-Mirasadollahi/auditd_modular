//! The file offset of a function in an ELF64 little-endian program (x86_64, aarch64), as a uprobe needs it: the
//! symbol's address from .dynsym (or .symtab), turned into a file offset with the PT_LOAD segment that holds it.
//! Source: the ELF format, elf(5) https://man7.org/linux/man-pages/man5/elf.5.html; uprobetracer
//! https://docs.kernel.org/trace/uprobetracer.html ("PATH:OFFSET ... OFFSET: Instrumentation offset").

const SHT_SYMTAB: u32 = 2;
const SHT_DYNSYM: u32 = 11;
const PT_LOAD: u32 = 1;
const STT_FUNC: u8 = 2;

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

/// The address of the function `name` (a defined STT_FUNC symbol), or None.
fn symbol(b: &[u8], name: &str) -> Option<u64> {
    let shoff = u64_at(b, 0x28)? as usize;
    let shentsize = u16_at(b, 0x3a)? as usize;
    let shnum = u16_at(b, 0x3c)? as usize;
    let sec = |i: usize| -> Option<(u32, usize, usize, usize)> {
        let o = shoff.checked_add(i.checked_mul(shentsize)?)?;
        Some((u32_at(b, o + 4)?, u64_at(b, o + 0x18)? as usize, u64_at(b, o + 0x20)? as usize, u32_at(b, o + 0x28)? as usize))
    };
    for want in [SHT_DYNSYM, SHT_SYMTAB] {
        for i in 0..shnum {
            let (typ, off, size, link) = sec(i)?;
            if typ != want {
                continue;
            }
            let (_, stroff, strsize, _) = sec(link)?;
            let strs = b.get(stroff..stroff.checked_add(strsize)?)?;
            let syms = b.get(off..off.checked_add(size)?)?;
            for s in syms.chunks_exact(24) {
                let n = u32_at(s, 0)? as usize;
                let info = s[4];
                let shndx = u16_at(s, 6)?;
                let value = u64_at(s, 8)?;
                if info & 0xf != STT_FUNC || shndx == 0 || value == 0 {
                    continue;
                }
                let rest = strs.get(n..)?;
                let end = rest.iter().position(|&c| c == 0)?;
                if &rest[..end] == name.as_bytes() {
                    return Some(value);
                }
            }
        }
    }
    None
}

/// The file offset of the function `name` in the ELF file `b`; None when the file is not ELF64 little-endian or has
/// no such function.
pub(crate) fn func_offset(b: &[u8], name: &str) -> Option<u64> {
    if b.get(0..4)? != b"\x7fELF" || b[4] != 2 || b[5] != 1 {
        return None;
    }
    let va = symbol(b, name)?;
    let phoff = u64_at(b, 0x20)? as usize;
    let phentsize = u16_at(b, 0x36)? as usize;
    for i in 0..u16_at(b, 0x38)? as usize {
        let o = phoff.checked_add(i.checked_mul(phentsize)?)?;
        if u32_at(b, o)? != PT_LOAD {
            continue;
        }
        let (off, vaddr, filesz) = (u64_at(b, o + 8)?, u64_at(b, o + 0x10)?, u64_at(b, o + 0x20)?);
        if va >= vaddr && va < vaddr + filesz {
            return Some(va - vaddr + off);
        }
    }
    None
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
}
