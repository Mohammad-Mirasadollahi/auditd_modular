//! The kernel's own description of its structures (BTF): how large one is, and where a member lies in it. A probe names what it reads by the names
//! of structures and members; it reaches what lies around a structure in the memory only by a number.
//! Source: https://docs.kernel.org/bpf/btf.html ("BTF Type and String Encoding"); /sys/kernel/btf/vmlinux.

const VMLINUX: &str = "/sys/kernel/btf/vmlinux";
const STRUCT: u32 = 4;
const UNION: u32 = 5;

/// The description, some megabytes: to be dropped after the questions.
pub struct Btf(Vec<u8>);

/// Where a structure is described: its first member, how many there are, whether their places are bit fields' ones, and its size
struct Found {
    at: usize,
    members: usize,
    bits: bool,
    size: u32,
}

impl Btf {
    /// None: this kernel does not describe itself.
    pub fn load() -> Option<Btf> {
        std::fs::read(VMLINUX).ok().map(Btf)
    }

    /// Bytes of `struct name`.
    pub fn size(&self, name: &str) -> Option<u32> {
        self.find(name).map(|f| f.size)
    }

    /// Where a member of `struct name` begins, in bytes; also one inside of a struct or union that has no name there.
    pub fn member(&self, name: &str, member: &str) -> Option<u32> {
        self.inside(&self.find(name)?, self.name(member)?, 0)
    }

    fn inside(&self, f: &Found, wanted: u32, depth: u32) -> Option<u32> {
        let place = |at: usize| self.word(at + 8).map(|n| if f.bits { n & 0xff_ffff } else { n } / 8);
        let mut all = (0..f.members).map(|i| f.at + i * 12);
        if let Some(at) = all.clone().find(|at| self.word(*at) == Some(wanted)) {
            return place(at);
        }
        let of = |at: usize| self.types().nth((self.word(at + 4)? as usize).checked_sub(1)?).filter(|t| matches!(t.1, STRUCT | UNION)).map(|t| t.2);
        all.find_map(|at| if depth < 4 && self.word(at) == Some(0) { Some(place(at)? + self.inside(&of(at)?, wanted, depth + 1)?) } else { None })
    }

    fn word(&self, at: usize) -> Option<u32> {
        self.0.get(at..at + 4).map(|w| u32::from_ne_bytes(w.try_into().unwrap()))
    }

    /// Where the types (`which` 8) or the names (16) begin and end: the header says it, and its own length.
    fn part(&self, which: usize) -> Option<(usize, usize)> {
        if self.0.get(..2)? != 0xeb9fu16.to_ne_bytes() {
            return None;
        }
        let at = self.word(4)?.checked_add(self.word(which)?)? as usize;
        Some((at, at.checked_add(self.word(which + 4)? as usize)?))
    }

    /// The number of a name: each is there once.
    fn name(&self, name: &str) -> Option<u32> {
        let (a, b) = self.part(16)?;
        memchr::memmem::find(self.0.get(a..b)?, &[b"\0", name.as_bytes(), b"\0"].concat()).map(|n| n as u32 + 1)
    }

    fn find(&self, name: &str) -> Option<Found> {
        let wanted = self.name(name)?;
        self.types().find(|t| t.1 == STRUCT && t.0 == wanted).map(|t| t.2)
    }

    /// The types in their order, the first one has the number 1: the number of its name, its kind, and where its members are.
    fn types(&self) -> impl Iterator<Item = (u32, u32, Found)> + '_ {
        let (mut at, end) = self.part(8).unwrap_or_default();
        std::iter::from_fn(move || {
            if at >= end {
                return None;
            }
            let (called, info, size) = (self.word(at)?, self.word(at + 4)?, self.word(at + 8)?);
            let (kind, n) = (info >> 24 & 31, (info & 0xffff) as usize);
            at += 12;
            let f = Found { at, members: n, bits: info >> 31 == 1, size };
            at += match kind {
                // an integer, a variable, a tag
                1 | 14 | 17 => 4,
                // an array
                3 => 12,
                // members of a struct or union, variables of a section, values of 64 bits
                STRUCT | UNION | 15 | 19 => n * 12,
                // values of 32 bits, arguments
                6 | 13 => n * 8,
                2 | 7..=12 | 16 | 18 => 0,
                // a newer kind: how long it is, nobody can tell
                _ => end,
            };
            Some((called, kind, f))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_struct_among_others() {
        let mut names = vec![0u8];
        let mut name = |s: &str| {
            let at = names.len() as u32;
            names.extend([s.as_bytes(), b"\0"].concat());
            at
        };
        let (int, inode, sub, size, out) = (name("int"), name("inode"), name("sub_inode"), name("size"), name("out"));
        let kind = |k: u32, n: u32| k << 24 | n;
        // an int; a pointer; a union of the same name; an array; a function with two arguments; the structs, the last one with bit fields
        let types: Vec<u32> = [&[int, kind(1, 0), 4, 32][..], &[0, kind(2, 0), 1], &[inode, kind(5, 1), 9, int, 1, 0], &[0, kind(3, 0), 0, 1, 1, 7], &[0, kind(13, 2), 1, 0, 1, 0, 1],
                               &[sub, kind(4, 0), 77], &[inode, kind(4, 2), 608, int, 1, 0, size, 1, 640], &[int, 1 << 31 | kind(4, 1), 8, size, 1, 3 << 24 | 32],
                               // the ninth: a union, the tenth: a struct that has it without a name
                               &[0, kind(5, 2), 8, inode, 1, 0, size, 1, 32], &[out, kind(4, 2), 24, int, 1, 0, 0, 9, 128]].concat();
        let data: Vec<u8> = types.iter().flat_map(|w| w.to_ne_bytes()).collect();
        let head: Vec<u8> = [&0xeb9fu16.to_ne_bytes()[..], &[1, 0], &24u32.to_ne_bytes(), &0u32.to_ne_bytes(), &(data.len() as u32).to_ne_bytes(), &(data.len() as u32).to_ne_bytes(), &(names.len() as u32).to_ne_bytes()].concat();
        let all = Btf([head, data, names].concat());
        assert_eq!((all.size("inode"), all.size("sub_inode"), all.size("node"), all.size("int")), (Some(608), Some(77), None, Some(8)));
        assert_eq!((all.member("inode", "size"), all.member("inode", "sub_inode"), all.member("sub_inode", "size"), all.member("int", "size")), (Some(80), None, None, Some(4)));
        assert_eq!((all.member("out", "size"), all.member("out", "inode"), all.member("out", "int"), all.member("out", "out")), (Some(20), Some(16), Some(0), None));
        for broken in [&all.0[..60], b"", &[0; 64]] {
            assert_eq!(Btf(broken.to_vec()).size("inode"), None);
        }
    }

    #[test]
    fn of_this_kernel() {
        if let Some(b) = Btf::load() {
            let n = b.size("inode").unwrap();
            assert!((400..2000).contains(&n) && b.size("no such structure").is_none(), "{}", n);
            assert!(b.member("mount", "mnt_ns") > b.member("mount", "mnt") && b.member("ns_common", "inum").is_some());
            // struct qstr has its length in a struct in a union, both without a name
            assert!(b.member("qstr", "len") < b.member("qstr", "name") && b.member("qstr", "len").is_some() && b.member("file", "f_path").is_some());
        }
    }
}
