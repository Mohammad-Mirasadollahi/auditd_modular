//! The command line of a process, of which only the beginning is kept. Any user can start a program with a line of some megabytes: a watcher that
//! remembers a few of them as they are has no memory left. What the line makes the program run is looked for in all of it before that: a script behind
//! a thousand options is still one.
//! Sources: execve(2) https://man7.org/linux/man-pages/man2/execve.2.html (how long the arguments can be), proc_pid_cmdline(5)
//! https://man7.org/linux/man-pages/man5/proc_pid_cmdline.5.html (a program can write there what it likes).

use std::borrow::Cow;
use std::collections::hash_map::DefaultHasher;
use std::fs::File;
use std::hash::{Hash, Hasher};
use std::io::Read;
use std::sync::Arc;
use crate::process::{small, starts_now};
use crate::program::{runs, Ran};
use crate::told::hasher;

/// So many bytes are kept: as many as a record shows (process::text)
const KEPT: usize = 1024;
/// So much is read, to find a script and to tell one long line from another. No program is started with more: 6 MB (execve(2)). But a process can say
/// that its arguments are somewhere else, for example in a terabyte that it never touched (prctl(2) PR_SET_MM_MAP), and reading that takes an hour
const MOST: usize = 8 << 20;
const FIRST: usize = 4096;
const BLOCK: usize = 64 << 10;
/// A longer argument is no path
const PATH: usize = libc::PATH_MAX as usize;

#[derive(Clone, Debug, Default, PartialEq, Hash)]
pub struct Line {
    /// the arguments, with a NUL between them
    args: Vec<u8>,
    long: Option<Arc<Long>>,
}

/// What is known of a line that is longer.
#[derive(Debug)]
struct Long {
    /// no other line has this number
    hash: u64,
    /// what it makes the program run: program::runs()
    path: String,
    kind: &'static str,
}

impl PartialEq for Long {
    fn eq(&self, o: &Long) -> bool {
        self.hash == o.hash
    }
}

impl Hash for Long {
    fn hash<H: Hasher>(&self, h: &mut H) {
        h.write_u64(self.hash)
    }
}

/// Where the zeros at the end of a line begin.
fn end(b: &[u8]) -> usize {
    b.iter().rposition(|c| *c != 0).map_or(0, |i| i + 1)
}

/// What one read of /proc/PID/cmdline gave: nearly always all of it.
pub struct Begin {
    block: Vec<u8>,
    rest: Option<File>,
}

impl Begin {
    /// None: the process is gone, or its program is only being started, and nobody can say what it will do.
    pub fn read(pid: i32) -> Option<Begin> {
        let mut f = File::open(format!("/proc/{}/cmdline", pid)).ok()?;
        let mut buf = [0u8; FIRST];
        let n = f.read(&mut buf).ok()?;
        if n == 0 && small(&format!("/proc/{}/stat", pid)).map_or(true, |s| starts_now(&s)) {
            return None;
        }
        Some(Begin { block: buf[..n].to_vec(), rest: (n == FIRST).then_some(f) })
    }

    /// The arguments one by one, the name that the program was called by first. One that is longer than a path is cut there.
    pub fn args(self) -> impl Iterator<Item = Vec<u8>> {
        Args::new(self)
    }

    /// `exe` and `cwd`: the program file of the process and its directory.
    pub fn line(self, exe: &[u8], cwd: Option<&[u8]>) -> Line {
        if self.rest.is_none() && end(&self.block) <= KEPT {
            return Line { args: self.block[..end(&self.block)].to_vec(), long: None };
        }
        let mut args = self.block[..KEPT].to_vec();
        let mut a = Args::new(self);
        let (path, kind) = runs(&String::from_utf8_lossy(exe), &mut a, cwd);
        while a.more() {}
        if a.end <= KEPT {
            // zeros behind a name that the program gave itself
            args.truncate(a.end);
            return Line { args, long: None };
        }
        Line { args, long: Some(Arc::new(Long { hash: a.hash.finish(), path: if kind == "script" { path } else { String::new() }, kind })) }
    }
}

/// The arguments of a long line, one by one, with only a part of it in the memory.
struct Args {
    rest: Option<File>,
    block: Vec<u8>,
    at: usize,
    /// so many empty arguments come before the next one
    empty: usize,
    read: usize,
    /// behind the last byte that is not zero
    end: usize,
    hash: DefaultHasher,
}

impl Args {
    fn new(b: Begin) -> Args {
        let mut a = Args { rest: b.rest, block: b.block, at: 0, empty: 0, read: 0, end: 0, hash: hasher() };
        a.heard();
        a
    }

    fn heard(&mut self) {
        let n = end(&self.block);
        if n > 0 {
            self.end = self.read + n;
        }
        self.hash.write(&self.block);
        self.read += self.block.len();
    }

    /// The next part. They are full ones, so that a line has the same parts each time.
    fn more(&mut self) -> bool {
        self.at = 0;
        self.block.clear();
        let n = self.rest.as_mut().filter(|_| self.read < MOST).and_then(|f| f.take(BLOCK as u64).read_to_end(&mut self.block).ok()).unwrap_or(0);
        if n == 0 {
            self.rest = None;
            self.block.clear();
            return false;
        }
        self.heard();
        true
    }
}

impl Iterator for Args {
    type Item = Vec<u8>;

    /// An argument that is longer than a path is cut there. Empty ones at the end of the line are none.
    fn next(&mut self) -> Option<Vec<u8>> {
        if self.empty > 0 {
            self.empty -= 1;
            return Some(Vec::new());
        }
        let mut empty = 0;
        loop {
            if self.at >= self.block.len() && !self.more() {
                return None;
            }
            let rest = &self.block[self.at..];
            let n = rest.iter().position(|b| *b != 0);
            empty += n.unwrap_or(rest.len());
            self.at += n.unwrap_or(rest.len());
            if n.is_some() {
                break;
            }
        }
        if empty > 0 {
            self.empty = empty - 1;
            return Some(Vec::new());
        }
        let mut out = Vec::new();
        loop {
            let rest = &self.block[self.at..];
            let n = rest.iter().position(|b| *b == 0);
            let part = &rest[..n.unwrap_or(rest.len())];
            out.extend_from_slice(&part[..part.len().min(PATH + 1 - out.len())]);
            self.at += part.len() + 1;
            if n.is_some() || !self.more() {
                return Some(out);
            }
        }
    }
}

impl Line {
    /// The kernel told the first bytes of it, few enough to be kept (starts.rs). `cut`: it goes on. That has "..." there, behind an argument that is not
    /// whole, so that it is no other file's name.
    pub fn told(raw: &[u8], cut: bool) -> Line {
        let mut args = raw[..end(raw)].to_vec();
        args.truncate(KEPT);
        if cut {
            args.extend(raw.last().filter(|b| **b == 0));
            args.extend(b"...");
        }
        Line { args, long: None }
    }

    /// Its beginning is what the kernel told.
    pub fn starts_with(&self, raw: &[u8]) -> bool {
        self.args.starts_with(&raw[..end(raw)])
    }

    pub fn is_empty(&self) -> bool {
        self.args.is_empty()
    }

    /// Only the beginning is known: another line can have the same.
    pub fn is_cut(&self) -> bool {
        self.long.is_none() && self.args.ends_with(b"...")
    }

    pub(crate) fn args(&self) -> impl Iterator<Item = &[u8]> {
        self.args.split(|b| *b == 0)
    }

    pub fn argv(&self) -> Vec<String> {
        self.args().map(|a| String::from_utf8_lossy(a).into_owned()).collect()
    }

    /// The name that the program was called by.
    pub fn first(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(self.args().next().unwrap_or(b""))
    }

    /// As `ps` shows it.
    pub fn text(&self) -> Vec<u8> {
        let mut t: Vec<u8> = self.args.iter().map(|b| if *b == 0 { b' ' } else { *b }).collect();
        if self.long.is_some() {
            t.extend(b"...");
        }
        t
    }

    /// `ps` would show the same.
    pub fn looks_like(&self, o: &Line) -> bool {
        self.long == o.long && (self.args == o.args || self.text() == o.text())
    }

    /// program::ran() of the whole line.
    pub fn ran(&self, exe: &str, cwd: Option<&[u8]>) -> Ran {
        let (path, kind) = match &self.long {
            Some(l) => (if l.kind == "script" { l.path.clone() } else { exe.to_string() }, l.kind),
            None => runs(exe, self.args(), cwd),
        };
        let mut cmd = String::from_utf8_lossy(&self.text()).into_owned();
        if cmd.len() > 512 {
            let cut = (0..=512).rev().find(|i| cmd.is_char_boundary(*i)).unwrap_or(0);
            cmd.truncate(cut);
        }
        Ran { exe: exe.to_string(), path, kind, cmd, id: String::new() }
    }

    /// The bytes that it takes in the memory, about.
    pub fn weight(&self) -> usize {
        self.args.capacity() + self.long.as_ref().map_or(0, |l| 64 + l.path.capacity())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::ran;

    /// As /proc gives it: one read, then the rest.
    fn begin(raw: &[u8]) -> Begin {
        let path = std::env::temp_dir().join(format!("amod-line-{}-{:?}", std::process::id(), std::thread::current().id()));
        std::fs::write(&path, raw).unwrap();
        let mut f = File::open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let mut buf = [0u8; FIRST];
        let n = f.read(&mut buf).unwrap();
        Begin { block: buf[..n].to_vec(), rest: (n == FIRST).then_some(f) }
    }

    fn line(raw: &[u8], exe: &str) -> Line {
        begin(raw).line(exe.as_bytes(), Some(b"/srv"))
    }

    #[test]
    fn the_same_answers_for_long_and_short_ones() {
        let long = "x".repeat(10_000);
        let many = vec!["-u"; 60_000].join("\0");
        let small = vec!["-u"; 1300].join("\0");
        for raw in ["python3\0-u\0a.py\0b", "python3\0-c\0print(1)", "python3", "sh\0-e\0/tmp/x\0", "sh\0-c\0id", "ls\0-l\0\0a", "python3\0\0a", "python3\0\0\0\0"] {
            for more in ["", &long, &many, &small] {
                for exe in ["/usr/bin/python3", "/bin/sh", "/usr/bin/busybox"] {
                    // options in front, or a lot behind it
                    for raw in [raw.replacen('\0', &format!("\0{}\0", more), 1), format!("{}\0{}", raw, more)] {
                        let raw = if more.is_empty() { raw.replace("\0\0", "\0") } else { raw };
                        let l = line(raw.as_bytes(), exe);
                        let argv: Vec<String> = raw.trim_end_matches('\0').split('\0').map(|a| a.to_string()).collect();
                        let (a, b) = (l.ran(exe, Some(b"/srv")), ran(exe, &argv, Some(b"/srv"), ""));
                        // an argument that is no path is cut
                        let b = Ran { path: if b.path.len() > 5000 { a.path.clone() } else { b.path }, ..b };
                        assert_eq!(a, b, "{} {:.60}", exe, raw.replace('\0', " "));
                        assert!(l.weight() < 6000 && l.long.is_some() == (raw.trim_end_matches('\0').len() > KEPT), "{} {}", l.weight(), raw.len());
                        assert_eq!((l.first(), l.text().starts_with(raw.split('\0').next().unwrap().as_bytes())), (argv[0].as_str().into(), true));
                        let all: Vec<Vec<u8>> = begin(raw.as_bytes()).args().collect();
                        assert!(all.len() == argv.len() && all.iter().zip(&argv).all(|(a, b)| a == &b.as_bytes()[..b.len().min(PATH + 1)]));
                    }
                }
            }
        }
    }

    #[test]
    fn long_ones_differ_where_nothing_is_kept() {
        let raw = |n: usize, end: &str| [b"python3\0-u\0".repeat(1), b"-u\0".repeat(n), end.as_bytes().to_vec()].concat();
        let of = |n, end: &str| line(&raw(n, end), "/usr/bin/python3");
        for n in [400, 2000, 60_000, 600_000] {
            let (a, b) = (of(n, "a.py\0"), of(n, "b.py\0"));
            assert_eq!((a.ran("/usr/bin/python3", None).path, b.ran("/usr/bin/python3", None).path), ("/srv/a.py".into(), "/srv/b.py".into()));
            assert_eq!((a == of(n, "a.py\0"), a.args == b.args, a.text().len()), (true, true, KEPT + 3));
            assert!(a != b, "{}", n);
            // the same script with other arguments far behind it, and other code of `-c`
            for more in ["a.py\0", "-c\0"] {
                let far = |end: &str| of(n, &format!("{}{}{}\0", more, "x\0".repeat(200_000), end));
                assert!(far("1") == far("1") && far("1") != far("2"), "{} {}", n, more);
            }
        }
        // a name that the program gave itself, with zeros up to the end of what was there before
        let l = line(&[&b"worker process"[..], &[0; 9000]].concat(), "/usr/bin/x");
        assert_eq!((l.text(), l.long.is_none(), l.argv().len()), (b"worker process".to_vec(), true, 1));
        assert!(line(b"", "/x").is_empty() && line(&[0; 5000], "/x").is_empty());
    }

    #[test]
    fn one_without_an_end() {
        let t = std::time::Instant::now();
        for start in [&b""[..], b"python3\0-u\0", b"python3\0/tmp/x\0"] {
            for exe in ["/usr/bin/python3", "/tmp/tool"] {
                let mut block = start.to_vec();
                block.resize(FIRST, 0);
                let l = Begin { block, rest: Some(File::open("/dev/zero").unwrap()) }.line(exe.as_bytes(), None);
                assert_eq!(l.args, &start[..end(start)]);
            }
        }
        assert!(t.elapsed().as_secs() < 5, "{:?}", t.elapsed());
    }

    #[test]
    fn as_the_kernel_told_it() {
        let l = line(b"sh\0-c\0a  b\0", "/bin/sh");
        assert!(l == Line::told(b"sh\0-c\0a  b\0\0", false) && l.starts_with(b"sh\0-c\0a") && !l.starts_with(b"sh\0-x"));
        assert_eq!((Line::told(b"sh\0/usr/share", true).argv()[1].as_str(), Line::told(b"", true).argv()), ("/usr/share...", vec!["...".to_string()]));
        // an argument that is whole stays one
        assert_eq!(Line::told(b"sh\0/usr/bin/x\0", true).argv(), ["sh", "/usr/bin/x", "..."]);
        assert!(Line::told(b"sh\0/usr/bin/x\0", true).is_cut() && !l.is_cut() && !line(&[b'x'; 5000], "/x").is_cut());
    }
}
