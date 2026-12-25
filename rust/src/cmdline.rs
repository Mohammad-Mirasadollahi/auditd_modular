//! The command line of a process, of which only the beginning is kept. Any user can start a program with a line of some megabytes: a watcher that
//! remembers a few of them as they are has no memory left. What the line makes the program run is looked for in all of it before that, or in its first
//! 68 kB when there are too many long ones: a script behind a thousand options is still one.
//! Sources: execve(2) https://man7.org/linux/man-pages/man2/execve.2.html (how long the arguments can be), proc_pid_cmdline(5)
//! https://man7.org/linux/man-pages/man5/proc_pid_cmdline.5.html (a program can write there what it likes).

use std::borrow::Cow;
use std::collections::hash_map::DefaultHasher;
use std::fs::File;
use std::hash::{Hash, Hasher};
use std::io::Read;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use crate::process::{small, starts_now};
use crate::program::{program_in, runs, Program, Ran, Runs, NOT_KNOWN, WORD};
use crate::told::hasher;

/// So many bytes are kept: as many as a record shows (process::text)
const KEPT: usize = 1024;
/// So much is read, to find a script and to tell one long line from another. No program is started with more: 6 MB (execve(2)). But a process can say
/// that its arguments are somewhere else, for example in a terabyte that it never touched (prctl(2) PR_SET_MM_MAP), and reading that takes an hour
const MOST: usize = 8 << 20;
/// So much is read in a second, of all lines together. A process that says so of 8 MB costs 13 ms when one looks at it, and so does each of its forks:
/// 75 of them a second kept collectwatch busy all the time (lab). After that only the first 68 kB of a line are read, and one that goes on counts as cut
const SECOND: usize = 16 << 20;
const FIRST: usize = 4096;
const BLOCK: usize = 64 << 10;

#[derive(Clone, Debug, Default, PartialEq, Hash)]
pub struct Line {
    /// the arguments, with a NUL between them
    args: Vec<u8>,
    long: Option<Arc<Long>>,
    /// it goes on, and nobody knows how: "..." is there. The bytes before that are known, zeros too
    cut: bool,
}

/// What is known of a line that is longer.
#[derive(Debug)]
struct Long {
    /// no other line has this number
    hash: u64,
    /// what it makes the program run; no path when that is the program itself
    runs: Runs,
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
    /// so many bytes more were read: may there be more?
    spend: fn(usize) -> bool,
}

fn spend(n: usize) -> bool {
    static SPENT: Mutex<Option<(Instant, usize)>> = Mutex::new(None);
    spend_at(&mut SPENT.lock().unwrap(), Instant::now(), n)
}

/// `spent`: when this second began and what it had. Whether that was less than SECOND before these `n` bytes.
fn spend_at(spent: &mut Option<(Instant, usize)>, now: Instant, n: usize) -> bool {
    let (since, sum) = spent.filter(|s| now.duration_since(s.0).as_secs() < 1).unwrap_or((now, 0));
    *spent = Some((since, sum + n));
    sum < SECOND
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
        Some(Begin { block: buf[..n].to_vec(), rest: (n == FIRST).then_some(f), spend })
    }

    /// The arguments one by one, the name that the program was called by first. One of more than WORD bytes is cut there.
    pub fn args(self) -> impl Iterator<Item = Vec<u8>> {
        Args::new(self)
    }

    /// What the interpreter `name` runs: program::program_in() of the arguments.
    pub fn program(self, name: &str) -> Program<Vec<u8>> {
        let mut a = Args::new(self);
        a.next();
        program_in(name, a.and_more())
    }

    /// `exe` and `cwd`: the program file of the process and its directory.
    pub fn line(self, exe: &[u8], cwd: Option<&[u8]>) -> Line {
        if self.rest.is_none() && end(&self.block) <= KEPT {
            return Line { args: self.block[..end(&self.block)].to_vec(), ..Line::default() };
        }
        let mut args = Vec::with_capacity(KEPT + 3);
        args.extend_from_slice(&self.block[..KEPT]);
        let mut a = Args::new(self);
        let exe = String::from_utf8_lossy(exe);
        let mut runs = runs(&exe, a.and_more(), cwd);
        if runs.path == exe {
            runs.path = String::new();
        }
        while a.more() {}
        if a.end <= KEPT && !a.stop {
            // zeros behind a name that the program gave itself
            args.truncate(a.end);
            return Line { args, ..Line::default() };
        }
        if a.stop {
            // all these bytes are known, the zeros as well
            args.extend(NOT_KNOWN);
        }
        Line { args, long: Some(Arc::new(Long { hash: a.hash.finish(), runs })), cut: a.stop }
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
    spend: fn(usize) -> bool,
    /// there is more, but not in this second
    stop: bool,
}

impl Args {
    fn new(b: Begin) -> Args {
        let mut a = Args { rest: b.rest, block: b.block, at: 0, empty: 0, read: 0, end: 0, hash: hasher(), spend: b.spend, stop: false };
        a.heard();
        a
    }

    /// Behind the arguments NOT_KNOWN without an end, when there are others that were not read.
    fn and_more(&mut self) -> impl Iterator<Item = Vec<u8>> + '_ {
        std::iter::from_fn(|| self.next().or_else(|| self.stop.then(|| NOT_KNOWN.to_vec())))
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
        let n = self.rest.as_mut().filter(|_| self.read < MOST && !self.stop).and_then(|f| f.take(BLOCK as u64).read_to_end(&mut self.block).ok()).unwrap_or(0);
        if n == 0 {
            self.rest = None;
            self.block.clear();
            return false;
        }
        self.heard();
        self.stop = !(self.spend)(n) && n == BLOCK;
        true
    }
}

impl Iterator for Args {
    type Item = Vec<u8>;

    /// An argument of more than WORD bytes is cut there. Empty ones at the end of the line are none.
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
            out.extend_from_slice(&part[..part.len().min(WORD + 1 - out.len())]);
            self.at += part.len() + 1;
            if n.is_none() && self.more() {
                continue;
            }
            if n.is_none() && self.stop && out.len() <= WORD {
                out.extend(NOT_KNOWN); // the beginning of a name is no other file's name
            }
            return Some(out);
        }
    }
}

impl Line {
    /// The kernel told the first bytes of it, few enough to be kept (starts.rs). `cut`: it goes on. That has "..." there, behind an argument that is not
    /// whole, so that it is no other file's name.
    pub fn told(raw: &[u8], cut: bool) -> Line {
        let known = &raw[..end(raw).min(KEPT)];
        let mut args = Vec::with_capacity(known.len() + if cut { 4 } else { 0 });
        args.extend_from_slice(known);
        if cut {
            args.extend(raw.last().filter(|b| **b == 0));
            args.extend(NOT_KNOWN);
        }
        Line { args, long: None, cut }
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
        self.cut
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
        if self.long.is_some() && !self.cut {
            t.extend(b"...");
        }
        t
    }

    /// `ps` would show the same, as far as both are known.
    pub fn looks_like(&self, o: &Line) -> bool {
        if !self.cut && !o.cut {
            return self.long == o.long && self.text() == o.text();
        }
        // the bytes that both have; behind the end of a whole line are zeros
        let known = |l: &Line| if l.cut { l.args.len() - 3 } else { KEPT };
        let at = |l: &Line, i: usize| l.args.get(i).map_or(b' ', |b| if *b == 0 { b' ' } else { *b });
        (0..known(self).min(known(o))).all(|i| at(self, i) == at(o, i))
    }

    /// program::ran() of the line, as far as it was read.
    pub fn ran(&self, exe: &str, cwd: Option<&[u8]>) -> Ran {
        let mut runs = match &self.long {
            Some(l) => l.runs.clone(),
            // (an option can have the "..." behind the known ones as its value)
            None => runs(exe, self.args().chain(std::iter::from_fn(|| self.cut.then_some(NOT_KNOWN))), cwd),
        };
        if runs.path.is_empty() {
            runs.path = exe.to_string();
        }
        let mut cmd = String::from_utf8_lossy(&self.text()).into_owned();
        if cmd.len() > 512 {
            let cut = (0..=512).rev().find(|i| cmd.is_char_boundary(*i)).unwrap_or(0);
            cmd.truncate(cut);
        }
        runs.into_ran(exe, cmd, "")
    }

    /// The bytes that it takes in the memory, about.
    pub fn weight(&self) -> usize {
        self.args.capacity() + self.long.as_ref().map_or(0, |l| std::mem::size_of::<Long>() + l.runs.path.capacity() + l.runs.class.capacity() + l.runs.beside.iter().map(|b| b.capacity()).sum::<usize>())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::ran;

    /// As /proc gives it: one read, then the rest.
    fn begin(raw: &[u8]) -> Begin {
        begin_with(raw, |_| true)
    }

    fn begin_with(raw: &[u8], spend: fn(usize) -> bool) -> Begin {
        let path = std::env::temp_dir().join(format!("amod-line-{}-{:?}", std::process::id(), std::thread::current().id()));
        std::fs::write(&path, raw).unwrap();
        let mut f = File::open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let mut buf = [0u8; FIRST];
        let n = f.read(&mut buf).unwrap();
        Begin { block: buf[..n].to_vec(), rest: (n == FIRST).then_some(f), spend }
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
                        assert!(all.len() == argv.len() && all.iter().zip(&argv).all(|(a, b)| a == &b.as_bytes()[..b.len().min(WORD + 1)]));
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
                let l = Begin { block, rest: Some(File::open("/dev/zero").unwrap()), spend: |_| true }.line(exe.as_bytes(), None);
                assert_eq!(l.args, &start[..end(start)]);
            }
        }
        assert!(t.elapsed().as_secs() < 5, "{:?}", t.elapsed());
    }

    /// Behind what is read in one second: the first block of each line, and what is not known of it is not taken for a change.
    #[test]
    fn too_much_for_one_second() {
        let late = |raw: &[u8]| begin_with(raw, |_| false).line(b"/usr/bin/python3", Some(b"/srv"));
        let raw = |n: usize, end: &str| [&b"python3\0-u\0a.py\0"[..], &b"x\0".repeat(n), end.as_bytes()].concat();
        // up to there it is known as always
        for n in [0, 500, 3000, 34_000] {
            assert!(late(&raw(n, "1\0")) == line(&raw(n, "1\0"), "/usr/bin/python3") && !late(&raw(n, "1\0")).is_cut(), "{}", n);
        }
        let (a, b) = (late(&raw(100_000, "1\0")), line(&raw(100_000, "1\0"), "/usr/bin/python3"));
        assert!(a.is_cut() && !b.is_cut() && a != b && a.weight() < 2000 && a.text().ends_with(b" x ..."));
        assert_eq!(a.ran("/usr/bin/python3", Some(b"/srv")).path, "/srv/a.py");
        // the same process, seen before and after
        assert!(a.looks_like(&b) && b.looks_like(&a) && a.looks_like(&a) && b.looks_like(&b));
        for other in [&b"python3\0-u\0b.py"[..], b"python3\0-u", b"python3\0-u\0a.py\0x\0x", b"", b"..."] {
            let o = line(other, "/usr/bin/python3");
            assert!([&a, &b].iter().all(|l| !l.looks_like(&o) && !o.looks_like(l)), "{}", String::from_utf8_lossy(other));
        }
        assert!(!b.looks_like(&line(&raw(100_000, "2\0"), "/usr/bin/python3")));
        // a program can write "..." itself
        assert!(!line(b"x\0...", "/x").is_cut() && !line(b"...", "/x").looks_like(&line(b"[kworker/0:1]", "/x")));
        // one that does not end, of which no more than the first block is asked for
        let mut args = begin_with(&vec![b'y'; 1 << 20], |_| false).args();
        assert_eq!((args.next().map(|a| a.len()), args.map(|a| a == b"...").collect::<Vec<_>>()), (Some(FIRST + BLOCK + 3), vec![]));
        let mut args = begin(&[&vec![b'y'; WORD + 9][..], b"\0z"].concat()).args();
        assert_eq!((args.next().map(|a| a.len()), args.next(), args.next()), (Some(WORD + 1), Some(b"z".to_vec()), None));
        // the script, when it is in what was read; else no other argument is taken for it
        let of = |front: &[u8], more: &[u8]| {
            let raw = [front, more, &[b'x'; 100_000]].concat();
            let l = begin_with(&raw, |_| false).line(b"/bin/bash", Some(b"/srv"));
            assert!(l.is_cut() && l.weight() < 2000);
            l.ran("/bin/bash", Some(b"/srv")).path
        };
        assert_eq!([0, 500, 20_000, 30_000].map(|n| of(&[&b"bash\0"[..], &b"-e\0".repeat(n)].concat(), b"a.sh\0")), ["/srv/a.sh", "/srv/a.sh", "/srv/a.sh", "..."]);
        let full = [&b"bash\0"[..], &b"-e\0".repeat((FIRST + BLOCK - 8) / 3)].concat();
        assert_eq!((full.len() + 3, [&b"-o\0"[..], b"-e\0", b"/usr/bin/zgrep\0", b"ab\0"].map(|a| of(&full, a)), of(b"bash\0--rcfile\0", b"")),
                   (FIRST + BLOCK, ["...", "...", "/us...", "/srv/ab"].map(String::from), "...".to_string()));
        assert_eq!([&b"bash\0--rcfile\0/etc/ba"[..], b"bash\0-o\0", b"bash\0-e\0a.sh\0", b"bash\0-c\0i"].map(|b| Line::told(b, true).ran("/bin/bash", Some(b"/srv")).path),
                   ["...", "...", "/srv/a.sh", "/bin/bash"]);
        // a name, many empty arguments and a text far behind: the same line before and after, and another when the program wrote over it
        let (odd, name) = ([&b"idle\0"[..], &[0; 70_000], b"y"].concat(), [&b"idle -D"[..], &[0; 70_000]].concat());
        let (a, b) = (late(&odd), line(&odd, "/usr/bin/python3"));
        assert!(a.is_cut() && !b.is_cut() && a.looks_like(&b) && b.looks_like(&a) && a.looks_like(&a));
        for n in [late(&name), line(&name, "/usr/bin/python3"), line(b"idle -D", "/usr/bin/python3")] {
            assert!(!a.looks_like(&n) && !n.looks_like(&a) && !b.looks_like(&n));
        }
        // a short name over a large area
        let (a, b) = (late(&[&b"idle\0"[..], &[0; 70_000]].concat()), line(b"idle", "/usr/bin/python3"));
        assert!(a.looks_like(&b) && b.looks_like(&a));
        // three seconds with a reading of 1 MB every 10 ms
        let (mut spent, start) = (None, Instant::now());
        let whole: Vec<u64> = (0..300).filter(|i| spend_at(&mut spent, start + std::time::Duration::from_millis(i * 10), 1 << 20)).collect();
        assert_eq!(whole, (0..3).flat_map(|s| s * 100..s * 100 + 16).collect::<Vec<u64>>());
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
