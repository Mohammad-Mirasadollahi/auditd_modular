//! Follows Laurel's log across its renaming rotation.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt};

/// Reads complete lines from a file that is rotated by rename (file -> file.1 -> file.2 ...). After a file is
/// finished, the next one is the generation just newer than it; if the file is no longer among the generations,
/// Laurel deleted it (and maybe newer ones) before they were read: on_lost is called and reading goes on with
/// the oldest file left.
pub(crate) struct Follower {
    path: String,
    f: File,
    ino: u64,
    pos: u64,
    buf: Vec<u8>,
    chunk: Vec<u8>,
    pub(crate) lost: Vec<&'static str>,
    /// the saved offset was inside a line (the file is not the one the offset was saved for): skip to the next line
    partial: bool,
}

impl Follower {
    fn gen(&self, n: usize) -> String {
        if n == 0 { self.path.clone() } else { format!("{}.{}", self.path, n) }
    }

    fn ino_of(p: &str) -> Option<u64> {
        std::fs::metadata(p).ok().map(|m| m.ino())
    }

    fn index(&self, ino: u64) -> Option<usize> {
        for n in 0..1000 {
            match Self::ino_of(&self.gen(n)) {
                None if n > 0 => return None,
                Some(i) if i == ino => return Some(n),
                _ => {}
            }
        }
        None
    }

    fn oldest(&self) -> usize {
        let mut n = 0;
        while Self::ino_of(&self.gen(n + 1)).is_some() {
            n += 1;
        }
        n
    }

    fn open_at(&mut self, p: &str, offset: u64) -> std::io::Result<()> {
        let mut f = File::open(p)?;
        let m = f.metadata()?;
        self.pos = if offset <= m.len() { offset } else { 0 };
        // our offsets are always at the start of a line: a byte before it that is not a newline means another file
        // (the inode was reused): the rest of that line is skipped, not written as a line of its own
        self.partial = false;
        if self.pos > 0 {
            let mut b = [0u8; 1];
            if f.read_at(&mut b, self.pos - 1).map_or(true, |n| n == 1 && b[0] != b'\n') {
                self.partial = true;
            }
        }
        f.seek(SeekFrom::Start(self.pos))?;
        self.ino = m.ino();
        self.f = f;
        self.buf.clear();
        Ok(())
    }

    /// `ino`, `offset`: where the last run was. `rebooted`: the host was started again since then: a log in RAM is another one, whatever its inode.
    pub(crate) fn new(path: &str, ino: Option<u64>, offset: u64, rebooted: bool) -> std::io::Result<Follower> {
        let f = File::open(path)?;
        let ino0 = f.metadata()?.ino();
        let mut fw = Follower { path: path.into(), f, ino: ino0, pos: 0, buf: Vec::new(), chunk: Vec::new(), lost: Vec::new(),
                                partial: false };
        if let Some(ino) = ino {
            match fw.index(ino).filter(|_| !(rebooted && fw.in_ram())) {
                Some(n) => fw.open_at(&fw.gen(n), offset)?, // rotated while stopped: finish the older files first
                None => {
                    eprintln!("enrich: saved input file is gone; starting at the oldest file of {}", path);
                    let o = fw.gen(fw.oldest());
                    fw.open_at(&o, 0)?;
                    fw.lost.push("restart");
                }
            }
        }
        Ok(fw)
    }

    pub(crate) fn position(&self) -> (u64, u64) {
        (self.ino, self.pos)
    }

    /// Is the log in RAM? https://man7.org/linux/man-pages/man2/statfs.2.html
    pub(crate) fn in_ram(&self) -> bool {
        let mut s: libc::statfs = unsafe { std::mem::zeroed() };
        unsafe { libc::fstatfs(self.f.as_raw_fd(), &mut s) == 0 && s.f_type as i64 == libc::TMPFS_MAGIC as i64 }
    }

    /// Opens the file after the current one; false when the current one is still the newest.
    fn next(&mut self) -> bool {
        for _ in 0..10 {
            let n = self.index(self.ino);
            match n {
                Some(0) => return false,
                None => {
                    // rotated out while (or before) it was read to the end: newer files may be gone too
                    self.lost.push("behind");
                    let o = self.gen(self.oldest());
                    if self.open_at(&o, 0).is_ok() {
                        return true;
                    }
                }
                Some(n) => {
                    let f = match File::open(self.gen(n - 1)) {
                        Ok(f) => f,
                        Err(_) => continue,
                    };
                    if self.index(self.ino) == Some(n) {
                        // no rotation in between: f is the successor
                        self.ino = f.metadata().map(|m| m.ino()).unwrap_or(0);
                        self.f = f;
                        self.pos = 0;
                        self.buf.clear();
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Calls `each` for the complete lines available now, until it returns false.
    pub(crate) fn lines(&mut self, mut each: impl FnMut(&[u8]) -> bool) {
        self.lines_and_next(|ln, _| each(ln))
    }

    /// The same; `each` also gets what was read after the line (the last line of it may be cut).
    pub(crate) fn lines_and_next(&mut self, mut each: impl FnMut(&[u8], &[u8]) -> bool) {
        if self.chunk.is_empty() {
            self.chunk = vec![0u8; 1 << 20];
        }
        loop {
            // lines left from a call that ended early come first: they would wait for the next write, or for a rotation, which
            // takes what is in the buffer for one line
            let left = memchr::memchr(b'\n', &self.buf).is_some();
            let n = if left { 0 } else { self.f.read(&mut self.chunk).unwrap_or(0) };
            if left || n > 0 {
                let mut buf = std::mem::take(&mut self.buf);
                buf.extend_from_slice(&self.chunk[..n]);
                let mut start = 0;
                let mut stopped = false;
                while let Some(p) = memchr::memchr(b'\n', &buf[start..]) {
                    let ln = &buf[start..start + p];
                    self.pos += (p + 1) as u64;
                    start += p + 1;
                    if self.partial {
                        self.partial = false;
                        self.lost.push("partial");
                        continue;
                    }
                    if !each(ln, &buf[start..]) {
                        stopped = true;
                        break;
                    }
                }
                buf.drain(..start);
                self.buf = buf;
                if stopped {
                    return;
                }
                continue;
            }
            match Self::ino_of(&self.path) {
                Some(i) if i == self.ino => return,
                None => return,
                _ => {}
            }
            // Laurel renamed the file and started a new one; the old one is complete (drained above)
            if !self.buf.is_empty() {
                let ln = std::mem::take(&mut self.buf);
                if !each(&ln, &[]) {
                    return;
                }
            }
            if !self.next() {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follower_skips_rest_of_line_at_wrong_offset() {
        let dir = std::env::temp_dir().join(format!("acc-enrich-fol-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("audit.log");
        std::fs::write(&p, "{\"ID\":\"1\"}\n{\"ID\":\"2\"}\n{\"ID\":\"3\"}\n").unwrap();
        let ps = p.to_str().unwrap();
        let ino = std::fs::metadata(&p).unwrap().ino();
        let read = |offset: u64| {
            let mut f = Follower::new(ps, Some(ino), offset, false).unwrap();
            let mut got = Vec::new();
            f.lines(|ln| {
                got.push(String::from_utf8_lossy(ln).into_owned());
                true
            });
            (got, f.lost.clone())
        };
        // at a line start: every line from there, nothing lost
        assert_eq!(read(11), (vec!["{\"ID\":\"2\"}".to_string(), "{\"ID\":\"3\"}".to_string()], vec![]));
        assert_eq!(read(0).0.len(), 3);
        // inside line 2: its rest is skipped and reported
        assert_eq!(read(14), (vec!["{\"ID\":\"3\"}".to_string()], vec!["partial"]));
        // past the end: from the start (the file is shorter than the saved offset)
        assert_eq!(read(1000).0.len(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_log_in_ram_is_told_from_one_on_a_disk() {
        let p = format!("/dev/shm/acc-enrich-ram-{}", std::process::id());
        std::fs::write(&p, "").unwrap();
        let ram = Follower::new(&p, None, 0, false).unwrap().in_ram();
        // after a start of the host only the inode is the same
        std::fs::write(&p, "1\n2\n").unwrap();
        let ino = std::fs::metadata(&p).unwrap().ino();
        let at = [false, true].map(|again| Follower::new(&p, Some(ino), 2, again).map(|f| (f.pos, f.lost)).unwrap());
        let _ = std::fs::remove_file(&p);
        assert_eq!(at, [(2, vec![]), (0, vec!["restart"])]);
        assert!(ram && !Follower::new("/proc/self/stat", None, 0, false).unwrap().in_ram());
        // on a disk the file is the same one
        let (exe, ino) = (std::env::current_exe().unwrap(), std::fs::metadata(std::env::current_exe().unwrap()).unwrap().ino());
        let f = Follower::new(exe.to_str().unwrap(), Some(ino), 1, true).unwrap();
        assert_eq!((f.in_ram(), f.pos, f.lost.len()), (false, 1, 0));
    }

    /// A call that ends early (a stop or a reload) leaves lines in the buffer: the next one goes on with them, also when nothing
    /// new was written or the file was rotated meanwhile.
    #[test]
    fn lines_left_in_the_buffer_come_next() {
        let dir = std::env::temp_dir().join(format!("acc-enrich-left-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("audit.log");
        std::fs::write(&p, "1\n2\n3\n4\n5").unwrap();
        let mut f = Follower::new(p.to_str().unwrap(), None, 0, false).unwrap();
        let some = |f: &mut Follower, n: usize| {
            let mut got = Vec::new();
            f.lines(|ln| {
                got.push(String::from_utf8_lossy(ln).into_owned());
                got.len() < n
            });
            (got.join(","), f.position().1)
        };
        assert_eq!(some(&mut f, 1), ("1".into(), 2));
        assert_eq!(some(&mut f, 1), ("2".into(), 4));
        std::fs::rename(&p, dir.join("audit.log.1")).unwrap();
        std::fs::write(&p, "6\n").unwrap();
        assert_eq!(some(&mut f, 9), ("3,4,5,6".into(), 2));
        assert!(some(&mut f, 9).0.is_empty() && f.lost.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
