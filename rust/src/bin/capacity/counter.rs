//! Counts events per second in Laurel's log, following its rotation.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use crate::sources::{add_source, Sources};

/// Counts events per second in Laurel's log (and, if asked, per source); follows rotation by rename
/// (audit.log -> audit.log.1).
pub(crate) struct Counter {
    path: String,
    f: Option<File>,
    ino: u64,
    rest: Vec<u8>,
    chunk: Vec<u8>,
    pub(crate) per_sec: BTreeMap<i64, i64>,
    pub(crate) sources: Option<Sources>,
    key_buf: Vec<u8>,
    /// events that the last poll() found
    pub(crate) fresh: usize,
}

impl Counter {
    pub(crate) fn new(path: &str, sources: bool) -> Counter {
        let mut c = Counter { path: path.into(), f: None, ino: 0, rest: Vec::new(), chunk: Vec::new(),
                              per_sec: BTreeMap::new(), sources: if sources { Some(HashMap::new()) } else { None },
                              key_buf: Vec::new(), fresh: 0 };
        c.open(true);
        c
    }

    fn open(&mut self, at_end: bool) {
        if let Ok(mut f) = File::open(&self.path) {
            if at_end {
                let _ = f.seek(SeekFrom::End(0));
            }
            self.ino = f.metadata().map(|m| m.ino()).unwrap_or(0);
            self.f = Some(f);
            self.rest.clear();
        }
    }

    fn count(&mut self, data: &[u8]) {
        let mut start = 0;
        for end in memchr::memchr_iter(b'\n', data) {
            let ln = &data[start..end];
            start = end + 1;
            if let Some(r) = ln.strip_prefix(b"{\"ID\":\"") {
                let n = r.iter().take_while(|b| b.is_ascii_digit()).count();
                if n > 0 && r.get(n) == Some(&b'.') {
                    if let Some(t) = std::str::from_utf8(&r[..n]).ok().and_then(|s| s.parse::<i64>().ok()) {
                        *self.per_sec.entry(t).or_insert(0) += 1;
                        self.fresh += 1;
                        if let Some(m) = self.sources.as_mut() {
                            add_source(m, &mut self.key_buf, ln);
                        }
                    }
                }
            }
        }
    }

    fn drain(&mut self) {
        // one read buffer for the life of the process: allocating it per poll cost page faults every second
        if self.chunk.is_empty() {
            self.chunk = vec![0u8; 1 << 20];
        }
        loop {
            let n = match self.f.as_mut() {
                Some(f) => f.read(&mut self.chunk).unwrap_or(0),
                None => return,
            };
            if n == 0 {
                return;
            }
            let mut data = std::mem::take(&mut self.rest);
            data.extend_from_slice(&self.chunk[..n]);
            let cut = memchr::memrchr(b'\n', &data).map_or(0, |p| p + 1);
            self.count(&data[..cut]);
            data.drain(..cut);
            self.rest = data;
        }
    }

    pub(crate) fn poll(&mut self) {
        self.fresh = 0;
        self.drain();
        let ino = match std::fs::metadata(&self.path) {
            Ok(m) => m.ino(),
            Err(_) => return,
        };
        if ino != self.ino {
            // rotated: the old file is complete (drained above), read the new one from its start
            self.f = None;
            self.open(false);
            self.drain();
        }
    }

    /// Seconds older than 3 s are complete (Laurel writes an event once all its records arrived).
    pub(crate) fn take_complete(&mut self, now: f64) -> Vec<(i64, i64)> {
        let done: Vec<i64> = self.per_sec.keys().copied().filter(|&t| (t as f64) < now - 3.0).collect();
        done.into_iter().map(|t| (t, self.per_sec.remove(&t).unwrap())).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_of_a_log_that_is_rotated() {
        let dir = std::env::temp_dir().join(format!("amod-counter-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.log");
        let line = |t: u64, exe: &str| format!("{{\"ID\":\"{}.123:7\",\"SYSCALL\":{{\"exe\":\"{}\",\"key\":\"k\"}}}}\n", t, exe);
        let add = |text: &str| std::io::Write::write_all(&mut std::fs::OpenOptions::new().create(true).append(true).open(&path).unwrap(), text.as_bytes()).unwrap();
        add(&line(1, "/old"));
        let mut c = Counter::new(path.to_str().unwrap(), true);
        c.poll();
        assert_eq!((c.fresh, c.per_sec.len()), (0, 0));
        // a line that is not whole yet is counted when it is; another text is no event
        let (a, b) = (line(10, "/a"), line(11, "/b"));
        add(&(a.clone() + &a + "\nno event\n" + &b[..20]));
        c.poll();
        assert_eq!((c.fresh, c.per_sec[&10]), (2, 2));
        add(&b[20..]);
        std::fs::rename(&path, dir.join("audit.log.1")).unwrap();
        add(&line(11, "/a"));
        c.poll();
        assert_eq!((c.fresh, c.per_sec[&11]), (2, 2));
        c.poll();
        assert_eq!(c.fresh, 0);
        assert_eq!((c.take_complete(13.5), c.take_complete(14.5)), (vec![(10, 2)], vec![(11, 2)]));
        let m = c.sources.unwrap();
        assert_eq!((m[&b"/a\0k"[..]], m[&b"/b\0k"[..]], m.len()), (3, 1, 2));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
