//! What a restart needs: the read position (state.json) and the recent command lines (state.json.argv).
//!
//! state.json.argv begins with an array, [["1.2:3",["sh","-c","ls"],"exec"],...]: the last full save, in the form of every
//! version. The command lines that came later follow it, one row on a line: writing them costs a few hundred bytes each, the
//! whole file 10 MB. At a stop the whole file is written, so it is the array only, and an older version can read it. That one
//! ignores a file with rows behind the array, which only a crash leaves.

use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, ErrorKind, Result, Write};
use serde_json::Value;
use crate::argv_cache::ArgvCache;
use crate::output::{write_json, write_with};

pub(crate) struct State {
    path: String,
    argv: String,
    /// rows of a full save (--state-entries), and the most that may follow it
    limit: usize,
    /// rows and bytes behind the array of the saved file; None: no file that rows can be added to
    after: Option<(usize, u64)>,
}

impl State {
    /// Reads what the last run left: the command lines go into `cache`. Returns where to read on: the inode of the file (None: first
    /// start) and the offset in it.
    pub(crate) fn load(path: &str, limit: usize, cache: &mut ArgvCache) -> (State, Option<u64>, u64) {
        let mut st = State { path: path.into(), argv: format!("{}.argv", path), limit, after: None };
        if std::path::Path::new(&st.argv).exists() {
            st.after = File::open(&st.argv).ok().and_then(|f| cache.read_from(&mut BufReader::with_capacity(1 << 16, f)));
            if st.after.is_none() {
                eprintln!("enrich: ignoring unreadable state {}", st.argv);
            }
        }
        let (mut ino, mut offset) = (None, 0);
        match std::fs::read_to_string(path).map(|s| serde_json::from_str::<Value>(&s)) {
            Ok(Ok(v)) if v.get("ino").is_some() && v.get("offset").is_some() => {
                ino = v["ino"].as_u64();
                offset = v["offset"].as_u64().unwrap_or(0);
                if let Some(rows) = v.get("argv") {
                    cache.load(rows); // written before the command lines had their own file: moved to it at the first save
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            // A state file that exists but cannot be used is not a first run: the position is lost, so reading starts at
            // the oldest file of the input (events may repeat, none is skipped) and input_lost reason=restart is written.
            // inode 0 never exists: Follower::new takes it as "the saved file is gone".
            bad => {
                eprintln!("enrich: unreadable state {}{}", path, bad.err().map_or(String::new(), |e| format!(": {}", e)));
                ino = Some(0);
            }
        }
        (st, ino, offset)
    }

    /// Saves the new command lines, then the position `at`: a restart reads on behind it, so it must never be ahead of the
    /// command lines in the file. `stop`: the last save of this run.
    pub(crate) fn save(&mut self, cache: &mut ArgvCache, at: (u64, u64), stop: bool) {
        if let Err(e) = self.save_argv(cache, stop) {
            eprintln!("enrich: cannot save {}: {}", self.argv, e);
            return;
        }
        if let Err(e) = write_json(&self.path, &serde_json::json!({"ino": at.0, "offset": at.1})) {
            eprintln!("enrich: cannot save {}: {}", self.path, e);
        }
    }

    fn save_argv(&mut self, cache: &mut ArgvCache, stop: bool) -> Result<()> {
        let (rows, bytes) = self.after.unwrap_or_default();
        if cache.changes == 0 && !(stop && rows > 0) {
            return Ok(());
        }
        let add = !stop && self.after.is_some() && rows + (cache.changes as usize) < self.limit && bytes < cache.max_bytes as u64;
        if add && self.append(cache).is_ok() {
            return Ok(());
        }
        match write_with(&self.argv, |w| cache.dump_to(self.limit, w)) {
            Ok(()) => {
                cache.dumped(self.limit);
                self.after = Some((0, 0));
                Ok(())
            }
            // no room for a second file, perhaps: the new rows alone need little
            Err(e) if !add && self.after.is_some() => {
                eprintln!("enrich: cannot save {} as a new file: {}", self.argv, e);
                self.append(cache)
            }
            Err(e) => Err(e),
        }
    }

    /// Adds the new rows to the file. It is not created here: a file that is gone is written as a whole.
    fn append(&mut self, cache: &mut ArgvCache) -> Result<()> {
        let mut w = BufWriter::with_capacity(1 << 16, OpenOptions::new().append(true).open(&self.argv)?);
        let new = cache.unsaved();
        let n = cache.append_to(&new, &mut w)?;
        w.flush()?;
        w.get_ref().sync_data()?;
        cache.appended(&new);
        let (rows, bytes) = self.after.unwrap_or_default();
        self.after = Some((rows + new.len(), bytes + n));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A directory of its own for one test, and the state file in it.
    struct Dir(String);

    impl Dir {
        fn new(name: &str) -> Dir {
            let d = Dir(format!("{}/amod-state-{}-{}", std::env::temp_dir().display(), name, std::process::id()));
            let _ = std::fs::remove_dir_all(&d.0);
            std::fs::create_dir_all(&d.0).unwrap();
            d
        }
        fn state(&self) -> String {
            format!("{}/state.json", self.0)
        }
        fn argv(&self) -> String {
            self.state() + ".argv"
        }
        fn text(&self) -> String {
            std::fs::read_to_string(self.argv()).unwrap()
        }
        /// A start on these files: state, position and cache.
        fn start(&self, limit: usize) -> (State, Option<(u64, u64)>, ArgvCache) {
            let mut c = ArgvCache::new(limit, 1 << 20);
            let (st, ino, offset) = State::load(&self.state(), limit, &mut c);
            (st, ino.map(|i| (i, offset)), c)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn put(c: &mut ArgvCache, k: &str) {
        c.put(k, vec![k.to_string(), "\"],\"ARGV_STR\":\n\\".into()], "exec");
    }

    /// All entries of a cache, in the order of their last use.
    fn all(c: &ArgvCache) -> String {
        let mut b = Vec::new();
        c.dump_to(usize::MAX, &mut b).unwrap();
        String::from_utf8(b).unwrap()
    }

    #[test]
    fn new_command_lines_are_added_to_the_file() {
        let d = Dir::new("add");
        let (mut st, at, mut c) = d.start(100);
        assert_eq!(at, None);
        put(&mut c, "1");
        st.save(&mut c, (7, 10), false);
        assert_eq!(d.text(), all(&c));
        let first = d.text();
        put(&mut c, "2");
        c.put("3", vec![], "proc");
        c.fragment("2");
        st.save(&mut c, (7, 20), false);
        assert_eq!(d.text(), first.clone() + "\n[\"2\",[\"2\",\"\\\"],\\\"ARGV_STR\\\":\\n\\\\\"],\"exec\"]\n[\"3\",[],\"proc\"]");
        // nothing new, and an entry used again: nothing is written
        let len = d.text().len();
        c.contains("1");
        st.save(&mut c, (7, 30), false);
        assert_eq!(d.text().len(), len);
        // after a crash: everything is known, and later rows go on behind these
        let (mut st, at, mut c) = d.start(100);
        assert_eq!(at, Some((7, 30)));
        assert!(["1", "2", "3"].iter().all(|k| c.contains(k)));
        put(&mut c, "4");
        st.save(&mut c, (7, 40), false);
        assert!(d.text().starts_with(&first) && d.text().lines().count() == 4);
        assert_eq!(all(&d.start(100).2), all(&c));
        // a stop: the array alone, in the order of use, as every version reads it
        st.save(&mut c, (7, 50), true);
        assert_eq!(d.text(), all(&c));
        assert_eq!(serde_json::from_str::<Value>(&d.text()).unwrap().as_array().unwrap().len(), 4);
        assert_eq!(d.start(100).1, Some((7, 50)));
    }

    #[test]
    fn a_file_cut_by_a_crash_loses_one_row_only() {
        let d = Dir::new("cut");
        let (mut st, _, mut c) = d.start(100);
        put(&mut c, "a0");
        st.save(&mut c, (1, 1), false);
        let array = d.text().len();
        ["b1", "c2", "d3"].iter().for_each(|k| put(&mut c, k));
        st.save(&mut c, (1, 2), false);
        let whole = d.text();
        let ends: Vec<usize> = whole.match_indices('\n').map(|m| m.0).skip(1).chain([whole.len()]).collect();
        for n in 0..=whole.len() {
            std::fs::write(d.argv(), &whole[..n]).unwrap();
            let (mut st, _, mut c) = d.start(100);
            assert_eq!(c.d.contains_key("a0"), n >= array);
            for (k, end) in ["b1", "c2", "d3"].iter().zip(&ends) {
                assert_eq!(c.d.contains_key(*k), n >= *end, "{} of a file cut after {} bytes", k, n);
            }
            // the next rows are read whatever is in front of them
            put(&mut c, "e4");
            st.save(&mut c, (1, 3), false);
            put(&mut c, "f5");
            st.save(&mut c, (1, 4), false);
            assert_eq!(all(&d.start(100).2), all(&c), "a file cut after {} bytes", n);
        }
        // bytes that are no text in the middle: that row alone
        let mut b = whole.into_bytes();
        b[ends[0] + 5] = 0xff;
        std::fs::write(d.argv(), &b).unwrap();
        let c = d.start(100).2;
        assert_eq!(["a0", "b1", "c2", "d3"].map(|k| c.d.contains_key(k)), [true, true, false, true]);
    }

    #[test]
    fn the_file_is_written_anew_when_the_rows_behind_the_array_are_many() {
        let d = Dir::new("many");
        let (mut st, _, mut c) = d.start(5);
        let (mut most, mut whole) = (0, 0);
        for i in 0..40 {
            put(&mut c, &format!("k{}", i));
            st.save(&mut c, (1, i), false);
            let rows = d.text().lines().count() - 1;
            most = most.max(rows);
            whole += (rows == 0) as u32;
            assert_eq!(all(&d.start(5).2), all(&c));
        }
        assert_eq!((most, whole), (4, 8));
        // many bytes: the same
        let long = |i: u64| vec![format!("{}{}", i, "x".repeat(1000))];
        let mut c = ArgvCache::new(100, 5000);
        let mut st = State::load(&d.state(), 100, &mut c).0;
        for i in 0..40 {
            c.put(&format!("l{}", i), long(i), "exec");
            st.save(&mut c, (1, i), false);
            assert!(d.text().len() < 12_000, "{}", d.text().len());
        }
        assert!(d.start(100).2.contains("l39"));
    }

    #[test]
    fn a_command_line_in_use_is_known_after_a_crash() {
        let d = Dir::new("use");
        let (mut st, _, mut c) = d.start(10);
        put(&mut c, "daemon");
        for i in 0..200 {
            put(&mut c, &format!("k{}", i));
            if i % 4 == 0 {
                assert!(c.contains("daemon"));
            }
            st.save(&mut c, (1, i), false);
            assert!(d.start(10).2.contains("daemon"), "after {} more", i + 1);
        }
    }

    #[test]
    fn the_position_waits_for_the_command_lines() {
        let d = Dir::new("fail");
        let new = d.argv() + ".new";
        std::fs::create_dir(&new).unwrap(); // no new file can be made
        let (mut st, _, mut c) = d.start(100);
        put(&mut c, "1");
        st.save(&mut c, (1, 10), false);
        assert!(!std::path::Path::new(&d.state()).exists());
        std::fs::remove_dir(&new).unwrap();
        st.save(&mut c, (1, 20), false);
        assert_eq!((d.start(100).1, d.text()), (Some((1, 20)), all(&c)));
        // a full save that fails at a stop: the new rows are added instead
        std::fs::create_dir(&new).unwrap();
        put(&mut c, "2");
        st.save(&mut c, (1, 30), true);
        assert_eq!((d.start(100).1, d.text().lines().count()), (Some((1, 30)), 2));
        // a file that no row can be added to, and none can take its place
        std::fs::remove_file(d.argv()).unwrap();
        std::fs::create_dir(d.argv()).unwrap();
        put(&mut c, "3");
        st.save(&mut c, (1, 40), false);
        std::fs::remove_dir(&new).unwrap();
        st.save(&mut c, (1, 50), false);
        std::fs::remove_dir(d.argv()).unwrap();
        assert_eq!(d.start(100).1, Some((1, 30)));
        // a file that is gone is written anew, with every row
        st.save(&mut c, (1, 60), false);
        assert_eq!((d.start(100).1, d.text()), (Some((1, 60)), all(&c)));
    }

    #[test]
    fn older_and_damaged_files() {
        let d = Dir::new("old");
        // the command lines inside the position's file (the first versions): moved to a file of their own
        std::fs::write(d.state(), r#"{"ino": 5, "offset": 6, "argv": [["1", ["a", "b"], "exec"]]}"#).unwrap();
        let (mut st, at, mut c) = d.start(100);
        assert_eq!((at, all(&c).as_str()), (Some((5, 6)), r#"[["1",["a","b"],"exec"]]"#));
        st.save(&mut c, (5, 7), false);
        assert_eq!((d.start(100).1, d.text()), (Some((5, 7)), all(&c)));
        assert!(!std::fs::read_to_string(d.state()).unwrap().contains("argv"));
        // the same next to a file of their own: added to it
        std::fs::write(d.state(), r#"{"ino": 5, "offset": 8, "argv": [["2", ["c"], "exec"]]}"#).unwrap();
        let (mut st, _, mut c) = d.start(100);
        assert!(c.contains("1") && c.contains("2"));
        st.save(&mut c, (5, 9), false);
        assert_eq!((d.text().lines().count(), d.start(100).2.contains("2")), (2, true));
        // damaged: no first start (that would skip the events of the meantime), but a position that no file has
        for t in ["", "{", "[1]", "{\"ino\":5}", "\0\0"] {
            std::fs::write(d.state(), t).unwrap();
            assert_eq!(d.start(100).1, Some((0, 0)), "{}", t);
        }
        std::fs::remove_file(d.state()).unwrap();
        assert_eq!(d.start(100).1, None);
        std::fs::write(d.argv(), "[[\"1\",[\"a\"],\"exec\"],[\"2\"").unwrap();
        assert_eq!(all(&d.start(100).2), "[]");
    }
}
