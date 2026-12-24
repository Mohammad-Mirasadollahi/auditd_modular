//! What a restart needs: the read position (state.json) and the recent command lines (state.json.argv).
//!
//! state.json.argv begins with an array, [["1.2:3",["sh","-c","ls"],"exec"],...]: the last full save, in the form of every
//! version. The command lines that came later follow it, one row on a line: writing them costs a few hundred bytes each, the
//! whole file 10 MB. A row with nothing but an event ID says that this command line was used again. At a stop the whole file
//! is written, so it is the array only, and an older version can read it. That one ignores a file with rows behind the array,
//! which only a crash leaves.
//!
//! With Laurel's log in RAM (tmpfs, docs/design.md "Log storage: one copy on disk") nothing here is synced but a full save: what
//! was written outlives a crash of this program in the page cache, and after a crash of the host the log that the position
//! belongs to is gone. The new one can have its inode number, for a tmpfs counts from the beginning again (lab): so the position
//! has the number of the boot beside it (random(4) https://man7.org/linux/man-pages/man4/random.4.html, boot_id).

use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, ErrorKind, Result, Write};
use std::os::unix::fs::FileExt;
use serde_json::Value;
use crate::argv_cache::{row_count, ArgvCache};
use crate::output::write_with;

/// Bytes of state.json while the log is in RAM: two numbers of 20 digits fit, and a new position takes the place of the old one.
const FIXED: usize = 96;

pub(crate) struct State {
    path: String,
    argv: String,
    /// rows of a full save (--state-entries), and the most that may follow it
    limit: usize,
    /// rows and bytes behind the array of the saved file; None: no file that rows can be added to
    after: Option<(usize, u64)>,
    /// the position that this run saved last
    pub(crate) at: Option<(u64, u64)>,
    /// this start of the host: the first letters of its number; empty: not known
    boot: String,
    /// the position was saved before the host was started again
    pub(crate) rebooted: bool,
}

impl State {
    /// Reads what the last run left: the command lines go into `cache`. Returns where to read on: the inode of the file (None: first
    /// start) and the offset in it.
    pub(crate) fn load(path: &str, limit: usize, cache: &mut ArgvCache) -> (State, Option<u64>, u64) {
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default().chars().take(8).collect();
        let mut st = State { path: path.into(), argv: format!("{}.argv", path), limit, after: None, at: None, boot, rebooted: false };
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
                // a version before 2026-12-23 wrote no boot
                st.rebooted = !st.boot.is_empty() && v.get("boot").is_some_and(|b| b.as_str() != Some(&st.boot));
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
    /// command lines in the file. `ram`: the log is on a tmpfs. `stop`: the last save of this run.
    pub(crate) fn save(&mut self, cache: &mut ArgvCache, at: (u64, u64), ram: bool, stop: bool) {
        if let Err(e) = self.save_argv(cache, ram, stop) {
            eprintln!("enrich: cannot save {}: {}", self.argv, e);
            return;
        }
        match self.save_position(at, ram) {
            Ok(()) => self.at = Some(at),
            Err(e) => eprintln!("enrich: cannot save {}: {}", self.path, e),
        }
    }

    fn save_position(&self, at: (u64, u64), ram: bool) -> Result<()> {
        let mut text = serde_json::json!({"ino": at.0, "offset": at.1, "boot": self.boot}).to_string();
        if ram {
            text = format!("{:w$}\n", text, w = FIXED - 1);
            // one write inside one page: a kill leaves the old position or the new one (inferred)
            let f = OpenOptions::new().write(true).open(&self.path).ok();
            if let Some(f) = f.filter(|f| f.metadata().is_ok_and(|m| m.len() == FIXED as u64)) {
                return f.write_all_at(text.as_bytes(), 0);
            }
        }
        write_with(&self.path, |w| w.write_all(text.as_bytes()))
    }

    fn save_argv(&mut self, cache: &mut ArgvCache, ram: bool, stop: bool) -> Result<()> {
        let (rows, bytes) = self.after.unwrap_or_default();
        if cache.changes == 0 && !(stop && rows > 0) {
            return Ok(());
        }
        let add = !stop && self.after.is_some() && rows + (cache.changes as usize) < self.limit && bytes < cache.max_bytes as u64;
        if add && self.append(cache, ram).is_ok() {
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
                self.append(cache, ram)
            }
            Err(e) => Err(e),
        }
    }

    /// Adds the new rows to the file. It is not created here: a file that is gone is written as a whole.
    fn append(&mut self, cache: &mut ArgvCache, ram: bool) -> Result<()> {
        let mut w = BufWriter::with_capacity(1 << 16, OpenOptions::new().append(true).open(&self.argv)?);
        let new = cache.unsaved();
        let n = cache.append_to(&new, &mut w)?;
        w.flush()?;
        if !ram {
            w.get_ref().sync_data()?;
        }
        cache.appended(new.iter().map(|(k, _)| k));
        let (rows, bytes) = self.after.unwrap_or_default();
        let all = new.iter().filter(|(_, all)| *all).count();
        self.after = Some((rows + row_count(all, new.len() - all), bytes + n));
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
        st.save(&mut c, (7, 10), false, false);
        assert_eq!(d.text(), all(&c));
        let first = d.text();
        put(&mut c, "2");
        c.put("3", vec![], "proc");
        c.fragment("2");
        st.save(&mut c, (7, 20), false, false);
        assert_eq!(d.text(), first.clone() + "\n[\"2\",[\"2\",\"\\\"],\\\"ARGV_STR\\\":\\n\\\\\"],\"exec\"]\n[\"3\",[],\"proc\"]");
        // nothing new, and an entry used again: nothing is written
        let len = d.text().len();
        c.contains("1");
        st.save(&mut c, (7, 30), false, false);
        assert_eq!(d.text().len(), len);
        // after a crash: everything is known, and later rows go on behind these
        let (mut st, at, mut c) = d.start(100);
        assert_eq!(at, Some((7, 30)));
        assert!(["1", "2", "3"].iter().all(|k| c.contains(k)));
        put(&mut c, "4");
        st.save(&mut c, (7, 40), false, false);
        assert!(d.text().starts_with(&first) && d.text().lines().count() == 4);
        assert_eq!(all(&d.start(100).2), all(&c));
        // a stop: the array alone, in the order of use, as every version reads it
        st.save(&mut c, (7, 50), false, true);
        assert_eq!(d.text(), all(&c));
        assert_eq!(serde_json::from_str::<Value>(&d.text()).unwrap().as_array().unwrap().len(), 4);
        assert_eq!(d.start(100).1, Some((7, 50)));
    }

    #[test]
    fn a_file_cut_by_a_crash_loses_one_row_only() {
        let d = Dir::new("cut");
        let (mut st, _, mut c) = d.start(100);
        put(&mut c, "a0");
        st.save(&mut c, (1, 1), false, false);
        let array = d.text().len();
        ["b1", "c2", "d3"].iter().for_each(|k| put(&mut c, k));
        st.save(&mut c, (1, 2), false, false);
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
            st.save(&mut c, (1, 3), false, false);
            put(&mut c, "f5");
            st.save(&mut c, (1, 4), false, false);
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
            st.save(&mut c, (1, i), false, false);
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
            st.save(&mut c, (1, i), false, false);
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
            st.save(&mut c, (1, i), false, false);
            assert!(d.start(10).2.contains("daemon"), "after {} more", i + 1);
        }
        // a long one among other long ones, which leave before the many short ones
        let d = Dir::new("long");
        let (mut st, _, mut c) = d.start(1000);
        (0..500).for_each(|i| put(&mut c, &format!("s{}", i)));
        let long = |n: usize| vec!["x".repeat(n)];
        c.put("daemon", long(3000), "exec");
        for i in 0..100 {
            c.put(&format!("k{}", i), long(40_000), "exec");
            assert!(c.d.contains_key("s0") && (i % 8 > 0 || c.contains("daemon")));
            st.save(&mut c, (1, i), false, false);
            assert!(d.start(1000).2.contains("daemon"), "after {} more long ones", i + 1);
        }
    }

    #[test]
    fn what_is_used_all_the_time_costs_a_mark() {
        let d = Dir::new("marks");
        let (mut st, _, mut c) = d.start(10_000);
        let text = |n: usize| vec![format!("{}{}", n, "x".repeat(900))];
        let key = |n: usize| format!("1798000000.123:{}", n);
        // these take two thirds of the room
        (0..550).for_each(|n| c.put(&key(n), text(n), "exec"));
        st.save(&mut c, (1, 0), false, false);
        let (first, rows) = (d.text().len(), 60);
        for n in 0..rows {
            assert!((0..550).all(|n| c.contains(&key(n))));
            c.put(&key(1000 + n), text(n), "exec");
            st.save(&mut c, (1, n as u64), false, false);
            let mut k = d.start(10_000).2;
            assert!((0..550).all(|n| k.contains(&key(n))) && k.contains(&key(1000 + n)), "after {} more", n + 1);
        }
        let added = d.text().len() - first;
        assert!(added > rows * 950 && added < rows * (1000 + 550 * 25), "{} bytes", added);
        // so far back that a restart may have dropped it before it comes to the mark: all of it
        for (others, rows) in [(60, 1), (92, 2)] {
            let d = Dir::new("far");
            let (mut st, _, mut c) = d.start(100);
            put(&mut c, "old");
            st.save(&mut c, (1, 0), false, false);
            (0..others).for_each(|n| put(&mut c, &key(n)));
            st.save(&mut c, (1, 1), false, false);
            assert!(c.contains("old"));
            put(&mut c, "new");
            st.save(&mut c, (1, 2), false, false);
            assert_eq!((d.text().matches("[\"old\",[").count(), d.text().matches("\n[\"old\"]").count()), (rows, 2 - rows));
            assert_eq!(all(&d.start(100).2), all(&c));
        }
    }

    #[test]
    fn the_position_waits_for_the_command_lines() {
        let d = Dir::new("fail");
        let new = d.argv() + ".new";
        std::fs::create_dir(&new).unwrap(); // no new file can be made
        let (mut st, _, mut c) = d.start(100);
        put(&mut c, "1");
        st.save(&mut c, (1, 10), false, false);
        assert!(!std::path::Path::new(&d.state()).exists());
        std::fs::remove_dir(&new).unwrap();
        st.save(&mut c, (1, 20), false, false);
        assert_eq!((d.start(100).1, d.text()), (Some((1, 20)), all(&c)));
        // a full save that fails at a stop: the new rows are added instead
        std::fs::create_dir(&new).unwrap();
        put(&mut c, "2");
        st.save(&mut c, (1, 30), false, true);
        assert_eq!((d.start(100).1, d.text().lines().count()), (Some((1, 30)), 2));
        // a file that no row can be added to, and none can take its place
        std::fs::remove_file(d.argv()).unwrap();
        std::fs::create_dir(d.argv()).unwrap();
        put(&mut c, "3");
        st.save(&mut c, (1, 40), false, false);
        std::fs::remove_dir(&new).unwrap();
        st.save(&mut c, (1, 50), false, false);
        std::fs::remove_dir(d.argv()).unwrap();
        assert_eq!(d.start(100).1, Some((1, 30)));
        // a file that is gone is written anew, with every row
        st.save(&mut c, (1, 60), false, false);
        assert_eq!((d.start(100).1, d.text()), (Some((1, 60)), all(&c)));
    }

    #[test]
    fn older_and_damaged_files() {
        let d = Dir::new("old");
        // the command lines inside the position's file (the first versions): moved to a file of their own
        std::fs::write(d.state(), r#"{"ino": 5, "offset": 6, "argv": [["1", ["a", "b"], "exec"]]}"#).unwrap();
        let (mut st, at, mut c) = d.start(100);
        assert_eq!((at, all(&c).as_str()), (Some((5, 6)), r#"[["1",["a","b"],"exec"]]"#));
        st.save(&mut c, (5, 7), false, false);
        assert_eq!((d.start(100).1, d.text()), (Some((5, 7)), all(&c)));
        assert!(!std::fs::read_to_string(d.state()).unwrap().contains("argv"));
        // the same next to a file of their own: added to it
        std::fs::write(d.state(), r#"{"ino": 5, "offset": 8, "argv": [["2", ["c"], "exec"]]}"#).unwrap();
        let (mut st, _, mut c) = d.start(100);
        assert!(c.contains("1") && c.contains("2"));
        st.save(&mut c, (5, 9), false, false);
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

    #[test]
    fn the_host_was_started_again() {
        let d = Dir::new("boot");
        let (mut st, _, mut c) = d.start(100);
        st.save(&mut c, (7, 10), true, false);
        let text = std::fs::read_to_string(d.state()).unwrap();
        let after = |text: &str| {
            std::fs::write(d.state(), text).unwrap();
            let (st, at, _) = d.start(100);
            (st.rebooted, at)
        };
        assert!(st.boot.len() == 8 && text.contains(&st.boot), "{}", text);
        assert_eq!(after(&text), (false, Some((7, 10))));
        assert_eq!(after(&text.replace(&st.boot, "00000000")), (true, Some((7, 10))));
        // of an older version
        assert_eq!(after("{\"ino\":7,\"offset\":10}"), (false, Some((7, 10))));
    }

    /// The log in RAM: the position is written in place, in a form that every version reads. The log on a disk: a new file.
    #[test]
    fn the_position_in_place() {
        use std::os::unix::fs::MetadataExt;
        let d = Dir::new("place");
        let file = || (std::fs::metadata(d.state()).unwrap().ino(), std::fs::read_to_string(d.state()).unwrap());
        let (mut st, _, mut c) = d.start(100);
        st.save(&mut c, (7, 10), false, false);
        let (disk, text) = file();
        let boot = st.boot.clone();
        let is = |text: &str, at: (u64, u64)| serde_json::from_str::<Value>(text).unwrap() == serde_json::json!({"ino": at.0, "offset": at.1, "boot": boot});
        assert!(is(&text, (7, 10)) && st.at == Some((7, 10)), "{}", text);
        st.save(&mut c, (7, 11), true, false); // the file of the other way is too short: made anew once
        let (ram, _) = file();
        assert_ne!(ram, disk);
        for at in [(7, 1234567), (u64::MAX, u64::MAX), (1, 0)] {
            st.save(&mut c, at, true, false);
            let (ino, text) = file();
            assert_eq!((ino, text.len(), text.ends_with('\n')), (ram, FIXED, true));
            assert!(is(&text, at), "{}", text);
            assert_eq!(d.start(100).1, Some(at));
        }
        st.save(&mut c, (7, 12), false, false);
        assert_ne!(file().0, ram);
        // a file that is gone, and one that cannot be written
        std::fs::remove_file(d.state()).unwrap();
        st.save(&mut c, (7, 13), true, false);
        assert_eq!(d.start(100).1, Some((7, 13)));
        std::fs::remove_file(d.state()).unwrap();
        std::fs::create_dir(d.state()).unwrap();
        st.save(&mut c, (7, 14), true, false);
        assert_eq!(st.at, Some((7, 13)));
    }
}
