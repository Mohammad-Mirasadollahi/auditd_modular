//! Cache of command lines by event ID, with the JSON fragments spliced into events.

use std::collections::BTreeMap;
use std::io::{BufRead, Read, Write};
use serde_json::{Map, Value};
use crate::fastmap::FastMap;
use crate::json::js_str;

/// Event ID -> [argv or None, source, JSON fragment or None]; least recently used entries are dropped first (but see BIG).
/// The fragment (',"ARGV":[...],"ARGV_STR":"..."[,"ARGV_SOURCE":".."]') is built on first use and spliced into
/// every event that refers to the process; once built, the list is dropped. Bounded by entries and by bytes.
pub(crate) struct Entry {
    argv: Option<Vec<String>>,
    source: String,
    frag: Option<std::rc::Rc<Vec<u8>>>,
    seq: u64,
    /// `rows` after its row was added to the saved file (state.rs); 0: it has none
    row: f64,
}

pub(crate) struct ArgvCache {
    limit: usize,
    pub(crate) max_bytes: usize,
    pub(crate) d: FastMap<std::rc::Rc<str>, Entry>,
    order: BTreeMap<u64, std::rc::Rc<str>>,
    seq: u64,
    pub(crate) bytes: usize,
    /// what the big entries take of them, and a place in `order` that none of these is before
    big: usize,
    small: u64,
    /// entries put since the last save
    pub(crate) changes: u64,
    /// `seq` at the last save, and how much of this cache the rows of the saved file would take: 1 is all of it
    saved: u64,
    rows: f64,
}

const OVERHEAD: usize = 250;
/// More arguments than that are kept as the fragment from the start: a list takes 65 bytes for each on top of its text, so
/// thousands of one-letter arguments took ten times as much.
const LONG: usize = 100;
/// An entry over this part of the room is a big one. When the room is used up and the big ones have more than half of it, the
/// oldest of them leaves, not the oldest of all. So an entry that is not big stays until 400 others came or were used, whatever
/// these look like. 32 were enough without this: Laurel passes one argument of 128 kB on as it is, /proc gives 256 kB (procfs.rs).
const BIG: usize = 800;

fn list_size(a: &[String]) -> usize {
    // characters, not bytes, as the Python version counted them (same eviction order)
    a.iter().map(|s| s.chars().count()).sum::<usize>() + 65 * a.len()
}

fn esize(e: &Entry) -> usize {
    match (&e.frag, &e.argv) {
        (Some(f), _) => f.len() + OVERHEAD,
        (None, Some(a)) => list_size(a) + OVERHEAD,
        (None, None) => OVERHEAD,
    }
}

fn build_fragment(argv: &[String], src: &str) -> Vec<u8> {
    let mut f = b",\"ARGV\":[".to_vec();
    for (i, a) in argv.iter().enumerate() {
        if i > 0 {
            f.push(b',');
        }
        js_str(&mut f, a);
    }
    f.extend_from_slice(b"],\"ARGV_STR\":");
    js_str(&mut f, &argv.join(" "));
    if src != "exec" {
        f.extend_from_slice(b",\"ARGV_SOURCE\":");
        js_str(&mut f, src);
    }
    f.shrink_to_fit(); // it grew by doubling, and stays for hours: the spare room was 62 % of the text (calculated, lab)
    f
}

impl ArgvCache {
    pub(crate) fn new(limit: usize, max_bytes: usize) -> ArgvCache {
        ArgvCache { limit, max_bytes, d: FastMap::default(), order: BTreeMap::new(), seq: 0, bytes: 0, big: 0, small: 0, changes: 0,
                    saved: 0, rows: 0.0 }
    }

    fn touch(&mut self, k: &str) {
        if let Some(e) = self.d.get_mut(k) {
            let key = self.order.remove(&e.seq).unwrap();
            self.seq += 1;
            e.seq = self.seq;
            self.order.insert(self.seq, key);
        }
    }

    fn is_big(&self, size: usize) -> bool {
        size > self.max_bytes / BIG
    }

    /// An entry takes `to` bytes now, and took `from`.
    fn resize(&mut self, from: usize, to: usize) {
        let big = |n| if self.is_big(n) { n } else { 0 };
        (self.big, self.bytes) = (self.big + big(to) - big(from), self.bytes + to - from);
    }

    fn trim(&mut self) {
        while !self.d.is_empty() && (self.d.len() > self.limit || self.bytes > self.max_bytes) {
            let mut oldest = self.order.iter().next();
            if self.bytes > self.max_bytes && self.big > self.max_bytes / 2 {
                oldest = self.order.range(self.small..).find(|(_, k)| self.is_big(esize(&self.d[&***k]))).or(oldest);
            }
            let &s = oldest.unwrap().0;
            self.small = self.small.max(s);
            let k = self.order.remove(&s).unwrap();
            if let Some(e) = self.d.remove(&*k) {
                self.resize(esize(&e), 0);
            }
        }
    }

    pub(crate) fn contains(&mut self, k: &str) -> bool {
        if self.d.contains_key(k) {
            self.touch(k);
            true
        } else {
            false
        }
    }

    pub(crate) fn put(&mut self, k: &str, argv: Vec<String>, source: &str) {
        let frag = (argv.len() > LONG).then(|| build_fragment(&argv, source));
        self.insert(k, argv, source, frag);
    }

    /// `frag` is kept in place of the list.
    fn insert(&mut self, k: &str, argv: Vec<String>, source: &str, frag: Option<Vec<u8>>) {
        if let Some(old) = self.d.remove(k) {
            self.resize(esize(&old), 0);
            self.order.remove(&old.seq);
        }
        self.seq += 1;
        let e = Entry { argv: frag.is_none().then_some(argv), source: source.into(), frag: frag.map(std::rc::Rc::new), seq: self.seq, row: 0.0 };
        self.resize(0, esize(&e));
        let key: std::rc::Rc<str> = k.into();
        self.order.insert(self.seq, key.clone());
        self.d.insert(key, e);
        self.changes += 1;
        self.trim();
    }

    /// The entry's fragment, built on first use (the list is then dropped).
    pub(crate) fn fragment(&mut self, k: &str) -> Option<std::rc::Rc<Vec<u8>>> {
        let e = self.d.get_mut(k)?;
        if let Some(f) = &e.frag {
            return Some(f.clone());
        }
        let (before, seq) = (esize(e), e.seq);
        let f = std::rc::Rc::new(build_fragment(e.argv.as_ref().unwrap(), &e.source));
        e.frag = Some(f.clone());
        e.argv = None;
        let after = esize(e);
        self.resize(before, after);
        self.small = self.small.min(seq); // it can be a big one now
        self.trim();
        Some(f)
    }

    /// {"ARGV": [...], "ARGV_STR": "...", ["ARGV_SOURCE": ...]} of an entry.
    pub(crate) fn fields(&self, k: &str) -> Option<Map<String, Value>> {
        let e = self.d.get(k)?;
        if let Some(a) = &e.argv {
            let mut o = Map::new();
            o.insert("ARGV".into(), Value::from(a.clone()));
            o.insert("ARGV_STR".into(), Value::from(a.join(" ")));
            if e.source != "exec" {
                o.insert("ARGV_SOURCE".into(), Value::from(e.source.clone()));
            }
            return Some(o);
        }
        let f = e.frag.as_ref()?;
        let mut j = b"{".to_vec();
        j.extend_from_slice(&f[1..]);
        j.push(b'}');
        serde_json::from_slice::<Value>(&j).ok().and_then(|v| v.as_object().cloned())
    }

    /// Writes the last n entries as [[event id, argv, source], ...] straight to w: no copy of the cache is built
    /// (a JSON tree of 7 500 entries of 8 kB held twice the cache at every save).
    pub(crate) fn dump_to<W: Write>(&self, n: usize, w: &mut W) -> std::io::Result<()> {
        let mut row = Vec::with_capacity(16 << 10);
        w.write_all(b"[")?;
        let mut first = true;
        for k in self.order.values().skip(self.order.len().saturating_sub(n)) {
            row.clear();
            if !first {
                row.push(b',');
            }
            if self.row(k, &mut row) {
                w.write_all(&row)?;
                first = false;
            }
        }
        w.write_all(b"]")
    }

    /// The entries that a file of dump_to() and later rows lacks, and whether it lacks all of the entry: those put since the last
    /// save, and those used since then that are so far back that a restart, which keeps the newest, may leave them out. It does so
    /// to a big entry when what is behind takes half of the room: a quarter is the limit here, for as much may come before the
    /// entry is used again. The file has their command lines, so a mark is enough ([event id]: it was used again), as long as a
    /// restart still knows the entry where the mark is. Rows instead of marks were 366 MB an hour for 300 processes with 30 kB
    /// each (lab).
    pub(crate) fn unsaved(&self) -> Vec<(std::rc::Rc<str>, bool)> {
        let mut rows = self.rows;
        let mut out = Vec::new();
        for (_, k) in self.order.range(self.saved + 1..) {
            let e = &self.d[&**k];
            let behind = rows - e.row;
            let all = e.row == 0.0 || behind >= if self.is_big(esize(e)) { 0.4 } else { 0.9 };
            if all || behind >= 0.25 {
                rows += self.part(e);
                out.push((k.clone(), all));
            }
        }
        out
    }

    /// Writes one row for each of these entries, each on a line of its own. The newline comes first: when a crash cut the last
    /// row of the file short, the next one does not become part of it. Returns the bytes written.
    pub(crate) fn append_to<W: Write>(&self, keys: &[(std::rc::Rc<str>, bool)], w: &mut W) -> std::io::Result<u64> {
        let mut row = Vec::new();
        let mut n = 0;
        for (k, all) in keys {
            row.clear();
            row.push(b'\n');
            if !all {
                row.push(b'[');
                js_str(&mut row, k);
                row.push(b']');
            }
            if !all || self.row(k, &mut row) {
                w.write_all(&row)?;
                n += row.len() as u64;
            }
        }
        Ok(n)
    }

    /// How much of the room an entry takes.
    fn part(&self, e: &Entry) -> f64 {
        esize(e) as f64 / self.max_bytes as f64 + 1.0 / self.limit as f64
    }

    /// The saved file has one more row: this entry's. A mark counts as much, for at a restart the entry goes behind the others with it.
    fn add_row(&mut self, k: &str) {
        if let Some(n) = self.d.get(k).map(|e| self.part(e)) {
            self.rows += n;
            self.d.get_mut(k).unwrap().row = self.rows;
        }
    }

    /// These entries were appended to the saved file.
    pub(crate) fn appended<'a>(&mut self, keys: impl IntoIterator<Item = &'a std::rc::Rc<str>>) {
        keys.into_iter().for_each(|k| self.add_row(k));
        (self.saved, self.changes) = (self.seq, 0);
    }

    /// The saved file is dump_to(n) now.
    pub(crate) fn dumped(&mut self, n: usize) {
        self.rows = 0.0;
        self.d.values_mut().for_each(|e| e.row = 0.0);
        let keys: Vec<_> = self.order.values().skip(self.order.len().saturating_sub(n)).cloned().collect();
        self.appended(&keys);
    }

    /// Adds [event id, argv, source] to `out`. The ARGV array of a built entry is cut from its fragment: inside a JSON string
    /// every quote is escaped, so the first `],"ARGV_STR":` is the end of the array.
    fn row(&self, k: &str, out: &mut Vec<u8>) -> bool {
        const HEAD: &[u8] = b",\"ARGV\":";
        let Some(e) = self.d.get(k) else { return false };
        out.push(b'[');
        js_str(out, k);
        out.push(b',');
        if let Some(a) = &e.argv {
            out.push(b'[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                js_str(out, x);
            }
            out.push(b']');
        } else {
            let Some(f) = e.frag.as_ref().filter(|f| f.starts_with(HEAD)) else { return false };
            let Some(end) = memchr::memmem::find(f, b"],\"ARGV_STR\":") else { return false };
            out.extend_from_slice(&f[HEAD.len()..end + 1]);
        }
        out.push(b',');
        js_str(out, &e.source);
        out.push(b']');
        true
    }

    /// The rows inside an old state.json.
    pub(crate) fn load(&mut self, rows: &Value) {
        for r in rows.as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
            self.load_row(r);
        }
    }

    fn load_row(&mut self, r: &Value) {
        if let (Some(k), Some(argv), Some(src)) = (r.get(0).and_then(|v| v.as_str()), r.get(1).and_then(|v| v.as_array()),
                                                  r.get(2).and_then(|v| v.as_str())) {
            if argv.iter().all(|a| a.is_string()) {
                let argv: Vec<String> = argv.iter().map(|a| a.as_str().unwrap().to_string()).collect();
                // The smaller of the two forms: then all that was in the cache at the stop fits again, whatever form it had. As
                // lists, 10 645 of 17 189 command lines of a compiler did.
                let frag = Some(build_fragment(&argv, src)).filter(|f| f.len() < list_size(&argv));
                self.insert(k, argv, src, frag);
            }
        }
    }

    /// Reads a saved file one row at a time: the text and the JSON tree of the whole file (10 MB) left 41 MB of free heap in
    /// the process. Returns the rows (row_count) and the bytes behind the array of dump_to(); None: the array is damaged, and
    /// nothing of the file is used.
    pub(crate) fn read_from<R: BufRead>(&mut self, r: &mut R) -> Option<(usize, u64)> {
        if !matches!(self.read_array(r), Ok(true)) {
            *self = ArgvCache::new(self.limit, self.max_bytes);
            return None;
        }
        let (mut rows, mut marks, mut bytes) = (0, 0, 0);
        let mut row = Vec::new();
        while r.read_until(b'\n', &mut row).is_ok_and(|n| n > 0) {
            // a row that a crash cut short is no JSON: this one alone is left out
            if let Ok(v) = serde_json::from_slice::<Value>(&row) {
                *(if self.load_saved(&v) { &mut rows } else { &mut marks }) += 1;
            }
            bytes += row.len() as u64;
            row.clear();
        }
        (self.saved, self.changes) = (self.seq, 0);
        Some((row_count(rows, marks), bytes))
    }

    fn read_array<R: BufRead>(&mut self, r: &mut R) -> std::io::Result<bool> {
        let blank = |b: &u8| b.is_ascii_whitespace();
        if r.by_ref().bytes().find(|b| !b.as_ref().is_ok_and(blank)).transpose()? != Some(b'[') {
            return Ok(false);
        }
        let mut row = Vec::new();
        let mut first = true;
        loop {
            let end = element(r, &mut row)?;
            match serde_json::from_slice::<Value>(&row) {
                Ok(v) if end.is_some() => { self.load_saved(&v); }
                Err(_) if first && end == Some(b']') && row.iter().all(blank) => {} // an empty array
                _ => return Ok(false),
            }
            if end == Some(b']') {
                // the rows behind it begin on the next line; anything else there is damage
                row.clear();
                r.read_until(b'\n', &mut row)?;
                return Ok(row.iter().all(blank));
            }
            first = false;
        }
    }

    /// A row of the saved file, the next one; false: a mark.
    fn load_saved(&mut self, r: &Value) -> bool {
        let mark = r.as_array().is_some_and(|a| a.len() == 1);
        self.load_row(r);
        if let Some(k) = r.get(0).and_then(|k| k.as_str()) {
            if mark {
                self.touch(k);
            }
            self.add_row(k);
        }
        !mark
    }
}

/// Rows of the saved file, as its limit counts them: a restart reads a mark in a tenth of the time of a row.
pub(crate) fn row_count(rows: usize, marks: usize) -> usize {
    rows + marks / 10
}

/// The bytes of the next element of a JSON array, up to the "," or "]" behind it, which is taken out of `r` and returned.
/// None: the file ends before that.
fn element<R: BufRead>(r: &mut R, out: &mut Vec<u8>) -> std::io::Result<Option<u8>> {
    out.clear();
    let (mut depth, mut text, mut escaped) = (0i64, false, false);
    loop {
        let b = r.fill_buf()?;
        if b.is_empty() {
            return Ok(None);
        }
        let at = b.iter().position(|&c| {
            if text {
                text = escaped || c != b'"';
                escaped = c == b'\\' && !escaped;
                return false;
            }
            match c {
                b'"' => text = true,
                b'[' | b'{' => depth += 1,
                b',' | b']' if depth == 0 => return true,
                b']' | b'}' => depth -= 1,
                _ => {}
            }
            false
        });
        out.extend_from_slice(&b[..at.unwrap_or(b.len())]);
        let end = at.map(|n| b[n]);
        let n = at.map_or(b.len(), |n| n + 1);
        r.consume(n);
        if end.is_some() {
            return Ok(end);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_evicts_oldest_and_keeps_bytes_exact() {
        let mut c = ArgvCache::new(3, usize::MAX);
        for i in 0..5 {
            c.put(&format!("e{}", i), vec![format!("arg{}", i)], "exec");
        }
        assert_eq!(c.d.len(), 3);
        assert!(!c.contains("e0") && !c.contains("e1"));
        assert!(c.contains("e2")); // touched: e3 is now the oldest
        c.put("e5", vec!["x".into()], "proc");
        assert!(!c.contains("e3") && c.contains("e2"));
        // fragment replaces the list; bytes stay the sum of entry sizes
        let f = c.fragment("e5").unwrap();
        assert_eq!(&f[..], &b",\"ARGV\":[\"x\"],\"ARGV_STR\":\"x\",\"ARGV_SOURCE\":\"proc\""[..]);
        assert!(f.capacity() < f.len() + 16);
        assert_eq!(c.bytes, c.d.values().map(esize).sum::<usize>());
        assert_eq!(c.fields("e5").unwrap().get("ARGV_SOURCE").unwrap(), "proc");
        // replacing a key does not leak its old size or order slot
        c.put("e5", vec!["y".into()], "exec");
        assert_eq!(c.d.len(), c.order.len());
        assert_eq!(c.bytes, c.d.values().map(esize).sum::<usize>());
        // a byte limit smaller than one entry empties the cache instead of looping
        let mut c = ArgvCache::new(10, 10);
        c.put("k", vec!["long argument".into()], "exec");
        assert_eq!(c.d.len(), 0);
        assert_eq!(c.bytes, 0);
        // limit 0
        let mut c = ArgvCache::new(0, usize::MAX);
        c.put("k", vec!["a".into()], "exec");
        assert!(c.fragment("k").is_none());
    }

    /// Whatever the command lines look like, it takes as many of them to push an entry out as with the limits of 100 000 entries
    /// and 128 MB before, when 406 lists of 5 000 arguments did it. Laurel passes on 10 000 bytes of each (laurel/config.toml) or
    /// one argument of 128 kB (lab), /proc gives 256 kB (procfs.rs), and a control character is written with three.
    #[test]
    fn a_few_long_command_lines_do_not_empty_the_cache() {
        let shapes = [vec!["x".to_string(); 5000], vec!["\u{1}".to_string(); 5000], vec!["\u{1}".repeat(10_000)], vec!["x".repeat(100); 100],
                      vec!["%01".repeat(128 << 10)], vec!["%01".repeat(128 << 10); 2]];
        for (argv, used) in shapes.iter().flat_map(|a| [(a, false), (a, true)]) {
            let mut c = ArgvCache::new(20_000, 48 << 20);
            c.put("first", vec!["sh".into()], "exec");
            for i in 0..406 {
                c.put(&i.to_string(), argv.clone(), "exec");
                if used {
                    c.fragment(&i.to_string());
                }
            }
            assert!(c.contains("first"), "{} arguments, referred to: {}, {} bytes", argv.len(), used, c.bytes);
        }
        // the big ones leave in the order of their use, and half of the room is theirs: 399 that are just not big push nothing out
        let mut c = ArgvCache::new(20_000, 48 << 20);
        c.put("first", vec!["sh".into()], "exec");
        c.put("grows", vec!["x".repeat(40_000)], "exec");
        for i in 0..100 {
            c.put(&format!("big{}", i), shapes[5].clone(), "proc");
            assert!(c.contains("big0"));
        }
        assert!(!c.contains("big1") && c.contains("big99") && c.bytes > 47 << 20);
        c.fragment("grows"); // twice the size: a big one now, and the oldest of them
        c.put("big100", shapes[5].clone(), "proc");
        assert!(!c.contains("grows"));
        for i in 0..399 {
            c.put(&i.to_string(), vec!["x".repeat((48 << 20) / BIG - 65 - OVERHEAD)], "exec");
        }
        assert!(["first", "0", "big99"].iter().all(|k| c.contains(k)));
        let sizes: Vec<usize> = c.d.values().map(esize).collect();
        assert_eq!((c.bytes, c.big), (sizes.iter().sum(), sizes.iter().filter(|n| c.is_big(**n)).sum()));
        // as a list or as the fragment: the same fields, the same row in the saved file
        let mut c = ArgvCache::new(9, 1 << 20);
        for n in [LONG, LONG + 1] {
            let argv: Vec<String> = (0..n).map(|i| format!("\"{}\\", i)).collect();
            c.put("k", argv.clone(), "proc");
            assert_eq!(c.d["k"].argv.is_some(), n == LONG);
            let f = c.fields("k").unwrap();
            assert_eq!((&f["ARGV"], &f["ARGV_STR"], &f["ARGV_SOURCE"]), (&Value::from(argv.clone()), &Value::from(argv.join(" ")), &Value::from("proc")));
            let mut row = Vec::new();
            assert!(c.row("k", &mut row));
            assert_eq!(serde_json::from_slice::<Value>(&row).unwrap(), serde_json::json!(["k", argv, "proc"]));
        }
    }

    #[test]
    fn cache_dump_and_load_round_trip() {
        let mut c = ArgvCache::new(100, usize::MAX);
        c.put("1.0:1", vec!["sh".into(), "-c".into(), "echo \"],\\\"ARGV_STR\\\":\" ok".into()], "exec");
        c.put("1.0:2", vec!["خ".into(), "\n".into()], "proc");
        c.put("1.0:3", vec![], "exec");
        c.fragment("1.0:1"); // one entry as fragment, the others as lists
        let mut out = Vec::new();
        c.dump_to(2, &mut out).unwrap(); // the last two only
        let rows: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(rows.as_array().unwrap().len(), 2);
        let mut all = Vec::new();
        c.dump_to(100, &mut all).unwrap();
        let mut d = ArgvCache::new(100, usize::MAX);
        d.load(&serde_json::from_slice(&all).unwrap());
        for k in ["1.0:1", "1.0:2", "1.0:3"] {
            assert_eq!(d.fields(k), c.fields(k), "{}", k);
        }
        // rows of the wrong shape are skipped
        d.load(&serde_json::from_str(r#"[1, ["a"], ["b", [1], "exec"], ["c", ["x"], 5], null, ["d", ["x"], "exec"]]"#).unwrap());
        assert!(d.fields("b").is_none() && d.fields("c").is_none() && d.fields("d").is_some());
        d.load(&Value::Null);
    }

    /// What is in a full cache at the stop is there after the start: entries that events referred to and others, with short
    /// arguments (smaller as the fragment) and long ones (smaller as a list).
    #[test]
    fn a_restart_keeps_every_command_line() {
        for (n, len) in [(1, 1), (3, 1000), (50, 25), (90, 20)] {
            for used in [[true, true], [false, false], [true, false]] {
                let mut c = ArgvCache::new(20_000, 1 << 20);
                for i in 0..5000 {
                    c.put(&i.to_string(), vec!["x".repeat(len); n], "exec");
                    if used[i % 2] {
                        c.fragment(&i.to_string());
                    }
                }
                let (mut b, mut d) = (Vec::new(), ArgvCache::new(20_000, 1 << 20));
                c.dump_to(20_000, &mut b).unwrap();
                d.read_from(&mut &b[..]).unwrap();
                assert!(d.d.len() == c.d.len() && d.bytes <= c.bytes, "{} x {} {:?}: {} of {}", n, len, used, d.d.len(), c.d.len());
            }
        }
    }

    /// A saved file read row by row gives what one JSON tree of it gave: the same entries in the same order, or nothing.
    #[test]
    fn rows_are_read_as_before() {
        let rows = |c: &ArgvCache| -> Vec<(String, Option<Map<String, Value>>)> { c.order.values().map(|k| (k.to_string(), c.fields(k))).collect() };
        let check = |b: &[u8]| {
            let mut old = ArgvCache::new(3, usize::MAX);
            let tree = serde_json::from_slice::<Value>(b).ok().filter(|v| v.is_array());
            tree.iter().for_each(|v| old.load(v));
            for size in [1, 2, 7, 1 << 16] {
                let mut new = ArgvCache::new(3, usize::MAX);
                assert_eq!(new.read_from(&mut std::io::BufReader::with_capacity(size, b)).is_some(), tree.is_some(), "{}", String::from_utf8_lossy(b));
                assert_eq!(rows(&new), rows(&old), "{}", String::from_utf8_lossy(b));
            }
        };
        let mut c = ArgvCache::new(100, usize::MAX);
        c.put("1.0:1", vec!["sh".into(), "-c".into(), "echo \"],[\\\"ARGV_STR\\\":\\\\\" ok}".into()], "exec");
        c.put("1.0:2", vec!["خ".into(), "\n{".into(), "\\".into()], "proc");
        c.put("1.0:3", vec![], "exec");
        c.fragment("1.0:1");
        let mut b = Vec::new();
        c.dump_to(100, &mut b).unwrap();
        (0..=b.len()).for_each(|n| check(&b[..n])); // cut anywhere
        for i in 0..b.len() {
            for x in [b'"', b'\\', b'[', b']', b',', b' ', b'\n', 0, 0xff] {
                let mut d = b.clone();
                d[i] = x; // one byte wrong
                check(&d);
            }
        }
        for t in [
            // as json.dump() of the Python version wrote it, and by hand
            r#"[["1.0:1", ["sh", "-c", "a \u062e \" ]"], "exec"], ["1.0:2", ["x"], "proc"]]"#, "[\n [\"a\",\n  [\"x\"], \"exec\"]\n]\n", "[]", " [ ] ", "",
            // more rows than the cache takes: the last ones stay
            r#"[["a",["1"],"exec"],["b",["2"],"exec"],["a",["3"],"exec"],["c",["4"],"exec"],["d",["5"],"exec"]]"#,
            // rows of the wrong shape are left out
            r#"[1, ["a"], ["b", [1], "exec"], ["c", ["x"], 5], null, {"a":[1,2]}, ["d", ["x"], "exec"], ["e",["y"],"exec",1], "f"]"#,
            // no array of rows, or not alone
            "{}", "null", "[1,]", "[,1]", "[1 2]", "[[1]", "[1]]", "[1]x", "[[\"a\",[\"x\"],\"exec\"]] [1]", "}[1]", "[}]", "[{]",
        ] {
            check(t.as_bytes());
        }
    }
}
