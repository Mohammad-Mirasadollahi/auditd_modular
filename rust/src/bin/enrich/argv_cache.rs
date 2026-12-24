//! Cache of command lines by event ID, with the JSON fragments spliced into events.

use std::collections::BTreeMap;
use std::io::{BufRead, Read, Write};
use auditd_modular::{laurel_decode, laurel_encode, laurel_len};
use serde_json::{Map, Value};
use crate::fastmap::FastMap;
use crate::json::js_str;

/// Event ID -> [argv or None, source, JSON fragment or None]; least recently used entries are dropped first.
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
/// So many bytes of a command line are repeated in other events: as many as Laurel logs of one with several arguments (10 000,
/// execve-argv-limit-bytes in laurel/config.toml) and a mark. One argument of 128 kB it passes on as it is, and /proc gives 256 kB
/// (procfs.rs): each event of such a process took 0.26 MB, so 2 000 of them turned the final log over (lab).
const LINE: usize = 10_100;

/// An argument that begins with this stands for others that were left out, as Laurel writes it (lab):
/// `<<< Skipped: args=36675, bytes=110024 >>>`.
pub(crate) const MARK: &str = "<<< Skipped";

/// The arguments in `raw` (/proc/PID/cmdline) as Laurel writes them. When they are too many bytes, the longest ones lose their
/// middle first: each is still at its place, above all the script of an interpreter. When that is not enough, those in the
/// middle of the line are left out. `whole`: the line has no more than that.
pub(crate) fn shown(raw: &[u8], whole: bool) -> Vec<String> {
    const LEAST: usize = 300;
    let args: Vec<&[u8]> = raw.split(|b| *b == 0).collect();
    let more = format!("{} >>>", MARK);
    let room = if whole { LINE } else { LINE - more.len() - 1 };
    let mut most = Some(usize::MAX).filter(|_| args.len() < room);
    if most.is_some() && raw.len() > room / 3 {
        let len: Vec<usize> = args.iter().map(|a| laurel_len(a)).collect();
        most = [usize::MAX, 9000, 4800, 2400, 1200, 600, LEAST].into_iter().find(|m| len.iter().map(|n| n.min(m) + 1).sum::<usize>() <= room);
    }
    let mut out: Vec<String>;
    if let Some(n) = most {
        out = args.iter().map(|a| part(a, n)).collect();
    } else {
        // as many as half of the room has place for, without the mark
        let fit = |args: &mut dyn Iterator<Item = &&[u8]>| -> Vec<String> {
            let mut n = 0;
            args.map(|a| part(a, LEAST)).take_while(|a| { n += a.len() + 1; n <= room / 2 - 40 }).collect()
        };
        out = fit(&mut args.iter());
        let rest = &args[out.len()..];
        let end = fit(&mut rest.iter().rev());
        // what is shown of an argument can be some bytes shorter than allowed, so that all of them have a place after all
        let left_out = &rest[..rest.len() - end.len()];
        if !left_out.is_empty() {
            out.push(format!("{}: args={}, bytes={} >>>", MARK, left_out.len(), left_out.iter().map(|a| a.len() + 1).sum::<usize>()));
        }
        out.extend(end.into_iter().rev());
    }
    if !whole {
        out.push(more);
    }
    out
}

/// An argument, or its beginning and its end when it is longer than that.
fn part(a: &[u8], most: usize) -> String {
    // the text is not shorter than the argument, so nothing else of a long one is shown; a character that is cut here is not either
    let (front, end) = (&a[..a.len().min(most)], &a[a.len() - a.len().min(most)..]);
    let (front, end) = (laurel_encode(front), laurel_encode(end));
    if a.len() <= most && front.len() <= most {
        return front;
    }
    let half = most / 2 - 20; // the mark needs some room
    // not inside a character or a %xx of the encoding
    let at = |t: &str, i: usize| {
        let i = (0..=i).rev().find(|i| t.is_char_boundary(*i)).unwrap_or(0);
        t.as_bytes()[i - 2..i].iter().rposition(|b| *b == b'%').map_or(i, |n| i - 2 + n)
    };
    let (x, y) = (&front[..at(&front, half)], &end[at(&end, end.len() - half)..]);
    format!("{}{}: bytes={} >>>{}", x, MARK, a.len() - laurel_decode(x).len() - laurel_decode(y).len(), y)
}

/// The same for arguments that Laurel wrote, in an event or in the saved file.
fn short(argv: Vec<String>) -> Vec<String> {
    if argv.iter().map(|a| a.len() + 1).sum::<usize>() <= LINE {
        return argv;
    }
    shown(&argv.iter().map(|a| laurel_decode(a)).collect::<Vec<_>>().join(&0), true)
}

fn list_size(a: &[String]) -> usize {
    a.iter().map(|s| s.len() + 65).sum()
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
        ArgvCache { limit, max_bytes, d: FastMap::default(), order: BTreeMap::new(), seq: 0, bytes: 0, changes: 0, saved: 0, rows: 0.0 }
    }

    fn touch(&mut self, k: &str) {
        if let Some(e) = self.d.get_mut(k) {
            let key = self.order.remove(&e.seq).unwrap();
            self.seq += 1;
            e.seq = self.seq;
            self.order.insert(self.seq, key);
        }
    }

    fn trim(&mut self) {
        while !self.d.is_empty() && (self.d.len() > self.limit || self.bytes > self.max_bytes) {
            let (_, k) = self.order.pop_first().unwrap();
            if let Some(e) = self.d.remove(&*k) {
                self.bytes -= esize(&e);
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
        let argv = short(argv);
        let frag = (argv.len() > LONG).then(|| build_fragment(&argv, source));
        self.insert(k, argv, source, frag);
    }

    /// `frag` is kept in place of the list.
    fn insert(&mut self, k: &str, argv: Vec<String>, source: &str, frag: Option<Vec<u8>>) {
        if let Some(old) = self.d.remove(k) {
            self.bytes -= esize(&old);
            self.order.remove(&old.seq);
        }
        self.seq += 1;
        let e = Entry { argv: frag.is_none().then_some(argv), source: source.into(), frag: frag.map(std::rc::Rc::new), seq: self.seq, row: 0.0 };
        self.bytes += esize(&e);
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
        let before = esize(e);
        let f = std::rc::Rc::new(build_fragment(e.argv.as_ref().unwrap(), &e.source));
        e.frag = Some(f.clone());
        e.argv = None;
        self.bytes = self.bytes + esize(e) - before;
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
    /// save, and those used since then that are so far back that a restart, which keeps the newest, may leave them out once more
    /// came behind them: a quarter of the room behind them is the limit here, with what this save adds. The file has their command
    /// lines, so a mark is enough ([event id]:
    /// it was used again), as long as a restart still knows the entry where the mark is. With rows instead of marks, 8 000 processes
    /// that all have events cost 411 MB an hour, not 96 (calculated).
    pub(crate) fn unsaved(&self) -> Vec<(std::rc::Rc<str>, bool)> {
        let used = || self.order.range(self.saved + 1..).map(|(_, k)| (k, &self.d[&**k]));
        // what is new comes behind all that the file has, whichever of them was used last
        let new: f64 = used().filter(|(_, e)| e.row == 0.0).map(|(_, e)| self.part(e)).sum();
        let (mut rows, mut end) = (self.rows, self.rows + new);
        let mut out = Vec::new();
        for (k, e) in used() {
            let all = e.row == 0.0 || rows - e.row >= 0.9;
            if all || end - e.row >= 0.25 {
                let n = self.part(e);
                rows += n;
                end += if e.row == 0.0 { 0.0 } else { n };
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
                let argv = short(argv.iter().map(|a| a.as_str().unwrap().to_string()).collect());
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

    /// Whatever the command lines look like, it takes 1 000 of them to push an entry out. With the limits of 100 000 entries and
    /// 128 MB before, 406 lists of 5 000 arguments did it, and 32 with 48 MB while entries were as long as /proc gave them.
    #[test]
    fn a_few_long_command_lines_do_not_empty_the_cache() {
        let shapes = [vec!["x".to_string(); 5000], vec!["\"".to_string(); 5000], vec!["\"".repeat(10_000)], vec!["x".repeat(100); 100],
                      vec!["%01".repeat(128 << 10)], vec!["\\".repeat(128 << 10); 2], vec![String::new(); 10_000]];
        for (argv, used) in shapes.iter().flat_map(|a| [(a, false), (a, true)]) {
            let argv = short(argv.clone()); // once is enough
            let mut c = ArgvCache::new(20_000, 48 << 20);
            c.put("first", vec!["sh".into()], "exec");
            for i in 0..1000 {
                c.put(&i.to_string(), argv.clone(), "exec");
                if used {
                    c.fragment(&i.to_string());
                }
            }
            assert_eq!(c.bytes, c.d.values().map(esize).sum::<usize>());
            assert!(c.contains("first"), "{} arguments, referred to: {}, {} bytes", argv.len(), used, c.bytes);
        }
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
    fn a_long_command_line_is_shortened() {
        let len = |a: &[String]| a.iter().map(|x| x.len() + 1).sum::<usize>();
        let list = |a: &[&str]| -> Vec<String> { a.iter().map(|x| x.to_string()).collect() };
        // all of it where Laurel logs all of it, and a list of Laurel's with the mark in it
        let cut = [&vec!["x".to_string(); 2500][..], &["<<< Skipped: args=36675, bytes=110024 >>>".into()], &vec!["x".into(); 2500]].concat();
        for a in [vec!["x".repeat(LINE - 1)], list(&["sh", "-c", &"y".repeat(LINE - 7)]), vec!["z".into(); LINE / 2], cut, vec![]] {
            assert!(len(&a) <= LINE && short(a.clone()) == a);
        }
        // the longest arguments lose their middle, and no argument its place
        for x in ["x", "\u{62e}", "%01", "%d8a", "\"", "\u{10ffff}"] {
            for (before, after) in [(&["java", "-cp"][..], &["Main", "-v"][..]), (&["bash", "--rcfile"], &["/srv/tool.sh", "a b", ""]), (&["sh", "-c"], &[]), (&[], &[])] {
                for (n, more) in [(1, 0), (1, 1), (1, 2), (1, 3), (1, 4), (1, 5), (2, 6), (5, 7), (25, 0), (25, 1)] {
                    let long = "a".repeat(more) + &x.repeat(20_000 / x.len());
                    let a = [list(before), vec![long.clone(); n], list(after)].concat();
                    let s = short(a.clone());
                    let k = before.len();
                    assert_eq!((s.len(), &s[..k], &s[k + n..]), (a.len(), &a[..k], &a[k + n..]), "{} {} {}", x, n, more);
                    assert!(len(&s) <= LINE && len(&s) > LINE / 3, "{} {}: {}", x, n, len(&s));
                    for y in &s[k..k + n] {
                        let (p, q) = (y.find(MARK).unwrap(), y.find(" >>>").unwrap() + 4);
                        assert!(long.starts_with(&y[..p]) && long.ends_with(&y[q..]) && p > 120 && y.len() - q > 120, "{} {} {}", x, n, y);
                        let bytes = |x: &str| laurel_decode(x).len();
                        assert_eq!(y[p..q], format!("<<< Skipped: bytes={} >>>", bytes(&long) - bytes(&y[..p]) - bytes(&y[q..])));
                    }
                    assert_eq!(short(s.clone()), s); // as it is after a restart
                }
            }
        }
        // too many arguments: the ones in the middle
        for (n, x) in [(100_000, "-u"), (5_000, "-u"), (200, &"y".repeat(400)[..]), (30_000, "")] {
            let mut a = vec!["python3".to_string()];
            a.extend((0..n).map(|i| if x.is_empty() { String::new() } else { format!("{}{}", x, i) }));
            a.push("/srv/tool.py".into());
            let s = short(a.clone());
            let m = s.iter().position(|x| x.starts_with(MARK)).unwrap();
            assert!(len(&s) <= LINE && len(&s) > LINE - 800 && m > 9 && s.len() - m > 9, "{} {} {}", n, m, len(&s));
            let whole = x.len() < 300;
            assert!(!whole || a.starts_with(&s[..m]) && a.ends_with(&s[m + 1..]), "{} {}", n, m);
            let left = &a[m..a.len() - (s.len() - m - 1)];
            assert_eq!(s[m], format!("<<< Skipped: args={}, bytes={} >>>", left.len(), len(left)));
            assert_eq!(short(s.clone()), s);
        }
        // some more than have a place with 300 bytes each: what is shown of one is a little less, so that nothing or little is left out
        for (n, x, k) in (25..60).flat_map(|n| ["x", "%01", "\u{10ffff}"].map(|x| [296, 300, 304, 900].map(|k| (n, x, k)))).flatten() {
            let a: Vec<String> = (0..n).map(|i| format!("{}{}", i, x.repeat(k / x.len()))).collect();
            let s = short(a.clone());
            let m = s.iter().position(|x| x.starts_with(MARK));
            let end = m.map_or(0, |m| s.len() - m - 1);
            let left = &a[m.unwrap_or(n)..n - end];
            assert!(len(&s) <= LINE && s.len() == n - left.len() + usize::from(m.is_some()) && left.is_empty() == m.is_none(), "{} {} {}: {:?}", n, x, k, m);
            assert!(m.map_or(true, |m| s[m] == format!("<<< Skipped: args={}, bytes={} >>>", left.len(), left.iter().map(|a| laurel_decode(a).len() + 1).sum::<usize>())));
            let front = |i: usize| i.to_string() + x;
            assert!(s[..m.unwrap_or(n)].iter().enumerate().all(|(i, y)| y.starts_with(&front(i))) && s[s.len() - end..].iter().enumerate().all(|(i, y)| y.starts_with(&front(n - end + i))));
        }
        // of a line that goes on nobody knows the end
        for raw in [&b"sh\0-c\0read x"[..], &b"a\0".repeat(9000), &[b'y'; 50_000]] {
            let s = shown(raw, false);
            assert!(s.last().unwrap() == "<<< Skipped >>>" && s[0] == shown(raw, true)[0] && len(&s) <= LINE, "{}", s.len());
            assert_eq!(short(s.clone()), s);
        }
        // from an event, from /proc and from the file of an older version
        let (mut c, mut d) = (ArgvCache::new(9, 1 << 20), ArgvCache::new(9, 1 << 20));
        c.put("k", vec!["x".repeat(131_000)], "exec");
        d.load(&serde_json::json!([["k", ["x".repeat(131_000)], "exec"]]));
        assert!(c.fields("k") == d.fields("k") && c.fragment("k").unwrap().len() < 2 * LINE + 100);
        assert_eq!(short(vec!["x".repeat(131_000)]), shown(&[b'x'; 131_000], true));
    }

    /// However much came before its last use and behind it, between two saves: a restart after that knows it.
    #[test]
    fn a_command_line_in_use_between_two_saves() {
        fn save(c: &mut ArgvCache, file: &mut Vec<u8>) {
            let new = c.unsaved();
            c.append_to(&new, file).unwrap();
            c.appended(new.iter().map(|(k, _)| k));
        }
        for n in [40usize, 700, 9000] {
            let fill = |c: &mut ArgvCache, name: &str, twentieths: usize| {
                let part = (1 << 20) / (if n < 1000 { n + 330 } else { 2 * n + 300 }) / 20;
                (0..twentieths * part).for_each(|i| c.put(&format!("{}{}", name, i), vec!["x".repeat(n)], "exec"));
            };
            for (before, behind) in (0..8).flat_map(|b| (0..20).map(move |a| (b, a))) {
                let (mut c, mut file) = (ArgvCache::new(100_000, 1 << 20), Vec::new());
                c.put("daemon", vec!["d".into()], "exec");
                c.dump_to(usize::MAX, &mut file).unwrap();
                c.dumped(usize::MAX);
                fill(&mut c, "a", before);
                save(&mut c, &mut file);
                assert!(c.contains("daemon"));
                fill(&mut c, "b", behind);
                let there = c.d.contains_key("daemon");
                save(&mut c, &mut file);
                let mut d = ArgvCache::new(100_000, 1 << 20);
                assert!(d.read_from(&mut &file[..]).is_some());
                assert!(there && d.d.contains_key("daemon"), "{} bytes: {} and {} twentieths, {}", n, before, behind, there);
            }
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
