//! Cache of command lines by event ID, with the JSON fragments spliced into events.

use std::collections::BTreeMap;
use std::io::Write;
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
}

pub(crate) struct ArgvCache {
    limit: usize,
    max_bytes: usize,
    pub(crate) d: FastMap<std::rc::Rc<str>, Entry>,
    order: BTreeMap<u64, std::rc::Rc<str>>,
    seq: u64,
    pub(crate) bytes: usize,
    pub(crate) changes: u64,
}

const OVERHEAD: usize = 250;

fn esize(e: &Entry) -> usize {
    match (&e.frag, &e.argv) {
        (Some(f), _) => f.len() + OVERHEAD,
        // characters, not bytes, as the Python version counted them (same eviction order)
        (None, Some(a)) => a.iter().map(|s| s.chars().count()).sum::<usize>() + 65 * a.len() + OVERHEAD,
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
    f
}

impl ArgvCache {
    pub(crate) fn new(limit: usize, max_bytes: usize) -> ArgvCache {
        ArgvCache { limit, max_bytes, d: FastMap::default(), order: BTreeMap::new(), seq: 0, bytes: 0, changes: 0 }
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
            let (&s, _) = self.order.iter().next().unwrap();
            let k = self.order.remove(&s).unwrap();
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
        if let Some(old) = self.d.remove(k) {
            self.bytes -= esize(&old);
            self.order.remove(&old.seq);
        }
        self.seq += 1;
        let e = Entry { argv: Some(argv), source: source.into(), frag: None, seq: self.seq };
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
        let after = esize(e);
        self.bytes = self.bytes + after - before;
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
    /// (a JSON tree of 7 500 entries of 8 kB held twice the cache at every save). The ARGV array of a built entry
    /// is cut from its fragment: inside a JSON string every quote is escaped, so the first `],"ARGV_STR":` is the
    /// end of the array.
    pub(crate) fn dump_to<W: Write>(&mut self, n: usize, w: &mut W) -> std::io::Result<()> {
        self.changes = 0;
        let skip = self.order.len().saturating_sub(n);
        let mut row = Vec::with_capacity(16 << 10);
        w.write_all(b"[")?;
        let mut first = true;
        for k in self.order.values().skip(skip) {
            let e = &self.d[&**k];
            row.clear();
            row.extend_from_slice(if first { b"[" } else { b",[" });
            js_str(&mut row, k);
            row.push(b',');
            if let Some(a) = &e.argv {
                row.push(b'[');
                for (i, x) in a.iter().enumerate() {
                    if i > 0 {
                        row.push(b',');
                    }
                    js_str(&mut row, x);
                }
                row.push(b']');
            } else if let Some(f) = &e.frag {
                const HEAD: &[u8] = b",\"ARGV\":";
                match memchr::memmem::find(f, b"],\"ARGV_STR\":") {
                    Some(end) if f.starts_with(HEAD) => row.extend_from_slice(&f[HEAD.len()..end + 1]),
                    _ => continue,
                }
            } else {
                continue;
            }
            row.push(b',');
            js_str(&mut row, &e.source);
            row.push(b']');
            w.write_all(&row)?;
            first = false;
        }
        w.write_all(b"]")
    }

    pub(crate) fn load(&mut self, rows: &Value) {
        for r in rows.as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
            if let (Some(k), Some(argv), Some(src)) = (r.get(0).and_then(|v| v.as_str()), r.get(1).and_then(|v| v.as_array()),
                                                      r.get(2).and_then(|v| v.as_str())) {
                if argv.iter().all(|a| a.is_string()) {
                    self.put(k, argv.iter().map(|a| a.as_str().unwrap().to_string()).collect(), src);
                }
            }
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
}
