//! The enricher: its state and the lookup of a command line, shared by the two paths:
//! fast.rs (the raw line, see main.rs) and reference.rs (the parsed event).

mod fast;
mod reference;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use serde_json::{Map, Value};
use crate::argv_cache::ArgvCache;
use crate::fastmap::FastMap;
use crate::file_drop::DropReader;
use crate::procfs::{CommCheck, read_proc};
use crate::tables::{load_tables, Tables};
use fast::Re;

pub(crate) enum Res {
    New(Vec<u8>),
    Slow,
}

pub(crate) struct Enricher {
    t: Tables,
    re: std::rc::Rc<Re>,
    pub(crate) cache: ArgvCache,
    ev_frags: FastMap<Vec<u8>, std::rc::Rc<Vec<u8>>>,
    ck: Vec<u8>,
    proc_max_age: f64,
    pub(crate) stats: BTreeMap<String, u64>,
    drop: DropReader,
    /// set by the reference path for a line the enricher itself drops (a 32-bit socketcall that is none of the cases)
    pub(crate) drop_line: bool,
    /// First start, learning the command lines of the old log: no file of an old event is opened (EventID 29)
    pub(crate) learning: bool,
}

/// A lazily computed lookup argument (pid or comm), like the Python version's callables.
enum Lazy<'a, T> {
    Val(T),
    F(Box<dyn Fn() -> T + 'a>),
}

impl<'a, T: Clone> Lazy<'a, T> {
    fn get(&self) -> T {
        match self {
            Lazy::Val(v) => v.clone(),
            Lazy::F(f) => f(),
        }
    }
}

impl Enricher {
    pub(crate) fn new(cache_entries: usize, cache_mb: usize, proc_max_age: f64) -> Enricher {
        Enricher {
            t: load_tables(),
            re: std::rc::Rc::new(Re::new()),
            cache: ArgvCache::new(cache_entries, cache_mb << 20),
            ev_frags: FastMap::default(),
            ck: Vec::new(),
            proc_max_age,
            stats: BTreeMap::new(),
            drop: DropReader::new(),
            drop_line: false,
            learning: false,
        }
    }


    fn stat(&mut self, k: &str) {
        if let Some(v) = self.stats.get_mut(k) {
            *v += 1;
        } else {
            self.stats.insert(k.to_string(), 1);
        }
    }

    fn own_argv(ev: &Map<String, Value>) -> Option<Vec<String>> {
        for (rec, f) in [("EXECVE", "ARGV"), ("PROCTITLE", "ARGV")] {
            if let Some(a) = ev.get(rec).and_then(|r| r.as_object()).and_then(|r| r.get(f)).and_then(|a| a.as_array()) {
                // a list with anything but strings is not a command line (the Python version could not join it)
                return if a.iter().all(|x| x.is_string()) {
                    Some(a.iter().map(|x| x.as_str().unwrap().to_string()).collect())
                } else {
                    None
                };
            }
        }
        None
    }

    /// Cache key of the entry for an event ID, after reading /proc if needed; None when unknown.
    fn lookup(&mut self, eid: &str, pid: &Lazy<Option<i64>>, comm: &Lazy<CommCheck>, recent: bool) -> bool {
        if self.cache.contains(eid) {
            return true;
        }
        if recent {
            if let Some(p) = pid.get() {
                let c = comm.get();
                if let Some(argv) = read_proc(p, &c) {
                    self.cache.put(eid, argv, "proc");
                    return self.cache.contains(eid);
                }
            }
        }
        false
    }
}
