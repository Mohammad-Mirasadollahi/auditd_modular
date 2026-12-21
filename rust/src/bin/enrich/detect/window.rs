//! Counts over time with a fixed memory limit: the hits of each key within the last `win` seconds.
//!
//! The time is the event's own (its ID), not the clock: a log read again gives the same counts, and a busy enricher
//! does not stretch the window. Limits: at most `max_keys` keys and `cap` hits a key (16 bytes a hit). When the keys are
//! full, those without a hit in the window go first, then the quarter that was hit longest ago, so an attacker who
//! makes many keys costs a bounded amount of memory and, amortized, a constant time a hit.

use std::collections::{HashMap, HashSet, VecDeque};

pub(crate) struct Window {
    pub(crate) win: f64,
    max_keys: usize,
    cap: usize,
    m: HashMap<String, Slot>,
}

#[derive(Default)]
struct Slot {
    hits: VecDeque<(f64, u64)>,
    last: f64,
    fired: Option<f64>,
}

/// Hits of a key in the window: how many, and how many different items.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Count {
    pub(crate) hits: usize,
    pub(crate) distinct: usize,
}

/// An item as a number (FNV-1a): only compared for equality within one key.
pub(crate) fn item(s: &[u8]) -> u64 {
    s.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| (h ^ *b as u64).wrapping_mul(0x100_0000_01b3))
}

impl Slot {
    fn trim(&mut self, from: f64) {
        while self.hits.front().map_or(false, |h| h.0 < from) {
            self.hits.pop_front();
        }
    }
    fn count(&self) -> Count {
        Count { hits: self.hits.len(), distinct: self.hits.iter().map(|h| h.1).collect::<HashSet<_>>().len() }
    }
}

impl Window {
    pub(crate) fn new(win: f64, max_keys: usize, cap: usize) -> Window {
        Window { win, max_keys, cap, m: HashMap::new() }
    }

    fn make_room(&mut self, t: f64) {
        let from = t - self.win;
        self.m.retain(|_, s| s.last >= from);
        if self.m.len() < self.max_keys {
            return;
        }
        let mut times: Vec<f64> = self.m.values().map(|s| s.last).collect();
        times.sort_by(f64::total_cmp);
        let cut = times[times.len() / 4];
        self.m.retain(|_, s| s.last > cut);
    }

    /// One hit of `key` at time `t`: the number of hits in the window, this one included. Costs no walk over the hits.
    pub(crate) fn hit(&mut self, key: &str, t: f64, what: u64) -> usize {
        if !self.m.contains_key(key) {
            if self.m.len() >= self.max_keys {
                self.make_room(t);
            }
            self.m.insert(key.to_string(), Slot::default());
        }
        let (win, cap) = (self.win, self.cap);
        let s = self.m.get_mut(key).unwrap();
        s.trim(t - win);
        if s.hits.len() >= cap {
            s.hits.pop_front();
        }
        s.hits.push_back((t, what));
        s.last = t;
        s.hits.len()
    }

    /// The hits of `key` in the window that ends at `t`.
    pub(crate) fn count(&mut self, key: &str, t: f64) -> Count {
        let from = t - self.win;
        self.m.get_mut(key).map_or(Count::default(), |s| {
            s.trim(from);
            s.count()
        })
    }

    /// True once a window for a key: what is reported is the event that crossed the limit, not each one after it.
    pub(crate) fn fire(&mut self, key: &str, t: f64) -> bool {
        let win = self.win;
        match self.m.get_mut(key) {
            Some(s) if s.fired.map_or(true, |f| (t - f).abs() >= win) => {
                s.fired = Some(t);
                true
            }
            _ => false,
        }
    }

    pub(crate) fn forget(&mut self, key: &str) {
        self.m.remove(key);
    }
}

/// A map with a limit on its entries and on their age (seconds of event time).
pub(crate) struct Recent<K, V> {
    max: usize,
    ttl: f64,
    m: HashMap<K, (f64, V)>,
}

impl<K: std::hash::Hash + Eq, V> Recent<K, V> {
    pub(crate) fn new(max: usize, ttl: f64) -> Recent<K, V> {
        Recent { max, ttl, m: HashMap::new() }
    }

    pub(crate) fn put(&mut self, k: K, t: f64, v: V) {
        if self.m.len() >= self.max && !self.m.contains_key(&k) {
            let ttl = self.ttl;
            self.m.retain(|_, e| (t - e.0).abs() <= ttl);
            if self.m.len() >= self.max {
                let mut times: Vec<f64> = self.m.values().map(|e| e.0).collect();
                times.sort_by(f64::total_cmp);
                let cut = times[times.len() / 4];
                self.m.retain(|_, e| e.0 > cut);
            }
        }
        self.m.insert(k, (t, v));
    }

    pub(crate) fn get<Q: ?Sized + std::hash::Hash + Eq>(&self, k: &Q, t: f64) -> Option<(f64, &V)>
    where K: std::borrow::Borrow<Q> {
        self.m.get(k).filter(|e| (t - e.0).abs() <= self.ttl).map(|e| (e.0, &e.1))
    }

    pub(crate) fn take<Q: ?Sized + std::hash::Hash + Eq>(&mut self, k: &Q, t: f64) -> Option<V>
    where K: std::borrow::Borrow<Q> {
        self.m.remove(k).filter(|e| (t - e.0).abs() <= self.ttl).map(|e| e.1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_within_the_window_only() {
        let mut w = Window::new(10.0, 8, 100);
        for i in 0..5 {
            w.hit("a", i as f64, i % 2);
        }
        assert_eq!(w.count("a", 4.0), Count { hits: 5, distinct: 2 });
        assert_eq!(w.count("a", 12.5), Count { hits: 2, distinct: 2 });
        assert_eq!(w.count("a", 100.0).hits, 0);
        assert_eq!(w.count("none", 1.0).hits, 0);
        assert_eq!(w.hit("a", 101.0, 1), 1);
        assert!(w.fire("a", 101.0) && !w.fire("a", 105.0) && w.fire("a", 111.0));
        assert!(!w.fire("none", 1.0));
    }

    #[test]
    fn memory_stays_bounded() {
        let mut w = Window::new(1e9, 100, 10);
        for i in 0..10_000 {
            w.hit(&format!("k{}", i), i as f64, 0);
            assert!(w.m.len() <= 100);
        }
        // same time for every key: no key is older than another, the map still does not grow
        let mut w = Window::new(10.0, 100, 10);
        for i in 0..1000 {
            w.hit(&format!("k{}", i), 5.0, 0);
            assert!(w.m.len() <= 100);
        }
        for _ in 0..1000 {
            w.hit("one", 5.0, 0);
        }
        assert_eq!(w.count("one", 5.0).hits, 10);
        let mut r: Recent<u32, ()> = Recent::new(50, 1e9);
        for i in 0..1000 {
            r.put(i, 1.0, ());
            assert!(r.m.len() <= 50);
        }
    }
}
