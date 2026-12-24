//! DET-133: a program that sent much more to another host than it got from there, within an hour, over any number of
//! connections and processes. The difference counts, not a ratio: a download is no upload, and a server that answers with rubbish has to
//! send as much as it steals.

use std::collections::{HashMap, VecDeque};
use auditd_modular::told::number;

const SLICE: u64 = 300;
const SLICES: u64 = 12;
const MAX: usize = 8192;

#[derive(Default)]
struct Sent {
    /// (number of the five minutes, sent, received)
    slices: VecDeque<(u64, u64, u64)>,
    /// told up to this difference; the next time at ten times as much
    limit: u64,
}

pub(crate) struct Uploads {
    large: u64,
    /// number of (program, peer)
    all: HashMap<u64, Sent>,
}

impl Uploads {
    pub(crate) fn new(large: u64) -> Uploads {
        Uploads { large, all: HashMap::new() }
    }

    /// Some((sent, received)) of the last hour when it became too much. `now`: seconds.
    pub(crate) fn add(&mut self, program: &str, peer: &str, sent: u64, received: u64, now: u64) -> Option<(u64, u64)> {
        let slice = now / SLICE;
        if self.all.len() >= MAX {
            self.all.retain(|_, s| s.slices.back().map_or(false, |x| x.0 + SLICES > slice));
            if self.all.len() >= MAX {
                // the smallest: a flood of small ones must not hide a large one
                let mut v: Vec<u64> = self.all.values().map(|s| s.slices.iter().map(|x| x.1).sum()).collect();
                v.sort_unstable();
                let half = v[MAX / 2];
                self.all.retain(|_, s| s.slices.iter().map(|x| x.1).sum::<u64>() > half);
            }
        }
        let s = self.all.entry(number((program, peer))).or_default();
        match s.slices.back_mut() {
            Some(x) if x.0 == slice => {
                x.1 += sent;
                x.2 += received;
            }
            _ => s.slices.push_back((slice, sent, received)),
        }
        while s.slices.front().map_or(false, |x| x.0 + SLICES <= slice) {
            s.slices.pop_front();
        }
        let (out, back) = s.slices.iter().fold((0, 0), |a, x| (a.0 + x.1, a.1 + x.2));
        let more = out.saturating_sub(back);
        if more < self.large {
            s.limit = 0;
            return None;
        }
        if more < s.limit {
            return None;
        }
        s.limit = more.saturating_mul(10);
        Some((out, back))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn many_small_sends_are_one_large_upload() {
        let mut u = Uploads::new(50_000_000);
        let mut told = Vec::new();
        for i in 0..60 {
            told.extend(u.add("/tmp/x", "192.0.2.7", 1_000_000, 1000, 10_000 + i * 30));
        }
        assert_eq!(told.len(), 1);
        assert!(told[0].0 >= 50_000_000 && told[0].0 < 52_000_000);
        // over a day: not here (the sums of phase 2)
        let mut u = Uploads::new(50_000_000);
        assert!((0..100).all(|i| u.add("/tmp/x", "192.0.2.7", 1_000_000, 0, i * 900).is_none()));
    }

    #[test]
    fn downloads_and_exchanges_are_none() {
        let mut u = Uploads::new(50_000_000);
        assert!(u.add("a", "b", 80_000_000, 90_000_000, 0).is_none());
        assert!(u.add("a", "c", 60_000_000, 0, 0).is_some());
        assert!(u.add("a", "c", 60_000_000, 0, 10).is_none());
        assert!(u.add("a", "c", 600_000_000, 0, 20).is_some());
        // another peer, another program
        assert!(u.add("a", "d", 60_000_000, 0, 0).is_some() && u.add("b", "c", 60_000_000, 0, 0).is_some());
    }

    #[test]
    fn a_flood_does_not_hide_a_large_one() {
        let mut u = Uploads::new(50_000_000);
        u.add("x", "y", 40_000_000, 0, 0);
        for i in 0..20_000 {
            u.add("x", &i.to_string(), 100, 0, 1);
        }
        assert!(u.add("x", "y", 11_000_000, 0, 2).is_some());
        assert!(u.all.len() <= MAX);
    }
}
