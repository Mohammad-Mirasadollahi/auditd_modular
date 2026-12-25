//! What was told already: the same of the same object is not told again for a while. Only a number is kept of each, so a long name or command line takes no
//! more memory than a short one. The numbers are made with a key that each start of the program chooses anew: nobody can prepare a text that has the number
//! of another one.

use std::collections::hash_map::{DefaultHasher, RandomState};
use std::collections::HashMap;
use std::hash::{BuildHasher, Hash};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const MAX: usize = 8192;

fn keys() -> &'static RandomState {
    static KEYS: OnceLock<RandomState> = OnceLock::new();
    KEYS.get_or_init(RandomState::new)
}

pub fn hasher() -> DefaultHasher {
    keys().build_hasher()
}

/// The number of something as long as this program runs.
pub fn number(of: impl Hash) -> u64 {
    keys().hash_one(of)
}

/// The number of each, and until when it is not told again.
#[derive(Default)]
pub struct Told(HashMap<u64, Instant>);

impl Told {
    /// true: tell it. The next time after `quiet`.
    pub fn first(&mut self, what: impl Hash, quiet: Duration) -> bool {
        let (k, now) = (number(what), Instant::now());
        if self.0.get(&k).map_or(false, |until| now < *until) {
            return false;
        }
        if self.0.len() >= MAX {
            self.0.retain(|_, until| now < *until);
            if self.0.len() >= MAX {
                self.0.clear();
            }
        }
        self.0.insert(k, now + quiet);
        true
    }

    /// It was told, and is not told again now.
    pub fn has(&self, what: impl Hash) -> bool {
        self.0.get(&number(what)).map_or(false, |until| Instant::now() < *until)
    }

    /// It could not be told after all: the next time is the first one.
    pub fn not_yet(&mut self, what: impl Hash) {
        self.0.remove(&number(what));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn once_in_a_while() {
        let (mut t, long) = (Told::default(), Duration::from_secs(60));
        assert!(!t.has(("a", 1)) && t.first(("a", 1), long) && t.has(("a", 1)) && !t.first(("a", 1), long) && t.first(("a", 2), long) && t.first("a", long));
        assert!(t.first("soon", Duration::ZERO) && !t.has("soon") && t.first("soon", long) && !t.first("soon", long));
        t.not_yet("soon");
        assert!(t.first("soon", long) && !t.first("soon", long));
        (0..MAX as u32 * 3).for_each(|i| { t.first(i, long); });
        assert!(t.0.len() <= MAX && t.first(("a", 1), long));
    }
}
