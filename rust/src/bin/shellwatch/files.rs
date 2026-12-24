//! The history files themselves: what was lost, however it was done (rm, `> file`, an editor, mmap, a rename, a program of
//! one's own). Every two seconds each file is looked at (lstat); when it changed, its lines are compared with those of the
//! last look, kept as hashes only. Appending is what shells do, and shortening from the top to 500 lines or more is what
//! HISTFILESIZE does; any other loss is a record, which has numbers and never the text of a line:
//!   auditd-modular-shellwatch HISTORY_FILE action=lines_removed user="alice" file="/home/alice/.bash_history" removed=3 left=120 added=0
//! Who did it is in the audit events of the file (DET-060); the enricher joins the two.
//! Runs in a thread of its own: a home directory on a network file system that does not answer stops nothing else.
//! Source: bash(1) HISTFILESIZE https://man7.org/linux/man-pages/man1/bash.1.html (default: the value of HISTSIZE, 500).

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};
use auditd_modular::audit_text;
use auditd_modular::process::read_text;

/// Files that programs append to. Those of less, fish, node and redis-cli are written anew in another order each time.
const FILES: &[&str] = &[".bash_history", ".zsh_history", ".python_history", ".mysql_history", ".psql_history"];
const EVERY: Duration = Duration::from_secs(2);
const MAX_SIZE: u64 = 8 << 20;
/// The hashes of so many lines are kept for the files of one user: an own file with millions of empty lines must not fill the memory
const MAX_LINES: usize = 500_000;
/// A file cut from the top that keeps this many lines was shortened by its shell
const TRIMMED: usize = 500;

#[derive(Clone, PartialEq, Debug)]
pub(crate) enum State {
    Missing,
    Link(Vec<u8>),
    /// not a file, or too large to compare, or with too many lines
    Other,
    Lines(Vec<u64>),
}

fn hash(l: &[u8]) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    l.hash(&mut h);
    h.finish()
}

fn lines(data: &[u8]) -> Vec<u64> {
    let d = data.strip_suffix(b"\n").unwrap_or(data);
    if d.is_empty() { Vec::new() } else { d.split(|c| *c == b'\n').map(hash).collect() }
}

/// What tells that a file has changed
type Sign = Option<(u64, u64, u64, i64, i64, i64, i64)>;

fn sign(m: &std::fs::Metadata) -> Sign {
    Some((m.dev(), m.ino(), m.size(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec()))
}

/// `room`: so many lines may be kept.
fn state(p: &Path, room: usize) -> State {
    match std::fs::symlink_metadata(p) {
        Err(_) => State::Missing,
        Ok(m) if m.file_type().is_symlink() => State::Link(std::fs::read_link(p).map(|l| l.as_os_str().as_encoded_bytes().to_vec()).unwrap_or_default()),
        Ok(m) if !m.is_file() || m.len() > MAX_SIZE => State::Other,
        Ok(_) => match std::fs::read(p) {
            Ok(d) if d.iter().filter(|c| **c == b'\n').count() <= room => State::Lines(lines(&d)),
            _ => State::Other,
        },
    }
}

/// `new` begins with the end of `old`, which lost some of its first lines: the longest such piece is found with one pass over each (the failure
/// function of Knuth, Morris and Pratt), whatever is in the files.
fn cut_from_top(old: &[u64], new: &[u64]) -> bool {
    let mut back = vec![0u32; new.len()];
    // the length of the longest piece at the start of `new` that ends here
    let next = |back: &[u32], mut n: usize, h: u64| loop {
        if n < new.len() && new[n] == h {
            return n + 1;
        }
        if n == 0 {
            return 0;
        }
        n = back[n - 1] as usize;
    };
    let mut n = 0;
    for i in 1..new.len() {
        n = next(&back, n, new[i]);
        back[i] = n as u32;
    }
    old.iter().skip(1).fold(0, |n, h| next(&back, n, *h)) > 0
}

/// "action=... removed=.. left=.. added=..": what the change from `old` to `new` took away; None for the work of a shell.
pub(crate) fn lost(old: &State, new: &State) -> Option<String> {
    let had = match old { State::Lines(l) => l.len(), _ => 0 };
    let (o, n) = match (old, new) {
        (a, b) if a == b => return None,
        (_, State::Link(t)) => return Some(format!("action=linked target={} removed={}", audit_text(t), had)),
        (State::Lines(_), State::Missing) => return Some(format!("action=file_deleted removed={}", had)),
        (State::Lines(_), State::Other) => return Some(format!("action=replaced removed={}", had)),
        (State::Lines(o), State::Lines(n)) => (o, n),
        _ => return None,
    };
    if n.starts_with(o) {
        return None;
    }
    if n.is_empty() {
        return Some(format!("action=emptied removed={} left=0", o.len()));
    }
    // cut from the top, and perhaps appended to
    if n.len() >= TRIMMED && cut_from_top(o, n) {
        return None;
    }
    let mut count: HashMap<u64, i64> = HashMap::new();
    n.iter().for_each(|h| *count.entry(*h).or_default() += 1);
    let removed = o.iter().filter(|h| { let c = count.entry(**h).or_default(); *c -= 1; *c < 0 }).count();
    let added = n.len() + removed - o.len();
    Some(format!("action={} removed={} left={} added={}", if removed > 0 { "lines_removed" } else { "lines_inserted" }, removed, o.len() - removed, added))
}

/// (user, home) of root and of the accounts with a login shell.
pub(crate) fn homes(passwd: &str) -> Vec<(String, String)> {
    accounts(passwd, true)
}

/// With `login_only` false: every account (a shell can run as a service user too).
pub(crate) fn accounts(passwd: &str, login_only: bool) -> Vec<(String, String)> {
    passwd.lines().filter_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        let uid: u32 = f.get(2)?.parse().ok()?;
        let (home, shell) = (f.get(5)?, f.get(6)?);
        let login = !shell.ends_with("nologin") && !shell.ends_with("false");
        ((!login_only || (uid == 0 || (1000..65534).contains(&uid)) && login) && home.len() > 1 && home.starts_with('/')).then(|| (f[0].to_string(), home.trim_end_matches('/').to_string()))
    }).collect()
}

struct Watched {
    sign: Sign,
    state: State,
    /// changed at the last look: read once it stands still
    moving: bool,
}

/// One user's files.
struct Home {
    user: String,
    dir: String,
    /// that of the directory at the last look; None: a file may have been made in it since, and its times would not tell
    sign: Sign,
    files: Vec<(String, Option<Watched>)>,
}

/// An entry that is made or renamed changes the times of its directory; of two changes in one moment only the first may show
/// (inode(7) https://man7.org/linux/man-pages/man7/inode.7.html, the kernel's clock for this has ticks of some milliseconds).
const SETTLED: Duration = Duration::from_secs(1);

impl Home {
    fn new(user: String, dir: String) -> Home {
        let files = FILES.iter().map(|f| (format!("{}/{}", dir, f), None)).collect();
        Home { user, dir, sign: None, files }
    }

    /// The records of what was lost since the last look. `start`: the watcher has just started.
    fn look(&mut self, start: bool) -> Vec<String> {
        // a home that is not there (not mounted) says nothing about its files
        let Some(m) = std::fs::metadata(&self.dir).ok().filter(|m| m.is_dir()) else {
            self.sign = None;
            return Vec::new();
        };
        // what was not there is not there now
        let same = self.sign.is_some() && self.sign == sign(&m);
        let changed = m.modified().ok().max(SystemTime::UNIX_EPOCH.checked_add(Duration::new(m.ctime().max(0) as u64, m.ctime_nsec() as u32)));
        let settled = changed.and_then(|t| SystemTime::now().duration_since(t).ok()).map_or(false, |d| d > SETTLED);
        self.sign = if settled { sign(&m) } else { None };
        let mut out = Vec::new();
        for i in 0..self.files.len() {
            if same && self.files[i].1.as_ref().map_or(false, |w| w.sign.is_none() && !w.moving) {
                continue;
            }
            let room = MAX_LINES - self.files.iter().enumerate().filter(|f| f.0 != i).filter_map(|f| f.1 .1.as_ref()).map(|w| w.state.lines()).sum::<usize>().min(MAX_LINES);
            let (file, w) = &mut self.files[i];
            let what = Self::file(Path::new(&file), w, room, start);
            out.extend(what.map(|what| format!("HISTORY_FILE {} user={} file={}", what, audit_text(self.user.as_bytes()), audit_text(file.as_bytes()))));
        }
        out
    }

    fn file(p: &Path, w: &mut Option<Watched>, room: usize, start: bool) -> Option<String> {
        let m = std::fs::symlink_metadata(p).ok();
        let now = m.as_ref().and_then(sign);
        let Some(w) = w else {
            let state = state(p, room);
            // linked away before the watcher started: told at each start
            let told = if start && matches!(state, State::Link(_)) { lost(&State::Missing, &state) } else { None };
            *w = Some(Watched { sign: now, state, moving: false });
            return told;
        };
        if now != w.sign {
            w.sign = now;
            // gone or a link is told at once; a file may still be being written
            w.moving = now.is_some();
            if m.map_or(false, |m| !m.file_type().is_symlink()) {
                return None;
            }
        } else if !w.moving {
            return None;
        }
        w.moving = false;
        let old = std::mem::replace(&mut w.state, state(p, room));
        lost(&old, &w.state)
    }
}

impl State {
    fn lines(&self) -> usize {
        match self { State::Lines(l) => l.len(), _ => 0 }
    }
}

pub(crate) fn watch(tell: impl Fn(&str)) {
    let mut all: Vec<Home> = Vec::new();
    let mut read: Option<Instant> = None;
    loop {
        let start = read.is_none();
        if read.map_or(true, |t| t.elapsed() > Duration::from_secs(60)) {
            read = Some(Instant::now());
            // what a file held is still known when the list of the users cannot be read for once
            if let Ok(passwd) = read_text("/etc/passwd") {
                let mut old = std::mem::take(&mut all);
                for (user, dir) in homes(&passwd) {
                    let known = old.iter().position(|h| h.user == user && h.dir == dir).map(|i| old.swap_remove(i));
                    all.push(known.unwrap_or_else(|| Home::new(user, dir)));
                }
            }
        }
        all.iter_mut().flat_map(|h| h.look(start)).for_each(|r| tell(&r));
        std::thread::sleep(EVERY);
    }
}

/// The last line of a history file (HISTCONTROL=ignoredups compares with it).
pub(crate) fn last_line(p: &str) -> Option<Vec<u8>> {
    let m = std::fs::symlink_metadata(p).ok()?;
    if !m.is_file() || m.len() > MAX_SIZE {
        return None;
    }
    let d = std::fs::read(p).ok()?;
    d.strip_suffix(b"\n").unwrap_or(&d).rsplit(|c| *c == b'\n').next().map(|l| l.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changes() {
        let l = |s: &str| State::Lines(lines(s.as_bytes()));
        let d = |a: &str, b: &str| lost(&l(a), &l(b));
        assert_eq!(d("a\nb\n", "a\nb\nc\n"), None);
        assert_eq!(d("", "a\n"), None);
        assert_eq!(d("a\nb\n", "").unwrap(), "action=emptied removed=2 left=0");
        assert_eq!(d("a\nb\nc\n", "a\nc\nd\n").unwrap(), "action=lines_removed removed=1 left=2 added=1");
        assert_eq!(d("a\nb\na\n", "a\nb\n").unwrap(), "action=lines_removed removed=1 left=2 added=0");
        assert_eq!(d("a\nb\n", "b\n").unwrap(), "action=lines_removed removed=1 left=1 added=0"); // cut from the top, too short
        assert_eq!(d("a\nb\n", "x\na\nb\n").unwrap(), "action=lines_inserted removed=0 left=2 added=1");
        // HISTFILESIZE: the oldest lines go, new ones come
        let many = |a: usize, b: usize| (a..b).map(|i| format!("{}\n", i)).collect::<String>();
        assert_eq!(d(&many(0, 500), &many(3, 503)), None);
        assert!(d(&many(0, 700), &many(400, 700)).is_some());
        assert_eq!(lost(&l("a\n"), &State::Missing).unwrap(), "action=file_deleted removed=1");
        assert_eq!(lost(&l("a\n"), &State::Link(b"/dev/null".to_vec())).unwrap(), "action=linked target=\"/dev/null\" removed=1");
        assert_eq!(lost(&State::Missing, &l("a\n")), None);
    }

    /// The same answer as trying every piece, and in no time for a file that would take that for minutes.
    #[test]
    fn cut_at_the_top() {
        let slow = |o: &[u64], n: &[u64]| (1..o.len()).any(|k| o.len() - k <= n.len() && n.starts_with(&o[k..]));
        // all texts of up to 5 lines of two kinds
        let all: Vec<Vec<u64>> = (0..=5u32).flat_map(|len| (0..1u32 << len).map(move |x| (0..len).map(|i| (x >> i & 1) as u64).collect())).collect();
        for o in &all {
            for n in &all {
                assert_eq!(cut_from_top(o, n), slow(o, n), "{:?} {:?}", o, n);
            }
        }
        let (mut o, n) = (vec![1u64; 400_000], vec![1u64; 400_000]);
        *o.last_mut().unwrap() = 2;
        let t = Instant::now();
        assert!(lost(&State::Lines(o), &State::Lines(n)).unwrap().starts_with("action=lines_removed removed=1 ") && t.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn a_home() {
        let dir = std::env::temp_dir().join(format!("amod-home-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (f, g) = (dir.join(".bash_history"), dir.join(".zsh_history"));
        std::fs::write(&f, "a\nb\n").unwrap();
        let mut h = Home::new("al".into(), dir.to_str().unwrap().into());
        assert!(h.look(true).is_empty() && h.sign.is_none()); // made just now: a file could follow in the same moment
        // written: compared when it stands still
        std::fs::write(&f, "a\n").unwrap();
        assert!(h.look(false).is_empty());
        let r = h.look(false);
        assert!(r.len() == 1 && r[0].starts_with("HISTORY_FILE action=lines_removed removed=1 left=1 added=0 user=\"al\" file="), "{:?}", r);
        // a file of its own that is new, after the directory was left alone for a while
        std::thread::sleep(SETTLED + Duration::from_millis(100));
        assert!(h.look(false).is_empty() && h.sign.is_some());
        std::os::unix::fs::symlink("/dev/null", &g).unwrap();
        assert!(h.look(false)[0].starts_with("HISTORY_FILE action=linked target=\"/dev/null\" removed=0 "));
        assert!(h.sign.is_none());
        std::fs::remove_file(&f).unwrap();
        assert!(h.look(false)[0].starts_with("HISTORY_FILE action=file_deleted removed=1 "));
        // too many lines for one user: told once, like a file that is too large
        std::fs::remove_file(&g).unwrap();
        std::fs::write(&f, "a\n").unwrap();
        (0..3).for_each(|_| assert!(h.look(false).is_empty()));
        std::fs::write(&g, "\n".repeat(MAX_LINES)).unwrap();
        assert_eq!((h.look(false), h.look(false)), (vec![], vec![]));
        assert_eq!(h.files[1].1.as_ref().unwrap().state, State::Other);
        std::fs::write(&g, "\n".repeat(MAX_LINES - 1)).unwrap();
        assert_eq!((h.look(false), h.look(false)), (vec![], vec![]));
        assert_eq!(h.files[1].1.as_ref().unwrap().state.lines(), MAX_LINES - 1);
        std::fs::write(&f, "a\nb\n").unwrap();
        h.look(false);
        assert!(h.look(false)[0].starts_with("HISTORY_FILE action=replaced removed=1 "));
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(h.look(false).is_empty()); // not mounted
    }

    #[test]
    fn login_users() {
        let p = "root:x:0:0::/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\nal:x:1000:1000::/home/al/:/bin/zsh\nx:x:1001:1::/home/x:/bin/false\n";
        assert_eq!(homes(p), vec![("root".into(), "/root".into()), ("al".into(), "/home/al".into())]);
    }
}
