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
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};
use auditd_modular::audit_text;

/// Files that programs append to. Those of less, fish, node and redis-cli are written anew in another order each time.
const FILES: &[&str] = &[".bash_history", ".zsh_history", ".python_history", ".mysql_history", ".psql_history"];
const EVERY: Duration = Duration::from_secs(2);
const MAX_SIZE: u64 = 8 << 20;
/// A file cut from the top that keeps this many lines was shortened by its shell
const TRIMMED: usize = 500;

#[derive(Clone, PartialEq, Debug)]
pub(crate) enum State {
    Missing,
    Link(Vec<u8>),
    /// not a file, or too large to compare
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

fn sign(p: &Path) -> Sign {
    let m = std::fs::symlink_metadata(p).ok()?;
    Some((m.dev(), m.ino(), m.size(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec()))
}

pub(crate) fn state(p: &Path) -> State {
    match std::fs::symlink_metadata(p) {
        Err(_) => State::Missing,
        Ok(m) if m.file_type().is_symlink() => State::Link(std::fs::read_link(p).map(|l| l.as_os_str().as_encoded_bytes().to_vec()).unwrap_or_default()),
        Ok(m) if !m.is_file() || m.len() > MAX_SIZE => State::Other,
        Ok(_) => std::fs::read(p).map_or(State::Other, |d| State::Lines(lines(&d))),
    }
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
    if n.len() >= TRIMMED && (1..o.len()).any(|k| o.len() - k <= n.len() && n.starts_with(&o[k..])) {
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

pub(crate) fn watch(tx: Sender<String>) {
    let mut seen: HashMap<(String, String), Watched> = HashMap::new();
    let mut users = Vec::new();
    let mut read: Option<Instant> = None;
    loop {
        let first = read.is_none();
        if read.map_or(true, |t| t.elapsed() > Duration::from_secs(60)) {
            read = Some(Instant::now());
            users = homes(&std::fs::read_to_string("/etc/passwd").unwrap_or_default());
        }
        for (user, home) in &users {
            // a home that is not there (not mounted) says nothing about its files
            if !Path::new(home).is_dir() {
                continue;
            }
            for f in FILES {
                let file = format!("{}/{}", home, f);
                let p = Path::new(&file);
                let now = sign(p);
                let tell = |what: String| tx.send(format!("HISTORY_FILE {} user={} file={}", what, audit_text(user.as_bytes()), audit_text(file.as_bytes()))).is_ok();
                let Some(w) = seen.get_mut(&(user.clone(), file.clone())) else {
                    let state = state(p);
                    // linked away before the watcher started: told at each start
                    if let (true, State::Link(_)) = (first, &state) {
                        lost(&State::Missing, &state).map(&tell);
                    }
                    seen.insert((user.clone(), file.clone()), Watched { sign: now, state, moving: false });
                    continue;
                };
                if now != w.sign {
                    w.sign = now;
                    // gone or a link is told at once; a file may still be being written
                    w.moving = now.is_some();
                    if now.is_some() && !matches!(state(p), State::Link(_)) {
                        continue;
                    }
                } else if !w.moving {
                    continue;
                }
                w.moving = false;
                let new = state(p);
                if let Some(what) = lost(&w.state, &new) {
                    if !tell(what) {
                        return;
                    }
                }
                w.state = new;
            }
        }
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

    #[test]
    fn login_users() {
        let p = "root:x:0:0::/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\nal:x:1000:1000::/home/al/:/bin/zsh\nx:x:1001:1::/home/x:/bin/false\n";
        assert_eq!(homes(p), vec![("root".into(), "/root".into()), ("al".into(), "/home/al".into())]);
    }
}
