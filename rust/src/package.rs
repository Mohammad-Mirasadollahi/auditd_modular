//! Whether a program belongs to an installed package (DET-129): a scan or a list of processes by a program that nothing
//! installed is a stronger sign than one by a packaged tool.
//!
//! dpkg: the paths of /var/lib/dpkg/info/*.list, as hashes (8 bytes a path, one list for all threads of a watcher), read when a
//! finding needs them and again when the directory changed (not more than once a minute). Without dpkg (RPM, Alpine) the
//! directories that only packages fill (/usr/bin, /usr/lib, ..., not /usr/local) stand for the answer: weaker, a program copied there
//! counts as packaged. Snaps are read-only images of a package. The content of a packaged file is not compared.
//! Sources: dpkg(1) FILES https://man7.org/linux/man-pages/man1/dpkg.1.html, dpkg-query(1)
//! https://man7.org/linux/man-pages/man1/dpkg-query.1.html (--search), merged /usr https://wiki.debian.org/UsrMerge.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

/// FNV-1a
fn item(s: &[u8]) -> u64 {
    s.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| (h ^ *b as u64).wrapping_mul(0x100_0000_01b3))
}

/// The directories packages install programs in (FHS https://refspecs.linuxfoundation.org/FHS_3.0/fhs/index.html)
const SYSTEM_DIRS: &[&str] = &["/bin/", "/sbin/", "/lib", "/usr/bin/", "/usr/sbin/", "/usr/lib", "/usr/share/"];

const REREAD: Duration = Duration::from_secs(60);

/// The paths of a directory of lists at a time, as sorted hashes
type List = (PathBuf, SystemTime, Arc<Vec<u64>>);
static LAST: Mutex<Option<List>> = Mutex::new(None);

pub struct Packages {
    dir: PathBuf,
    files: Arc<Vec<u64>>,
    made: Option<SystemTime>,
    looked: Option<Instant>,
}

/// "/bin/x" and "/usr/bin/x" are one file on a merged /usr; package lists have either.
fn plain(p: &str) -> &str {
    match p.strip_prefix("/usr") {
        Some(r) if ["/bin/", "/sbin/", "/lib"].iter().any(|d| r.starts_with(d)) => r,
        _ => p,
    }
}

impl Packages {
    pub fn new() -> Packages {
        Packages::at("/var/lib/dpkg/info")
    }

    fn at(dir: impl Into<PathBuf>) -> Packages {
        Packages { dir: dir.into(), files: Arc::default(), made: None, looked: None }
    }

    fn refresh(&mut self) {
        if self.looked.map_or(false, |t| t.elapsed() < REREAD) {
            return;
        }
        self.looked = Some(Instant::now());
        let Ok(now) = std::fs::metadata(&self.dir).and_then(|m| m.modified()) else { return };
        if self.made == Some(now) {
            return;
        }
        // held while the lists are read: another thread that needs them waits, and does not read them too
        let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, _, files)) = last.as_ref().filter(|l| l.0 == self.dir && l.1 == now) {
            (self.files, self.made) = (files.clone(), Some(now));
            return;
        }
        let mut files = Vec::new();
        for e in std::fs::read_dir(&self.dir).into_iter().flatten().flatten() {
            let p = e.path();
            if p.extension().map_or(true, |x| x != "list") {
                continue;
            }
            let Ok(f) = std::fs::File::open(&p) else { continue };
            for l in BufReader::new(f).lines().map_while(Result::ok) {
                files.push(item(plain(&l).as_bytes()));
            }
        }
        files.sort_unstable();
        files.dedup();
        files.shrink_to_fit();
        self.files = Arc::new(files);
        self.made = Some(now);
        *last = Some((self.dir.clone(), now, self.files.clone()));
    }

    /// Some(true): of a package; Some(false): of none; None: not the path of a file.
    pub fn has(&mut self, path: &str) -> Option<bool> {
        if !path.starts_with('/') {
            return None;
        }
        if path.starts_with("/snap/") && Path::new("/var/lib/snapd").exists() {
            return Some(true);
        }
        self.refresh();
        if self.files.is_empty() {
            return Some(SYSTEM_DIRS.iter().any(|d| path.starts_with(d)));
        }
        // "/usr/bin/x (deleted)": replaced by an upgrade while it runs
        let p = path.strip_suffix(" (deleted)").unwrap_or(path);
        Some(self.files.binary_search(&item(plain(p).as_bytes())).is_ok())
    }
}

impl Packages {
    /// The same for what a process runs. Text from the command line and standard input belong to no package; a script by a
    /// relative name whose directory is not known neither: packages start theirs by the full path. And an option that loads other code beside a
    /// script makes it another program.
    pub fn ran(&mut self, r: &crate::program::Ran) -> Option<bool> {
        match r.kind {
            "inline" | "stdin" => Some(false),
            "script" if !r.path.starts_with('/') || r.preload => Some(false),
            _ => self.has(&r.path),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists() {
        let d = std::env::temp_dir().join(format!("amod-pkg-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("a.list"), "/.\n/usr/bin/one\n/bin/two\n/opt/three\n").unwrap();
        std::fs::write(d.join("a.md5sums"), "/usr/bin/four\n").unwrap();
        let mut p = Packages::at(&d);
        for (f, w) in [("/usr/bin/one", true), ("/bin/one", true), ("/usr/bin/two", true), ("/opt/three", true), ("/usr/bin/one (deleted)", true),
                       ("/usr/bin/four", false), ("/tmp/one", false), ("/usr/local/bin/one", false)] {
            assert_eq!(p.has(f), Some(w), "{}", f);
        }
        assert_eq!(p.has("one"), None);
        // a script of a package, and other code beside it
        let ran = |args: &str| crate::program::ran("/usr/bin/perl", &args.split(' ').map(String::from).collect::<Vec<_>>(), None, "");
        assert_eq!(["perl -w /usr/bin/one", "perl -I/tmp /usr/bin/one", "perl -MCarp /usr/bin/one", "perl /tmp/one"].map(|a| p.ran(&ran(a))), [Some(true), Some(false), Some(false), Some(false)]);
        // another thread has the same list, not a second one
        let mut q = Packages::at(&d);
        assert_eq!(q.has("/opt/three"), Some(true));
        assert!(Arc::ptr_eq(&p.files, &q.files));
        std::fs::remove_dir_all(&d).unwrap();
        let mut p = Packages::at("/nonexistent"); // no dpkg: the directory answers
        assert_eq!((p.has("/usr/bin/one"), p.has("/usr/local/bin/one"), p.has("/tmp/one")), (Some(true), Some(false), Some(false)));
    }
}
