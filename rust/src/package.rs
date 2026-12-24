//! Whether a program belongs to an installed package (DET-129): a scan or a list of processes by a program that nothing
//! installed is a stronger sign than one by a packaged tool.
//!
//! dpkg: the paths of /var/lib/dpkg/info/*.list, as hashes (8 bytes a path, one list for all threads of a watcher), read when a
//! finding needs them and again when the directory changed (not more than once a minute). Without dpkg (RPM, Alpine) the
//! directories that only packages fill (/usr/bin, /usr/lib, ..., not /usr/local) stand for the answer: weaker, a program copied there
//! counts as packaged. Snaps are read-only images of a package. The content of a packaged file is not compared.
//! Sources: dpkg(1) FILES https://man7.org/linux/man-pages/man1/dpkg.1.html, dpkg-query(1)
//! https://man7.org/linux/man-pages/man1/dpkg-query.1.html (--search), merged /usr https://wiki.debian.org/UsrMerge.

use std::borrow::Cow;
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
            return Some(!path.contains("/../") && SYSTEM_DIRS.iter().any(|d| path.starts_with(d) || d.strip_suffix('/') == Some(path)));
        }
        // "/usr/bin/x (deleted)": replaced by an upgrade while it runs
        let p = path.strip_suffix(" (deleted)").unwrap_or(path);
        Some(self.files.binary_search(&item(plain(p).as_bytes())).is_ok())
    }
}

/// What is at a path of a package: a directory or not, and whether others than root can change it. A server that does not answer is not asked
/// (statx(2), AT_STATX_DONT_SYNC).
fn look(path: &str) -> Option<(bool, bool)> {
    let p = std::ffi::CString::new(path).ok()?;
    let mut x: libc::statx = unsafe { std::mem::zeroed() };
    let flags = libc::AT_STATX_DONT_SYNC | libc::AT_NO_AUTOMOUNT;
    if unsafe { libc::statx(libc::AT_FDCWD, p.as_ptr(), flags, libc::STATX_TYPE | libc::STATX_MODE | libc::STATX_UID, &mut x) } != 0 {
        return None;
    }
    let mode = x.stx_mode as u32;
    Some((mode & libc::S_IFMT == libc::S_IFDIR, x.stx_uid != 0 || mode & 0o022 != 0))
}

impl Packages {
    /// The same for what a process runs. Text from the command line and standard input belong to no package; a script by a
    /// relative name whose directory is not known neither: packages start theirs by the full path. And an interpreter of no package can do anything with a
    /// script of one, as one of a package can with code beside it.
    pub fn ran(&mut self, r: &crate::program::Ran) -> Option<bool> {
        match r.kind {
            "inline" | "stdin" => Some(false),
            "script" if !r.path.starts_with('/') || self.has(&r.exe) == Some(false) || self.loads(r) => Some(false),
            "script" => self.script(&r.path),
            _ => self.has(&r.path),
        }
    }

    /// Code that is of no package comes beside what runs: an option loads it, or it lies beside the name that the interpreter was called by.
    pub fn loads(&mut self, r: &crate::program::Ran) -> bool {
        r.preload || r.beside.iter().any(|p| !self.place(p))
    }

    /// The same as has() for a file that an interpreter was given. It can be a directory: Python runs `__main__.py` in it, and Node.js what package.json
    /// names or index.js. https://docs.python.org/3/using/cmdline.html#cmdoption-arg-script, https://nodejs.org/api/modules.html#folders-as-modules
    pub fn script(&mut self, path: &str) -> Option<bool> {
        let Some(path) = self.plain_way(path) else { return Some(false) };
        let has = self.has(&path);
        if has == Some(true) && look(&path).is_some_and(|l| l.0) {
            return Some(["__main__.py", "package.json", "index.js"].iter().any(|f| self.has(&format!("{}/{}", path, f)) == Some(true)));
        }
        has
    }

    /// Nobody but a package or root puts anything there: a file of a package, or a directory where others cannot write. (/tmp is in the list of one, too.)
    fn place(&mut self, path: &str) -> bool {
        let Some(path) = self.plain_way(path) else { return false };
        matches!(&*path, "/" | "/usr") || self.has(&path) == Some(true) && !look(&path).is_some_and(|l| l.1)
    }

    /// The path without "//", "/./" and the last "/". Before ".." is only a directory of a package skipped: another one can be a link, and then ".." leads
    /// elsewhere. None: it stays unknown where the path leads.
    fn plain_way<'a>(&mut self, path: &'a str) -> Option<Cow<'a, str>> {
        if !path.contains("//") && !path.contains("/.") && (!path.ends_with('/') || path == "/") {
            return Some(path.into());
        }
        let mut way = String::new();
        for part in path.split('/').filter(|p| !p.is_empty() && *p != ".") {
            if part != ".." {
                way.push('/');
                way.push_str(part);
            } else if !way.is_empty() {
                let real = (way == "/usr" || self.has(&way) == Some(true)) && std::fs::symlink_metadata(&way).is_ok_and(|m| m.is_dir());
                way.truncate(way.rfind('/').filter(|_| real)?);
            }
        }
        Some(if way.is_empty() { "/".into() } else { way.into() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists() {
        let d = std::env::temp_dir().join(format!("amod-pkg-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("a.list"), "/.\n/usr/bin/one\n/bin/two\n/opt/three\n/usr/bin/perl\n").unwrap();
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
        assert_eq!((p.has("/usr/share"), p.has("/usr/bin/../../tmp/x"), p.has("/usr/local")), (Some(true), Some(false), Some(false)));
        assert_eq!((p.has("/usr/bin/one"), p.has("/usr/local/bin/one"), p.has("/tmp/one")), (Some(true), Some(false), Some(false)));
    }
    /// `list`: the paths of a package.
    fn with(name: &str, list: &str) -> Packages {
        let d = std::env::temp_dir().join(format!("amod-pkg-{}-{}", name, std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("a.list"), list).unwrap();
        let mut p = Packages::at(&d);
        p.refresh();
        std::fs::remove_dir_all(&d).unwrap();
        p
    }

    /// The lists have directories too: /usr/share, and /tmp.
    #[test]
    fn a_directory_in_the_place_of_a_script() {
        let mut p = with("dir", "/.\n/tmp\n/var/tmp\n/usr\n/usr/share\n/usr/lib\n/usr/lib/__main__.py\n/usr/bin/python3.14\n/usr/bin/one\n");
        let mut of = |line: &str| p.ran(&crate::program::ran("/usr/bin/python3.14", &line.split(' ').map(String::from).collect::<Vec<_>>(), Some(b"/var/tmp"), "")).unwrap();
        for line in ["python3 /tmp", "python3 /var/tmp", "python3 /tmp/", "python3 .", "python3 /usr/share", "python3 //usr//share/.", "python3 /tmp/x.zip", "python3 /tmp/../tmp"] {
            assert!(!of(line), "{}", line);
        }
        for line in ["python3 /usr/bin/one", "python3 /usr/lib", "python3 /usr/lib/", "python3 //usr/bin/one", "python3 /usr/share/../bin/one", "python3 ../../usr/bin/one"] {
            assert!(of(line), "{}", line);
        }
        // what is no directory of a package can be a link: /tmp/x/../usr/bin/one
        assert!(!of("python3 /usr/local/../bin/one") && !of("python3 link/../../../usr/bin/one") && !of("python3 /usr/bin/one/../one"));
    }

    #[test]
    fn an_interpreter_that_no_package_has() {
        let mut p = with("by", "/usr/bin/python3.14\n/usr/bin/one\n/usr/bin/bash\n/usr/lib/ld-linux-x86-64.so.2\n");
        let mut of = |exe: &str, line: &str| p.ran(&crate::program::ran(exe, &line.split(' ').map(String::from).collect::<Vec<_>>(), None, "")).unwrap();
        for exe in ["/usr/bin/python3.14", "/usr/bin/bash", "/usr/bin/python3.14 (deleted)"] {
            assert!(of(exe, "x /usr/bin/one") && !of(exe, "x /tmp/one"), "{}", exe);
        }
        for exe in ["/tmp/python3", "/usr/local/bin/python3.14", "/tmp/bash", "/usr/bin/ruby3.3"] {
            assert!(!of(exe, "x /usr/bin/one"), "{}", exe);
        }
        const LD: &str = "/usr/lib/ld-linux-x86-64.so.2";
        assert_eq!(["/usr/bin/one", "/usr/bin/bash", "/usr/bin/bash /usr/bin/one", "/usr/bin/bash /tmp/one", "/tmp/bash /usr/bin/one", "/tmp/one", "--preload /tmp/x.so /usr/bin/one", "--list /tmp/one"].map(|a| of(LD, &format!("ld.so {}", a))),
                   [true, true, true, false, false, false, false, true]);
    }

    #[test]
    fn places_where_code_comes_from() {
        let mut p = with("place", "/.\n/tmp\n/usr\n/usr/share\n/usr/bin\n/usr/bin/one\n/usr/bin/python3.14\n");
        for (path, fine) in [("/", true), ("/usr", true), ("/usr/", true), ("/usr/share", true), ("/usr/share/", true), ("/usr/bin/../share", true), ("/usr/bin/one", true), ("/usr/bin/..", true),
                             ("/tmp", false), ("/tmp/x", false), ("/usr/local/lib", false), ("/usr/share/../../tmp", false), ("/usr/share/x", false), ("/no/../usr/share", false), ("/../usr/share", true)] {
            assert_eq!(p.place(path), fine, "{}", path);
        }
        let of = |beside: &[&str], preload| crate::program::Ran { exe: "/usr/bin/python3.14".into(), path: "/usr/bin/one".into(), kind: "script", preload, beside: beside.iter().map(|b| b.to_string()).collect(), ..Default::default() };
        assert_eq!([of(&[], false), of(&["/usr/share"], false), of(&["/usr/share", "/tmp"], false), of(&[], true)].map(|r| (p.loads(&r), p.ran(&r))),
                   [(false, Some(true)), (false, Some(true)), (true, Some(false)), (true, Some(false))]);
    }
}
