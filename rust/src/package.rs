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
use crate::java::{is_jvm, CLASSES};
use crate::program::Ran;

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

/// The type of what is at a path (S_IFDIR, ...), and whether others than root can change it. A server that does not answer is not asked (statx(2),
/// AT_STATX_DONT_SYNC). `more`: AT_SYMLINK_NOFOLLOW, or 0.
fn stat(path: &str, more: libc::c_int) -> std::io::Result<(u32, bool)> {
    let p = std::ffi::CString::new(path)?;
    let mut x: libc::statx = unsafe { std::mem::zeroed() };
    let flags = libc::AT_STATX_DONT_SYNC | libc::AT_NO_AUTOMOUNT | more;
    if unsafe { libc::statx(libc::AT_FDCWD, p.as_ptr(), flags, libc::STATX_TYPE | libc::STATX_MODE | libc::STATX_UID, &mut x) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mode = x.stx_mode as u32;
    Ok((mode & libc::S_IFMT, x.stx_uid != 0 || mode & 0o022 != 0))
}

/// What is at a path of a package: a directory or not, and whether others than root can change it.
fn look(path: &str) -> Option<(bool, bool)> {
    stat(path, 0).ok().map(|(kind, others)| (kind == libc::S_IFDIR, others))
}

/// Where a path leads (Packages::way)
#[derive(Debug, PartialEq)]
enum Way {
    /// to this one, which has no link in it, and whether others than root can change what is there
    There(String, bool),
    /// to nothing, and only root can change that
    Missing,
    /// that is not known here, or others can change it
    Unknown,
}

impl Packages {
    /// The same for what a process runs. Text from the command line and standard input belong to no package; a script by a
    /// relative name whose directory is not known neither: packages start theirs by the full path. And an interpreter of no package can do anything with a
    /// script of one, as one of a package can with code beside it.
    pub fn ran(&mut self, r: &Ran) -> Option<bool> {
        match r.kind {
            "inline" | "stdin" => Some(false),
            "script" if !r.path.starts_with('/') || self.has(&r.exe) == Some(false) || self.loads(r) => Some(false),
            "script" => Some(self.itself(r)),
            // `keytool -J-javaagent:/tmp/x.jar`
            _ if is_jvm(r.by) && self.loads(r) => Some(false),
            _ => self.has(&r.path),
        }
    }

    /// Code that is of no package comes beside what runs: an option or a variable of the environment loads it, or says where from.
    pub fn loads(&mut self, r: &Ran) -> bool {
        r.preload || r.beside.iter().any(|p| if is_jvm(r.by) { self.code_at(p) == Some(false) } else { !self.place(p) })
    }

    /// Whether the script that an interpreter runs is of a package, or the jar or class that Java runs.
    pub fn itself(&mut self, r: &Ran) -> bool {
        if !is_jvm(r.by) {
            return self.script(&r.path) == Some(true);
        }
        // many a class path names places that are not there: then the class comes from one of the others
        self.code_at(&r.path).unwrap_or_else(|| r.options.any(&[CLASSES]) && r.beside.iter().any(|p| self.code_at(p) == Some(true)))
    }

    /// Whether nobody but a package or root puts code at a path that Java was given; for that alone links are followed, /usr/share/java is full of them.
    /// A file of /etc is the host's own. None: nothing is there.
    fn code_at(&mut self, path: &str) -> Option<bool> {
        if self.place(path) {
            return Some(true);
        }
        match self.way(path) {
            Way::There(real, others) => Some(!others && (real.starts_with("/etc/") || self.place(&real))),
            Way::Missing => None,
            Way::Unknown => Some(false),
        }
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

    /// Where a path leads, link by link. Only directories where nobody but root can change anything are gone through, and of these only what a package
    /// has, and /etc: what is somewhere else can hang, and is of no package.
    fn way(&mut self, path: &str) -> Way {
        if !path.starts_with('/') {
            return Way::Unknown;
        }
        let mut parts: Vec<String> = path.split('/').rev().map(String::from).collect();
        // the way so far, "" for "/"; and what is there
        let (mut at, mut here, mut links) = (String::new(), (libc::S_IFDIR, false), 0);
        while let Some(part) = parts.pop() {
            match &*part {
                "" | "." => continue,
                // (each of them is a directory, or the way would have ended there)
                ".." => {
                    at.truncate(at.rfind('/').unwrap_or(0));
                    here = (libc::S_IFDIR, false);
                    continue;
                }
                _ => {}
            }
            // what is there comes and goes
            const NOT: &[&str] = &["/dev", "/proc", "/run", "/sys"];
            let known = matches!(&*at, "" | "/usr" | "/etc") || at.starts_with("/etc/") || self.has(&at) == Some(true);
            if here != (libc::S_IFDIR, false) || !known || NOT.contains(&&*at) {
                return Way::Unknown;
            }
            let dir = at.len();
            at = at + "/" + &part;
            here = match stat(&at, libc::AT_SYMLINK_NOFOLLOW) {
                Ok(there) => there,
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Way::Missing,
                Err(_) => return Way::Unknown,
            };
            if here.0 == libc::S_IFLNK {
                links += 1;
                let Some(to) = std::fs::read_link(&at).ok().and_then(|t| t.into_os_string().into_string().ok()).filter(|_| links <= 40) else { return Way::Unknown };
                parts.extend(to.split('/').rev().map(String::from));
                at.truncate(if to.starts_with('/') { 0 } else { dir });
                here = (libc::S_IFDIR, false);
            }
        }
        Way::There(if at.is_empty() { "/".into() } else { at }, here.1)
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

    /// The paths of this host: the same answer as realpath(3), or none.
    #[test]
    fn where_a_path_leads() {
        let mut p = with("way", "/.\n/usr\n/usr/bin\n/usr/lib\n/usr/share\n/etc\n/tmp\n/proc\n/dev\n");
        let there = |path: &str, others| Way::There(path.into(), others);
        for (path, way) in [
            ("/usr/share", there("/usr/share", false)), ("//usr/./share/../lib/", there("/usr/lib", false)), ("/", there("/", false)), ("/../usr", there("/usr", false)), ("/etc/passwd", there("/etc/passwd", false)),
            ("/tmp", there("/tmp", true)), ("/tmp/no-such", Way::Unknown), ("/tmp/../usr/share", there("/usr/share", false)), ("/tmp/x/../../usr/share", Way::Unknown), ("/usr/share/no-such/x", Way::Missing), ("/usr/bin/../no-such/x", Way::Missing), ("/no-such", Way::Missing),
            // of no package; no directory; what comes and goes; not a whole path
            ("/usr/local/no-such", Way::Unknown), ("/etc/passwd/x", Way::Unknown), ("/proc/self/exe", Way::Unknown), ("/dev/no-such", Way::Unknown), ("usr/share", Way::Unknown), ("", Way::Unknown),
        ] {
            assert_eq!(p.way(path), way, "{}", path);
        }
        let mut n = [0; 3];
        for e in ["/etc", "/usr/bin", "/usr/lib", "/"].iter().flat_map(|d| std::fs::read_dir(d).into_iter().flatten().flatten()) {
            let path = e.path();
            let real = std::fs::canonicalize(&path);
            match path.to_str().map(|t| p.way(t)) {
                Some(Way::There(t, _)) => {
                    assert_eq!(real.unwrap().to_str(), Some(&*t), "{}", path.display());
                    n[0] += 1;
                    n[1] += path.is_symlink() as u32;
                }
                Some(Way::Missing) => assert!(real.is_err(), "{}", path.display()),
                _ => n[2] += 1,
            }
        }
        // (links to /proc and to what this list does not have)
        assert!(n[0] > 100 && n[1] > 0 && n[2] < n[0], "{:?}", n);
    }

    #[test]
    fn code_that_java_was_given() {
        let mut p = with("code", "/.\n/usr\n/usr/bin\n/usr/lib\n/usr/share\n/tmp\n/usr/share/x.jar\n/usr/lib/jvm/x/bin/java\n/usr/lib/jvm/x/bin/keytool\n");
        for (path, fine) in [("/usr/share/x.jar", Some(true)), ("/usr/share", Some(true)), ("/usr/share/y.jar", None), ("/etc/passwd", Some(true)), ("/etc", Some(false)), ("/etc/no-such/x", None), ("/", Some(true)),
                             ("/tmp", Some(false)), ("/tmp/x.jar", Some(false)), ("/usr/local/lib", Some(false)), ("x.jar", Some(false)), ("...", Some(false))] {
            assert_eq!(p.code_at(path), fine, "{}", path);
        }
        let mut of = |line: &str| {
            let words: Vec<String> = line.split(' ').map(String::from).collect();
            let r = crate::program::ran(&format!("/usr/lib/jvm/x/bin/{}", words[0]), &words, Some(b"/tmp"), "");
            (p.ran(&r).unwrap(), p.loads(&r), p.itself(&r))
        };
        let (fine, other, beside) = ((true, false, true), (false, false, false), (false, true, true));
        for (line, what) in [
            ("java -jar /usr/share/x.jar", fine), ("java -cp /usr/share/x.jar Who", fine), ("java -jar /tmp/x.jar", other), ("java -jar x.jar", other), ("java -cp /tmp/x Who", other), ("java Who", other),
            // a place that is missing: the class comes from another one, if there is any
            ("java -cp /usr/share/none/*:/usr/share/x.jar Who", fine), ("java -cp /usr/share/none:/usr/share/none2 Who", other), ("java -jar /usr/share/none.jar", other), ("java -cp /usr/share/x.jar:/tmp Who", beside),
            ("java -cp /usr/share/none:/tmp/x Who", (false, true, false)), ("java -javaagent:/tmp/x.jar -jar /usr/share/x.jar", beside), ("java -javaagent:/usr/share/x.jar -jar /usr/share/x.jar", fine),
            ("keytool -list", (true, false, true)), ("keytool -J-javaagent:/tmp/x.jar -list", (false, true, true)), ("keytool -providerpath /usr/share/x.jar", (true, false, true)),
        ] {
            assert_eq!(of(line), what, "{}", line);
        }
    }

    /// As the packages of Debian, or those of the makers, start these services and tools. (Their files are not on this host: only the list has them.)
    #[test]
    fn java_programs_of_packages() {
        const LIST: &str = "/. /usr /usr/bin /usr/lib /lib64 /usr/share /usr/share/java /usr/lib/jvm/x/bin/java /usr/share/tomcat10/bin/bootstrap.jar /usr/share/tomcat10/bin/tomcat-juli.jar /usr/share/java/jenkins.war \
            /usr/share/elasticsearch/lib /usr/share/elasticsearch/lib/cli-launcher /usr/share/elasticsearch/lib/platform/linux-x64 /usr/share/cassandra/lib/a.jar /usr/share/cassandra/lib/b.jar /usr/share/cassandra/c.jar \
            /usr/share/java/kafka /usr/share/java/rest-utils /usr/share/java/jline.jar /usr/share/java/zookeeper.jar /usr/share/ant/lib/ant-launcher.jar /usr/share/maven/boot/plexus-classworlds-2.x.jar \
            /usr/share/logstash/logstash-core/lib/jars/a.jar /usr/share/logstash/vendor/jruby/lib/jruby.jar";
        let mut p = with("java", &LIST.split_whitespace().collect::<Vec<_>>().join("\n"));
        let mut of = |line: &str| {
            let words: Vec<String> = line.split_whitespace().map(String::from).collect();
            p.ran(&crate::program::ran("/usr/lib/jvm/x/bin/java", &words, Some(b"/"), "")).unwrap()
        };
        for line in [
            "java -Djava.util.logging.config.file=/var/lib/tomcat10/conf/logging.properties -Djava.awt.headless=true -Dignore.endorsed.dirs= -classpath /usr/share/tomcat10/bin/bootstrap.jar:/usr/share/tomcat10/bin/tomcat-juli.jar \
             -Dcatalina.base=/var/lib/tomcat10 -Dcatalina.home=/usr/share/tomcat10 -Djava.io.tmpdir=/tmp org.apache.catalina.startup.Bootstrap start",
            "java -Djava.awt.headless=true -jar /usr/share/java/jenkins.war --webroot=/var/cache/jenkins/war --httpPort=8080",
            "java -Xms4m -Xmx64m -XX:+UseSerialGC -Dcli.name=server -Des.path.conf=/etc/elasticsearch -cp /usr/share/elasticsearch/lib/*:/usr/share/elasticsearch/lib/cli-launcher/* org.elasticsearch.launcher.CliToolLauncher -d",
            "java -Djava.library.path=/usr/share/elasticsearch/lib/platform/linux-x64:/usr/java/packages/lib:/usr/lib64:/lib64:/lib:/usr/lib -Djava.security.manager=allow -XX:HeapDumpPath=/var/lib/elasticsearch --module-path \
             /usr/share/elasticsearch/lib --add-modules=jdk.net --add-modules=ALL-MODULE-PATH -m org.elasticsearch.server/org.elasticsearch.bootstrap.Elasticsearch",
            // the last ':' stands for its directory, which is that of a service: /
            "java -ea -Xss256k -javaagent:/usr/share/cassandra/lib/a.jar -cp /etc/cassandra:/usr/share/cassandra/lib/a.jar:/usr/share/cassandra/lib/b.jar:/usr/share/cassandra/c.jar: org.apache.cassandra.service.CassandraDaemon",
            "java -Xmx1G -server -Xlog:gc*:file=/var/log/kafka/gc.log:time,tags:filecount=10,filesize=100M -cp /usr/bin/../ce-broker-plugins/build/libs/*:/usr/bin/../share/java/kafka/*:/usr/bin/../share/java/none/*:/usr/bin/../share/java/rest-utils/* \
             kafka.Kafka /etc/kafka/server.properties",
            "java -cp /etc/zookeeper/conf:/usr/share/java/jline.jar:/usr/share/java/zookeeper.jar -Dcom.sun.management.jmxremote org.apache.zookeeper.server.quorum.QuorumPeerMain /etc/zookeeper/conf/zoo.cfg",
            "java -classpath /usr/share/ant/lib/ant-launcher.jar -Dant.home=/usr/share/ant org.apache.tools.ant.launch.Launcher -cp ''",
            "java -classpath /usr/share/maven/boot/plexus-classworlds-2.x.jar -Dclassworlds.conf=/usr/share/maven/bin/m2.conf -Dmaven.multiModuleProjectDirectory=/home/u/x org.codehaus.plexus.classworlds.launcher.Launcher package",
            "java -Xms1g -Djruby.compile.invokedynamic=true --add-exports=jdk.compiler/com.sun.tools.javac.api=ALL-UNNAMED --add-opens=java.base/java.security=ALL-UNNAMED \
             -cp /usr/share/logstash/vendor/jruby/lib/jruby.jar:/usr/share/logstash/logstash-core/lib/jars/a.jar org.logstash.Logstash --path.settings /etc/logstash",
        ] {
            assert!(of(line), "{}", line);
            // ... and with something of no package beside it
            for more in ["-javaagent:/tmp/x.jar", "-Xbootclasspath/a:/tmp/x", "-agentpath:/tmp/x.so", "-XX:Flags=/tmp/x", "-Djava.library.path=/tmp", "@/tmp/x"] {
                assert!(!of(&line.replacen("java ", &format!("java {} ", more), 1)), "{} {}", more, line);
            }
            assert!(!of(&line.replace("-cp /", "-cp /tmp/x:/").replace("-classpath /", "-classpath /tmp/x:/").replace("-jar /", "-jar /tmp/").replace("/elasticsearch/lib --add", "/elasticsearch/lib:/tmp/x --add")), "{}", line);
        }
    }
}
