//! The programs that packages installed in the directories of commands: their names, and what is needed to know a copy of one again:
//! the build ID that the linker wrote, or the same size and content.
//! Sources: ld(1) --build-id https://man7.org/linux/man-pages/man1/ld.1.html, T1036.003 https://attack.mitre.org/techniques/T1036/003/.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime};
use auditd_modular::identity::{build_id, open};
use auditd_modular::package::Packages;

const DIRS: &[&str] = &["/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/lib/openssh", "/usr/libexec/openssh"];
const LOOK: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(crate) struct Installed {
    dirs: Vec<String>,
    /// name -> the file behind it (symbolic links followed)
    names: HashMap<String, PathBuf>,
    /// build ID, or size, -> the files
    ids: HashMap<Vec<u8>, Vec<PathBuf>>,
    sizes: HashMap<u64, Vec<PathBuf>>,
    times: HashSet<(i64, i64)>,
    state: Vec<Option<SystemTime>>,
    looked: Option<Instant>,
}

fn same(a: &File, b: &File) -> bool {
    let (mut x, mut y) = (vec![0u8; 65536], vec![0u8; 65536]);
    let mut at = 0u64;
    loop {
        let Ok(n) = a.read_at(&mut x, at) else { return false };
        if n == 0 {
            return b.read_at(&mut y, at).ok() == Some(0);
        }
        if b.read_exact_at(&mut y[..n], at).is_err() || x[..n] != y[..n] {
            return false;
        }
        at += n as u64;
    }
}

impl Installed {
    pub(crate) fn new() -> Installed {
        Installed { dirs: DIRS.iter().map(|s| s.to_string()).collect(), ..Default::default() }
    }

    pub(crate) fn refresh(&mut self, packages: &mut Packages) {
        if self.looked.map_or(false, |t| t.elapsed() < LOOK) {
            return;
        }
        self.looked = Some(Instant::now());
        let state: Vec<_> = self.dirs.iter().map(|d| std::fs::metadata(d).and_then(|m| m.modified()).ok()).collect();
        if state == self.state {
            return;
        }
        self.state = state;
        (self.names, self.ids, self.sizes, self.times) = Default::default();
        let mut done = HashSet::new();
        for e in self.dirs.iter().flat_map(|d| std::fs::read_dir(d).into_iter().flatten().flatten()) {
            let Ok(target) = std::fs::canonicalize(e.path()) else { continue };
            let Some(t) = target.to_str() else { continue };
            if packages.has(t) != Some(true) {
                continue;
            }
            self.names.insert(e.file_name().to_string_lossy().into_owned(), target.clone());
            if !done.insert(target.clone()) {
                continue;
            }
            let Some(f) = open(t) else { continue };
            let Ok(m) = f.metadata() else { continue };
            self.times.insert((m.mtime(), m.mtime_nsec()));
            self.sizes.entry(m.len()).or_default().push(target.clone());
            if let Some(id) = build_id(&f) {
                self.ids.entry(id).or_default().push(target);
            }
        }
    }

    /// The installed file of that name.
    pub(crate) fn named(&self, name: &str) -> Option<&PathBuf> {
        self.names.get(name)
    }

    /// The installed program that this file is a copy of; of several with one content (links), the one of its name.
    pub(crate) fn original(&self, f: &File, name: &str) -> Option<PathBuf> {
        let pick = |v: &[PathBuf]| v.iter().find(|p| self.named(name) == Some(p)).or(v.first()).cloned();
        if let Some(v) = build_id(f).and_then(|id| self.ids.get(&id)) {
            return pick(v);
        }
        let v: Vec<PathBuf> = self.sizes.get(&f.metadata().ok()?.len())?.iter()
            .filter(|p| p.to_str().and_then(open).map_or(false, |g| same(f, &g))).cloned().collect();
        pick(&v)
    }

    /// The modification time, to the nanosecond, of an installed program.
    pub(crate) fn time(&self, sec: i64, nsec: i64) -> bool {
        self.times.contains(&(sec, nsec))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_of_installed_programs() {
        let mut i = Installed::new();
        i.refresh(&mut Packages::new());
        let d = std::env::temp_dir().join(format!("amod-inst-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let src = std::fs::canonicalize("/usr/bin/env").unwrap();
        let at = |n: &str| open(d.join(n).to_str().unwrap()).unwrap();
        std::fs::copy(&src, d.join("x")).unwrap();
        std::fs::write(d.join("y"), b"\x7fELF nothing").unwrap();
        assert!(i.original(&at("x"), "x").is_some() && i.original(&at("y"), "env").is_none());
        assert!(i.named("env").is_some() && i.named("no-such-program").is_none());
        let m = std::fs::metadata(&src).unwrap();
        assert!(i.time(m.mtime(), m.mtime_nsec()) && !i.time(1, 1));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
