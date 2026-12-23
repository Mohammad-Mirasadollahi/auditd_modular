//! Files: many deletes or renames by one process, or by one login session, within seconds (DET-105), and hidden names in the temporary
//! directories (DET-117).
//!
//! The input is what the rules record: deletes and renames of login sessions anywhere (module 35), files and
//! directories created in /tmp, /var/tmp and /dev/shm (module 36). A file overwritten in place elsewhere, and deletes
//! by a service (auid unset), make no event and are not counted.
//! Sources: T1486 https://attack.mitre.org/techniques/T1486/ (encrypted files get a new extension), T1485
//! https://attack.mitre.org/techniques/T1485/, T1564.001 https://attack.mitre.org/techniques/T1564/001/ (names that start
//! with a dot), rename(2) https://man7.org/linux/man-pages/man2/rename.2.html. The limits are this project's choice.

use auditd_modular::{laurel_decode, laurel_encode};
use serde_json::{Map, Value};
use auditd_modular::program::normalize_path;
use super::window::Window;
use super::{burst, Finding};

pub(crate) const BURST_DET: &str = "DET-105";
pub(crate) const HIDDEN_DET: &str = "DET-117";
const WINDOW: f64 = 10.0;
const DELETES: usize = 500;
const RENAMES: usize = 200;
/// Renames that add the same extension to each name ("a.doc" to "a.doc.locked")
const EXTENSIONS: usize = 30;

pub(crate) struct Files {
    deletes: Window,
    renames: Window,
    ext: Window,
}

/// Path items of an event with one of these nametypes, decoded, absolute and normalized.
fn paths(ev: &Map<String, Value>, types: &[&str]) -> Vec<Vec<u8>> {
    let Some(items) = ev.get("PATH").and_then(|p| p.as_array()) else { return vec![] };
    let cwd = || ev.get("CWD").and_then(|c| c.get("cwd")).and_then(|c| c.as_str()).map(laurel_decode);
    items.iter().filter(|i| i.get("nametype").and_then(|n| n.as_str()).map_or(false, |n| types.contains(&n)))
        .filter_map(|i| {
            let name = laurel_decode(i.get("name")?.as_str()?);
            if name.starts_with(b"/") {
                return Some(normalize_path(&name));
            }
            let mut p = cwd()?;
            p.push(b'/');
            p.extend_from_slice(&name);
            Some(normalize_path(&p))
        }).collect()
}

/// The path an event created (EventID 11, 29, 100).
pub(crate) fn created(ev: &Map<String, Value>) -> Option<Vec<u8>> {
    paths(ev, &["CREATE"]).pop()
}

/// The old name of a rename.
pub(crate) fn renamed(ev: &Map<String, Value>) -> Option<Vec<u8>> {
    paths(ev, &["DELETE"]).into_iter().next()
}

/// The file an event created or opened with O_CREAT.
pub(crate) fn target(ev: &Map<String, Value>) -> Option<Vec<u8>> {
    paths(ev, &["CREATE", "NORMAL"]).pop()
}

fn base(p: &[u8]) -> &[u8] {
    p.rsplit(|b| *b == b'/').next().unwrap_or(p)
}

/// The extension a rename added: "a.doc" -> "a.doc.locked" gives ".locked".
fn added_extension(old: &[u8], new: &[u8]) -> Option<Vec<u8>> {
    let r = base(new).strip_prefix(base(old))?;
    if r.len() >= 2 && r.len() <= 64 && b".-_[".contains(&r[0]) && !base(old).is_empty() { Some(r.to_vec()) } else { None }
}

/// The programs that create a dot name of this form in the temporary directories as a matter of course (their names without
/// a version). A name is free for anyone to choose: it is left out only when one of these made it.
fn makers(name: &[u8]) -> &'static [&'static str] {
    const DIRS: &[&[u8]] = &[b".X11-unix", b".ICE-unix", b".XIM-unix", b".font-unix", b".Test-unix"];
    const X: &[&str] = &["Xorg", "Xvfb", "Xwayland", "Xvnc", "Xtigervnc", "Xnest", "Xephyr", "systemd-tmpfiles"];
    let n = name.len();
    if DIRS.contains(&name) || (name.starts_with(b".X") && name.ends_with(b"-lock")) || name.starts_with(b".tX") {
        X
    } else if name.starts_with(b".s.PGSQL.") {
        &["postgres"]
    } else if name.starts_with(b".org.chromium.") {
        &["chrome", "chromium", "chromium-browser", "msedge", "brave", "code", "electron", "slack"]
    } else if name.starts_with(b".#") {
        &["emacs", "emacs-gtk", "emacs-nox", "emacs-pgtk", "emacs-lucid"]
    } else if (n > 5 && name[n - 4..n - 1] == *b".sw" && name[n - 1].is_ascii_lowercase()) || name.ends_with(b".swpx") {
        &["vim", "vi", "view", "ex", "rvim", "nvim"] // .name.swp, .swo, ...; .swpx, made for a moment to try the file system (lab)
    } else {
        &[]
    }
}

/// A hidden name below a temporary directory: its first part starts with a dot, or a part is only dots and spaces
/// ("...", ".. "), which `ls` shows like the directory entries "." and "..". `exe` is the program that made it, `installed`
/// tells whether a package owns that file.
pub(crate) fn hidden(path: &[u8], exe: &str, installed: impl FnOnce(&str) -> bool) -> bool {
    let Some(rest) = [&b"/tmp/"[..], b"/var/tmp/", b"/dev/shm/"].iter().find_map(|d| path.strip_prefix(*d)) else { return false };
    let mut parts = rest.split(|b| *b == b'/');
    let first = parts.next().unwrap_or(b"");
    let usual = |n: &[u8]| {
        let e = auditd_modular::program::base(exe);
        let e = e.split('.').next().unwrap_or(e);
        makers(n).contains(&e) && installed(exe)
    };
    (first.starts_with(b".") && !usual(first))
        || rest.split(|b| *b == b'/').any(|c| c.len() > 1 && c.iter().all(|b| *b == b'.' || *b == b' '))
}

impl Files {
    pub(crate) fn new() -> Files {
        Files { deletes: Window::new(WINDOW, 1024, DELETES), renames: Window::new(WINDOW, 1024, RENAMES),
                ext: Window::new(WINDOW, 1024, EXTENSIONS) }
    }

    /// One delete by a process of a login session; the finding when the process, or the processes of its session together
    /// (`xargs -n1 rm`, a program that forks for each file), cross the limit.
    pub(crate) fn delete(&mut self, pid: i64, ses: Option<i64>, t: f64) -> Option<Finding> {
        over(&mut self.deletes, "MassDelete", "", DELETES, pid, ses, t).map(|b| Finding::new(BURST_DET).with("Burst", b))
    }

    pub(crate) fn rename(&mut self, ev: &Map<String, Value>, pid: i64, ses: Option<i64>, t: f64) -> Option<Finding> {
        if let (Some(old), Some(new)) = (paths(ev, &["DELETE"]).pop(), created(ev).or_else(|| paths(ev, &["NORMAL"]).pop())) {
            if let Some(x) = added_extension(&old, &new) {
                let x = laurel_encode(&x);
                if let Some(mut b) = over(&mut self.ext, "MassRenameExtension", &x, EXTENSIONS, pid, ses, t) {
                    b.insert("Extension".into(), Value::from(x));
                    return Some(Finding::new(BURST_DET).with("Burst", b));
                }
            }
        }
        over(&mut self.renames, "MassRename", "", RENAMES, pid, ses, t).map(|b| Finding::new(BURST_DET).with("Burst", b))
    }
}

/// Counts one hit for the process and for its session (or only the process, without one): EVENT.Burst when the session
/// reaches the limit, once. `By` says whether one process did most of it.
fn over(w: &mut Window, kind: &str, what: &str, limit: usize, pid: i64, ses: Option<i64>, t: f64) -> Option<Map<String, Value>> {
    let (kp, ks) = (format!("p{}:{}", pid, what), ses.map(|s| format!("s{}:{}", s, what)));
    let np = w.hit(&kp, t, 0);
    let ns = ks.as_ref().map_or(0, |k| w.hit(k, t, 0));
    let (n, key) = ks.as_ref().map_or((np, &kp), |k| (ns, k));
    if n < limit || !w.fire(key, t) {
        return None;
    }
    let by_process = np * 2 >= n;
    let mut b = burst(kind, n, WINDOW);
    b.insert("ProcessId".into(), Value::from(pid));
    b.insert("By".into(), Value::from(if by_process { "process" } else { "session" }));
    if let Some(s) = ses {
        b.insert("Session".into(), Value::from(s));
    }
    Some(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::{picked, FILE_FIELDS};
    use serde_json::json;

    fn mv(a: &str, b: &str) -> Map<String, Value> {
        picked(&json!({"CWD": {"cwd": "/home/u"}, "PATH": [{"name": "/home/u/", "nametype": "PARENT"}, {"name": a, "nametype": "DELETE"},
                       {"name": b, "nametype": "CREATE"}]}), FILE_FIELDS)
    }

    #[test]
    fn bursts() {
        let mut f = Files::new();
        let got: Vec<_> = (0..40).filter_map(|i| f.rename(&mv(&format!("d{}.doc", i), &format!("d{}.doc.locked", i)), 9, None, i as f64 / 10.0)).collect();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].objects[0].1["Extension"], ".locked");
        // package managers take an extension away; slow renames stay below the limit
        assert!((0..100).all(|i| f.rename(&mv(&format!("d{}.dpkg-new", i), &format!("d{}", i)), 10, None, i as f64 / 100.0).is_none()));
        assert!((0..100).all(|i| f.rename(&mv(&format!("d{}", i), &format!("d{}.x", i)), 11, None, i as f64).is_none()));
        assert_eq!((0..DELETES + 50).filter_map(|i| f.delete(5, Some(1), i as f64 / 1000.0)).count(), 1);
        assert_eq!((0..DELETES + 50).filter_map(|i| f.delete(6, Some(2), i as f64)).count(), 0);
        // a process for each file: the session
        let got: Vec<_> = (0..DELETES as i64 + 50).filter_map(|i| f.delete(1000 + i, Some(3), 9000.0 + i as f64 / 100.0)).collect();
        assert_eq!((got.len(), got[0].objects[0].1["By"].as_str(), got[0].objects[0].1["Session"].as_i64()), (1, Some("session"), Some(3)));
        let got: Vec<_> = (0..40).filter_map(|i| f.rename(&mv(&format!("e{}", i), &format!("e{}.x1", i)), 3000 + i, Some(4), 9000.0 + i as f64 / 10.0)).collect();
        assert_eq!((got.len(), got[0].objects[0].1["Extension"].as_str()), (1, Some(".x1")));
        // services have no session: each process alone
        assert_eq!((0..DELETES as i64 + 50).filter_map(|i| f.delete(5000 + i, None, 9500.0 + i as f64 / 1000.0)).count(), 0);
    }

    #[test]
    fn hidden_names() {
        for p in ["/tmp/.x", "/tmp/.x/y", "/var/tmp/...", "/dev/shm/.a", "/tmp/a/.../b", "/tmp/a/.. /b"] {
            assert!(hidden(p.as_bytes(), "/usr/bin/touch", |_| true), "{}", p);
        }
        for p in ["/tmp/x", "/tmp/build/.git/HEAD", "/home/u/.x", "/tmp/", "/tmp"] {
            assert!(!hidden(p.as_bytes(), "/tmp/own", |_| false), "{}", p);
        }
        // the usual names: only from the installed program that makes them
        for (p, exe) in [("/tmp/.X11-unix", "/usr/bin/systemd-tmpfiles"), ("/tmp/.X0-lock", "/usr/lib/xorg/Xorg"), ("/tmp/.notes.swp", "/usr/bin/vim.basic"),
                         ("/tmp/.org.chromium.Chromium.a1", "/opt/google/chrome/chrome"), ("/tmp/.s.PGSQL.5432.lock", "/usr/lib/postgresql/18/bin/postgres")] {
            assert!(!hidden(p.as_bytes(), exe, |_| true), "{}", p);
            assert!(hidden(p.as_bytes(), exe, |_| false) && hidden(p.as_bytes(), "/usr/bin/cp", |_| true), "{}", p);
        }
        assert_eq!(created(&mv("a", "../x")).unwrap(), b"/home/x");
        assert!(created(json!({"PATH": 1}).as_object().unwrap()).is_none());
    }
}
