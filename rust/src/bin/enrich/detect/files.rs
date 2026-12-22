//! Files: many deletes or renames by one process within seconds (DET-105), and hidden names in the temporary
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

/// Dot names that the system and common programs create in the temporary directories.
fn known(name: &[u8]) -> bool {
    const NAMES: &[&[u8]] = &[b".X11-unix", b".ICE-unix", b".XIM-unix", b".font-unix", b".Test-unix"];
    let n = name.len();
    NAMES.contains(&name) || (name.starts_with(b".X") && name.ends_with(b"-lock")) || name.starts_with(b".s.PGSQL.")
        || name.starts_with(b".org.chromium.") || name.starts_with(b".#")
        // vim's swap files: .name.swp, .swo, ...
        || (n > 5 && name[n - 4..n - 1] == *b".sw" && name[n - 1].is_ascii_lowercase())
}

/// A hidden name below a temporary directory: its first part starts with a dot, or a part is only dots and spaces
/// ("...", ".. "), which `ls` shows like the directory entries "." and "..".
pub(crate) fn hidden(path: &[u8]) -> bool {
    let Some(rest) = [&b"/tmp/"[..], b"/var/tmp/", b"/dev/shm/"].iter().find_map(|d| path.strip_prefix(*d)) else { return false };
    let mut parts = rest.split(|b| *b == b'/');
    let first = parts.next().unwrap_or(b"");
    (first.starts_with(b".") && !known(first))
        || rest.split(|b| *b == b'/').any(|c| c.len() > 1 && c.iter().all(|b| *b == b'.' || *b == b' '))
}

impl Files {
    pub(crate) fn new() -> Files {
        Files { deletes: Window::new(WINDOW, 1024, DELETES), renames: Window::new(WINDOW, 1024, RENAMES),
                ext: Window::new(WINDOW, 1024, EXTENSIONS) }
    }

    /// One delete by a process; the finding when it crosses the limit.
    pub(crate) fn delete(&mut self, pid: i64, t: f64) -> Option<Finding> {
        let k = pid.to_string();
        let n = self.deletes.hit(&k, t, 0);
        if n >= DELETES && self.deletes.fire(&k, t) {
            return Some(Finding::new(BURST_DET).with("Burst", with_pid(burst("MassDelete", n, WINDOW), pid)));
        }
        None
    }

    pub(crate) fn rename(&mut self, ev: &Map<String, Value>, pid: i64, t: f64) -> Option<Finding> {
        let k = pid.to_string();
        if let (Some(old), Some(new)) = (paths(ev, &["DELETE"]).pop(), created(ev).or_else(|| paths(ev, &["NORMAL"]).pop())) {
            if let Some(x) = added_extension(&old, &new) {
                let x = laurel_encode(&x);
                let kx = format!("{}:{}", pid, x);
                let n = self.ext.hit(&kx, t, 0);
                if n >= EXTENSIONS && self.ext.fire(&kx, t) {
                    let mut b = with_pid(burst("MassRenameExtension", n, WINDOW), pid);
                    b.insert("Extension".into(), Value::from(x));
                    return Some(Finding::new(BURST_DET).with("Burst", b));
                }
            }
        }
        let n = self.renames.hit(&k, t, 0);
        if n >= RENAMES && self.renames.fire(&k, t) {
            return Some(Finding::new(BURST_DET).with("Burst", with_pid(burst("MassRename", n, WINDOW), pid)));
        }
        None
    }
}

fn with_pid(mut b: Map<String, Value>, pid: i64) -> Map<String, Value> {
    b.insert("ProcessId".into(), Value::from(pid));
    b
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn mv(a: &str, b: &str) -> Map<String, Value> {
        json!({"CWD": {"cwd": "/home/u"}, "PATH": [{"name": "/home/u/", "nametype": "PARENT"}, {"name": a, "nametype": "DELETE"},
               {"name": b, "nametype": "CREATE"}]}).as_object().unwrap().clone()
    }

    #[test]
    fn bursts() {
        let mut f = Files::new();
        let got: Vec<_> = (0..40).filter_map(|i| f.rename(&mv(&format!("d{}.doc", i), &format!("d{}.doc.locked", i)), 9, i as f64 / 10.0)).collect();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].objects[0].1["Extension"], ".locked");
        // package managers take an extension away; slow renames stay below the limit
        assert!((0..100).all(|i| f.rename(&mv(&format!("d{}.dpkg-new", i), &format!("d{}", i)), 10, i as f64 / 100.0).is_none()));
        assert!((0..100).all(|i| f.rename(&mv(&format!("d{}", i), &format!("d{}.x", i)), 11, i as f64).is_none()));
        assert_eq!((0..DELETES + 50).filter_map(|i| f.delete(5, i as f64 / 1000.0)).count(), 1);
        assert_eq!((0..DELETES + 50).filter_map(|i| f.delete(6, i as f64)).count(), 0);
    }

    #[test]
    fn hidden_names() {
        for p in ["/tmp/.x", "/tmp/.x/y", "/var/tmp/...", "/dev/shm/.a", "/tmp/a/.../b", "/tmp/a/.. /b"] {
            assert!(hidden(p.as_bytes()), "{}", p);
        }
        for p in ["/tmp/x", "/tmp/.X11-unix/X0", "/tmp/.X0-lock", "/tmp/.notes.swp", "/tmp/build/.git/HEAD", "/home/u/.x", "/tmp/", "/tmp"] {
            assert!(!hidden(p.as_bytes()), "{}", p);
        }
        assert_eq!(created(&mv("a", "../x")).unwrap(), b"/home/x");
        assert!(created(json!({"PATH": 1}).as_object().unwrap()).is_none());
    }
}
