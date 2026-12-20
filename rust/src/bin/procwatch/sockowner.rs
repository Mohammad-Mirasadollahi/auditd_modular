//! The process that owns an accepted connection: the one that holds its socket inode in /proc/PID/fd.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::{Duration, Instant};

/// At most this long a look at /proc for one batch of new connections (a second tick may follow at once).
pub(crate) const BUDGET: Duration = Duration::from_millis(50);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Owner {
    pub(crate) pid: i32,
    pub(crate) comm: Vec<u8>,
    pub(crate) exe: Vec<u8>,
}

/// "socket:[1234]" -> 1234
fn socket_inode(link: &[u8]) -> Option<u32> {
    let n = link.strip_prefix(b"socket:[")?.strip_suffix(b"]")?;
    std::str::from_utf8(n).ok()?.parse().ok()
}

fn link_bytes(p: &Path) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    std::fs::read_link(p).ok().map(|l| l.as_os_str().as_bytes().to_vec())
}

/// For each wanted inode (with the uid that owns the socket), the process that holds it: when several do (a server and
/// the child it forked), the one with the highest pid, which is usually the child that handles the connection
/// (inferred; pids wrap, so not exact). The processes of the sockets' owners are looked at first (the /proc/PID
/// directory belongs to the process's user), then the others, each from the highest pid down; the look stops when
/// every inode is found or `budget` is spent. So a server that runs as its own user is found after a look at its own
/// processes only, and an inode of a connection already closed costs one whole pass (<= budget).
/// The second value counts the processes whose descriptors could not be listed for lack of permission.
/// `root` is /proc (a directory of the same shape in the tests).
pub(crate) fn find_owners(root: &Path, wanted: &HashMap<u32, u32>, budget: Duration) -> (HashMap<u32, Owner>, usize) {
    let start = Instant::now();
    let mut found: HashMap<u32, (i32, i32)> = HashMap::new(); // inode -> (pid, fd)
    let pids: Vec<i32> = match std::fs::read_dir(root) {
        Ok(rd) => rd.flatten().filter_map(|e| e.file_name().to_str().and_then(|s| s.parse().ok())).collect(),
        Err(_) => return (HashMap::new(), 0),
    };
    let mut denied = 0usize;
    let uids: HashSet<u32> = wanted.values().copied().collect();
    // (not of an owner's user, -pid): the owners' processes first, each group from the highest pid down
    let mut keyed: Vec<(bool, i32)> = pids.into_iter().map(|pid| {
        let own = std::fs::metadata(root.join(pid.to_string())).map_or(false, |m| uids.contains(&std::os::unix::fs::MetadataExt::uid(&m)));
        (!own, -pid)
    }).collect();
    keyed.sort_unstable();
    'procs: for pid in keyed.into_iter().map(|(_, p)| -p) {
        if found.len() == wanted.len() || start.elapsed() >= budget {
            break;
        }
        let fds = match std::fs::read_dir(root.join(pid.to_string()).join("fd")) {
            Ok(r) => r,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    denied += 1;
                }
                continue; // ended, or no permission
            }
        };
        for (i, e) in fds.flatten().enumerate() {
            if i % 512 == 511 && start.elapsed() >= budget {
                break 'procs;
            }
            if let Some(ino) = link_bytes(&e.path()).and_then(|l| socket_inode(&l)) {
                if wanted.contains_key(&ino) && !found.contains_key(&ino) {
                    if let Some(fd) = e.file_name().to_str().and_then(|s| s.parse().ok()) {
                        found.insert(ino, (pid, fd));
                    }
                }
            }
        }
    }
    let mut out = HashMap::new();
    for (ino, (pid, fd)) in found {
        let dir = root.join(pid.to_string());
        // the descriptor must still be that socket: the process may have ended and its pid been reused
        if link_bytes(&dir.join("fd").join(fd.to_string())).and_then(|l| socket_inode(&l)) != Some(ino) {
            continue;
        }
        let mut comm = std::fs::read(dir.join("comm")).unwrap_or_default();
        while comm.last() == Some(&b'\n') {
            comm.pop();
        }
        let exe = link_bytes(&dir.join("exe")).unwrap_or_default();
        out.insert(ino, Owner { pid, comm, exe });
    }
    (out, denied)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn proc_with(tag: &str, procs: &[(i32, &str, &str, &[(i32, &str)])]) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("amod-sockowner-{}-{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&root);
        for (pid, comm, exe, fds) in procs {
            let d = root.join(pid.to_string());
            std::fs::create_dir_all(d.join("fd")).unwrap();
            std::fs::write(d.join("comm"), format!("{}\n", comm)).unwrap();
            symlink(exe, d.join("exe")).unwrap();
            for (fd, target) in *fds {
                symlink(target, d.join("fd").join(fd.to_string())).unwrap();
            }
        }
        root
    }

    #[test]
    fn inode_text() {
        assert_eq!(socket_inode(b"socket:[1234]"), Some(1234));
        for bad in [&b"pipe:[1234]"[..], b"socket:[x]", b"socket:[1234", b"/dev/null", b"anon_inode:[eventpoll]", b""] {
            assert_eq!(socket_inode(bad), None);
        }
    }

    #[test]
    fn owner_is_the_highest_pid_and_unknown_inodes_are_left_out() {
        let root = proc_with("a", &[
            (100, "nginx", "/usr/sbin/nginx", &[(3, "socket:[777]"), (4, "pipe:[5]")]),
            (200, "nginx", "/usr/sbin/nginx", &[(3, "socket:[777]"), (9, "socket:[888]")]),
            (300, "sleep", "/usr/bin/sleep", &[(0, "/dev/null")]),
        ]);
        let want: HashMap<u32, u32> = [(777, 0), (888, 0), (999, 0)].into_iter().collect();
        let (o, denied) = find_owners(&root, &want, Duration::from_secs(5));
        assert_eq!(denied, 0);
        assert_eq!(o.len(), 2);
        assert_eq!(o[&777], Owner { pid: 200, comm: b"nginx".to_vec(), exe: b"/usr/sbin/nginx".to_vec() });
        assert_eq!(o[&888].pid, 200);
        assert!(!o.contains_key(&999));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_sockets_user_first() {
        // both hold inode 5: pid 900 of another user, pid 400 of the socket's user (the test runs as root: chown)
        let root = proc_with("u", &[
            (400, "worker", "/usr/sbin/nginx", &[(7, "socket:[5]")]),
            (900, "other", "/usr/bin/other", &[(3, "socket:[5]")]),
        ]);
        let me = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(root.join("400")).unwrap());
        let other = me + 4242;
        if std::os::unix::fs::chown(root.join("900"), Some(other), None).is_ok() {
            let want: HashMap<u32, u32> = [(5, me)].into_iter().collect();
            assert_eq!(find_owners(&root, &want, Duration::from_secs(5)).0[&5].pid, 400);
            // a socket of the other user: its process
            let want: HashMap<u32, u32> = [(5, other)].into_iter().collect();
            assert_eq!(find_owners(&root, &want, Duration::from_secs(5)).0[&5].pid, 900);
            // a user with no process: the highest pid of all
            let want: HashMap<u32, u32> = [(5, other + 1)].into_iter().collect();
            assert_eq!(find_owners(&root, &want, Duration::from_secs(5)).0[&5].pid, 900);
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn budget_and_missing_root() {
        let root = proc_with("b", &[(5, "x", "/x", &[(3, "socket:[1]")])]);
        let want: HashMap<u32, u32> = [(1, 0)].into_iter().collect();
        assert!(find_owners(&root, &want, Duration::ZERO).0.is_empty()); // no time: nothing looked at
        assert!(find_owners(Path::new("/nonexistent-amod"), &want, Duration::from_secs(1)).0.is_empty());
        assert!(find_owners(&root, &HashMap::new(), Duration::from_secs(1)).0.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }
}
