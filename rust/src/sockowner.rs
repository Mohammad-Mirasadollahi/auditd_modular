//! The process that owns a connection: the one that holds its socket inode in /proc/PID/fd.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// At most this long a look at all of /proc for one batch of new connections (a second tick may follow at once), and half of it before that at the
/// processes that had the last one of the port.
pub const BUDGET: Duration = Duration::from_millis(50);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Owner {
    pub pid: i32,
    pub comm: Vec<u8>,
    pub exe: Vec<u8>,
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
pub fn find_owners(root: &Path, wanted: &HashMap<u32, u32>, budget: Duration) -> (HashMap<u32, Owner>, usize) {
    let (found, denied) = find_holders(root, &[], true, wanted, budget);
    (found.into_iter().filter_map(|(ino, (pid, fd))| Some((ino, owner(root, pid, fd, ino)?))).collect(), denied)
}

/// The same: (process, descriptor) of each inode. The processes of `first` are looked at, and then the `others`.
pub fn find_holders(root: &Path, first: &[i32], others: bool, wanted: &HashMap<u32, u32>, budget: Duration) -> (HashMap<u32, (i32, i32)>, usize) {
    let start = Instant::now();
    let mut found: HashMap<u32, (i32, i32)> = HashMap::new();
    let mut denied = 0usize;
    // false: enough
    let mut look = |pid: i32| {
        if found.len() == wanted.len() || start.elapsed() >= budget {
            return false;
        }
        let fds = match std::fs::read_dir(root.join(pid.to_string()).join("fd")) {
            Ok(r) => r,
            Err(e) => {
                denied += (e.kind() == std::io::ErrorKind::PermissionDenied) as usize;
                return true; // ended, or no permission
            }
        };
        for (i, e) in fds.flatten().enumerate() {
            if i % 512 == 511 && start.elapsed() >= budget {
                return false;
            }
            if let Some(ino) = link_bytes(&e.path()).and_then(|l| socket_inode(&l)) {
                if wanted.contains_key(&ino) && !found.contains_key(&ino) {
                    if let Some(fd) = e.file_name().to_str().and_then(|s| s.parse().ok()) {
                        found.insert(ino, (pid, fd));
                    }
                }
            }
        }
        found.len() < wanted.len()
    };
    if first.iter().all(|p| look(*p)) && others {
        let uids: HashSet<u32> = wanted.values().copied().collect();
        // (not of an owner's user, -pid): the owners' processes first, each group from the highest pid down
        let mut keyed: Vec<(bool, i32)> = std::fs::read_dir(root).into_iter().flatten().flatten()
            .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok()).filter(|p| !first.contains(p)).map(|pid| {
                let own = std::fs::metadata(root.join(pid.to_string())).map_or(false, |m| uids.contains(&std::os::unix::fs::MetadataExt::uid(&m)));
                (!own, -pid)
            }).collect();
        keyed.sort_unstable();
        keyed.into_iter().all(|(_, p)| look(-p));
    }
    (found, denied)
}

fn owner(root: &Path, pid: i32, fd: i32, ino: u32) -> Option<Owner> {
    let dir = root.join(pid.to_string());
    // the descriptor must still be that socket: the process may have ended and its pid been reused
    if link_bytes(&dir.join("fd").join(fd.to_string())).and_then(|l| socket_inode(&l)) != Some(ino) {
        return None;
    }
    let mut comm = std::fs::read(dir.join("comm")).unwrap_or_default();
    while comm.last() == Some(&b'\n') {
        comm.pop();
    }
    Some(Owner { pid, comm, exe: link_bytes(&dir.join("exe")).unwrap_or_default() })
}

/// A new connection whose process is wanted.
#[derive(Clone, Copy, Debug)]
pub struct Wanted {
    pub inode: u32,
    /// the user of the socket
    pub uid: u32,
    /// the port of the server
    pub port: u16,
}

/// Processes looked at for one port before all others are
const FAMILY: usize = 64;
const MAX_PORTS: usize = 256;
/// So many descriptors of all processes together are remembered, 15 to 30 bytes each, and a process counts for eight. The workers of a server
/// share its connections, so what is known of a process is kept when another one had the last connection; it is asked again before it counts
const MAX_FDS: usize = 1 << 19;
/// More descriptors than can be listed in half of BUDGET (0.65 us each on the lab)
const MANY: u64 = 30_000;

/// For a watcher that asks again and again. The process that had the last connection of a port has the next one too, or a brother of it, or a
/// new child of the same server: these are looked at first, and of a process that was looked at before only the descriptors that can be new.
/// What they do not have is looked for in all processes (find_owners).
pub struct Owners {
    root: PathBuf,
    /// port -> the process that had its last connection, and the parent of that one (0: init, or not known)
    last: HashMap<u16, (i32, i32)>,
    /// process -> its descriptors: the inode of a socket (0: another file), and whether it was a connection
    fds: HashMap<i32, HashMap<i32, (u32, bool)>>,
}

impl Owners {
    pub fn new(root: &Path) -> Owners {
        Owners { root: root.into(), last: HashMap::new(), fds: HashMap::new() }
    }

    /// `there`: the inodes of all sockets that the table of connections has now. The rest as find_owners().
    pub fn find(&mut self, wanted: &[Wanted], there: &HashSet<u32>, budget: Duration) -> (HashMap<u32, Owner>, usize) {
        let start = Instant::now();
        let half = start + budget / 2;
        let mut left: HashMap<u32, Wanted> = wanted.iter().map(|w| (w.inode, *w)).collect();
        let mut out = HashMap::new();
        for port in wanted.iter().map(|w| w.port).collect::<HashSet<_>>() {
            for pid in self.last.get(&port).map_or(Vec::new(), |l| self.family(*l)) {
                if Instant::now() >= half || !left.values().any(|w| w.port == port) {
                    break;
                }
                for (ino, fd) in self.look(pid, port, &left, there, half) {
                    if let Some(o) = owner(&self.root, pid, fd, ino) {
                        left.remove(&ino);
                        out.insert(ino, o);
                    }
                }
            }
        }
        let mut denied = 0;
        if !left.is_empty() {
            let rest = left.values().map(|w| (w.inode, w.uid)).collect();
            // what is remembered of its owner is wrong, or was never there: unless there was no time for all of it
            let whole = Instant::now() < half;
            let (more, d) = find_owners(&self.root, &rest, budget);
            more.values().filter(|_| whole).for_each(|o| drop(self.fds.remove(&o.pid)));
            out.extend(more);
            denied = d;
        }
        if self.last.len() >= MAX_PORTS {
            self.last.clear();
        }
        for w in wanted {
            if let Some(o) = out.get(&w.inode).filter(|o| self.last.get(&w.port).map_or(true, |l| l.0 != o.pid)) {
                self.last.insert(w.port, (o.pid, self.parent(o.pid)));
            }
        }
        self.trim(MAX_FDS);
        (out, denied)
    }

    /// A server that makes a process for each connection leaves many that are gone.
    fn trim(&mut self, max: usize) {
        if self.fds.values().map(|k| k.len() + 8).sum::<usize>() > max {
            self.fds = HashMap::new();
        }
    }

    fn parent(&self, pid: i32) -> i32 {
        let s = std::fs::read(self.root.join(pid.to_string()).join("stat")).unwrap_or_default();
        let s = String::from_utf8_lossy(&s);
        s.rfind(')').and_then(|i| s[i + 1..].split_ascii_whitespace().nth(1)?.parse().ok()).filter(|p| *p > 2).unwrap_or(0)
    }

    /// proc_tid_children(5): of the main thread, as far as this kernel tells them.
    fn children(&self, pid: i32) -> Vec<i32> {
        let s = std::fs::read_to_string(self.root.join(format!("{}/task/{}/children", pid, pid))).unwrap_or_default();
        s.split_ascii_whitespace().filter_map(|p| p.parse().ok()).collect()
    }

    /// The process, its parent and the children of both, from the highest pid down. Nobody for init: it accepts the connections of some services
    /// (systemd.socket(5), Accept=) and has each one until the service that it starts for it has it too, and its children are all processes
    /// of the host.
    fn family(&self, (pid, parent): (i32, i32)) -> Vec<i32> {
        if pid <= 1 {
            return Vec::new();
        }
        let mut all = [vec![pid], self.children(pid)].concat();
        if parent > 0 {
            all.push(parent);
            all.extend(self.children(parent));
        }
        all.sort_unstable_by(|a, b| b.cmp(a));
        all.dedup();
        all.truncate(FAMILY);
        all
    }

    /// Those of `left` that the process holds, all of `port` if it can: (inode, descriptor).
    fn look(&mut self, pid: i32, port: u16, left: &HashMap<u32, Wanted>, there: &HashSet<u32>, until: Instant) -> Vec<(u32, i32)> {
        let dir = self.root.join(pid.to_string()).join("fd");
        let known = self.fds.entry(pid).or_default();
        let mut out: Vec<(u32, i32)> = Vec::new();
        // false: there is no such descriptor
        let ask = |known: &mut HashMap<i32, (u32, bool)>, out: &mut Vec<(u32, i32)>, fd: i32| {
            let Some(l) = link_bytes(&dir.join(fd.to_string())) else {
                known.remove(&fd);
                return false;
            };
            let ino = socket_inode(&l).unwrap_or(0);
            known.insert(fd, (ino, ino != 0 && there.contains(&ino)));
            if left.contains_key(&ino) && !out.iter().any(|o| o.0 == ino) {
                out.push((ino, fd));
            }
            true
        };
        let missing = |out: &[(u32, i32)]| left.values().any(|w| w.port == port && !out.iter().any(|o| o.0 == w.inode)) && Instant::now() < until;
        if !known.is_empty() {
            // a new descriptor gets the lowest free number: that of a connection which is gone, or the next above all
            let mut free: Vec<i32> = known.iter().filter(|(_, (i, c))| *c && !there.contains(i)).map(|k| *k.0).collect();
            free.sort_unstable();
            for fd in free {
                if missing(&out) {
                    ask(known, &mut out, fd);
                }
            }
            let mut next = known.keys().max().map_or(0, |m| m + 1);
            while missing(&out) && ask(known, &mut out, next) {
                next += 1;
            }
        }
        // the size of the directory is the number of its entries (since Linux 6.2, before that 0:
        // https://github.com/torvalds/linux/blob/master/fs/proc/fd.c, proc_fd_getattr()). A list that cannot be read in time says nothing
        if missing(&out) && std::fs::metadata(&dir).map_or(false, |m| m.len() <= MANY) {
            // ... or that of another file which it has closed
            let mut now: HashSet<i32> = HashSet::new();
            for (i, e) in std::fs::read_dir(&dir).into_iter().flatten().flatten().enumerate() {
                if i % 512 == 511 && Instant::now() >= until {
                    return out;
                }
                now.extend(e.file_name().to_str().and_then(|n| n.parse::<i32>().ok()));
            }
            known.retain(|fd, _| now.contains(fd));
            let mut new: Vec<i32> = now.into_iter().filter(|fd| known.get(fd).map_or(true, |k| !k.1)).collect();
            new.sort_unstable_by(|a, b| b.cmp(a));
            for fd in new {
                if !missing(&out) {
                    break;
                }
                ask(known, &mut out, fd);
            }
        }
        out
    }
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
    fn the_server_of_the_last_connection() {
        let root = proc_with("s", &[(400, "web", "/usr/sbin/web", &[(0, "/dev/null"), (3, "socket:[10]"), (4, "socket:[11]")]), (900, "other", "/usr/bin/other", &[(3, "pipe:[5]")])]);
        let at = |p: &str| root.join(p);
        std::fs::write(at("400/stat"), "400 (we b) S 300 1 1").unwrap();
        let long = Duration::from_secs(5);
        let there = |i: &[u32]| i.iter().copied().collect::<HashSet<u32>>();
        let want = |i: u32| [Wanted { inode: i, uid: 0, port: 80 }];
        let mut o = Owners::new(&root);
        let pid = |r: (HashMap<u32, Owner>, usize), i: u32| r.0.get(&i).map(|o| o.pid);
        assert_eq!(pid(o.find(&want(11), &there(&[10, 11]), long), 11), Some(400));
        assert_eq!((o.last[&80], o.fds.is_empty()), ((400, 300), true));
        // the next one: known now, and the other process is not looked at (it has it as well)
        symlink("socket:[12]", at("400/fd/5")).unwrap();
        symlink("socket:[12]", at("900/fd/5")).unwrap();
        assert_eq!(pid(o.find(&want(12), &there(&[10, 11, 12]), long), 12), Some(400));
        assert_eq!(o.fds[&400][&5], (12, true));
        // above all others, in the place of a connection that is gone, in that of a file that was closed
        for (fd, ino, now) in [(6, 13, vec![10, 11, 12, 13]), (4, 14, vec![10, 12, 13, 14]), (0, 15, vec![10, 12, 13, 14, 15])] {
            let f = at(&format!("400/fd/{}", fd));
            let _ = std::fs::remove_file(&f);
            symlink(format!("socket:[{}]", ino), &f).unwrap();
            assert_eq!(pid(o.find(&want(ino), &there(&now), long), ino), Some(400), "{}", ino);
        }
        // a new child of the same server, then nobody
        std::fs::create_dir_all(at("950/fd")).unwrap();
        std::fs::create_dir_all(at("400/task/400")).unwrap();
        std::fs::write(at("400/task/400/children"), "950 ").unwrap();
        std::fs::write(at("950/comm"), "child\n").unwrap();
        std::fs::write(at("950/stat"), "950 (child) S 400 1 1").unwrap();
        symlink("socket:[16]", at("950/fd/1")).unwrap();
        assert_eq!(pid(o.find(&want(16), &there(&[16]), long), 16), Some(950));
        assert_eq!((o.last[&80], pid(o.find(&want(17), &there(&[17]), long), 17)), ((950, 400), None));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_workers_of_a_server_are_remembered() {
        let root = proc_with("w", &[(400, "web", "/usr/sbin/web", &[]), (401, "web", "/usr/sbin/web", &[(3, "socket:[10]")]), (402, "web", "/usr/sbin/web", &[(3, "socket:[11]")])]);
        let at = |p: &str| root.join(p);
        for (pid, parent) in [(400, 300), (401, 400), (402, 400)] {
            std::fs::write(at(&format!("{}/stat", pid)), format!("{} (web) S {} 1 1", pid, parent)).unwrap();
        }
        std::fs::create_dir_all(at("400/task/400")).unwrap();
        std::fs::write(at("400/task/400/children"), "401 402 ").unwrap();
        let mut o = Owners::new(&root);
        let mut find = |inodes: &[u32], there: &[u32]| {
            let w: Vec<Wanted> = inodes.iter().map(|i| Wanted { inode: *i, uid: 0, port: 80 }).collect();
            let r = o.find(&w, &there.iter().copied().collect(), Duration::from_secs(5)).0;
            let mut known: Vec<i32> = o.fds.keys().copied().collect();
            known.sort_unstable();
            (inodes.iter().map(|i| r.get(i).map(|o| o.pid)).collect::<Vec<_>>(), known)
        };
        assert_eq!(find(&[10, 11], &[10, 11]).0, [Some(401), Some(402)]);
        // each has a new one in the place of the old one: both are looked at, and both are known afterwards
        for (pid, ino) in [(401, 20), (402, 21)] {
            std::fs::remove_file(at(&format!("{}/fd/3", pid))).unwrap();
            symlink(format!("socket:[{}]", ino), at(&format!("{}/fd/3", pid))).unwrap();
        }
        assert_eq!(find(&[20, 21], &[20, 21]), (vec![Some(401), Some(402)], vec![401, 402]));
        // one that had none for a long time is still known
        for i in 0..20 {
            let _ = std::fs::remove_file(at("402/fd/3"));
            symlink(format!("socket:[{}]", 30 + i), at("402/fd/3")).unwrap();
            assert_eq!(find(&[30 + i], &[20, 30 + i]), (vec![Some(402)], vec![401, 402]));
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// As systemd does it for a socket with Accept=yes: it has the connection until the process of the service has it too.
    #[test]
    fn a_connection_that_init_hands_on() {
        let root = proc_with("i", &[(1, "systemd", "/usr/lib/systemd/systemd", &[(40, "socket:[10]")]), (300, "sleep", "/usr/bin/sleep", &[(0, "/dev/null")])]);
        let at = |p: &str| root.join(p);
        std::fs::write(at("1/stat"), "1 (systemd) S 0 1 1").unwrap();
        let mut o = Owners::new(&root);
        let mut find = |i: u32| o.find(&[Wanted { inode: i, uid: 0, port: 4444 }], &(10..=i).collect(), Duration::from_secs(5)).0.get(&i).map(|o| o.pid);
        assert_eq!(find(10), Some(1));
        for i in 11..14 {
            let pid = 500 + i;
            std::fs::create_dir_all(at(&format!("{}/fd", pid))).unwrap();
            std::fs::write(at(&format!("{}/stat", pid)), format!("{} (service) S 1 1 1", pid)).unwrap();
            for d in [format!("{}/fd/0", pid), format!("1/fd/{}", 30 + i)] {
                symlink(format!("socket:[{}]", i), at(&d)).unwrap();
            }
            assert_eq!(find(i), Some(pid as i32));
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn processes_that_are_gone_take_no_room_for_ever() {
        let mut o = Owners::new(Path::new("/nonexistent"));
        o.fds = (0..100).map(|p| (p, HashMap::from([(3, (7, true)), (4, (8, true))]))).collect();
        o.trim(1000);
        assert_eq!(o.fds.len(), 100);
        o.trim(999);
        assert_eq!((o.fds.len(), o.fds.capacity()), (0, 0));
    }

    #[test]
    fn one_with_very_many_descriptors() {
        // (a directory of a disk file system has another size than one of /proc: one of the real /proc is needed)
        let mut files: Vec<std::fs::File> = Vec::new();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        while files.len() < 600 {
            match std::fs::File::open("/dev/null") { Ok(f) => files.push(f), Err(_) => break }
        }
        let me = std::process::id() as i32;
        let ino = |l: &std::net::TcpListener| std::fs::metadata(format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(l))).map(|m| std::os::unix::fs::MetadataExt::ino(&m) as u32).unwrap();
        let mut o = Owners::new(Path::new("/proc"));
        o.last.insert(80, (me, 0));
        let w = Wanted { inode: ino(&l), uid: 0, port: 80 };
        // no time is left: nothing is remembered of it, and the look ends
        let left: HashMap<u32, Wanted> = [(w.inode, w)].into_iter().collect();
        assert!(o.look(me, 80, &left, &HashSet::new(), Instant::now()).is_empty() && o.fds[&me].is_empty());
        assert_eq!(o.find(&[w], &[w.inode].into_iter().collect(), Duration::from_secs(5)).0[&w.inode].pid, me);
        assert!(std::fs::metadata("/proc/self/fd").unwrap().len() < MANY);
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
