//! Which containers there are, and which process is in which one.
//!
//! A container is known by its control group: the engine makes it and chooses its name, and a process in a container cannot change that (container.rs).
//! A process belongs to the container whose group it is in, or whose mount namespace: nsenter(1) enters the one without the other. Threads and
//! processes are noted when they are made and forgotten when they end, so an act is that of the container also when the process is gone.
//!
//! Who starts a container chooses the group above its own (`--cgroup-parent`), also that of another one. So it counts who made a group: a process of the
//! host makes it for the innermost container in its path; what a container makes below its own group is its own, whatever it is called. And a program that
//! comes from outside with mounts and a root directory that nobody in the container has is another container, not somebody who enters this one.
//!
//! Who starts one by hand can give its group any name, or none (`ctr run --cgroup`, `runc run`, bwrap(1), Podman without systemd). Such a one is known by what
//! makes it a container: mounts, process numbers and a root directory of its own. Its ID here is that of its mount namespace, as lsns(8) shows it, and
//! it ends with its last process. One that has the process numbers of the host is not told from a service or a snap with its own mounts.
//!
//! A container starts with its first program that is one of its own. What the runtime starts in there before ("hooks") has still the root directory of the host, or
//! is made by such a one: hooked(). One that is restored (`docker start --checkpoint`, `podman container restore`) has none: criu(8) makes its processes and
//! gives them their memory from files. So whoever comes from the host into a container where nothing has started is looked at some moments later, or as soon as he
//! does what is watched, by the file that it runs: arrived, resumed(), acts().
//! Sources: cgroups(7) https://man7.org/linux/man-pages/man7/cgroups.7.html, https://docs.kernel.org/admin-guide/cgroup-v2.html; the number of a
//! control group is the inode of its directory (inferred from include/linux/cgroup.h, cgroup_id()); https://criu.org/Docker, https://criu.org/Checkpoint/Restore;
//! hooks: https://github.com/opencontainers/runtime-spec/blob/main/config.md (POSIX-platform Hooks), https://github.com/containers/crun/blob/1.32/src/libcrun/container.c
//! (createContainer: by the first process, before it changes its root directory), and one that makes namespaces of its own
//! https://github.com/NVIDIA/nvidia-container-toolkit/blob/v1.18.0/internal/ldconfig/ldconfig_linux.go; a process that never called execve(2): PF_FORKNOEXEC,
//! include/linux/sched.h, set by copy_process() and taken away by begin_new_exec().

use std::collections::{HashMap, HashSet};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{DirEntryExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use auditd_modular::container::{by_bundle, inner, owner, place, About, Place};
use auditd_modular::now_s;
use auditd_modular::process::{id_of, lines, mount_point, process_of, read_text, small, stat_field};
use auditd_modular::starts::{self, Id};
use crate::image::{begins_anew, mount_id, on_itself, patient, root_id, Eyes, Made, Mount, View, PATIENCE, TIMELY};
use crate::kernel::{bits, root_of_host, Is, Spaces};

/// A number that no container had before it, as long as this program runs
pub(crate) type Key = u32;

/// So many processes are looked at when the watcher starts, or after it lost events; and so many control groups are kept
const MANY: usize = 200_000;
/// ... which it does not do more often than this
const AGAIN: Duration = Duration::from_secs(10);
/// So many control groups are looked at then: the path of each waits in memory
const GROUPS: usize = 50_000;
/// So much memory may the lists of mounts of all containers take, about
const LISTS: usize = 24 << 20;
/// A container that something came into, and where no program has started, is looked at after this time, and then each time after twice as much, up to so many times
const RESTORED: Duration = Duration::from_millis(1500);
const TWICE: u32 = 5;
/// So many containers that are being made at the same time are looked at for a program that could be one that helps with it
const FEW: usize = 32;
/// Who does something on the way into a container is looked at in /proc. That takes the longer the more processes and mounts there are, and an ordinary user can make many of both in a group
/// that is named like a container. So much of each second may it take for one, and for all
const LOOKS: Duration = Duration::from_millis(50);
const ALL_LOOKS: Duration = Duration::from_millis(250);
const SECOND: Duration = Duration::from_secs(1);
/// The kernel tells the start of a process in hundredths of a second
const TICKS: i64 = 20_000_000;
/// So many control groups are kept that are only named like a container: no program has started there yet. An ordinary user can make as many as he likes below
/// his own group. More of them are looked up when a program starts there.
const IDLE: usize = 4096;

#[derive(Clone, Debug)]
pub(crate) struct Container {
    pub(crate) id: String,
    pub(crate) engine: &'static str,
    /// the user of the host who has it in his part of the tree (container::owner())
    pub(crate) owner: Option<u32>,
    /// of its pod
    pub(crate) uid: String,
    /// the path of its control group; empty: known by its namespaces only
    pub(crate) path: String,
    /// when its first program ran: nanoseconds of the clock of the events, and of the time of the day. None: not yet
    pub(crate) started: Option<(u64, i64)>,
    /// when that was heard of, by the first clock: one that was restored had started before
    known: u64,
    pub(crate) spaces: Spaces,
    /// the process that was seen in it first
    pub(crate) first: i32,
    /// the capabilities that this one, or a program it starts, can have at most
    pub(crate) bound: u64,
    /// its root directory; (0, 0): not known
    pub(crate) root: Id,
    /// what was seen in it calls itself like the runtime, so its first program may still be to come
    pub(crate) waits: bool,
    pub(crate) about: Option<Arc<About>>,
    /// its mounts, when they were read, and when something was mounted in there since
    pub(crate) view: Option<Arc<View>>,
    pub(crate) viewed: Instant,
    pub(crate) mounted: Option<Instant>,
    pub(crate) made: Made,
    /// it has made a group of fanotify(7) that gets what others open
    pub(crate) listens: bool,
    /// the number of its overlay is that of another one now: see numbered()
    over: bool,
    /// the mount that has the program of the runtime that was last seen on its way in; 0: none
    runtime: u64,
}

impl Container {
    /// A step that makes an image: BuildKit itself says so, not the name of the control group (container.rs, builds()).
    pub(crate) fn builds(&self) -> bool {
        self.about.as_ref().map_or(false, |a| a.build)
    }
}

/// A process or thread in a container.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Task {
    pub(crate) of: Key,
    /// it, or one that made it, came in from outside: `docker exec`, `kubectl exec`, nsenter(1)
    pub(crate) joined: bool,
    /// it is still the program of the host that came in: the runtime, or nsenter(1)
    pub(crate) enters: bool,
    /// the mount namespace it is in; 0: not known
    pub(crate) mnt: u32,
    /// the root directory of the host is its own, and that was told: of what it starts there it is not told again
    pub(crate) out: bool,
    pub(crate) ran: Ran,
}

/// What the kernel said of the program file of a process when it was started. What the process does is often looked at when it is gone, and its container with it (`docker run --rm`):
/// then there is nobody left to look at the file with.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Ran {
    pub(crate) magic: u64,
    pub(crate) upper: bool,
    pub(crate) known: bool,
    pub(crate) unlinked: bool,
    pub(crate) changed: i64,
    pub(crate) own: u64,
    /// the time of the day when it started, in nanoseconds; 0: nobody has seen it
    pub(crate) at: i64,
    /// The mount namespace and the root directory that its process had then: by these it calls its files; 0 and (0, 0): not known. (Tetragon does not tell the second one: that is
    /// looked for in /proc when its line comes, some moments later)
    pub(crate) mnt: u32,
    pub(crate) root: Id,
}

impl Ran {
    pub(crate) fn of(is: &Is, at: i64) -> Ran {
        Ran { magic: is.magic, upper: is.upper, known: is.known, unlinked: is.unlinked, changed: is.changed, own: is.own, at, mnt: is.spaces.mnt, root: is.root }
    }
}

/// A mount namespace that processes of a container are in. The kernel gives the lowest number that is free to the next one (alloc_mnt_ns(), fs/namespace.c;
/// proc_alloc_inum(), fs/proc/generic.c): when the last of them has left it, the number says nothing about the container any more.
struct Space {
    of: Key,
    tasks: usize,
}

/// How a control group came to be looked at.
#[derive(Clone, Copy, PartialEq)]
enum Seen {
    /// a process of the host has just made it
    Made,
    /// it is there, or a container has made it
    There,
    /// a program runs in it
    Used,
}

/// How a process came to run a program in a container.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Came {
    /// it was made in there
    Inside,
    /// made by one that has come in, but has run no program of its own yet: what a runtime starts before the container ("hooks")
    Behind,
    /// it was put into the control group: an engine
    Group,
    /// only its mount namespace is that of the container
    Space,
}

pub(crate) struct Table {
    host: Spaces,
    /// its root directory
    pub(crate) root: Id,
    next: Key,
    pub(crate) containers: HashMap<Key, Container>,
    /// path of the control group -> container
    paths: HashMap<String, Key>,
    /// of the one tree: every group there is
    groups: HashMap<u64, Option<Key>>,
    spaces: HashMap<u32, Space>,
    tasks: HashMap<i32, Task>,
    /// tasks that were gone when they were last looked for, and nothing had told their end: of a thread that starts a program, and of one that went into
    /// the host's mount namespace, no event says so
    gone: HashSet<i32>,
    /// processes in a container that call themselves like the runtime, see take_in(); and those that were still on their way in at the last tidy()
    waiting: Vec<i32>,
    entering: HashSet<i32>,
    /// what a runtime has started in a container before the first program of that ("hooks" of the OCI runtime specification), and what those have made: it is none of
    /// the container's. For a minute at most: a container in which something runs for so long is taken for one that runs (tidy())
    hooks: HashSet<i32>,
    /// the sensor tells the number of each file system that is made
    pub(crate) numbers: bool,
    /// containers in which nothing has started yet
    idle: usize,
    /// those of them that something of the host came into: when they are looked at next, and how often that was done
    arrived: HashMap<Key, (Instant, u32)>,
    /// mount namespaces of the host's own programs: services with mounts of their own, and an engine that is a snap. With a process that is in it, and its root directory
    sides: HashMap<u32, (i32, Id)>,
    /// where the one tree is mounted
    tree: Option<PathBuf>,
    /// ... and one of the older ones: an engine that uses them has a group for each container in all of them, at the same place
    older: Option<PathBuf>,
    /// there are older trees besides (version 1): engines use them, and the events do not have the group of a process in them
    old: bool,
    looked: Option<Instant>,
    /// not before this time the tree is walked through for one process
    walk_again: Instant,
    looks: Looks,
}

/// How long in this second was looked at who is in the containers.
#[derive(Default)]
struct Looks {
    since: Option<Instant>,
    took: HashMap<Key, Duration>,
}

impl Looks {
    fn may(&mut self, k: Key) -> bool {
        if self.since.map_or(true, |t| t.elapsed() >= SECOND) {
            *self = Looks { since: Some(Instant::now()), took: HashMap::new() };
        }
        self.took.get(&k).map_or(true, |t| *t < LOOKS) && self.took.values().sum::<Duration>() < ALL_LOOKS
    }
}

/// The time of the day in nanoseconds, as the times of files are. A container and what is written in it can be of the same second.
pub(crate) fn nanos(s: f64) -> i64 {
    (s * 1e9) as i64
}

/// For how long a process has been there, in nanoseconds: proc_pid_stat(5) (starttime: ticks since the machine was started, CLOCK_BOOTTIME).
fn age(pid: i32) -> Option<i64> {
    let ticks = stat_field(&small(&format!("/proc/{}/stat", pid))?, 22)? as i64;
    let mut up = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut up) } != 0 {
        return None;
    }
    Some(up.tv_sec * 1_000_000_000 + up.tv_nsec - ticks * (1_000_000_000 / unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1)))
}

/// When it was started, in nanoseconds of the time of the day.
pub(crate) fn began(pid: i32) -> Option<i64> {
    age(pid).map(|a| nanos(now_s()) - a)
}

/// The place of a process, as /proc/PID/cgroup tells it: "0::/path", or with version 1 one line for each tree.
fn place_of(cgroup: &[u8]) -> Option<(Place, String)> {
    String::from_utf8_lossy(cgroup).lines().find_map(|l| {
        let path = l.splitn(3, ':').nth(2)?;
        known(path).map(|p| (p, path.to_string()))
    })
}

fn known(path: &str) -> Option<Place> {
    place(path).or_else(|| by_bundle(path))
}

impl Table {
    pub(crate) fn new(host: Spaces) -> Table {
        let at = |kind: &str, with: &str| lines("/proc/self/mountinfo").find_map(|l| {
            let (a, b) = l.split_once(" - ")?;
            (b.split(' ').next() == Some(kind) && (with.is_empty() || b.rsplit(' ').next()?.split(',').any(|o| o == with))).then(|| a.split(' ').nth(4).map(mount_point)).flatten()
        });
        let (tree, older) = (at("cgroup2", ""), at("cgroup", "pids").or_else(|| at("cgroup", "memory")));
        // "0::/": only version 2
        let old = small("/proc/self/cgroup").map_or(false, |c| c.iter().filter(|b| **b == b'\n').count() > 1);
        Table { host, root: root_of_host(), next: 0, containers: HashMap::new(), paths: HashMap::new(), groups: HashMap::new(), spaces: HashMap::new(), tasks: HashMap::new(), gone: HashSet::new(), waiting: Vec::new(), entering: HashSet::new(), hooks: HashSet::new(), numbers: false, idle: 0, arrived: HashMap::new(), sides: HashMap::new(), tree, older, old, looked: None, walk_again: Instant::now(), looks: Looks::default() }
    }

    #[cfg(test)]
    pub(crate) fn empty(host: Spaces) -> Table {
        Table { tree: None, older: None, old: false, root: (1, 2), numbers: true, ..Table::new(host) }
    }

    /// The container whose control group is at `path` or below it. None: a group of the host, or one of too many (IDLE).
    fn container(&mut self, path: &str, seen: Seen) -> Option<Key> {
        let path = path.strip_suffix(" (deleted)").unwrap_or(path);
        let p = if seen == Seen::Made {
            inner(path).or_else(|| by_bundle(path))
        } else {
            // the innermost of those that are known
            let mut end = path.len();
            loop {
                if let Some(k) = self.paths.get(&path[..end]) {
                    return Some(*k);
                }
                match path[..end].rfind('/') {
                    Some(n) => end = n,
                    None => break known(path),
                }
            }
        }?;
        let top = &path[..p.end];
        if let Some(k) = self.paths.get(top) {
            return Some(*k);
        }
        if seen != Seen::Used && self.idle >= IDLE {
            return None;
        }
        let k = self.new_one(p.id, p.engine, p.pod.unwrap_or_default(), top.to_string());
        self.paths.insert(top.to_string(), k);
        Some(k)
    }

    fn new_one(&mut self, id: String, engine: &'static str, uid: String, path: String) -> Key {
        self.next += 1;
        self.idle += 1;
        self.containers.insert(self.next, Container { id, engine, owner: owner(&path), uid, path, started: None, known: 0, spaces: Spaces::default(), first: 0, bound: 0, root: (0, 0), waits: false, about: None, view: None, viewed: Instant::now(), mounted: None, made: Made::default(), listens: false, over: false, runtime: 0 });
        self.next
    }

    /// One whose group has no name of an engine, or that of another container (`below`). `root`: its root directory, when it is known already.
    fn unnamed(&mut self, pid: i32, spaces: &Spaces, root: Id, below: bool) -> Option<Key> {
        let own = |a: u32, b: u32| a != 0 && a != b;
        if !own(spaces.mnt, self.host.mnt) || !below && !own(spaces.pid, self.host.pid) {
            return None;
        }
        // one that does not answer is not that of the host
        let root = if root.1 != 0 { root } else { root_of(pid, spaces.mnt)? };
        if root == self.root {
            return None;
        }
        Some(self.new_one(format!("mnt:[{}]", spaces.mnt), "unknown", String::new(), String::new()))
    }

    /// Its first program runs. `at`, `clock`: when, as in Container.
    pub(crate) fn begins(&mut self, k: Key, at: u64, clock: i64, pid: i32, spaces: Spaces, bound: u64, root: Id) {
        self.claims(k, spaces.mnt);
        if let Some(c) = self.containers.get_mut(&k) {
            if c.started.is_none() {
                self.idle -= 1;
            }
            (c.started, c.known, c.first, c.spaces, c.bound, c.root, c.waits) = (Some((at, clock)), at, pid, spaces, bound, root, false);
            begins_anew(spaces.mnt);
        }
    }

    /// The first program of a container has these mounts. The number can still be that of a container before it: the end of a process is noted some time after it, and the next
    /// namespace has got its number by then. When none of that one's processes is there with these mounts, they are this one's.
    fn claims(&mut self, k: Key, mnt: u32) {
        let Some(was) = self.of_space(mnt).filter(|o| *o != k) else { return };
        let its = |t: &Task| t.of == was && t.mnt == mnt;
        if self.tasks.iter().any(|(p, t)| its(t) && mnt_of(*p) == mnt) {
            return;
        }
        self.tasks.values_mut().filter(|t| its(t)).for_each(|t| t.mnt = 0);
        let tasks = self.tasks.values().filter(|t| !t.enters && t.mnt == mnt).count();
        self.spaces.insert(mnt, Space { of: k, tasks });
    }

    /// Something in a container has mounted a file system. Not the runtime, which makes it ready before the first program runs. `dev`: its number, which Tetragon and a kernel
    /// without probes on the end of a function do not tell.
    pub(crate) fn made(&mut self, k: Key, dev: Option<u32>, kind: &str) {
        let Some(c) = self.containers.get(&k).filter(|c| c.started.is_some() && dev != Some(0) && !TIMELY.contains(&kind)) else { return };
        // An overlay shows the times of its layers. The containers in a container (docker:dind, kind) have one each: they count only where there is something that can be such a layer
        if kind != "overlay" || !c.made.none() {
            c.made.adds(dev);
        }
    }

    /// Is this file system, on which a program lies that was started in there, one of these (View::is_made())? `inside`: what came in from outside, or has gone into other mounts than those of the
    /// container, can run a program of the host, whose file system is not in the list either: then only a number that was told counts.
    pub(crate) fn is_made(&self, k: Key, dev: u32, magic: u64, inside: bool) -> bool {
        self.containers.get(&k).map_or(false, |c| c.made.has(dev) || inside && c.view.as_ref().map_or(false, |v| v.is_made(dev, magic)))
    }

    /// The mounts of a container as they are now. When all lists together take too much, who has the longest one gives most of it: a container can make a hundred
    /// thousand mounts, and there can be a hundred of such containers.
    pub(crate) fn sees(&mut self, k: Key, v: View) {
        let Some(c) = self.containers.get_mut(&k) else { return };
        let mut v = match &c.view {
            Some(first) => v.after(first),
            None => v,
        };
        v.made = c.made.clone();
        (c.view, c.viewed) = (Some(Arc::new(v)), Instant::now());
        let size = |c: &Container| c.view.as_ref().map_or(0, |v| v.size);
        while self.containers.values().map(size).sum::<usize>() > LISTS {
            let Some(c) = self.containers.values_mut().max_by_key(|c| size(c)) else { return };
            let Some(few) = c.view.as_ref().and_then(|v| v.cut()) else { return };
            c.view = Some(Arc::new(few));
        }
    }

    /// The mounts of a container, as this process of it has them. The first program can have another root directory (chroot(2)), or other mounts, before anybody has looked: then this is a part of them.
    pub(crate) fn listed<'a>(&self, k: Key, pid: i32, host: impl FnOnce() -> &'a [Mount]) -> Option<View> {
        let (v, c) = (View::of(pid)?, self.containers.get(&k)?);
        let same = c.spaces.mnt == 0 || mnt_of(pid) == c.spaces.mnt;
        if same && v.begins_on(c.root.0) && (v.is_top(Path::new("/")) || root_of(pid, c.spaces.mnt) == Some(c.root)) {
            return Some(v);
        }
        let mut v = v.seen_from(c.root.0, host());
        if !same {
            // it can have unmounted some of them in there
            v.part.get_or_insert_with(String::new);
        }
        Some(v)
    }

    /// Through whom the files of a container are looked at, for this process of it, which `maker` has made, and has started a program (`ran`).
    pub(crate) fn eyes(&self, k: Key, pid: i32, maker: i32, ran: Option<&Ran>) -> Eyes {
        let at = ran.map_or_else(Default::default, |r| (r.mnt, r.root));
        self.containers.get(&k).map_or(Eyes { pid, at, ..Eyes::default() }, |c| Eyes { pid, others: [maker, c.first], mnt: c.spaces.mnt, home: c.root, at })
    }

    /// Is it a mount namespace of a program of the host? The number of one that is gone can be that of a new one of a container, so a process has to be in it.
    pub(crate) fn side(&mut self, mnt: u32) -> bool {
        let Some((pid, _)) = self.sides.get(&mnt) else { return false };
        let there = mnt_of(*pid) == mnt;
        if !there {
            self.sides.remove(&mnt);
        }
        there
    }

    /// `root`: its root directory, when it is known already.
    fn aside(&mut self, mnt: u32, pid: i32, root: Id) {
        if self.sides.len() < MANY && !self.side(mnt) {
            let root = if root.1 != 0 { root } else { root_of(pid, mnt).unwrap_or_default() };
            self.sides.insert(mnt, (pid, root));
        }
    }

    /// Notes a task; what was known under its number is forgotten. While it only comes in, it can still be in the mount namespace of its engine. One that got
    /// into the mounts of a service of the host does not make them those of its container.
    fn put(&mut self, tid: i32, t: Task) {
        self.take(tid);
        if !t.enters && t.mnt != 0 && t.mnt != self.host.mnt && !self.side(t.mnt) {
            self.spaces.entry(t.mnt).or_insert(Space { of: t.of, tasks: 0 }).tasks += 1;
        }
        self.tasks.insert(tid, t);
    }

    fn take(&mut self, tid: i32) -> Option<Task> {
        let t = self.tasks.remove(&tid)?;
        if let Some(s) = self.spaces.get_mut(&t.mnt).filter(|_| !t.enters) {
            s.tasks = s.tasks.saturating_sub(1);
            if s.tasks == 0 {
                self.spaces.remove(&t.mnt);
            }
        }
        Some(t)
    }

    /// Every control group and every process there is now. What runs already is no start: those who are new to this table are returned with one of
    /// their processes.
    pub(crate) fn look(&mut self, at: u64, clock: i64) -> Vec<(Key, i32)> {
        self.looked = Some(Instant::now());
        self.walk();
        let before = std::mem::take(&mut self.tasks);
        self.hooks.retain(|p| before.get(p).map_or(false, |t| t.enters && mnt_of(*p) == t.mnt));
        self.spaces.clear();
        self.sides.clear();
        (self.waiting, self.entering) = Default::default();
        let mut all: Vec<i32> = std::fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect();
        // first those whose container is known: of one that no engine named it is known by them only
        all.sort_by_key(|p| before.get(p).map_or(true, |t| t.enters));
        all.truncate(MANY);
        let mut known = Known::new();
        let mut new: Vec<(Key, i32)> = all.iter().filter_map(|pid| self.take_in(*pid, at, clock, true, Some(&before), &mut known)).collect();
        self.oldest(&all, &mut new);
        // whoever asks how long ago this was means its end: a host with very many processes would do nothing else
        self.looked = Some(Instant::now());
        new
    }

    /// The first process of each of these containers is the oldest of `all`, and not the one with the lowest number: the kernel begins again with low ones when it has reached the highest (proc_sys_kernel(5),
    /// pid_max). By that one the container is known: since when it runs, its root directory, and what it may do.
    fn oldest(&mut self, all: &[i32], new: &mut [(Key, i32)]) {
        let mut first: HashMap<Key, (u64, u32, i32)> = new.iter().map(|n| (n.0, (u64::MAX, 0, n.1))).collect();
        for p in all {
            let Some(f) = self.tasks.get(p).filter(|t| !t.enters).and_then(|t| first.get_mut(&t.of)) else { continue };
            let Some(began) = small(&format!("/proc/{}/stat", p)).and_then(|s| stat_field(&s, 22)).filter(|b| *b <= f.0) else { continue };
            // two can be of the same hundredth of a second
            *f = (*f).min((began, number_inside(*p), *p));
        }
        for n in new.iter_mut() {
            let (Some(c), Some(p)) = (self.containers.get(&n.0), first.get(&n.0).map(|f| f.2).filter(|p| *p != n.1)) else { continue };
            let (at, clock) = c.started.unwrap_or_default();
            n.1 = p;
            self.begins(n.0, at, clock, p, spaces_of(p), bits(p, "CapBnd:"), root_of(p, mnt_of(p)).unwrap_or_default());
        }
    }

    /// A process that runs already, with its threads. The runtime waits in a new container until the first program is to run, and what it does there before is not
    /// of the container. By what it calls itself nobody can know it (runc(8) is `runc init` then, crun(1) is not, and any process can say so): the file that it
    /// runs lies outside. Who still waits when it is looked for a second time (tidy()) is of the container, and if a program follows after all, it is told as the
    /// first one.
    /// `before`: when everything is looked at, what was known of the tasks. How one came in, and that it is out, is nowhere in /proc.
    fn take_in(&mut self, pid: i32, at: u64, clock: i64, once: bool, before: Option<&HashMap<i32, Task>>, known: &mut Known) -> Option<(Key, i32)> {
        let mnt = mnt_of(pid);
        let threads = || threads(pid);
        let was = |t: i32| before.and_then(|b| b.get(&t).copied());
        if mnt == self.host.mnt {
            // one that got out of its container is still told as that container's
            if let Some(t) = was(pid).filter(|t| t.mnt == mnt && !t.enters && self.containers.contains_key(&t.of)) {
                threads().into_iter().for_each(|x| self.put(x, t));
            }
            return None;
        }
        if mnt == 0 {
            return None;
        }
        if self.hooks.contains(&pid) {
            if let Some(t) = was(pid).filter(|t| self.containers.contains_key(&t.of)) {
                self.put(pid, t);
            }
            return None;
        }
        // who was in there before is no runtime, wherever its program is: after chroot(2) its list of mounts has only those below the new root
        let waits = was(pid).map_or(true, |t| t.enters) && runs_in(pid, pid, mnt, known) != Some(true);
        if waits && once {
            self.waiting.push(pid);
            return None;
        }
        let group = small(&format!("/proc/{}/cgroup", pid)).and_then(|c| place_of(&c)).and_then(|(_, path)| self.container(&path, Seen::Used));
        let known = self.still(was(pid).filter(|t| !t.enters && t.mnt == mnt).map(|t| t.of), group, mnt);
        // made since this look began: the events that are waiting tell it from the beginning
        if before.is_some() && known.map_or(true, |k| self.containers[&k].started.is_none()) && began(pid).map_or(false, |t| t > clock) {
            return None;
        }
        let Some(k) = known.or_else(|| self.unnamed(pid, &spaces_of(pid), (0, 0), false)) else {
            self.aside(mnt, pid, (0, 0));
            return None;
        };
        let new = self.containers[&k].started.is_none();
        if new {
            self.begins(k, at, clock, pid, spaces_of(pid), bits(pid, "CapBnd:"), root_of(pid, mnt).unwrap_or_default());
            self.containers.entry(k).and_modify(|c| c.waits = waits);
        }
        // it can end at this moment: then its end is told like any other
        let all = Some(threads()).filter(|l| !l.is_empty()).unwrap_or_else(|| vec![pid]);
        for t in all {
            let old = was(t).filter(|t| t.of == k && !t.enters);
            self.put(t, Task { of: k, joined: old.map_or(false, |t| t.joined), enters: false, mnt, out: old.map_or(false, |t| t.out), ran: old.map_or(Ran::default(), |t| t.ran) });
        }
        new.then_some((k, pid))
    }

    /// The groups of the one tree.
    fn walk(&mut self) {
        let Some(tree) = self.tree.clone() else { return };
        self.groups.clear();
        let (mut todo, mut n, began) = (vec![tree.clone()], 0, Instant::now());
        while let Some(d) = todo.pop() {
            for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                if e.file_type().map_or(false, |t| t.is_dir()) && n < GROUPS {
                    n += 1;
                    let p = e.path();
                    let path = below(&p, &tree);
                    let of = self.container(&path, Seen::There);
                    self.note(e.ino(), &path, of);
                    todo.push(p);
                }
            }
        }
        // the root itself
        self.groups.insert(std::fs::metadata(&tree).map_or(1, |m| m.ino()), None);
        // those that ended before anything started in them, and no event said so; one of an older tree is not here
        let there: HashSet<Key> = self.groups.values().flatten().copied().collect();
        let gone: Vec<Key> = self.containers.iter().filter(|(k, c)| c.started.is_none() && !self.old && !there.contains(k)).map(|(k, _)| *k).collect();
        gone.into_iter().for_each(|k| drop(self.forget(k)));
        // somebody who makes very many groups does not keep the watcher busy with them
        self.walk_again = Instant::now() + (began.elapsed() * 20).max(Duration::from_secs(1));
    }

    /// Whose group it is. One that has the name of a container but no place in the table is left out, so of_group() asks when a program starts there.
    fn note(&mut self, id: u64, path: &str, of: Option<Key>) {
        if self.groups.len() < MANY && (of.is_some() || self.idle < IDLE || known(path).is_none()) {
            self.groups.insert(id, of);
        }
    }

    /// Containers that have ended and no event says so: none of their processes is left. `all` false: only of those that have no control group to tell it.
    pub(crate) fn ended(&mut self, all: bool) -> Vec<Container> {
        if !self.containers.values().any(|c| c.started.is_some() && (all || c.path.is_empty())) {
            return Vec::new();
        }
        let live: std::collections::HashSet<Key> = self.tasks.values().map(|t| t.of).collect();
        let gone: Vec<Key> = self.containers.iter().filter(|(k, c)| c.started.is_some() && (all || c.path.is_empty()) && !live.contains(k)).map(|(k, _)| *k).collect();
        gone.into_iter().filter_map(|k| self.remove(k)).collect()
    }

    /// Events were lost: once in a while everything is looked at again. None: it is too early for that.
    pub(crate) fn lost(&mut self, at: u64, clock: i64) -> Option<Vec<(Key, i32)>> {
        if self.looked.map_or(false, |t| t.elapsed() < AGAIN) {
            return None;
        }
        Some(self.look(at, clock))
    }

    /// A control group was made or removed, by the thread `by` (0: not known). A container that is gone with its group is returned.
    pub(crate) fn group(&mut self, id: u64, path: &str, made: bool, one: bool, by: i32) -> Option<Container> {
        if made {
            let of = self.container(path, if by == 0 || self.tasks.contains_key(&by) { Seen::There } else { Seen::Made });
            if one {
                self.note(id, path, of);
            }
            return None;
        }
        if one {
            self.groups.remove(&id);
        }
        // of a container that is in several trees the first one tells it
        let k = self.paths.get(path).copied()?;
        // It has put its processes into another group, and has removed its own: with the control groups of the host it can. It is there as long as they are.
        if self.tasks.iter().any(|(p, t)| t.of == k && !t.enters && t.mnt != 0 && mnt_of(*p) == t.mnt) {
            self.paths.remove(path);
            self.containers.entry(k).and_modify(|c| c.path = String::new());
            return None;
        }
        self.forget(k)
    }

    /// The host has put a process into a control group. The first one of a container is often made outside of that (crun(1), and runc(8) with version 1): it is noted
    /// here, for what it starts before the container runs is known by it.
    pub(crate) fn came(&mut self, pid: i32, group: u64, path: &str, one: bool) {
        let enters = self.tasks.get(&pid).map_or(true, |t| t.enters);
        match if one { self.groups.get(&group).copied().flatten() } else { self.paths.get(path).copied() } {
            Some(k) if self.containers.get(&k).map_or(false, |c| c.started.is_none()) => {
                if enters {
                    let mnt = mnt_of(pid);
                    // its program began before it was put there, and was taken for a service with mounts of its own. The runtime of an engine that is one has those of its maker
                    if self.sides.get(&mnt).map_or(false, |s| s.0 == pid) && mnt_of(maker_of(pid)) != mnt {
                        self.sides.remove(&mnt);
                    }
                    self.put(pid, Task { of: k, joined: false, enters, mnt, out: false, ran: Ran::default() });
                }
                self.arrives(k);
            }
            // out again: with several trees it can still be in another one
            None if one && enters => _ = self.take(pid),
            _ => {}
        }
    }

    fn arrives(&mut self, k: Key) {
        if self.containers.get(&k).map_or(false, |c| c.started.is_none()) {
            self.arrived.entry(k).or_insert((Instant::now() + RESTORED, 0));
        }
    }

    /// Containers that run although no program has started in them, with the first process of each. To be called about once a second.
    pub(crate) fn resumed(&mut self, at: u64, clock: i64) -> Vec<(Key, i32)> {
        let now = Instant::now();
        let due: Vec<Key> = self.arrived.iter().filter(|a| a.1.0 <= now).map(|a| *a.0).collect();
        due.into_iter().filter_map(|k| {
            // it is gone, or a program has started there
            if self.containers.get(&k).map_or(true, |c| c.started.is_some()) {
                self.arrived.remove(&k);
                return None;
            }
            let found = self.restored(k, None, at, clock);
            if found.is_none() {
                self.arrived.entry(k).and_modify(|a| *a = (now + RESTORED * (2 << a.1), (a.1 + 1).min(TWICE)));
            }
            found
        }).collect()
    }

    /// Is there somebody in a container who runs one of its programs, though none was seen to start? Then it has started with him: he and all others are taken in, and
    /// he is returned. `now`: this is asked because of something that was done at the time `clock`. The start of an ordinary program may still have to be heard of then:
    /// so only who is older than that and never called execve(2) counts, as whom criu(8) has made; or who has made the process that did it (0: that is not known). With who has done it, or has made that one.
    pub(crate) fn restored(&mut self, k: Key, now: Option<(i32, i32)>, at: u64, clock: i64) -> Option<(Key, i32)> {
        let c = self.containers.get(&k).filter(|c| c.started.is_none())?;
        let (began_at, mut all) = (Instant::now(), self.all_of(k, &c.path));
        if let Some((_, by)) = now {
            // The first process has made all others, by itself or through one of them: so it is found at once, also when there is no time for all
            let there: HashSet<i32> = all.iter().copied().collect();
            let up: Vec<i32> = std::iter::successors(Some(by), |p| Some(maker_of(*p))).take(64).take_while(|p| *p > 1).filter(|p| there.contains(p)).collect();
            all.splice(0..0, up.into_iter().rev());
        }
        // a process with a thousand threads is looked at once
        let (mut seen, mut inside, mut others, mut known) = (HashSet::new(), Vec::new(), Vec::new(), Known::new());
        for p in all {
            // What is asked for while events wait must not take long. When nobody was found by then resumed() asks once more, and who was not looked at is taken in when he does something (came_in())
            if now.is_some() && began_at.elapsed() > LOOKS {
                break;
            }
            let Some(p) = Some(p).filter(|p| !seen.contains(p)).and_then(process_of).filter(|p| seen.insert(*p)) else { continue };
            let (mnt, threads) = (mnt_of(p), threads(p));
            seen.extend(&threads);
            if mnt == 0 || self.hooks.contains(&p) || now.map_or(false, |(maker, _)| p != maker && !never_ran(p)) {
                continue;
            }
            if self.inside(p, mnt, &mut known) { &mut inside } else { &mut others }.push((p, mnt, threads));
        }
        let (first, mnt) = inside.iter().map(|x| (x.0, x.1)).min_by_key(|x| number_inside(x.0))?;
        if now.is_some() && began(first).map_or(true, |b| b + TICKS > clock) {
            return None;
        }
        self.arrived.remove(&k);
        self.begins(k, at, clock, first, spaces_of(first), bits(first, "CapBnd:"), root_of(first, mnt).unwrap_or_default());
        // one that is in other mounts by now has left it
        others.retain(|x| runs_in(x.0, first, mnt, &mut known) == Some(true));
        inside.into_iter().chain(others).for_each(|(_, mnt, threads)| self.takes(k, mnt, threads));
        Some((k, first))
    }

    /// Who is in the control group of a container, which has this path, and who is known to be on the way there.
    fn all_of(&self, k: Key, path: &str) -> Vec<i32> {
        let list = |t: &PathBuf| read_text(format!("{}{}/cgroup.procs", t.display(), path)).ok();
        let group: String = [&self.tree, &self.older].into_iter().flatten().filter(|_| !path.is_empty()).filter_map(list).collect();
        group.lines().filter_map(|l| l.parse().ok()).chain(self.tasks.iter().filter(|t| t.1.of == k).map(|t| *t.0)).collect()
    }

    /// These threads are in the container, and nothing has told how they came there.
    fn takes(&mut self, k: Key, mnt: u32, threads: Vec<i32>) {
        threads.into_iter().for_each(|t| self.put(t, Task { of: k, joined: false, enters: false, mnt, out: false, ran: Ran::default() }));
    }

    /// Was this process there already when its container was told? So are all that criu(8) restores, for it makes all of them before the first one goes on ("CR_STATE_FORKING",
    /// https://github.com/checkpoint-restore/criu/blob/v4.1/criu/cr-restore.c). Who comes in from outside after that was not, also when his program is a file of the container.
    fn was_there(&self, k: Key, pid: i32) -> bool {
        let known = self.containers.get(&k).filter(|c| c.started.is_some()).map(|c| c.known);
        known.zip(age(pid)).map_or(false, |(known, age)| age >= starts::now().saturating_sub(known) as i64)
    }

    /// Who has made a program of a container counts as still on his way in. When he was there with the first one, and runs one himself, nothing has told how he came there: he is taken
    /// in, and who has made him in the same way.
    pub(crate) fn made_inside(&mut self, k: Key, mut maker: i32) -> bool {
        let (mut n, mut known) = (0, Known::new());
        while n < 64 && self.tasks.get(&maker).map_or(false, |t| t.of == k && t.enters) && !self.hooks.contains(&maker) {
            let mnt = mnt_of(maker);
            if !self.was_there(k, maker) || !self.inside(maker, mnt, &mut known) {
                break;
            }
            self.takes(k, mnt, threads(maker));
            maker = maker_of(maker);
            n += 1;
        }
        n > 0
    }

    /// Something does what is watched that has come into a container and has started no program there: the runtime; or it was restored, and then it is taken in. What is
    /// returned is as for restored().
    pub(crate) fn acts(&mut self, tid: i32, at: u64, clock: i64) -> Option<(Key, i32)> {
        let k = self.tasks.get(&tid).filter(|t| t.enters && !self.hooks.contains(&tid))?.of;
        let (first, runtime, started) = self.containers.get(&k).map(|c| (c.first, c.runtime, c.started.is_some()))?;
        let on = mount_id(&format!("/proc/{}/exe", tid)).filter(|on| *on != runtime && self.looks.may(k))?;
        let began = Instant::now();
        let found = if started { None } else { self.restored(k, Some((0, tid)), at, clock) };
        if let Some(pid) = process_of(tid).filter(|_| found.is_none()) {
            self.came_in(k, pid, on, started.then_some(first));
        }
        *self.looks.took.entry(k).or_default() += began.elapsed();
        found
    }

    /// `on`: the mount that has its program. `first`: the first process of the container, when something has started there.
    fn came_in(&mut self, k: Key, pid: i32, on: u64, first: Option<i32>) {
        let mnt = mnt_of(pid);
        if self.inside(pid, mnt, &mut Known::new()) || first.map_or(false, |first| View::runs_in(pid, first) == Some(true)) {
            if never_ran(pid) && self.was_there(k, pid) {
                self.takes(k, mnt, threads(pid));
            }
        // in the mounts of the host the program of one that has just left a container is none of theirs
        } else if mnt != self.host.mnt || View::runs_inside(pid) == Some(true) {
            self.containers.entry(k).and_modify(|c| c.runtime = on);
        }
    }

    /// Does a process with these mounts run one of the programs of its container? Who is still in the mounts of the host, or of the service that the engine is, does not.
    fn inside(&mut self, pid: i32, mnt: u32, known: &mut Known) -> bool {
        mnt != 0 && mnt != self.host.mnt && !self.side(mnt) && runs_in(pid, pid, mnt, known) == Some(true)
    }

    /// Is a program that runs in a container where nothing has started yet none of its own? The runtime starts it there ("hooks"), from within the mounts of the container, and
    /// it has still the root directory of the host, or of the service that the engine is; or one of these programs has made it. The first program of the container can have that
    /// root directory too (`podman run --rootfs /`), but its maker is outside. (0, 0): it was gone before anybody could look, and nobody knows where its maker was. Then it says
    /// nothing that it came by the group alone: crun(1) can make the first process directly in the group (CLONE_INTO_CGROUP, clone(2)) and in the mounts of the host, and that
    /// is not told. `early`: that its maker has run no program yet is told by itself.
    pub(crate) fn hooked(&self, pid: i32, came: Came, is: &Is) -> bool {
        let runs = || match is.root.1 {
            0 => came != Came::Group,
            _ if is.maker_mnt != 0 && is.maker_mnt != is.spaces.mnt => false,
            _ => is.root == self.root || self.sides.values().any(|s| s.1 == is.root),
        };
        self.hooks.contains(&pid) || is.early && is.root.1 == 0 || !is.init && came != Came::Space && runs()
    }

    /// Is this the root directory of a container that is still being made? Then who has it helps to make that one, whatever namespaces they have of their own: the older hook of NVIDIA's
    /// toolkit, a program of the host, starts ldconfig(8) in there like a container (nvc_ldcache_update(), https://github.com/NVIDIA/libnvidia-container/blob/v1.18.0/src/nvc_ldcache.c).
    /// Who waits in the container has mounted that directory on itself (runc: prepareRoot(), libcontainer/rootfs_linux.go; crun: libcrun_set_mounts(), src/libcrun/linux.c), and each
    /// overlay has a number of its own. Of another file system the number is that of many directories, and says nothing.
    fn helps(&mut self, root: Id) -> bool {
        if root.1 == 0 || root == self.root {
            return false;
        }
        // The newest first. Of the first process of crun(1), which is made in the group already (CLONE_INTO_CGROUP), nothing tells that it arrived there
        let mut idle: Vec<Key> = self.containers.iter().filter(|c| c.1.started.is_none()).map(|c| *c.0).collect();
        idle.sort_unstable_by(|a, b| b.cmp(a));
        let mut seen = HashSet::from([0, self.host.mnt]);
        idle.into_iter().take(FEW).any(|k| {
            // a group with this name can be one of an ordinary user, with many processes and mounts in it
            if !self.looks.may(k) {
                return false;
            }
            let began = Instant::now();
            let found = self.all_of(k, &self.containers[&k].path).into_iter().any(|p| seen.len() < FEW + 2 && seen.insert(mnt_of(p)) && on_itself(p, root.0));
            *self.looks.took.entry(k).or_default() += began.elapsed();
            found
        })
    }

    /// Of a container that is gone with its control group: there is no group below that one.
    fn forget(&mut self, k: Key) -> Option<Container> {
        let c = self.containers.remove(&k)?;
        if !c.path.is_empty() {
            self.paths.remove(&c.path);
        }
        if c.started.is_none() {
            self.idle -= 1;
        }
        self.spaces.retain(|_, s| s.of != k);
        self.tasks.retain(|_, t| t.of != k);
        self.arrived.remove(&k);
        Some(c)
    }

    fn remove(&mut self, k: Key) -> Option<Container> {
        self.groups.values_mut().filter(|x| **x == Some(k)).for_each(|x| *x = None);
        self.forget(k)
    }

    /// The container of a control group. One that nobody told of, or one of too many, is asked for by the process that is in it; when that is gone already it
    /// is looked for in the tree, not more often than once a second.
    fn of_group(&mut self, id: u64, pid: i32) -> Option<Key> {
        if let Some(k) = self.groups.get(&id) {
            return k.filter(|k| self.containers.contains_key(k));
        }
        let tree = self.tree.clone().filter(|_| id != 0)?;
        let path = small(&format!("/proc/{}/cgroup", pid)).and_then(|c| String::from_utf8_lossy(&c).lines().find_map(|l| l.strip_prefix("0::").map(String::from)));
        // it may be in another one by now
        if let Some(p) = path.filter(|p| std::fs::metadata(format!("{}{}", tree.display(), p)).map_or(false, |m| m.ino() == id)) {
            let k = self.container(&p, Seen::Used);
            self.note(id, &p, k);
            return k;
        }
        if Instant::now() >= self.walk_again {
            self.walk();
        }
        self.groups.get(&id).copied().flatten()
    }

    /// Is it the control group of this container, or one below that? With older trees nobody has told it.
    pub(crate) fn is_group_of(&self, k: Key, group: u64) -> bool {
        self.old || self.groups.get(&group).copied().flatten() == Some(k)
    }

    /// Whose process it is, by the container of its control group and by its mount namespace. One that has no group of its own is known by the namespace only,
    /// so that is asked for first: the group is the one of a session, a service or another container.
    fn whose(&self, group: Option<Key>, mnt: u32) -> Option<Key> {
        let space = self.of_space(mnt);
        space.filter(|k| self.containers.get(k).map_or(false, |c| c.path.is_empty())).or(group).or(space)
    }

    /// ... of one that was a process of `same`, and is in the same mounts. A container that no engine named has nothing else to be known by: then it still is, also in the group of
    /// another one.
    pub(crate) fn still(&self, same: Option<Key>, group: Option<Key>, mnt: u32) -> Option<Key> {
        let unnamed = same.filter(|k| self.containers.get(k).map_or(false, |c| c.path.is_empty()));
        unnamed.or_else(|| self.whose(group, mnt)).or(same.filter(|k| self.containers.contains_key(k)))
    }

    /// Where a process is that starts a program: its container, and how it came there. The maker of a process may be gone, and the first process of the
    /// container or of the host has it then: so what counts is what was noted when it was made.
    pub(crate) fn started(&mut self, pid: i32, maker: i32, is: &Is) -> Option<(Key, Came)> {
        let mnt = is.spaces.mnt;
        // who is still in the mounts of its own container is one of that, whatever control group it has put itself into, or was made in
        let space = self.of_space(mnt);
        let stays = |t: i32| self.tasks.get(&t).filter(|t| !t.enters && t.mnt == mnt && space == Some(t.of)).map(|t| t.of);
        if let Some(k) = stays(pid).or_else(|| stays(maker)) {
            return Some((k, Came::Inside));
        }
        let mut group = self.of_group(is.group, pid);
        if group.is_none() && self.old && mnt != self.host.mnt && self.of_space(mnt).is_none() {
            // the event has no group of an older tree; of one that is gone there is what was noted when it was made
            group = match small(&format!("/proc/{}/cgroup", pid)) {
                Some(c) => place_of(&c).and_then(|(_, path)| self.container(&path, Seen::Used)),
                None => [pid, maker].iter().find_map(|t| self.tasks.get(t)).map(|t| t.of),
            };
        }
        let Some(key) = self.whose(group, mnt) else {
            if mnt != self.host.mnt && self.helps(is.root) {
                return None;
            }
            let new = self.unnamed(pid, &is.spaces, is.root, false);
            if new.is_none() && mnt != self.host.mnt {
                self.aside(mnt, pid, is.root);
            }
            return new.map(|k| (k, Came::Space));
        };
        let known = |t: i32| self.tasks.get(&t).filter(|t| t.of == key).copied();
        // a service of the host whose mounts a process of the container got into: the root directory is that of the host
        if group != Some(key) && known(pid).or(known(maker)).is_none() && is.root == self.root && !self.home(key) {
            self.sides.insert(mnt, (pid, is.root));
            self.spaces.remove(&mnt);
            return None;
        }
        let came = match (known(pid), known(maker)) {
            (Some(t), _) if !t.enters => Came::Inside,
            (_, Some(m)) if !m.enters => Came::Inside,
            (_, Some(_)) => Came::Behind,
            _ if group == Some(key) || self.old => Came::Group,
            _ => Came::Space,
        };
        if matches!(came, Came::Inside | Came::Space) {
            return Some((key, came));
        }
        // it is in the group, but still in the mounts of the host, or in those of an engine that has some of its own and has just made it: runc(8) runs itself
        // once more to come in
        if mnt == self.host.mnt || is.maker_mnt == mnt && self.sides.contains_key(&mnt) {
            return None;
        }
        if came == Came::Behind {
            return Some((key, came));
        }
        // put into the group of a container that runs, but not into its mounts: another container
        let c = &self.containers[&key];
        if c.started.is_some() && c.spaces.mnt != mnt && self.of_space(mnt) != Some(key) {
            if let Some(k) = self.of_space(mnt).or_else(|| self.unnamed(pid, &is.spaces, is.root, true)) {
                return Some((k, Came::Space));
            }
        }
        Some((key, came))
    }

    /// Is the root directory of the host that of the container itself? Then it means nothing that a process has it.
    pub(crate) fn home(&self, k: Key) -> bool {
        self.containers.get(&k).map_or(false, |c| c.root == self.root)
    }

    /// The root directory of the host is that of this task now. Whether that is new.
    pub(crate) fn got_out(&mut self, tid: i32) -> bool {
        self.tasks.get_mut(&tid).map_or(true, |t| !std::mem::replace(&mut t.out, true))
    }

    /// A process runs a program in a container. `joined`: it came in from outside.
    pub(crate) fn runs(&mut self, pid: i32, k: Key, mnt: u32, joined: bool) {
        self.hooks.remove(&pid);
        let old = self.tasks.get(&pid).copied();
        let joined = joined || old.map_or(false, |t| t.joined);
        self.put(pid, Task { of: k, joined, enters: false, mnt, out: old.map_or(false, |t| t.of == k && t.out), ran: Ran::default() });
    }

    /// What the kernel said of the program that this process runs now; what it makes without starting another one has it too.
    pub(crate) fn has(&mut self, pid: i32, ran: Ran) {
        self.tasks.get_mut(&pid).into_iter().for_each(|t| t.ran = ran);
    }

    /// A program ran in a container before its first one: the runtime has started it there. With older trees nothing may have told that it was made.
    pub(crate) fn hook(&mut self, k: Key, pid: i32, mnt: u32) {
        if !self.tasks.contains_key(&pid) {
            self.put(pid, Task { of: k, joined: false, enters: true, mnt, out: false, ran: Ran::default() });
        }
        self.hooks.insert(pid);
    }

    pub(crate) fn born(&mut self, new: i32, maker: i32, group: u64, mnt: u32) {
        let of = self.tasks.get(&maker).copied();
        if self.hooks.contains(&maker) { self.hooks.insert(new) } else { self.hooks.remove(&new) };
        // `mnt` 0: the sensor does not tell it, and it is that of its maker
        let mnt = if mnt == 0 { of.map_or(0, |t| t.mnt) } else { mnt };
        match self.whose(self.groups.get(&group).copied().flatten(), mnt).or(of.map(|t| t.of)) {
            // made by one of the container it is like that one, also when it is made in the group of another one but in the same mounts; else it comes in with it
            Some(k) => {
                let t = of.filter(|t| t.of == k || !t.enters && t.mnt == mnt).unwrap_or(Task { of: k, joined: false, enters: true, mnt, out: false, ran: Ran::default() });
                self.put(new, Task { mnt, ..t });
                if t.enters {
                    self.arrives(k);
                }
            }
            // the number was that of a process whose end was not told
            None => {
                self.take(new);
            }
        }
    }

    /// A thread went into another mount namespace.
    pub(crate) fn moved(&mut self, tid: i32, mnt: u32) {
        if let Some(t) = self.tasks.get(&tid).copied().filter(|t| t.mnt != mnt && mnt != 0) {
            self.put(tid, Task { mnt, ..t });
        }
    }

    /// A container that ends with this process is returned.
    pub(crate) fn gone(&mut self, tid: i32) -> Option<Container> {
        self.hooks.remove(&tid);
        let k = self.take(tid)?.of;
        let last = self.containers.get(&k).map_or(false, |c| c.path.is_empty() && c.started.is_some()) && !self.tasks.values().any(|t| t.of == k);
        last.then(|| self.remove(k)).flatten()
    }

    /// Once in a while: tasks that have ended and nothing told it. They stay until the next time, for what they did last may still have to be read. Returned are
    /// containers as from look(): those in which nothing but something like the runtime was seen before.
    pub(crate) fn tidy(&mut self, at: u64, clock: i64) -> Vec<(Key, i32)> {
        // the program that makes one a process of the container was not heard of: who is on the way in for so long is taken for one of it
        let entering: HashSet<i32> = self.tasks.iter().filter(|(_, t)| t.enters && t.mnt != self.host.mnt).map(|(p, _)| *p).collect();
        let mut late: Vec<i32> = std::mem::replace(&mut self.entering, entering).into_iter().filter(|p| self.entering.contains(p)).collect();
        late.sort_unstable();
        let gone: HashSet<i32> = self.tasks.keys().filter(|t| !Path::new(&format!("/proc/{}", t)).exists()).copied().collect();
        let before = std::mem::replace(&mut self.gone, gone);
        before.iter().filter(|t| self.gone.contains(t)).chain(&late).copied().collect::<Vec<_>>().into_iter().for_each(|t| {
            self.hooks.remove(&t);
            if self.gone.contains(&t) {
                self.take(t);
            }
        });
        let waiting = std::mem::take(&mut self.waiting).into_iter().filter(|p| !self.tasks.contains_key(p)).collect::<Vec<_>>();
        let mut known = Known::new();
        waiting.into_iter().chain(late).filter_map(|p| self.take_in(p, at, clock, false, None, &mut known)).collect()
    }

    /// While it is not known what was lost: a process that did something is looked for by itself. A container that is new is returned as from look().
    pub(crate) fn find(&mut self, tid: i32, at: u64, clock: i64) -> Option<(Key, i32)> {
        if self.task(tid).is_some() {
            return None;
        }
        self.take_in(process_of(tid)?, at, clock, true, None, &mut Known::new())
    }

    /// A thread runs a program: its number is that of the first thread of its process now, and that one has ended before.
    pub(crate) fn renumbered(&mut self, was: i32, pid: i32) {
        if let Some(t) = Some(was).filter(|w| *w != 0 && *w != pid).and_then(|w| self.take(w)) {
            self.put(pid, t);
        }
    }

    #[cfg(test)]
    pub(crate) fn looked_now(&mut self) {
        self.looked = Some(Instant::now());
    }

    /// There are older trees of control groups besides.
    #[cfg(test)]
    pub(crate) fn older(&mut self, old: bool) {
        self.old = old;
    }

    /// ... and these stand for them.
    #[cfg(test)]
    pub(crate) fn trees(&mut self, one: PathBuf, older: PathBuf) {
        (self.tree, self.older) = (Some(one), Some(older));
    }

    #[cfg(test)]
    pub(crate) fn container_at(&self, path: &str) -> Key {
        self.paths[path]
    }

    #[cfg(test)]
    pub(crate) fn none_is_hook(&self) -> bool {
        self.hooks.is_empty()
    }

    /// This one is on its way in, as far as is known.
    #[cfg(test)]
    pub(crate) fn runtime(&mut self, pid: i32, mnt: u32) {
        let of = self.tasks[&pid].of;
        self.put(pid, Task { of, joined: false, enters: true, mnt, out: false, ran: Ran::default() });
    }

    /// A process of the host that has mounts of its own.
    #[cfg(test)]
    pub(crate) fn host_too(&mut self, mnt: u32, pid: i32) {
        self.aside(mnt, pid, self.root);
    }

    /// The time for the next look at those that something came into is there.
    #[cfg(test)]
    pub(crate) fn arrived_now(&mut self) -> usize {
        self.arrived.values_mut().for_each(|a| a.0 = Instant::now());
        self.arrived.len()
    }

    /// None: a process of the host, or of a container that has not started.
    pub(crate) fn task(&self, tid: i32) -> Option<Task> {
        self.tasks.get(&tid).copied().filter(|t| self.containers.get(&t.of).map_or(false, |c| c.started.is_some()))
    }

    /// A file system that has just been made or asked for has this number. The kernel gives the lowest one that is free to the next file system (get_anon_bdev(), fs/super.c), and an
    /// overlay is always a new one (ovl_get_tree(), fs/overlayfs/super.c): a container that had this number for its own has ended, though its control group can be there for
    /// some time still. `at`: the overlay of a container that is known was made before its first program started.
    pub(crate) fn numbered(&mut self, dev: u32, at: u64) {
        self.numbers = true;
        let had = |c: &Container| c.started.map_or(false, |s| s.0 < at) && c.view.as_ref().map_or(false, |v| v.overlay() == dev);
        self.containers.values_mut().filter(|c| had(c)).for_each(|c| c.over = true);
    }

    /// Does the number of an overlay say nothing by itself, though it is that of a container?
    pub(crate) fn doubts(&self, dev: u32) -> bool {
        !self.numbers && dev != 0 && self.containers.values().any(|c| c.view.as_ref().map_or(false, |v| v.overlay() == dev))
    }

    /// The file system that the mount with this number belongs to, and its kind, by the lists of the containers.
    pub(crate) fn mount_at(&self, id: u64) -> Option<(u32, u64)> {
        self.containers.values().find_map(|c| c.view.as_ref()?.numbered(id)).map(|m| (m.dev, m.magic()))
    }

    /// Is the number of its overlay its own? runc(8) makes an overlay for its own program each time it runs (sealedOverlayfs(),
    /// https://github.com/opencontainers/runc/blob/v1.6.1/libcontainer/exeseal/overlayfs_linux.go), so the next health check of another container can have the number of one that
    /// has just ended. A sensor that does not tell of new file systems (Tetragon; a kernel without results) is not enough: somebody must have it mounted.
    fn owns(&self, k: Key, c: &Container, v: &View, host: &[Mount]) -> bool {
        if self.numbers {
            return !c.over;
        }
        self.all_of(k, &c.path).into_iter().any(|p| c.spaces.mnt != 0 && mnt_of(p) == c.spaces.mnt) || v.overlay_on(host)
    }

    /// The container that has this file, which a process of the host runs. `shared`: directories of the host that the container can write to count too.
    pub(crate) fn holding(&self, dev: u32, path: &str, host: &[Mount], shared: bool) -> Option<Key> {
        let by_process = through(path).into_iter().find_map(|pid| self.task(pid)).map(|t| t.of);
        let has = |k: Key, c: &Container, v: &View| v.holds(if v.overlay() == dev && self.owns(k, c, v, host) { dev } else { 0 }, path, host) || shared && v.shares(path, host);
        by_process.or_else(|| self.containers.iter().find(|(k, c)| c.started.is_some() && c.view.as_ref().map_or(false, |v| has(**k, c, v))).map(|(k, _)| *k))
    }

    /// A path of the host that leads through the root directory of one process of a container: how the container calls the file. None: it is another path; or that process has other mounts, or another root
    /// directory (chroot(2)), and has another file there.
    pub(crate) fn inside_of<'a>(&self, k: Key, path: &'a str) -> Option<&'a str> {
        let (pid, rest) = path.strip_prefix("/proc/")?.split_once('/')?;
        let (pid, rest, c) = (pid.parse().ok()?, rest.strip_prefix("root").filter(|r| r.starts_with('/'))?, self.containers.get(&k)?);
        let (view, link) = (c.view.as_ref()?, std::fs::read_link(format!("/proc/{}/root", pid)).ok()?);
        (through(path).len() == 1 && mnt_of(pid) == c.spaces.mnt && view.is_root(&link, root_of(pid, c.spaces.mnt)?.0)).then_some(rest)
    }

    /// Is this a mount namespace of the container, as far as is known? One that something in there has made for itself is one.
    pub(crate) fn has_space(&mut self, k: Key, mnt: u32) -> bool {
        mnt != self.host.mnt && !self.side(mnt) && self.of_space(mnt).map_or(true, |o| o == k)
    }

    /// Is this process in the mounts of the host?
    pub(crate) fn in_host(&self, pid: i32) -> bool {
        mnt_of(pid) == self.host.mnt
    }

    /// Whose mount namespace it is.
    pub(crate) fn of_space(&self, mnt: u32) -> Option<Key> {
        self.spaces.get(&mnt).map(|s| s.of)
    }

    /// Is this control group one that is known, and not of this container?
    pub(crate) fn elsewhere(&self, k: Key, group: u64) -> bool {
        self.groups.get(&group).map_or(false, |of| *of != Some(k))
    }

    /// The path of a control group, by its number alone: that is a file handle of a kind of its own, FILEID_KERNFS (linux/exportfs.h, fs/kernfs/mount.c;
    /// Linux 5.5). No process has to be in the group for that.
    pub(crate) fn path_of(&self, group: u64) -> Option<String> {
        #[repr(C)]
        struct Handle {
            bytes: u32,
            kind: i32,
            id: u64,
        }
        let tree = self.tree.as_ref()?;
        let dir = std::fs::File::open(tree).ok()?;
        let mut h = Handle { bytes: 8, kind: 0xfe, id: group };
        // SAFETY: a struct file_handle with room for the 8 bytes that it says, which the kernel only reads
        let fd = unsafe { libc::open_by_handle_at(dir.as_raw_fd(), (&mut h as *mut Handle).cast(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            return None;
        }
        // SAFETY: a new descriptor that nobody else has
        let f = unsafe { std::fs::File::from_raw_fd(fd) };
        let path = std::fs::read_link(format!("/proc/thread-self/fd/{}", f.as_raw_fd())).ok()?;
        path.starts_with(tree).then(|| below(&path, tree))
    }

    /// Something is mounted by a task. Of a namespace of its own the container does not see it.
    pub(crate) fn mounted(&mut self, t: Task) {
        if let Some(c) = self.containers.get_mut(&t.of).filter(|c| c.spaces.mnt == t.mnt) {
            c.mounted = Some(Instant::now());
        }
    }

    /// Those with this ID: its engine has another name for it now.
    pub(crate) fn with_id(&self, id: &str) -> Vec<Key> {
        self.containers.iter().filter(|(_, c)| c.id == id && c.started.is_some()).map(|(k, _)| *k).collect()
    }

    /// Another container that has one of these namespaces, of those that were entered.
    pub(crate) fn sharing(&self, to: &Spaces, entered: &[&str], k: Key) -> Option<Key> {
        self.containers.iter().find(|(o, c)| **o != k && c.started.is_some() && to.shared(&c.spaces).iter().any(|s| entered.contains(s))).map(|(o, _)| *o)
    }

    /// Is this path inside the control group of the container?
    pub(crate) fn within(&self, k: Key, path: &str) -> bool {
        self.containers.get(&k).map_or(true, |c| path.strip_prefix(&c.path[..]).map_or(false, |r| r.is_empty() || r.starts_with('/')))
    }
}

fn below(p: &Path, tree: &Path) -> String {
    format!("/{}", p.strip_prefix(tree).unwrap_or(p).to_string_lossy())
}

/// The processes whose files this path leads to: /proc/PID/root/..., cwd, fd/N, exe, also those of one of its threads. There can be more than one of them:
/// /proc/1/root/proc/PID/root/...
fn through(path: &str) -> Vec<i32> {
    let parts: Vec<&str> = path.split('/').collect();
    let of = |i: usize| {
        let i = if parts.get(i + 1) == Some(&"task") { i + 2 } else { i };
        ["root", "cwd", "exe", "fd", "map_files"].contains(parts.get(i + 1)?).then(|| parts[i].parse().ok()).flatten()
    };
    (1..parts.len()).filter(|i| parts[i - 1] == "proc").filter_map(of).collect()
}

/// A path without what says nothing in it: "//", "/./" and "/x/../". What is above the target of a link of /proc its name does not say.
pub(crate) fn plain(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for p in path.split('/').filter(|p| !p.is_empty() && *p != ".") {
        match out.last() {
            Some(l) if p == ".." && *l != "root" && *l != "cwd" && *l != ".." => _ = out.pop(),
            None if p == ".." => {}
            _ => out.push(p),
        }
    }
    format!("/{}", out.join("/"))
}

/// Mounts that have a program, with the mount namespace of which they were found to be one
type Known = HashSet<(u32, u64)>;

/// Does the program of a process lie on one of the mounts that this other one has (View::runs_in()), which is in the mount namespace `mnt`? `known`: what was found for others a moment ago. A thousand
/// processes can have the same mounts and the same program.
fn runs_in(pid: i32, other: i32, mnt: u32, known: &mut Known) -> Option<bool> {
    let on = mount_id(&format!("/proc/{}/exe", pid))?;
    if known.contains(&(mnt, on)) {
        return Some(true);
    }
    let has = View::has(other, on)?;
    // it can have gone somewhere else meanwhile
    if has && mnt_of(other) == mnt {
        known.insert((mnt, on));
    }
    Some(has)
}

/// The mount namespace of a process; 0: it is gone.
pub(crate) fn mnt_of(pid: i32) -> u32 {
    std::fs::metadata(format!("/proc/{}/ns/mnt", pid)).map_or(0, |m| m.ino() as u32)
}

/// The root directory of a process in this mount namespace. One that does not answer is not that of the host. That one is known as a file: in the list of mounts
/// of another namespace a btrfs can have another number. None: it is gone.
fn root_of(pid: i32, mnt: u32) -> Option<Id> {
    patient(mnt, PATIENCE, move || {
        let root = format!("/proc/{}/root", pid);
        if id_of(&root)? == id_of("/proc/1/root").unwrap_or_default() { Some(root_of_host()) } else { root_id(pid) }
    }).unwrap_or(Some((0, 1)))
}

/// The process that made this one, or that has it since that one is gone. 0: it is gone itself
fn maker_of(pid: i32) -> i32 {
    small(&format!("/proc/{}/stat", pid)).and_then(|s| stat_field(&s, 4)).unwrap_or(0) as i32
}

/// It runs the program of who made it, and has never started one itself.
fn never_ran(pid: i32) -> bool {
    small(&format!("/proc/{}/stat", pid)).and_then(|s| stat_field(&s, 9)).map_or(false, |flags| flags & 0x40 != 0)
}

pub(crate) fn threads_of(pid: i32) -> impl Iterator<Item = i32> {
    std::fs::read_dir(format!("/proc/{}/task", pid)).into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.parse().ok())
}

fn threads(pid: i32) -> Vec<i32> {
    threads_of(pid).collect()
}

/// The number that a process has in its own PID namespace: the last one of its list (proc_pid_status(5)). The first process of a container has 1.
fn number_inside(pid: i32) -> u32 {
    lines(format!("/proc/{}/status", pid)).find_map(|l| l.strip_prefix("NSpid:")?.split_ascii_whitespace().last()?.parse().ok()).unwrap_or(u32::MAX)
}

pub(crate) fn spaces_of(pid: i32) -> Spaces {
    let n = |k: &str| std::fs::metadata(format!("/proc/{}/ns/{}", pid, k)).map_or(0, |m| m.ino() as u32);
    Spaces { mnt: n("mnt"), pid: n("pid"), net: n("net"), ipc: n("ipc"), uts: n("uts"), cgroup: n("cgroup") }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: Spaces = Spaces { mnt: 1, pid: 2, net: 3, ipc: 4, uts: 5, cgroup: 6 };
    /// No process has this number
    const NONE: i32 = 0x3fff_0000;

    fn is(group: u64, mnt: u32) -> Is {
        Is { group, spaces: Spaces { mnt, ..HOST }, ..Is::default() }
    }

    /// On the host as it is; without the right to do that (an ordinary user) there is no path.
    #[test]
    fn the_path_of_a_group_by_its_number() {
        let mut t = Table::new(HOST);
        t.tree = Some("/sys/fs/cgroup".into());
        let own = small("/proc/self/cgroup").and_then(|c| String::from_utf8_lossy(&c).lines().find_map(|l| l.strip_prefix("0::").map(String::from))).unwrap_or_default();
        let id = std::fs::metadata(format!("/sys/fs/cgroup{}", own)).map_or(0, |m| m.ino());
        assert!(t.path_of(id).map_or(true, |p| p == own), "{} {:?}", own, t.path_of(id));
        assert_eq!(t.path_of(u64::MAX), None);
    }

    /// Its first program runs.
    fn begin(t: &mut Table, pid: i32, k: Key, mnt: u32) {
        t.begins(k, 1, 1, pid, Spaces { mnt, ..HOST }, 0, (5, 2));
        t.runs(pid, k, mnt, false);
    }

    #[test]
    fn from_the_first_program_to_the_last() {
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        let mut t = Table::empty(HOST);
        t.group(10, "/system.slice", true, true, 1);
        t.group(11, &format!("/system.slice/docker-{}.scope", a), true, true, 1);
        t.group(12, &format!("/system.slice/docker-{}.scope", b), true, true, 1);
        assert_eq!(t.idle, 2);
        // the runtime makes the first process, in the new namespaces; a program that it starts there itself is not the container's
        t.born(100, 90, 11, 70);
        t.born(99, 100, 11, 70);
        let (k, came) = t.started(99, 100, &is(11, 70)).unwrap();
        assert_eq!((&t.containers[&k].id, came), (&a, Came::Behind));
        assert_eq!(t.started(100, 90, &is(11, 70)), Some((k, Came::Group)));
        // told of only once it has started
        t.runs(100, k, 70, false);
        assert_eq!(t.task(100), None);
        begin(&mut t, 100, k, 70);
        assert_eq!((t.task(100), t.idle), (Some(Task { of: k, joined: false, enters: false, mnt: 70, out: false, ran: Ran::default() }), 1));
        // a program of the host that is reached through one of its processes
        let holding = |p: &str| t.holding(8, &plain(p), &[], false);
        assert_eq!((holding("/proc/100/root/tmp/x"), holding("/proc/101/root/tmp/x"), holding("/usr/bin/x")), (Some(k), None, None));
        assert_eq!(["/proc/100/cwd/x", "/proc/100/fd/3", "/proc/7/task/100/root/x", "/proc/100/exe", "/proc/100/environ", "/proc/self/fd/3", "/proc/100"].map(holding), [Some(k), Some(k), Some(k), Some(k), None, None, None]);
        // the same place by other names
        assert_eq!(["//proc/./100/root/x", "/proc/self/root/../root/proc/100/root/x", "/proc/1/root/proc/100/cwd/../x", "/etc/../proc/100/root/x", "/home/100/root/x"].map(holding), [Some(k), Some(k), Some(k), Some(k), None]);
        assert_eq!(["/a//b/./c/../d/", "/..", "/proc/7/root/../x"].map(plain), ["/a/b/d", "/", "/proc/7/root/../x"]);
        // its children, also when their maker is gone and the shim has them; by the group or by the namespace only; a group that it made itself
        t.group(13, &format!("/system.slice/docker-{}.scope/x/docker-{}.scope", a, b), true, true, 100);
        t.born(101, 100, 13, 70);
        assert_eq!(t.started(101, 90, &is(13, 70)), Some((k, Came::Inside)));
        t.born(102, 100, 11, 70);
        assert_eq!(t.task(102).unwrap().of, k);
        t.gone(102);
        assert_eq!(t.task(102), None);
        // docker exec, and what that one makes. The runtime runs itself in the group first, in the mounts of the host or in its own
        t.born(200, 199, 11, 1);
        assert_eq!(t.started(200, 199, &Is { maker_mnt: 80, ..is(11, 1) }), None);
        assert_eq!(t.started(199, 1, &is(10, 80)), None);
        assert_eq!(t.started(200, 199, &Is { maker_mnt: 80, ..is(11, 80) }), None);
        t.moved(200, 70);
        assert_eq!(t.started(200, 199, &Is { maker_mnt: 80, ..is(11, 70) }), Some((k, Came::Group)));
        t.runs(200, k, 70, true);
        t.born(201, 200, 11, 70);
        t.runs(201, k, 70, false);
        assert_eq!(t.task(201), Some(Task { of: k, joined: true, enters: false, mnt: 70, out: false, ran: Ran::default() }));
        // nsenter: its group is another one, and the process that went in is not known
        t.born(300, 299, 10, 70);
        assert_eq!(t.started(300, 299, &is(10, 70)), Some((k, Came::Space)));
        t.runs(300, k, 70, true);
        t.born(301, 300, 10, 70);
        assert_eq!((t.task(301).unwrap().joined, t.started(301, 300, &is(10, 70))), (true, Some((k, Came::Inside))));
        // the host's own: another namespace, and a number that a process of the container had
        assert_eq!(t.started(400, 1, &is(10, 71)), None);
        assert_eq!(t.started(400, 1, &Is { root: (1, 3), ..is(10, 71) }), None);
        t.born(301, 400, 10, 71);
        assert_eq!(t.task(301), None);
        assert!(t.within(k, &format!("/system.slice/docker-{}.scope/x", a)) && !t.within(k, "/system.slice") && !t.within(k, &format!("/system.slice/docker-{}.scopes", a)));
        assert_eq!(t.of_space(70), Some(k));
        assert_eq!(t.group(11, &format!("/system.slice/docker-{}.scope", a), false, true, 1).unwrap().id, a);
        assert_eq!((t.task(100), t.of_space(70), t.started(500, 1, &is(10, 70)), t.containers.len(), t.idle), (None, None, None, 1, 1));
    }

    #[test]
    fn without_a_name() {
        let mut t = Table::empty(HOST);
        t.group(10, "/system.slice/x.service", true, true, 1);
        let own = |mnt: u32, root| Is { group: 10, spaces: Spaces { mnt, pid: 9, ..HOST }, root, ..Is::default() };
        // unshare(1): the files of the host
        assert_eq!(t.started(100, 90, &own(70, (1, 2))), None);
        let (k, came) = t.started(100, 90, &own(70, (5, 2))).unwrap();
        assert_eq!((&t.containers[&k].id[..], t.containers[&k].engine, came), ("mnt:[70]", "unknown", Came::Space));
        begin(&mut t, 100, k, 70);
        t.born(101, 100, 10, 70);
        // another one, and one that comes into the first
        assert!(t.started(200, 90, &own(71, (5, 2))).unwrap().0 != k);
        assert_eq!(t.started(300, 90, &own(70, (5, 2))), Some((k, Came::Space)));
        assert!(t.within(k, "/any") && t.gone(101).is_none() && t.ended(true).is_empty());
        assert_eq!(t.gone(100).unwrap().id, "mnt:[70]");
        assert_eq!((t.of_space(70), t.gone(100).is_none()), (None, true));
        let (k, _) = t.started(400, 90, &own(72, (5, 2))).unwrap();
        begin(&mut t, 400, k, 72);
        t.tasks.clear();
        assert_eq!(t.ended(false).len(), 1);
    }

    /// `--cgroup-parent` with the group of another container.
    #[test]
    fn below_another_one() {
        let (a, b, c) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
        let mut t = Table::empty(HOST);
        t.group(11, &format!("/docker/{}", a), true, true, 1);
        let (k, _) = t.started(100, 90, &is(11, 70)).unwrap();
        begin(&mut t, 100, k, 70);
        // a process of the host makes it: it is that one's
        t.group(12, &format!("/docker/{}/{}", a, b), true, true, 90);
        t.group(13, &format!("/docker/{}/{}/x", a, b), true, true, 0);
        let (l, came) = t.started(200, 90, &is(13, 71)).unwrap();
        assert_eq!((&t.containers[&l].id, came), (&b, Came::Group));
        begin(&mut t, 200, l, 71);
        // nobody told who made this one, or a process of the first container did: it counts as that container's, but its mounts and its root are others
        for (by, group, mnt) in [(0, 14, 72), (100, 15, 73)] {
            t.group(group, &format!("/docker/{}/{}{}", a, c, group), true, true, by);
            let new = Is { root: (5, 2), ..is(group, mnt) };
            let (m, came) = t.started(300 + group as i32, 90, &new).unwrap();
            assert_eq!((&t.containers[&m].id, came), (&format!("mnt:[{}]", mnt), Came::Space));
            begin(&mut t, 300 + group as i32, m, mnt);
            // what it makes is its own, and not of the one above
            t.born(400, 300 + group as i32, group, mnt);
            assert_eq!((t.task(400).unwrap().of, t.started(400, 1, &new)), (m, Some((m, Came::Inside))));
            // with other mounts of its own as well
            t.moved(400, 90);
            assert_eq!((t.of_space(90), t.started(400, 1, &Is { root: (5, 2), ..is(group, 90) })), (Some(m), Some((m, Came::Inside))));
            t.gone(400);
        }
        // a program that the first container starts in new mounts is that container's
        t.born(500, 100, 11, 74);
        assert_eq!(t.started(500, 100, &Is { root: (6, 2), ..is(11, 74) }), Some((k, Came::Inside)));
        // the outer one goes last
        assert!(t.group(12, &format!("/docker/{}/{}", a, b), false, true, 90).is_some() && t.task(100).is_some());
    }

    /// A process of a container with the control groups of the host puts itself into that of another container, and of one that has not started yet.
    #[test]
    fn in_the_group_of_another_one() {
        let mut t = Table::empty(HOST);
        for (id, c) in [(11, "a"), (12, "b"), (13, "c")] {
            t.group(id, &format!("/docker/{}", c.repeat(64)), true, true, 1);
        }
        let (k, _) = t.started(100, 90, &is(11, 70)).unwrap();
        begin(&mut t, 100, k, 70);
        let (l, _) = t.started(200, 90, &is(12, 71)).unwrap();
        begin(&mut t, 200, l, 71);
        for (n, group) in [12, 13].into_iter().enumerate() {
            let pid = 110 + n as i32;
            t.born(pid, 100, group, 70);
            assert_eq!(t.task(pid).map(|t| (t.of, t.enters)), Some((k, false)));
            assert_eq!([(pid, 100), (100, 90), (120, 100)].map(|(p, by)| t.started(p, by, &is(group, 70))), [Some((k, Came::Inside)); 3]);
            // with mounts of its own, still
            t.moved(pid, 80 + n as u32);
            assert_eq!(t.started(pid, 100, &is(group, 80 + n as u32)), Some((k, Came::Inside)));
            // in those of the other one it is that one's
            t.moved(pid, 71);
            assert_eq!(t.started(pid, 100, &is(12, 71)), Some((l, Came::Group)));
        }
        // of the host's engine: it comes in
        t.born(130, 90, 11, 1);
        assert_eq!(t.tasks[&130], Task { of: k, joined: false, enters: true, mnt: 1, out: false, ran: Ran::default() });
    }

    /// The kernel gives the number of a mount namespace that is gone to the next one.
    #[test]
    fn numbers_that_come_again() {
        let mut t = Table::empty(HOST);
        t.group(10, "/system.slice", true, true, 1);
        t.group(11, &format!("/docker/{}", "a".repeat(64)), true, true, 1);
        let (k, _) = t.started(100, 90, &is(11, 70)).unwrap();
        begin(&mut t, 100, k, 70);
        t.born(101, 100, 11, 70);
        // a thread or process that goes into another one, and the last one that was in the old one
        t.moved(101, 71);
        assert_eq!((t.of_space(70), t.of_space(71)), (Some(k), Some(k)));
        t.moved(100, 72);
        assert_eq!((t.of_space(70), t.of_space(72)), (None, Some(k)));
        // a service of the host has the number now
        assert_eq!(t.started(300, 1, &is(10, 70)), None);
        // it still comes in: the number is that of its engine's mounts
        t.born(400, 90, 11, 80);
        assert_eq!((t.task(400).unwrap().enters, t.of_space(80)), (true, None));
        t.gone(101);
        assert_eq!((t.of_space(71), t.of_space(72)), (None, Some(k)));
        // the same task told twice counts once
        t.runs(100, k, 72, false);
        t.runs(100, k, 72, false);
        t.gone(100);
        assert!(t.spaces.is_empty());
    }

    /// The end of a process comes later than the start of the next container, which has got the number of its mounts.
    #[test]
    fn the_number_of_the_container_before() {
        let two = |old: i32, mnt| {
            let mut t = Table::empty(HOST);
            let mut k = [0; 2];
            for (i, id) in ["a", "b"].iter().enumerate() {
                t.group(11 + i as u64, &format!("/docker/{}", id.repeat(64)), true, true, 1);
                let pid = [old, 200][i];
                k[i] = t.started(pid, 90, &is(11 + i as u64, mnt)).unwrap().0;
                begin(&mut t, pid, k[i], mnt);
            }
            (t, k)
        };
        // nobody is told of the group of a program that somebody starts in the second one
        let (mut t, [a, b]) = two(NONE, 70);
        assert_eq!((t.of_space(70), t.started(300, 90, &is(0, 70))), (Some(b), Some((b, Came::Space))));
        assert_eq!(t.task(NONE).unwrap().of, a);
        t.gone(NONE);
        assert_eq!(t.of_space(70), Some(b));
        t.gone(200);
        assert!(t.spaces.is_empty());
        // one that is still there keeps its mounts
        let me = std::process::id() as i32;
        let (t, [a, _]) = two(me, mnt_of(me));
        assert_eq!(t.of_space(mnt_of(me)), Some(a));
    }

    #[test]
    fn more_than_can_be_kept() {
        let mut t = Table::empty(HOST);
        for i in 0..2 * IDLE as u64 {
            t.group(100 + i, &format!("/user.slice/docker-{:064x}.scope", i), true, true, 1);
        }
        assert_eq!((t.idle, t.containers.len(), t.groups.len()), (IDLE, IDLE, IDLE));
        // a program starts in one that has no place: it gets one
        let path = format!("/user.slice/docker-{:064x}.scope", 2 * IDLE - 1);
        assert_eq!((t.container(&path, Seen::There), t.container(&path, Seen::Used).is_some()), (None, true));
        for i in 0..2 * IDLE as u64 {
            t.group(100 + i, &format!("/user.slice/docker-{:064x}.scope", i), false, true, 1);
        }
        assert_eq!((t.idle, t.containers.len(), t.groups.len(), t.paths.len()), (0, 0, 0, 0));
        // groups of the host that are many as well
        t.group(9, "/user.slice", true, true, 1);
        assert_eq!(t.groups.get(&9), Some(&None));
    }

    /// A process of a container gets into the mounts of a service: they stay those of the service.
    #[test]
    fn mounts_of_a_service() {
        let mut t = Table::empty(HOST);
        t.group(10, "/system.slice/x.service", true, true, 1);
        t.group(11, &format!("/docker/{}", "a".repeat(64)), true, true, 1);
        // this process is the service: it is really in there
        let (me, there) = (std::process::id() as i32, mnt_of(std::process::id() as i32));
        t.host.mnt = there + 1;
        let service = Is { root: (1, 2), ..is(10, there) };
        assert_eq!((t.started(me, 1, &service), t.side(there), t.side(there + 7)), (None, true, false));
        let (k, _) = t.started(100, 90, &is(11, 70)).unwrap();
        begin(&mut t, 100, k, 70);
        t.moved(100, there);
        assert_eq!((t.of_space(there), t.task(100).unwrap().of, t.started(me, 1, &service)), (None, k, None));
        // what is started there by the container is the container's
        assert_eq!(t.started(100, 90, &Is { root: (1, 2), ..is(11, there) }), Some((k, Came::Inside)));
        assert!(!t.home(k) && t.got_out(100) && !t.got_out(100));
        t.runs(100, k, there, false);
        t.born(101, 100, 11, there);
        assert!(t.task(101).unwrap().out && !t.got_out(101));
        // a service that nobody has seen before: its root directory says it
        t.moved(100, 77);
        assert_eq!((t.of_space(77), t.started(300, 1, &Is { root: (1, 2), ..is(10, 77) }), t.of_space(77)), (Some(k), None, None));
        // the number of one that is gone
        t.sides.insert(78, (i32::MAX, (1, 2)));
        assert_eq!((t.side(78), t.sides.contains_key(&78)), (false, false));
    }

    /// criu(8) makes the processes of a container, and nothing in there starts a program. This process stands for the restored one: it has its program on a mount
    /// of its own. And a runtime that waits has not: that is one whose program is in memory only.
    #[test]
    fn without_a_first_program() {
        use std::io::Write;
        // no process of this machine has this number
        let me = std::process::id() as i32;
        let there = mnt_of(me);
        let mut t = Table::empty(HOST);
        for (id, c) in [(11, "a"), (12, "b"), (13, "c")] {
            t.group(id, &format!("/docker/{}", c.repeat(64)), true, true, 1);
        }
        t.came(NONE + 9, 11, "", true);
        t.came(NONE + 9, 0, &format!("/docker/{}", "a".repeat(64)), false);
        // out again, and it is no process of the container any more
        let was = t.tasks.contains_key(&(NONE + 9));
        t.came(NONE + 9, 10, "/system.slice/x.service", true);
        assert_eq!((was, t.tasks.contains_key(&(NONE + 9))), (true, false));
        t.born(me, 90, 12, there);
        t.born(NONE, 90, 13, 70);
        // it is too early, and then only the second one has a process that can be asked
        assert!(t.resumed(1, 1).is_empty() && t.arrived_now() == 3);
        let found = t.resumed(5, 5);
        assert_eq!((found.len(), &t.containers[&found[0].0].id, found[0].1), (1, &"b".repeat(64), me));
        assert_eq!((t.task(me).map(|t| t.enters), t.of_space(there), t.containers[&found[0].0].started), (Some(false), Some(found[0].0), Some((5, 5))));
        // the others are asked again, after a longer time; one that starts in the usual way, or ends, is not
        assert!(t.arrived.len() == 2 && t.arrived.values().all(|a| a.1 == 1 && a.0 > Instant::now() + RESTORED));
        let (k, _) = t.started(NONE, 90, &is(13, 70)).unwrap();
        begin(&mut t, NONE, k, 70);
        t.group(11, &format!("/docker/{}", "a".repeat(64)), false, true, 1);
        assert!(t.arrived.len() == 1 && t.arrived_now() == 1 && t.resumed(6, 6).is_empty() && t.arrived.is_empty());
        t.born(NONE + 1, NONE, 13, 70);
        t.born(NONE + 2, 90, 13, 70);
        assert!(t.arrived.is_empty());

        let m = unsafe { <std::fs::File as FromRawFd>::from_raw_fd(libc::memfd_create(c"crun".as_ptr(), libc::MFD_CLOEXEC)) };
        (&m).write_all(&std::fs::read("/bin/sh").unwrap()).unwrap();
        let mut c = std::process::Command::new(format!("/proc/{}/fd/{}", me, m.as_raw_fd())).args(["-c", "read x"]).stdin(std::process::Stdio::piped()).spawn().unwrap();
        let pid = c.id() as i32;
        let inside = View::runs_inside(pid);
        // everything is looked at again. One that was in there before is no runtime that waits, though its program is on none of its mounts
        let mut t = Table::empty(HOST);
        t.group(11, &format!("/docker/{}", "a".repeat(64)), true, true, 1);
        let k = t.of_group(11, 0).unwrap();
        begin(&mut t, NONE, k, there);
        let mut again = |enters| {
            let before = HashMap::from([(pid, Task { of: k, joined: true, enters, mnt: there, out: false, ran: Ran::default() })]);
            (t.take_in(pid, 1, i64::MAX, true, Some(&before), &mut Known::new()), t.take(pid).map(|t| (t.of, t.joined)), std::mem::take(&mut t.waiting))
        };
        assert_eq!((again(false), again(true)), ((None, Some((k, true)), vec![]), (None, None, vec![pid])));
        c.kill().and_then(|_| c.wait()).unwrap();
        assert_eq!((inside, View::runs_inside(me), View::runs_inside(NONE)), (Some(false), Some(true), None));
    }

    /// A child of this process that never calls execve(2), as criu(8) makes them; in mounts of its own (`apart`) or in the same ones. It ends with drop().
    struct Forked(i32);

    impl Forked {
        /// None: not root.
        fn new(apart: bool) -> Option<Forked> {
            // SAFETY: between fork() and _exit() the child only makes system calls
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                unsafe {
                    if apart && libc::unshare(libc::CLONE_NEWNS) != 0 { libc::_exit(1) }
                    loop { libc::pause(); }
                }
            }
            let me = mnt_of(std::process::id() as i32);
            let c = Forked(pid);
            for _ in 0..500 {
                match mnt_of(pid) {
                    0 => break,
                    mnt if apart == (mnt != me) => return Some(c),
                    _ => std::thread::sleep(Duration::from_millis(10)),
                }
            }
            eprintln!("not tested: needs root");
            None
        }
    }

    impl Drop for Forked {
        fn drop(&mut self) {
            unsafe { libc::kill(self.0, libc::SIGKILL); libc::waitpid(self.0, std::ptr::null_mut(), 0); }
        }
    }

    /// Of all that criu(8) has made the one with the lowest number is the first process of the container. Who was made when it was known already does something in there: then he
    /// is a process of it too, also from other mounts, but not what a hook has made. This process stands for the first one of a container.
    #[test]
    fn made_without_a_program() {
        let me = std::process::id() as i32;
        let there = mnt_of(me);
        let of = |k, mnt| Task { of: k, joined: false, enters: true, mnt, out: false, ran: Ran::default() };
        let new = |host: u32| {
            let mut t = Table::empty(Spaces { mnt: host, ..HOST });
            t.group(11, &format!("/docker/{}", "a".repeat(64)), true, true, 1);
            let k = t.of_group(11, 0).unwrap();
            (t, k)
        };
        let all: Vec<Forked> = (0..6).filter_map(|_| Forked::new(false)).collect();
        let (mut t, k) = new(1);
        all.iter().for_each(|c| t.put(c.0, of(k, there)));
        assert_eq!(t.restored(k, None, 5, 5), Some((k, all.iter().map(|c| c.0).min().unwrap())));

        for hook in [false, true] {
            let (mut t, k) = new(1);
            begin(&mut t, me, k, there);
            t.put(all[0].0, of(k, there));
            // it was not there yet when the container was told: so it has come in from outside, whatever its program is
            assert_eq!((t.acts(all[0].0, 5, 5), t.made_inside(k, all[0].0), t.tasks[&all[0].0].enters), (None, false, true));
            t.containers.get_mut(&k).unwrap().known = starts::now();
            if hook { t.hook(k, all[0].0, there) }
            assert_eq!((t.acts(all[0].0, 5, 5), t.tasks[&all[0].0].enters), (None, hook));
            // ... and when one that it has made starts a program
            t.put(all[1].0, of(k, there));
            if hook { t.hook(k, all[1].0, there) }
            assert_eq!((t.made_inside(k, all[1].0), t.tasks[&all[1].0].enters), (!hook, hook));
        }
        let Some(apart) = Forked::new(true) else { return };
        let mnt = mnt_of(apart.0);
        let (mut t, k) = new(1);
        begin(&mut t, me, k, there);
        t.containers.get_mut(&k).unwrap().known = starts::now();
        t.put(apart.0, of(k, mnt));
        assert_eq!((t.acts(apart.0, 5, 5), t.tasks[&apart.0]), (None, Task { enters: false, ..of(k, mnt) }));
        // one that has just left a container, and is in the mounts of the host now: its program is that of the container, and no runtime
        let (mut t, k) = new(mnt);
        t.put(apart.0, of(k, mnt));
        assert_eq!((t.acts(apart.0, 5, 5), t.containers[&k].runtime), (None, 0));
    }

    /// The first process of a container that runs already is the oldest one, and not the one with the lowest number. These two are made one after the other, and stand for numbers that begin again.
    #[test]
    fn the_oldest_is_the_first() {
        let me = mnt_of(std::process::id() as i32);
        let Some(old) = Forked::new(false) else { return };
        // (a tick of the clock that field 22 of stat is told in)
        std::thread::sleep(Duration::from_millis(30));
        let new = Forked::new(false).unwrap();
        let mut t = Table::empty(Spaces { mnt: 1, ..HOST });
        t.group(11, &format!("/docker/{}", "a".repeat(64)), true, true, 1);
        let k = t.of_group(11, 0).unwrap();
        begin(&mut t, new.0, k, me);
        for (p, enters) in [(old.0, false), (new.0, false), (1, true)] {
            t.put(p, Task { of: k, joined: false, enters, mnt: me, out: false, ran: Ran::default() });
        }
        t.containers.get_mut(&k).unwrap().started = Some((7, 8));
        // who has come in is none of them, however old it is
        let mut found = [(k, new.0), (k + 1, 5)];
        t.oldest(&[new.0, 1, old.0, NONE], &mut found);
        let c = &t.containers[&k];
        assert_eq!((found, c.first, c.started, c.spaces.mnt, Some(c.root)), ([(k, old.0), (k + 1, 5)], old.0, Some((7, 8)), me, crate::image::root_id(old.0)));
        // it is that one already
        t.oldest(&[old.0, new.0], &mut found);
        assert_eq!((found[0].1, t.containers[&k].first), (old.0, old.0));
    }

    /// A list of mounts of a process with another root directory than the container is a part of them, and with other mounts it is not sure; and by whom its files are looked at.
    #[test]
    fn a_list_and_whose_it_is() {
        let me = std::process::id() as i32;
        let mut t = Table::empty(HOST);
        t.group(11, &format!("/docker/{}", "a".repeat(64)), true, true, 1);
        let k = t.of_group(11, 0).unwrap();
        begin(&mut t, me, k, mnt_of(me));
        let root = crate::image::root_id(me).unwrap();
        t.containers.get_mut(&k).unwrap().root = root;
        let part = |t: &Table, pid: i32, asked: bool| {
            let mut host = false;
            let v = t.listed(k, pid, || { host = true; &[] }).unwrap();
            assert_eq!(host, asked);
            v.part
        };
        assert_eq!((part(&t, me, false), t.listed(k + 1, me, || &[]).is_none(), t.listed(k, NONE, || &[]).is_none()), (None, true, true));
        // (the root directory of this machine is no overlay, so nobody knows what is above that one)
        let of = |t: &Table| crate::image::below_root("/usr", |pid| part(t, pid, true));
        assert!(of(&t).map_or(true, |p| p == Some("/usr".into())));
        assert!(crate::image::apart(|| (), |pid| part(&t, pid, true)).map_or(true, |p| p == Some(String::new())));
        // it was made with another root directory than it had when somebody looked: then nobody knows it either
        t.containers.get_mut(&k).unwrap().root = (77, 2);
        assert_eq!(part(&t, me, true), Some(String::new()));
        // not known is not another one
        t.containers.get_mut(&k).unwrap().root = (0, 0);
        assert_eq!(part(&t, me, false), None);
        t.containers.get_mut(&k).unwrap().root = root;
        let ran = Ran { mnt: 7, root: (8, 9), ..Ran::default() };
        let is = |e: Eyes| (e.pid, e.others, e.mnt, e.home, e.at, e.apart());
        assert_eq!(is(t.eyes(k, 5, 6, Some(&ran))), (5, [6, me], mnt_of(me), root, (7, (8, 9)), true));
        assert_eq!((is(t.eyes(k, 5, 6, None)), is(t.eyes(k + 1, 5, 6, Some(&ran)))), ((5, [6, me], mnt_of(me), root, (0, (0, 0)), false), (5, [0, 0], 0, (0, 0), (7, (8, 9)), false)));
    }

    /// Who has used up the time of this second is not looked at any more, and the others only as long as there is time for all.
    #[test]
    fn no_more_than_so_many_looks() {
        let one = Forked::new(false).unwrap();
        let found = |ago: u64, own: Duration, other: Duration| {
            let mut t = Table::empty(HOST);
            t.group(11, &format!("/docker/{}", "a".repeat(64)), true, true, 1);
            let k = t.of_group(11, 0).unwrap();
            t.put(one.0, Task { of: k, joined: false, enters: true, mnt: mnt_of(one.0), out: false, ran: Ran::default() });
            t.looks = Looks { since: Instant::now().checked_sub(Duration::from_millis(ago)), took: HashMap::from([(k, own), (k + 1, other)]) };
            (t.acts(one.0, 5, i64::MAX).is_some(), t.looks.took[&k] > own)
        };
        let none = Duration::ZERO;
        assert_eq!([found(0, LOOKS, none), found(0, none, ALL_LOOKS), found(0, LOOKS / 2, LOOKS), found(1000, LOOKS, ALL_LOOKS)], [(false, false), (false, false), (true, true), (true, false)]);
    }

    /// A group that is only named like that of a container can have very many processes, with very many mounts.
    #[test]
    fn no_more_time_for_those_that_are_being_made() {
        let me = std::process::id() as i32;
        let mut t = Table::empty(HOST);
        t.group(11, &format!("/docker/{}", "a".repeat(64)), true, true, 1);
        let k = t.of_group(11, 0).unwrap();
        let of = |mnt| Task { of: k, joined: false, enters: true, mnt, out: false, ran: Ran::default() };
        t.put(me, of(mnt_of(me)));
        // is it the root directory of one of them? What it takes counts, and when the time is used up nobody is asked
        assert!(!t.helps((50, 1)) && t.looks.took[&k] > Duration::ZERO);
        t.looks.took.insert(k, LOOKS);
        assert!(!t.helps((50, 1)) && t.looks.took[&k] == LOOKS);
        // is somebody in there who was restored? Of very many that is asked for later, while no events wait
        (0..150_000).for_each(|n| t.put(NONE + n, of(70)));
        let began = Instant::now();
        assert_eq!(t.restored(k, Some((0, NONE)), 5, i64::MAX), None);
        let took = began.elapsed();
        assert!((LOOKS..LOOKS * 6).contains(&took), "{:?}", took);
        assert_eq!(t.restored(k, None, 5, 5), Some((k, me)));
    }

    /// A database with a thousand processes is restored, and one of these starts a program before anybody has looked: there is no time for all of them, but the first one of all has made that one.
    #[test]
    fn restored_with_very_many_processes() {
        let one = Forked::new(false).unwrap();
        let me = std::process::id() as i32;
        let found = |by: i32, many: i32| {
            let mut t = Table::empty(HOST);
            t.group(11, &format!("/docker/{}", "a".repeat(64)), true, true, 1);
            let k = t.of_group(11, 0).unwrap();
            let of = |mnt| Task { of: k, joined: false, enters: true, mnt, out: false, ran: Ran::default() };
            t.put(one.0, of(mnt_of(one.0)));
            (0..many).for_each(|n| t.put(NONE + n, of(70)));
            let began = Instant::now();
            let found = t.restored(k, Some((0, by)), 5, i64::MAX);
            (found == Some((k, one.0)) && t.containers[&k].started.is_some(), began.elapsed() < LOOKS * 6)
        };
        // by itself, through one that it has made (this process has made it, and is none of them), and by nobody that is known
        assert_eq!([found(one.0, 0), found(one.0, 150_000), found(NONE + 7, 0)], [(true, true); 3]);
        assert_eq!(maker_of(one.0), me);
    }

    /// Two processes with the same mounts and the same program: the list is read once.
    #[test]
    fn the_same_program_on_the_same_mounts() {
        let d = std::env::temp_dir().join(format!("amod-same-program-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::copy("/bin/sh", d.join("sh")).unwrap();
        let mut c = std::process::Command::new(d.join("sh")).args(["-c", "read x"]).stdin(std::process::Stdio::piped()).spawn().unwrap();
        let (pid, mnt, mut known) = (c.id() as i32, mnt_of(std::process::id() as i32), Known::new());
        let on = mount_id(&format!("/proc/{}/exe", pid)).unwrap();
        let without = |known: &mut Known| {
            crate::image::no_time_for(mnt);
            runs_in(pid, pid, mnt, known)
        };
        // that of the root directory is known without the list
        assert_eq!(without(&mut known), Some(true).filter(|_| Some(on) == mount_id("/proc/self/root")));
        crate::image::no_time_for(0);
        // it is not kept for somebody who is in other mounts by now
        assert_eq!((runs_in(pid, pid, mnt + 1, &mut known), known.len()), (Some(true), 0));
        assert_eq!((runs_in(pid, pid, mnt, &mut known), &known, without(&mut known.clone())), (Some(true), &Known::from([(mnt, on)]), Some(true)));
        drop(c.stdin.take());
        c.wait().unwrap();
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A path of the host through the root directory of a process: it has the files of the container there, unless it has other mounts or another root directory.
    #[test]
    fn what_the_container_calls_it() {
        let me = std::process::id() as i32;
        let mut t = Table::empty(HOST);
        t.group(11, &format!("/docker/{}", "a".repeat(64)), true, true, 1);
        let k = t.of_group(11, 0).unwrap();
        begin(&mut t, me, k, mnt_of(me));
        assert_eq!(t.inside_of(k, &format!("/proc/{}/root/x", me)), None);
        t.sees(k, View::of(me).unwrap());
        let of = |t: &Table, pid: i32, rest: &str| t.inside_of(k, &format!("/proc/{}/{}", pid, rest)).map(String::from);
        assert_eq!(["root/a/x", "root/", "root", "rootx/a", "cwd/x", "exe"].map(|r| of(&t, me, r)), [Some("/a/x".to_string()), Some("/".to_string()), None, None, None, None]);
        // through another one, one that is gone, and another path
        assert_eq!([format!("/proc/{0}/root/proc/{0}/root/x", me), "/proc/1073741823/root/x".into(), "/bin/x".into()].map(|p| t.inside_of(k, &p).map(String::from)), [None, None, None]);
        assert_eq!(t.inside_of(k + 1, &format!("/proc/{}/root/x", me)), None);
        // with mounts of its own, and after chroot(2) to a directory on the same file system and on another one
        assert!(crate::image::apart(|| (), |pid| of(&t, pid, "root/x")).map_or(true, |p| p.is_none()));
        for dir in [c"/usr", c"/proc"] {
            let ((tell, told), (go, wait)) = (std::sync::mpsc::channel(), std::sync::mpsc::channel::<()>());
            let other = std::thread::spawn(move || {
                let done = unsafe { libc::unshare(libc::CLONE_FS) == 0 && libc::chroot(dir.as_ptr()) == 0 };
                tell.send((unsafe { libc::gettid() }, done)).unwrap();
                _ = wait.recv();
            });
            let (pid, done) = told.recv().unwrap();
            assert_eq!(of(&t, pid, "root/x").is_none(), done, "{:?}", dir);
            drop(go);
            other.join().unwrap();
        }
    }

    /// Nobody who is known in there has made it: that is no hook, whatever root directory it has.
    #[test]
    fn who_is_a_hook() {
        let t = Table::empty(HOST);
        let by = |root: Id, maker_mnt| [Came::Inside, Came::Behind, Came::Group, Came::Space].map(|came| t.hooked(100, came, &Is { root, maker_mnt, ..is(11, 70) }));
        // made inside, by somebody who is not known, and outside: the first program of a container that has the root directory of the host
        assert_eq!((by(t.root, 70), by(t.root, 0), by(t.root, 1)), ([true, true, true, false], [true, true, true, false], [false; 4]));
        assert_eq!((by((0, 0), 1), by((50, 1), 70)), ([true, true, false, false], [false; 4]));
        // criu(8) starts tar(1) from the first process of the container, which has run no program: of one that is gone only this is known
        let early = |root| t.hooked(100, Came::Group, &Is { root, early: true, ..is(11, 70) });
        assert_eq!((early((0, 0)), early((50, 1))), (true, false));
    }

    /// A container that no engine named is known by its mounts, also when somebody from the group of another one comes in; and one that has the root directory of the host
    /// is not taken for a service because of that.
    #[test]
    fn by_its_mounts() {
        let mut t = Table::empty(HOST);
        t.group(12, &format!("/docker/{}", "b".repeat(64)), true, true, 1);
        let other = t.of_group(12, 0).unwrap();
        begin(&mut t, 200, other, 71);
        let unnamed = Is { root: (7, 7), spaces: Spaces { mnt: 70, pid: 99, ..HOST }, ..Is::default() };
        let (k, came) = t.started(100, 1, &unnamed).unwrap();
        begin(&mut t, 100, k, 70);
        assert_eq!((came, k == other, t.started(300, 1, &Is { group: 12, ..unnamed })), (Came::Space, false, Some((k, Came::Space))));
        for (root, stays) in [(t.root, Some((k, Came::Space))), ((5, 2), None)] {
            t.containers.get_mut(&k).unwrap().root = root;
            assert_eq!(t.started(301, 1, &Is { root: t.root, ..unnamed }), stays);
        }
    }

    /// Events were lost, and everything is looked at again: a container that no engine has named is still the same one.
    #[test]
    fn without_a_name_after_a_loss() {
        let me = std::process::id() as i32;
        let mut t = Table::empty(HOST);
        let (k, _) = t.take_in(me, 1, i64::MAX, true, None, &mut Known::new()).unwrap();
        // it came in from outside, and has got out: nothing in /proc says it
        let task = Task { of: k, joined: true, enters: false, mnt: mnt_of(me), out: true, ran: Ran::default() };
        t.put(me, task);
        assert!(t.containers[&k].path.is_empty());
        let before = std::mem::take(&mut t.tasks);
        t.spaces.clear();
        assert_eq!((t.take_in(me, 2, i64::MAX, true, Some(&before), &mut Known::new()), t.task(me), t.ended(true).len()), (None, Some(task), 0));
        // in the group of another one it is still not that one
        let group = small("/proc/self/cgroup").and_then(|c| String::from_utf8_lossy(&c).lines().last().map(|l| l.splitn(3, ':').nth(2).unwrap_or("").to_string())).unwrap_or_default();
        let other = t.new_one("b".repeat(64), "docker", String::new(), group.clone());
        t.paths.insert(group.clone(), other);
        let before = std::mem::take(&mut t.tasks);
        t.spaces.clear();
        assert_eq!((t.container(&group, Seen::Used), t.take_in(me, 2, i64::MAX, true, Some(&before), &mut Known::new()), t.task(me)), (Some(other), None, Some(task)));
        t.remove(other);
        // its container has ended meanwhile
        let before = std::mem::take(&mut t.tasks);
        t.spaces.clear();
        t.ended(true);
        assert!(t.take_in(me, 2, i64::MAX, true, Some(&before), &mut Known::new()).is_some_and(|n| n.0 != k));
        // the rest of the look finds the others by the first one
        t.look(3, i64::MAX);
        assert!(t.task(me).is_some_and(|t| t.of != k));
    }

    /// With the host's control groups a container can put its processes into another one, and remove its own.
    #[test]
    fn a_group_that_is_removed_too_early() {
        let me = std::process::id() as i32;
        let mut t = Table::empty(HOST);
        let path = format!("/docker/{}", "a".repeat(64));
        t.group(11, &path, true, true, 1);
        let (k, _) = t.started(me, 90, &is(11, mnt_of(me))).unwrap();
        begin(&mut t, me, k, mnt_of(me));
        assert!(t.group(11, &path, false, true, me).is_none() && t.task(me).map(|t| t.of) == Some(k) && t.ended(true).is_empty());
        // known by its mounts from now on; it ends with its last process
        t.born(100, me, 99, mnt_of(me));
        assert_eq!((t.started(100, me, &is(99, mnt_of(me))), t.gone(100).is_none()), (Some((k, Came::Inside)), true));
        assert_eq!(t.gone(me).unwrap().id, "a".repeat(64));
        // the engine makes one with the same name again
        t.group(12, &path, true, true, 1);
        assert_eq!((t.containers.len(), t.paths.len(), t.idle), (1, 1, 1));
    }

    /// Who has the longest list of mounts gives most of it.
    #[test]
    fn many_lists_of_mounts() {
        let list = |n: usize, long: usize| View::from((0..n).map(|i| crate::image::mount(&format!("{} 1 8:2 /{} /{}{} rw - ext4 /dev/a rw", i, "r".repeat(long), "p".repeat(long), i)).unwrap()).chain(crate::image::mount("9 1 0:50 / / rw - overlay o rw,upperdir=/u")).collect());
        let mut t = Table::empty(HOST);
        for i in 0..60u32 {
            t.group(100 + i as u64, &format!("/docker/{:064x}", i), true, true, 1);
            let k = t.of_group(100 + i as u64, 0).unwrap();
            t.sees(k, if i % 6 == 0 { list(30, 40) } else { list(4000, 100) });
        }
        let all: Vec<_> = t.containers.values().map(|c| c.view.as_ref().unwrap()).collect();
        let total: usize = all.iter().map(|v| v.size).sum();
        assert!(total <= LISTS && total > LISTS / 2, "{}", total);
        assert_eq!((all.iter().filter(|v| v.mounts.len() == 31).count(), all.iter().filter(|v| v.mounts.len() == 65).count() > 10), (10, true));
        assert!(all.iter().all(|v| v.mounts.last().unwrap().point == "/" && v.holds(0, "/u/x", &[])));
    }

    #[test]
    fn after_a_loss() {
        let mut t = Table::empty(spaces_of(1));
        assert!(t.lost(1, 1).is_some() && t.lost(1, 1).is_none());
        t.looked = Some(Instant::now() - AGAIN);
        assert!(t.lost(1, 1).is_some() && t.lost(1, 1).is_none());
    }

    #[test]
    fn older_trees() {
        let a = "a".repeat(64);
        assert_eq!(place_of(format!("12:pids:/docker/{}\n1:name=systemd:/docker/{}\n0::/system.slice/containerd.service\n", a, a).as_bytes()).unwrap().1, format!("/docker/{}", a));
        assert_eq!(place_of(b"0::/user.slice\n"), None);
    }
}
