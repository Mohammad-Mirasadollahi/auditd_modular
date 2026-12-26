//! The kernel's side: probes on what a process in a container cannot avoid when it starts a program, leaves the container or touches a file that
//! matters. No command and no system call number plays a part in it.
//!
//! | event | what |
//! | :--- | :--- |
//! | ran, long | a program starts in a mount namespace that is not the host's, or its maker was in one; on the host itself: one that lies on an overlay, or that the kernel starts |
//! | cgroup_mkdir, _rmdir, _attach_task | control groups that come and go, and processes that are put into another one: which container is which |
//! | k_spaces | a process changes its namespaces: setns(2), unshare(2); with the root directory that it has then |
//! | k_root, k_pivot | the host's own root directory becomes the root of a process |
//! | k_disk, k_char | a disk is opened as a device, or by another device that leads to it (/dev/sg0, /dev/nvme0) |
//! | k_mount, k_fs | something is mounted: a path by mount(2), or a new file system |
//! | k_attach, k_again, k_attr, ... | the same by the newer calls: move_mount(2); a file system is given other options; mount_setattr(2), open_tree_attr(2) |
//! | k_handle | a file is opened by its number: open_by_handle_at(2) |
//! | k_notify | whatever is opened on a mount, in a file system or in a directory is to be handed over: fanotify_mark(2) |
//! | k_typed | a letter is typed into a terminal for somebody else: TIOCSTI |
//! | k_trace | a process takes hold of another one: ptrace(2), /proc/PID/mem |
//! | k_user | a new user namespace |
//! | k_open | a file is opened that has one of the names in files.rs, or for writing one on a mount of the host by a process that has fewer rights than others |
//! | k_way, k_environ | a link of /proc/PID is followed: root, cwd, exe, fd/N lead to the files of that process, on whatever mount they are; or its environment is read |
//! | k_socket | a connection to the socket of an engine, by the path that the engine gave it, and who listens there |
//! | k_memory | /dev/mem or /dev/port is opened, whatever its name is in the container |
//! | k_crypto | a socket to the kernel's own cryptography: AF_ALG |
//! | k_unlink, k_rename, k_link, k_symlink, k_cut | such a file is deleted, renamed or cut, or gets another name or a link |
//! | k_dirs, k_swap | one of the directories that such files lie in is renamed; two files change their names |
//! | k_audit, k_long | something is sent to the audit system: a record in the name of this project, or one that hides what it says |
//! | k_born, k_gone | processes and threads made in such a mount namespace, and their end |
//!
//! k_any, k_off, k_set and k_new are what the probes on opened, deleted, cut and renamed files share: the few numbers that every file of the host pays for.
//!
//! A text that the caller chooses is told by its first bytes only, each of them a number (`short()`): an event has no more room than a page of the buffer, and
//! the kernel drops one that needs more without a count (starts.rs). With a source of 4000 letters nobody would hear of a mount.
//!
//! Which of these are of a container is decided by table.rs. The first two rows and what leads out of a container are read at once: a program may be
//! gone a moment later. The rest goes into a buffer of its own, which is read once a second or when what was heard needs it (GROUPS).
//! Sources: https://docs.kernel.org/trace/kprobetrace.html ("BTF arguments"), https://docs.kernel.org/trace/eprobetrace.html,
//! https://docs.kernel.org/trace/events.html (filters), tracepoints https://github.com/torvalds/linux/blob/master/include/trace/events/cgroup.h,
//! task.h and sched.h. The kernel functions are inferred from its source (security/security.c, kernel/nsproxy.c, fs/super.c, fs/fhandle.c,
//! block/fops.c, net/netlink/af_netlink.c, include/linux/nsproxy.h, fs/overlayfs/ovl_entry.h https://github.com/torvalds/linux).

use std::os::unix::fs::MetadataExt;
use memchr::memmem;
use auditd_modular::btf::Btf;
use auditd_modular::process::{id_of, kernel_dev, kernel_id, lines, read_text};
use auditd_modular::ring::{self, kind, thread, Format, Ring};
use auditd_modular::starts::{self, Began, Execs, Id, More, Place, STARTS_KB};
use auditd_modular::tracefs::{Changed, Switched, Tracefs};
use crate::files::{self, Names};
use crate::sensor::Sensor;

/// (probes, instance): read at once; read later
const GROUPS: [(&str, &str); 2] = [("auditd_modular_contwatch", "auditd-modular-contwatch"), ("auditd_modular_contwatch_later", "auditd-modular-contwatch-later")];
/// The kernel's own events of control groups
const GROUP_EVENTS: [&str; 3] = ["cgroup/cgroup_mkdir", "cgroup/cgroup_rmdir", "cgroup/cgroup_attach_task"];
const NOW: usize = 0;
const LATER: usize = 1;
pub(crate) const CLONE_THREAD: u64 = 0x10000;
/// PTRACE_MODE_ATTACH (linux/ptrace.h): to change it, not only to look at it
const ATTACH: u32 = 2;
/// ATTR_SIZE (linux/fs.h): truncate(2), or open(2) with O_TRUNC
const SIZE: u32 = 8;
/// The path in the address of a socket: struct unix_address (net/af_unix.h) has two numbers before it, struct sockaddr_un one more
const ADDRESS: u32 = 10;
/// The text of an audit record behind its header: struct nlmsghdr (linux/netlink.h)
const HEADER: u64 = 16;
/// AUDIT_USER (linux/audit.h): what the watchers of this project send
const USER: u64 = 1005;
/// A message to the audit system up to this long, with its header, fits into an event as a text, also when no end of it is found before that of the memory
/// that it lies in: with the 320 bytes that the kernel has behind each message it is one of 4096 (struct skb_shared_info, linux/skbuff.h)
const LONGEST: u64 = 3000;
/// So many words of 8 bytes are told of a text that has no limit of its own
const WORDS: usize = 32;
/// ... and of a path in the memory of the caller: each word is an argument of its own there, for the kernel refuses an array (kernel/trace/trace_probe.c)
const WORDS_OF_CALLER: usize = 16;
/// ... and of the name that a program was started by: enough for the directory that an engine keeps the files of a container in
const PATH: usize = 24;
/// How each record of this project begins, and the same as hexadecimal digits: Laurel leaves them as they are (lab), another reader may make a text of them
const OURS: [&[u8]; 2] = [b"auditd-modular", b"6175646974642d6d6f64756c6172"];
/// SIGNAL_UNKILLABLE (linux/sched/signal.h): the first process of a PID namespace
const INIT: u64 = 0x40;
/// RENAME_EXCHANGE (linux/fs.h): two files change their names
const EXCHANGE: u64 = 2;
/// Devices that are no disks for the kernel, and give the same access: their names in /proc/devices. sg(4), bsg, the controller of an NVMe disk and what it
/// has besides, flash memory; and the registers of the processor, msr(4): who writes there runs his own code in the kernel
const CHARS: &[&str] = &["sg", "bsg", "nvme", "nvme-generic", "mtd", "cpu/msr"];
/// fanotify_mark(2) (linux/fanotify.h): FAN_MARK_ADD; FAN_MARK_MOUNT and FAN_MARK_FILESYSTEM, together FAN_MARK_MNTNS, which tells of mounts only; FAN_ONDIR
const MARK: u32 = 1;
const MARK_ALL: u32 = 0x110;
const MARK_DIRS: u64 = 0x4000_0000;
/// UNIX98_PTY_MASTER_MAJOR, UNIX98_PTY_SLAVE_MAJOR (linux/major.h): the two sides of a terminal that lies in a file system of its own, devpts
const PTYS: [u64; 2] = [128, 136];
/// System calls that change what may be done on a mount, with the register that has their second argument, a path: on x86 also the entries of 32 bits, which a
/// program of 64 bits can use too (entry/syscall_32.c). open_tree_attr(2) is there from Linux 6.15 on; the fourth argument of both, `struct mount_attr`, says
/// what is to be changed.
#[cfg(target_arch = "x86_64")]
const ATTRIBUTES: [(&str, &str, &str, &str, &str); 4] = [("k_attr", "__x64_sys_mount_setattr", "si", "dx", "r10"), ("k_attr32", "__ia32_sys_mount_setattr", "cx", "dx", "si"),
                                                          ("k_tree", "__x64_sys_open_tree_attr", "si", "dx", "r10"), ("k_tree32", "__ia32_sys_open_tree_attr", "cx", "dx", "si")];
#[cfg(not(target_arch = "x86_64"))]
const ATTRIBUTES: [(&str, &str, &str, &str, &str); 2] = [("k_attr", "__arm64_sys_mount_setattr", "1", "2", "3"), ("k_tree", "__arm64_sys_open_tree_attr", "1", "2", "3")];
/// fanotify_init(2), with the register that has its first argument, the flags
#[cfg(target_arch = "x86_64")]
const LISTENS: [(&str, &str, &str); 2] = [("k_listens", "__x64_sys_fanotify_init", "di"), ("k_listens32", "__ia32_sys_fanotify_init", "bx")];
#[cfg(not(target_arch = "x86_64"))]
const LISTENS: [(&str, &str, &str); 1] = [("k_listens", "__arm64_sys_fanotify_init", "0")];
/// A group of fanotify(7) that has one of these flags is told what happened, and gets no open files: FAN_REPORT_FID, _DIR_FID, _NAME, _TARGET_FID, _MNT
/// (linux/fanotify.h; fs/notify/fanotify/fanotify_user.c, copy_event_to_user())
pub(crate) const ONLY_TOLD: u32 = 0x5e00;
/// CAP_SETUID (linux/capability.h)
const SETUID: u64 = 1 << 7;
/// An event has its time a moment before it can be read: nanoseconds, far more than a probe takes
const MOMENT: u64 = 2_000_000;
/// CLONE_NEWNS, _NEWPID, _NEWNET, _NEWIPC, _NEWUTS, _NEWCGROUP (linux/sched.h) with the names that /proc/PID/ns has: clone(2) makes them with the process. A new
/// user namespace is told by k_user
pub(crate) const NEW_SPACES: [(u64, &str); 6] = [(0x2_0000, "mnt"), (0x2000_0000, "pid"), (0x4000_0000, "net"), (0x800_0000, "ipc"), (0x400_0000, "uts"), (0x200_0000, "cgroup")];
/// CLONE_INTO_CGROUP: the process is made in another control group than that of its maker
pub(crate) const INTO_CGROUP: u64 = 0x2_0000_0000;
/// PF_KTHREAD (linux/sched.h): a thread of the kernel. One of them starts what core_pattern, release_agent and the like name (kernel/umh.c)
pub(crate) const KTHREAD: u64 = 0x20_0000;
pub(crate) const OVERLAY: u64 = 0x794c_7630;
pub(crate) const TMPFS: u64 = 0x0102_1994;
pub(crate) const BTRFS: u64 = 0x9123_683e;

/// The namespaces of a process, by the numbers that /proc/PID/ns shows.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Spaces {
    pub(crate) mnt: u32,
    pub(crate) pid: u32,
    pub(crate) net: u32,
    pub(crate) ipc: u32,
    pub(crate) uts: u32,
    pub(crate) cgroup: u32,
}

/// Of a process, by struct nsproxy. The PID namespace is the one that its children get: the first process of a container is in it itself.
const SPACES: [(&str, &str); 6] = [("mnt", "mnt_ns"), ("pid", "pid_ns_for_children"), ("net", "net_ns"), ("ipc", "ipc_ns"), ("uts", "uts_ns"), ("cgroup", "cgroup_ns")];

impl Spaces {
    fn of(n: impl Fn(usize) -> u64) -> Spaces {
        let n = |i| n(i) as u32;
        Spaces { mnt: n(0), pid: n(1), net: n(2), ipc: n(3), uts: n(4), cgroup: n(5) }
    }

    /// Those of process 1.
    pub(crate) fn of_host() -> Option<Spaces> {
        let ns = ["mnt", "pid", "net", "ipc", "uts", "cgroup"].map(|n| std::fs::metadata(format!("/proc/1/ns/{}", n)).map_or(0, |m| m.ino()));
        (ns[0] != 0).then(|| Spaces::of(|i| ns[i]))
    }

    /// The names of those that are the same in both, or that are not known.
    pub(crate) fn shared(&self, other: &Spaces) -> Vec<&'static str> {
        [("mnt", self.mnt, other.mnt), ("pid", self.pid, other.pid), ("net", self.net, other.net), ("ipc", self.ipc, other.ipc), ("uts", self.uts, other.uts), ("cgroup", self.cgroup, other.cgroup)]
            .iter().filter(|x| x.1 == x.2 && x.1 != 0).map(|x| x.0).collect()
    }
}

/// A field of /proc/PID/status that is a set of bits.
pub(crate) fn bits(pid: i32, name: &str) -> u64 {
    lines(format!("/proc/{}/status", pid)).find_map(|l| u64::from_str_radix(l.strip_prefix(name)?.trim(), 16).ok()).unwrap_or(0)
}

/// What a process is at the moment it starts a program.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Is {
    /// the number of its control group
    pub(crate) group: u64,
    pub(crate) spaces: Spaces,
    /// levels of user namespaces below the host's
    pub(crate) users: u32,
    /// the capabilities that it, or a program it starts, can have at most
    pub(crate) bound: u64,
    /// 0: no seccomp(2) filter
    pub(crate) seccomp: u32,
    pub(crate) terminal: bool,
    /// the first process of its PID namespace
    pub(crate) init: bool,
    /// the kind of the file system that its program is on
    pub(crate) magic: u64,
    /// of a file on an overlay: it is in the layer that the container writes to
    pub(crate) upper: bool,
    /// ... and it is the kernel that says so, or that it is not
    pub(crate) known: bool,
    /// the number of the file in there; 0: not known
    pub(crate) own: u64,
    /// when the program file was changed last, in nanoseconds of the time of the day; 0: not known
    pub(crate) changed: i64,
    /// the number of the mount that its program file lies on, when the list of the process does not have that one: then nobody has said which file system it is. 0: it is known, or not even this.
    /// Only Tetragon's side has it
    pub(crate) mount: u64,
    /// its root directory; (0, 0): not known
    pub(crate) root: Id,
    /// the mount namespace of the process that made it; 0: not known
    pub(crate) maker_mnt: u32,
    /// made by the first process of a PID namespace before that one has run any program. Only Tetragon's side has it, for a process that is gone
    pub(crate) early: bool,
    /// the kernel itself started it
    pub(crate) by_kernel: bool,
    /// the number of the thread that started it. When it was not the first one of its process it has that one's number from now on, and nothing tells its
    /// end; 0: not known
    pub(crate) was: i32,
    /// the beginning of the name that it was started by: of a script this is the script, while the program is its interpreter
    pub(crate) called: [u64; PATH],
    /// its program file had no name in any directory when it was started: it is none of an image. Only Tetragon tells it, which does not say where the file is
    pub(crate) unlinked: bool,
}

/// The beginning of a name, for `called`.
pub(crate) fn words(name: &[u8]) -> [u64; PATH] {
    let mut w = [0; PATH];
    name.chunks(8).zip(&mut w).for_each(|(b, w)| {
        let mut eight = [0; 8];
        eight[..b.len()].copy_from_slice(b);
        *w = u64::from_ne_bytes(eight);
    });
    w
}

impl Is {
    /// ... as text.
    pub(crate) fn name(&self) -> String {
        beginning(&self.called.iter().flat_map(|w| w.to_ne_bytes()).collect::<Vec<_>>())
    }
}

/// The text at the beginning of these bytes. One that has no end in them is longer.
fn beginning(b: &[u8]) -> String {
    let end = b.iter().position(|c| *c == 0);
    let text = String::from_utf8_lossy(&b[..end.unwrap_or(b.len())]).into_owned();
    if end.is_some() { text } else { text + "..." }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Did {
    Read,
    Write,
    Delete,
    Rename,
    /// two files change their names
    Exchange,
    Link,
    Symlink,
    Cut,
}

/// What happened.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum What {
    Ran(Box<(Began, Is)>),
    /// a program was started, says the kernel, and Tetragon has said nothing of it
    Untold,
    /// a control group was made, or removed; `one`: of the one tree for everything (version 2)
    Group { id: u64, path: String, made: bool, one: bool },
    /// a process was put into another one
    Moved { pid: i32, id: u64, path: String, one: bool },
    /// `flags`: of clone(2)
    Born { new: i32, maker: i32, flags: u64, group: u64, mnt: u32 },
    Gone { tid: i32 },
    /// a thread that is not the first one of its process is about to run a program: it has the number of the first one from now on
    Leads { pid: i32 },
    /// `root`: the root directory that it has with them; (0, 0): not known
    Spaces { from: Box<Spaces>, to: Box<Spaces>, root: Id },
    Root { pivot: bool },
    /// `error`: 0 when it was done, or what the kernel answered. None: this kernel does not tell. `block`: opened as a disk, not by another device
    Disk { rdev: u32, block: bool, write: bool, error: Option<i32> },
    /// mount(2): what, where, with which flags
    Mount { from: String, to: Names, flags: u64 },
    /// a new file system. `dev`: its number, when it was made and the kernel tells
    System { kind: String, from: String, error: Option<i32>, dev: Option<u32> },
    /// move_mount(2): something is put into its place, or moved. `mnt`: the mount namespace that it was in; one that is new is in none
    Attach { from: Names, to: Names, dev: u32, mnt: u32 },
    /// a file system is given other options. `from`: the name that the kernel has for it, as that of its disk
    Again { kind: String, from: String },
    /// mount_setattr(2): one that is there may be written to, or is shared in another way
    Attributes { path: String, error: Option<i32> },
    Handle { error: Option<i32> },
    /// a group of fanotify(7) was made that gets what others open, and not only its names
    Listens { error: Option<i32> },
    /// what is opened there from now on is to be handed over to the group of fanotify(7) that this file of the caller is; -1: not known
    Notify { group: i32, path: String, error: Option<i32> },
    /// typed into a terminal. `pts`: the number of the file system that it is in, unless it is a console or a line
    Typed { name: String, pts: Option<u32> },
    Trace { child: i32, mnt: u32 },
    /// a link in /proc/PID was followed: `name` is root, cwd, exe, fd or map_files; or its file `environ` was opened
    Way { of: i32, name: String, error: Option<i32> },
    Users,
    /// a USER record for the audit trail in the name of this project, or one of which that cannot be ruled out
    Record { text: String },
    /// the socket of an engine, or of a service. `by`: who listens there, `dev`: the number of the file system that it lies on; 0: not known. `root`: with the
    /// rights of root, or by one who can take them
    Socket { path: String, by: i32, dev: u32, root: bool },
    Memory,
    /// a socket to the kernel's own cryptography
    Crypto,
    /// `to`: its new names. `outside`: of an opened file, its mount is one of the host, or one that is not in the tree of the container any more
    /// `dir`: the number of the directory that a renamed one was in; 0: not known
    File { did: Did, file: Names, to: Names, id: Id, magic: u64, dir: u64, outside: bool },
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Event {
    /// nanoseconds of CLOCK_MONOTONIC
    pub(crate) at: u64,
    pub(crate) tid: i32,
    pub(crate) what: What,
}

/// What a message to the audit system says when it has, or can have, a record in the name of this project in it: wherever its name stands, for the text may
/// also be a value of the record. The kernel takes several messages at once (audit_receive(), kernel/audit.c), and libaudit never sends that.
/// `len`: of the first message, `all`: of everything that was sent.
fn record(kind: u64, len: u64, all: u64, text: &[u8]) -> Option<String> {
    let text = &text[..text.len().min(len.saturating_sub(HEADER) as usize)];
    // of a longer one only the beginning is known
    let long = all > LONGEST;
    let said = || String::from_utf8_lossy(text.split(|c| *c == 0).next().unwrap_or(b"")).into_owned() + if long { "..." } else { "" };
    if all > (len + 3) & !3 {
        return Some(format!("several messages at once, the first one: {}", said()));
    }
    let small = text.to_ascii_lowercase();
    (kind == USER && (long || OURS.iter().any(|o| memmem::find(&small, o).is_some()))).then(said)
}

/// The beginning of a text as an argument of a probe, and whether there is one: what the kernel cannot read keeps what an earlier event left at its place.
fn short(name: &str, at: &str) -> String {
    format!("{}_at={}:x64 {}=+0({}):x64[{}]", name, at, name, at, WORDS)
}

struct Reader {
    event: &'static str,
    f: Format,
    /// the mount namespace of the host
    host: u32,
}

impl Reader {
    fn read(&self, e: &[u8]) -> Option<What> {
        let n = |k: &str| self.f.num(e, k);
        let s = |k: &str| String::from_utf8_lossy(self.f.bytes(e, k)).into_owned();
        // a text as short() has it
        let t = |k: &str| if n(&format!("{}_at", k)) == 0 { String::new() } else { beginning(self.f.bytes(e, k)) };
        // a number of an open file, or an error below 0
        let error = || self.f.field("ret").map(|r| -(r.num(e) as i64).clamp(-4095, 0) as i32);
        // a field that an event does not have is empty, or 0
        let (old, new) = (|| Names { name: s("name"), up: s("up"), up2: s("up2") }, || Names { name: s("to"), up: s("tup"), up2: s("tup2") });
        // The memory of the caller is read when it has the answer: EFAULT means that there was no path, and `at` 0 that none was given. The entry of 32 bits takes the
        // lower half of a register only, and nothing was read where the whole one leads to.
        let path = || match error() {
            Some(e) if e != libc::EFAULT && n("at") != 0 && !(self.event.ends_with("32") && n("at") >> 32 != 0) => beginning(&(0..WORDS_OF_CALLER).flat_map(|i| n(&format!("w{}", i)).to_ne_bytes()).collect::<Vec<u8>>()),
            _ => String::new(),
        };
        let file = |did| What::File {
            did,
            file: if did == Did::Symlink { Names { name: t("name"), ..Names::default() } } else { old() },
            to: new(),
            id: (n("dev") as u32, n("ino")),
            magic: n("magic"),
            dir: n("dir"),
            outside: self.f.field("space").is_some_and(|x| x.num(e) == 0) || n("mnt") as u32 == self.host,
        };
        Some(match self.event {
            "cgroup/cgroup_mkdir" => What::Group { id: n("id"), path: s("path"), made: true, one: n("root") == 0 },
            "cgroup/cgroup_rmdir" => What::Group { id: n("id"), path: s("path"), made: false, one: n("root") == 0 },
            "cgroup/cgroup_attach_task" => What::Moved { pid: n("pid") as i32, id: n("dst_id"), path: s("dst_path"), one: n("dst_root") == 0 },
            "k_born" => What::Born { new: n("pid") as i32, maker: thread(e), flags: n("flags"), group: n("cg"), mnt: n("mnt") as u32 },
            "k_gone" => What::Gone { tid: n("pid") as i32 },
            "k_leads" => What::Leads { pid: n("pid") as i32 },
            "k_spaces" => What::Spaces { from: Box::new(Spaces::of(|i| n(&format!("o_{}", SPACES[i].0)))), to: Box::new(Spaces::of(|i| n(&format!("n_{}", SPACES[i].0)))), root: (n("rdev") as u32, n("rino")) },
            "k_root" => What::Root { pivot: false },
            "k_pivot" => What::Root { pivot: true },
            "k_disk" | "k_char" => What::Disk { rdev: n("rdev") as u32, block: self.event == "k_disk", write: n("mode") & 2 != 0, error: error() },
            "k_mount" => What::Mount { from: t("dev"), to: new(), flags: n("flags") },
            // it has no number before it is made
            "k_fs" => What::System { kind: s("fs"), from: t("src"), error: error(), dev: (error() == Some(0)).then(|| n("dev") as u32) },
            "k_attach" => What::Attach { from: old(), to: new(), dev: n("dev") as u32, mnt: n("mnt") as u32 },
            "k_again" => What::Again { kind: s("fs"), from: s("src") },
            _ if ATTRIBUTES.iter().any(|a| a.0 == self.event) => What::Attributes { path: path(), error: error() },
            "k_handle" => What::Handle { error: error() },
            _ if LISTENS.iter().any(|l| l.0 == self.event) => What::Listens { error: error() },
            "k_notify" if n("flags") as u32 & MARK_ALL == MARK_ALL => return None,
            "k_notify" => What::Notify { group: self.f.field("group").map_or(-1, |g| g.num(e) as i32), path: if self.f.field("at").is_some() { path() } else { old().path() }, error: error() },
            "k_typed" => What::Typed { name: s("name"), pts: PTYS.iter().position(|m| *m == n("major")).map(|i| n(["other", "pts"][i]) as u32) },
            "k_trace" => What::Trace { child: n("child") as i32, mnt: n("mnt") as u32 },
            "k_user" => What::Users,
            // its own files, as a shell opens /dev/stdin
            "k_way" | "k_environ" if n("of") as i32 == thread(e) => return None,
            "k_environ" => What::Way { of: n("of") as i32, name: "environ".into(), error: None },
            "k_way" => What::Way { of: n("of") as i32, name: Some(s("up")).filter(|u| u == "fd" || u == "map_files").unwrap_or_else(|| s("name")), error: error() },
            "k_audit" | "k_long" => What::Record { text: record(n("type"), n("len"), n("all"), self.f.bytes(e, "text"))? },
            // the same file is opened once more in the layer that it lies in
            "k_open" if n("real") == n("dev") => file(files::opened_for(n("mode"), &old(), n("magic"))),
            // one without a file has a name that begins with a zero, and what could not be read is what an earlier event left there
            "k_socket" | "k_peer" => What::Socket {
                path: Some(s("path")).filter(|p| !p.is_empty()).unwrap_or_else(|| format!("@{}", s("bare"))),
                by: if n("by_at") == 0 { 0 } else { n("by") as i32 },
                dev: if s("path").is_empty() { 0 } else { n("dev") as u32 },
                // in a user namespace of its own the capability is good for the users of that one only
                root: self.event == "k_peer" || ["uid", "euid", "suid"].iter().any(|u| n(u) == 0) || n("may") & SETUID != 0 && n("users") == 0,
            },
            "k_memory" => What::Memory,
            "k_crypto" => What::Crypto,
            "k_unlink" => file(Did::Delete),
            "k_rename" | "k_dirs" => file(Did::Rename),
            "k_swap" => file(Did::Exchange),
            "k_link" => file(Did::Link),
            "k_symlink" => file(Did::Symlink),
            "k_cut" => file(Did::Cut),
            _ => return None,
        })
    }
}

/// MNT_NS_INTERNAL (fs/mount.h), ERR_PTR(-EINVAL): the mount namespace of a mount that lies nowhere, as those that an overlay has of its layers
/// (clone_private_mount(), fs/namespace.c). Each file of a layer is opened a second time there, from Linux 6.8 on by its own name.
const INTERNAL: u64 = -22i64 as u64;

/// Where the mount namespace is behind the struct vfsmount that an open file points to, a part of struct mount, and where its number is in it.
fn spaces_of_mounts(btf: &Btf) -> Option<(u32, u32)> {
    let at = |s: &str, m: &str| btf.member(s, m);
    Some((at("mount", "mnt_ns")?.checked_sub(at("mount", "mnt")?)?, at("mnt_namespace", "ns")? + at("ns_common", "inum")?))
}

struct Side {
    t: Tracefs,
    ring: Ring,
    host: u32,
    readers: Vec<(u16, Reader)>,
    execs: Option<Execs>,
}

impl Side {
    fn open(which: usize, host: u32) -> std::io::Result<Side> {
        let t = Tracefs::open("dynamic_events", GROUPS[which].0, GROUPS[which].1)?;
        t.at_least(STARTS_KB);
        match t.clock("mono").and_then(|_| t.ring(if which == NOW { 0 } else { 50 })) {
            Ok(ring) => Ok(Side { t, ring, host, readers: Vec::new(), execs: None }),
            Err(e) => {
                t.close();
                Err(e)
            }
        }
    }

    /// A probe of this group that is defined already: read, with a filter, and on.
    fn on(&mut self, event: &'static str, filter: &str) -> std::io::Result<()> {
        let f = self.t.format(event)?;
        self.readers.push((f.id, Reader { event, f, host: self.host }));
        if !filter.is_empty() {
            self.t.filter(event, filter)?;
        }
        self.t.enable_one(event)
    }

    fn probe(&mut self, event: &'static str, form: &str, filter: &str) -> std::io::Result<()> {
        self.t.define(&format!("{}:{}/{} {}\n", if form.starts_with("task_") || form.starts_with("sched_") { 't' } else { 'p' }, self.t.group(), event, form))?;
        self.on(event, filter)
    }

    /// As probe(), in two steps, for what the host does all the time as well. The first one, `base`, is a function probe that reads what `only` compares; where that
    /// holds, an event probe on it reads the `rest`, as in opens(). With all names in each of the probes a rename cost 10 microseconds more, this way 2 (lab).
    fn two(&mut self, event: &'static str, (base, first): (&str, &str), rest: &str, only: &str, filter: &str) -> std::io::Result<()> {
        let g = self.t.group().to_string();
        if self.t.format(base).is_err() {
            self.t.define(&format!("f:{}/{} {}\n", g, base, first))?;
        }
        self.t.define(&format!("e:{}/{} {}.{} {} if {}\n", g, event, g, base, rest, only))?;
        self.on(event, filter)
    }

    /// The end of a function with what it was called with (Linux 6.9, 6.6.59, and the 6.8.0-58 of Ubuntu 24.04), so what came of it is known too. Of an answer of 64 bits the lower half does: a small
    /// number, or one below 0.
    fn end(&mut self, event: &'static str, form: &str, filter: &str) -> std::io::Result<()> {
        let (function, fields) = form.split_once(' ').unwrap_or((form, ""));
        self.t.define(&format!("f:{}/{} {}%return {} ret=$retval:s32\n", self.t.group(), event, function, fields))?;
        self.on(event, filter)
    }

    /// ... or else its beginning (`first`: with these fields).
    fn result(&mut self, event: &'static str, form: &str, first: &str, filter: &str) -> std::io::Result<()> {
        self.end(event, form, filter).or_else(|_| self.probe(event, first, filter))
    }

    /// The mount namespace of the host as the kernel points to it: that of the root directory of process 1, which is opened for this. Any other file on a
    /// mount of the host tells it as well.
    fn host_space(&mut self, btf: &Btf) -> Option<u64> {
        const EVENT: &str = "k_space";
        let (space, inum) = spaces_of_mounts(btf)?;
        let g = self.t.group().to_string();
        self.t.define(&format!("p:{}/{} security_file_open space=+{space}(file->f_path.mnt):x64 mnt=+{inum}(+{space}(file->f_path.mnt)):u32\n", g, EVENT)).ok()?;
        let f = self.t.format(EVENT).ok()?;
        self.t.filter(EVENT, &format!("mnt == {} && space != 0 && space != {:#x}", self.host, INTERNAL)).ok()?;
        self.t.enable_one(EVENT).ok()?;
        drop(std::fs::File::open("/proc/1/root"));
        // first this: with a probe that is taken away the kernel empties the buffer (dyn_event_release(), kernel/trace/trace_dynevent.c)
        self.ring.read();
        let own = self.ring.events().filter(|e| kind(e.1) == f.id).map(|e| f.num(e.1, "space")).next();
        let off = self.t.disable_one(EVENT).and_then(|_| self.t.define(&format!("-:{}/{}\n", g, EVENT)));
        off.ok().and(own)
    }

    /// Files opened: four numbers of each, and more of those that may matter. Every file that is opened on the host pays for the first part (six tenths of a
    /// microsecond; with all in one probe a whole one, lab), so an event probe on it reads the rest. That needs a function probe (Linux 6.5): an event probe
    /// cannot be put on another kind (kernel/trace/trace_eprobe.c, find_and_get_event()), and it has no names for the members of structures.
    /// A file on a mount of the host, or on one that was taken out of the tree, opened by a process that may have fewer capabilities, as those of a container do
    /// (`all`: those of the host's first process): it was reached by a descriptor that the runtime left open. Any file for writing, or one of the names.
    /// `own`: host_space(). Without it each file that is opened on the host goes the longer way, with the same outcome.
    fn opens(&mut self, btf: &Btf, all: u64, own: Option<u64>) -> std::io::Result<()> {
        self.opens_at(btf, all, own.unwrap_or(0)).unwrap_or(Err(std::io::ErrorKind::NotFound.into()))
    }

    /// None: this kernel has other members.
    fn opens_at(&mut self, btf: &Btf, all: u64, own: u64) -> Option<std::io::Result<()>> {
        let at = |s: &str, m: &str| btf.member(s, m);
        let (space, inum) = spaces_of_mounts(btf)?;
        let (path, name, up) = (at("file", "f_path")?, at("dentry", "d_name")? + at("qstr", "name")?, at("dentry", "d_parent")?);
        let (g, host) = (self.t.group().to_string(), self.host);
        let first = format!("space=+{}(file->f_path.mnt):x64 mode=file->f_mode:x32 bound=file->f_cred->cap_bset.val:x64", space);
        let names = |d: &str| format!("name=+0(+{name}({d})):string up=+0(+{name}(+{up}({d}))):string up2=+0(+{name}(+{up}(+{up}({d})))):string");
        // of a file that is only read the name counts, and it is cheaper to compare as a number before all else is read
        let letters = files::letters().iter().map(|n| format!("letters == {:#x}", n)).collect::<Vec<_>>().join(" || ");
        // `real`: the file system of the file behind it. Linux 6.6 opens a file of a layer with the name that it has on the overlay (backing_file_open(), fs/open.c)
        let entry = format!("+{}($file)", path + at("path", "dentry")?);
        let system = format!("+{}({})", at("dentry", "d_sb")?, entry);
        let rest = [
            format!("len=+{}({}):u32", at("dentry", "d_name")? + at("qstr", "len")?, entry),
            format!("dev=+{}({}):u32", at("super_block", "s_dev")?, system),
            format!("magic=+{}({}):x64", at("super_block", "s_magic")?, system),
            format!("ino=+{}(+{}({})):u64", at("inode", "i_ino")?, at("dentry", "d_inode")?, entry),
            format!("real=+{}(+{}(+{}($file))):u32", at("super_block", "s_dev")?, at("inode", "i_sb")?, at("file", "f_inode")?),
            names(&entry),
        ].join(" ");
        let two = self.t.define(&format!("f:{}/k_any security_file_open file=file:x64 {} letters=+0(file->f_path.dentry->d_name.name):x32\n", g, first)).and_then(|_| {
            let which = format!("space != {INTERNAL:#x} && (space != {own:#x} || bound != {all:#x}) && (mode & 2 || {letters})");
            self.t.define(&format!("e:{}/k_open {}.k_any space=$space:x64 mode=$mode:x32 bound=$bound:x64 mnt=+{}($space):u32 {} if {}\n", g, g, inum, rest, which))
        });
        let on = two.or_else(|_| {
            let d = "file->f_path.dentry";
            let rest = format!("len={d}->d_name.len:u32 dev={d}->d_sb->s_dev:u32 magic={d}->d_sb->s_magic:x64 ino={d}->d_inode->i_ino:u64 real=file->f_inode->i_sb->s_dev:u32");
            self.t.define(&format!("p:{}/k_open security_file_open {} mnt=+{}(+{}(file->f_path.mnt)):u32 {} {}\n", g, first, inum, space, rest, names(d)))
        });
        // on a mount that lies nowhere `mnt` could not be read: it has what an earlier event left there
        let which = format!("space != {INTERNAL:#x} && (((mnt != {host} || space == 0 || bound != {all:#x}) && ({})) || ((mnt == {host} || space == 0) && mode & 2 && bound != {all:#x}))", files::opened());
        Some(on.and_then(|_| self.on("k_open", &which)))
    }

    /// An event of the kernel's own.
    fn system(&mut self, event: &'static str) -> std::io::Result<()> {
        let f = self.t.format_system(event)?;
        self.t.enable_system(event)?;
        self.readers.push((f.id, Reader { event, f, host: self.host }));
        Ok(())
    }

    fn take(&mut self, out: &mut Vec<Event>) {
        self.ring.read();
        for (at, e) in self.ring.events() {
            let id = kind(e);
            let what = match self.readers.iter().find(|r| r.0 == id) {
                Some((_, r)) => r.read(e),
                None => self.execs.as_mut().and_then(|x| x.read(at, e).map(|b| What::Ran(Box::new((b, is(&x.more(e))))))),
            };
            out.extend(what.map(|what| Event { at, tid: thread(e), what }));
        }
    }

    fn close(&mut self) {
        // an open buffer holds its instance
        self.ring.close();
        self.t.close();
    }
}

/// An argument of a system call: they are in registers, which its function has the address of. That has another name where the kernel can be built without the call
/// (`__unused`, kernel/sys_ni.c), so it is the first argument here (lab).
fn register(btf: &Btf, name: &str) -> Option<String> {
    let at = if cfg!(target_arch = "x86_64") { btf.member("pt_regs", name)? } else { btf.member("user_pt_regs", "regs")? + 8 * name.parse::<u32>().ok()? };
    Some(format!("+{}($arg1)", at))
}

/// A path in the memory of the caller, of which `at` is the address: only when the call ends, the kernel has surely read it.
fn path_of_caller(at: &str) -> String {
    format!(" at={}:x64", at) + &(0..WORDS_OF_CALLER).map(|i| format!(" w{}=+u{}({}):x64", i, i * 8, at)).collect::<String>()
}

/// The probe on one of ATTRIBUTES: for its beginning, where the path is not known yet, for its end, and the condition of both.
fn attributes(btf: &Btf, (event, function, path, flags, what): &(&str, &str, &str, &str, &str)) -> Option<(String, String, String)> {
    let arg = |name: &str| register(btf, name);
    // open_tree_attr(2) without `struct mount_attr` only opens something, and with OPEN_TREE_CLONE (1) it changes a new one, which move_mount(2) puts somewhere
    let (more, which) = if event.starts_with("k_tree") { (format!(" flags={}:x32 what={}:x64", arg(flags)?, arg(what)?), "what != 0 && !(flags & 1)") } else { Default::default() };
    let first = format!("{}{}", function, more);
    Some((first.clone(), first + &path_of_caller(&arg(path)?), which.into()))
}

/// In the order of `wanted()`.
fn is(m: &[u64]) -> Is {
    let n = |i: usize| m.get(i).copied().unwrap_or(0);
    Is { group: n(0), spaces: Spaces::of(|i| n(i + 1)), users: n(7) as u32, bound: n(8), seccomp: n(9) as u32, terminal: n(10) != 0, init: n(11) & INIT != 0, magic: n(12), upper: n(12) == OVERLAY && n(13) != 0, known: true,
         // the highest bit of the nanoseconds is a mark of the kernel's own (I_CTIME_QUERIED, include/linux/fs.h, since 6.13)
         changed: (n(14) as i64).saturating_mul(1_000_000_000).saturating_add(if n(14) == 0 { 0 } else { n(15) as i64 & 0x7fff_ffff }), root: (n(16) as u32, n(17)), maker_mnt: n(18) as u32, by_kernel: n(19) & KTHREAD != 0, was: n(20) as i32,
         own: if n(12) == OVERLAY && n(13) != 0 { n(21) } else { 0 }, called: std::array::from_fn(|i| n(22 + i)), unlinked: false, mount: 0, early: false }
}

/// What the start of a program tells of its process besides. `own`: the size of struct inode, behind which overlayfs has the file of the layer that is written to
/// (struct ovl_inode: vfs_inode, __upperdentry; no pointer there: the file is still that of the image), and from there on where its number is (d_inode, i_ino).
fn wanted(t: &Tracefs, place: &Place, own: [Option<u32>; 3]) -> Vec<(&'static str, String)> {
    const NAMES: [&str; 6] = ["m_mnt", "m_pid", "m_net", "m_ipc", "m_uts", "m_cgroup"];
    let mut v = vec![("m_group", "p->cgroups->dfl_cgrp->kn->id:u64".to_string())];
    v.extend(NAMES.iter().zip(SPACES).map(|(n, s)| (*n, format!("p->nsproxy->{}->ns.inum:u32", s.1))));
    v.extend([("m_users", "p->cred->user_ns->level:u32"), ("m_bound", "p->cred->cap_bset.val:x64"), ("m_seccomp", "p->seccomp.mode:u32"), ("m_tty", "p->signal->tty:x64"), ("m_init", "p->signal->flags:x32"),
              ("m_magic", "bprm->file->f_inode->i_sb->s_magic:x64")].map(|x| (x.0, x.1.to_string())));
    let none = || "bprm->file->f_mode:x32@none".to_string();
    v.push(("m_upper", own[0].map_or_else(none, |n| format!("+{}(bprm->file->f_inode):x64", n))));
    // struct timespec64 i_ctime; __i_ctime since 6.6, i_ctime_sec and i_ctime_nsec since 6.11
    for (name, l) in [("m_changed", ["i_ctime_sec:s64", "__i_ctime.tv_sec:s64", "i_ctime.tv_sec:s64"]), ("m_part", ["i_ctime_nsec:u32", "__i_ctime.tv_nsec:u32", "i_ctime.tv_nsec:u32"])] {
        // the first of them that this kernel has
        v.push((name, l.iter().map(|f| format!("bprm->file->f_inode->{}", f)).find(|f| place.has(t, f)).unwrap_or_default()));
    }
    v.push(("m_rdev", "p->fs->root.mnt->mnt_sb->s_dev:u32".into()));
    v.push(("m_rino", "p->fs->root.dentry->d_inode->i_ino:u64".into()));
    // for the condition: a process that left the namespace of its maker is heard of
    v.push(("m_pmnt", "p->real_parent->nsproxy->mnt_ns->ns.inum:u32".into()));
    v.push(("m_pflags", "p->real_parent->flags:x32".into()));
    v.push(("m_was", "old_pid:s32".into()));
    v.push(("m_own", if let [Some(a), Some(b), Some(c)] = own { format!("+{}(+{}(+{}(bprm->file->f_inode))):u64", c, b, a) } else { none() }));
    v.push(("m_called", format!("+0(bprm->filename):x64[{}]", PATH)));
    // a place that nobody knows keeps its number: something that is 0
    v.iter_mut().filter(|x| x.1.is_empty() || x.1.ends_with("@none")).for_each(|x| x.1 = "\\0:x64".into());
    v
}

/// The root directory of the host as the kernel names it. In a service with mounts of its own the list of all mounts has another number for that of
/// process 1, so the same directory is asked for where this program sees it: only the list knows the number of a btrfs.
pub(crate) fn root_of_host() -> Id {
    let (first, own) = ("/proc/1/root", "/");
    if id_of(first) == id_of(own) { kernel_id(own) } else { kernel_id(first).or_else(|| kernel_id(own)) }.unwrap_or_default()
}

/// The devices of CHARS as a condition: /proc/devices has the number of each driver that is loaded.
fn chars(devices: &str) -> String {
    let mine = devices.lines().take_while(|l| !l.starts_with("Block")).filter_map(|l| l.trim().split_once(' ')).filter(|x| CHARS.contains(&x.1)).filter_map(|x| x.0.parse::<u32>().ok());
    let l: Vec<String> = mine.map(|n| format!("(rdev >= {} && rdev < {})", n << 20, (n + 1) << 20)).collect();
    // no device has the number 0
    if l.is_empty() { "rdev == 0".into() } else { l.join(" || ") }
}

pub(crate) struct Kernel {
    sides: [Side; 2],
    missing: Vec<&'static str>,
    host: Spaces,
    /// the condition of k_char
    chars: String,
    /// what was switched on in each instance
    on: [Switched; 2],
    /// up to when everything has been heard, and what happened after that already
    until: u64,
    held: Vec<Event>,
}

/// What happened up to then. The others stay.
fn up_to(all: &mut Vec<Event>, until: u64) -> Vec<Event> {
    let (now, later) = std::mem::take(all).into_iter().partition(|e| e.at <= until);
    *all = later;
    now
}

impl Kernel {
    pub(crate) fn open() -> std::io::Result<Kernel> {
        let host = Spaces::of_host().ok_or_else(|| std::io::Error::other("the namespaces of process 1 cannot be read"))?;
        let btf = Btf::load().ok_or_else(|| std::io::Error::other("the kernel does not describe itself (no BTF)"))?;
        let first = Side::open(NOW, host.mnt)?;
        let sides = match Side::open(LATER, host.mnt) {
            Ok(s) => [first, s],
            Err(e) => {
                let mut first = first;
                first.close();
                return Err(e);
            }
        };
        let mut k = Kernel { sides, missing: Vec::new(), host, chars: chars(&read_text("/proc/devices").unwrap_or_default()), on: Default::default(), until: 0, held: Vec::new() };
        let all = bits(1, "CapBnd:");
        // before the other probes are on: it reads the buffer
        let own = k.sides[LATER].host_space(&btf);
        let root = root_of_host();
        // of the host's own programs those that may lie in a container; the host's root directory can be an overlay too
        let only = format!("m_mnt != {} || m_pmnt != {} || m_pflags & {} || (m_magic == {} && dev != {})", host.mnt, host.mnt, KTHREAD, OVERLAY, root.0);
        let t = &k.sides[NOW].t;
        let start = Place::of(t);
        let more = More { fields: wanted(t, start, [btf.size("inode"), btf.member("dentry", "d_inode"), btf.member("inode", "i_ino")]), only };
        k.sides[NOW].execs = Execs::with(&k.sides[NOW].t, &more).ok();
        if k.sides[NOW].execs.is_none() {
            // without it no container is known to run
            k.close();
            return Err(std::io::Error::other("no probe on the start of programs: it needs Linux 6.6 with BTF"));
        }
        for event in GROUP_EVENTS {
            if k.sides[NOW].system(event).is_err() {
                k.missing.push(event);
            }
        }
        let spaces = |p: &str, of: &str| SPACES.iter().map(|s| format!(" {}_{}={}->{}->ns.inum:u32", p, s.0, of, s.1)).collect::<String>();
        let is_root = format!("ino == {} && dev == {}", root.1, root.0);
        let far = format!("mnt != {}", host.mnt);
        let named = |d: &str| format!("name={}->d_name.name:string up={}->d_parent->d_name.name:string up2={}->d_parent->d_parent->d_name.name:string dev={}->d_sb->s_dev:u32 ino={}->d_inode->i_ino:u64 magic={}->d_sb->s_magic:x64", d, d, d, d, d, d);
        // the directory that overlayfs keeps for itself is told by its number
        let dir = "dir=old_dentry->d_parent->d_inode->i_ino:u64";
        let new = |d: &str| format!("to={}->d_name.name:string tup={}->d_parent->d_name.name:string tup2={}->d_parent->d_parent->d_name.name:string", d, d, d);
        let renamed = format!("security_inode_rename {} {} {} flags=flags:x32", named("old_dentry"), new("new_dentry"), dir);
        // the same in two steps: how the names begin, as numbers, and by the address of the file all of the above
        let begin = |d: &str, n: &str, u: &str| format!("{}=+0({}->d_name.name):x32 {}=+0({}->d_parent->d_name.name):x32", n, d, u, d);
        let off = format!("security_inode_unlink old=dentry:x64 {}", begin("dentry", "n", "u"));
        let set = format!("security_inode_setattr old=dentry:x64 valid=attr->ia_valid:x32 {}", begin("dentry", "n", "u"));
        let moved = format!("security_inode_rename old=old_dentry:x64 new=new_dentry:x64 flags=flags:x32 {} {} to=new_dentry->d_name.name:string", begin("old_dentry", "n", "u"), begin("new_dentry", "tn", "tu"));
        let by_address = || {
            let at = |s: &str, m: &str| btf.member(s, m);
            let (name, up, inode, system) = (at("dentry", "d_name")? + at("qstr", "name")?, at("dentry", "d_parent")?, at("dentry", "d_inode")?, at("dentry", "d_sb")?);
            let (ino, dev, magic) = (at("inode", "i_ino")?, at("super_block", "s_dev")?, at("super_block", "s_magic")?);
            let names = |d: &str, f: [&str; 3]| format!("{}=+0(+{name}({d})):string {}=+0(+{name}(+{up}({d}))):string {}=+0(+{name}(+{up}(+{up}({d})))):string", f[0], f[1], f[2]);
            let old = format!("{} dev=+{dev}(+{system}($old)):u32 ino=+{ino}(+{inode}($old)):u64 magic=+{magic}(+{system}($old)):x64", names("$old", ["name", "up", "up2"]));
            let both = format!("{} {} dir=+{ino}(+{inode}(+{up}($old))):u64 flags=$flags:x32", old, names("$new", ["to", "tup", "tup2"]));
            Some((old, both))
        };
        let (old, both) = by_address().unwrap_or_default();
        let (gone, plain, places) = (files::deleted(), files::renamed(), files::replaced());
        // whichever of these functions the kernel has: the first for a file opened by its number (inlined in some builds)
        let handle = k.has(&["do_handle_open", "handle_to_path", "__x64_sys_open_by_handle_at", "__arm64_sys_open_by_handle_at"]);
        let at = |s: &str, m: &str| btf.member(s, m);
        // `there`: a socket with the name of the one that listens, `whose`: one that has its process. The first number of a struct pid is the one that the host has
        let listener = |there: &str, whose: &str| {
            let (addr, peer, numbers) = (at("unix_sock", "addr")?, at("sock", "sk_peer_pid")?, at("pid", "numbers")? + at("upid", "nr")?);
            let (file, system, dev) = (at("unix_sock", "path")? + at("path", "dentry")?, at("dentry", "d_sb")?, at("super_block", "s_dev")?);
            Some(format!("dev=+{dev}(+{system}(+{file}({there}))):u32 path=+{}(+{}({there})):string bare=+{}(+{}({there})):string by_at=+{}({whose}):x64 by=+{}(+{}({whose})):s32", ADDRESS, addr, ADDRESS + 1, addr, peer, numbers, peer))
        };
        // who connects is known at the end only; here it is who has made the socket
        let socket = || {
            let made = [("uid", "uid.val:u32"), ("euid", "euid.val:u32"), ("suid", "suid.val:u32"), ("may", "cap_permitted.val:x64"), ("users", "user_ns->level:u32")].map(|f| format!(" {}=sock->sk_socket->file->f_cred->{}", f.0, f.1));
            Some(format!("security_unix_stream_connect {}{}", listener("other", "other")?, made.concat()))
        };
        // when it is connected, the socket on the other side has what the service is told of the one that did it (SO_PEERCRED, unix(7))
        let peer = || {
            let other = format!("+{}(sock->sk)", at("unix_sock", "peer")?);
            Some(format!("unix_stream_connect {} euid=+{}(+{}({})):u32", listener(&other, "sock->sk")?, at("cred", "euid")?, at("sock", "sk_peer_cred")?, other))
        };
        // of an inode of /proc the process that it is about; `dentry` is 0 when the kernel first tries it without a lock
        let way = || {
            let (whole, pid, numbers) = (at("proc_inode", "vfs_inode")?, at("proc_inode", "pid")?, at("pid", "numbers")? + at("upid", "nr")?);
            Some(format!("proc_pid_get_link name=dentry->d_name.name:string up=dentry->d_parent->d_name.name:string of=+{}(-{}(inode)):s32 dev=inode->i_sb->s_dev:u32 there=dentry:x64", numbers, whole.checked_sub(pid)?))
        };
        // the environment of another process, by the same inode; `mnt`: of the /proc that it was asked for in
        let environ = || {
            let ((space, inum), (whole, pid, numbers)) = (spaces_of_mounts(&btf)?, (at("proc_inode", "vfs_inode")?, at("proc_inode", "pid")?, at("pid", "numbers")? + at("upid", "nr")?));
            Some(format!("environ_open of=+{}(-{}(inode)):s32 mnt=+{}(+{}(file->f_path.mnt)):u32", numbers, whole.checked_sub(pid)?, inum, space))
        };
        // of a terminal of devpts the number of that file system, which only the side that is a file there has (ptmx_open(), drivers/tty/pty.c)
        let typed = || {
            let (dev, system) = (at("super_block", "s_dev")?, at("dentry", "d_sb")?);
            Some(format!("tty_audit_tiocsti name=tty->name:string major=tty->driver->major:u32 pts=+{dev}(+{system}(tty->driver_data)):u32 other=+{dev}(+{system}(tty->link->driver_data)):u32"))
        };
        let sent = "proto=sk->sk_protocol:u16 type=+4(skb->data):u16 len=+0(skb->data):u32 all=skb->len:u32";
        let place = |p: &str| format!("{}->dentry", p);
        // the mount namespace that a mount is in
        let attach = spaces_of_mounts(&btf).map_or(String::new(), |(space, inum)| format!("mnt=+{}(+{}(from_path->mnt)):u32", inum, space));
        // of the host's own /proc: what looks for the program of a process there is a service of the host, as Laurel, and does that all the time
        let proc = std::fs::metadata("/proc").map_or(0, |m| kernel_dev(m.dev()));
        let marks = format!("flags & {} && (flags & {} || mask & {})", MARK, MARK_ALL, MARK_DIRS);
        let mut list: Vec<(usize, &'static str, String, String)> = vec![
            // a process that ends gives up its namespaces by the same function: there are no new ones then
            (NOW, "k_spaces", format!("switch_task_namespaces{}{} new=new:x64 rdev=p->fs->root.mnt->mnt_sb->s_dev:u32 rino=p->fs->root.dentry->d_inode->i_ino:u64", spaces("o", "p->nsproxy"), spaces("n", "new")),
             format!("new != 0 && o_mnt != 0 && o_mnt != {}", host.mnt)),
            (NOW, "k_root", "security_path_chroot dev=path->mnt->mnt_sb->s_dev:u32 ino=path->dentry->d_inode->i_ino:u64".into(), is_root.clone()),
            (NOW, "k_pivot", "security_sb_pivotroot dev=new_path->mnt->mnt_sb->s_dev:u32 ino=new_path->dentry->d_inode->i_ino:u64".into(), is_root),
            (NOW, "k_disk", "blkdev_open rdev=inode->i_rdev:u32 mode=filp->f_mode:x32".into(), String::new()),
            (NOW, "k_char", "chrdev_open rdev=inode->i_rdev:u32 mode=filp->f_mode:x32".into(), k.chars.clone()),
            // MS_REMOUNT, MS_BIND, MS_MOVE (linux/mount.h): a file system that is new is told by the next one
            (NOW, "k_mount", format!("security_sb_mount {} flags=flags:x64 {}", short("dev", "dev_name"), new(&place("path"))), "flags & 0x3020".into()),
            (NOW, "k_fs", format!("vfs_get_tree fs=fc->fs_type->name:string {} dev=fc->root->d_sb->s_dev:u32", short("src", "fc->source")), String::new()),
            (NOW, "k_attach", format!("security_move_mount {} {} {}", named(&place("from_path")), new(&place("to_path")), attach), String::new()),
            (NOW, "k_again", "security_sb_remount fs=sb->s_type->name:string src=sb->s_id:string".into(), String::new()),
            (NOW, "k_handle", handle.unwrap_or("do_handle_open").into(), String::new()),
            (NOW, "k_notify", format!("do_fanotify_mark group=fanotify_fd:s32 flags=flags:x32 mask=mask:x64{}", path_of_caller("pathname")), marks),
            // one that is ending has no namespaces any more, and nothing that could be taken
            (NOW, "k_trace", "security_ptrace_access_check child=child->tgid:s32 mode=mode:x32 mnt=child->nsproxy->mnt_ns->ns.inum:u32 there=child->nsproxy:x64".into(), format!("mode & {} && there != 0", ATTACH)),
            (NOW, "k_user", "security_create_user_ns level=cred->user_ns->level:s32".into(), String::new()),
            (LATER, "k_way", way().unwrap_or_default(), format!("there != 0 && (dev != {} || name != \"exe\")", proc)),
            (LATER, "k_environ", environ().unwrap_or_default(), far.clone()),
            (LATER, "k_typed", typed().unwrap_or_default(), String::new()),
            (LATER, "k_socket", socket().unwrap_or_default(), files::sockets()),
            (LATER, "k_memory", "open_port rdev=inode->i_rdev:u32".into(), String::new()),
            // AF_ALG (linux/socket.h); `kern`: the kernel makes one for itself
            (LATER, "k_crypto", "security_socket_create family=family:s32 kern=kern:s32".into(), format!("family == {} && kern == 0", libc::AF_ALG)),
            // NETLINK_AUDIT (linux/netlink.h)
            (LATER, "k_audit", format!("security_netlink_send {} text=+{}(skb->data):string", sent, HEADER), format!("proto == 9 && all <= {}", LONGEST)),
            (LATER, "k_long", format!("security_netlink_send {} text=+{}(skb->data):x64[{}]", sent, HEADER, WORDS), format!("proto == 9 && all > {}", LONGEST)),
            (LATER, "k_unlink", format!("security_inode_unlink {}", named("dentry")), gone.all.clone()),
            (LATER, "k_rename", renamed.clone(), format!("!(flags & {}) && ({})", EXCHANGE, plain.all)),
            (LATER, "k_dirs", renamed.clone(), format!("!(flags & {}) && ({})", EXCHANGE, places.all)),
            // of these there are few: the names are looked at later
            (LATER, "k_swap", renamed, format!("flags & {}", EXCHANGE)),
            (LATER, "k_link", format!("security_inode_link {} {}", named("old_dentry"), new("new_dentry")), files::linked()),
            (LATER, "k_symlink", format!("security_inode_symlink {} dev=dir->i_sb->s_dev:u32 {}", short("name", "old_name"), new("dentry")), files::pointed()),
            (LATER, "k_cut", format!("security_inode_setattr {} valid=attr->ia_valid:x32", named("dentry")), format!("valid & {} && ({})", SIZE, gone.all)),
            (LATER, "k_born", "task_newtask pid=task->pid:s32 flags=clone_flags:x64 cg=task->cgroups->dfl_cgrp->kn->id:u64 mnt=task->nsproxy->mnt_ns->ns.inum:u32".into(), far.clone()),
            (LATER, "k_gone", "sched_process_exit pid=p->pid:s32 mnt=p->nsproxy->mnt_ns->ns.inum:u32".into(), far.clone()),
            (LATER, "k_open", String::new(), String::new()),
        ];
        if !start.tells_former() {
            // de_thread(), fs/exec.c: a program that is started by another thread than the first one
            list.push((LATER, "k_leads", "exchange_tids pid=right->pid:s32 mnt=left->nsproxy->mnt_ns->ns.inum:u32".into(), far));
        }
        for (side, event, form, filter) in list {
            let s = &mut k.sides[side];
            let mut two = |base, rest: &str, only: &str| if rest.is_empty() { Err(std::io::ErrorKind::NotFound.into()) } else { s.two(event, base, rest, only, &filter) }.or_else(|_| s.probe(event, &form, &filter));
            let on = match event {
                "k_unlink" => two(("k_off", &off), &old, &gone.first),
                "k_cut" => two(("k_set", &set), &format!("{} valid=$valid:x32", old), &format!("valid & {} && ({})", SIZE, gone.first)),
                "k_rename" => two(("k_new", &moved), &both, &format!("!(flags & {}) && ({})", EXCHANGE, plain.first)),
                "k_dirs" => two(("k_new", &moved), &both, &format!("!(flags & {}) && ({})", EXCHANGE, places.first)),
                "k_swap" => two(("k_new", &moved), &both, &format!("flags & {}", EXCHANGE)),
                "k_open" => s.opens(&btf, all, own),
                "k_disk" | "k_char" | "k_fs" | "k_handle" | "k_way" => s.result(event, &form, &form, &filter),
                // a kernel in which this function is a part of another one: the question of the security modules, which does not know the group
                "k_notify" => s.result(event, &form, "do_fanotify_mark group=fanotify_fd:s32 flags=flags:x32 mask=mask:x64", &filter)
                    .or_else(|_| s.probe(event, &format!("security_path_notify type=obj_type:u32 {}", named(&place("path"))), "type == 1 || type == 2")),
                // a kernel without probes on tracepoints (starts.rs, Place): functions that are called at the same time. A process still has its namespaces there
                "k_born" => s.probe(event, &form, &filter).or_else(|_| s.probe(event, "uprobe_copy_process pid=t->pid:s32 flags=flags:x64 cg=t->cgroups->dfl_cgrp->kn->id:u64 mnt=t->nsproxy->mnt_ns->ns.inum:u32", &filter)),
                "k_gone" => s.probe(event, &form, &filter).or_else(|_| s.probe(event, "exit_signals pid=tsk->pid:s32 mnt=tsk->nsproxy->mnt_ns->ns.inum:u32", &filter)),
                _ => s.probe(event, &form, &filter),
            };
            if on.is_err() {
                k.missing.push(event);
            }
        }
        let calls = ATTRIBUTES.iter().map(|a| (a.0, a.1, attributes(&btf, a)))
            .chain(LISTENS.iter().map(|l| (l.0, l.1, register(&btf, l.2).map(|r| format!("{} flags={}:x32", l.1, r)).map(|f| (f.clone(), f, format!("!(flags & {})", ONLY_TOLD))))));
        for (event, function, form) in calls {
            // a kernel without this call, or without programs of 32 bits, misses nothing
            let on = if k.has(&[function]).is_none() { !matches!(event, "k_attr" | "k_listens") } else { form.is_some_and(|(first, form, filter)| k.sides[NOW].result(event, &form, &first, &filter).is_ok()) };
            if !on {
                k.missing.push(event);
            }
        }
        // See end(). Without it nothing else is missing: a root who has made the socket as another user, and is one again when this is looked at
        _ = peer().map(|form| k.sides[LATER].end("k_peer", &form, &format!("ret == 0 && euid == 0 && ({})", files::sockets())));
        k.on = [k.sides[NOW].t.switched(&GROUP_EVENTS), k.sides[LATER].t.switched(&[])];
        Ok(k)
    }

    /// The first of these functions that a probe can be put on.
    fn has(&self, names: &[&'static str]) -> Option<&'static str> {
        let t = &self.sides[NOW].t;
        names.iter().find(|n| t.define(&format!("p:{}/k_try {}\n", t.group(), n)).is_ok() && t.define(&format!("-:{}/k_try\n", t.group())).is_ok()).copied()
    }

    fn close(&mut self) {
        self.sides.iter_mut().for_each(|s| s.close());
    }
}

impl Sensor for Kernel {
    fn name(&self) -> &'static str {
        "kernel"
    }

    fn host(&self) -> Spaces {
        self.host
    }

    fn missing(&self) -> Vec<&'static str> {
        self.missing.clone()
    }

    fn wait(&mut self, ms: i32) -> bool {
        let [a, b] = &mut self.sides;
        ring::wait(&[], &mut [&mut a.ring, &mut b.ring], ms);
        b.ring.is_full()
    }

    fn heard(&mut self) -> Vec<Event> {
        self.until = starts::now().saturating_sub(MOMENT);
        let mut out = Vec::new();
        self.sides[NOW].take(&mut out);
        out
    }

    /// This buffer is read later, so it can have what a container did whose start is not heard yet: that stays for the next time.
    fn rest(&mut self, heard: &mut Vec<Event>) {
        self.sides[LATER].take(&mut self.held);
        let until = heard.iter().fold(self.until, |u, e| u.max(e.at));
        heard.extend(up_to(&mut self.held, until));
        heard.sort_by_key(|e| e.at);
    }

    fn restore(&mut self) -> Changed {
        let now = chars(&read_text("/proc/devices").unwrap_or_default());
        let t = &self.sides[NOW].t;
        if now != self.chars && !self.missing.contains(&"k_char") && t.filter("k_char", &now).is_ok() {
            self.chars = now;
            self.on[NOW].events.iter_mut().filter(|e| e.0.ends_with("/k_char")).for_each(|e| e.1 = t.of_event(&e.0, "filter"));
        }
        let [mut c, later] = [NOW, LATER].map(|i| self.sides[i].t.restore(&self.on[i]));
        c.again.extend(later.again);
        c.gone.extend(later.gone);
        c
    }

    /// Seen when the buffers are read.
    fn missed(&mut self) -> bool {
        self.sides.iter_mut().fold(false, |m, s| s.ring.missed() || m)
    }

    fn overruns(&self) -> u64 {
        self.sides.iter().map(|s| s.t.overruns()).sum()
    }

    fn close(&mut self) {
        Kernel::close(self);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the condition of `k_open` compares with: without it nothing is missing, only each file that the host opens for writing costs three microseconds more.
    #[test]
    fn the_space_that_the_host_has_its_mounts_in() {
        if !auditd_modular::tracefs::testable() {
            return;
        }
        let host = Spaces::of_host().unwrap();
        let t = Tracefs::open("dynamic_events", "amod_test_space", "amod-test-space").unwrap();
        let ring = t.clock("mono").and_then(|_| t.ring(50));
        let mut s = match ring {
            Ok(ring) => Side { t, ring, host: host.mnt, readers: Vec::new(), execs: None },
            Err(e) => {
                t.close();
                panic!("{}", e);
            }
        };
        let own = Btf::load().map(|b| s.host_space(&b));
        s.close();
        // an address in the kernel
        assert!(own.is_none_or(|o| o.is_some_and(|a| a >> 48 == 0xffff)), "{:x?}", own);
    }

    /// Where the end of a function cannot be told (no CONFIG_FPROBE), the condition names only what is known at its beginning.
    #[test]
    fn calls_that_change_a_mount() {
        let Some(btf) = Btf::load().filter(|_| auditd_modular::tracefs::testable()) else { return };
        let t = Tracefs::open("dynamic_events", "amod_test_calls", "amod-test-calls").unwrap();
        let ring = t.clock("mono").and_then(|_| t.ring(50));
        let mut s = match ring {
            Ok(ring) => Side { t, ring, host: 1, readers: Vec::new(), execs: None },
            Err(e) => {
                t.close();
                panic!("{}", e);
            }
        };
        let mut on = |a: &(&'static str, &'static str, &str, &str, &str)| {
            // a kernel without this call
            let there = s.t.define(&format!("p:{}/k_try {}\n", s.t.group(), a.1)).is_ok();
            let (first, _, which) = attributes(&btf, a).unwrap();
            (a.0, !there || s.probe(a.0, &first, &which).map_err(|e| eprintln!("{} {}: {}", a.0, first, e)).is_ok())
        };
        let all: Vec<_> = ATTRIBUTES.iter().map(&mut on).collect();
        s.close();
        assert!(all.iter().all(|a| a.1), "{:?}", all);
    }

    #[test]
    fn an_act_waits_for_the_start_before_it() {
        let e = |at| Event { at, tid: 1, what: What::Memory };
        let mut held = vec![e(5), e(9), e(7)];
        let times = |l: Vec<Event>| l.iter().map(|e| e.at).collect::<Vec<_>>();
        assert_eq!((times(up_to(&mut held, 7)), times(held.clone())), (vec![5, 7], vec![9]));
        assert_eq!((times(up_to(&mut held, 8)), times(up_to(&mut held, 9)), held.len()), (vec![], vec![9], 0));
    }

    #[test]
    fn records_in_the_name_of_this_project() {
        let of = |kind, t: &str, more: u64| record(kind, HEADER + t.len() as u64, (HEADER + t.len() as u64 + 3) / 4 * 4 + more, t.as_bytes());
        let ours = "auditd-modular-contwatch START container=\"a\"";
        assert_eq!(of(USER, ours, 0).as_deref(), Some(ours));
        // as a value, where a shell or auditctl(8) puts it, and in the digits of an encoded value
        assert!(of(USER, &format!("text='{}'", ours), 0).is_some() && of(USER, "text=6175646974642D6D6F64756C61722D78", 0).is_some());
        // sshd(8), sudo(8) and the like in a container
        assert_eq!((of(1100, "op=PAM:authentication acct=\"root\"", 0), of(1112, ours, 0), of(USER, "backup done", 0)), (None, None, None));
        // the first of several is anything
        assert_eq!(of(1, "", 20).as_deref(), Some("several messages at once, the first one: "));
        // of a long one only the beginning is known, so it is told whatever it says
        let x = |n: u64| "x".repeat((n - HEADER) as usize);
        assert!(of(USER, &x(LONGEST + 4), 0).unwrap().ends_with("x...") && of(USER, &x(LONGEST), 0).is_none() && of(1100, &x(LONGEST + 4), 0).is_none());
        // behind the message there is what was in the memory before
        assert_eq!(record(USER, HEADER + 4, HEADER + 4, b"done auditd-modular"), None);
    }
}
