//! The events of Tetragon as those of kernel.rs, for kernels whose probes cannot name their arguments (before Linux 6.6).
//!
//! Tetragon loads the policies of containers/tetragon/policies/ and writes one JSON object a line to its export file. This file follows the log:
//! it begins at the end, goes on in the new file when the log is turned over, and hears of a Tetragon that was started again. What
//! Tetragon does not tell comes from the kernel's own tracepoints, which every one of these kernels has: control groups, new threads and their end.
//!
//! What others do to the log is seen as in kube.rs: all of it is read once, whoever has written it (writer.rs). A file that has another name by now is read as long as anybody
//! has it open to write. Tetragon itself is known by the number that it writes down (PID_FILE): where it writes into a file that has not the name of the log, that is found. What
//! was cut out, passed over, or is no event counts as lost, and then all that runs is looked at again.
//!
//! | event of kernel.rs | from |
//! | :--- | :--- |
//! | Ran | `process_exec`, the rest of /proc/PID while the process is there; of the host's own programs those whose path is one of an engine, and those that the kernel starts (conf.d/export-allowlist) |
//! | Untold | tracepoint sched_process_exec, when no such line came: Tetragon has lost it, or does not tell this control group for a while (conf.d/cgroup-rate) |
//! | Group, Moved | tracepoints cgroup_mkdir, cgroup_rmdir, cgroup_attach_task |
//! | Born, Gone | tracepoints task_newtask, sched_process_exit |
//! | Spaces | policy `spaces`: three events, put together here |
//! | Root | policy `root`, compared here with the root directory of the host |
//! | Disk, Handle, Trace, Users | policies `disk`, `handle`, `trace`, `users` |
//! | Mount, Attach, Again, Attributes, System | policy `mount` |
//! | Socket, Memory, Crypto, Notify | policies `socket`, `memory`, `crypto`, `notify` |
//! | File | policies `open`, `change`, `exchange`, and `cut` (before Linux 6.0) or `cut-idmap` (since, and Linux 5.14 of RHEL 9) |
//!
//! A program that ends before its line is read (some milliseconds) has no /proc/PID. Then the values are used that lead to a check: its file counts as
//! one that was written in the container, a script is told by its own path, and what is allowed is what it had, not what it could get. A program writes what it
//! likes over its arguments, so of a file without a name, as memfd_create(2) makes it, its number says whether it is the one that runs now.
//!
//! Not seen: a record in the name of this project that a container writes to the audit trail (`Record`); a file that is opened on a mount of the host, by
//! a descriptor that was left open in the container (`outside`); what is typed into a terminal of the host (`Typed`); the environment of another process; a
//! mark of fanotify(7) on one directory, and whether a group gets open files; acts, other than the start of a program, that Tetragon lost in its ring buffer
//! (from Linux 5.11 on only its metrics count them) or in its queues; that a program was replaced at its path by a link to one of the image before its line was
//! read. The number of a file with a name is not told, so a file of the host is known by its path there, and what overlayfs itself does in its layers by the
//! names. The same act of the same process is told once in ten seconds, and Tetragon compares the first 32 characters of a path for that. A process that is put into a control group as it is made (clone3 with
//! CLONE_INTO_CGROUP) counts as one of its maker's until it runs a program. A file that was deleted has " (deleted)" behind its name in the kernel
//! (d_path.c): one that is still open and is opened again through /proc/PID/fd does not match. A START of a container whose first program is gone says
//! seccomp=on unless it may do everything: a filter that was taken away is not seen then. Of the log what kube.rs says; and a file that was full and turned over between
//! two looks is only counted, or not even that when somebody had given it another name within that second.
//!
//! Sources: https://github.com/cilium/tetragon/blob/v1.8.0/api/v1/tetragon/tetragon.proto and events.proto (the lines),
//! https://github.com/cilium/tetragon/blob/v1.8.0/pkg/process/process.go (the fields of a process; the number of a file that has no name),
//! https://github.com/cilium/tetragon/blob/v1.8.0/pkg/sensors/exec/exec_linux.go ("<enomem>"),
//! https://github.com/cilium/tetragon/blob/v1.8.0/bpf/process/data_event.h and bpf/lib/data_msg.h (so many arguments),
//! https://github.com/cilium/tetragon/blob/v1.8.0/pkg/cgrouprate/cgrouprate.go (a control group that is not told for a while),
//! https://github.com/cilium/tetragon/blob/v1.8.0/pkg/sensors/exec/procevents/proc.go (31 characters of a container's id),
//! https://github.com/cilium/tetragon/blob/v1.8.0/pkg/sensors/load.go (the directory of a policy that is loaded),
//! https://github.com/cilium/lumberjack (turning the log over), https://protobuf.dev/programming-guides/json/ (numbers of 64 bits are texts),
//! inotify(7), proc_pid_status(5), https://github.com/torvalds/linux/blob/v5.14/include/trace/events/cgroup.h, task.h, sched.h.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use serde_json::Value;
use auditd_modular::container::place;
use auditd_modular::process::{id_of, lines, mount_point, small, stat_field, text as quoted};
use auditd_modular::ring::{self, kind, thread, Format, Ring};
use auditd_modular::starts::{self, Began, Id, Then, STARTS_KB};
use auditd_modular::tracefs::{Changed, Switched, Tracefs};
use crate::files::{self, Names};
use crate::image::{mounts_with, patient, Mount, PATIENCE};
use crate::kernel::{root_of_host, words, Did, Event, Is, Spaces, What, KTHREAD, OVERLAY, TMPFS};
use crate::sensor::Sensor;
use crate::table::mnt_of;
use crate::writer::{behind_hole, open_file, opened, Far, Fled, Server};

pub(crate) const LOG: &str = "/var/log/tetragon/tetragon.log";

/// The names of our policies begin with it: events of others are not ours
const OURS: &str = "auditd-modular-";
/// Of a policy: what is missing without it. The two of truncate(2) are for different kernels: one of them is always refused.
const POLICIES: [&str; 15] = ["spaces", "root", "disk", "mount", "handle", "trace", "users", "open", "change", "exchange", "cut", "socket", "memory", "crypto", "notify"];
/// Its own number, as long as it runs (pkg/defaults/defaults.go, pkg/pidfile)
const PID_FILE: &str = "/run/tetragon/tetragon.pid";
/// The parent of what the kernel starts by itself: call_usermodehelper(), kernel/umh.c (CLONE_PARENT)
const KTHREADD: u64 = 2;
/// Where Tetragon keeps what it has loaded (pkg/bpf/bpffs.go): ours by our own setting (containers/tetragon/conf.d/bpf-dir), and any other one
const LOADED: [&str; 4] = ["/sys/fs/bpf/auditd-modular-tetragon", "/run/cilium/bpffs/auditd-modular-tetragon", "/sys/fs/bpf/tetragon", "/run/cilium/bpffs/tetragon"];
/// At one time read from the log
const PIECE: usize = 1 << 20;
/// No line is longer: it has at most 327360 bytes of arguments, for a program and for its parent, and protojson writes six letters for a control character.
/// (conf.d/field-filters leaves those of the parent out; a Tetragon of somebody else does not.)
const LONGEST: usize = 8 * PIECE;
/// What Tetragon writes when it does not know something: longer arguments, and then the directory that a program was started in as well
const UNKNOWN: &str = "<enomem>";
/// A line about a program comes in this time. One whose maker Tetragon does not know yet waits for 2 seconds (as below), and the end of the process, which
/// makes it forgotten here, for ENDED.
const LATE: u64 = 4_000_000_000;
/// What waits for events of the log that belong before it
const WAITING: usize = 32768;
const HOLD: u64 = 2_000_000_000;
/// The end of a process waits longer. A line can come after newer ones: before Linux 5.11 each CPU has a buffer of its own, and an event whose process
/// Tetragon does not know yet is tried again after 2 seconds (pkg/defaults/defaults.go, DefaultEventCacheRetryDelay).
const ENDED: u64 = 5_000_000_000;
/// Containers, and processes that were put into one, that are remembered
const MANY: usize = 4096;
/// Tetragon tells so many characters of a container's id
const ID: usize = 31;
/// Of a command line
const LINE: usize = 4096;
/// An id of our own, for a control group of version 1: inode numbers do not reach it
const OWN: u64 = 1 << 63;
/// linux/capability.h, in the order of their numbers
const CAPS: &str = "\
    CHOWN DAC_OVERRIDE DAC_READ_SEARCH FOWNER FSETID KILL SETGID SETUID SETPCAP LINUX_IMMUTABLE NET_BIND_SERVICE NET_BROADCAST NET_ADMIN NET_RAW \
    IPC_LOCK IPC_OWNER SYS_MODULE SYS_RAWIO SYS_CHROOT SYS_PTRACE SYS_PACCT SYS_ADMIN SYS_BOOT SYS_NICE SYS_RESOURCE SYS_TIME SYS_TTY_CONFIG MKNOD \
    LEASE AUDIT_WRITE AUDIT_CONTROL SETFCAP MAC_OVERRIDE MAC_ADMIN SYSLOG WAKE_ALARM BLOCK_SUSPEND AUDIT_READ PERFMON BPF CHECKPOINT_RESTORE";

/// A log that is turned over: its lines from where it was opened on.
struct Tail {
    path: PathBuf,
    file: Option<File>,
    at: u64,
    /// Tetragon itself, and whoever else has it open
    server: Server,
    /// files that have another name by now, and somebody still has them open to write: they are read too
    before: Vec<Tail>,
    fled: Fled,
    /// whole lines, and the beginning of one whose end was not there yet
    ready: Vec<u8>,
    rest: Vec<u8>,
    /// in the middle of a line that is too long
    skip: bool,
    /// the last bytes before `at`, as they were read
    last: Vec<u8>,
    lost: u64,
}

/// So many bytes tell a line from another one: each has the time and the number of a process
const LAST: usize = 256;
/// So many files that lost their name are read on
const BEFORE: usize = 8;
/// The begin of a line
const EVENT: &[u8] = b"{\"process_";
/// So often it is looked for in a line that begins with something else
const TRIES: usize = 8;

impl Tail {
    fn new(path: PathBuf, file: Option<File>) -> Tail {
        Tail { path, file, at: 0, server: Server::default(), before: Vec::new(), fled: Fled::default(), ready: Vec::new(), rest: Vec::new(), skip: false, last: Vec::new(), lost: 0 }
    }

    /// At the end of the log. One that is not there yet is read from its beginning when it comes.
    fn open(path: &Path) -> std::io::Result<Tail> {
        let file = match opened(path) {
            Ok(f) => Some(f),
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        let mut t = Tail::new(path.into(), file);
        t.to_end()?;
        Ok(t)
    }

    fn to_end(&mut self) -> std::io::Result<()> {
        let len = self.file.as_ref().map_or(Ok(0), |f| f.metadata().map(|m| m.len()))?;
        self.go(len)?;
        // in the middle of a line: that one is not ours
        self.skip = self.last.last().map_or(false, |c| *c != b'\n');
        Ok(())
    }

    /// Tetragon has this number, by its own word. When it has none of the files open that are read, it is looked for where it writes. `first`: only now that is begun, and what
    /// it has written there before is not ours.
    fn of(&mut self, tetragon: Option<i32>, first: bool) {
        let Some(pid) = tetragon.filter(|pid| !self.server.has(*pid) && !self.before.iter().any(|t| t.server.has(*pid))) else { return };
        self.fled.closed(vec![pid]);
        let n = self.before.len();
        if first && self.astray() {
            self.before[n..].iter_mut().for_each(|t| _ = t.to_end());
        }
    }

    /// Goes on at another place.
    fn go(&mut self, to: u64) -> std::io::Result<()> {
        let n = to.min(LAST as u64);
        (self.rest, self.skip, self.last) = (Vec::new(), false, vec![0; n as usize]);
        if let Some(f) = &mut self.file {
            // somebody has made the file shorter than that: nothing stands there
            if f.read_exact_at(&mut self.last, to - n).is_err() {
                self.last.clear();
            }
            self.at = f.seek(SeekFrom::Start(to))?;
        }
        Ok(())
    }

    fn id(&self) -> Option<(u64, u64)> {
        self.file.as_ref()?.metadata().map(|m| (m.dev(), m.ino())).ok()
    }

    /// Reads what is new, about PIECE at the most. Whether there may be more. `named`: the file still has the name of the log.
    fn fill(&mut self, named: bool) -> std::io::Result<bool> {
        let Some(f) = &self.file else { return Ok(false) };
        let m = f.metadata()?;
        // Emptied in its place: not by Tetragon, but logrotate(8) can do it (copytruncate), or somebody who does not want to be seen. The length alone does not say it: Tetragon
        // does not append to a file that it has made itself (github.com/cilium/lumberjack, openNew: no O_APPEND). It goes on where it was, with zero bytes in front of that
        let n = self.last.len();
        let mut now = vec![0; n];
        let other = f.read_exact_at(&mut now, self.at - n as u64).is_err() || now != self.last;
        let l = self.server.look(f, (m.dev(), m.ino()), named, Far { pos: self.at, line: self.line(), other });
        if let Some(to) = self.server.next().filter(|to| l.again || other || *to != self.line()) {
            self.go(to)?;
        }
        let (mut left, mut hole) = (PIECE as u64, false);
        for p in l.parts {
            if p.from != self.line() {
                self.go(p.from)?;
            }
            let (start, some) = (self.at, self.rest.len());
            let Some(f) = &mut self.file else { break };
            // the line that is not finished can have been read further than somebody is by now
            let n = f.take(left.min(p.to.saturating_sub(self.at))).read_to_end(&mut self.rest)?;
            self.at += n as u64;
            left -= n as u64;
            // A hole: somebody has cut something out. In a line there is never such a byte, so one that has begun is none any more
            let zeros = self.rest[some..].iter().take_while(|c| **c == 0).count();
            hole |= zeros > 0 && self.server.hole(start);
            if n > 0 && zeros == n {
                let to = behind_hole(f, self.at).min(p.to);
                self.server.read(p.from, to);
                self.server.goes_on(to);
                self.go(to)?;
                left = 0;
                break;
            }
            self.last.extend_from_slice(&self.rest[some.max(self.rest.len().saturating_sub(LAST))..]);
            self.last.drain(..self.last.len().saturating_sub(LAST));
            self.rest.drain(..if zeros > 0 { some + zeros } else { 0 });
            // what stands behind it was read already: this line has no end
            if p.ends && self.at == p.to && !self.rest.is_empty() && !self.rest.ends_with(b"\n") {
                self.rest.push(b'\n');
            }
            self.lines();
            self.server.read(p.from, self.line());
            if left == 0 {
                break;
            }
        }
        self.lost += (l.cut || hole) as u64;
        Ok(left == 0)
    }

    /// Where the line begins that is not finished.
    fn line(&self) -> u64 {
        self.at - self.rest.len() as u64
    }

    /// The log has another file now: this one gets no more lines. Goes on with the new one.
    fn turned(&mut self) -> bool {
        let Some(new) = open_file(&self.path) else { return false };
        let mut next = Tail::new(self.path.clone(), Some(new));
        let old = self.id();
        if old.is_some() && old == next.id() {
            return false;
        }
        // Tetragon closes a file before it gives it another name: somebody else has done that, or writes there himself
        let writes = |t: &Tail| t.id().map_or(false, |id| t.server.writes(id));
        let was = writes(self);
        // what was written between the last read and the end of the old one
        let most = self.ready.len() + LONGEST;
        while self.fill(false).unwrap_or(false) {
            if self.ready.len() > most {
                self.lost += 1;
                break;
            }
        }
        self.fled.closed(self.server.gone());
        next.fled = std::mem::take(&mut self.fled);
        // while Tetragon is in one of those before it, the files after that one are not its own
        if let Some(old) = old.filter(|_| !was && !self.before.iter().any(writes)) {
            self.lost += self.between(old);
        }
        // whoever has it open was looked for just now
        if old.map_or(false, |id| self.server.open(id)) {
            (next.before, next.lost) = (std::mem::take(&mut self.before), std::mem::take(&mut self.lost) + was as u64);
            let last = std::mem::replace(self, next);
            self.before.push(last);
            return true;
        }
        // a line without an end gets none any more
        if !self.skip && !self.rest.is_empty() {
            self.ready.extend(self.rest.drain(..).chain([b'\n']));
        }
        *self = Tail { before: std::mem::take(&mut self.before), ready: std::mem::take(&mut self.ready), lost: self.lost, ..next };
        true
    }

    /// Whether a new file of Tetragon has another name than that of the log: see Fled.
    fn astray(&mut self) -> bool {
        self.fled.closed(self.server.gone());
        let all = self.fled.find(|pid| self.server.has(pid) || self.before.iter().any(|t| t.server.has(pid)), EVENT);
        // the tests are one process
        let ours = |name: &Path| !cfg!(test) || name.parent() == self.path.parent();
        let known = |f: &File| { let id = f.metadata().map(|m| (m.dev(), m.ino())).ok(); id == self.id() || id == id_of(&self.path) || self.before.iter().any(|t| t.id() == id) };
        let new: Vec<Tail> = all.into_iter().filter(|x| ours(&x.0) && !known(&x.1)).map(|x| Tail::new(self.path.clone(), Some(x.1))).collect();
        self.lost += new.len() as u64;
        let some = !new.is_empty();
        self.before.extend(new);
        some
    }

    /// Files that were full before anybody read them: older than the log, newer than ours. Their names have the time (tetragon-2026-01-31T10-11-12.345.log).
    fn between(&self, old: (u64, u64)) -> u64 {
        let (Some(dir), Some(stem)) = (self.path.parent(), self.path.file_stem()) else { return 0 };
        let begins = [stem.as_bytes(), b"-"].concat();
        let mut all: Vec<_> = std::fs::read_dir(dir).into_iter().flatten().flatten().filter(|e| e.file_name().as_bytes().starts_with(&begins))
            .filter_map(|e| Some((e.file_name(), e.metadata().map(|m| (m.dev(), m.ino())).ok()?))).collect();
        all.sort();
        // ours is not there: it was the oldest, and has been deleted
        all.iter().position(|e| e.1 == old).map_or(1, |i| (all.len() - i - 1) as u64)
    }

    /// Whole lines that are new, and whether there may be more of them.
    fn read(&mut self) -> (Vec<u8>, bool) {
        let (mut new, mut more) = (Vec::new(), false);
        for mut t in std::mem::take(&mut self.before) {
            // one that was just found was not looked at yet
            let open = t.server.next().is_none() || t.id().map_or(false, |id| t.server.open(id));
            let rest = t.fill(false).unwrap_or(false);
            new.append(&mut t.ready);
            self.lost += std::mem::take(&mut t.lost);
            self.fled.closed(t.server.gone());
            more |= rest;
            if open || rest {
                self.before.push(t);
            }
        }
        if self.before.len() > BEFORE {
            // one that nobody writes to, when there is one
            let i = self.before.iter().position(|t| t.id().map_or(true, |id| !t.server.writes(id))).unwrap_or(0);
            self.before.remove(i);
            self.lost += 1;
        }
        let named = self.file.is_some() && id_of(&self.path) == self.id();
        more |= self.fill(named).unwrap_or(false) || self.turned() || self.astray();
        new.append(&mut self.ready);
        (new, more)
    }

    /// The whole lines of what was read are ready.
    fn lines(&mut self) {
        if let Some(end) = memchr::memrchr(b'\n', &self.rest) {
            let rest = self.rest.split_off(end + 1);
            let new = std::mem::replace(&mut self.rest, rest);
            let first = if std::mem::take(&mut self.skip) { memchr::memchr(b'\n', &new).map_or(0, |i| i + 1) } else { 0 };
            self.ready.extend_from_slice(&new[first..]);
        } else if self.rest.len() > LONGEST {
            self.lost += !self.skip as u64;
            (self.rest, self.skip) = (Vec::new(), true);
        }
    }
}

/// A number, which JSON has as a text when it can have 64 bits.
fn num(v: &Value) -> u64 {
    let of = |n: &serde_json::Number| n.as_u64().or(n.as_i64().map(|n| n as u64));
    match v {
        Value::Number(n) => of(n).unwrap_or(0),
        Value::String(s) => s.parse().or_else(|_| s.parse::<i64>().map(|n| n as u64)).unwrap_or(0),
        _ => 0,
    }
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

/// What is in `{"uint_arg":1,"label":"mode"}`.
fn inner(arg: &Value) -> &Value {
    arg.as_object().and_then(|o| o.iter().find(|(k, _)| k.ends_with("_arg") && *k != "error_arg")).map_or(&Value::Null, |x| x.1)
}

/// The arguments of a probe by the labels that the policy gives them.
struct Args<'a>(&'a Value);

impl Args<'_> {
    fn has(&self, label: &str) -> Option<&Value> {
        self.0["args"].as_array()?.iter().find(|a| a["label"] == label).map(inner).filter(|v| !v.is_null())
    }
    fn n(&self, label: &str) -> u64 {
        self.has(label).map_or(0, num)
    }
    fn s(&self, label: &str) -> String {
        self.has(label).map_or("", |v| if v.is_object() { text(&v["path"]) } else { text(v) }).to_string()
    }
    /// Of a path; empty when it is not there.
    fn names(&self, label: &str) -> Names {
        self.has(label).map_or(Names::default(), |_| names(&self.s(label)))
    }
    /// The answer of the kernel: a number of an open file, or an error below 0.
    fn error(&self) -> Option<i32> {
        let r = inner(&self.0["return"]);
        (!r.is_null()).then(|| -(num(r) as i64).clamp(-4095, 0) as i32)
    }
}

/// The last three parts of a path as the kernel names them: the directory of "/a" is "/", and so is that of "/".
fn names(path: &str) -> Names {
    let mut p = path.trim_matches('/').rsplit('/').filter(|s| !s.is_empty());
    let mut next = || p.next().unwrap_or("/").to_string();
    Names { name: next(), up: next(), up2: next() }
}

fn file(did: Did, a: &Args) -> What {
    // of a symbolic link the text that it has
    let file = if did == Did::Symlink { Names { name: a.s("old"), ..Names::default() } } else { a.names("path") };
    What::File { did, file, to: a.names("to"), id: (a.n("dev") as u32, 0), magic: a.n("magic"), dir: 0, outside: false }
}

/// What a probe tells, but not Spaces. `host`: its root directory.
fn act(k: &Value, host: Id) -> Option<What> {
    let a = Args(k);
    let f = text(&k["function_name"]);
    Some(match text(&k["policy_name"]).strip_prefix(OURS)? {
        "root" if (a.n("dev") as u32, a.n("ino")) == host => What::Root { pivot: f.contains("pivot") },
        "disk" => What::Disk { rdev: a.n("rdev") as u32, block: true, write: a.n("mode") & 2 != 0, error: a.error() },
        "mount" if f.contains("sb_mount") => What::Mount { from: a.s("dev"), to: a.names("to"), flags: a.n("flags") },
        // in which mount namespace the other one is, if in any, it does not tell
        "mount" if f.contains("move_mount") => What::Attach { from: Names { name: a.s("from"), up: a.s("from_up"), up2: "/".into() }, to: a.names("to"), dev: a.n("dev") as u32, mnt: 0 },
        "mount" if f.contains("remount") => What::Again { kind: a.s("fs"), from: a.s("src") },
        "mount" if f.contains("setattr") => What::Attributes { path: a.s("path"), error: a.error() },
        "mount" => What::System { kind: a.s("fs"), from: a.s("src"), error: a.error(), dev: None },
        "handle" => What::Handle { error: a.error() },
        "trace" => What::Trace { child: a.n("child") as i32, mnt: a.n("mnt") as u32 },
        "users" => What::Users,
        "open" => file(files::opened_for(a.n("mode"), &names(&a.s("path")), a.n("magic")), &a),
        "change" if f.ends_with("unlink") => file(Did::Delete, &a),
        "change" if f.ends_with("rename") => file(Did::Rename, &a),
        "change" if f.ends_with("symlink") => file(Did::Symlink, &a),
        "change" if f.ends_with("link") => file(Did::Link, &a),
        "exchange" => file(Did::Exchange, &a),
        "cut" | "cut-idmap" => file(Did::Cut, &a),
        "socket" => What::Socket { path: a.s("path"), by: 0, dev: a.n("dev") as u32, root: num(&k["process"]["uid"]) == 0 },
        "memory" => What::Memory,
        "crypto" => What::Crypto,
        "notify" => What::Notify { group: -1, path: a.s("path"), error: None },
        _ => return None,
    })
}

/// "2026-01-30T18:15:20.001042828Z" in nanoseconds since 1970.
fn nanos(t: &str) -> Option<u64> {
    let (day, time) = t.strip_suffix('Z')?.split_once('T')?;
    let three = |s: &str, by: char| {
        let mut n = s.split(by).map(|x| x.parse::<u64>().ok());
        Some([n.next()??, n.next()??, n.next()??])
    };
    let (time, part) = time.split_once('.').unwrap_or((time, "0"));
    let ([y, m, d], [h, min, s]) = (three(day, '-')?, three(time, ':')?);
    if !(1970..2500).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) || h > 23 || min > 59 || s > 60 || part.len() > 9 {
        return None;
    }
    // days since 1970: years that begin in March have the odd day at their end
    let (y, m) = if m > 2 { (y, m - 3) } else { (y - 1, m + 9) };
    let days = (y * 365 + y / 4 - y / 100 + y / 400 + (m * 153 + 2) / 5 + d).checked_sub(719_469)?;
    Some((((days * 24 + h) * 60 + min) * 60 + s) * 1_000_000_000 + format!("{:0<9}", part).parse::<u64>().ok()?)
}

fn wall() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64)
}

/// The arguments as Tetragon writes them: one with a space, and one that is empty, in quotes. `line`: each with a NUL behind it.
fn shown(line: &[u8]) -> String {
    let line = line.strip_suffix(b"\0").unwrap_or(line);
    line.split(|b| *b == 0).skip(1).map(|a| String::from_utf8_lossy(a)).map(|a| if a.is_empty() || a.contains(' ') { format!("\"{}\"", a) } else { a.into_owned() }).collect::<Vec<_>>().join(" ")
}

/// The namespaces of a process. The PID namespace is the one that its children get, as in kernel.rs.
fn spaces(p: &Value) -> Spaces {
    let n = |k: &str| num(&p["ns"][k]["inum"]) as u32;
    let pid = Some(n("pid_for_children")).filter(|n| *n != 0).unwrap_or(n("pid"));
    Spaces { mnt: n("mnt"), pid, net: n("net"), ipc: n("ipc"), uts: n("uts"), cgroup: n("cgroup") }
}

/// The capabilities that Tetragon names, as the number of the kernel. One of its names has no "CAP_": DAC_OVERRIDE (capabilities.proto).
fn permitted(p: &Value) -> u64 {
    let has = |c: &str| p["cap"]["permitted"].as_array().map_or(false, |l| l.iter().map(text).any(|v| v.strip_prefix("CAP_").unwrap_or(v) == c));
    CAPS.split_ascii_whitespace().enumerate().filter(|(_, c)| has(c)).fold(0, |b, (i, _)| b | 1 << i)
}

/// A line "Name:\tvalue" of /proc/PID/status.
fn status<'a>(s: &'a str, name: &str) -> &'a str {
    s.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix(':')).map_or("", str::trim)
}

/// The number of a program file that has no name in any directory: only of such a one the line has it (initProcessInternalExec()).
fn unlinked(p: &Value) -> Option<u64> {
    let i = &p["binary_properties"]["file"]["inode"];
    Some(num(&i["number"])).filter(|n| *n != 0 && num(&i["links"]) == 0)
}

/// Was it started by one of its open files, as fexecve(3) does it? "/dev/fd/3", "/proc/self/fd/3", "/proc/7/task/7/fd/3".
fn by_descriptor(path: &str) -> bool {
    path.starts_with("/dev/fd/") || path.starts_with("/proc/") && path.contains("/fd/")
}

type Quiet = (Option<u64>, Id, i64);

/// The file behind a link of /proc: the number of the mount that it lies on, its id, and the time of its last change (ns). A file system in a container can be a program of an attacker that
/// does not answer (FUSE), and this thread must not wait for it: so no path is walked, no statfs(2) asked, and statx(2) takes what the kernel has already (AT_STATX_DONT_SYNC).
/// Without a number: a FUSE that somebody has mounted for himself says nothing to others, and that is like one that does not answer.
fn quiet(link: &str) -> Option<Quiet> {
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH).open(link).ok()?;
    let mut x: libc::statx = unsafe { std::mem::zeroed() };
    if unsafe { libc::statx(f.as_raw_fd(), c"".as_ptr(), libc::AT_EMPTY_PATH | libc::AT_STATX_DONT_SYNC, libc::STATX_BASIC_STATS, &mut x) } != 0 {
        return Some((None, (0, 0), i64::MAX));
    }
    let info = small(&format!("/proc/self/fdinfo/{}", f.as_raw_fd()))?;
    let id = status(std::str::from_utf8(&info).ok()?, "mnt_id").parse().ok()?;
    Some((Some(id), (x.stx_dev_major << 20 | x.stx_dev_minor, x.stx_ino), x.stx_ctime.tv_sec.saturating_mul(1_000_000_000).saturating_add(x.stx_ctime.tv_nsec as i64)))
}

/// ... and the kind of its file system (0: neither overlay nor tmpfs; None: it is not known), by these mounts. stat(2) has another number for a file of btrfs, or of an overlay.
fn on_mounts((id, file, changed): Quiet, mounts: &[Mount]) -> (Id, Option<u64>, i64) {
    let mount = mounts.iter().find(|m| Some(m.id) == id);
    let magic = mount.map(Mount::magic);
    ((mount.map_or(file.0, |m| m.dev), file.1), if id.is_none() { Some(0) } else { magic }, changed)
}

/// The arguments, out of the one text that Tetragon makes of them: `"` stands around one that has a space or nothing in it, and a `"` of its own is not marked
/// in any way (pkg/sensors/exec/exec_linux.go, resolveArgs()). So one with a space ends at the first `"` before a space, and `sh -c 'echo "a b" c'` is one more.
fn arguments(line: &str) -> Vec<String> {
    let (parts, mut out, mut i, mut ends) = (line.split(' ').collect::<Vec<_>>(), Vec::new(), 0, true);
    while let Some(p) = parts.get(i) {
        let begins = p.starts_with('"') && (p.len() == 1 || !p.ends_with('"'));
        let end = if begins && ends { parts[i + 1..].iter().position(|q| q.ends_with('"')) } else { None };
        // when there is no end for this one, there is none for those after it
        ends &= !begins || end.is_some();
        match end {
            Some(n) => {
                let all = parts[i..=i + 1 + n].join(" ");
                out.push(all[1..all.len() - 1].to_string());
                i += n + 1;
            }
            None if *p == "\"\"" => out.push(String::new()),
            None if p.is_empty() => {}
            None => out.push(p.to_string()),
        }
        i += 1;
    }
    out
}

/// The start of a program, as far as Tetragon tells it: all that is known of a process that is gone.
fn told(at: u64, exec: &Value) -> (Began, Is) {
    let (p, parent) = (&exec["process"], &exec["parent"]);
    let pid = num(&p["pid"]) as i32;
    let path = text(&p["binary"]).as_bytes().to_vec();
    let name = path.rsplit(|b| *b == b'/').next().unwrap_or(b"").to_vec();
    let mut args = path.clone();
    let line = text(&p["arguments"]);
    for a in arguments(if line == UNKNOWN { "" } else { line }) {
        args.push(0);
        args.extend(a.as_bytes());
    }
    let cut = args.len() >= LINE || line == UNKNOWN || text(&p["flags"]).contains("truncArgs");
    args.truncate(LINE - 1);
    args.push(0);
    // the same process: this program was started without fork(2), and what ran before is given as the parent
    let ppid = Some(num(&parent["pid"]) as i32).filter(|n| *n != pid).unwrap_or(0);
    let auid = if p["auid"].is_null() { u32::MAX } else { num(&p["auid"]) as u32 };
    // as the process sees it; empty when Tetragon could not read it (resolveCwd())
    let dir = Some(text(&p["cwd"])).filter(|d| d.starts_with('/')).unwrap_or("").as_bytes().to_vec();
    let then = Then { ppid, uid: num(&p["uid"]) as u32, auid, ses: u32::MAX, comm: name.iter().take(15).copied().collect(), file: (0, 0), root: (0, 0), cwd: (0, 0), from: 0, args, cut, name, dir };
    let bound = permitted(p);
    // Of the maker the line has the namespaces of its last program. One that belongs to the first process of a PID namespace, and was still in that of the host then, is this first
    // process, and has run no program in there: criu(8) makes a container like that, and starts tar(1) from it for each tmpfs. So this one is not the first
    let early = parent["in_init_tree"] == true && parent["ns"]["pid"]["is_host"] == true && num(&parent["pid"]) != num(&p["pid"]);
    let init = !early && p["in_init_tree"] == true && num(&p["ns"]["pid"]["inum"]) != num(&parent["ns"]["pid"]["inum"]);
    // whether a filter is there is not told: a container that has not all rights has one, unless somebody took it away
    let seccomp = if bound & 1 << 21 != 0 { 0 } else { 2 };
    let unlinked = unlinked(p).is_some();
    // started by its descriptor and without a name: a file that was only in memory, or, seldom, one that was deleted before
    let (magic, upper, changed) = if unlinked && by_descriptor(text(&p["binary"])) { (TMPFS, false, i64::MAX) } else { (OVERLAY, true, 0) };
    let called = if path.starts_with(UNKNOWN.as_bytes()) { Default::default() } else { words(&path) };
    let is = Is { spaces: spaces(p), users: (p["ns"]["user"]["is_host"] != true) as u32, bound, seccomp, init, early, magic, upper, changed, maker_mnt: spaces(parent).mnt, by_kernel: num(&parent["pid"]) == KTHREADD, called, unlinked, ..Is::default() };
    (Began { at, pid, path, then: Some(then) }, is)
}

/// Puts in what /proc says, when this process is still there and still runs this program. Its control groups, when it is there.
fn seen(b: &mut Began, is: &mut Is, p: &Value) -> Option<Vec<u8>> {
    let proc = |f: &str| format!("/proc/{}/{}", b.pid, f);
    let ns = |n: &str| std::fs::metadata(proc(n)).map_or(0, |m| m.ino() as u32);
    // another process may have this number now
    if is.spaces.mnt == 0 || ns("ns/mnt") != is.spaces.mnt {
        return None;
    }
    let s = String::from_utf8_lossy(&small(&proc("status"))?).into_owned();
    let stat = small(&proc("stat"))?;
    let then = b.then.as_mut()?;
    is.bound = u64::from_str_radix(status(&s, "CapBnd"), 16).unwrap_or(is.bound);
    is.seccomp = status(&s, "Seccomp").parse().unwrap_or(is.seccomp);
    is.init = status(&s, "NSpid").split_ascii_whitespace().last().map_or(is.init, |n| n == "1");
    is.terminal = stat_field(&stat, 7).map_or(false, |t| t != 0);
    then.ppid = stat_field(&stat, 4).unwrap_or(0) as i32;
    then.uid = status(&s, "Uid").split_ascii_whitespace().next().and_then(|n| n.parse().ok()).unwrap_or(then.uid);
    then.ses = small(&proc("sessionid")).and_then(|v| String::from_utf8(v).ok()?.trim().parse().ok()).unwrap_or(then.ses);
    let [root, cwd, file] = ["root", "cwd", "exe"].map(|f| quiet(&proc(f)));
    let mounts = mounts_with(b.pid, [root, cwd, file].iter().flatten().filter_map(|q| q.0).collect());
    let id = |q: Option<Quiet>| q.map_or((0, 0), |q| on_mounts(q, &mounts).0);
    (then.root, then.cwd) = (id(root), id(cwd));
    // Tetragon has the mounts that its maker had when that one started a program itself
    is.maker_mnt = Some(mnt_of(then.ppid)).filter(|m| *m != 0).unwrap_or(is.maker_mnt);
    is.root = then.root;
    let group = small(&proc("cgroup"));
    let exe = proc("exe");
    let (Some((id, magic, changed)), Ok(link)) = (file.map(|q| on_mounts(q, &mounts)), std::fs::read_link(&exe)) else { return group };
    let link = link.as_os_str().as_bytes();
    // a file can be called like the mark of one that was removed: then it is there under the whole name
    let called = || {
        let whole = [proc("root").as_bytes(), link].concat();
        patient(is.spaces.mnt, PATIENCE, move || id_of(std::ffi::OsStr::from_bytes(&whole))).flatten().map(|f| f.1) == Some(id.1)
    };
    let (path, gone) = link.strip_suffix(b" (deleted)").filter(|_| !called()).map_or((link, false), |l| (l, true));
    // it is in the memory of the process, which can keep everybody waiting for that
    let line = proc("cmdline");
    let line = patient(is.spaces.mnt, PATIENCE, move || small(&line)).flatten().unwrap_or_default();
    let (now, arguments) = (shown(&line), text(&p["arguments"]));
    let last = |p: &[u8]| p.rsplit(|b| *b == b'/').next().map(<[u8]>::to_vec);
    // it runs another program by now, or has written over its arguments: then its file is not the one of this start
    let alike = if arguments == UNKNOWN {
        path == &b.path[..] || b.path.starts_with(UNKNOWN.as_bytes()) && last(path) == last(&b.path)
    } else {
        !line.is_empty() && (now == arguments || then.cut && now.starts_with(arguments))
    };
    // The number of a file that has no name says it for sure. But Linux 4.18, and 5.4 where the layers of an overlay are on several file systems, have one of
    // their own for a file on an overlay, which stat(2) does not tell (fs/overlayfs/inode.c, ovl_fill_inode())
    if !unlinked(p).map_or(alike, |n| n == id.1 || alike && gone) {
        return group;
    }
    // of a script Tetragon tells the path of the script, kernel.rs that of its interpreter: the kernel's own name of the file is right for both
    b.path = path.to_vec();
    then.name = b.path.rsplit(|b| *b == b'/').next().unwrap_or(b"").to_vec();
    then.comm = small(&proc("comm")).map_or(then.comm.clone(), |c| c.strip_suffix(b"\n").unwrap_or(&c).to_vec());
    (then.file, then.from) = (id, stat_field(&stat, 48).unwrap_or(0));
    then.cut = line.len() > LINE;
    then.args = line;
    if then.cut {
        then.args.truncate(LINE - 1);
        then.args.push(0);
    }
    // a file that was only in memory is on a mount that nobody has; any other one that is on none of these: the kind that leads to a check
    is.magic = magic.unwrap_or(if gone && path.starts_with(b"/memfd:") { TMPFS } else { OVERLAY });
    // in which layer it lies the kernel does not say: watch.rs looks
    (is.changed, is.upper) = (changed, is.magic == OVERLAY);
    // who has another root directory (chroot(2)), or runs what he has opened elsewhere, does not have the mount of the file in his list (show_mountinfo(), fs/proc_namespace.c)
    is.mount = file.filter(|_| magic.is_none() && is.upper).and_then(|q| q.0).unwrap_or(0);
    group
}

/// Of version 2, and the beginning of a container's id: some hosts have both versions, with the same container in each
type Key = (bool, String);

/// The control groups by the numbers that table.rs knows them by.
///
/// Before Linux 5.5 the tracepoints tell a number that no inode has (`cgrp->id`), and in the trees of version 1 each has its own numbers. So a group of
/// version 2 has the inode of its directory, and of version 1 a container gets one number here, for all of its trees.
#[derive(Default)]
struct Groups {
    tree: Option<PathBuf>,
    /// the group of a container, and the path of it
    known: HashMap<Key, (u64, String)>,
    order: VecDeque<Key>,
    next: u64,
    /// processes that were put into the group of a container from outside, and their children
    inside: HashMap<i32, u64>,
    /// those of them that have ended: the line of a short program comes later, and of a group below that of the container (crun makes one) Tetragon does not know whose it is.
    /// The last ones, and those before
    left: [HashMap<i32, u64>; 2],
}

impl Groups {
    fn new() -> Groups {
        let tree = lines("/proc/self/mountinfo").find_map(|l| {
            let (a, b) = l.split_once(" - ")?;
            (b.split(' ').next() == Some("cgroup2")).then(|| a.split(' ').nth(4).map(mount_point)).flatten()
        });
        Groups { tree, ..Groups::default() }
    }

    fn inode(&self, path: &str) -> Option<u64> {
        Some(std::fs::symlink_metadata(self.tree.as_ref()?.join(path.trim_start_matches('/'))).ok()?.ino())
    }

    /// Of a path of version 1: the number and the path of its container.
    fn own(&mut self, path: &str) -> Option<(u64, String)> {
        let p = place(path)?;
        let (key, top) = ((false, p.id.chars().take(ID).collect()), &path[..p.end]);
        if let Some(k) = self.known.get(&key) {
            return Some(k.clone());
        }
        self.next += 1;
        let k = (OWN | self.next, top.to_string());
        self.keep(key, k.clone());
        Some(k)
    }

    fn keep(&mut self, key: Key, k: (u64, String)) {
        if self.known.insert(key.clone(), k).is_none() {
            self.order.push_back(key);
        }
        if self.order.len() > MANY {
            self.order.pop_front().map(|old| self.known.remove(&old));
        }
    }

    /// A group of version 2: remembered when it is that of a container itself.
    fn one(&mut self, path: &str, id: u64) -> u64 {
        let id = self.inode(path).unwrap_or(id);
        if let Some(p) = place(path).filter(|p| p.end == path.len() && id != 0) {
            self.keep((true, p.id.chars().take(ID).collect()), (id, path.into()));
        }
        id
    }

    /// Where a process is that started a program: by its /proc/PID/cgroup, or by the id that Tetragon gives. With the group of version 1, which
    /// table.rs has to be told of.
    fn of(&mut self, cgroup: Option<&[u8]>, docker: &str, pid: i32) -> (u64, Option<String>) {
        let s = String::from_utf8_lossy(cgroup.unwrap_or(b"")).into_owned();
        let old = s.lines().filter(|l| !l.starts_with("0::")).filter_map(|l| l.splitn(3, ':').nth(2)).find(|p| place(p).is_some());
        let k = match (old, s.lines().find_map(|l| l.strip_prefix("0::"))) {
            (Some(path), _) => self.own(path),
            (None, Some(path)) => Some((self.one(path, 0), String::new())),
            // the process is gone
            (None, None) => [false, true].iter().find_map(|one| self.known.get(&(*one, docker.to_string())).cloned()).or_else(|| {
                let id = self.inside.get(&pid).or_else(|| self.left.iter().find_map(|l| l.get(&pid)))?;
                // of version 1 table.rs has to be told the path, too
                self.known.values().find(|k| k.0 == *id).cloned().or((id & OWN == 0).then(|| (*id, String::new())))
            }),
        };
        k.map_or((0, None), |(id, path)| (id, (id & OWN != 0).then_some(path)))
    }

    /// A process was put into another group.
    fn moved(&mut self, pid: i32, path: &str, id: u64) {
        if place(path).is_none() {
            self.inside.remove(&pid);
        } else if self.inside.len() < MANY {
            self.inside.insert(pid, id);
        }
    }

    fn ended(&mut self, pid: i32) {
        let Some(id) = self.inside.remove(&pid) else { return };
        if self.left[0].len() >= MANY {
            self.left.swap(0, 1);
            self.left[0].clear();
        }
        self.left[0].insert(pid, id);
    }

    fn born(&mut self, new: i32, maker: i32) -> u64 {
        for l in &mut self.left {
            l.remove(&new);
        }
        let of = self.inside.get(&maker).copied();
        match of.filter(|_| self.inside.len() < MANY) {
            Some(id) => self.inside.insert(new, id),
            None => self.inside.remove(&new),
        };
        of.unwrap_or(0)
    }
}

/// The tracepoints that are switched on.
const TRACE: [&str; 6] = ["cgroup/cgroup_mkdir", "cgroup/cgroup_rmdir", "cgroup/cgroup_attach_task", "task/task_newtask", "sched/sched_process_exit", "sched/sched_process_exec"];

/// What the kernel tells by itself, in a buffer of our own.
struct Trace {
    t: Tracefs,
    ring: Ring,
    forms: Vec<Format>,
    /// what has to be on
    on: Switched,
}

impl Trace {
    fn open() -> std::io::Result<Trace> {
        // "dynamic_events" is not there on Linux 4.18, and no probe is made here
        let t = Tracefs::open("kprobe_events", "auditd_modular_tetragon", "auditd-modular-tetragon")?;
        t.at_least(STARTS_KB);
        let on = || {
            t.clock("mono")?;
            let forms = TRACE.iter().map(|e| t.format_system(e)).collect::<std::io::Result<Vec<_>>>()?;
            TRACE.iter().try_for_each(|e| t.enable_system(e))?;
            Ok((t.ring(50)?, forms, t.switched(&TRACE)))
        };
        match on() {
            Ok((ring, forms, on)) => Ok(Trace { t, ring, forms, on }),
            Err(e) => {
                t.close();
                Err(e)
            }
        }
    }

    /// `begun`: programs that have started, which are told by a line of the log.
    fn take(&mut self, groups: &mut Groups, begun: &mut VecDeque<(u64, i32)>, out: &mut Vec<Event>) {
        self.ring.read();
        for (at, e) in self.ring.events() {
            let id = kind(e);
            let Some(i) = self.forms.iter().position(|f| f.id == id) else { continue };
            match tracepoint(TRACE[i], &self.forms[i], e, groups) {
                Some(What::Untold) => begun.push_back((at, self.forms[i].num(e, "pid") as i32)),
                what => out.extend(what.map(|what| Event { at, tid: thread(e), what })),
            }
        }
        // more than eight thousand a second: they are not counted any more
        begun.drain(..begun.len().saturating_sub(WAITING));
    }
}

fn tracepoint(event: &str, f: &Format, e: &[u8], groups: &mut Groups) -> Option<What> {
    let n = |k: &str| f.num(e, k);
    let s = |k: &str| String::from_utf8_lossy(f.bytes(e, k)).into_owned();
    Some(match event {
        "task/task_newtask" => {
            let (new, maker) = (n("pid") as i32, thread(e));
            What::Born { new, maker, flags: n("clone_flags"), group: groups.born(new, maker), mnt: 0 }
        }
        "sched/sched_process_exit" => {
            let tid = n("pid") as i32;
            groups.ended(tid);
            What::Gone { tid }
        }
        "sched/sched_process_exec" => What::Untold,
        "cgroup/cgroup_attach_task" => {
            let (pid, path, one) = (n("pid") as i32, s("dst_path"), n("dst_root") == 0);
            let id = if one { groups.one(&path, n("dst_id")) } else { groups.own(&path).map_or(0, |k| k.0) };
            // of version 1 a process can be in the container's group in one tree and not in another
            if one || id != 0 {
                groups.moved(pid, &path, id);
            }
            What::Moved { pid, id, path, one }
        }
        _ => {
            let (made, path) = (event.ends_with("mkdir"), s("path"));
            if n("root") == 0 {
                return Some(What::Group { id: groups.one(&path, n("id")), path, made, one: true });
            }
            // of version 1 only a container tells something, and it is gone with its own group, not with one below that
            let (id, _) = groups.own(&path).filter(|k| made || k.1 == path)?;
            What::Group { id, path, made, one: true }
        }
    })
}

/// The three events of one change of namespaces.
struct Part {
    at: u64,
    tid: i32,
    from: Spaces,
    to: Spaces,
    /// one bit for each of the three
    have: u8,
    came: Instant,
}

impl Part {
    fn event(self) -> Event {
        Event { at: self.at, tid: self.tid, what: What::Spaces { from: Box::new(self.from), to: Box::new(self.to), root: (0, 0) } }
    }
}

/// Processes and threads that have ended, and control groups that were removed, until no line about them can come any more.
#[derive(Default)]
struct Ended {
    order: VecDeque<(u64, i32)>,
    at: HashMap<i32, u64>,
    groups: Vec<Event>,
}

impl Ended {
    /// Keeps the ends back that are in `all` (in the order of time), and adds those that are due.
    fn hold(&mut self, all: &mut Vec<Event>, until: u64) {
        self.removed(all, until);
        all.retain(|e| {
            // the number has a new owner, or it goes on: when a thread runs a program the kernel tells the end of the first thread, whose number it
            // takes, and then the start (fs/exec.c, de_thread())
            let new = match &e.what {
                What::Gone { tid } => {
                    self.order.push_back((e.at, *tid));
                    self.at.insert(*tid, e.at);
                    return false;
                }
                What::Born { new, .. } => *new,
                What::Ran(b) => b.0.pid,
                _ => return true,
            };
            if self.at.get(&new).map_or(false, |at| *at <= e.at) {
                self.at.remove(&new);
            }
            true
        });
        while let Some((at, tid)) = self.order.front().copied().filter(|e| e.0 <= until || self.order.len() > WAITING) {
            self.order.pop_front();
            if self.at.get(&tid) == Some(&at) {
                self.at.remove(&tid);
                all.push(Event { at, tid, what: What::Gone { tid } });
            }
        }
    }

    /// The same for the groups. The first program of a container that lived for a moment only is told after the end of its group.
    fn removed(&mut self, all: &mut Vec<Event>, until: u64) {
        for e in std::mem::take(all) {
            match &e.what {
                What::Group { made: false, .. } => {
                    self.groups.push(e);
                    continue;
                }
                // it is made anew (a restart): the old one goes first
                What::Group { path, .. } => {
                    let old = self.groups.iter().position(|g| matches!(&g.what, What::Group { path: p, .. } if p == path));
                    all.extend(old.map(|i| self.groups.remove(i)));
                }
                _ => {}
            }
            all.push(e);
        }
        let due = self.groups.partition_point(|g| g.at <= until).max(self.groups.len().saturating_sub(WAITING));
        all.extend(self.groups.drain(..due));
    }
}

/// Our policies that are not loaded: when it began, and at the last look.
#[derive(Default)]
struct Absent {
    known: Vec<&'static str>,
    last: Vec<&'static str>,
}

impl Absent {
    /// Which ones are gone since, and which ones a Tetragon that came later does not have. When it is started again it loads them one after the other: so
    /// only what is the same at two looks counts.
    fn look(&mut self, now: Vec<&'static str>) -> (Vec<&'static str>, Vec<&'static str>) {
        let none = |l: &[&str]| l.contains(&NONE);
        if none(&self.known) && !none(&now) {
            let done = now == self.last;
            self.last = now;
            if done {
                self.known = std::mem::take(&mut self.last);
            }
            return (Vec::new(), if done { self.known.clone() } else { Vec::new() });
        }
        // one that came later is expected from now on
        self.known.retain(|k| now.contains(k));
        let gone: Vec<_> = now.into_iter().filter(|n| !self.known.contains(n)).collect();
        let still = gone == self.last;
        self.last = gone;
        (if still { self.last.clone() } else { Vec::new() }, Vec::new())
    }
}

pub(crate) struct Tetragon {
    host: Spaces,
    root: Id,
    tail: Tail,
    more: bool,
    notify: Option<OwnedFd>,
    trace: Option<Trace>,
    groups: Groups,
    parts: Vec<Part>,
    /// programs of the whole host that have started, says the kernel, and no line has told them: when, and which process
    begun: VecDeque<(u64, i32)>,
    absent: Absent,
    /// what the watcher has to say of Tetragon itself
    notes: Vec<String>,
    /// of the tracepoints, until the log has come so far
    queue: Vec<Event>,
    ended: Ended,
    /// the time of the last event of the log
    newest: u64,
    /// events lost, as far as somebody says so; how many were known at the last call of missed()
    lost: u64,
    known: u64,
    again: Instant,
    /// whether Tetragon ran when it was looked for, and when that was
    runs: (bool, Instant),
}

/// Is told of each write to a file in `dir`, and of new ones.
fn notify(dir: &Path) -> Option<OwnedFd> {
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let on = unsafe { libc::inotify_add_watch(fd.as_raw_fd(), path.as_ptr(), libc::IN_MODIFY | libc::IN_CREATE | libc::IN_MOVED_TO) };
    (on >= 0).then_some(fd)
}

impl Tetragon {
    pub(crate) fn open(log: &str) -> std::io::Result<Tetragon> {
        let mut t = Tetragon::on(Path::new(log))?;
        t.host = Spaces::of_host().ok_or(ErrorKind::PermissionDenied)?;
        t.root = root_of_host();
        t.groups = Groups::new();
        t.runs.0 = runs(&LOADED.map(Path::new), Path::new(PID_FILE));
        t.tail.of(process(Path::new(PID_FILE)), true);
        t.trace = Trace::open().map_err(|e| eprintln!("auditd-modular-contwatch: tracepoints: {}", e)).ok();
        t.absent.known = t.missing();
        Ok(t)
    }

    /// Only the log.
    fn on(log: &Path) -> std::io::Result<Tetragon> {
        let dir = log.parent().filter(|d| d.is_dir()).ok_or_else(|| std::io::Error::new(ErrorKind::NotFound, "the directory of its log is not there"))?;
        let notify = notify(dir);
        Ok(Tetragon { host: Spaces::default(), root: (0, 0), tail: Tail::open(log)?, more: false, notify, trace: None, groups: Groups::default(), parts: Vec::new(), begun: VecDeque::new(), absent: Absent::default(), notes: Vec::new(), queue: Vec::new(), ended: Ended::default(), newest: 0,
                      lost: 0, known: 0, again: Instant::now(), runs: (false, Instant::now()) })
    }

    /// One line of the log. `ahead`: how far the time of the day is before that of the kernel's clock.
    fn line(&mut self, line: &[u8], ahead: u64, out: &mut Vec<Event>) {
        let v = match serde_json::from_slice::<Value>(line) {
            Ok(v) => v,
            // somebody else has written something without an end into the log, and Tetragon its line behind that
            Err(_) => {
                self.lost += 1;
                let behind = memchr::memmem::find_iter(line, EVENT).filter(|i| *i > 0).take(TRIES);
                let Some(v) = behind.filter_map(|i| serde_json::from_slice(&line[i..]).ok()).next() else { return };
                v
            }
        };
        let now = wall();
        // not in the future: Tetragon and this file read the two clocks at different times
        let at = nanos(text(&v["time"])).unwrap_or(now).min(now).saturating_sub(ahead);
        if let Some(k) = v["process_kprobe"].as_object().map(|_| &v["process_kprobe"]) {
            let p = &k["process"];
            let tid = Some(num(&p["tid"])).filter(|t| *t != 0).unwrap_or(num(&p["pid"])) as i32;
            if text(&k["policy_name"]).strip_prefix(OURS) == Some("spaces") {
                self.part(at, tid, &Args(k), out);
            } else {
                out.extend(act(k, self.root).map(|what| Event { at, tid, what }));
            }
        } else if v["process_exec"].is_object() {
            self.exec(at, &v["process_exec"], out);
        } else if v["process_throttle"]["type"] == "THROTTLE_START" {
            self.lost += 1;
            // the name that the kernel has for it, with zeros behind it (pkg/cgrouprate/cgrouprate.go, Check()): of a container one that its engine chose
            let group = text(&v["process_throttle"]["cgroup"]).split('\0').next().unwrap_or("");
            let note = format!("ALERT tetragon throttled group={}", quoted(group.as_bytes()));
            if self.notes.len() < NOTES && !self.notes.contains(&note) {
                self.notes.push(note);
            }
        } else if v["rate_limit_info"].is_object() {
            self.lost += num(&v["rate_limit_info"]["number_of_dropped_process_events"]).max(1);
        } else {
            return;
        }
        self.newest = self.newest.max(at);
    }

    fn exec(&mut self, at: u64, exec: &Value, out: &mut Vec<Event>) {
        let p = &exec["process"];
        // what ran when Tetragon was started: so it was not there for a while
        if text(&p["flags"]).split(' ').any(|f| f == "procFS") {
            self.again();
            return;
        }
        let (mut b, mut is) = told(at, exec);
        // of several starts of one process the first: when that one's line is lost, one is left over all the same
        if let Some(i) = self.begun.iter().position(|x| x.1 == b.pid) {
            self.begun.remove(i);
        }
        // without "enable-process-ns" it cannot be said what is a container's
        if b.pid <= 0 || is.spaces.mnt == 0 {
            self.lost += 1;
            return;
        }
        let cgroup = seen(&mut b, &mut is, p);
        // neither the directory nor the file is known: nobody can say where this program came from
        if let Some(name) = b.path.strip_prefix(UNKNOWN.as_bytes()).map(|n| n.strip_prefix(b"/").unwrap_or(n).to_vec()) {
            b.path = name;
            if !is.unlinked {
                (is.magic, is.upper) = (0, false);
            }
            self.lost += 1;
        }
        // a thread of the kernel stays when the program that it started has ended
        let maker = b.then.as_ref().filter(|_| is.spaces.mnt == self.host.mnt).and_then(|t| small(&format!("/proc/{}/stat", t.ppid)));
        is.by_kernel = maker.and_then(|s| stat_field(&s, 9)).map_or(false, |flags| flags & KTHREAD != 0);
        let (id, path) = self.groups.of(cgroup.as_deref(), text(&p["docker"]), b.pid);
        is.group = id;
        let tid = b.pid;
        // table.rs forgets the numbers of others when it looks through the tree. Who made the group is not known here
        out.extend(path.map(|path| Event { at, tid: 0, what: What::Group { id, path, made: true, one: true } }));
        out.push(Event { at, tid, what: What::Ran(Box::new((b, is))) });
    }

    /// There is one such line for each process of the host: they count as one.
    fn again(&mut self) {
        if self.lost == self.known {
            self.lost += 1;
        }
    }

    fn part(&mut self, at: u64, tid: i32, a: &Args, out: &mut Vec<Event>) {
        let i = ["n_mnt", "n_net", "n_uts"].iter().position(|l| a.has(l).is_some());
        let Some(bit) = i.map(|i| 1u8 << i) else { return };
        // it has this part: the other two of that change did not come
        if let Some(old) = self.parts.iter().position(|p| p.tid == tid && p.have & bit != 0) {
            out.push(self.parts.remove(old).event());
        }
        let i = self.parts.iter().position(|p| p.tid == tid).unwrap_or_else(|| {
            self.parts.push(Part { at, tid, from: Spaces::default(), to: Spaces::default(), have: 0, came: Instant::now() });
            self.parts.len() - 1
        });
        let p = &mut self.parts[i];
        for (s, side) in [(&mut p.from, "o_"), (&mut p.to, "n_")] {
            for (to, name) in [(&mut s.mnt, "mnt"), (&mut s.pid, "pid"), (&mut s.net, "net"), (&mut s.ipc, "ipc"), (&mut s.uts, "uts"), (&mut s.cgroup, "cgroup")] {
                if let Some(v) = a.has(&format!("{}{}", side, name)) {
                    *to = num(v) as u32;
                }
            }
        }
        p.have |= bit;
        if p.have == 7 || self.parts.len() > MANY {
            out.push(self.parts.remove(if self.parts[i].have == 7 { i } else { 0 }).event());
        }
    }

    /// Moves what the tracepoints have to the queue.
    fn trace(&mut self) {
        if let Some(t) = &mut self.trace {
            t.take(&mut self.groups, &mut self.begun, &mut self.queue);
        }
    }

    /// What of the queue is not after `until`. When it is too long, the oldest of it as well.
    fn due(&mut self, until: u64) -> Vec<Event> {
        self.queue.sort_by_key(|e| e.at);
        let n = self.queue.partition_point(|e| e.at <= until).max(self.queue.len().saturating_sub(WAITING));
        self.queue.drain(..n).collect()
    }
}

/// Whether there is a Tetragon. One that is stopped takes its directory away, and one that was killed leaves it, and the file with its number. (One in
/// a container may not show that file here.)
fn runs(loaded: &[&Path], pid: &Path) -> bool {
    let dead = process(pid).map_or(false, |p| !Path::new(&format!("/proc/{}", p)).exists());
    loaded.iter().any(|d| d.exists()) && !dead
}

/// The number that is in that file.
fn process(pid: &Path) -> Option<i32> {
    String::from_utf8(small(pid.to_str()?)?).ok()?.trim().parse().ok().filter(|p| *p > 0)
}

/// So many notes in half a minute
const NOTES: usize = 5;
/// Among the missing policies: there is no Tetragon at all
const NONE: &str = "tetragon";

/// Our policies that Tetragon has not loaded: each one that is has a directory "grpc:auditd-modular-open", or without "grpc:" (load.go; seen with v1.8.0).
fn not_loaded(loaded: &[String]) -> Vec<&'static str> {
    let has = |p: &str| loaded.iter().any(|l| l.rsplit(':').next().and_then(|l| l.strip_prefix(OURS)) == Some(p));
    POLICIES.iter().filter(|p| !has(p) && !(**p == "cut" && has("cut-idmap"))).copied().collect()
}

impl Tetragon {
    /// What the kernel told, up to `hold` ago, and the ends of processes up to `ended` ago: a line of the log can come later than what the kernel told after it.
    fn until(&mut self, heard: &mut Vec<Event>, hold: u64, ended: u64) {
        self.trace();
        let now = starts::now();
        heard.extend(self.due(self.newest.max(now.saturating_sub(hold))));
        // Whose they are watch.rs knows: of the host's own programs there are lines only when they have to do with a container
        let late = self.begun.iter().take_while(|b| b.0 <= now.saturating_sub(LATE)).count();
        heard.extend(self.begun.drain(..late).map(|(at, tid)| Event { at, tid, what: What::Untold }));
        heard.sort_by_key(|e| e.at);
        self.ended.hold(heard, now.saturating_sub(ended));
        heard.sort_by_key(|e| e.at);
    }
}

impl Sensor for Tetragon {
    fn name(&self) -> &'static str {
        "tetragon"
    }

    fn host(&self) -> Spaces {
        self.host
    }

    fn missing(&self) -> Vec<&'static str> {
        let dirs = LOADED.iter().find_map(|d| std::fs::read_dir(d).ok());
        let mut v = dirs.map_or(vec![NONE], |d| not_loaded(&d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect::<Vec<_>>()));
        if self.trace.is_none() {
            v.push("tracepoints");
        }
        v
    }

    /// Its policies can be taken away by everybody who may use its socket (`tetra tracingpolicy delete`), and nobody tells it.
    fn restore(&mut self) -> Changed {
        let mut c = self.trace.as_ref().map_or(Changed::default(), |t| t.t.restore(&t.on));
        let (gone, never) = self.absent.look(self.missing());
        c.gone.extend(gone.iter().map(|g| g.to_string()));
        if !never.is_empty() {
            self.notes.push(format!("WARN probes missing={} (journalctl -u auditd-modular-tetragon says why)", never.join(",")));
        }
        c
    }

    fn notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }

    fn wait(&mut self, ms: i32) -> bool {
        // the log is read once a second also when nobody told of it: `ms` is not more
        let ms = if self.more { 0 } else { ms };
        let fds: Vec<i32> = self.notify.iter().map(|f| f.as_raw_fd()).collect();
        let mut rings: Vec<&mut Ring> = self.trace.iter_mut().map(|t| &mut t.ring).collect();
        if ring::wait(&fds, &mut rings, ms).contains(&true) {
            // only that there is something counts
            let mut b = [0u8; 4096];
            while unsafe { libc::read(fds[0], b.as_mut_ptr() as *mut libc::c_void, b.len()) } == b.len() as isize {}
        }
        self.trace.as_ref().map_or(false, |t| t.ring.is_full())
    }

    fn heard(&mut self) -> Vec<Event> {
        let (new, more) = self.tail.read();
        self.more = more;
        let mut out = Vec::new();
        if !new.is_empty() {
            // the control groups of these processes
            self.trace();
            let ahead = wall().saturating_sub(starts::now());
            for l in new.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
                self.line(l, ahead, &mut out);
            }
        }
        let over = |p: &Part| p.came.elapsed() > Duration::from_secs(1);
        while let Some(i) = self.parts.iter().position(over) {
            out.push(self.parts.remove(i).event());
        }
        out
    }

    fn rest(&mut self, heard: &mut Vec<Event>) {
        self.until(heard, HOLD, ENDED);
    }

    /// Nothing more comes that could belong before it.
    fn last(&mut self, heard: &mut Vec<Event>) {
        self.until(heard, 0, 0);
    }
    fn missed(&mut self) -> bool {
        self.lost += std::mem::take(&mut self.tail.lost);
        let ring = self.trace.as_mut().map_or(false, |t| t.ring.missed());
        if ring {
            // the end of one of them may be lost: its number would make a process of the host one of a container
            self.groups.inside.clear();
        }
        if self.runs.1.elapsed() > Duration::from_secs(10) {
            let now = runs(&LOADED.map(Path::new), Path::new(PID_FILE));
            self.tail.of(process(Path::new(PID_FILE)), false);
            if self.runs.0 && !now {
                eprintln!("auditd-modular-contwatch: Tetragon does not run any more: programs and files of containers are not seen");
                self.lost += 1;
            }
            self.runs = (now, Instant::now());
        }
        // without the tracepoints nobody tells of a new container: table.rs looks for them
        let blind = self.trace.is_none() && self.again.elapsed() > Duration::from_secs(10);
        if blind {
            self.again = Instant::now();
        }
        ring || blind || std::mem::replace(&mut self.known, self.lost) != self.lost
    }

    fn overruns(&self) -> u64 {
        self.lost + self.trace.as_ref().map_or(0, |t| t.t.overruns())
    }

    fn close(&mut self) {
        if let Some(t) = &mut self.trace {
            // an open buffer holds its instance
            t.ring.close();
            t.t.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::kind;
    use auditd_modular::process::kernel_id;
    use std::io::Write;

    /// docs/content/en/docs/use-cases/process-lifecycle/process-execution.md of Tetragon v1.8.0, shorter; `ns`, `cap` and `tid` are added after tetragon.proto
    const EXEC: &str = r#"{"process_exec":{"process":{"exec_id":"a2luZC1jb250cm9sLXBsYW5lOjExNDI4NjE1NjM2OTAxOjUxNTgz","pid":4194305,"uid":0,"cwd":"/","binary":"/usr/bin/whoami","arguments":"--version \"a b\" \"\"","flags":"execve rootcwd clone","start_time":"2022-05-11T12:54:45.615Z","auid":4294967295,"docker":"1fb931d2f6e5e4cfdbaf30fdb8e2fdd","cap":{"permitted":["CAP_CHOWN","DAC_OVERRIDE","CAP_SYS_ADMIN"]},"ns":{"uts":{"inum":4026532501},"ipc":{"inum":4026532502},"mnt":{"inum":4026532500},"pid":{"inum":4026532503},"pid_for_children":{"inum":4026532503},"net":{"inum":4026532505},"cgroup":{"inum":4026532504},"user":{"inum":4026531837,"is_host":true}},"in_init_tree":true,"tid":4194305},"parent":{"pid":43872,"uid":0,"binary":"/bin/bash","flags":"execve rootcwd clone","ns":{"pid":{"inum":4026531836,"is_host":true}}}},"node_name":"kind-control-plane","time":"2022-05-11T12:54:45.615Z"}"#;
    const ID64: &str = "1fb931d2f6e5e4cfdbaf30fdb8e2fdd81320bdb3047ded50120a4f82838209ce";

    /// The form of namespace-access.md of the same documentation, with the policy and the arguments given.
    fn probe(policy: &str, function: &str, args: &str, answer: &str) -> String {
        format!(r#"{{"process_kprobe":{{"process":{{"pid":63066,"tid":63067,"binary":"/usr/bin/nsenter","arguments":"-t 1 -m","flags":"execve rootcwd clone"}},"parent":{{"pid":63052}},"function_name":"{}","args":[{}],"action":"KPROBE_ACTION_POST","policy_name":"{}","return_action":"KPROBE_ACTION_POST"{}}},"node_name":"n","time":"2026-01-30T18:15:20.001042828Z"}}"#, function, args, policy, answer)
    }

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Dir {
            // several tests use the same name at the same time
            static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let d = std::env::temp_dir().join(format!("amod-tetragon-{}-{}-{}", name, std::process::id(), NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
            std::fs::create_dir_all(&d).unwrap();
            Dir(d)
        }
        fn log(&self) -> PathBuf {
            self.0.join("tetragon.log")
        }
        fn add(&self, s: &str) {
            std::fs::OpenOptions::new().append(true).create(true).open(self.log()).unwrap().write_all(s.as_bytes()).unwrap();
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn all(t: &mut Tail) -> String {
        let mut s = Vec::new();
        for _ in 0..20 {
            s.extend(t.read().0);
        }
        String::from_utf8(s).unwrap()
    }

    /// What the lines tell, without their time.
    fn events(l: &[&str]) -> (Vec<(i32, What)>, u64) {
        let d = Dir::new("events");
        let mut t = Tetragon::on(&d.log()).unwrap();
        t.root = (8, 2);
        let mut out = Vec::new();
        l.iter().for_each(|l| t.line(l.as_bytes(), 0, &mut out));
        (out.into_iter().map(|e| (e.tid, e.what)).collect(), t.lost)
    }

    #[test]
    fn the_log_is_followed() {
        let d = Dir::new("tail");
        d.add("old\nhal");
        let mut t = Tail::open(&d.log()).unwrap();
        d.add("f\none\ntw");
        assert_eq!(all(&mut t), "one\n");
        d.add("o\n");
        assert_eq!(all(&mut t), "two\n");
        // turned over, with a line that was not read yet; the next file is there at once
        d.add("three\n");
        std::fs::rename(d.log(), d.0.join("tetragon-2026-01-31T10-00-00.000.log")).unwrap();
        d.add("four\n");
        assert_eq!((all(&mut t), t.lost), ("three\nfour\n".into(), 0));
        // twice before anybody looks: one file was never read
        std::fs::rename(d.log(), d.0.join("tetragon-2026-01-31T11-00-00.000.log")).unwrap();
        d.add("five\n");
        std::fs::rename(d.log(), d.0.join("tetragon-2026-01-31T12-00-00.000.log")).unwrap();
        d.add("six\n");
        assert_eq!((all(&mut t), t.lost), ("six\n".into(), 1));
        // emptied in its place
        std::fs::File::create(d.log()).unwrap();
        d.add("7\n");
        assert_eq!((all(&mut t), t.lost), ("7\n".into(), 2));
    }

    /// Tetragon does not append to a file that it has made itself: when somebody empties that file it goes on where it was, and the file is as long as before.
    #[test]
    fn a_log_that_is_emptied_while_tetragon_writes() {
        use std::io::Write;
        for looks in 0..8 {
            let d = Dir::new(&format!("emptied{}", looks));
            let mut tetragon = File::create(d.log()).unwrap();
            let mut t = Tail::open(&d.log()).unwrap();
            // more than is remembered of it, and more than is read at once
            for (round, len) in [10, 300, PIECE + 10].into_iter().enumerate() {
                let line = "x".repeat(len) + "\n";
                tetragon.write_all(line.as_bytes()).unwrap();
                tetragon.write_all(b"last\n").unwrap();
                assert_eq!((all(&mut t), t.lost), (line + "last\n", round as u64), "{} {}", looks, round);
                std::fs::OpenOptions::new().write(true).truncate(true).open(d.log()).unwrap();
                // whether somebody looks before Tetragon writes again must not matter
                if looks >> round & 1 == 1 {
                    assert_eq!((all(&mut t), t.lost), (String::new(), round as u64 + 1));
                }
                tetragon.write_all(b"new\nne").unwrap();
                assert_eq!((all(&mut t), t.lost), ("new\n".into(), round as u64 + 1), "{} {}", looks, round);
                tetragon.write_all(b"xt\n").unwrap();
                assert_eq!((all(&mut t), t.lost), ("next\n".into(), round as u64 + 1));
            }
        }
    }

    /// Somebody makes the log longer, so that Tetragon writes in front of its new end, or cuts out what was not read yet, or gives the file another name.
    #[test]
    fn a_log_that_somebody_changes() {
        use std::io::Write;
        for appends in [false, true] {
            let new = |tag: &str| {
                let d = Dir::new(&format!("{}-{}", tag, appends));
                let mut tetragon = std::fs::OpenOptions::new().create(true).write(true).append(appends).open(d.log()).unwrap();
                let mut t = Tail::open(&d.log()).unwrap();
                tetragon.write_all(b"one\n").unwrap();
                assert_eq!((all(&mut t), t.lost), ("one\n".into(), 0));
                (d, tetragon, t)
            };
            for (n, more) in ["", "\n\n\n\n\n\n\n\n\n\n\n\n", &"x".repeat(3 * PIECE)].into_iter().enumerate() {
                let (d, mut tetragon, mut t) = new(&format!("longer{}", n));
                let len = std::fs::metadata(d.log()).unwrap().len();
                if more.is_empty() { std::fs::OpenOptions::new().write(true).open(d.log()).unwrap().set_len(len + (1 << 40)).unwrap() } else { d.add(more) }
                // what stands there is read when it is no write that is not done yet, whoever has written it; and a hole counts then
                assert_eq!((all(&mut t), t.lost), (String::new(), 0));
                t.server.soon();
                assert_eq!((all(&mut t), t.lost), (if n == 1 { more.into() } else { String::new() }, (n == 0) as u64));
                t.server.later();
                assert_eq!((all(&mut t), t.lost), (String::new(), 1));
                let began = Instant::now();
                tetragon.write_all(b"two\n").unwrap();
                tetragon.write_all(b"three\n").unwrap();
                let (lines, lost) = (all(&mut t), t.lost);
                // when it appends, that stands in front of the line
                assert!(lines.trim_start().ends_with(if n == 2 && appends { "xtwo\nthree\n" } else { "two\nthree\n" }) && lost <= 2, "{} {}: {:?} {}", appends, n, &lines[lines.len().saturating_sub(20)..], lost);
                assert!(began.elapsed() < Duration::from_secs(10), "{:?}", began.elapsed());
            }
            // nobody has looked before Tetragon writes again: when it appends, nothing is left of that line
            let (d, mut tetragon, mut t) = new("cut");
            tetragon.write_all(b"two\n").unwrap();
            std::fs::OpenOptions::new().write(true).open(d.log()).unwrap().set_len(4).unwrap();
            tetragon.write_all(b"three\n").unwrap();
            assert_eq!((all(&mut t), t.lost), ("three\n".into(), !appends as u64));
            // ... and when somebody has
            tetragon.write_all(b"four\n").unwrap();
            let len = std::fs::metadata(d.log()).unwrap().len();
            std::fs::OpenOptions::new().write(true).open(d.log()).unwrap().set_len(len - 5).unwrap();
            assert_eq!((all(&mut t), t.lost), (String::new(), 1 + !appends as u64));
            tetragon.write_all(b"five\n").unwrap();
            assert!(all(&mut t).ends_with("five\n"));
            // another name, some times
            let (d, mut tetragon, mut t) = new("name");
            for i in 0..3 {
                std::fs::rename(d.log(), d.0.join(format!("x{}", i))).unwrap();
                d.add("other\n");
                assert_eq!((all(&mut t), t.lost), ("other\n".into(), 1));
            }
            tetragon.write_all(b"two\n").unwrap();
            assert_eq!((all(&mut t), t.lost, t.before.len()), ("two\n".into(), 1, 1));
            // it is started again
            tetragon.write_all(b"three\n").unwrap();
            drop(tetragon);
            d.add("four\n");
            assert_eq!((all(&mut t), t.lost, t.before.len()), ("three\nfour\n".into(), 1, 0));
        }
        // it is not known who writes: more is read than is its own, and then it is
        let d = Dir::new("found");
        let mut tetragon = File::create(d.log()).unwrap();
        let mut t = Tail::open(&d.log()).unwrap();
        tetragon.write_all(b"one\n").unwrap();
        assert_eq!(all(&mut t), "one\n");
        d.add("\n\n\n\n\n\n");
        t.server.hide(true);
        assert_eq!((all(&mut t), t.at), ("\n\n\n\n\n\n".into(), 10));
        tetragon.write_all(b"two\n").unwrap();
        t.server.hide(false);
        assert_eq!(all(&mut t), "two\n");
        // nobody has it open, and there is a hole in it, larger than what is read at once: it counts once
        for (first, lost) in [("one\n", 1), ("", 1)] {
            let d = Dir::new(&format!("middle{}", first.len()));
            d.add("");
            let mut t = Tail::open(&d.log()).unwrap();
            d.add(first);
            assert_eq!((all(&mut t), t.lost), (first.into(), 0));
            std::fs::OpenOptions::new().write(true).open(d.log()).unwrap().set_len(3 * PIECE as u64 + 9).unwrap();
            d.add("two\n");
            assert_eq!((all(&mut t), t.lost), ("two\n".into(), lost));
        }
    }

    /// Somebody has renamed the log and put something else in its place, or that was there before Tetragon: nobody waits for it, and what Tetragon writes is read all the same.
    #[test]
    fn a_log_that_is_none() {
        for what in ["pipe", "directory", "link", "device", "socket"] {
            let d = Dir::new(&format!("none-{}", what));
            let put = || match what {
                "pipe" => assert_eq!(unsafe { libc::mkfifo(std::ffi::CString::new(d.log().to_str().unwrap()).unwrap().as_ptr(), 0o600) }, 0),
                "directory" => std::fs::create_dir(d.log()).unwrap(),
                "link" => std::os::unix::fs::symlink(d.0.join("nowhere"), d.log()).unwrap(),
                "device" => std::os::unix::fs::symlink("/dev/zero", d.log()).unwrap(),
                _ => drop(std::os::unix::net::UnixListener::bind(d.log()).unwrap()),
            };
            d.add("old\n");
            let mut t = Tail::open(&d.log()).unwrap();
            let mut tetragon = std::fs::OpenOptions::new().append(true).open(d.log()).unwrap();
            std::fs::rename(d.log(), d.0.join("other")).unwrap();
            put();
            for line in ["one\n", "two\n"] {
                tetragon.write_all(line.as_bytes()).unwrap();
                assert_eq!(all(&mut t), line, "{}", what);
            }
            // it turns the log over: whatever has the name gets another one
            drop(tetragon);
            std::fs::rename(d.log(), d.0.join("tetragon-2026-01-31T10-00-00.000.log")).unwrap();
            d.add("three\n");
            assert_eq!(all(&mut t), "three\n", "{}", what);
            // ... and at the start
            std::fs::rename(d.log(), d.0.join("third")).unwrap();
            put();
            let mut t = match Tail::open(&d.log()) {
                Ok(t) => t,
                // open(2): ENXIO. This is told
                Err(_) => { assert_eq!(what, "socket"); continue }
            };
            assert_eq!(all(&mut t), "", "{}", what);
            std::fs::rename(d.log(), d.0.join("tetragon-2026-01-31T11-00-00.000.log")).unwrap();
            d.add("four\n");
            assert_eq!((all(&mut t), t.lost), ("four\n".into(), 0), "{}", what);
        }
        let d = Dir::new("number");
        let pid = d.0.join("tetragon.pid");
        assert_eq!(unsafe { libc::mkfifo(std::ffi::CString::new(pid.to_str().unwrap()).unwrap().as_ptr(), 0o600) }, 0);
        assert_eq!(process(&pid), None);
    }

    /// Somebody else has the log open while Tetragon turns it over, has made it longer too, or gives the new file another name before it is seen. All of it is read, once.
    #[test]
    fn a_log_that_is_turned_over_while_others_have_it() {
        use std::io::Write;
        use std::process::{Command, Stdio};
        for what in ["open", "longer", "renamed", "emptied"] {
            let d = Dir::new(&format!("others-{}", what));
            let mut tetragon = File::create(d.log()).unwrap();
            let mut t = Tail::open(&d.log()).unwrap();
            let (mut lines, mut got, mut others) = (Vec::new(), String::new(), Vec::new());
            let mut write = |f: &mut File| {
                lines.push(format!("{{\"process_exec\":{}}}", lines.len()));
                writeln!(f, "{}", lines.last().unwrap()).unwrap();
            };
            for n in 0..3 {
                // whoever was there when the file was made can be Tetragon
                got += &all(&mut t);
                if ["open", "longer"].contains(&what) {
                    // another process: what Tetragon has open too would be looked at
                    let does = ["exec 3<>\"$0\"; echo; read x", "exec 3>>\"$0\"; echo; read x"][n % 2];
                    let mut other = Command::new("/bin/sh").args(["-c", does]).arg(d.log()).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
                    other.stdout.as_mut().unwrap().read_exact(&mut [0]).unwrap();
                    others.push(other);
                }
                if what == "longer" {
                    std::fs::OpenOptions::new().write(true).open(d.log()).unwrap().set_len(1 << 20).unwrap();
                }
                for _ in 0..9 {
                    write(&mut tetragon);
                    got += &all(&mut t);
                    t.server.later();
                }
                drop(tetragon);
                std::fs::rename(d.log(), d.0.join(format!("tetragon-2026-01-31T1{}-00-00.000.log", n))).unwrap();
                tetragon = File::create(d.log()).unwrap();
                if what == "emptied" {
                    // nothing is left of that line, and the next one stands behind a hole: the file does not begin like a log
                    writeln!(tetragon, "{{\"process_exec\":\"cut\"}}").unwrap();
                    std::fs::OpenOptions::new().write(true).truncate(true).open(d.log()).unwrap();
                }
                if ["renamed", "emptied"].contains(&what) {
                    write(&mut tetragon);
                    std::fs::rename(d.log(), d.0.join(format!("x{}", n))).unwrap();
                    d.add("");
                }
            }
            got += &all(&mut t);
            for mut other in others {
                drop(other.stdin.take());
                other.wait().unwrap();
            }
            assert_eq!((got.lines().collect::<Vec<_>>(), t.lost > 0), (lines.iter().map(|l| &l[..]).collect(), what != "open"), "{}", what);
        }
    }

    /// It writes into a file with another name already when the watcher begins. Its own file says who it is.
    #[test]
    fn a_log_that_had_another_name_before() {
        use std::io::Write;
        let me = Some(std::process::id() as i32);
        let d = Dir::new("before");
        let mut tetragon = File::create(d.log()).unwrap();
        writeln!(tetragon, "{{\"process_exec\":1}}").unwrap();
        std::fs::rename(d.log(), d.0.join("x")).unwrap();
        d.add("");
        let (mut t, mut blind) = (Tail::open(&d.log()).unwrap(), Tail::open(&d.log()).unwrap());
        t.of(me, true);
        // what was written before is not ours
        assert_eq!((all(&mut t), t.lost, t.before.len()), (String::new(), 1, 1));
        writeln!(tetragon, "{{\"process_exec\":2}}").unwrap();
        assert_eq!((all(&mut t), all(&mut blind)), ("{\"process_exec\":2}\n".into(), String::new()));
        // it is seen there, and is not looked for again
        t.of(me, false);
        assert_eq!((all(&mut t), t.lost, t.before.len()), (String::new(), 1, 1));
        // the one that does not know it asks from time to time, and then all of it is read
        blind.of(me, false);
        assert_eq!(all(&mut blind), "{\"process_exec\":1}\n{\"process_exec\":2}\n");
        std::fs::write(d.0.join("pid"), "12\n").unwrap();
        assert_eq!((process(&d.0.join("pid")), process(&d.log()), process(&d.0.join("none"))), (Some(12), None, None));
    }

    /// As others_at_random() of kube_tests.rs: others have the log open too, and do at random what does not take a line away that was not read yet. Whatever that is, each line of
    /// Tetragon is read, and most of them once. ROUNDS=FROM-TO in the environment: other rounds than these.
    #[test]
    fn a_log_that_others_change_at_random() {
        use std::io::Write;
        let rounds = std::env::var("ROUNDS").ok().and_then(|r| r.split_once('-').map(|r| (r.0.parse().unwrap(), r.1.parse().unwrap()))).unwrap_or((0, 40));
        let (me, mut wrote, mut read) = (std::process::id() as i32, 0, 0);
        for round in rounds.0..rounds.1 {
            let mut seed = 0x9e37_79b9_7f4a_7c15u64.wrapping_mul(round + 1);
            let mut any = move |n: u64| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                (seed >> 11) % n.max(1)
            };
            let d = Dir::new(&format!("random-{}", round));
            let open = |append: bool| std::fs::OpenOptions::new().write(true).append(append).open(d.log()).unwrap();
            let mut tetragon = File::create(d.log()).unwrap();
            if any(2) == 0 {
                tetragon = open(true);
            }
            let mut t = Tail::open(&d.log()).unwrap();
            let (mut others, mut got, mut lines, mut did) = (Vec::<File>::new(), String::new(), Vec::new(), Vec::new());
            // all of them are one process here, so it is never seen that Tetragon is not in the file that has the name
            let look = |t: &mut Tail| {
                t.fled.closed(vec![me]);
                all(t)
            };
            let mut write = |f: &mut File| {
                lines.push(format!("{{\"process_exec\":{}}}", lines.len()));
                writeln!(f, "{}", lines.last().unwrap()).unwrap();
            };
            for n in 0..40 {
                let end = tetragon.stream_position().unwrap();
                let i = any(others.len() as u64) as usize;
                let what = any(16);
                did.push(what);
                // One that was full before anybody has read it is only counted (between()), and one that has not the name of the log, and nobody has open any more, is not
                // found: it is looked at before that
                if what == 11 || what == 12 && id_of(d.log()) != id_of(format!("/proc/self/fd/{}", tetragon.as_raw_fd())) {
                    got += &look(&mut t);
                }
                match what {
                    0..4 => (0..=any(3)).for_each(|_| write(&mut tetragon)),
                    4 | 5 => others.push(open(what == 5)),
                    // it goes somewhere: to the begin, to the place of Tetragon, or far behind it
                    6 if !others.is_empty() => _ = others[i].seek(SeekFrom::Start([0, end, end + any(3000), end + (1 << 30)][any(4) as usize])).unwrap(),
                    // what was not read is not written over, and what stands behind the last one who is seen is read a moment later (HOLD)
                    7 | 8 if !others.is_empty() => {
                        got += &look(&mut t);
                        t.before.iter_mut().for_each(|b| b.server.soon());
                        t.server.soon();
                        got += &look(&mut t);
                        others[i].write_all(["\n", "x", "{}\n", &"x\n".repeat(700), "\0\0", "{\"process_exit\":{}}\n"][any(6) as usize].as_bytes()).unwrap();
                    }
                    9 => open(true).set_len(std::fs::metadata(d.log()).unwrap().len() + 1 + any(1 << 20)).unwrap(),
                    10 if !others.is_empty() => _ = others.remove(i),
                    // it is full; or Tetragon is started again
                    11 => {
                        drop(tetragon);
                        std::fs::rename(d.log(), d.0.join(format!("tetragon-2026-01-31T10-00-{:02}.000.log", n))).unwrap();
                        tetragon = File::create(d.log()).unwrap();
                        write(&mut tetragon);
                    }
                    12 => tetragon = open(true),
                    13 => {
                        std::fs::rename(d.log(), d.0.join(format!("x{}", n))).unwrap();
                        let new = File::create(d.log()).unwrap();
                        if any(2) == 0 {
                            others.push(new);
                        }
                    }
                    14 => t.server.later(),
                    _ => {}
                }
                if any(3) > 0 {
                    got += &look(&mut t);
                }
            }
            for _ in 0..3 {
                t.before.iter_mut().for_each(|b| b.server.later());
                t.server.later();
                got += &look(&mut t);
            }
            // somebody else can have written something in front of it (Tetragon::line())
            let times = |l: &String| got.lines().filter(|g| g.ends_with(&l[..])).count();
            let lost: Vec<_> = lines.iter().filter(|l| times(l) == 0).collect();
            assert!(lost.is_empty(), "round {}: {:?} of {} after {:?}", round, lost, lines.len(), did);
            (wrote, read) = (wrote + lines.len(), read + lines.iter().map(times).sum::<usize>());
        }
        println!("{} lines, read {} times", wrote, read);
    }

    #[test]
    fn a_log_that_comes_later_and_a_line_without_end() {
        let d = Dir::new("later");
        let mut t = Tail::open(&d.log()).unwrap();
        assert_eq!(all(&mut t), "");
        d.add("one\n");
        assert_eq!(all(&mut t), "one\n");
        let long = "x".repeat(LONGEST + 10);
        d.add(&long);
        assert_eq!((all(&mut t).len(), t.lost), (0, 1));
        d.add(&long);
        d.add("\ntwo\n");
        let last = all(&mut t);
        assert_eq!((last.len(), last.ends_with("two\n"), t.lost, t.rest.len()), (4, true, 1, 0));
        assert!(Tetragon::on(&d.0.join("no such/tetragon.log")).is_err());
    }

    #[test]
    fn times() {
        assert_eq!((nanos("1970-01-01T00:00:00Z"), nanos("2000-02-29T00:00:01.5Z")), (Some(0), Some(951_782_401_500_000_000)));
        // date -d 2026-01-30T18:15:20Z +%s
        assert_eq!(nanos("2026-01-30T18:15:20.001042828Z"), Some(1_769_796_920_001_042_828));
        for bad in ["", "Z", "T", "2026-01-30T18:15:20", "2026-13-30T18:15:20Z", "2026-01-30T18:15:20.0010428289Z", "99999999999-01-30T18:15:20Z", "2026-01-30T18:15Z", "2026-01-30T18:15:20.-1Z", "0000-01-01T00:00:00Z"] {
            assert_eq!(nanos(bad), None, "{}", bad);
        }
    }

    #[test]
    fn a_program_that_is_gone() {
        let (e, lost) = events(&[EXEC]);
        let [(tid, What::Ran(b))] = &e[..] else { panic!("{:?}", e) };
        let (b, is) = (&b.0, b.1);
        let t = b.then.as_ref().unwrap();
        assert_eq!((*tid, lost, b.pid, &b.path[..], t.ppid, t.auid, t.ses), (4194305, 0, 4194305, &b"/usr/bin/whoami"[..], 43872, u32::MAX, u32::MAX));
        assert_eq!((&t.args[..], &t.comm[..], t.cut, t.file, &t.dir[..]), (&b"/usr/bin/whoami\0--version\0a b\0\0"[..], &b"whoami"[..], false, (0, 0), &b"/"[..]));
        assert_eq!(is, Is { group: 0, called: words(b"/usr/bin/whoami"), spaces: Spaces { mnt: 4026532500, pid: 4026532503, net: 4026532505, ipc: 4026532502, uts: 4026532501, cgroup: 4026532504 }, users: 0, bound: 1 | 1 << 1 | 1 << 21, seccomp: 0, terminal: false,
                            init: true, magic: OVERLAY, upper: true, changed: 0, root: (0, 0), maker_mnt: 0, by_kernel: false, ..Is::default() });
        // by the first process of a container, as criu(8) has made it; by one of a container in a container; by an engine
        let by = |of: &str| {
            let mut e: Value = serde_json::from_str(EXEC).unwrap();
            e["process_exec"]["parent"] = serde_json::from_str(of).unwrap();
            let is = told(1, &e["process_exec"]).1;
            (is.early, is.init)
        };
        assert_eq!((by(r#"{"pid":7,"in_init_tree":true,"ns":{"pid":{"inum":4026531836,"is_host":true}}}"#), by(r#"{"pid":7,"in_init_tree":true,"ns":{"pid":{"inum":4026532999}}}"#),
                    by(r#"{"pid":7,"in_init_tree":false,"ns":{"pid":{"inum":4026531836,"is_host":true}}}"#)), ((true, false), (false, true), (false, true)));
        // started by the same process
        let same = events(&[&EXEC.replace("43872", "4194305")]).0;
        assert!(matches!(&same[0].1, What::Ran(b) if b.0.then.as_ref().unwrap().ppid == 0));
    }

    /// What Tetragon writes for these arguments is read as these again.
    #[test]
    fn arguments_with_spaces() {
        for all in [&["-c", "sh /x y", "", "z"][..], &["a  b", " ", " c", "d ", "\"q\"", "x\"y", "\""], &["\"x", "y"], &["", ""], &[]] {
            let line = shown(all.iter().fold(b"x\0".to_vec(), |l, a| [&l[..], a.as_bytes(), b"\0"].concat()).as_slice());
            assert_eq!(arguments(&line), all, "{}", line);
        }
        // nobody can tell where these end
        assert_eq!((arguments(&shown(b"sh\0-c\0echo \"a b\" c\0")), arguments("\"x a\" \"b")), (["-c", "echo \"a b", "c\""].map(String::from).to_vec(), vec!["x a".to_string(), "\"b".into()]));
        // very many that begin with it take no longer
        let (line, began) = ("\"a ".repeat(200_000), Instant::now());
        assert!(arguments(&line).len() == 200_000 && began.elapsed() < Duration::from_secs(10));
    }

    /// A script that is called by a path that does not begin with "/": it is looked for from the directory that Tetragon tells.
    #[test]
    fn a_script_of_the_directory() {
        let d = std::env::temp_dir().join(format!("amod-dir-{}", std::process::id()));
        std::fs::create_dir_all(d.join("a b")).unwrap();
        std::fs::write(d.join("run it.sh"), "x").unwrap();
        let of = |cwd: Option<&str>, arguments: &str| {
            let mut v: Value = serde_json::from_str(EXEC).unwrap();
            let p = &mut v["process_exec"]["process"];
            (p["binary"], p["arguments"], p["cwd"]) = ("/bin/sh".into(), arguments.into(), cwd.map_or(Value::Null, |c| c.into()));
            let What::Ran(b) = events(&[&v.to_string()]).0.pop().unwrap().1 else { panic!() };
            let mut all = auditd_modular::procs::Procs::new();
            let (pid, at) = (b.0.pid, b.0.at);
            all.did(auditd_modular::starts::Did::Exec(Box::new(b.0)));
            all.at(pid, at).ran("/bin/sh").path
        };
        let own = d.to_str().unwrap();
        assert_eq!((of(Some(own), "run.sh"), of(Some(own), "\"run it.sh\" x")), (format!("{}/run.sh", own), format!("{}/run it.sh", own)));
        // not told: nobody knows where it is, and it is not taken for one of the root directory
        assert_eq!((of(None, "run.sh"), of(Some(""), "run.sh"), of(Some("/"), "run.sh")), ("run.sh".into(), "run.sh".into(), "/run.sh".into()));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_program_that_runs() {
        if std::fs::metadata("/proc/self/ns/mnt").is_err() {
            return;
        }
        let mut v: Value = serde_json::from_str(EXEC).unwrap();
        let me = std::process::id();
        let p = &mut v["process_exec"]["process"];
        let exe = std::fs::read_link("/proc/self/exe").unwrap();
        p["pid"] = me.into();
        p["binary"] = exe.to_str().unwrap().into();
        p["ns"]["mnt"]["inum"] = std::fs::metadata("/proc/self/ns/mnt").unwrap().ino().into();
        p["arguments"] = shown(&small("/proc/self/cmdline").unwrap()).into();
        let of = |v: &Value| match events(&[&v.to_string()]).0.pop().unwrap().1 {
            What::Ran(b) => *b,
            e => panic!("{:?}", e),
        };
        let (b, is) = of(&v);
        let t = b.then.unwrap();
        assert_eq!((t.file, t.ppid as u32, &b.path[..]), (kernel_id("/proc/self/exe").unwrap(), std::os::unix::process::parent_id(), exe.as_os_str().as_bytes()));
        assert_eq!((t.from, t.root, t.uid, is.init), (stat_field(&small("/proc/self/stat").unwrap(), 48).unwrap(), kernel_id("/").unwrap(), unsafe { libc::getuid() }, me == 1));
        let kind = |p: &str| {
            let mut s: libc::statfs = unsafe { std::mem::zeroed() };
            assert_eq!(unsafe { libc::statfs(std::ffi::CString::new(p).unwrap().as_ptr(), &mut s) }, 0);
            Some(s.f_type as u64).filter(|m| [OVERLAY, libc::TMPFS_MAGIC as u64].contains(m)).unwrap_or(0)
        };
        let m = std::fs::metadata(&exe).unwrap();
        assert_eq!((is.magic, is.changed, is.root), (kind("/proc/self/exe"), m.ctime() * 1_000_000_000 + m.ctime_nsec(), t.root));
        // a mount that is not in the list, and a file that is not there
        let q = quiet("/proc/self/exe").unwrap();
        assert_eq!((q.1.1, on_mounts(q, &[]).1, quiet("/proc/self/no such")), (t.file.1, None, None));
        // one that says nothing to others; and the number that the kernel has for the file system
        assert_eq!(on_mounts((None, (0, 0), i64::MAX), &[]), ((0, 0), Some(0), i64::MAX));
        let on = |line: &str| on_mounts((Some(36), (5, 6), 7), &[crate::image::mount(line).unwrap()]);
        assert_eq!([on("36 35 0:50 / / rw - overlay o rw"), on("36 35 0:51 / / rw - tmpfs x rw"), on("36 35 0:52 / / rw - btrfs /dev/a rw"), on("37 35 0:50 / / rw - overlay o rw")],
                   [((50, 6), Some(OVERLAY), 7), ((51, 6), Some(TMPFS), 7), ((52, 6), Some(0), 7), ((5, 6), None, 7)]);
        // a script: its interpreter is what runs
        let mut script = v.clone();
        script["process_exec"]["process"]["binary"] = "/etc/passwd".into();
        assert_eq!(of(&script).0.path, exe.as_os_str().as_bytes());
        // the same number, but another program by now
        v["process_exec"]["process"]["arguments"] = "other".into();
        let (b, is) = of(&v);
        assert_eq!((b.then.unwrap().file, is.magic, is.upper), ((0, 0), OVERLAY, true));
        // too many arguments for Tetragon: it is the file at this path, or in a directory that is not known one of this name
        let p = |binary: &str| {
            let mut v = v.clone();
            v["process_exec"]["process"]["arguments"] = UNKNOWN.into();
            v["process_exec"]["process"]["binary"] = binary.into();
            let (b, is) = of(&v);
            (String::from_utf8(b.path).unwrap(), b.then.unwrap().file != (0, 0), is.magic, is.name())
        };
        let (own, name) = (exe.to_str().unwrap(), exe.file_name().unwrap().to_str().unwrap());
        assert_eq!(p(own), (own.into(), true, kind("/proc/self/exe"), Is { called: words(own.as_bytes()), ..Is::default() }.name()));
        assert_eq!(p(&format!("{}/{}", UNKNOWN, name)), (own.into(), true, kind("/proc/self/exe"), String::new()));
        assert_eq!((p("/tmp/other"), p(&format!("{}/other", UNKNOWN))), (("/tmp/other".into(), false, OVERLAY, "/tmp/other".into()), ("other".into(), false, 0, String::new())));
    }

    /// Who has another root directory has only the mounts below that in his list.
    #[test]
    fn a_mount_outside_of_the_root_directory() {
        let d = std::env::temp_dir().join(format!("amod-outside-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let of = |pid: i32| {
            let line = serde_json::json!({"process": {"pid": pid, "cwd": "/", "binary": "/x", "arguments": shown(&small("/proc/self/cmdline").unwrap()), "ns": {"mnt": {"inum": crate::table::spaces_of(pid).mnt}, "pid": {"inum": 9}}}, "parent": {"pid": 1}});
            let (mut b, mut is) = told(5, &line);
            seen(&mut b, &mut is, &line["process"]);
            assert_ne!(b.then.unwrap().file, (0, 0));
            (is.mount, is.magic == OVERLAY)
        };
        let me = std::process::id() as i32;
        let id = quiet("/proc/self/exe").unwrap().0.unwrap();
        assert_eq!(of(me).0, 0);
        if let Some(there) = crate::image::below_root(d.to_str().unwrap(), of) {
            assert_eq!(there, (id, true));
        }
        std::fs::remove_dir(&d).unwrap();
    }

    /// A program in memory that runs, or a deleted one. What its line says of its arguments is what it wants: its own number says whether it is that one.
    #[test]
    fn a_file_without_a_name() {
        let me = std::process::id() as i32;
        let host = crate::table::spaces_of(me);
        let dash = std::fs::canonicalize("/bin/sh").unwrap();
        let (memory, deleted) = (unsafe { File::from_raw_fd(libc::memfd_create(c"x".as_ptr(), 0)) }, std::env::temp_dir().join(format!("amod-nameless-{}", me)));
        std::io::copy(&mut File::open(&dash).unwrap(), &mut &memory).unwrap();
        std::fs::copy(&dash, &deleted).unwrap();
        // opened again for reading only, and closed when a program starts, as std does it: the descriptor is not there any more in the new program
        let files = [File::open(format!("/proc/self/fd/{}", memory.as_raw_fd())).unwrap(), File::open(&deleted).unwrap()];
        std::fs::remove_file(&deleted).unwrap();
        drop(memory);
        for (f, name) in files.iter().zip(["/memfd:x", deleted.to_str().unwrap()]) {
            let by = format!("/proc/self/fd/{}", f.as_raw_fd());
            let mut c = std::process::Command::new(&by).arg("-s").arg("ab").stdin(std::process::Stdio::piped()).spawn().unwrap();
            // its arguments are there a little later than itself
            let until = Instant::now() + Duration::from_secs(10);
            while shown(&small(&format!("/proc/{}/cmdline", c.id())).unwrap()) != "-s ab" && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(5));
            }
            let ino = f.metadata().unwrap().ino();
            let is = |pid: u32, ino: u64, arguments: &str| {
                let line = serde_json::json!({"process": {"pid": pid, "cwd": "/", "binary": format!("/dev/fd/{}", f.as_raw_fd()), "arguments": arguments, "flags": "execve clone", "ns": {"mnt": {"inum": host.mnt}, "pid": {"inum": 9}},
                    "binary_properties": {"file": {"inode": {"number": ino.to_string(), "links": 0}}}}, "parent": {"pid": 1}});
                let (mut b, mut is) = told(5, &line);
                seen(&mut b, &mut is, &line["process"]);
                assert!(is.unlinked);
                (String::from_utf8(b.path).unwrap(), is.magic, is.changed == i64::MAX)
            };
            // it is the one, also when it has written over its arguments, when they are no text, and when they are too many for Tetragon
            let own = is(c.id(), ino, "-s ab");
            assert_eq!((&own.0[..], own.2), (name, false));
            assert!(own.1 == TMPFS || name != "/memfd:x");
            assert_eq!(["-s cd", "-s \u{fffd}", UNKNOWN].map(|a| is(c.id(), ino, a)), [own.clone(), own.clone(), own.clone()]);
            // the kernel has another number for it than stat(2)
            assert_eq!(is(c.id(), ino + 1, "-s ab"), own);
            // another program by now, and nobody any more
            let gone = (format!("/dev/fd/{}", f.as_raw_fd()), TMPFS, true);
            assert_eq!((is(c.id(), ino + 1, "-s cd"), is(4194303, ino, "-s ab")), (gone.clone(), gone));
            c.kill().unwrap();
            c.wait().unwrap();
        }
        assert_eq!(["/dev/fd/3", "/proc/self/fd/3", "/proc/7/task/8/fd/3", "/tmp/fd/3", "/proc/self/exe"].map(by_descriptor), [true, true, true, false, false]);
    }

    /// A program whose name ends like the mark of the kernel, and one without that beside it.
    #[test]
    fn a_name_that_ends_like_the_mark() {
        let me = std::process::id() as i32;
        let d = std::env::temp_dir().join(format!("amod-called-{}", me));
        std::fs::create_dir_all(&d).unwrap();
        let (path, other) = (d.join("sh (deleted)"), d.join("sh"));
        for p in [&path, &other] {
            std::fs::copy("/bin/sh", p).unwrap();
        }
        let ino = std::fs::metadata(&path).unwrap().ino();
        let mut c = std::process::Command::new(&path).arg("-s").arg("ab").stdin(std::process::Stdio::piped()).spawn().unwrap();
        let until = Instant::now() + Duration::from_secs(10);
        while shown(&small(&format!("/proc/{}/cmdline", c.id())).unwrap()) != "-s ab" && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        let of = || {
            let line = serde_json::json!({"process": {"pid": c.id(), "cwd": "/", "binary": path, "arguments": "-s ab", "flags": "execve clone", "ns": {"mnt": {"inum": crate::table::spaces_of(me).mnt}, "pid": {"inum": 9}}}, "parent": {"pid": 1}});
            let (mut b, mut is) = told(5, &line);
            seen(&mut b, &mut is, &line["process"]);
            (PathBuf::from(std::ffi::OsStr::from_bytes(&b.path)), b.then.unwrap().file.1)
        };
        assert_eq!(of(), (path.clone(), ino));
        // now it is the mark: the file is gone, and nobody knows it by the name that is left
        std::fs::remove_file(&path).unwrap();
        assert_eq!(std::fs::read_link(format!("/proc/{}/exe", c.id())).unwrap(), d.join("sh (deleted) (deleted)"));
        assert_eq!(of(), (path.clone(), ino));
        c.kill().unwrap();
        c.wait().unwrap();
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// The longest line that there can be, after others and before others.
    #[test]
    fn a_program_with_very_long_arguments() {
        let d = Dir::new("long");
        let mut t = Tail::open(&d.log()).unwrap();
        // Tetragon tells ten pieces of 32736 bytes (data_event.h, data_msg.h), and protojson has six letters for a control character
        let args = "\\u0001".repeat(10 * 32736);
        for (own, parent) in [("a", "a"), (&args[..], "a"), (&args[..], &args[..])] {
            let line = format!("{{\"process_exec\":{{\"process\":{{\"pid\":7,\"binary\":\"/tmp/x\",\"arguments\":\"{}\"}},\"parent\":{{\"pid\":7,\"arguments\":\"{}\"}}}}}}\n", own, parent);
            assert!(line.len() < LONGEST / 2);
            for before in [0, 100_000] {
                d.add(&"x\n".repeat(before));
                d.add(&line);
                d.add("after\n");
                let all = all(&mut t);
                assert_eq!((all.len(), all.ends_with("after\n"), t.lost), (2 * before + line.len() + 6, true, 0));
            }
        }
        // turned over in the middle of such a line: the rest of the old file is read as well
        let line = format!("{}\n", args.repeat(2));
        d.add(&line);
        std::fs::rename(d.log(), d.0.join("tetragon-2026-01-31T10-00-00.000.log")).unwrap();
        d.add("new\n");
        assert_eq!((all(&mut t).len(), t.lost), (line.len() + 4, 0));
    }

    /// The kernel says that a program has started, and Tetragon does not.
    #[test]
    fn a_start_that_nobody_tells() {
        let d = Dir::new("untold");
        let mut t = Tetragon::on(&d.log()).unwrap();
        let now = starts::now();
        let old = now.saturating_sub(LATE + 1_000_000_000);
        let line = |pid: &str| EXEC.replace("4194305", pid);
        t.begun = [(old, 4194301), (old + 1, 4194302), (old + 2, 4194301), (old + 3, 4194303), (now, 4194304)].into();
        // one line for each of these, one of a program that the tracepoint did not tell, and one of a process that ran before Tetragon
        let mut out = Vec::new();
        for l in [line("4194301"), line("4194302"), line("4194299"), line("4194303").replace("execve rootcwd clone", "procFS auid")] {
            t.line(l.as_bytes(), 0, &mut out);
        }
        assert_eq!(t.begun, [(old + 2, 4194301), (old + 3, 4194303), (now, 4194304)]);
        let mut heard = Vec::new();
        t.rest(&mut heard);
        assert_eq!((heard.iter().map(|e| (e.at, e.tid, e.what == What::Untold)).collect::<Vec<_>>(), t.begun.len()), (vec![(old + 2, 4194301, true), (old + 3, 4194303, true)], 1));
    }

    #[test]
    fn policies_that_are_taken_away() {
        let look = |known: &[&'static str], all: &[&[&'static str]]| {
            let mut a = Absent { known: known.to_vec(), last: Vec::new() };
            all.iter().map(|now| a.look(now.to_vec())).map(|(gone, never)| format!("{}|{}", gone.join(","), never.join(","))).collect::<Vec<_>>()
        };
        // one that this kernel cannot load; one is taken away
        assert_eq!(look(&["notify"], &[&["notify"], &["open", "notify"], &["open", "notify"]]), ["|", "|", "open|"]);
        // Tetragon is started again: they come one after the other
        assert_eq!(look(&["notify"], &[&["spaces", "open", "notify"], &["open", "notify"], &["notify"], &["notify"]]), ["|", "|", "|", "|"]);
        // it is gone
        assert_eq!(look(&[], &[&[NONE], &[NONE]]), ["|", "tetragon|"]);
        // it was not there, and comes: what it does not have then was never there, and all others are expected from now on
        assert_eq!(look(&[NONE], &[&[NONE], &["open", "notify"], &["notify"], &["notify"], &["notify"], &["open", "notify"], &["open", "notify"]]), ["|", "|", "|", "|notify", "|", "|", "open|"]);
        // one that came later is expected as well
        assert_eq!(look(&["open"], &[&[], &["open"], &["open"]]), ["|", "|", "open|"]);
    }

    #[test]
    fn a_control_group_that_is_not_told() {
        let d = Dir::new("throttled");
        let mut t = Tetragon::on(&d.log()).unwrap();
        let start = |name: &str| serde_json::json!({"process_throttle": {"type": "THROTTLE_START", "cgroup": name}, "time": "2026-01-30T18:15:20Z"}).to_string();
        let docker = format!("docker-{}.scope", ID64);
        for name in [format!("{}\0\0\0", docker), docker.clone(), "a\nb".into(), "1".into(), "2".into(), "3".into(), "4".into()] {
            t.line(start(&name).as_bytes(), 0, &mut Vec::new());
        }
        assert_eq!((t.lost, t.notes(), t.notes().len()), (7, vec![format!("ALERT tetragon throttled group=\"{}\"", docker), "ALERT tetragon throttled group=610A62".into(), "ALERT tetragon throttled group=\"1\"".into(),
                   "ALERT tetragon throttled group=\"2\"".into(), "ALERT tetragon throttled group=\"3\"".into()], 0));
    }

    #[test]
    fn what_probes_tell() {
        let one = |policy: &str, f: &str, args: &str, answer: &str| events(&[&probe(policy, f, args, answer)]).0.pop();
        let refused = r#","return":{"int_arg":-1}"#;
        let u = |l: &str, v: u32| format!(r#"{{"uint_arg":{},"label":"{}"}}"#, v, l);
        let s = |l: &str, v: &str| format!(r#"{{"string_arg":"{}","label":"{}"}}"#, v, l);
        let at = |l: &str, v: &str| format!(r#"{{"path_arg":{{"path":"{}","permission":"-rw-r--r--"}},"label":"{}"}}"#, v, l);
        let long = |l: &str, v: &str| format!(r#"{{"size_arg":"{}","label":"{}"}}"#, v, l);
        let root = |ino: &str| one("auditd-modular-root", "security_path_chroot", &[u("dev", 8), long("ino", ino)].join(","), "");
        assert_eq!((root("2"), root("3")), (Some((63067, What::Root { pivot: false })), None));
        assert_eq!(one("auditd-modular-disk", "blkdev_open", &[u("rdev", 8 << 20), u("mode", 3)].join(","), refused), Some((63067, What::Disk { rdev: 8 << 20, block: true, write: true, error: Some(1) })));
        let mount = [s("dev", "/dev/sda1"), r#"{"error_arg":{"message":"no"},"label":"type"}"#.into(), long("flags", "4096")].join(",");
        assert_eq!((one("auditd-modular-mount", "security_sb_mount", &mount, "").unwrap().1, one("auditd-modular-mount", "security_sb_mount", &[mount.clone(), at("to", "/mnt/a/b/c")].join(","), "").unwrap().1),
                   (What::Mount { from: "/dev/sda1".into(), to: Names::default(), flags: 4096 }, What::Mount { from: "/dev/sda1".into(), to: names("/a/b/c"), flags: 4096 }));
        assert_eq!(one("auditd-modular-mount", "__ia32_sys_mount_setattr", "", "").unwrap().1, What::Attributes { path: String::new(), error: None });
        assert_eq!(one("auditd-modular-mount", "vfs_get_tree", &[s("fs", "proc"), s("src", "none")].join(","), r#","return":{"int_arg":0}"#).unwrap().1, What::System { kind: "proc".into(), from: "none".into(), error: Some(0), dev: None });
        assert_eq!(one("auditd-modular-mount", "security_move_mount", &[s("from", "cron.d"), s("from_up", "etc"), u("dev", 8), at("to", "/mnt/a/b/c")].join(","), "").unwrap().1,
                   What::Attach { from: Names { name: "cron.d".into(), up: "etc".into(), up2: "/".into() }, to: names("/a/b/c"), dev: 8, mnt: 0 });
        assert_eq!((one("auditd-modular-mount", "security_sb_remount", &[s("fs", "cgroup"), s("src", "cgroup")].join(","), "").unwrap().1, one("auditd-modular-mount", "__x64_sys_mount_setattr", &s("path", "/sys"), "").unwrap().1),
                   (What::Again { kind: "cgroup".into(), from: "cgroup".into() }, What::Attributes { path: "/sys".into(), error: None }));
        // an open file with the number 5
        assert_eq!(one("auditd-modular-handle", "__x64_sys_open_by_handle_at", "", r#","return":{"int_arg":5}"#).unwrap().1, What::Handle { error: Some(0) });
        assert_eq!(one("auditd-modular-trace", "security_ptrace_access_check", &format!("{},{},{}", r#"{"int_arg":77,"label":"child"}"#, u("mnt", 9), u("mode", 18)), "").unwrap().1, What::Trace { child: 77, mnt: 9 });
        assert_eq!(one("auditd-modular-users", "create_user_ns", "", "").unwrap().1, What::Users);
        let n = |p: &str| names(p);
        let f = |did, path: &str, to: Option<&str>, magic| What::File { did, file: n(path), to: to.map_or(Names::default(), n), id: (43, 0), magic, dir: 0, outside: false };
        assert_eq!((n("/etc/cron.d/x"), n("/x")), (Names { name: "x".into(), up: "cron.d".into(), up2: "etc".into() }, Names { name: "x".into(), up: "/".into(), up2: "/".into() }));
        let named = |path: &str| [at("path", path), u("dev", 43), u("mode", 1), long("magic", "2035054128")].join(",");
        assert_eq!(one("auditd-modular-open", "security_file_open", &named("/etc/shadow"), "").unwrap().1, f(Did::Read, "/etc/shadow", None, OVERLAY));
        assert_eq!(one("auditd-modular-open", "security_file_open", &named("/home/a/.aws/credentials").replace(":1,", ":2,"), "").unwrap().1, f(Did::Write, "/a/.aws/credentials", None, OVERLAY));
        assert_eq!(one("auditd-modular-open", "security_file_open", &named("/home/a/.aws/credentials").replace(":1,", ":3,"), "").unwrap().1, f(Did::Read, "/a/.aws/credentials", None, OVERLAY));
        assert_eq!(one("auditd-modular-change", "security_inode_unlink", &named("/shadow"), "").unwrap().1, f(Did::Delete, "/shadow", None, OVERLAY));
        let to = [named("/etc/passwd+"), at("to", "/etc/passwd")].join(",");
        assert_eq!(one("auditd-modular-change", "security_inode_rename", &to, "").unwrap().1, f(Did::Rename, "/etc/passwd+", Some("/etc/passwd"), OVERLAY));
        assert_eq!(one("auditd-modular-change", "security_inode_link", &to, "").unwrap().1, f(Did::Link, "/etc/passwd+", Some("/etc/passwd"), OVERLAY));
        assert_eq!(one("auditd-modular-exchange", "security_inode_rename", &to, "").unwrap().1, f(Did::Exchange, "/etc/passwd+", Some("/etc/passwd"), OVERLAY));
        let link = [s("old", "../tmp/x y"), at("to", "/etc/cron.d/x"), u("dev", 43)].join(",");
        assert_eq!(one("auditd-modular-change", "security_inode_symlink", &link, "").unwrap().1,
                   What::File { did: Did::Symlink, file: Names { name: "../tmp/x y".into(), ..Names::default() }, to: n("/etc/cron.d/x"), id: (43, 0), magic: 0, dir: 0, outside: false });
        assert_eq!(one("auditd-modular-cut-idmap", "security_inode_setattr", &named("/var/log/syslog"), "").unwrap().1, f(Did::Cut, "/var/log/syslog", None, OVERLAY));
        assert_eq!((one("auditd-modular-socket", "security_unix_stream_connect", &[s("path", "/run/docker.sock"), u("dev", 43)].join(","), "").unwrap().1, one("auditd-modular-memory", "open_port", "", "").unwrap().1),
                   (What::Socket { path: "/run/docker.sock".into(), by: 0, dev: 43, root: true }, What::Memory));
        assert_eq!(one("auditd-modular-notify", "security_path_notify", &[at("path", "/host"), u("type", 2)].join(","), "").unwrap().1, What::Notify { group: -1, path: "/host".into(), error: None });
        // of somebody else
        assert_eq!(one("open", "security_file_open", &named("/etc/shadow"), ""), None);
    }

    #[test]
    fn three_events_are_one_change() {
        let part = |a: &str, b: &str, n: u32| {
            let v = [("o_", a, 1), ("n_", a, n), ("o_", b, 1), ("n_", b, 1)].map(|(side, l, v)| format!(r#"{{"uint_arg":{},"label":"{}{}"}}"#, v, side, l));
            probe("auditd-modular-spaces", "switch_task_namespaces", &v.join(","), "")
        };
        let (a, b, c) = (part("mnt", "pid", 5), part("net", "ipc", 1), part("uts", "cgroup", 1));
        let old = Spaces { mnt: 1, pid: 1, net: 1, ipc: 1, uts: 1, cgroup: 1 };
        let whole = (63067, What::Spaces { from: Box::new(old), to: Box::new(Spaces { mnt: 5, ..old }), root: (0, 0) });
        assert_eq!(events(&[&a, &b, &c]).0, [whole.clone()]);
        assert_eq!(events(&[&a, &b, &c, &a, &b, &c]).0, [whole.clone(), whole.clone()]);
        assert_eq!(events(&[&a, &b]).0, []);
        // one part did not come
        let half = What::Spaces { from: Box::new(Spaces { uts: 0, cgroup: 0, ..old }), to: Box::new(Spaces { mnt: 5, uts: 0, cgroup: 0, ..old }), root: (0, 0) };
        assert_eq!(events(&[&a, &b, &a, &b, &c]).0, [(63067, half), whole]);
    }

    #[test]
    fn what_is_lost_and_what_is_no_line_of_tetragon() {
        assert_eq!(events(&[r#"{"rate_limit_info":{"number_of_dropped_process_events":"12"},"time":"2026-01-30T18:15:20Z"}"#, r#"{"process_throttle":{"type":"THROTTLE_START","cgroup":"x"}}"#, r#"{"process_throttle":{"type":"THROTTLE_STOP"}}"#]), (vec![], 13));
        // a process that ran before Tetragon: hundreds of lines count as one
        let before = EXEC.replace("execve rootcwd clone", "procFS auid");
        assert_eq!(events(&[&before, &before, &before]), (vec![], 1));
        // "enable-process-ns" is off
        assert_eq!(events(&[&EXEC.replace("\"ns\"", "\"no\"")]), (vec![], 1));
        assert_eq!(events(&["", "{", "nonsense"]).1, 3);
        // Somebody else has written something without an end into the log, and Tetragon goes on behind that: the rest of the line is an event all the same
        let one = probe("auditd-modular-root", "security_path_chroot", r#"{"uint_arg":8,"label":"dev"},{"size_arg":"2","label":"ino"}"#, "");
        let root = (63067, What::Root { pivot: false });
        assert_eq!(events(&[&one]), (vec![root.clone()], 0));
        let begins = String::from_utf8(EVENT.to_vec()).unwrap();
        for before in ["x", "\0\0", "{", &begins, &begins.repeat(TRIES - 1), &EXEC[..EXEC.len() - 2]] {
            assert_eq!(events(&[&format!("{}{}", before, one)]), (vec![root.clone()], 1), "{}", before);
        }
        // ... but it is not looked for without end, and what stands behind it makes it none
        for bad in [format!("{}{}", begins.repeat(TRIES + 1), one), format!("x{}x", one), format!("{}{}", one, one)] {
            assert_eq!(events(&[&bad]).0.len(), bad.ends_with(&one) as usize * bad.starts_with(&one) as usize, "{}", bad);
        }
        // no value of a line may stop the watcher
        for bad in ["null", "1", "[]", "{}", r#"{"process_exec":null}"#, r#"{"process_exec":{}}"#, r#"{"process_kprobe":{"policy_name":"auditd-modular-open","args":{"a":1}}}"#, r#"{"process_kprobe":{"policy_name":"auditd-modular-spaces","args":[1,null,{"label":"n_mnt"}]}}"#] {
            events(&[bad]);
        }
        for i in 0..EXEC.len() {
            events_of_half(&EXEC[..i]);
        }
    }

    fn events_of_half(l: &str) {
        assert!(serde_json::from_str::<Value>(l).is_err());
    }

    /// Every value of a line, in turn, as something that it should not be: nothing may stop the watcher.
    #[test]
    fn odd_values() {
        fn paths(v: &Value, at: String, out: &mut Vec<String>) {
            out.push(at.clone());
            match v {
                Value::Object(o) => o.iter().for_each(|(k, v)| paths(v, format!("{}/{}", at, k), out)),
                Value::Array(a) => a.iter().enumerate().for_each(|(i, v)| paths(v, format!("{}/{}", at, i), out)),
                _ => {}
            }
        }
        let file = probe("auditd-modular-open", "security_file_open", r#"{"path_arg":{"path":"/etc/shadow"},"label":"path"},{"uint_arg":43,"label":"dev"},{"uint_arg":1,"label":"mode"}"#, "");
        let parts = probe("auditd-modular-spaces", "switch_task_namespaces", r#"{"uint_arg":1,"label":"o_mnt"},{"uint_arg":2,"label":"n_mnt"}"#, r#","return":{"int_arg":-9223372036854775808}"#);
        let d = Dir::new("odd");
        let mut t = Tetragon::on(&d.log()).unwrap();
        for line in [EXEC, &file, &parts] {
            let whole: Value = serde_json::from_str(line).unwrap();
            let mut all = Vec::new();
            paths(&whole, String::new(), &mut all);
            for at in all {
                for odd in ["null", "-1", "18446744073709551615", "1e300", "true", "[[]]", "{\"a\":{}}", "\"\"", "\"/\"", "\"-9223372036854775808\"", "\"\\u0000\\n\\\" ../..\u{fffd}\"", "\"2026-02-31T23:59:60.999999999Z\""] {
                    let mut v = whole.clone();
                    *v.pointer_mut(&at).unwrap() = serde_json::from_str(odd).unwrap();
                    t.line(v.to_string().as_bytes(), 0, &mut Vec::new());
                }
            }
        }
    }

    #[test]
    fn what_the_kernel_told_waits_for_the_log() {
        let d = Dir::new("queue");
        let mut t = Tetragon::on(&d.log()).unwrap();
        t.queue = [30, 10, 20].map(|at| Event { at, tid: 1, what: What::Gone { tid: 1 } }).to_vec();
        let at = |v: Vec<Event>| v.iter().map(|e| e.at).collect::<Vec<_>>();
        assert_eq!((at(t.due(20)), at(t.due(20)), at(t.due(u64::MAX))), (vec![10, 20], vec![], vec![30]));
        t.queue = (0..WAITING as u64 + 3).map(|at| Event { at, tid: 1, what: What::Gone { tid: 1 } }).collect();
        assert_eq!((at(t.due(0)), t.queue.len()), (vec![0, 1, 2], WAITING));
        // the whole way, through the log; the first look finds that there is one now
        d.add(&format!("{}\n", probe("auditd-modular-users", "create_user_ns", "", "")));
        t.queue.clear();
        assert!(t.heard().is_empty() && t.more);
        let e = t.heard();
        assert_eq!((e.len(), t.missed(), t.newest), (1, false, e[0].at));
        d.add("{\n");
        assert_eq!((t.heard().len(), t.missed(), t.overruns()), (0, true, 1));
        assert!(!t.missed());
    }

    #[test]
    fn an_end_waits_for_late_lines() {
        let gone = |at, tid| Event { at, tid, what: What::Gone { tid } };
        let born = |at, new| Event { at, tid: 1, what: What::Born { new, maker: 1, flags: 0, group: 0, mnt: 0 } };
        let users = |at, tid| Event { at, tid, what: What::Users };
        let mut e = Ended::default();
        let mut go = |mut all: Vec<Event>, until| {
            e.hold(&mut all, until);
            (all.iter().map(|e| (e.at, e.tid, matches!(e.what, What::Gone { .. }))).collect::<Vec<_>>(), e.order.len(), e.at.len())
        };
        // what 7 did before its end comes after a newer line
        assert_eq!(go(vec![gone(10, 7), users(12, 8)], 5), (vec![(12, 8, false)], 1, 1));
        assert_eq!(go(vec![users(9, 7)], 9), (vec![(9, 7, false)], 1, 1));
        assert_eq!(go(vec![], 10), (vec![(10, 7, true)], 0, 0));
        // the number is given out again before that: the end is that of the old one
        assert_eq!(go(vec![gone(20, 7), born(21, 7)], 15), (vec![(21, 1, false)], 1, 0));
        assert_eq!(go(vec![gone(22, 7)], 21), (vec![], 1, 1));
        assert_eq!(go(vec![], 22), (vec![(22, 7, true)], 0, 0));
        // a start that is older says nothing about it
        assert_eq!(go(vec![gone(30, 7)], 0).2, 1);
        assert_eq!(go(vec![born(29, 7)], 0).2, 1);
        // a thread that runs a program takes the number of the first one
        let mut ran = events(&[EXEC]).0;
        let ran = Event { at: 41, tid: 4194305, what: ran.pop().unwrap().1 };
        assert_eq!(go(vec![gone(40, 4194305), ran], 40), (vec![(41, 4194305, false), (30, 7, true)], 0, 0));
        // a group that is removed, and what ran in it is told later; one with this name that is made meanwhile, and the end of the old one comes before it
        let mut e = Ended::default();
        let group = |at, name: &str, made| Event { at, tid: 1, what: What::Group { id: at, path: name.into(), made, one: true } };
        let mut go = |mut all: Vec<Event>, until| {
            e.hold(&mut all, until);
            all.iter().map(|e| (e.at, matches!(e.what, What::Group { made: false, .. }))).collect::<Vec<_>>()
        };
        assert_eq!(go(vec![group(10, "/a", false), group(11, "/b", false), users(12, 8)], 5), [(12, false)]);
        assert_eq!(go(vec![users(9, 7), group(13, "/b", true), users(14, 8)], 9), [(9, false), (11, true), (13, false), (14, false)]);
        assert_eq!((go(vec![group(15, "/b", false)], 10), go(vec![], 14), go(vec![], 15)), (vec![(10, true)], vec![], vec![(15, true)]));
        assert_eq!(go((0..WAITING as u64 + 2).map(|at| group(at, &at.to_string(), false)).collect(), 0).len(), 2);
        let mut e = Ended::default();
        let mut go = |mut all: Vec<Event>, until| {
            e.hold(&mut all, until);
            (all.iter().map(|e| (e.at, e.tid, matches!(e.what, What::Gone { .. }))).collect::<Vec<_>>(), e.order.len(), e.at.len())
        };
        // not without end
        let n = WAITING as u64 + 3;
        assert_eq!((go((0..n).map(|at| gone(at, at as i32)).collect(), 0).0.len(), e.order.len(), e.at.len()), (3, WAITING, WAITING));
    }

    #[test]
    fn a_tetragon_that_is_gone() {
        let d = Dir::new("runs");
        let (dir, pid) = (d.0.join("tetragon"), d.0.join("tetragon.pid"));
        let on = || runs(&[&d.0.join("other"), &dir], &pid);
        assert!(!on());
        std::fs::create_dir(&dir).unwrap();
        // no file with its number: it is in a container
        assert!(on());
        std::fs::write(&pid, format!("{}\n", std::process::id())).unwrap();
        assert!(on());
        // killed: more than any number a process can have
        std::fs::write(&pid, "4194999").unwrap();
        assert!(!on());
    }

    #[test]
    fn control_groups() {
        let mut g = Groups::default();
        let docker = &ID64[..ID];
        // version 1: one number for all trees, and for what is below
        let (path, below) = (format!("/docker/{}", ID64), format!("/docker/{}/init.scope", ID64));
        let k = (OWN | 1, path.clone());
        assert_eq!((g.own(&path), g.own(&below), g.own("/user.slice")), (Some(k.clone()), Some(k), None));
        assert_eq!(g.of(None, docker, 1), (OWN | 1, Some(path.clone())));
        assert_eq!(g.of(Some(format!("12:pids:{}\n1:name=systemd:/x\n0::/\n", path).as_bytes()), "", 1), (OWN | 1, Some(path.clone())));
        // version 2 in the same host: another number, and the first one stays
        assert_eq!((g.one(&path, 77), g.one(&below, 78), g.of(None, docker, 1).0), (77, 78, OWN | 1));
        let mut g = Groups::default();
        g.one(&path, 77);
        assert_eq!((g.of(None, docker, 1), g.of(None, "", 1), g.of(Some(b"0::/user.slice\n"), docker, 1)), ((77, None), (0, None), (0, None)));
        // the runtime puts a process in, and its children are there as well
        g.moved(5, &path, 77);
        assert_eq!((g.born(6, 5), g.born(7, 6), g.born(8, 1)), (77, 77, 0));
        g.moved(6, "/user.slice", 3);
        assert_eq!((g.born(9, 6), g.born(10, 7)), (0, 77));
        // crun(1) puts the first process into a group below that of the container. It has ended when its line comes, and Tetragon does not know its container
        g.moved(20, &below, 78);
        assert_eq!(g.of(None, "", 20), (78, None));
        g.ended(20);
        assert_eq!((g.of(None, "", 20), g.of(None, "", 21).0, g.of(Some(b"0::/user.slice\n"), "", 20).0), ((78, None), 0, 0));
        // the next one with this number
        assert_eq!((g.born(20, 1), g.of(None, "", 20).0), (0, 0));
        let (own, _) = g.own(&path).unwrap();
        g.moved(20, &path, own);
        g.ended(20);
        assert_eq!(g.of(None, "", 20), (own, Some(path.clone())));
        (30..30 + 3 * MANY as i32).for_each(|i| {
            g.moved(i, &below, 78);
            g.ended(i);
        });
        assert!(g.left.iter().all(|l| l.len() <= MANY) && g.of(None, "", 29 + 3 * MANY as i32).0 == 78 && g.of(None, "", 30).0 == 0);
        // not without end
        for i in 0..MANY + 10 {
            g.own(&format!("/docker/{:08x}{:056x}", i, 0));
            g.moved(i as i32, &path, 77);
        }
        assert!(g.known.len() == MANY && g.order.len() == MANY && g.inside.len() <= MANY);
    }

    #[test]
    fn tracepoints() {
        // /sys/kernel/tracing/events/cgroup/cgroup_attach_task/format (lab, Linux 7.0), without what is not read; the fields are those of Linux 4.18
        const ATTACH: &str = "name: cgroup_attach_task\nID: 5\nformat:\n\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;\n\tfield:int common_pid;\toffset:4;\tsize:4;\tsigned:1;\n\n\tfield:int dst_root;\toffset:8;\tsize:4;\tsigned:1;\n\tfield:int dst_level;\toffset:12;\tsize:4;\tsigned:1;\n\tfield:u64 dst_id;\toffset:16;\tsize:8;\tsigned:0;\n\tfield:int pid;\toffset:24;\tsize:4;\tsigned:1;\n\tfield:__data_loc char[] dst_path;\toffset:28;\tsize:4;\tsigned:0;\n";
        const GROUP: &str = "name: cgroup_mkdir\nID: 6\nformat:\n\tfield:int common_pid;\toffset:4;\tsize:4;\tsigned:1;\n\n\tfield:int root;\toffset:8;\tsize:4;\tsigned:1;\n\tfield:u64 id;\toffset:16;\tsize:8;\tsigned:0;\n\tfield:__data_loc char[] path;\toffset:28;\tsize:4;\tsigned:0;\n";
        let (attach, group) = (Format::parse(ATTACH).unwrap(), Format::parse(GROUP).unwrap());
        let path = format!("/docker/{}", ID64);
        let e = |root: i32, path: &str| [&5u16.to_ne_bytes()[..], &[0; 2], &9i32.to_ne_bytes(), &root.to_ne_bytes(), &[0; 4], &44u64.to_ne_bytes(), &123i32.to_ne_bytes(), &(32u32 | (path.len() as u32 + 1) << 16).to_ne_bytes(), path.as_bytes(), &[0]].concat();
        let mut g = Groups::default();
        assert_eq!(tracepoint("cgroup/cgroup_attach_task", &attach, &e(0, &path), &mut g), Some(What::Moved { pid: 123, id: 44, path: path.clone(), one: true }));
        assert_eq!(tracepoint("cgroup/cgroup_attach_task", &attach, &e(3, &path), &mut g), Some(What::Moved { pid: 123, id: OWN | 1, path: path.clone(), one: false }));
        assert_eq!(g.inside[&123], OWN | 1);
        let mut on = |event, root, path: &str| tracepoint(event, &group, &e(root, path), &mut g);
        assert_eq!(on("cgroup/cgroup_mkdir", 0, &path), Some(What::Group { id: 44, path: path.clone(), made: true, one: true }));
        assert_eq!(on("cgroup/cgroup_mkdir", 3, &path), Some(What::Group { id: OWN | 1, path: path.clone(), made: true, one: true }));
        assert_eq!(on("cgroup/cgroup_rmdir", 3, &path), Some(What::Group { id: OWN | 1, path: path.clone(), made: false, one: true }));
        assert_eq!((on("cgroup/cgroup_rmdir", 3, &format!("{}/a", path)), on("cgroup/cgroup_mkdir", 3, "/user.slice")), (None, None));
        assert_eq!(on("sched/sched_process_exec", 0, ""), Some(What::Untold));
    }

    macro_rules! policies {
        ($($n:literal),*) => { [$(($n, include_str!(concat!("../../../../containers/tetragon/policies/", $n, ".yaml")))),*] };
    }
    const FILES: [(&str, &str); 16] = policies!["spaces", "root", "disk", "mount", "handle", "trace", "users", "open", "change", "exchange", "cut", "cut-idmap", "socket", "memory", "crypto", "notify"];

    /// The conditions of a policy file: for each probe its function, the labels of its arguments, and its selectors: (label, operator, values).
    type Selector = Vec<(String, String, Vec<String>)>;
    fn read(policy: &str) -> Vec<(String, Vec<String>, Vec<Selector>)> {
        let mut out: Vec<(String, Vec<String>, Vec<Selector>)> = Vec::new();
        let mut names = false;
        for l in policy.lines().map(|l| l.trim().trim_start_matches("- ")).filter(|l| !l.starts_with('#')) {
            let (k, v) = l.split_once(": ").unwrap_or((l.trim_end_matches(':'), ""));
            let v = v.trim_matches('"');
            match k {
                "call" => out.push((v.into(), vec![], vec![])),
                "label" => out.last_mut().unwrap().1.push(v.into()),
                "matchNamespaces" => {
                    out.last_mut().unwrap().2.push(vec![]);
                    names = true;
                }
                "matchArgs" => names = false,
                "matchActions" => names = true,
                "args" if !v.is_empty() => {
                    let p = out.last_mut().unwrap();
                    let label = p.1[v.trim_matches(['[', ']']).parse::<usize>().unwrap()].clone();
                    p.2.last_mut().unwrap().push((label, String::new(), vec![]));
                }
                "operator" if !names => out.last_mut().unwrap().2.last_mut().unwrap().last_mut().unwrap().1 = v.into(),
                _ if l.starts_with('"') && !names => out.last_mut().unwrap().2.last_mut().unwrap().last_mut().unwrap().2.push(l.trim_matches('"').into()),
                _ => {}
            }
        }
        out
    }

    fn sorted(v: impl IntoIterator<Item = String>) -> Vec<String> {
        let mut v: Vec<_> = v.into_iter().collect();
        v.sort();
        v.dedup();
        v
    }

    /// The values that a policy has for an argument and an operator, in all selectors that `only` takes.
    fn values(p: &str, call: &str, label: &str, op: &str, only: impl Fn(&Selector) -> bool) -> Vec<String> {
        let all = read(p);
        let probe = all.iter().find(|x| x.0 == call).unwrap();
        sorted(probe.2.iter().filter(|s| only(s)).flatten().filter(|m| m.0 == label && m.1 == op).flat_map(|m| m.2.clone()))
    }

    /// From conditions of files.rs: (ends of a path, names of a directory). `f`: the fields that have the name, its directory and the one above. Of the
    /// directories only the last one is in a policy; where that can have any name it is "0", the number of root.
    fn wanted(condition: &str, f: [&str; 3]) -> (Vec<String>, Vec<String>) {
        let (mut ends, mut dirs) = (Vec::new(), Vec::new());
        for c in condition.split(" || ") {
            let one = |f: &str| c.trim_matches(['(', ')']).split(" && ").find_map(|t| t.trim_matches(['(', ')']).strip_prefix(f)?.strip_prefix(' ')?.split_once('"').map(|x| x.1.trim_end_matches('"').to_string()));
            match (one(f[0]), one(f[1])) {
                (Some(n), _) if n.starts_with('*') => ends.push(n[1..].to_string()),
                (Some(n), None) if one(f[2]).is_some() => ends.push(format!("/{}/0/{}", one(f[2]).unwrap(), n)),
                (Some(n), None) => ends.push(format!("/{}", n)),
                (Some(n), Some(up)) if up == "..2*" => assert_eq!(n, "token"),
                (Some(n), Some(up)) => ends.push(format!("/{}/{}", up, n)),
                (None, Some(up)) => dirs.push(up),
                (None, None) => {}
            }
        }
        (sorted(ends), sorted(dirs))
    }

    /// The lists of files.rs are what the policies look for: a name that is added there has to be added here.
    #[test]
    fn the_names_are_those_of_files_rs() {
        const OLD: [&str; 3] = ["name", "up", "up2"];
        const NEW: [&str; 3] = ["to", "tup", "tup2"];
        let policy = |n: &str| FILES.iter().find(|f| f.0 == n).unwrap().1;
        let has = |s: &Selector, l: &str, v: &str| s.iter().any(|m| m.0 == l && m.2 == [v]);
        let not_token = |s: &Selector| !has(s, "path", "/token");
        // reading, writing, and the switches of the kernel
        let opened = files::opened();
        let (read, rest) = opened.split_once(" || (mode & 2 ").unwrap();
        let (write, kernel) = rest.split_at(rest.find("(magic ").unwrap());
        let open = |label: &str, op: &str, mode: &str, kernel: bool| values(policy("open"), "security_file_open", label, op, |s| has(s, "mode", mode) && kernel == s.iter().any(|m| m.0 == "magic") && not_token(s));
        assert_eq!((open("path", "Postfix", "1", false), vec![]), wanted(read, OLD));
        let written = wanted(write, OLD);
        assert_eq!((open("path", "Postfix", "2", false), open("up", "Equal", "2", false)), written);
        assert_eq!((open("path", "Postfix", "2", true), vec![]), wanted(kernel, OLD));
        let magics = sorted(kernel.split("magic == ").skip(1).map(|m| m.split(' ').next().unwrap().to_string()));
        assert_eq!(open("magic", "Equal", "2", true), magics);
        // deleted, cut, renamed and linked: by the old names, and by the new ones
        let old = |p: &str, call: &str| (values(policy(p), call, "path", "Postfix", not_token), values(policy(p), call, "up", "Equal", |_| true));
        let new = |call: &str| (values(policy("change"), call, "to", "Postfix", |_| true), values(policy("change"), call, "to_up", "Equal", |_| true));
        for (p, call) in [("change", "security_inode_unlink"), ("cut", "security_inode_setattr"), ("cut-idmap", "security_inode_setattr")] {
            assert_eq!(old(p, call), wanted(&files::deleted().all, OLD), "{}", p);
        }
        let renamed = format!("{} || {}", files::renamed().all, files::replaced().all);
        for (call, all) in [("security_inode_rename", renamed), ("security_inode_link", files::linked()), ("security_inode_symlink", files::pointed())] {
            assert_eq!((old("change", call), new(call)), (wanted(&all, OLD), wanted(&all, NEW)), "{}", call);
        }
        assert_eq!(new("security_inode_link"), written);
        // the token of a service account
        for (p, call) in [("open", "security_file_open"), ("change", "security_inode_rename"), ("change", "security_inode_link")] {
            assert_eq!(values(policy(p), call, "up", "Prefix", |s| has(s, "path", "/token")), ["..2"]);
        }
        assert_eq!(kind(Did::Read, &names("/..2026_01_31/token"), &Names::default(), 0).map(|k| k.name()), Some("token"));
        let services = files::SERVICES.iter().map(|p| p.strip_prefix('*').unwrap().to_string());
        assert_eq!(values(policy("socket"), "security_unix_stream_connect", "path", "Postfix", |_| true), sorted(files::SOCKETS.iter().map(|n| format!("/{}", n)).chain(services)));
        // of the shims those with a file, in the one directory that containerd has for them
        assert_eq!((values(policy("socket"), "security_unix_stream_connect", "path", "Prefix", |_| true), files::SHIMS), (vec!["/run/containerd/s/".to_string()], &["*/containerd/s/*", "@/containerd-shim/*"][..]));
    }

    #[test]
    fn policies_and_options_belong_together() {
        const ALLOW: &str = include_str!("../../../../containers/tetragon/conf.d/export-allowlist");
        let lines: Vec<Value> = ALLOW.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        let names: Vec<_> = lines.iter().flat_map(|l| l["policy_names"].as_array()).flatten().map(|n| text(n).strip_prefix(OURS).unwrap()).collect();
        assert_eq!(names, FILES.map(|f| f.0));
        for (name, policy) in FILES {
            assert!(policy.contains(&format!("\n  name: \"{}{}\"\n", OURS, name)) && policy.contains("\nkind: TracingPolicy\n") && policy.lines().all(|l| l.len() <= 160), "{}", name);
            // the host is kept out in the kernel, in each selector
            let all = read(policy);
            assert!(!all.is_empty() && all.iter().all(|p| !p.2.is_empty()), "{}", name);
            assert_eq!(policy.matches("- namespace: Mnt\n              operator: NotIn\n              values:\n                - \"host_ns\"\n").count(), all.iter().map(|p| p.2.len()).sum::<usize>(), "{}", name);
            // no more than five of each (docs, "selectors")
            assert!(all.iter().all(|p| p.1.len() <= 5 && p.2.len() <= 5), "{}", name);
        }
        // where our own Tetragon has them
        assert!(LOADED[0] == format!("/sys/fs/bpf/{}", include_str!("../../../../containers/tetragon/conf.d/bpf-dir").trim()));
        assert_eq!(not_loaded(&[]), POLICIES);
        assert_eq!(not_loaded(&["grpc:auditd-modular-cut-idmap".into(), "auditd-modular-open".into(), "x".into(), "__base__".into()]), ["spaces", "root", "disk", "mount", "handle", "trace", "users", "change", "exchange", "socket", "memory", "crypto", "notify"]);
    }
}
