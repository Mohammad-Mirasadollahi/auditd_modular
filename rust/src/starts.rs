//! New processes and the programs they start, told by the kernel with all that is to be known of them when they are gone: who made
//! whom, and of each program its file, its process, its user, its directory and the beginning of its command line. Read together once
//! in a while: an answer to "whose was process 4711?" needs no look at /proc while 4711 lives, for it often lives for milliseconds.
//!
//! The kernel writes the event before the program runs its first instruction, so nothing in it is the program's own word.
//! Sources: https://docs.kernel.org/trace/fprobetrace.html (probes on tracepoints, "BTF arguments"; Linux 6.5), https://docs.kernel.org/trace/kprobetrace.html,
//! https://github.com/torvalds/linux/blob/master/include/trace/events/sched.h (sched_process_exec), task.h (task_newtask),
//! https://github.com/torvalds/linux/blob/master/include/linux/binfmts.h (interp, filename),
//! https://github.com/torvalds/linux/blob/master/include/linux/mm_types.h (arg_start, arg_end), device numbers inside the kernel:
//! https://github.com/torvalds/linux/blob/master/include/linux/kdev_t.h.

use std::io;
use crate::ring::{kind, thread, Field, Ring};
use crate::tracefs::Tracefs;

/// So much of a command line is read (in words of 8 bytes): enough for nine of ten on a server (lab: half of them have less than 15
/// bytes, 93% less than 256). The kernel takes 0.15 us for a word.
const WORDS: usize = 32;
/// A path up to this long fits into the event with all that is told besides. A longer one may not: no event is larger than a page of the buffer,
/// and the kernel drops one that would be, without a count (lab: from some 3700 bytes on, 250 less when the file has the longest name). Of those
/// a second probe tells the file's own name.
const LONG: u64 = 3400;
const CLONE_THREAD: u64 = 0x10000;
/// Of the buffer of each CPU: room for some 290 starts
pub const STARTS_KB: i64 = 128;

/// A file as the kernel knows it: the device of its file system, and its inode.
pub type Id = (u32, u64);

/// A program that was started.
#[derive(Clone, Debug, PartialEq)]
pub struct Began {
    /// nanoseconds of CLOCK_MONOTONIC
    pub at: u64,
    pub pid: i32,
    /// the program the kernel runs, by the name it was called with; of a script its interpreter. ".../NAME": that name was too long
    pub path: Vec<u8>,
    /// None: this kernel tells only the name execve was called with
    pub then: Option<Then>,
}

/// The process at the moment it started the program.
#[derive(Clone, Debug, PartialEq)]
pub struct Then {
    pub ppid: i32,
    pub uid: u32,
    pub auid: u32,
    pub ses: u32,
    pub comm: Vec<u8>,
    pub file: Id,
    pub root: Id,
    pub cwd: Id,
    /// where the command line begins in the memory of the process
    pub from: u64,
    /// the command line, each argument with a NUL behind it
    pub args: Vec<u8>,
    /// ... which was longer
    pub cut: bool,
    /// the file's own name, without its directory
    pub name: Vec<u8>,
    /// the path of its directory, where that is told instead of the number; empty: not told
    pub dir: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Did {
    /// a new process, or a new thread of the maker's process
    Born { at: u64, new: i32, maker: i32, thread: bool },
    Exec(Box<Began>),
    /// the kernel lost some of the others
    Lost,
}

/// The event for each new process and thread.
pub struct Births {
    id: u16,
    new: Field,
    flags: Field,
}

impl Births {
    pub fn on(t: &Tracefs) -> io::Result<Births> {
        Births::by(t, 't', "task_newtask pid=task->pid:s32 flags=clone_flags:x64").or_else(|_| Births::by_function(t))
    }

    /// A kernel without probes on tracepoints (Place): the function that is called next, with the same arguments (copy_process(), kernel/fork.c).
    fn by_function(t: &Tracefs) -> io::Result<Births> {
        Births::by(t, 'p', "uprobe_copy_process pid=t->pid:s32 flags=flags:x64")
    }

    fn by(t: &Tracefs, kind: char, form: &str) -> io::Result<Births> {
        t.define(&format!("{}:{}/task {}\n", kind, t.group(), form))?;
        let f = t.format("task")?;
        t.enable_one("task")?;
        Ok(Births { id: f.id, new: f.field("pid").unwrap_or_default(), flags: f.field("flags").unwrap_or_default() })
    }

    pub fn read(&self, at: u64, event: &[u8]) -> Option<Did> {
        (kind(event) == self.id).then(|| Did::Born { at, new: self.new.num(event) as i32, maker: thread(event), thread: self.flags.num(event) & CLONE_THREAD != 0 })
    }
}

/// The fields of the probe: name, where the kernel has it, type, and whether it is told of a program with too long a path as well.
/// `real_parent` is what /proc/PID/status calls PPid.
const FIELDS: &[(&str, &str, bool)] = &[
    ("pid", "p->tgid:s32", true), ("ppid", "p->real_parent->tgid:s32", true), ("uid", "p->cred->uid.val:u32", true), ("auid", "p->loginuid.val:u32", true),
    ("ses", "p->sessionid:u32", true), ("comm", "p->comm:string", false), ("path", "bprm->interp:string", false),
    ("dev", "bprm->file->f_inode->i_sb->s_dev:u32", true), ("ino", "bprm->file->f_inode->i_ino:u64", true),
    ("rootdev", "p->fs->root.mnt->mnt_sb->s_dev:u32", true), ("rootino", "p->fs->root.dentry->d_inode->i_ino:u64", true),
    ("cwddev", "p->fs->pwd.mnt->mnt_sb->s_dev:u32", true), ("cwdino", "p->fs->pwd.dentry->d_inode->i_ino:u64", true),
    ("from", "p->mm->arg_start:x64", true), ("to", "p->mm->arg_end:x64", false), ("name", "bprm->file->f_path.dentry->d_name.name:string", true),
];

/// Where the start of a program is heard: a probe of this kind, on this, and what `p`, the process, is there. The kernel's own tracepoint tells it (Linux 6.5
/// with CONFIG_FPROBE). Some kernels are built without that (Azure Linux 3 and Alpine, both 6.6; arm64 before 6.14): there it is the last function that
/// the loader of a program calls, with the same `bprm`. It leads to the process by the memory that its new stack lies in (mm_struct.owner, CONFIG_MEMCG).
pub struct Place {
    kind: char,
    on: &'static str,
    p: &'static str,
}

const PLACES: [Place; 2] = [Place { kind: 't', on: "sched_process_exec", p: "p" }, Place { kind: 'p', on: "finalize_exec", p: "bprm->vma->vm_mm->owner" }];
/// The kernel takes no longer text for one field of a probe (MAX_ARGSTR_LEN, kernel/trace/trace_probe.h)
const LONGEST: usize = 63;

impl Place {
    /// The one that this kernel has.
    pub fn of(t: &Tracefs) -> &'static Place {
        PLACES.iter().find(|p| p.knows(t, &p.field("p->pid:s32"))).unwrap_or(&PLACES[0])
    }

    /// Can a field be read there? As it is called in More.
    pub fn has(&self, t: &Tracefs, field: &str) -> bool {
        self.knows(t, &self.field(field))
    }

    fn knows(&self, t: &Tracefs, field: &str) -> bool {
        t.define(&format!("{}:{}/try {} x={}\n", self.kind, t.group(), self.on, field)).is_ok() && t.define(&format!("-:{}/try\n", t.group())).is_ok()
    }

    /// Does it tell the number that the thread had before? The tracepoint alone does (`old_pid`); elsewhere it is 0.
    pub fn tells_former(&self) -> bool {
        self.p == "p"
    }

    /// A field as it is called there.
    fn field(&self, field: &str) -> String {
        if self.p == "p" {
            return field.into();
        }
        if field.starts_with("old_pid:") {
            return "\\0:s32".into();
        }
        // at the beginning, or behind the bracket of an offset: other names end with a p too
        let field = field.replace("(p->", &format!("({}->", self.p));
        let field = field.strip_prefix("p->").map_or(field.clone(), |rest| format!("{}->{}", self.p, rest));
        // the kernel knows the type of a number itself
        if field.len() > LONGEST { field.rsplit_once(':').map_or(field.clone(), |f| f.0.into()) } else { field }
    }
}

/// What a watcher wants to know besides, in the same event: a name and where the kernel has it ("p->seccomp.mode:s32"), all of them numbers, or arrays of
/// x64. And which starts it wants to hear of at all: a condition on any of the fields.
#[derive(Default)]
pub struct More {
    pub fields: Vec<(&'static str, String)>,
    pub only: String,
}

/// Where an event has what it tells.
struct Form {
    id: u16,
    /// in the order of FIELDS, of no size when it is not told; empty when only the path is
    fields: Vec<Field>,
    words: Vec<Field>,
    more: Vec<Field>,
    pid: Field,
    path: Field,
}

impl Form {
    /// A probe, still off. `whole`: with all of FIELDS and the command line; `last`: one more field, for its filter.
    fn define(t: &Tracefs, place: &Place, event: &str, whole: bool, more: &More, last: &str) -> io::Result<Form> {
        let words = if whole { WORDS } else { 0 };
        let fields: String = FIELDS.iter().filter(|x| whole || x.2).map(|x| format!(" {}={}", x.0, place.field(x.1))).collect();
        let args: String = (0..words).map(|i| format!(" w{}={}", i, place.field(&format!("+u{}(p->mm->arg_start):x64", i * 8)))).collect();
        let besides: String = more.fields.iter().map(|x| format!(" {}={}", x.0, place.field(&x.1))).collect();
        t.define(&format!("{}:{}/{} {}{}{}{}{}\n", place.kind, t.group(), event, place.on, fields, args, besides, last))?;
        let f = t.format(event)?;
        let get = |n: &str| f.field(n).ok_or_else(|| io::Error::other(format!("no field {}", n)));
        let fields = FIELDS.iter().map(|x| if whole || x.2 { get(x.0) } else { Ok(Field::default()) }).collect::<io::Result<Vec<_>>>()?;
        let words = (0..words).map(|i| get(&format!("w{}", i))).collect::<io::Result<_>>()?;
        let more = more.fields.iter().map(|x| get(x.0)).collect::<io::Result<_>>()?;
        Ok(Form { id: f.id, pid: fields[0], path: fields[6], fields, words, more })
    }

    fn read(&self, at: u64, event: &[u8]) -> Began {
        let then = (!self.fields.is_empty()).then(|| {
            let n = |i: usize| self.fields[i].num(event);
            let (long, whole) = (n(14).saturating_sub(n(13)) as usize, self.words.len() * 8);
            let mut args = Vec::with_capacity(long.min(whole) + 8);
            self.words.iter().take(long.div_ceil(8)).for_each(|w| args.extend_from_slice(&w.num(event).to_ne_bytes()));
            args.truncate(long);
            Then { ppid: n(1) as i32, uid: n(2) as u32, auid: n(3) as u32, ses: n(4) as u32, comm: self.fields[5].bytes(event).to_vec(), file: (n(7) as u32, n(8)),
                   root: (n(9) as u32, n(10)), cwd: (n(11) as u32, n(12)), from: n(13), args, cut: long > whole || whole == 0, name: self.fields[15].bytes(event).to_vec(), dir: Vec::new() }
        });
        Began { at, pid: self.pid.num(event) as i32, path: self.path.bytes(event).to_vec(), then }
    }
}

/// The event for each program that starts.
pub struct Execs {
    ran: Form,
    long: Option<Form>,
    /// the last one that `ran` told: (process, where its command line begins)
    last: (i32, u64),
}

impl Execs {
    /// The probe that tells everything, or the kernel's own event.
    pub fn on(t: &Tracefs) -> io::Result<Execs> {
        Execs::all(t).or_else(|_| Execs::path_only(t))
    }

    fn all(t: &Tracefs) -> io::Result<Execs> {
        Execs::with(t, &More::default())
    }

    /// The probe that tells everything, and more().
    pub fn with(t: &Tracefs, more: &More) -> io::Result<Execs> {
        Execs::at(t, Place::of(t), more)
    }

    fn at(t: &Tracefs, place: &Place, more: &More) -> io::Result<Execs> {
        // The name that execve was called with is the first thing on the new stack, whose end is that of a page, below a word of zeros: the lower
        // 12 bits of its address are 4087 less its length (inferred from fs/exec.c, bprm_execve() and setup_arg_pages(); lab: 9 to 4095 bytes)
        let long = || Form::define(t, place, "long", false, more, " top=bprm->exec:b12@0/64");
        // "ran" has to be told first, see read(). Of two probes on a tracepoint the kernel calls the oldest first (lab), of two on a function the newest (add_new_kprobe(), kernel/kprobes.c)
        let before = (place.kind == 'p').then(long);
        let ran = Form::define(t, place, "ran", true, more, "")?;
        let long = before.unwrap_or_else(long).and_then(|f| {
            let only = if more.only.is_empty() { String::new() } else { format!(" && ({})", more.only) };
            let besides: usize = f.more.iter().map(|m| m.size()).sum();
            t.filter("long", &format!("(top < {} || top > 4087){}", 4087 - (LONG - besides as u64), only))?;
            t.enable_one("long")?;
            Ok(f)
        });
        if !more.only.is_empty() {
            t.filter("ran", &more.only)?;
        }
        t.enable_one("ran")?;
        Ok(Execs { ran, long: long.ok(), last: (0, 0) })
    }

    fn path_only(t: &Tracefs) -> io::Result<Execs> {
        const EVENT: &str = "sched/sched_process_exec";
        let f = t.format_system(EVENT)?;
        t.enable_system(EVENT)?;
        let ran = Form { id: f.id, fields: Vec::new(), words: Vec::new(), more: Vec::new(), pid: f.field("pid").unwrap_or_default(), path: f.field("filename").unwrap_or_default() };
        Ok(Execs { ran, long: None, last: (0, 0) })
    }

    /// Only the path is told: who the process was must be read from /proc while it lives.
    pub fn path_is_all(&self) -> bool {
        self.ran.fields.is_empty()
    }

    /// The fields of More, in their order, of an event that read() knows; an array is as many. One that the kernel could not read holds what an earlier event left at its place
    /// (store_trace_args(), kernel/trace/trace_probe_tmpl.h; lab).
    pub fn more(&self, event: &[u8]) -> Vec<u64> {
        let id = kind(event);
        [Some(&self.ran), self.long.as_ref()].into_iter().flatten().find(|f| f.id == id).map_or(Vec::new(), |f| f.more.iter().flat_map(|m| m.nums(event)).collect())
    }

    pub fn read(&mut self, at: u64, event: &[u8]) -> Option<Began> {
        let id = kind(event);
        let from = |b: &Began| (b.pid, b.then.as_ref().map_or(0, |t| t.from));
        if id == self.ran.id {
            let b = self.ran.read(at, event);
            self.last = from(&b);
            return Some(b);
        }
        let b = self.long.as_ref().filter(|l| l.id == id)?.read(at, event);
        // its path did fit, or it is a script with a long one
        let then = b.then.filter(|t| (b.pid, t.from) != self.last)?;
        Some(Began { at, pid: b.pid, path: [b".../", &then.name[..]].concat(), then: Some(Then { comm: then.name.iter().take(15).copied().collect(), ..then }) })
    }
}

/// Both, read when a buffer of the instance is a quarter full or when the reader wants to know. No other event may be on in this instance.
pub struct Starts {
    ring: Ring,
    births: Option<Births>,
    execs: Option<Execs>,
}

impl Starts {
    pub fn on(t: &Tracefs) -> io::Result<Starts> {
        Starts::with(t, Execs::on, Births::on)
    }

    fn with(t: &Tracefs, execs: impl Fn(&Tracefs) -> io::Result<Execs>, births: impl Fn(&Tracefs) -> io::Result<Births>) -> io::Result<Starts> {
        t.clock("mono")?;
        let execs = execs(t).ok();
        // a program of which only the path is told has to be looked at at once. Else at a quarter: a start takes some 420 bytes, and a reader
        // that is held up for a while still finds the next few hundred
        t.at_least(STARTS_KB);
        let ring = t.ring(if execs.as_ref().map_or(false, |e| e.path_is_all()) { 0 } else { 25 })?;
        Ok(Starts { ring, births: births(t).ok(), execs })
    }

    /// The parts this kernel does not have.
    pub fn missing(&self) -> Vec<&'static str> {
        [("task", self.births.is_none()), ("exec", self.execs.is_none())].iter().filter(|x| x.1).map(|x| x.0).collect()
    }

    /// Waits until one of `first` can be read, a buffer wants to be read (is_full()), or `ms` are over: which of `first` can be read.
    pub fn wait(&mut self, first: &[i32], ms: i32) -> Vec<bool> {
        crate::ring::wait(first, &mut [&mut self.ring], ms)
    }

    /// The last wait() ended because take() should be called.
    pub fn is_full(&self) -> bool {
        self.ring.is_full()
    }

    /// What the kernel told since the last call, and at the end whether some of it was lost: what is told may be older, by another processor. To be
    /// called after what these processes did was read: then it has all of them.
    pub fn take(&mut self) -> Vec<Did> {
        self.ring.read();
        let lost = self.ring.missed().then_some(Did::Lost);
        let (b, mut x) = (self.births.as_ref(), self.execs.as_mut());
        let told = self.ring.events().filter_map(|(at, e)| x.as_mut().and_then(|x| x.read(at, e)).map(|b| Did::Exec(Box::new(b))).or_else(|| b?.read(at, e)));
        told.chain(lost).collect()
    }

    /// An open buffer holds its instance: before Tracefs::close().
    pub fn close(&mut self) {
        self.ring.close();
    }
}

/// Now, on the clock of the events.
pub fn now() -> u64 {
    let mut t: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) };
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::kernel_id;
    use crate::tracefs::testable;
    use std::os::unix::fs::MetadataExt;
    use std::process::Command;

    fn starts(group: &'static str, instance: &'static str, execs: fn(&Tracefs) -> io::Result<Execs>, births: fn(&Tracefs) -> io::Result<Births>) -> Option<(Tracefs, Starts)> {
        if !testable() {
            return None;
        }
        let t = Tracefs::open("dynamic_events", group, instance).unwrap();
        let s = Starts::with(&t, execs, births);
        if s.is_err() {
            t.close();
        }
        let s = s.unwrap();
        assert!(s.missing().is_empty(), "{:?}", s.missing());
        Some((t, s))
    }

    fn all(s: &mut Starts, of: i32) -> Vec<Did> {
        s.take().into_iter().filter(|d| match d { Did::Born { new, .. } => *new == of, Did::Exec(b) => b.pid == of, Did::Lost => false }).collect()
    }

    /// As in a kernel without probes on tracepoints.
    fn by_function(t: &Tracefs) -> io::Result<Execs> {
        Execs::at(t, &PLACES[1], &More::default())
    }

    #[test]
    fn a_program_that_is_gone() {
        gone("amod_test_starts", "amod-test-starts", Execs::all, Births::on);
        gone("amod_test_starts_f", "amod-test-starts-f", by_function, Births::by_function);
    }

    fn gone(group: &'static str, instance: &'static str, execs: fn(&Tracefs) -> io::Result<Execs>, births: fn(&Tracefs) -> io::Result<Births>) {
        let Some((k, mut s)) = starts(group, instance, execs, births) else { return };
        let t0 = now();
        let long = "x".repeat(500);
        let mut c = Command::new("/bin/sh").args(["-c", ":", "a b", &long]).current_dir("/usr").spawn().unwrap();
        let pid = c.id() as i32;
        c.wait().unwrap();
        let d = all(&mut s, pid);
        // a thread that is made and ends: no wake for it either
        let me = std::process::id() as i32;
        let t = std::thread::spawn(|| unsafe { libc::gettid() }).join().unwrap();
        let born = all(&mut s, t);
        s.close();
        k.close();
        assert!(matches!(d[0], Did::Born { new, thread: false, at, .. } if new == pid && at > t0 && at < now()), "{:?}", d);
        let Did::Exec(b) = &d[1] else { panic!("{:?}", d) };
        let (m, root, usr) = (std::fs::metadata("/bin/sh").unwrap(), std::fs::metadata("/").unwrap(), std::fs::metadata("/usr").unwrap());
        let then = b.then.as_ref().unwrap();
        assert_eq!((b.pid, &b.path[..], then.ppid, then.uid, &then.comm[..]), (pid, &b"/bin/sh"[..], me, unsafe { libc::getuid() }, &b"sh"[..]));
        assert_eq!(then.name, std::fs::canonicalize("/bin/sh").unwrap().file_name().unwrap().as_encoded_bytes());
        assert_eq!((then.file.1, then.root.1, then.cwd.1), (m.ino(), root.ino(), usr.ino()));
        let args = [&b"/bin/sh\0-c\0:\0a b\0"[..], long.as_bytes()].concat();
        assert_eq!((&then.args[..], then.cut), (&args[..WORDS * 8], true));
        assert!(matches!(born[..], [Did::Born { new, thread: true, .. }] if new == t), "{:?}", born);
    }

    #[test]
    fn a_path_that_is_too_long_for_the_event() {
        too_long("amod_test_long", "amod-test-long", Execs::all, 'x');
        too_long("amod_test_long_f", "amod-test-long-f", by_function, 'y');
    }

    /// Fields that all watchers ask for, as the kernel takes them where `p` leads there from another argument.
    #[test]
    fn fields_at_another_place() {
        let of = |f: &str| PLACES[1].field(f);
        assert_eq!((of("p->tgid:s32"), of("bprm->interp:string"), of("old_pid:s32")), ("bprm->vma->vm_mm->owner->tgid:s32".into(), "bprm->interp:string".into(), "\\0:s32".into()));
        assert_eq!(of("+u8(p->mm->arg_start):x64"), "+u8(bprm->vma->vm_mm->owner->mm->arg_start):x64");
        // a name that ends with a p is another one; the type is left out where the text gets too long
        assert_eq!(of("p->cgroups->dfl_cgrp->kn->id:u64"), "bprm->vma->vm_mm->owner->cgroups->dfl_cgrp->kn->id:u64");
        assert_eq!(of("p->nsproxy->pid_ns_for_children->ns.inum:u32"), "bprm->vma->vm_mm->owner->nsproxy->pid_ns_for_children->ns.inum");
        assert!(FIELDS.iter().all(|f| of(f.1).len() <= LONGEST && PLACES[0].field(f.1) == f.1));
    }

    fn too_long(group: &'static str, instance: &'static str, execs: fn(&Tracefs) -> io::Result<Execs>, fill: char) {
        let Some((k, mut s)) = starts(group, instance, execs, Births::on) else { return };
        let sh = std::fs::canonicalize("/bin/sh").unwrap();
        // the longest name that a file can have
        std::fs::create_dir_all("target").unwrap();
        let id = std::process::id().to_string();
        let own = std::env::current_dir().unwrap().join(format!("target/{}{}", id, fill.to_string().repeat(255 - id.len())));
        std::fs::copy(&sh, &own).unwrap();
        let tell = |s: &mut Starts, file: &std::path::Path, n: usize| {
            // "/./././usr/bin/dash", so many bytes
            let rest = file.to_str().unwrap().trim_start_matches('/');
            let pad = n - 1 - rest.len();
            let path = format!("/{}{}{}", "./".repeat(pad / 2), &"/"[..pad % 2], rest);
            let mut c = Command::new(&path).args(["-c", ":"]).spawn().unwrap();
            c.wait().unwrap();
            let d: Vec<Began> = all(s, c.id() as i32).into_iter().filter_map(|d| if let Did::Exec(b) = d { Some(*b) } else { None }).collect();
            (path, d)
        };
        let max = LONG as usize;
        let told: Vec<_> = [(&sh, 100, true), (&sh, max, true), (&sh, 3600, true), (&own, max, true), (&own, 3600, false), (&sh, 3800, false), (&sh, 4060, false), (&sh, 4087, false), (&sh, 4095, false)]
            .into_iter().map(|(f, n, whole)| (f, whole, tell(&mut s, f, n))).collect();
        let long = s.execs.as_ref().unwrap().long.is_some();
        s.close();
        k.close();
        let ino = [&sh, &own].map(|f| std::fs::metadata(f).unwrap().ino());
        std::fs::remove_file(&own).unwrap();
        assert!(long);
        let then = told[5].2.1[0].then.as_ref().unwrap();
        assert_eq!((then.ppid, then.uid, then.cut, then.args.len()), (std::process::id() as i32, unsafe { libc::getuid() }, true, 0));
        let (root, cwd) = (kernel_id("/").unwrap(), kernel_id(".").unwrap());
        for (f, whole, (path, d)) in &told {
            // each once, with its path as long as that fits, and with the rest: another root directory would be that of a container
            let is = if *whole { path.clone() } else { format!(".../{}", f.file_name().unwrap().to_str().unwrap()) };
            let then = d[0].then.as_ref().unwrap();
            assert!(d.len() == 1 && d[0].path == is.as_bytes() && then.file.1 == ino[(*f == &own) as usize], "{} bytes: {:?}", path.len(), d);
            assert_eq!((then.root, then.cwd), (root, cwd), "{} bytes", path.len());
        }
    }

    #[test]
    fn more_than_the_buffer_holds() {
        let Some((k, mut s)) = starts("amod_test_lost", "amod-test-lost", Execs::all, Births::on) else { return };
        // a thread is some 30 bytes
        let me = std::process::id() as i32;
        let make = |n: i64| (0..n).for_each(|_| std::thread::spawn(|| ()).join().unwrap());
        make(100);
        let few = s.take();
        make(STARTS_KB * 1024 * std::thread::available_parallelism().map_or(1, |n| n.get() as i64) / 16);
        let many = s.take();
        make(1);
        let after = s.take();
        s.close();
        k.close();
        let mine = |d: &[Did]| d.iter().filter(|d| matches!(d, Did::Born { maker, .. } if *maker != 0 && thread_of(*maker, me))).count();
        assert!(mine(&few) >= 100 && !few.contains(&Did::Lost), "{}", few.len());
        assert!(many.len() > 1000 && many.last() == Some(&Did::Lost) && many.iter().filter(|d| **d == Did::Lost).count() == 1, "{}", many.len());
        assert!(mine(&after) >= 1 && !after.contains(&Did::Lost), "{:?}", after);
    }

    fn thread_of(tid: i32, pid: i32) -> bool {
        std::path::Path::new(&format!("/proc/{}/task/{}", pid, tid)).exists()
    }

    #[test]
    fn a_kernel_that_tells_only_the_path() {
        let Some((k, mut s)) = starts("amod_test_paths", "amod-test-paths", Execs::path_only, Births::on) else { return };
        let mut c = Command::new("/bin/true").spawn().unwrap();
        // told at once
        s.wait(&[], 2000);
        let woken = s.is_full();
        c.wait().unwrap();
        let d = all(&mut s, c.id() as i32);
        s.close();
        k.close();
        assert!(woken && matches!(&d[..], [Did::Born { .. }, Did::Exec(b)] if b.path == b"/bin/true" && b.then.is_none()), "{:?}", d);
    }
}
