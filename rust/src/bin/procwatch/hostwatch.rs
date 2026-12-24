//! What no audit rule can see, looked for in /proc every two seconds (records `auditd-modular-hostwatch ...`):
//!
//! - SOCKET_SHELL (DET-097, EventID 150): a program whose standard input or output is a TCP or UDP connection, or a shell
//!   whose pipe or pseudo-terminal a process with a connection holds: a reverse or bind shell (stdio.rs);
//! - CPU_NETWORK (DET-098, EventID 156): a program of no package that is busy for minutes and talks to another host (busy.rs);
//! - KERNEL_HELPER (DET-101, EventID 152): the program the kernel starts as root on the host was changed:
//!   core_pattern, modprobe, hotplug, poweroff_cmd, uevent_helper, release_agent of cgroup v1 (helpers.rs). The value is
//!   compared, so a write from a container, which audit's /proc rule does not match, is seen as well;
//! - HIDDEN_PROCESS (DET-108, EventID 151): a process that answers a system call but is not listed in /proc (hidden.rs);
//! - MEMORY_OPEN (DET-114, EventID 10): /proc/PID/mem of sshd, an agent or a password manager opened (memopen.rs);
//! - programs that were deleted or replaced while they run, or were never in a file system (DET-086, DET-087, EventID 25; exewatch.rs).
//!
//! One thread. A shell that lives less than two seconds, or a value changed and set back within two seconds, is missed.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use auditd_modular::identity::{loader_name, Identity, LOADER};
use auditd_modular::package::Packages;
use auditd_modular::process::id_of;
use auditd_modular::stop_signal;
use crate::busy::{self, Busy};
use crate::exewatch::{Deleted, File};
use crate::helpers::Helpers;
use crate::hidden::Hidden;
use crate::memopen::MemOpen;
use crate::output::{emit, emit_as, enc, enc_cap};
use crate::proc_info::read_proc;
use crate::stdio::{self, Shells};

const TAG: &str = "auditd-modular-hostwatch";
const EVERY: Duration = Duration::from_secs(2);
/// Records of one kind in one look; the rest is counted in one ALERT
const MAX_PER_LOOK: usize = 50;

pub(crate) fn report(text: &str) {
    emit_as(TAG, text)
}

/// The uid, comm and command line of a process, as the last fields of a record.
pub(crate) fn who(pid: i32) -> (i64, String) {
    match read_proc(pid) {
        Some(i) => (i.uid, format!("comm={} cmdline={}", enc(&i.comm), enc_cap(&i.cmd))),
        None => (-1, "comm=\"\" cmdline=\"\"".into()),
    }
}

/// The pids listed in /proc.
pub(crate) fn listed() -> HashSet<i32> {
    std::fs::read_dir("/proc").map(|rd| rd.flatten().filter_map(|e| e.file_name().to_str().and_then(|s| s.parse().ok())).collect())
        .unwrap_or_default()
}

/// The link text of a process's program; None: a kernel thread or gone.
pub(crate) fn exe_path(pid: i32) -> Option<String> {
    std::fs::read_link(format!("/proc/{}/exe", pid)).ok().map(|p| short(p.as_os_str().as_encoded_bytes()))
}

/// Of a very long path the beginning and the end, for that of every process is kept: the file's name has 255 bytes at most. No package has a file
/// with such a path, nor with what this makes of it.
fn short(path: &[u8]) -> String {
    if path.len() <= 1024 {
        return String::from_utf8_lossy(path).into_owned();
    }
    String::from_utf8_lossy(&[&path[..700], b"...", &path[path.len() - 300..]].concat()).into_owned()
}

/// The file name of a program, without a version ("python3.14" -> "python").
fn program(exe: &str) -> String {
    let n = exe.rsplit('/').next().unwrap_or(exe).trim_end_matches(" (deleted)");
    if loader_name(n) {
        return LOADER.into(); // `ld.so /usr/bin/sh`: what it runs is its argument
    }
    let s = n.split('.').next().unwrap_or(n).trim_end_matches(|c: char| c.is_ascii_digit());
    if s.is_empty() { n } else { s }.to_string()
}

/// Names of the programs that run: a copy of an installed shell or interpreter has the name of the original.
#[derive(Default)]
struct Names {
    identity: Identity,
    /// (link text, inode, its change time) of a file outside the system directories -> the original's name
    copies: HashMap<(String, u64, (i64, i64)), Option<&'static str>>,
}

impl Names {
    fn of(&mut self, exes: &HashMap<i32, String>) -> HashMap<i32, String> {
        if self.copies.len() >= 4096 {
            self.copies.clear();
        }
        exes.iter().map(|(pid, e)| {
            if ["/usr/bin/", "/usr/sbin/", "/usr/lib"].iter().any(|d| e.starts_with(d)) && !e.ends_with(" (deleted)") {
                return (*pid, program(e));
            }
            // through /proc, so also a deleted file and one in another mount namespace
            let link = format!("/proc/{}/exe", pid);
            let k = std::fs::metadata(&link).map_or((e.clone(), 0, (0, 0)), |m| (e.clone(), m.ino(), (m.ctime(), m.ctime_nsec())));
            let identity = &mut self.identity;
            let n = *self.copies.entry(k).or_insert_with(|| identity.look(&link));
            (*pid, n.map_or_else(|| program(e), String::from))
        }).collect()
    }
}

/// Processes that ran another program or ended since the last look, as the process events tell (main.rs).
#[derive(Default)]
pub(crate) struct Changed {
    pids: HashSet<i32>,
    /// events were lost
    all: bool,
}

pub(crate) static CHANGED: Mutex<Option<Changed>> = Mutex::new(None);

pub(crate) fn changed(pid: Option<i32>) {
    let mut c = CHANGED.lock().unwrap_or_else(|e| e.into_inner());
    let c = c.get_or_insert_with(Changed::default);
    match pid {
        Some(p) if c.pids.len() < 65536 => { c.pids.insert(p); }
        _ => (c.all, c.pids) = (true, HashSet::new()),
    }
}

/// Everything is read again after this long: a program file is deleted, a link has another text
const REREAD: Duration = Duration::from_secs(30);

/// The program and its name of each process, read when it is new or runs another one.
#[derive(Default)]
struct Programs {
    exes: HashMap<i32, String>,
    names: HashMap<i32, String>,
    /// file -> the processes that run it
    files: HashMap<File, BTreeSet<i32>>,
    memfds: HashSet<File>,
    /// threads of the kernel
    none: HashSet<i32>,
    /// processes that run another program than at the last look, or are new
    new: HashSet<i32>,
    /// processes whose program this one may not see
    denied: usize,
    read: Option<Instant>,
}

impl Programs {
    fn update(&mut self, pids: &HashSet<i32>, changed: Changed, of: &mut Names) {
        let all = changed.all || self.read.map_or(true, |t| t.elapsed() >= REREAD);
        // the same program after a second look is not new, unless something was missed
        let old = if all { std::mem::take(&mut self.exes) } else { HashMap::new() };
        if all {
            *self = Programs { read: Some(Instant::now()), ..Default::default() };
        }
        let keep = |p: &i32| pids.contains(p) && !changed.pids.contains(p);
        self.exes.retain(|p, _| keep(p));
        self.names.retain(|p, _| keep(p));
        self.none.retain(keep);
        self.files.retain(|_, all| {
            all.retain(keep);
            !all.is_empty()
        });
        self.memfds.retain(|f| self.files.contains_key(f));
        self.new.clear();
        let mut new = HashMap::new();
        for p in pids {
            if self.exes.contains_key(p) || self.none.contains(p) {
                continue;
            }
            let link = format!("/proc/{}/exe", p);
            let exe = match std::fs::read_link(&link) {
                Ok(e) => short(e.as_os_str().as_encoded_bytes()),
                Err(e) => {
                    self.denied += (e.kind() == std::io::ErrorKind::PermissionDenied) as usize;
                    self.none.insert(*p);
                    continue;
                }
            };
            if let Some(f) = id_of(&link) {
                self.files.entry(f).or_default().insert(*p);
                if exe.starts_with("/memfd:") {
                    self.memfds.insert(f);
                }
            }
            if changed.all || changed.pids.contains(p) || old.get(p) != Some(&exe) {
                self.new.insert(*p);
            }
            new.insert(*p, exe);
        }
        self.names.extend(of.of(&new));
        self.exes.extend(new);
    }
}

pub(crate) fn host_watch() {
    let mut shells = Shells::default();
    let mut helpers = Helpers::new();
    let mut hidden = Hidden::new();
    let mut mem = MemOpen::new();
    let mut names_of = Names::default();
    let mut programs = Programs::default();
    let mut packages = Packages::new();
    let mut busy = Busy::new(busy::LONG);
    let mut deleted = Deleted::default();
    let mut warned = false;
    let mut dropped = 0usize;
    let mut last_alert: Option<Instant> = None;
    let mut tick = 0u64;
    while stop_signal() == 0 {
        let start = Instant::now();
        // first what changed, then the list: a program that starts in between is read now and once more at the next look
        let changed = CHANGED.lock().unwrap_or_else(|e| e.into_inner()).take().unwrap_or_default();
        let pids = listed();
        programs.update(&pids, changed, &mut names_of);
        let (names, exes) = (&programs.names, &programs.exes);
        let mut out = shells.look(names, exes, &programs.new, &mut packages, stdio::read_process);
        out.extend(busy.look(exes.keys().copied(), &mut packages));
        out.extend(helpers.look(&pids));
        out.extend(hidden.look(&pids));
        if tick % 2 == 0 {
            deleted.look(&programs.files, &programs.memfds);
        }
        if programs.denied > 0 && !warned {
            emit(&format!("WARN exe watch cannot read the executable of {} processes (needs CAP_SYS_PTRACE)", programs.denied));
            warned = true;
        }
        mem.update(names);
        dropped += out.len().saturating_sub(MAX_PER_LOOK);
        out.iter().take(MAX_PER_LOOK).for_each(|t| report(t));
        if dropped > 0 && last_alert.map_or(true, |t| t.elapsed().as_secs_f64() >= 10.0) {
            emit(&format!("ALERT host watch dropped={}", dropped));
            last_alert = Some(Instant::now());
            dropped = 0;
        }
        tick += 1;
        // the rest of the two seconds waits for opens of the watched memory files
        while start.elapsed() < EVERY && stop_signal() == 0 {
            mem.wait(EVERY.saturating_sub(start.elapsed()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_very_long_path() {
        let e = short(format!("/tmp/{}{} (deleted)", "x/".repeat(1900), "n".repeat(255)).as_bytes());
        assert!(e.len() == 1003 && e.starts_with("/tmp/x/") && e.ends_with("n (deleted)") && program(&e) == "n".repeat(255));
        assert_eq!(short(b"/usr/bin/x"), "/usr/bin/x");
    }

    #[test]
    fn a_program_is_read_when_it_changes() {
        let me = std::process::id() as i32;
        let (mut p, mut n) = (Programs::default(), Names::default());
        let pids: HashSet<i32> = [me, 2].into_iter().collect();
        p.update(&pids, Changed::default(), &mut n);
        let exe = p.exes[&me].clone();
        assert!(exe.starts_with('/') && p.names.contains_key(&me) && !p.exes.contains_key(&2) && p.new.contains(&me));
        assert_eq!((p.files.len(), p.files.values().next().unwrap().first(), p.memfds.len()), (1, Some(&me), 0));
        // not read again, until the kernel tells that it runs another program, or events were lost
        let forget = |p: &mut Programs| p.exes.insert(me, "old".into());
        forget(&mut p);
        p.update(&pids, Changed::default(), &mut n);
        assert!(p.exes[&me] == "old" && p.new.is_empty());
        p.update(&pids, Changed { pids: [me].into_iter().collect(), all: false }, &mut n);
        assert_eq!(p.exes[&me], exe);
        forget(&mut p);
        p.update(&pids, Changed { pids: HashSet::new(), all: true }, &mut n);
        assert!(p.exes[&me] == exe && p.new.contains(&me));
        // all are read again after a while: the same program is no new one
        p.read = None;
        p.update(&pids, Changed::default(), &mut n);
        assert!(p.exes[&me] == exe && p.new.is_empty() && p.files.len() == 1);
        // one that ended
        p.update(&HashSet::new(), Changed::default(), &mut n);
        assert!(p.exes.is_empty() && p.names.is_empty() && p.files.is_empty());
    }
}
