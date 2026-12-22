//! What no audit rule can see, looked for in /proc every two seconds (records `auditd-modular-hostwatch ...`):
//!
//! - SOCKET_SHELL (DET-097, EventID 150): a program whose standard input or output is a TCP or UDP connection, or a shell
//!   whose pipe or pseudo-terminal a process with a connection holds: a reverse or bind shell (stdio.rs);
//! - CPU_NETWORK (DET-098, EventID 156): a program of no package that is busy for minutes and talks to another host (busy.rs);
//! - KERNEL_HELPER (DET-101, EventID 152): the program the kernel starts as root on the host was changed:
//!   core_pattern, modprobe, hotplug, poweroff_cmd, uevent_helper, release_agent of cgroup v1 (helpers.rs). The value is
//!   compared, so a write from a container, which audit's /proc rule does not match, is seen as well;
//! - HIDDEN_PROCESS (DET-108, EventID 151): a process that answers a system call but is not listed in /proc (hidden.rs);
//! - MEMORY_OPEN (DET-114, EventID 10): /proc/PID/mem of sshd, an agent or a password manager opened (memopen.rs).
//!
//! One thread. A shell that lives less than two seconds, or a value changed and set back within two seconds, is missed.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use auditd_modular::identity::{loader_name, Identity, LOADER};
use auditd_modular::package::Packages;
use auditd_modular::stop_signal;
use crate::busy::{self, Busy};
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
    std::fs::read_link(format!("/proc/{}/exe", pid)).ok().map(|p| p.to_string_lossy().into_owned())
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
    /// (link text, inode) of a file outside the system directories -> the original's name
    copies: HashMap<(String, u64), Option<&'static str>>,
}

impl Names {
    fn of(&mut self, exes: &HashMap<i32, String>) -> HashMap<i32, String> {
        use std::os::unix::fs::MetadataExt;
        let mut used = HashSet::new();
        let r = exes.iter().map(|(pid, e)| {
            if ["/usr/bin/", "/usr/sbin/", "/usr/lib"].iter().any(|d| e.starts_with(d)) && !e.ends_with(" (deleted)") {
                return (*pid, program(e));
            }
            // through /proc, so also a deleted file and one in another mount namespace
            let link = format!("/proc/{}/exe", pid);
            let k = (e.clone(), std::fs::metadata(&link).map_or(0, |m| m.ino()));
            let identity = &mut self.identity;
            let n = *self.copies.entry(k.clone()).or_insert_with(|| identity.look(&link));
            used.insert(k);
            (*pid, n.map_or_else(|| program(e), String::from))
        }).collect();
        self.copies.retain(|k, _| used.contains(k));
        r
    }
}

pub(crate) fn host_watch() {
    let mut shells = Shells::default();
    let mut helpers = Helpers::new();
    let mut hidden = Hidden::new();
    let mut mem = MemOpen::new();
    let mut names_of = Names::default();
    let mut packages = Packages::new();
    let mut busy = Busy::new(busy::LONG);
    let mut dropped = 0usize;
    let mut last_alert: Option<Instant> = None;
    let mut tick = 0u64;
    while stop_signal() == 0 {
        let start = Instant::now();
        let pids = listed();
        let exes: HashMap<i32, String> = pids.iter().filter_map(|p| Some((*p, exe_path(*p)?))).collect();
        let names = names_of.of(&exes);
        let mut out = shells.look(&names, &exes, &mut packages, stdio::read_process);
        out.extend(busy.look(&pids, &mut packages));
        out.extend(helpers.look(tick % 5 == 0, &pids));
        out.extend(hidden.look(&pids));
        mem.update(&names);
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
            mem.wait((EVERY.saturating_sub(start.elapsed())).min(Duration::from_millis(200)));
        }
    }
}
