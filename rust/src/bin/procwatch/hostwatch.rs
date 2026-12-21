//! What no audit rule can see, looked for in /proc every two seconds (records `auditd-modular-hostwatch ...`):
//!
//! - SOCKET_SHELL (DET-097, EventID 150): a shell or interpreter whose standard input or output is a TCP or UDP
//!   connection, or that a network tool (nc, socat, ...) feeds: a reverse or bind shell (stdio.rs);
//! - KERNEL_HELPER (DET-101, EventID 152): the program the kernel starts as root on the host was changed:
//!   core_pattern, modprobe, hotplug, poweroff_cmd, uevent_helper, release_agent of cgroup v1 (helpers.rs). The value is
//!   compared, so a write from a container, which audit's /proc rule does not match, is seen as well;
//! - HIDDEN_PROCESS (DET-108, EventID 151): a process that answers a system call but is not listed in /proc (hidden.rs);
//! - MEMORY_OPEN (DET-114, EventID 10): /proc/PID/mem of sshd, an agent or a password manager opened (memopen.rs).
//!
//! One thread. A shell that lives less than two seconds, or a value changed and set back within two seconds, is missed.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use auditd_modular::stop_signal;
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

/// The file name of a process's program, without a version ("python3.14" -> "python"); None: a kernel thread or gone.
pub(crate) fn program(pid: i32) -> Option<String> {
    let p = std::fs::read_link(format!("/proc/{}/exe", pid)).ok()?;
    let n = p.file_name()?.to_str()?.trim_end_matches(" (deleted)");
    let s = n.split('.').next().unwrap_or(n).trim_end_matches(|c: char| c.is_ascii_digit());
    Some(if s.is_empty() { n } else { s }.to_string())
}

pub(crate) fn host_watch() {
    let mut shells = Shells::default();
    let mut helpers = Helpers::new();
    let mut hidden = Hidden::new();
    let mut mem = MemOpen::new();
    let mut dropped = 0usize;
    let mut last_alert: Option<Instant> = None;
    let mut tick = 0u64;
    while stop_signal() == 0 {
        let start = Instant::now();
        let pids = listed();
        let names: HashMap<i32, String> = pids.iter().filter_map(|p| Some((*p, program(*p)?))).collect();
        let mut out = Vec::new();
        for s in shells.look(&names, stdio::read_process) {
            out.push(s);
        }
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
