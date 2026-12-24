//! auditd-modular-procwatch: records every process that was killed by a signal (DET-080, EventID 5).
//!
//! A killed process runs no more code, so no audit rule can record its end (exit_group is never called). The
//! kernel still sends an exit event for every task from its exit path (do_exit -> proc_exit_connector) to the
//! process events connector (NETLINK_CONNECTOR, CN_IDX_PROC; linux/cn_proc.h). This watcher reads those events, so
//! it sees a kill whatever ended the process: kill/tkill/tgkill/pidfd_send_signal from any program, user,
//! container or ABI, systemctl kill, cgroup.kill, the OOM killer, faults, SIGPIPE, timers.
//!
//! For each killed process (main thread only) it writes one USER record into the audit trail:
//!   auditd-modular-procwatch KILLED pid=.. ppid=.. uid=.. signal=9 signame=SIGKILL core=no info=exec comm=".." cmdline=".."
//! (comm and cmdline come from the process, so they are last: a quoted value cannot be read as an earlier field;
//! a value with a quote, backslash, control or non-ASCII character is written in hex, as audit writes untrusted
//! text) and the same line to the journal. Its own state goes out the same way (EventID 142):
//!   auditd-modular-procwatch INFO started tracked=N        (also after a restart: someone may have killed it)
//!   auditd-modular-procwatch INFO stopping signal=15
//!   auditd-modular-procwatch ALERT events lost             (the kernel queue overflowed, ENOBUFS)
//!
//! uid, comm and cmdline are read from /proc when the process executes a program (PROC_EVENT_EXEC) and when the
//! watcher starts: after the kill the process is gone. A forked child that never executed a program is reported
//! with its parent's (info=parent). When more than 20 programs start in a second and no signal ended a process in the last 10 s, they are
//! read together every 50 ms: a program killed before that has its number only (info=gone); the record of its start has the rest.
//!
//! Inbound connections (DET-082, EventID 3): a second thread asks the kernel's socket diagnostics (NETLINK_SOCK_DIAG,
//! linux/sock_diag.h, linux/inet_diag.h) for every TCP socket in state LISTEN or ESTABLISHED, at most once a second and only when the
//! kernel has accepted a connection since the last time (PassiveOpens). An
//! ESTABLISHED socket whose local port is a listening port and that was not there at the previous look is an
//! accepted connection. One USER record each:
//!   auditd-modular-connwatch ACCEPT proto=tcp laddr=.. lport=.. raddr=.. rport=.. uid=.. inode=.. pid=.. comm=.. exe=..
//! uid is the owner of the socket (the server), not the peer. pid, comm and exe are of the process that holds the
//! socket (sockowner.rs: /proc/PID/fd; the process that had the last one of the port and its family first, then those of the socket's user, highest
//! pid first; at most 75 ms a second; `pid=unknown` when it is not found). A connection that opens and closes between two looks
//! is not seen (audit's accept/accept4 records carry no peer address: docs/network.md). At most 200 records a
//! second; the rest is counted in one `auditd-modular-procwatch ALERT inbound dropped=N`. The process needs CAP_SYS_PTRACE
//! and CAP_DAC_READ_SEARCH (the fd directory of another user's process).
//!
//! Executables deleted or replaced while they run (DET-086, EventID 25): a third thread (hostwatch.rs, which knows what each process
//! runs) looks at every program file that runs, every 4 s (exewatch.rs). A program file with link count 0 (deleted, or replaced by rename: its name now points to
//! another file) or a memfd_create file is reported once per file (device, inode) while processes run it:
//!   auditd-modular-exewatch DELETED pid=.. uid=.. dev=M:m inode=.. processes=N at=scan exe=".." comm=".." cmdline=".."
//! (MEMFD instead of DELETED for a memfd; at=start for what was there when the watcher started). Reading the exe link
//! of another user's process is a ptrace access check: needs CAP_SYS_PTRACE (proc_pid_exe(5)).
//!
//! Shells on a network connection, programs the kernel starts as root, hidden processes and opens of credential
//! processes' memory (DET-097, 101, 108, 114): the same thread, hostwatch.rs. `--hidden-scan` looks for hidden processes
//! once and exits.
//!
//! Spec: docs/event-ids.md, "Killed processes". Needs CAP_NET_ADMIN (connector), CAP_AUDIT_WRITE (USER
//! record) and CAP_SYS_PTRACE (exe links); see the systemd unit.
//! Sources: linux/cn_proc.h, linux/connector.h https://github.com/torvalds/linux/blob/master/include/uapi/linux/cn_proc.h
//!          proc(5) https://man7.org/linux/man-pages/man5/proc.5.html

mod busy;
mod connector;
mod connwatch;
mod exewatch;
mod helpers;
mod hidden;
mod hostwatch;
mod memopen;
mod output;
mod proc_info;
mod stdio;

use std::collections::HashSet;
use std::time::{Duration, Instant};
use auditd_modular::{install_signals, stop_signal};
use crate::connector::{connector, i32at, signame, u32at};
use crate::connwatch::conn_watch;
use crate::hostwatch::{changed, host_watch, listed};
use crate::output::{emit, enc, enc_cap};
use crate::proc_info::{read_proc, scan, Info};

const NETLINK_CONNECTOR: i32 = 11;
const CN_IDX_PROC: u32 = 1;
const CN_VAL_PROC: u32 = 1;
const PROC_CN_MCAST_LISTEN: u32 = 1;
const PROC_EVENT_EXEC: u32 = 0x2;
const PROC_EVENT_EXIT: u32 = 0x8000_0000;
const NLMSG_DONE: u16 = 3;
const RCVBUF: i32 = 8 << 20;
const SO_RCVBUFFORCE: i32 = 33;
const TAG: &str = "auditd-modular-procwatch";
/// More programs than this started within a second: the events gather for GATHER. Most of these programs are gone by then, and each look at
/// one of them, and each wake for it, costs more than what it did (lab)
const MANY: u32 = 20;
const GATHER: Duration = Duration::from_millis(50);
/// They do not gather for so long after a signal ended a process: who tries an attack until it works lets one program crash after the other, and
/// each record is to have its name
const NAMES: Duration = Duration::from_secs(10);
/// Processes that ended by themselves are not told: the table is compared with /proc after this long, or when it grew by so many
const PRUNE: Duration = Duration::from_secs(10);
/// Where the kernel has only so many pids, one is given again within seconds, perhaps to a child that starts no program of its own
const FEW_PIDS: i32 = 65536;
const GROWN: usize = 4096;

/// When the events gather
struct Burst {
    second: Instant,
    /// programs started in this second, and whether the one before had many
    starts: u32,
    many: bool,
    killed: Option<Instant>,
}

impl Burst {
    fn gathers(&mut self, now: Instant) -> bool {
        if now.saturating_duration_since(self.second) >= Duration::from_secs(1) {
            (self.many, self.second, self.starts) = (self.starts > MANY, now, 0);
        }
        (self.many || self.starts > MANY) && self.killed.map_or(true, |t| now.saturating_duration_since(t) >= NAMES)
    }
}

fn main() {
    auditd_modular::version_flag("auditd-modular-procwatch");
    auditd_modular::small_heap();
    if std::env::args().nth(1).as_deref() == Some("--hidden-scan") {
        std::process::exit(hidden::scan_once());
    }
    if std::env::args().nth(1).as_deref() == Some("--busy-scan") {
        std::process::exit(busy::scan_once(std::env::args().nth(2).and_then(|s| s.parse().ok()).unwrap_or(300)));
    }
    install_signals();
    // listen first, then scan: no process falls between the two
    let sock = match connector(PROC_CN_MCAST_LISTEN) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{}: process events connector: {} (needs CAP_NET_ADMIN)", TAG, e);
            std::process::exit(1);
        }
    };
    let mut table = scan();
    emit(&format!("INFO started version={} tracked={}", auditd_modular::version(), table.len()));
    std::thread::spawn(conn_watch);
    std::thread::spawn(host_watch);
    let mut lost = 0u64;
    let mut last_alert: Option<Instant> = None;
    let mut last_scan = Instant::now();
    let mut stale = false;
    let mut data = vec![0u8; 65536];
    let mut burst = Burst { second: Instant::now(), starts: 0, many: false, killed: None };
    // when the table was compared with /proc, how large it was, and who was missing there
    let mut pruned = (Instant::now(), table.len());
    let mut gone: HashSet<i32> = HashSet::new();
    let prune = if hidden::pid_max() <= FEW_PIDS { Duration::from_secs(1) } else { PRUNE };
    // what the kernel told before the stop signal is still read, for a second at most
    let mut stopping: Option<Instant> = None;
    loop {
        if stopping.is_none() && stop_signal() != 0 {
            stopping = Some(Instant::now());
        }
        if stopping.map_or(false, |t| t.elapsed() >= Duration::from_secs(1)) {
            break;
        }
        // lost events: the table is reread at most once a second, and every overflow is reported (at most one ALERT
        // every 10 s, with the count since the last one); an overflow that comes alone is reported within a second
        // (the receive timeout), not only when another one follows
        if stale && last_scan.elapsed().as_secs_f64() >= 1.0 {
            table = scan();
            gone.clear();
            changed(None);
            last_scan = Instant::now();
            stale = false;
        }
        if lost > 0 && last_alert.map_or(true, |t| t.elapsed().as_secs_f64() >= 10.0) {
            emit(&format!("ALERT events lost overflows={} (process events were dropped by the kernel; table reread)", lost));
            last_alert = Some(Instant::now());
            lost = 0;
        }
        if pruned.0.elapsed() >= prune || (table.len() > pruned.1 + GROWN && pruned.0.elapsed() >= Duration::from_secs(1)) {
            let now = listed();
            // missing twice: if a signal ended it, that was told in between. One that is back has the number of a process that ended: this row is not
            // of it. One that is hidden (hidden.rs) lives
            table.retain(|p, _| !gone.contains(p) || !now.contains(p) && std::fs::metadata(format!("/proc/{}", p)).is_ok());
            gone = table.keys().filter(|p| !now.is_empty() && !now.contains(p)).copied().collect();
            pruned = (Instant::now(), table.len());
        }
        let gather = burst.gathers(Instant::now());
        let n = match if gather || stopping.is_some() { sock.recv_now(&mut data) } else { sock.recv(&mut data) } {
            Ok(n) => n,
            Err(e) => match e.raw_os_error() {
                Some(libc::EAGAIN) if stopping.is_some() => break,
                Some(libc::EAGAIN) if gather => {
                    std::thread::sleep(GATHER);
                    continue;
                }
                Some(libc::ENOBUFS) => {
                    // queue overflowed: events are missing
                    lost += 1;
                    stale = true;
                    continue;
                }
                Some(libc::EINTR) | Some(libc::EAGAIN) => continue,
                _ => {
                    eprintln!("{}: {}", TAG, e);
                    std::process::exit(1);
                }
            },
        };
        let d = &data[..n];
        let mut off = 0usize;
        while off + 16 <= d.len() {
            let nl_len = u32at(d, off) as usize;
            if nl_len < 16 {
                break;
            }
            let ev = off + 16 + 20; // nlmsghdr, cn_msg
            if ev + 16 <= off + nl_len && off + nl_len <= d.len() {
                let what = u32at(d, ev);
                if what == PROC_EVENT_EXEC && ev + 24 <= d.len() {
                    let tgid = i32at(d, ev + 20);
                    changed(Some(tgid));
                    burst.starts += 1;
                    gone.remove(&tgid);
                    // one that is gone already is not the program that this process ran before, nor its parent
                    table.insert(tgid, read_proc(tgid).map_or(Info { uid: -1, comm: Vec::new(), cmd: Vec::new(), src: "gone" }, |i| Info { src: "exec", ..i }));
                } else if what == PROC_EVENT_EXIT && ev + 40 <= d.len() {
                    let pid = i32at(d, ev + 16);
                    let tgid = i32at(d, ev + 20);
                    let code = u32at(d, ev + 24);
                    let ptgid = i32at(d, ev + 36);
                    if pid == tgid {
                        // the main thread: the process
                        changed(Some(tgid));
                        let info = table.remove(&tgid);
                        let sig = code & 0x7f;
                        if sig != 0 {
                            burst.killed = Some(Instant::now());
                            let (info, src) = match info {
                                Some(i) => {
                                    let s = i.src;
                                    (Some(i), s)
                                }
                                None => {
                                    // forked, never executed a program: it is a copy of its parent
                                    let p = table.get(&ptgid).cloned();
                                    let s = if p.is_some() { "parent" } else { "none" };
                                    (p, s)
                                }
                            };
                            let (uid, comm, cmd) = match &info {
                                Some(i) => (i.uid, i.comm.as_slice(), i.cmd.as_slice()),
                                None => (-1, &b""[..], &b""[..]),
                            };
                            emit(&format!(
                                "KILLED pid={} ppid={} uid={} signal={} signame={} core={} info={} comm={} cmdline={}",
                                tgid, ptgid, uid, sig, signame(sig), if code & 0x80 != 0 { "yes" } else { "no" },
                                src, enc(comm), enc_cap(cmd)));
                        }
                    }
                }
            }
            off += (nl_len + 3) & !3;
        }
    }
    emit(&format!("INFO stopping signal={}", stop_signal()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_gather_while_many_programs_start_and_none_is_killed() {
        let t = Instant::now();
        let at = |ms| t + Duration::from_millis(ms);
        let mut b = Burst { second: t, starts: MANY, many: false, killed: None };
        assert!(!b.gathers(at(10)));
        b.starts += 1;
        assert!(b.gathers(at(20)));
        // also in the next second, until it had few
        assert!(b.gathers(at(1000)) && b.starts == 0 && b.gathers(at(1900)) && !b.gathers(at(2000)));
        // a signal ended a process: each program is read at once, however many there are
        b.starts = 10 * MANY;
        b.killed = Some(at(2100));
        assert!(!b.gathers(at(2200)));
        for s in 3..12 {
            b.starts = 10 * MANY;
            assert!(!b.gathers(at(s * 1000)));
        }
        b.starts = 10 * MANY;
        assert!(b.gathers(at(12_100)));
    }
}
