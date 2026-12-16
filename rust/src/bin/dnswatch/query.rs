//! Pending queries, the record written for each, and the rate limit.

use std::collections::VecDeque;
use std::time::{Duration, Instant};
use auditd_modular::audit_text;
use crate::{MAX_PER_SEC, RESOLVER_EXE};
use crate::audit_trail::{sender_by_inode, sender_near, Senders};
use crate::dns::{addr_text, Flow, Msg, rcode_name, type_name};
use crate::output::emit;
use crate::owner::{Owner, owner_of, pid_of_socket, udp_lookup};

/// The users the local resolver runs as (other than root): a query from a socket of such a user whose process was not
/// read is the resolver's too.
pub(crate) fn resolver_uids() -> Vec<u32> {
    let mut v = Vec::new();
    let Ok(rd) = std::fs::read_dir("/proc") else { return v };
    for e in rd.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else { continue };
        let Ok(exe) = std::fs::read_link(format!("/proc/{}/exe", pid)) else { continue };
        if std::os::unix::ffi::OsStrExt::as_bytes(exe.as_os_str()) == RESOLVER_EXE {
            if let Ok(md) = e.metadata() {
                let uid = std::os::unix::fs::MetadataExt::uid(&md);
                if uid != 0 && !v.contains(&uid) {
                    v.push(uid);
                }
            }
        }
    }
    v
}

pub(crate) fn is_resolver(o: &Owner, uids: &[u32]) -> bool {
    o.exe == RESOLVER_EXE || (o.exe.is_empty() && o.uid > 0 && uids.contains(&(o.uid as u32)))
}

pub(crate) struct Pending {
    pub(crate) at: Instant,
    /// the sending socket (inode, uid) whose process is still to be found
    pub(crate) wait: Option<(u32, u32)>,
    /// the sending socket's inode, when it was found
    pub(crate) ino: Option<u32>,
    pub(crate) name: Vec<u8>,
    pub(crate) qtype: u16,
    pub(crate) sport: u16,
    pub(crate) owner: Owner,
}

/// How long a query waits for the audit record of its send before /proc is searched: the packet is seen before the
/// system call returns, its audit record a little after.
pub(crate) const AUDIT_WAIT: Duration = Duration::from_millis(20);

/// The process of a query found by neither the audit trail nor the recent senders when it was sent: the audit trail
/// again, then every process's descriptors (the socket may still be open). Returns true when found.
pub(crate) fn settle(p: &mut Pending, f: &Flow, senders: &Senders, recent: &mut VecDeque<i32>) -> bool {
    let Some((ino, uid)) = p.wait.take() else { return p.owner.pid >= 0 };
    if let Some(o) = sender_by_inode(senders, ino) {
        p.owner = o;
        return true;
    }
    // a socket that is already closed is in no process: no need to read every process's descriptors
    if udp_lookup(&f.client, f.cport, &f.server).map(|x| x.0) != Some(ino) {
        p.owner = Owner { pid: -1, ppid: -1, uid: uid as i64, how: "gone", ..Default::default() };
        return false;
    }
    if let Some(pid) = pid_of_socket(ino, uid, recent, true) {
        recent.retain(|&x| x != pid);
        recent.push_front(pid);
        recent.truncate(8);
        p.owner = owner_of(pid, uid);
        return p.owner.pid >= 0;
    }
    p.owner = Owner { pid: -1, ppid: -1, uid: uid as i64, how: "gone", ..Default::default() };
    false
}

/// A query whose socket closed before it was found: the sender from the audit trail.
pub(crate) fn resolve(p: &mut Pending, f: &Flow, senders: &Senders, _keep: bool) {
    // no process, or one that ended before its exe could be read
    if p.owner.pid < 0 || p.owner.exe.is_empty() {
        let known = p.owner.pid;
        if let Some(o) = p.ino.and_then(|i| sender_by_inode(senders, i))
            .or_else(|| sender_near(senders, &f.server, p.at, p.owner.uid))
        {
            // a pid from the socket scan wins over a guess by time
            if known < 0 || o.how == "audit" || o.pid == known {
                p.owner = o;
            }
        }
    }
}

pub(crate) fn record(p: &Pending, f: &Flow, answer: Option<&Msg>) -> String {
    let o = &p.owner;
    let (status, answers, results) = match answer {
        Some(m) => (rcode_name(m.rcode), m.answers, m.results.as_slice()),
        None => ("TIMEOUT".into(), 0, &b""[..]),
    };
    format!("QUERY pid={} ppid={} uid={} type={} status={} answers={} server={} sport={} latency_ms={} owner={} \
             exe={} comm={} name={} results={} cmdline={}",
            o.pid, o.ppid, o.uid, type_name(p.qtype), status, answers, addr_text(&f.server), p.sport,
            p.at.elapsed().as_millis(), o.how, audit_text(&o.exe), audit_text(&o.comm), audit_text(&p.name),
            audit_text(results), audit_text(&o.cmd))
}

pub(crate) struct Limit {
    pub(crate) sec: Instant,
    pub(crate) n: usize,
    pub(crate) dropped: u64,
    pub(crate) last_alert: Option<Instant>,
}

impl Limit {
    pub(crate) fn allow(&mut self) -> bool {
        if self.sec.elapsed() >= Duration::from_secs(1) {
            self.sec = Instant::now();
            self.n = 0;
        }
        self.n += 1;
        if self.n > MAX_PER_SEC {
            self.dropped += 1;
            return false;
        }
        true
    }

    pub(crate) fn report(&mut self, kernel: u32) {
        self.dropped += kernel as u64;
        if self.dropped > 0 && self.last_alert.map_or(true, |t| t.elapsed() >= Duration::from_secs(10)) {
            emit(&format!("ALERT dropped={} (more than {} queries a second, or packets the kernel dropped)",
                          self.dropped, MAX_PER_SEC));
            self.dropped = 0;
            self.last_alert = Some(Instant::now());
        }
    }
}
