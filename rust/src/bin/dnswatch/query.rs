//! Pending queries, the record written for each, and the rate limit.

use std::collections::VecDeque;
use std::time::{Duration, Instant};
use auditd_modular::audit_text;
use crate::{MAX_PER_SEC, RESOLVER_EXE, RESOLVER_USER};
use crate::audit_trail::{sender_by_inode, sender_near, Senders};
use crate::dns::{addr_text, Flow, Msg, rcode_name, type_name};
use crate::output::emit;
use crate::owner::{Owner, owner_of, pid_of_socket, tcp_lookup, udp_lookup};

/// The user the local resolver runs as: the system user "systemd-resolve" (passwd(5)), not root. Only a process of
/// that user is the resolver: the exe alone is not enough, any user can start /usr/lib/systemd/systemd-resolved with
/// LD_PRELOAD and send queries from it (review 2026-12-17). No such user: no query is left out as the resolver's.
pub(crate) fn resolver_uids() -> Vec<u32> {
    let text = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    text.lines()
        .filter_map(|l| {
            let mut f = l.split(':');
            (f.next() == Some(RESOLVER_USER)).then(|| f.nth(1)?.parse::<u32>().ok()).flatten()
        })
        .filter(|&u| u != 0)
        .collect()
}

/// A query of the resolver: from its user, by its program (or by a process that ended before its exe was read).
pub(crate) fn is_resolver(o: &Owner, uids: &[u32]) -> bool {
    o.uid > 0 && uids.contains(&(o.uid as u32)) && (o.exe == RESOLVER_EXE || o.exe.is_empty())
}

/// At most this many bytes of exe and command line in a record: the kernel cuts the text of a USER record at
/// AUDIT_MESSAGE_TEXT_MAX (8560, linux/audit.h), and a long path written in hex (two characters a byte) took the
/// name and the results out of it (review 2026-12-17). Cut values end with "...".
const TEXT_MAX: usize = 1024;

fn capped(v: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    if v.len() <= TEXT_MAX {
        std::borrow::Cow::Borrowed(v)
    } else {
        let mut c = v[..TEXT_MAX - 3].to_vec();
        c.extend_from_slice(b"...");
        std::borrow::Cow::Owned(c)
    }
}

pub(crate) struct Pending {
    pub(crate) at: Instant,
    /// the sending socket (inode, uid) whose process is still to be found
    pub(crate) wait: Option<(u32, u32)>,
    /// the sending socket's inode, when it was found
    pub(crate) ino: Option<u32>,
    pub(crate) name: Vec<u8>,
    pub(crate) qtype: u16,
    /// the query could not be read: status MALFORMED whatever the answer
    pub(crate) malformed: bool,
    pub(crate) sport: u16,
    pub(crate) owner: Owner,
    /// the query went over TCP (RFC 1035 4.2.2)
    pub(crate) tcp: bool,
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
    // (a TCP query's socket is looked up as TCP: as UDP it was never found, and every such query was "gone")
    let now = if p.tcp { tcp_lookup(&f.client, f.cport, &f.server) } else { udp_lookup(&f.client, f.cport, &f.server) };
    if now.map(|x| x.0) != Some(ino) {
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
    let status = if p.malformed { "MALFORMED".into() } else { status };
    // name and results before exe and command line: their length is bounded (255 and about 1024 bytes), so a cut
    // never reaches them
    format!("QUERY pid={} ppid={} uid={} type={} status={} answers={} server={} sport={} proto={} latency_ms={} owner={} \
             name={} results={} comm={} exe={} cmdline={}",
            o.pid, o.ppid, o.uid, type_name(p.qtype), status, answers, addr_text(&f.server), p.sport,
            if p.tcp { "tcp" } else { "udp" },
            p.at.elapsed().as_millis(), o.how, audit_text(&p.name), audit_text(results), audit_text(&o.comm),
            audit_text(&capped(&o.exe)), audit_text(&capped(&o.cmd)))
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
