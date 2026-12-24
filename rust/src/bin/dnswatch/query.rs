//! Queries that wait for their process and their answer, the record written for each, and the rate limit.

use std::collections::{HashMap, VecDeque};
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};
use auditd_modular::audit_text;
use auditd_modular::process::read_text;
use crate::{MAX_PENDING, MAX_PER_SEC, RESOLVER_EXE, RESOLVER_USER};
use crate::audit_trail::Trail;
use crate::dns::{addr_text, Flow, Msg, rcode_name, type_name};
use crate::owner::Owner;

/// The user the local resolver runs as: the system user "systemd-resolve" (passwd(5)), not root. Only a process of
/// that user is the resolver: the exe alone is not enough, any user can start /usr/lib/systemd/systemd-resolved with
/// LD_PRELOAD and send queries from it (review 2026-12-17). No such user: no query is left out as the resolver's.
#[derive(Default)]
pub(crate) struct Resolvers {
    uids: Vec<u32>,
    /// of /etc/passwd when it was read, and when it was looked at
    sign: Option<(u64, i64, i64)>,
    looked: Option<Instant>,
}

impl Resolvers {
    /// Looks at /etc/passwd again after a minute, and reads it when it is another one.
    fn refresh(&mut self, now: Instant) {
        if self.looked.map_or(false, |l| now.saturating_duration_since(l) < Duration::from_secs(60)) {
            return;
        }
        self.looked = Some(now);
        let sign = std::fs::metadata("/etc/passwd").ok().map(|m| (m.ino(), m.ctime(), m.ctime_nsec()));
        if sign.is_none() || sign != self.sign {
            self.sign = sign;
            self.uids = uids_of(&read_text("/etc/passwd").unwrap_or_default());
        }
    }
}

fn uids_of(passwd: &str) -> Vec<u32> {
    passwd.lines()
        .filter_map(|l| {
            let mut f = l.split(':');
            (f.next() == Some(RESOLVER_USER)).then(|| f.nth(1)?.parse::<u32>().ok()).flatten()
        })
        .filter(|&u| u != 0)
        .collect()
}

/// A query of the resolver: from its user, by its program (or by a process that ended before its exe was read).
fn is_resolver(o: &Owner, uids: &[u32]) -> bool {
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

/// What is asked of the running host.
pub(crate) trait Host {
    /// (inode, uid) of the socket that a query went out from, while it is open
    fn socket(&mut self, f: &Flow, tcp: bool) -> Option<(u32, u32)>;
    /// the inode of the socket that a process has under this number
    fn inode(&self, pid: i32, fd: i32) -> Option<u32>;
    fn owner(&self, pid: i32, uid: u32) -> Owner;
    /// (process, descriptor) of these sockets (inode -> uid), looked for in the processes of `first`, then in `all` or only in the last ones of
    /// these users; and what it took
    fn search(&self, first: &[i32], all: bool, wanted: &HashMap<u32, u32>) -> (HashMap<u32, (i32, i32)>, Duration);
    fn tell(&mut self, text: &str);
}

/// How long a query waits for the audit record of its send before /proc is searched: the packet is seen before the
/// system call returns, its audit record a little after.
const AUDIT_WAIT: Duration = Duration::from_millis(20);
/// A sender that audit does not record (io_uring) may have closed its socket by then, most likely when it has its answer: the last processes of
/// its user are looked at before, after so long without an answer and with one. The record of any other is there by then.
const EARLY: [Duration; 2] = [Duration::from_millis(3), Duration::from_millis(1)];
/// How long for its answer
const ANSWER_WAIT: Duration = Duration::from_secs(3);
/// Queries without an answer are looked at together
const SWEEP: Duration = Duration::from_millis(500);
/// A search is followed by a rest of so many times its length: at most a fifth of a processor, however many programs that audit
/// does not record send queries. All that wait then are searched for at once.
const SEARCH_REST: u32 = 4;
/// Processes that a search found, with the number of their socket: the next one has the same number most of the time
const MAX_RECENT: usize = 8;
const RECENT_KEEP: Duration = Duration::from_secs(600);

struct Pending {
    at: Instant,
    /// the sending socket (inode, uid), when it was still open
    socket: Option<(u32, u32)>,
    owner: Owner,
    /// its process is known, or nobody can tell it any more
    settled: bool,
    /// the last processes of its user were looked at
    asked: bool,
    name: Vec<u8>,
    qtype: u16,
    /// the query could not be read: status MALFORMED whatever the answer
    malformed: bool,
    /// the query went over TCP (RFC 1035 4.2.2)
    tcp: bool,
    /// it has its place among the records of its second
    counted: bool,
    /// the answer, and after how long it came
    answer: Option<(Msg, Duration)>,
}

impl Pending {
    /// When /proc is looked at for it.
    fn due(&self) -> Instant {
        self.at + if self.asked || self.socket.is_none() { AUDIT_WAIT } else { EARLY[self.answer.is_some() as usize] }
    }
}

#[derive(Default)]
pub(crate) struct Queries {
    pub(crate) keep_resolver: bool,
    pub(crate) resolvers: Resolvers,
    /// without an answer
    pending: HashMap<Flow, Pending>,
    /// the same in the order of time (those that were answered meanwhile are still in it)
    times: VecDeque<(Instant, Flow)>,
    /// those of `pending` that are not settled
    open: Vec<Flow>,
    /// answered, not settled: an answer can be faster than the audit record of its query
    answered: Vec<(Flow, Pending)>,
    recent: VecDeque<(i32, i32, Instant)>,
    /// no search before
    rest: Option<Instant>,
    swept: Option<Instant>,
    pub(crate) limit: Limit,
    pub(crate) seen: u64,
    pub(crate) with_socket: u64,
    pub(crate) found: u64,
    pub(crate) skipped: u64,
}

impl Queries {
    /// A query that a process of this host sent.
    pub(crate) fn query(&mut self, f: Flow, m: Msg, tcp: bool, trail: &mut Trail, host: &mut impl Host, now: Instant) {
        self.resolvers.refresh(now);
        self.seen += 1;
        // its socket now, while it is open
        let socket = host.socket(&f, tcp);
        self.with_socket += socket.is_some() as u64;
        // the resolver's own are not recorded: they need no place, and when no more records are written nobody looks who sent them
        let own = !self.keep_resolver && socket.map_or(false, |s| self.resolvers.uids.contains(&s.1));
        if own && self.limit.full(now) {
            // (or of another program that took its user)
            self.limit.dropped += 1;
            return;
        }
        if !own && !self.limit.allow(now) {
            return;
        }
        trail.read(host, now);
        let owner = socket.and_then(|s| self.process(s, trail, host, now));
        self.found += owner.is_some() as u64;
        if !self.keep_resolver && owner.as_ref().map_or(false, |o| is_resolver(o, &self.resolvers.uids)) {
            self.skipped += 1;
            return;
        }
        if self.pending.len() >= MAX_PENDING {
            self.limit.dropped += 1;
            return;
        }
        let settled = owner.is_some();
        let owner = owner.unwrap_or_else(|| Owner::gone(socket.map_or(-1, |s| s.1 as i64)));
        let p = Pending { at: now, socket, owner, settled, asked: false, name: m.name, qtype: m.qtype, malformed: m.malformed, tcp, counted: !own, answer: None };
        // the same socket used the same number again: once more the same query, or another one that hides the first
        if let Some(old) = self.pending.remove(&f) {
            self.open.retain(|o| *o != f);
            if (&old.name, old.qtype) != (&p.name, p.qtype) {
                self.finish(&f, old, trail, host, now);
            }
        }
        if !settled {
            self.open.push(f.clone());
        }
        self.times.push_back((now, f.clone()));
        self.pending.insert(f, p);
    }

    pub(crate) fn answer(&mut self, f: &Flow, m: Msg, trail: &mut Trail, host: &mut impl Host, now: Instant) {
        let Some(mut p) = self.pending.remove(f) else { return };
        p.answer = Some((m, now.saturating_duration_since(p.at)));
        if !p.settled {
            trail.read(host, now);
            self.answered.push((f.clone(), p));
            self.settle(trail, host, now);
        } else {
            self.finish(f, p, trail, host, now);
        }
    }

    /// Whether the audit record of a query is still awaited.
    pub(crate) fn wait(&self) -> bool {
        !self.open.is_empty() || !self.answered.is_empty()
    }

    /// When look() has something to do that no packet and no record will tell.
    pub(crate) fn next(&mut self) -> Option<Instant> {
        while self.times.front().map_or(false, |(at, f)| self.pending.get(f).map_or(true, |p| p.at != *at)) {
            self.times.pop_front();
        }
        let first = self.answered.iter().map(|a| a.1.due()).chain(self.open.iter().filter_map(|f| Some(self.pending.get(f)?.due()))).min();
        let search = first.map(|at| self.rest.map_or(at, |r| at.max(r)));
        let old = self.times.front().map(|(at, _)| (*at + ANSWER_WAIT).max(self.swept.map_or(*at, |s| s + SWEEP)));
        [search, old].into_iter().flatten().min()
    }

    /// Called after new records and at next().
    pub(crate) fn look(&mut self, trail: &Trail, host: &mut impl Host, now: Instant) {
        if self.wait() {
            self.settle(trail, host, now);
        }
        if self.times.front().map_or(true, |t| now < t.0 + ANSWER_WAIT) || self.swept.map_or(false, |s| now < s + SWEEP) {
            return;
        }
        self.swept = Some(now);
        while let Some((at, f)) = self.times.front().filter(|t| now >= t.0 + ANSWER_WAIT).cloned() {
            self.times.pop_front();
            if self.pending.get(&f).map_or(false, |p| p.at == at) {
                let p = self.pending.remove(&f).unwrap();
                self.finish(&f, p, trail, host, now);
            }
        }
    }

    /// The process of a socket, from the audit trail or from the last searches.
    fn process(&mut self, (ino, uid): (u32, u32), trail: &Trail, host: &impl Host, now: Instant) -> Option<Owner> {
        trail.by_inode(ino).or_else(|| {
            self.recent.retain(|r| now.saturating_duration_since(r.2) < RECENT_KEEP);
            let i = self.recent.iter().position(|r| host.inode(r.0, r.1) == Some(ino))?;
            let (pid, fd, _) = self.recent.remove(i)?;
            self.recent.push_front((pid, fd, now));
            Some(host.owner(pid, uid))
        })
    }

    /// The process of the queries that wait for it: the audit trail, and when they waited long enough every process's
    /// descriptors (the socket may still be open).
    fn settle(&mut self, trail: &Trail, host: &mut impl Host, now: Instant) {
        let mut all = std::mem::take(&mut self.answered);
        for f in std::mem::take(&mut self.open) {
            all.extend(self.pending.remove(&f).map(|p| (f, p)));
        }
        // of those that wait long enough, and of the others
        let mut wanted: [HashMap<u32, u32>; 2] = Default::default();
        let may = self.rest.map_or(true, |r| now >= r);
        for (f, p) in &mut all {
            let late = now >= p.at + AUDIT_WAIT;
            let Some(s) = p.socket else {
                // who sent to this server then is all that can be said (finish)
                p.settled = late;
                continue;
            };
            if let Some(o) = self.process(s, trail, host, now) {
                (p.owner, p.settled) = (o, true);
                self.found += 1;
            } else if may && now >= p.due() {
                p.asked = true;
                // a socket that is already closed is in no process: no need to read every process's descriptors
                if host.socket(f, p.tcp).map(|x| x.0) == Some(s.0) {
                    wanted[!late as usize].insert(s.0, s.1);
                } else {
                    p.settled = late;
                }
            }
        }
        // a look at all is one at the last ones too
        let every = !wanted[0].is_empty();
        let [mut wanted, others] = wanted;
        wanted.extend(others);
        if !wanted.is_empty() {
            let first: Vec<i32> = self.recent.iter().map(|r| r.0).collect();
            let (found, took) = host.search(&first, every, &wanted);
            self.rest = Some(now + took * (SEARCH_REST + 1));
            for (_, p) in all.iter_mut().filter(|x| !x.1.settled) {
                let Some((ino, uid)) = p.socket.filter(|s| wanted.contains_key(&s.0)) else { continue };
                p.settled = now >= p.at + AUDIT_WAIT;
                let Some(&(pid, fd)) = found.get(&ino) else { continue };
                p.settled = true;
                self.recent.retain(|r| r.0 != pid);
                self.recent.push_front((pid, fd, now));
                self.recent.truncate(MAX_RECENT);
                p.owner = host.owner(pid, uid);
                self.found += 1;
            }
        }
        for (f, p) in all {
            match (p.answer.is_some(), p.settled) {
                (true, true) => self.finish(&f, p, trail, host, now),
                (true, false) => self.answered.push((f, p)),
                (false, true) if !self.keep_resolver && is_resolver(&p.owner, &self.resolvers.uids) => self.skipped += 1,
                (false, settled) => {
                    if !settled {
                        self.open.push(f.clone());
                    }
                    self.pending.insert(f, p);
                }
            }
        }
    }

    /// The watcher stops: what waits is told as far as it is known.
    pub(crate) fn stop(&mut self, trail: &Trail, host: &mut impl Host, now: Instant) {
        let mut all = std::mem::take(&mut self.answered);
        all.extend(self.pending.drain());
        all.sort_by_key(|x| x.1.at);
        all.into_iter().for_each(|(f, p)| self.finish(&f, p, trail, host, now));
    }

    /// The record of a query that has its answer or gets none.
    fn finish(&mut self, f: &Flow, mut p: Pending, trail: &Trail, host: &mut impl Host, now: Instant) {
        // no process, or one that ended before its exe could be read
        if p.owner.pid < 0 || p.owner.exe.is_empty() {
            let known = p.owner.pid;
            if let Some(o) = p.socket.and_then(|s| trail.by_inode(s.0)).or_else(|| trail.near(&f.server, p.at, p.owner.uid)) {
                // a pid from the socket scan wins over a guess by time
                if known < 0 || o.how == "audit" || o.pid == known {
                    p.owner = o;
                }
            }
        }
        if !self.keep_resolver && is_resolver(&p.owner, &self.resolvers.uids) {
            self.skipped += 1;
        } else if p.counted || self.limit.allow(now) {
            host.tell(&record(&p, f, now));
        }
    }
}

fn record(p: &Pending, f: &Flow, now: Instant) -> String {
    let o = &p.owner;
    let (status, answers, results, after) = match &p.answer {
        Some((m, after)) => (rcode_name(m.rcode), m.answers, m.results.as_slice(), *after),
        None => ("TIMEOUT".into(), 0, &b""[..], now.saturating_duration_since(p.at)),
    };
    let status = if p.malformed { "MALFORMED".into() } else { status };
    // name and results before exe and command line: their length is bounded (255 and about 1024 bytes), so a cut
    // never reaches them
    format!("QUERY pid={} ppid={} uid={} type={} status={} answers={} server={} sport={} proto={} latency_ms={} owner={} \
             name={} results={} comm={} exe={} cmdline={}",
            o.pid, o.ppid, o.uid, type_name(p.qtype), status, answers, addr_text(&f.server), f.cport,
            if p.tcp { "tcp" } else { "udp" },
            after.as_millis(), o.how, audit_text(&p.name), audit_text(results), audit_text(&o.comm),
            audit_text(&capped(&o.exe)), audit_text(&capped(&o.cmd)))
}

/// At most MAX_PER_SEC records a second, counted when the query is seen: for one that is not recorded nothing else is done.
#[derive(Default)]
pub(crate) struct Limit {
    sec: Option<Instant>,
    n: usize,
    dropped: u64,
    told: Option<Instant>,
}

impl Limit {
    fn full(&mut self, now: Instant) -> bool {
        if self.sec.map_or(true, |s| now.saturating_duration_since(s) >= Duration::from_secs(1)) {
            self.sec = Some(now);
            self.n = 0;
        }
        self.n >= MAX_PER_SEC
    }

    fn allow(&mut self, now: Instant) -> bool {
        if self.full(now) {
            self.dropped += 1;
            return false;
        }
        self.n += 1;
        true
    }

    /// When report() has something to say.
    pub(crate) fn next(&self, now: Instant) -> Option<Instant> {
        (self.dropped > 0).then(|| self.told.map_or(now, |t| t + Duration::from_secs(10)))
    }

    /// `kernel`: packets that it dropped since the last call.
    pub(crate) fn report(&mut self, kernel: u32, host: &mut impl Host, now: Instant) {
        self.dropped += kernel as u64;
        if self.next(now).map_or(false, |t| now >= t) {
            host.tell(&format!("ALERT dropped={} (more than {} queries a second, or packets the kernel dropped)", self.dropped, MAX_PER_SEC));
            self.dropped = 0;
            self.told = Some(now);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::audit_trail::tests::sent;

    /// A host with these sockets and descriptors.
    #[derive(Default)]
    pub(crate) struct Fake {
        /// port of the client -> (inode, uid)
        pub(crate) sockets: HashMap<u16, (u32, u32)>,
        /// (process, descriptor) -> inode
        pub(crate) fds: HashMap<(i32, i32), u32>,
        pub(crate) took: Duration,
        pub(crate) searches: std::cell::Cell<usize>,
        /// the last processes
        pub(crate) newest: Vec<i32>,
        pub(crate) told: Vec<String>,
    }

    impl Host for Fake {
        fn socket(&mut self, f: &Flow, _: bool) -> Option<(u32, u32)> {
            self.sockets.get(&f.cport).copied()
        }
        fn inode(&self, pid: i32, fd: i32) -> Option<u32> {
            self.fds.get(&(pid, fd)).copied()
        }
        fn owner(&self, pid: i32, uid: u32) -> Owner {
            let exe = if uid == 990 { RESOLVER_EXE.to_vec() } else { format!("/proc/{}", pid).into_bytes() };
            Owner { pid, ppid: 1, uid: uid as i64, exe, comm: b"c".to_vec(), cmd: format!("cmd {}", pid).into_bytes(), how: "found" }
        }
        fn search(&self, first: &[i32], all: bool, wanted: &HashMap<u32, u32>) -> (HashMap<u32, (i32, i32)>, Duration) {
            self.searches.set(self.searches.get() + 1);
            let may = |p: &i32| all || first.contains(p) || self.newest.contains(p);
            (self.fds.iter().filter(|f| wanted.contains_key(f.1) && may(&f.0.0)).map(|f| (*f.1, *f.0)).collect(), self.took)
        }
        fn tell(&mut self, text: &str) {
            self.told.push(text.into());
        }
    }

    impl Fake {
        /// pid, status, latency and how the process was found, of each record
        fn records(&mut self) -> Vec<String> {
            let word = |t: &str, k: &str| t.split(' ').find_map(|w| w.strip_prefix(k)).unwrap_or("").to_string();
            std::mem::take(&mut self.told).iter().map(|t| if t.starts_with("QUERY") {
                [word(t, "pid="), word(t, "status="), word(t, "latency_ms="), word(t, "owner="), word(t, "name=")].join(" ")
            } else {
                t.clone()
            }).collect()
        }
    }

    fn flow(cport: u16, id: u16) -> Flow {
        Flow { client: vec![127, 0, 0, 1], cport, server: vec![127, 0, 0, 53], id }
    }

    fn msg(name: &str) -> Msg {
        Msg { malformed: false, id: 1, response: false, rcode: 0, name: name.into(), qtype: 1, answers: 0, results: Vec::new() }
    }

    struct Lab {
        q: Queries,
        t: Trail,
        h: Fake,
        start: Instant,
    }

    impl Lab {
        fn new() -> Lab {
            let start = Instant::now();
            // /etc/passwd is not read here
            let resolvers = Resolvers { uids: vec![990], sign: None, looked: Some(start + Duration::from_secs(1 << 20)) };
            Lab { q: Queries { resolvers, ..Default::default() }, t: Trail::default(), h: Fake::default(), start }
        }
        fn at(&self, us: u64) -> Instant {
            self.start + Duration::from_micros(us)
        }
        fn query(&mut self, us: u64, cport: u16, name: &str) {
            let now = self.at(us);
            self.q.query(flow(cport, 1), msg(name), false, &mut self.t, &mut self.h, now);
        }
        fn answer(&mut self, us: u64, cport: u16) {
            let now = self.at(us);
            self.q.answer(&flow(cport, 1), msg(""), &mut self.t, &mut self.h, now);
        }
        fn audit(&mut self, us: u64, pid: i32, uid: u32, fd: i32) {
            let now = self.at(us);
            sent(&mut self.t, &self.h, now, us, pid, uid, fd, "/bin/x");
        }
        fn look(&mut self, us: u64) {
            let now = self.at(us);
            self.q.look(&self.t, &mut self.h, now);
        }
        /// the time of the next look, in microseconds
        fn next(&mut self) -> Option<u128> {
            self.q.next().map(|t| (t - self.start).as_micros())
        }
    }

    #[test]
    fn an_answer_before_the_audit_record() {
        let mut l = Lab::new();
        l.h.sockets.insert(4000, (100, 1000));
        l.h.fds.insert((7, 3), 100);
        l.query(0, 4000, "a");
        assert!(l.q.wait() && l.next() == Some(3_000));
        l.answer(300, 4000);
        assert_eq!(l.next(), Some(1_000));
        // the same socket asks again, with the same number, before it is known whose it is
        l.query(400, 4000, "b");
        assert_eq!((l.h.records(), l.q.wait()), (vec![], true));
        l.audit(900, 7, 1000, 3);
        l.look(900);
        assert_eq!((l.h.records(), l.q.wait()), (vec!["7 NOERROR 0 audit \"a\"".to_string()], false));
        l.answer(5_400, 4000);
        assert_eq!(l.h.records(), ["7 NOERROR 5 audit \"b\""]);
        // the third one: its process is known at once
        l.query(6_000, 4000, "c");
        assert!(!l.q.wait());
        // no answer
        assert_eq!(l.next(), Some(3_006_000));
        l.look(3_005_000);
        assert!(l.h.records().is_empty());
        l.look(3_006_000);
        assert_eq!((l.h.records(), l.next(), l.q.pending.len(), l.h.searches.get()), (vec!["7 TIMEOUT 3000 audit \"c\"".to_string()], None, 0, 0));
        // the next one is looked at with those that follow it
        l.query(3_007_000, 4000, "d");
        l.query(3_007_000 + 3, 4000, "d");
        assert_eq!(l.next(), Some(6_007_003));
        assert_eq!((l.q.seen, l.q.with_socket, l.q.found), (5, 5, 5));
    }

    #[test]
    fn who_is_not_audited() {
        let mut l = Lab::new();
        l.h.took = Duration::from_millis(1);
        l.h.newest = vec![9];
        for (port, ino, pid) in [(4000, 100, 7), (4001, 101, 8), (4002, 102, 9)] {
            l.h.sockets.insert(port, (ino, 1000));
            l.h.fds.insert((pid, 3), ino);
        }
        l.query(0, 4000, "a");
        l.answer(100, 4000);
        l.look(999);
        assert_eq!((l.h.searches.get(), l.next()), (0, Some(1_000)));
        // the last processes first: it is none of them
        l.look(1_000);
        assert_eq!((l.h.records(), l.h.searches.get(), l.next()), (vec![], 1, Some(20_000)));
        l.look(20_000);
        // the answer came after 100 us, and the record says so
        assert_eq!((l.h.records(), l.h.searches.get()), (vec!["7 NOERROR 0 found \"a\"".to_string()], 2));
        // two others: one search for both, after the rest of the last one; and the answer of one is not needed for it
        l.query(21_000, 4001, "b");
        l.query(23_000, 4002, "c");
        l.answer(24_500, 4002);
        l.look(24_500);
        assert_eq!((l.h.searches.get(), l.next()), (2, Some(25_000)));
        l.look(25_000);
        assert_eq!((l.h.records(), l.h.searches.get(), l.next()), (vec!["9 NOERROR 1 found \"c\"".to_string()], 3, Some(41_000)));
        l.look(41_000);
        assert_eq!((l.h.records(), l.h.searches.get(), l.q.wait()), (vec![], 4, false));
        l.answer(71_000, 4001);
        assert_eq!(l.h.records(), ["8 NOERROR 50 found \"b\""]);
        // a new socket under the number of the last one needs no search
        l.h.sockets.insert(4003, (103, 1000));
        l.h.fds.insert((8, 3), 103);
        l.query(80_000, 4003, "d");
        assert!(!l.q.wait() && l.q.recent[0].0 == 8);
        // closed while it waits: a search would find nothing, only the audit record may still come
        l.h.sockets.insert(4004, (104, 1000));
        l.query(500_000, 4004, "e");
        l.h.sockets.remove(&4004);
        l.look(503_000);
        assert_eq!((l.q.wait(), l.next()), (true, Some(520_000)));
        l.look(520_000);
        assert!(!l.q.wait());
        l.answer(530_000, 4004);
        assert_eq!((l.h.records(), l.h.searches.get()), (vec!["-1 NOERROR 30 gone \"e\"".to_string()], 4));
        // those that were found long ago are not asked
        l.query(700_000_000, 4004, "f");
        l.h.sockets.insert(4004, (104, 1000));
        l.query(700_000_000, 4004, "f");
        assert!(l.q.recent.is_empty());
    }

    #[test]
    fn the_same_number_again() {
        let mut l = Lab::new();
        l.h.sockets.insert(4000, (100, 1000));
        l.h.fds.insert((7, 3), 100);
        l.audit(0, 7, 1000, 3);
        // asked once more, because no answer came: one record
        l.query(10, 4000, "a");
        l.query(1_000_000, 4000, "a");
        assert!(l.h.records().is_empty());
        // another question would hide it
        l.query(1_100_000, 4000, "b");
        assert_eq!(l.h.records(), ["7 TIMEOUT 100 audit \"a\""]);
        l.answer(1_105_000, 4000);
        assert_eq!((l.h.records(), l.q.pending.len(), l.q.wait()), (vec!["7 NOERROR 5 audit \"b\"".to_string()], 0, false));
        // the same while nobody is known to have sent it; then the watcher stops
        l.h.sockets.insert(4001, (101, 1000));
        l.query(2_000_000, 4001, "c");
        l.query(2_001_000, 4001, "d");
        assert_eq!((l.h.records().len(), l.q.open.len()), (1, 1));
        l.query(2_002_000, 4000, "e");
        let now = l.at(2_010_000);
        l.q.stop(&l.t, &mut l.h, now);
        assert_eq!(l.h.records(), ["-1 TIMEOUT 9 gone \"d\"", "7 TIMEOUT 8 audit \"e\""]);
    }

    #[test]
    fn a_closed_socket() {
        let mut l = Lab::new();
        l.query(0, 4000, "a");
        assert_eq!(l.next(), Some(20_000));
        l.answer(100, 4000);
        // two who sent to this server at that time: the nearer one is a guess, and it is made when both are known
        l.audit(300, 7, 1000, 3);
        l.look(300);
        assert!(l.h.records().is_empty());
        l.audit(15_000, 8, 1000, 3);
        l.look(20_000);
        assert_eq!(l.h.records(), ["7 NOERROR 0 audit-ambiguous \"a\""]);
        l.query(900_000, 4000, "b");
        l.audit(900_300, 8, 1000, 3);
        l.answer(950_000, 4000);
        assert_eq!((l.h.records(), l.h.searches.get()), (vec!["8 NOERROR 50 audit-near \"b\"".to_string()], 0));
    }

    #[test]
    fn the_resolver_and_a_flood() {
        let mut l = Lab::new();
        l.h.sockets = [(4000, (100, 990)), (4001, (101, 1000)), (4002, (102, 990))].into();
        l.h.fds = [((5, 9), 100), ((7, 3), 101), ((6, 9), 102)].into();
        // its own query, known later and known at once
        l.query(0, 4000, "r");
        l.audit(100, 5, 990, 9);
        l.look(100);
        l.query(200, 4000, "r");
        assert!(l.q.pending.is_empty() && l.q.answered.is_empty() && l.q.skipped == 2 && l.q.limit.n == 0);
        // another program of its user is recorded
        l.t.take_test(102, l.start, Owner { pid: 6, ppid: 1, uid: 990, exe: b"/tmp/x".to_vec(), how: "audit", ..Default::default() });
        l.query(300, 4002, "x");
        l.answer(400, 4002);
        assert_eq!((l.h.records(), l.q.limit.n), (vec!["6 NOERROR 0 audit \"x\"".to_string()], 1));
        l.audit(500, 7, 1000, 3);
        for i in 0..MAX_PER_SEC as u64 + 5 {
            l.query(1000 + i, 4001, "f");
            l.answer(1000 + i, 4001);
        }
        // the resolver's count as lost now: nobody looks whether it was the resolver
        l.query(2000, 4000, "r");
        assert_eq!((l.h.records().len(), l.q.limit.dropped, l.q.skipped), (MAX_PER_SEC - 1, 7, 2));
        let now = l.at(3000);
        assert_eq!(l.q.limit.next(now), Some(now));
        l.q.limit.report(2, &mut l.h, now);
        assert!(l.h.told[0].starts_with("ALERT dropped=9 ") && l.q.limit.next(now).is_none());
        l.q.limit.report(1, &mut l.h, now);
        assert_eq!((l.h.told.len(), l.q.limit.next(now)), (1, Some(now + Duration::from_secs(10))));
        // the next second
        l.query(1_100_000, 4001, "g");
        assert_eq!((l.q.limit.n, l.q.pending.len()), (1, 1));
        let mut q = Queries { keep_resolver: true, ..Default::default() };
        q.resolvers = Resolvers { uids: vec![990], sign: None, looked: Some(l.at(1 << 40)) };
        q.query(flow(4000, 1), msg("r"), false, &mut l.t, &mut l.h, now);
        assert_eq!((q.pending.len(), q.skipped), (1, 0));
    }

    #[test]
    fn users() {
        assert_eq!(uids_of("root:x:0:0::/:\nsystemd-resolve:x:990:990::/:/bin/false\nsystemd-resolve:x:0:0::/:\nx:x:5:5::/:\n"), [990]);
        let (mut r, now) = (Resolvers::default(), Instant::now());
        r.refresh(now);
        assert!(r.sign.is_some());
        (r.uids, r.sign) = (vec![1], None);
        r.refresh(now + Duration::from_secs(59));
        assert_eq!(r.uids, [1]);
        r.refresh(now + Duration::from_secs(60));
        assert!(r.uids != [1] && r.sign.is_some());
        // the same file is not read again
        r.uids = vec![1];
        r.refresh(now + Duration::from_secs(600));
        assert_eq!(r.uids, [1]);
    }
}
