//! One record for what a process moved to or from one peer and service: sums of all its connections there, written when nothing
//! moved for a while, and every five minutes of a long transfer.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};
use auditd_modular::process::Proc;
use crate::kernel::{Moved, Way, MPTCP, TCP};

const QUIET: Duration = Duration::from_secs(10);
const LONG: Duration = Duration::from_secs(300);
/// A flow with fewer bytes than a record needs is kept this long: a slow one gets there
const KEEP: Duration = Duration::from_secs(3600);
/// When there is no room, one that moved something in this time stays rather than one that is quiet
const ACTIVE: Duration = Duration::from_secs(3);
const MAX: usize = 16384;
const MAX_PORTS: usize = 1024;
/// ... and with long names and command lines no more bytes of them than this
const MAX_BYTES: usize = 8 << 20;

type Key = (i32, u16, u16, Way, Option<IpAddr>, u16);

struct Flow {
    p: Proc,
    sent: u64,
    received: u64,
    /// the ports that differ between the connections of the flow
    ports: HashSet<u16>,
    since: Instant,
    last: Instant,
}

#[derive(Default)]
pub(crate) struct Flows {
    all: HashMap<Key, Flow>,
    /// of the processes in it, since they were counted last
    bytes: usize,
    pub(crate) forgotten: u64,
}

/// "tcp", or the address family of a socket whose peer is not read.
pub(crate) fn proto(family: u16, proto: u16) -> String {
    match (family, proto) {
        (2 | 10, TCP) => "tcp".into(),
        (2 | 10, 17) => "udp".into(),
        (2 | 10, 1) => "icmp".into(),
        (2 | 10, 58) => "icmp6".into(),
        (2 | 10, 132) => "sctp".into(),
        (2 | 10, MPTCP) => "mptcp".into(),
        (2 | 10, 136) => "udplite".into(),
        (2 | 10, n) => format!("ip-{}", n),
        (17, _) => "packet".into(),
        (40, _) => "vsock".into(),
        (31, _) => "bluetooth".into(),
        (30, _) => "tipc".into(),
        (n, _) => format!("family-{}", n),
    }
}

/// "raddr=198.51.100.7 rport=443": of a connection to this host the port of the service here.
pub(crate) fn peer(way: Way, peer: Option<IpAddr>, port: u16) -> String {
    format!("raddr={} {}={}", peer.map_or("unknown".to_string(), |p| p.to_string()), if way == Way::Out { "rport" } else { "lport" }, port)
}

impl Flows {
    pub(crate) fn add(&mut self, m: &Moved, p: &Proc, now: Instant) {
        let (port, other) = if m.way == Way::Out { (m.rport, m.lport) } else { (m.lport, m.rport) };
        let key = (p.pid, m.family, m.proto, m.way, m.peer, port);
        if !self.all.contains_key(&key) {
            self.bytes += p.weight();
            let bytes = |all: &HashMap<Key, Flow>| all.values().map(|f| f.p.weight()).sum::<usize>();
            if self.bytes >= MAX_BYTES {
                self.bytes = bytes(&self.all) + p.weight();
            }
            while self.all.len() >= MAX || self.bytes >= MAX_BYTES && !self.all.is_empty() {
                // a tenth: first the quiet ones, of these those that sent least. Neither many small ones nor many large ones must hide one that goes on
                let rank = |f: &Flow| (now.duration_since(f.last) < ACTIVE, f.sent, f.last);
                let mut t: Vec<_> = self.all.values().map(rank).collect();
                t.sort_unstable();
                let old = t[t.len() / 10];
                let n = self.all.len();
                self.all.retain(|_, f| rank(f) > old);
                self.forgotten += (n - self.all.len()) as u64;
                self.bytes = bytes(&self.all) + p.weight();
            }
        }
        let f = self.all.entry(key).or_insert_with(|| Flow { p: p.clone(), sent: 0, received: 0, ports: HashSet::new(), since: now, last: now });
        f.sent += m.sent;
        f.received += m.received;
        f.last = now;
        if f.ports.len() < MAX_PORTS {
            f.ports.insert(other);
        }
    }

    /// The records that are due: `ran` are processes that run another program now, `all` at the end of the watcher.
    pub(crate) fn due(&mut self, now: Instant, min: u64, ran: &HashSet<i32>, all: bool) -> Vec<String> {
        let mut out = Vec::new();
        self.all.retain(|k, f| {
            let end = all || ran.contains(&k.0) || now.duration_since(f.last) >= QUIET;
            let long = now.duration_since(f.since) >= LONG;
            if f.sent >= min && (end || long) {
                out.push(format!("FLOW dir={} proto={} {} sent={} received={} connections={} seconds={} {} {}",
                                 if k.3 == Way::Out { "out" } else { "in" }, proto(k.1, k.2), peer(k.3, k.4, k.5), f.sent, f.received, f.ports.len(),
                                 f.last.duration_since(f.since).as_secs(), f.p.fields(), f.p.names()));
                if end {
                    return false;
                }
                (f.sent, f.received, f.since) = (0, 0, now);
                f.ports.clear();
            }
            // too little so far; a flow that was told and goes on
            !all && !ran.contains(&k.0) && now.duration_since(f.last) < KEEP
        });
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::Who;
    use auditd_modular::procs::nobody;

    fn m(sent: u64, received: u64, lport: u16) -> Moved {
        Moved { who: Who::Thread(1), family: 2, proto: 6, peer: Some("192.0.2.7".parse().unwrap()), lport, rport: 443, way: Way::Out, sent, received }
    }

    #[test]
    fn connections_to_one_service_are_one_record() {
        let (mut f, p, t) = (Flows::default(), nobody(42), Instant::now());
        let none = HashSet::new();
        f.add(&m(6000, 10, 50000), &p, t);
        f.add(&m(6000, 10, 50001), &p, t + Duration::from_secs(4));
        assert!(f.due(t + Duration::from_secs(6), 10_000, &none, false).is_empty());
        let r = f.due(t + Duration::from_secs(14), 10_000, &none, false);
        assert_eq!(r.len(), 1);
        assert!(r[0].starts_with("FLOW dir=out proto=tcp raddr=192.0.2.7 rport=443 sent=12000 received=20 connections=2 seconds=4 pid=42 "), "{}", r[0]);
        assert!(f.all.is_empty());
    }

    #[test]
    fn long_names_take_no_more_room() {
        let (mut f, t) = (Flows::default(), Instant::now());
        for i in 0..10_000 {
            let p = Proc { exe: vec![b'x'; 4000], ..nobody(i) };
            f.add(&m(1, 0, 1), &p, t + Duration::from_millis(i as u64));
            assert!(f.all.len() * 4000 < MAX_BYTES + 5000);
        }
        // the last ones are there, the others are counted as forgotten
        assert!(f.all.len() > 1000 && f.all.keys().any(|k| k.0 == 9_999) && f.forgotten as usize + f.all.len() == 10_000, "{} {}", f.all.len(), f.forgotten);
    }

    #[test]
    fn a_large_one_among_very_many() {
        let none = HashSet::new();
        // names that fill the memory, or so many that they fill the table
        for (p, n) in [(Proc { exe: vec![b'x'; 3900], cwd: Some(vec![b'c'; 3900]), ..nobody(77) }, 1200), (nobody(78), 5000)] {
            let (mut f, t) = (Flows::default(), Instant::now());
            for s in 0..20u64 {
                let now = t + Duration::from_secs(s);
                f.add(&m(1_000_000, 10, 50000), &nobody(42), now);
                for i in 0..n {
                    let x = (i + s * n) as u32;
                    f.add(&Moved { peer: Some(IpAddr::from([198, 18 + (x >> 16) as u8, (x >> 8) as u8, x as u8])), proto: 17, ..m(1, 0, 0) }, &p, now);
                }
            }
            let r = f.due(t + Duration::from_secs(40), 10_000, &none, false);
            assert!(r.len() == 1 && r[0].contains(" sent=20000000 ") && r[0].contains(" pid=42 ") && f.forgotten > 1000, "{} {:?}", f.forgotten, r);
        }
        // others that each sent more than it does in a second, and that were there before
        let (mut f, p, t, mut told) = (Flows::default(), nobody(77), Instant::now(), Vec::new());
        for s in 0..60u64 {
            let now = t + Duration::from_secs(s);
            if (15..45).contains(&s) {
                f.add(&m(20_000, 10, 50000), &nobody(42), now);
            }
            for i in 0..1700 {
                f.add(&Moved { peer: Some(IpAddr::from(0x0b00_0000u32.wrapping_add((i + s * 1700) as u32).to_be_bytes())), ..m(60_000, 0, 1) }, &p, now);
            }
            told.extend(f.due(now, 10_000, &none, false).into_iter().filter(|r| r.contains(" pid=42 ")));
        }
        assert!(told.len() == 1 && told[0].contains(" sent=600000 ") && f.forgotten > 1000, "{} {:?}", f.forgotten, told);
    }

    #[test]
    fn slow_and_long() {
        let (mut f, p, t) = (Flows::default(), nobody(42), Instant::now());
        let none = HashSet::new();
        let at = |s| t + Duration::from_secs(s);
        // 4 000 bytes every ten minutes: told when it is 12 000
        for i in 0..3 {
            f.add(&m(4000, 0, 50000), &p, at(i * 600));
            assert_eq!(f.due(at(i * 600 + 20), 10_000, &none, false).len(), (i == 2) as usize);
        }
        // a transfer that does not end: every five minutes
        let mut n = 0;
        for i in 0..700 {
            f.add(&m(1000, 0, 50000), &p, at(5000 + i));
            n += f.due(at(5000 + i), 10_000, &none, false).len();
        }
        assert_eq!(n, 2);
        // the process runs another program: what it sent before belongs to the old one
        assert_eq!(f.due(at(5700), 10_000, &HashSet::from([42]), false).len(), 1);
        assert!(f.all.is_empty());
    }

    #[test]
    fn accepted_connections_have_the_own_port() {
        let (mut f, p, t) = (Flows::default(), nobody(42), Instant::now());
        for i in 0..3 {
            f.add(&Moved { way: Way::In, lport: 22, rport: 40000 + i, ..m(9000, 1, 0) }, &p, t);
        }
        let r = f.due(t, 10_000, &HashSet::new(), true);
        assert!(r[0].contains("FLOW dir=in proto=tcp raddr=192.0.2.7 lport=22 sent=27000 received=3 connections=3 "), "{}", r[0]);
    }
}
