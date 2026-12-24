//! Who sent to port 53: the connect and send records of module 50, read from the audit multicast group (the kernel's copy of the
//! audit trail, like journald; needs CAP_AUDIT_READ).
//!
//! They are read when a query was seen, and otherwise only so often that the kernel's buffer does not overflow: every program that
//! connects anywhere makes one, and a watcher that woke for each would cost each connection 40 us (lab).

use std::collections::VecDeque;
use std::time::{Duration, Instant};
use auditd_modular::{Netlink, NETLINK_AUDIT};
use crate::bpf::{attach_filter, audit_filter};
use crate::owner::Owner;
use crate::query::Host;

pub(crate) const AUDIT_SYSCALL: u16 = 1300;
pub(crate) const AUDIT_SOCKADDR: u16 = 1306;
const AUDIT_NLGRP_READLOG: u32 = 1;
const SENDER_KEEP: Duration = Duration::from_secs(2);
/// Between two looks when no query waits for them, and when very many records come. The first is short enough for a burst after a quiet time: some
/// 9 000 records a second fit in the kernel's buffer
const REST: [Duration; 2] = [Duration::from_millis(20), Duration::from_millis(3)];
/// So many records fit in a third of the kernel's buffer (lab: 185 fill the 416 KB that a service gets)
const THIRD: usize = 60;
/// At one look, before anything else gets its turn
const MOST: usize = 1024;

/// A connect/sendto/sendmsg/sendmmsg to port 53 that the audit rules recorded (module 50, key tactic_c2_network_out).
#[derive(Clone)]
pub(crate) struct Sender {
    at: Instant,
    server: Vec<u8>,
    /// the sending socket, read while it is open (None: it closed first)
    inode: Option<u32>,
    owner: Owner,
}

/// The value of `name=` in an audit record: (text, quoted). A quoted value is text; an unquoted one is a token.
fn audit_tok(text: &[u8], name: &str) -> Option<(Vec<u8>, bool)> {
    let pat = format!(" {}=", name);
    let at = memchr::memmem::find(text, pat.as_bytes())? + pat.len();
    let rest = &text[at..];
    if rest.first() == Some(&b'"') {
        let end = rest[1..].iter().position(|&b| b == b'"')?;
        return Some((rest[1..1 + end].to_vec(), true));
    }
    Some((rest[..rest.iter().position(|&b| b == b' ').unwrap_or(rest.len())].to_vec(), false))
}

/// A field audit may write as untrusted text (exe, comm, saddr): quoted, or hex when it holds other characters.
fn audit_str(text: &[u8], name: &str) -> Option<Vec<u8>> {
    let (v, quoted) = audit_tok(text, name)?;
    if quoted || v.len() % 2 != 0 || !v.iter().all(|b| b.is_ascii_hexdigit()) {
        return Some(v);
    }
    (0..v.len()).step_by(2).map(|i| u8::from_str_radix(std::str::from_utf8(&v[i..i + 2]).ok()?, 16).ok()).collect()
}

/// A number field (pid, ppid, uid: decimal; a0: hex).
fn audit_num(text: &[u8], name: &str, radix: u32) -> Option<i64> {
    let (v, _) = audit_tok(text, name)?;
    i64::from_str_radix(std::str::from_utf8(&v).ok()?, radix).ok()
}

/// (server address, port) of a SOCKADDR record's saddr (struct sockaddr_in / sockaddr_in6, in hex).
fn sockaddr_server(text: &[u8]) -> Option<(Vec<u8>, u16)> {
    let raw = audit_str(text, "saddr")?;
    let fam = u16::from_le_bytes([*raw.first()?, *raw.get(1)?]);
    let port = u16::from_be_bytes([*raw.get(2)?, *raw.get(3)?]);
    match fam {
        // (AF_UNSPEC is taken for IPv4 by a UDP socket: net/ipv4/udp.c, udp_sendmsg())
        0 | 2 => Some((raw.get(4..8)?.to_vec(), port)),
        10 => Some((raw.get(8..24)?.to_vec(), port)),
        _ => None,
    }
}

/// How long ago the kernel wrote the record "audit(1797449879.123:4567): ..." (0 when the clock was set meanwhile).
fn age(text: &[u8], wall: Duration) -> Duration {
    let ms = || {
        let (s, ms) = std::str::from_utf8(text.get(6..20)?).ok()?.split_once('.')?;
        Some(Duration::from_millis(s.parse::<u64>().ok()? * 1000 + ms.parse::<u64>().ok()?))
    };
    ms().and_then(|t| wall.checked_sub(t)).filter(|a| *a < Duration::from_secs(1)).unwrap_or_default()
}

/// The serial number of a record: "audit(1797449879.123:4567): ...".
fn audit_serial(text: &[u8]) -> Option<u64> {
    let c = text.iter().position(|&b| b == b':')?;
    let e = text.iter().position(|&b| b == b')')?;
    std::str::from_utf8(text.get(c + 1..e)?).ok()?.parse().ok()
}

#[derive(Default)]
pub(crate) struct Trail {
    s: Option<Netlink>,
    buf: Vec<u8>,
    /// the network-send SYSCALL records of the last events (the SOCKADDR record of an event comes after its SYSCALL)
    part: VecDeque<(u64, Vec<u8>)>,
    /// every send to port 53 of the last SENDER_KEEP
    senders: VecDeque<Sender>,
    /// nobody needs it before
    rest: Option<Instant>,
    /// how long that is from look to look
    every: Duration,
}

/// Sooner when many records came, later when few did; `lost`: more than the kernel's buffer holds.
fn pace(every: Duration, n: usize, lost: bool) -> Duration {
    match n {
        _ if lost => every / 8,
        n if n > THIRD => every / 2,
        n if n < THIRD / 4 => every * 2,
        _ => every,
    }.clamp(REST[1], REST[0])
}

impl Trail {
    /// Also what is to be told about it.
    pub(crate) fn open() -> (Trail, Option<String>) {
        let mut t = Trail { buf: vec![0u8; 65536], ..Default::default() };
        let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        sa.nl_family = libc::AF_NETLINK as u16;
        sa.nl_groups = AUDIT_NLGRP_READLOG;
        let len = std::mem::size_of::<libc::sockaddr_nl>() as u32;
        let s = Netlink::open(NETLINK_AUDIT, libc::SOCK_RAW, 0).and_then(|s| {
            let r = unsafe { libc::bind(s.0, &sa as *const _ as *const libc::sockaddr, len) };
            if r != 0 { Err(std::io::Error::last_os_error()) } else { Ok(s) }
        });
        let s = match s {
            Ok(s) => s,
            Err(e) => return (t, Some(format!("WARN audit trail not readable ({}): a query whose socket closed first has no process (needs CAP_AUDIT_READ)", e))),
        };
        let rcv: i32 = 8 << 20;
        unsafe { libc::setsockopt(s.0, libc::SOL_SOCKET, libc::SO_RCVBUF, &rcv as *const _ as *const libc::c_void, 4) };
        // only the two records needed pass the kernel; every other record of the host is not copied to this process
        let warn = attach_filter(s.0, &audit_filter()).err().map(|e| format!("WARN audit trail filter not attached ({}): every audit record is read", e));
        t.s = Some(s);
        (t, warn)
    }

    /// What to wait on: nothing (-1) while no query needs a record and the last look is not long ago.
    pub(crate) fn fd(&self, needed: bool) -> i32 {
        self.s.as_ref().filter(|_| needed || self.rest.is_none()).map_or(-1, |s| s.0)
    }

    /// When the next look may be.
    pub(crate) fn next(&mut self, now: Instant) -> Option<Instant> {
        self.rest = self.rest.filter(|r| *r > now);
        self.rest
    }

    /// Takes the records that are there.
    pub(crate) fn read(&mut self, host: &impl Host, now: Instant) {
        let (mut n, mut lost) = (0, false);
        let wall = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        while let Some(s) = self.s.as_ref().filter(|_| n < MOST) {
            let len = match s.recv_now(&mut self.buf) {
                Ok(len) => len,
                // the buffer was full and records are lost: their queries are looked for in /proc
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                    (lost, n) = (true, n + 1);
                    continue;
                }
                Err(_) => break,
            };
            n += 1;
            if len >= 16 {
                let buf = std::mem::take(&mut self.buf);
                let text = &buf[16..len];
                self.take(u16::from_ne_bytes([buf[4], buf[5]]), text, host, now.checked_sub(age(text, wall)).unwrap_or(now));
                self.buf = buf;
            }
        }
        if n > 0 {
            self.every = pace(self.every, n, lost);
            self.rest = Some(now + self.every);
        }
    }

    fn take(&mut self, typ: u16, text: &[u8], host: &impl Host, now: Instant) {
        let Some(serial) = audit_serial(text) else { return };
        match typ {
            AUDIT_SYSCALL if memchr::memmem::find(text, b"key=\"tactic_c2_network_out\"").is_some() => {
                self.part.push_back((serial, text.to_vec()));
                if self.part.len() > 256 {
                    self.part.pop_front();
                }
            }
            AUDIT_SOCKADDR => {
                let Some((server, _)) = sockaddr_server(text).filter(|s| s.1 == 53) else { return };
                let Some(i) = self.part.iter().rposition(|x| x.0 == serial) else { return };
                let (_, sc) = self.part.remove(i).unwrap();
                let pid = audit_num(&sc, "pid", 10).unwrap_or(-1) as i32;
                let uid = audit_num(&sc, "uid", 10).unwrap_or(-1);
                // the socket (a0 is the descriptor of connect/sendto/sendmsg/sendmmsg)
                let inode = audit_num(&sc, "a0", 16).and_then(|fd| host.inode(pid, fd as i32));
                let mut owner = if pid > 0 && inode.is_some() { host.owner(pid, uid.max(0) as u32) } else { Owner::default() };
                if owner.exe.is_empty() {
                    owner = Owner {
                        pid, ppid: audit_num(&sc, "ppid", 10).unwrap_or(-1) as i32, uid,
                        exe: audit_str(&sc, "exe").unwrap_or_default(), comm: audit_str(&sc, "comm").unwrap_or_default(),
                        cmd: Vec::new(), how: "audit",
                    };
                }
                owner.uid = uid;
                owner.how = "audit";
                self.senders.push_back(Sender { at: now, server, inode, owner });
                while self.senders.front().map_or(false, |x| now.saturating_duration_since(x.at) > SENDER_KEEP) || self.senders.len() > 10_000 {
                    self.senders.pop_front();
                }
            }
            _ => {}
        }
    }

    /// The sender of the socket with this inode.
    pub(crate) fn by_inode(&self, inode: u32) -> Option<Owner> {
        self.senders.iter().rev().find(|s| s.inode == Some(inode)).map(|s| s.owner.clone())
    }

    /// The process that sent to `server` closest to `at` (the audit record comes after the syscall, the packet a little
    /// later or earlier); among those of uid `uid` when it is known. Used when the socket closed before it could be read
    /// from either side: owner=audit-near when one process sent to that server within 0.5 s, audit-ambiguous when more did.
    pub(crate) fn near(&self, server: &[u8], at: Instant, uid: i64) -> Option<Owner> {
        let dist = |s: &Sender| if s.at > at { s.at - at } else { at - s.at };
        let near: Vec<&Sender> = self.senders.iter()
            .filter(|s| s.server == server && dist(s) < Duration::from_millis(500) && (uid < 0 || s.owner.uid == uid)).collect();
        let best = near.iter().min_by_key(|s| dist(s))?;
        // more than one process sent to that server then: the nearest is a guess, and the record says so
        let alone = near.iter().all(|s| s.owner.pid == best.owner.pid);
        Some(Owner { how: if alone { "audit-near" } else { "audit-ambiguous" }, ..best.owner.clone() })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::query::tests::Fake;

    /// The two records of a connect to port 53 of 127.0.0.53.
    pub(crate) fn sent(t: &mut Trail, host: &Fake, now: Instant, serial: u64, pid: i32, uid: u32, fd: i32, exe: &str) {
        t.take(AUDIT_SYSCALL, format!("audit(1797449879.123:{}): arch=c000003e syscall=42 success=yes exit=0 a0={:x} a1=7ffd a2=10 a3=0 items=0 ppid=3 pid={} auid=4294967295 uid={} gid=0 \
                                       euid=0 comm=\"x\" exe=\"{}\" key=\"tactic_c2_network_out\"", serial, fd, pid, uid, exe).as_bytes(), host, now);
        t.take(AUDIT_SOCKADDR, format!("audit(1797449879.123:{}): saddr=020000357F0000350000000000000000", serial).as_bytes(), host, now);
    }

    impl Trail {
        pub(crate) fn take_test(&mut self, inode: u32, at: Instant, owner: Owner) {
            self.senders.push_back(Sender { at, server: vec![127, 0, 0, 53], inode: Some(inode), owner });
        }
    }

    #[test]
    fn who_sent() {
        let (mut t, now, mut h) = (Trail::default(), Instant::now(), Fake::default());
        h.fds.insert((7, 19), 100);
        sent(&mut t, &h, now, 5, 7, 1000, 19, "/usr/bin/a b");
        // its socket is closed
        sent(&mut t, &h, now, 6, 8, 1001, 3, "/usr/bin/c");
        let a = t.by_inode(100).unwrap();
        assert_eq!((a.pid, a.ppid, a.uid, a.how, &a.exe[..], &a.cmd[..]), (7, 1, 1000, "audit", &b"/proc/7"[..], &b"cmd 7"[..]));
        assert!(t.by_inode(101).is_none() && t.part.is_empty());
        let to = [127, 0, 0, 53];
        let c = t.near(&to, now, 1001).unwrap();
        assert_eq!((c.pid, c.ppid, c.how, &c.exe[..], &c.comm[..]), (8, 3, "audit-near", &b"/usr/bin/c"[..], &b"x"[..]));
        assert_eq!(t.near(&to, now, -1).unwrap().how, "audit-ambiguous");
        assert!(t.near(&[1, 1, 1, 1], now, -1).is_none() && t.near(&to, now + Duration::from_secs(1), -1).is_none());
        // another port, an address without its syscall, a text of another kind
        let n = t.senders.len();
        t.take(AUDIT_SOCKADDR, b"audit(1.2:6): saddr=020001BB7F000035", &h, now);
        t.take(AUDIT_SOCKADDR, b"audit(1.2:7): saddr=020000357F000035", &h, now);
        t.take(AUDIT_SOCKADDR, b"saddr=02", &h, now);
        assert_eq!(t.senders.len(), n);
        // the old ones go
        sent(&mut t, &h, now + SENDER_KEEP * 2, 9, 7, 1000, 19, "/usr/bin/a");
        assert_eq!(t.senders.len(), 1);
    }

    /// On the running kernel, when the test may (CAP_AUDIT_READ): nothing is waited for between two looks, unless a query needs it.
    #[test]
    fn when_it_is_read() {
        let (mut t, warn) = Trail::open();
        let now = Instant::now();
        if warn.is_none() {
            assert!(t.fd(false) >= 0 && t.next(now).is_none());
        }
        t.rest = Some(now + REST[0]);
        assert_eq!(t.fd(false), -1);
        assert_eq!((t.fd(true) >= 0, t.next(now)), (warn.is_none(), Some(now + REST[0])));
        assert!(t.next(now + REST[0]).is_none());
        t.rest = None;
        t.read(&Fake::default(), now);
        assert!(t.rest.map_or(true, |r| r >= now + REST[1] && r <= now + REST[0]));
    }

    #[test]
    fn as_many_as_come() {
        let ms = Duration::from_millis;
        // so many records a second: the time between two looks that it comes to
        let ends = |rate: usize| {
            let mut every = REST[0];
            for _ in 0..50 {
                let n = rate * every.as_micros() as usize / 1_000_000;
                every = pace(every, n.min(185), n > 185);
            }
            (every, rate * every.as_micros() as usize / 1_000_000)
        };
        assert_eq!((ends(1).0, ends(700).0), (REST[0], REST[0]));
        for rate in [1000, 2500, 10_000, 40_000] {
            let (every, n) = ends(rate);
            assert!(n <= 2 * THIRD && every >= REST[1], "{}: {:?} {}", rate, every, n);
        }
        let (wall, t) = (Duration::from_millis(1797449880_000), b"audit(1797449879.877:4567): x");
        assert_eq!((age(t, wall), age(t, wall + ms(900)), age(t, wall - ms(500)), age(b"audit(1", wall)), (ms(123), ms(0), ms(0), ms(0)));
    }
}
