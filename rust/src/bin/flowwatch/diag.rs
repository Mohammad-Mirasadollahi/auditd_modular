//! Without probes on tracepoints (Linux before 6.5): the counters that TCP keeps for each connection, read from the socket table
//! once a second (sock_diag, struct tcp_info). Weaker: no UDP or ICMP, no connection that begins and ends between two looks, only
//! this network namespace, and the process is the one that holds the socket, not the one that sent.
//! Sources: sock_diag(7) https://man7.org/linux/man-pages/man7/sock_diag.7.html (INET_DIAG_INFO), tcpi_bytes_acked and
//! tcpi_bytes_received (Linux 4.1) https://github.com/torvalds/linux/blob/master/include/uapi/linux/tcp.h.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::Duration;
use auditd_modular::sockowner::find_owners;
use auditd_modular::{nlmsg, Netlink};
use crate::kernel::{Moved, Way, Who, TCP};

const NETLINK_SOCK_DIAG: i32 = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const INET_DIAG_INFO: u16 = 2;
const LISTEN: u8 = 10;
/// established, fin-wait-1 and -2, close-wait, last-ack, listen, closing
const STATES: u32 = 1 << 1 | 1 << 4 | 1 << 5 | 1 << 8 | 1 << 9 | 1 << 10 | 1 << 11;
/// Offsets in struct tcp_info
const ACKED: usize = 120;
const RECEIVED: usize = 128;
const BUDGET: Duration = Duration::from_millis(50);

#[derive(Debug, PartialEq)]
struct Sock {
    cookie: u64,
    state: u8,
    lport: u16,
    rport: u16,
    peer: IpAddr,
    uid: u32,
    inode: u32,
    acked: u64,
    received: u64,
}

/// The sockets of one answer; Ok(true) at its end.
fn parse(buf: &[u8], out: &mut Vec<Sock>) -> Result<bool, i32> {
    let mut at = 0;
    while at + 16 <= buf.len() {
        let len = u32::from_ne_bytes(buf[at..at + 4].try_into().unwrap()) as usize;
        let kind = u16::from_ne_bytes([buf[at + 4], buf[at + 5]]);
        if len < 16 || at + len > buf.len() {
            break;
        }
        let m = &buf[at + 16..at + len];
        match kind {
            3 => return Ok(true),
            2 => return Err(m.get(..4).map_or(1, |b| -i32::from_ne_bytes(b.try_into().unwrap()))),
            SOCK_DIAG_BY_FAMILY if m.len() >= 72 => {
                let n32 = |o: usize| u32::from_ne_bytes(m[o..o + 4].try_into().unwrap());
                let peer = if m[0] == 2 { IpAddr::V4(Ipv4Addr::new(m[24], m[25], m[26], m[27])) } else {
                    let a = Ipv6Addr::from(<[u8; 16]>::try_from(&m[24..40]).unwrap());
                    a.to_ipv4_mapped().map_or(IpAddr::V6(a), IpAddr::V4)
                };
                let (mut acked, mut received, mut a) = (0, 0, 72);
                while a + 4 <= m.len() {
                    let n = u16::from_ne_bytes([m[a], m[a + 1]]) as usize;
                    if n < 4 || a + n > m.len() {
                        break;
                    }
                    let v = &m[a + 4..a + n];
                    if u16::from_ne_bytes([m[a + 2], m[a + 3]]) == INET_DIAG_INFO && v.len() >= RECEIVED + 8 {
                        acked = u64::from_ne_bytes(v[ACKED..ACKED + 8].try_into().unwrap());
                        received = u64::from_ne_bytes(v[RECEIVED..RECEIVED + 8].try_into().unwrap());
                    }
                    a += (n + 3) & !3;
                }
                out.push(Sock { cookie: (n32(48) as u64) << 32 | n32(44) as u64, state: m[1], lport: u16::from_be_bytes([m[4], m[5]]),
                                rport: u16::from_be_bytes([m[6], m[7]]), peer, uid: n32(64), inode: n32(68), acked, received });
            }
            _ => {}
        }
        at += (len + 3) & !3;
    }
    Ok(false)
}

fn dump() -> std::io::Result<Vec<Sock>> {
    let mut all = Vec::new();
    for family in [2u8, 10] {
        let s = Netlink::open(NETLINK_SOCK_DIAG, libc::SOCK_RAW, 5)?;
        let mut req = vec![family, TCP as u8, 1 << (INET_DIAG_INFO - 1), 0];
        req.extend_from_slice(&STATES.to_ne_bytes());
        req.extend_from_slice(&[0u8; 48]);
        s.send(&nlmsg(SOCK_DIAG_BY_FAMILY, 0x301, 1, &req))?;
        let mut buf = vec![0u8; 262144];
        loop {
            let n = s.recv(&mut buf)?;
            if parse(&buf[..n], &mut all).map_err(std::io::Error::from_raw_os_error)? {
                break;
            }
        }
    }
    Ok(all)
}

#[derive(Default)]
pub(crate) struct Diag {
    /// cookie -> (sent, received, process that held it)
    seen: HashMap<u64, (u64, u64, Option<i32>)>,
    started: bool,
}

impl Diag {
    pub(crate) fn sample(&mut self) -> std::io::Result<Vec<Moved>> {
        let now = dump()?;
        Ok(self.moved(now, |w| find_owners(Path::new("/proc"), w, BUDGET).0.into_iter().map(|(i, o)| (i, o.pid)).collect()))
    }

    fn moved(&mut self, now: Vec<Sock>, owners: impl Fn(&HashMap<u32, u32>) -> HashMap<u32, i32>) -> Vec<Moved> {
        let listening: HashSet<u16> = now.iter().filter(|s| s.state == LISTEN).map(|s| s.lport).collect();
        let now: Vec<Sock> = now.into_iter().filter(|s| s.state != LISTEN).collect();
        let ask: HashMap<u32, u32> = now.iter().filter(|s| s.inode != 0 && self.seen.get(&s.cookie).map_or(true, |x| x.2.is_none())).map(|s| (s.inode, s.uid)).collect();
        let found = if ask.is_empty() { HashMap::new() } else { owners(&ask) };
        let (mut next, mut out) = (HashMap::new(), Vec::new());
        for s in now {
            let was = self.seen.get(&s.cookie).copied();
            let pid = was.and_then(|x| x.2).or_else(|| found.get(&s.inode).copied());
            // what a connection moved before the first look is not of now
            let (a, r) = was.map_or(if self.started { (0, 0) } else { (s.acked, s.received) }, |x| (x.0, x.1));
            let (sent, received) = (s.acked.saturating_sub(a), s.received.saturating_sub(r));
            if sent + received > 0 {
                out.push(Moved { who: Who::Owner(pid), family: if s.peer.is_ipv6() { 10 } else { 2 }, proto: TCP, peer: Some(s.peer), lport: s.lport, rport: s.rport,
                                 way: if listening.contains(&s.lport) { Way::In } else { Way::Out }, sent, received });
            }
            next.insert(s.cookie, (s.acked, s.received, pid));
        }
        self.seen = next;
        self.started = true;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(state: u8, lport: u16, rport: u16, cookie: u32, acked: u64, received: u64) -> Vec<u8> {
        let mut m = vec![0u8; 72 + 4 + 232];
        m[0] = 2;
        m[1] = state;
        m[4..6].copy_from_slice(&lport.to_be_bytes());
        m[6..8].copy_from_slice(&rport.to_be_bytes());
        m[24..28].copy_from_slice(&[192, 0, 2, 7]);
        m[44..48].copy_from_slice(&cookie.to_ne_bytes());
        m[68..72].copy_from_slice(&(cookie + 1000).to_ne_bytes());
        m[72..74].copy_from_slice(&236u16.to_ne_bytes());
        m[74..76].copy_from_slice(&INET_DIAG_INFO.to_ne_bytes());
        m[76 + ACKED..76 + ACKED + 8].copy_from_slice(&acked.to_ne_bytes());
        m[76 + RECEIVED..76 + RECEIVED + 8].copy_from_slice(&received.to_ne_bytes());
        nlmsg(SOCK_DIAG_BY_FAMILY, 2, 1, &m)
    }

    #[test]
    fn grown_since_the_last_look() {
        let look = |d: &mut Diag, msgs: &[Vec<u8>]| {
            let mut v = Vec::new();
            assert_eq!(parse(&[msgs.concat(), nlmsg(3, 2, 1, &[0; 4])].concat(), &mut v), Ok(true));
            d.moved(v, |w| w.keys().map(|i| (*i, 42)).collect())
        };
        let mut d = Diag::default();
        assert!(look(&mut d, &[msg(1, 51000, 443, 1, 900, 5)]).is_empty()); // from before
        let m = look(&mut d, &[msg(1, 51000, 443, 1, 1900, 5), msg(LISTEN, 22, 0, 2, 0, 0), msg(1, 22, 40000, 3, 70, 7)]);
        assert_eq!(m.iter().map(|m| (m.who, m.way, m.rport, m.sent, m.received)).collect::<Vec<_>>(),
                   [(Who::Owner(Some(42)), Way::Out, 443, 1000, 0), (Who::Owner(Some(42)), Way::In, 40000, 70, 7)]);
    }

    #[test]
    fn an_error_is_told() {
        assert_eq!(parse(&nlmsg(2, 0, 1, &(-13i32).to_ne_bytes()), &mut Vec::new()), Err(13));
    }
}
