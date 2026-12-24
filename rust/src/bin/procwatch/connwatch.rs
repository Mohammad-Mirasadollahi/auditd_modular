//! Inbound connections accepted by a listening socket, from the socket table (sock_diag).
//!
//! The kernel walks and prints its whole table for each look. So it is asked for only when the kernel's count of accepted connections
//! (PassiveOpens, /proc/net/snmp) has changed, and a socket is known again by its cookie, a number the kernel never gives twice.
//! The older form of the request (TCPDIAG_GETSOCK) gives IPv4 and IPv6 in one walk through the table.
//! Sources: sock_diag(7) https://man7.org/linux/man-pages/man7/sock_diag.7.html, PassiveOpens
//! https://docs.kernel.org/networking/snmp_counter.html, RFC 4022 (tcpPassiveOpens) https://www.rfc-editor.org/rfc/rfc4022.

use std::time::Instant;
use auditd_modular::{Netlink, nlmsg, stop_signal};
use std::collections::{HashMap, HashSet};
use auditd_modular::process::Again;
use auditd_modular::sockowner::{Owner, Owners, Wanted, BUDGET};
use crate::output::{emit, enc, enc_cap, record_as};

const NETLINK_SOCK_DIAG: i32 = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const TCPDIAG_GETSOCK: u16 = 18;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_ERROR_T: u16 = 2;
const CONN_TAG: &str = "auditd-modular-connwatch";
const MAX_PER_TICK: usize = 200;
/// Looks at a connection that the server has not taken from the kernel yet, before it is told without a process
const EARLY: u8 = 3;
/// TCP_ESTABLISHED = 1, TCP_LISTEN = 10 (linux/tcp.h); the request mask has bit n for state n.
const STATES: u32 = (1 << 1) | (1 << 10);

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Sock {
    state: u8,
    lport: u16,
    rport: u16,
    family: u8,
    laddr: [u8; 16],
    raddr: [u8; 16],
    uid: u32,
    inode: u32,
    cookie: u64,
}

fn addr_text(family: u8, a: &[u8]) -> String {
    if family == libc::AF_INET as u8 {
        format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3])
    } else {
        let mut b = [0u8; 16];
        b.copy_from_slice(&a[..16]);
        let v6 = std::net::Ipv6Addr::from(b);
        // an IPv4 client of a dual-stack listener ([::]:port): ::ffff:a.b.c.d, written as a.b.c.d
        match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => v6.to_string(),
        }
    }
}

/// The sockets of one dump buffer (struct inet_diag_msg after each nlmsghdr). Stops at NLMSG_DONE; Err(errno) for an
/// NLMSG_ERROR; Ok(true) when the dump is complete.
fn parse_diag(buf: &[u8], out: &mut Vec<Sock>) -> Result<bool, i32> {
    let mut off = 0;
    while off + 16 <= buf.len() {
        let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        let typ = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
        if len < 16 || off + len > buf.len() {
            break;
        }
        match typ {
            3 => return Ok(true), // NLMSG_DONE
            NLMSG_ERROR_T => {
                let e = if len >= 20 { i32::from_ne_bytes(buf[off + 16..off + 20].try_into().unwrap()) } else { -1 };
                return Err(-e);
            }
            SOCK_DIAG_BY_FAMILY | TCPDIAG_GETSOCK if len >= 16 + 72 => {
                let m = &buf[off + 16..off + len];
                let family = m[0];
                out.push(Sock {
                    state: m[1],
                    lport: u16::from_be_bytes([m[4], m[5]]),
                    rport: u16::from_be_bytes([m[6], m[7]]),
                    family,
                    laddr: m[8..24].try_into().unwrap(),
                    raddr: m[24..40].try_into().unwrap(),
                    uid: u32::from_ne_bytes(m[64..68].try_into().unwrap()),
                    inode: u32::from_ne_bytes(m[68..72].try_into().unwrap()),
                    cookie: u64::from_ne_bytes(m[44..52].try_into().unwrap()),
                });
            }
            _ => {}
        }
        off += (len + 3) & !3;
    }
    Ok(false)
}

/// All TCP sockets in LISTEN or ESTABLISHED, IPv4 and IPv6: asks for them again and again.
#[derive(Default)]
struct Table {
    socket: Option<Netlink>,
    buf: Vec<u8>,
    /// this kernel does not answer the older request
    apart: bool,
}

impl Table {
    fn read(&mut self) -> std::io::Result<Vec<Sock>> {
        let mut all = Vec::new();
        if !self.apart {
            // struct inet_diag_req: family, two prefix lengths and ext, 48 bytes of socket id (0 = any), states, dbs
            let req = [&[libc::AF_INET as u8, 0, 0, 0][..], &[0u8; 48], &STATES.to_ne_bytes(), &[0; 4]].concat();
            match self.ask(TCPDIAG_GETSOCK, &req, &mut all) {
                Ok(()) => return Ok(all),
                Err(e) => {
                    all.clear();
                    self.apart = !matches!(e.raw_os_error(), Some(libc::ENOBUFS | libc::EAGAIN | libc::EINTR | libc::ENOMEM));
                }
            }
        }
        for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
            // struct inet_diag_req_v2: family, protocol (TCP 6), ext, pad, states, then 48 bytes of socket id
            self.ask(SOCK_DIAG_BY_FAMILY, &[&[family, 6, 0, 0][..], &STATES.to_ne_bytes(), &[0; 48]].concat(), &mut all)?;
        }
        Ok(all)
    }

    fn ask(&mut self, kind: u16, req: &[u8], all: &mut Vec<Sock>) -> std::io::Result<()> {
        let s = match self.socket.take() {
            Some(s) => s,
            None => Netlink::open(NETLINK_SOCK_DIAG, libc::SOCK_RAW, 5)?,
        };
        self.buf.resize(65536, 0);
        s.send(&nlmsg(kind, 1 | NLM_F_DUMP, 1, req))?;
        loop {
            let n = s.recv(&mut self.buf)?;
            if parse_diag(&self.buf[..n], all).map_err(std::io::Error::from_raw_os_error)? {
                // after an error the socket is not used again: more of the answer may come
                self.socket = Some(s);
                return Ok(());
            }
        }
    }
}

/// How many connections the kernel has accepted in this network namespace since boot.
fn passive_opens(snmp: &str) -> Option<u64> {
    let mut l = snmp.lines().filter_map(|l| l.strip_prefix("Tcp:"));
    let at = l.next()?.split_ascii_whitespace().position(|n| n == "PassiveOpens")?;
    l.next()?.split_ascii_whitespace().nth(at)?.parse().ok()
}

/// Established sockets of `now` that are on a listening port and not in `before` (their cookies).
fn accepted<'a>(before: &HashSet<u64>, now: &'a [Sock]) -> Vec<&'a Sock> {
    let listening: HashSet<u16> = now.iter().filter(|s| s.state == 10).map(|s| s.lport).collect();
    let mut v: Vec<&Sock> = now.iter().filter(|s| s.state == 1 && listening.contains(&s.lport)
        && !before.contains(&s.cookie)).collect();
    v.sort();
    v
}

/// The established sockets that the next look need not tell. The kernel lists the listening sockets first: a listener that was made while the
/// table was read is missing, though its connection is there. So a new socket on no listening port is `unsure` for one look.
fn remember(known: Option<&HashSet<u64>>, unsure: &mut HashSet<u64>, now: &[Sock]) -> HashSet<u64> {
    let all = now.iter().filter(|s| s.state == 1).map(|s| s.cookie);
    let Some(known) = known else { return all.collect() };
    let told: HashSet<u64> = accepted(known, now).iter().map(|s| s.cookie).collect();
    let (old, new): (HashSet<u64>, HashSet<u64>) = all.partition(|c| known.contains(c) || told.contains(c) || unsure.contains(c));
    *unsure = new;
    old
}

/// " pid=N comm=.. exe=.." of the process that holds the socket, " pid=unknown" when none was found (the connection
/// closed before the look, the process ended, or the time budget was spent).
fn owner_text(o: Option<&Owner>) -> String {
    match o {
        Some(o) => format!(" pid={} comm={} exe={}", o.pid, enc(&o.comm), enc_cap(&o.exe)),
        None => " pid=unknown".to_string(),
    }
}

/// Takes out of `new` what no process has accepted yet: these sockets have no inode. They are told when they have one, or without a process
/// at the last of EARLY looks. `early`: how often each was seen so. The second value: those that are not there any more, because the client
/// has closed its side before the server took them. They are told now; the server may still read what was sent.
fn not_yet(new: &mut Vec<&Sock>, early: &mut HashMap<u64, (u8, Sock)>) -> (HashSet<u64>, Vec<Sock>) {
    let mut was = std::mem::take(early);
    new.retain(|s| {
        let n = was.remove(&s.cookie).map_or(1, |w| w.0 + 1);
        let wait = s.inode == 0 && n < EARLY;
        if wait {
            early.insert(s.cookie, (n, (*s).clone()));
        }
        !wait
    });
    (early.keys().copied().collect(), was.into_values().map(|w| w.1).collect())
}

pub(crate) fn conn_watch() {
    let mut table = Table::default();
    let mut owners = Owners::new(std::path::Path::new("/proc"));
    let mut snmp = Again::new("/proc/net/snmp");
    let mut before: Option<HashSet<u64>> = None;
    let mut count: Option<u64> = None;
    let mut unsure = HashSet::new();
    let mut early = HashMap::new();
    // one look more when fewer were found than the kernel counted: it counts a connection a moment before the table shows it as established
    let mut again = true;
    let mut warned = false;
    let mut warned_owner = false;
    let mut last_alert: Option<Instant> = None;
    // connections over the cap not yet reported (the ALERT is sent at most once in 10 s, with the sum)
    let mut dropped = 0usize;
    while stop_signal() == 0 {
        // read before the table: what comes in between is in the table now and counted at the next look
        let n = snmp.read().and_then(|s| passive_opens(&String::from_utf8_lossy(&s)));
        let same = n.is_some() && n == count;
        if before.is_some() && dropped == 0 && same && !again {
            std::thread::sleep(std::time::Duration::from_secs(1));
            continue;
        }
        match table.read() {
            Ok(now) => {
                let grown = n.zip(count).map(|(n, c)| n.saturating_sub(c));
                count = n;
                let known = before.take();
                again = known.is_none();
                let mut wait = HashSet::new();
                if let Some(k) = &known {
                    let mut new = accepted(k, &now);
                    // those that waited were counted before
                    again = grown.map_or(true, |g| (new.iter().filter(|s| !early.contains_key(&s.cookie)).count() as u64) < g);
                    let closed;
                    (wait, closed) = not_yet(&mut new, &mut early);
                    new.extend(&closed);
                    again |= !wait.is_empty();
                    // the processes of the connections to be written: one look at /proc for the whole batch
                    let wanted: Vec<Wanted> = new.iter().take(MAX_PER_TICK).filter(|s| s.inode != 0).map(|s| Wanted { inode: s.inode, uid: s.uid, port: s.lport }).collect();
                    let (owners, denied) = if wanted.is_empty() { (HashMap::new(), 0) } else { owners.find(&wanted, &now.iter().map(|s| s.inode).collect(), BUDGET) };
                    if denied > 0 && !warned_owner {
                        emit("WARN inbound connections without their process: cannot list /proc/PID/fd (needs CAP_SYS_PTRACE and CAP_DAC_READ_SEARCH)");
                        warned_owner = true;
                    }
                    for s in new.iter().take(MAX_PER_TICK) {
                        record_as(CONN_TAG, &format!("ACCEPT proto=tcp laddr={} lport={} raddr={} rport={} uid={} inode={}{}",
                                                   addr_text(s.family, &s.laddr), s.lport, addr_text(s.family, &s.raddr), s.rport, s.uid, s.inode, owner_text(owners.get(&s.inode))));
                    }
                    dropped += new.len().saturating_sub(MAX_PER_TICK);
                    if dropped > 0 && last_alert.map_or(true, |t| t.elapsed().as_secs_f64() >= 10.0) {
                        emit(&format!("ALERT inbound dropped={}", dropped));
                        last_alert = Some(Instant::now());
                        dropped = 0;
                    }
                }
                // the first look only records what is there: connections from before the start are not "new"
                let mut all = remember(known.as_ref(), &mut unsure, &now);
                all.retain(|c| !wait.contains(c));
                before = Some(all);
                warned = false;
            }
            Err(e) => {
                if !warned {
                    emit(&format!("WARN inbound connections not watched: {}", e));
                    warned = true;
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn diag_msg(state: u8, lport: u16, rport: u16, l: [u8; 4], r: [u8; 4], uid: u32, inode: u32) -> Vec<u8> {
        let mut m = vec![0u8; 72];
        m[0] = libc::AF_INET as u8;
        m[1] = state;
        m[4..6].copy_from_slice(&lport.to_be_bytes());
        m[6..8].copy_from_slice(&rport.to_be_bytes());
        m[8..12].copy_from_slice(&l);
        m[24..28].copy_from_slice(&r);
        m[44..52].copy_from_slice(&(inode as u64 + 100).to_ne_bytes());
        m[64..68].copy_from_slice(&uid.to_ne_bytes());
        m[68..72].copy_from_slice(&inode.to_ne_bytes());
        nlmsg(SOCK_DIAG_BY_FAMILY, 2, 1, &m)
    }

    #[test]
    fn a_listener_made_during_the_look() {
        let sock = |m: Vec<u8>| { let mut v = Vec::new(); parse_diag(&m, &mut v).unwrap(); v.remove(0) };
        let conn = || sock(diag_msg(1, 80, 4000, [127, 0, 0, 1], [127, 0, 0, 1], 0, 7));
        let client = || sock(diag_msg(1, 4000, 80, [127, 0, 0, 1], [127, 0, 0, 1], 0, 8));
        let listener = || sock(diag_msg(10, 80, 0, [127, 0, 0, 1], [0; 4], 0, 6));
        let mut unsure = HashSet::new();
        let k = remember(Some(&HashSet::new()), &mut unsure, &[conn(), client()]);
        assert!(k.is_empty() && unsure.len() == 2);
        let now = [listener(), conn(), client()];
        assert_eq!(accepted(&k, &now).iter().map(|s| s.inode).collect::<Vec<_>>(), [7]);
        // told once; the client's side is known from now on
        let k = remember(Some(&k), &mut unsure, &now);
        assert!(k.len() == 2 && unsure.is_empty() && accepted(&k, &now).is_empty());
        // what is there at the start is not told
        assert!(accepted(&remember(None, &mut unsure, &now), &now).is_empty());
    }

    #[test]
    fn owner_fields() {
        let o = Owner { pid: 42, comm: b"nginx".to_vec(), exe: b"/usr/sbin/nginx".to_vec() };
        assert_eq!(owner_text(Some(&o)), " pid=42 comm=\"nginx\" exe=\"/usr/sbin/nginx\"");
        assert_eq!(owner_text(None), " pid=unknown");
        let sp = Owner { pid: 1, comm: b"a b".to_vec(), exe: b"/tmp/x y".to_vec() };
        assert!(owner_text(Some(&sp)).starts_with(" pid=1 comm=612062 exe=2F746D702F782079"));
    }

    #[test]
    fn the_kernel_counts_what_comes_in() {
        let t = "Ip: Forwarding X\nIp: 1 2\nTcp: RtoAlgorithm ActiveOpens PassiveOpens Z\nTcp: 1 20 33 4\n";
        assert_eq!((passive_opens(t), passive_opens("Tcp: A B\nTcp: 1 2\n"), passive_opens("")), (Some(33), None, None));
        let now = || passive_opens(&std::fs::read_to_string("/proc/net/snmp").unwrap()).unwrap();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let before = now();
        let _c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        assert!(now() > before);
        let port = l.local_addr().unwrap().port();
        let mut t = Table::default();
        let of = |all: &[Sock]| { let mut v: Vec<_> = accepted(&HashSet::new(), all).into_iter().filter(|s| s.lport == port).cloned().collect(); v.sort(); v };
        let all = of(&t.read().unwrap());
        // nobody called accept(2) yet
        assert!(all.len() == 1 && all[0].cookie != 0 && all[0].inode == 0);
        let _s = l.accept().unwrap();
        let l6 = std::net::TcpListener::bind("[::1]:0");
        let all = t.read().unwrap();
        assert!(of(&all)[0].inode != 0 && t.socket.is_some());
        if let Ok(l6) = l6 {
            let p = l6.local_addr().unwrap().port();
            assert!(all.iter().any(|s| s.state == 10 && s.lport == p && s.family == libc::AF_INET6 as u8));
        }
        // the same from a kernel without the older request
        let mut apart = Table { apart: true, ..Default::default() };
        assert_eq!(of(&apart.read().unwrap()), of(&all));
    }

    #[test]
    fn one_that_waits_for_the_server() {
        let sock = |cookie: u64, inode: u32| Sock { state: 1, lport: 80, rport: 4000, family: 2, laddr: [0; 16], raddr: [0; 16], uid: 0, inode, cookie };
        let (a, b, taken) = (sock(1, 0), sock(2, 7), sock(1, 9));
        let mut early = HashMap::new();
        let mut look = |v: Vec<&Sock>| { let mut v = v; let (w, closed) = not_yet(&mut v, &mut early); v.extend(&closed); (v.iter().map(|s| s.cookie).collect::<Vec<_>>(), w.len()) };
        assert_eq!((look(vec![&a, &b]), look(vec![&taken])), ((vec![2], 1), (vec![1], 0)));
        // it never takes it
        assert_eq!((look(vec![&a]), look(vec![&a]), look(vec![&a])), ((vec![], 1), (vec![], 1), (vec![1], 0)));
        // the client closes before the server takes it: told once
        assert_eq!((look(vec![&a]), look(vec![]), look(vec![])), ((vec![], 1), (vec![1], 0), (vec![], 0)));
    }

    #[test]
    fn diag_parse_and_accept() {
        let mut buf = diag_msg(10, 22, 0, [0; 4], [0; 4], 0, 1);
        buf.extend(diag_msg(1, 22, 40000, [10, 0, 0, 1], [10, 0, 0, 2], 0, 2));
        buf.extend(diag_msg(1, 51000, 443, [10, 0, 0, 1], [10, 0, 0, 3], 1000, 3)); // outbound: 51000 is not listening
        buf.extend(nlmsg(3, 2, 1, &[0; 4]));
        let mut v = Vec::new();
        assert_eq!(parse_diag(&buf, &mut v), Ok(true));
        assert_eq!(v.len(), 3);
        assert_eq!((v[1].lport, v[1].rport, addr_text(v[1].family, &v[1].raddr).as_str()), (22, 40000, "10.0.0.2"));
        // IPv6 text; an IPv4-mapped address as IPv4
        let mut a6 = [0u8; 16];
        a6[15] = 1;
        assert_eq!(addr_text(libc::AF_INET6 as u8, &a6), "::1");
        a6[10] = 0xff; a6[11] = 0xff; a6[12] = 192; a6[13] = 0; a6[14] = 2; a6[15] = 7;
        assert_eq!(addr_text(libc::AF_INET6 as u8, &a6), "192.0.2.7");
        let none = HashSet::new();
        let a = accepted(&none, &v);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].rport, 40000);
        // the same connection at the next look is not new
        assert!(accepted(&[102].into_iter().collect(), &v).is_empty());
        // an error reply and a cut buffer
        let e = nlmsg(NLMSG_ERROR_T, 0, 1, &(-1i32).to_ne_bytes());
        assert_eq!(parse_diag(&e, &mut Vec::new()), Err(1));
        assert_eq!(parse_diag(&buf[..30], &mut Vec::new()), Ok(false));
    }
}
