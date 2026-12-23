//! Inbound connections accepted by a listening socket, from the socket table (sock_diag).
//!
//! The kernel walks and prints its whole table for each look. So it is asked for only when the kernel's count of accepted connections
//! (PassiveOpens, /proc/net/snmp) has changed, and a socket is known again by its cookie, a number the kernel never gives twice.
//! Sources: sock_diag(7) https://man7.org/linux/man-pages/man7/sock_diag.7.html, PassiveOpens
//! https://docs.kernel.org/networking/snmp_counter.html, RFC 4022 (tcpPassiveOpens) https://www.rfc-editor.org/rfc/rfc4022.

use std::time::Instant;
use auditd_modular::{Netlink, nlmsg, stop_signal};
use std::collections::{HashMap, HashSet};
use crate::output::{emit, emit_as, enc, enc_cap};
use auditd_modular::sockowner::{find_owners, Owner, BUDGET};

const NETLINK_SOCK_DIAG: i32 = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_ERROR_T: u16 = 2;
const CONN_TAG: &str = "auditd-modular-connwatch";
const MAX_PER_TICK: usize = 200;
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
            SOCK_DIAG_BY_FAMILY if len >= 16 + 72 => {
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

/// All TCP sockets in LISTEN or ESTABLISHED, IPv4 and IPv6.
fn diag_dump() -> std::io::Result<Vec<Sock>> {
    let mut all = Vec::new();
    for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        let s = Netlink::open(NETLINK_SOCK_DIAG, libc::SOCK_RAW, 5)?;
        // struct inet_diag_req_v2: family, protocol (TCP 6), ext, pad, states, then 48 bytes of socket id (0 = any)
        let mut req = vec![family, 6, 0, 0];
        req.extend_from_slice(&STATES.to_ne_bytes());
        req.extend_from_slice(&[0u8; 48]);
        s.send(&nlmsg(SOCK_DIAG_BY_FAMILY, 1 | NLM_F_DUMP, 1, &req))?;
        let mut buf = vec![0u8; 262144];
        loop {
            let n = s.recv(&mut buf)?;
            match parse_diag(&buf[..n], &mut all) {
                Ok(true) => break,
                Ok(false) => {}
                Err(e) => return Err(std::io::Error::from_raw_os_error(e)),
            }
        }
    }
    Ok(all)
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

pub(crate) fn conn_watch() {
    let mut before: Option<HashSet<u64>> = None;
    let mut count = None;
    let mut unsure = HashSet::new();
    // one look more after the last change: a connection is counted a moment before the table shows it as established
    let mut again = true;
    let mut warned = false;
    let mut warned_owner = false;
    let mut last_alert: Option<Instant> = None;
    // connections over the cap not yet reported (the ALERT is sent at most once in 10 s, with the sum)
    let mut dropped = 0usize;
    while stop_signal() == 0 {
        // read before the table: what comes in between is in the table now and counted at the next look
        let n = std::fs::read_to_string("/proc/net/snmp").ok().and_then(|s| passive_opens(&s));
        let same = n.is_some() && n == count;
        if before.is_some() && dropped == 0 && same && !again {
            std::thread::sleep(std::time::Duration::from_secs(1));
            continue;
        }
        match diag_dump() {
            Ok(now) => {
                count = n;
                again = !same;
                let known = before.take();
                if let Some(k) = &known {
                    let new = accepted(k, &now);
                    // the processes of the connections to be written: one look at /proc for the whole batch
                    let wanted: HashMap<u32, u32> = new.iter().take(MAX_PER_TICK).map(|s| (s.inode, s.uid)).collect();
                    let (owners, denied) = if wanted.is_empty() { (HashMap::new(), 0) } else { find_owners(std::path::Path::new("/proc"), &wanted, BUDGET) };
                    if denied > 0 && !warned_owner {
                        emit("WARN inbound connections without their process: cannot list /proc/PID/fd (needs CAP_SYS_PTRACE and CAP_DAC_READ_SEARCH)");
                        warned_owner = true;
                    }
                    for s in new.iter().take(MAX_PER_TICK) {
                        emit_as(CONN_TAG, &format!("ACCEPT proto=tcp laddr={} lport={} raddr={} rport={} uid={} inode={}{}",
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
                before = Some(remember(known.as_ref(), &mut unsure, &now));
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
        let all = diag_dump().unwrap();
        let mine: Vec<_> = accepted(&HashSet::new(), &all).into_iter().filter(|s| s.lport == port).collect();
        assert!(mine.len() == 1 && mine[0].cookie != 0);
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
