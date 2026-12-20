//! The process that sent a query: sock_diag lookup, /proc/PID/fd, and its exe, comm, cmdline.

use std::collections::VecDeque;
use auditd_modular::{Netlink, nlmsg};
use crate::{NETLINK_SOCK_DIAG, SOCK_DIAG_BY_FAMILY};

thread_local! {
    /// One diagnostics socket per thread, reused (a socket per lookup costs more than the lookup); dropped after an
    /// error so that no answer of an earlier request is read as the next one's (the sequence number is checked too).
    static DIAG: std::cell::RefCell<(Option<Netlink>, u32)> = const { std::cell::RefCell::new((None, 0)) };
}

/// (inode, uid) of the UDP socket that sends from `local`:`lport` to `server` port 53: one lookup in the kernel's
/// socket table (sock_diag without NLM_F_DUMP: udp_dump_one, the same lookup as for a received packet, so it finds
/// a connected socket and one bound to the any-address alike), not a walk over every UDP socket of the host.
pub(crate) fn udp_lookup(local: &[u8], lport: u16, server: &[u8]) -> Option<(u32, u32)> {
    l4_lookup(local, lport, server, false)
}

/// The same for the TCP socket of a query sent over TCP (tcp_diag_dump_one: the lookup is of the packet that would arrive,
/// whose source is the server: the fields are filled the other way round than for UDP).
pub(crate) fn tcp_lookup(local: &[u8], lport: u16, server: &[u8]) -> Option<(u32, u32)> {
    l4_lookup(local, lport, server, true)
}

fn l4_lookup(local: &[u8], lport: u16, server: &[u8], tcp: bool) -> Option<(u32, u32)> {
    udp_lookup1(local, lport, server, tcp).or_else(|| {
        // an IPv6 socket that sends to an IPv4 server (dual-stack: the addresses are ::ffff:a.b.c.d)
        (local.len() == 4).then_some(())?;
        let mapped = |a: &[u8]| [&[0u8; 10][..], &[0xff, 0xff], a].concat();
        udp_lookup1(&mapped(local), lport, &mapped(server), tcp)
    })
}

fn udp_lookup1(local: &[u8], lport: u16, server: &[u8], tcp: bool) -> Option<(u32, u32)> {
    DIAG.with(|d| {
        let mut d = d.borrow_mut();
        if d.0.is_none() {
            d.0 = Netlink::open(NETLINK_SOCK_DIAG, libc::SOCK_RAW, 1).ok();
        }
        d.1 = d.1.wrapping_add(1);
        let seq = d.1;
        let r = d.0.as_ref().map_or(Err(()), |s| udp_lookup_on(s, local, lport, server, seq, tcp));
        if r.is_err() {
            d.0 = None; // a failed exchange may leave a reply behind: a fresh socket
        }
        r.unwrap_or(None)
    })
}

/// Ok(None): no such socket (the kernel's answer is an error message); Err: the exchange failed.
fn udp_lookup_on(s: &Netlink, local: &[u8], lport: u16, server: &[u8], seq: u32, tcp: bool) -> Result<Option<(u32, u32)>, ()> {
    let family = if local.len() == 16 { libc::AF_INET6 } else { libc::AF_INET } as u8;
    // struct inet_diag_req_v2 with struct inet_diag_sockid, seen from the packet that would arrive: source = the
    // server (port 53), destination = this socket; interface 0; cookie INET_DIAG_NOCOOKIE
    let mut req = vec![family, if tcp { 6 } else { 17 }, 0, 0];
    req.extend_from_slice(&u32::MAX.to_ne_bytes());
    // UDP: sport/src = the server, dport/dst = this socket. TCP (inet_diag_find_one_icsk): sport/src = this socket,
    // dport/dst = the server (the kernel swaps them for inet_lookup)
    let (p1, a1, p2, a2) = if tcp { (lport, local, 53u16, server) } else { (53u16, server, lport, local) };
    req.extend_from_slice(&p1.to_be_bytes());
    req.extend_from_slice(&p2.to_be_bytes());
    let mut a = [0u8; 16];
    a[..a1.len()].copy_from_slice(a1);
    req.extend_from_slice(&a);
    let mut a = [0u8; 16];
    a[..a2.len()].copy_from_slice(a2);
    req.extend_from_slice(&a);
    req.extend_from_slice(&0u32.to_ne_bytes());
    req.extend_from_slice(&u32::MAX.to_ne_bytes());
    req.extend_from_slice(&u32::MAX.to_ne_bytes());
    s.send(&nlmsg(SOCK_DIAG_BY_FAMILY, 1, seq, &req)).map_err(|_| ())?;
    let mut buf = [0u8; 4096];
    loop {
        let n = s.recv(&mut buf).map_err(|_| ())?;
        if n < 16 || u32::from_ne_bytes(buf[8..12].try_into().unwrap()) != seq {
            continue; // the reply of an earlier request
        }
        if u16::from_ne_bytes([buf[4], buf[5]]) != SOCK_DIAG_BY_FAMILY || n < 16 + 72 {
            return Ok(None); // NLMSG_ERROR (ENOENT): no such socket
        }
        let m = &buf[16..n];
        return Ok(Some((u32::from_ne_bytes(m[68..72].try_into().unwrap()), u32::from_ne_bytes(m[64..68].try_into().unwrap()))));
    }
}

/// Does process `pid` hold a descriptor for "socket:[ino]"?
fn holds(pid: i32, want: &[u8]) -> bool {
    let Ok(rd) = std::fs::read_dir(format!("/proc/{}/fd", pid)) else { return false };
    let mut buf = [0u8; 64];
    for e in rd.flatten() {
        let p = std::ffi::CString::new(format!("/proc/{}/fd/{}", pid, e.file_name().to_string_lossy())).unwrap();
        let n = unsafe { libc::readlink(p.as_ptr(), buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
        if n > 0 && &buf[..n as usize] == want {
            return true;
        }
    }
    false
}

/// The process that holds the socket: recent senders first, then (`all`) the processes of its owner, then all.
pub(crate) fn pid_of_socket(ino: u32, uid: u32, recent: &VecDeque<i32>, all: bool) -> Option<i32> {
    let want = format!("socket:[{}]", ino).into_bytes();
    for &p in recent {
        if holds(p, &want) {
            return Some(p);
        }
    }
    if !all {
        return None;
    }
    let mut pids: Vec<(i32, u32)> = std::fs::read_dir("/proc").ok()?.flatten().filter_map(|e| {
        let pid = e.file_name().to_str()?.parse::<i32>().ok()?;
        let owner = std::os::unix::fs::MetadataExt::uid(&e.metadata().ok()?);
        Some((pid, owner))
    }).collect();
    // newest processes first: a query comes from a running program, often a new one
    pids.sort_unstable_by(|a, b| b.0.cmp(&a.0));
    for pass in [true, false] {
        for &(p, o) in &pids {
            if (o == uid) == pass && !recent.contains(&p) && holds(p, &want) {
                return Some(p);
            }
        }
    }
    None
}

#[derive(Clone, Default)]
pub(crate) struct Owner {
    pub(crate) pid: i32,
    pub(crate) ppid: i32,
    pub(crate) uid: i64,
    pub(crate) exe: Vec<u8>,
    pub(crate) comm: Vec<u8>,
    pub(crate) cmd: Vec<u8>,
    pub(crate) how: &'static str,
}

fn read_file(p: &str, max: usize) -> Vec<u8> {
    let mut v = std::fs::read(p).unwrap_or_default();
    v.truncate(max);
    v
}

pub(crate) fn owner_of(pid: i32, uid: u32) -> Owner {
    let exe = std::fs::read_link(format!("/proc/{}/exe", pid)).map(|p| std::os::unix::ffi::OsStrExt::as_bytes(p.as_os_str()).to_vec())
        .unwrap_or_default();
    let mut comm = read_file(&format!("/proc/{}/comm", pid), 64);
    while comm.last() == Some(&b'\n') {
        comm.pop();
    }
    let mut cmd = read_file(&format!("/proc/{}/cmdline", pid), 4096);
    while cmd.last() == Some(&0) {
        cmd.pop();
    }
    for b in cmd.iter_mut() {
        if *b == 0 {
            *b = b' ';
        }
    }
    cmd.truncate(256);
    // ppid: the field after the last ')' of /proc/PID/stat (comm may hold spaces and parentheses)
    let stat = read_file(&format!("/proc/{}/stat", pid), 1024);
    let ppid = stat.iter().rposition(|&b| b == b')').and_then(|i| {
        std::str::from_utf8(&stat[i + 1..]).ok()?.split_whitespace().nth(1)?.parse().ok()
    }).unwrap_or(-1);
    Owner { pid, ppid, uid: uid as i64, exe, comm, cmd, how: "found" }
}
