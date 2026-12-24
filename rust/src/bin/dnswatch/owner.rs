//! The process that sent a query: its socket (sock_diag), who holds it (/proc/PID/fd), and its exe, comm, cmdline.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};
use auditd_modular::sockowner::{find_holders, BUDGET};
use auditd_modular::{Netlink, nlmsg};
use crate::dns::Flow;
use crate::output::emit;
use crate::query::Host;
use crate::{NETLINK_SOCK_DIAG, SOCK_DIAG_BY_FAMILY};

/// One diagnostics socket, reused (a socket per lookup costs more than the lookup); a new one after an error so that no
/// answer of an earlier request is read as the next one's (the sequence number is checked too).
#[derive(Default)]
pub(crate) struct Diag {
    s: Option<Netlink>,
    seq: u32,
}

impl Diag {
    /// (inode, uid) of the socket that sends from `local`:`lport` to `server` port 53: one lookup in the kernel's socket table.
    /// UDP: sock_diag without NLM_F_DUMP (udp_dump_one, the same lookup as for a received packet, so it finds a connected
    /// socket and one bound to the any-address alike), not a walk over every UDP socket of the host. TCP: tcp_diag_dump_one,
    /// the lookup is of the packet that would arrive, whose source is the server: the fields are filled the other way round.
    fn lookup(&mut self, local: &[u8], lport: u16, server: &[u8], tcp: bool) -> Option<(u32, u32)> {
        self.lookup1(local, lport, server, tcp).or_else(|| {
            // an IPv6 socket that sends to an IPv4 server (dual-stack: the addresses are ::ffff:a.b.c.d)
            (local.len() == 4).then_some(())?;
            let mapped = |a: &[u8]| [&[0u8; 10][..], &[0xff, 0xff], a].concat();
            self.lookup1(&mapped(local), lport, &mapped(server), tcp)
        })
    }

    fn lookup1(&mut self, local: &[u8], lport: u16, server: &[u8], tcp: bool) -> Option<(u32, u32)> {
        if self.s.is_none() {
            self.s = Netlink::open(NETLINK_SOCK_DIAG, libc::SOCK_RAW, 1).ok();
        }
        self.seq = self.seq.wrapping_add(1);
        let r = self.s.as_ref().map_or(Err(()), |s| lookup_on(s, local, lport, server, self.seq, tcp));
        if r.is_err() {
            self.s = None; // a failed exchange may leave a reply behind: a fresh socket
        }
        r.unwrap_or(None)
    }
}

/// Ok(None): no such socket (the kernel's answer is an error message); Err: the exchange failed.
fn lookup_on(s: &Netlink, local: &[u8], lport: u16, server: &[u8], seq: u32, tcp: bool) -> Result<Option<(u32, u32)>, ()> {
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

#[derive(Clone, Default, Debug, PartialEq)]
pub(crate) struct Owner {
    pub(crate) pid: i32,
    pub(crate) ppid: i32,
    pub(crate) uid: i64,
    pub(crate) exe: Vec<u8>,
    pub(crate) comm: Vec<u8>,
    pub(crate) cmd: Vec<u8>,
    pub(crate) how: &'static str,
}

impl Owner {
    /// Not known.
    pub(crate) fn gone(uid: i64) -> Owner {
        Owner { pid: -1, ppid: -1, uid, how: "gone", ..Default::default() }
    }
}

/// The first page of a file of /proc, in one read.
fn head(path: &str) -> Vec<u8> {
    let mut b = [0u8; 4096];
    let n = std::fs::File::open(path).and_then(|mut f| f.read(&mut b)).unwrap_or(0);
    b[..n].to_vec()
}

/// (comm, ppid) of /proc/PID/stat: "7 (a (b) c) S 1 ..." (proc_pid_stat(5); the name may hold spaces and parentheses).
fn name_and_parent(stat: &[u8]) -> Option<(Vec<u8>, i32)> {
    let (a, b) = (stat.iter().position(|b| *b == b'(')?, stat.iter().rposition(|b| *b == b')')?);
    let ppid = std::str::from_utf8(&stat[b + 1..]).ok()?.split_whitespace().nth(1)?.parse().ok()?;
    Some((stat.get(a + 1..b)?.to_vec(), ppid))
}

pub(crate) fn owner_of(pid: i32, uid: u32) -> Owner {
    let exe = std::fs::read_link(format!("/proc/{}/exe", pid)).map(|p| p.as_os_str().as_bytes().to_vec()).unwrap_or_default();
    let mut cmd = head(&format!("/proc/{}/cmdline", pid));
    while cmd.last() == Some(&0) {
        cmd.pop();
    }
    cmd.truncate(256);
    cmd.iter_mut().filter(|b| **b == 0).for_each(|b| *b = b' ');
    let (comm, ppid) = name_and_parent(&head(&format!("/proc/{}/stat", pid))).unwrap_or((Vec::new(), -1));
    Owner { pid, ppid, uid: uid as i64, exe, comm, cmd, how: "found" }
}

/// So long may a look at every process take: some 2 000 that have files open (lab: 0.12 ms for one with 13 descriptors). The packets that come
/// meanwhile have to fit into the kernel's buffer.
const ALL: Duration = Duration::from_millis(250);

/// The last processes of these users, at most so many: a program that asks for a name has often just begun.
const NEWEST: usize = 16;

fn newest(uids: &HashSet<u32>) -> Vec<i32> {
    let mut all: Vec<i32> = std::fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect();
    all.sort_unstable_by(|a, b| b.cmp(a));
    all.retain({
        let mut left = NEWEST;
        move |p| {
            let is = left > 0 && std::fs::metadata(format!("/proc/{}", p)).map_or(false, |m| uids.contains(&m.uid()));
            left -= is as usize;
            is
        }
    });
    all
}

/// The running host.
#[derive(Default)]
pub(crate) struct System {
    diag: Diag,
}

impl Host for System {
    fn socket(&mut self, f: &Flow, tcp: bool) -> Option<(u32, u32)> {
        self.diag.lookup(&f.client, f.cport, &f.server, tcp)
    }

    fn inode(&self, pid: i32, fd: i32) -> Option<u32> {
        let l = std::fs::read_link(format!("/proc/{}/fd/{}", pid, fd)).ok()?;
        l.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
    }

    fn owner(&self, pid: i32, uid: u32) -> Owner {
        owner_of(pid, uid)
    }

    fn search(&self, first: &[i32], all: bool, wanted: &HashMap<u32, u32>) -> (HashMap<u32, (i32, i32)>, Duration) {
        let t = Instant::now();
        let mut first = first.to_vec();
        if !all {
            first.extend(newest(&wanted.values().copied().collect()));
        }
        (find_holders(Path::new("/proc"), &first, all, wanted, if all { ALL } else { BUDGET }).0, t.elapsed())
    }

    fn tell(&mut self, text: &str) {
        emit(text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process() {
        assert_eq!(name_and_parent(b"7 (a (b) c) S 12 7 7"), Some((b"a (b) c".to_vec(), 12)));
        assert!(name_and_parent(b"7 a S 12").is_none() && name_and_parent(b"").is_none() && name_and_parent(b")(").is_none());
        let me = owner_of(std::process::id() as i32, 5);
        let read = |f: &str| std::fs::read(format!("/proc/self/{}", f)).unwrap();
        assert_eq!((me.uid, me.how, me.ppid), (5, "found", std::os::unix::process::parent_id() as i32));
        // (the main thread's name)
        assert_eq!([&me.comm[..], b"\n"].concat(), std::fs::read(format!("/proc/{}/comm", me.pid)).unwrap());
        let cmd: Vec<u8> = read("cmdline").iter().map(|b| if *b == 0 { b' ' } else { *b }).collect();
        assert!(me.cmd.len() > 5 && cmd.starts_with(&me.cmd));
        assert!(owner_of(-1, 0).exe.is_empty());
    }

    /// Its own sockets, on loopback; nothing is sent.
    #[test]
    fn a_socket_and_who_has_it() {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = s.local_addr().unwrap().port();
        let mut y = System::default();
        let f = Flow { client: vec![127, 0, 0, 1], cport: port, server: vec![127, 0, 0, 53], id: 1 };
        let Some((ino, uid)) = y.socket(&f, false) else { panic!("not found") };
        let (pid, fd) = (std::process::id() as i32, std::os::fd::AsRawFd::as_raw_fd(&s));
        assert_eq!((y.inode(pid, fd), y.inode(pid, 9999), uid), (Some(ino), None, unsafe { libc::getuid() }));
        assert_eq!(y.search(&[pid], true, &[(ino, uid)].into()).0, [(ino, (pid, fd))].into());
        // among the last of its user, or not (another test may start some)
        let last = newest(&[uid].into());
        assert!(last.len() <= NEWEST && last.windows(2).all(|p| p[0] > p[1]) && newest(&[u32::MAX - 7].into()).is_empty());
        if last.contains(&pid) {
            assert_eq!(y.search(&[], false, &[(ino, uid)].into()).0, [(ino, (pid, fd))].into());
        }
        assert!(y.search(&[], false, &[(ino, u32::MAX - 7)].into()).0.is_empty());
        drop(s);
        assert!(y.socket(&f, false).is_none());
    }
}
