//! Fallback: the audit trail's connect/send records of module 50, read from the audit multicast group.

use std::collections::VecDeque;
use std::time::{Duration, Instant};
use auditd_modular::stop_signal;
use crate::bpf::{attach_filter, audit_filter};
use crate::output::emit;
use crate::owner::{Owner, owner_of};

pub(crate) const AUDIT_SYSCALL: u16 = 1300;
pub(crate) const AUDIT_SOCKADDR: u16 = 1306;
const AUDIT_NLGRP_READLOG: u32 = 1;
const SENDER_KEEP: Duration = Duration::from_secs(2);

/// A connect/sendto/sendmsg/sendmmsg to port 53 that the audit rules recorded (module 50, key tactic_c2_network_out).
#[derive(Clone)]
pub(crate) struct Sender {
    at: Instant,
    server: Vec<u8>,
    /// the sending socket, read while it is open (None: it closed first)
    inode: Option<u32>,
    owner: Owner,
}

pub(crate) type Senders = std::sync::Arc<std::sync::Mutex<VecDeque<Sender>>>;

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
        2 => Some((raw.get(4..8)?.to_vec(), port)),
        10 => Some((raw.get(8..24)?.to_vec(), port)),
        _ => None,
    }
}

/// The serial number of a record: "audit(1797449879.123:4567): ...".
fn audit_serial(text: &[u8]) -> Option<u64> {
    let c = text.iter().position(|&b| b == b':')?;
    let e = text.iter().position(|&b| b == b')')?;
    std::str::from_utf8(text.get(c + 1..e)?).ok()?.parse().ok()
}

/// Reads the audit trail as it is written (the kernel's audit multicast group, like journald; needs
/// CAP_AUDIT_READ) and keeps every send to port 53 of the last SENDER_KEEP.
pub(crate) fn audit_senders(senders: Senders) {
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 9) };
    let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as u16;
    sa.nl_groups = AUDIT_NLGRP_READLOG;
    if fd < 0 || unsafe { libc::bind(fd, &sa as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_nl>() as u32) } != 0 {
        emit(&format!("WARN audit trail not readable ({}): a query whose socket closed first has no process (needs CAP_AUDIT_READ)",
                      std::io::Error::last_os_error()));
        return;
    }
    let rcv: i32 = 8 << 20;
    unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, &rcv as *const _ as *const libc::c_void, 4) };
    // only the two records needed pass the kernel; every other record of the host is not copied to this process
    if let Err(e) = attach_filter(fd, &audit_filter()) {
        emit(&format!("WARN audit trail filter not attached ({}): every audit record is read", e));
    }
    // the network-send SYSCALL records of the last events (the SOCKADDR record of an event comes after its SYSCALL)
    let mut part: VecDeque<(u64, Vec<u8>)> = VecDeque::new();
    let mut buf = vec![0u8; 65536];
    while stop_signal() == 0 {
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 16 {
            continue; // ENOBUFS (records lost: those queries keep pid=-1), EINTR
        }
        let typ = u16::from_ne_bytes([buf[4], buf[5]]);
        let text = &buf[16..n as usize];
        let Some(serial) = audit_serial(text) else { continue };
        match typ {
            AUDIT_SYSCALL if memchr::memmem::find(text, b"key=\"tactic_c2_network_out\"").is_some() => {
                part.push_back((serial, text.to_vec()));
                if part.len() > 256 {
                    part.pop_front();
                }
            }
            AUDIT_SOCKADDR => {
                let Some((server, _)) = sockaddr_server(text).filter(|s| s.1 == 53) else { continue };
                let Some(i) = part.iter().rposition(|x| x.0 == serial) else { continue };
                let (_, sc) = part.remove(i).unwrap();
                let at = Instant::now();
                let pid = audit_num(&sc, "pid", 10).unwrap_or(-1) as i32;
                let uid = audit_num(&sc, "uid", 10).unwrap_or(-1);
                // the socket (a0 is the descriptor of connect/sendto/sendmsg/sendmmsg) and its local port
                let inode = audit_num(&sc, "a0", 16).and_then(|fd| socket_inode(pid, fd));
                let mut owner = if pid > 0 && inode.is_some() { owner_of(pid, uid.max(0) as u32) } else { Owner::default() };
                if owner.exe.is_empty() {
                    owner = Owner {
                        pid, ppid: audit_num(&sc, "ppid", 10).unwrap_or(-1) as i32, uid,
                        exe: audit_str(&sc, "exe").unwrap_or_default(), comm: audit_str(&sc, "comm").unwrap_or_default(),
                        cmd: Vec::new(), how: "audit",
                    };
                }
                owner.uid = uid;
                owner.how = "audit";
                let mut q = senders.lock().unwrap();
                q.push_back(Sender { at, server, inode, owner });
                while q.front().map_or(false, |x| x.at.elapsed() > SENDER_KEEP) || q.len() > 10_000 {
                    q.pop_front();
                }
            }
            _ => {}
        }
    }
}

/// The inode of descriptor `fd` of process `pid` when it is a socket.
fn socket_inode(pid: i32, fd: i64) -> Option<u32> {
    let l = std::fs::read_link(format!("/proc/{}/fd/{}", pid, fd)).ok()?;
    let t = l.to_str()?;
    t.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
}

/// The sender of the socket with this inode, from the audit trail.
pub(crate) fn sender_by_inode(senders: &Senders, inode: u32) -> Option<Owner> {
    senders.lock().unwrap().iter().rev().find(|s| s.inode == Some(inode)).map(|s| s.owner.clone())
}

/// The process that sent to `server` closest to `at` (the audit record comes after the syscall, the packet a little
/// later or earlier); among those of uid `uid` when it is known. Used when the socket closed before it could be read
/// from either side: owner=audit-near when one process sent to that server within 0.5 s, audit-ambiguous when more did.
pub(crate) fn sender_near(senders: &Senders, server: &[u8], at: Instant, uid: i64) -> Option<Owner> {
    let q = senders.lock().unwrap();
    let dist = |s: &Sender| if s.at > at { s.at - at } else { at - s.at };
    let near: Vec<&Sender> = q.iter()
        .filter(|s| s.server == server && dist(s) < Duration::from_millis(500) && (uid < 0 || s.owner.uid == uid)).collect();
    let best = near.iter().min_by_key(|s| dist(s))?;
    // more than one process sent to that server then: the nearest is a guess, and the record says so
    let alone = near.iter().all(|s| s.owner.pid == best.owner.pid);
    Some(Owner { how: if alone { "audit-near" } else { "audit-ambiguous" }, ..best.owner.clone() })
}
