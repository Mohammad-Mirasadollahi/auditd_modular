//! auditd-modular-dnswatch: records every DNS query a process on this host sends over UDP, with the process that sent
//! it (DET-088, EventID 22, the Linux equivalent of Sysmon 22 DnsQuery).
//!
//! Audit records the address a process sends to, never the content of the packet, so it cannot see the name that was
//! asked for. This watcher reads the DNS packets themselves from a packet socket (packet(7), AF_PACKET, SOCK_DGRAM, all
//! interfaces, loopback included) with a classic BPF filter that lets only UDP port 53 through (IPv4 and IPv6). For
//! each query a process sends (an outgoing packet to port 53) it finds the sending process:
//!   1. the socket, while it is still open: one lookup in the kernel's socket table (sock_diag(7), UDP, by the
//!      packet's addresses and ports) gives its inode and owner uid;
//!   2. the audit trail (the audit multicast group, read as it is written; a second kernel filter passes only the
//!      connect/send record of module 50 and its address record for port 53): pid, exe and comm of the send, and the
//!      inode of the socket it used (descriptor a0, read while it is open): an exact match by inode;
//!   3. else /proc/PID/fd of the recent senders, then of the processes of that uid, then of all: the process that
//!      holds "socket:[inode]" (only while the socket exists);
//!   4. a socket closed before any of these: the one process that sent to that server within 0.5 s (audit-near), or
//!      the nearest of several (audit-ambiguous).
//! Then exe, comm and cmdline of that process.
//! The answer (an incoming packet from port 53 with the same ports, addresses and query ID) completes the record:
//!   auditd-modular-dnswatch QUERY pid=.. ppid=.. uid=.. type=A status=NOERROR answers=2 server=127.0.0.53 sport=..
//!     latency_ms=.. owner=found exe=".." comm=".." name=".." results=".." cmdline=..
//! (the values a remote server or a process controls come last and are written as audit writes untrusted text).
//! No answer within 3 s: status=TIMEOUT. A process not found: pid=-1 owner=gone.
//! Queries of the local stub resolver itself (systemd-resolved forwarding a query it was asked) are not recorded:
//! the process that asked it is (--keep-resolver records them too).
//!
//! Not seen: DNS over TCP, DNS over TLS or HTTPS (encrypted), names resolved without a packet (/etc/hosts, nscd or
//! systemd-resolved's cache asked over D-Bus/Varlink).
//!
//! Own state (EventID 142): auditd-modular-dnswatch INFO started / stopping, WARN, ALERT dropped=N (more than 200
//! records a second, or packets the kernel dropped).
//!
//! Needs CAP_NET_RAW (packet socket), CAP_SYS_PTRACE and CAP_DAC_READ_SEARCH (/proc/PID/fd and exe of other users'
//! processes: a ptrace access check, and the fd directory is mode 0500 of its owner; proc_pid_fd(5)), CAP_AUDIT_READ
//! (the audit trail) and CAP_AUDIT_WRITE (USER record); see the systemd unit.
//! Sources: packet(7) https://man7.org/linux/man-pages/man7/packet.7.html
//!          sock_diag(7) https://man7.org/linux/man-pages/man7/sock_diag.7.html
//!          RFC 1035 https://www.rfc-editor.org/rfc/rfc1035 (message format, name compression)
//!          RFC 3596 https://www.rfc-editor.org/rfc/rfc3596 (AAAA)
//!          Linux Socket Filtering https://www.kernel.org/doc/html/latest/networking/filter.html

use auditd_modular::{ack_status, audit_text, install_signals, nlmsg, stop_signal, Netlink};
use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::time::{Duration, Instant};

const TAG: &str = "auditd-modular-dnswatch";
const NETLINK_SOCK_DIAG: i32 = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const ETH_P_ALL: u16 = 0x0003;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const PACKET_OUTGOING: u8 = 4;
const PACKET_HOST: u8 = 0;
const ANSWER_WAIT: Duration = Duration::from_secs(3);
const MAX_PER_SEC: usize = 200;
const MAX_PENDING: usize = 10_000;
const RESOLVER_EXE: &[u8] = b"/usr/lib/systemd/systemd-resolved";

// ---- output ------------------------------------------------------------------------------------------------------

thread_local! {
    /// The audit socket the records are written to, kept open (a socket per record costs more than the record);
    /// opened again after an error.
    static AUDIT_OUT: std::cell::RefCell<(Option<Netlink>, u32)> = const { std::cell::RefCell::new((None, 0)) };
}

/// One USER record through a kept socket; the kernel's acknowledgement is read (EPERM without CAP_AUDIT_WRITE).
fn audit_write(text: &str) -> std::io::Result<()> {
    const NETLINK_AUDIT: i32 = 9;
    const AUDIT_USER: u16 = 1005;
    AUDIT_OUT.with(|a| {
        let mut a = a.borrow_mut();
        if a.0.is_none() {
            a.0 = Some(Netlink::open(NETLINK_AUDIT, libc::SOCK_RAW, 2)?);
        }
        a.1 = a.1.wrapping_add(1);
        let seq = a.1;
        let mut body = text.as_bytes().to_vec();
        body.push(0);
        let r = (|| {
            let s = a.0.as_ref().unwrap();
            s.send(&nlmsg(AUDIT_USER, 1 | 4, seq, &body))?; // NLM_F_REQUEST | NLM_F_ACK
            let mut buf = [0u8; 1024];
            loop {
                let n = s.recv(&mut buf)?;
                // the acknowledgement of this record (an older one, after a timeout, is skipped)
                if n >= 16 && u32::from_ne_bytes(buf[8..12].try_into().unwrap()) == seq {
                    return ack_status(&buf[..n]);
                }
            }
        })();
        if r.as_ref().is_err_and(|e| e.raw_os_error() != Some(libc::EPERM)) {
            a.0 = None;
        }
        r
    })
}

/// --print: queries to standard output too (running it by hand)
static PRINT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A record to audit. Only the watcher's own state also goes to its standard output (the journal): queries are many
/// and name what users look up, so they go to the audit trail only.
fn emit(text: &str) {
    let line = format!("{} {}", TAG, text);
    if !text.starts_with("QUERY ") || PRINT.load(std::sync::atomic::Ordering::Relaxed) {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{}", line);
        let _ = out.flush();
    }
    if let Err(e) = audit_write(&line) {
        eprintln!("{}: audit write failed: {}", TAG, e);
    }
}

// ---- packet filter -------------------------------------------------------------------------------------------------

/// struct sock_filter
#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

const SKF_AD_PROTOCOL: u32 = 0xffff_f000;
const SKF_AD_PKTTYPE: u32 = 0xffff_f004;

/// Classic BPF for the packet socket: a query this host sends (UDP to port 53, packet type OUTGOING) or an answer it
/// receives (UDP from port 53, type HOST), IPv4 (first fragment only) and IPv6 (no extension header). A packet on
/// loopback is seen twice, sent and received: only the copy needed passes. With SOCK_DGRAM the program sees the
/// packet from the network header; the protocol comes from skb->protocol (SKF_AD_PROTOCOL, in host order).
fn dns_filter() -> Vec<SockFilter> {
    let f = |code: u16, jt: u8, jf: u8, k: u32| SockFilter { code, jt, jf, k };
    vec![
        f(0x20, 0, 0, SKF_AD_PROTOCOL),        // 0  ld proto
        f(0x15, 1, 0, ETH_P_IP as u32),        // 1  ipv4 -> 3
        f(0x15, 9, 20, ETH_P_IPV6 as u32),     // 2  ipv6 -> 12, else reject
        f(0x30, 0, 0, 9),                      // 3  ldb [9] protocol
        f(0x15, 0, 18, 17),                    // 4  udp, else reject
        f(0x28, 0, 0, 6),                      // 5  ldh [6] fragment
        f(0x45, 16, 0, 0x1fff),                // 6  not the first fragment: reject
        f(0xb1, 0, 0, 0),                      // 7  ldxb 4*([0]&0xf)
        f(0x48, 0, 0, 0),                      // 8  ldh [x+0] source port
        f(0x15, 8, 0, 53),                     // 9  -> 18 (answer)
        f(0x48, 0, 0, 2),                      // 10 ldh [x+2] destination port
        f(0x15, 8, 11, 53),                    // 11 -> 20 (query), else reject
        f(0x30, 0, 0, 6),                      // 12 ldb [6] next header
        f(0x15, 0, 9, 17),                     // 13 udp, else reject
        f(0x28, 0, 0, 40),                     // 14 ldh [40] source port
        f(0x15, 2, 0, 53),                     // 15 -> 18 (answer)
        f(0x28, 0, 0, 42),                     // 16 ldh [42] destination port
        f(0x15, 2, 5, 53),                     // 17 -> 20 (query), else reject
        f(0x20, 0, 0, SKF_AD_PKTTYPE),         // 18 answer: ld pkttype
        f(0x15, 2, 3, PACKET_HOST as u32),     // 19 received -> accept, else reject
        f(0x20, 0, 0, SKF_AD_PKTTYPE),         // 20 query: ld pkttype
        f(0x15, 0, 1, PACKET_OUTGOING as u32), // 21 sent -> accept, else reject
        f(0x06, 0, 0, 0x40000),                // 22 accept
        f(0x06, 0, 0, 0),                      // 23 reject
    ]
}

/// Four bytes of text as a classic BPF word (loads are big-endian).
const fn word(b: &[u8; 4]) -> u32 {
    u32::from_be_bytes(*b)
}

/// Classic BPF for the audit multicast socket (the program sees the netlink message: 16-byte header, then the record
/// text, which ends at the message length): a SYSCALL record whose text ends with key="tactic_c2_network_out" (the key
/// is its last field), or a SOCKADDR record whose saddr (hex, the last field) is AF_INET or AF_INET6 port 53.
/// nlmsg_type is in host order (little-endian on x86): SYSCALL 1300 reads as 0x1405, SOCKADDR 1306 as 0x1a05.
fn audit_filter() -> Vec<SockFilter> {
    let f = |code: u16, jt: u8, jf: u8, k: u32| SockFilter { code, jt, jf, k };
    let t = |v: u16| u16::from_be_bytes(v.to_ne_bytes()) as u32;
    vec![
        f(0x28, 0, 0, 4),                    // 0  ldh [4] nlmsg_type
        f(0x15, 1, 0, t(AUDIT_SYSCALL)),     // 1  SYSCALL -> 3
        f(0x15, 11, 26, t(AUDIT_SOCKADDR)),  // 2  SOCKADDR -> 14, else reject
        f(0x80, 0, 0, 0),                    // 3  ld len
        f(0x14, 0, 0, 16),                   // 4  A -= 16: the last 16 bytes
        f(0x07, 0, 0, 0),                    // 5  tax
        f(0x40, 0, 0, 0),                    // 6  ld [x+0]
        f(0x15, 0, 21, word(b"_c2_")),       // 7
        f(0x40, 0, 0, 4),                    // 8  ld [x+4]
        f(0x15, 0, 19, word(b"netw")),       // 9
        f(0x40, 0, 0, 8),                    // 10 ld [x+8]
        f(0x15, 0, 17, word(b"ork_")),       // 11
        f(0x40, 0, 0, 12),                   // 12 ld [x+12]
        f(0x15, 14, 15, word(b"out\"")),     // 13 -> accept, else reject
        f(0x80, 0, 0, 0),                    // 14 ld len
        f(0x14, 0, 0, 32),                   // 15 A -= 32: sockaddr_in is 16 bytes, 32 hex digits
        f(0x07, 0, 0, 0),                    // 16 tax
        f(0x40, 0, 0, 0),                    // 17 ld [x+0]
        f(0x15, 0, 2, word(b"0200")),        // 18 AF_INET, else -> 21
        f(0x40, 0, 0, 4),                    // 19 ld [x+4]
        f(0x15, 7, 8, word(b"0035")),        // 20 port 53 -> accept, else reject
        f(0x80, 0, 0, 0),                    // 21 ld len
        f(0x14, 0, 0, 56),                   // 22 A -= 56: sockaddr_in6 is 28 bytes
        f(0x07, 0, 0, 0),                    // 23 tax
        f(0x40, 0, 0, 0),                    // 24 ld [x+0]
        f(0x15, 0, 3, word(b"0A00")),        // 25 AF_INET6, else reject
        f(0x40, 0, 0, 4),                    // 26 ld [x+4]
        f(0x15, 0, 1, word(b"0035")),        // 27 port 53 -> accept, else reject
        f(0x06, 0, 0, 0x40000),              // 28 accept
        f(0x06, 0, 0, 0),                    // 29 reject
    ]
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

fn attach_filter(fd: i32, prog: &[SockFilter]) -> std::io::Result<()> {
    let fp = SockFprog { len: prog.len() as u16, filter: prog.as_ptr() };
    let r = unsafe {
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &fp as *const _ as *const libc::c_void,
                         std::mem::size_of::<SockFprog>() as u32)
    };
    if r != 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
}

struct PacketSocket(i32);

impl Drop for PacketSocket {
    fn drop(&mut self) {
        unsafe { libc::close(self.0) };
    }
}

fn packet_socket() -> std::io::Result<PacketSocket> {
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, (ETH_P_ALL.to_be()) as i32) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let s = PacketSocket(fd);
    attach_filter(fd, &dns_filter())?;
    let rcv: i32 = 8 << 20;
    unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, &rcv as *const _ as *const libc::c_void, 4) };
    Ok(s)
}

/// Waits up to `ms` for a packet; true when one is there.
fn readable(s: &PacketSocket, ms: i32) -> bool {
    let mut p = libc::pollfd { fd: s.0, events: libc::POLLIN, revents: 0 };
    unsafe { libc::poll(&mut p, 1, ms) > 0 }
}

/// Packets the kernel dropped for this socket since the last call (PACKET_STATISTICS).
fn packet_drops(s: &PacketSocket) -> u32 {
    let mut st = [0u32; 2];
    let mut n = 8u32;
    let r = unsafe {
        libc::getsockopt(s.0, libc::SOL_PACKET, libc::PACKET_STATISTICS, st.as_mut_ptr() as *mut libc::c_void, &mut n)
    };
    if r == 0 { st[1] } else { 0 }
}

// ---- packets and DNS messages --------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Flow {
    client: Vec<u8>,
    cport: u16,
    server: Vec<u8>,
    id: u16,
}

/// (source address, source port, destination address, destination port, UDP payload) of an IPv4 or IPv6 packet.
fn udp_of(proto: u16, p: &[u8]) -> Option<(Vec<u8>, u16, Vec<u8>, u16, &[u8])> {
    let (src, dst, off) = match proto {
        ETH_P_IP => {
            if p.len() < 20 || p[9] != 17 {
                return None;
            }
            let ihl = ((p[0] & 0xf) as usize) * 4;
            (p.get(12..16)?.to_vec(), p.get(16..20)?.to_vec(), ihl)
        }
        ETH_P_IPV6 => {
            if p.len() < 40 || p[6] != 17 {
                return None;
            }
            (p[8..24].to_vec(), p[24..40].to_vec(), 40)
        }
        _ => return None,
    };
    let u = p.get(off..off + 8)?;
    let ulen = u16::from_be_bytes([u[4], u[5]]) as usize;
    let end = (off + ulen.max(8)).min(p.len());
    Some((src, u16::from_be_bytes([u[0], u[1]]), dst, u16::from_be_bytes([u[2], u[3]]), &p[off + 8..end]))
}

/// A name at `at` (RFC 1035 4.1.4: labels, or a pointer to an earlier name); (name, offset after it in place).
fn dns_name(m: &[u8], at: usize) -> Option<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    let mut i = at;
    let mut end = None;
    for _ in 0..64 {
        let l = *m.get(i)? as usize;
        if l == 0 {
            return Some((if out.is_empty() { b".".to_vec() } else { out }, end.unwrap_or(i + 1)));
        }
        if l & 0xc0 == 0xc0 {
            let ptr = ((l & 0x3f) << 8) | *m.get(i + 1)? as usize;
            end.get_or_insert(i + 2);
            if ptr >= i {
                return None; // pointers go backwards only: no loop
            }
            i = ptr;
            continue;
        }
        if l > 63 {
            return None;
        }
        if !out.is_empty() {
            out.push(b'.');
        }
        out.extend_from_slice(m.get(i + 1..i + 1 + l)?);
        i += 1 + l;
        if out.len() > 255 {
            return None;
        }
    }
    None
}

fn type_name(t: u16) -> String {
    match t {
        1 => "A", 2 => "NS", 5 => "CNAME", 6 => "SOA", 12 => "PTR", 15 => "MX", 16 => "TXT", 28 => "AAAA", 33 => "SRV",
        35 => "NAPTR", 64 => "SVCB", 65 => "HTTPS", 255 => "ANY",
        _ => return format!("TYPE{}", t),
    }.into()
}

fn rcode_name(r: u16) -> String {
    match r {
        0 => "NOERROR", 1 => "FORMERR", 2 => "SERVFAIL", 3 => "NXDOMAIN", 4 => "NOTIMP", 5 => "REFUSED",
        _ => return format!("RCODE{}", r),
    }.into()
}

struct Msg {
    id: u16,
    response: bool,
    rcode: u16,
    name: Vec<u8>,
    qtype: u16,
    answers: usize,
    results: Vec<u8>,
}

/// A DNS message: header, the first question and, for an answer, the A, AAAA and CNAME records of its answer section
/// ("addr;addr;cname:name;").
fn parse_dns(m: &[u8]) -> Option<Msg> {
    if m.len() < 12 {
        return None;
    }
    let u16at = |i: usize| -> Option<u16> { Some(u16::from_be_bytes([*m.get(i)?, *m.get(i + 1)?])) };
    let flags = u16at(2)?;
    let (qd, an) = (u16at(4)?, u16at(6)?);
    if qd == 0 {
        return None;
    }
    let (name, mut i) = dns_name(m, 12)?;
    let qtype = u16at(i)?;
    i += 4;
    for _ in 1..qd {
        i = dns_name(m, i)?.1 + 4;
    }
    let mut results = Vec::new();
    let mut answers = 0;
    if flags & 0x8000 != 0 {
        for _ in 0..an {
            let Some((_, j)) = dns_name(m, i) else { break };
            let (Some(t), Some(len)) = (u16at(j), u16at(j + 8)) else { break };
            let rd = j + 10;
            let Some(data) = m.get(rd..rd + len as usize) else { break };
            answers += 1;
            match (t, data.len()) {
                (1, 4) => results.extend_from_slice(std::net::Ipv4Addr::new(data[0], data[1], data[2], data[3]).to_string().as_bytes()),
                (28, 16) => {
                    let mut b = [0u8; 16];
                    b.copy_from_slice(data);
                    results.extend_from_slice(std::net::Ipv6Addr::from(b).to_string().as_bytes());
                }
                (5, _) => {
                    results.extend_from_slice(b"cname:");
                    results.extend_from_slice(&dns_name(m, rd).map(|x| x.0).unwrap_or_default());
                }
                _ => {
                    i = rd + len as usize;
                    continue;
                }
            }
            results.push(b';');
            i = rd + len as usize;
            if results.len() > 1024 {
                break;
            }
        }
    }
    Some(Msg { id: u16at(0)?, response: flags & 0x8000 != 0, rcode: flags & 0xf, name, qtype, answers, results })
}

fn addr_text(a: &[u8]) -> String {
    match a.len() {
        4 => std::net::Ipv4Addr::new(a[0], a[1], a[2], a[3]).to_string(),
        16 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(a);
            let v6 = std::net::Ipv6Addr::from(b);
            v6.to_ipv4_mapped().map_or_else(|| v6.to_string(), |v4| v4.to_string())
        }
        _ => "?".into(),
    }
}

// ---- the sending process -------------------------------------------------------------------------------------------

thread_local! {
    /// One diagnostics socket per thread, reused (a socket per lookup costs more than the lookup); dropped after an
    /// error so that no answer of an earlier request is read as the next one's (the sequence number is checked too).
    static DIAG: std::cell::RefCell<(Option<Netlink>, u32)> = const { std::cell::RefCell::new((None, 0)) };
}

/// (inode, uid) of the UDP socket that sends from `local`:`lport` to `server` port 53: one lookup in the kernel's
/// socket table (sock_diag without NLM_F_DUMP: udp_dump_one, the same lookup as for a received packet, so it finds
/// a connected socket and one bound to the any-address alike), not a walk over every UDP socket of the host.
fn udp_lookup(local: &[u8], lport: u16, server: &[u8]) -> Option<(u32, u32)> {
    udp_lookup1(local, lport, server).or_else(|| {
        // an IPv6 socket that sends to an IPv4 server (dual-stack: the addresses are ::ffff:a.b.c.d)
        (local.len() == 4).then_some(())?;
        let mapped = |a: &[u8]| [&[0u8; 10][..], &[0xff, 0xff], a].concat();
        udp_lookup1(&mapped(local), lport, &mapped(server))
    })
}

fn udp_lookup1(local: &[u8], lport: u16, server: &[u8]) -> Option<(u32, u32)> {
    DIAG.with(|d| {
        let mut d = d.borrow_mut();
        if d.0.is_none() {
            d.0 = Netlink::open(NETLINK_SOCK_DIAG, libc::SOCK_RAW, 1).ok();
        }
        d.1 = d.1.wrapping_add(1);
        let seq = d.1;
        let r = d.0.as_ref().map_or(Err(()), |s| udp_lookup_on(s, local, lport, server, seq));
        if r.is_err() {
            d.0 = None; // a failed exchange may leave a reply behind: a fresh socket
        }
        r.unwrap_or(None)
    })
}

/// Ok(None): no such socket (the kernel's answer is an error message); Err: the exchange failed.
fn udp_lookup_on(s: &Netlink, local: &[u8], lport: u16, server: &[u8], seq: u32) -> Result<Option<(u32, u32)>, ()> {
    let family = if local.len() == 16 { libc::AF_INET6 } else { libc::AF_INET } as u8;
    // struct inet_diag_req_v2 with struct inet_diag_sockid, seen from the packet that would arrive: source = the
    // server (port 53), destination = this socket; interface 0; cookie INET_DIAG_NOCOOKIE
    let mut req = vec![family, 17, 0, 0];
    req.extend_from_slice(&u32::MAX.to_ne_bytes());
    req.extend_from_slice(&53u16.to_be_bytes());
    req.extend_from_slice(&lport.to_be_bytes());
    let mut a = [0u8; 16];
    a[..server.len()].copy_from_slice(server);
    req.extend_from_slice(&a);
    let mut a = [0u8; 16];
    a[..local.len()].copy_from_slice(local);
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
fn pid_of_socket(ino: u32, uid: u32, recent: &VecDeque<i32>, all: bool) -> Option<i32> {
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
struct Owner {
    pid: i32,
    ppid: i32,
    uid: i64,
    exe: Vec<u8>,
    comm: Vec<u8>,
    cmd: Vec<u8>,
    how: &'static str,
}

fn read_file(p: &str, max: usize) -> Vec<u8> {
    let mut v = std::fs::read(p).unwrap_or_default();
    v.truncate(max);
    v
}

fn owner_of(pid: i32, uid: u32) -> Owner {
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

// ---- fallback: the audit trail's connect/send records ---------------------------------------------------------------

const AUDIT_SYSCALL: u16 = 1300;
const AUDIT_SOCKADDR: u16 = 1306;
const AUDIT_NLGRP_READLOG: u32 = 1;
const SENDER_KEEP: Duration = Duration::from_secs(2);

/// A connect/sendto/sendmsg/sendmmsg to port 53 that the audit rules recorded (module 50, key tactic_c2_network_out).
#[derive(Clone)]
struct Sender {
    at: Instant,
    server: Vec<u8>,
    /// the sending socket, read while it is open (None: it closed first)
    inode: Option<u32>,
    owner: Owner,
}

type Senders = std::sync::Arc<std::sync::Mutex<VecDeque<Sender>>>;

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
fn audit_senders(senders: Senders) {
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
fn sender_by_inode(senders: &Senders, inode: u32) -> Option<Owner> {
    senders.lock().unwrap().iter().rev().find(|s| s.inode == Some(inode)).map(|s| s.owner.clone())
}

/// The process that sent to `server` closest to `at` (the audit record comes after the syscall, the packet a little
/// later or earlier); among those of uid `uid` when it is known. Used when the socket closed before it could be read
/// from either side: owner=audit-near when one process sent to that server within 0.5 s, audit-ambiguous when more did.
fn sender_near(senders: &Senders, server: &[u8], at: Instant, uid: i64) -> Option<Owner> {
    let q = senders.lock().unwrap();
    let dist = |s: &Sender| if s.at > at { s.at - at } else { at - s.at };
    let near: Vec<&Sender> = q.iter()
        .filter(|s| s.server == server && dist(s) < Duration::from_millis(500) && (uid < 0 || s.owner.uid == uid)).collect();
    let best = near.iter().min_by_key(|s| dist(s))?;
    // more than one process sent to that server then: the nearest is a guess, and the record says so
    let alone = near.iter().all(|s| s.owner.pid == best.owner.pid);
    Some(Owner { how: if alone { "audit-near" } else { "audit-ambiguous" }, ..best.owner.clone() })
}

// ---- the watcher ---------------------------------------------------------------------------------------------------

/// The users the local resolver runs as (other than root): a query from a socket of such a user whose process was not
/// read is the resolver's too.
fn resolver_uids() -> Vec<u32> {
    let mut v = Vec::new();
    let Ok(rd) = std::fs::read_dir("/proc") else { return v };
    for e in rd.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else { continue };
        let Ok(exe) = std::fs::read_link(format!("/proc/{}/exe", pid)) else { continue };
        if std::os::unix::ffi::OsStrExt::as_bytes(exe.as_os_str()) == RESOLVER_EXE {
            if let Ok(md) = e.metadata() {
                let uid = std::os::unix::fs::MetadataExt::uid(&md);
                if uid != 0 && !v.contains(&uid) {
                    v.push(uid);
                }
            }
        }
    }
    v
}

fn is_resolver(o: &Owner, uids: &[u32]) -> bool {
    o.exe == RESOLVER_EXE || (o.exe.is_empty() && o.uid > 0 && uids.contains(&(o.uid as u32)))
}

struct Pending {
    at: Instant,
    /// the sending socket (inode, uid) whose process is still to be found
    wait: Option<(u32, u32)>,
    /// the sending socket's inode, when it was found
    ino: Option<u32>,
    name: Vec<u8>,
    qtype: u16,
    sport: u16,
    owner: Owner,
}

/// How long a query waits for the audit record of its send before /proc is searched: the packet is seen before the
/// system call returns, its audit record a little after.
const AUDIT_WAIT: Duration = Duration::from_millis(20);

/// The process of a query found by neither the audit trail nor the recent senders when it was sent: the audit trail
/// again, then every process's descriptors (the socket may still be open). Returns true when found.
fn settle(p: &mut Pending, f: &Flow, senders: &Senders, recent: &mut VecDeque<i32>) -> bool {
    let Some((ino, uid)) = p.wait.take() else { return p.owner.pid >= 0 };
    if let Some(o) = sender_by_inode(senders, ino) {
        p.owner = o;
        return true;
    }
    // a socket that is already closed is in no process: no need to read every process's descriptors
    if udp_lookup(&f.client, f.cport, &f.server).map(|x| x.0) != Some(ino) {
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
fn resolve(p: &mut Pending, f: &Flow, senders: &Senders, _keep: bool) {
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

fn record(p: &Pending, f: &Flow, answer: Option<&Msg>) -> String {
    let o = &p.owner;
    let (status, answers, results) = match answer {
        Some(m) => (rcode_name(m.rcode), m.answers, m.results.as_slice()),
        None => ("TIMEOUT".into(), 0, &b""[..]),
    };
    format!("QUERY pid={} ppid={} uid={} type={} status={} answers={} server={} sport={} latency_ms={} owner={} \
             exe={} comm={} name={} results={} cmdline={}",
            o.pid, o.ppid, o.uid, type_name(p.qtype), status, answers, addr_text(&f.server), p.sport,
            p.at.elapsed().as_millis(), o.how, audit_text(&o.exe), audit_text(&o.comm), audit_text(&p.name),
            audit_text(results), audit_text(&o.cmd))
}

struct Limit {
    sec: Instant,
    n: usize,
    dropped: u64,
    last_alert: Option<Instant>,
}

impl Limit {
    fn allow(&mut self) -> bool {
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

    fn report(&mut self, kernel: u32) {
        self.dropped += kernel as u64;
        if self.dropped > 0 && self.last_alert.map_or(true, |t| t.elapsed() >= Duration::from_secs(10)) {
            emit(&format!("ALERT dropped={} (more than {} queries a second, or packets the kernel dropped)",
                          self.dropped, MAX_PER_SEC));
            self.dropped = 0;
            self.last_alert = Some(Instant::now());
        }
    }
}

fn main() {
    let keep_resolver = std::env::args().any(|a| a == "--keep-resolver");
    PRINT.store(std::env::args().any(|a| a == "--print"), std::sync::atomic::Ordering::Relaxed);
    install_signals();
    let sock = match packet_socket() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{}: packet socket: {} (needs CAP_NET_RAW)", TAG, e);
            std::process::exit(1);
        }
    };
    let senders: Senders = Default::default();
    {
        let s = senders.clone();
        std::thread::spawn(move || audit_senders(s));
    }
    emit("INFO started");
    let mut pending: HashMap<Flow, Pending> = HashMap::new();
    let mut recent: VecDeque<i32> = VecDeque::new();
    let mut lim = Limit { sec: Instant::now(), n: 0, dropped: 0, last_alert: None };
    let mut last_sweep = Instant::now();
    let mut resolvers = resolver_uids();
    let mut last_resolvers = Instant::now();
    let mut buf = vec![0u8; 65536];
    let (mut lookups, mut found, mut skipped, mut socket_seen) = (0u64, 0u64, 0u64, 0u64);
    while stop_signal() == 0 {
        let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        let mut sl = std::mem::size_of::<libc::sockaddr_ll>() as u32;
        // 10 ms while queries wait to be settled (this loop settles them), else 200 ms
        let ready = readable(&sock, if pending.values().any(|p| p.wait.is_some()) { 10 } else { 200 });
        let n = if !ready { -1 } else { unsafe {
            libc::recvfrom(sock.0, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), libc::MSG_DONTWAIT,
                           &mut sll as *mut _ as *mut libc::sockaddr, &mut sl)
        } };
        if n > 0 {
            let t0 = Instant::now();
            let proto = u16::from_be(sll.sll_protocol);
            if let Some((src, sport, dst, dport, payload)) = udp_of(proto, &buf[..n as usize]) {
                if let Some(m) = parse_dns(payload) {
                    if !m.response && dport == 53 && sll.sll_pkttype == PACKET_OUTGOING {
                        // a query sent from this host: its socket now, while it is open; its process from the audit
                        // trail or the recent senders, else a little later (settle)
                        lookups += 1;
                        let mut wait = None;
                        let sk = udp_lookup(&src, sport, &dst);
                        socket_seen += sk.is_some() as u64;
                        let owner = match sk {
                            Some((ino, uid)) => match sender_by_inode(&senders, ino) {
                                Some(o) => Some(o),
                                None => match pid_of_socket(ino, uid, &recent, false) {
                                    Some(pid) => Some(owner_of(pid, uid)),
                                    None => {
                                        wait = Some((ino, uid));
                                        None
                                    }
                                },
                            },
                            None => None,
                        };
                        let owner = owner.unwrap_or_else(|| Owner {
                            pid: -1, ppid: -1, uid: wait.map_or(-1, |w| w.1 as i64), how: "gone", ..Default::default()
                        });
                        if owner.pid >= 0 {
                            found += 1;
                        }
                        if wait.is_none() && !keep_resolver && is_resolver(&owner, &resolvers) {
                            skipped += 1;
                        } else if pending.len() < MAX_PENDING {
                            let f = Flow { client: src, cport: sport, server: dst, id: m.id };
                            pending.insert(f, Pending { at: t0, wait, ino: sk.map(|x| x.0), name: m.name, qtype: m.qtype, sport, owner });
                        } else {
                            lim.dropped += 1;
                        }
                    } else if m.response && sport == 53 && sll.sll_pkttype == PACKET_HOST {
                        let f = Flow { client: dst, cport: dport, server: src, id: m.id };
                        if let Some(mut p) = pending.remove(&f) {
                            if p.wait.is_some() && settle(&mut p, &f, &senders, &mut recent) {
                                found += 1;
                            }
                            resolve(&mut p, &f, &senders, keep_resolver);
                            if keep_resolver || !is_resolver(&p.owner, &resolvers) {
                                if lim.allow() {
                                    emit(&record(&p, &f, Some(&m)));
                                }
                            }
                        }
                    }
                }
            }
        } else if n < 0 && ready {
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if e != libc::EAGAIN && e != libc::EINTR {
                eprintln!("{}: recv: {}", TAG, std::io::Error::from_raw_os_error(e));
                std::process::exit(1);
            }
        }
        // queries whose process is still to be found, once their audit record had time to arrive
        if pending.values().any(|p| p.wait.is_some()) {
            let due: Vec<Flow> = pending.iter().filter(|(_, p)| p.wait.is_some() && p.at.elapsed() >= AUDIT_WAIT)
                .map(|(f, _)| f.clone()).collect();
            for f in due {
                let p = pending.get_mut(&f).unwrap();
                if settle(p, &f, &senders, &mut recent) {
                    found += 1;
                }
                if !keep_resolver && is_resolver(&p.owner, &resolvers) {
                    pending.remove(&f);
                    skipped += 1;
                }
            }
        }
        if last_sweep.elapsed() >= Duration::from_millis(500) {
            last_sweep = Instant::now();
            let old: Vec<Flow> = pending.iter().filter(|(_, p)| p.at.elapsed() >= ANSWER_WAIT).map(|(f, _)| f.clone()).collect();
            for f in old {
                if let Some(mut p) = pending.remove(&f) {
                    if p.wait.is_some() && settle(&mut p, &f, &senders, &mut recent) {
                        found += 1;
                    }
                    resolve(&mut p, &f, &senders, keep_resolver);
                    if keep_resolver || !is_resolver(&p.owner, &resolvers) {
                        if lim.allow() {
                            emit(&record(&p, &f, None));
                        }
                    }
                }
            }
            lim.report(packet_drops(&sock));
            if last_resolvers.elapsed() >= Duration::from_secs(60) {
                resolvers = resolver_uids();
                last_resolvers = Instant::now();
            }
        }
    }
    emit(&format!("INFO stopping signal={} queries={} socket_open={} found={} resolver_skipped={}",
                  stop_signal(), lookups, socket_seen, found, skipped));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(id: u16, name: &str, qtype: u16, response: bool, answers: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut m = id.to_be_bytes().to_vec();
        m.extend_from_slice(&(if response { 0x8180u16 } else { 0x0100 }).to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        m.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        m.extend_from_slice(&[0, 0, 0, 0]);
        for l in name.split('.') {
            m.push(l.len() as u8);
            m.extend_from_slice(l.as_bytes());
        }
        m.push(0);
        m.extend_from_slice(&qtype.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        for (t, data) in answers {
            m.extend_from_slice(&[0xc0, 12]); // pointer to the question name
            m.extend_from_slice(&t.to_be_bytes());
            m.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
            m.extend_from_slice(&(data.len() as u16).to_be_bytes());
            m.extend_from_slice(data);
        }
        m
    }

    #[test]
    fn dns_messages() {
        let q = parse_dns(&query(0x1234, "example.com", 1, false, &[])).unwrap();
        assert_eq!((q.id, q.response, q.name.as_slice(), q.qtype), (0x1234, false, &b"example.com"[..], 1));
        // CNAME (a pointer to the question name), A and AAAA answers
        let mut v6 = vec![0u8; 16];
        v6[15] = 1;
        let r = parse_dns(&query(7, "www.example.com", 28, true, &[(5, vec![0xc0, 12]), (1, vec![192, 0, 2, 1]), (28, v6)])).unwrap();
        assert_eq!((r.response, r.rcode, r.answers), (true, 0, 3));
        assert_eq!(String::from_utf8_lossy(&r.results), "cname:www.example.com;192.0.2.1;::1;");
        // short, pointer loops and forward pointers, label too long: refused, no panic
        assert!(parse_dns(&[0u8; 5]).is_none());
        let mut bad = query(1, "a", 1, false, &[]);
        bad[12] = 0xc0;
        bad[13] = 12; // points at itself
        assert!(parse_dns(&bad).is_none());
        let mut long = query(1, "a", 1, false, &[]);
        long[12] = 64;
        assert!(parse_dns(&long).is_none());
        // every cut of a valid answer: no panic
        let full = query(9, "x.example.org", 1, true, &[(1, vec![1, 2, 3, 4]), (5, vec![0xc0, 12])]);
        for i in 0..full.len() {
            let _ = parse_dns(&full[..i]);
        }
        assert_eq!(type_name(65), "HTTPS");
        assert_eq!(type_name(999), "TYPE999");
        assert_eq!(rcode_name(3), "NXDOMAIN");
    }

    #[test]
    fn udp_packets() {
        // IPv4, IHL 5, UDP 40000 -> 53
        let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 127, 0, 0, 53];
        p.extend_from_slice(&40000u16.to_be_bytes());
        p.extend_from_slice(&53u16.to_be_bytes());
        p.extend_from_slice(&12u16.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0xaa, 0xbb, 0xcc, 0xdd]);
        let (s, sp, d, dp, pl) = udp_of(ETH_P_IP, &p).unwrap();
        assert_eq!((s, sp, d, dp, pl), (vec![10, 0, 0, 1], 40000, vec![127, 0, 0, 53], 53, &[0xaa, 0xbb, 0xcc, 0xdd][..]));
        assert!(udp_of(ETH_P_IP, &p[..10]).is_none());
        let mut tcp = p.clone();
        tcp[9] = 6;
        assert!(udp_of(ETH_P_IP, &tcp).is_none());
        assert_eq!(addr_text(&[127, 0, 0, 53]), "127.0.0.53");
    }

    /// The classic BPF instructions these filters use, as the kernel runs them (a load past the end rejects).
    fn run(prog: &[SockFilter], pkt: &[u8], proto: u16, pkttype: u8) -> u32 {
        let (mut a, mut x, mut pc) = (0u32, 0u32, 0usize);
        let ld = |off: u32, n: usize| -> Option<u32> {
            let o = off as usize;
            let b = pkt.get(o..o.checked_add(n)?)?;
            Some(b.iter().fold(0u32, |v, &c| (v << 8) | c as u32))
        };
        loop {
            let i = prog[pc];
            pc += 1;
            match i.code {
                0x20 if i.k == SKF_AD_PROTOCOL => a = proto as u32,
                0x20 if i.k == SKF_AD_PKTTYPE => a = pkttype as u32,
                0x20 => match ld(i.k, 4) { Some(v) => a = v, None => return 0 },
                0x28 => match ld(i.k, 2) { Some(v) => a = v, None => return 0 },
                0x30 => match ld(i.k, 1) { Some(v) => a = v, None => return 0 },
                0x40 => match ld(x.wrapping_add(i.k), 4) { Some(v) => a = v, None => return 0 },
                0x48 => match ld(x.wrapping_add(i.k), 2) { Some(v) => a = v, None => return 0 },
                0xb1 => match ld(i.k, 1) { Some(v) => x = (v & 0xf) * 4, None => return 0 },
                0x80 => a = pkt.len() as u32,
                0x14 => a = a.wrapping_sub(i.k),
                0x07 => x = a,
                0x15 => pc += if a == i.k { i.jt } else { i.jf } as usize,
                0x45 => pc += if a & i.k != 0 { i.jt } else { i.jf } as usize,
                0x06 => return i.k,
                c => panic!("opcode {:#x}", c),
            }
        }
    }

    #[test]
    fn filters() {
        for f in [dns_filter(), audit_filter()] {
            for (i, x) in f.iter().enumerate() {
                if x.code & 0x07 == 0x05 {
                    assert!(i + 1 + (x.jt as usize) < f.len() && i + 1 + (x.jf as usize) < f.len(), "{}", i);
                }
            }
        }
        // packets: IPv4 and IPv6 UDP with these ports, sent or received
        let v4 = |sp: u16, dp: u16| {
            let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2];
            p.extend_from_slice(&sp.to_be_bytes());
            p.extend_from_slice(&dp.to_be_bytes());
            p.extend_from_slice(&[0, 20, 0, 0, 1, 2, 3, 4]);
            p
        };
        let v6 = |sp: u16, dp: u16| {
            let mut p = vec![0x60, 0, 0, 0, 0, 20, 17, 64];
            p.extend_from_slice(&[0u8; 32]);
            p.extend_from_slice(&sp.to_be_bytes());
            p.extend_from_slice(&dp.to_be_bytes());
            p.extend_from_slice(&[0, 20, 0, 0]);
            p
        };
        let d = dns_filter();
        let pass = |p: &[u8], proto: u16, t: u8| run(&d, p, proto, t) != 0;
        assert!(pass(&v4(40000, 53), ETH_P_IP, PACKET_OUTGOING));
        assert!(!pass(&v4(40000, 53), ETH_P_IP, PACKET_HOST)); // loopback copy of a query
        assert!(pass(&v4(53, 40000), ETH_P_IP, PACKET_HOST));
        assert!(!pass(&v4(53, 40000), ETH_P_IP, PACKET_OUTGOING)); // loopback copy of an answer
        assert!(!pass(&v4(40000, 443), ETH_P_IP, PACKET_OUTGOING));
        assert!(pass(&v6(40000, 53), ETH_P_IPV6, PACKET_OUTGOING));
        assert!(pass(&v6(53, 40000), ETH_P_IPV6, PACKET_HOST));
        assert!(!pass(&v6(40000, 853), ETH_P_IPV6, PACKET_OUTGOING));
        let mut frag = v4(40000, 53);
        frag[6] = 0x00;
        frag[7] = 0x10; // a later fragment
        assert!(!pass(&frag, ETH_P_IP, PACKET_OUTGOING));
        let mut tcp = v4(40000, 53);
        tcp[9] = 6;
        assert!(!pass(&tcp, ETH_P_IP, PACKET_OUTGOING));
        assert!(!pass(&v4(40000, 53)[..10], ETH_P_IP, PACKET_OUTGOING));
        assert!(!pass(&v4(40000, 53), 0x0806, PACKET_OUTGOING));
        // audit records: netlink header (type in host order), then the text
        let rec = |typ: u16, text: &str| {
            let mut m = ((16 + text.len()) as u32).to_ne_bytes().to_vec();
            m.extend_from_slice(&typ.to_ne_bytes());
            m.extend_from_slice(&[0u8; 10]);
            m.extend_from_slice(text.as_bytes());
            m
        };
        let a = audit_filter();
        let ok = |m: &[u8]| run(&a, m, 0, 0) != 0;
        assert!(ok(&rec(AUDIT_SYSCALL, "audit(1.2:3): arch=c000003e syscall=44 success=yes exit=29 a0=3 pid=7 subj=unconfined key=\"tactic_c2_network_out\"")));
        assert!(!ok(&rec(AUDIT_SYSCALL, "audit(1.2:3): arch=c000003e syscall=59 key=\"tactic_exec\"")));
        assert!(!ok(&rec(AUDIT_SYSCALL, "x")));
        assert!(ok(&rec(AUDIT_SOCKADDR, "audit(1797454666.712:532703): saddr=02000035010101010000000000000000")));
        assert!(!ok(&rec(AUDIT_SOCKADDR, "audit(1797454666.712:532703): saddr=020001BB010101010000000000000000")));
        assert!(ok(&rec(AUDIT_SOCKADDR, "audit(1.2:3): saddr=0A000035000000000000000000000000000000000000000100000000")));
        assert!(!ok(&rec(AUDIT_SOCKADDR, "audit(1.2:3): saddr=0A0001BB000000000000000000000000000000000000000100000000")));
        assert!(!ok(&rec(AUDIT_SOCKADDR, "audit(1.2:3): saddr=01002F746D70")));
        assert!(!ok(&rec(1320, "audit(1.2:3): ")));
        assert!(!ok(&rec(1302, "audit(1.2:3): item=0 name=\"x\" saddr=02000035010101010000000000000000")));
    }
}
