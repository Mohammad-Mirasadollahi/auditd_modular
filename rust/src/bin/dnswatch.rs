//! auditd-modular-dnswatch: records every DNS query a process on this host sends over UDP, with the process that sent
//! it (DET-088, EventID 22, the Linux equivalent of Sysmon 22 DnsQuery).
//!
//! Audit records the address a process sends to, never the content of the packet, so it cannot see the name that was
//! asked for. This watcher reads the DNS packets themselves from a packet socket (packet(7), AF_PACKET, SOCK_DGRAM, all
//! interfaces, loopback included) with a classic BPF filter that lets only UDP port 53 through (IPv4 and IPv6). For
//! each query a process sends (an outgoing packet to port 53) it finds the sending socket while it is still open:
//!   1. the kernel's socket diagnostics (sock_diag(7), NETLINK_SOCK_DIAG, UDP) give the socket with that local address
//!      and port: its inode and owner uid;
//!   2. /proc/PID/fd of the processes of that uid (the most recent senders first) gives the process that holds
//!      "socket:[inode]"; then exe, comm and cmdline of that process.
//! The answer (an incoming packet from port 53 with the same ports, addresses and query ID) completes the record:
//!   auditd-modular-dnswatch QUERY pid=.. ppid=.. uid=.. type=A status=NOERROR answers=2 server=127.0.0.53 sport=..
//!     latency_ms=.. owner=found exe=".." comm=".." name=".." results=".." cmdline=..
//! (the values a remote server or a process controls come last and are written as audit writes untrusted text).
//! No answer within 3 s: status=TIMEOUT. A process whose socket closed before it was found: pid=-1 owner=gone.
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

use auditd_modular::{audit_text, audit_user, install_signals, nlmsg, stop_signal, Netlink};
use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::time::{Duration, Instant};

const TAG: &str = "auditd-modular-dnswatch";
const NETLINK_SOCK_DIAG: i32 = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLM_F_DUMP: u16 = 0x300;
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
    if let Err(e) = audit_user(&line, 3) {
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

/// Classic BPF: accept UDP to or from port 53, IPv4 (first fragment only) and IPv6 (no extension header). With
/// SOCK_DGRAM the program sees the packet from the network header; the protocol comes from skb->protocol
/// (SKF_AD_PROTOCOL, already in host order).
fn dns_filter() -> Vec<SockFilter> {
    const SKF_AD_PROTOCOL: u32 = 0xffff_f000;
    let f = |code: u16, jt: u8, jf: u8, k: u32| SockFilter { code, jt, jf, k };
    vec![
        f(0x20, 0, 0, SKF_AD_PROTOCOL), // 0  ld proto
        f(0x15, 1, 0, ETH_P_IP as u32), // 1  ipv4 -> 3
        f(0x15, 9, 16, ETH_P_IPV6 as u32), // 2  ipv6 -> 12, else reject
        f(0x30, 0, 0, 9),               // 3  ldb [9] protocol
        f(0x15, 0, 14, 17),             // 4  udp, else reject
        f(0x28, 0, 0, 6),               // 5  ldh [6] fragment
        f(0x45, 12, 0, 0x1fff),         // 6  not the first fragment: reject
        f(0xb1, 0, 0, 0),               // 7  ldxb 4*([0]&0xf)
        f(0x48, 0, 0, 0),               // 8  ldh [x+0] source port
        f(0x15, 8, 0, 53),              // 9  -> accept
        f(0x48, 0, 0, 2),               // 10 ldh [x+2] destination port
        f(0x15, 6, 7, 53),              // 11 -> accept, else reject
        f(0x30, 0, 0, 6),               // 12 ldb [6] next header
        f(0x15, 0, 5, 17),              // 13 udp, else reject
        f(0x28, 0, 0, 40),              // 14 ldh [40] source port
        f(0x15, 2, 0, 53),              // 15 -> accept
        f(0x28, 0, 0, 42),              // 16 ldh [42] destination port
        f(0x15, 0, 1, 53),              // 17 -> accept, else reject
        f(0x06, 0, 0, 0x40000),         // 18 accept
        f(0x06, 0, 0, 0),               // 19 reject
    ]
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
    let prog = dns_filter();
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }
    let fp = SockFprog { len: prog.len() as u16, filter: prog.as_ptr() };
    let set = |lvl: i32, opt: i32, p: *const libc::c_void, n: usize| unsafe {
        libc::setsockopt(fd, lvl, opt, p, n as u32)
    };
    if set(libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &fp as *const _ as *const libc::c_void, std::mem::size_of::<SockFprog>()) != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let rcv: i32 = 8 << 20;
    set(libc::SOL_SOCKET, libc::SO_RCVBUF, &rcv as *const _ as *const libc::c_void, 4);
    set_wait(&s, false);
    Ok(s)
}

/// How long a receive waits: 10 ms while queries wait to be settled (the main loop settles them), else 200 ms.
fn set_wait(s: &PacketSocket, short: bool) {
    let tv = libc::timeval { tv_sec: 0, tv_usec: if short { 10_000 } else { 200_000 } };
    unsafe {
        libc::setsockopt(s.0, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &tv as *const _ as *const libc::c_void,
                         std::mem::size_of::<libc::timeval>() as u32)
    };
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

/// Every UDP socket of one family: (local address, local port, inode, owner uid).
fn udp_dump(v6: bool) -> Vec<(Vec<u8>, u16, u32, u32)> {
    DIAG.with(|d| {
        let mut d = d.borrow_mut();
        if d.0.is_none() {
            d.0 = Netlink::open(NETLINK_SOCK_DIAG, libc::SOCK_RAW, 1).ok();
        }
        d.1 = d.1.wrapping_add(1);
        let seq = d.1;
        let out = d.0.as_ref().and_then(|s| udp_dump_on(s, v6, seq));
        if out.is_none() {
            d.0 = None;
        }
        out.unwrap_or_default()
    })
}

fn udp_dump_on(s: &Netlink, v6: bool, seq: u32) -> Option<Vec<(Vec<u8>, u16, u32, u32)>> {
    let mut out = Vec::new();
    let family = if v6 { libc::AF_INET6 } else { libc::AF_INET } as u8;
    // struct inet_diag_req_v2: family, protocol UDP, ext, pad, states (all), 48 bytes of socket id (any)
    let mut req = vec![family, 17, 0, 0];
    req.extend_from_slice(&u32::MAX.to_ne_bytes());
    req.extend_from_slice(&[0u8; 48]);
    s.send(&nlmsg(SOCK_DIAG_BY_FAMILY, 1 | NLM_F_DUMP, seq, &req)).ok()?;
    let alen = if v6 { 16 } else { 4 };
    let mut buf = vec![0u8; 65536];
    loop {
        let n = s.recv(&mut buf).ok()?;
        let mut off = 0;
        while off + 16 <= n {
            let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
            let typ = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
            let mseq = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().unwrap());
            if len < 16 || off + len > n {
                return None;
            }
            if mseq == seq {
                match typ {
                    3 => return Some(out), // NLMSG_DONE
                    2 => return None,      // NLMSG_ERROR
                    SOCK_DIAG_BY_FAMILY if len >= 16 + 72 => {
                        let m = &buf[off + 16..off + len];
                        out.push((m[8..8 + alen].to_vec(), u16::from_be_bytes([m[4], m[5]]),
                                  u32::from_ne_bytes(m[68..72].try_into().unwrap()),
                                  u32::from_ne_bytes(m[64..68].try_into().unwrap())));
                    }
                    _ => {}
                }
            }
            off += (len + 3) & !3;
        }
    }
}

/// (inode, uid) of the UDP socket bound to `addr`:`port` (or to the any-address on that port).
fn udp_socket(addr: &[u8], port: u16) -> Option<(u32, u32)> {
    let mut any = None;
    for (la, lp, ino, uid) in udp_dump(addr.len() == 16) {
        if lp != port {
            continue;
        }
        if la == addr {
            return Some((ino, uid));
        }
        if la.iter().all(|&b| b == 0) || (la.len() == 16 && la[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]) {
            any = Some((ino, uid));
        }
    }
    any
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
const AUDIT_EOE: u16 = 1320;
const AUDIT_NLGRP_READLOG: u32 = 1;
const SENDER_KEEP: Duration = Duration::from_secs(2);

/// A connect/sendto/sendmsg/sendmmsg to port 53 that the audit rules recorded (module 50, key tactic_c2_network_out).
#[derive(Clone)]
struct Sender {
    at: Instant,
    server: Vec<u8>,
    /// the sending socket and its local port, read while the socket is open (None: it closed first)
    inode: Option<u32>,
    cport: Option<u16>,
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
    // serial -> (SYSCALL text if it is a network send, server)
    let mut part: HashMap<u64, (Option<Vec<u8>>, Option<(Vec<u8>, u16)>)> = HashMap::new();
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
                part.entry(serial).or_default().0 = Some(text.to_vec());
            }
            AUDIT_SOCKADDR => {
                if let Some(srv) = sockaddr_server(text).filter(|s| s.1 == 53) {
                    part.entry(serial).or_default().1 = Some(srv);
                }
            }
            AUDIT_EOE => {
                if let Some((Some(sc), Some((server, _)))) = part.remove(&serial) {
                    let at = Instant::now();
                    let pid = audit_num(&sc, "pid", 10).unwrap_or(-1) as i32;
                    let uid = audit_num(&sc, "uid", 10).unwrap_or(-1);
                    // the socket (a0 is the descriptor of connect/sendto/sendmsg/sendmmsg) and its local port
                    let inode = audit_num(&sc, "a0", 16).and_then(|fd| socket_inode(pid, fd));
                    let cport = inode.and_then(|i| udp_dump(server.len() == 16).into_iter().find(|x| x.2 == i).map(|x| x.1));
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
                    q.push_back(Sender { at, server, inode, cport, owner });
                    while q.front().map_or(false, |x| x.at.elapsed() > SENDER_KEEP) || q.len() > 10_000 {
                        q.pop_front();
                    }
                }
                if part.len() > 1000 {
                    part.clear();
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

/// The sender that used local port `cport` to send to `server` (exact: read from its socket).
fn sender_by_port(senders: &Senders, server: &[u8], cport: u16, at: Instant) -> Option<Owner> {
    let q = senders.lock().unwrap();
    let dist = |s: &Sender| if s.at > at { s.at - at } else { at - s.at };
    q.iter().filter(|s| s.server == server && s.cport == Some(cport) && dist(s) < SENDER_KEEP)
        .min_by_key(|s| dist(s)).map(|s| s.owner.clone())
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
    /// the sending socket (inode, uid) whose process is still to be found, and its family
    wait: Option<(u32, u32)>,
    server_v6: bool,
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
fn settle(p: &mut Pending, senders: &Senders, recent: &mut VecDeque<i32>) -> bool {
    let Some((ino, uid)) = p.wait.take() else { return p.owner.pid >= 0 };
    if let Some(o) = sender_by_inode(senders, ino) {
        p.owner = o;
        return true;
    }
    // a socket that is already closed is in no process: no need to read every process's descriptors
    let v6 = p.server_v6;
    if !udp_dump(v6).iter().any(|x| x.2 == ino) {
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
        if let Some(o) = sender_by_port(senders, &f.server, f.cport, p.at)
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
    let mut short_wait = false;
    let mut buf = vec![0u8; 65536];
    let (mut lookups, mut found, mut skipped) = (0u64, 0u64, 0u64);
    while stop_signal() == 0 {
        let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        let mut sl = std::mem::size_of::<libc::sockaddr_ll>() as u32;
        let n = unsafe {
            libc::recvfrom(sock.0, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0,
                           &mut sll as *mut _ as *mut libc::sockaddr, &mut sl)
        };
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
                        let owner = match udp_socket(&src, sport) {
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
                            let server_v6 = f.client.len() == 16;
                            pending.insert(f, Pending { at: t0, wait, server_v6, name: m.name, qtype: m.qtype, sport, owner });
                        } else {
                            lim.dropped += 1;
                        }
                    } else if m.response && sport == 53 && sll.sll_pkttype == PACKET_HOST {
                        let f = Flow { client: dst, cport: dport, server: src, id: m.id };
                        if let Some(mut p) = pending.remove(&f) {
                            if p.wait.is_some() && settle(&mut p, &senders, &mut recent) {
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
        } else if n < 0 {
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if e != libc::EAGAIN && e != libc::EINTR {
                eprintln!("{}: recv: {}", TAG, std::io::Error::from_raw_os_error(e));
                std::process::exit(1);
            }
        }
        // queries whose process is still to be found, once their audit record had time to arrive
        let waiting = pending.values().any(|p| p.wait.is_some());
        if waiting != short_wait {
            short_wait = waiting;
            set_wait(&sock, waiting);
        }
        if waiting {
            let due: Vec<Flow> = pending.iter().filter(|(_, p)| p.wait.is_some() && p.at.elapsed() >= AUDIT_WAIT)
                .map(|(f, _)| f.clone()).collect();
            for f in due {
                let p = pending.get_mut(&f).unwrap();
                if settle(p, &senders, &mut recent) {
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
                    if p.wait.is_some() && settle(&mut p, &senders, &mut recent) {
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
    emit(&format!("INFO stopping signal={} queries={} found={} resolver_skipped={}", stop_signal(), lookups, found, skipped));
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

    #[test]
    fn filter_jumps_stay_inside() {
        let f = dns_filter();
        for (i, x) in f.iter().enumerate() {
            if x.code & 0x07 == 0x05 {
                assert!(i + 1 + (x.jt as usize) < f.len() && i + 1 + (x.jf as usize) < f.len(), "{}", i);
            }
        }
        assert_eq!(f.last().unwrap().code, 0x06);
    }
}
