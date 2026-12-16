//! The packet socket and its classic BPF filters (packet(7), Linux Socket Filtering).

use crate::{ETH_P_ALL, ETH_P_IP, ETH_P_IPV6, PACKET_HOST, PACKET_OUTGOING};
use crate::audit_trail::{AUDIT_SOCKADDR, AUDIT_SYSCALL};

/// struct sock_filter
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct SockFilter {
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
pub(crate) fn audit_filter() -> Vec<SockFilter> {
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

pub(crate) fn attach_filter(fd: i32, prog: &[SockFilter]) -> std::io::Result<()> {
    let fp = SockFprog { len: prog.len() as u16, filter: prog.as_ptr() };
    let r = unsafe {
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &fp as *const _ as *const libc::c_void,
                         std::mem::size_of::<SockFprog>() as u32)
    };
    if r != 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
}

pub(crate) struct PacketSocket(pub(crate) i32);

impl Drop for PacketSocket {
    fn drop(&mut self) {
        unsafe { libc::close(self.0) };
    }
}

pub(crate) fn packet_socket() -> std::io::Result<PacketSocket> {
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
pub(crate) fn readable(s: &PacketSocket, ms: i32) -> bool {
    let mut p = libc::pollfd { fd: s.0, events: libc::POLLIN, revents: 0 };
    unsafe { libc::poll(&mut p, 1, ms) > 0 }
}

/// Packets the kernel dropped for this socket since the last call (PACKET_STATISTICS).
pub(crate) fn packet_drops(s: &PacketSocket) -> u32 {
    let mut st = [0u32; 2];
    let mut n = 8u32;
    let r = unsafe {
        libc::getsockopt(s.0, libc::SOL_PACKET, libc::PACKET_STATISTICS, st.as_mut_ptr() as *mut libc::c_void, &mut n)
    };
    if r == 0 { st[1] } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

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
