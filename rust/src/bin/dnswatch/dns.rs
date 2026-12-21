//! UDP packets and DNS messages (RFC 1035, RFC 3596).

use crate::{ETH_P_IP, ETH_P_IPV6};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Flow {
    pub(crate) client: Vec<u8>,
    pub(crate) cport: u16,
    pub(crate) server: Vec<u8>,
    pub(crate) id: u16,
}

/// (source address, source port, destination address, destination port, UDP payload) of an IPv4 or IPv6 packet.
pub(crate) fn udp_of(proto: u16, p: &[u8]) -> Option<(Vec<u8>, u16, Vec<u8>, u16, &[u8])> {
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

/// The same for TCP (RFC 1035 section 4.2.2: each message is preceded by a two-byte length): the DNS message of the first
/// complete or cut message in the segment. Segments with no data (SYN, ACK, FIN) give None. A query whose length and
/// message come in separate segments is not seen (the segment with the message has no length prefix to tell it by).
pub(crate) fn tcp_of(proto: u16, p: &[u8]) -> Option<(Vec<u8>, u16, Vec<u8>, u16, &[u8])> {
    let (src, dst, off, end) = match proto {
        ETH_P_IP => {
            if p.len() < 20 || p[9] != 6 {
                return None;
            }
            let ihl = ((p[0] & 0xf) as usize) * 4;
            let tot = u16::from_be_bytes([p[2], p[3]]) as usize; // 0 with segmentation offload: the packet's length
            (p.get(12..16)?.to_vec(), p.get(16..20)?.to_vec(), ihl, if tot == 0 { p.len() } else { tot.min(p.len()) })
        }
        ETH_P_IPV6 => {
            if p.len() < 40 || p[6] != 6 {
                return None;
            }
            let pl = u16::from_be_bytes([p[4], p[5]]) as usize;
            (p[8..24].to_vec(), p[24..40].to_vec(), 40, if pl == 0 { p.len() } else { (40 + pl).min(p.len()) })
        }
        _ => return None,
    };
    let t = p.get(off..off + 20)?;
    let doff = ((t[12] >> 4) as usize) * 4;
    if doff < 20 {
        return None;
    }
    let data = p.get(off + doff..end)?;
    if data.len() < 2 + 12 {
        return None;
    }
    let l = u16::from_be_bytes([data[0], data[1]]) as usize;
    let (sport, dport) = (u16::from_be_bytes([t[0], t[1]]), u16::from_be_bytes([t[2], t[3]]));
    // a message shorter than a header, or a query that is not all here (the second part of one sent in two segments
    // starts with its ID, not a length): not read. An answer may be longer than the segment: its first part is read.
    if l < 12 || (sport != 53 && 2 + l > data.len()) {
        return None;
    }
    Some((src, sport, dst, dport, &data[2..(2 + l).min(data.len())]))
}

/// UDP or TCP: (source, source port, destination, destination port, DNS message, is TCP).
pub(crate) fn l4_of(proto: u16, p: &[u8]) -> Option<(Vec<u8>, u16, Vec<u8>, u16, &[u8], bool)> {
    let is_tcp = match proto {
        ETH_P_IP => p.get(9) == Some(&6),
        ETH_P_IPV6 => p.get(6) == Some(&6),
        _ => return None,
    };
    let r = if is_tcp { tcp_of(proto, p) } else { udp_of(proto, p) };
    r.map(|(a, b, c, d, e)| (a, b, c, d, e, is_tcp))
}

/// A name at `at` (RFC 1035 4.1.4: labels, or a pointer to an earlier name); (name, offset after it in place).
fn dns_name(m: &[u8], at: usize) -> Option<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    let mut i = at;
    let mut end = None;
    // each step reads a label (at least 2 bytes, the name stays at most 255) or follows a pointer that goes back: 512
    // steps cover the longest name (127 one-letter labels) with pointers; 64 refused names that RFC 1035 allows
    for _ in 0..512 {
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

pub(crate) fn type_name(t: u16) -> String {
    match t {
        1 => "A", 2 => "NS", 5 => "CNAME", 6 => "SOA", 10 => "NULL", 12 => "PTR", 15 => "MX", 16 => "TXT", 28 => "AAAA", 33 => "SRV",
        35 => "NAPTR", 64 => "SVCB", 65 => "HTTPS", 255 => "ANY",
        _ => return format!("TYPE{}", t),
    }.into()
}

pub(crate) fn rcode_name(r: u16) -> String {
    match r {
        0 => "NOERROR", 1 => "FORMERR", 2 => "SERVFAIL", 3 => "NXDOMAIN", 4 => "NOTIMP", 5 => "REFUSED",
        _ => return format!("RCODE{}", r),
    }.into()
}

pub(crate) struct Msg {
    /// the query could not be read (no question, a name outside RFC 1035); `name` then holds its first bytes
    pub(crate) malformed: bool,
    pub(crate) id: u16,
    pub(crate) response: bool,
    pub(crate) rcode: u16,
    pub(crate) name: Vec<u8>,
    pub(crate) qtype: u16,
    pub(crate) answers: usize,
    pub(crate) results: Vec<u8>,
}

/// A DNS message: header, the first question and, for an answer, the A, AAAA and CNAME records of its answer section
/// ("addr;addr;cname:name;").
pub(crate) fn parse_dns(m: &[u8]) -> Option<Msg> {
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
    // further questions (servers answer only the first): skipped; one that cannot be read ends the message here
    let mut whole = true;
    for _ in 1..qd {
        match dns_name(m, i) {
            Some((_, j)) => i = j + 4,
            None => {
                whole = false;
                break;
            }
        }
    }
    let mut results = Vec::new();
    let mut answers = 0;
    if flags & 0x8000 != 0 && whole {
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
    Some(Msg { malformed: false, id: u16at(0)?, response: flags & 0x8000 != 0, rcode: flags & 0xf, name, qtype, answers,
               results })
}

/// A query that parse_dns refuses (no question, a name outside RFC 1035, cut short): still a packet to port 53 that
/// carries data out, so it is recorded with its id and the first 64 bytes after the header as its name.
pub(crate) fn malformed_query(m: &[u8]) -> Option<Msg> {
    let id = u16::from_be_bytes([*m.first()?, *m.get(1)?]);
    let body = m.get(12.min(m.len())..).unwrap_or_default();
    Some(Msg { malformed: true, id, response: false, rcode: 0, name: body[..body.len().min(64)].to_vec(), qtype: 0,
               answers: 0, results: Vec::new() })
}

pub(crate) fn addr_text(a: &[u8]) -> String {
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
    fn tcp_segments() {
        // IPv4, TCP header of 20 bytes, then length + a 12-byte DNS header (id 0x1234, standard query, no question needed here)
        let seg = |sp: u16, dp: u16, data: &[u8]| {
            let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2];
            let tot = (40 + data.len()) as u16;
            p[2..4].copy_from_slice(&tot.to_be_bytes());
            p.extend_from_slice(&sp.to_be_bytes());
            p.extend_from_slice(&dp.to_be_bytes());
            p.extend_from_slice(&[0u8; 8]);
            p.extend_from_slice(&[0x50, 0x18, 0, 0, 0, 0, 0, 0]);
            p.extend_from_slice(data);
            p
        };
        let msg = |n: usize| { let mut v = (n as u16).to_be_bytes().to_vec(); v.extend(std::iter::repeat(7u8).take(n)); v };
        let q = seg(40000, 53, &msg(20));
        let (_, sp, _, dp, m, tcp) = l4_of(ETH_P_IP, &q).unwrap();
        assert_eq!((sp, dp, m.len(), tcp), (40000, 53, 20, true));
        // pure ACK / SYN: no data
        assert!(l4_of(ETH_P_IP, &seg(40000, 53, &[])).is_none());
        // length only (2 bytes), a query cut short, a length below a header
        assert!(l4_of(ETH_P_IP, &seg(40000, 53, &[0, 30])).is_none());
        assert!(l4_of(ETH_P_IP, &seg(40000, 53, &msg(30)[..20])).is_none());
        assert!(l4_of(ETH_P_IP, &seg(40000, 53, &msg(5))).is_none());
        // the second part of a split query: starts with the ID, which is no length
        assert!(l4_of(ETH_P_IP, &seg(40000, 53, &[0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 1, 2, 3])).is_none());
        // an answer longer than its segment: the first part is read
        let a = seg(53, 40000, &msg(300)[..100]);
        assert_eq!(l4_of(ETH_P_IP, &a).unwrap().4.len(), 98);
        // UDP still comes out of l4_of as UDP, and IPv6 TCP is read
        let mut u = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 0x9c, 0x40, 0, 53, 0, 20, 0, 0];
        u.extend_from_slice(&[0u8; 12]);
        assert!(!l4_of(ETH_P_IP, &u).unwrap().5);
        let mut p6 = vec![0x60, 0, 0, 0, 0, 0, 6, 64];
        p6.extend_from_slice(&[0u8; 32]);
        p6.extend_from_slice(&[0x9c, 0x40, 0, 53, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x18, 0, 0, 0, 0, 0, 0]);
        p6.extend_from_slice(&msg(20));
        p6[4..6].copy_from_slice(&((20 + 22) as u16).to_be_bytes());
        assert_eq!(l4_of(ETH_P_IPV6, &p6).unwrap().4.len(), 20);
        // a truncated packet never panics
        for i in 0..q.len() {
            let _ = l4_of(ETH_P_IP, &q[..i]);
        }
    }

    #[test]
    fn long_and_malformed_names() {
        // 100 one-letter labels: a valid name of 199 characters (64 steps refused it)
        let name = vec!["a"; 100].join(".");
        let m = parse_dns(&query(7, &name, 1, false, &[])).unwrap();
        assert_eq!(m.name, name.as_bytes());
        // no question, or a label longer than 63: not a DNS message, but a query to port 53 all the same
        let mut q = query(9, "x.example", 1, false, &[]);
        q[4] = 0;
        q[5] = 0;
        assert!(parse_dns(&q).is_none());
        let mq = malformed_query(&q).unwrap();
        assert!(mq.malformed && mq.id == 9 && !mq.response && !mq.name.is_empty());
        let mut bad = query(10, "x.example", 1, false, &[]);
        bad[12] = 64;
        assert!(parse_dns(&bad).is_none());
        assert!(malformed_query(&bad[..1]).is_none());
        // a second question that cannot be read: the first one still counts
        let mut two = query(11, "x.example", 1, false, &[]);
        two[5] = 2;
        two.extend_from_slice(&[0xff, 0xff]);
        assert_eq!(parse_dns(&two).unwrap().name, b"x.example");
    }
}
