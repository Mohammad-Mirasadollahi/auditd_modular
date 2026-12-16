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

pub(crate) fn type_name(t: u16) -> String {
    match t {
        1 => "A", 2 => "NS", 5 => "CNAME", 6 => "SOA", 12 => "PTR", 15 => "MX", 16 => "TXT", 28 => "AAAA", 33 => "SRV",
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
}
