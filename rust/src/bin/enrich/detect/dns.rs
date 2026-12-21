//! DNS queries (EventID 22, the DNS watcher's records): names of mining pools (DET-098), and tunnels and generated
//! domains (DET-104), counted per domain and per process.
//!
//! Sources: T1071.004 https://attack.mitre.org/techniques/T1071/004/, T1568.002
//! https://attack.mitre.org/techniques/T1568/002/, T1496.001 https://attack.mitre.org/techniques/T1496/001/; pool names:
//! Sigma https://github.com/SigmaHQ/sigma/blob/master/rules/linux/network_connection/net_connection_lnx_crypto_mining_indicators.yml.
//! RFC 1035 https://www.rfc-editor.org/rfc/rfc1035 (a label is at most 63 bytes, a name 255). The limits are this
//! project's choice.

use serde_json::{Map, Value};
use crate::tty::user_fields;
use super::window::{item, Window};
use super::{burst, Finding, MINING_DET};

pub(crate) const DET: &str = "DET-104";
const WINDOW: f64 = 60.0;
/// Different long, random-looking names under one domain
const TUNNEL_NAMES: usize = 15;
const LONG_NAME: usize = 30;
const MIN_ENTROPY: f64 = 3.2;
/// TXT and NULL queries for one domain
const TXT_QUERIES: usize = 30;
/// Different domains that do not exist, asked by one process
const NX_DOMAINS: usize = 20;

/// Domains of mining pools: the name itself and every name under it.
const POOLS: &[&str] = &[
    "minexmr.com", "supportxmr.com", "c3pool.com", "nanopool.org", "2miners.com", "hashcity.org", "f2pool.com",
    "xmrpool.eu", "hashvault.pro", "moneroocean.stream", "monerocean.stream",
];

pub(crate) fn pool(name: &str) -> bool {
    POOLS.iter().any(|p| name.strip_suffix(p).map_or(false, |r| r.is_empty() || r.ends_with('.')))
}

/// The part of a name that one owner registers: the last two labels, three under "co.uk" and similar (a heuristic,
/// not the public suffix list).
pub(crate) fn domain(name: &str) -> &str {
    let mut dots = name.rmatch_indices('.').map(|x| x.0);
    let (a, b, c) = (dots.next(), dots.next(), dots.next());
    let (Some(a), Some(b)) = (a, b) else { return name };
    let (tld, second) = (&name[a + 1..], &name[b + 1..a]);
    if tld.len() == 2 && ["co", "com", "org", "net", "gov", "ac", "edu", "or", "ne", "go"].contains(&second) {
        return c.map_or(name, |c| &name[c + 1..]);
    }
    &name[b + 1..]
}

/// Shannon entropy, bits a character.
pub(crate) fn entropy(s: &str) -> f64 {
    let mut n = [0usize; 256];
    s.bytes().for_each(|b| n[b as usize] += 1);
    let len = s.len().max(1) as f64;
    n.iter().filter(|&&c| c > 0).map(|&c| c as f64 / len).map(|p| -p * p.log2()).sum()
}

pub(crate) struct Dns {
    long: Window,
    txt: Window,
    nx: Window,
}

impl Dns {
    pub(crate) fn new() -> Dns {
        Dns { long: Window::new(WINDOW, 4096, 64), txt: Window::new(WINDOW, 4096, 64), nx: Window::new(WINDOW, 4096, 64) }
    }

    pub(crate) fn event(&mut self, ev: &Map<String, Value>, t: f64) -> Vec<Finding> {
        let Some(msg) = ev.get("USER").and_then(|u| u.get("msg")).and_then(|m| m.as_str()) else { return vec![] };
        let f = user_fields(msg);
        let get = |k: &str| f.iter().find(|x| x.0 == k).map(|x| String::from_utf8_lossy(&x.1).into_owned()).unwrap_or_default();
        let name = get("name").trim_end_matches('.').to_ascii_lowercase();
        let mut out = Vec::new();
        if name.is_empty() || !name.contains('.') {
            return out;
        }
        if pool(&name) {
            let mut m = Map::new();
            m.insert("Indicator".into(), Value::from("PoolDomain"));
            m.insert("Value".into(), Value::from(name.clone()));
            out.push(Finding::new(MINING_DET).with("Mining", m));
        }
        if name.ends_with(".arpa") {
            return out;
        }
        let dom = domain(&name).to_string();
        let show = |kind: &str, n: usize, k: &str, v: Value| {
            let mut b = burst(kind, n, WINDOW);
            b.insert(k.into(), v);
            Finding::new(DET).with("Burst", b)
        };
        let sub: String = name[..name.len() - dom.len()].chars().filter(|c| *c != '.').collect();
        if sub.len() >= LONG_NAME && entropy(&sub) >= MIN_ENTROPY {
            self.long.hit(&dom, t, item(name.as_bytes()));
            let n = self.long.count(&dom, t).distinct;
            if n >= TUNNEL_NAMES && self.long.fire(&dom, t) {
                out.push(show("DnsLongNames", n, "Domain", Value::from(dom.clone())));
                return out;
            }
        }
        if matches!(get("type").as_str(), "TXT" | "NULL") {
            let n = self.txt.hit(&dom, t, 0);
            if n >= TXT_QUERIES && self.txt.fire(&dom, t) {
                out.push(show("DnsTxtQueries", n, "Domain", Value::from(dom.clone())));
                return out;
            }
        }
        let pid = get("pid");
        if get("status") == "NXDOMAIN" && pid.parse::<i64>().is_ok() {
            self.nx.hit(&pid, t, item(dom.as_bytes()));
            let n = self.nx.count(&pid, t).distinct;
            if n >= NX_DOMAINS && self.nx.fire(&pid, t) {
                out.push(show("DnsNxDomains", n, "ProcessId", Value::from(pid.parse::<i64>().unwrap_or(0))));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn q(name: &str, ty: &str, status: &str) -> Map<String, Value> {
        json!({"USER": {"msg": format!("auditd-modular-dnswatch QUERY pid=77 ppid=1 uid=0 type={} status={} name=\"{}\"", ty, status, name)}})
            .as_object().unwrap().clone()
    }

    #[test]
    fn names() {
        assert!(pool("xmr-eu1.nanopool.org") && pool("minexmr.com") && !pool("notminexmr.com") && !pool("minexmr.com.example.org"));
        assert_eq!(domain("a.b.example.com"), "example.com");
        assert_eq!(domain("a.b.example.co.uk"), "example.co.uk");
        assert_eq!(domain("example.co.uk"), "example.co.uk");
        assert_eq!(domain("co.uk"), "co.uk");
        assert_eq!(domain("localhost"), "localhost");
        assert!(entropy("aaaa") < 0.1 && entropy("0123456789abcdef") > 3.9 && entropy("") == 0.0);
    }

    #[test]
    fn tunnel_txt_and_generated_domains() {
        let mut d = Dns::new();
        let hex = |i: u64| format!("{:016x}{:016x}{:08x}", i.wrapping_mul(0x9e37_79b9_7f4a_7c15), (i + 7).wrapping_mul(0xc2b2_ae3d_27d4_eb4f), i);
        let kinds = |v: Vec<Finding>| v.iter().filter(|f| f.det == DET).map(|f| f.objects[0].1["Type"].as_str().unwrap().to_string()).collect::<Vec<_>>();
        let got: Vec<_> = (1..=20).flat_map(|i| kinds(d.event(&q(&format!("{}.t.example.com", hex(i)), "A", "NOERROR"), i as f64))).collect();
        assert_eq!(got, ["DnsLongNames"]);
        // the same long name again and again is one name
        let got: Vec<_> = (1..=50).flat_map(|_| kinds(d.event(&q(&format!("{}.cdn.example.net", hex(3)), "A", "NOERROR"), 5.0))).collect();
        assert!(got.is_empty());
        let got: Vec<_> = (0..40).flat_map(|i| kinds(d.event(&q("x.example.org", "TXT", "NOERROR"), 5.0 + i as f64 / 10.0))).collect();
        assert_eq!(got, ["DnsTxtQueries"]);
        let got: Vec<_> = (0..25).flat_map(|i| kinds(d.event(&q(&format!("dga{}.com", i), "A", "NXDOMAIN"), 9.0))).collect();
        assert_eq!(got, ["DnsNxDomains"]);
        // one missing domain asked often, and reverse lookups, are not generated domains
        let mut d = Dns::new();
        for i in 0..100 {
            assert!(d.event(&q("gone.example.com", "A", "NXDOMAIN"), 9.0).is_empty());
            assert!(d.event(&q(&format!("{}.2.0.192.in-addr.arpa", i), "PTR", "NXDOMAIN"), 9.0).is_empty());
        }
        assert_eq!(d.event(&q("pool.supportxmr.com", "A", "NOERROR"), 9.0)[0].det, MINING_DET);
    }
}
