//! Encrypted DNS (EventID 3): an outbound connection to port 853 (DNS over TLS, DET-092) or to port 443 of a well-known
//! public DNS resolver (DNS over HTTPS, DET-093). The content cannot be read: only the connection and its process.

use serde_json::{Map, Value};

pub(crate) const DOT_DET: &str = "DET-092";
pub(crate) const DOH_DET: &str = "DET-093";

/// RFC 7858 section 3.1: "a DNS server that supports DNS over TLS MUST listen for and accept TCP connections on port 853".
const DOT_PORT: u64 = 853;
/// RFC 8484 section 8.1: DoH uses "the HTTPS default port 443".
const HTTPS_PORT: u64 = 443;

/// Addresses of public resolvers that serve DNS over HTTPS, from their own documentation (2026-12-20):
/// Cloudflare https://developers.cloudflare.com/1.1.1.1/ip-addresses/ (standard, malware, malware and adult),
/// Google https://developers.google.com/speed/public-dns/docs/using, Quad9 https://docs.quad9.net/services/ (9.9.9.9).
/// A heuristic: a browser may use any other resolver, and these addresses also serve ordinary web pages (Cloudflare).
pub(crate) const DOH_RESOLVERS: &[&str] = &[
    "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",
    "2606:4700:4700::1111", "2606:4700:4700::1001", "2606:4700:4700::1112", "2606:4700:4700::1002",
    "2606:4700:4700::1113", "2606:4700:4700::1003",
    "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844",
    "9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9",
];

/// The DET of an outbound connection to `ip`:`port`, if it is encrypted DNS.
pub(crate) fn encrypted_dns_det(ip: &str, port: u64) -> Option<&'static str> {
    if port == DOT_PORT {
        return Some(DOT_DET);
    }
    // an IPv6 socket that connects to an IPv4 address writes it as ::ffff:a.b.c.d
    let ip = ip.to_ascii_lowercase();
    let ip = ip.strip_prefix("::ffff:").filter(|v| v.contains('.')).unwrap_or(&ip);
    if port == HTTPS_PORT && DOH_RESOLVERS.contains(&ip) {
        return Some(DOH_DET);
    }
    None
}

/// The DET for the EVENT.Network object of a connect event; None for other destinations.
pub(crate) fn network_det(n: &Map<String, Value>) -> Option<&'static str> {
    let port = match n.get("DestinationPort")? {
        Value::Number(x) => x.as_u64()?,
        Value::String(s) => s.parse().ok()?,
        _ => return None,
    };
    encrypted_dns_det(n.get("DestinationIp").and_then(|v| v.as_str()).unwrap_or(""), port)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn destinations() {
        assert_eq!(encrypted_dns_det("203.0.113.5", 853), Some(DOT_DET));
        assert_eq!(encrypted_dns_det("1.1.1.1", 443), Some(DOH_DET));
        assert_eq!(encrypted_dns_det("2606:4700:4700::1111", 443), Some(DOH_DET));
        assert_eq!(encrypted_dns_det("2001:4860:4860::8888", 443), Some(DOH_DET));
        assert_eq!(encrypted_dns_det("::ffff:1.1.1.1", 443), Some(DOH_DET));
        assert_eq!(encrypted_dns_det("::FFFF:8.8.8.8", 443), Some(DOH_DET));
        assert_eq!(encrypted_dns_det("::ffff:203.0.113.9", 443), None);
        assert_eq!(encrypted_dns_det("1.1.1.1", 80), None);
        assert_eq!(encrypted_dns_det("203.0.113.5", 443), None);
        assert_eq!(encrypted_dns_det("1.1.1.1", 53), None);
        let n = json!({"DestinationIp": "9.9.9.9", "DestinationPort": 443}).as_object().unwrap().clone();
        assert_eq!(network_det(&n), Some(DOH_DET));
        let n = json!({"DestinationIp": "10.0.0.1", "DestinationPort": "853"}).as_object().unwrap().clone();
        assert_eq!(network_det(&n), Some(DOT_DET));
        assert_eq!(network_det(&json!({"DestinationIp": "x"}).as_object().unwrap().clone()), None);
        assert_eq!(network_det(&json!({"DestinationPort": -1}).as_object().unwrap().clone()), None);
    }
}
