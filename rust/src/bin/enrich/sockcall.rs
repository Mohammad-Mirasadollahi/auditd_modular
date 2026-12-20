//! `socket` and `setsockopt` called through `socketcall(2)` by a 32-bit program (EventID 126 / 116 / 123).
//!
//! On i386 a program may reach every socket call through one system call, `socketcall(call, args)`, whose arguments are
//! in memory: audit cannot filter on them (man socketcall(2)). The kernel copies them into a SOCKETCALL record
//! (type 1304, kernel/auditsc.c `audit_socketcall`; Laurel writes it as `SOCKETCALL` {nargs, a0, a1, ...}). Two rules
//! (rules.d/50-network-c2.rules) record every 32-bit `socket` (call 1) and `setsockopt` (call 14) with the key
//! `auditd_modular_sockcall`; this module reads their arguments and either gives the event the EventID and DET of the
//! direct system call it stands for, or says it is noise (the enricher then drops the line).
//!
//! The value of a SOCKETCALL argument is hexadecimal text in the audit record, and Laurel (like auditd) decodes a value
//! that looks like hex-encoded bytes: `a0=26` (AF_ALG, 38) becomes "&", `a0=11` (AF_PACKET, 17) becomes "%11" (the byte
//! 0x11, written as an escape), `ff` becomes "%ff". A value of an odd number of hex digits is kept as it is ("3", "a",
//! "80003"). `sockcall_arg` undoes this. It cannot tell a decoded one-byte value from a plain digit: "2" is the number 2
//! or 0x32 (50), and "3" is 3 or 0x33. It reads such a digit as the number: so a family or type is right (no family above
//! 46 and no type above 5 exists), and SO_ATTACH_BPF (50, written "2") cannot be told from SO_REUSEADDR (2): only
//! SO_ATTACH_FILTER (26, "%1a") is found.

use serde_json::{Map, Value};
use crate::module_load::record;

pub(crate) const SOCKCALL_KEY: &str = "auditd_modular_sockcall";

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// The EventID and DET of the direct system call this stands for.
    Det(i64, &'static str),
    /// Not one of the cases: the line is dropped.
    Noise,
}

/// The number in a SOCKETCALL argument as Laurel writes it (see the module comment); None for anything else.
pub(crate) fn sockcall_arg(s: &str) -> Option<u64> {
    let hexd = |b: u8| b.is_ascii_hexdigit();
    if s.is_empty() || s.len() > 32 {
        return None;
    }
    // odd number of hex digits: auditd did not decode it
    if s.len() % 2 == 1 && s.bytes().all(hexd) {
        return u64::from_str_radix(s, 16).ok();
    }
    // decoded bytes: "%XX" is one byte, any other character its own bytes
    let b = s.as_bytes();
    let mut bytes: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && b.get(i + 1).map_or(false, |&x| hexd(x)) && b.get(i + 2).map_or(false, |&x| hexd(x)) {
            bytes.push(u8::from_str_radix(&s[i + 1..i + 3], 16).ok()?);
            i += 3;
        } else {
            let ch = s[i..].chars().next()?;
            let mut buf = [0u8; 4];
            bytes.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            i += ch.len_utf8();
        }
        if bytes.len() > 8 {
            return None;
        }
    }
    Some(bytes.iter().fold(0u64, |a, &x| (a << 8) | x as u64))
}

/// The classification of a 32-bit `socketcall` event of ours; None when the event is not one (another key or call).
pub(crate) fn sockcall_verdict(ev: &Map<String, Value>) -> Option<Verdict> {
    let sc = ev.get("SYSCALL")?.as_object()?;
    if sc.get("key")?.as_str()? != SOCKCALL_KEY || sc.get("SYSCALL")?.as_str()? != "socketcall" {
        return None;
    }
    let call = sc.get("ARGV")?.as_array()?.first()?.as_str()?.trim_start_matches("0x");
    let call = u64::from_str_radix(call, 16).ok()?;
    let rec = record(ev, "SOCKETCALL", "a0");
    let arg = |n: &str| rec.and_then(|r| r.get(n)).and_then(|v| v.as_str()).and_then(sockcall_arg);
    let uid = sc.get("uid").and_then(|v| v.as_u64());
    Some(match call {
        // socket(domain, type, protocol): the rules of module 50 and 34, by family
        1 => match (arg("a0"), arg("a1")) {
            // AF_INET 2, AF_PACKET 17, AF_INET6 10 with the SOCK_RAW bits (type & 3 == 3; flags such as SOCK_CLOEXEC are above)
            (Some(2 | 10 | 17), Some(t)) if t & 3 == 3 => Verdict::Det(126, "DET-031"),
            (Some(38), _) if uid.map_or(false, |u| u != 0) => Verdict::Det(116, "DET-071"),
            _ => Verdict::Noise,
        },
        // setsockopt(fd, level, optname, ...): SOL_SOCKET (1), SO_ATTACH_FILTER (26)
        14 => match (arg("a1"), arg("a2")) {
            (Some(1), Some(26)) => Verdict::Det(123, "DET-064"),
            _ => Verdict::Noise,
        },
        _ => Verdict::Noise,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn arguments_as_laurel_writes_them() {
        // values seen on the lab: 17 -> "%11", 38 -> "&", 10 (AF_INET6) -> "a", 16 -> "%10", 255 -> "%ff", 0x3e8 -> "3e8"
        for (s, v) in [("%11", 17), ("&", 38), ("a", 10), ("%10", 16), ("%ff", 255), ("3e8", 0x3e8), ("3", 3), ("0", 0),
                       ("80003", 0x80003), ("%1a", 26), ("%ff%ff%ff%ff", 0xffff_ffff), ("1", 1), ("2", 2)] {
            assert_eq!(sockcall_arg(s), Some(v), "{}", s);
        }
        // an even number of hex digits was decoded: "33" is the bytes "33" of the number 0x3333
        assert_eq!(sockcall_arg("33"), Some(0x3333));
        // not a value: empty, too long, text that is no number
        for s in ["", &"f".repeat(40), "%", "%1", "%zz"] {
            let _ = sockcall_arg(s); // never a panic
        }
        assert_eq!(sockcall_arg(""), None);
        assert_eq!(sockcall_arg(&"%ff".repeat(9)), None);
    }

    fn ev(call: &str, key: &str, uid: u64, a: Value) -> Map<String, Value> {
        json!({"SYSCALL": {"SYSCALL": "socketcall", "key": key, "ARGV": [call, "0x804b020", "0x0", "0x0"], "uid": uid},
               "SOCKETCALL": [a]}).as_object().unwrap().clone()
    }

    #[test]
    fn verdicts() {
        let k = SOCKCALL_KEY;
        // socket
        assert_eq!(sockcall_verdict(&ev("0x1", k, 1000, json!({"nargs": 3, "a0": "%11", "a1": "3", "a2": "0"}))), Some(Verdict::Det(126, "DET-031")));
        assert_eq!(sockcall_verdict(&ev("0x1", k, 1000, json!({"a0": "2", "a1": "80003", "a2": "0"}))), Some(Verdict::Det(126, "DET-031")));
        assert_eq!(sockcall_verdict(&ev("0x1", k, 1000, json!({"a0": "a", "a1": "3", "a2": "3a"}))), Some(Verdict::Det(126, "DET-031")));
        assert_eq!(sockcall_verdict(&ev("0x1", k, 1000, json!({"a0": "2", "a1": "1", "a2": "0"}))), Some(Verdict::Noise)); // TCP
        assert_eq!(sockcall_verdict(&ev("0x1", k, 1000, json!({"a0": "2", "a1": "2", "a2": "0"}))), Some(Verdict::Noise)); // UDP
        assert_eq!(sockcall_verdict(&ev("0x1", k, 1000, json!({"a0": "&", "a1": "5", "a2": "0"}))), Some(Verdict::Det(116, "DET-071")));
        assert_eq!(sockcall_verdict(&ev("0x1", k, 0, json!({"a0": "&", "a1": "5", "a2": "0"}))), Some(Verdict::Noise)); // root
        assert_eq!(sockcall_verdict(&ev("0x1", k, 1000, json!({"a0": "%10", "a1": "3", "a2": "0"}))), Some(Verdict::Noise)); // netlink raw
        // setsockopt
        assert_eq!(sockcall_verdict(&ev("0xe", k, 1000, json!({"a0": "3", "a1": "1", "a2": "%1a"}))), Some(Verdict::Det(123, "DET-064")));
        assert_eq!(sockcall_verdict(&ev("0xe", k, 1000, json!({"a0": "3", "a1": "1", "a2": "2"}))), Some(Verdict::Noise)); // SO_REUSEADDR
        assert_eq!(sockcall_verdict(&ev("0xe", k, 1000, json!({"a0": "3", "a1": "6", "a2": "%1a"}))), Some(Verdict::Noise)); // another level
        // no SOCKETCALL record, another call, another key, another system call
        let mut e = ev("0x1", k, 1000, json!({}));
        e.remove("SOCKETCALL");
        assert_eq!(sockcall_verdict(&e), Some(Verdict::Noise));
        assert_eq!(sockcall_verdict(&ev("0x3", k, 1000, json!({"a0": "%11"}))), Some(Verdict::Noise));
        assert_eq!(sockcall_verdict(&ev("0x1", "tactic_c2_network_out", 1000, json!({"a0": "%11", "a1": "3"}))), None);
        let mut o = ev("0x1", k, 1000, json!({}));
        o.get_mut("SYSCALL").unwrap()["SYSCALL"] = json!("socket");
        assert_eq!(sockcall_verdict(&o), None);
    }
}
