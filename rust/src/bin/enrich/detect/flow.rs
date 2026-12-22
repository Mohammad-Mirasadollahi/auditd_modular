//! EventIDs 158 and 159: the records of auditd-modular-flowwatch as fields of EVENT, so that a search reads numbers and not text.

use serde_json::{Map, Value};
use super::{record_field, Finding};
use auditd_modular::laurel_encode;

pub(crate) const FLOW_ID: i64 = 158;
pub(crate) const UPLOAD_ID: i64 = 159;

/// The detection and EVENT.Network of a record: of a connection to this host the peer is the source, and the port is the one here.
pub(super) fn flow(m: &str) -> Option<Finding> {
    let det = match m.split(' ').nth(1)? {
        "FLOW" => "DET-132",
        "LARGE_UPLOAD" => "DET-133",
        "NEW_SENDER" => "DET-134",
        _ => return None,
    };
    let inbound = record_field(m, "dir").as_deref() == Some("in");
    let mut o = Map::new();
    o.insert("Direction".into(), Value::from(if inbound { "inbound" } else { "outbound" }));
    let text = [("proto", "Protocol"), ("raddr", if inbound { "SourceIp" } else { "DestinationIp" }), ("net", "DestinationNetwork")];
    for (k, name) in text {
        if let Some(v) = record_field(m, k).filter(|v| v != "unknown") {
            o.insert(name.into(), Value::from(laurel_encode(v.as_bytes())));
        }
    }
    for (k, name) in [("rport", "DestinationPort"), ("lport", "DestinationPort"), ("sent", "BytesSent"), ("received", "BytesReceived"),
                      ("connections", "Connections"), ("seconds", "DurationSeconds")] {
        if let Some(n) = record_field(m, k).and_then(|v| v.parse::<u64>().ok()) {
            o.insert(name.into(), Value::from(n));
        }
    }
    Some(Finding::new(det).with("Network", o))
}

/// EVENT.Process from the record itself: a process that began before the enricher.
pub(super) fn process(m: &str) -> Option<Map<String, Value>> {
    let mut o = Map::new();
    o.insert("ProcessId".into(), Value::from(record_field(m, "pid")?.parse::<i64>().ok().filter(|p| *p > 0)?));
    for (k, name) in [("exe", "Image"), ("cmdline", "CommandLine")] {
        if let Some(v) = record_field(m, k).filter(|v| !v.is_empty()) {
            o.insert(name.into(), Value::from(laurel_encode(v.as_bytes())));
        }
    }
    Some(o)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn records() {
        let f = flow("auditd-modular-flowwatch FLOW dir=out proto=tcp raddr=192.0.2.7 rport=443 sent=12000 received=20 connections=2 seconds=4 pid=42 exe=\"/tmp/x\"").unwrap();
        assert_eq!((f.det, f.objects[0].0), ("DET-132", "Network"));
        assert_eq!(Value::Object(f.objects[0].1.clone()), json!({"Direction": "outbound", "Protocol": "tcp", "DestinationIp": "192.0.2.7", "DestinationPort": 443,
                                                                 "BytesSent": 12000, "BytesReceived": 20, "Connections": 2, "DurationSeconds": 4}));
        let f = flow("auditd-modular-flowwatch FLOW dir=in proto=tcp raddr=2001:db8::7 lport=22 sent=9 received=1 connections=1 seconds=0 pid=42").unwrap();
        assert_eq!((&f.objects[0].1["SourceIp"], &f.objects[0].1["DestinationPort"]), (&json!("2001:db8::7"), &json!(22)));
        let f = flow("auditd-modular-flowwatch NEW_SENDER net=vsock proto=vsock raddr=unknown rport=0 sent=5 program=file pid=42").unwrap();
        assert_eq!((f.det, f.objects[0].1.get("DestinationIp"), &f.objects[0].1["DestinationNetwork"]), ("DET-134", None, &json!("vsock")));
        assert!(flow("auditd-modular-flowwatch INFO stopping").is_none());
    }

    #[test]
    fn processes() {
        assert_eq!(Value::Object(process("x FLOW pid=42 comm=\"x\" exe=\"/tmp/x\" cmdline=2F746D702F78202D61").unwrap()),
                   json!({"ProcessId": 42, "Image": "/tmp/x", "CommandLine": "/tmp/x -a"}));
        assert!(process("x FLOW pid=-1 exe=\"\"").is_none());
    }
}
