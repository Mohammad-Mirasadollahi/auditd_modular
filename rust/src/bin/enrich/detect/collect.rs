//! EventIDs 160 to 165: the records of auditd-modular-collectwatch as fields of EVENT, with the detection and the techniques of each act.

use serde_json::{Map, Value};
use super::{record_field, Finding};
use auditd_modular::{laurel_decode, laurel_encode};

pub(crate) const FIRST_ID: i64 = 160;
pub(crate) const LAST_ID: i64 = 165;

/// The detection of a record, and its techniques where one detection has several to choose from.
fn detection(m: &str) -> Option<(&'static str, Option<Vec<&'static str>>)> {
    let f = |k: &str| record_field(m, k).unwrap_or_default();
    let what = f("what");
    // where the data was put: on this host, or on another
    let staged = if f("on") == "network" { "T1074.002" } else { "T1074.001" };
    Some(match m.split(' ').nth(1)? {
        "DEVICE_OPEN" => (match what.as_str() {
            "keyboard" => "DET-135",
            "terminal" => "DET-136",
            "screen" => "DET-137",
            "microphone" => "DET-138",
            "camera" => "DET-139",
            _ => return None,
        }, None),
        "SERVER_CONNECT" => ("DET-140", Some(if what == "sound" { vec!["T1123"] } else { vec!["T1056.001", "T1056.002", "T1113", "T1115"] })),
        "PASSWORD_PROMPT" => ("DET-141", None),
        "LIBRARY_HOOK" => ("DET-142", None),
        "BULK_READ" => ("DET-143", None),
        "MOUNT_READ" => (if f("kind") == "removable" { "DET-145" } else { "DET-144" }, None),
        "ARCHIVE_WRITTEN" => ("DET-146", Some(match (f("format").as_str(), f("program").as_str()) {
            ("joined", _) => vec![staged],
            ("random", _) => vec!["T1560.003", staged],
            (_, "foreign") => vec!["T1560.002", staged],
            _ => vec!["T1560.001", staged],
        })),
        "FILES_COPIED" => ("DET-147", Some(vec![staged])),
        "ARP_CLAIM" => ("DET-148", None),
        "DHCP_SERVER" => ("DET-149", None),
        "DATABASE_CONNECT" => ("DET-150", None),
        _ => return None,
    })
}

/// The detection and EVENT.Collection of a record.
pub(super) fn collect(m: &str) -> Option<Finding> {
    let (det, techniques) = detection(m)?;
    let mut o = Map::new();
    for (k, name) in [("what", "What"), ("kind", "What"), ("format", "Format"), ("by", "By"), ("on", "On"), ("fs", "FileSystem"),
                      ("device", "Object"), ("socket", "Object"), ("file", "Object"), ("mount", "Object"), ("to", "Object"), ("example", "Object"), ("addr", "Object"),
                      ("raddr", "Object")] {
        if let Some(v) = record_field(m, k).filter(|v| !v.is_empty() && v != "unknown") {
            // a path with a space or an odd character is written as hexadecimal; every other one begins with "/" or "@"
            let hex = name == "Object" && v.len() % 2 == 0 && v.bytes().all(|b| b.is_ascii_hexdigit());
            let raw = if hex { (0..v.len()).step_by(2).filter_map(|i| u8::from_str_radix(&v[i..i + 2], 16).ok()).collect() } else { laurel_decode(&v) };
            o.insert(name.into(), Value::from(laurel_encode(&raw)));
        }
    }
    for (k, name) in [("files", "Files"), ("written", "FilesWritten"), ("bytes", "Bytes"), ("size", "Size"), ("rport", "Port")] {
        if let Some(n) = record_field(m, k).and_then(|v| v.parse::<u64>().ok()) {
            o.insert(name.into(), Value::from(n));
        }
    }
    let mut f = Finding::new(det).with("Collection", o);
    f.techniques = techniques;
    Some(f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn records() {
        let c = |s: &str| collect(&format!("auditd-modular-collectwatch {} program=foreign pid=42 ppid=1 uid=0", s)).unwrap();
        let f = c("DEVICE_OPEN what=keyboard device=\"/dev/input/event1\"");
        assert_eq!((f.det, Value::Object(f.objects[0].1.clone())), ("DET-135", json!({"What": "keyboard", "Object": "/dev/input/event1"})));
        assert_eq!(c("DEVICE_OPEN what=terminal device=\"/dev/pts/3\" user_pid=7").det, "DET-136");
        let f = c("ARCHIVE_WRITTEN format=gzip file=2F746D702F612062 size=213354 files=320 bytes=1920000 on=network");
        assert_eq!((f.det, f.techniques), ("DET-146", Some(vec!["T1560.002", "T1074.002"])));
        assert_eq!(Value::Object(f.objects[0].1.clone()), json!({"Format": "gzip", "On": "network", "Object": "/tmp/a b", "Size": 213354, "Files": 320, "Bytes": 1920000}));
        assert_eq!(c("ARCHIVE_WRITTEN format=random file=\"/x\" on=local").techniques, Some(vec!["T1560.003", "T1074.001"]));
        assert_eq!((c("MOUNT_READ kind=removable by=process files=1").det, c("MOUNT_READ kind=network by=process files=100").det), ("DET-145", "DET-144"));
        assert_eq!(c("SERVER_CONNECT what=sound socket=\"/run/user/1/pulse/native\"").techniques, Some(vec!["T1123"]));
        assert_eq!(c("DATABASE_CONNECT kind=postgresql raddr=192.0.2.7 rport=5432").objects[0].1["Port"], json!(5432));
        // "+" and "%" as Laurel has written them, once and not twice
        assert_eq!(c("ARCHIVE_WRITTEN format=gzip file=\"/x/a%2bb%25\" on=local").objects[0].1["Object"], "/x/a%2bb%25");
        assert!(collect("auditd-modular-collectwatch INFO stopping").is_none());
    }
}
