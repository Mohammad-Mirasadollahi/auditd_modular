//! Connections of this host to itself that a rule of the config file drops: decided on the few fields that this takes, so that
//! no finished event is made for nothing. The shipped rules drop hardly any other connection (lab: 2 of 931).

use auditd_modular::config::Config;
use auditd_modular::pick::{pick, Pick};
use memchr::memmem::find_iter;
use serde_json::{Map, Value};
use crate::detect::CONNECT_FIELDS;
use crate::json::clearly_valid_json;
use super::reference::network_fields;
use super::Enricher;

/// What gives the EventID, the command lines and EVENT.Network, and what the shipped rules for connections read.
const FIELDS: &[&str] = &["ID", "SYSCALL.key", "SYSCALL.SYSCALL", "SYSCALL.pid", "SYSCALL.ppid", "SYSCALL.comm", "SYSCALL.PID", "SYSCALL.PPID", "SYSCALL.SPAWNED_BY",
                          "SYSCALL.exe", "SYSCALL.UID", "SYSCALL.AUID", "SOCKADDR"];

pub(super) fn wanted() -> Pick {
    Pick::new(&[FIELDS, CONNECT_FIELDS].concat())
}

/// Has the line 127.0.0.1 or ::1, the addresses that the shipped rules drop? Any other connection is written more often than
/// not, and would be decoded twice.
fn own_host(ln: &[u8]) -> bool {
    const ADDR: &[u8] = b"\"addr\":\"";
    find_iter(ln, ADDR).any(|i| {
        let a = &ln[i + ADDR.len()..];
        let a = a.strip_prefix(b"::ffff:").unwrap_or(a);
        a.starts_with(b"127.0.0.1\"") || a.starts_with(b"::1\"")
    })
}

impl Enricher {
    /// The rule that drops the connection `ln`. None: the reference path decides, and nothing has changed. A dropped event
    /// leaves behind what it always did: the order of the command lines, the statistics, and what the detections remember
    /// of the process (a program with a connection that writes a file, DET-107).
    pub(super) fn dropped_connection(&mut self, ln: &[u8], t: &Config) -> Option<usize> {
        if !own_host(ln) || !clearly_valid_json(ln) {
            return None;
        }
        let mut ev = pick(ln, &self.connection, |record| record == b"PROCTITLE").filter(|ev| !ev.contains_key("EVENT"))?;
        let id = ev.get("ID")?.as_str()?.to_string();
        let sc = ev.get("SYSCALL")?.as_object()?;
        // every other key, and socketcall(2), may be more than a connection (reference.rs)
        if !matches!(sc.get("key")?.as_str()?, "tactic_c2_network_out" | "tactic_c2_network_bind") || sc.get("SYSCALL")?.as_str()? == "socketcall" {
            return None;
        }
        let eid = self.t.classify_event(&ev).0;
        if !matches!(eid, 3 | 125) {
            return None;
        }
        let event = Map::from_iter([("EventID".to_string(), Value::from(eid)), ("Network".to_string(), Value::Object(network_fields(&ev, sc, eid)))]);
        ev.insert("EVENT".into(), Value::Object(event));
        // what was decoded, but not the command lines that an event that is written gets (SYSCALL.PID.ARGV and others)
        let known = |path: &[String]| self.connection.has(path) && !path.get(2).map_or(false, |f| f.starts_with("ARGV"));
        let rule = t.drops(eid, &ev, known)?;
        self.command_lines(&id, ev["SYSCALL"].as_object()?, false, false);
        self.det.event(eid, &ev, &id);
        Some(rule)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_addresses_of_this_host() {
        let own = |a: &&str| super::own_host(format!(r#"{{"SOCKADDR":[{{"SADDR":{{"addr":"192.0.2.1"}}}},{{"SADDR":{{"addr":"{}"}}}}]}}"#, a).as_bytes());
        assert!(["127.0.0.1", "::1", "::ffff:127.0.0.1"].iter().all(own));
        assert!(!["127.0.0.53", "127.0.0.10", "::", "::11", "2001:db8::1", "/run/127.0.0.1"].iter().any(own));
    }
}
