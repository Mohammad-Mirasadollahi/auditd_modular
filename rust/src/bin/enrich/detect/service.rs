//! A security or logging service that stopped (DET-109), from systemd's own record (SERVICE_STOP, EventIDs 4 and 135): the
//! same record whether `systemctl`, a D-Bus call of another program, a signal or a crash ended it.
//!
//! systemd writes the record for each unit that leaves the active state
//! https://github.com/systemd/systemd/blob/main/src/core/manager.c (manager_send_unit_audit). A restart is a stop and a start; at
//! shutdown everything stops. A oneshot unit (a timer's job) stops when its work is done and is left out: Type= of the unit
//! file, systemd.service(5) https://man7.org/linux/man-pages/man5/systemd.service.5.html.

use serde_json::{Map, Value};
use super::exec::{security_unit, SERVICE_DET};
use super::Finding;

const UNIT_DIRS: &[&str] = &["/etc/systemd/system", "/run/systemd/system", "/run/systemd/transient", "/usr/local/lib/systemd/system",
                             "/usr/lib/systemd/system", "/lib/systemd/system"];

fn oneshot(text: &str) -> bool {
    text.lines().filter_map(|l| l.trim().strip_prefix("Type")).filter_map(|r| r.trim_start().strip_prefix('=')).last()
        .map_or(false, |v| v.trim() == "oneshot")
}

/// Whether the first unit file found for a service is a oneshot; "splunk@a" has the file "splunk@.service".
fn runs_once(unit: &str) -> bool {
    let file = unit.split_once('@').map_or_else(|| unit.to_string(), |(t, _)| format!("{}@", t));
    [unit.to_string(), file].iter().any(|u| {
        UNIT_DIRS.iter().find_map(|d| auditd_modular::process::read_text(format!("{}/{}.service", d, u)).ok()).map_or(false, |t| oneshot(&t))
    })
}

pub(crate) fn stopped(ev: &Map<String, Value>) -> Option<Finding> {
    let m = ev.get("SERVICE_STOP")?.get("msg")?;
    let unit = m.get("unit")?.as_str()?;
    if !security_unit(unit) || unit.contains('/') || runs_once(unit) {
        return None;
    }
    let mut o = Map::new();
    o.insert("Action".into(), Value::from(if m.get("res").and_then(|r| r.as_str()) == Some("failed") { "Failed" } else { "Stopped" }));
    o.insert("Units".into(), Value::from(vec![unit]));
    Some(Finding::new(SERVICE_DET).with("Service", o))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn stops() {
        let s = |unit: &str, res: &str| stopped(json!({"SERVICE_STOP": {"pid": 1, "msg": {"unit": unit, "res": res}}}).as_object().unwrap())
            .map(|f| f.objects[0].1["Action"].as_str().unwrap().to_string());
        assert_eq!((s("falco-none", "success").as_deref(), s("falco-none", "failed").as_deref()), (Some("Stopped"), Some("Failed")));
        assert!(s("cups", "success").is_none() && s("falco/../x", "success").is_none());
        assert!(stopped(json!({"SERVICE_START": {"msg": {"unit": "rsyslog"}}}).as_object().unwrap()).is_none());
        assert!(oneshot("[Service]\nType=simple\n Type = oneshot \n") && !oneshot("[Service]\nType=oneshot\nType=simple\n") && !oneshot("ExecStart=x"));
    }
}
