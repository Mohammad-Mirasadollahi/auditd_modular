//! The host itself changed: a program the kernel runs as root on the host replaced (EventID 152, DET-101), and the system
//! clock set (EventID 129, DET-116).
//!
//! Sources: core(5) https://man7.org/linux/man-pages/man5/core.5.html ("Piping core dumps to a program": it runs as root
//! in the initial namespaces), proc_sys_kernel(5) https://man7.org/linux/man-pages/man5/proc_sys_kernel.5.html
//! (core_pattern, modprobe, hotplug), T1611 https://attack.mitre.org/techniques/T1611/;
//! clock_settime(2), settimeofday(2), adjtimex(2) https://man7.org/linux/man-pages/man2/adjtimex.2.html, linux/audit.h
//! (AUDIT_TIME_INJOFFSET 1332, AUDIT_TIME_ADJNTPVAL 1333).

use auditd_modular::laurel_decode;
use serde_json::{Map, Value};
use crate::tamper::{target_path, PROC_MEM_KEY};

pub(crate) const HELPER_DET: &str = "DET-101";

/// The files under /proc whose value names a program that the kernel starts as root on the host.
const HELPERS: &[&str] = &["core_pattern", "modprobe", "hotplug", "poweroff_cmd"];

/// EVENT.KernelHelper of an open for writing (module 27, /proc) of one of those files; None for any other event.
pub(crate) fn helper_event(ev: &Map<String, Value>) -> Option<Map<String, Value>> {
    if ev.get("SYSCALL")?.get("key")?.as_str()? != PROC_MEM_KEY {
        return None;
    }
    let p = target_path(ev)?;
    // /proc/X/root/proc/sys/... names the same file
    let at = p.windows(17).rposition(|w| w == b"/proc/sys/kernel/")?;
    let name = std::str::from_utf8(&p[at + 17..]).ok()?;
    if !HELPERS.contains(&name) {
        return None;
    }
    let mut o = Map::new();
    o.insert("Name".into(), Value::from(name));
    o.insert("Source".into(), Value::from("audit"));
    Some(o)
}

/// A number of an audit record: auditd takes an even number of hex digits for encoded text and Laurel decodes it
/// ("989954" arrives as "%98%99T", lab): this gives the digits back. A value whose decoded bytes are all digits cannot
/// be told from a plain number.
fn number(v: &Value) -> Option<i64> {
    let s = match v {
        Value::Number(n) => return n.as_i64(),
        Value::String(s) => s,
        _ => return None,
    };
    s.parse().ok().or_else(|| laurel_decode(s).iter().map(|b| format!("{:02x}", b)).collect::<String>().parse().ok())
}

/// EVENT.Clock of a call that set the clock; None for an adjtimex or clock_adjtime that only read its state (the kernel
/// writes a TIME_ record when the call changed something).
pub(crate) fn clock_event(ev: &Map<String, Value>) -> Option<Map<String, Value>> {
    let sc = ev.get("SYSCALL")?.as_object()?;
    let name = sc.get("SYSCALL")?.as_str()?;
    let first = |k: &str| ev.get(k).and_then(|r| r.as_array().map_or(Some(r), |a| a.first())).and_then(|r| r.as_object());
    let (inj, ntp) = (first("TIME_INJOFFSET"), first("TIME_ADJNTPVAL"));
    let failed = sc.get("success").and_then(|s| s.as_str()) == Some("no");
    if name.contains("adjtime") && inj.is_none() && ntp.is_none() && !failed {
        return None;
    }
    let mut o = Map::new();
    o.insert("Action".into(), Value::from(if name.contains("adjtime") && inj.is_none() { "adjust" } else { "set" }));
    if let Some(s) = inj.and_then(|r| r.get("sec")).and_then(number) {
        o.insert("OffsetSeconds".into(), Value::from(s));
    }
    Some(o)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn helpers() {
        let e = |key: &str, p: &str| json!({"SYSCALL": {"key": key}, "CWD": {"cwd": "/proc/sys/kernel"}, "PATH": [{"name": p, "nametype": "NORMAL"}]});
        let h = |v: Value| helper_event(v.as_object().unwrap()).map(|o| o["Name"].as_str().unwrap().to_string());
        assert_eq!(h(e(PROC_MEM_KEY, "/proc/sys/kernel/core_pattern")).as_deref(), Some("core_pattern"));
        assert_eq!(h(e(PROC_MEM_KEY, "modprobe")).as_deref(), Some("modprobe"));
        assert_eq!(h(e(PROC_MEM_KEY, "/proc/1/root/proc/sys/kernel/modprobe")).as_deref(), Some("modprobe"));
        assert!(h(e(PROC_MEM_KEY, "/proc/sys/kernel/panic")).is_none() && h(e("x", "/proc/sys/kernel/modprobe")).is_none());
        assert!(h(json!({})).is_none());
    }

    #[test]
    fn clock() {
        let c = |v: Value| clock_event(v.as_object().unwrap());
        let o = c(json!({"SYSCALL": {"SYSCALL": "clock_settime", "success": "yes"}, "TIME_INJOFFSET": [{"sec": "6%00", "nsec": "%98%99T"}]})).unwrap();
        assert_eq!(json!(o), json!({"Action": "set", "OffsetSeconds": 3600}));
        assert!(c(json!({"SYSCALL": {"SYSCALL": "adjtimex", "success": "yes"}})).is_none());
        assert_eq!(c(json!({"SYSCALL": {"SYSCALL": "adjtimex", "success": "yes"}, "TIME_ADJNTPVAL": [{"op": "freq"}]})).unwrap()["Action"], "adjust");
        assert!(c(json!({"SYSCALL": {"SYSCALL": "clock_adjtime", "success": "no"}})).is_some());
        assert_eq!(number(&json!("-5")), Some(-5));
    }
}
