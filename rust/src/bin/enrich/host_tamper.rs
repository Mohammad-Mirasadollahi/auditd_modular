//! The host itself changed: a program the kernel runs as root on the host replaced (EventID 152, DET-101), and the system
//! clock set (EventID 129, DET-116).
//!
//! Sources: core(5) https://man7.org/linux/man-pages/man5/core.5.html ("Piping core dumps to a program": it runs as root
//! in the initial namespaces), proc_sys_kernel(5) https://man7.org/linux/man-pages/man5/proc_sys_kernel.5.html
//! (core_pattern, modprobe, hotplug), T1611 https://attack.mitre.org/techniques/T1611/;
//! clock_settime(2), settimeofday(2), adjtimex(2) https://man7.org/linux/man-pages/man2/adjtimex.2.html, linux/audit.h
//! (AUDIT_TIME_INJOFFSET 1332, AUDIT_TIME_ADJNTPVAL 1333).

use auditd_modular::{laurel_decode, laurel_encode};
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

/// Two more things that the write rules of module 27 (/proc) record, told by the path of the file that was opened: a kernel
/// parameter written at run time (DET-058, EVENT.Sysctl), whatever program did it, and a process name written to
/// /proc/PID/comm (DET-066, EventID 113; login sessions, as the prctl rule). (EventID if another, DET, object name, object)
/// Sources: proc_sys(5) https://man7.org/linux/man-pages/man5/proc_sys.5.html, proc_pid_comm(5)
/// https://man7.org/linux/man-pages/man5/proc_pid_comm.5.html.
pub(crate) fn proc_write(ev: &Map<String, Value>) -> Option<(Option<i64>, &'static str, &'static str, Map<String, Value>)> {
    let sc = ev.get("SYSCALL")?;
    if sc.get("key")?.as_str()? != PROC_MEM_KEY || sc.get("success")?.as_str()? != "yes" {
        return None;
    }
    let p = target_path(ev)?;
    let mut o = Map::new();
    if let Some(at) = p.windows(10).rposition(|w| w == b"/proc/sys/") {
        o.insert("Name".into(), Value::from(laurel_encode(&p[at + 10..]).replace('/', ".")));
        return Some((None, "DET-058", "Sysctl", o));
    }
    if !p.windows(6).any(|w| w == b"/proc/") {
        // the rule matched a file below /proc, but the program named it relative to a directory descriptor
        let raw = ev.get("PATH")?.as_array()?.last()?.get("name")?.as_str().map(laurel_decode)?;
        let name = parameter(std::str::from_utf8(&raw).ok()?)?;
        o.insert("Name".into(), Value::from(laurel_encode(name.as_bytes())));
        return Some((None, "DET-058", "Sysctl", o));
    }
    let auid = sc.get("auid").and_then(crate::json::py_int)?;
    let rest = &p[p.windows(6).rposition(|w| w == b"/proc/")? + 6..];
    let parts: Vec<&[u8]> = rest.split(|b| *b == b'/').collect();
    let pid = match parts.as_slice() {
        [pid, b"comm"] | [pid, b"task", _, b"comm"] => std::str::from_utf8(pid).ok()?,
        _ => return None,
    };
    if auid == u32::MAX as i64 || auid < 0 {
        return None;
    }
    o.insert("TargetProcessId".into(), pid.parse::<i64>().ok().map_or_else(|| sc.get("pid").cloned().unwrap_or(Value::Null), Value::from));
    Some((Some(113), "DET-066", "ProcessName", o))
}

/// The kernel parameter that a relative path names ("randomize_va_space", "kernel/yama/ptrace_scope"), from the tree of
/// /proc/sys as it was when first asked for.
fn parameter(rel: &str) -> Option<&'static str> {
    static ALL: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    fn walk(d: &std::path::Path, depth: usize, out: &mut Vec<String>) {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            if e.file_type().map_or(false, |t| t.is_dir()) {
                if depth < 8 && out.len() < 20_000 {
                    walk(&e.path(), depth + 1, out);
                }
            } else if let Some(s) = e.path().to_str().and_then(|s| s.strip_prefix("/proc/sys/")) {
                out.push(s.replace('/', "."));
            }
        }
    }
    let want = rel.trim_start_matches("./").replace('/', ".");
    let all = ALL.get_or_init(|| {
        let mut v = Vec::new();
        walk(std::path::Path::new("/proc/sys"), 0, &mut v);
        v
    });
    all.iter().find(|n| n.strip_suffix(want.as_str()).map_or(false, |r| r.is_empty() || r.ends_with('.'))).map(|s| s.as_str())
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
    fn writes_under_proc() {
        let w = |name: &str, cwd: &str, auid: i64, ok: &str| {
            let ev = json!({"SYSCALL": {"key": PROC_MEM_KEY, "success": ok, "pid": 7, "auid": auid}, "CWD": {"cwd": cwd},
                            "PATH": [{"name": name, "nametype": "NORMAL"}]});
            proc_write(ev.as_object().unwrap()).map(|(e, d, n, o)| (e, d, n, Value::Object(o)))
        };
        let sys = |n: &str| Some((None, "DET-058", "Sysctl", json!({"Name": n})));
        assert_eq!(w("/proc/sys/kernel/randomize_va_space", "/", 4294967295, "yes"), sys("kernel.randomize_va_space"));
        assert_eq!(w("/proc/1/root/proc/sys/fs/x", "/", 0, "yes"), sys("fs.x"));
        assert_eq!(w("randomize_va_space", "/proc/sys/kernel", 0, "yes"), sys("kernel.randomize_va_space"));
        assert_eq!(w("randomize_va_space", "/root", 0, "yes"), sys("kernel.randomize_va_space")); // openat on a descriptor
        assert_eq!((w("/proc/sys/kernel/x", "/", 0, "no"), w("oom_score_adj", "/root", 0, "yes")), (None, None));
        let comm = |p: i64| Some((Some(113), "DET-066", "ProcessName", json!({"TargetProcessId": p})));
        assert_eq!((w("/proc/self/comm", "/", 0, "yes"), w("/proc/9/task/9/comm", "/", 0, "yes")), (comm(7), comm(9)));
        assert_eq!((w("/proc/self/comm", "/", 4294967295, "yes"), w("/proc/9/oom_score_adj", "/", 0, "yes")), (None, None));
    }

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
