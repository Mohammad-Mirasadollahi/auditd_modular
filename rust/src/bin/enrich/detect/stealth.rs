//! EventIDs 166 to 170: the records of auditd-modular-stealthwatch as fields of EVENT (EVENT.Stealth), with the detections and the
//! techniques of each sign. And two detections of tactic TA0005 that need the event of a rule or of the kernel: a program that traces
//! itself (DET-181), a security program that crashed (DET-182).

use serde_json::{Map, Value};
use super::{record_field, Finding};
use auditd_modular::{laurel_decode, laurel_encode};
use auditd_modular::whose::listed;

pub(crate) const FIRST_ID: i64 = 166;
pub(crate) const LAST_ID: i64 = 170;
pub(crate) const TRACED_DET: &str = "DET-181";

/// Sign of a record -> its detection and techniques.
const SIGNS: &[(&str, &str, &[&str])] = &[
    // PROGRAM
    ("copy", "DET-156", &["T1036.005"]), ("installed_name", "DET-156", &["T1036.005"]), ("system_directory", "DET-156", &["T1036.005"]),
    ("first_in_path", "DET-156", &["T1574.007"]),
    ("renamed_copy", "DET-157", &["T1036.003"]),
    ("reversed_name", "DET-158", &["T1036.002"]), ("trailing_space", "DET-158", &["T1036.006"]), ("false_type", "DET-158", &["T1036.008"]),
    ("invisible_name", "DET-158", &["T1027.018"]), ("hidden_path", "DET-158", &["T1564.001"]),
    ("packed", "DET-159", &["T1027.002"]), ("no_sections", "DET-159", &["T1027.008"]), ("embedded", "DET-159", &["T1027.009"]),
    ("encrypted_data", "DET-159", &["T1027.013"]), ("padded", "DET-159", &["T1027.001"]), ("invisible_text", "DET-159", &["T1027.018"]),
    ("made_decoded", "DET-160", &["T1140"]), ("made_compiled", "DET-160", &["T1027.004"]), ("made_dropped", "DET-160", &["T1027.009"]),
    ("made_itself", "DET-160", &["T1027.014"]), ("made_received", "DET-160", &["T1105"]),
    ("moved_copy", "DET-161", &["T1070.010"]),
    ("through", "DET-162", &["T1218"]),
    ("borrowed_time", "DET-022", &["T1070.006"]),
    // PROCESS
    ("orphan", "DET-163", &["T1036.009"]),
    ("arguments_changed", "DET-164", &["T1036.011"]), ("kernel_thread", "DET-164", &["T1036.011", "T1036.004"]), ("other_program", "DET-164", &["T1036.011", "T1036.005"]),
    ("ignores_hangup", "DET-165", &["T1564.011"]), ("ignores_stop", "DET-165", &["T1564.011"]),
    ("single_instance", "DET-166", &["T1480.002"]),
    ("delay", "DET-167", &["T1678", "T1497.003"]),
    ("memory_code", "DET-168", &["T1620", "T1055"]), ("foreign_library", "DET-168", &["T1574.006", "T1055"]),
    // ACCOUNT
    ("second_root", "DET-173", &["T1036.010"]), ("system_shell", "DET-173", &["T1078.001"]), ("hidden_greeter", "DET-173", &["T1564.002"]),
];

/// Records that say one thing, and what "look_alike" means in them.
const RECORDS: &[(&str, &str, &[&str])] = &[
    ("HIDDEN_MODULE", "DET-169", &["T1014"]), ("KERNEL_HOOK", "DET-169", &["T1014"]),
    ("PROCESS_COVERED", "DET-170", &["T1564.013"]), ("FILE_DISK", "DET-170", &["T1564.005"]),
    ("VIRTUAL_MACHINE", "DET-171", &["T1564.006"]),
    ("DISK_WRITE", "DET-172", &["T1542.003"]), ("FIRMWARE_OPEN", "DET-172", &["T1542"]),
    ("SERVICE", "DET-174", &["T1036.004"]),
    ("PACKET_LISTENER", "DET-175", &["T1205.002"]), ("KNOCK", "DET-175", &["T1205.001"]),
];

/// The programs that look for attacks; their file, not the name in the record, is compared.
const SECURITY: &[&str] = &["/usr/sbin/auditd", "/sbin/auditd", "/usr/local/sbin/laurel", "/usr/local/sbin/auditd-modular-", "/usr/sbin/rsyslogd", "/usr/sbin/syslog-ng", "/usr/lib/systemd/systemd-journald",
                            "/usr/sbin/clamd", "/usr/bin/clamscan", "/usr/bin/freshclam", "/usr/bin/falco", "/usr/bin/osqueryd", "/opt/osquery/", "/var/ossec/", "/opt/CrowdStrike/", "/opt/microsoft/mdatp/",
                            "/opt/splunkforwarder/", "/opt/sentinelone/", "/usr/sbin/suricata", "/usr/bin/suricata", "/usr/sbin/snort", "/opt/zeek/", "/usr/sbin/usbguard-daemon", "/usr/sbin/fapolicyd",
                            "/usr/sbin/aide", "/usr/bin/aide", "/usr/bin/tetragon"];

/// The text of a field as Laurel writes text: a path with a space or an odd character comes as hexadecimal, every other one has quotes. In those Laurel has written "+" and "%" its
/// own way already.
fn plain(m: &str, k: &str) -> Option<String> {
    let v = m.split(' ').find_map(|w| w.strip_prefix(k)?.strip_prefix('='))?;
    let raw = match v.strip_prefix('"') {
        Some(q) => laurel_decode(q.trim_end_matches('"')),
        None if v.len() > 1 && v.len() % 2 == 0 && !matches!(k, "seen" | "socket" | "ports" | "raddr" | "device" | "how") && v.bytes().all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b)) =>
            (0..v.len()).step_by(2).filter_map(|i| u8::from_str_radix(&v[i..i + 2], 16).ok()).collect(),
        None => laurel_decode(v),
    };
    (!raw.is_empty()).then(|| laurel_encode(&raw))
}

pub(super) fn stealth(m: &str) -> Vec<Finding> {
    let Some(record) = m.split(' ').nth(1) else { return vec![] };
    let signs: Vec<String> = record_field(m, "signs").map(|s| s.split(',').map(String::from).collect()).unwrap_or_default();
    let mut o = Map::new();
    if !signs.is_empty() {
        o.insert("Signs".into(), Value::from(signs.clone()));
    }
    for (k, name) in [("kind", "Kind"), ("file", "File"), ("unit", "File"), ("original", "Original"), ("maker", "Maker"), ("earlier", "Earlier"), ("through", "Through"), ("runs", "Runs"),
                      ("was", "StartedAs"), ("lock", "Lock"), ("library", "Library"), ("name", "Name"), ("like", "Like"), ("seen", "Seen"), ("function", "Function"), ("by", "Callback"),
                      ("module", "Module"), ("fs", "FileSystem"), ("device", "Device"), ("hidden", "Hidden"), ("socket", "Socket"), ("raddr", "SourceIp"), ("ports", "Ports")] {
        if let Some(v) = plain(m, k) {
            o.insert(name.into(), Value::from(v));
        }
    }
    for (k, name) in [("maker_pid", "MakerProcessId"), ("target_pid", "TargetProcessId"), ("seconds", "Seconds"), ("opened", "Opened")] {
        if let Some(n) = record_field(m, k).and_then(|v| v.parse::<u64>().ok()) {
            o.insert(name.into(), Value::from(n));
        }
    }
    let mut hits: Vec<(&'static str, &'static [&'static str])> = Vec::new();
    if let Some(r) = RECORDS.iter().find(|r| r.0 == record) {
        hits.push((r.1, r.2));
    } else {
        hits.extend(signs.iter().filter_map(|s| {
            if s == "look_alike" && record == "ACCOUNT" {
                return Some(("DET-173", &["T1036.010"][..]));
            }
            SIGNS.iter().find(|x| x.0 == s).map(|x| (x.1, x.2))
        }));
    }
    let mut out: Vec<Finding> = Vec::new();
    for (det, techniques) in hits {
        match out.iter_mut().find(|f| f.det == det) {
            Some(f) => f.techniques.get_or_insert_with(Vec::new).extend(techniques),
            None => out.push(Finding::new(det).mitre(techniques)),
        }
    }
    if let Some(f) = out.first_mut() {
        f.objects.push(("Stealth", o));
    }
    out
}

/// PTRACE_TRACEME (0): the caller asks to be traced by its parent. A debugger's child does so before it starts the program; a program
/// that does it itself finds out whether a debugger is there, or keeps one away (ptrace(2)).
pub(super) fn traces_itself(ev: &Map<String, Value>) -> bool {
    let Some(sc) = ev.get("SYSCALL") else { return false };
    sc.get("SYSCALL").and_then(|s| s.as_str()) == Some("ptrace") && sc.get("ARGV").and_then(|a| a.get(0)).and_then(|a| a.as_str()) == Some("0x0")
}

/// DET-182: the kernel's record of a crash (ANOM_ABEND) of a program that looks for attacks on this host. One of the same name in a container is none of them.
pub(super) fn crashed(ev: &Map<String, Value>) -> Option<Finding> {
    let r = ev.get("ANOM_ABEND")?;
    let r = r.as_array().map_or(Some(r), |a| a.first())?;
    let exe = r.get("exe")?.as_str()?;
    if r.as_object().and_then(crate::container::of).is_some() || !listed(&String::from_utf8_lossy(&laurel_decode(exe)), &[SECURITY], &[]) {
        return None;
    }
    let mut o = Map::new();
    o.insert("File".into(), Value::from(exe));
    Some(Finding::new("DET-182").with("Stealth", o))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn records() {
        let s = |t: &str| stealth(&format!("auditd-modular-stealthwatch {}", t));
        // "+" and "%" as Laurel has written them, once and not twice
        assert_eq!(s("KERNEL_HOOK function=\"x\" by=\"thunk%2b0x0/0x60\" module=\"evil\"")[0].objects[0].1["Callback"], "thunk%2b0x0/0x60");
        let f = s("PROGRAM signs=renamed_copy,first_in_path,installed_name,made_decoded kind=file file=2F746D702F612062 original=\"/usr/bin/nc\" maker=\"/usr/bin/base64\" maker_pid=7 program=foreign pid=4 exe=\"/tmp/x\"");
        assert_eq!(f.iter().map(|x| x.det).collect::<Vec<_>>(), ["DET-157", "DET-156", "DET-160"]);
        assert_eq!(f[1].techniques, Some(vec!["T1574.007", "T1036.005"]));
        assert_eq!(Value::Object(f[0].objects[0].1.clone()), json!({"Signs": ["renamed_copy", "first_in_path", "installed_name", "made_decoded"], "Kind": "file", "File": "/tmp/a b",
                                                                    "Original": "/usr/bin/nc", "Maker": "/usr/bin/base64", "MakerProcessId": 7}));
        let one = |t: &str| { let f = s(t); assert_eq!(f.len(), 1, "{}", t); (f[0].det, f[0].techniques.clone().unwrap(), Value::Object(f[0].objects[0].1.clone())) };
        assert_eq!(one("PROCESS signs=delay seconds=600 program=foreign"), ("DET-167", vec!["T1678", "T1497.003"], json!({"Signs": ["delay"], "Seconds": 600})));
        assert_eq!(one("ACCOUNT signs=look_alike uid=1005 name=\"posgres\" like=\"postgres\"").1, ["T1036.010"]);
        assert_eq!(one("SERVICE signs=look_alike,official_name unit=\"/etc/systemd/system/systemd-netw0rkd.service\" like=\"systemd-networkd\"").0, "DET-174");
        assert_eq!(one("KNOCK raddr=192.0.2.7 ports=7000,8000,9000 opened=22").2, json!({"SourceIp": "192.0.2.7", "Ports": "7000,8000,9000", "Opened": 22}));
        assert_eq!(one("DISK_WRITE device=sda program=foreign").2, json!({"Device": "sda"}));
        assert!(s("INFO started version=1").is_empty() && s("").is_empty());
    }

    #[test]
    fn events() {
        let c = |e: &str| crashed(json!({"ANOM_ABEND": [{"exe": e, "sig": 11}]}).as_object().unwrap()).is_some();
        assert!(c("/usr/sbin/auditd") && c("/usr/local/sbin/auditd-modular-enrich") && !c("/tmp/auditd") && !c("/usr/bin/vim"));
        // in a container it is another program
        assert!(crashed(json!({"ANOM_ABEND": [{"exe": "/usr/sbin/auditd", "PID": {"container": {"id": "ab"}}}]}).as_object().unwrap()).is_none());
        let t = |a: &str| traces_itself(json!({"SYSCALL": {"SYSCALL": "ptrace", "ARGV": [a, "0x0"]}}).as_object().unwrap());
        assert!(t("0x0") && !t("0x10"));
    }
}
