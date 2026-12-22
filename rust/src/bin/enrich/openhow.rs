//! Opens whose flags decide what they are: openat2(2) keeps flags and mode in memory, so no audit rule can test them (the
//! kernel writes them in the OPENAT2 record), and no rule can test that a flag such as O_APPEND is absent.
//!
//! Sources: openat2(2) https://man7.org/linux/man-pages/man2/openat2.2.html, open(2)
//! https://man7.org/linux/man-pages/man2/open.2.html, audit_log_format of AUDIT_OPENAT2 ("oflag=0%llo mode=0%llo")
//! https://github.com/torvalds/linux/blob/master/kernel/auditsc.c.

use auditd_modular::laurel_decode;
use serde_json::{Map, Value};
use crate::file_drop::DROP_KEY;
use crate::json::{hex_arg, py_int};
use crate::tables::O_CREAT;
use crate::tamper::PROC_MEM_KEY;

/// Key of the rules of module 98: any successful openat2 that no path rule took
const OPENAT2_KEY: &str = "tactic_evasion_openat2";
/// Key of the rules of module 35: a file below /var/log opened for writing without O_TRUNC
pub(crate) const LOG_WRITE_KEY: &str = "tactic_evasion_log_write";
/// Key of the host rules of DET-177: a list of the hosts connected to, opened for writing by a program that does not keep it
pub(crate) const CONNECTIONS_KEY: &str = "tactic_evasion_connection_history";
const O_APPEND: i128 = 0o2000;
const O_TRUNC: i128 = 0o1000;
const O_TMPFILE: i128 = 0o20000000;
const SUID_SGID: i128 = 0o6000;

/// An octal number of the OPENAT2 record. auditd takes an even number of hex digits for encoded text and Laurel decodes
/// it ("0101" arrives as "%01%01", lab); the kernel writes a leading 0, so what starts with another character was that.
fn octal(v: Option<&Value>) -> Option<i128> {
    let s = v?.as_str()?;
    let s = s.strip_prefix("0o").unwrap_or(s);
    let plain = s.bytes().all(|b| (b'0'..=b'7').contains(&b)) && !s.is_empty();
    if plain {
        return i128::from_str_radix(s, 8).ok();
    }
    let hex: String = laurel_decode(s).iter().map(|b| format!("{:02x}", b)).collect();
    i128::from_str_radix(&hex, 8).ok()
}

fn record(ev: &Map<String, Value>) -> Option<&Map<String, Value>> {
    let r = ev.get("OPENAT2")?;
    r.as_array().map_or(Some(r), |a| a.first())?.as_object()
}

/// The open flags of an event: the argument of open and openat, the record of openat2.
pub(crate) fn flags(ev: &Map<String, Value>) -> Option<i128> {
    let sc = ev.get("SYSCALL")?.as_object()?;
    let arg = |n: usize| hex_arg(sc.get("ARGV")?.as_array()?.get(n));
    match sc.get("SYSCALL")?.as_str()? {
        "open" => arg(1),
        "openat" => arg(2),
        "openat2" => octal(record(ev)?.get("oflag")),
        _ => None,
    }
}

pub(crate) enum Open {
    /// what the key says
    AsKeyed,
    /// recorded only because no rule could test the flags
    Noise,
    /// EventID and detections of an openat2
    Found(i64, Vec<&'static str>),
}

pub(crate) fn verdict(ev: &Map<String, Value>) -> Open {
    let Some(sc) = ev.get("SYSCALL").and_then(|s| s.as_object()) else { return Open::AsKeyed };
    let Some(key) = sc.get("key").and_then(|k| k.as_str()) else { return Open::AsKeyed };
    let o2 = sc.get("SYSCALL").and_then(|s| s.as_str()) == Some("openat2");
    let read = |f: i128| f & (3 | O_CREAT | O_TRUNC) == 0;
    if key == LOG_WRITE_KEY || key == CONNECTIONS_KEY {
        return if flags(ev).map_or(false, |f| f & O_APPEND != 0 || read(f)) { Open::Noise } else { Open::AsKeyed };
    }
    if !o2 {
        return Open::AsKeyed;
    }
    // a kernel without the record: the rule for every openat2 tells nothing
    let Some(f) = flags(ev) else { return if key == OPENAT2_KEY { Open::Noise } else { Open::AsKeyed } };
    if key == PROC_MEM_KEY && read(f) {
        return Open::Noise;
    }
    if key != OPENAT2_KEY && key != DROP_KEY {
        return Open::AsKeyed;
    }
    let mode = octal(record(ev).and_then(|r| r.get("mode"))).unwrap_or(0);
    let tmp = f & O_TMPFILE != 0;
    let session = sc.get("auid").and_then(py_int).map_or(false, |a| a >= 0 && a != u32::MAX as i64);
    let mut dets = Vec::new();
    if (tmp || f & O_CREAT != 0) && mode & SUID_SGID != 0 {
        dets.push("DET-069");
    }
    if tmp && session {
        dets.push("DET-067");
    }
    if dets.is_empty() && key == DROP_KEY && f & O_CREAT != 0 {
        return Open::AsKeyed;
    }
    if dets.is_empty() { Open::Noise } else { Open::Found(if tmp { 107 } else { 11 }, dets) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ev(call: &str, key: &str, oflag: &str, mode: &str, auid: i64) -> Map<String, Value> {
        json!({"SYSCALL": {"SYSCALL": call, "key": key, "auid": auid, "ARGV": ["0xffffff9c", "0x1", oflag, "0x1b6"]},
               "OPENAT2": [{"oflag": oflag, "mode": mode, "resolve": "0x0"}]}).as_object().unwrap().clone()
    }

    #[test]
    fn numbers() {
        let n = |s: &str| octal(Some(&Value::from(s)));
        assert_eq!((n("01001"), n("%01%01"), n("0o4755"), n("020200002")), (Some(0o1001), Some(0o101), Some(0o4755), Some(0o20200002)));
        assert_eq!((n("%02%02%00%00%02"), n("x"), n("")), (Some(0o202000002), None, None));
    }

    #[test]
    fn verdicts() {
        let v = |c, k, f, m, a| match verdict(&ev(c, k, f, m, a)) {
            Open::AsKeyed => "keyed".to_string(),
            Open::Noise => "noise".into(),
            Open::Found(e, d) => format!("{} {}", e, d.join(",")),
        };
        assert_eq!(v("openat2", OPENAT2_KEY, "%01%01", "0o4755", 0), "11 DET-069");
        assert_eq!(v("openat2", OPENAT2_KEY, "020200002", "0o600", 0), "107 DET-067");
        assert_eq!(v("openat2", OPENAT2_KEY, "020200002", "0o4700", 0), "107 DET-069,DET-067");
        assert_eq!(v("openat2", OPENAT2_KEY, "020200002", "0o600", 4294967295), "noise");
        assert_eq!(v("openat2", OPENAT2_KEY, "%01%01", "0o644", 0), "noise");
        assert_eq!(v("openat2", DROP_KEY, "%01%01", "0o644", 0), "keyed");
        assert_eq!(v("openat2", DROP_KEY, "02", "0o0", 0), "noise");
        assert_eq!(v("openat2", DROP_KEY, "%01%01", "0o4755", 0), "11 DET-069");
        assert_eq!(v("openat2", DROP_KEY, "020200002", "0o600", 0), "107 DET-067");
        assert_eq!(v("openat2", LOG_WRITE_KEY, "02001", "0o0", 0), "noise");
        assert_eq!(v("openat2", LOG_WRITE_KEY, "02000000", "0o0", 0), "noise");
        assert_eq!(v("openat2", PROC_MEM_KEY, "02000000", "0o0", 0), "noise");
        assert_eq!(v("openat2", PROC_MEM_KEY, "02", "0o0", 0), "keyed");
        assert_eq!(v("openat", LOG_WRITE_KEY, "0x401", "", 0), "noise");
        assert_eq!(v("openat", LOG_WRITE_KEY, "0x2", "", 0), "keyed");
        assert_eq!((v("openat", CONNECTIONS_KEY, "0x401", "", 0), v("openat", CONNECTIONS_KEY, "0x241", "", 0)), ("noise".into(), "keyed".into()));
        assert_eq!(v("openat2", "tactic_other", "02", "0o0", 0), "keyed");
    }
}
