//! ptrace writes into another process (EventID 8, DET-089).

use serde_json::{Map, Value};

/// Key of the module 20 rules for ptrace requests that write into another process.
pub(crate) const INJECT_KEY: &str = "tactic_evasion_inject_write";

/// The name of a ptrace request that writes into the tracee (include/uapi/linux/ptrace.h).
fn ptrace_write_request(r: u64) -> Option<&'static str> {
    Some(match r {
        4 => "PTRACE_POKETEXT",
        5 => "PTRACE_POKEDATA",
        6 => "PTRACE_POKEUSER",
        13 => "PTRACE_SETREGS",
        15 => "PTRACE_SETFPREGS",
        0x4205 => "PTRACE_SETREGSET",
        _ => return None,
    })
}

/// EVENT.Injection for an event of the module 20 write rules: {Request, TargetProcessId, Address}. The arguments of
/// ptrace(request, pid, addr, data) are Laurel's SYSCALL.ARGV (hex). Address: where a word is written (POKE*;
/// for POKEUSER an offset in the USER area), the register set for SETREGSET; null for SETREGS and SETFPREGS.
pub(crate) fn inject_event(ev: &Map<String, Value>) -> Option<Map<String, Value>> {
    let sc = ev.get("SYSCALL")?.as_object()?;
    if sc.get("key").and_then(|k| k.as_str()) != Some(INJECT_KEY) {
        return None;
    }
    let args = sc.get("ARGV")?.as_array()?;
    let hex = |i: usize| args.get(i).and_then(|v| v.as_str())
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok());
    let req = hex(0)?;
    let mut o = Map::new();
    o.insert("Request".into(), ptrace_write_request(req).map_or_else(|| Value::from(format!("{:#x}", req)), Value::from));
    o.insert("TargetProcessId".into(), hex(1).map_or(Value::Null, |p| Value::from(p as u32 as i32 as i64)));
    o.insert("Address".into(), match req {
        13 | 15 => Value::Null,
        _ => hex(2).map_or(Value::Null, |a| Value::from(format!("{:#x}", a))),
    });
    Some(o)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tables::load_tables;

    #[test]
    fn inject_events() {
        let ev = |key: &str, args: &[&str]| -> Map<String, Value> {
            serde_json::json!({"SYSCALL": {"key": key, "SYSCALL": "ptrace", "ARGV": args}}).as_object().unwrap().clone()
        };
        let o = inject_event(&ev(INJECT_KEY, &["0x5", "0x3039", "0x7ffd1000", "0x90"])).unwrap();
        assert_eq!(o["Request"], "PTRACE_POKEDATA");
        assert_eq!(o["TargetProcessId"], 12345);
        assert_eq!(o["Address"], "0x7ffd1000");
        let o = inject_event(&ev(INJECT_KEY, &["0xd", "0x10", "0x0", "0x7ffd2000"])).unwrap();
        assert_eq!((o["Request"].as_str(), o["Address"].is_null()), (Some("PTRACE_SETREGS"), true));
        let o = inject_event(&ev(INJECT_KEY, &["0x4205", "0x10", "0x1", "0x7ffd2000"])).unwrap();
        assert_eq!((o["Request"].as_str(), o["Address"].as_str()), (Some("PTRACE_SETREGSET"), Some("0x1")));
        // a request the rules do not name (a rule added by hand with this key): its number
        assert_eq!(inject_event(&ev(INJECT_KEY, &["0x18", "0x10"])).unwrap()["Request"], "0x18");
        assert!(inject_event(&ev("tactic_evasion_injection", &["0x10", "0x10"])).is_none());
        assert!(inject_event(&ev(INJECT_KEY, &[])).is_none());
        // the tables: 8 with the write key, 10 with the attach key, with no key and with another key
        let t = load_tables();
        let a = [Value::from("0x5")];
        let c = |k: Option<&str>| t.classify(&[], Some("ptrace"), k, Some(&a[..]), None, None).0;
        assert_eq!((c(Some(INJECT_KEY)), c(Some("tactic_evasion_injection")), c(None), c(Some("mine"))), (8, 10, 10, 10));
    }
}
