//! Process tampering (EventID 25): /proc/PID/mem written (DET-084), running image written (DET-085).

use auditd_modular::{laurel_decode, laurel_encode};
use serde_json::{Map, Value};
use auditd_modular::program::normalize_path;

/// Keys of rules.d/27-process-tamper.rules.
pub(crate) const PROC_MEM_KEY: &str = "tactic_evasion_proc_mem";
pub(crate) const EXE_BUSY_KEY: &str = "tactic_evasion_exe_busy";

/// The path of the last PATH item that is not a parent directory, decoded, joined with CWD when relative, normalized.
pub(crate) fn target_path(ev: &Map<String, Value>) -> Option<Vec<u8>> {
    raw_target_path(ev).map(|p| normalize_path(&p))
}

/// As target_path, not normalized: ".." after a magic link (/proc/X/cwd/../mem) cannot be resolved by its text.
fn raw_target_path(ev: &Map<String, Value>) -> Option<Vec<u8>> {
    let items = ev.get("PATH")?.as_array()?;
    let item = items.iter().rev().filter_map(|i| i.as_object())
        .find(|o| o.get("nametype").and_then(|v| v.as_str()) != Some("PARENT"))?;
    let name = laurel_decode(item.get("name")?.as_str()?);
    Some(if name.starts_with(b"/") {
        name
    } else {
        let mut p = laurel_decode(ev.get("CWD")?.as_object()?.get("cwd")?.as_str()?);
        p.push(b'/');
        p.extend_from_slice(&name);
        p
    })
}

/// "/proc/X/root/..." names the same file as "/..." for a process X in this mount namespace: strip those prefixes.
fn strip_proc_root(mut p: &[u8]) -> &[u8] {
    loop {
        let parts: Vec<&[u8]> = p.splitn(5, |&b| b == b'/').collect();
        // "", "proc", X, "root", rest
        if parts.len() >= 4 && parts[0].is_empty() && parts[1] == b"proc" && parts[3] == b"root" {
            let skip = 1 + parts[1].len() + 1 + parts[2].len() + 1 + parts[3].len();
            p = &p[skip..];
            if p.is_empty() {
                return b"/";
            }
        } else {
            return p;
        }
    }
}

/// The process whose memory file "/proc/X/mem" or "/proc/X/task/T/mem" names: X as a number, or the writer's own pid
/// for "self" and "thread-self". None: another file under /proc.
fn proc_mem_target(path: &[u8], own: Option<i64>) -> Option<Option<i64>> {
    let parts: Vec<&[u8]> = path.split(|&b| b == b'/').skip(1).collect();
    let ok = match parts.as_slice() {
        [b"proc", _, b"mem"] => true,
        [b"proc", _, b"task", t, b"mem"] => !t.is_empty() && t.iter().all(|c| c.is_ascii_digit()),
        _ => false,
    };
    if !ok {
        return None;
    }
    let x = parts[1];
    if x == b"self" || x == b"thread-self" {
        Some(own)
    } else if !x.is_empty() && x.iter().all(|c| c.is_ascii_digit()) {
        Some(std::str::from_utf8(x).ok()?.parse().ok())
    } else {
        None
    }
}

/// EventID 25 for an event of module 27: (DET, EVENT.Tamper). /proc/PID/mem opened for writing (DET-084), a write
/// to a running executable refused with ETXTBSY (DET-085). Other writes under /proc: None (the event keeps its ID).
pub(crate) fn tamper_event(ev: &Map<String, Value>) -> Option<(&'static str, Map<String, Value>)> {
    let sc = ev.get("SYSCALL")?.as_object()?;
    let key = sc.get("key").and_then(|k| k.as_str())?;
    let mut o = Map::new();
    match key {
        PROC_MEM_KEY => {
            // the kernel rule matched the resolved file below /proc; its name is the text the program passed. A name
            // of another shape that still ends in "mem" (a symlink to /proc/X, openat on a /proc/X descriptor,
            // /proc/X/cwd/..) and was opened (a failed open of such a name named no file) is the memory file of a
            // process this text does not tell: TargetProcessId null.
            let raw = raw_target_path(ev)?;
            let path = normalize_path(strip_proc_root(&normalize_path(&raw)));
            let own = sc.get("pid").and_then(|p| p.as_i64());
            // ".." after a magic link of /proc (cwd, root, fd/N, map_files/X: proc(5)) leaves the directory that
            // link points to, which the text does not show; after an ordinary directory it is plain text
            let mut magic = false;
            let dotdot = raw.split(|&b| b == b'/').any(|c| {
                magic |= matches!(c, b"cwd" | b"root" | b"fd" | b"map_files" | b"exe");
                magic && c == b".."
            });
            let target = match proc_mem_target(&path, own) {
                Some(t) if !dotdot => t,
                _ if path.rsplit(|&b| b == b'/').next() == Some(&b"mem"[..])
                    && sc.get("success").and_then(|s| s.as_str()) == Some("yes") => None,
                _ => return None,
            };
            o.insert("Type".into(), Value::from("ProcMemoryWrite"));
            o.insert("Path".into(), Value::from(laurel_encode(&path)));
            o.insert("TargetProcessId".into(), target.map_or(Value::Null, Value::from));
            o.insert("Self".into(), Value::from(target.is_some() && target == own));
            Some(("DET-084", o))
        }
        EXE_BUSY_KEY => {
            o.insert("Type".into(), Value::from("RunningImageWrite"));
            o.insert("Path".into(), target_path(ev).map_or(Value::Null, |p| Value::from(laurel_encode(&p))));
            Some(("DET-085", o))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tamper_events() {
        let ev = |key: &str, name: &str, cwd: &str| -> Map<String, Value> {
            serde_json::json!({"SYSCALL": {"key": key, "pid": 500},
                               "PATH": [{"item": 0, "name": name, "nametype": "NORMAL"}], "CWD": {"cwd": cwd}})
                .as_object().unwrap().clone()
        };
        let t = |e: &Map<String, Value>| tamper_event(e).map(|(d, o)| (d, Value::Object(o)));
        let (d, o) = t(&ev(PROC_MEM_KEY, "/proc/1234/mem", "/")).unwrap();
        assert_eq!((d, &o["Type"], &o["TargetProcessId"], &o["Self"]), ("DET-084", &Value::from("ProcMemoryWrite"), &Value::from(1234), &Value::from(false)));
        let (_, o) = t(&ev(PROC_MEM_KEY, "/proc/self/mem", "/")).unwrap();
        assert_eq!((&o["TargetProcessId"], &o["Self"]), (&Value::from(500), &Value::from(true)));
        let (_, o) = t(&ev(PROC_MEM_KEY, "/proc/thread-self/mem", "/")).unwrap();
        assert_eq!(o["Self"], true);
        let (_, o) = t(&ev(PROC_MEM_KEY, "/proc/77/task/78/mem", "/")).unwrap();
        assert_eq!(o["TargetProcessId"], 77);
        // a relative name in /proc/N, "." and "..": the joined path
        let (_, o) = t(&ev(PROC_MEM_KEY, "mem", "/proc/42")).unwrap();
        assert_eq!((&o["Path"], &o["TargetProcessId"]), (&Value::from("/proc/42/mem"), &Value::from(42)));
        assert!(t(&ev(PROC_MEM_KEY, "/proc/42/../43/./mem", "/")).is_some());
        // other files under /proc keep their EventID
        for n in ["/proc/1234/oom_score_adj", "/proc/self/attr/exec", "/proc/sys/kernel/x", "/proc/mem", "/proc/abc/mem",
                  "/proc/1/task/x/mem", "/proc/1/mem/x"] {
            assert!(t(&ev(PROC_MEM_KEY, n, "/")).is_none(), "{}", n);
        }
        // other shapes of a memory file that was opened: DET-084, target unknown (review 2026-12-17)
        let ok = |key: &str, name: &str, cwd: &str| -> Map<String, Value> {
            let mut e = ev(key, name, cwd);
            e["SYSCALL"].as_object_mut().unwrap().insert("success".into(), Value::from("yes"));
            e
        };
        let (_, o) = t(&ok(PROC_MEM_KEY, "/proc/self/root/proc/1234/mem", "/")).unwrap();
        assert_eq!((&o["Path"], &o["TargetProcessId"]), (&Value::from("/proc/1234/mem"), &Value::from(1234)));
        let (_, o) = t(&ok(PROC_MEM_KEY, "/proc/1/root/proc/self/root/proc/9/task/9/mem", "/")).unwrap();
        assert_eq!(o["TargetProcessId"], 9);
        for (n, cwd) in [("/tmp/p/mem", "/"), ("mem", "/root"), ("/proc/5/cwd/../mem", "/"), ("/proc/5/fd/3/../mem", "/")] {
            let (d, o) = t(&ok(PROC_MEM_KEY, n, cwd)).unwrap_or_else(|| panic!("{}", n));
            assert_eq!((d, &o["TargetProcessId"], &o["Self"]), ("DET-084", &Value::Null, &Value::from(false)), "{}", n);
        }
        // a successful open of another file keeps its EventID; a failed open of an odd "mem" name too
        assert!(t(&ok(PROC_MEM_KEY, "/proc/1234/oom_score_adj", "/")).is_none());
        assert!(t(&ev(PROC_MEM_KEY, "/tmp/p/mem", "/")).is_none());
        let (d, o) = t(&ev(EXE_BUSY_KEY, "/usr/sbin/sshd", "/")).unwrap();
        assert_eq!((d, &o["Type"], &o["Path"]), ("DET-085", &Value::from("RunningImageWrite"), &Value::from("/usr/sbin/sshd")));
        assert!(t(&ev("tactic_other", "/proc/1/mem", "/")).is_none());
        assert!(t(&Map::new()).is_none());
    }
}
