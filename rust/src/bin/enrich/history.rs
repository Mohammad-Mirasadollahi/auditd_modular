//! Changes of a shell's history (EVENT.History): who opened, emptied, removed or replaced a history file (DET-060, rule key
//! tactic_evasion_history), and what the shell watcher saw (EventID 155, DET-095 and DET-096).
//!
//! The rules record every write to the files, also those of the shell that saves its own lines. Those are told apart by the
//! system call, not by the program alone: bash opens its file with exactly O_WRONLY|O_APPEND (a redirection `>>` adds
//! O_CREAT) and sets the owner after it, and makes a missing file with mode 0600 (a redirection: 0666) (strace, bash 5.3).
//! They get Action "Saved" and no detection, and the config file leaves them out (builtin-history-saved). The other
//! programs with a history (less, python, mysql, ...) write their own file in their own ways: "Saved" as well, for the
//! program at its installed path and its own file only, and for Python only when it runs no script and no -c text, which could
//! do the same on purpose. What a file really lost is told by the shell watcher in every case (DET-096).
//! Sources: open(2) https://man7.org/linux/man-pages/man2/open.2.html, bash(1) HISTORY
//! https://man7.org/linux/man-pages/man1/bash.1.html, T1070.003 https://attack.mitre.org/techniques/T1070/003/, T1690
//! https://attack.mitre.org/techniques/T1690/.

use auditd_modular::{laurel_decode, laurel_encode};
use serde_json::{Map, Value};
use crate::json::py_int;
use crate::tty::user_fields;

pub(crate) const HISTORY_KEY: &str = "tactic_evasion_history";
pub(crate) const FILE_DET: &str = "DET-060";
pub(crate) const HISTORY_ID: i64 = 155;
const RECORD: &str = "auditd-modular-shellwatch HISTORY";

/// The history files, and the programs that write each: installed paths (a "*" at the end: any version)
const OWN: &[(&str, &[&str])] = &[
    (".bash_history", &["/usr/bin/bash", "/bin/bash"]),
    (".zsh_history", &["/usr/bin/zsh", "/bin/zsh", "/usr/bin/zsh5", "/bin/zsh5"]),
    (".python_history", &["/usr/bin/python3*"]),
    (".mysql_history", &["/usr/bin/mysql", "/usr/bin/mariadb"]),
    (".psql_history", &["/usr/bin/psql", "/usr/lib/postgresql/*"]),
    (".node_repl_history", &["/usr/bin/node", "/usr/bin/nodejs"]),
    (".rediscli_history", &["/usr/bin/redis-cli", "/usr/bin/valkey-cli"]),
    ("lesshst", &["/usr/bin/less", "/bin/less"]),
    (".lesshst", &["/usr/bin/less", "/bin/less"]),
    ("fish_history", &["/usr/bin/fish"]),
];

fn owns(file: &[u8], exe: &str) -> bool {
    let name = file.rsplit(|c| *c == b'/').next().unwrap_or(file);
    OWN.iter().any(|(f, p)| f.as_bytes() == name && p.iter().any(|p| match p.strip_suffix('*') {
        Some(x) => exe.starts_with(x),
        None => *p == exe,
    }))
}

const O_WRONLY: i64 = 1;
const O_ACCMODE: i64 = 3;
const O_CREAT: i64 = 0o100;
const O_TRUNC: i64 = 0o1000;
const O_APPEND: i64 = 0o2000;

/// The path of the event that is a history file: the last one that is not a directory.
fn file(ev: &Map<String, Value>) -> Option<(Vec<u8>, bool)> {
    let items = ev.get("PATH")?.as_array()?;
    let hist = |o: &Map<String, Value>| {
        let n = laurel_decode(o.get("name")?.as_str()?);
        let b = n.rsplit(|c| *c == b'/').next().unwrap_or(&n);
        OWN.iter().any(|(f, _)| f.as_bytes() == b).then_some(())
    };
    let objs = || items.iter().rev().filter_map(|i| i.as_object()).filter(|o| o.get("nametype").and_then(|t| t.as_str()) != Some("PARENT"));
    let o = objs().find(|o| hist(o).is_some()).or_else(|| objs().next())?;
    let mut n = laurel_decode(o.get("name")?.as_str()?);
    if !n.starts_with(b"/") {
        let mut p = laurel_decode(ev.get("CWD")?.get("cwd")?.as_str()?);
        p.push(b'/');
        p.append(&mut n);
        n = p;
    }
    Some((auditd_modular::program::normalize_path(&n), o.get("nametype").and_then(|t| t.as_str()) == Some("CREATE")))
}

/// EVENT.History of an event of the history rules: {Action, File, Program}.
/// `kind`: how the program of a process was started (program.rs).
pub(crate) fn file_event(ev: &Map<String, Value>, kind: impl Fn(i64) -> Option<&'static str>) -> Option<Map<String, Value>> {
    let sc = ev.get("SYSCALL")?.as_object()?;
    if sc.get("key")?.as_str()? != HISTORY_KEY {
        return None;
    }
    let (path, created) = file(ev)?;
    let call = sc.get("SYSCALL").and_then(|s| s.as_str()).unwrap_or("");
    let exe = String::from_utf8_lossy(&laurel_decode(sc.get("exe").and_then(|e| e.as_str()).unwrap_or(""))).into_owned();
    let arg = |n: usize| sc.get("ARGV").and_then(|a| a.get(n)).and_then(|a| match a {
        Value::String(s) => i64::from_str_radix(s.trim_start_matches("0x"), 16).ok(),
        v => v.as_i64(),
    });
    let bash = matches!(exe.as_str(), "/usr/bin/bash" | "/bin/bash");
    let own = !bash && owns(&path, &exe) && match exe.as_str() {
        e if e.starts_with("/usr/bin/python3") || e.starts_with("/usr/bin/node") => sc.get("pid").and_then(py_int).and_then(&kind) == Some("stdin"),
        _ => true,
    };
    // a redirection in zsh or fish is an open of the shell itself, with mode 0666 (inferred: both keep theirs at 0600)
    let shell = matches!(exe.rsplit('/').next(), Some("zsh" | "zsh5" | "fish"));
    let (flags, mode) = match call {
        "open" => (arg(1), arg(2)),
        "openat" => (arg(2), arg(3)),
        "creat" => (Some(O_WRONLY | O_CREAT | O_TRUNC), arg(1)),
        _ => (None, None),
    };
    let action = match call {
        "open" | "openat" | "creat" => match flags {
            Some(f) if bash && f & 0xffff == O_WRONLY | O_APPEND => "Saved",
            Some(f) if bash && created && f & O_CREAT != 0 && mode.map(|m| m & 0o7777) == Some(0o600) => "Saved",
            Some(f) if own && !(shell && f & O_CREAT != 0 && mode.map(|m| m & 0o777) == Some(0o666)) => "Saved",
            Some(f) if f & O_TRUNC != 0 => "Emptied",
            Some(f) if f & O_APPEND != 0 => "Appended",
            Some(f) if f & O_ACCMODE != 0 => "OpenedForWriting",
            _ => "Opened",
        },
        // its flags are in memory
        "openat2" => "OpenedForWriting",
        "truncate" | "truncate64" | "ftruncate" | "ftruncate64" | "fallocate" => "Emptied",
        "unlink" | "unlinkat" => "Deleted",
        // `history -w`, and HISTFILESIZE at the end of a shell: .bash_history-PID.tmp renamed to the file
        "rename" | "renameat" | "renameat2" => {
            let tmp_name = sc.get("pid").and_then(py_int).map(|p| format!("_history-{:05}.tmp", p));
            let tmp = ev.get("PATH").and_then(|p| p.as_array()).into_iter().flatten().filter_map(|i| i.get("name")?.as_str())
                .any(|n| tmp_name.as_deref().map_or(false, |o| laurel_decode(n).ends_with(o.as_bytes())));
            if (bash && tmp) || own { "Rewritten" } else { "Renamed" }
        }
        "link" | "linkat" | "symlink" | "symlinkat" => "Linked",
        "chown" | "chown32" | "fchmod" | "fchown" | "fchown32" | "chmod" if own => "Saved",
        "chown" | "chown32" if bash => "Saved", // bash has no chown of its own that a user can call
        _ => "AttributesChanged",
    };
    let mut o = Map::new();
    o.insert("Action".into(), Value::from(action));
    o.insert("File".into(), Value::from(laurel_encode(&path)));
    o.insert("Program".into(), Value::from(laurel_encode(exe.as_bytes())));
    Some(o)
}

/// The detection of a watcher's record, and EVENT.History of it.
pub(crate) fn watcher_event(msg: &str) -> Option<(&'static str, Map<String, Value>)> {
    let f = user_fields(msg.strip_prefix(RECORD)?);
    let get = |k: &str| f.iter().find(|x| x.0 == k).map(|x| String::from_utf8_lossy(&x.1).into_owned());
    let (action, det) = match get("action")?.as_str() {
        // the commands never reach the file: T1690
        "not_kept" => ("NotKept", "DET-095"),
        "not_saved" => ("NotSaved", "DET-095"),
        "saved_elsewhere" => ("SavedElsewhere", "DET-095"),
        "linked" => ("Linked", "DET-095"),
        // what was there is gone or no longer true: T1070.003
        "cleared" => ("Cleared", "DET-096"),
        "deleted" => ("EntryDeleted", "DET-096"),
        "emptied" => ("Emptied", "DET-096"),
        "file_deleted" => ("FileDeleted", "DET-096"),
        "replaced" => ("Replaced", "DET-096"),
        "lines_removed" => ("LinesRemoved", "DET-096"),
        "lines_inserted" => ("LinesInserted", "DET-096"),
        _ => return None,
    };
    let mut o = Map::new();
    o.insert("Action".into(), Value::from(action));
    let reason = match get("reason").as_deref() {
        Some("off") => Some("HistoryOff"),
        Some("filter") => Some("Filter"),
        _ => match get("end").as_deref() {
            Some("killed") => Some("Killed"),
            Some("exit") => Some("Exit"),
            _ => None,
        },
    };
    if let Some(r) = reason {
        o.insert("Reason".into(), Value::from(r));
    }
    for (k, n) in [("File", "file"), ("Target", "target"), ("Line", "line"), ("User", "user"), ("LoginUser", "login_user"), ("Terminal", "tty"), ("Program", "exe")] {
        if let Some(v) = get(n) {
            o.insert(k.into(), Value::from(laurel_encode(v.as_bytes())));
        }
    }
    for (k, n) in [("Lines", "lines"), ("Removed", "removed"), ("Left", "left"), ("Added", "added"), ("Calls", "calls"), ("ProcessId", "pid"), ("Session", "ses")] {
        if let Some(v) = get(n) {
            o.insert(k.into(), v.parse::<i64>().map(Value::from).unwrap_or_else(|_| Value::from(v)));
        }
    }
    Some((det, o))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn action(call: &str, argv: Value, exe: &str, names: &[(&str, &str)]) -> String {
        let p: Vec<Value> = names.iter().map(|(n, t)| json!({"name": n, "nametype": t})).collect();
        let ev = json!({"SYSCALL": {"key": HISTORY_KEY, "SYSCALL": call, "ARGV": argv, "exe": exe, "pid": 77}, "CWD": {"cwd": "/root"}, "PATH": p});
        let o = file_event(ev.as_object().unwrap(), |_| Some("stdin")).unwrap();
        assert_eq!(o["File"], format!("/root/{}", names.last().unwrap().0));
        o["Action"].as_str().unwrap().to_string()
    }

    #[test]
    fn files() {
        let (b, h) = ("/usr/bin/bash", [("/root/", "PARENT"), (".bash_history", "NORMAL")]);
        assert_eq!(action("openat", json!(["0xffffff9c", "0x55", "0x401", "0x0"]), b, &h), "Saved");
        assert_eq!(action("chown", json!(["0x55", "0x0", "0x0", "0x0"]), b, &h), "Saved");
        assert_eq!(action("openat", json!(["0xffffff9c", "0x55", "0x241", "0x180"]), b, &[(".bash_history", "CREATE")]), "Saved");
        // the same shell on behalf of a user: `>> file`, `> file`, `: > file` when there is none
        assert_eq!(action("openat", json!(["0xffffff9c", "0x55", "0x441", "0x1b6"]), b, &h), "Appended");
        assert_eq!(action("openat", json!(["0xffffff9c", "0x55", "0x241", "0x1b6"]), b, &h), "Emptied");
        assert_eq!(action("openat", json!(["0xffffff9c", "0x55", "0x241", "0x1b6"]), b, &[(".bash_history", "CREATE")]), "Emptied");
        // another program with bash's flags
        assert_eq!(action("openat", json!(["0xffffff9c", "0x55", "0x401", "0x0"]), "/tmp/bash", &h), "Appended");
        assert_eq!(action("openat", json!(["0xffffff9c", "0x55", "0x80001", "0x0"]), "/usr/bin/python3", &h), "OpenedForWriting");
        assert_eq!(action("openat2", json!(["0xffffff9c", "0x55", "0x7f", "0x18"]), "/tmp/x", &h), "OpenedForWriting");
        assert_eq!(action("unlinkat", json!(["0xffffff9c", "0x55", "0x0", "0x0"]), "/usr/bin/rm", &[(".bash_history", "DELETE")]), "Deleted");
        let r = |own| [("/root/", "PARENT"), (own, "DELETE"), (".bash_history", "CREATE")];
        assert_eq!(action("rename", json!([]), b, &r(".bash_history-00077.tmp")), "Rewritten");
        assert_eq!(action("rename", json!([]), b, &r("x")), "Renamed");
        assert_eq!(action("fchmodat", json!([]), "/usr/bin/chmod", &h), "AttributesChanged");
        assert!(file_event(json!({"SYSCALL": {"key": "x"}}).as_object().unwrap(), |_| None).is_none());
        // other programs: their own file, not another one's, and not a script of theirs
        let w = json!(["0xffffff9c", "0x55", "0x241", "0x180"]);
        assert_eq!(action("openat", w.clone(), "/usr/bin/less", &[(".lesshst", "NORMAL")]), "Saved");
        assert_eq!(action("openat", w.clone(), "/usr/bin/less", &h), "Emptied");
        assert_eq!(action("openat", w.clone(), "/tmp/less", &[(".lesshst", "NORMAL")]), "Emptied");
        assert_eq!(action("openat", w.clone(), "/usr/bin/python3.14", &[(".python_history", "NORMAL")]), "Saved");
        let ev = json!({"SYSCALL": {"key": HISTORY_KEY, "SYSCALL": "openat", "ARGV": w, "exe": "/usr/bin/python3.14", "pid": 7}, "PATH": [{"name": "/root/.python_history", "nametype": "NORMAL"}]});
        assert_eq!(file_event(ev.as_object().unwrap(), |_| Some("inline")).unwrap()["Action"], "Emptied");
        assert_eq!(action("openat", json!(["0xffffff9c", "0x55", "0x241", "0x1b6"]), "/usr/bin/zsh", &[(".zsh_history", "NORMAL")]), "Emptied");
    }

    #[test]
    fn records() {
        let (d, o) = watcher_event("auditd-modular-shellwatch HISTORY action=not_kept reason=off pid=5 ses=3 tty=pts/0 user=\"root\" exe=\"/usr/bin/bash\" line=6120 62").unwrap();
        assert_eq!((d, o["Reason"].as_str(), o["ProcessId"].as_i64()), ("DET-095", Some("HistoryOff"), Some(5)));
        let (d, o) = watcher_event("auditd-modular-shellwatch HISTORY_FILE action=lines_removed removed=3 left=20 added=0 user=\"al\" file=\"/home/al/.bash_history\"").unwrap();
        assert_eq!((d, o["Removed"].as_i64(), o["File"].as_str()), ("DET-096", Some(3), Some("/home/al/.bash_history")));
        assert!(watcher_event("auditd-modular-shellwatch LINE pid=1").is_none());
    }
}
