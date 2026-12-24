//! Command lines of live processes from /proc (proc(5)), and the age check that allows the read.

use std::fs::File;
use std::io::Read;
use auditd_modular::laurel_decode;
use serde_json::Value;
use crate::argv_cache::shown;

/// So much of it is read, and 10 000 bytes are shown (argv_cache.rs). Without a limit one process could fill the memory: its arguments can be
/// 6 MB (execve(2) https://man7.org/linux/man-pages/man2/execve.2.html), and it can say that they are a terabyte that it never
/// touched (prctl(2) PR_SET_MM_MAP https://man7.org/linux/man-pages/man2/prctl.2.html).
const MAX_LINE: u64 = 256 << 10;

/// comm check: None = no check; Some(None) = a logged comm that is not a string (never matches).
pub(crate) type CommCheck = Option<Option<String>>;

pub(crate) fn comm_check(v: Option<&Value>) -> CommCheck {
    match v {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(Some(s.clone())),
        Some(_) => Some(None),
    }
}

/// Command line of a live process from /proc, or None. comm, when given, must match /proc/<pid>/comm.
pub(crate) fn read_proc(pid: i64, comm: &CommCheck) -> Option<Vec<String>> {
    if pid <= 0 {
        return None;
    }
    if let Some(c) = comm {
        let c = c.as_ref()?;
        let mut raw = std::fs::read(format!("/proc/{}/comm", pid)).ok()?;
        while raw.last() == Some(&b'\n') {
            raw.pop();
        }
        // comm is at most 15 bytes (TASK_COMM_LEN 16); Laurel logs the same kernel value in its encoding
        // (g++ as g%2b%2b, docs/config.md section 17): compare the bytes behind it
        let want = laurel_decode(c);
        if raw[..] != want[..want.len().min(15)] {
            return None;
        }
    }
    let mut raw = Vec::new();
    File::open(format!("/proc/{}/cmdline", pid)).ok()?.take(MAX_LINE + 1).read_to_end(&mut raw).ok()?;
    if raw.is_empty() {
        return None; // kernel threads and zombies have an empty cmdline
    }
    let whole = raw.len() as u64 <= MAX_LINE;
    if !whole {
        // only the beginning of the last argument is there
        raw.truncate(memchr::memrchr(0, &raw).unwrap_or(raw.len()));
    }
    while raw.last() == Some(&0) {
        raw.pop();
    }
    // written as Laurel writes the command lines it logs, so a command line looks the same from both sources
    Some(shown(&raw, whole))
}

pub(crate) fn event_time(eid: &str) -> f64 {
    eid.split(':').next().and_then(|s| s.trim().parse::<f64>().ok()).unwrap_or(0.0)
}

/// An event is recent (its process may still be read in /proc) when it is less than max_age seconds away from now,
/// in either direction: an event time ahead of the clock (the clock was set back, or a crafted ID) is not "always
/// recent", and --proc-max-age 0 never reads /proc.
pub(crate) fn is_recent(t: f64, now: f64, max_age: f64) -> bool {
    (now - t).abs() < max_age
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_command_line_is_cut() {
        // 300 kB in three arguments, each shorter than the limit that the kernel has for one
        let mut c = std::process::Command::new("sh").args(["-c", "read x"]).args(vec!["a".repeat(100_000); 3])
            .stdin(std::process::Stdio::piped()).spawn().unwrap();
        let read = (0..200).find_map(|_| {
            std::thread::sleep(std::time::Duration::from_millis(10));
            read_proc(c.id() as i64, &None).filter(|a| a[0] == "sh")
        });
        c.kill().unwrap();
        c.wait().unwrap();
        let a = read.unwrap();
        // of the third one only the beginning is read
        assert!(a[..3] == ["sh", "-c", "read x"] && a.len() == 6 && a[5] == "<<< Skipped >>>", "{:?}", a);
        assert!(a[3..5].iter().all(|x| x.starts_with("aaa") && x.contains("<<< Skipped: bytes=") && x.ends_with("aaa")), "{:?}", a);
    }

    #[test]
    fn recent_is_symmetric() {
        assert!(is_recent(100.0, 105.0, 10.0));
        assert!(!is_recent(100.0, 115.0, 10.0));
        assert!(!is_recent(9_999_999_999.0, 100.0, 10.0)); // ahead of the clock
        assert!(!is_recent(f64::INFINITY, 100.0, 10.0));
        assert!(!is_recent(100.0, 100.0, 0.0)); // --proc-max-age 0: never
        assert_eq!(event_time("inf:2"), f64::INFINITY);
        assert_eq!(event_time("x"), 0.0);
    }
}
