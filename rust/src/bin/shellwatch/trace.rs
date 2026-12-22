//! The probes on bash's functions (lib: tracefs) and the lines of its trace_pipe.
//! Sources: https://docs.kernel.org/trace/uprobetracer.html, https://docs.kernel.org/trace/ftrace.html.

use std::io;
use std::time::{Duration, SystemTime};
use auditd_modular::tracefs::Tracefs;
use regex::bytes::Regex;

/// The probes' group (uprobe_events "r:GROUP/EVENT") and the instance's name.
const GROUP: &str = "auditd_modular_shellwatch";
const INSTANCE: &str = "auditd-modular-shellwatch";

static MONO: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The wall clock time of a trace line; now when its clock is another one.
fn wall(secs: &[u8]) -> SystemTime {
    let now = SystemTime::now();
    if !MONO.load(std::sync::atomic::Ordering::Relaxed) {
        return now;
    }
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) };
    let mono = t.tv_sec as f64 + t.tv_nsec as f64 / 1e9;
    let then = std::str::from_utf8(secs).ok().and_then(|s| s.parse::<f64>().ok()).unwrap_or(mono);
    now.checked_sub(Duration::from_secs_f64((mono - then).clamp(0.0, 3600.0))).unwrap_or(now)
}

pub(crate) fn open() -> io::Result<Tracefs> {
    let t = Tracefs::open("uprobe_events", GROUP, INSTANCE)?;
    // CLOCK_MONOTONIC in each line (ftrace.rst, trace_clock): when a call was made, not when it was read
    MONO.store(t.clock("mono").is_ok(), std::sync::atomic::Ordering::Relaxed);
    Ok(t)
}

/// A probe on PATH at OFFSET: `args` as in history::FUNCTIONS. The registers of the first two arguments are those of the
/// System V ABI (x86_64) and of the AAPCS64 (aarch64).
pub(crate) fn add_probe(t: &Tracefs, event: &str, path: &str, off: u64, args: &str, ret: bool) -> io::Result<()> {
    let r = if cfg!(target_arch = "aarch64") { "%x0" } else { "%di" };
    t.define(&format!("{}:{}/{} {}:0x{:x} {}\n", if ret { "r" } else { "p" }, GROUP, event, path, off, args.replace("{0}", r)))
}

/// One call: the process, the function (the name in history::FUNCTIONS) and its text, if it has one that could be read.
#[derive(Debug)]
pub(crate) struct Hit {
    pub(crate) pid: u32,
    pub(crate) func: String,
    /// return probe: where the function was called, relative to its start; 0 otherwise
    pub(crate) site: i64,
    pub(crate) time: SystemTime,
    pub(crate) text: Option<Vec<u8>>,
}

fn header() -> &'static Regex {
    static R: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    // "<comm>-<pid> [cpu] <flags> <seconds>: <event>: (0x... <- 0x...) line=" (comm may hold spaces and "-"); a probe at
    // the start of a function has one address
    R.get_or_init(|| Regex::new(r"(?m)^ *.{0,64}?-(\d+) +(?:\( *[0-9-]+\) +)?\[\d+\] +\S+ +(\d+\.\d+): ([a-z]+)_\d+: \(0x([0-9a-f]+)(?: <- 0x([0-9a-f]+))?\)(?: (?:line|file)=)?").unwrap())
}

/// The hits in `data` and how many bytes they used. A line may hold newlines (pasted text): a hit runs to the next
/// header. With `at_end`, the last hit ends where `data` ends (ftrace hands out whole entries per read); else it is
/// left for more data. A text the probe could not read ("(fault)", readline's NULL at end of input) is None.
pub(crate) fn parse_records(data: &[u8], at_end: bool) -> (Vec<Hit>, usize) {
    let heads: Vec<(usize, usize, u32, String, i64, SystemTime)> = header().captures_iter(data).filter_map(|c| {
        let m = c.get(0)?;
        let pid = std::str::from_utf8(c.get(1)?.as_bytes()).ok()?.parse().ok()?;
        let addr = |n| c.get(n).and_then(|a| i64::from_str_radix(std::str::from_utf8(a.as_bytes()).ok()?, 16).ok());
        // "(where it returns to <- the function)"
        let site = match (addr(4), addr(5)) { (Some(a), Some(f)) => a - f, _ => 0 };
        Some((m.start(), m.end(), pid, String::from_utf8_lossy(c.get(3)?.as_bytes()).into_owned(), site, wall(c.get(2)?.as_bytes())))
    }).collect();
    let mut out = Vec::new();
    let mut used = 0;
    for (i, (_, vstart, pid, func, site, time)) in heads.iter().enumerate() {
        let end = match heads.get(i + 1) {
            Some(h) => h.0,
            None if at_end => data.len(),
            None => break,
        };
        let mut v = &data[*vstart..end];
        while v.last() == Some(&b'\n') {
            v = &v[..v.len() - 1];
        }
        let text = (v.len() >= 2 && v[0] == b'"' && v[v.len() - 1] == b'"').then(|| v[1..v.len() - 1].to_vec());
        out.push(Hit { pid: *pid, func: func.clone(), site: *site, time: *time, text });
        used = end;
    }
    if heads.is_empty() && at_end {
        used = data.len(); // nothing of ours (a "lost events" note): drop it
    }
    (out, used)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records() {
        // lab, kernel 7.0: two hits, the first one with the comm not known yet
        let d = b"           <...>-68982   [001] DBZff  8861.486565: rl_0: (0x5f16686f3b56 <- 0x5f16687c1e20) line=\" echo hidden\"\n            bash-68982   [001] DBZff  8861.790356: rl_0: (0x5f16686f3b56 <- 0x5f16687c1e20) line=\"unset HISTFILE\"\n";
        type Row = (u32, String, i64, Option<Vec<u8>>);
        let hit = |pid, func: &str, site, t: &str| -> Row { (pid, func.into(), site, (!t.is_empty()).then(|| t.as_bytes().to_vec())) };
        let rows = |h: Vec<Hit>| h.into_iter().map(|h| (h.pid, h.func, h.site, h.text)).collect::<Vec<Row>>();
        let (h, used) = parse_records(d, true);
        assert_eq!(rows(h), vec![hit(68982, "rl", 0x5f16686f3b56 - 0x5f16687c1e20, " echo hidden"), hit(68982, "rl", 0x5f16686f3b56 - 0x5f16687c1e20, "unset HISTFILE")]);
        assert_eq!(used, d.len());
        // quotes inside, a pasted newline, a comm with a space and a dash, a fault
        let d = b" my sh-ell-7 [000] ..... 1.5: rl_1: (0x1 <- 0x2) line=\"echo \"a\" b\nid\"\n  bash-8 [002] d.... 2.000001: rl_0: (0x1 <- 0x2) line=(fault)\n";
        let (h, _) = parse_records(d, true);
        assert_eq!(rows(h), vec![hit(7, "rl", -1, "echo \"a\" b\nid"), hit(8, "rl", -1, "")]);
        // calls: one address, with and without a text
        let c = b" bash-9 [000] ..... 1.5: clear_0: (0x1)\n bash-9 [000] ..... 1.6: trunc_0: (0x1) file=\"/dev/null\"\n";
        assert_eq!(rows(parse_records(c, true).0), vec![hit(9, "clear", 0, ""), hit(9, "trunc", 0, "/dev/null")]);
        // not at the end: the last hit waits for more
        let (h, used) = parse_records(d, false);
        assert_eq!(h.len(), 1);
        assert!(used < d.len() && d[used..].starts_with(b"  bash-8"));
        let (h, used) = parse_records(b"CPU:1 [LOST 3 EVENTS]\n", true);
        assert!(h.is_empty() && used == 22);
    }
}
