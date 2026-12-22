//! The return probes on readline() (lib: tracefs) and the lines of its trace_pipe.
//! Sources: https://docs.kernel.org/trace/uprobetracer.html, https://docs.kernel.org/trace/ftrace.html.

use std::io;
use auditd_modular::tracefs::Tracefs;
use regex::bytes::Regex;

/// The probes' group (uprobe_events "r:GROUP/EVENT") and the instance's name.
const GROUP: &str = "auditd_modular_shellwatch";
const INSTANCE: &str = "auditd-modular-shellwatch";

pub(crate) fn open() -> io::Result<Tracefs> {
    Tracefs::open("uprobe_events", GROUP, INSTANCE)
}

/// A return probe on PATH at OFFSET that records the returned line (readline's char *).
pub(crate) fn add_probe(t: &Tracefs, event: &str, path: &str, off: u64) -> io::Result<()> {
    t.define(&format!("r:{}/{} {}:0x{:x} line=+0($retval):string\n", GROUP, event, path, off))
}

/// One probe hit: the process and the line it read.
#[derive(Debug, PartialEq)]
pub(crate) struct Hit {
    pub(crate) pid: u32,
    pub(crate) line: Vec<u8>,
}

fn header() -> &'static Regex {
    static R: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    // "<comm>-<pid> [cpu] <flags> <seconds>: <event>: (0x... <- 0x...) line=" (comm may hold spaces and "-")
    R.get_or_init(|| Regex::new(r"(?m)^ *.{0,64}?-(\d+) +(?:\( *[0-9-]+\) +)?\[\d+\] +\S+ +\d+\.\d+: \w+: \(0x[0-9a-f]+ <- 0x[0-9a-f]+\) line=").unwrap())
}

/// The hits in `data` and how many bytes they used. A line may hold newlines (pasted text): a hit runs to the next
/// header. With `at_end`, the last hit ends where `data` ends (ftrace hands out whole entries per read); else it is
/// left for more data. A line the probe could not read ("(fault)", readline's NULL at end of input) is skipped.
pub(crate) fn parse_records(data: &[u8], at_end: bool) -> (Vec<Hit>, usize) {
    let heads: Vec<(usize, usize, u32)> = header().captures_iter(data).filter_map(|c| {
        let m = c.get(0)?;
        let pid = std::str::from_utf8(c.get(1)?.as_bytes()).ok()?.parse().ok()?;
        Some((m.start(), m.end(), pid))
    }).collect();
    let mut out = Vec::new();
    let mut used = 0;
    for (i, &(_, vstart, pid)) in heads.iter().enumerate() {
        let end = match heads.get(i + 1) {
            Some(&(next, _, _)) => next,
            None if at_end => data.len(),
            None => break,
        };
        let mut v = &data[vstart..end];
        while v.last() == Some(&b'\n') {
            v = &v[..v.len() - 1];
        }
        if v.len() >= 2 && v[0] == b'"' && v[v.len() - 1] == b'"' {
            out.push(Hit { pid, line: v[1..v.len() - 1].to_vec() });
        }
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
        let d = b"           <...>-68982   [001] DBZff  8861.486565: bash_0: (0x5f16686f3b56 <- 0x5f16687c1e20) line=\" echo hidden\"\n            bash-68982   [001] DBZff  8861.790356: bash_0: (0x5f16686f3b56 <- 0x5f16687c1e20) line=\"unset HISTFILE\"\n";
        let (h, used) = parse_records(d, true);
        assert_eq!(h, vec![Hit { pid: 68982, line: b" echo hidden".to_vec() }, Hit { pid: 68982, line: b"unset HISTFILE".to_vec() }]);
        assert_eq!(used, d.len());
        // quotes inside, a pasted newline, a comm with a space and a dash, a fault
        let d = b" my sh-ell-7 [000] ..... 1.5: bash_1: (0x1 <- 0x2) line=\"echo \"a\" b\nid\"\n  bash-8 [002] d.... 2.000001: bash_0: (0x1 <- 0x2) line=(fault)\n";
        let (h, _) = parse_records(d, true);
        assert_eq!(h, vec![Hit { pid: 7, line: b"echo \"a\" b\nid".to_vec() }]);
        // not at the end: the last hit waits for more
        let (h, used) = parse_records(d, false);
        assert_eq!(h.len(), 1);
        assert!(used < d.len() && d[used..].starts_with(b"  bash-8"));
        assert_eq!(parse_records(b"CPU:1 [LOST 3 EVENTS]\n", true), (vec![], 22));
    }
}
