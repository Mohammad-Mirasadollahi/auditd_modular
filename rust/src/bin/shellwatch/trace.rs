//! tracefs: the return probes on readline() (uprobe_events), an ftrace instance of this watcher's own (its buffer
//! holds only these probes, and the system's main trace buffer is left alone), and its trace_pipe.
//! Sources: https://docs.kernel.org/trace/uprobetracer.html, https://docs.kernel.org/trace/ftrace.html.

use std::io::{self, Write};
use std::path::PathBuf;
use regex::bytes::Regex;

/// The probes' group (uprobe_events "r:GROUP/EVENT") and the instance's name.
pub(crate) const GROUP: &str = "auditd_modular_shellwatch";
const INSTANCE: &str = "auditd-modular-shellwatch";
/// Per CPU; lines are short and read as they come (ftrace's default for an instance is larger).
const BUFFER_KB: u32 = 256;

pub(crate) struct Tracefs {
    root: PathBuf,
}

impl Tracefs {
    /// tracefs (/sys/kernel/tracing, or under debugfs), the probes and instance a stopped watcher left removed, and a
    /// new instance.
    pub(crate) fn open() -> io::Result<Tracefs> {
        let root = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"].iter().map(PathBuf::from)
            .find(|p| p.join("uprobe_events").exists())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no uprobe_events in /sys/kernel/tracing"))?;
        let t = Tracefs { root };
        t.close();
        std::fs::create_dir(t.inst())?;
        let _ = std::fs::write(t.inst().join("buffer_size_kb"), BUFFER_KB.to_string());
        Ok(t)
    }

    fn inst(&self) -> PathBuf {
        self.root.join("instances").join(INSTANCE)
    }

    /// Appends to uprobe_events (never truncates it: that would remove every probe of the system).
    fn define(&self, line: &str) -> io::Result<()> {
        let mut f = std::fs::OpenOptions::new().append(true).open(self.root.join("uprobe_events"))?;
        f.write_all(line.as_bytes())
    }

    /// A return probe on PATH at OFFSET that records the returned line (readline's char *).
    pub(crate) fn add_probe(&self, event: &str, path: &str, off: u64) -> io::Result<()> {
        self.define(&format!("r:{}/{} {}:0x{:x} line=+0($retval):string\n", GROUP, event, path, off))
    }

    /// The probes on, in this instance only.
    pub(crate) fn enable(&self) -> io::Result<()> {
        std::fs::write(self.inst().join("events").join(GROUP).join("enable"), "1")
    }

    /// The instance's trace_pipe, non-blocking.
    pub(crate) fn pipe(&self) -> io::Result<i32> {
        let p = std::ffi::CString::new(self.inst().join("trace_pipe").as_os_str().as_encoded_bytes()).unwrap();
        let fd = unsafe { libc::open(p.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if fd < 0 { Err(io::Error::last_os_error()) } else { Ok(fd) }
    }

    /// Events the instance's buffer lost (per_cpu/cpuN/stats "overrun:").
    pub(crate) fn overruns(&self) -> u64 {
        let mut n = 0;
        if let Ok(d) = std::fs::read_dir(self.inst().join("per_cpu")) {
            for e in d.flatten() {
                if let Ok(s) = std::fs::read_to_string(e.path().join("stats")) {
                    n += s.lines().filter_map(|l| l.strip_prefix("overrun:")).filter_map(|v| v.trim().parse::<u64>().ok()).sum::<u64>();
                }
            }
        }
        n
    }

    /// Disables and removes this watcher's probes and instance (also those a killed watcher left).
    pub(crate) fn close(&self) {
        let inst = self.inst();
        if inst.exists() {
            let _ = std::fs::write(inst.join("events").join(GROUP).join("enable"), "0");
        }
        if let Ok(all) = std::fs::read_to_string(self.root.join("uprobe_events")) {
            for l in all.lines() {
                if let Some(name) = l.split_whitespace().next().and_then(|d| d.split_once(':')).map(|x| x.1) {
                    if name.starts_with(&format!("{}/", GROUP)) {
                        let _ = self.define(&format!("-:{}\n", name));
                    }
                }
            }
        }
        if inst.exists() {
            let _ = std::fs::remove_dir(&inst);
        }
    }
}

/// Reads what the pipe has, waiting up to `ms` for it: 0 when nothing came.
pub(crate) fn read_ready(fd: i32, buf: &mut [u8], ms: i32) -> io::Result<usize> {
    let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    let r = unsafe { libc::poll(&mut p, 1, ms) };
    if r <= 0 {
        return Ok(0); // timeout, or EINTR (a stop signal)
    }
    let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
    if n < 0 {
        let e = io::Error::last_os_error();
        return match e.raw_os_error() {
            Some(libc::EAGAIN) | Some(libc::EINTR) => Ok(0),
            _ => Err(e),
        };
    }
    Ok(n as usize)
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
