//! tracefs without eBPF: probes of a group of one's own (uprobe_events, kprobe_events, dynamic_events), an ftrace instance (its buffer
//! holds only these probes, and the system's main trace buffer is left alone), and its trace_pipe.
//! Sources: https://docs.kernel.org/trace/uprobetracer.html, https://docs.kernel.org/trace/kprobetrace.html,
//! https://docs.kernel.org/trace/ftrace.html ("instances", "buffer_percent").

use std::io::{self, Write};
use std::path::PathBuf;

/// Per CPU; lines are short and read as they come (ftrace's default for an instance is larger).
const BUFFER_KB: u32 = 256;

pub struct Tracefs {
    root: PathBuf,
    /// "uprobe_events", "kprobe_events", or "dynamic_events" (every kind, also probes on tracepoints)
    file: &'static str,
    group: &'static str,
    instance: &'static str,
}

impl Tracefs {
    /// tracefs (/sys/kernel/tracing, or under debugfs), the probes and instance a stopped watcher left removed, and a
    /// new instance.
    pub fn open(file: &'static str, group: &'static str, instance: &'static str) -> io::Result<Tracefs> {
        let root = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"].iter().map(PathBuf::from)
            .find(|p| p.join(file).exists())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no {} in /sys/kernel/tracing", file)))?;
        let t = Tracefs { root, file, group, instance };
        t.close();
        std::fs::create_dir(t.inst())?;
        let _ = std::fs::write(t.inst().join("buffer_size_kb"), BUFFER_KB.to_string());
        Ok(t)
    }

    fn inst(&self) -> PathBuf {
        self.root.join("instances").join(self.instance)
    }

    /// Wakes a reader at the first event, not when the buffer is half full (buffer_percent; absent in older kernels).
    pub fn wake_at_once(&self) {
        let _ = std::fs::write(self.inst().join("buffer_percent"), "0");
    }

    /// The clock of the instance's time stamps (ftrace.rst, "trace_clock").
    pub fn clock(&self, name: &str) -> io::Result<()> {
        std::fs::write(self.inst().join("trace_clock"), name)
    }

    /// One probe definition. Appends to the file (never truncates it: that would remove every probe of the system).
    pub fn define(&self, line: &str) -> io::Result<()> {
        let mut f = std::fs::OpenOptions::new().append(true).open(self.root.join(self.file))?;
        f.write_all(line.as_bytes())
    }

    /// The probes on, in this instance only.
    pub fn enable(&self) -> io::Result<()> {
        std::fs::write(self.inst().join("events").join(self.group).join("enable"), "1")
    }

    /// One probe of the group on, in this instance only.
    pub fn enable_one(&self, event: &str) -> io::Result<()> {
        std::fs::write(self.inst().join("events").join(self.group).join(event).join("enable"), "1")
    }

    pub fn disable_one(&self, event: &str) -> io::Result<()> {
        std::fs::write(self.inst().join("events").join(self.group).join(event).join("enable"), "0")
    }

    /// A condition the kernel checks before it writes an event (https://docs.kernel.org/trace/events.html, "Event filtering").
    pub fn filter(&self, event: &str, condition: &str) -> io::Result<()> {
        std::fs::write(self.inst().join("events").join(self.group).join(event).join("filter"), condition)
    }

    /// An event of the kernel's own on, in this instance only ("sched/sched_process_exec").
    pub fn enable_system(&self, event: &str) -> io::Result<()> {
        std::fs::write(self.inst().join("events").join(event).join("enable"), "1")
    }

    /// The condition of an event of the kernel's own, in this instance only.
    pub fn filter_system(&self, event: &str, condition: &str) -> io::Result<()> {
        std::fs::write(self.inst().join("events").join(event).join("filter"), condition)
    }

    /// Counts the hits of a probe for each thread in the kernel instead of a line for each
    /// (https://docs.kernel.org/trace/histogram.html). The probe itself stays off.
    pub fn count_by_thread(&self, event: &str) -> io::Result<()> {
        trigger(&self.inst().join("events").join(self.group).join(event), "hist:keys=common_pid:size=4096")
    }

    /// The counts since the last call: (thread, hits).
    pub fn take_counts(&self, event: &str) -> Vec<(i32, u64)> {
        let d = self.inst().join("events").join(self.group).join(event);
        let Ok(h) = std::fs::read_to_string(d.join("hist")) else { return Vec::new() };
        let _ = trigger(&d, "hist:keys=common_pid:size=4096:clear");
        parse_counts(&h)
    }

    /// Sums in the kernel, kept until clear_hist(): `spec` is a hist trigger without "hist:" ("keys=..:vals=..:size=N if ..").
    /// An event can have several.
    pub fn hist(&self, event: &str, spec: &str) -> io::Result<()> {
        trigger(&self.inst().join("events").join(self.group).join(event), &format!("hist:{}", spec))
    }

    /// Who made whom, for procs.rs: a line for each new process, and a table for new threads, which a server can make by the thousand:
    /// a line for each would wake every watcher each time (0.1 ms, lab), and only what a thread did that is gone needs it.
    pub fn births(&self) -> io::Result<Births> {
        self.define(&format!("t:{}/task task_newtask pid=task->pid:s32 flags=clone_flags:x64\n", self.group))?;
        let dir = self.inst().join("events").join(self.group).join("task");
        // a kernel without histograms tells the threads as lines too
        let table = trigger(&dir, THREADS).is_ok();
        if table && self.filter("task", "!(flags & 0x10000)").is_err() {
            let _ = trigger(&dir, &format!("!{}", THREADS));
        }
        self.enable_one("task")?;
        Ok(Births { dir })
    }

    /// The tables of all sums of an event, as text.
    pub fn read_hist(&self, event: &str) -> io::Result<String> {
        std::fs::read_to_string(self.inst().join("events").join(self.group).join(event).join("hist"))
    }

    pub fn clear_hist(&self, event: &str, spec: &str) -> io::Result<()> {
        let (table, cond) = spec.split_once(" if ").map_or((spec, String::new()), |(t, c)| (t, format!(" if {}", c)));
        trigger(&self.inst().join("events").join(self.group).join(event), &format!("hist:{}:clear{}", table, cond))
    }

    pub fn remove_hist(&self, event: &str, spec: &str) -> io::Result<()> {
        trigger(&self.inst().join("events").join(self.group).join(event), &format!("!hist:{}", spec))
    }

    /// The instance's trace_pipe, non-blocking.
    pub fn pipe(&self) -> io::Result<i32> {
        let p = std::ffi::CString::new(self.inst().join("trace_pipe").as_os_str().as_encoded_bytes()).unwrap();
        let fd = unsafe { libc::open(p.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if fd < 0 { Err(io::Error::last_os_error()) } else { Ok(fd) }
    }

    /// Events the instance's buffer lost (per_cpu/cpuN/stats "overrun:").
    pub fn overruns(&self) -> u64 {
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
    pub fn close(&self) {
        let inst = self.inst();
        if inst.exists() {
            let _ = std::fs::write(inst.join("events").join(self.group).join("enable"), "0");
            // a histogram holds its probe
            for e in std::fs::read_dir(inst.join("events").join(self.group)).into_iter().flatten().flatten() {
                for l in std::fs::read_to_string(e.path().join("trigger")).unwrap_or_default().lines().filter(|l| l.starts_with("hist:")) {
                    let _ = trigger(&e.path(), &format!("!{}", l.trim_end_matches(" [active]").trim_end_matches(" [paused]")));
                }
            }
        }
        if let Ok(all) = std::fs::read_to_string(self.root.join(self.file)) {
            // the last first: a probe on another probe (eprobe) holds that one
            for l in all.lines().collect::<Vec<_>>().into_iter().rev() {
                if let Some(name) = l.split_whitespace().next().and_then(|d| d.split_once(':')).map(|x| x.1) {
                    if name.starts_with(&format!("{}/", self.group)) {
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

/// CLONE_THREAD
const THREADS: &str = "hist:keys=pid,common_pid:size=8192 if flags & 0x10000";

pub struct Births {
    dir: PathBuf,
}

impl Births {
    /// The threads made since the last call: (thread, its maker).
    pub fn take(&self) -> Vec<(i32, i32)> {
        let v = parse_births(&std::fs::read_to_string(self.dir.join("hist")).unwrap_or_default());
        if !v.is_empty() {
            let _ = trigger(&self.dir, &THREADS.replace(" if ", ":clear if "));
        }
        v
    }
}

/// "{ pid:       4243, common_pid:       4242 } hitcount:          1"
fn parse_births(h: &str) -> Vec<(i32, i32)> {
    h.lines().filter_map(|l| {
        let (t, m) = l.strip_prefix("{ pid:")?.split_once('}')?.0.split_once(", common_pid:")?;
        Some((t.trim().parse().ok()?, m.trim().parse().ok()?))
    }).collect()
}

/// Reads what the pipe has, waiting up to `ms` for it: 0 when nothing came.
pub fn read_ready(fd: i32, buf: &mut [u8], ms: i32) -> io::Result<usize> {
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

/// Writes to an event's trigger file without truncating it: opened with O_TRUNC, it loses all its triggers.
fn trigger(event: &std::path::Path, text: &str) -> io::Result<()> {
    std::fs::OpenOptions::new().write(true).open(event.join("trigger"))?.write_all(text.as_bytes())
}

/// "{ common_pid:       4242 } hitcount:         12"
fn parse_counts(h: &str) -> Vec<(i32, u64)> {
    h.lines().filter_map(|l| {
        let (k, n) = l.strip_prefix("{ common_pid:")?.split_once("} hitcount:")?;
        Some((k.trim().parse().ok()?, n.trim().parse().ok()?))
    }).collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn counts() {
        let h = "# event histogram\n#\n# trigger info: hist:keys=common_pid:vals=hitcount:sort=hitcount:size=4096 [active]\n#\n\n{ common_pid:       4242 } hitcount:         12\n{ common_pid:          7 } hitcount:          1\n\nTotals:\n    Hits: 13\n";
        assert_eq!(super::parse_counts(h), [(4242, 12), (7, 1)]);
        // lab, kernel 7.0
        let h = "# trigger info: hist:keys=pid,common_pid:vals=hitcount:sort=hitcount:size=8192 if flags & 0x10000 [active]\n\n{ pid:       4243, common_pid:       4242 } hitcount:          1\n\nTotals:\n    Hits: 1\n";
        assert_eq!(super::parse_births(h), [(4243, 4242)]);
    }
}
