//! A process as the watchers write it in their records: read from /proc, untrusted text encoded as audit does.
//! Source: proc(5) https://man7.org/linux/man-pages/man5/proc.5.html.

use std::os::unix::fs::MetadataExt;
use crate::audit_text;

/// Untrusted text for a record; long text is cut (the kernel cuts a USER record at 8 560 bytes).
pub fn text(raw: &[u8]) -> String {
    const MAX: usize = 1024;
    if raw.len() <= MAX { audit_text(raw) } else { audit_text(&[&raw[..MAX - 3], b"..."].concat()) }
}

#[derive(Clone, Debug)]
pub struct Proc {
    pub pid: i32,
    pub ppid: i64,
    pub uid: i64,
    pub auid: String,
    pub ses: String,
    pub comm: Vec<u8>,
    pub exe: Vec<u8>,
    /// device and inode of the program file
    pub file: Option<(u64, u64)>,
    pub cmd: Vec<u8>,
    pub argv: Vec<String>,
    pub cwd: Option<Vec<u8>>,
    pub live: bool,
}

/// Device and inode of a file.
pub fn id_of(path: &str) -> Option<(u64, u64)> {
    std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

/// A small file of /proc, whole. These files give all they have in one read, and std::fs::read makes six system calls for one:
/// the watchers do this for every program that starts on the host.
pub fn small(path: &str) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).ok()?;
    let mut buf = [0u8; 4096];
    let n = f.read(&mut buf).ok()?;
    let mut out = buf[..n].to_vec();
    if n == buf.len() {
        f.read_to_end(&mut out).ok()?;
    }
    Some(out)
}

/// The name in /proc/PID/status: "\\n" and "\\\\" stand for a newline and a backslash (proc_pid_status(5)).
fn unescape(name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len());
    let mut it = name.iter().copied().peekable();
    while let Some(b) = it.next() {
        out.push(match (b, it.peek().copied()) {
            (b'\\', Some(b'n')) => { it.next(); b'\n' }
            (b'\\', Some(b'\\')) => { it.next(); b'\\' }
            _ => b,
        });
    }
    out
}

pub fn read_process(tid: i32) -> Option<Proc> {
    let status = small(&format!("/proc/{}/status", tid))?;
    let field = |k: &str| status.split(|b| *b == b'\n').find_map(|l| l.strip_prefix(k.as_bytes()))
        .and_then(|v| std::str::from_utf8(v).ok()).and_then(|v| v.split_whitespace().next()).and_then(|v| v.parse::<i64>().ok());
    let pid = field("Tgid:")? as i32;
    let p = format!("/proc/{}", pid);
    let id = |f: &str| match small(&format!("{}/{}", p, f)).and_then(|s| std::str::from_utf8(&s).ok()?.trim().parse::<u32>().ok()) {
        Some(u32::MAX) | None => "unset".to_string(),
        Some(n) => n.to_string(),
    };
    // the first line; of a thread it has the thread's name
    let comm = match status.split(|b| *b == b'\n').next().and_then(|l| l.strip_prefix(b"Name:\t")).filter(|_| pid == tid) {
        Some(n) => unescape(n),
        None => {
            let c = small(&format!("{}/comm", p)).unwrap_or_default();
            c.strip_suffix(b"\n").unwrap_or(&c).to_vec()
        }
    };
    let mut cmd = small(&format!("{}/cmdline", p)).unwrap_or_default();
    while cmd.last() == Some(&0) {
        cmd.pop();
    }
    let argv = cmd.split(|b| *b == 0).map(|a| String::from_utf8_lossy(a).into_owned()).collect();
    cmd.iter_mut().filter(|b| **b == 0).for_each(|b| *b = b' ');
    // a process that ended between two of these reads has no program any more: gone
    let exe = std::fs::read_link(format!("{}/exe", p)).ok()?.as_os_str().as_encoded_bytes().to_vec();
    Some(Proc { pid, ppid: field("PPid:").unwrap_or(-1), uid: field("Uid:").unwrap_or(-1), auid: id("loginuid"), ses: id("sessionid"), comm, exe,
                file: id_of(&format!("{}/exe", p)), cmd, argv,
                cwd: std::fs::read_link(format!("{}/cwd", p)).ok().map(|c| c.as_os_str().as_encoded_bytes().to_vec()), live: true })
}

impl Proc {
    pub fn fields(&self) -> String {
        let n = |v: i64| if self.live || v >= 0 { v.to_string() } else { "unknown".into() };
        format!("pid={} ppid={} uid={} auid={} ses={}", self.pid, n(self.ppid), n(self.uid), self.auid, self.ses)
    }
    pub fn names(&self) -> String {
        format!("state={} comm={} exe={} cmdline={}", if self.live { "live" } else { "gone" }, text(&self.comm), text(&self.exe), text(&self.cmd))
    }
    /// The same program doing the same: reported once in a while. Without a command line, two scripts of one interpreter
    /// look the same and one would hide the other: then each process is its own.
    pub fn same(&self) -> (Vec<u8>, Vec<u8>, i64) {
        if !self.live && self.argv.is_empty() {
            return (self.exe.clone(), self.pid.to_string().into_bytes(), -1);
        }
        (self.exe.clone(), self.cmd.clone(), self.uid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_as_proc_says() {
        assert_eq!(unescape(b"a\\nb\\\\n c"), b"a\nb\\n c");
        let me = std::process::id() as i32;
        let p = read_process(me).unwrap();
        let read = |f: &str| std::fs::read(format!("/proc/{}/{}", me, f)).unwrap();
        assert_eq!([&p.comm[..], b"\n"].concat(), read("comm"));
        assert_eq!(p.argv.join("\0") + "\0", String::from_utf8(read("cmdline")).unwrap());
        assert!(p.ppid > 0 && p.file.is_some() && p.cwd.is_some());
        // a thread: its process, with the name of the process
        let t = std::thread::Builder::new().name("other".into()).spawn(move || (unsafe { libc::gettid() }, read_process(unsafe { libc::gettid() }).unwrap())).unwrap().join().unwrap();
        assert!(t.0 != me && t.1.pid == me && t.1.comm == p.comm);
        // more than one read
        let long = "x".repeat(10_000);
        let mut c = std::process::Command::new("/usr/bin/bash").args(["-c", "read x; :", &long]).stdin(std::process::Stdio::piped()).spawn().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        let q = read_process(c.id() as i32).unwrap();
        let _ = c.kill();
        let _ = c.wait();
        assert_eq!((q.argv.len(), q.argv.last().unwrap().len()), (4, 10_000));
    }
}
