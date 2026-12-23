//! The kernel's side: probes on what a concealed program cannot avoid, with filters in the kernel. No command and no system call number
//! plays a part in it.
//!
//! | event | what |
//! | :--- | :--- |
//! | s_write | a program (ELF header) is written into a file |
//! | s_open | a file that may be executed is opened for reading: what is written next may be a copy of it |
//! | s_conn | a process connects somewhere: what it writes next may come from there |
//! | s_sleep | a thread goes to sleep for longer than the limit |
//! | s_dev | a firmware flash device (MTD) or /dev/kvm is opened, under any name |
//! | s_disk | a disk is opened for writing as a device, past its file system |
//!
//! And two events of the kernel's own: a TCP packet to a closed port was refused, a TCP connection came in (port knocking).
//! Sources: https://docs.kernel.org/trace/kprobetrace.html ("BTF arguments"), https://docs.kernel.org/trace/events.html (filters),
//! device numbers https://www.kernel.org/doc/Documentation/admin-guide/devices.txt, tracepoints
//! https://github.com/torvalds/linux/blob/master/include/trace/events/tcp.h and sock.h. The kernel functions are inferred from its source
//! (fs/read_write.c, security/security.c, net/ipv4/tcp_output.c, kernel/time/hrtimer.c, fs/char_dev.c, block/fops.c
//! https://github.com/torvalds/linux).

use std::net::IpAddr;
use auditd_modular::tracefs::{Births, Tracefs};
use regex::bytes::Regex;

const GROUP: &str = "auditd_modular_stealthwatch";
const INSTANCE: &str = "auditd-modular-stealthwatch";
/// misc device 232 (devices.txt: 10 = /dev/kvm)
pub(crate) const KVM: u32 = 10 << 20 | 232;
/// 90 char: memory technology devices (flash)
const MTD: u32 = 90;
/// HRTIMER_MODE_REL (linux/hrtimer.h): the time is a span; without it a point in time
const REL: u64 = 1;

const REGULAR: &str = "im & 0x8000 && !(im & 0x4000)";

/// `own`: the threads of Laurel and of this project's programs. Laurel opens the program of each audit event, which would wake this
/// watcher for every event of the host. None of them writes programs. Leaving an open out never hides anything: a program made by a
/// process whose opens are not known is told as decoded or dropped, not as copied.
fn open_filter(own: &[i32]) -> String {
    let mut f = format!("mode & 1 && !(mode & 0x20) && im & 0x49 && {} && !(name ~ \"*.so*\")", REGULAR);
    own.iter().for_each(|t| f += &format!(" && common_pid != {}", t));
    f
}

/// One line of the trace: thread, event, its fields.
#[derive(Debug, PartialEq)]
pub(crate) struct Line {
    pub(crate) tid: i32,
    pub(crate) event: String,
    fields: Vec<(String, String)>,
}

impl Line {
    pub(crate) fn text(&self, k: &str) -> &str {
        self.fields.iter().find(|f| f.0 == k).map_or("", |f| &f.1)
    }
    pub(crate) fn num(&self, k: &str) -> u64 {
        let v = self.text(k);
        v.strip_prefix("0x").map_or_else(|| v.parse().or_else(|_| v.parse::<i64>().map(|n| n as u64)), |h| u64::from_str_radix(h, 16)).unwrap_or(0)
    }
}

/// The lines of this watcher's probes. A comm can hold any character but a newline breaks a line: such a line is skipped.
pub(crate) fn parse(data: &[u8]) -> Vec<Line> {
    static R: std::sync::OnceLock<(Regex, Regex, Regex)> = std::sync::OnceLock::new();
    let (any, line, field) = R.get_or_init(|| {
        (Regex::new(r"(?-u): (?:s_\w+: \(|tcp_send_reset: |inet_sock_set_state: )").unwrap(),
         Regex::new(r"(?m-u)^ *.{0,64}?-(\d+) +(?:\( *[0-9-]+\) +)?\[\d+\] +\S+ +\d+\.\d+: (?:(s_\w+): \([^)]*\)|(tcp_send_reset|inet_sock_set_state):) (.*)$").unwrap(),
         Regex::new(r"(?-u)(\w+)=(\S*)").unwrap())
    });
    if !any.is_match(data) {
        return Vec::new();
    }
    line.captures_iter(data).filter_map(|c| {
        let s = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        Some(Line { tid: std::str::from_utf8(&c[1]).ok()?.parse().ok()?, event: s(c.get(2).or(c.get(3))?.as_bytes()),
                    fields: field.captures_iter(&c[4]).map(|f| (s(&f[1]), s(&f[2]))).collect() })
    }).collect()
}

/// "192.0.2.1:22", "[2001:db8::1]:22"
pub(crate) fn address(s: &str) -> Option<(IpAddr, u16)> {
    let (a, p) = s.rsplit_once(':')?;
    Some((a.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().ok()?.to_canonical(), p.parse().ok()?))
}

/// What happened to a port of this host: (the other side, the port, it was refused).
pub(crate) fn port(l: &Line) -> Option<(IpAddr, u16, bool)> {
    if l.event == "tcp_send_reset" {
        // the packet that is refused came from "dest": the event names the answer
        return Some((address(l.text("dest"))?.0, address(l.text("src"))?.1, true));
    }
    let v4 = l.text("family") == "AF_INET";
    let from: IpAddr = l.text(if v4 { "daddr" } else { "daddrv6" }).parse().ok()?;
    Some((from.to_canonical(), l.text("sport").parse().ok()?, false))
}

/// Seconds that a sleep lasts from now on, rounded: the line is read some moments after the start of an absolute one.
pub(crate) fn seconds(l: &Line, monotonic_ns: u64) -> u64 {
    let ns = l.num("ns");
    (if l.num("mode") & REL != 0 { ns } else { ns.saturating_sub(monotonic_ns) } + 500_000_000) / 1_000_000_000
}

pub(crate) fn monotonic_ns() -> u64 {
    let mut t: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) };
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

pub(crate) struct Kernel {
    t: Tracefs,
    pub(crate) pipe: i32,
    pub(crate) missing: Vec<&'static str>,
    delay_ns: u64,
    own: Vec<i32>,
    pub(crate) births: Option<Births>,
}

impl Kernel {
    pub(crate) fn open(delay: u64) -> std::io::Result<Kernel> {
        let t = Tracefs::open("dynamic_events", GROUP, INSTANCE)?;
        t.wake_at_once();
        let mut k = Kernel { t, pipe: -1, missing: Vec::new(), delay_ns: delay * 1_000_000_000, own: Vec::new(), births: None };
        let file = "ino=file->f_inode->i_ino:u64 dev=file->f_inode->i_sb->s_dev:u32 im=file->f_inode->i_mode:x16";
        // "\x7fELF" as the first bytes of what is written; the loader and other readers of libraries are left out by the name of the file
        let list: [(&'static str, String, String); 6] = [
            ("s_write", format!("vfs_write magic=+u0(buf):x32 n=count:u64 {}", file), format!("magic == {:#x} && n >= 52 && {}", u32::from_ne_bytes(*b"\x7fELF"), REGULAR)),
            ("s_open", format!("security_file_open mode=file->f_mode:x32 {} name=+0(+40(file->f_path.dentry)):string", file),
             open_filter(&[])),
            ("s_conn", "tcp_connect sk=$arg1:x64".into(), String::new()),
            ("s_sleep", "hrtimer_nanosleep ns=rqtp:s64 mode=mode:u32".into(), k.sleep_filter()),
            ("s_dev", "chrdev_open rdev=inode->i_rdev:u32".into(), format!("rdev == {} || (rdev >= {} && rdev < {})", KVM, MTD << 20, (MTD + 1) << 20)),
            ("s_disk", "blkdev_open rdev=inode->i_rdev:u32 mode=filp->f_mode:x32".into(), "mode & 2".into()),
        ];
        let all = list.len();
        for (event, form, filter) in list {
            let ok = k.t.define(&format!("p:{}/{} {}\n", GROUP, event, form)).is_ok()
                && (filter.is_empty() || k.t.filter(event, &filter).is_ok()) && k.t.enable_one(event).is_ok();
            if !ok {
                k.missing.push(event);
            }
        }
        if k.missing.len() == all {
            k.t.close();
            return Err(std::io::Error::other("no probe: arguments by name need kernel 6.6 with BTF"));
        }
        let _ = k.t.enable_system("sched/sched_process_exec");
        match k.t.births() {
            Ok(b) => k.births = Some(b),
            Err(_) => k.missing.push("task"),
        }
        // TCP_SYN_RECV (3) to TCP_ESTABLISHED (1): a connection that came in (include/net/tcp_states.h)
        let sock = "sock/inet_sock_set_state";
        if k.t.filter_system(sock, "protocol == 6 && oldstate == 3 && newstate == 1").and_then(|_| k.t.enable_system(sock))
            .and_then(|_| k.t.enable_system("tcp/tcp_send_reset")).is_err() {
            k.missing.push("ports");
        }
        match k.t.pipe() {
            Ok(fd) => k.pipe = fd,
            Err(e) => {
                k.t.close();
                return Err(e);
            }
        }
        Ok(k)
    }

    /// A sleep until a point in time: the filter compares with a time that moves on (follow()).
    fn sleep_filter(&self) -> String {
        format!("(mode & 1 && ns >= {}) || (!(mode & 1) && ns >= {})", self.delay_ns, monotonic_ns() + self.delay_ns)
    }

    pub(crate) fn follow(&mut self, own: &[i32]) {
        if self.own != own && !self.missing.contains(&"s_open") && self.t.filter("s_open", &open_filter(own)).is_ok() {
            self.own = own.to_vec();
        }
        if !self.missing.contains(&"s_sleep") {
            let _ = self.t.filter("s_sleep", &self.sleep_filter());
        }
    }

    pub(crate) fn overruns(&self) -> u64 {
        self.t.overruns()
    }

    pub(crate) fn close(&self) {
        unsafe { libc::close(self.pipe) };
        self.t.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whose_opens_are_left_out() {
        assert!(open_filter(&[]).ends_with("!(name ~ \"*.so*\")") && open_filter(&[7, 8]).ends_with(" && common_pid != 7 && common_pid != 8"));
    }

    #[test]
    fn lines() {
        // lab, kernel 7.0
        let t = b"          base64-185646  [001] ...1. 20364.612624: s_write: (vfs_write+0x0/0x490) magic=0x464c457f n=3072 ino=20660 dev=42 im=0x81a4\n         a b-7  [001] ..s1. 20366.263754: tcp_send_reset: skbaddr=00000000b79e7bfe skaddr=0000000000000000 src=192.0.2.1:9 dest=192.0.2.7:33116 state=UNKNOWN reason=NO_SOCKET\n          <idle>-0  [000] ..s1. 5.5: inet_sock_set_state: family=AF_INET protocol=IPPROTO_TCP sport=22 dport=33116 saddr=192.0.2.1 daddr=192.0.2.7 saddrv6=::ffff:192.0.2.1 daddrv6=::ffff:192.0.2.7 oldstate=TCP_SYN_RECV newstate=TCP_ESTABLISHED\n  x-9 [000] ..... 1.5: sched_process_exec: filename=/tmp/a pid=9 old_pid=9\n";
        let l = parse(t);
        assert_eq!((l.len(), l[0].tid, l[0].event.as_str(), l[0].num("ino"), l[0].num("im")), (3, 185646, "s_write", 20660, 0x81a4));
        assert_eq!(port(&l[1]), Some(("192.0.2.7".parse().unwrap(), 9, true)));
        assert_eq!(port(&l[2]), Some(("192.0.2.7".parse().unwrap(), 22, false)));
        assert_eq!(address("[2001:db8::1]:80"), Some(("2001:db8::1".parse().unwrap(), 80)));
        let s = |t: &str| seconds(&parse(t.as_bytes())[0], 1_000_000_000_000);
        assert_eq!(s("x-1 [000] ..... 1.5: s_sleep: (hrtimer_nanosleep+0x0/0x110) ns=90000000000 mode=1"), 90);
        assert_eq!(s("x-1 [000] ..... 1.5: s_sleep: (hrtimer_nanosleep+0x0/0x110) ns=1075000000000 mode=0"), 75);
    }
}
