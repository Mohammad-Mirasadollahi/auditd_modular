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
//!
//! What is common and only gives a meaning to something else (s_open, s_conn, new processes, ports) goes into a buffer of its own, which is
//! read once a second or when what was heard needs it (GROUPS). The other one is read at once: a program that hides may be gone a moment
//! after its start.
//! Sources: https://docs.kernel.org/trace/kprobetrace.html ("BTF arguments"), https://docs.kernel.org/trace/events.html (filters),
//! device numbers https://www.kernel.org/doc/Documentation/admin-guide/devices.txt, tracepoints
//! https://github.com/torvalds/linux/blob/master/include/trace/events/tcp.h and sock.h. The kernel functions are inferred from its source
//! (fs/read_write.c, security/security.c, net/ipv4/tcp_output.c, kernel/time/hrtimer.c, fs/char_dev.c, block/fops.c
//! https://github.com/torvalds/linux).

use std::net::IpAddr;
use std::time::{Duration, Instant};
use auditd_modular::ring::{self, kind, thread, Field, Format, Ring};
use auditd_modular::starts::{Births, Did, Execs, STARTS_KB};
use auditd_modular::tracefs::Tracefs;

/// (probes, instance): read at once; read later
const GROUPS: [(&str, &str); 2] = [("auditd_modular_stealthwatch", "auditd-modular-stealthwatch"), ("auditd_modular_stealthwatch_later", "auditd-modular-stealthwatch-later")];
const NOW: usize = 0;
const LATER: usize = 1;
/// misc device 232 (devices.txt: 10 = /dev/kvm)
pub(crate) const KVM: u32 = 10 << 20 | 232;
/// 90 char: memory technology devices (flash)
const MTD: u32 = 90;
/// HRTIMER_MODE_REL (linux/hrtimer.h): the time is a span; without it a point in time of a clock
const REL: u64 = 1;
/// The clocks a thread can sleep by (linux/time.h)
const CLOCKS: [libc::clockid_t; 4] = [libc::CLOCK_REALTIME, libc::CLOCK_MONOTONIC, libc::CLOCK_BOOTTIME, libc::CLOCK_TAI];

const REGULAR: &str = "im & 0x8000 && !(im & 0x4000)";

/// `own`: the threads of Laurel and of this project's programs. Laurel opens the program of each audit event. None of them writes
/// programs. Leaving an open out never hides anything: a program made by a process whose opens are not known is told as decoded or
/// dropped, not as copied.
fn open_filter(own: &[i32]) -> String {
    // 0x20 (__FMODE_EXEC) in the flags of the open file: opened by execve(2) (fs/exec.c, do_open_execat())
    let mut f = format!("mode & 1 && !(flags & 0x20) && im & 0x49 && {} && !(name ~ \"*.so*\")", REGULAR);
    own.iter().for_each(|t| f += &format!(" && common_pid != {}", t));
    f
}

/// Connections of the host with itself (127.0.0.0/8) are no knocks (knock.rs). The filter takes the four bytes of the address as a number,
/// and "&" there asks whether one of the bits is set. IPv6 has no such range but ::1, which knock.rs leaves out.
fn not_loopback() -> String {
    let first = if cfg!(target_endian = "big") { 24 } else { 0 };
    let is = |bit: u32| format!("daddr & {:#x}", 1u32 << (first + bit));
    format!(" && !(family == 2 && {} && !({}))", (0..7).map(is).collect::<Vec<_>>().join(" && "), is(7))
}

/// What happened.
#[derive(Debug, PartialEq)]
pub(crate) enum What {
    /// a process or thread was made, or a program was started
    Did(Did),
    /// an executable file was opened for reading
    Read,
    Connected,
    /// a program was written into this file
    Wrote { file: (u32, u64) },
    /// a sleep of so many nanoseconds
    Sleep { ns: u64 },
    Device { rdev: u32 },
    Disk { rdev: u32 },
    /// something from another address came to a port of this host
    Port { from: IpAddr, port: u16, refused: bool },
}

#[derive(Debug, PartialEq)]
pub(crate) struct Event {
    /// nanoseconds of CLOCK_MONOTONIC
    pub(crate) at: u64,
    pub(crate) tid: i32,
    pub(crate) what: What,
}

/// How to read one kind of event: the places of its fields.
enum Reader {
    Write { ino: Field, dev: Field },
    Read,
    Connected,
    Sleep { ns: Field, mode: Field, clock: Field },
    Device { rdev: Field },
    Disk { rdev: Field },
    Reset { own: Field, other: Field },
    Came { family: Field, v4: Field, v6: Field, port: Field },
}

fn now(clock: libc::clockid_t) -> u64 {
    let mut t: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(clock, &mut t) };
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

/// A sockaddr_in or sockaddr_in6 in an event.
fn address(b: &[u8]) -> Option<(IpAddr, u16)> {
    let port = u16::from_be_bytes(b.get(2..4)?.try_into().ok()?);
    let a: IpAddr = match i32::from(u16::from_ne_bytes(b.get(..2)?.try_into().ok()?)) {
        libc::AF_INET => <[u8; 4]>::try_from(b.get(4..8)?).ok()?.into(),
        libc::AF_INET6 => <[u8; 16]>::try_from(b.get(8..24)?).ok()?.into(),
        _ => return None,
    };
    Some((a.to_canonical(), port))
}

impl Reader {
    fn of(event: &str, f: &Format) -> Option<Reader> {
        let g = |n: &str| f.field(n);
        Some(match event {
            "s_write" => Reader::Write { ino: g("ino")?, dev: g("dev")? },
            "s_open" => Reader::Read,
            "s_conn" => Reader::Connected,
            "s_sleep" => Reader::Sleep { ns: g("ns")?, mode: g("mode")?, clock: g("clock")? },
            "s_dev" => Reader::Device { rdev: g("rdev")? },
            "s_disk" => Reader::Disk { rdev: g("rdev")? },
            "tcp/tcp_send_reset" => Reader::Reset { own: g("saddr")?, other: g("daddr")? },
            _ => Reader::Came { family: g("family")?, v4: g("daddr")?, v6: g("daddr_v6")?, port: g("sport")? },
        })
    }

    fn read(&self, at: u64, e: &[u8]) -> Option<What> {
        Some(match self {
            Reader::Write { ino, dev } => What::Wrote { file: (dev.num(e) as u32, ino.num(e)) },
            Reader::Read => What::Read,
            Reader::Connected => What::Connected,
            Reader::Sleep { ns, mode, clock } if mode.num(e) & REL == 0 => {
                // until a point in time of its clock, which was then so much ahead of the clock of the events
                let c = clock.num(e) as libc::clockid_t;
                What::Sleep { ns: ns.num(e).saturating_sub((at + now(c)).saturating_sub(now(libc::CLOCK_MONOTONIC))) }
            }
            Reader::Sleep { ns, .. } => What::Sleep { ns: ns.num(e) },
            Reader::Device { rdev } => What::Device { rdev: rdev.num(e) as u32 },
            Reader::Disk { rdev } => What::Disk { rdev: rdev.num(e) as u32 },
            // the event names the answer: the packet that is refused came from "daddr". Before Linux 6.10 these were 4 bytes of an address
            // and told only when there was a socket
            Reader::Reset { own, other } => What::Port { from: address(other.bytes(e))?.0, port: address(own.bytes(e))?.1, refused: true },
            Reader::Came { family, v4, v6, port } => {
                let from: IpAddr = if family.num(e) == libc::AF_INET as u64 { <[u8; 4]>::try_from(v4.bytes(e)).ok()?.into() } else { <[u8; 16]>::try_from(v6.bytes(e)).ok()?.into() };
                What::Port { from: from.to_canonical(), port: port.num(e) as u16, refused: false }
            }
        })
    }
}

struct Side {
    t: Tracefs,
    ring: Ring,
    readers: Vec<(u16, Reader)>,
    execs: Option<Execs>,
    births: Option<Births>,
}

impl Side {
    fn open(which: usize) -> std::io::Result<Side> {
        let t = Tracefs::open("dynamic_events", GROUPS[which].0, GROUPS[which].1)?;
        if which == NOW {
            t.at_least(STARTS_KB);
        }
        match t.clock("mono").and_then(|_| t.ring(if which == NOW { 0 } else { 50 })) {
            Ok(ring) => Ok(Side { t, ring, readers: Vec::new(), execs: None, births: None }),
            Err(e) => {
                t.close();
                Err(e)
            }
        }
    }

    fn probe(&mut self, event: &'static str, form: &str, filter: &str) -> std::io::Result<()> {
        self.t.define(&format!("p:{}/{} {}\n", self.t.group(), event, form))?;
        let f = self.t.format(event)?;
        self.readers.push((f.id, Reader::of(event, &f).ok_or_else(|| std::io::Error::other("fields"))?));
        if !filter.is_empty() {
            self.t.filter(event, filter)?;
        }
        self.t.enable_one(event)
    }

    /// An event of the kernel's own.
    fn system(&mut self, event: &str, filter: &str) -> std::io::Result<()> {
        let f = self.t.format_system(event)?;
        let r = Reader::of(event, &f).ok_or_else(|| std::io::Error::other("fields"))?;
        if !filter.is_empty() {
            self.t.filter_system(event, filter)?;
        }
        self.t.enable_system(event)?;
        self.readers.push((f.id, r));
        Ok(())
    }

    fn take(&mut self, out: &mut Vec<Event>) {
        self.ring.read();
        for (at, e) in self.ring.events() {
            let id = kind(e);
            let what = match self.readers.iter().find(|r| r.0 == id) {
                Some((_, r)) => r.read(at, e),
                None => self.execs.as_mut().and_then(|x| x.read(at, e)).map(|b| Did::Exec(Box::new(b))).or_else(|| self.births.as_ref()?.read(at, e)).map(What::Did),
            };
            out.extend(what.map(|what| Event { at, tid: thread(e), what }));
        }
    }

    fn close(&mut self) {
        // an open buffer holds its instance
        self.ring.close();
        self.t.close();
    }
}

pub(crate) struct Kernel {
    sides: [Side; 2],
    pub(crate) missing: Vec<&'static str>,
    delay_ns: u64,
    own: Vec<i32>,
    followed: Instant,
}

impl Kernel {
    pub(crate) fn open(delay: u64) -> std::io::Result<Kernel> {
        let first = Side::open(NOW)?;
        let sides = match Side::open(LATER) {
            Ok(s) => [first, s],
            Err(e) => {
                let mut first = first;
                first.close();
                return Err(e);
            }
        };
        let mut k = Kernel { sides, missing: Vec::new(), delay_ns: delay * 1_000_000_000, own: Vec::new(), followed: Instant::now() };
        let file = "im=file->f_inode->i_mode:x16";
        // "\x7fELF" as the first bytes of what is written; the loader and other readers of libraries are left out by the name of the file
        let list: [(usize, &'static str, String, String); 6] = [
            (NOW, "s_write", format!("vfs_write magic=+u0(buf):x32 n=count:u64 ino=file->f_inode->i_ino:u64 dev=file->f_inode->i_sb->s_dev:u32 {}", file),
             format!("magic == {:#x} && n >= 52 && {}", u32::from_ne_bytes(*b"\x7fELF"), REGULAR)),
            (LATER, "s_open", format!("security_file_open mode=file->f_mode:x32 flags=file->f_flags:x32 {} name=+0(+40(file->f_path.dentry)):string", file), open_filter(&[])),
            (LATER, "s_conn", "tcp_connect sk=$arg1:x64".into(), String::new()),
            (NOW, "s_sleep", "hrtimer_nanosleep ns=rqtp:s64 mode=mode:u32 clock=clockid:s32".into(), k.sleep_filter()),
            (NOW, "s_dev", "chrdev_open rdev=inode->i_rdev:u32".into(), format!("rdev == {} || (rdev >= {} && rdev < {})", KVM, MTD << 20, (MTD + 1) << 20)),
            (NOW, "s_disk", "blkdev_open rdev=inode->i_rdev:u32 mode=filp->f_mode:x32".into(), "mode & 2".into()),
        ];
        let all = list.len();
        for (side, event, form, filter) in list {
            if k.sides[side].probe(event, &form, &filter).is_err() {
                k.missing.push(event);
            }
        }
        if k.missing.len() == all {
            k.close();
            return Err(std::io::Error::other("no probe: arguments by name need kernel 6.6 with BTF"));
        }
        k.sides[NOW].execs = Execs::on(&k.sides[NOW].t).ok();
        k.sides[LATER].births = Births::on(&k.sides[LATER].t).ok();
        k.missing.extend([("exec", k.sides[NOW].execs.is_none()), ("task", k.sides[LATER].births.is_none())].iter().filter(|x| x.1).map(|x| x.0));
        // TCP_SYN_RECV (3) to TCP_ESTABLISHED (1): a connection that came in (include/net/tcp_states.h)
        let l = &mut k.sides[LATER];
        let came = "protocol == 6 && oldstate == 3 && newstate == 1";
        // a refused packet belongs to no socket, or to one that listens (TCP_LISTEN, 10): the reset of a connection has another
        let refused = |l: &mut Side| ["skaddr == 0 || state == 10", "skaddr == 0", ""].iter().fold(Err(std::io::ErrorKind::Other.into()), |r: std::io::Result<()>, f| r.or_else(|_| l.system("tcp/tcp_send_reset", f)));
        if l.system("sock/inet_sock_set_state", &format!("{}{}", came, not_loopback())).or_else(|_| l.system("sock/inet_sock_set_state", came)).and_then(|_| refused(l)).is_err() {
            k.missing.push("ports");
        }
        Ok(k)
    }

    /// Waits for something that has to be looked at now, for a full buffer, or `ms`: whether everything should be read.
    pub(crate) fn wait(&mut self, ms: i32) -> bool {
        let [a, b] = &mut self.sides;
        ring::wait(&[], &mut [&mut a.ring, &mut b.ring], ms);
        b.ring.is_full()
    }

    /// What was heard at once. `rest()` has what the same processes did before.
    pub(crate) fn heard(&mut self) -> Vec<Event> {
        let mut out = Vec::new();
        self.sides[NOW].take(&mut out);
        out
    }

    /// To be called after heard(): then nothing is missing that happened before.
    pub(crate) fn rest(&mut self, heard: &mut Vec<Event>) {
        self.sides[LATER].take(heard);
        heard.sort_by_key(|e| e.at);
    }

    /// A sleep until a point in time: the filter compares with a time that moves on (follow()). It lets shorter ones through when it is
    /// old, never less.
    fn sleep_filter(&self) -> String {
        let all: Vec<String> = CLOCKS.iter().map(|c| format!("(clock == {} && ns >= {})", c, now(*c).saturating_add(self.delay_ns))).collect();
        format!("(mode & {} && ns >= {}) || (!(mode & {}) && ({}))", REL, self.delay_ns, REL, all.join(" || "))
    }

    /// Each filter that is written stops the other CPUs for a moment: not more often than needed.
    pub(crate) fn follow(&mut self, own: &[i32]) {
        if self.own != own && !self.missing.contains(&"s_open") && self.sides[LATER].t.filter("s_open", &open_filter(own)).is_ok() {
            self.own = own.to_vec();
        }
        if self.followed.elapsed() >= Duration::from_nanos(self.delay_ns / 6 * 5) && !self.missing.contains(&"s_sleep") {
            self.followed = Instant::now();
            let _ = self.sides[NOW].t.filter("s_sleep", &self.sleep_filter());
        }
    }

    /// Whether events were lost since the last call: seen when the buffers are read.
    pub(crate) fn missed(&mut self) -> bool {
        self.sides.iter_mut().fold(false, |m, s| s.ring.missed() || m)
    }

    pub(crate) fn overruns(&self) -> u64 {
        self.sides.iter().map(|s| s.t.overruns()).sum()
    }

    pub(crate) fn close(&mut self) {
        self.sides.iter_mut().for_each(|s| s.close());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whose_opens_are_left_out() {
        assert!(open_filter(&[]).ends_with("!(name ~ \"*.so*\")") && open_filter(&[7, 8]).ends_with(" && common_pid != 7 && common_pid != 8"));
    }

    fn format(id: u16, fields: &[(&str, usize, usize)]) -> Format {
        let f: String = fields.iter().map(|(n, o, s)| format!("\tfield:{};\toffset:{};\tsize:{};\tsigned:0;\n", n, o, s)).collect();
        Format::parse(&format!("name: x\nID: {}\nformat:\n{}", id, f)).unwrap()
    }

    #[test]
    fn ports() {
        // lab, kernel 7.0
        let f = format(1731, &[("__u8 saddr[28]", 32, 28), ("__u8 daddr[28]", 60, 28)]);
        let side = |family: i32, port: u16, a: &[u8]| {
            let mut b = [&(family as u16).to_ne_bytes()[..], &port.to_be_bytes(), if family == libc::AF_INET { &[] } else { &[0; 4] }, a].concat();
            b.resize(28, 0);
            b
        };
        let reset = |own: Vec<u8>, other: Vec<u8>| Reader::of("tcp/tcp_send_reset", &f).unwrap().read(1, &[vec![0; 32], own, other].concat());
        let from = |a: &str, port, refused| Some(What::Port { from: a.parse().unwrap(), port, refused });
        assert_eq!(reset(side(2, 9, &[192, 0, 2, 1]), side(2, 33116, &[192, 0, 2, 7])), from("192.0.2.7", 9, true));
        let v6 = |a: &str| a.parse::<std::net::Ipv6Addr>().unwrap().octets();
        assert_eq!(reset(side(10, 80, &v6("2001:db8::1")), side(10, 5, &v6("2001:db8::7"))), from("2001:db8::7", 80, true));
        assert_eq!(reset(side(10, 80, &v6("::ffff:192.0.2.1")), side(10, 5, &v6("::ffff:192.0.2.7"))), from("192.0.2.7", 80, true));
        assert_eq!(reset(vec![0; 28], vec![0; 28]), None);
        // the form of older kernels
        let old = format(9, &[("__u8 saddr[4]", 32, 4), ("__u8 daddr[4]", 36, 4)]);
        assert_eq!(Reader::of("tcp/tcp_send_reset", &old).unwrap().read(1, &[2; 40]), None);
        let f = format(1738, &[("__u16 sport", 24, 2), ("__u16 family", 28, 2), ("__u8 daddr[4]", 36, 4), ("__u8 daddr_v6[16]", 56, 16)]);
        let came = |family: u16| {
            let mut e = vec![0; 72];
            e[24..26].copy_from_slice(&22u16.to_ne_bytes());
            e[28..30].copy_from_slice(&family.to_ne_bytes());
            e[36..40].copy_from_slice(&[192, 0, 2, 7]);
            e[56..72].copy_from_slice(&v6("2001:db8::7"));
            Reader::of("sock/inet_sock_set_state", &f).unwrap().read(1, &e)
        };
        assert_eq!((came(2), came(10)), (from("192.0.2.7", 22, false), from("2001:db8::7", 22, false)));
    }

    #[test]
    fn sleeps() {
        let f = format(7, &[("s64 ns", 8, 8), ("u32 mode", 16, 4), ("s32 clock", 20, 4)]);
        let s = |at: u64, ns: u64, mode: u32, clock: i32| {
            let e = [&[0; 8][..], &ns.to_ne_bytes(), &mode.to_ne_bytes(), &clock.to_ne_bytes()].concat();
            let Some(What::Sleep { ns }) = Reader::of("s_sleep", &f).unwrap().read(at, &e) else { panic!() };
            (ns as f64 / 1e9).round() as u64
        };
        assert_eq!((s(5, 90_000_000_000, 1, 0), s(1_000_000_000_000, 1_075_000_000_000, 0, 1)), (90, 75));
        // told two seconds late, by the time of the day
        let at = now(libc::CLOCK_MONOTONIC) - 2_000_000_000;
        assert_eq!(s(at, now(libc::CLOCK_REALTIME) + 58_000_000_000, 0, 0), 60);
    }
}
