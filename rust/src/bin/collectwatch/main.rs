//! auditd-modular-collectwatch: programs that gather data on this host (ATT&CK TA0009), seen in the kernel, not in a command line.
//!
//! No audit rule can tell `tar` over a home directory from ten lines of code that do the same, and none knows a copied
//! device node or a password prompt. This watcher looks at what every tool has to do: the device it opens, the server it connects to,
//! the terminal it stops from echoing, the function it hooks, the files it opens and writes, the packets it makes. Probes through tracefs only
//! (no eBPF program, no compiler), with filters in the kernel (kernel.rs).
//!
//! USER records (EventIDs 160 to 165; docs/event-ids.md):
//!   DEVICE_OPEN what=keyboard|screen|microphone|camera|terminal device=.. [user_pid=..]      any program but the servers whose work it is
//!   SERVER_CONNECT what=display|sound socket=..                       a program of no package (screen, clipboard, keys, false windows)
//!   PASSWORD_PROMPT device=..                                         a program of no package reads lines that are not shown
//!   LIBRARY_HOOK file=.. offset=..                                    any program puts a uprobe on a program or library
//!   BULK_READ by=process|children files=N bytes=N example=..          private files within a minute
//!   MOUNT_READ kind=network|removable by=.. files=N mount=.. fs=..    files of a share, or the first of a removable disk
//!   FILES_COPIED by=.. files=N written=N to=..                        private files read and as many written
//!   ARCHIVE_WRITTEN format=.. file=.. size=N files=N bytes=N on=..    an archive, or random content, made from private files
//!   ARP_CLAIM op=reply|request addr=..                                an ARP packet of a program's own with an address this host does not have
//!   DHCP_SERVER via=socket|packet                                     a program sends from the DHCP server's port
//!   DATABASE_CONNECT kind=.. socket=..|raddr=.. rport=..              from a login session
//! each followed by program=packaged|foreign|shell pid ppid uid auid ses state comm exe cmdline. The same is reported once in 10 minutes.
//!
//! A private file belongs to a user, or others may not read it. The workers of a service on the service's own files are
//! not counted: no login session, the same user, started by init or by the same program.
//! KNOWN programs and --ignore PATH,... are left out only when the file that runs is the host's own file at that path.
//!
//! Not seen: what a packaged program does with the display server's connection, files opened before the watcher, a few files a
//! minute, the servers of a container. Own state (EventID 142): INFO started / stopping, WARN, ALERT dropped=N.
//!
//! Runs as root with CAP_SYS_PTRACE (/proc/PID/exe of other users), CAP_AUDIT_WRITE, and CAP_DAC_READ_SEARCH: the first bytes of a
//! written file tell its format (content.rs). Nothing of a file's content is recorded.
//! Sources: https://attack.mitre.org/tactics/TA0009/, docs/collection-roadmap.md, and those named in each file.

mod content;
mod gather;
mod host;
mod kernel;

use std::collections::HashMap;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};
use auditd_modular::package::Packages;
use auditd_modular::process::{lines, text, Proc};
use auditd_modular::procs::Procs;
use auditd_modular::starts::{self, Did};
use auditd_modular::told::Told;
use auditd_modular::tracefs::read_ready;
use auditd_modular::whose::{whose, Whose};
use auditd_modular::{audit_text, audit_user, install_signals, now_s, stop_signal};
use gather::{Gather, Limits, What};
use host::{Device, Kind, Mount};
use kernel::{File, Kernel, Line};

const TAG: &str = "auditd-modular-collectwatch";
const LOOK: Duration = Duration::from_secs(1);
/// When more big files than this were written in a second, the lines are read this often: the files are judged at the next look anyway
const MANY: usize = 20;
const GATHER: Duration = Duration::from_millis(50);
const QUIET: Duration = Duration::from_secs(600);
/// A DHCP server answers all day
const QUIET_SERVER: Duration = Duration::from_secs(86400);
const MAX_PER_SEC: usize = 50;
const MAX_KEPT: usize = 4096;
/// A written file is looked at from this size on, and from `ONE_FILE` when it was made of a few files only
const BIG: u64 = 65536;
const ONE_FILE: u64 = 1_000_000;
const SEVERAL: u64 = 10;

const OWN: &[&str] = &["/usr/local/sbin/auditd-modular-"];
/// Display, login, sound and console programs: they open these devices as their work
const DEVICES: &[&str] = &[
    "/usr/lib/xorg/Xorg", "/usr/lib/xorg/Xorg.wrap", "/usr/bin/Xorg", "/usr/libexec/Xorg", "/usr/bin/gnome-shell", "/usr/bin/kwin_wayland", "/usr/bin/kwin_x11",
    "/usr/bin/sway", "/usr/bin/weston", "/usr/bin/labwc", "/usr/bin/cage", "/usr/lib/systemd/", "/usr/sbin/acpid", "/usr/sbin/gpm", "/usr/bin/brltty",
    "/usr/sbin/brltty", "/usr/sbin/plymouthd", "/usr/bin/pipewire", "/usr/bin/wireplumber", "/usr/bin/pulseaudio", "/usr/libexec/fwupd/fwupd", "/usr/sbin/agetty",
    "/usr/sbin/getty", "/usr/bin/login", "/usr/sbin/sshd", "/usr/lib/openssh/", "/usr/libexec/openssh/", "/usr/bin/tmux", "/usr/bin/screen", "/usr/bin/pinentry-",
    "/usr/bin/gpg-agent",
];
/// Loggers and scanners: they read or write everything as their work
const FILES: &[&str] = &[
    "/usr/lib/systemd/systemd-journald", "/usr/sbin/auditd", "/usr/sbin/laurel", "/usr/local/sbin/laurel", "/usr/sbin/rsyslogd", "/usr/bin/aide", "/usr/sbin/aide",
    "/usr/bin/clamscan", "/usr/bin/clamdscan", "/usr/sbin/clamd",
];

fn emit(text: &str) {
    let line = format!("{} {}", TAG, text);
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{}", line);
    let _ = out.flush();
    if let Err(e) = audit_user(&line) {
        eprintln!("{}: audit write failed: {}", TAG, e);
    }
}

struct Watch {
    procs: Procs,
    packages: Packages,
    ignore: Vec<String>,
    gather: Gather,
    mounts: HashMap<u32, Mount>,
    servers: host::Servers,
    /// written files to judge when the opens of the same second are read
    out: Vec<(Line, f64)>,
    /// process -> when it began
    born: HashMap<i32, f64>,
    told: Told,
}

/// The process works for a service: no login session, on files of its own user, started by init or by the same program.
fn own_service(p: &Proc, uid: u32, parent: Option<&Proc>) -> bool {
    p.auid == "unset" && p.uid > 0 && p.uid == uid as i64 && (p.ppid == 1 || parent.map_or(false, |q| q.file.is_some() && q.file == p.file))
}

impl Watch {
    fn whose(&mut self, p: &Proc, known: &[&str]) -> Whose {
        whose(p, &mut self.packages, &[OWN, known], &self.ignore)
    }

    /// The record, unless the same program did the same to the same object lately.
    fn tell(&mut self, what: &str, object: &str, w: Whose, p: &Proc) -> Option<String> {
        let quiet = if what.starts_with("DHCP_SERVER") { QUIET_SERVER } else { QUIET };
        self.told.first((what.split(' ').next(), object, p.same()), quiet).then(|| format!("{} program={} {} {}", what, w.name(), p.fields(), p.names()))
    }

    fn hear(&mut self, all: Vec<Did>) {
        // from the clock of the trace to the time of the day
        let began = now_s() - starts::now() as f64 / 1e9;
        for d in all {
            if let Did::Born { at, new, thread: false, .. } = d {
                self.gather.born(new);
                if self.born.len() >= 4 * MAX_KEPT {
                    self.born.clear();
                }
                self.born.insert(new, began + at as f64 / 1e9);
            }
            self.procs.did(d);
        }
    }

    fn line(&mut self, l: Line, t: f64) -> Option<String> {
        match l.event.as_str() {
            "c_dev" => self.device(&l),
            "c_unix" => self.connected(&l),
            "c_tty" => {
                let p = self.procs.look(l.tid);
                // a shell itself: `read -s` typed by its user. A script of no package is Foreign
                if self.whose(&p, DEVICES) != Whose::Foreign {
                    return None;
                }
                let n = l.num("index") as i64;
                let dev = match l.num("major") {
                    136..=143 => format!("/dev/pts/{}", n),
                    m => format!("tty:{}:{}", m, l.num("first") as i64 + n),
                };
                self.tell(&format!("PASSWORD_PROMPT device={}", dev), "", Whose::Foreign, &p)
            }
            "c_hook" => {
                let p = self.procs.look(l.tid);
                let w = self.whose(&p, &[]);
                if w == Whose::Known {
                    return None;
                }
                let (dev, ino) = (l.num("dev") as u32, l.num("ino"));
                let file = self.path(dev, ino, 0).unwrap_or_else(|| format!("inode:{}", ino));
                self.tell(&format!("LIBRARY_HOOK file={} offset={:#x}", text(file.as_bytes()), l.num("off")), &file, w, &p)
            }
            "c_packet" | "c_dhcp" => self.network(&l),
            "c_tcp" => {
                let port = u16::from_be_bytes((l.num("dport") as u16).to_ne_bytes());
                let kind = kernel::DATABASES.iter().find(|d| d.0 == port)?.1;
                let v6: [u8; 16] = [l.num("hi").to_ne_bytes(), l.num("lo").to_ne_bytes()].concat().try_into().ok()?;
                let to = if l.num("family") == libc::AF_INET as u64 { IpAddr::V4(Ipv4Addr::from((l.num("da") as u32).to_ne_bytes())) } else { IpAddr::V6(Ipv6Addr::from(v6)).to_canonical() };
                self.database(&l, kind, &format!("raddr={} rport={}", to, port))
            }
            "c_out" => {
                if self.out.len() < MAX_KEPT {
                    self.out.push((l, t));
                }
                None
            }
            _ => None,
        }
    }

    fn device(&mut self, l: &Line) -> Option<String> {
        let rdev = l.num("rdev") as u32;
        let d = host::device(rdev)?;
        let p = self.procs.look(l.tid);
        let w = self.whose(&p, DEVICES);
        if w == Whose::Known {
            return None;
        }
        let (what, path, more) = match d {
            Device::Capture(what, path) => (what, path, String::new()),
            Device::Card(path) if w == Whose::Foreign => ("screen", path, String::new()),
            Device::Card(_) => return None,
            Device::Terminal(path) => ("terminal", path, format!(" user_pid={}", host::used_by_other(rdev, p.pid)?)),
        };
        self.tell(&format!("DEVICE_OPEN what={} device={}{}", what, text(path.as_bytes()), more), &path, w, &p)
    }

    fn connected(&mut self, l: &Line) -> Option<String> {
        let (kind, path) = self.servers.get(l.num("ino"))?.clone();
        if let Some(db) = kind.strip_prefix("database:") {
            return self.database(l, db, &format!("socket={}", text(path.as_bytes())));
        }
        let p = self.procs.look(l.tid);
        let w = self.whose(&p, DEVICES);
        if !matches!(w, Whose::Foreign | Whose::Shell) {
            return None;
        }
        self.tell(&format!("SERVER_CONNECT what={} socket={}", kind, text(path.as_bytes())), kind, w, &p)
    }

    /// An application's service connects to its database all day; a client in a login session is a person or a program of theirs.
    fn database(&mut self, l: &Line, kind: &str, to: &str) -> Option<String> {
        let p = self.procs.look(l.tid);
        if p.auid == "unset" {
            return None;
        }
        let w = self.whose(&p, &[]);
        if w == Whose::Known {
            return None;
        }
        self.tell(&format!("DATABASE_CONNECT kind={} {}", kind, to), to, w, &p)
    }

    fn network(&mut self, l: &Line) -> Option<String> {
        let p = self.procs.look(l.tid);
        let w = self.whose(&p, &[]);
        if w == Whose::Known {
            return None;
        }
        // of the frame's type, the bytes as they are on the wire: 08 06 is ARP
        if (l.num("mac") as u16).to_ne_bytes() == [8, 6] {
            let a = Ipv4Addr::from((l.num("spa") as u32).to_ne_bytes());
            if host::has_address(p.pid, a) {
                return None;
            }
            let op = if (l.num("op") as u16).to_ne_bytes() == [0, 2] { "reply" } else { "request" };
            return self.tell(&format!("ARP_CLAIM op={} addr={}", op, a), &a.to_string(), w, &p);
        }
        self.tell(&format!("DHCP_SERVER via={}", if l.event == "c_dhcp" { "socket" } else { "packet" }), "", w, &p)
    }

    fn path(&self, dev: u32, ino: u64, gen: u32) -> Option<String> {
        let (_, p) = host::find(self.mounts.get(&dev)?, ino, gen, &[])?;
        Some(String::from_utf8_lossy(p.as_os_str().as_encoded_bytes()).into_owned())
    }

    /// The process of a thread whose files count, and its parent as a group (0: none).
    fn worker(&mut self, tid: i32, uid: Option<u32>) -> Option<(i32, i32)> {
        let p = self.procs.look(tid);
        if p.exe.is_empty() || self.whose(&p, FILES) == Whose::Known {
            return None;
        }
        let parent = (p.ppid > 1).then(|| self.procs.look(p.ppid as i32));
        if uid.map_or(false, |u| own_service(&p, u, parent.as_ref())) {
            return None;
        }
        // the children of a service manager are strangers to each other
        let group = parent.filter(|q| !q.exe.is_empty() && !q.exe.starts_with(b"/usr/lib/systemd/")).map_or(0, |q| q.pid);
        Some((p.pid, group))
    }

    /// What the files of the last second add up to.
    fn files(&mut self, read: Vec<File>, share: Vec<File>, written: Vec<File>, t: u64) -> Vec<String> {
        let mut who: HashMap<(i32, Option<u32>), Option<(i32, i32)>> = HashMap::new();
        for (list, n) in [(read, 0), (share, 1), (written, 2)] {
            for f in list {
                let uid = (n == 0).then_some(f.uid);
                let w = match who.get(&(f.tid, uid)) {
                    Some(w) => *w,
                    None => {
                        let w = self.worker(f.tid, uid);
                        who.insert((f.tid, uid), w);
                        w
                    }
                };
                let Some((pid, parent)) = w else { continue };
                match n {
                    0 => self.gather.read(pid, parent, (f.dev, f.ino), f.size, t),
                    1 => self.gather.share(pid, parent, (f.dev, f.ino), t),
                    _ => self.gather.wrote(pid, parent, (f.dev, f.ino), t),
                }
            }
        }
        let mut out = Vec::new();
        let mounts = &self.mounts;
        for a in self.gather.passed(t, |d| mounts.get(&d).map_or(Kind::Local, |m| m.kind)) {
            let p = self.procs.look(a.pid);
            let w = self.whose(&p, FILES);
            if w == Whose::Known {
                continue;
            }
            // without its path at least the file system: /dev/shm/
            let example = a.file.and_then(|(d, i)| self.path(d, i, 0).or_else(|| self.mounts.get(&d).map(|m| m.at.join("").to_string_lossy().into_owned())));
            let example = example.as_deref().map_or("unknown".into(), |e| text(e.as_bytes()));
            let by = if a.children { "children" } else { "process" };
            let (what, object) = match a.what {
                What::Read(n, b) => (format!("BULK_READ by={} files={} bytes={} seconds={} example={}", by, n, b, gather::WINDOW, example), String::new()),
                What::Copied(n, m) => (format!("FILES_COPIED by={} files={} written={} seconds={} on={} to={}", by, n, m, gather::WINDOW,
                                               self.on(a.file.map_or(0, |f| f.0)).name(), example), String::new()),
                What::Share(d, n) => {
                    let Some(m) = self.mounts.get(&d) else { continue };
                    let at = m.at.as_os_str().as_encoded_bytes().to_vec();
                    (format!("MOUNT_READ kind={} by={} files={} seconds={} mount={} fs={}", m.kind.name(), by, n, gather::WINDOW, text(&at), m.fs),
                     String::from_utf8_lossy(&at).into_owned())
                }
            };
            out.extend(self.tell(&what, &object, w, &p));
        }
        // (a program that writes many files is looked for once)
        for (l, at) in std::mem::take(&mut self.out) {
            let w = *who.entry((l.tid, None)).or_insert_with(|| self.worker(l.tid, None));
            out.extend(w.and_then(|(pid, parent)| self.archive(&l, at, pid, parent)));
        }
        out
    }

    fn on(&self, dev: u32) -> Kind {
        self.mounts.get(&dev).map_or(Kind::Local, |m| m.kind)
    }

    /// A big file was written: is it made of private files, and what is it?
    fn archive(&mut self, l: &Line, at: f64, pid: i32, parent: i32) -> Option<String> {
        let size = l.num("sz");
        // a process without a birth is older than the watcher: what ran beside it is not known, what it read itself is
        let since = self.born.get(&pid).copied().unwrap_or(at);
        let (files, bytes) = self.gather.behind(pid, parent, since, |p| self.born.get(&p).map_or(true, |b| *b <= at));
        // an encrypted file is a header and a checksum longer than its source
        if files == 0 || files < SEVERAL && (size < ONE_FILE || bytes.saturating_add(bytes / 16 + 4096) < size) {
            return None;
        }
        let dev = l.num("dev") as u32;
        let names: Vec<&[u8]> = ["n0", "n1", "n2", "n3", "n4", "n5"].iter().map(|n| l.text(n)).collect();
        let found = self.mounts.get(&dev).and_then(|m| host::find(m, l.num("ino"), l.num("gen") as u32, &names));
        let (format, path) = match &found {
            Some((f, p)) => (content::look(f, size), text(p.as_os_str().as_encoded_bytes())),
            None => (None, text(names[0])),
        };
        let format = match format {
            Some(f) => f,
            // one plain file made of many: joined, or behind a cipher that keeps the pattern
            None if files >= self.gather.limits.copy && size.saturating_mul(2) >= bytes => "joined",
            None => return None,
        };
        let p = self.procs.look(l.tid);
        let w = self.whose(&p, FILES);
        let what = format!("ARCHIVE_WRITTEN format={} file={} size={} files={} bytes={} on={}", format, path, size, files, bytes, self.on(dev).name());
        self.tell(&what, &path, w, &p)
    }
}

/// The filters that follow the host's devices and servers.
fn follow(k: &mut Kernel, w: &mut Watch) {
    k.follow("c_dev", host::device_filter());
    w.servers.look(lines("/proc/net/unix"));
    k.follow("c_unix", w.servers.filter());
}

/// The table that follows its mounts.
fn follow_mounts(k: &mut Kernel, w: &mut Watch, info: &[u8], shares: &[String], media: &[String]) {
    w.mounts = host::mounts(&String::from_utf8_lossy(info), shares, media, host::removable);
    let mut d: Vec<u32> = w.mounts.iter().filter(|m| m.1.kind != Kind::Local).map(|m| *m.0).collect();
    d.sort();
    d.truncate(64);
    k.follow_mounts(&d);
}

fn main() {
    auditd_modular::version_flag(TAG);
    auditd_modular::small_heap();
    let args: Vec<String> = std::env::args().collect();
    let arg = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).map(|s| s.trim().to_string()).filter(|s| !s.is_empty() && !s.starts_with("--"));
    let paths = |k: &str| arg(k).unwrap_or_default().split(',').map(|s| s.trim().to_string()).filter(|s| s.starts_with('/')).collect::<Vec<_>>();
    let number = |k: &str, or: u64| match arg(k) {
        None => or,
        Some(s) => s.parse().ok().filter(|n| (1..=4000).contains(n)).unwrap_or_else(|| {
            eprintln!("{}: {} needs a number of files from 1 to 4000", TAG, k);
            std::process::exit(2);
        }),
    };
    let limits = Limits { bulk: number("--bulk", 300), share: number("--share", 100), copy: number("--copy", 100) };
    let (ignore, shares, media) = (paths("--ignore"), paths("--shares"), paths("--media"));
    install_signals();
    let mut k = match Kernel::open(BIG) {
        Ok(k) => k,
        Err(e) => {
            emit(&format!("WARN not started: tracefs: {}", audit_text(e.to_string().as_bytes())));
            std::process::exit(1);
        }
    };
    let mut started = format!("INFO started version={} bulk={} share={} copy={}", auditd_modular::version(), limits.bulk, limits.share, limits.copy);
    if !ignore.is_empty() {
        started += &format!(" ignore={}", text(ignore.join(",").as_bytes()));
    }
    let mut w = Watch { procs: Procs::new(), packages: Packages::new(), ignore, gather: Gather::new(limits), mounts: HashMap::new(), servers: host::Servers::default(), out: Vec::new(),
                        born: HashMap::new(), told: Told::default() };
    follow(&mut k, &mut w);
    let mut mounts = host::Mountinfo::open();
    if let Some(i) = mounts.changed() {
        follow_mounts(&mut k, &mut w, &i, &shares, &media);
    }
    emit(&started);
    if !k.missing.is_empty() {
        emit(&format!("WARN probes missing={} (arguments by name need kernel 6.6 with BTF)", k.missing.join(",")));
    }
    let mut buf = vec![0u8; 262144];
    // the end of the last read that had no newline yet
    let mut rest: Vec<u8> = Vec::new();
    let mut next = Instant::now() + LOOK;
    let (mut dropped, mut lost, mut checked, mut followed) = (0u64, 0u64, Instant::now(), Instant::now());
    // big files written in the last second and in this one
    let mut written = [0; 2];
    while stop_signal() == 0 {
        let mut n_sec = 0;
        let mut say = |out: Vec<String>, dropped: &mut u64| for r in out {
            n_sec += 1;
            if n_sec > MAX_PER_SEC { *dropped += 1 } else { emit(&r) }
        };
        while stop_signal() == 0 && Instant::now() < next {
            if written.iter().any(|n| *n > MANY) {
                std::thread::sleep(GATHER.min(next.saturating_duration_since(Instant::now())));
            }
            let left = next.saturating_duration_since(Instant::now()).as_millis() as i32 + 1;
            let (acts, full) = k.wait(left);
            let n = if !acts { 0 } else { read_ready(k.pipe, &mut buf, 0).unwrap_or_else(|_| {
                std::thread::sleep(Duration::from_millis(100));
                0
            }) };
            rest.extend_from_slice(&buf[..n]);
            let end = rest.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
            let t = now_s();
            let me = std::process::id() as i32;
            let lines: Vec<Line> = kernel::parse(&rest[..end]).into_iter().filter(|l| l.tid != me).collect();
            rest.drain(..end);
            if rest.len() > 65536 {
                rest.clear();
            }
            written[1] += lines.iter().filter(|l| l.event == "c_out").count();
            // who began and what ran first, then what they did
            if full || !lines.is_empty() {
                w.hear(k.heard());
            }
            say(lines.into_iter().filter_map(|l| w.line(l, t)).collect(), &mut dropped);
        }
        next = Instant::now() + LOOK;
        written = [written[1], 0];
        let (r, s, o) = k.sample();
        w.hear(k.heard());
        let me = std::process::id() as i32;
        let not_me = |f: Vec<File>| f.into_iter().filter(|f| f.tid != me).collect();
        say(w.files(not_me(r), not_me(s), not_me(o), now_s() as u64), &mut dropped);
        if followed.elapsed() >= Duration::from_secs(3) {
            followed = Instant::now();
            follow(&mut k, &mut w);
        }
        if let Some(i) = mounts.changed() {
            follow_mounts(&mut k, &mut w, &i, &shares, &media);
        }
        if checked.elapsed() >= Duration::from_secs(30) {
            checked = Instant::now();
            let now = k.overruns() + k.lost;
            if dropped > 0 || now > lost {
                emit(&format!("ALERT dropped={} uncounted={}", dropped, now.saturating_sub(lost)));
            }
            (dropped, lost) = (0, now);
        }
    }
    k.close();
    emit(&format!("INFO stopping signal={}", stop_signal()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use auditd_modular::process::read_process;

    #[test]
    fn a_service_on_its_own_files() {
        let me = read_process(std::process::id() as i32).unwrap();
        let p = Proc { auid: "unset".into(), uid: 33, ppid: 1, ..me.clone() };
        assert!(own_service(&p, 33, None) && !own_service(&p, 0, None));
        assert!(!own_service(&Proc { auid: "1000".into(), ..p.clone() }, 33, None));
        assert!(!own_service(&Proc { uid: 0, ..p.clone() }, 0, None)); // root's files are everybody's concern
        // a shell that a web server's worker started, and what the shell starts; a worker of the same program
        let q = Proc { ppid: 50, ..p.clone() };
        assert!(own_service(&q, 33, Some(&me)) && !own_service(&q, 33, Some(&Proc { file: Some((1, 1)), ..me.clone() })) && !own_service(&q, 33, None));
    }
}
