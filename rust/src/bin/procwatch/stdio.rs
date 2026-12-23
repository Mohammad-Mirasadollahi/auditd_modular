//! Reverse and bind shells (DET-097): what a program's standard input and output are, not what it is called.
//!
//! - any program with a TCP or UDP connection as descriptor 0, 1 or 2 (`cat <&5`, a tool of one's own). An installed server that
//!   init, inetd or sshd started with its connection is left out, a shell or interpreter never;
//! - a shell that reads commands from a pipe, FIFO, pseudo-terminal or socket pair whose other end is held by a process
//!   that has a connection: a program, script or inline code of no package, or a tool that carries connections (nc, socat).
//!   A copy of a shell under another name is recognised by its build ID (identity.rs).
//! A shell that runs a script or the text of -c counts only behind such a tool.
//! Not found: a shell that lives less than two seconds, a program that carries out commands itself, a relay of several
//! processes of which none has both the connection and the shell's input.
//!
//! Sources: T1059.004 https://attack.mitre.org/techniques/T1059/004/, T1571 https://attack.mitre.org/techniques/T1571/,
//! proc_pid_fd(5) https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html ("socket:[inode]"), proc_pid_net(5)
//! https://man7.org/linux/man-pages/man5/proc_pid_net.5.html, the forms GTFOBins lists ("Reverse shell", "Bind shell")
//! https://gtfobins.github.io/.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use auditd_modular::package::Packages;
use auditd_modular::process::small;
use auditd_modular::program::{program_of, Program};
use crate::hostwatch::who;

const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "fish", "csh", "tcsh", "rbash", "yash", "busybox"];
const INTERPRETERS: &[&str] = &["python", "perl", "ruby", "php", "node", "lua", "gawk", "mawk", "ld.so"];
/// Tools that carry a connection to a shell over a pipe (`mkfifo f; sh <f | nc host port >f`) or as its parent (`socat EXEC:`)
const CARRIERS: &[&str] = &["nc", "ncat", "netcat", "socat", "telnet", "openssl", "busybox", "ssh", "curl", "wget"];

/// What is needed of one process: parent, start time, the link texts of descriptors 0, 1 and 2, and its sockets.
#[derive(Clone, Default, Debug)]
pub(crate) struct Proc {
    pub(crate) ppid: i32,
    pub(crate) start: u64,
    pub(crate) fds: [String; 3],
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Conn {
    pub(crate) proto: &'static str,
    pub(crate) local: String,
    pub(crate) peer: String,
    pub(crate) listening: bool,
}

pub(crate) fn read_process(pid: i32) -> Option<Proc> {
    let stat = String::from_utf8_lossy(&small(&format!("/proc/{}/stat", pid))?).into_owned();
    // comm is in parentheses and may hold any character: the fields start after the last one
    let f: Vec<&str> = stat[stat.rfind(')')? + 1..].split_ascii_whitespace().collect();
    let fd = |n: usize| std::fs::read_link(format!("/proc/{}/fd/{}", pid, n)).ok()
        .and_then(|p| p.to_str().map(String::from)).unwrap_or_default();
    Some(Proc { ppid: f.get(1)?.parse().ok()?, start: f.get(19)?.parse().ok()?, fds: [fd(0), fd(1), fd(2)] })
}

fn inode<'a>(link: &'a str, kind: &str) -> Option<&'a str> {
    link.strip_prefix(kind)?.strip_prefix(":[")?.strip_suffix(']')
}

/// "0100007F:1F90" (32-bit words in host byte order) -> "127.0.0.1:8080"
fn address(s: &str) -> Option<String> {
    let (a, p) = s.split_once(':')?;
    let port = u16::from_str_radix(p, 16).ok()?;
    let b: Vec<u8> = (0..a.len() / 8).filter_map(|i| u32::from_str_radix(a.get(i * 8..i * 8 + 8)?, 16).ok())
        .flat_map(|w| w.to_ne_bytes()).collect();
    Some(match b.len() {
        4 => format!("{}:{}", std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]), port),
        16 => {
            let v6 = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(b).ok()?);
            match v6.to_ipv4_mapped() {
                Some(v4) => format!("{}:{}", v4, port),
                None => format!("[{}]:{}", v6, port),
            }
        }
        _ => return None,
    })
}

/// The connection with this inode in the text of /proc/PID/net/{tcp,tcp6,udp,udp6}.
fn find_conn(table: &str, proto: &'static str, ino: &str) -> Option<Conn> {
    table.lines().skip(1).find_map(|l| {
        let f: Vec<&str> = l.split_ascii_whitespace().collect();
        if f.get(9) != Some(&ino) {
            return None;
        }
        Some(Conn { proto, local: address(f[1])?, peer: address(f[2])?, listening: proto == "tcp" && f[3] == "0A" })
    })
}

/// Whether a socket can have a row in the tables of /proc/PID/net: the kernel names the protocol of a socket in the extended attribute
/// system.sockprotoname (net/socket.c https://github.com/torvalds/linux/blob/master/net/socket.c, lsof asks the same). For a Unix
/// socket the kernel would otherwise walk its whole connection table four times. No answer: it can.
fn of_a_network(pid: i32, fd: &str) -> bool {
    let Ok(path) = std::ffi::CString::new(format!("/proc/{}/fd/{}", pid, fd)) else { return true };
    let mut name = [0u8; 64];
    let n = unsafe { libc::getxattr(path.as_ptr(), c"system.sockprotoname".as_ptr(), name.as_mut_ptr() as *mut libc::c_void, name.len()) };
    let name = &name[..n.clamp(0, 64) as usize];
    !name.starts_with(b"UNIX") && !name.starts_with(b"NETLINK")
}

/// The TCP or UDP connection behind descriptor `fd` with this socket inode, in the process's own network namespace (None: a Unix socket).
fn connection(pid: i32, fd: usize, ino: &str) -> Option<Conn> {
    if !of_a_network(pid, &fd.to_string()) {
        return None;
    }
    [("tcp", "tcp"), ("tcp6", "tcp"), ("udp", "udp"), ("udp6", "udp")].iter().find_map(|(f, proto)| {
        find_conn(&std::fs::read_to_string(format!("/proc/{}/net/{}", pid, f)).ok()?, proto, ino)
    })
}

/// The connections and listening sockets of a process.
pub(crate) fn connections(pid: i32) -> Vec<Conn> {
    let Ok(d) = std::fs::read_dir(format!("/proc/{}/fd", pid)) else { return Vec::new() };
    let mine: HashSet<String> = d.flatten().take(1024).filter_map(|e| {
        let ino = inode(std::fs::read_link(e.path()).ok()?.to_str()?, "socket").map(String::from)?;
        of_a_network(pid, e.file_name().to_str()?).then_some(ino)
    }).collect();
    if mine.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (f, proto) in [("tcp", "tcp"), ("tcp6", "tcp"), ("udp", "udp"), ("udp6", "udp")] {
        for l in std::fs::read_to_string(format!("/proc/{}/net/{}", pid, f)).unwrap_or_default().lines().skip(1) {
            let c: Vec<&str> = l.split_ascii_whitespace().collect();
            if !c.get(9).map_or(false, |i| mine.contains(*i)) {
                continue;
            }
            if let (Some(local), Some(peer)) = (address(c[1]), address(c[2])) {
                // a UDP socket without a peer is no connection
                let listening = proto == "tcp" && c[3] == "0A";
                if listening || !peer.ends_with(":0") {
                    out.push(Conn { proto, local, peer, listening });
                }
            }
        }
    }
    out
}

fn carried(pid: i32) -> Option<Conn> {
    connections(pid).into_iter().find(|c| !c.listening)
}

#[derive(Default)]
pub(crate) struct Shells {
    /// (pid, start time) already reported, or found to be in order for good
    seen: HashSet<(i32, u64)>,
    /// (pid, start time) looked at without a result -> its descriptors and the looks until it is asked again: the kernel
    /// walks its whole connection table for each read of /proc/PID/net/tcp
    other: HashMap<(i32, u64), ([String; 3], u32)>,
    /// pid of a program that is no shell -> its file, how often it was looked at
    rest: HashMap<i32, (String, u32)>,
}

/// Looks (two seconds each) before a process without a result is asked again
const ASK_AGAIN: u32 = 15;
/// Looks at a new program that is no shell before it is only looked at every ASK_AGAIN
const YOUNG: u32 = 3;
/// The same for an interpreter that has run for a minute
const OLD_STEP: u32 = 3;
/// How long one look may search all descriptors of the host
const BUDGET: Duration = Duration::from_millis(100);
/// Installed programs that hand a connection to the program they start, or give a shell on it, as their work
const LOGIN: &[&str] = &["sshd", "sshd-session", "sshd-auth", "systemd", "inetd", "xinetd", "in.telnetd", "telnetd", "mosh-server"];

/// The other end of what a shell reads from.
#[derive(Clone, Debug, PartialEq)]
enum End {
    /// link text of a pipe or path of a FIFO
    Pipe(String),
    /// number of a pseudo-terminal
    Pty(u32),
}

fn end(stdin: &str) -> Option<End> {
    if let Some(n) = stdin.strip_prefix("/dev/pts/") {
        return n.parse().ok().map(End::Pty);
    }
    inode_or_path(stdin).map(|p| End::Pipe(if p.starts_with('/') { p } else { format!("pipe:[{}]", p) }))
}

/// Who holds the other ends: (index of the end, holder), from the descriptors of all processes.
fn holders(ends: &[(i32, End)], pids: &[i32]) -> Vec<(usize, i32)> {
    let start = Instant::now();
    let mut out = Vec::new();
    for pid in pids {
        if start.elapsed() > BUDGET {
            break;
        }
        for e in std::fs::read_dir(format!("/proc/{}/fd", pid)).into_iter().flatten().flatten().take(1024) {
            let Ok(l) = std::fs::read_link(e.path()) else { continue };
            let Some(l) = l.to_str() else { continue };
            if l.starts_with("pipe:") || l.starts_with('/') {
                out.extend(ends.iter().enumerate().filter(|(_, (p, x))| p != pid && *x == End::Pipe(l.into())).map(|(i, _)| (i, *pid)));
            }
            if l == "/dev/ptmx" || l == "/dev/pts/ptmx" {
                // proc_pid_fdinfo(5): the number of the terminal
                let n = std::fs::read_to_string(format!("/proc/{}/fdinfo/{}", pid, e.file_name().to_string_lossy())).unwrap_or_default();
                let n = n.lines().find_map(|l| l.strip_prefix("tty-index:")?.trim().parse::<u32>().ok());
                out.extend(ends.iter().enumerate().filter(|(_, (_, x))| n.map_or(false, |n| *x == End::Pty(n))).map(|(i, _)| (i, *pid)));
            }
        }
    }
    out
}

/// A shell that reads commands: from a terminal, a pipe or a socket, not a script or the text of -c.
fn reads_commands(pid: i32, name: &str) -> bool {
    let cmd = std::fs::read(format!("/proc/{}/cmdline", pid)).unwrap_or_default();
    let argv: Vec<String> = cmd.strip_suffix(b"\0").unwrap_or(&cmd).split(|b| *b == 0).map(|a| String::from_utf8_lossy(a).into_owned()).collect();
    program_of(name, argv.get(1..).unwrap_or(&[])) == Program::Stdin
}

impl Shells {
    /// The records of shells on a connection that were not there at the last look.
    pub(crate) fn look(&mut self, names: &HashMap<i32, String>, exes: &HashMap<i32, String>, packages: &mut Packages,
                       read: fn(i32) -> Option<Proc>) -> Vec<String> {
        let is = |p: &i32, l: &[&str]| names.get(p).map_or(false, |n| l.contains(&n.as_str()));
        let empty = String::new();
        let exe = |p: &i32| exes.get(p).unwrap_or(&empty);
        let mut now = HashSet::new();
        let mut other = HashMap::new();
        let mut out = Vec::new();
        // programs that are no shell: when they are new, then once in a while; an interpreter every six seconds from its second minute on
        self.rest.retain(|p, r| exes.get(p) == Some(&r.0));
        let mut pids: Vec<i32> = Vec::new();
        let mut later: HashSet<i32> = HashSet::new();
        for p in names.keys() {
            if is(p, SHELLS) {
                pids.push(*p);
                continue;
            }
            let (young, step) = if is(p, INTERPRETERS) { (30, OLD_STEP) } else { (YOUNG, ASK_AGAIN) };
            let r = self.rest.entry(*p).or_insert_with(|| (exe(p).clone(), 0));
            r.1 += 1;
            if r.1 <= young || (r.1 + *p as u32) % step == 0 {
                pids.push(*p);
            } else {
                later.insert(*p);
            }
        }
        // what was told of one that is not looked at now stays told
        now.extend(self.seen.iter().filter(|k| later.contains(&k.0)));
        other.extend(self.other.iter().filter(|o| later.contains(&o.0.0)).map(|(k, o)| (*k, (o.0.clone(), o.1.saturating_sub(1)))));
        pids.sort_unstable();
        // shells whose input has another end: (pid, end)
        let mut ends: Vec<(i32, End)> = Vec::new();
        let mut waiting: HashMap<i32, (Proc, (i32, u64))> = HashMap::new();
        let mut reading: HashMap<i32, bool> = HashMap::new();
        let tools = names.values().any(|n| CARRIERS.contains(&n.as_str()));
        let mut tell = |now: &mut HashSet<(i32, u64)>, k, p: &Proc, via: String, c: Conn| {
            now.insert(k);
            let (uid, w) = who(k.0);
            let kind = if is(&k.0, SHELLS) { "shell" } else if is(&k.0, INTERPRETERS) { "interpreter" } else { "program" };
            out.push(format!("SOCKET_SHELL pid={} ppid={} uid={} via={} proto={} local={} peer={} kind={} exe={} {}", k.0, p.ppid, uid, via, c.proto,
                             c.local, c.peer, kind, crate::output::enc_cap(exe(&k.0).as_bytes()), w));
        };
        for pid in pids {
            let Some(p) = read(pid) else { continue };
            let k = (pid, p.start);
            if self.seen.contains(&k) {
                now.insert(k);
                continue;
            }
            let shell = is(&pid, SHELLS);
            let known = shell || is(&pid, INTERPRETERS);
            let wait = self.other.get(&k).filter(|o| o.0 == p.fds && o.1 > 0).map(|o| o.1);
            if let Some(w) = wait {
                other.insert(k, (p.fds.clone(), w - 1));
                continue;
            }
            let direct = p.fds.iter().enumerate().filter_map(|(i, l)| Some((i, inode(l, "socket")?)))
                .find_map(|(i, ino)| connection(pid, i, ino).filter(|c| !c.listening && !c.peer.ends_with(":0")).map(|c| (i, c)));
            if let Some((i, c)) = direct {
                // an installed server that init, inetd or sshd gave its connection
                if !known && packages.has(exe(&pid)) == Some(true)
                    && (p.ppid == 1 || is(&pid, LOGIN) || (is(&p.ppid, LOGIN) && packages.has(exe(&p.ppid)) == Some(true))) {
                    continue;
                }
                tell(&mut now, k, &p, format!("socket fd={}", i), c);
                continue;
            }
            // a text of -c or a script may read commands itself (`while read c; do eval "$c"; done`); it counts only behind a
            // tool that carries connections, since agents of no package start such shells all the time
            let reads = shell && reads_commands(pid, &names[&pid]);
            if !shell || !(reads || tools) {
                if known {
                    other.insert(k, (p.fds.clone(), ASK_AGAIN));
                }
                continue;
            }
            // the program that started it holds a connection, and what they share is a socket pair or nothing that tells
            if is(&p.ppid, CARRIERS) || (reads && p.fds[0].starts_with("socket:") && carries(p.ppid, names, exe(&p.ppid), packages)) {
                if let Some(c) = carried(p.ppid) {
                    tell(&mut now, k, &p, format!("parent carrier={}", p.ppid), c);
                    continue;
                }
            }
            match end(&p.fds[0]) {
                Some(e) => {
                    ends.push((pid, e));
                    reading.insert(pid, reads);
                    waiting.insert(pid, (p, k));
                }
                None => {
                    other.insert(k, (p.fds.clone(), ASK_AGAIN));
                }
            }
        }
        if !ends.is_empty() {
            let mut all: Vec<i32> = names.keys().copied().collect();
            all.sort_unstable_by(|a, b| b.cmp(a));
            for (i, holder) in holders(&ends, &all) {
                let pid = ends[i].0;
                if !waiting.contains_key(&pid) || !(is(&holder, CARRIERS) || (reading[&pid] && carries(holder, names, exe(&holder), packages))) {
                    continue;
                }
                if let Some(c) = carried(holder) {
                    let (p, k) = waiting.remove(&pid).unwrap();
                    let via = if matches!(ends[i].1, End::Pty(_)) { "pty" } else { "pipe" };
                    tell(&mut now, k, &p, format!("{} carrier={}", via, holder), c);
                }
            }
            for (_, (p, k)) in waiting {
                other.insert(k, (p.fds, ASK_AGAIN));
            }
        }
        self.seen = now;
        self.other = other;
        out
    }
}

/// Whether a holder of the other end counts when it has a connection: any program, script or inline code of no package,
/// whatever it is called, and the installed tools whose work is to carry a connection. An installed terminal, editor or
/// sshd that has one is not.
fn carries(pid: i32, names: &HashMap<i32, String>, exe: &str, packages: &mut Packages) -> bool {
    names.get(&pid).map_or(false, |n| CARRIERS.contains(&n.as_str())) || !crate::busy::packaged(pid, exe, packages)
}

/// A pipe by its inode, a FIFO by its path (mkfifo): what two processes share.
fn inode_or_path(link: &str) -> Option<String> {
    if let Some(i) = inode(link, "pipe") {
        return Some(i.to_string());
    }
    if !link.starts_with('/') || link.starts_with("/dev/") {
        return None;
    }
    use std::os::unix::fs::FileTypeExt;
    // a FIFO in the watcher's own view of /tmp is not the one meant (PrivateTmp): ask through init's root
    let m = std::fs::symlink_metadata(format!("/proc/1/root{}", link)).ok()?;
    if m.file_type().is_fifo() { Some(link.to_string()) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sockets_of_a_network() {
        use std::os::fd::AsRawFd;
        let me = std::process::id() as i32;
        let (u, _v) = std::os::unix::net::UnixStream::pair().unwrap();
        let t = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let d = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let is = |fd: i32| of_a_network(me, &fd.to_string());
        assert!(!is(u.as_raw_fd()) && is(t.as_raw_fd()) && is(d.as_raw_fd()) && is(9999));
        assert!(connections(me).iter().any(|c| c.listening && c.local == t.local_addr().unwrap().to_string()));
    }

    #[test]
    fn a_program_on_a_connection_is_told_once() {
        use std::os::fd::OwnedFd;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let mut child = std::process::Command::new("/bin/sleep").arg("60").stdin(OwnedFd::from(c)).spawn().unwrap();
        let pid = child.id() as i32;
        for name in ["sleep", "python3"] {
            let (names, exes) = ([(pid, name.to_string())].into(), [(pid, "/tmp/own".to_string())].into());
            let (mut s, mut p) = (Shells::default(), Packages::new());
            let told: Vec<String> = (0..70).flat_map(|_| s.look(&names, &exes, &mut p, read_process)).collect();
            assert!(told.len() == 1 && told[0].contains("via=socket fd=0"), "{:?}", told);
        }
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn tables() {
        assert_eq!(address("0100007F:1F90").as_deref(), Some("127.0.0.1:8080"));
        assert_eq!(address("0000000000000000FFFF00000100007F:0016").as_deref(), Some("127.0.0.1:22"));
        assert_eq!(address("00000000000000000000000001000000:0016").as_deref(), Some("[::1]:22"));
        assert!(address("xx").is_none() && address("01:0016").is_none());
        let t = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:1F90 0200007F:0016 01 00000000:00000000 00:00000000 00000000     0        0 4242 1 0\n   1: 0100007F:1F91 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4243 1 0\n";
        assert_eq!(find_conn(t, "tcp", "4242").unwrap(), Conn { proto: "tcp", local: "127.0.0.1:8080".into(), peer: "127.0.0.2:22".into(), listening: false });
        assert!(find_conn(t, "tcp", "4243").unwrap().listening && find_conn(t, "tcp", "1").is_none());
        assert_eq!(inode("socket:[12]", "socket"), Some("12"));
        assert_eq!(inode("pipe:[12]", "socket"), None);
        assert!(inode_or_path("/dev/null").is_none() && inode_or_path("/etc/passwd").is_none());
    }

    #[test]
    fn own_process() {
        let me = std::process::id() as i32;
        let p = read_process(me).unwrap();
        assert!(p.ppid > 0 && p.start > 0);
        // a connection of this process is found by its inode
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        use std::os::fd::AsRawFd;
        let link = std::fs::read_link(format!("/proc/self/fd/{}", c.as_raw_fd())).unwrap();
        let got = connection(me, c.as_raw_fd() as usize, inode(link.to_str().unwrap(), "socket").unwrap()).unwrap();
        assert_eq!((got.peer, got.listening), (l.local_addr().unwrap().to_string(), false));
    }
}
