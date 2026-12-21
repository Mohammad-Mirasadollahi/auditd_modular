//! Reverse and bind shells: a shell or interpreter whose standard input or output is a network connection (DET-097).
//!
//! Sources: T1059.004 https://attack.mitre.org/techniques/T1059/004/, T1571 https://attack.mitre.org/techniques/T1571/,
//! proc_pid_fd(5) https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html ("socket:[inode]"), proc_pid_net(5)
//! https://man7.org/linux/man-pages/man5/proc_pid_net.5.html, the forms GTFOBins lists ("Reverse shell", "Bind shell")
//! https://gtfobins.github.io/.

use std::collections::{HashMap, HashSet};
use crate::hostwatch::who;

const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "fish", "csh", "tcsh", "rbash", "busybox"];
const INTERPRETERS: &[&str] = &["python", "perl", "ruby", "php", "node", "lua", "gawk", "mawk"];
/// Tools that carry a connection to a shell over a pipe (`mkfifo f; sh <f | nc host port >f`) or as its parent (`socat EXEC:`)
const CARRIERS: &[&str] = &["nc", "ncat", "netcat", "socat", "telnet", "openssl"];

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
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", pid)).ok()?;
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

/// The TCP or UDP connection behind a socket inode, in the process's own network namespace (None: a Unix socket).
fn connection(pid: i32, ino: &str) -> Option<Conn> {
    [("tcp", "tcp"), ("tcp6", "tcp"), ("udp", "udp"), ("udp6", "udp")].iter().find_map(|(f, proto)| {
        find_conn(&std::fs::read_to_string(format!("/proc/{}/net/{}", pid, f)).ok()?, proto, ino)
    })
}

/// A connection of a carrier: any of its descriptors.
fn carried(pid: i32) -> Option<Conn> {
    std::fs::read_dir(format!("/proc/{}/fd", pid)).ok()?.flatten().take(256).find_map(|e| {
        let l = std::fs::read_link(e.path()).ok()?;
        connection(pid, inode(l.to_str()?, "socket")?).filter(|c| !c.listening)
    })
}

#[derive(Default)]
pub(crate) struct Shells {
    /// (pid, start time) already reported
    seen: HashSet<(i32, u64)>,
    /// (pid, start time) with a socket that is no connection (a Unix socket) -> its descriptors and the looks until it is
    /// asked again: the kernel walks its whole connection table for each read of /proc/PID/net/tcp
    other: HashMap<(i32, u64), ([String; 3], u32)>,
}

/// Looks (two seconds each) before a socket that was no connection is asked again
const ASK_AGAIN: u32 = 15;

impl Shells {
    /// The records of shells on a connection that were not there at the last look.
    pub(crate) fn look(&mut self, names: &HashMap<i32, String>, read: fn(i32) -> Option<Proc>) -> Vec<String> {
        let is = |p: &i32, l: &[&str]| names.get(p).map_or(false, |n| l.contains(&n.as_str()));
        let mut now = HashSet::new();
        let mut other = HashMap::new();
        let mut out = Vec::new();
        // the pipe a carrier writes to -> the carrier
        let pipes: HashMap<String, i32> = names.keys().filter(|p| is(p, CARRIERS)).filter_map(|p| Some((*p, read(*p)?)))
            .filter_map(|(p, x)| Some((inode_or_path(&x.fds[1])?, p))).collect();
        let mut pids: Vec<i32> = names.keys().copied().filter(|p| is(p, SHELLS) || is(p, INTERPRETERS)).collect();
        pids.sort_unstable();
        for pid in pids {
            let Some(p) = read(pid) else { continue };
            let k = (pid, p.start);
            if self.seen.contains(&k) {
                now.insert(k);
                continue;
            }
            let wait = self.other.get(&k).filter(|o| o.0 == p.fds && o.1 > 0).map(|o| o.1);
            let socket = p.fds.iter().any(|l| l.starts_with("socket:"));
            let direct = if wait.is_some() { None } else { p.fds.iter().enumerate().filter_map(|(i, l)| Some((i, inode(l, "socket")?)))
                .find_map(|(i, ino)| connection(pid, ino).filter(|c| !c.listening).map(|c| (i, c))) };
            if socket && direct.is_none() {
                other.insert(k, (p.fds.clone(), wait.map_or(ASK_AGAIN, |w| w - 1)));
            }
            let shell = is(&pid, SHELLS);
            let found = if let Some((i, c)) = direct {
                Some((format!("socket fd={}", i), c))
            } else if shell && is(&p.ppid, CARRIERS) {
                carried(p.ppid).map(|c| (format!("parent carrier={}", p.ppid), c))
            } else if shell {
                inode_or_path(&p.fds[0]).and_then(|i| pipes.get(&i)).and_then(|h| Some((format!("pipe carrier={}", h), carried(*h)?)))
            } else {
                None
            };
            if let Some((via, c)) = found {
                now.insert(k);
                let (uid, w) = who(pid);
                out.push(format!("SOCKET_SHELL pid={} ppid={} uid={} via={} proto={} local={} peer={} {}", pid, p.ppid, uid, via, c.proto,
                                 c.local, c.peer, w));
            }
        }
        self.seen = now;
        self.other = other;
        out
    }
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
        let got = connection(me, inode(link.to_str().unwrap(), "socket").unwrap()).unwrap();
        assert_eq!((got.peer, got.listening), (l.local_addr().unwrap().to_string(), false));
    }
}
