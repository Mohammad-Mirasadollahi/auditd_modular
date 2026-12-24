//! The kernel's side: probes whose filters let only the acts through that this watcher reports, and tables of the files each thread
//! opened and wrote. A command, an audit rule or a system call number plays no part in it.
//!
//! Sources: https://docs.kernel.org/trace/kprobetrace.html ("BTF arguments"), https://docs.kernel.org/trace/events.html (filters),
//! https://docs.kernel.org/trace/histogram.html. The kernel functions are inferred from its source (fs/char_dev.c,
//! drivers/tty/tty_ioctl.c, kernel/events/uprobes.c, net/packet/af_packet.c, net/ipv4/udp.c, net/ipv4/tcp_output.c,
//! security/security.c, fs/file_table.c, https://github.com/torvalds/linux). Device numbers:
//! https://www.kernel.org/doc/Documentation/admin-guide/devices.txt

use std::collections::HashMap;
use auditd_modular::starts::{Did, Starts};
use auditd_modular::tracefs::{Growth, Places, Sums, Tracefs, KEPT};
use regex::bytes::Regex;

const GROUP: &str = "auditd_modular_collectwatch";
const INSTANCE: &str = "auditd-modular-collectwatch";
/// Who was made and what was started: read once a second, or before an act of this watcher is told
const STARTS_GROUP: &str = "auditd_modular_collectwatch_starts";
const STARTS: &str = "auditd-modular-collectwatch-starts";

/// Offsets in struct dentry, as in struct qstr (hash, len, name) after d_parent: d_parent 24, d_name.name 40, d_inode 48
const PARENT_MODE: &str = "+0(+48(+24(file->f_path.dentry))):x16";

/// What a private file is: it belongs to a user, or others may not read it, or not enter its directory
const PRIVATE: &str = "(uid != 0 || !(im & 4) || !(pm & 1))";
/// A regular file that has content, on a file system that holds data (not proc, sysfs, cgroup, tracefs, debugfs, securityfs)
const DATA: &str = "im & 0x8000 && !(im & 0x4000) && sz > 0 && magic != 0x9fa0 && magic != 0x62656572 && magic != 0x63677270 && magic != 0x74726163 && magic != 0x64626720 && magic != 0x73636673";
const READ_TABLE: &str = "keys=common_pid,dev,ino:vals=sz,uid:size=8192";
const SHARE_TABLE: &str = "keys=common_pid,dev,ino:vals=sz:size=8192";
const WRITE_TABLE: &str = "keys=common_pid,dev,ino:vals=sz:size=4096";

/// Ports databases are given by their makers: a label, the port is the server's choice.
pub(crate) const DATABASES: &[(u16, &str)] = &[
    (3306, "mysql"), (33060, "mysql"), (5432, "postgresql"), (6432, "postgresql"), (27017, "mongodb"), (6379, "redis"), (1433, "mssql"), (1521, "oracle"),
    (9200, "elasticsearch"), (9042, "cassandra"), (5984, "couchdb"), (8086, "influxdb"), (50000, "db2"), (11211, "memcached"),
];

/// The files closed, and of those that a program wrote and that are big the last names. The names are the expensive part (3 us for each
/// close on the host, lab), so an event probe on the first one reads them, after its condition (from Linux 6.6; a kernel that does not
/// have it gets the two probes of definitions()).
fn closed(big: u64) -> [String; 2] {
    let fields = [("mode", "file->f_mode", "x32"), ("gen", "file->f_inode->i_generation", "u32"), ("im", "file->f_inode->i_mode", "x16"), ("sz", "file->f_inode->i_size", "s64"),
                  ("dev", "file->f_inode->i_sb->s_dev", "u32"), ("ino", "file->f_inode->i_ino", "u64"), ("magic", "file->f_inode->i_sb->s_magic", "x64")];
    let all = |v: Vec<String>| v.join(" ");
    [format!("f:{}/c_write __fput {} de=file->f_path.dentry:x64\n", GROUP, all(fields.iter().map(|(n, from, t)| format!("{}={}:{}", n, from, t)).collect())),
     format!("e:{}/c_out {}.c_write {} {} if {}\n", GROUP, GROUP, all(fields.iter().map(|(n, _, t)| format!("{}=${}:{}", n, n, t)).collect()), names("$de"), written(big))]
}

fn written(big: u64) -> String {
    format!("mode & 2 && im & 0x8000 && !(im & 0x4000) && sz >= {}", big)
}

/// The names of a file and of the five directories above it.
fn names(dentry: &str) -> String {
    let mut path = dentry.to_string();
    let mut names = format!("n0=+0(+40({})):string", path);
    for i in 1..6 {
        path = format!("+24({})", path);
        names += &format!(" n{}=+0(+40({})):string", i, path);
    }
    names
}

/// A 16-bit number as the kernel holds it in network byte order.
fn net16(n: u16) -> u16 {
    u16::from_ne_bytes(n.to_be_bytes())
}

/// One line of the trace: thread, event, its fields.
#[derive(Debug, PartialEq)]
pub(crate) struct Line {
    pub(crate) tid: i32,
    pub(crate) event: String,
    fields: Vec<(String, Vec<u8>)>,
}

impl Line {
    pub(crate) fn num(&self, k: &str) -> u64 {
        let v = std::str::from_utf8(self.text(k)).unwrap_or("");
        v.strip_prefix("0x").map_or_else(|| v.parse().or_else(|_| v.parse::<i64>().map(|n| n as u64)), |h| u64::from_str_radix(h, 16)).unwrap_or(0)
    }
    pub(crate) fn text(&self, k: &str) -> &[u8] {
        self.fields.iter().find(|f| f.0 == k).map_or(b"", |f| &f.1)
    }
}

/// The lines of this watcher's own probes. A comm or a file name can hold any character but a newline breaks a line: what follows it is
/// skipped, and whatever a name claims is checked against the file itself before it is used.
pub(crate) fn parse(data: &[u8]) -> Vec<Line> {
    static R: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let head = R.get_or_init(|| Regex::new(r"(?-u)^ *.{0,64}?-(\d+) +(?:\( *[0-9-]+\) +)?\[\d+\] +\S+ +\d+\.\d+: (c_\w+): \([^)]*\) ").unwrap());
    data.split(|b| *b == b'\n').filter_map(|l| {
        // (what the pattern tries costs by the length: 20 us for a whole line with its names)
        let c = head.captures(&l[..l.len().min(256)])?;
        let s = |i: usize| std::str::from_utf8(&c[i]).ok();
        Some(Line { tid: s(1)?.parse().ok()?, event: s(2)?.into(), fields: fields(&l[c[0].len()..]) })
    }).collect()
}

/// `key=value key="a text"`: a text ends at the first quote with a space or nothing behind it.
fn fields(mut l: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    while let Some(at) = memchr::memchr(b'=', l) {
        let key = &l[l[..at].iter().rposition(|b| !(b.is_ascii_alphanumeric() || *b == b'_')).map_or(0, |i| i + 1)..at];
        l = &l[at + 1..];
        if key.is_empty() {
            continue;
        }
        let text = l.strip_prefix(b"\"").and_then(|t| memchr::memchr_iter(b'"', t).find(|i| matches!(t.get(i + 1), None | Some(b' '))).map(|n| &t[..n]));
        let n = text.map_or_else(|| l.iter().position(|b| matches!(b, b' ' | 9..=13)).unwrap_or(l.len()), |t| t.len() + 2);
        out.push((String::from_utf8_lossy(key).into_owned(), text.unwrap_or(&l[..n]).to_vec()));
        l = &l[n..];
    }
    out
}

/// A file one thread opened or wrote.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct File {
    pub(crate) tid: i32,
    pub(crate) dev: u32,
    pub(crate) ino: u64,
    pub(crate) size: u64,
    /// the owner (of private files only)
    pub(crate) uid: u32,
}

/// What is known of the rows: (thread, device, inode) -> hits, and the sums of the sizes and of the owners
type Seen = Growth<(i32, u32, u64), 3>;

/// The files opened since `seen` in the text of a table, how many rows it has, and how many it had no room for:
/// "{ common_pid: 7, dev: 1, ino: 2 } hitcount: 2 sz: 20 uid: 0". The values are sums over the hits.
fn files(text: &str, seen: &mut Seen) -> (Vec<File>, usize, u64) {
    let mut out = Vec::new();
    let (mut rows, mut lost) = (0, 0);
    for l in text.lines() {
        if let Some(n) = l.trim().strip_prefix("Dropped:") {
            lost += n.trim().parse::<u64>().unwrap_or(0);
        }
        if !l.starts_with('{') {
            continue;
        }
        let n: Vec<u64> = l.split(|c| matches!(c, ' ' | '{' | '}' | ',')).filter_map(|w| w.parse().ok()).collect();
        if n.len() >= 5 {
            rows += 1;
            let (tid, dev, ino) = (n[0] as i32, n[1] as u32, n[2]);
            if let Some([hits, size, uid]) = seen.of((tid, dev, ino), [n[3], n[4], n.get(5).copied().unwrap_or(0)]) {
                let hits = hits.max(1);
                out.push(File { tid, dev, ino, size: size / hits, uid: (uid / hits) as u32 });
            }
        }
    }
    (out, rows, lost)
}

pub(crate) struct Kernel {
    t: Tracefs,
    pub(crate) pipe: i32,
    pub(crate) missing: Vec<&'static str>,
    /// the filters in use of the events whose filter follows the host's state
    now: HashMap<&'static str, String>,
    read: Option<Table>,
    write: Option<Table>,
    share: Option<Table>,
    starts: Option<(Tracefs, Starts)>,
    pub(crate) lost: u64,
}

/// A hist trigger, the file that shows its table, and what was read there. Emptying a table takes the kernel milliseconds in which nothing is
/// counted, so it is done when it has many rows.
struct Table {
    spec: String,
    places: Places,
    sums: Sums,
    seen: Seen,
    /// rows it had no room for, already told
    dropped: u64,
}

fn definitions() -> Vec<(&'static str, Vec<String>)> {
    let packet = "mac=+12(skb->data):x16 op=+20(skb->data):x16 spa=+28(skb->data):x32 ipp=+23(skb->data):x8 sport=+34(skb->data):x16";
    let inode = "im=file->f_inode->i_mode:x16 sz=file->f_inode->i_size:s64 dev=file->f_inode->i_sb->s_dev:u32 ino=file->f_inode->i_ino:u64 magic=file->f_inode->i_sb->s_magic:x64";
    // before 6.12 uprobe_register() was a wrapper with other arguments (kernel/events/uprobes.c)
    let hook = "ino=inode->i_ino:u64 dev=inode->i_sb->s_dev:u32 off=offset:x64";
    vec![
        ("c_dev", vec!["chrdev_open rdev=inode->i_rdev:u32 mode=filp->f_mode:x32".into()]),
        ("c_unix", vec!["security_unix_stream_connect ino=other->sk_ino:u64".into(), "security_unix_stream_connect ino=other->sk_socket->file->f_inode->i_ino:u64".into()]),
        ("c_tty", vec!["tty_set_termios flags=new_termios->c_lflag:x32 index=tty->index:s32 major=tty->driver->major:s32 first=tty->driver->minor_start:s32".into()]),
        ("c_hook", vec![format!("uprobe_register {}", hook), format!("__uprobe_register {}", hook)]),
        ("c_packet", vec![format!("packet_xmit {}", packet)]),
        ("c_dhcp", vec!["udp_sendmsg num=+14($arg1):u16".into()]),
        ("c_tcp", vec!["tcp_connect dport=+12($arg1):x16 family=+16($arg1):u16 da=+0($arg1):x32 hi=+56($arg1):x64 lo=+64($arg1):x64".into()]),
        ("c_read", vec![format!("security_file_open mode=file->f_mode:x32 uid=file->f_inode->i_uid.val:u32 pm={} {}", PARENT_MODE, inode)]),
        ("c_share", vec![format!("security_file_open mode=file->f_mode:x32 {}", inode)]),
        ("c_write", vec![format!("__fput mode=file->f_mode:x32 {}", inode)]),
        ("c_out", vec![format!("__fput mode=file->f_mode:x32 gen=file->f_inode->i_generation:u32 {} {}", inode, names("file->f_path.dentry"))]),
    ]
}

impl Kernel {
    /// `big`: the size from which a written file is looked at.
    pub(crate) fn open(big: u64) -> std::io::Result<Kernel> {
        let t = Tracefs::open("dynamic_events", GROUP, INSTANCE)?;
        t.wake_at_once();
        let mut k = Kernel { t, pipe: -1, missing: Vec::new(), now: HashMap::new(), read: None, write: None, share: None, starts: None, lost: 0 };
        let [first, second] = closed(big);
        let one = k.t.define(&first).is_ok() && k.t.define(&second).is_ok();
        if !one {
            let _ = k.t.define(&format!("-:{}/c_write\n", GROUP));
        }
        for (event, forms) in definitions() {
            if one && matches!(event, "c_write" | "c_out") {
                continue;
            }
            if !forms.iter().any(|f| k.t.define(&format!("p:{}/{} {}\n", GROUP, event, f)).is_ok()) {
                k.missing.push(event);
            }
        }
        if k.missing.len() == definitions().len() {
            k.t.close();
            return Err(std::io::Error::other("no probe: arguments by name need kernel 6.6 with BTF"));
        }
        let arp = net16(0x0806);
        let ports: Vec<String> = DATABASES.iter().map(|(p, _)| format!("dport == {:#x}", net16(*p))).collect();
        let fixed = [
            // ECHO (0x8) off and ICANON (0x2) on, termios(3): lines are read that are not shown. An editor or a shell's own line
            // editing switches both off
            ("c_tty", "!(flags & 8) && flags & 2".to_string()),
            ("c_hook", String::new()),
            ("c_packet", format!("(mac == {:#x} && spa != 0) || (mac == {:#x} && ipp == 17 && sport == {:#x})", arp, net16(0x0800), net16(67))),
            ("c_dhcp", "num == 67".into()),
            ("c_tcp", ports.join(" || ")),
            // the event probe has its condition already
            ("c_out", if one { String::new() } else { written(big) }),
        ];
        for (event, filter) in fixed {
            if !k.missing.contains(&event) && k.on(event, &filter).is_err() {
                k.missing.push(event);
            }
        }
        k.read = k.table("c_read", format!("{} if mode & 1 && {} && {}", READ_TABLE, DATA, PRIVATE));
        k.write = k.table("c_write", format!("{} if mode & 2 && {}", WRITE_TABLE, DATA));
        // names a process that ends at once, and the maker of each thread
        if let Ok(t) = Tracefs::open("dynamic_events", STARTS_GROUP, STARTS) {
            match Starts::on(&t) {
                Ok(s) => k.starts = Some((t, s)),
                Err(_) => t.close(),
            }
        }
        k.missing.extend(k.starts.as_ref().map_or(vec!["task", "exec"], |s| s.1.missing()));
        match k.t.pipe() {
            Ok(fd) => k.pipe = fd,
            Err(e) => {
                k.close();
                return Err(e);
            }
        }
        Ok(k)
    }

    fn on(&self, event: &str, filter: &str) -> std::io::Result<()> {
        if !filter.is_empty() {
            self.t.filter(event, filter)?;
        }
        self.t.enable_one(event)
    }

    fn table(&mut self, event: &'static str, spec: String) -> Option<Table> {
        if self.missing.contains(&event) {
            return None;
        }
        // a quarter of its places: more than the files that one second has on most hosts
        let few = if spec.starts_with(WRITE_TABLE) { 1024 } else { 2048 };
        match Places::on(&self.t, event, &spec, few).and_then(|p| Ok((p, self.t.sums(event)?))) {
            Ok((places, sums)) => Some(Table { spec, places, sums, seen: Seen::default(), dropped: 0 }),
            Err(_) => {
                self.missing.push(event);
                None
            }
        }
    }

    /// The filter of an event that follows what the host has now: character devices, sockets of the servers. Empty: off.
    pub(crate) fn follow(&mut self, event: &'static str, filter: String) {
        if self.missing.contains(&event) || self.now.get(event).map_or(filter.is_empty(), |f| *f == filter) {
            return;
        }
        let r = if filter.is_empty() { self.t.disable_one(event) } else { self.on(event, &filter) };
        if r.is_ok() {
            self.now.insert(event, filter);
        } else if !self.missing.contains(&event) {
            self.missing.push(event);
        }
    }

    /// The file systems whose every file is counted: shares and removable disks.
    pub(crate) fn follow_mounts(&mut self, devs: &[u32]) {
        let spec = (!devs.is_empty()).then(|| {
            let d: Vec<String> = devs.iter().map(|d| format!("dev == {}", d)).collect();
            format!("{} if mode & 1 && {} && ({})", SHARE_TABLE, DATA, d.join(" || "))
        });
        if spec.as_ref() == self.share.as_ref().map(|s| &s.spec) || self.missing.contains(&"c_share") {
            return;
        }
        if let Some(old) = self.share.take() {
            let _ = old.places.off(&self.t);
        }
        if let Some(s) = spec {
            self.share = self.table("c_share", s);
        }
    }

    /// Files opened for reading that are private, files on shares and removable disks, and files written, since the last call.
    pub(crate) fn sample(&mut self) -> (Vec<File>, Vec<File>, Vec<File>) {
        let (t, lost) = (&self.t, &mut self.lost);
        let mut take = |table: &mut Option<Table>| {
            let Some(s) = table.as_mut() else { return Vec::new() };
            let Some(text) = s.sums.read().ok().flatten() else { return Vec::new() };
            let (f, rows, dropped) = files(&text, &mut s.seen);
            *lost += dropped.saturating_sub(s.dropped);
            s.dropped = dropped;
            // a table that could not be emptied goes on
            if rows >= KEPT.min(s.places.half()) && (s.places.clear(t, rows).is_ok() || s.places.is_off()) {
                s.sums.cleared();
                s.seen.clear();
                s.dropped = 0;
            }
            f
        };
        (take(&mut self.read), take(&mut self.share), take(&mut self.write))
    }

    /// Waits up to `ms`: whether the pipe can be read, and whether heard() should be called.
    pub(crate) fn wait(&mut self, ms: i32) -> (bool, bool) {
        match &mut self.starts {
            Some((_, s)) => (s.wait(&[self.pipe], ms)[0], s.is_full()),
            None => (unsafe { libc::poll(&mut libc::pollfd { fd: self.pipe, events: libc::POLLIN, revents: 0 }, 1, ms) } > 0, false),
        }
    }

    /// Who was made and what was started since the last call.
    pub(crate) fn heard(&mut self) -> Vec<Did> {
        self.starts.as_mut().map_or(Vec::new(), |s| s.1.take())
    }

    pub(crate) fn overruns(&self) -> u64 {
        self.t.overruns() + self.starts.as_ref().map_or(0, |s| s.0.overruns())
    }

    pub(crate) fn close(&mut self) {
        // open files hold the instance
        if self.pipe >= 0 {
            unsafe { libc::close(self.pipe) };
        }
        (self.read, self.write, self.share) = (None, None, None);
        if let Some((t, mut s)) = self.starts.take() {
            s.close();
            t.close();
        }
        self.t.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_on_a_close() {
        let [f, e] = closed(65536);
        assert!(f.starts_with("f:auditd_modular_collectwatch/c_write __fput mode=file->f_mode:x32 ") && f.ends_with(" de=file->f_path.dentry:x64\n"));
        assert!(e.contains(" n0=+0(+40($de)):string n1=+0(+40(+24($de))):string ") && e.ends_with(" if mode & 2 && im & 0x8000 && !(im & 0x4000) && sz >= 65536\n"));
        // both forms have the same fields
        let d = definitions();
        let old = &d.iter().find(|d| d.0 == "c_out").unwrap().1[0];
        let names = |s: &str| { let mut v: Vec<String> = s.split(" if ").next().unwrap().split(' ').filter_map(|w| Some(w.split_once('=')?.0.to_string())).collect(); v.sort(); v };
        assert_eq!(names(&e), names(old));
    }

    #[test]
    fn lines() {
        // lab, kernel 7.0
        let d = b"             cat-128457  [001] ..... 14183.503788: c_dev: (chrdev_open+0x0/0x250) rdev=7340033 mode=0x400001d\n my t-7 [000] ...2. 1.5: c_out: (__fput+0x0/0x2d0) sz=12 n0=\"a b\" n1=\"\" n2=\"/\"\n x-8 [000] ..... 1.5: other: (f+0x0/0x1) a=1\nCPU:1 [LOST 3 EVENTS]\n x-9 [000] ..... 1.5: c_tty: (f+0x0/0x1) index=-1\n";
        let l = parse(d);
        assert_eq!(l.len(), 3);
        assert_eq!((l[0].tid, l[0].event.as_str(), l[0].num("rdev"), l[0].num("mode"), l[0].num("none")), (128457, "c_dev", 7340033, 0x400001d, 0));
        assert_eq!((l[1].text("n0"), l[1].text("n1"), l[1].text("n2"), l[1].num("sz")), (&b"a b"[..], &b""[..], &b"/"[..], 12));
        assert_eq!(l[2].num("index") as i64, -1);
    }

    /// What the patterns say that this was written as at first, for all kinds of names.
    #[test]
    fn lines_with_any_name() {
        let line = Regex::new(r"(?m-u)^ *.{0,64}?-(\d+) +(?:\( *[0-9-]+\) +)?\[\d+\] +\S+ +\d+\.\d+: (c_\w+): \([^)]*\) (.*)$").unwrap();
        let field = Regex::new(r#"(?-u)(\w+)=(?:"(.*?)"(?: |$)|(\S*))"#).unwrap();
        let by_patterns = |data: &[u8]| -> Vec<Line> {
            line.captures_iter(data).map(|c| Line {
                tid: std::str::from_utf8(&c[1]).unwrap().parse().unwrap(), event: String::from_utf8(c[2].to_vec()).unwrap(),
                fields: field.captures_iter(&c[3]).map(|f| (String::from_utf8(f[1].to_vec()).unwrap(), f.get(2).or(f.get(3)).map_or(Vec::new(), |v| v.as_bytes().to_vec()))).collect(),
            }).collect()
        };
        let parts: [&[u8]; 24] = [b"\"", b"\" ", b" ", b"=", b"a=", b"n0=\"", b"x", b"_9", b"-7 [001] ..... 1.5: c_dev: (f+0x0/0x1) ", b"-", b"[000]", b": ", b"c_out", b"(", b")", b"\\",
                                 b"\xff\xfe", b"\t", b"\x0b", b"\r", "\u{e9}".as_bytes(), b"b=1 ", b"=\"\" ", b"/"];
        // a sequence without an end, the same each time
        let mut n = 1u64;
        let mut some = |max: u64| -> Vec<u8> {
            let mut next = |m: u64| { n = n.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (n >> 33) % m };
            (0..next(max)).flat_map(|_| parts[next(24) as usize]).copied().collect()
        };
        let (mut data, mut kept) = (Vec::new(), 0);
        for i in 0..20_000 {
            let mut comm = some(4);
            comm.truncate(15);
            data.clear();
            data.extend_from_slice(b"  ");
            data.extend_from_slice(&comm);
            data.extend_from_slice([&b"-42 [001] d..1. 99.000001: c_out: (__fput+0x0/0x2d0) sz=5 n0=\""[..], b"-43 ( 40) [000] ..... 1.5: c_dhcp: (f+0x0/0x10 <- g) k="][i % 2]);
            data.extend_from_slice(&some(12));
            data.extend_from_slice(b"\" n1=\"/\"\n");
            let (a, b) = (parse(&data), by_patterns(&data));
            assert_eq!(a, b, "{:?}", String::from_utf8_lossy(&data));
            kept += a.len();
        }
        assert!(kept > 19_000, "{}", kept);
    }

    #[test]
    fn rows() {
        let t = "# trigger info: hist:keys=common_pid,dev,ino:vals=hitcount,sz,uid [active]\n\n{ common_pid:       2590, dev:  264241152, ino:         12 } hitcount:          2  sz:       1000  uid:       2000\n{ common_pid:          7, dev:          1, ino:          3 } hitcount:          1  sz:          5\n\nTotals:\n    Hits: 3\n    Entries: 2\n    Dropped: 4\n";
        let mut seen = Seen::default();
        assert_eq!(files(t, &mut seen), (vec![File { tid: 2590, dev: 264241152, ino: 12, size: 500, uid: 1000 }, File { tid: 7, dev: 1, ino: 3, size: 5, uid: 0 }], 2, 4));
        // the same rows at the next look: one was opened again, longer now
        let t = t.replace("hitcount:          2  sz:       1000  uid:       2000", "hitcount:          3  sz:       1700  uid:       3000");
        assert_eq!(files(&t, &mut seen), (vec![File { tid: 2590, dev: 264241152, ino: 12, size: 700, uid: 1000 }], 2, 4));
    }

    #[test]
    fn ports() {
        assert_eq!(net16(5432).to_ne_bytes(), [0x15, 0x38]);
    }
}
