//! Bytes sent and received, summed in the kernel for each thread and connection: hist triggers on the tracepoints
//! sock_send_length and sock_recv_length, which every send through a socket passes, whatever system call made it (write,
//! sendfile, splice, io_uring). An event for each packet is never made. A hist trigger takes three keys at most: thread,
//! peer address, both ports. An IPv6 address takes two: the lower half and the ports are summed, a second table has the upper half for them. The
//! lower half alone is not enough: ff02::2 and 2001:db8::2 have the same.
//!
//! Datagrams of a socket without a fixed peer: the peer is in the call, so probes on the protocols' sendmsg functions read it, in a second step:
//! a socket with a fixed peer has none in the call, and a look at address 0 is a page fault (0.5 us each, lab).
//! tcp_finish_connect tells which connections this host opened.
//!
//! The kernel sorts and prints every row at each look, also those of connections that ended long ago: 20 000 of them cost a third of a
//! core (lab). So a table is cleared once enough of its rows are still (due()). What moves while the kernel clears (2 to 18 ms, lab) is
//! not counted: hence not at every look. Who opened a connection must not be missed: two tables have it, never cleared in the same look.
//! A table that counted nothing since the last look is not read at all, and one begins with an eighth of its places (Places): with all of them
//! from the start they were 46 MB of the kernel's memory on a host at rest (lab).
//!
//! Sources: https://docs.kernel.org/trace/histogram.html, https://docs.kernel.org/trace/fprobetrace.html (tracepoint probes, "BTF
//! arguments"), include/trace/events/sock.h, net/socket.c, net/ipv4/{udp,ping,raw,tcp_input}.c, fs/splice.c and io_uring/net.c of
//! https://github.com/torvalds/linux (Linux 6.3 has the tracepoints, 6.5 the probes on them, and sendfile through them).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};
use auditd_modular::process::lines;
use auditd_modular::starts::Starts;
use auditd_modular::tracefs::{Places, Sums as Tables, Tracefs};

pub(crate) const GROUP: &str = "auditd_modular_flowwatch";
const INSTANCE: &str = "auditd-modular-flowwatch";
const MAX_OPENED: usize = 65536;
/// A table with so many rows that did not move is cleared ...
const STILL: usize = 64;
/// ... when the last time is this long ago
const APART: Duration = Duration::from_secs(5);

const INET: u64 = 2;
const INET6: u64 = 10;

/// (event, definition, must be there). An IPv6 address cannot be read by name (a struct): it is at byte 56 of struct sock_common on every
/// 64-bit kernel that has these probes (inferred from include/net/sock.h). "opened" is an fprobe: the answer of the other host comes in an interrupt, and there
/// the kernel leaves out a kprobe when it interrupted the handler of another one (kernel/kprobes.c, "nmissed"; lab: 8 of 1161 connections).
const PROBES: &[(&str, &str)] = &[
    ("sent", "t:{} sock_send_length fam=sk->__sk_common.skc_family:u16 proto=sk->sk_protocol:u16 da=sk->__sk_common.skc_daddr:x32 pp=sk->__sk_common.skc_portpair:x32 hi=+56(sk):x64 lo=+64(sk):x64 n=ret:s32 flags=flags:x32"),
    ("received", "t:{} sock_recv_length fam=sk->__sk_common.skc_family:u16 proto=sk->sk_protocol:u16 da=sk->__sk_common.skc_daddr:x32 pp=sk->__sk_common.skc_portpair:x32 hi=+56(sk):x64 lo=+64(sk):x64 n=ret:s32 flags=flags:x32"),
    ("opened", "f:{} tcp_finish_connect fam=sk->__sk_common.skc_family:u16 da=sk->__sk_common.skc_daddr:x32 pp=sk->__sk_common.skc_portpair:x32 lo=+64(sk):x64"),
];

/// (event, the kernel function that sends such a datagram, whether the address in the call is an IPv6 one)
const DATAGRAMS: &[(&str, &str, bool)] = &[
    ("udp4", "udp_sendmsg", false), ("ping4", "ping_v4_sendmsg", false), ("raw4", "raw_sendmsg", false),
    ("udp6", "udpv6_sendmsg", true), ("ping6", "ping_v6_sendmsg", true), ("raw6", "rawv6_sendmsg", true),
];

/// The two ways to define such an event: a probe that reads only what is always there, with one on its event that reads the address when there
/// is one (from Linux 6.6), or all in one. msghdr begins with msg_name: sockaddr_in (family, port, address), sockaddr_in6 (family, port, flow,
/// address).
fn datagram(group: &str, event: &str, function: &str, six: bool) -> [Vec<String>; 2] {
    let read = |name: &str| {
        let at = if six { format!("hi=+8({name}):x64 lo=+16({name}):x64") } else { format!("da=+4({name}):x32") };
        format!("fam=+0({name}):u16 {at} dp=+2({name}):x16")
    };
    let call = "name=+0($arg2):x64 proto=sk->sk_protocol:u16 n=$arg3:u64";
    [vec![format!("f:{group}/{event}_call {function} {call}"), format!("e:{group}/{event} {group}.{event}_call name=$name:x64 proto=$proto:u16 n=$n:u64 {} if name != 0", read("$name"))],
     vec![format!("p:{group}/{event} {function} {call} {}", read("+0($arg2)"))]]
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Table {
    V4,
    V6,
    /// lower half of an IPv6 address and the ports -> upper half
    Upper,
    /// not IPv4 or IPv6: the peer is not read
    Other,
    /// a datagram with its peer in the call
    To4,
    /// the whole address, without the port
    To6,
    /// thread and lower half -> port
    Port6,
    Opened4,
    Opened6,
}

/// (event, what the table is, its hist trigger). A failed send returns a negative number: `n > 0`. MSG_PEEK (2) reads the same bytes
/// twice. Without a peer in the call its fields are what the buffer held before: `name != 0`. Families: 1 unix, 16 netlink and 38 alg do not leave the host;
/// an address of family 0 (AF_UNSPEC) counts as one of the socket's own family in udp_sendmsg(), raw_sendmsg() and rawv6_sendmsg() (lab).
/// The probes on datagrams see what a call asks for: `n < 65536`, for the kernel refuses a longer one (lab).
const TABLES: &[(&str, Table, &str)] = &[
    ("sent", Table::V4, "keys=common_pid,da,pp:vals=n,proto:size=16384 if n > 0 && fam == 2"),
    ("sent", Table::V6, "keys=common_pid,lo,pp:vals=n,proto:size=16384 if n > 0 && fam == 10"),
    ("sent", Table::Upper, "keys=hi,lo,pp:size=16384 if fam == 10"),
    ("sent", Table::Other, "keys=common_pid,fam,proto:vals=n:size=2048 if n > 0 && fam != 1 && fam != 2 && fam != 10 && fam != 16 && fam != 38"),
    ("received", Table::V4, "keys=common_pid,da,pp:vals=n,proto:size=16384 if n > 0 && fam == 2 && !(flags & 2)"),
    ("received", Table::V6, "keys=common_pid,lo,pp:vals=n,proto:size=16384 if n > 0 && fam == 10 && !(flags & 2)"),
    ("opened", Table::Opened4, "keys=da,pp:size=16384 if fam == 2"),
    ("opened", Table::Opened6, "keys=lo,pp:size=16384 if fam == 10"),
    // the same again (other order: the kernel refuses an equal trigger), for what is opened while the first is cleared
    ("opened", Table::Opened4, "keys=pp,da:size=16384 if fam == 2"),
    ("opened", Table::Opened6, "keys=pp,lo:size=16384 if fam == 10"),
    ("udp4", Table::To4, "keys=common_pid,da,dp:vals=n,proto:size=8192 if n < 65536 && name != 0 && (fam == 2 || fam == 0)"),
    ("ping4", Table::To4, "keys=common_pid,da,dp:vals=n,proto:size=2048 if n < 65536 && name != 0 && fam == 2"),
    ("raw4", Table::To4, "keys=common_pid,da,dp:vals=n,proto:size=2048 if n < 65536 && name != 0 && (fam == 2 || fam == 0)"),
    ("udp6", Table::To6, "keys=common_pid,hi,lo:vals=n,proto:size=8192 if n < 65536 && name != 0 && fam == 10"),
    ("udp6", Table::Port6, "keys=common_pid,lo,dp:size=4096 if n < 65536 && name != 0 && fam == 10"),
    ("ping6", Table::To6, "keys=common_pid,hi,lo:vals=n,proto:size=2048 if n < 65536 && name != 0 && fam == 10"),
    ("ping6", Table::Port6, "keys=common_pid,lo,dp:size=2048 if n < 65536 && name != 0 && fam == 10"),
    ("raw6", Table::To6, "keys=common_pid,hi,lo:vals=n,proto:size=2048 if n < 65536 && name != 0 && (fam == 10 || fam == 0)"),
    ("raw6", Table::Port6, "keys=common_pid,lo,dp:size=2048 if n < 65536 && name != 0 && (fam == 10 || fam == 0)"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Way {
    Out,
    In,
}

/// Who holds the socket: the thread that moved the bytes, or what the socket table says.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Who {
    Thread(i32),
    Owner(Option<i32>),
}

/// Bytes that moved since the last look.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Moved {
    pub(crate) who: Who,
    pub(crate) family: u16,
    pub(crate) proto: u16,
    /// None: not read (vsock, packet sockets, ...)
    pub(crate) peer: Option<IpAddr>,
    pub(crate) lport: u16,
    pub(crate) rport: u16,
    pub(crate) way: Way,
    pub(crate) sent: u64,
    pub(crate) received: u64,
}

pub(crate) const TCP: u16 = 6;
pub(crate) const MPTCP: u16 = 262;

/// One line of a table: the numbers by name.
struct Row(Vec<(String, u64)>);

impl Row {
    fn get(&self, k: &str) -> Option<u64> {
        self.0.iter().find(|x| x.0 == k).map(|x| x.1)
    }
}

/// The tables in the text of a hist file: (the keys of the trigger, its rows, entries the kernel dropped).
fn tables(text: &str) -> Vec<(String, Vec<Row>, u64)> {
    let mut out: Vec<(String, Vec<Row>, u64)> = Vec::new();
    for l in text.lines() {
        if let Some(t) = l.strip_prefix("# trigger info: hist:keys=") {
            out.push((t.split(':').next().unwrap_or("").to_string(), Vec::new(), 0));
        } else if let Some(t) = out.last_mut() {
            if l.starts_with('{') {
                let mut words = l.split(|c| matches!(c, ' ' | '{' | '}' | ',')).filter(|w| !w.is_empty());
                let mut row = Vec::new();
                while let (Some(k), Some(v)) = (words.next(), words.next()) {
                    if let (Some(k), Ok(v)) = (k.strip_suffix(':'), v.parse()) {
                        row.push((k.to_string(), v));
                    }
                }
                t.1.push(Row(row));
            } else if let Some(n) = l.trim().strip_prefix("Dropped:") {
                t.2 = n.trim().parse().unwrap_or(0);
            }
        }
    }
    out
}

/// How many rows each table has, without reading them.
fn rows_of(text: &str) -> Vec<(&str, usize)> {
    text.split("# trigger info: hist:keys=").skip(1).map(|t| (t.split(':').next().unwrap_or(""), t.matches("\n{").count())).collect()
}

fn keys(spec: &str) -> &str {
    spec.trim_start_matches("keys=").split(':').next().unwrap_or("")
}

fn size(spec: &str) -> usize {
    spec.split(":size=").nth(1).and_then(|s| s.split(' ').next()).and_then(|s| s.parse().ok()).unwrap_or(2048)
}

/// The tables of one event to clear now, in this order: `rows` is (number in TABLES, how many rows), `half` how many are too many, `still` how
/// many of them did not move at the last look, `rested` whether the last time is long ago.
fn due(rows: &[(usize, usize)], half: impl Fn(usize) -> usize, still: impl Fn(usize) -> usize, rested: impl Fn(usize) -> bool) -> Vec<usize> {
    let mut out: Vec<usize> = Vec::new();
    for (i, n) in rows {
        let kind = TABLES[*i].1;
        // the other table of the same connections keeps what is opened in the meantime
        let twin = matches!(kind, Table::Opened4 | Table::Opened6) && out.iter().any(|o| TABLES[*o].1 == kind);
        if !twin && (*n >= half(*i) || still(*i) >= STILL && rested(*i)) {
            out.push(*i);
        }
    }
    // the second half of an address goes with its sums, and before them: no sum may be left without its address
    for i in out.clone() {
        if let Some(s) = sums_of(i).filter(|s| rows.iter().any(|r| r.0 == *s) && !out.contains(s)) {
            out.push(s);
        }
    }
    out.sort_by_key(|i| sums_of(*i).is_none());
    out
}

/// The table with the sums that this one completes.
fn sums_of(i: usize) -> Option<usize> {
    let kind = match TABLES[i].1 {
        Table::Upper => Table::V6,
        Table::Port6 => Table::To6,
        _ => return None,
    };
    TABLES.iter().position(|t| t.0 == TABLES[i].0 && t.1 == kind)
}

fn v4(da: u64) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from((da as u32).to_ne_bytes()))
}

fn v6(hi: u64, lo: u64) -> IpAddr {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&hi.to_ne_bytes());
    b[8..].copy_from_slice(&lo.to_ne_bytes());
    let a = Ipv6Addr::from(b);
    a.to_ipv4_mapped().map_or(IpAddr::V6(a), IpAddr::V4)
}

/// skc_portpair: the peer's port in network order, then the own one in the host's.
fn ports(pp: u64) -> (u16, u16) {
    let b = (pp as u32).to_ne_bytes();
    (u16::from_ne_bytes([b[2], b[3]]), u16::from_be_bytes([b[0], b[1]]))
}

type Seen = HashMap<(usize, u64, u64, u64), u64>;

/// The state of the sums between two looks, apart from the kernel so that it can be tested.
#[derive(Default)]
struct Sums {
    seen: Seen,
    /// (lower half, ports) -> upper half
    upper: HashMap<(u64, u64), u64>,
    /// (thread, lower half) -> port
    port6: HashMap<(u64, u64), u64>,
    /// opened by this host, and those from before the set was full: one that still moves bytes is kept
    opened: HashSet<(u64, u64)>,
    older: HashSet<(u64, u64)>,
    /// (thread, lower half, ports) -> protocol, bytes received: of rows whose address was not known yet
    waiting: HashMap<(u64, u64, u64), (u16, u64)>,
    /// number in TABLES -> rows that moved at the last look
    active: HashMap<usize, usize>,
    /// connections that were there before the watcher, or when a table had no room: whether they were accepted
    before: Before,
}

/// The peer, its port, and the own one.
type Conn = (IpAddr, u16, u16);

/// The connections of the host at one moment.
#[derive(Default)]
struct Before {
    ways: HashMap<Conn, Way>,
    /// Some: a connection that is not in `ways` may have been opened here without a notice of it. If its own port is none of these, it was
    listening: Option<HashSet<u16>>,
}

impl Sums {
    /// How much a sum grew.
    fn grown(&mut self, t: usize, k: [u64; 3], now: u64) -> u64 {
        let was = self.seen.insert((t, k[0], k[1], k[2]), now).unwrap_or(0);
        let n = if now >= was { now - was } else { now };
        if n > 0 {
            *self.active.entry(t).or_default() += 1;
        }
        n
    }

    fn open(&mut self, c: (u64, u64)) {
        if self.opened.len() >= MAX_OPENED && !self.opened.contains(&c) {
            self.older = std::mem::take(&mut self.opened);
        }
        self.opened.insert(c);
    }

    fn way(&mut self, proto: u16, addr: u64, pp: u64, peer: IpAddr) -> Way {
        if proto != TCP && proto != MPTCP {
            return Way::Out;
        }
        if self.opened.contains(&(addr, pp)) {
            return Way::Out;
        }
        if self.older.contains(&(addr, pp)) {
            self.open((addr, pp));
            return Way::Out;
        }
        let (l, r) = ports(pp);
        // a connection made since then that this host did not open was accepted
        let new = if self.before.listening.as_ref().map_or(true, |p| p.contains(&l)) { Way::In } else { Way::Out };
        self.before.ways.get(&(peer, r, l)).copied().unwrap_or(new)
    }

    /// The connections that moved bytes before this look, and their ways.
    fn ways(&mut self) -> Vec<(Conn, Way)> {
        let all: Vec<_> = self.seen.keys().filter_map(|&(t, _, a, pp)| Some((a, pp, match TABLES[t].1 {
            Table::V4 => v4(a),
            Table::V6 => v6(*self.upper.get(&(a, pp))?, a),
            _ => return None,
        }))).collect();
        all.into_iter().map(|(a, pp, peer)| ((peer, ports(pp).1, ports(pp).0), self.way(TCP, a, pp, peer))).collect()
    }

    /// One that was accepted before all were read stays that, also when its server does not listen any more.
    fn keep(&mut self, known: Vec<(Conn, Way)>) {
        for (c, w) in known {
            self.before.ways.entry(c).and_modify(|now| *now = w);
        }
    }

    /// How many rows of a table did not move at the last look.
    fn still(&self, i: usize, rows: usize) -> usize {
        rows.saturating_sub(self.active.get(&sums_of(i).unwrap_or(i)).copied().unwrap_or(0))
    }

    /// The rows of all tables of one look: (number in TABLES, rows).
    fn moved(&mut self, all: &[(usize, Vec<Row>)]) -> Vec<Moved> {
        self.active.clear();
        for (t, rows) in all {
            for r in rows {
                match TABLES[*t].1 {
                    Table::Upper => if let (Some(h), Some(l), Some(p)) = (r.get("hi"), r.get("lo"), r.get("pp")) {
                        if self.upper.len() >= MAX_OPENED { self.upper.clear() }
                        self.upper.insert((l, p), h);
                    },
                    Table::Port6 => if let (Some(t), Some(l), Some(p)) = (r.get("common_pid"), r.get("lo"), r.get("dp")) {
                        if self.port6.len() >= MAX_OPENED { self.port6.clear() }
                        self.port6.insert((t, l), p);
                    },
                    Table::Opened4 | Table::Opened6 => if let (Some(a), Some(p)) = (r.get("da").or(r.get("lo")), r.get("pp")) {
                        self.open((a, p));
                    },
                    _ => {}
                }
            }
        }
        let mut out = Vec::new();
        let known: Vec<_> = self.waiting.iter().filter_map(|(k, v)| Some((*k, *v, *self.upper.get(&(k.1, k.2))?))).collect();
        for ((tid, a, pp), (proto, n), h) in known {
            self.waiting.remove(&(tid, a, pp));
            let (peer, (lport, rport)) = (v6(h, a), ports(pp));
            if !peer.is_unspecified() {
                let family = if peer.is_ipv6() { INET6 } else { INET } as u16;
                out.push(Moved { who: Who::Thread(tid as i32), family, proto, peer: Some(peer), lport, rport, way: self.way(proto, a, pp, peer), sent: 0, received: n });
            }
        }
        for (t, rows) in all {
            let (event, kind, _) = TABLES[*t];
            for r in rows {
                let (Some(tid), Some(n), Some(hits)) = (r.get("common_pid"), r.get("n"), r.get("hitcount")) else { continue };
                // the protocol is summed as well: the sum of equal numbers
                let proto = |r: &Row| r.get("proto").map(|p| (p / hits.max(1)) as u16);
                let mut m = Moved { who: Who::Thread(tid as i32), family: INET as u16, proto: 0, peer: None, lport: 0, rport: 0, way: Way::Out, sent: 0, received: 0 };
                let n = match kind {
                    Table::Other => {
                        let (Some(f), Some(p)) = (r.get("fam"), r.get("proto")) else { continue };
                        m.family = f as u16;
                        m.proto = p as u16;
                        self.grown(*t, [tid, f, p], n)
                    }
                    Table::V4 | Table::V6 => {
                        let Some(a) = r.get(if kind == Table::V4 { "da" } else { "lo" }) else { continue };
                        let (Some(pp), Some(p)) = (r.get("pp"), proto(r)) else { continue };
                        let peer = if kind == Table::V4 { v4(a) } else {
                            match self.upper.get(&(a, pp)) {
                                Some(h) => v6(*h, a),
                                // nothing sent yet: the address is known with the first byte
                                None if event == "received" => {
                                    if self.waiting.len() >= MAX_OPENED { self.waiting.clear() }
                                    self.waiting.entry((tid, a, pp)).or_insert((p, 0)).1 += self.grown(*t, [tid, a, pp], n);
                                    continue;
                                }
                                None => v6(0, a),
                            }
                        };
                        let n = self.grown(*t, [tid, a, pp], n);
                        // no fixed peer: the probes on the datagram functions have it
                        if n == 0 || peer.is_unspecified() {
                            continue;
                        }
                        (m.lport, m.rport) = ports(pp);
                        m.proto = p;
                        m.peer = Some(peer);
                        m.way = self.way(p, a, pp, peer);
                        n
                    }
                    Table::To4 | Table::To6 => {
                        let Some(p) = proto(r) else { continue };
                        let (a, b, dp) = if kind == Table::To4 {
                            let (Some(a), Some(dp)) = (r.get("da"), r.get("dp")) else { continue };
                            (a, dp, dp)
                        } else {
                            let (Some(h), Some(l)) = (r.get("hi"), r.get("lo")) else { continue };
                            (h, l, self.port6.get(&(tid, l)).copied().unwrap_or(0))
                        };
                        let peer = if kind == Table::To4 { v4(a) } else { v6(a, b) };
                        // an IPv4 peer of an IPv6 socket is sent, and counted, by the IPv4 function
                        if kind == Table::To6 && peer.is_ipv4() {
                            continue;
                        }
                        m.proto = p;
                        m.rport = if p == 17 || p == 136 { u16::from_be_bytes((dp as u16).to_ne_bytes()) } else { 0 };
                        m.peer = Some(peer);
                        self.grown(*t, [tid, a, b], n)
                    }
                    _ => continue,
                };
                if n > 0 {
                    if event == "received" { m.received = n } else { m.sent = n }
                    if m.peer.map_or(false, |p| p.is_ipv6()) { m.family = INET6 as u16 }
                    out.push(m);
                }
            }
        }
        out
    }
}

pub(crate) struct Kernel {
    t: Tracefs,
    sums: Sums,
    /// numbers in TABLES that are on
    on: BTreeMap<usize, Places>,
    /// event -> its tables; "opened" last: every connection in the other tables is in it by then
    tables: Vec<(&'static str, Tables)>,
    /// entries the kernel had no room for, already told
    dropped: HashMap<usize, u64>,
    /// how many rows of each table did not move at the last look, and when it was cleared
    still: HashMap<usize, usize>,
    cleared: HashMap<usize, Instant>,
    /// when a table of the connections opened here had no room, and all connections were read
    asked: Option<Instant>,
    /// ... and again since then
    blind: bool,
    /// what the kernel refused at the last look
    pub(crate) refused: Option<std::io::Error>,
    pub(crate) lost: u64,
    pub(crate) missing: Vec<&'static str>,
    /// tells the process of a thread that is gone
    pub(crate) starts: Starts,
}

impl Kernel {
    pub(crate) fn open() -> std::io::Result<Kernel> {
        Kernel::open_as(GROUP, INSTANCE, 8)
    }

    /// `part`: a table begins with one of so many parts of its places.
    fn open_as(group: &'static str, instance: &'static str, part: usize) -> std::io::Result<Kernel> {
        let t = Tracefs::open("dynamic_events", group, instance)?;
        let r = (|| {
            let (mut missing, mut on) = (Vec::new(), BTreeMap::new());
            for (event, def) in PROBES {
                t.define(&format!("{}\n", def.replacen("{}", &format!("{}/{}", group, event), 1)))
                    .map_err(|e| std::io::Error::new(e.kind(), format!("probe {}: {}", event, e)))?;
            }
            for (event, function, six) in DATAGRAMS {
                let [two, one] = datagram(group, event, function, *six);
                if two.iter().any(|d| t.define(&format!("{}\n", d)).is_err()) {
                    let _ = t.define(&format!("-:{}/{}_call\n", group, event));
                    if t.define(&format!("{}\n", one[0])).is_err() {
                        missing.push(*event);
                    }
                }
            }
            // which connections were opened here, before their bytes
            let first = |e: &str| e != "opened";
            let mut order: Vec<usize> = (0..TABLES.len()).filter(|i| !missing.contains(&TABLES[*i].0)).collect();
            order.sort_by_key(|i| first(TABLES[*i].0));
            for i in order {
                on.insert(i, Places::on(&t, TABLES[i].0, TABLES[i].2, (size(TABLES[i].2) / part).max(128))?);
            }
            let mut events: Vec<&'static str> = Vec::new();
            for i in on.keys() {
                if !events.contains(&TABLES[*i].0) {
                    events.push(TABLES[*i].0);
                }
            }
            events.sort_by_key(|e| *e == "opened");
            let tables = events.into_iter().map(|e| Ok((e, t.sums(e)?))).collect::<std::io::Result<Vec<_>>>()?;
            let starts = Starts::on(&t)?;
            missing.extend(starts.missing());
            Ok((missing, on, tables, starts))
        })();
        match r {
            // the connections that are there are read last: one that is opened from here on is in the tables
            Ok((missing, on, tables, starts)) => Ok(Kernel { t, sums: Sums { before: connections(false), ..Sums::default() }, on, tables, dropped: HashMap::new(), still: HashMap::new(), cleared: HashMap::new(), asked: None, blind: false, refused: None, lost: 0, missing, starts }),
            Err(e) => {
                t.close();
                Err(e)
            }
        }
    }

    /// What moved since the last look.
    pub(crate) fn sample(&mut self) -> std::io::Result<Vec<Moved>> {
        let (mut all, mut cleared) = (Vec::new(), Vec::new());
        // of each kind of table of the connections opened here: the fewest that one of its twins had no room for
        let mut unknown: HashMap<bool, u64> = HashMap::new();
        self.refused = self.on.values_mut().filter(|p| p.is_off()).filter_map(|p| p.clear(&self.t, 0).err()).last();
        for (e, sums) in &mut self.tables {
            let e = *e;
            let Some(text) = sums.read()? else { continue };
            // makes room, before anything else is done: what is sent while the kernel writes the text is not counted
            let rows: Vec<(usize, usize)> = rows_of(&text).into_iter()
                .filter_map(|(k, n)| Some((self.on.keys().copied().find(|i| TABLES[*i].0 == e && keys(TABLES[*i].2) == k)?, n))).collect();
            for i in due(&rows, |i| self.on[&i].half(), |i| self.still.get(&i).copied().unwrap_or(0), |i| self.cleared.get(&i).map_or(true, |t| t.elapsed() >= APART)) {
                let n = rows.iter().find(|r| r.0 == i).map_or(0, |r| r.1);
                let table = self.on.get_mut(&i).unwrap();
                let r = table.clear(&self.t, n);
                // a table that could not be emptied goes on
                if r.is_ok() || table.is_off() {
                    sums.cleared();
                    self.cleared.insert(i, Instant::now());
                    cleared.push(i);
                }
                self.refused = r.err().or(self.refused.take());
            }
            for (k, rows, dropped) in tables(&text) {
                let Some(i) = self.on.keys().copied().find(|i| TABLES[*i].0 == e && keys(TABLES[*i].2) == k) else { continue };
                let was = self.dropped.insert(i, dropped);
                let n = dropped.saturating_sub(was.unwrap_or(0));
                self.lost += n;
                if matches!(TABLES[i].1, Table::Opened4 | Table::Opened6) {
                    // one that was emptied at the last look has missed what came meanwhile
                    let n = n + (was.is_none() && self.cleared.contains_key(&i)) as u64;
                    unknown.entry(TABLES[i].1 == Table::Opened4).and_modify(|m| *m = n.min(*m)).or_insert(n);
                }
                if cleared.contains(&i) {
                    self.dropped.remove(&i);
                }
                all.push((i, rows));
            }
        }
        // more connections were opened at once than the table can hold: which of them, the host's sockets say
        self.blind |= unknown.values().any(|n| *n > 0);
        let rested = self.asked.map(|t| t.elapsed() >= APART);
        if self.blind && rested != Some(false) {
            (self.asked, self.blind) = (Some(Instant::now()), false);
            let known = self.sums.ways();
            self.sums.before = connections(true);
            self.sums.keep(known);
        } else if !self.blind && rested == Some(true) {
            // since then the kernel told of every one that was opened here: any other one was accepted, also by a server that is new
            self.sums.before.listening = None;
        }
        let m = self.sums.moved(&all);
        self.still.retain(|i, _| !cleared.contains(i));
        self.still.extend(all.iter().filter(|(i, _)| !cleared.contains(i)).map(|(i, r)| (*i, self.sums.still(*i, r.len()))));
        self.sums.seen.retain(|k, _| !cleared.contains(&k.0));
        Ok(m)
    }

    pub(crate) fn overruns(&self) -> u64 {
        self.t.overruns()
    }

    pub(crate) fn close(&mut self) {
        // open files hold the instance
        self.starts.close();
        self.tables.clear();
        self.t.close();
    }
}

/// The TCP connections of every network namespace now, and whether they were accepted: their own port is one that something
/// listens on. (A connection opened from a listening port looks accepted; those made later are known from the kernel.) `more`: there are others
/// that the kernel did not tell.
fn connections(more: bool) -> Before {
    let mut spaces = HashSet::new();
    let mut out = HashMap::new();
    let mut servers = HashSet::new();
    for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        if e.file_name().to_str().map_or(true, |n| n.parse::<u32>().is_err()) {
            continue;
        }
        let Ok(ns) = std::fs::read_link(e.path().join("ns/net")) else { continue };
        if !spaces.insert(ns) {
            continue;
        }
        let all: Vec<_> = ["tcp", "tcp6"].iter().flat_map(|f| lines(e.path().join("net").join(f)).skip(1).filter_map(|l| socket_line(&l))).collect();
        let listening: HashSet<u16> = all.iter().filter(|x| x.3 == 10).map(|x| x.0).collect();
        out.extend(all.iter().filter(|x| x.3 != 10).map(|x| ((x.1, x.2, x.0), if listening.contains(&x.0) { Way::In } else { Way::Out })));
        servers.extend(listening);
    }
    Before { ways: out, listening: more.then_some(servers) }
}

/// A line of /proc/net/tcp{,6}: own port, peer, peer's port, state (proc_net_tcp: addresses as 32-bit words in host order).
fn socket_line(l: &str) -> Option<(u16, IpAddr, u16, u8)> {
    let f: Vec<&str> = l.split_whitespace().take(4).collect();
    let port = |s: &str| u16::from_str_radix(s, 16).ok();
    let (_, lp) = f.get(1)?.split_once(':')?;
    let (ra, rp) = f.get(2)?.split_once(':')?;
    let words: Vec<[u8; 4]> = (0..ra.len() / 8).filter_map(|i| u32::from_str_radix(&ra[i * 8..i * 8 + 8], 16).ok().map(u32::to_ne_bytes)).collect();
    let peer = match words[..] {
        [a] => IpAddr::V4(Ipv4Addr::from(a)),
        [a, b, c, d] => {
            let a = Ipv6Addr::from(<[u8; 16]>::try_from([a, b, c, d].concat()).ok()?);
            a.to_ipv4_mapped().map_or(IpAddr::V6(a), IpAddr::V4)
        }
        _ => return None,
    };
    Some((port(lp)?, peer, port(rp)?, u8::from_str_radix(f.get(3)?, 16).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(event: &str, text: &str) -> Vec<(usize, Vec<Row>)> {
        tables(text).into_iter().map(|(k, r, _)| (TABLES.iter().position(|t| t.0 == event && keys(t.2) == k).unwrap(), r)).collect()
    }

    // as the kernel wrote it (7.0), numbers changed: 192.0.2.7:443 from port 51000
    fn pp(peer: u16, own: u16) -> u64 {
        let (p, o) = (peer.to_be_bytes(), own.to_ne_bytes());
        u32::from_ne_bytes([p[0], p[1], o[0], o[1]]) as u64
    }

    /// On the running kernel, when the test may (root).
    #[test]
    fn a_server_that_starts_after_too_many_connections() {
        use std::net::{TcpListener, TcpStream};
        if !auditd_modular::tracefs::testable() {
            return;
        }
        let mut k = Kernel::open_as("amod_test_many", "amod-test-many", 128).unwrap();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let open = |l: &TcpListener, n: usize| (0..n).map(|_| (TcpStream::connect(l.local_addr().unwrap()).unwrap(), l.accept().unwrap().0)).collect::<Vec<_>>();
            // the way of what the server's side of one connection receives
            let way = |k: &mut Kernel| {
                let l = TcpListener::bind("127.0.0.1:0").unwrap();
                let (mut c, mut a) = open(&l, 1).pop().unwrap();
                std::io::Write::write_all(&mut c, &[1; 100]).unwrap();
                std::io::Read::read_exact(&mut a, &mut [0; 100]).unwrap();
                let m = k.sample().unwrap();
                m.iter().find(|m| m.lport == l.local_addr().unwrap().port() && m.received == 100).map(|m| m.way)
            };
            assert_eq!(way(&mut k), Some(Way::In));
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let c = open(&l, 150);
            k.sample().unwrap();
            assert!(k.lost > 0 && k.sums.before.listening.is_some(), "{}", k.lost);
            // one that is not known may have been opened here
            assert_eq!(way(&mut k), Some(Way::Out));
            // some time later: what one of the two tables missed while it was emptied, the other one had no room for
            k.asked = Some(Instant::now() - APART);
            k.sample().unwrap();
            assert!(k.sums.before.listening.is_some());
            // and then nothing is missing any more
            k.asked = Some(Instant::now() - APART);
            k.sample().unwrap();
            assert_eq!((way(&mut k), c.len()), (Some(Way::In), 150));
        }));
        k.close();
        assert!(r.is_ok());
    }

    /// On the running kernel, when the test may (root): who opened a connection is known also of those made while the watcher starts.
    #[test]
    fn connections_made_during_the_start() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
        if !auditd_modular::tracefs::testable() {
            return;
        }
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let (to, started) = (l.local_addr().unwrap(), AtomicBool::new(false));
        let (k, mut all) = std::thread::scope(|s| {
            let made = s.spawn(|| {
                let mut all = Vec::new();
                while !started.load(Relaxed) {
                    all.push((TcpStream::connect(to).unwrap(), l.accept().unwrap().0));
                    std::thread::sleep(Duration::from_millis(2));
                }
                all
            });
            let k = Kernel::open_as("amod_test_start", "amod-test-start", 8);
            started.store(true, Relaxed);
            (k, made.join().unwrap())
        });
        let mut k = k.unwrap();
        for (c, a) in &mut all {
            c.write_all(&[1; 100]).unwrap();
            a.read_exact(&mut [0; 100]).unwrap();
        }
        let m = k.sample().unwrap();
        k.close();
        let of = |here: bool, way: Way| m.iter().filter(|m| if here { m.rport } else { m.lport } == to.port() && m.way == way).count();
        assert!(all.len() > 10, "{}", all.len());
        assert_eq!([of(true, Way::Out), of(true, Way::In), of(false, Way::In), of(false, Way::Out)], [all.len(), 0, all.len(), 0]);
    }

    /// On the running kernel, when the test may (root).
    #[test]
    fn what_this_kernel_counts() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream, UdpSocket};
        use std::os::fd::AsRawFd;
        if !auditd_modular::tracefs::testable() {
            return;
        }
        let mut k = Kernel::open_as("amod_test_flow", "amod-test-flow", 8).unwrap();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert!(k.missing.is_empty(), "{:?}", k.missing);
            let mine = |k: &mut Kernel, port: u16| -> Vec<(u16, u16, Way, u64, u64)> {
                let mut v: Vec<_> = k.sample().unwrap().into_iter().filter(|m| m.lport == port || m.rport == port)
                    .map(|m| (m.family, m.proto, m.way, m.sent, m.received)).collect();
                v.sort_by_key(|m| (m.0, m.1, m.2 == Way::In, m.3, m.4));
                v
            };
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
            let (mut a, _) = l.accept().unwrap();
            c.write_all(&[1; 5000]).unwrap();
            a.read_exact(&mut [0; 5000]).unwrap();
            assert_eq!(mine(&mut k, port), [(2, 6, Way::Out, 5000, 0), (2, 6, Way::In, 0, 5000)]);
            assert!(mine(&mut k, port).is_empty());
            // datagrams: to an address in the call, also one of family 0, and on a socket with a fixed peer
            let u = UdpSocket::bind("127.0.0.1:0").unwrap();
            let to = u.local_addr().unwrap().port();
            let s = UdpSocket::bind("127.0.0.1:0").unwrap();
            s.send_to(&[2; 300], ("127.0.0.1", to)).unwrap();
            let addr = libc::sockaddr_in { sin_family: 0, sin_port: to.to_be(), sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes([127, 0, 0, 1]) }, sin_zero: [0; 8] };
            let n = unsafe { libc::sendto(s.as_raw_fd(), [3u8; 70].as_ptr() as *const _, 70, 0, &addr as *const _ as *const _, 16) };
            assert_eq!(n, 70);
            assert_eq!(mine(&mut k, to), [(2, 17, Way::Out, 370, 0)]);
            // one that the kernel refuses never left
            assert!(s.send_to(&[6; 70_000], ("127.0.0.1", to)).is_err());
            assert!(mine(&mut k, to).is_empty());
            s.connect(("127.0.0.1", to)).unwrap();
            s.send(&[4; 11]).unwrap();
            assert_eq!(mine(&mut k, to), [(2, 17, Way::Out, 11, 0)]);
            if let (Ok(u6), Ok(s6)) = (UdpSocket::bind("[::1]:0"), UdpSocket::bind("[::1]:0")) {
                let to = u6.local_addr().unwrap().port();
                s6.send_to(&[5; 40], ("::1", to)).unwrap();
                assert!(s6.send_to(&[5; 70_000], ("::1", to)).is_err());
                assert_eq!(mine(&mut k, to), [(10, 17, Way::Out, 40, 0)]);
            }
            // a row for each thread: the table gets more places, and nothing is counted twice
            let i = TABLES.iter().position(|t| t.0 == "sent" && t.1 == Table::V4).unwrap();
            let half = k.on[&i].half();
            for _ in 0..half + 50 {
                let mut c = c.try_clone().unwrap();
                std::thread::spawn(move || c.write_all(b"x").unwrap()).join().unwrap();
            }
            let out = |v: Vec<(u16, u16, Way, u64, u64)>| v.iter().map(|m| m.3).sum::<u64>();
            assert_eq!((half, out(mine(&mut k, port))), (1024, half as u64 + 50));
            assert_eq!((k.on[&i].half(), k.lost), (8192, 0));
            c.write_all(&[1; 60]).unwrap();
            assert_eq!(out(mine(&mut k, port)), 60);
        }));
        k.close();
        assert!(r.is_ok());
    }

    #[test]
    fn tcp_grows_and_knows_who_opened() {
        let da = u32::from_ne_bytes([192, 0, 2, 7]);
        let line = |n: u64| format!("# event histogram\n#\n# trigger info: hist:keys=common_pid,da,pp:vals=hitcount,n,proto:sort=hitcount:size=16384 if n > 0 && fam == 2 [active]\n#\n\n\
            {{ common_pid:       4242, da: {:>10}, pp: {:>10} }} hitcount:          3  n: {:>10}  proto:         18\n\nTotals:\n    Hits: 3\n    Entries: 1\n    Dropped: 0\n", da, pp(443, 51000), n);
        let mut s = Sums::default();
        let m = s.moved(&rows("sent", &line(1000)));
        assert_eq!(m, [Moved { who: Who::Thread(4242), family: 2, proto: 6, peer: Some("192.0.2.7".parse().unwrap()), lport: 51000, rport: 443, way: Way::In, sent: 1000, received: 0 }]);
        assert!(s.moved(&rows("sent", &line(1000))).is_empty()); // nothing new
        let open = format!("# trigger info: hist:keys=da,pp:vals=hitcount:sort=hitcount:size=16384 if fam == 2 [active]\n{{ da: {}, pp: {} }} hitcount: 1\n", da, pp(443, 51000));
        let mut all = rows("opened", &open);
        all.extend(rows("sent", &line(1500)));
        let m = s.moved(&all);
        assert_eq!((m[0].sent, m[0].way), (500, Way::Out));
        assert_eq!(s.moved(&rows("sent", &line(20)))[0].sent, 20); // the table was cleared
    }

    #[test]
    fn a_connection_from_before_and_datagrams() {
        let da = u32::from_ne_bytes([192, 0, 2, 7]) as u64;
        let ways = HashMap::from([(("192.0.2.7".parse().unwrap(), 443, 51000), Way::Out)]);
        let mut s = Sums { before: Before { ways, listening: None }, ..Sums::default() };
        assert_eq!(s.way(6, da, pp(443, 51000), v4(da)), Way::Out);
        assert_eq!(s.way(6, da, pp(443, 51001), v4(da)), Way::In);
        // some opened connections were not told: one is accepted only if a server has its port
        s.before.listening = Some(HashSet::from([8080]));
        assert_eq!((s.way(6, da, pp(443, 51001), v4(da)), s.way(6, da, pp(50000, 8080), v4(da))), (Way::Out, Way::In));
        let t = format!("# trigger info: hist:keys=common_pid,da,dp:vals=hitcount,n,proto:sort=hitcount:size=8192 if name != 0 && fam == 2 [active]\n{{ common_pid: 7, da: {}, dp: {} }} hitcount: 2 n: 300 proto: 34\n", da, u16::from_ne_bytes(53u16.to_be_bytes()));
        let m = s.moved(&rows("udp4", &t));
        assert_eq!((m[0].proto, m[0].rport, m[0].sent, m[0].way), (17, 53, 300, Way::Out));
        // the same datagrams on the tracepoint: no peer there
        let t = "# trigger info: hist:keys=common_pid,da,pp:vals=hitcount,n,proto:sort=hitcount:size=16384 if n > 0 && fam == 2 [active]\n{ common_pid: 7, da: 0, pp: 5 } hitcount: 2 n: 300 proto: 34\n";
        assert!(s.moved(&rows("sent", t)).is_empty());
        // another family has no address
        let t = "# trigger info: hist:keys=common_pid,fam,proto:vals=hitcount,n:sort=hitcount:size=2048 if n > 0 [active]\n{ common_pid: 7, fam: 40, proto: 0 } hitcount: 2 n: 9\n";
        assert_eq!((s.moved(&rows("sent", t))[0].family, 9), (40, 9));
    }

    #[test]
    fn equal_lower_halves() {
        let half = |a: &str| {
            let b = a.parse::<Ipv6Addr>().unwrap().octets();
            (u64::from_ne_bytes(b[..8].try_into().unwrap()), u64::from_ne_bytes(b[8..].try_into().unwrap()))
        };
        let ((h, l), (mh, ml)) = (half("2001:db8::2"), half("ff02::2"));
        assert_eq!(l, ml);
        let own = pp(443, 51000);
        let text = format!("# trigger info: hist:keys=common_pid,lo,pp:vals=hitcount,n,proto:size=1\n{{ common_pid: 7, lo: {l}, pp: {own} }} hitcount: 1 n: 900 proto: 6\n\
                            # trigger info: hist:keys=hi,lo,pp:vals=hitcount:size=1\n{{ hi: {h}, lo: {l}, pp: {own} }} hitcount: 1\n{{ hi: {mh}, lo: {l}, pp: 58 }} hitcount: 1\n");
        assert_eq!(rows_of(&text), [("common_pid,lo,pp", 1), ("hi,lo,pp", 2)]);
        let mut s = Sums::default();
        assert_eq!(s.moved(&rows("sent", &text))[0].peer, Some("2001:db8::2".parse().unwrap()));
        // one thread sends datagrams to both
        let dp = |p: u16| u16::from_ne_bytes(p.to_be_bytes());
        let text = format!("# trigger info: hist:keys=common_pid,hi,lo:vals=hitcount,n,proto:size=1\n{{ common_pid: 7, hi: {h}, lo: {l} }} hitcount: 2 n: 300 proto: 34\n\
                            {{ common_pid: 7, hi: {mh}, lo: {l} }} hitcount: 1 n: 5 proto: 17\n# trigger info: hist:keys=common_pid,lo,dp:vals=hitcount:size=1\n{{ common_pid: 7, lo: {l}, dp: {} }} hitcount: 3\n", dp(53));
        let m = s.moved(&rows("udp6", &text));
        assert_eq!(m.iter().map(|m| (m.peer.unwrap().to_string(), m.rport, m.sent)).collect::<Vec<_>>(), [("2001:db8::2".to_string(), 53, 300), ("ff02::2".to_string(), 53, 5)]);
    }

    #[test]
    fn when_a_table_is_cleared() {
        let at = |e: &str, k: Table| TABLES.iter().position(|t| t.0 == e && t.1 == k).unwrap();
        let (v4, v6, upper) = (at("sent", Table::V4), at("sent", Table::V6), at("sent", Table::Upper));
        // connections that ended; not those that go on, and not again at once
        let due = |rows: &[(usize, usize)], still: &dyn Fn(usize) -> usize, rested: &dyn Fn(usize) -> bool| super::due(rows, |_| 8192, still, rested);
        assert_eq!(due(&[(v4, 100)], &|_| 100, &|_| true), [v4]);
        assert!(due(&[(v4, 5000)], &|_| 10, &|_| true).is_empty() && due(&[(v4, 100)], &|_| 100, &|_| false).is_empty());
        // half full: always
        assert_eq!(due(&[(v4, 8192)], &|_| 0, &|_| false), [v4]);
        assert_eq!(super::due(&[(v4, 1024)], |_| 1024, |_| 0, |_| false), [v4]);
        // an address goes before its sums, and never without them
        assert_eq!(due(&[(v4, 1), (v6, 100), (upper, 100)], &|i| if i == upper { 100 } else { 0 }, &|_| true), [upper, v6]);
        assert_eq!(due(&[(v6, 100), (upper, 100)], &|i| if i == v6 { 100 } else { 0 }, &|_| true), [v6]);
        // who opened a connection: one of the two tables at a time, also when both are full
        let o: Vec<usize> = (0..TABLES.len()).filter(|i| TABLES[*i].1 == Table::Opened4).collect();
        assert_eq!(o.len(), 2);
        assert_eq!(due(&[(o[0], 9000), (o[1], 9000)], &|_| 9000, &|_| true), [o[0]]);
        assert_eq!(due(&[(o[0], 3), (o[1], 9000)], &|_| 9000, &|i| i != o[0]), [o[1]]);
    }

    #[test]
    fn rows_that_moved() {
        let line = |n: u64, m: u64| format!("# trigger info: hist:keys=common_pid,da,pp:vals=hitcount,n,proto:size=16384 if n > 0 && fam == 2 [active]\n\
            {{ common_pid: 7, da: 9, pp: 5 }} hitcount: 1 n: {} proto: 6\n{{ common_pid: 7, da: 9, pp: 6 }} hitcount: 1 n: {} proto: 6\n", n, m);
        let mut s = Sums::default();
        let t = rows("sent", &line(10, 10))[0].0;
        s.moved(&rows("sent", &line(10, 10)));
        assert_eq!(s.still(t, 2), 0);
        s.moved(&rows("sent", &line(10, 11)));
        assert_eq!(s.still(t, 2), 1);
    }

    #[test]
    fn received_before_the_address_is_known() {
        let b = "2001:db8::7".parse::<Ipv6Addr>().unwrap().octets();
        let half = |b: &[u8]| u64::from_ne_bytes(b.try_into().unwrap());
        let (h, l, p) = (half(&b[..8]), half(&b[8..]), pp(25, 51000));
        let got = format!("# trigger info: hist:keys=common_pid,lo,pp:vals=hitcount,n,proto:size=1\n{{ common_pid: 7, lo: {l}, pp: {p} }} hitcount: 2 n: 80 proto: 12\n");
        let up = format!("# trigger info: hist:keys=hi,lo,pp:vals=hitcount:size=1\n{{ hi: {h}, lo: {l}, pp: {p} }} hitcount: 1\n");
        let r = rows("received", &got);
        // its table is not read again before something is received: the row waits here, and is counted once
        let mut s = Sums::default();
        assert!(s.moved(&r).is_empty() && s.moved(&r).is_empty());
        let m = s.moved(&rows("sent", &up));
        assert_eq!((m.len(), m[0].received, m[0].proto, m[0].rport, m[0].peer), (1, 80, 6, 25, Some("2001:db8::7".parse().unwrap())));
        assert!(s.moved(&rows("sent", &up)).is_empty() && s.moved(&r).is_empty());
        // more of it, then the table was cleared
        let more = rows("received", &got.replace("n: 80", "n: 100"));
        assert_eq!(s.moved(&more).iter().map(|m| m.received).collect::<Vec<_>>(), [20]);
        s.seen.clear();
        assert_eq!(s.moved(&r)[0].received, 80);
    }

    #[test]
    fn a_long_connection_stays_opened_here() {
        let mut s = Sums::default();
        s.open((1, 1));
        for i in 0..3 * MAX_OPENED as u64 {
            s.open((2, i));
            // it moves bytes now and then
            if i % 1000 == 0 {
                assert_eq!(s.way(6, 1, 1, v4(1)), Way::Out);
            }
        }
        assert!(s.opened.len() + s.older.len() <= 2 * MAX_OPENED);
    }

    #[test]
    fn one_that_was_accepted_stays_that() {
        let mut s = Sums::default();
        let (a, b) = (u32::from_ne_bytes([192, 0, 2, 7]) as u64, pp(50000, 8080));
        let line = |pp: u64| format!("{{ common_pid: 7, da: {}, pp: {} }} hitcount: 1 n: 10 proto: 6\n", a, pp);
        // one that came in, one that was opened here
        s.open((a, pp(443, 51001)));
        let text = format!("# trigger info: hist:keys=common_pid,da,pp:vals=hitcount,n,proto:size=1\n{}{}", line(b), line(pp(443, 51001)));
        assert_eq!(s.moved(&rows("sent", &text)).iter().map(|m| m.way).collect::<Vec<_>>(), [Way::In, Way::Out]);
        // all connections are read, and nobody listens on 8080 any more
        let known = s.ways();
        s.opened.clear();
        let all = [(b, Way::Out), (pp(443, 51001), Way::Out), (pp(50001, 8080), Way::Out)].map(|(p, w)| ((v4(a), ports(p).1, ports(p).0), w));
        s.before = Before { ways: all.into(), listening: Some(HashSet::new()) };
        s.keep(known);
        assert_eq!([b, pp(443, 51001), pp(50001, 8080), pp(50002, 8080)].map(|p| s.way(TCP, a, p, v4(a))), [Way::In, Way::Out, Way::Out, Way::Out]);
    }

    #[test]
    fn ipv6_and_mapped() {
        let b = "2001:db8::7".parse::<Ipv6Addr>().unwrap().octets();
        let half = |b: &[u8]| u64::from_ne_bytes(b.try_into().unwrap());
        assert_eq!(v6(half(&b[..8]), half(&b[8..])), "2001:db8::7".parse::<IpAddr>().unwrap());
        let m = "::ffff:192.0.2.7".parse::<Ipv6Addr>().unwrap().octets();
        assert_eq!(v6(half(&m[..8]), half(&m[8..])), "192.0.2.7".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn socket_lines() {
        if cfg!(target_endian = "little") {
            assert_eq!(socket_line("   0: 0100007F:1F90 070200C0:01BB 01 00000000:00000000 00:00000000"), Some((8080, "192.0.2.7".parse().unwrap(), 443, 1)));
            assert_eq!(socket_line("   0: 0:1F90 B80D0120000000000000000007000000:01BB 0A x"), Some((8080, "2001:db8::7".parse().unwrap(), 443, 10)));
        }
        assert_eq!(socket_line("  sl  local_address rem_address   st"), None);
    }
}
