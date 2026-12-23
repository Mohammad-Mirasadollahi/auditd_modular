//! Bytes sent and received, summed in the kernel for each thread and connection: hist triggers on the tracepoints
//! sock_send_length and sock_recv_length, which every send through a socket passes, whatever system call made it (write,
//! sendfile, splice, io_uring). An event for each packet is never made. A hist trigger takes three keys at most: thread,
//! peer address, both ports. An IPv6 address takes two: the lower half and the ports are summed, a second table has the upper half for them. The
//! lower half alone is not enough: ff02::2 and 2001:db8::2 have the same.
//!
//! Datagrams of a socket without a fixed peer: the peer is in the call, so probes on the protocols' sendmsg functions read it.
//! tcp_finish_connect tells which connections this host opened.
//!
//! The kernel sorts and prints every row at each look, also those of connections that ended long ago: 20 000 of them cost a third of a
//! core (lab). So a table is cleared once enough of its rows are still (due()). What moves while the kernel clears (2 to 18 ms, lab) is
//! not counted: hence not at every look. Who opened a connection must not be missed: two tables have it, never cleared in the same look.
//!
//! Sources: https://docs.kernel.org/trace/histogram.html, https://docs.kernel.org/trace/fprobetrace.html (tracepoint probes, "BTF
//! arguments"), include/trace/events/sock.h, net/socket.c, net/ipv4/{udp,ping,raw,tcp_input}.c, fs/splice.c and io_uring/net.c of
//! https://github.com/torvalds/linux (Linux 6.3 has the tracepoints, 6.5 the probes on them, and sendfile through them).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};
use auditd_modular::tracefs::{Births, Tracefs};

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
/// 64-bit kernel that has these probes (inferred from include/net/sock.h).
const PROBES: &[(&str, &str, bool)] = &[
    ("sent", "t:{} sock_send_length fam=sk->__sk_common.skc_family:u16 proto=sk->sk_protocol:u16 da=sk->__sk_common.skc_daddr:x32 pp=sk->__sk_common.skc_portpair:x32 hi=+56(sk):x64 lo=+64(sk):x64 n=ret:s32 flags=flags:x32", true),
    ("received", "t:{} sock_recv_length fam=sk->__sk_common.skc_family:u16 proto=sk->sk_protocol:u16 da=sk->__sk_common.skc_daddr:x32 pp=sk->__sk_common.skc_portpair:x32 hi=+56(sk):x64 lo=+64(sk):x64 n=ret:s32 flags=flags:x32", true),
    ("opened", "p:{} tcp_finish_connect fam=sk->__sk_common.skc_family:u16 da=sk->__sk_common.skc_daddr:x32 pp=sk->__sk_common.skc_portpair:x32 lo=+64(sk):x64", true),
    // msghdr begins with msg_name: sockaddr_in (family, port, address), sockaddr_in6 (family, port, flow, address)
    ("udp4", "p:{} udp_sendmsg name=+0($arg2):x64 fam=+0(+0($arg2)):u16 da=+4(+0($arg2)):x32 dp=+2(+0($arg2)):x16 proto=sk->sk_protocol:u16 n=$arg3:u64", false),
    ("ping4", "p:{} ping_v4_sendmsg name=+0($arg2):x64 fam=+0(+0($arg2)):u16 da=+4(+0($arg2)):x32 dp=+2(+0($arg2)):x16 proto=sk->sk_protocol:u16 n=$arg3:u64", false),
    ("raw4", "p:{} raw_sendmsg name=+0($arg2):x64 fam=+0(+0($arg2)):u16 da=+4(+0($arg2)):x32 dp=+2(+0($arg2)):x16 proto=sk->sk_protocol:u16 n=$arg3:u64", false),
    ("udp6", "p:{} udpv6_sendmsg name=+0($arg2):x64 fam=+0(+0($arg2)):u16 hi=+8(+0($arg2)):x64 lo=+16(+0($arg2)):x64 dp=+2(+0($arg2)):x16 proto=sk->sk_protocol:u16 n=$arg3:u64", false),
    ("ping6", "p:{} ping_v6_sendmsg name=+0($arg2):x64 fam=+0(+0($arg2)):u16 hi=+8(+0($arg2)):x64 lo=+16(+0($arg2)):x64 dp=+2(+0($arg2)):x16 proto=sk->sk_protocol:u16 n=$arg3:u64", false),
    ("raw6", "p:{} rawv6_sendmsg name=+0($arg2):x64 fam=+0(+0($arg2)):u16 hi=+8(+0($arg2)):x64 lo=+16(+0($arg2)):x64 dp=+2(+0($arg2)):x16 proto=sk->sk_protocol:u16 n=$arg3:u64", false),
    // a thread or child and who made it: tells the process of a thread that is gone
];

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
/// twice. Without a peer in the call its fields are what the buffer held before: `name != 0`. Families: 1 unix, 16 netlink and 38 alg do not leave the host.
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
    ("udp4", Table::To4, "keys=common_pid,da,dp:vals=n,proto:size=8192 if name != 0 && fam == 2"),
    ("ping4", Table::To4, "keys=common_pid,da,dp:vals=n,proto:size=2048 if name != 0 && fam == 2"),
    ("raw4", Table::To4, "keys=common_pid,da,dp:vals=n,proto:size=2048 if name != 0 && fam == 2"),
    ("udp6", Table::To6, "keys=common_pid,hi,lo:vals=n,proto:size=8192 if name != 0 && fam == 10"),
    ("udp6", Table::Port6, "keys=common_pid,lo,dp:size=4096 if name != 0 && fam == 10"),
    ("ping6", Table::To6, "keys=common_pid,hi,lo:vals=n,proto:size=2048 if name != 0 && fam == 10"),
    ("ping6", Table::Port6, "keys=common_pid,lo,dp:size=2048 if name != 0 && fam == 10"),
    ("raw6", Table::To6, "keys=common_pid,hi,lo:vals=n,proto:size=2048 if name != 0 && fam == 10"),
    ("raw6", Table::Port6, "keys=common_pid,lo,dp:size=2048 if name != 0 && fam == 10"),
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

/// The tables of one event to clear now, in this order: `rows` is (number in TABLES, how many rows), `still` how many of them did not
/// move at the last look, `rested` whether the last time is long ago.
fn due(rows: &[(usize, usize)], still: impl Fn(usize) -> usize, rested: impl Fn(usize) -> bool) -> Vec<usize> {
    let mut out: Vec<usize> = Vec::new();
    for (i, n) in rows {
        let kind = TABLES[*i].1;
        // the other table of the same connections keeps what is opened in the meantime
        let twin = matches!(kind, Table::Opened4 | Table::Opened6) && out.iter().any(|o| TABLES[*o].1 == kind);
        if !twin && (*n >= size(TABLES[*i].2) / 2 || still(*i) >= STILL && rested(*i)) {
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
    /// (thread, lower half, ports) -> protocol, bytes received: of cleared rows whose address was not known yet
    waiting: HashMap<(u64, u64, u64), (u16, u64)>,
    /// number in TABLES -> rows that moved at the last look
    active: HashMap<usize, usize>,
    /// connections that were there before the watcher: whether they were accepted
    before: HashMap<(IpAddr, u16, u16), Way>,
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
        self.before.get(&(peer, r, l)).copied().unwrap_or(Way::In)
    }

    /// How many rows of a table did not move at the last look.
    fn still(&self, i: usize, rows: usize) -> usize {
        rows.saturating_sub(self.active.get(&sums_of(i).unwrap_or(i)).copied().unwrap_or(0))
    }

    /// The rows of all tables of one look: (number in TABLES, rows), and the tables that are empty since then.
    fn moved(&mut self, all: &[(usize, Vec<Row>)], cleared: &[usize]) -> Vec<Moved> {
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
                                // nothing sent yet: the address is known with the first byte, the sum waits in the kernel, or here
                                None if event == "received" => {
                                    if cleared.contains(t) {
                                        if self.waiting.len() >= MAX_OPENED { self.waiting.clear() }
                                        self.waiting.entry((tid, a, pp)).or_insert((p, 0)).1 += n;
                                    }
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
    on: Vec<usize>,
    /// entries the kernel had no room for, already told
    dropped: HashMap<usize, u64>,
    /// how many rows of each table did not move at the last look, and when it was cleared
    still: HashMap<usize, usize>,
    cleared: HashMap<usize, Instant>,
    pub(crate) lost: u64,
    pub(crate) pipe: i32,
    pub(crate) missing: Vec<&'static str>,
    pub(crate) births: Option<Births>,
}

impl Kernel {
    pub(crate) fn open(before: HashMap<(IpAddr, u16, u16), Way>) -> std::io::Result<Kernel> {
        let t = Tracefs::open("dynamic_events", GROUP, INSTANCE)?;
        let r = (|| {
            let (mut missing, mut on) = (Vec::new(), Vec::new());
            for (event, def, must) in PROBES {
                if let Err(e) = t.define(&format!("{}\n", def.replacen("{}", &format!("{}/{}", GROUP, event), 1))) {
                    if *must {
                        return Err(std::io::Error::new(e.kind(), format!("probe {}: {}", event, e)));
                    }
                    missing.push(*event);
                }
            }
            // which connections were opened here, before their bytes
            let first = |e: &str| e != "opened";
            let mut order: Vec<usize> = (0..TABLES.len()).filter(|i| !missing.contains(&TABLES[*i].0)).collect();
            order.sort_by_key(|i| first(TABLES[*i].0));
            for i in order {
                t.hist(TABLES[i].0, TABLES[i].2)?;
                on.push(i);
            }
            t.wake_at_once();
            let births = t.births().ok();
            if births.is_none() {
                missing.push("task");
            }
            let _ = t.enable_system("sched/sched_process_exec");
            Ok((t.pipe()?, missing, on, births))
        })();
        match r {
            Ok((pipe, missing, on, births)) => Ok(Kernel { t, sums: Sums { before, ..Sums::default() }, on, dropped: HashMap::new(), still: HashMap::new(), cleared: HashMap::new(), lost: 0, pipe, missing, births }),
            Err(e) => {
                t.close();
                Err(e)
            }
        }
    }

    /// What moved since the last look.
    pub(crate) fn sample(&mut self) -> std::io::Result<Vec<Moved>> {
        // "opened" last: every connection in the other tables is in it by then
        let mut events: Vec<&str> = Vec::new();
        for i in &self.on {
            if !events.contains(&TABLES[*i].0) {
                events.push(TABLES[*i].0);
            }
        }
        events.sort_by_key(|e| *e == "opened");
        let (mut all, mut cleared) = (Vec::new(), Vec::new());
        for e in events {
            let text = self.t.read_hist(e)?;
            // makes room, before anything else is done: what is sent while the kernel writes the text is not counted
            let rows: Vec<(usize, usize)> = rows_of(&text).into_iter()
                .filter_map(|(k, n)| Some((self.on.iter().copied().find(|i| TABLES[*i].0 == e && keys(TABLES[*i].2) == k)?, n))).collect();
            for i in due(&rows, |i| self.still.get(&i).copied().unwrap_or(0), |i| self.cleared.get(&i).map_or(true, |t| t.elapsed() >= APART)) {
                self.t.clear_hist(e, TABLES[i].2)?;
                self.cleared.insert(i, Instant::now());
                cleared.push(i);
            }
            for (k, rows, dropped) in tables(&text) {
                let Some(i) = self.on.iter().copied().find(|i| TABLES[*i].0 == e && keys(TABLES[*i].2) == k) else { continue };
                let was = self.dropped.insert(i, dropped).unwrap_or(0);
                self.lost += dropped.saturating_sub(was);
                if cleared.contains(&i) {
                    self.dropped.remove(&i);
                }
                all.push((i, rows));
            }
        }
        let m = self.sums.moved(&all, &cleared);
        self.still = all.iter().filter(|(i, _)| !cleared.contains(i)).map(|(i, r)| (*i, self.sums.still(*i, r.len()))).collect();
        self.sums.seen.retain(|k, _| !cleared.contains(&k.0));
        Ok(m)
    }

    pub(crate) fn overruns(&self) -> u64 {
        self.t.overruns()
    }

    pub(crate) fn close(&self) {
        // an open pipe holds the instance
        unsafe { libc::close(self.pipe) };
        self.t.close();
    }
}

/// The TCP connections of every network namespace now, and whether they were accepted: their own port is one that something
/// listens on. (A connection opened from a listening port looks accepted; those made later are known from the kernel.)
pub(crate) fn connections() -> HashMap<(IpAddr, u16, u16), Way> {
    let mut spaces = HashSet::new();
    let mut out = HashMap::new();
    for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        if e.file_name().to_str().map_or(true, |n| n.parse::<u32>().is_err()) {
            continue;
        }
        let Ok(ns) = std::fs::read_link(e.path().join("ns/net")) else { continue };
        if !spaces.insert(ns) {
            continue;
        }
        let all: Vec<_> = ["tcp", "tcp6"].iter().flat_map(|f| {
            std::fs::read_to_string(e.path().join("net").join(f)).unwrap_or_default().lines().skip(1).filter_map(socket_line).collect::<Vec<_>>()
        }).collect();
        let listening: HashSet<u16> = all.iter().filter(|x| x.3 == 10).map(|x| x.0).collect();
        out.extend(all.iter().filter(|x| x.3 != 10).map(|x| ((x.1, x.2, x.0), if listening.contains(&x.0) { Way::In } else { Way::Out })));
    }
    out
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

    #[test]
    fn tcp_grows_and_knows_who_opened() {
        let da = u32::from_ne_bytes([192, 0, 2, 7]);
        let line = |n: u64| format!("# event histogram\n#\n# trigger info: hist:keys=common_pid,da,pp:vals=hitcount,n,proto:sort=hitcount:size=16384 if n > 0 && fam == 2 [active]\n#\n\n\
            {{ common_pid:       4242, da: {:>10}, pp: {:>10} }} hitcount:          3  n: {:>10}  proto:         18\n\nTotals:\n    Hits: 3\n    Entries: 1\n    Dropped: 0\n", da, pp(443, 51000), n);
        let mut s = Sums::default();
        let m = s.moved(&rows("sent", &line(1000)), &[]);
        assert_eq!(m, [Moved { who: Who::Thread(4242), family: 2, proto: 6, peer: Some("192.0.2.7".parse().unwrap()), lport: 51000, rport: 443, way: Way::In, sent: 1000, received: 0 }]);
        assert!(s.moved(&rows("sent", &line(1000)), &[]).is_empty()); // nothing new
        let open = format!("# trigger info: hist:keys=da,pp:vals=hitcount:sort=hitcount:size=16384 if fam == 2 [active]\n{{ da: {}, pp: {} }} hitcount: 1\n", da, pp(443, 51000));
        let mut all = rows("opened", &open);
        all.extend(rows("sent", &line(1500)));
        let m = s.moved(&all, &[]);
        assert_eq!((m[0].sent, m[0].way), (500, Way::Out));
        assert_eq!(s.moved(&rows("sent", &line(20)), &[])[0].sent, 20); // the table was cleared
    }

    #[test]
    fn a_connection_from_before_and_datagrams() {
        let da = u32::from_ne_bytes([192, 0, 2, 7]) as u64;
        let mut s = Sums { before: HashMap::from([(("192.0.2.7".parse().unwrap(), 443, 51000), Way::Out)]), ..Sums::default() };
        assert_eq!(s.way(6, da, pp(443, 51000), v4(da)), Way::Out);
        assert_eq!(s.way(6, da, pp(443, 51001), v4(da)), Way::In);
        let t = format!("# trigger info: hist:keys=common_pid,da,dp:vals=hitcount,n,proto:sort=hitcount:size=8192 if name != 0 && fam == 2 [active]\n{{ common_pid: 7, da: {}, dp: {} }} hitcount: 2 n: 300 proto: 34\n", da, u16::from_ne_bytes(53u16.to_be_bytes()));
        let m = s.moved(&rows("udp4", &t), &[]);
        assert_eq!((m[0].proto, m[0].rport, m[0].sent, m[0].way), (17, 53, 300, Way::Out));
        // the same datagrams on the tracepoint: no peer there
        let t = "# trigger info: hist:keys=common_pid,da,pp:vals=hitcount,n,proto:sort=hitcount:size=16384 if n > 0 && fam == 2 [active]\n{ common_pid: 7, da: 0, pp: 5 } hitcount: 2 n: 300 proto: 34\n";
        assert!(s.moved(&rows("sent", t), &[]).is_empty());
        // another family has no address
        let t = "# trigger info: hist:keys=common_pid,fam,proto:vals=hitcount,n:sort=hitcount:size=2048 if n > 0 [active]\n{ common_pid: 7, fam: 40, proto: 0 } hitcount: 2 n: 9\n";
        assert_eq!((s.moved(&rows("sent", t), &[])[0].family, 9), (40, 9));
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
        assert_eq!(s.moved(&rows("sent", &text), &[])[0].peer, Some("2001:db8::2".parse().unwrap()));
        // one thread sends datagrams to both
        let dp = |p: u16| u16::from_ne_bytes(p.to_be_bytes());
        let text = format!("# trigger info: hist:keys=common_pid,hi,lo:vals=hitcount,n,proto:size=1\n{{ common_pid: 7, hi: {h}, lo: {l} }} hitcount: 2 n: 300 proto: 34\n\
                            {{ common_pid: 7, hi: {mh}, lo: {l} }} hitcount: 1 n: 5 proto: 17\n# trigger info: hist:keys=common_pid,lo,dp:vals=hitcount:size=1\n{{ common_pid: 7, lo: {l}, dp: {} }} hitcount: 3\n", dp(53));
        let m = s.moved(&rows("udp6", &text), &[]);
        assert_eq!(m.iter().map(|m| (m.peer.unwrap().to_string(), m.rport, m.sent)).collect::<Vec<_>>(), [("2001:db8::2".to_string(), 53, 300), ("ff02::2".to_string(), 53, 5)]);
    }

    #[test]
    fn when_a_table_is_cleared() {
        let at = |e: &str, k: Table| TABLES.iter().position(|t| t.0 == e && t.1 == k).unwrap();
        let (v4, v6, upper) = (at("sent", Table::V4), at("sent", Table::V6), at("sent", Table::Upper));
        // connections that ended; not those that go on, and not again at once
        assert_eq!(due(&[(v4, 100)], |_| 100, |_| true), [v4]);
        assert!(due(&[(v4, 5000)], |_| 10, |_| true).is_empty() && due(&[(v4, 100)], |_| 100, |_| false).is_empty());
        // half full: always
        assert_eq!(due(&[(v4, 8192)], |_| 0, |_| false), [v4]);
        // an address goes before its sums, and never without them
        assert_eq!(due(&[(v4, 1), (v6, 100), (upper, 100)], |i| if i == upper { 100 } else { 0 }, |_| true), [upper, v6]);
        assert_eq!(due(&[(v6, 100), (upper, 100)], |i| if i == v6 { 100 } else { 0 }, |_| true), [v6]);
        // who opened a connection: one of the two tables at a time, also when both are full
        let o: Vec<usize> = (0..TABLES.len()).filter(|i| TABLES[*i].1 == Table::Opened4).collect();
        assert_eq!(o.len(), 2);
        assert_eq!(due(&[(o[0], 9000), (o[1], 9000)], |_| 9000, |_| true), [o[0]]);
        assert_eq!(due(&[(o[0], 3), (o[1], 9000)], |_| 9000, |i| i != o[0]), [o[1]]);
    }

    #[test]
    fn rows_that_moved() {
        let line = |n: u64, m: u64| format!("# trigger info: hist:keys=common_pid,da,pp:vals=hitcount,n,proto:size=16384 if n > 0 && fam == 2 [active]\n\
            {{ common_pid: 7, da: 9, pp: 5 }} hitcount: 1 n: {} proto: 6\n{{ common_pid: 7, da: 9, pp: 6 }} hitcount: 1 n: {} proto: 6\n", n, m);
        let mut s = Sums::default();
        let t = rows("sent", &line(10, 10))[0].0;
        s.moved(&rows("sent", &line(10, 10)), &[]);
        assert_eq!(s.still(t, 2), 0);
        s.moved(&rows("sent", &line(10, 11)), &[]);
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
        // the row stays in the kernel: counted once, when the address comes
        let mut s = Sums::default();
        assert!(s.moved(&r, &[]).is_empty() && s.waiting.is_empty());
        // the row was cleared: it is kept here
        assert!(s.moved(&r, &[r[0].0]).is_empty());
        let m = s.moved(&rows("sent", &up), &[]);
        assert_eq!((m.len(), m[0].received, m[0].proto, m[0].rport, m[0].peer), (1, 80, 6, 25, Some("2001:db8::7".parse().unwrap())));
        assert!(s.moved(&rows("sent", &up), &[]).is_empty());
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
