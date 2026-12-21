//! auditd-modular-dnswatch: records every DNS query a process on this host sends over UDP or TCP port 53, with the process that sent
//! it (DET-088, EventID 22, the Linux equivalent of Sysmon 22 DnsQuery).
//!
//! Audit records the address a process sends to, never the content of the packet, so it cannot see the name that was
//! asked for. This watcher reads the DNS packets themselves from a packet socket (packet(7), AF_PACKET, SOCK_DGRAM, all
//! interfaces, loopback included) with a classic BPF filter that lets only UDP and TCP port 53 through (IPv4 and IPv6).
//! Over TCP the message follows a two-byte length (RFC 1035 4.2.2); a query is read when it is whole in one segment. For
//! each query a process sends (an outgoing packet to port 53) it finds the sending process:
//!   1. the socket, while it is still open: one lookup in the kernel's socket table (sock_diag(7), UDP, by the
//!      packet's addresses and ports) gives its inode and owner uid;
//!   2. the audit trail (the audit multicast group, read as it is written; a second kernel filter passes only the
//!      connect/send record of module 50 and its address record for port 53): pid, exe and comm of the send, and the
//!      inode of the socket it used (descriptor a0, read while it is open): an exact match by inode;
//!   3. else /proc/PID/fd of the recent senders, then of the processes of that uid, then of all: the process that
//!      holds "socket:[inode]" (only while the socket exists);
//!   4. a socket closed before any of these: the one process that sent to that server within 0.5 s (audit-near), or
//!      the nearest of several (audit-ambiguous).
//! Then exe, comm and cmdline of that process.
//! The answer (an incoming packet from port 53 with the same ports, addresses and query ID) completes the record:
//!   auditd-modular-dnswatch QUERY pid=.. ppid=.. uid=.. type=A status=NOERROR answers=2 server=127.0.0.53 sport=..
//!     latency_ms=.. owner=found exe=".." comm=".." name=".." results=".." cmdline=..
//! (the values a remote server or a process controls come last and are written as audit writes untrusted text).
//! No answer within 3 s: status=TIMEOUT. A process not found: pid=-1 owner=gone.
//! Queries of the local stub resolver itself (systemd-resolved forwarding a query it was asked) are not recorded:
//! the process that asked it is (--keep-resolver records them too).
//!
//! Not seen: DNS over TLS or HTTPS (encrypted; the enricher records the connection, DET-092/093), a TCP query split over
//! segments, names resolved without a packet (/etc/hosts, nscd or
//! systemd-resolved's cache asked over D-Bus/Varlink).
//!
//! Own state (EventID 142): auditd-modular-dnswatch INFO started / stopping, WARN, ALERT dropped=N (more than 200
//! records a second, or packets the kernel dropped).
//!
//! Needs CAP_NET_RAW (packet socket), CAP_SYS_PTRACE and CAP_DAC_READ_SEARCH (/proc/PID/fd and exe of other users'
//! processes: a ptrace access check, and the fd directory is mode 0500 of its owner; proc_pid_fd(5)), CAP_AUDIT_READ
//! (the audit trail) and CAP_AUDIT_WRITE (USER record); see the systemd unit.
//! Sources: packet(7) https://man7.org/linux/man-pages/man7/packet.7.html
//!          sock_diag(7) https://man7.org/linux/man-pages/man7/sock_diag.7.html
//!          RFC 1035 https://www.rfc-editor.org/rfc/rfc1035 (message format, name compression)
//!          RFC 3596 https://www.rfc-editor.org/rfc/rfc3596 (AAAA)
//!          Linux Socket Filtering https://www.kernel.org/doc/html/latest/networking/filter.html

mod audit_trail;
mod bpf;
mod dns;
mod output;
mod owner;
mod query;

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};
use auditd_modular::{install_signals, stop_signal};
use crate::audit_trail::{audit_senders, sender_by_inode, Senders};
use crate::bpf::{packet_drops, packet_socket, readable};
use crate::dns::{Flow, l4_of, malformed_query, parse_dns};
use crate::output::{emit, PRINT};
use crate::owner::{Owner, owner_of, pid_of_socket, tcp_lookup, udp_lookup};
use crate::query::{AUDIT_WAIT, is_resolver, Limit, Pending, record, resolve, resolver_uids, settle};

const TAG: &str = "auditd-modular-dnswatch";
const NETLINK_SOCK_DIAG: i32 = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const ETH_P_ALL: u16 = 0x0003;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const PACKET_OUTGOING: u8 = 4;
const PACKET_HOST: u8 = 0;
const ANSWER_WAIT: Duration = Duration::from_secs(3);
const MAX_PER_SEC: usize = 200;
const MAX_PENDING: usize = 10_000;
const RESOLVER_EXE: &[u8] = b"/usr/lib/systemd/systemd-resolved";
/// The system user of systemd-resolved (its unit file: User=systemd-resolve)
const RESOLVER_USER: &str = "systemd-resolve";

fn main() {
    auditd_modular::version_flag("auditd-modular-dnswatch");
    let keep_resolver = std::env::args().any(|a| a == "--keep-resolver");
    PRINT.store(std::env::args().any(|a| a == "--print"), std::sync::atomic::Ordering::Relaxed);
    install_signals();
    let sock = match packet_socket() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{}: packet socket: {} (needs CAP_NET_RAW)", TAG, e);
            std::process::exit(1);
        }
    };
    let senders: Senders = Default::default();
    {
        let s = senders.clone();
        std::thread::spawn(move || audit_senders(s));
    }
    emit(&format!("INFO started version={}", auditd_modular::version()));
    let mut pending: HashMap<Flow, Pending> = HashMap::new();
    let mut recent: VecDeque<i32> = VecDeque::new();
    let mut lim = Limit { sec: Instant::now(), n: 0, dropped: 0, last_alert: None };
    let mut last_sweep = Instant::now();
    let mut resolvers = resolver_uids();
    let mut last_resolvers = Instant::now();
    let mut buf = vec![0u8; 65536];
    let (mut lookups, mut found, mut skipped, mut socket_seen) = (0u64, 0u64, 0u64, 0u64);
    while stop_signal() == 0 {
        let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        let mut sl = std::mem::size_of::<libc::sockaddr_ll>() as u32;
        // 10 ms while queries wait to be settled (this loop settles them), else 200 ms
        let ready = readable(&sock, if pending.values().any(|p| p.wait.is_some()) { 10 } else { 200 });
        let n = if !ready { -1 } else { unsafe {
            libc::recvfrom(sock.0, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), libc::MSG_DONTWAIT,
                           &mut sll as *mut _ as *mut libc::sockaddr, &mut sl)
        } };
        if n > 0 {
            let t0 = Instant::now();
            let proto = u16::from_be(sll.sll_protocol);
            if let Some((src, sport, dst, dport, payload, is_tcp)) = l4_of(proto, &buf[..n as usize]) {
                // a query that cannot be read is still recorded (MALFORMED): data can leave in any packet to port 53
                let outgoing_query = dport == 53 && sll.sll_pkttype == PACKET_OUTGOING;
                if let Some(m) = parse_dns(payload).or_else(|| if outgoing_query { malformed_query(payload) } else { None }) {
                    if !m.response && dport == 53 && sll.sll_pkttype == PACKET_OUTGOING {
                        // a query sent from this host: its socket now, while it is open; its process from the audit
                        // trail or the recent senders, else a little later (settle)
                        lookups += 1;
                        let mut wait = None;
                        let sk = if is_tcp { tcp_lookup(&src, sport, &dst) } else { udp_lookup(&src, sport, &dst) };
                        socket_seen += sk.is_some() as u64;
                        let owner = match sk {
                            Some((ino, uid)) => match sender_by_inode(&senders, ino) {
                                Some(o) => Some(o),
                                None => match pid_of_socket(ino, uid, &recent, false) {
                                    Some(pid) => Some(owner_of(pid, uid)),
                                    None => {
                                        wait = Some((ino, uid));
                                        None
                                    }
                                },
                            },
                            None => None,
                        };
                        let owner = owner.unwrap_or_else(|| Owner {
                            pid: -1, ppid: -1, uid: wait.map_or(-1, |w| w.1 as i64), how: "gone", ..Default::default()
                        });
                        if owner.pid >= 0 {
                            found += 1;
                        }
                        if wait.is_none() && !keep_resolver && is_resolver(&owner, &resolvers) {
                            skipped += 1;
                        } else if pending.len() < MAX_PENDING {
                            let f = Flow { client: src, cport: sport, server: dst, id: m.id };
                            pending.insert(f, Pending { at: t0, wait, ino: sk.map(|x| x.0), name: m.name, qtype: m.qtype,
                                                       malformed: m.malformed, sport, owner, tcp: is_tcp });
                        } else {
                            lim.dropped += 1;
                        }
                    } else if m.response && sport == 53 && sll.sll_pkttype == PACKET_HOST {
                        let f = Flow { client: dst, cport: dport, server: src, id: m.id };
                        if let Some(mut p) = pending.remove(&f) {
                            if p.wait.is_some() && settle(&mut p, &f, &senders, &mut recent) {
                                found += 1;
                            }
                            resolve(&mut p, &f, &senders, keep_resolver);
                            if keep_resolver || !is_resolver(&p.owner, &resolvers) {
                                if lim.allow() {
                                    emit(&record(&p, &f, Some(&m)));
                                }
                            }
                        }
                    }
                }
            }
        } else if n < 0 && ready {
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if e != libc::EAGAIN && e != libc::EINTR {
                eprintln!("{}: recv: {}", TAG, std::io::Error::from_raw_os_error(e));
                std::process::exit(1);
            }
        }
        // queries whose process is still to be found, once their audit record had time to arrive
        if pending.values().any(|p| p.wait.is_some()) {
            let due: Vec<Flow> = pending.iter().filter(|(_, p)| p.wait.is_some() && p.at.elapsed() >= AUDIT_WAIT)
                .map(|(f, _)| f.clone()).collect();
            for f in due {
                let p = pending.get_mut(&f).unwrap();
                if settle(p, &f, &senders, &mut recent) {
                    found += 1;
                }
                if !keep_resolver && is_resolver(&p.owner, &resolvers) {
                    pending.remove(&f);
                    skipped += 1;
                }
            }
        }
        if last_sweep.elapsed() >= Duration::from_millis(500) {
            last_sweep = Instant::now();
            let old: Vec<Flow> = pending.iter().filter(|(_, p)| p.at.elapsed() >= ANSWER_WAIT).map(|(f, _)| f.clone()).collect();
            for f in old {
                if let Some(mut p) = pending.remove(&f) {
                    if p.wait.is_some() && settle(&mut p, &f, &senders, &mut recent) {
                        found += 1;
                    }
                    resolve(&mut p, &f, &senders, keep_resolver);
                    if keep_resolver || !is_resolver(&p.owner, &resolvers) {
                        if lim.allow() {
                            emit(&record(&p, &f, None));
                        }
                    }
                }
            }
            lim.report(packet_drops(&sock));
            if last_resolvers.elapsed() >= Duration::from_secs(60) {
                resolvers = resolver_uids();
                last_resolvers = Instant::now();
            }
        }
    }
    emit(&format!("INFO stopping signal={} queries={} socket_open={} found={} resolver_skipped={}",
                  stop_signal(), lookups, socket_seen, found, skipped));
}
