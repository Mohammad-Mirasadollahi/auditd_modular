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
//!   2. the audit trail (the audit multicast group, read when a query was seen; a second kernel filter passes only the
//!      connect/send record of module 50 and its address record for port 53): pid, exe and comm of the send, and the
//!      inode of the socket it used (descriptor a0, read while it is open): an exact match by inode;
//!   3. else /proc/PID/fd: the process that holds "socket:[inode]" (only while the socket exists; one search for all queries that
//!      wait, at most a fifth of a processor): after 3 ms, or 1 ms when the answer is there, of the last processes that were found
//!      so and the newest of that uid, after 20 ms of all;
//!   4. a socket closed before any of these: the one process that sent to that server within 0.5 s (audit-near), or
//!      the nearest of several (audit-ambiguous).
//! Then exe, comm and cmdline of that process.
//! The answer (an incoming packet from port 53 with the same ports, addresses and query ID) completes the record:
//!   auditd-modular-dnswatch QUERY pid=.. ppid=.. uid=.. type=A status=NOERROR answers=2 server=127.0.0.53 sport=..
//!     latency_ms=.. owner=found exe=".." comm=".." name=".." results=".." cmdline=..
//! (the values a remote server or a process controls come last and are written as audit writes untrusted text).
//! No answer within 3 s, or before the same socket sent another query with the same number: status=TIMEOUT. A process not found: pid=-1 owner=gone. An answer that is faster than the audit
//! record of its query waits for it, up to 20 ms; latency_ms is the time of the answer.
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

use std::time::{Duration, Instant};
use auditd_modular::{install_signals, ring, stop_signal};
use crate::audit_trail::Trail;
use crate::bpf::{packet_drops, packet_socket};
use crate::dns::{Flow, l4_of, malformed_query, parse_dns};
use crate::output::{emit, PRINT};
use crate::owner::System;
use crate::query::Queries;

const TAG: &str = "auditd-modular-dnswatch";
const NETLINK_SOCK_DIAG: i32 = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const ETH_P_ALL: u16 = 0x0003;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const PACKET_OUTGOING: u8 = 4;
const PACKET_HOST: u8 = 0;
const MAX_PER_SEC: usize = 200;
const MAX_PENDING: usize = 10_000;
/// The kernel's count of dropped packets is asked for after packets came, at most so often
const COUNT: Duration = Duration::from_millis(500);
/// With nothing to wait for (a stop signal that comes just before the wait is seen after it)
const IDLE: Duration = Duration::from_secs(5);
/// Packets that are read before anything else gets its turn
const BATCH: usize = 64;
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
    auditd_modular::small_heap();
    emit(&format!("INFO started version={}", auditd_modular::version()));
    let (mut trail, warn) = Trail::open();
    if let Some(w) = warn {
        emit(&w);
    }
    let mut host = System::default();
    let mut queries = Queries::default();
    queries.keep_resolver = keep_resolver;
    // packets came since the kernel's count was read
    let mut came = false;
    let mut counted = Instant::now();
    let mut buf = vec![0u8; 65536];
    while stop_signal() == 0 {
        let now = Instant::now();
        let due = [queries.next(), trail.next(now), came.then(|| counted + COUNT), queries.limit.next(now)].into_iter().flatten().min()
            .map_or(IDLE, |t| t.saturating_duration_since(now)).min(IDLE);
        let ready = ring::wait(&[sock.0, trail.fd(queries.wait())], &mut [], due.as_micros().div_ceil(1000) as i32);
        for _ in 0..if ready[0] { BATCH } else { 0 } {
            let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
            let mut sl = std::mem::size_of::<libc::sockaddr_ll>() as u32;
            let n = unsafe {
                libc::recvfrom(sock.0, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), libc::MSG_DONTWAIT,
                               &mut sll as *mut _ as *mut libc::sockaddr, &mut sl)
            };
            if n < 0 {
                let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if e != libc::EAGAIN && e != libc::EINTR {
                    eprintln!("{}: recv: {}", TAG, std::io::Error::from_raw_os_error(e));
                    std::process::exit(1);
                }
                break;
            }
            came = true;
            let now = Instant::now();
            let proto = u16::from_be(sll.sll_protocol);
            let Some((src, sport, dst, dport, payload, is_tcp)) = l4_of(proto, &buf[..n as usize]) else { continue };
            // a query that cannot be read is still recorded (MALFORMED): data can leave in any packet to port 53
            let outgoing_query = dport == 53 && sll.sll_pkttype == PACKET_OUTGOING;
            let Some(m) = parse_dns(payload).or_else(|| if outgoing_query { malformed_query(payload) } else { None }) else { continue };
            if !m.response && outgoing_query {
                queries.query(Flow { client: src, cport: sport, server: dst, id: m.id }, m, is_tcp, &mut trail, &mut host, now);
            } else if m.response && sport == 53 && sll.sll_pkttype == PACKET_HOST {
                queries.answer(&Flow { client: dst, cport: dport, server: src, id: m.id }, m, &mut trail, &mut host, now);
            }
        }
        let now = Instant::now();
        if ready[1] {
            trail.read(&host, now);
        }
        queries.look(&trail, &mut host, now);
        if came && now >= counted + COUNT || queries.limit.next(now).map_or(false, |t| now >= t) {
            (came, counted) = (false, now);
            queries.limit.report(packet_drops(&sock), &mut host, now);
        }
    }
    queries.stop(&trail, &mut host, Instant::now());
    emit(&format!("INFO stopping signal={} queries={} socket_open={} found={} resolver_skipped={}",
                  stop_signal(), queries.seen, queries.with_socket, queries.found, queries.skipped));
}
