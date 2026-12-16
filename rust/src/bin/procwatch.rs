//! auditd-modular-procwatch: records every process that was killed by a signal (DET-080, EventID 5).
//!
//! A killed process runs no more code, so no audit rule can record its end (exit_group is never called). The
//! kernel still sends an exit event for every task from its exit path (do_exit -> proc_exit_connector) to the
//! process events connector (NETLINK_CONNECTOR, CN_IDX_PROC; linux/cn_proc.h). This watcher reads those events, so
//! it sees a kill whatever ended the process: kill/tkill/tgkill/pidfd_send_signal from any program, user,
//! container or ABI, systemctl kill, cgroup.kill, the OOM killer, faults, SIGPIPE, timers.
//!
//! For each killed process (main thread only) it writes one USER record into the audit trail:
//!   auditd-modular-procwatch KILLED pid=.. ppid=.. uid=.. signal=9 signame=SIGKILL core=no info=exec comm=".." cmdline=".."
//! (comm and cmdline come from the process, so they are last: a quoted value cannot be read as an earlier field;
//! a value with a quote, backslash, control or non-ASCII character is written in hex, as audit writes untrusted
//! text) and the same line to the journal. Its own state goes out the same way (EventID 142):
//!   auditd-modular-procwatch INFO started tracked=N        (also after a restart: someone may have killed it)
//!   auditd-modular-procwatch INFO stopping signal=15
//!   auditd-modular-procwatch ALERT events lost             (the kernel queue overflowed, ENOBUFS)
//!
//! uid, comm and cmdline are read from /proc when the process executes a program (PROC_EVENT_EXEC) and when the
//! watcher starts: after the kill the process is gone. A forked child that never executed a program is reported
//! with its parent's (info=parent).
//!
//! Inbound connections (DET-082, EventID 3): a second thread asks the kernel's socket diagnostics (NETLINK_SOCK_DIAG,
//! linux/sock_diag.h, linux/inet_diag.h) for every TCP socket in state LISTEN or ESTABLISHED once a second. An
//! ESTABLISHED socket whose local port is a listening port and that was not there at the previous look is an
//! accepted connection. One USER record each:
//!   auditd-modular-connwatch ACCEPT proto=tcp laddr=.. lport=.. raddr=.. rport=.. uid=.. inode=..
//! uid is the owner of the socket (the server), not the peer. A connection that opens and closes between two looks
//! is not seen (audit's accept/accept4 records carry no peer address: docs/network.md). At most 200 records a
//! second; the rest is counted in one `auditd-modular-procwatch ALERT inbound dropped=N`. Needs no capability.
//!
//! Executables deleted or replaced while they run (DET-086, EventID 25): a third thread looks at /proc/<pid>/exe of
//! every process every 5 s. A program file with link count 0 (deleted, or replaced by rename: its name now points to
//! another file) or a memfd_create file is reported once per file (device, inode) while processes run it:
//!   auditd-modular-exewatch DELETED pid=.. uid=.. dev=M:m inode=.. processes=N at=scan exe=".." comm=".." cmdline=".."
//! (MEMFD instead of DELETED for a memfd; at=start for what was there when the watcher started). Reading the exe link
//! of another user's process is a ptrace access check: needs CAP_SYS_PTRACE (proc_pid_exe(5)).
//!
//! Spec: docs/event-ids.md, "Killed processes". Needs CAP_NET_ADMIN (connector), CAP_AUDIT_WRITE (USER
//! record) and CAP_SYS_PTRACE (exe links); see the systemd unit.
//! Sources: linux/cn_proc.h, linux/connector.h https://github.com/torvalds/linux/blob/master/include/uapi/linux/cn_proc.h
//!          proc(5) https://man7.org/linux/man-pages/man5/proc.5.html

use auditd_modular::{audit_user, install_signals, nlmsg, stop_signal, Netlink};
use std::collections::HashMap;
use std::io::Write;
use std::time::Instant;

const NETLINK_CONNECTOR: i32 = 11;
const CN_IDX_PROC: u32 = 1;
const CN_VAL_PROC: u32 = 1;
const PROC_CN_MCAST_LISTEN: u32 = 1;
const PROC_EVENT_EXEC: u32 = 0x2;
const PROC_EVENT_EXIT: u32 = 0x8000_0000;
const NLMSG_DONE: u16 = 3;
const RCVBUF: i32 = 8 << 20;
const SO_RCVBUFFORCE: i32 = 33;
const TAG: &str = "auditd-modular-procwatch";

#[derive(Clone)]
struct Info {
    uid: i64,
    comm: Vec<u8>,
    cmd: Vec<u8>,
    src: &'static str,
}

/// Untrusted text as audit writes it: quoted when it is printable ASCII without space, " ' or backslash, else hex.
/// A space is hex too, as in the kernel (audit_string_contains_control: < 0x21): auparse splits a record at spaces,
/// also inside quotes, so cmdline="sleep 30 res=failed" would add a field res=failed.
fn enc(raw: &[u8]) -> String {
    let safe = |b: u8| matches!(b, 0x21 | 0x23..=0x26 | 0x28..=0x5b | 0x5d..=0x7e);
    if !raw.is_empty() && raw.iter().all(|&b| safe(b)) {
        return format!("\"{}\"", String::from_utf8_lossy(raw));
    }
    if raw.is_empty() {
        return "\"\"".into();
    }
    raw.iter().map(|b| format!("{:02X}", b)).collect()
}

fn emit(text: &str) {
    emit_as(TAG, text)
}

fn emit_as(tag: &str, text: &str) {
    let line = format!("{} {}", tag, text);
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{}", line);
    let _ = out.flush();
    if let Err(e) = audit_user(&line, 2) {
        eprintln!("{}: audit write failed: {}", TAG, e);
    }
}

/// Up to max (<= 4096) bytes of a file under dir. Read into the stack: one exact allocation per file, no zeroed
/// 4 kB buffer per call (this runs at every program start on the host).
fn read_fd(dir: i32, name: &std::ffi::CStr, max: usize) -> Option<Vec<u8>> {
    let fd = unsafe { libc::openat(dir, name.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    let mut buf = [0u8; 4096];
    let max = max.min(buf.len());
    let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, max) };
    unsafe { libc::close(fd) };
    if n < 0 {
        return None;
    }
    Some(buf[..n as usize].to_vec())
}

/// (uid, comm, cmdline) of a live process. The files are opened relative to the /proc/<pid> directory, so all
/// three come from the same process even if the pid is reused meanwhile.
fn read_proc(pid: i32) -> Option<Info> {
    // "/proc/<pid>\0" without a heap allocation
    let mut path = [0u8; 24];
    path[..6].copy_from_slice(b"/proc/");
    let mut digits = [0u8; 11];
    let (mut v, mut k) = (pid as u32, digits.len());
    loop {
        k -= 1;
        digits[k] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    let nd = digits.len() - k;
    path[6..6 + nd].copy_from_slice(&digits[k..]);
    let d = unsafe { libc::open(path.as_ptr() as *const libc::c_char, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if d < 0 {
        return None;
    }
    let r = (|| {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(d, &mut st) } != 0 {
            return None;
        }
        let mut comm = read_fd(d, c"comm", 64)?;
        while comm.last() == Some(&b'\n') {
            comm.pop();
        }
        let mut cmd = read_fd(d, c"cmdline", 4096)?;
        while cmd.last() == Some(&0) {
            cmd.pop();
        }
        for b in cmd.iter_mut() {
            if *b == 0 {
                *b = b' ';
            }
        }
        cmd.truncate(256);
        Some(Info { uid: st.st_uid as i64, comm, cmd, src: "start" })
    })();
    unsafe { libc::close(d) };
    r
}

fn scan() -> HashMap<i32, Info> {
    let mut t = HashMap::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            if let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) {
                if let Some(i) = read_proc(pid) {
                    t.insert(pid, i);
                }
            }
        }
    }
    t
}

fn connector(op: u32) -> std::io::Result<Netlink> {
    let s = Netlink::open(NETLINK_CONNECTOR, libc::SOCK_DGRAM, 0)?;
    let sz = std::mem::size_of::<i32>() as u32;
    unsafe {
        if libc::setsockopt(s.0, libc::SOL_SOCKET, SO_RCVBUFFORCE, &RCVBUF as *const i32 as *const libc::c_void, sz) != 0 {
            libc::setsockopt(s.0, libc::SOL_SOCKET, libc::SO_RCVBUF, &RCVBUF as *const i32 as *const libc::c_void, sz);
        }
        let mut sa: libc::sockaddr_nl = std::mem::zeroed();
        sa.nl_family = libc::AF_NETLINK as u16;
        sa.nl_groups = CN_IDX_PROC;
        if libc::bind(s.0, &sa as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_nl>() as u32) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    // struct proc_input {mcast_op, event_type}: the kernel drops other event types (cn_proc.c cn_filter)
    let mut payload = Vec::new();
    payload.extend_from_slice(&op.to_ne_bytes());
    payload.extend_from_slice(&(PROC_EVENT_EXEC | PROC_EVENT_EXIT).to_ne_bytes());
    let mut msg = Vec::new();
    for v in [CN_IDX_PROC, CN_VAL_PROC, 0, 0] {
        msg.extend_from_slice(&v.to_ne_bytes());
    }
    msg.extend_from_slice(&(payload.len() as u16).to_ne_bytes());
    msg.extend_from_slice(&0u16.to_ne_bytes());
    msg.extend_from_slice(&payload);
    s.send(&nlmsg(NLMSG_DONE, 0, 0, &msg))?;
    Ok(s)
}

fn signame(sig: u32) -> String {
    const N: [&str; 32] = ["", "SIGHUP", "SIGINT", "SIGQUIT", "SIGILL", "SIGTRAP", "SIGABRT", "SIGBUS", "SIGFPE",
        "SIGKILL", "SIGUSR1", "SIGSEGV", "SIGUSR2", "SIGPIPE", "SIGALRM", "SIGTERM", "SIGSTKFLT", "SIGCHLD",
        "SIGCONT", "SIGSTOP", "SIGTSTP", "SIGTTIN", "SIGTTOU", "SIGURG", "SIGXCPU", "SIGXFSZ", "SIGVTALRM",
        "SIGPROF", "SIGWINCH", "SIGIO", "SIGPWR", "SIGSYS"];
    match sig {
        1..=31 => N[sig as usize].to_string(),
        34 => "SIGRTMIN".into(),
        64 => "SIGRTMAX".into(),
        _ => format!("SIG{}", sig),
    }
}

fn u32at(d: &[u8], o: usize) -> u32 {
    u32::from_ne_bytes(d[o..o + 4].try_into().unwrap())
}

fn i32at(d: &[u8], o: usize) -> i32 {
    i32::from_ne_bytes(d[o..o + 4].try_into().unwrap())
}

// ---- inbound connections (sock_diag) ----------------------------------------------------------------------------

const NETLINK_SOCK_DIAG: i32 = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_ERROR_T: u16 = 2;
const CONN_TAG: &str = "auditd-modular-connwatch";
const MAX_PER_TICK: usize = 200;
/// TCP_ESTABLISHED = 1, TCP_LISTEN = 10 (linux/tcp.h); the request mask has bit n for state n.
const STATES: u32 = (1 << 1) | (1 << 10);

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Sock {
    state: u8,
    lport: u16,
    rport: u16,
    laddr: String,
    raddr: String,
    uid: u32,
    inode: u32,
}

fn addr_text(family: u8, a: &[u8]) -> String {
    if family == libc::AF_INET as u8 {
        format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3])
    } else {
        let mut b = [0u8; 16];
        b.copy_from_slice(&a[..16]);
        let v6 = std::net::Ipv6Addr::from(b);
        // an IPv4 client of a dual-stack listener ([::]:port): ::ffff:a.b.c.d, written as a.b.c.d
        match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => v6.to_string(),
        }
    }
}

/// The sockets of one dump buffer (struct inet_diag_msg after each nlmsghdr). Stops at NLMSG_DONE; Err(errno) for an
/// NLMSG_ERROR; Ok(true) when the dump is complete.
fn parse_diag(buf: &[u8], out: &mut Vec<Sock>) -> Result<bool, i32> {
    let mut off = 0;
    while off + 16 <= buf.len() {
        let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        let typ = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
        if len < 16 || off + len > buf.len() {
            break;
        }
        match typ {
            3 => return Ok(true), // NLMSG_DONE
            NLMSG_ERROR_T => {
                let e = if len >= 20 { i32::from_ne_bytes(buf[off + 16..off + 20].try_into().unwrap()) } else { -1 };
                return Err(-e);
            }
            SOCK_DIAG_BY_FAMILY if len >= 16 + 72 => {
                let m = &buf[off + 16..off + len];
                let family = m[0];
                out.push(Sock {
                    state: m[1],
                    lport: u16::from_be_bytes([m[4], m[5]]),
                    rport: u16::from_be_bytes([m[6], m[7]]),
                    laddr: addr_text(family, &m[8..24]),
                    raddr: addr_text(family, &m[24..40]),
                    uid: u32::from_ne_bytes(m[64..68].try_into().unwrap()),
                    inode: u32::from_ne_bytes(m[68..72].try_into().unwrap()),
                });
            }
            _ => {}
        }
        off += (len + 3) & !3;
    }
    Ok(false)
}

/// All TCP sockets in LISTEN or ESTABLISHED, IPv4 and IPv6.
fn diag_dump() -> std::io::Result<Vec<Sock>> {
    let mut all = Vec::new();
    for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        let s = Netlink::open(NETLINK_SOCK_DIAG, libc::SOCK_RAW, 5)?;
        // struct inet_diag_req_v2: family, protocol (TCP 6), ext, pad, states, then 48 bytes of socket id (0 = any)
        let mut req = vec![family, 6, 0, 0];
        req.extend_from_slice(&STATES.to_ne_bytes());
        req.extend_from_slice(&[0u8; 48]);
        s.send(&nlmsg(SOCK_DIAG_BY_FAMILY, 1 | NLM_F_DUMP, 1, &req))?;
        let mut buf = vec![0u8; 262144];
        loop {
            let n = s.recv(&mut buf)?;
            match parse_diag(&buf[..n], &mut all) {
                Ok(true) => break,
                Ok(false) => {}
                Err(e) => return Err(std::io::Error::from_raw_os_error(e)),
            }
        }
    }
    Ok(all)
}

/// Established sockets of `now` that are on a listening port and not in `before` (same address pair).
fn accepted<'a>(before: &std::collections::HashSet<(String, u16, String, u16)>, now: &'a [Sock]) -> Vec<&'a Sock> {
    let listening: std::collections::HashSet<u16> = now.iter().filter(|s| s.state == 10).map(|s| s.lport).collect();
    let mut v: Vec<&Sock> = now.iter().filter(|s| s.state == 1 && listening.contains(&s.lport)
        && !before.contains(&(s.laddr.clone(), s.lport, s.raddr.clone(), s.rport))).collect();
    v.sort();
    v
}

fn conn_watch() {
    let mut before: Option<std::collections::HashSet<(String, u16, String, u16)>> = None;
    let mut warned = false;
    let mut last_alert: Option<Instant> = None;
    // connections over the cap not yet reported (the ALERT is sent at most once in 10 s, with the sum)
    let mut dropped = 0usize;
    while stop_signal() == 0 {
        match diag_dump() {
            Ok(now) => {
                let known = before.take();
                if let Some(k) = &known {
                    let new = accepted(k, &now);
                    for s in new.iter().take(MAX_PER_TICK) {
                        emit_as(CONN_TAG, &format!("ACCEPT proto=tcp laddr={} lport={} raddr={} rport={} uid={} inode={}",
                                                   s.laddr, s.lport, s.raddr, s.rport, s.uid, s.inode));
                    }
                    dropped += new.len().saturating_sub(MAX_PER_TICK);
                    if dropped > 0 && last_alert.map_or(true, |t| t.elapsed().as_secs_f64() >= 10.0) {
                        emit(&format!("ALERT inbound dropped={}", dropped));
                        last_alert = Some(Instant::now());
                        dropped = 0;
                    }
                }
                // the first look only records what is there: connections from before the start are not "new"
                before = Some(now.iter().filter(|s| s.state == 1)
                    .map(|s| (s.laddr.clone(), s.lport, s.raddr.clone(), s.rport)).collect());
                warned = false;
            }
            Err(e) => {
                if !warned {
                    emit(&format!("WARN inbound connections not watched: {}", e));
                    warned = true;
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

// ---- executables deleted or replaced while they run ------------------------------------------------------------

const EXE_TAG: &str = "auditd-modular-exewatch";
const EXE_EVERY: std::time::Duration = std::time::Duration::from_secs(5);
const EXE_MAX_PER_SCAN: usize = 100;

/// The executable of a running process: (link text, dev, inode, link count). Read relative to /proc/<pid>, so both
/// come from one process. None: a kernel thread, a process that ended, or no permission (Err(errno) for that).
fn exe_of(pid: i32) -> Result<Option<(Vec<u8>, u64, u64, u64)>, i32> {
    let dir = std::ffi::CString::new(format!("/proc/{}", pid)).unwrap();
    let d = unsafe { libc::open(dir.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if d < 0 {
        return Ok(None);
    }
    let r = (|| {
        let mut buf = [0u8; 4096];
        let n = unsafe { libc::readlinkat(d, c"exe".as_ptr(), buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
        if n < 0 {
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            return if e == libc::EACCES || e == libc::EPERM { Err(e) } else { Ok(None) };
        }
        // stat through the link: the file the process runs, also when its name is gone
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(d, c"exe".as_ptr(), &mut st, 0) } != 0 {
            return Ok(None);
        }
        Ok(Some((buf[..n as usize].to_vec(), st.st_dev as u64, st.st_ino as u64, st.st_nlink as u64)))
    })();
    unsafe { libc::close(d) };
    r
}

/// "DELETED" for a program file that has no name left (deleted, or replaced by rename: link count 0), "MEMFD" for a
/// program run from a memfd_create file; None for a normal file. The kernel adds " (deleted)" to the link text of a
/// file with no name; the link count decides, not the text (a file may be named "x (deleted)").
fn exe_kind(link: &[u8], nlink: u64) -> Option<&'static str> {
    if link.starts_with(b"/memfd:") {
        Some("MEMFD")
    } else if nlink == 0 {
        Some("DELETED")
    } else {
        None
    }
}

/// The path of a link text without the " (deleted)" the kernel adds.
fn exe_path(link: &[u8]) -> &[u8] {
    link.strip_suffix(b" (deleted)").unwrap_or(link)
}

/// Every EXE_EVERY: report each program file (device, inode) that running processes use and that has no name left,
/// once while processes run it, with the first process seen and the number of processes that run it. A file run only
/// by processes that did not run it at the last look is reported again (its inode number may have been reused).
fn exe_watch() {
    let me = std::process::id() as i32;
    // (dev, inode) reported -> the processes that ran it at the last look
    let mut seen: HashMap<(u64, u64), std::collections::HashSet<i32>> = HashMap::new();
    let mut warned = false;
    let mut dropped = 0usize;
    let mut last_alert: Option<Instant> = None;
    let mut first = true;
    while stop_signal() == 0 {
        // (dev, inode) -> (kind, first pid, link text, the processes), in pid order
        let mut found: std::collections::BTreeMap<(u64, u64), (&'static str, i32, Vec<u8>, std::collections::HashSet<i32>)> =
            Default::default();
        let mut pids: Vec<i32> = std::fs::read_dir("/proc").map(|rd| rd.flatten()
            .filter_map(|e| e.file_name().to_str().and_then(|s| s.parse::<i32>().ok())).collect()).unwrap_or_default();
        pids.sort_unstable();
        let mut denied = 0usize;
        for pid in pids {
            if pid == me {
                continue;
            }
            match exe_of(pid) {
                Ok(Some((link, dev, ino, nlink))) => {
                    if let Some(kind) = exe_kind(&link, nlink) {
                        let e = found.entry((dev, ino)).or_insert((kind, pid, link, Default::default()));
                        e.3.insert(pid);
                    }
                }
                Ok(None) => {}
                Err(_) => denied += 1,
            }
        }
        if denied > 0 && !warned {
            emit(&format!("WARN exe watch cannot read the executable of {} processes (needs CAP_SYS_PTRACE)", denied));
            warned = true;
        }
        // A file is new when none of the processes that run it ran it at the last look: an inode number is reused
        // once the file is gone, also between two looks (a process ends, another file gets its inode and is run).
        // Processes that fork keep some of the same pids, so a running service is reported once.
        let new: Vec<_> = found.iter().filter(|(k, v)| seen.get(*k).map_or(true, |old| old.is_disjoint(&v.3)))
            .map(|(k, v)| (*k, (v.0, v.1, v.2.clone(), v.3.len()))).collect();
        seen = found.into_iter().map(|(k, v)| (k, v.3)).collect();
        for (i, ((dev, ino), (kind, pid, link, n))) in new.iter().enumerate() {
            if i >= EXE_MAX_PER_SCAN {
                dropped += 1;
                continue;
            }
            let info = read_proc(*pid);
            let (uid, comm, cmd) = match &info {
                Some(x) => (x.uid, enc(&x.comm), enc(&x.cmd)),
                None => (-1, "\"\"".into(), "\"\"".into()),
            };
            emit_as(EXE_TAG, &format!("{} pid={} uid={} dev={}:{} inode={} processes={} at={} exe={} comm={} cmdline={}",
                                      kind, pid, uid, libc::major(*dev as libc::dev_t), libc::minor(*dev as libc::dev_t),
                                      ino, n, if first { "start" } else { "scan" }, enc(exe_path(link)), comm, cmd));
        }
        if dropped > 0 && last_alert.map_or(true, |t| t.elapsed().as_secs_f64() >= 10.0) {
            emit(&format!("ALERT exe watch dropped={}", dropped));
            last_alert = Some(Instant::now());
            dropped = 0;
        }
        first = false;
        // sleep in short steps: a stop signal ends the thread soon
        let t = Instant::now();
        while t.elapsed() < EXE_EVERY && stop_signal() == 0 {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }
}

fn main() {
    install_signals();
    // listen first, then scan: no process falls between the two
    let sock = match connector(PROC_CN_MCAST_LISTEN) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{}: process events connector: {} (needs CAP_NET_ADMIN)", TAG, e);
            std::process::exit(1);
        }
    };
    let mut table = scan();
    emit(&format!("INFO started tracked={}", table.len()));
    std::thread::spawn(conn_watch);
    std::thread::spawn(exe_watch);
    let mut lost = 0u64;
    let mut last_alert: Option<Instant> = None;
    let mut data = vec![0u8; 65536];
    while stop_signal() == 0 {
        let n = match sock.recv(&mut data) {
            Ok(n) => n,
            Err(e) => match e.raw_os_error() {
                Some(libc::ENOBUFS) => {
                    // queue overflowed: events are missing
                    lost += 1;
                    if last_alert.map_or(true, |t| t.elapsed().as_secs_f64() >= 10.0) {
                        emit(&format!("ALERT events lost overflows={} (process events were dropped by the kernel; table reread)", lost));
                        last_alert = Some(Instant::now());
                        lost = 0;
                        table = scan();
                    }
                    continue;
                }
                Some(libc::EINTR) | Some(libc::EAGAIN) => continue,
                _ => {
                    eprintln!("{}: {}", TAG, e);
                    std::process::exit(1);
                }
            },
        };
        let d = &data[..n];
        let mut off = 0usize;
        while off + 16 <= d.len() {
            let nl_len = u32at(d, off) as usize;
            if nl_len < 16 {
                break;
            }
            let ev = off + 16 + 20; // nlmsghdr, cn_msg
            if ev + 16 <= off + nl_len && off + nl_len <= d.len() {
                let what = u32at(d, ev);
                if what == PROC_EVENT_EXEC && ev + 24 <= d.len() {
                    let tgid = i32at(d, ev + 20);
                    if let Some(mut info) = read_proc(tgid) {
                        info.src = "exec";
                        table.insert(tgid, info);
                    }
                } else if what == PROC_EVENT_EXIT && ev + 40 <= d.len() {
                    let pid = i32at(d, ev + 16);
                    let tgid = i32at(d, ev + 20);
                    let code = u32at(d, ev + 24);
                    let ptgid = i32at(d, ev + 36);
                    if pid == tgid {
                        // the main thread: the process
                        let info = table.remove(&tgid);
                        let sig = code & 0x7f;
                        if sig != 0 {
                            let (info, src) = match info {
                                Some(i) => {
                                    let s = i.src;
                                    (Some(i), s)
                                }
                                None => {
                                    // forked, never executed a program: it is a copy of its parent
                                    let p = table.get(&ptgid).cloned();
                                    let s = if p.is_some() { "parent" } else { "none" };
                                    (p, s)
                                }
                            };
                            let (uid, comm, cmd) = match &info {
                                Some(i) => (i.uid, i.comm.as_slice(), i.cmd.as_slice()),
                                None => (-1, &b""[..], &b""[..]),
                            };
                            emit(&format!(
                                "KILLED pid={} ppid={} uid={} signal={} signame={} core={} info={} comm={} cmdline={}",
                                tgid, ptgid, uid, sig, signame(sig), if code & 0x80 != 0 { "yes" } else { "no" },
                                src, enc(comm), enc(cmd)));
                        }
                    }
                }
            }
            off += (nl_len + 3) & !3;
        }
    }
    emit(&format!("INFO stopping signal={}", stop_signal()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enc_like_audit() {
        assert_eq!(enc(b"sleep"), "\"sleep\"");
        assert_eq!(enc(b""), "\"\"");
        assert_eq!(enc(b"sleep 30"), "736C656570203330");
        assert_eq!(enc(b"a\"b"), "612262");
        assert_eq!(enc(b"a'b"), "612762");
        assert_eq!(enc(b"a\\b"), "615C62");
        assert_eq!(enc(b"\xc3\xa9"), "C3A9");
        // every byte the kernel writes in hex (" or < 0x21 or > 0x7e) is hex here too
        for b in 0u8..=255 {
            if b == b'"' || b < 0x21 || b > 0x7e {
                assert!(!enc(&[b'x', b]).starts_with('"'), "{:#x}", b);
            }
        }
    }

    fn diag_msg(state: u8, lport: u16, rport: u16, l: [u8; 4], r: [u8; 4], uid: u32, inode: u32) -> Vec<u8> {
        let mut m = vec![0u8; 72];
        m[0] = libc::AF_INET as u8;
        m[1] = state;
        m[4..6].copy_from_slice(&lport.to_be_bytes());
        m[6..8].copy_from_slice(&rport.to_be_bytes());
        m[8..12].copy_from_slice(&l);
        m[24..28].copy_from_slice(&r);
        m[64..68].copy_from_slice(&uid.to_ne_bytes());
        m[68..72].copy_from_slice(&inode.to_ne_bytes());
        nlmsg(SOCK_DIAG_BY_FAMILY, 2, 1, &m)
    }

    #[test]
    fn exe_kinds() {
        assert_eq!(exe_kind(b"/usr/sbin/sshd", 1), None);
        assert_eq!(exe_kind(b"/usr/sbin/sshd (deleted)", 0), Some("DELETED"));
        // the link count decides, not the text
        assert_eq!(exe_kind(b"/tmp/x (deleted)", 1), None);
        assert_eq!(exe_kind(b"/memfd:payload (deleted)", 1), Some("MEMFD"));
        assert_eq!(exe_path(b"/usr/sbin/sshd (deleted)"), b"/usr/sbin/sshd");
        assert_eq!(exe_path(b"/usr/sbin/sshd"), b"/usr/sbin/sshd");
        // this process: a normal file
        let (link, _, _, n) = exe_of(std::process::id() as i32).unwrap().unwrap();
        assert!(n > 0 && exe_kind(&link, n).is_none());
    }

    #[test]
    fn diag_parse_and_accept() {
        let mut buf = diag_msg(10, 22, 0, [0; 4], [0; 4], 0, 1);
        buf.extend(diag_msg(1, 22, 40000, [10, 0, 0, 1], [10, 0, 0, 2], 0, 2));
        buf.extend(diag_msg(1, 51000, 443, [10, 0, 0, 1], [10, 0, 0, 3], 1000, 3)); // outbound: 51000 is not listening
        buf.extend(nlmsg(3, 2, 1, &[0; 4]));
        let mut v = Vec::new();
        assert_eq!(parse_diag(&buf, &mut v), Ok(true));
        assert_eq!(v.len(), 3);
        assert_eq!((v[1].lport, v[1].rport, v[1].raddr.as_str()), (22, 40000, "10.0.0.2"));
        // IPv6 text; an IPv4-mapped address as IPv4
        let mut a6 = [0u8; 16];
        a6[15] = 1;
        assert_eq!(addr_text(libc::AF_INET6 as u8, &a6), "::1");
        a6[10] = 0xff; a6[11] = 0xff; a6[12] = 192; a6[13] = 0; a6[14] = 2; a6[15] = 7;
        assert_eq!(addr_text(libc::AF_INET6 as u8, &a6), "192.0.2.7");
        let none = std::collections::HashSet::new();
        let a = accepted(&none, &v);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].rport, 40000);
        // the same connection at the next look is not new
        let seen: std::collections::HashSet<_> =
            [("10.0.0.1".to_string(), 22u16, "10.0.0.2".to_string(), 40000u16)].into_iter().collect();
        assert!(accepted(&seen, &v).is_empty());
        // an error reply and a cut buffer
        let e = nlmsg(NLMSG_ERROR_T, 0, 1, &(-1i32).to_ne_bytes());
        assert_eq!(parse_diag(&e, &mut Vec::new()), Err(1));
        assert_eq!(parse_diag(&buf[..30], &mut Vec::new()), Ok(false));
    }

    #[test]
    fn signal_names() {
        assert_eq!(signame(9), "SIGKILL");
        assert_eq!(signame(31), "SIGSYS");
        assert_eq!(signame(34), "SIGRTMIN");
        assert_eq!(signame(0), "SIG0");
        assert_eq!(signame(40), "SIG40");
    }
}
