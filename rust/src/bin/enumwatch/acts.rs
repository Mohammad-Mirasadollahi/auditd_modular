//! Four acts that no audit rule can see whole, because what makes them stand out is in the kernel's memory: probes that read
//! an argument, and a filter in the kernel, so that ordinary calls cost no event.
//!
//! - NAMESPACE_CLONE (DET-011): a process of a login session made with new namespaces by clone3(2), whose flags a rule
//!   cannot test (clone(2) has them in a register: module 25). Also clone(2) with CLONE_VM, which a rule before it leaves out;
//! - MEMORY_ACCESS (DET-114): the memory of another process opened (/proc/PID/mem through any mount of procfs) or copied
//!   (process_vm_readv, process_vm_writev), by any program. The kernel asks for the right of a debugger each time;
//! - AGENT_CONNECT (DET-113): a connection to the socket of another user's SSH or GPG agent, by any program, under any name
//!   of the socket. Agents run as their user: the owner of the listening socket is compared with the one who connects;
//! - LISTEN_UNBOUND (DET-030): a listening TCP socket without a bind(2): the kernel chooses the port, and no bind is recorded.
//!
//! The arguments are read by name (BTF, kernel 6.6 and later); a kernel without it has only the audit rules (WARN record).
//! Sources: https://docs.kernel.org/trace/kprobetrace.html ("BTF arguments"), https://docs.kernel.org/trace/events.html (filters),
//! clone(2) https://man7.org/linux/man-pages/man2/clone.2.html, ptrace(2) ("Ptrace access mode checking")
//! https://man7.org/linux/man-pages/man2/ptrace.2.html, proc_pid_mem(5) https://man7.org/linux/man-pages/man5/proc_pid_mem.5.html,
//! ssh-agent(1) https://man7.org/linux/man-pages/man1/ssh-agent.1.html, listen(2)
//! https://man7.org/linux/man-pages/man2/listen.2.html. The kernel functions are inferred from its source (kernel/fork.c,
//! mm/util.c and kernel/fork.c mm_access, security/security.c, net/ipv4/af_inet.c https://github.com/torvalds/linux).

use auditd_modular::process::read_text;
use regex::bytes::Regex;
use crate::agents::program;
use crate::process::{Proc, Processes};

/// (event, definitions tried in this order, filter)
pub(crate) const PROBES: &[(&str, &[&str], &str)] = &[
    // CLONE_NEW* together, and CLONE_VM (0x100); clone3 always passes set_tid, clone(2) never
    ("act_ns", &["kernel_clone flags=args->flags:x64 tid=args->set_tid:x64"], "flags & 0x7e020080 && (tid != 0 || flags & 0x100)"),
    // PTRACE_MODE_ATTACH = 2 (linux/ptrace.h)
    ("act_mem", &["mm_access target=task->tgid:s32 mode=mode:x32"], "mode & 2"),
    ("act_agent", &["security_unix_stream_connect owner=other->sk_uid.val:u32 ino=other->sk_ino:u64",
                    "security_unix_stream_connect owner=other->sk_uid.val:u32"], "owner != 0"),
    ("act_listen", &["inet_listen num=sock->sk->__sk_common.skc_num:u16"], "num == 0"),
];

/// Programs that hold credentials in memory: a label of the record. Installed ones: the name is not the attacker's to choose
const CREDENTIALS: &[&str] = &["sshd", "sshd-session", "sshd-auth", "ssh-agent", "gpg-agent", "gnome-keyring-daemon", "kwalletd", "keepassxc",
                               "1password", "bitwarden", "bw", "vault", "sssd", "sssd_be", "sssd_nss", "sssd_pam", "krb5kdc", "login"];
const NAMESPACES: &[(u64, &str)] = &[(0x20000, "mnt"), (0x2000000, "cgroup"), (0x4000000, "uts"), (0x8000000, "ipc"), (0x10000000, "user"),
                                     (0x20000000, "pid"), (0x40000000, "net"), (0x80, "time")];

#[derive(Debug, PartialEq)]
pub(crate) enum Act {
    Namespace(u64),
    Memory(i32),
    /// owner of the listening socket, its inode (0: not known)
    Agent(i64, u64),
    Listen,
}

/// The acts in the text of the trace_pipe: (thread, act).
pub(crate) fn parse(data: &[u8]) -> Vec<(i32, Act)> {
    static R: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let r = R.get_or_init(|| {
        Regex::new(r"(?m-u)^ *.{0,64}?-(\d+) +(?:\( *[0-9-]+\) +)?\[\d+\] +\S+ +\d+\.\d+: (act_\w+): \([^)]*\)(?: \w+=(\w+))?(?: \w+=(\w+))?").unwrap()
    });
    if !data.windows(6).any(|w| w == b": act_") {
        return Vec::new();
    }
    r.captures_iter(data).filter_map(|c| {
        let s = |i: usize| c.get(i).and_then(|m| std::str::from_utf8(m.as_bytes()).ok());
        let n = |i: usize| s(i).and_then(|v| v.strip_prefix("0x").map_or_else(|| v.parse().ok(), |h| u64::from_str_radix(h, 16).ok()));
        let act = match s(2)? {
            "act_ns" => Act::Namespace(n(3)?),
            "act_mem" => Act::Memory(n(3)? as i32),
            "act_agent" => Act::Agent(n(3)? as i64, n(4).unwrap_or(0)),
            "act_listen" => Act::Listen,
            _ => return None,
        };
        Some((s(1)?.parse().ok()?, act))
    }).collect()
}

pub(crate) fn status(pid: i32, key: &str) -> Option<i64> {
    let s = read_text(format!("/proc/{}/status", pid)).ok()?;
    s.lines().find_map(|l| l.strip_prefix(key)?.split_whitespace().next()?.parse().ok())
}

/// A debugger on a program it started: the target descends from the reader. One that has ended by now has no parent in /proc. Then what the kernel
/// told of its birth counts, but not for a reader that runs another program since: a shell that started an agent can become the program that reads it.
fn started_by(target: i32, reader: i32, procs: &Processes) -> bool {
    let mut p = target;
    for _ in 0..16 {
        match status(p, "PPid:").map(|x| (x as i32, true)).or_else(|| procs.maker(p)) {
            Some((x, same)) if x == reader => return same,
            Some((x, _)) if x > 1 => p = x,
            _ => return false,
        }
    }
    false
}

/// Address and port of a listening TCP socket of the process that a line of /proc/PID/net/tcp{,6} describes.
fn listening(pid: i32) -> Option<String> {
    let mine = crate::agents::sockets(pid);
    // the socket made last has the highest inode number (inferred): the one just heard of
    let mut best: Option<(u64, String)> = None;
    for f in ["tcp", "tcp6"] {
        for l in auditd_modular::process::lines(format!("/proc/{}/net/{}", pid, f)).skip(1) {
            let c: Vec<&str> = l.split_ascii_whitespace().collect();
            let (Some(a), Some(&"0A"), Some(i)) = (c.get(1), c.get(3), c.get(9)) else { continue };
            let (Some(port), Ok(n)) = (a.rsplit(':').next().and_then(|p| u16::from_str_radix(p, 16).ok()), i.parse::<u64>()) else { continue };
            if mine.contains(&n) && best.as_ref().map_or(true, |b| b.0 < n) {
                best = Some((n, format!("proto={} port={}", f, port)));
            }
        }
    }
    best.map(|b| b.1)
}

/// One record: its text without the process, and what it is told once in a while for. None: nothing to tell.
pub(crate) fn record(p: &Proc, act: &Act, procs: &Processes) -> Option<(String, String)> {
    match act {
        Act::Namespace(flags) => {
            if p.auid == "unset" {
                return None;
            }
            let names = NAMESPACES.iter().filter(|n| flags & n.0 != 0).map(|n| n.1).collect::<Vec<_>>().join(",");
            Some((format!("NAMESPACE_CLONE namespaces={}", names), names))
        }
        Act::Memory(target) => {
            if *target == p.pid || *target == std::process::id() as i32 || started_by(*target, p.pid, procs) {
                return None;
            }
            let (n, exe) = program(*target).unwrap_or_default();
            let what = if CREDENTIALS.contains(&n.as_str()) { "credentials" } else { "other" };
            Some((format!("MEMORY_ACCESS target_pid={} target={} holds={}", target, crate::process::text(exe.as_bytes()), what), target.to_string()))
        }
        // agents.rs
        Act::Agent(..) => None,
        Act::Listen => {
            // the probe is at the start of the kernel's work: the port is there a moment later
            let at = (0..5).find_map(|i| {
                if i > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                listening(p.pid)
            }).unwrap_or_else(|| "proto=tcp port=unknown".into());
            Some((format!("LISTEN_UNBOUND {}", at), at))
        }
    }
}

/// The user's own process, also after sudo.
pub(crate) fn is_of(p: &Proc, owner: i64) -> bool {
    p.uid == owner || p.auid == owner.to_string()
}

/// The condition of a probe of this file.
pub(crate) fn condition(event: &str) -> &'static str {
    PROBES.iter().find(|p| p.0 == event).map_or("", |p| p.2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_lines() {
        // lab, kernel 7.0
        let d = b"  own-41 [001] ...1. 88.1: act_ns: (kernel_clone+0x0/0x490) flags=0x10000000 tid=0xffffd1\n a: b-42 [000] ..... 1.5: act_mem: (mm_access+0x0/0x110) target=7 mode=0x12\n x-43 [000] ..... 1.5: act_agent: (security_unix_stream_connect+0x0/0x70) owner=1000 ino=981\n x-44 [000] ..... 1.5: act_agent: (security_unix_stream_connect+0x0/0x70) owner=1000\n x-45 [000] ..... 1.5: act_listen: (inet_listen+0x0/0x60) num=0\n x-46 [000] ..... 1.5: list: (proc_pid_readdir+0x0/0x2f0)\n";
        assert_eq!(parse(d), [(41, Act::Namespace(0x10000000)), (42, Act::Memory(7)), (43, Act::Agent(1000, 981)), (44, Act::Agent(1000, 0)), (45, Act::Listen)]);
    }

    #[test]
    fn own_acts() {
        let me = crate::process::read_process(std::process::id() as i32).unwrap();
        let procs = Processes::new(vec![]);
        let record = |p: &Proc, act: &Act| record(p, act, &procs);
        assert!(record(&me, &Act::Memory(me.pid)).is_none());
        assert!(is_of(&me, me.uid) && is_of(&Proc { uid: 0, auid: "1000".into(), ..me.clone() }, 1000) && !is_of(&Proc { uid: 0, auid: "1000".into(), ..me.clone() }, 1001));
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (t, _) = record(&me, &Act::Listen).unwrap();
        assert!(t.starts_with("LISTEN_UNBOUND proto=tcp port=") && !t.ends_with("unknown"), "{}", t);
        drop(l);
        let init = record(&me, &Act::Memory(1)).unwrap();
        assert!(init.0.contains("target_pid=1 ") && init.0.ends_with("holds=other"), "{}", init.0);
        // a child of the reader: a debugger's own program
        let mut c = std::process::Command::new("sleep").arg("5").spawn().unwrap();
        assert!(record(&me, &Act::Memory(c.id() as i32)).is_none());
        let _ = c.kill();
        let _ = c.wait();
        assert_eq!((condition("act_mem"), condition("list")), ("mode & 2", ""));
        assert!(record(&Proc { auid: "unset".into(), ..me }, &Act::Namespace(0x20000)).is_none());
    }

    #[test]
    fn a_child_that_has_ended() {
        use crate::process::tests::exec;
        use auditd_modular::starts::{now, Did};
        // numbers that no process has
        const CHILD: i32 = i32::MAX;
        const READER: i32 = CHILD - 1;
        const OTHER: i32 = CHILD - 2;
        let reader = Proc { pid: READER, ..crate::process::read_process(std::process::id() as i32).unwrap() };
        let born = |new, maker, thread| Did::Born { at: now(), new, maker, thread };
        // `pid` starts a program, and its parent is `ppid`
        let starts = |pid, ppid| {
            let Did::Exec(mut b) = exec("/usr/bin/x", Some("x")) else { unreachable!() };
            b.pid = pid;
            b.then.as_mut().unwrap().ppid = ppid;
            Did::Exec(b)
        };
        let told = |heard: &[Did]| {
            let mut procs = Processes::new(vec![]);
            heard.iter().for_each(|d| procs.did(d.clone()));
            record(&reader, &Act::Memory(CHILD), &procs).map(|r| r.0)
        };
        for own in [
            vec![starts(READER, 1), born(CHILD, READER, false)],
            vec![born(CHILD, READER, false), starts(CHILD, READER)],
            // by a thread of the reader; a child of the child
            vec![born(OTHER, READER, true), born(CHILD, OTHER, false)],
            vec![starts(READER, 1), born(OTHER, READER, false), starts(OTHER, READER), born(CHILD, OTHER, false), starts(OTHER, READER)],
            // its birth was not told
            vec![starts(CHILD, READER)],
        ] {
            assert_eq!(told(&own), None, "{:?}", own);
        }
        for foreign in [
            vec![], vec![born(CHILD, OTHER, false)], vec![starts(CHILD, 1)], vec![starts(CHILD, OTHER), born(READER, OTHER, false)],
            // a shell that started an agent is another program now
            vec![born(CHILD, READER, false), starts(READER, 1)],
            // another process can have the number since
            vec![born(CHILD, READER, false), Did::Lost],
        ] {
            assert_eq!(told(&foreign).as_deref(), Some("MEMORY_ACCESS target_pid=2147483647 target=\"\" holds=other"), "{:?}", foreign);
        }
    }
}
