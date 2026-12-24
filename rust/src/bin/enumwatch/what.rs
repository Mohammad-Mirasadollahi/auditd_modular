//! What a program can learn about the host, and how the kernel shows that it did: a kernel function that only serves that
//! (a table of the kernel is printed or dumped), or the open of one file (files.rs), or many directories (tree).
//!
//! `strong`: hardly any program but an administrator's tool has a reason, so one is enough for a record. The others are what
//! libraries and language runtimes do at start (getpwnam, the resolver, the number of CPUs): they only count for a survey.
//! Sources: the technique pages https://attack.mitre.org/tactics/TA0007/, proc_net(5) (tcp, arp, route)
//! https://man7.org/linux/man-pages/man5/proc_pid_net.5.html, rtnetlink(7) https://man7.org/linux/man-pages/man7/rtnetlink.7.html,
//! sock_diag(7) https://man7.org/linux/man-pages/man7/sock_diag.7.html, proc_modules(5)
//! https://man7.org/linux/man-pages/man5/proc_modules.5.html. The names of the kernel functions are inferred from its source
//! (https://github.com/torvalds/linux); one that a kernel does not have is left out.

/// name in the record, strong
pub(crate) const KINDS: &[(&str, bool)] = &[
    ("processes", true), ("connections", true), ("neighbours", true), ("modules", true), ("hardware", true), ("software", true),
    ("logs", true), ("logins", true), ("schedule", true), ("tree", true),
    ("network", false), ("mounts", false), ("system", false), ("users", false), ("groups", false),
];
/// Kernel function -> what it shows. A probe is named after its function, so a trace line names both.
pub(crate) const PROBES: &[(&str, &str)] = &[
    ("tcp_seq_start", "connections"), ("udp_seq_start", "connections"), ("sock_diag_rcv_msg", "connections"), // /proc/net/tcp, udp; ss
    ("arp_seq_start", "neighbours"), ("neigh_dump_info", "neighbours"),                                       // /proc/net/arp; ip neigh
    ("fib_route_seq_start", "network"), ("inet_dump_fib", "network"), ("rtnl_dump_ifinfo", "network"), ("inet_dump_ifaddr", "network"),
    ("modules_open", "modules"), ("mounts_open", "mounts"), ("mountinfo_open", "mounts"), ("show_partition", "mounts"),
    ("sys_dmi_field_show", "hardware"), ("cpuinfo_open", "system"), ("version_proc_show", "system"),
];
/// File -> what it holds; a path that ends with "/" is a directory: the files in it.
pub(crate) const FILES: &[(&str, &str)] = &[
    ("/etc/passwd", "users"), ("/etc/group", "groups"), ("/etc/hosts", "network"), ("/etc/resolv.conf", "network"),
    ("/usr/lib/os-release", "system"), ("/etc/os-release", "system"), ("/etc/fstab", "mounts"), ("/etc/crontab", "schedule"),
    ("/run/utmp", "logins"), ("/var/log/wtmp", "logins"), ("/var/log/btmp", "logins"), ("/var/log/lastlog", "logins"),
    ("/var/log/syslog", "logs"), ("/var/log/messages", "logs"), ("/var/log/kern.log", "logs"), ("/var/log/journal/*/", "logs"),
    ("/var/lib/dpkg/status", "software"), ("/var/lib/rpm/rpmdb.sqlite", "software"), ("/usr/lib/sysimage/rpm/rpmdb.sqlite", "software"),
];

/// The kind that a probe shows.
pub(crate) fn shows(probe: &str) -> &'static str {
    PROBES.iter().find(|p| p.0 == probe).map_or("", |p| p.1)
}

/// The static name of a kind.
pub(crate) fn kind(name: &str) -> &'static str {
    KINDS.iter().find(|k| k.0 == name).map_or("", |k| k.0)
}

pub(crate) fn strong(name: &str) -> bool {
    KINDS.iter().any(|k| k.0 == name && k.1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_source_has_a_kind() {
        assert!(PROBES.iter().chain(FILES).all(|(_, k)| kind(k) == *k && !k.is_empty()));
        assert!(strong("connections") && !strong("users") && !strong("x"));
        assert_eq!((shows("mounts_open"), shows("x")), ("mounts", ""));
    }
}
