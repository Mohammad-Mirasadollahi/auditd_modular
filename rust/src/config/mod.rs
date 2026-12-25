//! Config file: events to drop from the enricher's log, by any field of the final event (docs/config.md is the
//! specification; section numbers below refer to it).
//!
//! A rule names EventIDs and conditions `"PATH.TO.FIELD" = { operator = value }`; all conditions of a rule must
//! hold, any rule may drop an event. Values are compared with the field as it appears in the event (Laurel's
//! encoding, section 6). Protected events (section 8) are never dropped.
//!
//! Sources: TOML v1.0.0 https://toml.io/en/v1.0.0
//!          Rust regex syntax https://docs.rs/regex/latest/regex/#syntax
//!          IPv4-mapped IPv6 addresses, RFC 4291 section 2.5.5.2 https://www.rfc-editor.org/rfc/rfc4291#section-2.5.5.2

mod explain;
mod load;
mod matching;
mod problems;
mod rule;
mod warn;
mod watch;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use serde_json::Value;
use crate::pick::Pick;
pub use explain::{explain, rule_from};
pub use load::{load, parse};
pub use matching::{event_id, mark};

pub const DEFAULT_PATH: &str = "/etc/auditd-modular/config.toml";
/// Section 8: never dropped.
pub const PROTECTED_EVENTIDS: &[i64] = &[4, 16, 140, 141, 142, 143];
pub const PROTECTED_KEY: &str = "tactic_evasion_tamper";

const MAX_FILE: usize = 1 << 20;
const MAX_RULES: usize = 1000;
const MAX_CONDS: usize = 32;
const MAX_VALUE: usize = 4096;
const MAX_REGEX: usize = 1 << 20;
const MAX_WARNINGS: usize = 50;
const MAX_PROBLEMS: usize = 50;
const RULE_KEYS: &[&str] = &["name", "eventid", "mode", "keep_first_per_process", "match"];
/// Programs that can connect anywhere for anyone: a drop rule on their network events draws a warning, and the
/// shipped trusted list refuses them (docs/network.md). Also used by auditd-modular-net-filter.
pub const GENERIC_TOOLS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh", "fish", "busybox", "env", "perl", "ruby",
    "node", "nodejs", "java", "curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp", "telnet", "openssl",
    "git", "gawk", "rsync", "ftp", "tnftp", "lftp"];
pub const GENERIC_PREFIX: &[&str] = &["python", "php", "perl", "ruby", "node", "lua", "tclsh", "wish", "pwsh"];
const NET_EVENTIDS: &[i64] = &[3, 125];

/// The EventIDs of docs/event-ids.md (rust/tables.json, the enricher's tables).
pub fn known_eventids() -> HashSet<i64> {
    let t: Value = serde_json::from_str(include_str!("../../tables.json")).expect("rust/tables.json");
    t["event_names"].as_object().map(|m| m.keys().filter_map(|k| k.parse().ok()).collect()).unwrap_or_default()
}

/// The audit keys of this project's rules (rust/tables.json): a watch may not use one (section 22).
pub fn project_keys() -> HashSet<String> {
    let t: Value = serde_json::from_str(include_str!("../../tables.json")).expect("rust/tables.json");
    let mut out = HashSet::new();
    for tab in ["key_dets", "key_det_by_syscall", "read_keys"] {
        if let Some(m) = t[tab].as_object() {
            out.extend(m.keys().cloned());
        }
    }
    if let Some(m) = t["by_key"].as_object() {
        for v in m.values() {
            if let Some(inner) = v.as_object() {
                out.extend(inner.keys().cloned());
            }
        }
    }
    out
}

/// A program that can connect anywhere for anyone (by its file name; the part before a '.' counts too:
/// /usr/bin/nc is a link to nc.openbsd on Debian and Ubuntu).
pub fn generic_tool(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let stem = name.split('.').next().unwrap_or(name);
    [name, stem].iter().any(|n| GENERIC_TOOLS.contains(n) || GENERIC_PREFIX.iter().any(|p| n.starts_with(p)))
}
const OPS: &[&str] = &["is", "in", "begins_with", "ends_with", "contains", "regex", "cidr", "lt", "le", "gt", "ge"];

/// Top-level keys of an event: ID, EVENT and the audit record types Laurel writes. A path that starts with
/// anything else draws a warning (it may be a typo), not an error.
const RECORDS: &[&str] = &[
    "ID", "EVENT", "SYSCALL", "EXECVE", "PROCTITLE", "PATH", "CWD", "SOCKADDR", "USER", "SERVICE_START",
    "SERVICE_STOP", "BPRM_FCAPS", "CAPSET", "MMAP", "FD_PAIR", "OBJ_PID", "SECCOMP", "KERN_MODULE", "BPF",
    "NETFILTER_CFG", "CONFIG_CHANGE", "ANOM_ABEND", "ANOM_PROMISCUOUS", "ANOM_LINK", "DAEMON_START", "DAEMON_END",
    "DAEMON_ABORT", "DAEMON_CONFIG", "ADD_USER", "DEL_USER", "ADD_GROUP", "DEL_GROUP", "USER_MGMT", "GRP_MGMT",
    "USER_CMD", "USER_AUTH", "USER_ACCT", "USER_LOGIN", "USER_LOGOUT", "USER_START", "USER_END", "USER_ERR",
    "USER_CHAUTHTOK", "USER_ROLE_CHANGE", "USER_AVC", "CRED_ACQ", "CRED_DISP", "CRED_REFR", "LOGIN", "TTY",
    "USER_TTY", "AVC", "IPC", "MQ_OPEN", "MQ_SENDRECV", "MQ_NOTIFY", "MQ_GETSETATTR", "TIME_INJOFFSET",
    "TIME_ADJNTPVAL", "OPENAT2", "URINGOP", "FANOTIFY", "UNKNOWN",
];
/// The objects of docs/event-ids.md; tests/event-ids/check.py tells when one is missing here.
const EVENT_KEYS: &[&str] = &["EventID", "EventName", "DET", "MITRE", "Process", "Network", "Collection", "Clock", "ConfigTest", "Container", "ContainerApi", "Directory", "File", "Forged", "History", "ChangedBy", "Burst", "Discovery",
                              "Download", "Injection", "KernelHelper", "Kubernetes", "Loader", "Login", "Memory", "Mining", "Module", "ProcessName", "Program", "Service", "Ssh", "SshAgent", "Stealth", "Sudo", "Sysctl",
                              "Tamper", "Terminal"];
const PROCESS_KEYS: &[&str] = &[
    "ProcessId", "ProcessGuid", "ProcessStartTime", "Image", "CommandLine", "CommandLineSource", "Hashes", "User",
    "LoginUser", "Service", "ParentProcessId", "ParentProcessGuid", "ParentImage", "ParentCommandLine",
];
const NETWORK_KEYS: &[&str] = &["Direction", "Syscall", "Family", "DestinationIp", "DestinationPort", "DestinationNetwork", "LocalIp", "LocalPort", "SourceIp", "Protocol", "BytesSent", "BytesReceived", "Connections",
                                "DurationSeconds"];
/// Fields the acting program chooses itself (section 11).
const SELF_CHOSEN: &[&str] = &[
    "EXECVE", "PROCTITLE", "SYSCALL.comm", "EVENT.Process.CommandLine", "EVENT.Process.ParentCommandLine",
    "PATH.name", "SYSCALL.PID.ARGV", "SYSCALL.PID.ARGV_STR", "SYSCALL.PPID.ARGV", "SYSCALL.PPID.ARGV_STR",
    "SYSCALL.SPAWNED_BY.ARGV", "SYSCALL.SPAWNED_BY.ARGV_STR", "SYSCALL.PID.comm", "SYSCALL.PPID.comm",
    "SYSCALL.SPAWNED_BY.comm",
];
/// Does this field name the file of a program that did something, or of one that started it? `exe` is in every record of a process: SYSCALL, USER_LOGIN.msg,
/// ANOM_ABEND. The others are the objects of the enricher.
fn names_a_program(path: &str) -> bool {
    path.ends_with(".exe") || ["EVENT.Process.Image", "EVENT.Process.ParentImage", "EVENT.Program.Path", "EVENT.Terminal.Exe", "EVENT.History.Program", "EVENT.ChangedBy.Program",
                               "EVENT.Service.ParentProgram", "EVENT.Sudo.Program"].contains(&path)
}
/// The container of the process, as Laurel and as the enricher write it (docs/event-ids.md, "Containers"): both are missing for a process of the host
const CONTAINER: &[&str] = &["SYSCALL.PID.container", "EVENT.Container"];
const USER_WRITABLE: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/run/user/"];

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Mode {
    Drop,
    Test,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Mode::Drop => "drop",
            Mode::Test => "test",
        }
    }
}

#[derive(Clone, Copy)]
enum Cmp {
    Lt,
    Le,
    Gt,
    Ge,
}

struct Net {
    addr: IpAddr,
    prefix: u8,
}

enum Op {
    Is(Vec<String>),
    Begins(String),
    Ends(String),
    Contains(String),
    Regex(regex::Regex),
    Cidr(Vec<Net>),
    Num(Cmp, f64),
}

struct Cond {
    path: Vec<String>,
    op: Op,
    /// Line in the file (0: unknown), for warnings.
    line: usize,
}

pub struct Rule {
    pub name: String,
    pub eventids: Vec<i64>,
    pub mode: Mode,
    conds: Vec<Cond>,
    /// Literal pre-check (section 12): for each condition that has them, the texts one of which must occur in
    /// the raw line.
    lits: Vec<Vec<memchr::memmem::Finder<'static>>>,
    /// Line of the rule in the file (0: unknown).
    pub line: usize,
    /// Never drop the first event Laurel recorded for a process (section 4).
    pub keep_first: bool,
    /// Holds for the programs of the host only: it names one by its file, and says nothing of a container, where that is another file (section 5).
    host: bool,
}

/// A file or directory the kernel records (section 22): one `-w` line.
#[derive(Debug, Clone, PartialEq)]
pub struct Watch {
    pub name: String,
    pub path: String,
    /// auditctl -p letters, in the order r, w, a
    pub perms: String,
    /// line of the [[watch]] entry's path in the file
    pub line: usize,
}

pub const MAX_WATCHES: usize = 256;
/// The generated rule file (sorts after every module of this project: their rules match first).
pub const WATCH_RULES: &str = "/etc/audit/rules.d/98-config-watch.rules";

pub struct Config {
    pub rules: Vec<Rule>,
    pub watches: Vec<Watch>,
    pub mode: Mode,
    by_eid: HashMap<i64, Vec<usize>>,
    /// Per EventID: the fields its rules read, and those that `decide` reads itself (the protected key, the first event of a
    /// process) - all a decision needs.
    fields: HashMap<i64, Pick>,
    pub warnings: Vec<String>,
    /// Events dropped or marked per rule since the last report.
    pub counts: Vec<u64>,
    /// `revision = "..."`: the operator's own label for this version of the file (written in the load record).
    pub revision: Option<String>,
    /// SHA-256 of the file as read (load(): the same value as sha256sum), empty for parse() alone.
    pub sha256: String,
}

#[derive(Debug, PartialEq)]
pub enum Decision {
    Keep,
    /// Index of the rule that dropped the event.
    Drop(usize),
    /// Test mode: index of the first rule that matched.
    Mark(usize),
    /// A rule matched, but the event is protected (section 8).
    Protected(usize),
}
