//! Program starts (EventID 1): what the command line, the parent and the programs started shortly before say together.
//!
//! | DET | What | Sources |
//! | 098 | miner arguments | Sigma proc_creation_lnx_crypto_mining, XMRig's command line options |
//! | 077 | the dynamic loader run as a program (`ld.so --preload x.so program`) | ld.so(8), T1574.006 |
//! | 100 | a program started by an application or database server | T1190, T1505 |
//! | 106 | snapshots or backups removed | lvremove(8), btrfs-subvolume(8), zfs-destroy(8) |
//! | 107 | what a program with a connection wrote into a pipe or a file is run | T1105, T1059 |
//! | 109 | a security or logging service stopped | systemctl(1), T1685 |
//! | 111 | many discovery commands in one session | T1082, T1083, T1087 |
//! | 112, 113 | outbound SSH; another user's SSH agent | ssh(1), ssh-agent(1), T1021.004, T1563.001 |
//! | 118 | a discovery command, with its technique | discovery.rs |
//! | 114 | a process's memory dumped | gcore(1), proc_pid_mem(5), T1003.007 |
//! | 115 | a shell started from a program run with sudo | GTFOBins, T1548.003 |
//! A command line only labels an event: 106, 107, 109, 112, 113 and 114 have a source that does not depend on it (module 45,
//! `connected` below, service.rs, mod.rs, enumwatch), 111 and 118 have DET-128 to DET-131, 098 has the process watcher.
//! The URLs are in docs/detection-registry.md. The lists and limits are this project's choice.

use std::sync::OnceLock;
use memchr::memchr2_iter;
use auditd_modular::{laurel_decode, laurel_encode, laurel_text};
use regex::Regex;
use serde_json::{Map, Value};
use auditd_modular::environ;
use auditd_modular::identity::{loader_name, Identity, LOADER};
use auditd_modular::interpreter::{interpreter, is_interpreter, is_shell};
use auditd_modular::java::is_jvm;
use auditd_modular::program::{applet, base, normalize_path, program, program_of, ran, runs, stem, Program, Ran, INTERPRETERS, NOT_KNOWN};
use crate::argv_cache::MARK;
use crate::container::Of;
use crate::json::py_int;
use super::agent::AgentOwner;
use super::discovery::{self, installed_script};
use super::files::{created, renamed, target};
use super::window::{item, Recent, Window};
use super::{burst, Finding, MINING_DET};

const DOWNLOADERS: &[&str] = &["curl", "wget", "fetch", "aria2c", "axel", "lynx", "http", "https", "lwp-request", "ftp", "tftp",
                               "scp", "sftp", "rsync"];
/// Tools that make a connection, besides the downloaders and shells (DET-100)
const NET_TOOLS: &[&str] = &["nc", "ncat", "netcat", "socat", "telnet"];
const SERVER_LABELS: &[&str] = &["app_server", "db_server"];
/// Editors, pagers and clients from which a user can start a shell (GTFOBins, "Shell" and "Sudo"): any shell counts
const ESCAPE_UI: &[&str] = &["vi", "vim", "nvim", "view", "rvim", "nano", "pico", "emacs", "ed", "ex", "less", "more", "most", "man", "pg",
                             "mutt", "ftp", "sftp", "gdb", "mysql", "mariadb", "psql", "sqlite", "nmap", "tcpdump", "screen", "tmux",
                             "awk", "gawk", "mawk", "nawk", "find", "tar", "zip", "journalctl", "git", "socat", "expect", "dialog"];
/// Where a user can put a program of their own
const OWN_DIRS: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/", "/home/"];

/// Programs that sudo runs in order to give a shell
const SHELL_GIVERS: &[&str] = &["sudo", "su", "doas", "login", "runuser", "machinectl", "sg", "newgrp"];
pub(crate) const SERVICE_DET: &str = "DET-109";

const DISCOVERY_WINDOW: f64 = 60.0;
const DISCOVERY_COMMANDS: usize = 8;

/// Services whose stop blinds the defender: logging, this project, endpoint agents, firewalls and access control.
pub(crate) const SECURITY_UNITS: &[&str] = &[
    "rsyslog", "syslog", "syslog-ng", "systemd-journald", "systemd-journal-upload", "systemd-journal-remote", "auditd", "audit-rules",
    "auditbeat", "filebeat", "elastic-agent", "fluentd", "fluent-bit", "td-agent", "vector", "nxlog", "splunk", "splunkd", "splunkforwarder",
    "osqueryd", "wazuh-agent", "wazuh-manager", "ossec", "ossec-hids", "falcon-sensor", "mdatp", "sentinelone", "sentinelagent", "cbagentd",
    "cbdaemon", "ds_agent", "sophos-spl", "esets", "eset", "clamd", "clamav-daemon", "clamav-freshclam", "crowdsec", "fail2ban", "tetragon",
    "tracee", "sysmon", "suricata", "snort", "zeek", "aide", "apparmor", "ufw", "firewalld", "nftables", "iptables",
];
const SECURITY_PREFIXES: &[&str] = &["auditd-modular-", "falco"];

/// The arguments of a miner. The pattern has no text that all its forms start with, so a search goes through every byte: a long
/// line without a "+", "-o" or "--" and one of these letters, of which each form has one, is not searched.
fn miner(line: &str) -> Option<&str> {
    let b = line.as_bytes();
    let near = |i: usize| b[i] == b'+' || match (b.get(i + 1), b.get(i + 2)) {
        (Some(b'o' | b'O'), _) => true,
        (Some(b'-'), Some(c)) => b"dnac".contains(&c.to_ascii_lowercase()),
        _ => false,
    };
    memchr2_iter(b'+', b'-', b).any(near).then(|| miner_pattern().find(line)).flatten().map(|m| m.as_str())
}

fn miner_pattern() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?i)stratum2?\+(?:tcp|udp|ssl|tls)://|--donate-level\b|--nicehash\b|--algo[= ]rx/|--coin[= ]monero\b|\s-o\s+pool\.").unwrap())
}

/// A download whose output a shell runs: `curl URL | sh`, `sh -c "$(curl URL)"`, `bash <(curl URL)`, `eval "$(wget -O- URL)"`.
fn piped() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(concat!(
        r#"\b(curl|wget|fetch|lynx)\s[^|;\n]*(?:\|\s*(?:tee\s[^|;\n]*\|\s*|base64\s[^|;\n]*\|\s*|(?:gunzip|zcat|xz)\b[^|;\n]*\|\s*)?(?:sudo\s+(?:-\S+\s+)*)?(?:\S*/)?(?:ba|da|z|k|a)?sh(?:\s|$|[;&)"'])"#,
        r#"|\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:\S*/)?(?:python[0-9.]*|perl|ruby|php|node)(?:\s+-)?\s*(?:$|[;&)"'\n]))"#,
        r#"|(?:\b(?:ba|da|z|k|a)?sh\s+(?:-\S+\s+)*|\beval\s+|\bsource\s+|(?:^|[;&]\s*)\.\s+)["']?(?:\$\(|<\(|`)\s*(curl|wget|fetch|lynx)\s"#)).unwrap())
}

/// The number of the process whose memory an argument names.
fn dump_path(arg: &str) -> Option<&str> {
    static R: OnceLock<Regex> = OnceLock::new();
    if !arg.ends_with("/mem") {
        return None;
    }
    let r = R.get_or_init(|| Regex::new(r"(?:^|=)/proc/([0-9]+)/(?:task/[0-9]+/)?mem$").unwrap());
    r.captures(arg)?.get(1).map(|m| m.as_str())
}

/// One successful program start, decoded.
struct Exec {
    pid: i64,
    ppid: i64,
    uid: i64,
    auid: Option<i64>,
    ses: Option<i64>,
    exe: String,
    name: String,
    argv: Vec<String>,
    /// so many of them stand behind the ones that Laurel left out of a long command line
    behind: Option<usize>,
    /// SPAWNED_BY: the program that started this one
    parent: String,
}

impl Exec {
    fn new(ev: &Map<String, Value>) -> Option<Exec> {
        let sc = ev.get("SYSCALL")?.as_object()?;
        if sc.get("success").and_then(|s| s.as_str()) != Some("yes") {
            return None; // exe is still the caller's program
        }
        let n = |k: &str| sc.get(k).and_then(py_int);
        let set = |v: Option<i64>| v.filter(|x| *x != u32::MAX as i64 && *x >= 0);
        let exe = laurel_text(sc.get("exe")?.as_str()?);
        let all = ev.get("EXECVE").and_then(|e| e.get("ARGV")).and_then(|a| a.as_array()).map_or(&[][..], |a| a);
        let argv: Vec<String> = all.iter().filter_map(|x| x.as_str()).map(laurel_text).collect();
        // Laurel has an object in their place, or nothing when they were the last ones: then there are fewer than it counted
        let fewer = ev.get("EXECVE").and_then(|e| e.get("argc")).and_then(py_int).is_some_and(|n| n > all.len() as i64);
        let behind = all.iter().position(|x| x.is_object()).map(|i| all.len() - 1 - i).or(fewer.then_some(0));
        let name = program(&exe, argv.first().map_or("", |s| s.as_str())).to_string();
        let parent = sc.get("SPAWNED_BY").and_then(|s| s.get("exe")).and_then(|e| e.as_str()).map(|e| stem(base(e)).to_string())
            .unwrap_or_default();
        Some(Exec { pid: n("pid")?, ppid: n("ppid")?, uid: n("uid")?, auid: set(n("auid")), ses: set(n("ses")), exe, name, argv, behind, parent })
    }

    fn ran(&self, ev: &Map<String, Value>, cwd: Option<&[u8]>, id: &str) -> Ran {
        let mut r = match self.behind {
            Some(n) => ran_as_far(&self.exe, &self.argv, self.argv.len().saturating_sub(n), cwd, id),
            None => ran(&self.exe, &self.argv, cwd, id),
        };
        if r.kind == "script" || is_jvm(r.by) {
            let env = ev.get("EXECVE").and_then(|e| e.get("ENV")).and_then(|e| e.as_object()).into_iter().flatten();
            let mut env: Vec<(&[u8], Vec<u8>)> = env.filter_map(|(k, v)| Some((k.as_bytes(), laurel_decode(v.as_str()?)))).collect();
            if self.argv.first().is_some_and(|a| !a.contains('/')) {
                // the first one is what execve(2) was called with. (python looks for its bare name in PATH itself, which is not here: when
                // `exec -a python3 /usr/bin/python3` makes the two differ, only a watcher sees it)
                let path = ev.get("PATH").and_then(|p| p.get(0)).and_then(|p| p.get("name")).and_then(|n| n.as_str());
                env.extend(path.map(|p| (environ::CALLED, laurel_decode(p))));
            }
            environ::add(&mut r, cwd, env.iter().map(|e| (e.0, &e.1[..])));
        }
        r
    }

    fn is_shell(&self) -> bool {
        is_shell(&self.name)
    }
}

/// What a program runs of whose arguments some were left out behind the first `n`. The script of an interpreter can be one of them: then
/// the mark is its path, which no package has, and no argument behind it is taken for the script.
pub(crate) fn ran_as_far(exe: &str, argv: &[String], n: usize, cwd: Option<&[u8]>, id: &str) -> Ran {
    let mut runs = runs(exe, argv[..n].iter().map(|a| a.as_bytes()).chain(std::iter::repeat(NOT_KNOWN)), cwd);
    if base(&runs.path).as_bytes() == NOT_KNOWN {
        runs.path = format!("{} >>>", MARK);
    }
    runs.into_ran(exe, ran(exe, argv, None, id).cmd, id)
}

/// The command behind sudo, doas and env: `sudo -u x VAR=1 bash` -> [bash].
fn behind_sudo(argv: &[String]) -> &[String] {
    let mut v = argv;
    while let Some(first) = v.first() {
        let n = stem(base(first));
        if !matches!(n, "sudo" | "doas" | "env") {
            break;
        }
        let mut i = 1;
        while i < v.len() {
            let a = v[i].as_str();
            if a == "--" {
                i += 1;
                break;
            } else if a.starts_with('-') && a.len() > 1 {
                i += if n == "sudo" && a.len() == 2 && "ugpChDRrtTU".contains(&a[1..]) { 2 } else { 1 };
            } else if a.contains('=') && !a.starts_with('/') {
                i += 1;
            } else {
                break;
            }
        }
        v = &v[i.min(v.len())..];
    }
    v
}

/// The host of `ssh [options] [user@]host [command]` (ssh(1): the options with a value).
fn ssh_destination(args: &[String]) -> Option<(Option<String>, String)> {
    let mut i = 0;
    let mut user = None;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if !a.starts_with('-') || a.len() < 2 {
            break;
        }
        let mut step = 1;
        for (k, c) in a.char_indices().skip(1) {
            if "VGQ".contains(c) {
                return None; // version, configuration or algorithm list: no connection
            }
            if "BbcDEeFIiJLlmOoPpQRSWw".contains(c) {
                let v = if k + 1 < a.len() { Some(&a[k + 1..]) } else { step = 2; args.get(i + 1).map(|s| s.as_str()) };
                if c == 'l' {
                    user = v.map(String::from);
                }
                break;
            }
        }
        i += step;
    }
    let d = args.get(i)?;
    let d = d.strip_prefix("ssh://").unwrap_or(d);
    let (u, h) = match d.rsplit_once('@') {
        Some((u, h)) => (Some(u.to_string()), h),
        None => (user, d),
    };
    if h.is_empty() { None } else { Some((u, h.trim_end_matches('/').to_string())) }
}

/// A unit name ("rsyslog.service", "splunk@x") of SECURITY_UNITS.
pub(crate) fn security_unit(u: &str) -> bool {
    let n = u.rsplit_once('.').filter(|x| ["service", "socket", "timer"].contains(&x.1)).map_or(u, |x| x.0).to_ascii_lowercase();
    SECURITY_UNITS.contains(&n.split('@').next().unwrap_or(&n)) || SECURITY_PREFIXES.iter().any(|p| n.starts_with(p))
}

/// What the loader was told: (the arguments of the program behind it, --preload or --audit). None: it only lists or checks.
fn behind_loader(args: &[String]) -> Option<(&[String], Option<&str>)> {
    let mut i = 0;
    let mut lib = None;
    while let Some(a) = args.get(i) {
        let (name, val) = a.split_once('=').map_or((a.as_str(), None), |(n, v)| (n, Some(v)));
        match name {
            "--list" | "--verify" | "--help" | "--version" | "--list-diagnostics" | "--list-tunables" => return None,
            "--preload" | "--audit" => lib = val.or(args.get(i + 1).map(|s| s.as_str())),
            "--library-path" | "--inhibit-rpath" | "--argv0" | "--glibc-hwcaps-prepend" | "--glibc-hwcaps-mask" => {}
            "--" => return Some((args.get(i + 1..).unwrap_or(&[]), lib)),
            _ if !a.starts_with("--") => return Some((&args[i..], lib)),
            _ => {
                i += 1; // --inhibit-cache and other switches without a value
                continue;
            }
        }
        i += if val.is_some() { 1 } else { 2 };
    }
    None
}

/// The units that `systemctl stop|disable|mask|kill` or `service NAME stop` names, those of SECURITY_UNITS only.
fn stopped_units(name: &str, args: &[String]) -> Option<(String, Vec<String>)> {
    let words: Vec<&str> = args.iter().map(|s| s.as_str()).filter(|a| !a.starts_with('-')).collect();
    let (verb, units): (&str, Vec<&str>) = match name {
        "systemctl" => (words.first()?, words[1..].to_vec()),
        "service" | "rc-service" | "invoke-rc" => (words.get(1)?, vec![words[0]]),
        "chkconfig" if words.get(1) == Some(&"off") => ("disable", vec![words[0]]),
        "update-rc" if matches!(words.get(1), Some(&"remove" | &"disable")) => ("disable", vec![words[0]]),
        _ => return None,
    };
    if !matches!(verb, "stop" | "disable" | "mask" | "kill") {
        return None;
    }
    let hit: Vec<String> = units.into_iter().filter(|u| security_unit(u)).map(String::from).collect();
    if hit.is_empty() { None } else { Some((verb.to_string(), hit)) }
}

/// A command that removes a snapshot, a volume or a backup.
fn removes_backup(name: &str, args: &[String]) -> bool {
    let w: Vec<&str> = args.iter().map(|s| s.as_str()).filter(|a| !a.starts_with('-')).collect();
    let at = |i: usize| w.get(i).copied().unwrap_or("");
    let long = |o: &[&str]| args.iter().any(|a| o.contains(&a.as_str()));
    match name {
        "lvremove" | "vgremove" => true,
        "lvm" => matches!(at(0), "lvremove" | "vgremove"),
        // btrfs takes any unique start of a command name
        "btrfs" => at(0).starts_with("su") && at(1).starts_with("de"),
        "zfs" | "zpool" => at(0) == "destroy",
        "snapper" => w.iter().any(|x| matches!(*x, "delete" | "remove" | "rm")),
        "timeshift" => long(&["--delete", "--delete-all"]),
        "borg" => at(0) == "delete",
        "virsh" => at(0) == "snapshot-delete",
        _ => false,
    }
}

pub(crate) struct Execs {
    /// ppid -> the download tool, or the shell that reads standard input, it last started
    pipe_get: Recent<i64, (String, String)>,
    /// ppid -> the last shell or interpreter it started that reads its program from standard input
    pipe_run: Recent<i64, i64>,
    /// path -> (tool, event) that wrote it
    files: Recent<Vec<u8>, (String, String)>,
    /// pid -> (program, event) of its first connection
    net: Recent<i64, (String, String)>,
    identity: Identity,
    /// pid -> the program sudo started there
    sudo: Recent<i64, String>,
    seen: Window,
    agent: AgentOwner,
    /// pid -> what it runs, for events that name a process only (EventIDs 3, 106, 153)
    ran: Recent<i64, Ran>,
    /// pid -> the container in which it was started
    inside: Recent<i64, Of>,
}

/// Commands of one pipeline start within this many seconds
const PIPE_SECONDS: f64 = 1.0;

fn obj(items: &[(&str, Value)]) -> Map<String, Value> {
    items.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

impl Execs {
    pub(crate) fn new() -> Execs {
        Execs { pipe_get: Recent::new(1024, PIPE_SECONDS), pipe_run: Recent::new(1024, 3600.0),
                files: Recent::new(1024, 3600.0), net: Recent::new(4096, 3600.0), identity: Identity::new(), sudo: Recent::new(4096, 86400.0), seen: Window::new(DISCOVERY_WINDOW, 1024, 256),
                agent: AgentOwner::new(), ran: Recent::new(8192, 86400.0), inside: Recent::new(8192, 86400.0) }
    }

    pub(crate) fn ran(&self, pid: i64, t: f64) -> Option<&Ran> {
        self.ran.get(&pid, t).map(|(_, r)| r)
    }

    /// The container of a process, as Laurel had it when the program started. Err: the start of the program is not known.
    pub(crate) fn inside(&self, pid: i64, t: f64) -> Result<Option<&Of>, ()> {
        self.ran(pid, t).map(|_| self.inside.get(&pid, t).map(|(_, of)| of)).ok_or(())
    }

    /// A file created in a temporary directory (EventID 11 or 29, module 36): remembered when the process that made it has
    /// made a connection before, whatever program it is.
    pub(crate) fn file_created(&mut self, ev: &Map<String, Value>, id: &str, t: f64) {
        let Some(sc) = ev.get("SYSCALL") else { return };
        let Some(exe) = sc.get("exe").and_then(|e| e.as_str()) else { return };
        let tool = stem(base(exe));
        let connected = sc.get("pid").and_then(py_int).map_or(false, |p| self.net.get(&p, t).is_some());
        if connected || DOWNLOADERS.contains(&tool) {
            if let Some(p) = target(ev) {
                self.files.put(p, t, (tool.to_string(), id.to_string()));
            }
        }
    }

    /// A downloaded file under a new name (EventID 100, login sessions).
    pub(crate) fn file_renamed(&mut self, ev: &Map<String, Value>, t: f64) {
        if let (Some(old), Some(new)) = (renamed(ev), created(ev)) {
            if let Some((since, w)) = self.files.get(&old, t).map(|(s, w)| (s, w.clone())) {
                self.files.put(new, since, w);
            }
        }
    }

    /// An outbound connection (EventID 3): the process may write a file, or write into the pipe that a shell of the same
    /// pipeline (the same parent, started within a second) runs.
    pub(crate) fn connected(&mut self, ev: &Map<String, Value>, id: &str, t: f64) -> Option<Finding> {
        let n = ev.get("EVENT")?.get("Network")?;
        // the resolver is asked by every program
        if n.get("Direction")?.as_str()? != "outbound" || n.get("DestinationPort").and_then(py_int).map_or(true, |p| p == 53 || p == 0) {
            return None;
        }
        let sc = ev.get("SYSCALL")?;
        let (pid, ppid) = (sc.get("pid").and_then(py_int)?, sc.get("ppid").and_then(py_int)?);
        let tool = stem(base(sc.get("exe")?.as_str()?)).to_string();
        let first = self.net.get(&pid, t).is_none();
        if first {
            self.net.put(pid, t, (tool.clone(), id.to_string()));
        }
        let start = self.ran.get(&pid, t)?.0;
        let (at, shell) = self.pipe_run.get(&ppid, t)?;
        if !first || *shell == pid || (at - start).abs() > PIPE_SECONDS {
            return None;
        }
        Some(Finding::new("DET-107").with("Download", obj(&[("Type", "Pipe".into()), ("Tool", tool.into()), ("ShellProcessId", (*shell).into())])))
    }

    pub(crate) fn event(&mut self, ev: &Map<String, Value>, id: &str, t: f64) -> Vec<Finding> {
        let mut out = Vec::new();
        let Some(mut x) = Exec::new(ev) else { return out };
        let line = x.argv.join(" ");
        self.net.take(&x.pid, t); // another program: its connections are its own
        match ev.get("SYSCALL").and_then(|s| crate::container::of(s.as_object()?)) {
            Some(of) => self.inside.put(x.pid, t, of),
            None => drop(self.inside.take(&x.pid, t)),
        }
        let cwd = ev.get("CWD").and_then(|c| c.get("cwd")).and_then(|c| c.as_str()).map(laurel_decode);
        self.ran.put(x.pid, t, x.ran(ev, cwd.as_deref(), id));
        // `busybox sh`: the labels are for sh
        for _ in 0..applet(&x.exe, &x.argv) {
            x.argv.remove(0);
            x.name = program(&x.exe, &x.argv[0]).to_string();
        }
        // a copy of a shell or interpreter under another name
        let copy = if x.is_shell() || INTERPRETERS.contains(&x.name.as_str()) { None } else { self.identity.copy_of(&x.exe) };
        if copy == Some(LOADER) || loader_name(base(&x.exe)) {
            // the loader is the program the kernel started; the one the user meant is its argument
            if let Some((rest, lib)) = behind_loader(x.argv.get(1..).unwrap_or(&[])) {
                let mut o = obj(&[("Program", rest.first().map_or(Value::Null, |p| laurel_encode(p.as_bytes()).into()))]);
                if let Some(l) = lib {
                    o.insert("Library".into(), laurel_encode(l.as_bytes()).into());
                }
                out.push(Finding::new("DET-077").mitre(&["T1574.006"]).with("Loader", o));
                if let Some(p) = rest.first() {
                    x.name = program(p, p).to_string();
                }
                x.argv = rest.to_vec();
            }
        } else if let Some(n) = copy {
            x.name = n.to_string();
        }
        let x = x;
        let args = x.argv.get(1..).unwrap_or(&[]);
        let name = x.name.as_str();

        if let Some(m) = miner(&line) {
            // the search words of a grep are not a miner
            if !matches!(name, "grep" | "rg" | "sed" | "awk" | "gawk" | "mawk") {
                out.push(Finding::new(MINING_DET).with("Mining", obj(&[("Indicator", "Arguments".into()), ("Value", m.trim().into())])));
            }
        }
        out.extend(self.service_shell(ev, &x));
        out.extend(self.download(ev, &x, id, t));
        out.extend(self.sudo_shell(&x, args, t));

        if removes_backup(name, args) {
            out.push(Finding::new("DET-106"));
        }
        // service(8) and invoke-rc.d(8) are scripts: the name is the script's
        let (sname, sargs) = match args.first() {
            Some(f) if x.is_shell() => (stem(base(f)), &args[1..]),
            _ => (name, args),
        };
        if let Some((verb, units)) = stopped_units(sname, sargs) {
            out.push(Finding::new(SERVICE_DET).with("Service", obj(&[("Action", verb.into()), ("Units", units.into())])));
        }
        let gcore = x.argv.iter().take(2).any(|a| base(a) == "gcore");
        // these name the file without reading it
        let looks = matches!(name, "ls" | "stat" | "grep" | "rg" | "readlink" | "test" | "chmod" | "chown");
        let dumped = x.argv.iter().filter(|_| !looks).find_map(|a| dump_path(a)).and_then(|p| p.parse::<i64>().ok());
        if gcore || dumped.is_some() {
            let pid = dumped.or_else(|| x.argv.iter().rev().find_map(|a| a.parse::<i64>().ok()));
            out.push(Finding::new("DET-114").with("Memory", obj(&[("Tool", if gcore { "gcore" } else { name }.into()),
                                                                 ("TargetProcessId", pid.map_or(Value::Null, Value::from))])));
        }
        if matches!(name, "ssh" | "dbclient") {
            if let Some((user, host)) = ssh_destination(args) {
                let mut o = obj(&[("Destination", laurel_encode(host.as_bytes()).into())]);
                if let Some(u) = user {
                    o.insert("User".into(), laurel_encode(u.as_bytes()).into());
                }
                out.push(Finding::new("DET-112").with("Ssh", o));
            }
        }
        if matches!(name, "ssh" | "ssh-add" | "scp" | "sftp" | "sshfs" | "rsync" | "git") {
            let sock = ev.get("EXECVE").and_then(|e| e.get("ENV")).and_then(|e| e.get("SSH_AUTH_SOCK")).and_then(|s| s.as_str());
            if let Some(s) = sock.filter(|s| !s.is_empty()) {
                let owner = self.agent.owner(&laurel_decode(s));
                // the socket of the user who logged in is their own agent, also after sudo -E
                if owner.map_or(false, |o| o != x.uid && Some(o) != x.auid) {
                    out.push(Finding::new("DET-113").with("SshAgent", obj(&[("Socket", s.into()), ("OwnerUid", owner.into())])));
                }
            }
        }
        out.extend(self.discovery(&x, args, t));
        out
    }

    /// DET-100: any program below a server, but the server's own program starting itself again (a cluster of workers) with a
    /// file to run. A service only (auid unset): a developer who runs `npm` in a session starts programs from node all day.
    /// Kind is a label: "shell", "network" (download and connection tools by name) or "program".
    fn service_shell(&self, ev: &Map<String, Value>, x: &Exec) -> Option<Finding> {
        if x.auid.is_some() {
            return None;
        }
        let sc = ev.get("SYSCALL")?;
        let labels = sc.get("LABELS")?.as_array()?;
        let l = labels.iter().filter_map(|l| l.as_str()).find(|l| SERVER_LABELS.contains(l))?;
        let by = sc.get("SPAWNED_BY").and_then(|s| s.get("exe")).and_then(|e| e.as_str()).unwrap_or("");
        let args = x.argv.get(1..).unwrap_or(&[]);
        let text = is_interpreter(&x.name) && matches!(program_of(&x.name, args), Program::Text(_) | Program::Stdin);
        // the server's own start: its parent is the service manager, or a file that is the same
        let init = sc.get("SPAWNED_BY").and_then(|s| s.get("pid")).and_then(py_int) == Some(1) || x.ppid == 1;
        if (init || laurel_decode(by) == x.exe.as_bytes()) && !text && !x.is_shell() {
            return None;
        }
        let n = x.name.as_str();
        let kind = if x.is_shell() { "shell" } else if DOWNLOADERS.contains(&n) || NET_TOOLS.contains(&n) { "network" } else { "program" };
        Some(Finding::new("DET-100").with("Service", obj(&[("Role", l.into()), ("ParentProgram", x.parent.clone().into()), ("Kind", kind.into())])))
    }

    fn download(&mut self, ev: &Map<String, Value>, x: &Exec, id: &str, t: f64) -> Option<Finding> {
        const DET: &str = "DET-107";
        let show = |kind: &str, tool: &str, path: Option<&[u8]>, event: Option<&str>| {
            let mut o = obj(&[("Type", kind.into()), ("Tool", tool.into())]);
            if let Some(p) = path {
                o.insert("Path".into(), laurel_encode(p).into());
            }
            if let Some(e) = event {
                o.insert("DownloadEvent".into(), e.into());
            }
            Finding::new(DET).with("Download", o)
        };
        let args = x.argv.get(1..).unwrap_or(&[]);
        // the text of `sh -c`: the whole pipeline is in it
        if let (true, Program::Text(Some(text))) = (x.is_shell(), program_of(&x.name, args)) {
            if let Some(c) = piped().captures(text) {
                let tool = c.get(1).or_else(|| c.get(2)).map_or("", |m| m.as_str());
                return Some(show("CommandLine", tool, None, None));
            }
        }
        // two programs of one pipeline: the same parent within a second, in either order
        let inner = behind_sudo(&x.argv);
        let (iname, iargs) = match inner.first() {
            Some(f) if inner.len() < x.argv.len() => (stem(base(f)), &inner[1..]),
            _ => (x.name.as_str(), args),
        };
        if matches!(x.name.as_str(), "curl" | "wget" | "fetch" | "lynx" | "http" | "https") {
            self.pipe_get.put(x.ppid, t, (x.name.clone(), id.to_string()));
            if self.pipe_run.get(&x.ppid, t).map_or(false, |r| (t - r.0).abs() <= PIPE_SECONDS) {
                return Some(show("Pipe", &x.name, None, None));
            }
        } else if interpreter(iname).is_some() && program_of(iname, iargs) == Program::Stdin {
            self.pipe_run.put(x.ppid, t, x.pid);
            if let Some((_, (tool, get))) = self.pipe_get.get(&x.ppid, t) {
                return Some(show("Pipe", tool, None, Some(get)));
            }
        }
        // a downloaded file that is run: the program itself, or the script an interpreter runs
        let cwd = || ev.get("CWD").and_then(|c| c.get("cwd")).and_then(|c| c.as_str()).map(laurel_decode);
        let abs = |p: &str| -> Option<Vec<u8>> {
            if p.starts_with('/') {
                return Some(normalize_path(p.as_bytes()));
            }
            let mut d = cwd()?;
            d.push(b'/');
            d.extend_from_slice(p.as_bytes());
            Some(normalize_path(&d))
        };
        let mut cand = vec![normalize_path(x.exe.as_bytes())];
        if interpreter(&x.name).is_some() {
            if let Program::File(f) | Program::Preload(f) = program_of(&x.name, args) {
                cand.extend(abs(f));
            }
        }
        // the class path, an agent, ...
        if let Some(r) = self.ran(x.pid, t).filter(|r| is_jvm(r.by)) {
            cand.extend(r.beside.iter().chain([&r.path]).filter(|p| p.starts_with('/')).map(|p| normalize_path(p.as_bytes())));
        }
        cand.iter().find_map(|p| self.files.get(p, t).map(|(_, (tool, e))| show("File", tool, Some(p), Some(e))))
    }

    /// DET-115
    fn sudo_shell(&mut self, x: &Exec, args: &[String], t: f64) -> Option<Finding> {
        let before = self.sudo.take(&x.pid, t); // this process ran a program under sudo and now becomes another one
        let above = self.sudo.get(&x.ppid, t).map(|(_, p)| p.clone());
        let n = x.name.as_str();
        if x.is_shell() {
            let p = before.or(above)?;
            // of a program that is no known editor or pager: a shell that reads commands
            if ESCAPE_UI.contains(&p.as_str()) || program_of(n, args) == Program::Stdin {
                return Some(Finding::new("DET-115").with("Sudo", obj(&[("Program", p.into())])));
            }
        } else if (x.parent == "sudo" || before.is_some() || above.is_some()) && !SHELL_GIVERS.contains(&n) {
            // which programs sudo may run is the administrator's choice, so any of them counts; the user's own program run by
            // an editor or pager (`sudo find -exec /tmp/x`) is as good as a shell
            let from = before.or(above);
            let own = OWN_DIRS.iter().any(|d| x.exe.starts_with(d));
            self.sudo.put(x.pid, t, n.to_string());
            if let Some(p) = from.filter(|p| own && ESCAPE_UI.contains(&p.as_str())) {
                return Some(Finding::new("DET-115").with("Sudo", obj(&[("Program", p.into()), ("Started", laurel_encode(x.exe.as_bytes()).into())])));
            }
        }
        None
    }

    /// DET-118: the technique of a discovery command; DET-111: many different ones in one session.
    fn discovery(&mut self, x: &Exec, args: &[String], t: f64) -> Vec<Finding> {
        let mut out = Vec::new();
        // `which`, `lsb_release`: an installed script is called by its own name
        let script = match program_of(&x.name, args) {
            Program::File(f) | Program::Preload(f) => installed_script(f).map(|n| (stem(n), f)),
            _ => None,
        };
        let (name, args) = match script {
            Some((n, f)) => (n, &args[args.iter().position(|a| a.as_bytes().as_ptr_range().contains(&f.as_ptr())).map_or(0, |i| i + 1)..]),
            None => (x.name.as_str(), args),
        };
        let Some(l) = discovery::label(name, args) else { return out };
        out.push(Finding::new("DET-118").mitre(l.mitre).with("Discovery", obj(&[("Command", laurel_encode(l.what.as_bytes()).into())])));
        if l.weak {
            return out;
        }
        let key = match x.ses {
            Some(s) => format!("s{}", s),
            None => format!("p{}", x.ppid),
        };
        self.seen.hit(&key, t, item(l.group.as_bytes()));
        let c = self.seen.count(&key, t);
        if c.distinct >= DISCOVERY_COMMANDS && self.seen.fire(&key, t) {
            let mut b = burst("Discovery", c.distinct, DISCOVERY_WINDOW);
            b.insert("Commands".into(), Value::from(c.hits));
            out.push(Finding::new("DET-111").with("Burst", b));
        }
        out
    }
}

#[cfg(test)]
#[path = "exec_tests.rs"]
mod tests;
