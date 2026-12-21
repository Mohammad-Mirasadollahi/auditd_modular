//! Program starts (EventID 1): what the command line, the parent and the programs started shortly before say together.
//!
//! | DET | What | Sources |
//! | 098 | miner arguments | Sigma proc_creation_lnx_crypto_mining, XMRig's command line options |
//! | 100 | a shell or download tool started by an application or database server | T1190, T1505 |
//! | 106 | snapshots or backups removed | lvremove(8), btrfs-subvolume(8), zfs-destroy(8) |
//! | 107 | a download piped into a shell, or a downloaded file run | T1105, T1059 |
//! | 109 | a security or logging service stopped | systemctl(1), T1685 |
//! | 111 | many discovery commands in one session | T1082, T1083, T1087 |
//! | 112, 113 | outbound SSH; another user's SSH agent | ssh(1), ssh-agent(1), T1021.004, T1563.001 |
//! | 114 | a process's memory dumped | gcore(1), proc_pid_mem(5), T1003.007 |
//! | 115 | a shell started from a program run with sudo | GTFOBins, T1548.003 |
//! The URLs are in docs/detection-registry.md. The lists and limits are this project's choice.

use std::sync::OnceLock;
use auditd_modular::{laurel_decode, laurel_encode};
use regex::Regex;
use serde_json::{Map, Value};
use crate::file_drop::normalize_path;
use crate::json::py_int;
use super::agent::AgentOwner;
use super::files::target;
use super::window::{item, Recent, Window};
use super::{burst, Finding, MINING_DET};

const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "fish", "csh", "tcsh", "rbash", "yash"];
/// Interpreters that run a program read from standard input when they get none as an argument
const INTERPRETERS: &[&str] = &["python", "perl", "ruby", "php", "node", "lua"];
const DOWNLOADERS: &[&str] = &["curl", "wget", "fetch", "aria2c", "axel", "lynx", "http", "https", "lwp-request", "ftp", "tftp",
                               "scp", "sftp", "rsync"];
/// Tools that make a connection, besides the downloaders and shells (DET-100)
const NET_TOOLS: &[&str] = &["nc", "ncat", "netcat", "socat", "telnet"];
const SERVER_LABELS: &[&str] = &["app_server", "db_server"];
/// Editors, pagers and clients from which a user can start a shell (GTFOBins, "Shell" and "Sudo"): any shell counts
const ESCAPE_UI: &[&str] = &["vi", "vim", "nvim", "view", "rvim", "nano", "pico", "emacs", "ed", "ex", "less", "more", "most", "man", "pg",
                             "mutt", "ftp", "sftp", "gdb", "mysql", "mariadb", "psql", "sqlite", "nmap", "tcpdump", "screen", "tmux",
                             "awk", "gawk", "mawk", "nawk", "find", "tar", "zip", "journalctl", "git", "socat", "expect", "dialog"];
/// Programs whose work is to start other programs: only a shell that reads commands from the terminal counts
const ESCAPE_RUN: &[&str] = &["env", "nice", "timeout", "xargs", "flock", "stdbuf", "setarch", "strace", "ltrace", "watch", "python", "perl",
                              "ruby", "lua", "php", "node", "script", "unshare", "nsenter", "ionice", "taskset", "nohup", "busybox"];

const DISCOVERY: &[&str] = &[
    // system (T1082), processes and network
    "uname", "hostname", "hostnamectl", "lsb_release", "lscpu", "lsblk", "lspci", "lsusb", "lsmod", "df", "mount", "free", "uptime",
    "dmidecode", "systemd-detect-virt", "ps", "pstree", "ss", "netstat", "ip", "ifconfig", "route", "arp", "lsof", "nmcli", "getcap", "sysctl",
    // accounts (T1087)
    "id", "whoami", "who", "w", "last", "lastlog", "groups", "getent", "users", "finger",
];
const DISCOVERY_WINDOW: f64 = 60.0;
const DISCOVERY_COMMANDS: usize = 8;

/// Services whose stop blinds the defender: logging, this project, endpoint agents, firewalls and access control.
const SECURITY_UNITS: &[&str] = &[
    "rsyslog", "syslog", "syslog-ng", "systemd-journald", "systemd-journal-upload", "systemd-journal-remote", "auditd", "audit-rules",
    "auditbeat", "filebeat", "elastic-agent", "fluentd", "fluent-bit", "td-agent", "vector", "nxlog", "splunk", "splunkd", "splunkforwarder",
    "osqueryd", "wazuh-agent", "wazuh-manager", "ossec", "ossec-hids", "falcon-sensor", "mdatp", "sentinelone", "sentinelagent", "cbagentd",
    "cbdaemon", "ds_agent", "sophos-spl", "esets", "eset", "clamd", "clamav-daemon", "clamav-freshclam", "crowdsec", "fail2ban", "tetragon",
    "tracee", "sysmon", "suricata", "snort", "zeek", "aide", "apparmor", "ufw", "firewalld", "nftables", "iptables",
];
const SECURITY_PREFIXES: &[&str] = &["auditd-modular-", "falco"];

fn miner() -> &'static Regex {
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

fn dump_path() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?:^|=)/proc/([0-9]+)/(?:task/[0-9]+/)?mem$").unwrap())
}

/// "vim.basic" -> "vim", "python3.14" -> "python", "nc.openbsd" -> "nc", "ksh93" -> "ksh".
fn stem(name: &str) -> &str {
    let s = name.split('.').next().unwrap_or(name);
    let s = s.trim_end_matches(|c: char| c.is_ascii_digit());
    if s.is_empty() { name } else { s }
}

fn base(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// The name of the program: that of the file the kernel ran; for a program with many names in one file (busybox), the
/// name it was called by.
fn program<'a>(exe: &'a str, argv0: &'a str) -> &'a str {
    let e = stem(base(exe));
    if matches!(e, "busybox" | "toybox" | "coreutils" | "lvm") && !argv0.is_empty() { stem(base(argv0).trim_start_matches('-')) } else { e }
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
        let exe = String::from_utf8_lossy(&laurel_decode(sc.get("exe")?.as_str()?)).into_owned();
        let argv: Vec<String> = ev.get("EXECVE").and_then(|e| e.get("ARGV")).and_then(|a| a.as_array()).map(|a| {
            a.iter().filter_map(|x| x.as_str()).map(|s| String::from_utf8_lossy(&laurel_decode(s)).into_owned()).collect()
        }).unwrap_or_default();
        let name = program(&exe, argv.first().map_or("", |s| s.as_str())).to_string();
        let parent = sc.get("SPAWNED_BY").and_then(|s| s.get("exe")).and_then(|e| e.as_str()).map(|e| stem(base(e)).to_string())
            .unwrap_or_default();
        Some(Exec { pid: n("pid")?, ppid: n("ppid")?, uid: n("uid")?, auid: set(n("auid")), ses: set(n("ses")), exe, name, argv, parent })
    }

    fn is_shell(&self) -> bool {
        SHELLS.contains(&self.name.as_str())
    }
}

/// How an interpreter got its program.
#[derive(Debug, PartialEq)]
enum Program<'a> {
    /// -c, -e, -m: in the arguments
    Text,
    File(&'a str),
    /// from standard input: a pipe or a terminal
    Stdin,
}

fn program_of<'a>(name: &str, args: &'a [String]) -> Program<'a> {
    let shell = SHELLS.contains(&name);
    let text = match name {
        _ if shell => "c",
        "python" => "cm",
        "perl" | "ruby" | "lua" => "eE",
        "php" => "r",
        _ => "ep",
    };
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-" {
            return Program::Stdin;
        } else if a == "--" {
            return args.get(i + 1).map_or(Program::Stdin, |f| Program::File(f));
        } else if let Some(long) = a.strip_prefix("--") {
            // the options of bash with a value
            i += if shell && matches!(long, "rcfile" | "init-file") { 2 } else { 1 };
        } else if a.len() > 1 && (a.starts_with('-') || (shell && a.starts_with('+'))) {
            let f = &a[1..];
            if f.contains(|c| text.contains(c)) {
                return Program::Text;
            }
            if shell && f.contains('s') {
                return Program::Stdin;
            }
            i += if shell && (f.ends_with('o') || f.ends_with('O')) { 2 } else { 1 };
        } else if a == "/dev/stdin" || a == "/proc/self/fd/0" || a == "/dev/fd/0" {
            return Program::Stdin;
        } else {
            return Program::File(a);
        }
    }
    Program::Stdin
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
    let hit: Vec<String> = units.into_iter().filter(|u| {
        let n = u.rsplit_once('.').filter(|x| ["service", "socket", "timer"].contains(&x.1)).map_or(*u, |x| x.0).to_ascii_lowercase();
        SECURITY_UNITS.contains(&n.as_str()) || SECURITY_PREFIXES.iter().any(|p| n.starts_with(p))
    }).map(String::from).collect();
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
    pipe_run: Recent<i64, String>,
    /// path -> (tool, event) that wrote it
    files: Recent<Vec<u8>, (String, String)>,
    /// pid -> the program sudo started there
    sudo: Recent<i64, String>,
    seen: Window,
    agent: AgentOwner,
}

/// Commands of one pipeline start within this many seconds
const PIPE_SECONDS: f64 = 1.0;

fn obj(items: &[(&str, Value)]) -> Map<String, Value> {
    items.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

impl Execs {
    pub(crate) fn new() -> Execs {
        Execs { pipe_get: Recent::new(1024, PIPE_SECONDS), pipe_run: Recent::new(1024, PIPE_SECONDS),
                files: Recent::new(1024, 3600.0), sudo: Recent::new(4096, 86400.0), seen: Window::new(DISCOVERY_WINDOW, 1024, 256),
                agent: AgentOwner::new() }
    }

    /// A file created in a temporary directory (EventID 11 or 29, module 36): remembered when a download tool wrote it.
    pub(crate) fn file_created(&mut self, ev: &Map<String, Value>, id: &str, t: f64) {
        let Some(exe) = ev.get("SYSCALL").and_then(|s| s.get("exe")).and_then(|e| e.as_str()) else { return };
        let tool = stem(base(exe));
        if DOWNLOADERS.contains(&tool) {
            if let Some(p) = target(ev) {
                self.files.put(p, t, (tool.to_string(), id.to_string()));
            }
        }
    }

    pub(crate) fn event(&mut self, ev: &Map<String, Value>, id: &str, t: f64) -> Vec<Finding> {
        let mut out = Vec::new();
        let Some(x) = Exec::new(ev) else { return out };
        let args = x.argv.get(1..).unwrap_or(&[]);
        let line = x.argv.join(" ");
        let name = x.name.as_str();

        if let Some(m) = miner().find(&line) {
            // the search words of a grep are not a miner
            if !matches!(name, "grep" | "rg" | "sed" | "awk" | "gawk" | "mawk") {
                out.push(Finding::new(MINING_DET).with("Mining", obj(&[("Indicator", "Arguments".into()), ("Value", m.as_str().trim().into())])));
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
            out.push(Finding::new("DET-109").with("Service", obj(&[("Action", verb.into()), ("Units", units.into())])));
        }
        let gcore = x.argv.iter().take(2).any(|a| base(a) == "gcore");
        // these name the file without reading it
        let looks = matches!(name, "ls" | "stat" | "grep" | "rg" | "readlink" | "test" | "chmod" | "chown");
        let dumped = x.argv.iter().filter(|_| !looks).find_map(|a| dump_path().captures(a)).and_then(|c| c[1].parse::<i64>().ok());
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

    /// DET-100. A service only (auid unset): a developer who runs `npm` in a session starts shells from node all day.
    fn service_shell(&self, ev: &Map<String, Value>, x: &Exec) -> Option<Finding> {
        if x.auid.is_some() || !(x.is_shell() || DOWNLOADERS.contains(&x.name.as_str()) || NET_TOOLS.contains(&x.name.as_str())) {
            return None;
        }
        let labels = ev.get("SYSCALL")?.get("LABELS")?.as_array()?;
        let l = labels.iter().filter_map(|l| l.as_str()).find(|l| SERVER_LABELS.contains(l))?;
        Some(Finding::new("DET-100").with("Service", obj(&[("Role", l.into()), ("ParentProgram", x.parent.clone().into())])))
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
        if x.is_shell() && program_of(&x.name, args) == Program::Text {
            let text = args.iter().find(|a| !a.starts_with('-')).map_or("", |s| s.as_str());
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
            if self.pipe_run.get(&x.ppid, t).is_some() {
                return Some(show("Pipe", &x.name, None, None));
            }
        } else if (SHELLS.contains(&iname) || INTERPRETERS.contains(&iname)) && program_of(iname, iargs) == Program::Stdin {
            self.pipe_run.put(x.ppid, t, iname.to_string());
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
        if x.is_shell() || INTERPRETERS.contains(&x.name.as_str()) {
            if let Program::File(f) = program_of(&x.name, args) {
                cand.extend(abs(f));
            }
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
            if ESCAPE_UI.contains(&p.as_str()) || program_of(n, args) == Program::Stdin {
                return Some(Finding::new("DET-115").with("Sudo", obj(&[("Program", p.into())])));
            }
        } else if (x.parent == "sudo" || before.is_some() || above.is_some()) && (ESCAPE_UI.contains(&n) || ESCAPE_RUN.contains(&n)) {
            self.sudo.put(x.pid, t, n.to_string());
        }
        None
    }

    fn discovery(&mut self, x: &Exec, args: &[String], t: f64) -> Option<Finding> {
        let n = x.name.as_str();
        let has = |a: &str| args.iter().any(|b| b == a);
        let what = if DISCOVERY.contains(&n) {
            n.to_string()
        } else if n == "sudo" && has("-l") {
            "sudo -l".into()
        } else if n == "find" && args.iter().any(|a| matches!(a.as_str(), "-perm" | "-writable" | "-user" | "-nouser")) {
            "find -perm".into()
        } else if n == "crontab" && has("-l") {
            "crontab -l".into()
        } else if matches!(n, "cat" | "head" | "less" | "more" | "tail" | "grep") {
            const FILES: &[&str] = &["/etc/passwd", "/etc/group", "/etc/os-release", "/etc/issue", "/etc/hosts", "/etc/crontab", "/etc/fstab",
                                     "/proc/version", "/proc/cpuinfo", "/etc/sudoers", "/etc/shadow", "/etc/resolv.conf"];
            args.iter().find(|a| FILES.contains(&a.as_str()))?.to_string()
        } else {
            return None;
        };
        let key = match x.ses {
            Some(s) => format!("s{}", s),
            None => format!("p{}", x.ppid),
        };
        self.seen.hit(&key, t, item(what.as_bytes()));
        let c = self.seen.count(&key, t);
        if c.distinct >= DISCOVERY_COMMANDS && self.seen.fire(&key, t) {
            let mut b = burst("Discovery", c.distinct, DISCOVERY_WINDOW);
            b.insert("Commands".into(), Value::from(c.hits));
            return Some(Finding::new("DET-111").with("Burst", b));
        }
        None
    }
}

#[cfg(test)]
#[path = "exec_tests.rs"]
mod tests;
