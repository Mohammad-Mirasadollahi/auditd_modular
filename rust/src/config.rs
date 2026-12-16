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

use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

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
    let t: Value = serde_json::from_str(include_str!("../tables.json")).expect("rust/tables.json");
    t["event_names"].as_object().map(|m| m.keys().filter_map(|k| k.parse().ok()).collect()).unwrap_or_default()
}

/// The audit keys of this project's rules (rust/tables.json): a watch may not use one (section 22).
pub fn project_keys() -> HashSet<String> {
    let t: Value = serde_json::from_str(include_str!("../tables.json")).expect("rust/tables.json");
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
const EVENT_KEYS: &[&str] = &["EventID", "EventName", "DET", "MITRE", "Process", "Network", "ConfigTest"];
const PROCESS_KEYS: &[&str] = &[
    "ProcessId", "ProcessGuid", "ProcessStartTime", "Image", "CommandLine", "CommandLineSource", "Hashes", "User",
    "LoginUser", "Service", "ParentProcessId", "ParentProcessGuid", "ParentImage", "ParentCommandLine",
];
const NETWORK_KEYS: &[&str] = &["Direction", "Syscall", "Family", "DestinationIp", "DestinationPort", "LocalIp", "LocalPort"];
/// Fields the acting program chooses itself (section 11).
const SELF_CHOSEN: &[&str] = &[
    "EXECVE", "PROCTITLE", "SYSCALL.comm", "EVENT.Process.CommandLine", "EVENT.Process.ParentCommandLine",
    "PATH.name", "SYSCALL.PID.ARGV", "SYSCALL.PID.ARGV_STR", "SYSCALL.PPID.ARGV", "SYSCALL.PPID.ARGV_STR",
    "SYSCALL.SPAWNED_BY.ARGV", "SYSCALL.SPAWNED_BY.ARGV_STR", "SYSCALL.PID.comm", "SYSCALL.PPID.comm",
    "SYSCALL.SPAWNED_BY.comm",
];
const PROGRAM_FIELDS: &[&str] = &[
    "SYSCALL.exe", "EVENT.Process.Image", "EVENT.Process.ParentImage", "SYSCALL.PID.exe", "SYSCALL.PPID.exe",
    "SYSCALL.SPAWNED_BY.exe",
];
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
    /// Per EventID: the top-level records its rules read, plus SYSCALL (protected key) - all a decision needs.
    records: HashMap<i64, Vec<String>>,
    pub warnings: Vec<String>,
    /// Events dropped or marked per rule since the last report.
    pub counts: Vec<u64>,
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

// ------------------------------------------------------------------ loading

/// Reads and checks a file. Ok(None): the file does not exist.
pub fn load(path: &str, known: &HashSet<i64>) -> Result<Option<Config>, String> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {}", path, e)),
    };
    if meta.len() > MAX_FILE as u64 {
        return Err(format!("{} is larger than {} bytes", path, MAX_FILE));
    }
    let text = std::fs::read(path).map_err(|e| format!("cannot read {}: {}", path, e))?;
    let text = String::from_utf8(text).map_err(|_| format!("{} is not UTF-8 text", path))?;
    parse(&text, known).map(Some)
}

fn line_of(text: &str, at: usize) -> usize {
    text.as_bytes()[..at.min(text.len())].iter().filter(|&&b| b == b'\n').count() + 1
}

/// Problems of a file, each with the line it is on (0: the whole file). All are reported at once, sorted by line,
/// as "line N: what is wrong; how to write it" (section 11).
struct Problems<'a> {
    text: &'a str,
    /// Key path (keys joined by '\x1f', array items by their index) -> byte offset of the key in the file.
    at: HashMap<String, usize>,
    list: Vec<(usize, String)>,
}

impl<'a> Problems<'a> {
    fn new(text: &'a str, doc: &toml::de::DeTable) -> Self {
        let mut at = HashMap::new();
        index_table("", doc, &mut at);
        Problems { text, at, list: Vec::new() }
    }

    /// The line of the deepest key of `path` that is in the file.
    fn line(&self, path: &[String]) -> usize {
        (1..=path.len()).rev().find_map(|n| self.at.get(&path[..n].join("\x1f"))).map_or(0, |&o| line_of(self.text, o))
    }

    fn add(&mut self, path: &[String], msg: String) {
        let l = self.line(path);
        self.list.push((l, msg));
    }

    fn render(mut list: Vec<(usize, String)>) -> String {
        list.sort_by_key(|(l, _)| *l);
        list.dedup();
        let n = list.len();
        list.truncate(MAX_PROBLEMS);
        let mut out: Vec<String> = list.into_iter()
            .map(|(l, m)| if l > 0 { format!("line {}: {}", l, m) } else { m })
            .collect();
        if n > MAX_PROBLEMS {
            out.push(format!("... and {} more problems", n - MAX_PROBLEMS));
        }
        out.join("\n")
    }
}

fn index_table(prefix: &str, t: &toml::de::DeTable, out: &mut HashMap<String, usize>) {
    for (k, v) in t.iter() {
        let p = if prefix.is_empty() { k.get_ref().to_string() } else { format!("{}\x1f{}", prefix, k.get_ref()) };
        out.entry(p.clone()).or_insert(k.span().start);
        index_value(&p, v, out);
    }
}

fn index_value(p: &str, v: &toml::Spanned<toml::de::DeValue>, out: &mut HashMap<String, usize>) {
    match v.get_ref() {
        toml::de::DeValue::Table(t) => index_table(p, t, out),
        toml::de::DeValue::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                let q = format!("{}\x1f{}", p, i);
                out.entry(q.clone()).or_insert(x.span().start);
                index_value(&q, x, out);
            }
        }
        _ => {}
    }
}

fn keys(p: &[&str]) -> Vec<String> {
    p.iter().map(|s| s.to_string()).collect()
}

fn with(p: &[String], k: &str) -> Vec<String> {
    let mut v = p.to_vec();
    v.push(k.to_string());
    v
}

/// Edit distance, for "did you mean".
fn distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.to_lowercase().chars().collect(), b.to_lowercase().chars().collect());
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for i in 1..=a.len() {
        let mut cur = vec![i; b.len() + 1];
        for j in 1..=b.len() {
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + usize::from(a[i - 1] != b[j - 1]));
        }
        prev = cur;
    }
    prev[b.len()]
}

/// "; did you mean 'x'?" when `word` is close to one of `known` (or a usual name of an operator).
fn did_you_mean(word: &str, known: &[&str]) -> String {
    const ALIASES: &[(&str, &str)] = &[
        ("equals", "is"), ("eq", "is"), ("equal", "is"), ("==", "is"), ("=", "is"), ("one_of", "in"), ("any_of", "in"),
        ("starts_with", "begins_with"), ("startswith", "begins_with"), ("prefix", "begins_with"),
        ("endswith", "ends_with"), ("suffix", "ends_with"), ("has", "contains"), ("includes", "contains"),
        ("matches", "regex"), ("match", "regex"), ("re", "regex"), ("regexp", "regex"), ("net", "cidr"),
        ("subnet", "cidr"), ("network", "cidr"), ("<", "lt"), ("<=", "le"), (">", "gt"), (">=", "ge"),
        ("eventids", "eventid"), ("event_id", "eventid"), ("EventID", "eventid"), ("conditions", "match"),
        ("rule", "exclude"), ("rules", "exclude"), ("excludes", "exclude"), ("include", "exclude"),
    ];
    let lw = word.to_lowercase();
    if let Some((_, k)) = ALIASES.iter().find(|(a, k)| a.to_lowercase() == lw && known.contains(k)) {
        return format!("; did you mean '{}'?", k);
    }
    if word.len() >= 4 {
        if let Some(k) = known.iter().find(|k| k.to_lowercase().starts_with(&lw) && k.len() > word.len()) {
            return format!("; did you mean '{}'?", k);
        }
    }
    let best = known.iter().map(|k| (distance(word, k), *k)).min();
    match best {
        Some((d, k)) if d > 0 && d <= (word.chars().count() / 3).max(1) + usize::from(word.len() > 6) => {
            format!("; did you mean '{}'?", k)
        }
        _ => String::new(),
    }
}

/// A TOML syntax error, with what usually causes it on that line.
fn syntax_problem(text: &str, e: &toml::de::Error) -> (usize, String) {
    let line = e.span().map_or(0, |s| line_of(text, s.start));
    let src = if line > 0 { text.lines().nth(line - 1).unwrap_or("") } else { "" };
    let msg = e.message().trim().replace('\n', " ");
    let low = msg.to_lowercase();
    let hint = if low.contains("duplicate key") || low.contains("defined") && low.contains("more than once") {
        "the same key is written twice in one table: give each field once and put several operators in one \
         { } (for example { begins_with = \"/opt/\", ends_with = \".sh\" }); start each rule with its own [[exclude]]"
    } else if src.contains('\\') && src.contains('"') && (low.contains("escape") || low.contains("string")) {
        "in \"...\" a backslash starts an escape (\\n, \\t, \\\\): write regex values in single quotes, for example \
         regex = '^/opt/app\\d+/bin/'"
    } else if low.contains("string") && (src.matches('"').count() % 2 == 1 || src.matches('\'').count() % 2 == 1) {
        "a quote is not closed: every text value starts and ends with \" (or ' for regex values) on the same line"
    } else if src.trim_start().starts_with('[') && src.matches('[').count() != src.matches(']').count() {
        "a table header must end with ]: [[exclude]] starts a rule, [exclude.match] its conditions"
    } else if low.contains("must be quoted") {
        "texts go in quotes (name = \"backup-agent\"), numbers do not (eventid = [1]); items of a list are separated \
         by commas: [1, 3]"
    } else if src.contains('=') && !src.trim_start().starts_with('#') && low.contains("key") {
        "write a field as \"PATH.TO.FIELD\" = { operator = value }, the field name in quotes when it holds dots"
    } else {
        "see the TOML format: key = value, texts in quotes, lists in [ ], conditions in { }"
    };
    (line, format!("{} ({})", msg, hint))
}

/// Parses and checks the text of a config file (section 11). `known`: the EventIDs of docs/event-ids.md.
/// Err: every problem found, one per line ("line N: ..."), sorted by line.
pub fn parse(text: &str, known: &HashSet<i64>) -> Result<Config, String> {
    if text.len() > MAX_FILE {
        return Err(format!("the file is larger than {} bytes", MAX_FILE));
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // every syntax error at once, each with its line
    let (doc, syntax) = toml::de::DeTable::parse_recoverable(text);
    if !syntax.is_empty() {
        return Err(Problems::render(syntax.iter().map(|e| syntax_problem(text, e)).collect()));
    }
    let root: toml::Table = text.parse().map_err(|e: toml::de::Error| {
        Problems::render(vec![syntax_problem(text, &e)])
    })?;
    let mut t = Config { rules: Vec::new(), watches: Vec::new(), mode: Mode::Drop, by_eid: HashMap::new(), records: HashMap::new(), warnings: Vec::new(), counts: Vec::new() };
    if root.is_empty() {
        return Ok(t); // nothing but comments: no rules
    }
    let mut pr = Problems::new(text, doc.get_ref());
    for k in root.keys() {
        if ["version", "mode", "exclude", "watch"].contains(&k.as_str()) {
            continue;
        }
        let msg = if k == "match" || k == "name" || k == "eventid" {
            format!("'{}' is outside any rule: write [[exclude]] first, then name, eventid and [exclude.match]{}", k,
                    if k == "match" { " (not [match])" } else { "" })
        } else {
            format!("unknown key '{}' at the top{} (known: version, mode, exclude, watch)", k,
                    did_you_mean(k, &["version", "mode", "exclude", "watch"]))
        };
        pr.add(&keys(&[k]), msg);
    }
    match root.get("version") {
        Some(toml::Value::Integer(1)) => {}
        Some(v) => pr.add(&keys(&["version"]), format!("version = {} is not supported; write version = 1", v)),
        None => pr.add(&[], "'version = 1' is missing: write it on the first line of the file".into()),
    }
    if let Some(m) = root.get("mode") {
        match mode_of(m, "the top") {
            Ok(m) => t.mode = m,
            Err(e) => pr.add(&keys(&["mode"]), e),
        }
    }
    let empty = Vec::new();
    let rules = match root.get("exclude") {
        None => &empty,
        Some(toml::Value::Array(a)) => a,
        Some(toml::Value::Table(_)) => {
            pr.add(&keys(&["exclude"]), "[exclude] has one bracket: start each rule with [[exclude]] (two brackets) and \
                                         put its conditions under [exclude.match]".into());
            &empty
        }
        Some(_) => {
            pr.add(&keys(&["exclude"]), "'exclude' must be a list of rules, each starting with a [[exclude]] line".into());
            &empty
        }
    };
    if rules.len() > MAX_RULES {
        pr.add(&keys(&["exclude"]), format!("{} rules; at most {}", rules.len(), MAX_RULES));
    }
    let mut names = HashMap::new();
    for (i, r) in rules.iter().enumerate().take(MAX_RULES) {
        let Some(rule) = parse_rule(i, r, t.mode, known, &mut names, &mut pr) else { continue };
        for &e in &rule.eventids {
            let v = t.by_eid.entry(e).or_default();
            if !v.contains(&t.rules.len()) {
                v.push(t.rules.len());
            }
        }
        for &e in &rule.eventids {
            let v = t.records.entry(e).or_insert_with(|| vec!["SYSCALL".to_string()]);
            let first = rule.keep_first.then(|| "ID".to_string());
            for r in rule.conds.iter().map(|c| c.path[0].clone()).chain(first) {
                if !v.contains(&r) {
                    v.push(r);
                }
            }
        }
        warn_rule(&rule, &mut t.warnings);
        t.rules.push(rule);
    }
    t.watches = parse_watches(&root, &mut pr, &mut t.warnings);
    if !pr.list.is_empty() {
        return Err(Problems::render(pr.list));
    }
    // in file order
    t.warnings.sort_by_key(|w| w.strip_prefix("line ").and_then(|r| r.split(':').next()?.parse::<usize>().ok()).unwrap_or(0));
    t.warnings.truncate(MAX_WARNINGS);
    t.counts = vec![0; t.rules.len()];
    Ok(t)
}

/// The [[watch]] entries (section 22); problems go to `pr`, warnings that need no host to `warnings`.
fn parse_watches(root: &toml::Table, pr: &mut Problems, warnings: &mut Vec<String>) -> Vec<Watch> {
    let empty = Vec::new();
    let list = match root.get("watch") {
        None => &empty,
        Some(toml::Value::Array(a)) => a,
        Some(_) => {
            pr.add(&keys(&["watch"]), "start each watch with a [[watch]] line (two brackets), then name, path and \
                                       access".into());
            &empty
        }
    };
    if list.len() > MAX_WATCHES {
        pr.add(&keys(&["watch"]), format!("{} watches; at most {}", list.len(), MAX_WATCHES));
    }
    let project = project_keys();
    let mut names: HashMap<String, usize> = HashMap::new();
    let mut out: Vec<Watch> = Vec::new();
    for (i, w) in list.iter().enumerate().take(MAX_WATCHES) {
        let n = i + 1;
        let base = keys(&["watch", &i.to_string()]);
        let before = pr.list.len();
        let Some(tb) = w.as_table() else {
            pr.add(&base, format!("watch {} is not a table: start each watch with a [[watch]] line", n));
            continue;
        };
        for k in tb.keys() {
            if !["name", "path", "access"].contains(&k.as_str()) {
                pr.add(&with(&base, k), format!("watch {}: unknown key '{}'{} (known: name, path, access)", n, k,
                                                did_you_mean(k, &["name", "path", "access"])));
            }
        }
        let name = match tb.get("name") {
            Some(toml::Value::String(s)) if valid_name(s) => s.clone(),
            Some(v) => {
                pr.add(&with(&base, "name"), format!("watch {}: name {} must be 1 to 64 letters, digits, '_' or '-' in \
                                                       quotes (it becomes the audit key)", n, v));
                String::new()
            }
            None => {
                pr.add(&base, format!("watch {}: 'name' is missing: give each watch a name, for example name = \
                                       \"app-secrets\" (it becomes SYSCALL.key of its events)", n));
                String::new()
            }
        };
        let label = if name.is_empty() { format!("watch {}", n) } else { format!("watch '{}'", name) };
        if !name.is_empty() {
            let low = name.to_lowercase();
            if low.starts_with("tactic_") || low.starts_with("auditd_modular") || project.contains(&name) {
                pr.add(&with(&base, "name"), format!("{}: the name is a key of this project's rules (or starts like \
                                                       one): events would get that detection's DET; choose another", label));
            } else if let Some(first) = names.insert(name.clone(), n) {
                pr.add(&with(&base, "name"), format!("{}: the name is already used by watch {}", label, first));
            }
        }
        let path = match tb.get("path") {
            Some(toml::Value::String(s)) => {
                if let Err(e) = check_watch_path(s) {
                    pr.add(&with(&base, "path"), format!("{}: path \"{}\" {}", label, s, e));
                }
                s.clone()
            }
            Some(v) => {
                pr.add(&with(&base, "path"), format!("{}: path must be a text in quotes, not {}", label, v));
                String::new()
            }
            None => {
                pr.add(&base, format!("{}: 'path' is missing: the absolute path of a file or directory, for \
                                       example path = \"/opt/app/config/secrets.yml\"", label));
                String::new()
            }
        };
        let mut perms = String::new();
        match tb.get("access") {
            Some(toml::Value::Array(a)) if !a.is_empty() => {
                let mut seen = Vec::new();
                for v in a {
                    match v.as_str() {
                        Some(x @ ("read" | "write" | "attr")) if !seen.contains(&x) => seen.push(x),
                        Some(x @ ("read" | "write" | "attr")) => {
                            pr.add(&with(&base, "access"), format!("{}: access \"{}\" is listed twice", label, x))
                        }
                        Some(x) => pr.add(&with(&base, "access"), format!("{}: access \"{}\" is not known{}; write any \
                                    of \"read\", \"write\", \"attr\" (program starts are EventID 1 already)", label, x,
                                    did_you_mean(x, &["read", "write", "attr"]))),
                        None => pr.add(&with(&base, "access"), format!("{}: access values are texts in quotes, not {}",
                                                                        label, v)),
                    }
                }
                for (word, letter) in [("read", 'r'), ("write", 'w'), ("attr", 'a')] {
                    if seen.contains(&word) {
                        perms.push(letter);
                    }
                }
            }
            Some(toml::Value::String(s)) => pr.add(&with(&base, "access"), format!("{}: access must be a list: \
                                                   access = [\"{}\"]", label, s)),
            Some(_) => pr.add(&with(&base, "access"), format!("{}: access must be a non-empty list of \"read\", \
                                                              \"write\", \"attr\"", label)),
            None => pr.add(&base, format!("{}: 'access' is missing: for example access = [\"read\", \"write\"]", label)),
        }
        if pr.list.len() != before {
            continue;
        }
        let line = pr.line(&with(&base, "path"));
        // the shape of the path cannot tell a directory; a final "/" is refused, so only the host can (warnings)
        // the kernel uses the first rule that matches: a later watch of the same path whose access the earlier ones
        // together already record would never get its name into an event
        let earlier: Vec<&Watch> = out.iter().filter(|w| w.path == path).collect();
        if !earlier.is_empty() && perms.chars().all(|c| earlier.iter().any(|w| w.perms.contains(c))) {
            let first = earlier[0];
            pr.add(&with(&base, "access"), format!("{}: watch {} (line {}) already records this access to {}: events \
                                                    would carry only its name; merge the two", label, first.name,
                                                   first.line, path));
            continue;
        }
        if perms.contains('r') && is_busy_dir(&path) {
            warnings.push(format!("line {}: {}: read access on {} records every read below it (many events per \
                                   second on most hosts); watch the files you need, or check the volume with \
                                   auditd-modular-capacity --top 60", line, label, path));
        }
        out.push(Watch { name, path, perms, line });
    }
    out
}

/// Directories whose files are read all the time: a read watch on them is a flood (section 22).
fn is_busy_dir(p: &str) -> bool {
    const BUSY: &[&str] = &["/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/opt", "/var", "/var/lib",
                            "/var/log", "/var/cache", "/home", "/root", "/tmp", "/var/tmp", "/srv", "/run", "/proc",
                            "/sys", "/dev", "/usr/lib", "/usr/bin", "/usr/sbin", "/usr/share", "/usr/local"];
    BUSY.contains(&p)
}

/// The form a watch path must have (section 22). Err: why not, and what to write.
fn check_watch_path(p: &str) -> Result<(), String> {
    if !p.starts_with('/') {
        return Err("is not absolute: write the full path, starting with /".into());
    }
    if p == "/" {
        return Err("is the top directory: the kernel refuses a watch on it (auditctl(8)); name a file or directory".into());
    }
    if p.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("holds a space or a control character: the audit rule line cannot hold it".into());
    }
    if p.ends_with('/') || p.contains("//") || p.split('/').any(|c| c == "." || c == "..") {
        return Err("is not in plain form: no '.' or '..' parts, no '//', no final '/'".into());
    }
    if p.len() > 4000 {
        return Err("is longer than 4 000 bytes".into());
    }
    Ok(())
}

impl Config {
    /// The kernel rules of the watches (section 22): the content of WATCH_RULES, or None when there is no watch.
    pub fn watch_rules(&self, source: &str) -> Option<String> {
        if self.watches.is_empty() {
            return None;
        }
        let mut s = format!("## 98-config-watch.rules - generated by deploy.sh --config from the [[watch]] entries of\n\
                             ## {}; do not edit (docs/config.md section 22). Sorts after this project's modules: their\n\
                             ## rules match first.\n", source);
        for w in &self.watches {
            s.push_str(&format!("-w {} -p {} -k {}\n", w.path, w.perms, w.name));
        }
        Some(s)
    }

    /// Warnings that depend on this host (section 22): missing path or directory, a directory read in full, a path a
    /// project watch already covers. `rules_dir`: /etc/audit/rules.d. Each starts with "line N: ".
    pub fn watch_host_warnings(&self, rules_dir: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut project: Vec<(String, String)> = Vec::new(); // (path, file) of a -w watch
        let mut dirs: Vec<(String, String)> = Vec::new(); // (directory, file) of a -a rule with -F dir=
        if let Ok(rd) = std::fs::read_dir(rules_dir) {
            let mut files: Vec<_> = rd.flatten().map(|e| e.path()).collect();
            files.sort();
            for f in files {
                let fname = f.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                if !fname.ends_with(".rules") || WATCH_RULES.ends_with(&fname) {
                    continue;
                }
                if let Ok(text) = std::fs::read_to_string(&f) {
                    for l in text.lines() {
                        let mut it = l.split_whitespace();
                        match it.next() {
                            Some("-w") => {
                                if let Some(p) = it.next() {
                                    project.push((p.trim_end_matches('/').to_string(), fname.clone()));
                                }
                            }
                            Some("-a") if !l.contains("never") => {
                                if let Some(p) = l.split_whitespace().find_map(|t| t.strip_prefix("dir=")) {
                                    let p = (p.trim_end_matches('/').to_string(), fname.clone());
                                    if !dirs.contains(&p) {
                                        dirs.push(p);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        for w in &self.watches {
            let at = format!("line {}: watch '{}'", w.line, w.name);
            let path = std::path::Path::new(&w.path);
            match std::fs::metadata(path) {
                Ok(m) if m.is_dir() && w.perms.contains('r') && !is_busy_dir(&w.path) => out.push(format!(
                    "{}: {} is a directory: read access records every read below it; check the volume with \
                     auditd-modular-capacity --top 60", at, w.path)),
                Ok(_) => {}
                Err(_) => match path.parent().map(|d| d.is_dir()) {
                    Some(true) => out.push(format!("{}: {} does not exist on this host: the kernel records it once \
                                                    it is created", at, w.path)),
                    _ => out.push(format!("{}: the directory of {} does not exist on this host: the kernel refuses \
                                           this watch, the line is skipped when the rules are loaded", at, w.path)),
                },
            }
            for (p, f) in &project {
                if *p == w.path || w.path.starts_with(&format!("{}/", p)) {
                    out.push(format!("{}: {} is already watched by {} ({}): its events keep that rule's key", at,
                                     w.path, f, p));
                } else if p.starts_with(&format!("{}/", w.path)) {
                    out.push(format!("{}: {} below it is watched by {}: its events keep that rule's key", at, p, f));
                }
            }
            // a rule with -F dir= records some system calls below a directory (module 36: files created in /tmp)
            for (p, f) in &dirs {
                if *p == w.path || w.path.starts_with(&format!("{}/", p)) {
                    out.push(format!("{}: {} is below {}, which {} records for some system calls (-F dir=): \
                                      those events keep that rule's key", at, w.path, p, f));
                }
            }
        }
        out
    }
}

fn mode_of(v: &toml::Value, at: &str) -> Result<Mode, String> {
    match v.as_str() {
        Some("drop") => Ok(Mode::Drop),
        Some("test") => Ok(Mode::Test),
        Some(s) => Err(format!("mode at {} is \"{}\"{}; write \"drop\" (leave matching events out) or \"test\" \
                                (keep them, marked EVENT.ConfigTest)", at, s, did_you_mean(s, &["drop", "test"]))),
        None => Err(format!("mode at {} must be \"drop\" or \"test\" in quotes, not {}", at, v)),
    }
}

fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// One rule; its problems go to `pr` (all of them, not only the first). None: the rule has a problem.
fn parse_rule(i: usize, r: &toml::Value, top: Mode, known: &HashSet<i64>, names: &mut HashMap<String, usize>,
              pr: &mut Problems) -> Option<Rule> {
    let n = i + 1;
    let base = keys(&["exclude", &i.to_string()]);
    let before = pr.list.len();
    let Some(tb) = r.as_table() else {
        pr.add(&base, format!("rule {} is not a table: start each rule with a [[exclude]] line", n));
        return None;
    };
    let name = match tb.get("name") {
        Some(toml::Value::String(s)) => s.clone(),
        Some(v) => {
            pr.add(&with(&base, "name"), format!("rule {}: name must be a text in quotes, for example name = \"backup-agent\", not {}", n, v));
            format!("#{}", n)
        }
        None => {
            pr.add(&base, format!("rule {}: 'name' is missing: give each rule a name, for example name = \"backup-agent\" \
                                   (it is written in the counters and in EVENT.ConfigTest)", n));
            format!("#{}", n)
        }
    };
    let at = format!("rule '{}'", name);
    if tb.get("name").is_some_and(|v| v.is_str()) {
        if !valid_name(&name) {
            pr.add(&with(&base, "name"), format!("{}: a name may only hold letters, digits, '_' and '-' (1 to 64), \
                                                  for example \"{}\"", at, suggest_name(&name)));
        } else if let Some(first) = names.get(&name) {
            pr.add(&with(&base, "name"), format!("{}: the name is already used by rule {}; each rule needs its own name", at, first));
        } else {
            names.insert(name.clone(), n);
        }
    }
    for k in tb.keys() {
        if !RULE_KEYS.contains(&k.as_str()) {
            pr.add(&with(&base, k), format!("{}: unknown key '{}'{} (a rule has: name, eventid, mode, \
                                              keep_first_per_process, and its conditions under [exclude.match])",
                                            at, k, did_you_mean(k, RULE_KEYS)));
        }
    }
    let keep_first = match tb.get("keep_first_per_process") {
        None => false,
        Some(toml::Value::Boolean(b)) => *b,
        Some(v) => {
            pr.add(&with(&base, "keep_first_per_process"), format!("{}: keep_first_per_process is true or false \
                                                                   (without quotes), not {}", at, v));
            false
        }
    };
    let mut eventids = Vec::new();
    match tb.get("eventid") {
        Some(toml::Value::Array(a)) if !a.is_empty() => {
            for (j, e) in a.iter().enumerate() {
                let here = with(&with(&base, "eventid"), &j.to_string());
                match e.as_integer() {
                    None => pr.add(&here, format!("{}: EventID {} is not a number; write EventIDs without quotes, for \
                                                   example eventid = [1, 3]", at, e)),
                    Some(e) if PROTECTED_EVENTIDS.contains(&e) => pr.add(&here, format!(
                        "{}: EventID {} is protected and cannot be filtered (4, 16, 140-143 report the auditing itself; \
                         docs/config.md section 8): remove it from the list", at, e)),
                    Some(e) if !known.contains(&e) => pr.add(&here, format!(
                        "{}: EventID {} does not exist (the list is in docs/event-ids.md; --explain shows an event's EventID)", at, e)),
                    Some(e) => {
                        if !eventids.contains(&e) {
                            eventids.push(e);
                        }
                    }
                }
            }
        }
        Some(toml::Value::Integer(e)) => pr.add(&with(&base, "eventid"), format!("{}: eventid is a list: write eventid = [{}]", at, e)),
        Some(v) => pr.add(&with(&base, "eventid"), format!("{}: eventid must be a non-empty list of EventIDs, for example \
                                                            eventid = [1] or [3, 125], not {}", at, v)),
        None => pr.add(&base, format!("{}: 'eventid' is missing: write the EventIDs the rule applies to, for example \
                                       eventid = [1]", at)),
    }
    let mode = match tb.get("mode").map(|m| mode_of(m, &at)) {
        Some(Ok(m)) => m,
        Some(Err(e)) => {
            pr.add(&with(&base, "mode"), e);
            top
        }
        None => top,
    };
    let mut conds = Vec::new();
    match tb.get("match") {
        Some(toml::Value::Table(m)) if !m.is_empty() => flatten(&at, m, &[], &with(&base, "match"), &mut conds, pr),
        Some(toml::Value::Table(_)) | None => pr.add(&base, format!(
            "{}: no condition: after the rule's lines add [exclude.match] and at least one line \
             \"PATH.TO.FIELD\" = {{ operator = value }}", at)),
        Some(toml::Value::Array(_)) => pr.add(&with(&base, "match"), format!(
            "{}: write [exclude.match] with one bracket (not [[exclude.match]]); a rule has one table of conditions", at)),
        Some(_) => pr.add(&with(&base, "match"), format!("{}: 'match' must be a table: write the conditions under an \
                                                           [exclude.match] line", at)),
    }
    if conds.len() > MAX_CONDS {
        pr.add(&with(&base, "match"), format!("{}: {} conditions; at most {}", at, conds.len(), MAX_CONDS));
    }
    if pr.list.len() > before {
        return None;
    }
    let line = pr.line(&with(&base, "name")).max(pr.line(&base));
    let lits = conds.iter().filter_map(|c| literals(&c.op)).collect();
    Some(Rule { name, eventids, mode, conds, lits, line, keep_first })
}

fn suggest_name(s: &str) -> String {
    let mut out: String = s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '-' }).collect();
    out.truncate(64);
    if out.trim_matches('-').is_empty() {
        "my-rule".into()
    } else {
        out
    }
}

/// Conditions of [exclude.match]. `raw`: the key path in the file (for line numbers).
fn flatten(at: &str, t: &toml::Table, prefix: &[String], raw: &[String], out: &mut Vec<Cond>, pr: &mut Problems) {
    for (k, v) in t {
        let here = with(raw, k);
        let mut path = prefix.to_vec();
        path.extend(k.split('.').map(String::from));
        let p = path.join(".");
        if path.iter().any(|s| s.is_empty()) {
            pr.add(&here, format!("{}: field '{}' has an empty part (two dots, or a dot at the start or end)", at, p));
            continue;
        }
        match v {
            toml::Value::Table(ops) if ops.keys().any(|o| OPS.contains(&o.as_str())) => {
                for (o, x) in ops {
                    let line = pr.line(&with(&here, o));
                    if !OPS.contains(&o.as_str()) {
                        pr.add(&with(&here, o), format!("{}: field '{}': unknown operator '{}'{} (operators: {})", at, p, o,
                                                        did_you_mean(o, OPS), OPS.join(", ")));
                        continue;
                    }
                    match build(at, &p, o, x) {
                        Ok(op) => out.push(Cond { path: path.clone(), op, line }),
                        Err(e) => pr.add(&with(&here, o), e),
                    }
                }
            }
            toml::Value::Table(sub) if !sub.is_empty() && sub.values().all(|x| x.is_table()) => {
                flatten(at, sub, &path, &here, out, pr)
            }
            toml::Value::Table(sub) if !sub.is_empty() => {
                let o = sub.keys().next().map(|s| s.as_str()).unwrap_or("");
                pr.add(&with(&here, o), format!("{}: field '{}': unknown operator '{}'{} (operators: {})", at, p, o,
                                                did_you_mean(o, OPS), OPS.join(", ")));
            }
            toml::Value::String(s) => pr.add(&here, format!(
                "{}: field '{}': a condition needs an operator: write \"{}\" = {{ is = \"{}\" }} (operators: {})",
                at, p, p, s, OPS.join(", "))),
            _ => pr.add(&here, format!("{}: field '{}': write the condition as \"{}\" = {{ operator = value }}, for example \
                                        {{ is = \"...\" }} (operators: {})", at, p, p, OPS.join(", "))),
        }
    }
}

fn scalar_text(v: &toml::Value) -> Option<String> {
    match v {
        toml::Value::String(s) => Some(s.clone()),
        toml::Value::Integer(i) => Some(i.to_string()),
        toml::Value::Float(f) => Some(f.to_string()),
        toml::Value::Boolean(b) => Some(b.to_string()),
        _ => None,
    }
}

fn build(at: &str, p: &str, op: &str, v: &toml::Value) -> Result<Op, String> {
    let bad = |what: &str| format!("{}: field '{}': {} needs {}, not {}", at, p, op, what, v);
    let long = |s: &str| -> Result<(), String> {
        if s.len() > MAX_VALUE {
            Err(format!("{}: field '{}': value longer than {} bytes", at, p, MAX_VALUE))
        } else {
            Ok(())
        }
    };
    let text = |v: &toml::Value| -> Result<String, String> {
        match v.as_str() {
            Some("") => Err(format!("{}: field '{}': {} needs a non-empty text", at, p, op)),
            Some(s) => {
                long(s)?;
                Ok(s.to_string())
            }
            None if v.is_array() => Err(bad("one text; for a list of values use in = [\"a\", \"b\"], or a regex")),
            None => Err(bad("a text in quotes")),
        }
    };
    Ok(match op {
        "is" => {
            if v.is_array() {
                return Err(bad("one value; for a list write in = [...]"));
            }
            let s = scalar_text(v).ok_or_else(|| bad("a text or a number"))?;
            long(&s)?;
            Op::Is(vec![s])
        }
        "in" => {
            let a = v.as_array().filter(|a| !a.is_empty()).ok_or_else(|| bad("a non-empty list, for example [\"a\", \"b\"]"))?;
            let mut l = Vec::new();
            for x in a {
                let s = scalar_text(x).ok_or_else(|| bad("a list of texts or numbers"))?;
                long(&s)?;
                l.push(s);
            }
            Op::Is(l)
        }
        "begins_with" => Op::Begins(text(v)?),
        "ends_with" => Op::Ends(text(v)?),
        "contains" => Op::Contains(text(v)?),
        "regex" => {
            let s = text(v)?;
            let r = regex::RegexBuilder::new(&s).size_limit(MAX_REGEX).build()
                .map_err(|e| format!("{}: field '{}': invalid regex: {} (syntax: https://docs.rs/regex/latest/regex/#syntax)",
                                     at, p, e.to_string().replace('\n', " ").split_whitespace().collect::<Vec<_>>().join(" ")))?;
            Op::Regex(r)
        }
        "cidr" => {
            let items: Vec<&toml::Value> = match v {
                toml::Value::Array(a) if !a.is_empty() => a.iter().collect(),
                toml::Value::String(_) => vec![v],
                _ => return Err(bad("an address or network in quotes, or a list of them")),
            };
            let mut nets = Vec::new();
            for x in items {
                let s = x.as_str().ok_or_else(|| bad("addresses or networks in quotes"))?;
                nets.push(parse_net(s).ok_or_else(|| format!("{}: field '{}': '{}' is not an address or network \
                                                               (for example 192.0.2.0/24 or 2001:db8::/32)", at, p, s))?);
            }
            Op::Cidr(nets)
        }
        "lt" | "le" | "gt" | "ge" => {
            let n = match v {
                toml::Value::Integer(i) => *i as f64,
                toml::Value::Float(f) if f.is_finite() => *f,
                toml::Value::String(s) if s.trim().parse::<f64>().is_ok() => {
                    return Err(format!("{}: field '{}': {} needs a number without quotes: write {} = {}", at, p, op, op, s.trim()))
                }
                _ => return Err(bad("a number")),
            };
            let c = match op {
                "lt" => Cmp::Lt,
                "le" => Cmp::Le,
                "gt" => Cmp::Gt,
                _ => Cmp::Ge,
            };
            Op::Num(c, n)
        }
        _ => unreachable!(),
    })
}

fn parse_net(s: &str) -> Option<Net> {
    let (a, p) = match s.trim().split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s.trim(), None),
    };
    let addr: IpAddr = a.parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = match p {
        Some(p) => p.parse::<u8>().ok().filter(|&x| x <= max)?,
        None => max,
    };
    Some(Net { addr, prefix })
}

/// Only plain printable ASCII without '"' and '\': such text is written into the line as it is (section 12).
fn plain(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\')
}

fn literals(op: &Op) -> Option<Vec<memchr::memmem::Finder<'static>>> {
    let l: Vec<&String> = match op {
        Op::Is(v) => v.iter().collect(),
        Op::Begins(s) | Op::Ends(s) | Op::Contains(s) => vec![s],
        _ => return None,
    };
    if l.iter().all(|s| plain(s)) {
        Some(l.iter().map(|s| memchr::memmem::Finder::new(s.as_bytes()).into_owned()).collect())
    } else {
        None
    }
}

// ------------------------------------------------------------------ warnings (section 11)

fn bad_encoding(s: &str) -> bool {
    let b = s.as_bytes();
    b.iter().enumerate().any(|(i, &c)| {
        c == b'+' || (c == b'%' && !(i + 2 < b.len() && is_lower_hex(b[i + 1]) && is_lower_hex(b[i + 2])))
    })
}

fn is_lower_hex(c: u8) -> bool {
    c.is_ascii_digit() || (b'a'..=b'f').contains(&c)
}

fn under(p: &str, list: &[&str]) -> bool {
    list.iter().any(|x| p == *x || p.starts_with(&format!("{}.", x)))
}

fn warn_rule(r: &Rule, w: &mut Vec<String>) {
    let line = std::cell::Cell::new(r.line);
    let mut say = |s: String| w.push(match line.get() {
        0 => format!("rule '{}': {}", r.name, s),
        l => format!("line {}: rule '{}': {}", l, r.name, s),
    });
    let mut seen_path = HashSet::new();
    for c in &r.conds {
        line.set(if c.line > 0 { c.line } else { r.line });
        let p = c.path.join(".");
        if seen_path.insert(p.clone()) {
            if let Some(why) = unknown_path(&c.path) {
                say(format!("field '{}': {}; the condition may never hold (see the event with --explain)", p, why));
            }
        }
        let texts: Vec<&String> = match &c.op {
            Op::Is(v) => v.iter().collect(),
            Op::Begins(s) | Op::Ends(s) | Op::Contains(s) => vec![s],
            _ => vec![],
        };
        for s in &texts {
            if bad_encoding(s) {
                say(format!("field '{}': value '{}' holds '+' or a '%' that Laurel writes as %2b / %25 (section 6); \
                             as written it can never match: write '{}'", p, s, crate::laurel_encode(s.as_bytes())));
            }
        }
        if PROGRAM_FIELDS.contains(&p.as_str()) {
            match &c.op {
                Op::Is(v) => {
                    for s in v {
                        if let Some(t) = resolved(s) {
                            say(format!("field '{}': '{}' is a link to '{}' on this host; events hold '{}'", p, s, t, t));
                        }
                    }
                }
                Op::Begins(s) => {
                    if let Some(t) = resolved(s.trim_end_matches('/')) {
                        say(format!("field '{}': '{}' is a link to '{}' on this host; events hold '{}'", p, s, t, t));
                    }
                }
                Op::Regex(re) => {
                    let s = re.as_str();
                    if !s.starts_with('^') || !s.ends_with('$') {
                        say(format!("field '{}': regex '{}' is not anchored with ^ and $: it also matches longer paths, \
                                     for example in /tmp", p, s));
                    }
                }
                _ => {}
            }
            let starts: Vec<&String> = match &c.op {
                Op::Is(v) => v.iter().collect(),
                Op::Begins(s) => vec![s],
                _ => vec![],
            };
            for s in starts {
                if USER_WRITABLE.iter().any(|d| s.starts_with(d) || format!("{}/", s) == *d) {
                    say(format!("field '{}': '{}' is in a directory any user can write to; anyone can put a program there", p, s));
                }
            }
        }
        if r.mode == Mode::Drop && PROGRAM_FIELDS.contains(&p.as_str()) && r.eventids.iter().any(|e| NET_EVENTIDS.contains(e)) {
            let named: Vec<&String> = match &c.op {
                Op::Is(v) => v.iter().collect(),
                Op::Begins(s) | Op::Ends(s) => vec![s],
                _ => vec![],
            };
            for s in named.into_iter().filter(|s| generic_tool(s)) {
                say(format!("field '{}': '{}' can connect anywhere for anyone; dropping its network events hides any \
                             use of it (the shipped trusted list refuses such programs, docs/network.md)", p, s));
            }
        }
        if p == "PATH.name" && matches!(c.op, Op::Contains(_) | Op::Ends(_)) {
            say("field 'PATH.name': contains/ends_with also matches relative names and the attacker's own files; \
                 prefer begins_with with a full path".into());
        }
    }
    line.set(r.line);
    if r.conds.iter().all(|c| under(&c.path.join("."), SELF_CHOSEN)) {
        say("every condition is on a field the program chooses itself (command line, process name, file name): \
             an attacker can shape it to match; add the program (SYSCALL.exe) and the user".into());
    }
}

fn unknown_path(path: &[String]) -> Option<String> {
    let first = path[0].as_str();
    if !RECORDS.contains(&first) {
        return Some(format!("'{}' is not a record of the events{}", first, did_you_mean(first, RECORDS)));
    }
    if first == "EVENT" {
        let second = path.get(1).map(|s| s.as_str());
        match second {
            Some(s) if !EVENT_KEYS.contains(&s) => return Some(format!("EVENT has no field '{}'{}", s, did_you_mean(s, EVENT_KEYS))),
            Some("Process") => {
                if let Some(t) = path.get(2) {
                    if !PROCESS_KEYS.contains(&t.as_str()) {
                        return Some(format!("EVENT.Process has no field '{}'{}", t, did_you_mean(t, PROCESS_KEYS)));
                    }
                }
            }
            Some("Network") => {
                if let Some(t) = path.get(2) {
                    if !NETWORK_KEYS.contains(&t.as_str()) {
                        return Some(format!("EVENT.Network has no field '{}'{}", t, did_you_mean(t, NETWORK_KEYS)));
                    }
                }
            }
            _ => {}
        }
    }
    if path.len() == 1 && first != "ID" {
        return Some(format!("'{}' is a whole record, not a field", first));
    }
    None
}

/// The resolved path when `p` (or a directory in it) is a symbolic link on this host.
fn resolved(p: &str) -> Option<String> {
    if !p.starts_with('/') || p.contains('%') {
        return None;
    }
    let path = std::path::Path::new(p);
    let real = std::fs::canonicalize(path).ok().or_else(|| {
        let parent = std::fs::canonicalize(path.parent()?).ok()?;
        Some(parent.join(path.file_name()?))
    })?;
    let real = real.to_string_lossy().into_owned();
    if real != p {
        Some(real)
    } else {
        None
    }
}

// ------------------------------------------------------------------ matching

fn text(v: &Value) -> Option<std::borrow::Cow<'_, str>> {
    match v {
        Value::String(s) => Some(s.as_str().into()),
        Value::Number(n) => Some(n.to_string().into()),
        Value::Bool(b) => Some(if *b { "true" } else { "false" }.into()),
        _ => None,
    }
}

fn in_net(ip: IpAddr, n: &Net) -> bool {
    fn bits32(a: u32, b: u32, p: u8) -> bool {
        p == 0 || (a ^ b) >> (32 - p as u32) == 0
    }
    fn bits128(a: u128, b: u128, p: u8) -> bool {
        p == 0 || (a ^ b) >> (128 - p as u32) == 0
    }
    match (n.addr, ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => bits32(a.into(), b.into(), n.prefix),
        (IpAddr::V4(a), IpAddr::V6(b)) => b.to_ipv4_mapped().is_some_and(|b| bits32(a.into(), b.into(), n.prefix)),
        (IpAddr::V6(a), IpAddr::V6(b)) => bits128(a.into(), b.into(), n.prefix),
        (IpAddr::V6(a), IpAddr::V4(b)) => bits128(a.into(), b.to_ipv6_mapped().into(), n.prefix),
    }
}

impl Op {
    fn holds(&self, v: &Value) -> bool {
        match self {
            Op::Is(l) => text(v).is_some_and(|t| l.iter().any(|x| *x == *t)),
            Op::Begins(s) => v.as_str().is_some_and(|t| t.starts_with(s.as_str())),
            Op::Ends(s) => v.as_str().is_some_and(|t| t.ends_with(s.as_str())),
            Op::Contains(s) => v.as_str().is_some_and(|t| t.contains(s.as_str())),
            Op::Regex(r) => v.as_str().is_some_and(|t| r.is_match(t)),
            Op::Cidr(nets) => v.as_str().and_then(|t| t.trim().parse::<IpAddr>().ok())
                .is_some_and(|ip| nets.iter().any(|n| in_net(ip, n))),
            Op::Num(c, x) => match v {
                Value::Number(n) => n.as_f64().is_some_and(|f| match c {
                    Cmp::Lt => f < *x,
                    Cmp::Le => f <= *x,
                    Cmp::Gt => f > *x,
                    Cmp::Ge => f >= *x,
                }),
                _ => false,
            },
        }
    }
}

/// Does `f` hold for a value at `path` under `v`? Arrays are entered at every level, or a number picks one element
/// (`SYSCALL.ARGV.0`); a path ending at an object or a missing field gives false (section 5).
fn any_leaf(v: &Value, path: &[String], f: &dyn Fn(&Value) -> bool) -> bool {
    match v {
        Value::Array(a) => match path.first().filter(|k| !k.is_empty() && k.bytes().all(|b| b.is_ascii_digit())) {
            Some(k) => k.parse::<usize>().ok().and_then(|n| a.get(n)).is_some_and(|x| any_leaf(x, &path[1..], f)),
            None => a.iter().any(|x| any_leaf(x, path, f)),
        },
        Value::Object(m) => match path.split_first() {
            Some((k, rest)) => m.get(k).is_some_and(|x| any_leaf(x, rest, f)),
            None => false,
        },
        _ => path.is_empty() && f(v),
    }
}

impl Rule {
    pub fn matches(&self, ev: &Map<String, Value>) -> bool {
        self.conds.iter().all(|c| {
            let (k, rest) = c.path.split_first().unwrap();
            ev.get(k).is_some_and(|x| any_leaf(x, rest, &|v| c.op.holds(v)))
        })
    }

    fn may_match(&self, line: &[u8]) -> bool {
        self.lits.iter().all(|alts| alts.iter().any(|f| f.find(line).is_some()))
    }
}

/// The first event Laurel recorded for its process: its ID is the process's EVENT_ID (section 4).
fn first_of_process(ev: &Map<String, Value>) -> bool {
    match (ev.get("ID").and_then(|v| v.as_str()), ev.get("SYSCALL").and_then(|s| s.get("PID")).and_then(|p| p.get("EVENT_ID"))) {
        (Some(id), Some(Value::String(p))) => id == p,
        _ => false,
    }
}

fn tamper(ev: &Map<String, Value>) -> bool {
    match ev.get("SYSCALL").and_then(|s| s.get("key")) {
        Some(Value::String(k)) => k == PROTECTED_KEY,
        Some(Value::Array(a)) => a.iter().any(|k| k.as_str() == Some(PROTECTED_KEY)),
        _ => false,
    }
}

impl Config {
    /// Does any rule name this EventID?
    pub fn covers(&self, eid: i64) -> bool {
        self.by_eid.contains_key(&eid)
    }

    /// Fast path: can a rule for this EventID match the raw line (literal pre-check)? false means it cannot.
    pub fn may_match(&self, eid: i64, line: &[u8]) -> bool {
        self.by_eid.get(&eid).is_some_and(|ix| ix.iter().any(|&i| self.rules[i].may_match(line)))
    }

    /// The top-level records the rules of this EventID read: a partial parse of these is enough for `decide`.
    pub fn records(&self, eid: i64) -> &[String] {
        self.records.get(&eid).map_or(&[], |v| v.as_slice())
    }

    /// Programs whose network events a drop rule drops, named with is/in (docs/config.md section 15): the list
    /// auditd-modular-net-filter watches (DET-081). Sorted, without duplicates.
    pub fn trusted_programs(&self) -> Vec<String> {
        let mut out: Vec<String> = self.rules.iter()
            .filter(|r| r.mode == Mode::Drop && r.eventids.iter().any(|e| NET_EVENTIDS.contains(e)))
            .flat_map(|r| r.conds.iter())
            .filter(|c| matches!(c.path.join(".").as_str(), "SYSCALL.exe" | "EVENT.Process.Image"))
            .flat_map(|c| match &c.op {
                Op::Is(v) => v.clone(),
                _ => vec![],
            })
            .filter(|p| p.starts_with('/'))
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// The decision for one event (does not count; see `count`).
    pub fn decide(&self, eid: i64, ev: &Map<String, Value>) -> Decision {
        let ix = match self.by_eid.get(&eid) {
            Some(ix) => ix,
            None => return Decision::Keep,
        };
        let protected = PROTECTED_EVENTIDS.contains(&eid) || tamper(ev);
        let mut first_test = None;
        for &i in ix {
            let r = &self.rules[i];
            if r.matches(ev) && !(r.keep_first && first_of_process(ev)) {
                if protected {
                    return Decision::Protected(i);
                }
                match self.rules[i].mode {
                    Mode::Drop => return Decision::Drop(i),
                    Mode::Test => {
                        if first_test.is_none() {
                            first_test = Some(i)
                        }
                    }
                }
            }
        }
        first_test.map_or(Decision::Keep, Decision::Mark)
    }

    pub fn count(&mut self, d: &Decision) {
        if let Decision::Drop(i) | Decision::Mark(i) = d {
            self.counts[*i] += 1;
        }
    }

    /// "total=N rules=a:N,b:N" for the rules with N > 0, and resets the counters; None when nothing was counted.
    pub fn take_report(&mut self) -> Option<String> {
        let total: u64 = self.counts.iter().sum();
        if total == 0 {
            return None;
        }
        let list: Vec<String> = self.rules.iter().zip(&self.counts).filter(|(_, n)| **n > 0)
            .map(|(r, n)| format!("{}:{}", r.name, n)).collect();
        self.counts.iter_mut().for_each(|n| *n = 0);
        Some(format!("total={} rules={}", total, list.join(",")))
    }
}

/// The EventID of an event, from EVENT.EventID.
pub fn event_id(ev: &Map<String, Value>) -> Option<i64> {
    ev.get("EVENT")?.get("EventID")?.as_i64()
}

/// Test mode: EVENT.ConfigTest = the rule's name.
pub fn mark(ev: &mut Map<String, Value>, rule: &str) {
    if let Some(Value::Object(e)) = ev.get_mut("EVENT") {
        e.insert("ConfigTest".into(), Value::from(rule));
    }
}

// ------------------------------------------------------------------ --explain

/// "path = value" for every value of the event (arrays: one line per element, same path).
pub fn explain(ev: &Map<String, Value>, out: &mut String) {
    fn walk(v: &Value, path: &str, out: &mut String) {
        match v {
            Value::Object(m) => {
                for (k, x) in m {
                    let p = if path.is_empty() { k.clone() } else { format!("{}.{}", path, k) };
                    walk(x, &p, out);
                }
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, path, out)),
            other => {
                out.push_str(path);
                out.push_str(" = ");
                out.push_str(&other.to_string());
                out.push('\n');
            }
        }
    }
    for (k, v) in ev {
        walk(v, k, out);
    }
}

fn toml_str(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn get_path<'a>(ev: &'a Map<String, Value>, p: &str) -> Option<&'a Value> {
    let mut parts = p.split('.');
    let mut v = ev.get(parts.next()?)?;
    for k in parts {
        v = v.get(k)?;
    }
    Some(v)
}

/// A rule (in test mode) that matches this event by its program, user and parent: a start to narrow down.
pub fn rule_from(ev: &Map<String, Value>) -> Option<String> {
    let eid = event_id(ev)?;
    if PROTECTED_EVENTIDS.contains(&eid) {
        return Some(format!("# EventID {} is protected (docs/config.md section 8): no rule can drop it\n", eid));
    }
    let fields: &[(&str, &str)] = if eid == 3 || eid == 125 {
        &[("EVENT.Process.Image", "is"), ("EVENT.Process.User", "is"), ("EVENT.Process.ParentImage", "is"),
          ("EVENT.Network.DestinationIp", "cidr"), ("EVENT.Network.DestinationPort", "is"),
          ("EVENT.Network.LocalPort", "is")]
    } else {
        &[("SYSCALL.exe", "is"), ("SYSCALL.UID", "is"), ("SYSCALL.PPID.exe", "is"), ("SYSCALL.key", "is")]
    };
    let mut lines = Vec::new();
    let mut label = String::new();
    for (p, op) in fields {
        let v = match get_path(ev, p) {
            Some(v) => v,
            None => continue,
        };
        let val = match v {
            Value::String(s) => toml_str(s),
            Value::Number(n) => n.to_string(),
            _ => continue,
        };
        if label.is_empty() && (p.ends_with("exe") || p.ends_with("Image")) {
            label = v.as_str().unwrap_or("").rsplit('/').next().unwrap_or("").to_string();
        }
        lines.push(format!("{} = {{ {} = {} }}", toml_str(p), op, val));
    }
    if lines.is_empty() {
        return Some(format!("# EventID {}: no program, user or address field to start from; see --explain\n", eid));
    }
    let label: String = label.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
        .take(40).collect();
    let name = if label.is_empty() { format!("eventid-{}", eid) } else { format!("eventid-{}-{}", eid, label) };
    Some(format!("[[exclude]]\nname = \"{}\"\neventid = [{}]\nmode = \"test\"          # switch to \"drop\" after checking\n\
                  [exclude.match]\n{}\n", name, eid, lines.join("\n")))
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    fn known() -> HashSet<i64> {
        [0, 1, 2, 3, 4, 5, 11, 16, 106, 125, 140, 141, 142, 143].into_iter().collect()
    }

    fn ev(s: &str) -> Map<String, Value> {
        serde_json::from_str(s).unwrap()
    }

    fn watch(body: &str) -> Result<Config, String> {
        parse(&format!("version = 1\n[[watch]]\n{}\n", body), &known())
    }

    #[test]
    fn watches() {
        let t = watch("name = \"app-secrets\"\npath = \"/opt/app/s.yml\"\naccess = [\"write\", \"read\"]").unwrap();
        assert_eq!(t.watches[0].perms, "rw");
        assert_eq!(t.watches[0].line, 4);
        let r = t.watch_rules("/x.toml").unwrap();
        assert!(r.ends_with("-w /opt/app/s.yml -p rw -k app-secrets\n"), "{}", r);
        assert!(parse("version = 1\n", &known()).unwrap().watch_rules("/x").is_none());
        // the form of the path
        for (p, want) in [("opt/x", "not absolute"), ("/", "top directory"), ("/opt/../etc/shadow", "plain form"),
                          ("/opt//x", "plain form"), ("/opt/x/", "plain form"), ("/opt/a b", "space"),
                          ("/opt/./x", "plain form")] {
            let e = watch(&format!("name = \"w\"\npath = \"{}\"\naccess = [\"read\"]", p)).err().unwrap();
            assert!(e.contains(want), "{}: {}", p, e);
        }
        // names: the project's keys and prefix, twice, characters
        for (nm, want) in [("tactic_cred_access", "key of this project"), ("fork_tracking", "key of this project"),
                           ("auditd_modular_skip", "key of this project"), ("a b", "letters, digits")] {
            let e = watch(&format!("name = \"{}\"\npath = \"/opt/x\"\naccess = [\"read\"]", nm)).err().unwrap();
            assert!(e.contains(want), "{}: {}", nm, e);
        }
        let e = watch("name = \"w\"\npath = \"/opt/x\"\naccess = [\"read\"]\n[[watch]]\nname = \"w\"\npath = \"/opt/y\"\n\
                       access = [\"read\"]").err().unwrap();
        assert!(e.contains("already used by watch 1"), "{}", e);
        // the same path again: refused when the earlier watch already records that access, kept when it adds some
        let two = |a: &str, b: &str| watch(&format!("name = \"w1\"\npath = \"/opt/x\"\naccess = {}\n[[watch]]\n\
                                                    name = \"w2\"\npath = \"/opt/x\"\naccess = {}", a, b));
        assert!(two("[\"read\", \"write\"]", "[\"read\"]").err().unwrap().contains("already records this access"));
        assert!(two("[\"read\"]", "[\"read\"]").is_err());
        assert_eq!(two("[\"read\"]", "[\"read\", \"write\"]").unwrap().watches.len(), 2);
        assert_eq!(two("[\"write\"]", "[\"read\"]").unwrap().watches.len(), 2);
        // the access of several earlier watches together
        let e = watch("name = \"w1\"\npath = \"/opt/x\"\naccess = [\"read\"]\n[[watch]]\nname = \"w2\"\npath = \"/opt/x\"\n\
                       access = [\"write\"]\n[[watch]]\nname = \"w3\"\npath = \"/opt/x\"\naccess = [\"read\", \"write\"]")
            .err().unwrap();
        assert!(e.contains("w3") && e.contains("already records this access to /opt/x: events would carry"), "{}", e);
        // access
        for (a, want) in [("[\"exec\"]", "not known"), ("[]", "non-empty"), ("\"read\"", "must be a list"),
                          ("[\"read\", \"read\"]", "twice"), ("[\"reed\"]", "did you mean 'read'")] {
            let e = watch(&format!("name = \"w\"\npath = \"/opt/x\"\naccess = {}", a)).err().unwrap();
            assert!(e.contains(want), "{}: {}", a, e);
        }
        let e = watch("name = \"w\"\npath = \"/opt/x\"\naccess = [\"read\"]\nkeys = 1").err().unwrap();
        assert!(e.contains("unknown key 'keys'"), "{}", e);
        let e = parse("version = 1\n[watch]\nname = \"w\"\n", &known()).err().unwrap();
        assert!(e.contains("[[watch]]"), "{}", e);
        // a read watch on a busy directory warns; a write watch on it does not
        assert!(watch("name = \"w\"\npath = \"/etc\"\naccess = [\"read\"]").unwrap().warnings[0].contains("every read"));
        assert!(watch("name = \"w\"\npath = \"/etc\"\naccess = [\"write\"]").unwrap().warnings.is_empty());
    }

    #[test]
    fn generic_tools() {
        for p in ["/usr/bin/nc", "/usr/bin/nc.openbsd", "/usr/bin/nc.traditional", "/usr/bin/python3.12", "/usr/bin/gawk",
                  "/usr/bin/curl", "/usr/bin/rsync", "bash"] {
            assert!(generic_tool(p), "{}", p);
        }
        for p in ["/usr/sbin/chronyd", "/usr/lib/apt/methods/http", "/usr/sbin/sshd", "/usr/bin/snap", "/opt/ncx/agent"] {
            assert!(!generic_tool(p), "{}", p);
        }
    }

    #[test]
    fn watch_host() {
        let d = std::env::temp_dir().join(format!("amw-{}", std::process::id()));
        let rd = d.join("rules.d");
        std::fs::create_dir_all(&rd).unwrap();
        std::fs::write(rd.join("40-x.rules"), "-w /etc/shadow -p rwa -k tactic_cred_access\n-w /opt/app/keys/ -p wa -k k\n").unwrap();
        std::fs::write(rd.join("36-y.rules"), "-a always,exit -F arch=b64 -S openat -F dir=/var/tmp -F a2&0x40 -k drop\n\
                                                -a never,exit -F arch=b64 -S openat -F dir=/srv\n").unwrap();
        std::fs::write(rd.join("98-config-watch.rules"), "-w /opt/app/s.yml -p r -k mine\n").unwrap();
        let f = d.join("exists");
        std::fs::write(&f, "x").unwrap();
        let t = parse(&format!("version = 1\n[[watch]]\nname = \"a\"\npath = \"{}\"\naccess = [\"read\"]\n\
                                [[watch]]\nname = \"b\"\npath = \"/etc/shadow\"\naccess = [\"read\"]\n\
                                [[watch]]\nname = \"c\"\npath = \"/opt/app\"\naccess = [\"write\"]\n\
                                [[watch]]\nname = \"d\"\npath = \"{}/no/such/file\"\naccess = [\"write\"]\n\
                                [[watch]]\nname = \"e\"\npath = \"{}/new-file\"\naccess = [\"write\"]\n\
                                [[watch]]\nname = \"f\"\npath = \"/var/tmp/app.log\"\naccess = [\"write\"]\n\
                                [[watch]]\nname = \"g\"\npath = \"/srv/app.log\"\naccess = [\"write\"]\n",
                               f.display(), d.display(), d.display()), &known()).unwrap();
        let w = t.watch_host_warnings(rd.to_str().unwrap());
        let all = w.join("\n");
        assert!(!all.contains("watch 'a'"), "{}", all);
        assert!(all.contains("watch 'b': /etc/shadow is already watched by 40-x.rules"), "{}", all);
        assert!(all.contains("watch 'c': /opt/app/keys below it is watched by 40-x.rules"), "{}", all);
        assert!(all.contains("watch 'd': the directory of"), "{}", all);
        assert!(all.contains("watch 'e':") && all.contains("does not exist on this host: the kernel records it once"), "{}", all);
        assert!(all.contains("watch 'f': /var/tmp/app.log is below /var/tmp, which 36-y.rules records"), "{}", all);
        assert!(!all.contains("watch 'g': /srv/app.log is below"), "{}", all); // a never rule records nothing
        // the generated file itself is not a project watch
        assert!(!all.contains("98-config-watch"), "{}", all);
        std::fs::remove_dir_all(&d).unwrap();
    }

    fn one(rule: &str) -> Config {
        parse(&format!("version = 1\n[[exclude]]\nname = \"r\"\neventid = [1, 3]\n[exclude.match]\n{}\n", rule), &known())
            .unwrap_or_else(|e| panic!("{}", e))
    }

    fn err(text: &str) -> String {
        match parse(text, &known()) {
            Ok(_) => panic!("accepted: {}", text),
            Err(e) => e,
        }
    }

    const EXEC: &str = r#"{"ID":"1.0:1","EVENT":{"EventID":1,"EventName":"ProcessCreate","DET":["DET-001","DET-002"]},
        "SYSCALL":{"key":"tactic_execution","exe":"/usr/bin/python3.14","comm":"python3","UID":"root","uid":0,
        "pid":7,"PPID":{"EVENT_ID":"1.0:0","comm":"bash","exe":"/usr/bin/bash","pid":5}},
        "EXECVE":{"ARGV":["tail","-n","%2b5"]},"PATH":[{"name":"/usr/bin/tail"},{"name":"/lib/ld.so"}]}"#;
    const NET: &str = r#"{"ID":"1.0:2","EVENT":{"EventID":3,"Process":{"Image":"/opt/agent","User":"backup"},
        "Network":{"DestinationIp":"::ffff:192.0.2.77","DestinationPort":443}},"SYSCALL":{"key":"x","exe":"/opt/agent"}}"#;

    #[test]
    fn operators() {
        let e = ev(EXEC);
        let m = |r: &str| one(r).decide(1, &e);
        assert_eq!(m(r#""SYSCALL.exe" = { is = "/usr/bin/python3.14" }"#), Decision::Drop(0));
        assert_eq!(m(r#""SYSCALL.exe" = { is = "/usr/bin/python3" }"#), Decision::Keep);
        assert_eq!(m(r#""SYSCALL.uid" = { is = 0 }"#), Decision::Drop(0));
        assert_eq!(m(r#""SYSCALL.uid" = { is = "0" }"#), Decision::Drop(0));
        assert_eq!(m(r#""SYSCALL.UID" = { in = ["tomcat", "root"] }"#), Decision::Drop(0));
        assert_eq!(m(r#""SYSCALL.exe" = { begins_with = "/usr/bin/", ends_with = "3.14" }"#), Decision::Drop(0));
        assert_eq!(m(r#""SYSCALL.exe" = { begins_with = "/usr/bin/", ends_with = "3.15" }"#), Decision::Keep);
        assert_eq!(m(r#""SYSCALL.exe" = { contains = "python" }"#), Decision::Drop(0));
        assert_eq!(m(r#""SYSCALL.exe" = { regex = '^/usr/bin/python3\.\d+$' }"#), Decision::Drop(0));
        assert_eq!(m(r#""SYSCALL.exe" = { regex = '^/opt/' }"#), Decision::Keep);
        assert_eq!(m(r#""SYSCALL.pid" = { lt = 8 }"#), Decision::Drop(0));
        assert_eq!(m(r#""SYSCALL.pid" = { gt = 7 }"#), Decision::Keep);
        assert_eq!(m(r#""SYSCALL.pid" = { ge = 7, le = 7.0 }"#), Decision::Drop(0));
        // strings are never compared as numbers
        assert_eq!(m(r#""SYSCALL.UID" = { gt = 0 }"#), Decision::Keep);
        // case-sensitive
        assert_eq!(m(r#""SYSCALL.UID" = { is = "Root" }"#), Decision::Keep);
    }

    #[test]
    fn paths_arrays_missing() {
        let e = ev(EXEC);
        let m = |r: &str| one(r).decide(1, &e);
        assert_eq!(m(r#""PATH.name" = { is = "/lib/ld.so" }"#), Decision::Drop(0));
        assert_eq!(m(r#""EVENT.DET" = { is = "DET-002" }"#), Decision::Drop(0));
        assert_eq!(m(r#""EXECVE.ARGV" = { is = "%2b5" }"#), Decision::Drop(0));
        assert_eq!(m(r#""SYSCALL.PPID.exe" = { is = "/usr/bin/bash" }"#), Decision::Drop(0));
        // unquoted dotted key = nested tables, same path
        assert_eq!(m(r#"SYSCALL.PPID.exe = { is = "/usr/bin/bash" }"#), Decision::Drop(0));
        // missing field, path ending at an object: false, event kept
        assert_eq!(m(r#""SYSCALL.nothere" = { contains = "x" }"#), Decision::Keep);
        assert_eq!(m(r#""SYSCALL.PPID" = { contains = "bash" }"#), Decision::Keep);
        // AND: one condition fails
        assert_eq!(m("\"SYSCALL.UID\" = { is = \"root\" }\n\"SYSCALL.comm\" = { is = \"bash\" }"), Decision::Keep);
        // a key written twice in one object: the last one counts (serde_json, as json.loads)
        let d = ev(r#"{"EVENT":{"EventID":1},"SYSCALL":{"pid":1,"pid":2}}"#);
        assert_eq!(one(r#""SYSCALL.pid" = { is = 2 }"#).decide(1, &d), Decision::Drop(0));
        assert_eq!(one(r#""SYSCALL.pid" = { is = 1 }"#).decide(1, &d), Decision::Keep);
    }

    #[test]
    fn cidr_both_forms() {
        let e = ev(NET);
        let m = |r: &str| one(r).decide(3, &e);
        assert_eq!(m(r#""EVENT.Network.DestinationIp" = { cidr = "192.0.2.0/24" }"#), Decision::Drop(0));
        assert_eq!(m(r#""EVENT.Network.DestinationIp" = { cidr = "192.0.3.0/24" }"#), Decision::Keep);
        assert_eq!(m(r#""EVENT.Network.DestinationIp" = { cidr = "::ffff:192.0.2.0/120" }"#), Decision::Drop(0));
        assert_eq!(m(r#""EVENT.Network.DestinationIp" = { cidr = ["10.0.0.0/8", "192.0.2.77"] }"#), Decision::Drop(0));
        assert_eq!(m(r#""EVENT.Network.DestinationIp" = { cidr = "0.0.0.0/0" }"#), Decision::Drop(0));
        let v4 = ev(r#"{"EVENT":{"EventID":3,"Network":{"DestinationIp":"192.0.2.9"}}}"#);
        assert_eq!(one(r#""EVENT.Network.DestinationIp" = { cidr = "192.0.2.0/24" }"#).decide(3, &v4), Decision::Drop(0));
        assert_eq!(one(r#""EVENT.Network.DestinationIp" = { cidr = "::ffff:192.0.2.0/120" }"#).decide(3, &v4), Decision::Drop(0));
        assert_eq!(one(r#""EVENT.Network.DestinationIp" = { cidr = "2001:db8::/32" }"#).decide(3, &v4), Decision::Keep);
        let v6 = ev(r#"{"EVENT":{"EventID":3,"Network":{"DestinationIp":"2001:db8::5"}}}"#);
        assert_eq!(one(r#""EVENT.Network.DestinationIp" = { cidr = "2001:db8::/32" }"#).decide(3, &v6), Decision::Drop(0));
        assert_eq!(one(r#""EVENT.Network.DestinationIp" = { cidr = "192.0.2.0/24" }"#).decide(3, &v6), Decision::Keep);
        // not an address
        let s = ev(r#"{"EVENT":{"EventID":3,"Network":{"DestinationIp":"/run/x.sock"}}}"#);
        assert_eq!(one(r#""EVENT.Network.DestinationIp" = { cidr = "0.0.0.0/0" }"#).decide(3, &s), Decision::Keep);
    }

    #[test]
    fn eventid_modes_and_order() {
        let e = ev(EXEC);
        let t = parse(r#"version = 1
mode = "test"
[[exclude]]
name = "a"
eventid = [1]
[exclude.match]
"SYSCALL.UID" = { is = "root" }
[[exclude]]
name = "b"
eventid = [1]
mode = "drop"
[exclude.match]
"SYSCALL.comm" = { is = "python3" }
[[exclude]]
name = "c"
eventid = [5]
[exclude.match]
"SYSCALL.UID" = { is = "root" }
"#, &known()).unwrap();
        // a drop rule wins over an earlier test rule
        assert_eq!(t.decide(1, &e), Decision::Drop(1));
        // only rules naming the EventID apply
        assert_eq!(t.decide(11, &e), Decision::Keep);
        assert!(t.covers(1) && t.covers(5) && !t.covers(3));
        let only_test = ev(r#"{"EVENT":{"EventID":1},"SYSCALL":{"UID":"root","comm":"sh"}}"#);
        assert_eq!(t.decide(1, &only_test), Decision::Mark(0));
    }

    #[test]
    fn protected() {
        assert!(err("version = 1\n[[exclude]]\nname = \"x\"\neventid = [143]\n[exclude.match]\n\"USER.msg\" = { contains = \"a\" }")
            .contains("protected"));
        let t = one(r#""SYSCALL.exe" = { is = "/usr/bin/vi" }"#);
        let e = ev(r#"{"EVENT":{"EventID":1},"SYSCALL":{"exe":"/usr/bin/vi","key":"tactic_evasion_tamper"}}"#);
        assert_eq!(t.decide(1, &e), Decision::Protected(0));
    }

    #[test]
    fn errors() {
        assert!(err("version = 2").contains("version = 2"));
        assert!(err("mode = \"drop\"").contains("version = 1"));
        assert!(err("version = 1\nverison = 1").contains("unknown key 'verison'"));
        assert!(err("version = 1\nversion = 1").contains("line 2"));
        let r = |body: &str| err(&format!("version = 1\n[[exclude]]\n{}", body));
        assert!(r("eventid = [1]\n[exclude.match]\n\"SYSCALL.exe\" = { is = \"x\" }").contains("'name' is missing"));
        assert!(r("name = \"a b\"\neventid = [1]").contains("may only hold"));
        assert!(r("name = \"a\"\neventid = 1").contains("eventid = [1]"));
        assert!(r("name = \"a\"\neventid = [999]").contains("does not exist"));
        assert!(r("name = \"a\"\neventid = [1]").contains("no condition"));
        assert!(r("name = \"a\"\neventids = [1]").contains("unknown key 'eventids'"));
        assert!(r("name = \"a\"\neventid = [1]\n[exclude.match]\n\"SYSCALL.exe\" = { is = \"x\", contians = \"y\" }")
            .contains("unknown operator 'contians'"));
        assert!(r("name = \"a\"\neventid = [1]\n[exclude.match]\n\"SYSCALL.exe\" = { contians = \"y\" }")
            .contains("did you mean 'contains'"));
        assert!(r("name = \"a\"\neventid = [1]\n[exclude.match]\n\"SYSCALL.exe\" = \"x\"").contains("needs an operator"));
        assert!(r("name = \"a\"\neventid = [1]\n[exclude.match]\n\"SYSCALL.exe\" = { regex = \"(\" }").contains("invalid regex"));
        assert!(r("name = \"a\"\neventid = [1]\n[exclude.match]\n\"X.ip\" = { cidr = \"300.1.1.1\" }").contains("not an address"));
        assert!(r("name = \"a\"\neventid = [1]\n[exclude.match]\n\"X.ip\" = { cidr = \"10.0.0.0/33\" }").contains("not an address"));
        assert!(r("name = \"a\"\neventid = [1]\n[exclude.match]\n\"X.p\" = { lt = \"5\" }").contains("needs a number"));
        assert!(r("name = \"a\"\neventid = [1]\n[exclude.match]\n\"X.p\" = { contains = \"\" }").contains("non-empty"));
        assert!(r("name = \"a\"\neventid = [1]\nmode = \"log\"\n[exclude.match]\n\"X.p\" = { is = 1 }").contains("mode"));
        let dup = "version = 1\n[[exclude]]\nname = \"a\"\neventid = [1]\n[exclude.match]\n\"X.p\" = { is = 1 }\n\
                   [[exclude]]\nname = \"a\"\neventid = [1]\n[exclude.match]\n\"X.p\" = { is = 2 }";
        assert!(err(dup).contains("already used by rule 1"));
        let long = format!("version = 1\n[[exclude]]\nname = \"a\"\neventid = [1]\n[exclude.match]\n\"X.p\" = {{ is = \"{}\" }}",
                           "x".repeat(MAX_VALUE + 1));
        assert!(err(&long).contains("longer than"));
    }

    /// Every problem at once, each with its line, sorted; suggestions and hints (section 11).
    #[test]
    fn all_problems_with_lines() {
        let e = err("version = 1\nmode = \"dorp\"\n[[exclude]]\nname = \"a b\"\neventid = [3, 143, 999]\n[exclude.match]\n\
                     \"SYSCALL.exe\" = { contians = \"x\" }\n\"SYSCALL.uid\" = { gt = \"1000\" }\n\
                     [[exclude]]\nname = \"b\"\neventids = [1]\n[exclude.match]\n\"SYSCALL.UID\" = { equals = \"root\" }\n");
        let l: Vec<&str> = e.lines().collect();
        let want = [
            ("line 2:", "\"dorp\""), ("line 4:", "\"a-b\""), ("line 5:", "EventID 143 is protected"),
            ("line 5:", "EventID 999 does not exist"), ("line 7:", "did you mean 'contains'"), ("line 8:", "write gt = 1000"),
            ("line 9:", "'eventid' is missing"), ("line 11:", "did you mean 'eventid'"), ("line 13:", "did you mean 'is'"),
        ];
        assert_eq!(l.len(), want.len(), "{}", e);
        for (x, (at, has)) in l.iter().zip(want) {
            assert!(x.starts_with(at) && x.contains(has), "{} / {} {}", x, at, has);
        }
        // syntax: all errors, each explained
        assert!(err("version = 1\n[[exclude]]\nname = \"a\"\neventid = [1]\n[exclude.match]\n\
                     \"SYSCALL.exe\" = { regex = \"^/a\\d\" }").contains("line 6: ") );
        assert!(err("version = 1\n[[exclude]]\nname = \"a\"\neventid = [1]\n[exclude.match]\n\
                     \"SYSCALL.exe\" = { regex = \"^/a\\d\" }").contains("single quotes"));
        assert!(err("version = 1\n[[exclude]\n").contains("line 2: ") );
        assert!(err("version = 1\n[[exclude]]\nname = \"a\neventid = [1]\n").contains("quote is not closed"));
        assert!(err("version = 1\n[[exclude]]\nname = \"a\"\neventid = [1 3]\n").contains("separated by commas"));
        assert!(err("version = 1\n[exclude]\nname = \"a\"\n").contains("line 2: [exclude] has one bracket"));
        assert!(err("version = 1\n[match]\n\"SYSCALL.exe\" = { is = \"/x\" }\n").contains("line 2: 'match' is outside any rule"));
        assert!(err("version = 1\n[[exclude]]\nname = \"a\"\neventid = [1]\n[[exclude.match]]\n\"X.y\" = { is = 1 }\n")
            .contains("line 5: rule 'a': write [exclude.match] with one bracket"));
        assert!(err("version = 1\n[[exclude]]\nname = \"a\"\neventid = [1]\n[exclude.match]\n\"X.y\" = { is = 1 }\n\"X.y\" = { is = 2 }\n")
            .contains("line 7: duplicate key"));
        let dup = err("version = 1\n[[exclude]]\nname = \"a\"\neventid = [1]\n[exclude.match]\n\"X.p\" = { is = 1 }\n\
                       [[exclude]]\nname = \"a\"\neventid = [1]\n[exclude.match]\n\"X.p\" = { is = 2 }");
        assert!(dup.starts_with("line 8: rule 'a': the name is already used by rule 1"), "{}", dup);
    }

    #[test]
    fn warnings_have_lines_and_fixes() {
        let t = parse("version = 1\n[[exclude]]\nname = \"a\"\neventid = [1]\n[exclude.match]\n\
                       \"SYSCAL.exe\" = { is = \"/usr/bin/y\" }\n\"EVENT.Proces.Image\" = { is = \"/usr/bin/x\" }\n\
                       \"EXECVE.ARGV\" = { contains = \"a+b\" }\n", &known()).unwrap();
        let w = &t.warnings;
        assert!(w[0].starts_with("line 6:") && w[0].contains("did you mean 'SYSCALL'"), "{:?}", w);
        assert!(w[1].starts_with("line 7:") && w[1].contains("did you mean 'Process'"), "{:?}", w);
        assert!(w[2].starts_with("line 8:") && w[2].contains("write 'a%2bb'"), "{:?}", w);
        assert_eq!(did_you_mean("begins", OPS), "; did you mean 'begins_with'?");
        assert_eq!(did_you_mean("starts_with", OPS), "; did you mean 'begins_with'?");
        assert_eq!(did_you_mean("xyz", OPS), "");
    }

    #[test]
    fn empty_bom_crlf() {
        assert_eq!(parse("", &known()).unwrap().rules.len(), 0);
        assert_eq!(parse("# only a comment\n", &known()).unwrap().rules.len(), 0);
        let t = parse("\u{feff}version = 1\r\n[[exclude]]\r\nname = \"a\"\r\neventid = [1]\r\n[exclude.match]\r\n\
                       \"SYSCALL.UID\" = { is = \"root\" }\r\n", &known()).unwrap();
        assert_eq!(t.decide(1, &ev(EXEC)), Decision::Drop(0));
    }

    #[test]
    fn warnings() {
        let w = |r: &str| one(r).warnings.join("\n");
        assert!(w(r#""SYSCAL.exe" = { is = "/x" }"#).contains("not a record"));
        assert!(w(r#""EVENT.Process.Imgae" = { is = "/x" }"#).contains("no field 'Imgae'"));
        assert!(w(r#""EXECVE.ARGV" = { is = "+5" }"#).contains("%2b"));
        assert!(w(r#""EXECVE.ARGV" = { is = "100%" }"#).contains("%2b"));
        assert!(!w(r#""SYSCALL.exe" = { is = "/opt/x%2by" }"#).contains("%2b"));
        assert!(w(r#""EXECVE.ARGV" = { is = "x" }"#).contains("chooses itself"));
        assert!(!w("\"EXECVE.ARGV\" = { is = \"x\" }\n\"SYSCALL.exe\" = { is = \"/usr/bin/x\" }").contains("chooses itself"));
        assert!(w(r#""SYSCALL.exe" = { is = "/tmp/x" }"#).contains("any user can write"));
        assert!(w(r#""SYSCALL.exe" = { regex = 'java' }"#).contains("not anchored"));
        assert!(w(r#""PATH.name" = { ends_with = ".so" }"#).contains("relative"));
    }

    #[test]
    fn literal_precheck() {
        let t = one("\"SYSCALL.exe\" = { is = \"/usr/bin/python3.14\" }\n\"SYSCALL.UID\" = { in = [\"tomcat\", \"root\"] }");
        assert!(t.may_match(1, EXEC.as_bytes()));
        assert!(!t.may_match(1, NET.as_bytes()));
        assert!(!t.may_match(11, EXEC.as_bytes()));
        // a value with characters JSON escapes: no literal, never pruned
        let q = one(r#""SYSCALL.comm" = { is = 'a"b' }"#);
        assert!(q.may_match(1, b"{}"));
        // regex/cidr/number conditions have no literal
        assert!(one(r#""SYSCALL.exe" = { regex = 'zzz' }"#).may_match(3, b"{}"));
    }

    #[test]
    fn records_needed() {
        let t = one("\"EVENT.Network.DestinationIp\" = { cidr = \"10.0.0.0/8\" }\n\"PATH.name\" = { is = \"/x\" }");
        assert_eq!(t.records(1), &["SYSCALL", "EVENT", "PATH"]);
        assert!(t.records(5).is_empty());
    }

    #[test]
    fn report_and_rule_from() {
        let mut t = one(r#""SYSCALL.UID" = { is = "root" }"#);
        assert_eq!(t.take_report(), None);
        let d = t.decide(1, &ev(EXEC));
        t.count(&d);
        t.count(&d);
        assert_eq!(t.take_report().unwrap(), "total=2 rules=r:2");
        assert_eq!(t.take_report(), None);
        let r = rule_from(&ev(EXEC)).unwrap();
        let t2 = parse(&format!("version = 1\n{}", r), &known()).unwrap();
        assert_eq!(t2.rules[0].mode, Mode::Test);
        assert_eq!(t2.decide(1, &ev(EXEC)), Decision::Mark(0));
        let r3 = rule_from(&ev(NET)).unwrap();
        let t3 = parse(&format!("version = 1\n{}", r3), &known()).unwrap();
        assert_eq!(t3.decide(3, &ev(NET)), Decision::Mark(0));
    }
}
