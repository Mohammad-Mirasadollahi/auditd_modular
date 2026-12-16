//! auditd-modular-capacity: tells you when this host goes above its audit ceiling.
//!
//! The ceiling of a host is the event rate its pipeline (kernel queue -> auditd -> Laurel -> enricher) sustains
//! without falling behind; measure it with tests/perf/stress.py --capacity and set it with
//! deploy.sh --ceiling N (file /etc/auditd-modular/capacity.conf). docs/performance.md, "Raising the ceiling".
//!
//! Every second it reads:
//!   - the event rate: new lines of Laurel's log, counted per second of their event ID timestamp (one JSON line
//!     is one event), the same definition as peak_events_per_s of scripts/measure.sh
//!   - the kernel queue: backlog, backlog_limit and lost from the kernel audit status over netlink (AUDIT_GET,
//!     linux/audit.h), without running auditctl (an exec every second would itself be audited)
//!
//! At the end of every window (default 60 s) with something to report it writes one line:
//!   WARN  near_ceiling    the busiest second reached warn_pct (default 80) % of the ceiling
//!   WARN  over_ceiling    the busiest second reached the ceiling
//!   ALERT queue_filling   the kernel queue reached queue_pct (default 10) % of backlog_limit
//!   ALERT records_lost    the kernel dropped records (lost rose): events are missing from the log
//! and, once things are normal again, one INFO back_to_normal line.
//!
//! Each line goes to /var/log/auditd-modular/capacity.log (JSON lines), the journal, and the audit trail as a USER
//! record whose text starts with "auditd-modular-capacity". Without a ceiling only queue_filling and
//! records_lost are checked. Needs CAP_AUDIT_CONTROL (AUDIT_GET) and CAP_AUDIT_WRITE (USER record).
//! A WARN or ALERT line also names the three biggest sources of its window: program (SYSCALL.exe) and rule key,
//! or the first record type of an event without a SYSCALL record (docs/performance.md).
//!
//! --top S (troubleshooting, run as root): watches S seconds and prints the CPU of each process of the pipeline,
//! the event rate, the kernel queue and the top sources with what reached the final log; writes nothing.

use auditd_modular::{audit_status, audit_user, install_signals, now_s, sleep_s, stop_signal, strftime};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::time::Instant;

const CONF: &str = "/etc/auditd-modular/capacity.conf";
const ADVICE: &str = "raise this host's ceiling or remove noise: docs/performance.md#raising-the-ceiling";
const TFMT: &str = "%Y-%m-%dT%H:%M:%S%z";

#[derive(Clone, Copy)]
struct Conf {
    ceiling: i64,
    warn_pct: i64,
    queue_pct: i64,
    window: i64,
}

fn read_conf(path: &str) -> Conf {
    let mut c = Conf { ceiling: 0, warn_pct: 80, queue_pct: 10, window: 60 };
    if let Ok(text) = std::fs::read_to_string(path) {
        for ln in text.lines() {
            let (k, v) = match ln.split_once('=') {
                Some((k, v)) => (k.trim(), v.split('#').next().unwrap_or("").trim()),
                None => continue,
            };
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let n: i64 = match v.parse() {
                Ok(n) => n,
                Err(_) => continue,
            };
            match k {
                "ceiling" => c.ceiling = n,
                "warn_pct" => c.warn_pct = n,
                "queue_pct" => c.queue_pct = n,
                "window" => c.window = n,
                _ => {}
            }
        }
    }
    c.window = c.window.max(5);
    // a percentage of 0 would be reached by an idle host (an ALERT every window): out of range keeps the default
    if !(1..=100).contains(&c.warn_pct) {
        eprintln!("{}: warn_pct must be 1-100: using 80", path);
        c.warn_pct = 80;
    }
    if !(1..=100).contains(&c.queue_pct) {
        eprintln!("{}: queue_pct must be 1-100: using 10", path);
        c.queue_pct = 10;
    }
    c
}

/// Different sources counted per window; the rest go to OTHER (bounded memory under any load).
const MAX_SOURCES: usize = 4096;
const OTHER: &[u8] = b"(other)";

/// A string value starting at `s` (after its opening quote): the bytes up to the closing quote (JSON escapes kept).
fn json_str(s: &[u8]) -> &[u8] {
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'\\' => i += 2,
            b'"' => return &s[..i],
            _ => i += 1,
        }
    }
    s
}

/// The source of one event line (docs/performance.md): (SYSCALL.exe, key) of its SYSCALL record, "-" when one is
/// missing; without a SYSCALL record (the first record type other than ID and EVENT, "-"). The same for Laurel's
/// log and the enricher's, which only adds EVENT.
fn source(ln: &[u8]) -> (&[u8], &[u8]) {
    if let Some(p) = memchr::memmem::find(ln, b"\"SYSCALL\":{") {
        let sys = &ln[p..];
        // the SYSCALL record's own fields come first: comm, exe, subj, key, then the objects Laurel adds
        let exe = memchr::memmem::find(sys, b"\"exe\":\"").map_or(&b"-"[..], |q| json_str(&sys[q + 7..]));
        let key = match memchr::memmem::find(sys, b"\"key\":") {
            Some(q) if sys.get(q + 6) == Some(&b'"') => json_str(&sys[q + 7..]),
            _ => &b"-"[..],
        };
        return (exe, key);
    }
    // top-level keys: depth 1, outside strings
    let (mut depth, mut i) = (0i32, 0usize);
    while i < ln.len() {
        match ln[i] {
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth -= 1,
            b'"' => {
                let v = json_str(&ln[i + 1..]);
                let end = i + 1 + v.len();
                if depth == 1 && ln.get(end + 1) == Some(&b':') && v != b"ID" && v != b"EVENT" {
                    return (v, &b"-"[..]);
                }
                i = end;
            }
            _ => {}
        }
        i += 1;
    }
    (&b"-"[..], &b"-"[..])
}

/// Counts by source; the key is exe, a NUL byte, then the rule key (NUL cannot occur in a JSON string).
type Sources = HashMap<Vec<u8>, i64>;

fn source_key(buf: &mut Vec<u8>, exe: &[u8], key: &[u8]) {
    buf.clear();
    buf.extend_from_slice(exe);
    buf.push(0);
    buf.extend_from_slice(key);
}

/// `buf`: reused for every line, so a line of a source already seen allocates nothing.
fn add_source(m: &mut Sources, buf: &mut Vec<u8>, ln: &[u8]) {
    let (exe, key) = source(ln);
    source_key(buf, exe, key);
    if let Some(n) = m.get_mut(buf.as_slice()) {
        *n += 1;
    } else if m.len() < MAX_SOURCES {
        m.insert(buf.clone(), 1);
    } else {
        source_key(buf, OTHER, b"-");
        *m.entry(buf.clone()).or_insert(0) += 1;
    }
}

/// The n biggest sources, biggest first: (exe, key, events, share of all events counted by source, %).
fn top(m: &Sources, n: usize) -> Vec<(String, String, i64, i64)> {
    let total: i64 = m.values().sum();
    let mut v: Vec<_> = m.iter().map(|(k, c)| {
        let p = k.iter().position(|&b| b == 0).unwrap_or(k.len());
        (String::from_utf8_lossy(&k[..p]).into_owned(), String::from_utf8_lossy(k.get(p + 1..).unwrap_or(&[])).into_owned(), *c)
    }).collect();
    v.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    v.truncate(n);
    v.into_iter().map(|(e, k, c)| { let p = if total > 0 { (c * 100 + total / 2) / total } else { 0 }; (e, k, c, p) }).collect()
}

/// A value for the USER record: letters, digits and /._+- kept, anything else '_', at most 128 characters
/// (the program path is free text from the host).
fn token(s: &str) -> String {
    s.chars().take(128).map(|c| if c.is_ascii_alphanumeric() || "/._+-".contains(c) { c } else { '_' }).collect()
}

/// Counts events per second in Laurel's log (and, if asked, per source); follows rotation by rename
/// (audit.log -> audit.log.1).
struct Counter {
    path: String,
    f: Option<File>,
    ino: u64,
    rest: Vec<u8>,
    chunk: Vec<u8>,
    per_sec: BTreeMap<i64, i64>,
    sources: Option<Sources>,
    key_buf: Vec<u8>,
}

impl Counter {
    fn new(path: &str, sources: bool) -> Counter {
        let mut c = Counter { path: path.into(), f: None, ino: 0, rest: Vec::new(), chunk: Vec::new(),
                              per_sec: BTreeMap::new(), sources: if sources { Some(HashMap::new()) } else { None },
                              key_buf: Vec::new() };
        c.open(true);
        c
    }

    fn open(&mut self, at_end: bool) {
        if let Ok(mut f) = File::open(&self.path) {
            if at_end {
                let _ = f.seek(SeekFrom::End(0));
            }
            self.ino = f.metadata().map(|m| m.ino()).unwrap_or(0);
            self.f = Some(f);
            self.rest.clear();
        }
    }

    fn count(&mut self, data: &[u8]) {
        for ln in data.split(|&b| b == b'\n') {
            if let Some(r) = ln.strip_prefix(b"{\"ID\":\"") {
                let n = r.iter().take_while(|b| b.is_ascii_digit()).count();
                if n > 0 && r.get(n) == Some(&b'.') {
                    if let Some(t) = std::str::from_utf8(&r[..n]).ok().and_then(|s| s.parse::<i64>().ok()) {
                        *self.per_sec.entry(t).or_insert(0) += 1;
                        if let Some(m) = self.sources.as_mut() {
                            add_source(m, &mut self.key_buf, ln);
                        }
                    }
                }
            }
        }
    }

    fn drain(&mut self) {
        // one read buffer for the life of the process: allocating it per poll cost page faults every second
        if self.chunk.is_empty() {
            self.chunk = vec![0u8; 1 << 20];
        }
        loop {
            let n = match self.f.as_mut() {
                Some(f) => f.read(&mut self.chunk).unwrap_or(0),
                None => return,
            };
            if n == 0 {
                return;
            }
            let mut data = std::mem::take(&mut self.rest);
            data.extend_from_slice(&self.chunk[..n]);
            let cut = memchr::memrchr(b'\n', &data).map_or(0, |p| p + 1);
            self.count(&data[..cut]);
            data.drain(..cut);
            self.rest = data;
        }
    }

    fn poll(&mut self) {
        self.drain();
        let ino = match std::fs::metadata(&self.path) {
            Ok(m) => m.ino(),
            Err(_) => return,
        };
        if ino != self.ino {
            // rotated: the old file is complete (drained above), read the new one from its start
            self.f = None;
            self.open(false);
            self.drain();
        }
    }

    /// Seconds older than 3 s are complete (Laurel writes an event once all its records arrived).
    fn take_complete(&mut self, now: f64) -> Vec<(i64, i64)> {
        let done: Vec<i64> = self.per_sec.keys().copied().filter(|&t| (t as f64) < now - 3.0).collect();
        done.into_iter().map(|t| (t, self.per_sec.remove(&t).unwrap())).collect()
    }
}

struct Emitter {
    out: Option<File>,
}

impl Emitter {
    fn emit(&mut self, level: &str, reasons: &[&str], stats: &[(&str, Value)], top: &[(String, String, i64, i64)]) {
        let mut rec = Map::new();
        rec.insert("time".into(), json!(strftime(TFMT, now_s() as i64)));
        rec.insert("level".into(), json!(level));
        rec.insert("reasons".into(), json!(reasons));
        for (k, v) in stats {
            if !v.is_null() {
                rec.insert((*k).into(), v.clone());
            }
        }
        if !top.is_empty() {
            rec.insert("top".into(), Value::Array(top.iter().map(|(e, k, n, p)| json!({
                "exe": e, "key": k, "events": n, "share_pct": p,
            })).collect()));
        }
        if level != "INFO" {
            rec.insert("advice".into(), json!(ADVICE));
        }
        let line = Value::Object(rec).to_string();
        if let Some(f) = self.out.as_mut() {
            let _ = writeln!(f, "{}", line);
        }
        println!("{}", line);
        // numbers only: free text with spaces or colons would be split into odd fields by the USER record parsers
        let mut kv: Vec<String> = stats.iter().filter(|(_, v)| v.is_i64() || v.is_u64())
            .map(|(k, v)| format!("{}={}", k, v)).collect();
        for (i, (e, k, n, _)) in top.iter().enumerate() {
            kv.push(format!("top{}_exe={} top{}_key={} top{}_events={}", i + 1, token(e), i + 1, token(k), i + 1, n));
        }
        if let Err(e) = audit_user(&format!("auditd-modular-capacity {} {} {}", level, reasons.join(","), kv.join(" ")), 2) {
            eprintln!("USER record not sent: {}", e);
        }
    }
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

fn opt(v: i64) -> Value {
    if v != 0 { json!(v) } else { Value::Null }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("usage: auditd-modular-capacity [--input FILE] [--log FILE|-] [--config FILE] [--window S] [--for S]\n       \
                  auditd-modular-capacity --top S [--input FILE] [--final FILE]   (troubleshooting, as root)");
        return;
    }
    let input = arg(&args, "--input").unwrap_or_else(|| "/var/log/laurel/audit.log".into());
    if let Some(s) = arg(&args, "--top") {
        let secs: u64 = s.parse().unwrap_or(0);
        if secs == 0 {
            eprintln!("--top needs a number of seconds, for example --top 60");
            std::process::exit(2);
        }
        install_signals();
        top_report(&input, &arg(&args, "--final").unwrap_or_else(|| FINAL_LOG.into()), secs);
        return;
    }
    let log = arg(&args, "--log").unwrap_or_else(|| "/var/log/auditd-modular/capacity.log".into());
    let config = arg(&args, "--config").unwrap_or_else(|| CONF.into());
    // the same floor as the config file's window
    let window_override: i64 = arg(&args, "--window").and_then(|s| s.parse().ok()).map_or(0, |w: i64| w.max(5));
    let duration: f64 = arg(&args, "--for").and_then(|s| s.parse().ok()).unwrap_or(0.0);

    install_signals();
    let mut conf = read_conf(&config);
    let mut conf_mtime: Option<i64> = None;
    let out = if log != "-" { std::fs::OpenOptions::new().create(true).append(true).open(&log).ok() } else { None };
    let mut em = Emitter { out };

    let mut cnt = Counter::new(&input, true);
    let st = match audit_status() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("audit status: {}", e);
            std::process::exit(1);
        }
    };
    let (mut backlog, mut limit, mut lost) = (st.backlog as i64, st.backlog_limit as i64, st.lost as i64);
    em.emit("INFO", &["started"], &[
        ("ceiling", opt(conf.ceiling)), ("warn_pct", json!(conf.warn_pct)), ("queue_pct", json!(conf.queue_pct)),
        ("window_s", json!(if window_override != 0 { window_override } else { conf.window })),
        ("backlog_limit", json!(limit)),
        ("note", if conf.ceiling != 0 { Value::Null } else {
            json!("no ceiling set: only the queue and lost are checked (deploy.sh --ceiling N)") }),
    ], &[]);
    let start = Instant::now();
    let mut win_start = Instant::now();
    let (mut peak, mut peak_t, mut over, mut near, mut max_backlog) = (0i64, 0i64, 0i64, 0i64, 0i64);
    let mut events = 0i64;
    let mut lost0 = lost;
    let mut alerted = false;
    while stop_signal() == 0 {
        sleep_s(1.0);
        if stop_signal() != 0 {
            break;
        }
        let m = std::fs::metadata(&config).ok().map(|m| m.mtime() * 1_000_000_000 + m.mtime_nsec());
        if m != conf_mtime {
            conf = read_conf(&config);
            conf_mtime = m;
        }
        let window = if window_override != 0 { window_override } else { conf.window };
        let ceiling = conf.ceiling;
        cnt.poll();
        match audit_status() {
            Ok(s) => {
                backlog = s.backlog as i64;
                limit = s.backlog_limit as i64;
                lost = s.lost as i64;
                // the counter was reset (auditctl --reset-lost): what it counts now is new
                if lost < lost0 {
                    lost0 = 0;
                }
            }
            Err(e) => eprintln!("audit status: {}", e),
        }
        max_backlog = max_backlog.max(backlog);
        for (t, n) in cnt.take_complete(now_s()) {
            events += n;
            if n > peak {
                peak = n;
                peak_t = t;
            }
            if ceiling != 0 {
                if n >= ceiling {
                    over += 1;
                }
                let warn = ceiling as f64 * conf.warn_pct as f64 / 100.0;
                if warn <= n as f64 && n < ceiling {
                    near += 1;
                }
            }
        }
        let elapsed = win_start.elapsed().as_secs_f64();
        if elapsed >= window as f64 {
            let mut reasons: Vec<&str> = Vec::new();
            if lost > lost0 {
                reasons.push("records_lost");
            }
            if limit != 0 && max_backlog as f64 >= limit as f64 * conf.queue_pct as f64 / 100.0 {
                reasons.push("queue_filling");
            }
            if over != 0 {
                reasons.push("over_ceiling");
            } else if near != 0 {
                reasons.push("near_ceiling");
            }
            let stats = [
                ("peak_events_per_s", json!(peak)),
                ("peak_at", if peak_t != 0 { json!(strftime(TFMT, peak_t)) } else { Value::Null }),
                ("ceiling", opt(ceiling)),
                ("seconds_over_ceiling", if ceiling != 0 { json!(over) } else { Value::Null }),
                ("seconds_near_ceiling", if ceiling != 0 { json!(near) } else { Value::Null }),
                ("max_backlog", json!(max_backlog)),
                ("backlog_limit", json!(limit)),
                ("lost_new", if lost >= lost0 { json!(lost - lost0) } else { Value::Null }),
                ("window_s", json!(elapsed.round() as i64)),
                ("events", json!(events)),
            ];
            // sources of the lines read in this window (the seconds counted lag by 3 s: close enough to name them)
            let src = cnt.sources.as_mut().map(std::mem::take).unwrap_or_default();
            if !reasons.is_empty() {
                let alert = reasons.iter().any(|r| *r == "records_lost" || *r == "queue_filling");
                em.emit(if alert { "ALERT" } else { "WARN" }, &reasons, &stats, &top(&src, 3));
                alerted = true;
            } else if alerted {
                em.emit("INFO", &["back_to_normal"], &stats, &[]);
                alerted = false;
            }
            win_start = Instant::now();
            peak = 0;
            peak_t = 0;
            events = 0;
            over = 0;
            near = 0;
            max_backlog = backlog;
            lost0 = lost;
        }
        if duration > 0.0 && start.elapsed().as_secs_f64() >= duration {
            return;
        }
    }
}

const FINAL_LOG: &str = "/var/log/auditd-modular/audit.log";
/// The processes of the pipeline, by the file name of their executable.
const DAEMONS: &[&str] = &["auditd", "laurel", "auditd-modular-enrich", "auditd-modular-procwatch", "auditd-modular-dnswatch",
                             "auditd-modular-capacity"];

/// CPU ticks (utime + stime) of every process whose executable is one of DAEMONS, by name; this process excluded.
fn daemon_ticks() -> HashMap<&'static str, u64> {
    let me = std::process::id().to_string();
    let mut out = HashMap::new();
    let dir = match std::fs::read_dir("/proc") {
        Ok(d) => d,
        Err(_) => return out,
    };
    for e in dir.flatten() {
        let pid = e.file_name().to_string_lossy().into_owned();
        if !pid.bytes().all(|b| b.is_ascii_digit()) || pid == me {
            continue;
        }
        let exe = match std::fs::read_link(format!("/proc/{}/exe", pid)) {
            Ok(p) => p,
            Err(_) => continue,
        };
        let name = exe.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let d = match DAEMONS.iter().find(|d| **d == name) {
            Some(d) => *d,
            None => continue,
        };
        // fields after the last ')' (the command name may hold spaces): state is field 3, utime 14, stime 15
        if let Ok(st) = std::fs::read_to_string(format!("/proc/{}/stat", pid)) {
            if let Some(p) = st.rfind(')') {
                let f: Vec<&str> = st[p + 1..].split_whitespace().collect();
                let t = f.get(11).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0)
                    + f.get(12).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
                *out.entry(d).or_insert(0) += t;
            }
        }
    }
    out
}

/// --top S: what the pipeline spends and on which sources (docs/performance.md); prints, writes nothing.
fn top_report(input: &str, final_log: &str, secs: u64) {
    let tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as f64;
    let has_final = std::path::Path::new(final_log).exists();
    let mut lau = Counter::new(input, true);
    let mut fin = if has_final { Some(Counter::new(final_log, true)) } else { None };
    let st0 = audit_status().ok();
    let t0 = daemon_ticks();
    let w0 = Instant::now();
    eprintln!("watching for {} s (Ctrl-C ends early) ...", secs);
    let (mut max_backlog, mut limit, mut lost1) = (0i64, 0i64, st0.as_ref().map_or(0, |s| s.lost as i64));
    let mut per_sec: BTreeMap<i64, i64> = BTreeMap::new();
    while w0.elapsed().as_secs() < secs && stop_signal() == 0 {
        sleep_s(1.0);
        lau.poll();
        if let Some(f) = fin.as_mut() {
            f.poll();
        }
        if let Ok(s) = audit_status() {
            max_backlog = max_backlog.max(s.backlog as i64);
            limit = s.backlog_limit as i64;
            lost1 = s.lost as i64;
        }
    }
    let wall = w0.elapsed().as_secs_f64();
    let t1 = daemon_ticks();
    // let the enricher write the last events of the window, then read both logs to their end
    sleep_s(2.0);
    lau.poll();
    if let Some(f) = fin.as_mut() {
        f.poll();
    }
    for (t, n) in std::mem::take(&mut lau.per_sec) {
        *per_sec.entry(t).or_insert(0) += n;
    }
    let events: i64 = per_sec.values().sum();
    let (peak_t, peak) = per_sec.iter().max_by_key(|(_, n)| **n).map(|(t, n)| (*t, *n)).unwrap_or((0, 0));
    let cpu = |d: &str| -> f64 {
        let a = t0.get(d).copied().unwrap_or(0);
        let b = t1.get(d).copied().unwrap_or(0);
        b.saturating_sub(a) as f64 / tck / wall * 100.0
    };
    println!("auditd-modular-capacity --top: {:.0} s", wall);
    println!();
    println!("CPU, % of one core:");
    for d in DAEMONS {
        if t1.contains_key(d) {
            println!("  {:<26} {:>6.1}%", d, cpu(d));
        } else {
            println!("  {:<26} {:>7}", d, "not running");
        }
    }
    let pipe = cpu("auditd") + cpu("laurel") + cpu("auditd-modular-enrich");
    println!("  {:<26} {:>6.1}%  (auditd + laurel + enricher)", "pipeline", pipe);
    println!();
    let lost0 = st0.as_ref().map_or(lost1, |s| s.lost as i64);
    // lost reset during the report (auditctl --reset-lost): what it counts now is new
    let lost0 = if lost1 < lost0 { 0 } else { lost0 };
    println!("events (Laurel's log): {:.0}/s, busiest second {} at {}", events as f64 / wall, peak,
             if peak_t != 0 { strftime("%H:%M:%S", peak_t) } else { "-".into() });
    println!("kernel queue: max {} of {}, records lost {}", max_backlog, limit, lost1 - lost0);
    // CPU of the pipeline per event during the window: a rough cost per source (sources differ)
    let us_per_event = if events > 0 { pipe / 100.0 * wall * 1e6 / events as f64 } else { 0.0 };
    if events > 0 {
        println!("pipeline cost per event on this host now: {:.0} us", us_per_event);
    }
    println!();
    let src = lau.sources.take().unwrap_or_default();
    let fsrc = fin.as_mut().and_then(|f| f.sources.take()).unwrap_or_default();
    let rows = top(&src, 10);
    if rows.is_empty() {
        println!("no events in the window");
        return;
    }
    println!("top sources (program, key), then per source:");
    println!("  {:>10} {:>6} {:>12} {:>8} {:>9}", "events/s", "share", if has_final { "final log/s" } else { "" },
             if has_final { "dropped" } else { "" }, "est. CPU");
    let mut hints = Vec::new();
    for (e, k, n, _) in &rows {
        let rate = *n as f64 / wall;
        let share = *n as f64 * 100.0 / events.max(1) as f64;
        let est = rate * us_per_event / 1e4; // % of one core
        let mut kb = Vec::new();
        source_key(&mut kb, e.as_bytes(), k.as_bytes());
        let kept = fsrc.get(&kb).copied().unwrap_or(0);
        let dropped = (*n - kept).max(0);
        let (fk, fd) = if has_final {
            (format!("{:.1}", kept as f64 / wall), format!("{:.0}%", dropped as f64 * 100.0 / (*n).max(1) as f64))
        } else { (String::new(), String::new()) };
        println!("  {} {}", e, k);
        println!("  {:>10.1} {:>5.0}% {:>12} {:>8} {:>8.1}%", rate, share, fk, fd, est);
        if est >= 5.0 {
            if has_final && dropped * 10 >= *n * 9 {
                hints.push(format!("{} ({}): about {:.0}% of a core, dropped by the config file after it was made; \
                                    a kernel never rule saves the CPU (docs/config.md section 20.2)", e, k, est));
            } else {
                hints.push(format!("{} ({}): about {:.0}% of a core and it reaches the SIEM; if it is noise, an \
                                    [[exclude]] rule (docs/config.md), else plan for the load", e, k, est));
            }
        }
    }
    if lost1 > lost0 || (limit > 0 && max_backlog * 10 >= limit) {
        hints.push("the kernel queue filled or records were lost: the pipeline did not keep up \
                    (docs/performance.md, Raising the ceiling)".into());
    }
    println!();
    if hints.is_empty() {
        println!("hints: none (no source above 5% of a core)");
    } else {
        println!("hints:");
        for h in hints {
            println!("  - {}", h);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sources() {
        let l = br#"{"ID":"1.2:3","SYSCALL":{"arch":"x","comm":"sh","exe":"/usr/bin/dash","subj":"u","key":"fork_tracking","SYSCALL":"vfork","PPID":{"exe":"/x"}}}"#;
        assert_eq!(source(l), (&b"/usr/bin/dash"[..], &b"fork_tracking"[..]));
        let l = br#"{"ID":"1.2:3","EVENT":{"EventID":1,"Process":{"x":"\"SYSCALL\":{"}},"SYSCALL":{"exe":"/a b","key":null}}"#;
        assert_eq!(source(l).1, b"-");
        let l = br#"{"ID":"1.2:3","EVENT":{"EventID":143},"USER":{"pid":1,"msg":{"text":"x"}}}"#;
        assert_eq!(source(l), (&b"USER"[..], &b"-"[..]));
        let l = br#"{"ID":"1.2:3","CONFIG_CHANGE":[{"op":"add_rule","key":"k"}],"SYSCALL":{"exe":"/usr/sbin/auditctl","key":null}}"#;
        assert_eq!(source(l), (&b"/usr/sbin/auditctl"[..], &b"-"[..]));
        assert_eq!(token("/opt/my app/x=1\"y"), "/opt/my_app/x_1_y");
    }

    #[test]
    fn bounded() {
        let (mut m, mut b) = (Sources::new(), Vec::new());
        for i in 0..MAX_SOURCES + 10 {
            add_source(&mut m, &mut b, format!(r#"{{"ID":"1.2:3","SYSCALL":{{"exe":"/p{}","key":null}}}}"#, i).as_bytes());
        }
        assert_eq!(m.len(), MAX_SOURCES + 1);
        let mut k = Vec::new();
        source_key(&mut k, OTHER, b"-");
        assert_eq!(m[&k], 10);
        assert_eq!(top(&m, 1)[0], ("(other)".to_string(), "-".to_string(), 10, 0));
    }

    #[test]
    fn conf_limits() {
        let d = std::env::temp_dir().join(format!("acc-cap-{}", std::process::id()));
        let w = |t: &str| {
            std::fs::write(&d, t).unwrap();
            read_conf(d.to_str().unwrap())
        };
        let c = w("ceiling = 2500\nwarn_pct = 0\nqueue_pct = 0\nwindow = 1\n");
        assert_eq!((c.ceiling, c.warn_pct, c.queue_pct, c.window), (2500, 80, 10, 5));
        let c = w("ceiling=10 # c\nwarn_pct=101\nqueue_pct=50\nwindow=x\n");
        assert_eq!((c.ceiling, c.warn_pct, c.queue_pct, c.window), (10, 80, 50, 60));
        let c = w("ceiling = -5\nwarn_pct = 90\n");
        assert_eq!((c.ceiling, c.warn_pct), (0, 90));
        std::fs::remove_file(&d).unwrap();
        let c = read_conf("/nonexistent/capacity.conf");
        assert_eq!((c.ceiling, c.warn_pct, c.queue_pct, c.window), (0, 80, 10, 60));
    }
}
