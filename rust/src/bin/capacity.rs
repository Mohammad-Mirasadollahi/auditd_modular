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

use auditd_modular::{audit_status, audit_user, install_signals, now_s, sleep_s, stop_signal, strftime};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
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
    c
}

/// Counts events per second in Laurel's log; follows rotation by rename (audit.log -> audit.log.1).
struct Counter {
    path: String,
    f: Option<File>,
    ino: u64,
    rest: Vec<u8>,
    chunk: Vec<u8>,
    per_sec: BTreeMap<i64, i64>,
}

impl Counter {
    fn new(path: &str) -> Counter {
        let mut c = Counter { path: path.into(), f: None, ino: 0, rest: Vec::new(), chunk: Vec::new(), per_sec: BTreeMap::new() };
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
    fn emit(&mut self, level: &str, reasons: &[&str], stats: &[(&str, Value)]) {
        let mut rec = Map::new();
        rec.insert("time".into(), json!(strftime(TFMT, now_s() as i64)));
        rec.insert("level".into(), json!(level));
        rec.insert("reasons".into(), json!(reasons));
        for (k, v) in stats {
            if !v.is_null() {
                rec.insert((*k).into(), v.clone());
            }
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
        let kv: Vec<String> = stats.iter().filter(|(_, v)| v.is_i64() || v.is_u64())
            .map(|(k, v)| format!("{}={}", k, v)).collect();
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
        println!("usage: auditd-modular-capacity [--input FILE] [--log FILE|-] [--config FILE] [--window S] [--for S]");
        return;
    }
    let input = arg(&args, "--input").unwrap_or_else(|| "/var/log/laurel/audit.log".into());
    let log = arg(&args, "--log").unwrap_or_else(|| "/var/log/auditd-modular/capacity.log".into());
    let config = arg(&args, "--config").unwrap_or_else(|| CONF.into());
    let window_override: i64 = arg(&args, "--window").and_then(|s| s.parse().ok()).unwrap_or(0);
    let duration: f64 = arg(&args, "--for").and_then(|s| s.parse().ok()).unwrap_or(0.0);

    install_signals();
    let mut conf = read_conf(&config);
    let mut conf_mtime: Option<i64> = None;
    let out = if log != "-" { std::fs::OpenOptions::new().create(true).append(true).open(&log).ok() } else { None };
    let mut em = Emitter { out };

    let mut cnt = Counter::new(&input);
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
    ]);
    let start = Instant::now();
    let mut win_start = Instant::now();
    let (mut peak, mut peak_t, mut over, mut near, mut max_backlog) = (0i64, 0i64, 0i64, 0i64, 0i64);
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
            }
            Err(e) => eprintln!("audit status: {}", e),
        }
        max_backlog = max_backlog.max(backlog);
        for (t, n) in cnt.take_complete(now_s()) {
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
            ];
            if !reasons.is_empty() {
                let alert = reasons.iter().any(|r| *r == "records_lost" || *r == "queue_filling");
                em.emit(if alert { "ALERT" } else { "WARN" }, &reasons, &stats);
                alerted = true;
            } else if alerted {
                em.emit("INFO", &["back_to_normal"], &stats);
                alerted = false;
            }
            win_start = Instant::now();
            peak = 0;
            peak_t = 0;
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
