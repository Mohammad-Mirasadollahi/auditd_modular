//! auditd-modular-capacity: tells you when this host goes above its audit ceiling.
//!
//! The ceiling of a host is the event rate its pipeline (kernel queue -> auditd -> Laurel -> enricher) sustains
//! without falling behind; measure it with tests/perf/stress.py --capacity and set it with
//! deploy.sh --ceiling N (file /etc/auditd-modular/capacity.conf). docs/performance.md, "Raising the ceiling".
//!
//! It reads:
//!   - every second the event rate: new lines of Laurel's log, counted per second of their event ID timestamp (one JSON line
//!     is one event), the same definition as peak_events_per_s of scripts/measure.sh
//!   - every second while many events come (100 a second), for 5 s after that and while the kernel queue is not empty, else every
//!     5 s, and at the end of each window the kernel queue: backlog, backlog_limit and lost from the kernel audit status over
//!     netlink (AUDIT_GET, linux/audit.h), without running auditctl (an exec would itself be audited)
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

mod conf;
mod counter;
mod report;
mod sources;
mod top_mode;

use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};
use auditd_modular::{audit_status, install_signals, now_s, sleep_s, stop_signal, strftime};
use serde_json::{json, Value};
use crate::conf::read_conf;
use crate::counter::Counter;
use crate::report::Emitter;
use crate::sources::top;
use crate::top_mode::{FINAL_LOG, top_report};

const CONF: &str = "/etc/auditd-modular/capacity.conf";
const ADVICE: &str = "raise this host's ceiling or remove noise: docs/performance.md#raising-the-ceiling";
const TFMT: &str = "%Y-%m-%dT%H:%M:%S%z";

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

/// So many new events in a second: the queue can fill
const BUSY: usize = 100;
const QUIET: Duration = Duration::from_secs(5);

/// Whether the kernel's status is asked for now (see audit_status() for what that costs). `calm`: so long ago is the last busy second. When auditd or
/// Laurel stops for a moment, no event comes any more, and just then the queue fills.
fn ask(calm: Duration, backlog: i64, since: Duration, window_ends: bool) -> bool {
    calm < QUIET || backlog != 0 || since >= QUIET || window_ends
}

fn opt(v: i64) -> Value {
    if v != 0 { json!(v) } else { Value::Null }
}

fn main() {
    auditd_modular::version_flag("auditd-modular-capacity");
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("usage: auditd-modular-capacity [--input FILE] [--log FILE|-] [--config FILE] [--window S] [--for S]\n       \
                  auditd-modular-capacity --top S [--input FILE] [--final FILE]   (troubleshooting, as root)\n       \
                  auditd-modular-capacity --version");
        return;
    }
    let input = arg(&args, "--input").unwrap_or_else(|| "/var/log/laurel/audit.log".into());
    // without a number it is no reason to start as the service does, a second time beside it
    if args.iter().any(|a| a == "--top") {
        let secs: u64 = arg(&args, "--top").and_then(|s| s.parse().ok()).unwrap_or(0);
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
        ("version", json!(auditd_modular::version())), ("ceiling", opt(conf.ceiling)), ("warn_pct", json!(conf.warn_pct)), ("queue_pct", json!(conf.queue_pct)),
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
    let (mut asked, mut busy) = (Instant::now(), Instant::now());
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
        let ends = win_start.elapsed().as_secs_f64() >= window as f64;
        if cnt.fresh >= BUSY {
            busy = Instant::now();
        }
        if ask(busy.elapsed(), backlog, asked.elapsed(), ends) {
            asked = Instant::now();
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
        if ends {
            let elapsed = win_start.elapsed().as_secs_f64();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn when_the_kernel_is_asked() {
        let s = Duration::from_secs;
        let long = s(60);
        assert!(!ask(long, 0, s(1), false) && !ask(s(5), 0, s(4), false));
        assert!(ask(s(0), 0, s(1), false) && ask(long, 1, s(1), false) && ask(long, 0, s(5), false) && ask(long, 0, s(1), true));
        // many came a moment ago, and none do now
        assert!(ask(s(4), 0, s(1), false));
    }
}
