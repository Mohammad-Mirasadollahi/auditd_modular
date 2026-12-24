//! --top: CPU of each process of the pipeline, event rate, queue and top sources.

use std::collections::{BTreeMap, HashMap};
use std::time::Instant;
use auditd_modular::process::read_text;
use auditd_modular::{audit_status, sleep_s, stop_signal, strftime};
use crate::counter::Counter;
use crate::sources::{source_key, top};

pub(crate) const FINAL_LOG: &str = "/var/log/auditd-modular/audit.log";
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
        if let Ok(st) = read_text(format!("/proc/{}/stat", pid)) {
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
pub(crate) fn top_report(input: &str, final_log: &str, secs: u64) {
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
