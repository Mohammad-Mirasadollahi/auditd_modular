//! auditd-modular-enrich: Auditd-Modular process command-line enricher.
//!
//! Laurel (v0.8.2) records a process's own command line (EXECVE.ARGV) but, for its parent, only the event ID,
//! pid, comm and exe (SYSCALL.PPID / SYSCALL.SPAWNED_BY). This service follows Laurel's JSON log and adds the
//! command line that each of those event IDs points to, so every event carries what Sysmon calls
//! ParentCommandLine (and, for non-exec events, the acting process's own CommandLine):
//!
//!   SYSCALL.PPID.ARGV / ARGV_STR         command line of the parent process (ppid)
//!   SYSCALL.SPAWNED_BY.ARGV / ARGV_STR   command line of the process that spawned this one; only when it is a
//!                                        different process than PPID (after an exec without fork)
//!   SYSCALL.PID.ARGV / ARGV_STR          command line of the acting process (non-exec events only)
//!   ...ARGV_SOURCE = "proc"              only when the value was read from /proc instead of a logged exec
//!   EVENT {EventID, EventName, DET, MITRE}  Sysmon-style event type, right after ID on every event
//!                                        (docs/event-ids.md is the specification; rust/tables.json follows it)
//!   EVENT.Process, EVENT.Network         for EventIDs 3 and 125 only (docs/event-ids.md)
//!   EVENT.Container                      of a process in a container: its ID, and its name, image and pod as the engine has them (container.rs)
//!
//! How an event ID is resolved:
//!   1. Laurel sets PID/PPID/SPAWNED_BY.EVENT_ID to the event in which that process was last exec'd (lab-observed,
//!      inferred: laurel(8) only says "the first event ID referring to the parent process or its start time").
//!      Every successful execve is logged (rules.d/10-process-tree.rules), so the ID is usually an exec event
//!      already read: its EXECVE.ARGV is the answer.
//!   2. A process that forked without exec or started before Laurel has an ID that is not an exec event, or no ID
//!      but a START_TIME (keyed "start:<START_TIME>:<pid>"). If the event is recent (default: < 10 s old) and the
//!      process is still alive, its /proc/<pid>/cmdline is read (proc(5)). For SPAWNED_BY the comm in
//!      /proc/<pid>/comm must match the logged comm (guards against pid reuse).
//!   3. Otherwise no ARGV is added.
//!
//! Two paths give the same bytes: the fast path splices cached JSON fragments into Laurel's line and decodes only the
//! few fields that the detections read; the reference path (--slow, and any line the fast path does not cover) parses
//! every event and writes it again. Both reproduce the output of the earlier Python version byte for byte (docs/design.md,
//! "Implementation (Rust)").
//!
//! Input:  Laurel's log (default /var/log/laurel/audit.log), followed across Laurel's renaming rotation.
//! Output: the same events, one JSON object per line, with the fields above added (default
//!         /var/log/auditd-modular/audit.log, rotated by size like Laurel's log). The SIEM reads this file.
//! State:  read position (state.json) and recent command lines (state.json.argv, state.rs) in
//!         /var/lib/auditd-modular-enrich.
//! Config: events the config file (/etc/auditd-modular/config.toml, docs/config.md) excludes are dropped (or, in
//!         test mode, marked with EVENT.ConfigTest) after enrichment; SIGHUP reloads the file.
//!
//! Modules: cli (options), follower (input), wait (for new input), line (what becomes of a line), enricher (fast and reference path), tables (EventID classification),
//!          argv_cache, procfs, container (EVENT.Container), file_drop (EventID 29), tamper (25), inject (8), web_exec (DET-091), tty (EventID 134, DET-094..096), json (writing and checking JSON),
//!          filter (config file at run time), modes (one-shot modes), output (rotated log, alerts), state (state files),
//!          fastmap (hasher).
//!
//! Sources: laurel(8) v0.8.2 https://github.com/threathunters-io/laurel/blob/v0.8.2/man/laurel.8.md
//!          proc(5) /proc/pid/cmdline, /proc/pid/comm https://man7.org/linux/man-pages/man5/proc.5.html
//!          Sysmon Event ID 1 ParentCommandLine https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon

mod argv_cache;
mod cli;
mod container;
mod enricher;
mod fastmap;
mod file_drop;
mod filter;
mod follower;
mod history;
mod host_tamper;
mod inject;
mod json;
mod line;
mod modes;
mod module_load;
mod module_sig;
mod detect;
mod dns_enc;
mod sockcall;
mod openhow;
mod output;
mod procfs;
mod state;
mod tables;
mod tamper;
mod tty;
mod wait;
mod web_exec;
#[cfg(test)]
mod test_corpus;

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::time::Instant;
use auditd_modular::{install_reload_signal, install_signals, reload_pending, stop_signal, take_reload};
use serde_json::Value;
use crate::cli::parse_args;
use crate::enricher::{Enricher, Res};
use crate::filter::{config_report, load_config, start_text};
use crate::follower::Follower;
use crate::line::finish;
use crate::modes::{classify_mode, config_check_mode, dry_run_mode, explain_mode, watch_rules_mode};
use crate::output::{alert, RotatingWriter};
use crate::state::State;
use crate::tables::known_eventids;
use crate::wait::Waiter;

const SAVE_EVERY: f64 = 30.0; // new command lines and the read position (state.rs)
const CONFIG_REPORT_EVERY: f64 = 3600.0; // config counters (docs/config.md section 9)

/// The text of an ALERT input_lost record.
fn input_lost_text(why: &str, n: u64, input: &str) -> String {
    let what = match why {
        "partial" => "the saved position was inside a line: the input file is not the one it was saved for (inode \
                      reused); the rest of that line was skipped",
        "restart" => "the saved position or file is not usable: reading restarted at the oldest file of the input, \
                      so events may repeat",
        _ => "Laurel rotated away log files before they were read; events are missing: docs/design.md, Log storage",
    };
    format!("ALERT input_lost reason={} count={} input={} ({})", why, n, input, what)
}

fn main() {
    // Our process name starts with "auditd-modular-": a "pkill -HUP auditd" without -x must not kill us
    auditd_modular::version_flag("auditd-modular-enrich");
    auditd_modular::small_heap();
    let a = parse_args();
    if a.classify {
        return classify_mode();
    }
    if let Some(p) = &a.watch_rules {
        watch_rules_mode(p);
    }
    if let Some(p) = &a.config_check {
        config_check_mode(p);
    }
    if let Some(p) = &a.dry_run {
        dry_run_mode(p, &a.input, a.samples);
    }
    if a.explain {
        return explain_mode(a.rule);
    }
    install_signals();
    install_reload_signal();
    if !a.once {
        alert(&start_text(&a.config));
    }
    let known = known_eventids();
    let mut tun = load_config(&a.config, &known, None, a.once);
    let mut last_report = Instant::now();
    let mut en = Enricher::new(a.cache_entries, a.cache_mb, a.proc_max_age);
    let (mut state, ino, offset) = State::load(&a.state, a.state_entries, &mut en.cache);
    let first_run = ino.is_none();
    let mut src = match Follower::new(&a.input, ino, offset, state.rebooted) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("enrich: cannot read {}: {}", a.input, e);
            std::process::exit(1);
        }
    };
    let mut out = match RotatingWriter::new(&a.output, a.size, a.generations) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("enrich: cannot write {}: {}", a.output, e);
            std::process::exit(1);
        }
    };
    if first_run && !a.once {
        // First start: learn the command lines already logged (rotated files oldest first), but do not copy old
        // events (the SIEM has them)
        let learn = |en: &mut Enricher, ln: &[u8]| {
            if let Res::Slow = en.enrich_line(ln, &[], None) {
                if let Ok(Value::Object(mut ev)) = serde_json::from_slice::<Value>(ln) {
                    en.enrich(&mut ev);
                }
            }
        };
        en.learning = true; // the old events are not written: their files are not read (EventID 29)
        for i in (1..=a.generations).rev() {
            if let Ok(f) = File::open(format!("{}.{}", a.input, i)) {
                for ln in BufReader::new(f).split(b'\n').map_while(Result::ok) {
                    learn(&mut en, &ln);
                }
            }
        }
        src.lines(|ln| {
            learn(&mut en, ln);
            true
        });
        en.learning = false;
        eprintln!("enrich: first start, learned {} command lines from {}", en.cache.d.len(), a.input);
    }

    let mut lost_n = 0u64;
    let mut lost_why = "behind";
    let mut lost_t: Option<Instant> = None;
    let mut last_save = Instant::now();
    let mut save = |en: &mut Enricher, out: &mut RotatingWriter, src: &Follower, stop: bool| {
        let at = src.position();
        if state.at == Some(at) && !stop {
            return; // no line was read since the last save, so none was written
        }
        // a failed write must not be followed by a saved position: that would skip the lines not written
        if let Err(e) = out.sync() {
            eprintln!("enrich: cannot write {}: {}", a.output, e);
            std::process::exit(1);
        }
        state.save(&mut en.cache, at, src.in_ram(), stop);
    };
    if first_run && !a.once {
        // a crash in the next 30 s would make the next start a first one again, which skips the events of the meantime
        save(&mut en, &mut out, &src, false);
    }
    let mut line_out = Vec::with_capacity(1 << 16);
    // config: fast-path lines parsed, dropped, marked, protected (added to the stats at stop)
    let mut tstat = [0u64; 4];
    let mut wait = Waiter::new();
    loop {
        let mut n = 0u64;
        let mut werr = None;
        src.lines_and_next(|ln, next| {
            n += 1;
            if finish(&mut en, tun.as_mut(), ln, next, a.slow, &mut tstat, &mut line_out) {
                line_out.push(b'\n');
                if let Err(e) = out.write(&line_out) {
                    werr = Some(e);
                    return false;
                }
            }
            stop_signal() == 0 && !reload_pending()
        });
        if let Some(e) = werr {
            eprintln!("enrich: cannot write {}: {}", a.output, e);
            std::process::exit(1);
        }
        if n > 0 {
            if let Err(e) = out.flush() {
                eprintln!("enrich: cannot write {}: {}", a.output, e);
                std::process::exit(1);
            }
        }
        for why in std::mem::take(&mut src.lost) {
            // rate-limited: one record per 10 s, with the number of losses since the last one
            lost_n += 1;
            lost_why = why;
            if lost_t.map_or(true, |t| t.elapsed().as_secs_f64() >= 10.0) {
                alert(&input_lost_text(why, lost_n, &a.input));
                lost_n = 0;
                lost_t = Some(Instant::now());
            }
        }
        // losses held back by the rate limit are reported once the 10 s are over, not only at the next loss
        if lost_n > 0 && lost_t.map_or(false, |t| t.elapsed().as_secs_f64() >= 10.0) {
            alert(&input_lost_text(lost_why, lost_n, &a.input));
            lost_n = 0;
            lost_t = Some(Instant::now());
        }
        if last_save.elapsed().as_secs_f64() >= SAVE_EVERY {
            save(&mut en, &mut out, &src, false);
            last_save = Instant::now();
        }
        if take_reload() {
            // between two lines: counters of the old rules first; a file that cannot be used keeps the old rules
            config_report(&mut tun, a.once);
            tun = load_config(&a.config, &known, tun.take(), a.once);
            last_report = Instant::now();
        }
        if last_report.elapsed().as_secs_f64() >= CONFIG_REPORT_EVERY {
            config_report(&mut tun, a.once);
            last_report = Instant::now();
        }
        if a.once || stop_signal() != 0 {
            break;
        }
        if n > 0 {
            wait.found();
        } else {
            // in time for the next save, the next report and a loss that the rate limit holds back
            let held = lost_t.filter(|_| lost_n > 0).map_or(SAVE_EVERY, |t| 10.0 - t.elapsed().as_secs_f64());
            let save = SAVE_EVERY - last_save.elapsed().as_secs_f64();
            wait.idle(&a.input, held.min(save).min(CONFIG_REPORT_EVERY - last_report.elapsed().as_secs_f64()));
        }
    }
    save(&mut en, &mut out, &src, true);
    config_report(&mut tun, a.once);
    for (k, v) in ["config_parse", "config_drop", "config_mark", "config_protected"].iter().zip(tstat) {
        if v > 0 {
            en.stats.insert(k.to_string(), v);
        }
    }
    eprintln!("enrich: stopped; {:?}; cache: {} entries, {} bytes accounted", en.stats, en.cache.d.len(), en.cache.bytes);
}
