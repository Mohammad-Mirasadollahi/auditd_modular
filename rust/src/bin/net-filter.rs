//! auditd-modular-net-filter: generates 49-network-trusted.rules, the network trusted list of this host
//! (docs/network.md).
//!
//! Reads auditd/network-trusted.conf (shipped; --shipped PATH) and /etc/auditd-modular/network-trusted.conf (this
//! host's additions) and writes, for every listed program that exists on this host:
//!   - "never" rules that drop its outbound connections and datagrams (EventID 3) when it runs as a system
//!     service (auid unset) under the listed user, exactly that file (-F exe);
//!   - a write/attribute watch and link/linkat rules on the path, key tactic_evasion_net_filter (DET-081): a
//!     hardlink of the file would be trusted too, a replaced file would be trusted at the next generation.
//! Generic tools that can connect anywhere are refused.
//!
//! With --config FILE (hosts with the enricher, docs/config.md section 15) the config file drops the trusted
//! programs' connections, and the list comes from it: every program named (is/in on SYSCALL.exe or
//! EVENT.Process.Image) in a drop rule on EventID 3 or 125 gets the DET-081 watch and link rules, and no "never"
//! rule is written. Programs under /snap are on read-only images and get no watch.
//!
//! Usage: auditd-modular-net-filter [--shipped PATH]            print the rules
//!        auditd-modular-net-filter [--shipped PATH] --apply    write /etc/audit/rules.d/49-network-trusted.rules
//!        auditd-modular-net-filter --config FILE [--apply]     the DET-081 rules for the config file's programs
//! Re-run after installing or upgrading a listed program (for example a snap refresh), then augenrules --load.
//! Sources: glob(3) https://man7.org/linux/man-pages/man3/glob.3.html, getpwnam(3), access(2)

use std::collections::HashSet;
use std::ffi::{CStr, CString};
use std::os::unix::fs::PermissionsExt;

const OUT: &str = "/etc/audit/rules.d/49-network-trusted.rules";
const HOST_LIST: &str = "/etc/auditd-modular/network-trusted.conf";
const KEY: &str = "tactic_evasion_net_filter";
const NET_B64: &str = "connect,sendto,sendmsg,sendmmsg";
const NET_B32: &str = "connect,sendto,sendmsg,sendmmsg,socketcall";
// Programs that can connect anywhere for anyone: never trusted (docs/network.md); one list with the config file's
// warning
fn refused(path: &str) -> bool {
    auditd_modular::config::generic_tool(path)
}

/// A path auditctl can take as one word of a rule line (it splits lines at whitespace).
fn rule_word(path: &str) -> bool {
    !path.is_empty() && !path.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn watch_rules(out: &mut Vec<String>, real: &str) {
    out.push(format!("-w {} -p wa -k {}", real, KEY));
    out.push(format!("-a always,exit -F arch=b64 -S link,linkat -F path={} -k {}", real, KEY));
    out.push(format!("-a always,exit -F arch=b32 -S link,linkat -F path={} -k {}", real, KEY));
}

/// --config FILE: DET-081 rules for the programs the config file trusts (no "never" rule).
fn from_config(file: &str, out: &mut Vec<String>, notes: &mut Vec<String>) -> usize {
    let t = match auditd_modular::config::load(file, &auditd_modular::config::known_eventids()) {
        Ok(Some(t)) => t,
        Ok(None) => {
            notes.push(format!("no config file {}: no trusted program", file));
            return 0;
        }
        Err(e) => {
            eprintln!("{} has problems (auditd-modular-enrich --config-check {}):\n{}", file, file, e);
            std::process::exit(1);
        }
    };
    let mut n = 0;
    let mut seen = HashSet::new();
    for p in t.trusted_programs() {
        if p.starts_with("/snap/") {
            continue; // read-only squashfs images
        }
        let real = std::fs::canonicalize(&p).map(|x| x.to_string_lossy().into_owned()).unwrap_or(p.clone());
        if !std::fs::metadata(&real).map(|m| m.is_file()).unwrap_or(false) || !seen.insert(real.clone()) {
            continue; // not installed on this host
        }
        if !rule_word(&real) {
            notes.push(format!("skipped {}: a path with a space or control character cannot be written in an audit \
                                rule; its connections are still dropped by the config file, but it gets no DET-081 watch", real));
            continue;
        }
        out.push(format!("# {} (trusted by the config file)", real));
        watch_rules(out, &real);
        out.push(String::new());
        n += 1;
    }
    n
}

fn uid_of(users: &str) -> Option<u32> {
    for u in users.split('|') {
        if u == "root" {
            return Some(0);
        }
        let c = CString::new(u).ok()?;
        let pw = unsafe { libc::getpwnam(c.as_ptr()) };
        if !pw.is_null() {
            return Some(unsafe { (*pw).pw_uid });
        }
    }
    None
}

/// Existing paths matching a shell pattern, sorted (glob(3); a leading "." must be matched explicitly).
fn glob(pattern: &str) -> Vec<String> {
    let c = match CString::new(pattern) {
        Ok(c) => c,
        Err(_) => return vec![],
    };
    let mut g: libc::glob_t = unsafe { std::mem::zeroed() };
    let mut out = Vec::new();
    if unsafe { libc::glob(c.as_ptr(), 0, None, &mut g) } == 0 {
        for i in 0..g.gl_pathc {
            let p = unsafe { CStr::from_ptr(*g.gl_pathv.add(i)) };
            out.push(p.to_string_lossy().into_owned());
        }
    }
    unsafe { libc::globfree(&mut g) };
    out.sort();
    out
}

fn executable(p: &str) -> bool {
    CString::new(p).map(|c| unsafe { libc::access(c.as_ptr(), libc::X_OK) } == 0).unwrap_or(false)
}

fn main() {
    auditd_modular::version_flag("auditd-modular-net-filter");
    let args: Vec<String> = std::env::args().collect();
    let apply = args.iter().any(|a| a == "--apply");
    let shipped = args.iter().position(|a| a == "--shipped").and_then(|i| args.get(i + 1).cloned()).unwrap_or_else(|| {
        // rust/target/release/<binary> -> <repo>/auditd/network-trusted.conf
        std::env::current_exe().ok().and_then(|e| e.ancestors().nth(4).map(|r| r.join("auditd/network-trusted.conf")))
            .map(|p| p.to_string_lossy().into_owned()).unwrap_or_default()
    });
    let mut out: Vec<String> = vec![
        "## 49-network-trusted.rules - generated by auditd-modular-net-filter from auditd/network-trusted.conf".into(),
        "## and /etc/auditd-modular/network-trusted.conf; do not edit (docs/network.md). Must sort before 50.".into(),
        "## Connections of these programs are dropped only when: exactly this file (exe), started by a service".into(),
        "## (auid unset) and run as the listed user (uid). Changing or hardlinking a listed file is DET-081.".into(),
        String::new(),
    ];
    let mut notes = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let config = args.iter().position(|a| a == "--config").and_then(|i| args.get(i + 1).cloned());
    let mut n_config = 0;
    if let Some(file) = &config {
        out.truncate(0);
        out.extend([
            "## 49-network-trusted.rules - generated by auditd-modular-net-filter from the config file".to_string(),
            format!("## {}; do not edit (docs/config.md section 15). The config file drops these programs'", file),
            "## connections; changing or hardlinking one of them is DET-081. No \"never\" rule: nothing is dropped here.".into(),
            String::new(),
        ]);
        n_config = from_config(file, &mut out, &mut notes);
        if std::path::Path::new(HOST_LIST).exists() {
            notes.push(format!("NOTE {} is not used on a host with the enricher: write its programs as rules of {} \
                                (docs/config.md section 15)", HOST_LIST, file));
        }
    }
    let lists: &[&str] = if config.is_some() { &[] } else { &[shipped.as_str(), HOST_LIST] };
    for &lst in lists {
        let text = match std::fs::metadata(lst) {
            Ok(m) if m.is_file() => match std::fs::read_to_string(lst) {
                Ok(t) => t,
                Err(e) => {
                    // an unreadable list must not become an empty one (--apply would write a file without rules)
                    eprintln!("{}: {}", lst, e);
                    std::process::exit(1);
                }
            },
            _ => continue,
        };
        for (i, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let where_ = format!("{}:{}", lst, i + 1);
            let mut parts = line.splitn(2, char::is_whitespace);
            let pattern = parts.next().unwrap_or("");
            let rest = parts.next().unwrap_or("").trim_start();
            let mut rp = rest.splitn(2, char::is_whitespace);
            let users = rp.next().unwrap_or("");
            let reason = rp.next().unwrap_or("").trim();
            if users.is_empty() {
                notes.push(format!("skipped {}: need: path user(s) [reason]", where_));
                continue;
            }
            if !pattern.starts_with('/') {
                notes.push(format!("skipped {}: {} is not an absolute path", where_, pattern));
                continue;
            }
            let uid = match uid_of(users) {
                Some(u) => u,
                None => {
                    if !glob(pattern).is_empty() {
                        notes.push(format!("skipped {}: none of the users {} exists", where_, users));
                    }
                    continue;
                }
            };
            for path in glob(pattern) {
                let real = std::fs::canonicalize(&path).map(|p| p.to_string_lossy().into_owned()).unwrap_or(path.clone());
                if refused(&real) || refused(&path) {
                    notes.push(format!("REFUSED {}: {} can connect anywhere for anyone (docs/network.md)", where_, real));
                    continue;
                }
                let is_file = std::fs::metadata(&real).map(|m| m.is_file()).unwrap_or(false);
                if !is_file || !executable(&real) || seen.contains(&real) {
                    continue;
                }
                if !rule_word(&real) {
                    notes.push(format!("skipped {}: {}: a path with a space or control character cannot be written \
                                        in an audit rule", where_, real));
                    continue;
                }
                seen.insert(real.clone());
                out.push(format!("# {} ({}, uid {})", real, if reason.is_empty() { "no reason given" } else { reason }, uid));
                out.push(format!("-a never,exit -F arch=b64 -S {} -F exe={} -F auid=unset -F uid={}", NET_B64, real, uid));
                out.push(format!("-a never,exit -F arch=b32 -S {} -F exe={} -F auid=unset -F uid={}", NET_B32, real, uid));
                watch_rules(&mut out, &real);
                out.push(String::new());
            }
        }
    }
    let text = out.join("\n");
    for n in &notes {
        eprintln!("{}", n);
    }
    if apply {
        let tmp = format!("{}.tmp", OUT);
        if let Err(e) = std::fs::write(&tmp, &text)
            .and_then(|_| std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o640)))
            .and_then(|_| std::fs::rename(&tmp, OUT)) {
            eprintln!("cannot write {}: {}", OUT, e);
            std::process::exit(1);
        }
        println!("written: {} ({} programs)", OUT, seen.len() + n_config);
    } else {
        println!("{}", text);
    }
}
