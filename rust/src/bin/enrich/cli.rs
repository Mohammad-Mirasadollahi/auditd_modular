//! Command-line options.

use auditd_modular::config;

pub(crate) struct Args {
    pub(crate) input: String,
    pub(crate) output: String,
    pub(crate) state: String,
    pub(crate) size: u64,
    pub(crate) generations: u32,
    pub(crate) cache_entries: usize,
    pub(crate) cache_mb: usize,
    pub(crate) state_entries: usize,
    pub(crate) proc_max_age: f64,
    pub(crate) once: bool,
    pub(crate) slow: bool,
    pub(crate) classify: bool,
    pub(crate) config: String,
    pub(crate) config_check: Option<String>,
    pub(crate) watch_rules: Option<String>,
    pub(crate) dry_run: Option<String>,
    pub(crate) samples: usize,
    pub(crate) explain: bool,
    pub(crate) rule: bool,
}

pub(crate) fn parse_args() -> Args {
    parse(std::env::args().skip(1).collect())
}

fn parse(v: Vec<String>) -> Args {
    // The cache holds as many command lines as the saved file, so a restart knows all of them. Events name processes that were
    // used lately: of 170 525 references in half an hour of log (13 769 program starts) the furthest went back to the 5 695th
    // last used (docs/performance.md). A process that is no longer here gets its command line from /proc while it lives.
    let mut a = Args { input: "/var/log/laurel/audit.log".into(), output: "/var/log/auditd-modular/audit.log".into(),
                       state: "/var/lib/auditd-modular-enrich/state.json".into(), size: 50_000_000, generations: 10,
                       cache_entries: 20_000, cache_mb: 48, state_entries: 20_000, proc_max_age: 10.0, once: false,
                       slow: false, classify: false, config: config::DEFAULT_PATH.into(), config_check: None,
                       watch_rules: None,
                       dry_run: None, samples: 3, explain: false, rule: false };
    let mut i = 0;
    let usage = "usage: auditd-modular-enrich [--input F] [--output F] [--state F] [--size N] [--generations N] \
                 [--cache-entries N] [--cache-mb N] [--state-entries N] [--proc-max-age S] [--once] [--slow] [--classify] \
                 [--config FILE|none]\n       auditd-modular-enrich --config-check [FILE]\n       \
                 auditd-modular-enrich --config-watch-rules [FILE]\n       \
                 auditd-modular-enrich --config-dry-run FILE --input LOG [--samples N]\n       \
                 auditd-modular-enrich --explain [--rule]   (event lines on stdin)\n       \
                 auditd-modular-enrich --version";
    while i < v.len() {
        let (k, inline) = match v[i].split_once('=') {
            Some((k, x)) if k.starts_with("--") => (k.to_string(), Some(x.to_string())),
            _ => (v[i].clone(), None),
        };
        let mut val = || -> String {
            if let Some(x) = &inline {
                return x.clone();
            }
            i += 1;
            v.get(i).cloned().unwrap_or_else(|| {
                eprintln!("{}\n{}: expected one argument", usage, k);
                std::process::exit(2)
            })
        };
        // a number: finite and not negative (a cast would turn -1 into 0 and 1e30 into the largest value)
        let num = |s: String| -> f64 {
            match s.trim().parse::<f64>() {
                Ok(x) if x.is_finite() && x >= 0.0 && x <= 1e15 => x,
                _ => {
                    eprintln!("{}\n{}: invalid value: {} (a number, 0 or more)", usage, k, s);
                    std::process::exit(2)
                }
            }
        };
        // a whole number
        let int = |s: String| -> u64 {
            let x = num(s.clone());
            if x.fract() != 0.0 {
                eprintln!("{}\n{}: invalid value: {} (a whole number)", usage, k, s);
                std::process::exit(2)
            }
            x as u64
        };
        // options without a value take none (--slow=false would have turned the option on)
        if inline.is_some() && matches!(k.as_str(), "--once" | "--slow" | "--classify" | "--explain" | "--rule" | "-h" | "--help") {
            eprintln!("{}\n{}: takes no value", usage, k);
            std::process::exit(2)
        }
        match k.as_str() {
            "--input" => a.input = val(),
            "--output" => a.output = val(),
            "--state" => a.state = val(),
            "--size" => a.size = int(val()),
            "--generations" => a.generations = int(val()).min(1000) as u32,
            "--cache-entries" => a.cache_entries = int(val()) as usize,
            // MB: kept below the size where << 20 would wrap
            "--cache-mb" => a.cache_mb = int(val()).min(1 << 30) as usize,
            "--state-entries" => a.state_entries = int(val()) as usize,
            "--proc-max-age" => a.proc_max_age = num(val()),
            "--once" => a.once = true,
            "--slow" => a.slow = true,
            "--classify" => a.classify = true,
            "--config" => a.config = val(),
            "--config-check" => {
                // the file is optional: the next argument, unless it is another option
                a.config_check = Some(match &inline {
                    Some(x) => x.clone(),
                    None if v.get(i + 1).is_some_and(|x| !x.starts_with("--")) => {
                        i += 1;
                        v[i].clone()
                    }
                    None => config::DEFAULT_PATH.into(),
                })
            }
            "--config-watch-rules" => {
                a.watch_rules = Some(match &inline {
                    Some(x) => x.clone(),
                    None if v.get(i + 1).is_some_and(|x| !x.starts_with("--")) => {
                        i += 1;
                        v[i].clone()
                    }
                    None => config::DEFAULT_PATH.into(),
                })
            }
            "--config-dry-run" => a.dry_run = Some(val()),
            "--samples" => a.samples = int(val()) as usize,
            "--explain" => a.explain = true,
            "--rule" => a.rule = true,
            "-h" | "--help" => {
                println!("{}", usage);
                std::process::exit(0)
            }
            other => {
                eprintln!("{}\nunrecognized argument: {}", usage, other);
                std::process::exit(2)
            }
        }
        i += 1;
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::argv_cache::ArgvCache;

    /// The default limits of the cache: 20 000 command lines of 500 bytes fit (their mean size on a server is that), more do not.
    #[test]
    fn the_cache_is_as_large_as_the_saved_file() {
        let a = parse(vec![]);
        let mut c = ArgvCache::new(a.cache_entries, a.cache_mb << 20);
        for i in 0..a.state_entries + 100 {
            c.put(&format!("1.0:{}", i), vec!["/usr/bin/program".into(), "x".repeat(484)], "exec");
            c.fragment(&format!("1.0:{}", i));
        }
        assert_eq!(c.d.len(), a.state_entries);
        assert!(c.bytes < 48 << 20);
        assert_eq!(parse(vec!["--cache-mb=7".into(), "--cache-entries".into(), "9".into()]).cache_mb, 7);
    }
}
