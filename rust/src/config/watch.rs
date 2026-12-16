//! [[watch]] entries (section 22): parsing, kernel rules and checks against the host's rules.

use std::collections::HashMap;
use super::{Config, MAX_WATCHES, project_keys, Watch, WATCH_RULES};
use super::problems::{did_you_mean, keys, Problems, with};
use super::rule::valid_name;

/// The [[watch]] entries (section 22); problems go to `pr`, warnings that need no host to `warnings`.
pub(crate) fn parse_watches(root: &toml::Table, pr: &mut Problems, warnings: &mut Vec<String>) -> Vec<Watch> {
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
