//! Accounts and services that pass for others, in the files that define them. Looked at every ten seconds, when they changed.
//!
//! ACCOUNT signs=second_root|look_alike|system_shell|hidden_greeter name=.. uid=.. [like=..]
//! SERVICE signs=look_alike|official_name|same_description unit=.. [like=..] [runs=..]
//! What the host has when the watcher starts is told as well, but for shells of system accounts: some packages give them one.
//! Sources: T1036.010 https://attack.mitre.org/techniques/T1036/010/, T1564.002 https://attack.mitre.org/techniques/T1564/002/, passwd(5)
//! https://man7.org/linux/man-pages/man5/passwd.5.html, login.defs(5) (SYS_UID_MAX) https://man7.org/linux/man-pages/man5/login.defs.5.html,
//! AccountsService https://www.freedesktop.org/wiki/Software/AccountsService/, T1036.004 https://attack.mitre.org/techniques/T1036/004/,
//! systemd.unit(5) https://man7.org/linux/man-pages/man5/systemd.unit.5.html.

use std::collections::{HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use auditd_modular::package::Packages;
use auditd_modular::process::text;
use crate::names::similar;
use crate::output::Told;

const SYS_UID_MAX: u32 = 999;
const GREETER: &str = "/var/lib/AccountsService/users";
const UNITS: &[&str] = &["/etc/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system", "/run/systemd/system"];

#[derive(Clone, Debug, PartialEq)]
struct Account {
    name: String,
    uid: u32,
    shell: bool,
}

/// The accounts of passwd(5). An empty shell field is /bin/sh.
fn accounts(t: &str) -> Vec<Account> {
    t.lines().filter_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        let sh = f.get(6)?.trim();
        Some(Account { name: f[0].into(), uid: f[2].parse().ok()?, shell: !["nologin", "false", "sync", "halt", "shutdown", "true"].contains(&sh.rsplit('/').next().unwrap_or("")) })
    }).collect()
}

/// (signs, name, uid, the name it resembles)
fn odd_accounts(all: &[Account], before: Option<&HashMap<String, Account>>, hidden: impl Fn(&str) -> bool) -> Vec<(Vec<&'static str>, Account, Option<String>)> {
    all.iter().filter_map(|a| {
        let mut signs = Vec::new();
        if a.uid == 0 && a.name != "root" {
            signs.push("second_root");
        }
        // of two that look alike, the one made later: below the other in the file
        let like = all.iter().take_while(|b| b.name != a.name).find(|b| similar(&a.name, &b.name)).map(|b| b.name.clone()).filter(|_| a.uid > SYS_UID_MAX || a.shell);
        if like.is_some() {
            signs.push("look_alike");
        }
        if a.shell && (1..=SYS_UID_MAX).contains(&a.uid) && before.map_or(false, |b| b.get(&a.name).map_or(true, |o| !o.shell)) {
            signs.push("system_shell");
        }
        if a.uid > SYS_UID_MAX && a.shell && hidden(&a.name) {
            signs.push("hidden_greeter");
        }
        (!signs.is_empty()).then(|| (signs, a.clone(), like))
    }).collect()
}

fn setting<'a>(t: &'a str, key: &str) -> Option<&'a str> {
    t.lines().find_map(|l| l.trim().strip_prefix(key)?.trim_start().strip_prefix('=')).map(|v| v.trim())
}

/// The program of an ExecStart line, without the characters that systemd.service(5) lets stand before it.
fn started(t: &str) -> Option<String> {
    Some(setting(t, "ExecStart")?.trim_start_matches(|c| "-@:+!".contains(c)).split_whitespace().next()?.trim_matches('"').to_string())
}

/// What a unit file that no package has claims to be, compared with those of packages: (name, description).
fn odd_unit(name: &str, t: &str, packaged: &[(String, String)]) -> (Vec<&'static str>, Option<String>) {
    let stem = |n: &str| n.rsplit_once('.').map_or(n, |x| x.0).to_string();
    let me = stem(name);
    let mut signs = Vec::new();
    let mut like = packaged.iter().map(|p| stem(&p.0)).find(|p| similar(&me, p));
    if like.is_some() {
        signs.push("look_alike");
    }
    if ["systemd-", "dbus-", "polkit", "udev", "kernel-", "initramfs"].iter().any(|p| me.starts_with(p)) {
        signs.push("official_name");
    }
    let d = setting(t, "Description").unwrap_or("");
    if d.len() > 5 {
        if let Some(p) = packaged.iter().find(|p| p.1 == d && stem(&p.0) != me) {
            signs.push("same_description");
            like = like.or(Some(stem(&p.0)));
        }
    }
    (signs, like)
}

type State = Vec<Option<(u64, i64, i64)>>;

fn state(paths: &[&str]) -> State {
    paths.iter().map(|p| std::fs::metadata(p).ok().map(|m| (m.ino(), m.mtime(), m.mtime_nsec()))).collect()
}

#[derive(Default)]
pub(crate) struct Impostors {
    told: Told,
    passwd: State,
    before: Option<HashMap<String, Account>>,
    units: State,
    /// unit files looked at: (inode, change time)
    seen: HashSet<(u64, i64, i64)>,
    looks: u64,
}

impl Impostors {
    pub(crate) fn look(&mut self, packages: &mut Packages) -> Vec<String> {
        let mut out = Vec::new();
        let now = state(&["/etc/passwd", GREETER]);
        if now != self.passwd {
            self.passwd = now;
            out.extend(self.people());
        }
        // a unit written over in place does not change its directory
        let now = state(UNITS);
        self.looks += 1;
        if now != self.units || self.looks % 6 == 0 {
            self.units = now;
            out.extend(self.services(packages));
        }
        out
    }

    fn people(&mut self) -> Vec<String> {
        let all = accounts(&String::from_utf8_lossy(&std::fs::read("/etc/passwd").unwrap_or_default()));
        let hidden = |n: &str| std::fs::read_to_string(format!("{}/{}", GREETER, n)).map_or(false, |t| setting(&t, "SystemAccount") == Some("true"));
        let found = odd_accounts(&all, self.before.as_ref(), hidden);
        self.before = Some(all.into_iter().map(|a| (a.name.clone(), a)).collect());
        found.into_iter().filter(|(s, a, _)| self.told.first(format!("account {} {} {}", s.join(","), a.name, a.uid))).map(|(s, a, like)| {
            let like = like.map_or(String::new(), |l| format!(" like={}", text(l.as_bytes())));
            format!("ACCOUNT signs={} uid={} name={}{}", s.join(","), a.uid, text(a.name.as_bytes()), like)
        }).collect()
    }

    fn services(&mut self, packages: &mut Packages) -> Vec<String> {
        let read = |path: &str| std::fs::read(path).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
        // "/lib" is a link to "/usr/lib" on most hosts
        let mut dirs: Vec<_> = UNITS.iter().filter_map(|d| Some((*d, std::fs::canonicalize(d).ok()?))).collect();
        dirs.dedup_by(|a, b| a.1 == b.1);
        let (mut known, mut others) = (Vec::new(), Vec::new());
        for e in dirs.iter().flat_map(|d| std::fs::read_dir(d.0).into_iter().flatten().flatten()) {
            let (path, name) = (e.path().to_string_lossy().into_owned(), e.file_name().to_string_lossy().into_owned());
            // a link enables a unit that is looked at in its own place
            if !e.file_type().map_or(false, |t| t.is_file()) || !(name.ends_with(".service") || name.ends_with(".timer") || name.ends_with(".socket")) {
                continue;
            }
            if packages.has(&path) == Some(true) {
                known.push((path, name));
                continue;
            }
            let Ok(m) = e.metadata() else { continue };
            if self.seen.insert((m.ino(), m.ctime(), m.ctime_nsec())) {
                others.push((read(&path), path, name));
            }
        }
        // what the packages' units say of themselves is read only to compare one that is new
        if others.is_empty() {
            return Vec::new();
        }
        let packaged: Vec<_> = known.into_iter().map(|(path, name)| (name, setting(&read(&path), "Description").unwrap_or("").to_string())).collect();
        let mut out = Vec::new();
        for (t, path, name) in others {
            let runs = started(&t);
            let (signs, like) = odd_unit(&name, &t, &packaged);
            // a snap or the installer of a package makes units for the package's own program
            if signs.is_empty() || name.starts_with("snap.") || runs.as_deref().map_or(false, |r| signs == ["official_name"] && packages.has(r) == Some(true)) {
                continue;
            }
            if self.told.first(format!("unit {} {}", path, signs.join(","))) {
                let f = |k: &str, v: Option<String>| v.map_or(String::new(), |v| format!(" {}={}", k, text(v.as_bytes())));
                out.push(format!("SERVICE signs={} unit={}{}{}", signs.join(","), text(path.as_bytes()), f("like", like), f("runs", runs)));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn people() {
        let a = accounts("root:x:0:0:root:/root:/bin/bash\npostgres:x:111:113::/var/lib/postgresql:/bin/bash\nbackup:x:34:34::/x:/usr/sbin/nologin\ntoor:x:0:0::/root:/bin/sh\nposgres:x:1005:1::/h:/bin/bash\nweb1:x:1006:1::/h:/bin/sh\nweb2:x:1007:1::/h:\nbad line\n");
        let f = |b: Option<&HashMap<String, Account>>, h: &str| odd_accounts(&a, b, |n| n == h).into_iter().map(|(s, a, l)| (s.join(","), a.name, l)).collect::<Vec<_>>();
        let two = vec![("second_root".to_string(), "toor".to_string(), None), ("look_alike".to_string(), "posgres".to_string(), Some("postgres".to_string()))];
        assert_eq!(f(None, ""), two);
        let mut before: HashMap<_, _> = a.iter().map(|x| (x.name.clone(), x.clone())).collect();
        assert_eq!(f(Some(&before), ""), two);
        before.get_mut("postgres").unwrap().shell = false; // it got a shell since
        assert_eq!(f(Some(&before), "web2").iter().map(|x| x.0.as_str()).collect::<Vec<_>>(), ["system_shell", "second_root", "look_alike", "hidden_greeter"]);
    }

    #[test]
    fn units() {
        let p = vec![("systemd-networkd.service".to_string(), "Network Configuration".to_string()), ("cron.service".to_string(), "Regular background program processing daemon".to_string())];
        let f = |n: &str, t: &str| odd_unit(n, t, &p);
        assert_eq!(f("systemd-netw0rkd.service", ""), (vec!["look_alike", "official_name"], Some("systemd-networkd".to_string())));
        assert_eq!(f("crond.service", "").0, ["look_alike"]);
        assert_eq!(f("x.service", "[Unit]\nDescription = Network Configuration\n"), (vec!["same_description"], Some("systemd-networkd".to_string())));
        assert!(f("backup-job.service", "Description=Nightly backup").0.is_empty() && f("systemd-networkd.service", "").0 == ["official_name"]);
        assert_eq!(started("[Service]\nExecStart=-/usr/local/bin/x --a\n").as_deref(), Some("/usr/local/bin/x"));
    }
}
