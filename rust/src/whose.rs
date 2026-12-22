//! Whose program a process runs: one of an installed package, one of a list, or neither. The name alone never answers: the file
//! that runs is compared with the host's own file at that path.

use crate::package::Packages;
use crate::process::{id_of, Proc};
use crate::program::{program, ran, INTERPRETERS, SHELLS};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Whose {
    /// of the watcher's list, or --ignore
    Known,
    Packaged,
    /// a packaged shell without a script: what it does itself (`while read ... < /proc/net/tcp`), someone typed or passed to it
    Shell,
    /// a program, script or inline code of no package
    Foreign,
}

impl Whose {
    pub fn name(self) -> &'static str {
        match self {
            Whose::Known | Whose::Packaged => "packaged",
            Whose::Shell => "shell",
            Whose::Foreign => "foreign",
        }
    }
}

/// A path that ends with "/" or "-" is the start of several.
pub fn listed(path: &str, known: &[&[&str]], ignore: &[String]) -> bool {
    known.iter().flat_map(|k| k.iter().copied()).chain(ignore.iter().map(|s| s.as_str()))
        .any(|k| if k.ends_with('/') || k.ends_with('-') { path.starts_with(k) } else { path == k })
}

pub fn whose(p: &Proc, packages: &mut Packages, known: &[&[&str]], ignore: &[String]) -> Whose {
    let Ok(path) = std::str::from_utf8(&p.exe) else { return Whose::Foreign };
    // the path as a mount namespace has it: a container's /usr/bin/ps, or a file mounted over it, is another file
    // (a process that is ending has given its program file up already, but not its root: its path has to do)
    let other = p.live && p.file.is_some() && id_of(path) != p.file && !path.ends_with(" (deleted)");
    if listed(path, known, ignore) && !other {
        return Whose::Known;
    }
    if path.is_empty() {
        return Whose::Packaged; // gone, and nothing says what it was: a kernel thread's child, or older than the watcher
    }
    if !path.starts_with('/') {
        return Whose::Foreign; // gone, started as ./tool: an installed program is found through PATH, by its full path
    }
    let r = ran(path, &p.argv, p.cwd.as_deref(), "");
    if other {
        if id_of(&format!("/proc/{}/root", p.pid)) == id_of("/") {
            return Whose::Foreign; // the host's own tree, with another file at this path
        }
        // a container: its packages are not known here, its directories have to do
        let system = ["/usr/bin/", "/usr/sbin/", "/usr/lib", "/bin/", "/sbin/", "/lib"].iter().any(|d| r.path.starts_with(d));
        return if system && r.kind != "inline" && r.kind != "stdin" { Whose::Packaged } else { Whose::Foreign };
    }
    let name = program(path, p.argv.first().map_or("", |a| a.as_str()));
    if !p.live && p.argv.is_empty() && (SHELLS.contains(&name) || INTERPRETERS.contains(&name)) {
        return Whose::Shell; // which script is not known here; the enricher's exec event says it
    }
    match packages.ran(&r) {
        Some(false) => Whose::Foreign,
        _ if SHELLS.contains(&name) && r.kind == "file" => Whose::Shell,
        _ => Whose::Packaged,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists() {
        let k: &[&[&str]] = &[&["/usr/bin/ps", "/usr/lib/systemd/"], &["/usr/local/sbin/auditd-modular-"]];
        for (p, w) in [("/usr/bin/ps", true), ("/usr/lib/systemd/systemd", true), ("/usr/local/sbin/auditd-modular-procwatch", true), ("/tmp/ps", false),
                       ("/usr/bin/psx", false), ("/opt/agent/x", true)] {
            assert_eq!(listed(p, k, &["/opt/agent/".into()]), w, "{}", p);
        }
    }
}
