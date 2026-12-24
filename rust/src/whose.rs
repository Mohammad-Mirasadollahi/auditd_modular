//! Whose program a process runs: one of an installed package, one of a list, or neither. The name alone never answers: the file
//! that runs is compared with the host's own file at that path.

use crate::identity::in_system;
use crate::package::Packages;
use crate::process::{id_of, At, Proc};
use crate::program::{program, INTERPRETERS, SHELLS};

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
    let container = p.at == At::Container;
    if p.at == At::Elsewhere || path.contains("/../") {
        return Whose::Foreign;
    }
    // the path as a mount namespace has it: a container's /usr/bin/ps, or a file mounted over it, is another file
    // (a process that is ending has given its program file up already, but not its root: its path has to do)
    let other = container || p.live && p.file.is_some() && id_of(path) != p.file && !path.ends_with(" (deleted)");
    if listed(path, known, ignore) && !other {
        return Whose::Known;
    }
    if path.is_empty() {
        return Whose::Packaged; // gone, and nothing says what it was: a kernel thread's child, or older than the watcher
    }
    if !path.starts_with('/') {
        return Whose::Foreign; // gone, started as ./tool: an installed program is found through PATH, by its full path
    }
    let r = p.ran(path);
    if other {
        if !container && id_of(&format!("/proc/{}/root", p.pid)) == id_of("/") {
            return Whose::Foreign; // the host's own tree, with another file at this path
        }
        // a container: its packages are not known here, its directories have to do
        return if in_system(&r.path) && r.kind != "inline" && r.kind != "stdin" && !r.preload { Whose::Packaged } else { Whose::Foreign };
    }
    let first = p.called();
    let name = program(path, &first);
    if !p.live && p.line.is_none() && (SHELLS.contains(&name) || INTERPRETERS.contains(&name)) {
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
