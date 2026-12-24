//! Most programs that start on a host are of its packages, and their start says nothing here. That is told from the kernel's record of the
//! start alone, without a look at the process: only what is left goes to programs.rs.
//!
//! It gives the answer that whose() (whose.rs) and Programs::start() give for the running process, or none: a file that is not the host's own
//! at that path, a relative name, a command line that is not known to its end. Then the process is looked at. Only paths in the directories of the
//! system are asked for: a user can make a file system that gives no answer, and all other events would wait for it.

use std::collections::HashMap;
use std::time::{Duration, Instant};
use auditd_modular::identity::in_system;
use auditd_modular::package::Packages;
use auditd_modular::process::kernel_id;
use auditd_modular::procs::path_of;
use auditd_modular::program::{program, program_of, Program, INTERPRETERS, SHELLS};
use auditd_modular::starts::{Began, Id};
use auditd_modular::told::number;
use auditd_modular::whose::listed;
use crate::OWN;

/// So long an answer counts: as long as the list of the packages' files (package.rs)
const KEEP: Duration = Duration::from_secs(60);
const MAX: usize = 4096;

#[derive(Clone, Debug, PartialEq)]
enum File {
    /// of a package, of this project, or of --ignore
    Known,
    /// ... and it runs what its arguments say: its path
    Runs(String),
    Other,
}

pub(crate) struct Quick {
    packages: Packages,
    ignore: Vec<String>,
    /// the root directory of this host
    root: Option<Id>,
    /// number of (the name it was called by, the file)
    files: HashMap<u64, (Instant, File)>,
}

impl Quick {
    pub(crate) fn new(ignore: Vec<String>) -> Quick {
        Quick { packages: Packages::new(), ignore, root: kernel_id("/"), files: HashMap::new() }
    }

    /// A program or script of a package, or one in a container: nothing is told of it.
    pub(crate) fn says_nothing(&mut self, b: &Began) -> bool {
        let Some(t) = &b.then else { return false };
        // what programs.rs calls "here"
        if self.root.map_or(false, |r| r != t.root) {
            return true;
        }
        let key = number((&b.path, t.file));
        let file = match self.files.get(&key).filter(|f| f.0.elapsed() < KEEP) {
            Some(f) => f.1.clone(),
            None => {
                let f = self.file(&b.path, t.file);
                if self.files.len() >= MAX {
                    self.files.clear();
                }
                self.files.insert(key, (Instant::now(), f.clone()));
                f
            }
        };
        match file {
            File::Known => true,
            File::Other => false,
            File::Runs(exe) => {
                let mut args = b.line().map_or(Vec::new(), |l| l.argv());
                let name = program(&exe, args.first().map_or("", |a| a)).to_string();
                if t.cut {
                    // the last one is not whole
                    args.pop();
                }
                if !SHELLS.contains(&name.as_str()) && !INTERPRETERS.contains(&name.as_str()) {
                    return !args.is_empty();
                }
                match program_of(&name, args.get(1..).unwrap_or(&[])) {
                    // (of php a file can be followed by the code that runs in its place)
                    Program::File(f) => f.starts_with('/') && !(t.cut && name == "php") && self.packages.script(f) == Some(true),
                    // code that perl or python was given can change the command line that others see of it: the first one has to be kept
                    _ if !SHELLS.contains(&name.as_str()) => false,
                    Program::Text(_) => true,
                    Program::Preload(_) | Program::Elsewhere(_) | Program::NotKnown => false,
                    Program::Stdin => !t.cut && !args.is_empty(),
                }
            }
        }
    }

    fn file(&mut self, path: &[u8], id: Id) -> File {
        let own = |p: &str| listed(p, &[OWN], &self.ignore);
        if !std::str::from_utf8(path).map_or(false, |p| in_system(p) || own(p)) {
            return File::Other;
        }
        let Some((exe, _)) = path_of(path, None, id) else { return File::Other };
        let Ok(exe) = String::from_utf8(exe) else { return File::Other };
        if own(&exe) {
            return File::Known;
        }
        if self.packages.has(&exe) != Some(true) {
            return File::Other;
        }
        // one that is called by many names (busybox) says with "" that the name decides
        let name = program(&exe, "");
        let many = name != program(&exe, "/another");
        if many || SHELLS.contains(&name) || INTERPRETERS.contains(&name) { File::Runs(exe) } else { File::Known }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use auditd_modular::process::Proc;
    use auditd_modular::procs::nobody;
    use auditd_modular::starts::Then;
    use auditd_modular::whose::{whose, Whose};

    fn began(path: &str, file: &str, args: &str, cut: bool) -> Began {
        let id = |p: &str| kernel_id(p).unwrap_or((1, 1));
        Began { at: 1, pid: i32::MAX, path: path.into(), then: Some(Then { ppid: 1, uid: 0, auid: 0, ses: 1, comm: b"x".to_vec(), file: id(file), root: id("/"), cwd: id("/tmp"), from: 1, args: args.into(), cut, name: Vec::new() }) }
    }

    /// A packaged file of this host, whatever it is called here.
    fn packaged(all: &[&str]) -> Option<String> {
        let mut p = Packages::new();
        all.iter().filter_map(|f| std::fs::canonicalize(f).ok()?.into_os_string().into_string().ok()).find(|f| p.has(f) == Some(true))
    }

    #[test]
    fn what_a_start_says() {
        let mut q = Quick::new(vec![]);
        let (Some(sh), Some(ls)) = (packaged(&["/bin/dash", "/bin/bash"]), packaged(&["/usr/bin/env", "/usr/bin/ls"])) else {
            eprintln!("not tested: no package has a shell here");
            return;
        };
        let own = std::env::current_exe().unwrap().to_str().unwrap().to_string();
        let mut says = |path: &str, file: &str, args: &str, cut: bool| q.says_nothing(&began(path, file, args, cut));
        assert!(says(&ls, &ls, "ls\0-l\0", false) || packaged(&["/usr/bin/coreutils"]).is_some());
        assert!(says(&sh, &sh, "sh\0-c\0/tmp/x\0", false) && says(&sh, &sh, "sh\0", false) && says(&sh, &sh, "-sh\0-i\0", false));
        // a script of a package; one of none; one by a relative name
        assert!(says(&sh, &sh, &format!("sh\0{}\0start\0", ls), false));
        assert!(!says(&sh, &sh, "sh\0/tmp/x.sh\0", false) && !says(&sh, &sh, "sh\0x.sh\0", false) && !says(&sh, &sh, "sh\0-x\0/tmp/x.sh\0", false));
        // no package has this program; the file is another one than the host has at this path; the process alone can say what it runs
        assert!(!says(&own, &own, "x\0", false) && !says(&ls, &own, "ls\0", false) && !says("/proc/self/exe", &ls, "ls\0", false) && !says("ls", &ls, "ls\0", false));
        // a path that was too long to be told, of a program that a package has or of any other
        assert!(!says(".../dash", &sh, "", true) && !says(".../x", &own, "", true));
        // a command line that is not known to its end
        assert!(says(&ls, &ls, "ls\0-l\0a", true) || packaged(&["/usr/bin/coreutils"]).is_some());
        assert!(says(&sh, &sh, "sh\0-c\0echo", true) && !says(&sh, &sh, "sh\0-x\0/usr/bin/en", true) && !says(&sh, &sh, "sh\0-e\0-x", true));
        // code that can change its own command line: what it was at the start has to be kept
        for i in ["/usr/bin/perl", "/usr/bin/python3"].iter().filter_map(|i| packaged(&[i])) {
            assert!(!says(&i, &i, "x\0-e\0$0 = 1\0", false) && !says(&i, &i, "x\0-c\0a = 1\0", false) && !says(&i, &i, "x\0-\0a\0", false) && !says(&i, &i, "x\0/tmp/x\0", false));
            assert!(says(&i, &i, &format!("x\0{}\0start\0", ls), false));
        }
        // a container
        let mut b = began(&own, &own, "x\0", false);
        b.then.as_mut().unwrap().root = (1, 1);
        assert!(q.says_nothing(&b));
        assert!(!q.says_nothing(&Began { then: None, ..began(&ls, &ls, "", false) }));
        assert!(Quick::new(vec![own.clone()]).says_nothing(&began(&own, &own, "x\0", false)));
    }

    /// The same answer as for the running process, for every program that this host has in /usr/bin and with every kind of argument.
    #[test]
    fn as_for_the_process() {
        let mut q = Quick::new(vec![]);
        let mut packages = Packages::new();
        let mut n = [0; 2];
        for f in std::fs::read_dir("/usr/bin").into_iter().flatten().flatten().filter_map(|e| e.path().into_os_string().into_string().ok()) {
            let Some(exe) = std::fs::canonicalize(&f).ok().and_then(|c| c.into_os_string().into_string().ok()) else { continue };
            for args in ["", "-c\0/tmp/x\0", "/tmp/x\0", "x\0", "-\0", "-e\0x\0", "-u\0/usr/bin/env\0", "-I\0/usr/bin/env\0", "-I\0/tmp\0/usr/bin/env\0", "-r\0/tmp/x\0/usr/bin/env\0", "-W\0x\0/usr/bin/env\0", "/usr/bin/env\0", "--\0/tmp/x\0", "\0", "-m\0x\0", "-s\0/tmp/x\0", "/dev/stdin\0"] {
                let b = began(&f, &f, &format!("{}\0{}", f, args), false);
                let p = Proc { live: true, exe: exe.clone().into_bytes(), file: auditd_modular::process::id_of(&exe), line: b.line(), cwd: Some(b"/tmp".to_vec()), ..nobody(std::process::id() as i32) };
                let r = p.ran(&exe);
                let looked_at = whose(&p, &mut packages, &[OWN], &[]) == Whose::Foreign && matches!(r.kind, "file" | "script");
                let quick = q.says_nothing(&b);
                // it may only be asked too often, never too seldom
                assert!(!(quick && looked_at), "{} {:?}: {:?}", f, args, r);
                n[(quick != looked_at) as usize] += 1;
            }
        }
        assert!(n[1] > n[0] * 20, "asked for nothing: {:?}", n);
    }
}
