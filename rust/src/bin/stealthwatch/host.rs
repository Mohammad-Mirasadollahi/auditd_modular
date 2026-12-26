//! What is hidden in the state of the host: the kernel's functions redirected, a module that is not listed, a process covered by a
//! mount, a file that serves as a disk, a program that listens past the ports. Looked at every ten seconds.
//!
//! - KERNEL_HOOK function=.. by=.. module=..: a kernel module's code runs in the place of, or before, a kernel function;
//! - HIDDEN_MODULE name=.. seen=..: a loaded module that is missing in one of the two lists, /proc/modules and /sys/module;
//! - PROCESS_COVERED target_pid=.. fs=..: something is mounted over /proc/PID, so tools do not see that process;
//! - FILE_DISK file=.. device=.. hidden=yes|no: a file used as a disk, but those of snapd;
//! - PACKET_LISTENER socket=packet|raw: a program of no package that receives packets without an open port.
//! Sources: T1014 https://attack.mitre.org/techniques/T1014/, ftrace (enabled_functions) https://docs.kernel.org/trace/ftrace.html, sysfs-module
//! https://www.kernel.org/doc/Documentation/ABI/testing/sysfs-module, T1564.013 https://attack.mitre.org/techniques/T1564/013/,
//! proc_pid_mountinfo(5) https://man7.org/linux/man-pages/man5/proc_pid_mountinfo.5.html, T1564.005
//! https://attack.mitre.org/techniques/T1564/005/, loop(4) https://man7.org/linux/man-pages/man4/loop.4.html, T1205.002
//! https://attack.mitre.org/techniques/T1205/002/, packet(7) https://man7.org/linux/man-pages/man7/packet.7.html, raw(7)
//! https://man7.org/linux/man-pages/man7/raw.7.html.

use std::collections::{HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};
use auditd_modular::package::Packages;
use auditd_modular::process::{lines, read_process, read_text, text};
use auditd_modular::whose::{whose, Whose};
use crate::output::{by, Told};
use crate::OWN;

/// (function, what is called, its module) of tracing/enabled_functions. The kernel's own users (kprobes, BPF, livepatch) have no
/// "[module]" after the callback; the function traced may be a module's own and has it before the count. "tramp: ADDRESS (callback)": the address is that of a piece of code that ftrace
/// has made itself. It can lie where a module had the code of its start, which is freed after that, and then has the name of that module.
fn hooks(t: &str) -> Vec<(String, String, String)> {
    t.lines().filter_map(|l| {
        let (function, rest) = l.split_once(" (")?;
        let rest = rest.split_once("tramp: ").and_then(|(_, r)| r.split_once(" (")).map_or(rest, |r| r.1);
        let module = rest.match_indices('[').filter_map(|(i, _)| Some((i, rest[i + 1..].split_once(']')?.0))).find(|m| m.1 != "bpf" && !m.1.is_empty() && !m.1.contains(' '))?;
        let by = rest[..module.0].trim_end().rsplit(|c| matches!(c, ' ' | '>' | '(' | '\t')).next().unwrap_or("");
        Some((function.split(' ').next()?.to_string(), by.to_string(), module.1.to_string()))
    }).collect()
}

/// Names of loaded modules: a built-in one has no "initstate".
fn in_sysfs(root: &str) -> HashSet<String> {
    std::fs::read_dir(root).map(|d| d.flatten().filter(|e| e.path().join("initstate").exists()).map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default()
}

fn in_proc(t: &str) -> HashSet<String> {
    t.lines().filter_map(|l| l.split(' ').next()).map(String::from).collect()
}

/// Modules in one list only.
fn unlisted(proc: &HashSet<String>, sys: &HashSet<String>) -> Vec<(String, &'static str)> {
    let mut v: Vec<_> = sys.difference(proc).map(|m| (m.clone(), "sysfs")).chain(proc.difference(sys).map(|m| (m.clone(), "proc"))).collect();
    v.sort();
    v
}

/// (pid, file system) of what is mounted at /proc/PID or below it.
fn covered(info: &str) -> Vec<(i32, String)> {
    info.lines().filter_map(|l| {
        let at = l.split(' ').nth(4)?.strip_prefix("/proc/")?;
        Some((at.split('/').next()?.parse().ok()?, l.split_once(" - ")?.1.split(' ').next()?.to_string()))
    }).collect()
}

/// Inodes of the sockets in /proc/net/packet or /proc/net/raw.
fn sockets(t: impl Iterator<Item = impl AsRef<str>>, column: usize) -> Vec<u64> {
    t.skip(1).filter_map(|l| l.as_ref().split_ascii_whitespace().nth(column)?.parse().ok()).filter(|i| *i > 0).collect()
}

#[derive(Default)]
pub(crate) struct Host {
    told: Told,
    /// when the modules of /sys were listed, how many directories it had, what /proc had then, and the list
    listed: Option<(Instant, u64, HashSet<String>, HashSet<String>)>,
    /// missing at the last look: a module that is just being loaded is in one list only
    missing: HashSet<(String, &'static str)>,
    /// sockets whose process was looked for: inode -> how often, FOUND when it was there
    sockets: HashMap<u64, u8>,
}

const FOUND: u8 = 3;
/// /sys/module is listed again after this long in any case
const LIST: Duration = Duration::from_secs(300);

impl Host {
    /// Names of loaded modules in /sys/module. Each module has a directory there: when their number (the links of the directory) is the same
    /// and /proc has the same modules, none came and none went.
    fn in_sysfs(&mut self, proc: &HashSet<String>) -> HashSet<String> {
        let links = std::fs::metadata("/sys/module").map_or(0, |m| m.nlink());
        if let Some((_, _, _, sys)) = self.listed.as_ref().filter(|l| l.0.elapsed() < LIST && l.1 == links && l.2 == *proc && self.missing.is_empty()) {
            return sys.clone();
        }
        let sys = in_sysfs("/sys/module");
        self.listed = Some((Instant::now(), links, proc.clone(), sys.clone()));
        sys
    }

    pub(crate) fn look(&mut self, packages: &mut Packages, ignore: &[String]) -> Vec<String> {
        let read = |p: &str| read_text(p).unwrap_or_default();
        let mut out = Vec::new();
        let proc = in_proc(&read("/proc/modules"));
        let sys = self.in_sysfs(&proc);
        let hooks = hooks(&read("/sys/kernel/tracing/enabled_functions"));
        let mut now: HashSet<_> = if proc.is_empty() && sys.is_empty() { HashSet::new() } else { unlisted(&proc, &sys).into_iter().collect() };
        now.extend(hooks.iter().filter(|h| !proc.contains(&h.2) && !sys.contains(&h.2)).map(|h| (h.2.clone(), "ftrace")));
        for (m, seen) in now.intersection(&self.missing) {
            if self.told.first(format!("module {}", m)) {
                out.push(format!("HIDDEN_MODULE name={} seen={}", text(m.as_bytes()), seen));
            }
        }
        self.missing = now;
        for (f, by, m) in hooks {
            if self.told.first(format!("hook {} {}", f, m)) {
                out.push(format!("KERNEL_HOOK function={} by={} module={}", text(f.as_bytes()), text(by.as_bytes()), text(m.as_bytes())));
            }
        }
        let info = read_text("/proc/1/mountinfo").or_else(|_| read_text("/proc/self/mountinfo")).unwrap_or_default();
        for (pid, fs) in covered(&info) {
            if self.told.first(format!("covered {}", pid)) {
                out.push(format!("PROCESS_COVERED target_pid={} fs={}", pid, text(fs.as_bytes())));
            }
        }
        for e in std::fs::read_dir("/sys/block").into_iter().flatten().flatten() {
            let Ok(f) = std::fs::read(e.path().join("loop/backing_file")) else { continue };
            let f = f.strip_suffix(b"\n").unwrap_or(&f);
            let name = String::from_utf8_lossy(f).into_owned();
            if name.starts_with("/var/lib/snapd/snaps/") || name.is_empty() || !self.told.first(format!("disk {}", name)) {
                continue;
            }
            let hidden = name.ends_with(" (deleted)") || name.split('/').any(|p| p.len() > 1 && p.starts_with('.'));
            out.push(format!("FILE_DISK file={} device={} hidden={}", text(f), e.file_name().to_string_lossy(), if hidden { "yes" } else { "no" }));
        }
        out.extend(self.listeners(packages, ignore));
        out
    }

    fn listeners(&mut self, packages: &mut Packages, ignore: &[String]) -> Vec<String> {
        let read = |f: &str, c| sockets(lines(format!("/proc/net/{}", f)), c);
        let mut kinds: HashMap<u64, &'static str> = read("packet", 8).into_iter().map(|i| (i, "packet")).collect();
        kinds.extend(read("raw", 9).into_iter().chain(read("raw6", 9)).map(|i| (i, "raw")));
        self.sockets.retain(|i, _| kinds.contains_key(i));
        // the search goes through the open files of every process: only for a socket that is new
        if kinds.keys().all(|i| self.sockets.get(i).map_or(false, |n| *n >= FOUND)) {
            return Vec::new();
        }
        kinds.keys().for_each(|i| *self.sockets.entry(*i).or_default() += 1);
        let mut out = Vec::new();
        for pid in std::fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok()) {
            let mut kind = None;
            for e in std::fs::read_dir(format!("/proc/{}/fd", pid)).into_iter().flatten().flatten().take(4096) {
                let socket = std::fs::read_link(e.path()).ok().and_then(|l| l.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?.parse::<u64>().ok());
                if let Some((i, k)) = socket.and_then(|i| Some((i, *kinds.get(&i)?))) {
                    self.sockets.insert(i, FOUND);
                    kind = Some(k);
                }
            }
            let Some(kind) = kind else { continue };
            let Some(p) = read_process(pid) else { continue };
            let w = whose(&p, packages, &[OWN], ignore);
            if w == Whose::Foreign && self.told.first(format!("listener {} {}", kind, p.same())) {
                out.push(by(&format!("PACKET_LISTENER socket={}", kind), w, &p));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_of_the_host() {
        // lab, kernel 7.0; the third line as a module's callback is printed (%pS)
        let t = "mm_access (1) R         \ttramp: 0xffffffffc05dc000 (kprobe_ftrace_handler+0x0/0x1e0) ->kprobe_ftrace_handler+0x0/0x1e0\nkvm_x [kvm] (1) \ttramp: 0xffffffffc05f7000 (fprobe_ftrace_entry+0x0/0x240) ->fprobe_ftrace_entry+0x0/0x240\n__x64_sys_getdents64 (1) R I M \ttramp: 0xffffffffc0c5d000 (hook_thunk+0x0/0x60 [evil]) ->ftrace_ops_assist_func+0x0/0xf0\n";
        assert_eq!(hooks(t), [("__x64_sys_getdents64".to_string(), "hook_thunk+0x0/0x60".to_string(), "evil".to_string())]);
        // ftrace's own code where a module had that of its start: made after what was told in a virtual machine with floppy(4). And the same with a callback of a module
        let own = "udpv6_sendmsg (1) R \ttramp: do_floppy_init+0x5e0/0x9e0 [floppy] (kprobe_ftrace_handler+0x0/0x1e0) ->kprobe_ftrace_handler+0x0/0x1e0\n";
        assert_eq!(hooks(own), []);
        assert_eq!(hooks(&own.replace("kprobe_ftrace_handler+0x0/0x1e0", "hook_thunk+0x0/0x60 [evil]"))[0], ("udpv6_sendmsg".to_string(), "hook_thunk+0x0/0x60".to_string(), "evil".to_string()));
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<HashSet<_>>();
        assert_eq!(unlisted(&s(&["a", "b"]), &s(&["a", "c"])), [("b".to_string(), "proc"), ("c".to_string(), "sysfs")]);
        assert_eq!(in_proc("xfs 100 1 - Live 0x0\nkvm 2 0 - Live 0x0\n"), s(&["xfs", "kvm"]));
        let m = "36 35 0:33 / /proc/sys/fs/binfmt_misc rw shared:14 - autofs systemd-1 rw\n90 25 0:44 / /proc/4242 rw,relatime shared:1 - tmpfs tmpfs rw\n";
        assert_eq!(covered(m), [(4242, "tmpfs".to_string())]);
        assert_eq!(sockets("sk               RefCnt Type Proto  Iface R Rmem   User   Inode\nffff8e67c0c1d000 3      3    88cc   2     1 0      998    12960 \n".lines(), 8), [12960]);
    }
}
