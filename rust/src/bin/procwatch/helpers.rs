//! Values that name a program the kernel starts as root on the host (DET-101): a container that can write one escapes.
//!
//! Sources: T1611 https://attack.mitre.org/techniques/T1611/, core(5) https://man7.org/linux/man-pages/man5/core.5.html,
//! proc_sys_kernel(5) https://man7.org/linux/man-pages/man5/proc_sys_kernel.5.html, cgroups(7)
//! https://man7.org/linux/man-pages/man7/cgroups.7.html (release_agent, "Cgroups v1 release notification"),
//! uevent_helper https://www.kernel.org/doc/Documentation/ABI/testing/sysfs-uevent_helper (inferred: same mechanism). /proc/self/cgroup has a
//! line for each hierarchy of the kernel, also one that is mounted only in the mount namespace of a container (inferred from
//! kernel/cgroup/cgroup.c, proc_cgroup_show(), and tested in the lab).

use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::time::{Duration, Instant};
use auditd_modular::identity::open;
use auditd_modular::process::{lines, Again};
use crate::output::enc_cap;

const FILES: &[(&str, &str)] = &[
    ("core_pattern", "/proc/sys/kernel/core_pattern"),
    ("modprobe", "/proc/sys/kernel/modprobe"),
    ("hotplug", "/proc/sys/kernel/hotplug"),
    ("poweroff_cmd", "/proc/sys/kernel/poweroff_cmd"),
    ("uevent_helper", "/sys/kernel/uevent_helper"),
];

pub(crate) struct Helpers {
    /// name -> value at the last look
    last: BTreeMap<String, Vec<u8>>,
    /// the release_agent files were read once: a hierarchy found later is new
    started: bool,
    files: Vec<(&'static str, Again)>,
    cgroup: Again,
    /// when the hierarchies were looked for, and which there were
    looked: Option<(Instant, Option<HashSet<String>>)>,
}

/// The same hierarchies are read again after this long
const EVERY: Duration = Duration::from_secs(10);

fn value(text: Option<Vec<u8>>) -> Option<Vec<u8>> {
    let mut v = text?;
    while v.last() == Some(&b'\n') {
        v.pop();
    }
    v.truncate(4096);
    Some(v)
}

/// The start of a release_agent file. A container can have mounted something else over it, with a pipe, or a file without an end, of that name: only
/// a regular file is opened, and no more read than a record shows.
fn agent(path: &str) -> Option<Vec<u8>> {
    let mut v = Vec::new();
    open(path)?.take(4096).read_to_end(&mut v).ok()?;
    Some(v)
}

/// The mount points of cgroup v1 hierarchies in a mountinfo text: (super options, path). mountinfo writes a space as \040.
fn cgroup1(mountinfo: impl Iterator<Item = impl AsRef<str>>) -> Vec<(String, String)> {
    mountinfo.filter_map(|l| {
        let (a, b) = l.as_ref().split_once(" - ")?;
        let mut b = b.split(' ');
        if b.next()? != "cgroup" {
            return None;
        }
        let f: Vec<&str> = a.split(' ').collect();
        // the root of the hierarchy only (field 4): release_agent exists there alone
        if *f.get(3)? != "/" {
            return None;
        }
        Some((b.nth(1)?.to_string(), f.get(4)?.replace("\\040", " ")))
    }).collect()
}

/// The cgroup v1 hierarchies of the kernel in /proc/self/cgroup ("5:rdma:/", "15:name=x:/"): what controls each.
fn hierarchies(cgroup: &str) -> HashSet<String> {
    cgroup.lines().filter_map(|l| {
        let mut f = l.splitn(3, ':');
        let (id, by) = (f.next()?, f.next()?);
        (id != "0").then(|| by.to_string())
    }).collect()
}

impl Helpers {
    pub(crate) fn new() -> Helpers {
        Helpers { last: BTreeMap::new(), started: false, files: FILES.iter().map(|(n, p)| (*n, Again::new(p))).collect(), cgroup: Again::new("/proc/self/cgroup"), looked: None }
    }

    /// The records of values that changed: the files, and release_agent of the cgroup v1 hierarchies, which a container can mount in its own
    /// mount namespace, where the host's mount table does not show it.
    pub(crate) fn look(&mut self, pids: &HashSet<i32>) -> Vec<String> {
        let mut now: Vec<(String, Vec<u8>, bool)> = self.files.iter_mut().filter_map(|(n, f)| Some((n.to_string(), value(f.read())?, false))).collect();
        // None: not known, so they are looked for
        let mut left = self.cgroup.read().map(|t| hierarchies(&String::from_utf8_lossy(&t)));
        let same = self.looked.as_ref().map_or(false, |l| l.0.elapsed() < EVERY && l.1 == left);
        if !same && left.as_ref().map_or(true, |l| !l.is_empty()) {
            self.looked = Some((Instant::now(), left.clone()));
            let mut ns = HashSet::new();
            let mut done = HashSet::new();
            // the host's own mounts first: most have all of them
            for pid in [1].iter().chain(pids) {
                if left.as_ref().map_or(false, |l| l.is_empty()) {
                    break;
                }
                let Ok(l) = std::fs::read_link(format!("/proc/{}/ns/mnt", pid)) else { continue };
                if !ns.insert(l) {
                    continue;
                }
                for (opts, path) in cgroup1(lines(format!("/proc/{}/mountinfo", pid))) {
                    let ctl = opts.split(',').filter(|o| !matches!(*o, "rw" | "ro") && !o.starts_with("release_agent=")).collect::<Vec<_>>().join(",");
                    let name = format!("release_agent:{}", ctl.replace([' ', '"', '='], "_"));
                    if done.contains(&name) {
                        continue;
                    }
                    if let Some(v) = value(agent(&format!("/proc/{}/root{}/release_agent", pid, path))) {
                        if let Some(l) = &mut left {
                            // "name=systemd" is mounted with "xattr,name=systemd"
                            l.retain(|h| !h.split(',').all(|c| ctl.split(',').any(|o| o == c)));
                        }
                        done.insert(name.clone());
                        now.push((name, v, true));
                    }
                }
            }
        }
        let mut out = Vec::new();
        for (name, v, agent) in now {
            let old = self.last.get(&name);
            // a hierarchy that appears with a program set is a change from "none"; the other files are there from the start
            if old.map_or(agent && self.started && !v.is_empty(), |o| *o != v) {
                out.push(format!("KERNEL_HELPER name={} old={} new={}", name, enc_cap(old.map_or(&b""[..], |o| o)), enc_cap(&v)));
            }
            if self.last.len() < 256 || self.last.contains_key(&name) {
                self.last.insert(name, v);
            }
        }
        self.started = true;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mounts_and_changes() {
        let m = "30 23 0:26 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n31 23 0:27 / /tmp/c\\040g rw,relatime - cgroup cgroup rw,rdma\n32 23 0:27 /x /tmp/y rw - cgroup cgroup rw,rdma\n";
        assert_eq!(cgroup1(m.lines()), [("rw,rdma".to_string(), "/tmp/c g".to_string())]);
        let mut h = Helpers::new();
        assert!(h.look(&HashSet::new()).is_empty());
        assert!(h.look(&HashSet::new()).is_empty());
        // the real value differs from the one remembered
        h.last.insert("modprobe".into(), b"/tmp/x y".to_vec());
        let r = h.look(&HashSet::new());
        assert!(r.len() == 1 && r[0].starts_with("KERNEL_HELPER name=modprobe old=2F746D702F782079 new="), "{:?}", r);
        assert!(h.look(&HashSet::new()).is_empty());
        assert_eq!(hierarchies("15:name=x:/\n4:cpu,cpuacct:/a:b\n0::/user.slice\n"), ["name=x".to_string(), "cpu,cpuacct".to_string()].into());
        assert!(hierarchies("0::/\n").is_empty());
    }

    #[test]
    fn a_file_that_a_container_put_there() {
        let d = std::env::temp_dir().join(format!("amod-agent-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let at = |n: &str| d.join(n).to_str().unwrap().to_string();
        std::fs::write(at("a"), "/tmp/x\n").unwrap();
        std::fs::File::create(at("long")).unwrap().set_len(1 << 40).unwrap();
        assert_eq!(unsafe { libc::mkfifo(std::ffi::CString::new(at("pipe")).unwrap().as_ptr(), 0o600) }, 0);
        std::os::unix::fs::symlink("/dev/zero", at("zero")).unwrap();
        let read = ["a", "long", "pipe", "zero", "none"].map(|n| agent(&at(n)).map(|v| v.len()));
        std::fs::remove_dir_all(&d).unwrap();
        assert_eq!(read, [Some(7), Some(4096), None, None, None]);
    }
}
