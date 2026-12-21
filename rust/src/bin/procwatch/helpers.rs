//! Values that name a program the kernel starts as root on the host (DET-101): a container that can write one escapes.
//!
//! Sources: T1611 https://attack.mitre.org/techniques/T1611/, core(5) https://man7.org/linux/man-pages/man5/core.5.html,
//! proc_sys_kernel(5) https://man7.org/linux/man-pages/man5/proc_sys_kernel.5.html, cgroups(7)
//! https://man7.org/linux/man-pages/man7/cgroups.7.html (release_agent, "Cgroups v1 release notification"),
//! uevent_helper https://www.kernel.org/doc/Documentation/ABI/testing/sysfs-uevent_helper (inferred: same mechanism).

use std::collections::{BTreeMap, HashSet};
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
}

fn value(path: &str) -> Option<Vec<u8>> {
    let mut v = std::fs::read(path).ok()?;
    while v.last() == Some(&b'\n') {
        v.pop();
    }
    v.truncate(4096);
    Some(v)
}

/// The mount points of cgroup v1 hierarchies in a mountinfo text: (super options, path). mountinfo writes a space as \040.
fn cgroup1(mountinfo: &str) -> Vec<(String, String)> {
    mountinfo.lines().filter_map(|l| {
        let (a, b) = l.split_once(" - ")?;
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

impl Helpers {
    pub(crate) fn new() -> Helpers {
        Helpers { last: BTreeMap::new(), started: false }
    }

    /// The records of values that changed. `all`: also the cgroup v1 hierarchies of every mount namespace (a container
    /// mounts one in its own, which the host's mount table does not show).
    pub(crate) fn look(&mut self, all: bool, pids: &HashSet<i32>) -> Vec<String> {
        let mut now: Vec<(String, Vec<u8>, bool)> = FILES.iter().filter_map(|(n, p)| Some((n.to_string(), value(p)?, false))).collect();
        if all {
            let mut ns = HashSet::new();
            let mut done = HashSet::new();
            for pid in pids {
                let Ok(l) = std::fs::read_link(format!("/proc/{}/ns/mnt", pid)) else { continue };
                if !ns.insert(l) {
                    continue;
                }
                for (opts, path) in cgroup1(&std::fs::read_to_string(format!("/proc/{}/mountinfo", pid)).unwrap_or_default()) {
                    let ctl = opts.split(',').filter(|o| !matches!(*o, "rw" | "ro") && !o.starts_with("release_agent=")).collect::<Vec<_>>().join(",");
                    let name = format!("release_agent:{}", ctl.replace([' ', '"', '='], "_"));
                    if done.contains(&name) {
                        continue;
                    }
                    if let Some(v) = value(&format!("/proc/{}/root{}/release_agent", pid, path)) {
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
        self.started |= all;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mounts_and_changes() {
        let m = "30 23 0:26 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n31 23 0:27 / /tmp/c\\040g rw,relatime - cgroup cgroup rw,rdma\n32 23 0:27 /x /tmp/y rw - cgroup cgroup rw,rdma\n";
        assert_eq!(cgroup1(m), [("rw,rdma".to_string(), "/tmp/c g".to_string())]);
        let mut h = Helpers::new();
        assert!(h.look(true, &HashSet::new()).is_empty());
        assert!(h.look(true, &HashSet::new()).is_empty());
        // the real value differs from the one remembered
        h.last.insert("modprobe".into(), b"/tmp/x y".to_vec());
        let r = h.look(false, &HashSet::new());
        assert!(r.len() == 1 && r[0].starts_with("KERNEL_HELPER name=modprobe old=2F746D702F782079 new="), "{:?}", r);
        assert!(h.look(false, &HashSet::new()).is_empty());
    }
}
