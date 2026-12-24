//! The user who owns an SSH agent's socket (`SSH_AUTH_SOCK`), for DET-113.
//!
//! ssh-agent(1) https://man.openbsd.org/ssh-agent.1 : the socket is under $HOME/.ssh/agent (OpenSSH 10.1) or
//! $TMPDIR/ssh-XXXXXXXXXX/agent.<ppid>, and only its owner and root can use it. systemd user services and GNOME keyring
//! use /run/user/UID. The enricher's unit hides /home and /run/user (ProtectHome), so those two are told by the path.

use std::collections::HashMap;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::sync::mpsc::{channel, Receiver};
use std::time::Duration;
use auditd_modular::program::normalize_path;

const TIMEOUT: Duration = Duration::from_millis(200);

pub(crate) struct AgentOwner {
    /// (home directory, uid), the longest first
    homes: Option<Vec<(Vec<u8>, i64)>>,
    /// a look that did not answer in time (a FUSE or network file system): no other is started until it does
    stalled: Option<Receiver<Option<i64>>>,
}

fn homes(passwd: &str) -> Vec<(Vec<u8>, i64)> {
    let mut m: HashMap<Vec<u8>, i64> = HashMap::new();
    for l in passwd.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if let (Some(uid), Some(h)) = (f.get(2).and_then(|u| u.parse().ok()), f.get(5)) {
            if h.starts_with("/home/") || *h == "/root" {
                m.entry(h.trim_end_matches('/').as_bytes().to_vec()).or_insert(uid);
            }
        }
    }
    let mut v: Vec<_> = m.into_iter().collect();
    v.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
    v
}

/// The owner by the path alone: /run/user/UID/..., or a home directory.
fn by_path(p: &[u8], homes: &[(Vec<u8>, i64)]) -> Option<i64> {
    if let Some(r) = p.strip_prefix(b"/run/user/") {
        return std::str::from_utf8(r.split(|b| *b == b'/').next()?).ok()?.parse().ok();
    }
    homes.iter().find(|(h, _)| p.strip_prefix(h.as_slice()).map_or(false, |r| r.starts_with(b"/"))).map(|x| x.1)
}

impl AgentOwner {
    pub(crate) fn new() -> AgentOwner {
        AgentOwner { homes: None, stalled: None }
    }

    /// None: not a socket, gone, or not known.
    pub(crate) fn owner(&mut self, path: &[u8]) -> Option<i64> {
        if !path.starts_with(b"/") {
            return None;
        }
        let p = normalize_path(path);
        let h = self.homes.get_or_insert_with(|| homes(&auditd_modular::process::read_text("/etc/passwd").unwrap_or_default()));
        if let Some(u) = by_path(&p, h) {
            return Some(u);
        }
        if let Some(rx) = &self.stalled {
            if rx.try_recv().is_err() {
                return None;
            }
            self.stalled = None;
        }
        let (tx, rx) = channel();
        std::thread::Builder::new().name("agent-owner".into()).spawn(move || {
            let m = std::fs::symlink_metadata(std::ffi::OsString::from_vec(p)).ok();
            let _ = tx.send(m.filter(|m| m.file_type().is_socket()).map(|m| m.uid() as i64));
        }).ok()?;
        match rx.recv_timeout(TIMEOUT) {
            Ok(u) => u,
            Err(_) => {
                self.stalled = Some(rx);
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owners() {
        let h = homes("root:x:0:0::/root:/bin/bash\nal:x:1000:1000::/home/al:/bin/sh\nalb:x:1001:1::/home/al/b:/bin/sh\nd:x:1:1::/:/x\n");
        assert_eq!(by_path(b"/home/al/.ssh/agent/s.x", &h), Some(1000));
        assert_eq!(by_path(b"/home/al/b/s", &h), Some(1001));
        assert_eq!(by_path(b"/home/alx/s", &h), None);
        assert_eq!(by_path(b"/run/user/1002/keyring/ssh", &h), Some(1002));
        let p = std::env::temp_dir().join(format!("amod-agent-{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let l = std::os::unix::net::UnixListener::bind(&p).unwrap();
        let mut a = AgentOwner::new();
        a.homes = Some(vec![]);
        let me = std::fs::metadata("/proc/self").unwrap().uid() as i64;
        assert_eq!(a.owner(p.to_str().unwrap().as_bytes()), Some(me));
        drop(l);
        std::fs::remove_file(&p).unwrap();
        assert_eq!(a.owner(p.to_str().unwrap().as_bytes()), None);
        assert_eq!(a.owner(b"relative"), None);
        assert_eq!(a.owner(b"/etc/passwd"), None); // not a socket
    }
}
