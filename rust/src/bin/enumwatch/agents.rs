//! Which listening sockets are those of an SSH or GPG agent (AGENT_CONNECT, DET-113). The answer belongs to the socket, not to its path: it
//! is looked for once, among the open files of the programs that are agents, and not at every connection to a database of the host.
//!
//! Which processes those are is known from the programs that start and from the children they make, so nobody waits for the answer: the
//! agent may end a moment later, and then its socket says nothing any more.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use auditd_modular::process::Proc;
use auditd_modular::program::{base, stem};

/// Programs whose socket is an agent; sshd-session listens for a forwarded one
const AGENTS: &[&str] = &["ssh-agent", "gpg-agent", "gnome-keyring-daemon", "gcr-ssh-agent", "keepassxc", "sshd-session", "sshd"];
/// A socket of no agent is looked at again after this long, or when an agent starts
pub(crate) const NONE_FOR: Duration = Duration::from_secs(60);
/// An agent makes its socket and its own process after its start
const STARTING: Duration = Duration::from_secs(2);
/// All processes are looked at once more after this long, whatever the kernel told
const WALK: Duration = Duration::from_secs(60);
const MAX_KEPT: usize = 4096;

/// Owner and inode of a listening socket; 0: this kernel does not tell the inode, any agent of the owner counts
type Socket = (i64, u64);
type Agent = (i32, String);

#[derive(Default)]
pub(crate) struct Agents {
    /// the processes that run one of AGENTS, or did
    running: HashSet<i32>,
    /// when all processes were looked at for them; None: that is due
    walked: Option<Instant>,
    known: HashMap<Socket, (Instant, Option<Agent>)>,
    /// who connected in this round; None: only the answer is wanted
    asked: Vec<(Socket, Option<Proc>)>,
    started: Option<Instant>,
}

/// The program file's name, without a version, and its path; None: gone, or a kernel thread.
pub(crate) fn program(pid: i32) -> Option<(String, String)> {
    let e = std::fs::read_link(format!("/proc/{}/exe", pid)).ok()?;
    let e = e.to_str()?.trim_end_matches(" (deleted)").to_string();
    Some((stem(base(&e)).to_string(), e))
}

/// The inodes of the sockets a process has open.
pub(crate) fn sockets(pid: i32) -> HashSet<u64> {
    std::fs::read_dir(format!("/proc/{}/fd", pid)).into_iter().flatten().flatten().take(4096)
        .filter_map(|e| std::fs::read_link(e.path()).ok()?.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()).collect()
}

impl Agents {
    /// It belongs to no agent, as far as is known.
    pub(crate) fn none(&self, s: Socket) -> bool {
        self.known.get(&s).map_or(false, |(t, a)| a.is_none() && t.elapsed() < NONE_FOR && self.started.map_or(true, |s| *t > s + STARTING))
    }

    /// A program started, by the name it was called with and that of its file: true when it is an agent that may have been given a socket which
    /// was there before it (systemd.socket(5)), so that the answers of none are not known any more. sshd makes its own.
    pub(crate) fn ran(&mut self, pid: i32, names: [&[u8]; 2]) -> bool {
        let Some(name) = names.iter().filter_map(|n| std::str::from_utf8(n).ok()).map(|n| stem(base(n))).find(|n| AGENTS.contains(n)) else {
            self.running.remove(&pid);
            return false;
        };
        self.add(pid);
        let given = !name.starts_with("sshd");
        if given {
            self.started = Some(Instant::now());
        }
        given
    }

    fn add(&mut self, pid: i32) {
        if self.running.len() >= MAX_KEPT {
            // most of them are gone, for anybody can call a program ssh-agent and let it make children: the next look finds the others
            self.running.clear();
            self.missed();
        }
        self.running.insert(pid);
    }

    /// A process was made: that of an agent runs the same program.
    pub(crate) fn born(&mut self, new: i32, maker: i32) {
        if self.running.contains(&maker) {
            self.add(new);
        } else {
            self.running.remove(&new);
        }
    }

    /// The kernel did not tell all: every process has to be looked at.
    pub(crate) fn missed(&mut self) {
        self.walked = None;
    }

    pub(crate) fn connected(&mut self, s: Socket, p: Option<Proc>) {
        self.asked.push((s, p));
    }

    /// Known, and it is still the same process and an agent.
    fn is_known(&self, s: &Socket) -> bool {
        self.known.get(s).and_then(|k| k.1.as_ref()).map_or(false, |a| program(a.0).map_or(false, |p| p.0 == a.1))
    }

    /// The connections to agents of this round: (who, owner of the socket, agent).
    pub(crate) fn answers(&mut self) -> Vec<(Proc, i64, Agent)> {
        let asked = std::mem::take(&mut self.asked);
        // it is known already for most of those that connect to an agent
        let wanted: HashSet<Socket> = asked.iter().map(|a| a.0).filter(|s| !self.is_known(s)).collect();
        if !wanted.is_empty() {
            self.look(&wanted);
        }
        // the agent's own parts (sshd-session as root on the socket of its user) are none
        asked.into_iter().filter_map(|(s, p)| Some((p?, s.0, self.known.get(&s)?.1.clone()?))).filter(|(p, _, a)| p.pid != a.0).collect()
    }

    /// Looks for these sockets among the open files of the agents.
    fn look(&mut self, wanted: &HashSet<Socket>) {
        if self.walked.map_or(true, |w| w.elapsed() >= WALK) {
            self.walked = Some(Instant::now());
            self.running = std::fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.parse().ok())
                .filter(|p| program(*p).map_or(false, |p| AGENTS.contains(&p.0.as_str()))).collect();
        }
        if self.known.len() >= MAX_KEPT {
            self.known.clear();
        }
        let now = Instant::now();
        self.known.extend(wanted.iter().map(|s| (*s, (now, None))));
        let known = &mut self.known;
        self.running.retain(|pid| {
            let Some((name, _)) = program(*pid).filter(|p| AGENTS.contains(&p.0.as_str())) else { return false };
            // sshd-session keeps a root process; the socket's owner is the user either way
            let daemon = name.starts_with("sshd");
            let uid = super::acts::status(*pid, "Uid:");
            let of: Vec<&Socket> = wanted.iter().filter(|s| daemon || uid == Some(s.0)).collect();
            let has = if of.is_empty() { HashSet::new() } else { sockets(*pid) };
            for s in of.into_iter().filter(|s| if s.1 == 0 { !daemon } else { has.contains(&s.1) }) {
                known.entry(*s).and_modify(|k| k.1 = k.1.take().or(Some((*pid, name.clone()))));
            }
            true
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use auditd_modular::process::read_process;
    use std::os::unix::net::UnixListener;

    /// A process whose program file is called ssh-agent and that has a listening socket: a copy of the shell. (its directory, the process, its socket)
    fn agent() -> (std::path::PathBuf, std::process::Child, u64) {
        use std::os::fd::AsRawFd;
        use std::os::unix::process::CommandExt;
        let dir = std::env::temp_dir().join(format!("amod-agent-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("ssh-agent");
        std::fs::copy(std::fs::canonicalize("/bin/sh").unwrap(), &exe).unwrap();
        let l = UnixListener::bind(dir.join("s")).unwrap();
        let fd = l.as_raw_fd();
        let ino = std::fs::read_link(format!("/proc/self/fd/{}", fd)).unwrap().to_str().unwrap().trim_matches(|c: char| !c.is_ascii_digit()).parse().unwrap();
        let mut c = std::process::Command::new(&exe);
        c.args(["-c", "read x"]).stdin(std::process::Stdio::piped());
        unsafe { c.pre_exec(move || { libc::fcntl(fd, libc::F_SETFD, 0); Ok(()) }) };
        (dir, c.spawn().unwrap(), ino)
    }

    #[test]
    fn sockets_and_their_agents() {
        let me = read_process(std::process::id() as i32).unwrap();
        let other = UnixListener::bind(std::env::temp_dir().join(format!("amod-other-{}", me.pid))).unwrap();
        let mine = sockets(me.pid);
        let ino = *mine.iter().next().unwrap();
        let mut a = Agents::default();
        assert!(a.answers().is_empty() && a.walked.is_none());
        a.connected((me.uid, ino), Some(me.clone()));
        assert!(a.answers().is_empty() && a.walked.is_some());
        assert!(a.none((me.uid, ino)) && !a.none((me.uid, 1)));
        drop(other);
        let _ = std::fs::remove_file(std::env::temp_dir().join(format!("amod-other-{}", me.pid)));

        // an agent that started since: known at once when the kernel told of it, else at the next look at all processes
        let (dir, mut c, ino) = agent();
        let pid = c.id() as i32;
        let s = (me.uid, ino);
        let ask = |a: &mut Agents, s| {
            a.connected(s, Some(me.clone()));
            a.answers()
        };
        assert!(ask(&mut a, s).is_empty() && a.none(s));
        assert!(a.ran(pid, [b"/x/other", b"ssh-agent"]) && !a.none(s));
        let r = ask(&mut a, s);
        assert_eq!((r.len(), r[0].1, &r[0].2), (1, me.uid, &(pid, "ssh-agent".to_string())));
        a.known.clear();
        a.running.clear();
        assert!(ask(&mut a, s).is_empty());
        a.missed();
        assert!(ask(&mut a, s).len() == 1 && !a.none(s));
        // a child of an agent is one too; a number that was one's and is not any more
        a.running = HashSet::from([4_999_999]);
        a.known.clear();
        a.born(pid, 4_999_999);
        assert!(ask(&mut a, s).len() == 1 && a.running == HashSet::from([pid]));
        // more of them than are kept: the agent is found again at the next look
        a.known.clear();
        a.walked = Some(Instant::now());
        (0..MAX_KEPT as i32 + 5).for_each(|i| a.born(5_000_000 + i, if i == 0 { pid } else { 4_999_999 + i }));
        assert!(a.running.len() <= MAX_KEPT && !a.running.contains(&pid) && a.walked.is_none());
        assert_eq!(ask(&mut a, s).len(), 1);
        a.running = HashSet::from([pid]);
        a.born(pid, 1);
        a.running.insert(7);
        assert!(!a.ran(7, [b"/usr/bin/ssh", b"ssh"]) && a.running.is_empty());
        // the agent itself
        a.connected(s, read_process(pid));
        assert!(a.answers().is_empty());
        // only the answer is wanted
        a.started = None;
        a.connected((me.uid, 7), None);
        assert!(a.answers().is_empty() && a.none((me.uid, 7)));
        // an agent that starts takes these answers back, and those of its first moments; not sshd, which makes its own socket
        assert!(!a.ran(8, [b"/usr/lib/openssh/sshd-session", b""]) && a.none((me.uid, 7)) && a.ran(9, [b"/usr/bin/ssh-agent", b""]) && !a.none((me.uid, 7)));
        ask(&mut a, (me.uid, 7));
        assert!(!a.none((me.uid, 7)));
        a.started = Some(Instant::now() - STARTING);
        ask(&mut a, (me.uid, 7));
        assert!(a.none((me.uid, 7)));
        // the agent is gone
        drop(c.stdin.take());
        c.wait().unwrap();
        a.missed();
        assert!(ask(&mut a, s).is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }
}
