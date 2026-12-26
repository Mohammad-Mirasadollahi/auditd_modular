//! Files that matter in a container by their names: who reads a key or a token, who writes accounts or something that is started by itself, who
//! removes a log. The names are given to the kernel as the conditions of its events, so nothing else of what a container does with files is told.
//!
//! A name is only how such a file is found; whether it is told depends on what is done with it and by which container. A copy under another name is not
//! seen: what matters is the first access to the file that the system, the kubelet or an application itself uses by this name.
//! Sources: passwd(5), shadow(5), sudoers(5), sshd(8) (AUTHORIZED_KEYS FILE FORMAT), ld.so(8) (/etc/ld.so.preload), crontab(5), systemd.unit(5),
//! bash(1) (FILES), https://kubernetes.io/docs/concepts/security/service-accounts/, https://kubernetes.io/docs/concepts/storage/projected-volumes/,
//! https://kubernetes.io/docs/concepts/configuration/organize-cluster-access-kubeconfig/, https://docs.docker.com/reference/cli/docker/login/,
//! https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-files.html, containers-auth.json(5)
//! https://github.com/containers/image/blob/main/docs/containers-auth.json.5.md, core(5), proc_sys_kernel(5),
//! static pods https://kubernetes.io/docs/tasks/configure-pod-container/static-pod/, https://docs.k3s.io/installation/packaged-components ("Auto-Deploying
//! Manifests"), podman-systemd.unit(5) https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html, the sockets
//! https://docs.docker.com/engine/security/#docker-daemon-attack-surface, https://kubernetes.io/docs/setup/production-environment/container-runtimes/,
//! https://linuxcontainers.org/incus/docs/main/explanation/security/, https://github.com/canonical/lxd/blob/main/client/connection.go,
//! https://github.com/containerd/nri#security-considerations (a plugin of the engine gives containers hooks, programs that run with the engine's rights),
//! https://github.com/containerd/containerd/security/advisories/GHSA-36xw-fx78-c5r4 (CVE-2020-15257: who can talk to a shim runs programs on the host),
//! https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.systemd1.html (units are started over D-Bus),
//! https://github.com/cilium/tetragon/blob/v1.8.0/api/v1/tetragon/sensors.proto (what can be asked over Tetragon's socket: AddTracingPolicy, DeleteTracingPolicy),
//! https://docs.kernel.org/admin-guide/cgroup-v1/cgroups.html (release_agent), https://docs.kernel.org/admin-guide/binfmt-misc.html.

use crate::kernel::Did;

pub(crate) const PROC: u64 = 0x9fa0;
pub(crate) const SYSFS: u64 = 0x6265_6572;
pub(crate) const CGROUP: u64 = 0x27_e0eb;
const BINFMT: u64 = 0x4249_4e4d;

/// What such a file is for.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Kind {
    /// password hashes
    Hashes,
    /// private keys and passwords of users, clients and clouds
    Secret,
    /// the token of a Kubernetes service account
    Token,
    /// a kubeconfig
    Kube,
    /// users and groups
    Accounts,
    /// who may be root
    Sudoers,
    /// the keys that a login is accepted with
    LoginKeys,
    /// a library that is loaded into every program
    Preload,
    Cron,
    Unit,
    /// what a shell runs when it starts
    Shell,
    /// pods that the kubelet or the cluster starts by itself
    Manifest,
    /// a program that the kernel starts on the host, or a switch of the kernel
    Kernel,
    /// the memory of the host
    Memory,
    Log,
    History,
}

impl Kind {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Kind::Hashes => "hashes",
            Kind::Secret => "secret",
            Kind::Token => "token",
            Kind::Kube => "kubeconfig",
            Kind::Accounts => "accounts",
            Kind::Sudoers => "sudoers",
            Kind::LoginKeys => "login_keys",
            Kind::Preload => "preload",
            Kind::Cron => "cron",
            Kind::Unit => "unit",
            Kind::Shell => "shell",
            Kind::Manifest => "manifest",
            Kind::Kernel => "kernel",
            Kind::Memory => "memory",
            Kind::Log => "log",
            Kind::History => "history",
        }
    }
}

/// The last names that the kernel has of a file: its own, and those of the two directories above it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct Names {
    pub(crate) name: String,
    pub(crate) up: String,
    pub(crate) up2: String,
}

impl Names {
    /// As far as they go: "/etc/shadow" when the last one is the root of its file system.
    pub(crate) fn path(&self) -> String {
        match (&self.up[..], &self.up2[..]) {
            ("", _) => self.name.clone(),
            ("/", _) => format!("/{}", self.name),
            (_, "/") => format!("/{}/{}", self.up, self.name),
            _ => format!(".../{}/{}/{}", self.up2, self.up, self.name),
        }
    }

    /// What stays the same when the kubelet writes the files of a volume anew, each token of a pod some 48 minutes after the last one: always into a new directory that is called
    /// by the time (pkg/volume/util/atomic_writer.go, newTimestampDir()).
    pub(crate) fn steady(&self) -> [&str; 3] {
        [&self.name, &self.up, &self.up2].map(|n| if fits("..2*", n) { ".." } else { n })
    }
}

/// The name, the directory that it lies in ("": any; "a/b": the directory b in a), and what it is
type Named = (&'static str, &'static str, Kind);

const READ: &[Named] = &[
    ("shadow", "", Kind::Hashes), ("gshadow", "", Kind::Hashes), ("shadow-", "", Kind::Hashes), ("gshadow-", "", Kind::Hashes), ("opasswd", "", Kind::Hashes),
    ("id_rsa", "", Kind::Secret), ("id_dsa", "", Kind::Secret), ("id_ecdsa", "", Kind::Secret), ("id_ed25519", "", Kind::Secret), ("id_ecdsa_sk", "", Kind::Secret), ("id_ed25519_sk", "", Kind::Secret),
    ("credentials", ".aws", Kind::Secret), ("config.json", ".docker", Kind::Secret), (".dockerconfigjson", "", Kind::Secret), ("auth.json", "containers", Kind::Secret),
    // of Podman for root: /run/containers/0/auth.json (containers-auth.json(5))
    ("auth.json", "containers/*", Kind::Secret),
    ("application_default_credentials.json", "", Kind::Secret), ("credentials.db", "gcloud", Kind::Secret), ("msal_token_cache.json", ".azure", Kind::Secret), ("accessTokens.json", ".azure", Kind::Secret),
    (".git-credentials", "", Kind::Secret), (".netrc", "", Kind::Secret), (".pgpass", "", Kind::Secret), (".my.cnf", "", Kind::Secret), (".vault-token", "", Kind::Secret),
    ("config", ".kube", Kind::Kube), ("kubeconfig", "", Kind::Kube), ("admin.conf", "", Kind::Kube), ("super-admin.conf", "", Kind::Kube), ("kubelet.conf", "", Kind::Kube),
    ("k3s.yaml", "", Kind::Kube), ("rke2.yaml", "", Kind::Kube), ("admin.kubeconfig", "", Kind::Kube), ("client.config", "credentials", Kind::Kube),
    // the kubelet writes the files of such a volume into a directory "..2026_01_31_..." of its own
    ("token", "..2*", Kind::Token),
    ("kcore", "", Kind::Memory),
];

const WRITTEN: &[Named] = &[
    ("passwd", "etc", Kind::Accounts), ("shadow", "etc", Kind::Accounts), ("group", "etc", Kind::Accounts), ("gshadow", "etc", Kind::Accounts), ("sudoers", "etc", Kind::Sudoers), ("*", "sudoers.d", Kind::Sudoers),
    ("authorized_keys", "", Kind::LoginKeys), ("authorized_keys2", "", Kind::LoginKeys), ("ld.so.preload", "", Kind::Preload),
    ("crontab", "etc", Kind::Cron), ("*", "cron.d", Kind::Cron), ("*", "cron.hourly", Kind::Cron), ("*", "cron.daily", Kind::Cron), ("*", "cron.weekly", Kind::Cron), ("*", "cron.monthly", Kind::Cron), ("*", "crontabs", Kind::Cron),
    ("*.service", "", Kind::Unit), ("*.timer", "", Kind::Unit), ("*.container", "containers/systemd", Kind::Unit), ("*.kube", "containers/systemd", Kind::Unit),
    // kubeadm and others; k3s and RKE2, the second one also for its own pods
    ("*", "kubernetes/manifests", Kind::Manifest), ("*", "server/manifests", Kind::Manifest), ("*", "agent/pod-manifests", Kind::Manifest),
    ("profile", "etc", Kind::Shell), ("bash.bashrc", "", Kind::Shell), ("*", "profile.d", Kind::Shell), (".bashrc", "", Kind::Shell), (".bash_profile", "", Kind::Shell), (".bash_login", "", Kind::Shell),
    (".profile", "", Kind::Shell), (".zshrc", "", Kind::Shell), (".zshenv", "", Kind::Shell),
];

/// Who can talk to one of these makes any container it likes
pub(crate) const SOCKETS: &[&str] = &["docker.sock", "containerd.sock", "containerd.sock.ttrpc", "crio.sock", "podman.sock", "cri-dockerd.sock", "buildkitd.sock", "dockershim.sock", "docker-containerd.sock", "nri.sock",
                                         // Incus and LXD; the one for users with fewer rights is called unix.socket.user
                                         "unix.socket"];

/// ... the same of the host's service manager, by the system bus or its own socket: it starts any program on the host. And who can talk to Tetragon takes away
/// what this watcher hears by it, or gives it a policy that ends programs of the host
pub(crate) const SERVICES: &[&str] = &["*/system_bus_socket", "*/systemd/private", "*/tetragon.sock"];
/// The process of containerd that looks after one container; older ones had a name without a file
pub(crate) const SHIMS: &[&str] = &["*/containerd/s/*", "@/containerd-shim/*"];

/// Whether a socket is one of these, and whether it takes a user with all rights to be a way out.
pub(crate) fn socket(path: &str) -> Option<bool> {
    let name = path.rsplit('/').next().unwrap_or("");
    let one = |l: &[&str]| l.iter().any(|p| fits(p, path) || p.split('*').count() == 3 && path.contains(p.trim_matches('*')));
    if SOCKETS.contains(&name) || one(SHIMS) { Some(false) } else { one(SERVICES).then_some(true) }
}

/// ... as a condition. `bare`: a name without a file, whose first letter is a zero.
pub(crate) fn sockets() -> String {
    let of = |p: &str| p.strip_prefix('@').map_or_else(|| format!("path ~ \"{}\"", p), |b| format!("bare ~ \"{}\"", b));
    SOCKETS.iter().map(|n| format!("*/{}", n)).chain(SERVICES.iter().chain(SHIMS).map(|p| p.to_string())).map(|p| of(&p)).collect::<Vec<_>>().join(" || ")
}

/// (name, kind of the file system): what the kernel offers there under this name
const KERNEL: &[(&str, u64)] = &[("core_pattern", PROC), ("modprobe", PROC), ("hotplug", PROC), ("poweroff_cmd", PROC), ("sysrq-trigger", PROC), ("uevent_helper", SYSFS), ("release_agent", CGROUP), ("register", BINFMT)];

/// Directories that such files lie in. Whoever puts another one into the place of one of them has written all its files, and no name of a file says it.
const DIRS: &[Named] = &[
    ("sudoers.d", "", Kind::Sudoers), (".ssh", "", Kind::LoginKeys), ("cron.d", "", Kind::Cron), ("cron.hourly", "", Kind::Cron), ("cron.daily", "", Kind::Cron), ("cron.weekly", "", Kind::Cron), ("cron.monthly", "", Kind::Cron),
    ("crontabs", "", Kind::Cron), ("system", "systemd", Kind::Unit), ("user", "systemd", Kind::Unit), ("systemd", "containers", Kind::Unit), ("profile.d", "", Kind::Shell),
    ("manifests", "kubernetes", Kind::Manifest), ("manifests", "server", Kind::Manifest), ("pod-manifests", "agent", Kind::Manifest),
];

const GONE: &[Named] = &[
    ("*", "log", Kind::Log), ("wtmp", "", Kind::Log), ("btmp", "", Kind::Log), ("lastlog", "", Kind::Log), ("auth.log", "", Kind::Log), ("syslog", "", Kind::Log), ("access.log", "", Kind::Log), ("error.log", "", Kind::Log),
    (".bash_history", "", Kind::History), (".ash_history", "", Kind::History), (".sh_history", "", Kind::History), (".zsh_history", "", Kind::History), (".python_history", "", Kind::History), (".mysql_history", "", Kind::History),
    (".psql_history", "", Kind::History),
];

/// Directories whose files have names in READ that say something only together with that of the directory: under a new name nobody knows them any more.
const SECRETS: &[Named] = &[(".kube", "", Kind::Kube), (".aws", "", Kind::Secret), (".docker", "", Kind::Secret), (".azure", "", Kind::Secret), ("gcloud", "", Kind::Secret)];

/// The fields of an event that have the names of a file, and those that have its new ones
const OLD: [&str; 3] = ["name", "up", "up2"];
const NEW: [&str; 3] = ["to", "tup", "tup2"];

/// What is asked of an event by such names: `all`, and `first`, which holds whenever `all` does and needs little of the file. Every file that is renamed or deleted
/// on the host is asked for `first`, so it compares numbers: how the name begins, or that of the directory (BEGINS), each four letters of it.
pub(crate) struct Asked {
    pub(crate) first: String,
    pub(crate) all: String,
}

/// The fields of the first event, of the old name and of the new one: the numbers of the name and of its directory, and the name
const BEGINS: [(&str, &str, &str); 2] = [("n", "u", "name"), ("tn", "tu", "to")];

/// How everything begins that this pattern stands for, as a number of the kernel: its first four letters, or three and the zero that ends each name.
fn letters_of(pattern: &str) -> Option<u32> {
    let whole = format!("{}\0", pattern);
    let begin = whole.split('*').next().unwrap_or("").as_bytes();
    begin.get(..4).map(|b| u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
}

/// The files of these lists, each by its old name or by its new one.
fn asked(lists: &[([&'static str; 3], &[Named])]) -> Asked {
    let mut first: Vec<String> = lists.iter().flat_map(|(fields, list)| {
        let (n, u, name) = BEGINS[(*fields == NEW) as usize];
        list.iter().map(move |f| match (letters_of(f.0), letters_of(above(f.1).0)) {
            (Some(x), _) => format!("{} == {:#x}", n, x),
            (_, Some(x)) => format!("{} == {:#x}", u, x),
            _ => format!("{} ~ \"{}\"", name, f.0),
        })
    }).collect();
    first.sort();
    first.dedup();
    Asked { first: first.join(" || "), all: lists.iter().map(|(fields, list)| any(*fields, list, false)).collect::<Vec<_>>().join(" || ") }
}

/// "a/b" -> ("b", "a")
fn above(dirs: &str) -> (&str, &str) {
    dirs.rsplit_once('/').map_or((dirs, ""), |(a, b)| (b, a))
}

/// One name as a condition of the kernel. Numbers are compared first: that takes a tenth of the time of a text (lab).
fn condition(fields: [&str; 3], name: &str, dirs: &str, len: bool) -> String {
    let is = |f: &str, v: &str| if v.contains('*') { format!("{} ~ \"{}\"", f, v) } else { format!("{} == \"{}\"", f, v) };
    let mut parts = Vec::new();
    if name != "*" {
        if len && !name.contains('*') {
            parts.push(format!("len == {}", name.len()));
        }
        parts.push(is(fields[0], name));
    }
    let (up, up2) = above(dirs);
    for (f, v) in [(fields[1], up), (fields[2], up2)] {
        if !v.is_empty() && v != "*" {
            parts.push(is(f, v));
        }
    }
    format!("({})", parts.join(" && "))
}

fn any(fields: [&str; 3], list: &[Named], len: bool) -> String {
    list.iter().map(|n| condition(fields, n.0, n.1, len)).collect::<Vec<_>>().join(" || ")
}

/// Of the files opened.
pub(crate) fn opened() -> String {
    let kernel = KERNEL.iter().map(|(n, m)| format!("(magic == {:#x} && name == \"{}\")", m, n)).collect::<Vec<_>>().join(" || ");
    format!("(mode & 1 && ({})) || (mode & 2 && ({} || {}))", any(OLD, READ, true), any(OLD, WRITTEN, true), kernel)
}

/// What the name of a file that is only read begins with, if it can be one of READ.
pub(crate) fn letters() -> Vec<u32> {
    let mut v: Vec<u32> = READ.iter().filter_map(|n| letters_of(n.0)).collect();
    v.sort_unstable();
    v.dedup();
    v
}

pub(crate) fn deleted() -> Asked {
    asked(&[(OLD, GONE)])
}

/// Another file takes the place of one, or one gets another name.
pub(crate) fn renamed() -> Asked {
    asked(&[(NEW, WRITTEN), (OLD, GONE), (OLD, READ)])
}

/// The same act, where the condition above has no more room: one of the directories, and a log that another file takes the place of, as sed(1) -i does it.
pub(crate) fn replaced() -> Asked {
    asked(&[(NEW, DIRS), (NEW, GONE), (OLD, SECRETS)])
}

/// A second name for a file: it can be read or written by that one, or it is one that something is started by.
pub(crate) fn linked() -> String {
    format!("{} || {} || {}", any(NEW, WRITTEN, false), any(OLD, READ, false), any(OLD, WRITTEN, false))
}

pub(crate) fn pointed() -> String {
    format!("{} || {}", any(NEW, WRITTEN, false), any(NEW, DIRS, false))
}

fn fits(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        Some((a, b)) => name.len() >= a.len() + b.len() && name.starts_with(a) && name.ends_with(b),
        None => pattern == name,
    }
}

fn of(list: &[Named], f: &Names) -> Option<Kind> {
    list.iter().find(|n| {
        let (up, up2) = above(n.1);
        fits(n.0, &f.name) && (up.is_empty() || fits(up, &f.up)) && (up2.is_empty() || fits(up2, &f.up2))
    }).map(|n| n.2)
}

/// What a file is opened for, by the mode that the kernel has for it: FMODE_READ, FMODE_WRITE (linux/fs.h). Who opens a key for both (`exec 3<>id_rsa`) has read
/// it, and nobody writes to such a file to change what the system does.
pub(crate) fn opened_for(mode: u64, file: &Names, magic: u64) -> Did {
    let read = mode & 1 != 0 && kind(Did::Write, file, &Names::default(), magic).is_none() && of(READ, file).is_some();
    if mode & 2 != 0 && !read { Did::Write } else { Did::Read }
}

/// Something that starts or is trusted, by the place where it is now.
fn place(f: &Names) -> Option<Kind> {
    of(WRITTEN, f).or_else(|| of(DIRS, f))
}

/// ... and what is missed at the place where it was: a log, or a secret that can be read under another name.
fn taken(f: &Names) -> Option<Kind> {
    of(GONE, f).or_else(|| of(READ, f)).or_else(|| of(SECRETS, f))
}

/// What the file is that something was done with. `to`: its new names.
pub(crate) fn kind(did: Did, file: &Names, to: &Names, magic: u64) -> Option<Kind> {
    match did {
        Did::Read => of(READ, file),
        Did::Write if KERNEL.iter().any(|k| k.0 == file.name && k.1 == magic) => Some(Kind::Kernel),
        // the kernel's own files are no files of accounts: /proc/PID/net/... and the like
        Did::Write if matches!(magic, PROC | SYSFS | CGROUP) => None,
        Did::Write => of(WRITTEN, file),
        Did::Delete | Did::Cut => of(GONE, file),
        Did::Rename => place(to).or_else(|| taken(file)).or_else(|| of(GONE, to)),
        // each of them has the place of the other one
        Did::Exchange => place(to).or_else(|| place(file)).or_else(|| taken(file)).or_else(|| taken(to)),
        Did::Link => of(WRITTEN, to).or_else(|| of(READ, file)).or_else(|| of(WRITTEN, file)),
        Did::Symlink => place(to),
    }
}

/// Of two files that changed their names, or of one with two names: is it the first that says what it is?
pub(crate) fn by_old(did: Did, file: &Names, to: &Names) -> bool {
    match did {
        Did::Exchange => place(to).is_none() && place(file).or_else(|| taken(file)).is_some(),
        Did::Link => of(WRITTEN, to).is_none(),
        _ => to.name.is_empty() && !file.name.is_empty(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(path: &str) -> Names {
        let mut p = path.rsplit('/').map(String::from).chain(std::iter::repeat("/".into()));
        Names { name: p.next().unwrap(), up: p.next().unwrap(), up2: p.next().unwrap() }
    }

    #[test]
    fn names_and_directories() {
        let k = |did, path: &str, magic| kind(did, &names(path), &Names::default(), magic).map(|k| k.name());
        assert_eq!((k(Did::Read, "etc/shadow", 0), k(Did::Read, "v/..2026_01_31_10_11/token", 0), k(Did::Read, "src/token", 0)), (Some("hashes"), Some("token"), None));
        assert_eq!((k(Did::Read, "a/.kube/config", 0), k(Did::Read, "etc/config", 0), k(Did::Read, "etc/passwd", 0)), (Some("kubeconfig"), None, None));
        assert_eq!((k(Did::Read, "containers/0/auth.json", 0), k(Did::Read, "1000/containers/auth.json", 0), k(Did::Read, "srv/0/auth.json", 0)), (Some("secret"), Some("secret"), None));
        assert_eq!((k(Did::Write, "etc/passwd", 0), k(Did::Write, "etc/cron.d/backdoor", 0), k(Did::Write, "systemd/system/x.service", 0)), (Some("accounts"), Some("cron"), Some("unit")));
        assert_eq!((k(Did::Write, "etc/sudoers", 0), k(Did::Write, "etc/sudoers.d/x", 0)), (Some("sudoers"), Some("sudoers")));
        assert_eq!((k(Did::Write, "kubernetes/manifests/x.yaml", 0), k(Did::Write, "app/manifests/x.yaml", 0), k(Did::Write, "containers/systemd/x.container", 0)), (Some("manifest"), None, Some("unit")));
        assert_eq!((k(Did::Write, "sys/kernel/core_pattern", PROC), k(Did::Write, "a/src/core_pattern", 0), k(Did::Write, "sys/kernel/modprobe", SYSFS)), (Some("kernel"), None, None));
        assert_eq!((k(Did::Delete, "var/log/nginx.1", 0), k(Did::Delete, "root/.bash_history", 0), k(Did::Cut, "a/tmp/x", 0)), (Some("log"), Some("history"), None));
        let named = |up: &str| Names { name: "token".into(), up: up.into(), up2: "/".into() };
        assert_eq!((named("..2026_01_31_10_11").steady(), named("..2026_01_31_10_59").steady() == named("a").steady(), named("a").steady()), (["token", "..", "/"], false, ["token", "a", "/"]));
        assert!(fits("*.service", "a.service") && !fits("*.service", ".servic") && fits("..2*", "..2026") && fits("*", ""));
        assert_eq!((names("etc/shadow").path(), names("x").path(), names("root/.ssh/id_rsa").path(), Names { name: "/a/b".into(), ..Names::default() }.path()),
                   ("/etc/shadow".into(), "/x".into(), ".../root/.ssh/id_rsa".into(), "/a/b".into()));
    }

    /// Read only, written only, both
    #[test]
    fn what_a_file_is_opened_for() {
        let of = |path: &str, magic| [1, 2, 3].map(|mode| opened_for(mode, &names(path), magic));
        assert_eq!(of("root/.ssh/id_rsa", 0), [Did::Read, Did::Write, Did::Read]);
        assert_eq!((of("etc/shadow", 0), of("etc/cron.d/x", 0), of("a/tmp/x", 0)), ([Did::Read, Did::Write, Did::Write], [Did::Read, Did::Write, Did::Write], [Did::Read, Did::Write, Did::Write]));
        assert_eq!((of("sys/kernel/core_pattern", PROC), of("/kcore", PROC)), ([Did::Read, Did::Write, Did::Write], [Did::Read, Did::Write, Did::Read]));
    }

    #[test]
    fn new_names() {
        let k = |did, a: &str, b: &str| kind(did, &names(a), &names(b), 0).map(|k| k.name());
        // useradd(8) writes "passwd+" and gives it the name of the other; what is moved there from anywhere counts as well
        assert_eq!((k(Did::Rename, "etc/passwd+", "etc/passwd"), k(Did::Rename, "a/tmp/x", "etc/cron.d/x"), k(Did::Rename, "a/tmp/x", "b/tmp/y")), (Some("accounts"), Some("cron"), None));
        assert_eq!((k(Did::Rename, "var/log/a.log", "var/log/b"), k(Did::Rename, "etc/shadow", "a/tmp/x")), (Some("log"), Some("hashes")));
        // another file takes the place of a log or a history, and a directory whose files are only known with its name
        assert_eq!((k(Did::Rename, "a/tmp/x", "var/log/auth.log"), k(Did::Rename, "a/root/sedAbC", "a/root/.bash_history"), k(Did::Rename, "a/root/.kube", "a/tmp/k"), k(Did::Rename, "a/tmp/k", "a/root/.kube")),
                   (Some("log"), Some("history"), Some("kubeconfig"), None));
        // of two that change their names it does not matter which one is called first
        for (a, kind) in [("a/root/.aws", "secret"), (".ssh/id_rsa", "secret"), ("var/log/wtmp", "log"), ("etc/passwd", "accounts")] {
            assert_eq!((k(Did::Exchange, "a/tmp/k", a), k(Did::Exchange, a, "a/tmp/k")), (Some(kind), Some(kind)));
            assert_eq!([("a/tmp/k", a), (a, "a/tmp/k")].map(|(a, b)| by_old(Did::Exchange, &names(a), &names(b))), [false, true]);
        }
        assert!([replaced().all, renamed().all].iter().all(|f| f.len() < 3900), "{} {}", replaced().all.len(), renamed().all.len());
        assert_eq!((k(Did::Link, "etc/shadow", "a/tmp/x"), k(Did::Link, "a/tmp/x", "etc/cron.d/x"), k(Did::Symlink, "/tmp/x", "etc/cron.d/x"), k(Did::Symlink, "etc/shadow", "a/tmp/x")), (Some("hashes"), Some("cron"), Some("cron"), None));
        // a second name through which it is written, and one that is exchanged for another
        assert_eq!((k(Did::Link, "etc/cron.d/x", "a/tmp/x"), k(Did::Exchange, "etc/cron.d/x", "a/tmp/y"), k(Did::Exchange, "a/tmp/y", "etc/cron.d/x"), k(Did::Rename, "etc/cron.d/x", "a/tmp/y")), (Some("cron"), Some("cron"), Some("cron"), None));
        assert_eq!([("etc/cron.d/x", "a/tmp/y"), ("a/tmp/y", "etc/cron.d/x")].map(|(a, b)| by_old(Did::Exchange, &names(a), &names(b))), [true, false]);
        assert!(by_old(Did::Read, &names("etc/shadow"), &Names::default()) && !by_old(Did::Rename, &names("a/x"), &names("b/y")));
        // a whole directory
        assert_eq!((k(Did::Rename, "a/tmp/evil", "x/etc/cron.d"), k(Did::Rename, "x/etc/cron.d", "a/tmp/old"), k(Did::Symlink, "/tmp/evil", "root/.ssh"), k(Did::Exchange, "etc/systemd/system", "a/tmp/x"), k(Did::Rename, "a/tmp/evil", "app/system")),
                   (Some("cron"), None, Some("login_keys"), Some("unit"), None));
    }

    #[test]
    fn sockets_that_lead_out() {
        assert_eq!(["/run/docker.sock", "/run/containerd/s/9f8e", "@/containerd-shim/moby/x/shim.sock", "/run/dbus/system_bus_socket", "/run/systemd/private", "/run/user/1000/bus", "@/tmp/.X11-unix/X0", "docker.sock"].map(socket),
                   [Some(false), Some(false), Some(false), Some(true), Some(true), None, None, Some(false)]);
        let c = sockets();
        assert!(c.contains("path ~ \"*/docker.sock\"") && c.contains("path ~ \"*/containerd/s/*\"") && c.contains("bare ~ \"/containerd-shim/*\"") && !c.contains('@'));
        // the last name of each directory is one of a file in it
        assert!(DIRS.iter().all(|d| !d.0.contains('*') && !d.1.contains('/')) && WRITTEN.iter().filter(|w| w.0 == "*").all(|w| DIRS.iter().any(|d| d.0 == above(w.1).0 && d.1 == above(w.1).1)));
    }

    #[test]
    fn conditions_for_the_kernel() {
        assert_eq!(condition(OLD, "shadow", "", true), "(len == 6 && name == \"shadow\")");
        assert_eq!((condition(OLD, "*", "cron.d", true), condition(NEW, "*.timer", "", true), condition(OLD, "token", "..2*", false), condition(NEW, "*", "a/b", false)),
                   ("(up == \"cron.d\")".into(), "(to ~ \"*.timer\")".into(), "(name == \"token\" && up ~ \"..2*\")".into(), "(tup == \"b\" && tup2 == \"a\")".into()));
        assert_eq!(condition(OLD, "x", "a/*", false), "(name == \"x\" && up2 == \"a\")");
        // the kernel takes a filter of less than a page
        for f in [opened(), deleted().all, renamed().all, replaced().all, linked(), pointed(), sockets()] {
            assert!(f.len() < 3900, "{}", f.len());
        }
        println!("{} {} {} {} {} {} {}", opened().len(), deleted().all.len(), renamed().all.len(), replaced().all.len(), linked().len(), pointed().len(), sockets().len());
        // ... and the definition of a probe, which has the fields of the event and the first condition, as well
        for f in [deleted().first, renamed().first, replaced().first] {
            assert!(f.len() < 2500, "{}", f.len());
        }
        // the first condition holds whenever the whole one does: each of these names begins as it says, and it says nothing that is not needed
        let ask = |f: &Named| match (letters_of(f.0), letters_of(above(f.1).0)) {
            (Some(x), _) => (Some(x), None),
            (None, x) => (None, x),
        };
        assert_eq!([("log", "", Kind::Log), ("*", "log", Kind::Log), ("*.service", "", Kind::Unit), ("token", "..2*", Kind::Token), ("*", "b/system", Kind::Unit), ("ab*", "xy", Kind::Log), ("abcd*", "", Kind::Log)].map(|f| ask(&f)),
                   [(Some(b"log\0"), None), (None, Some(b"log\0")), (None, None), (Some(b"toke"), None), (None, Some(b"syst")), (None, None), (Some(b"abcd"), None)].map(|(a, b)| (a.map(|x| u32::from_ne_bytes(*x)), b.map(|x| u32::from_ne_bytes(*x)))));
        assert_eq!(asked(&[(OLD, &[("*", "log", Kind::Log), ("logs", "x", Kind::Log)]), (NEW, &[("*.timer", "", Kind::Unit), ("*", "cron.d", Kind::Cron), ("*", "crontabs", Kind::Cron), ("passwd", "etc", Kind::Accounts)])]).first,
                   ["n == 0x73676f6c", "tn == 0x73736170", "to ~ \"*.timer\"", "tu == 0x6e6f7263", "u == 0x676f6c"].join(" || "));
        // only what can lie in any directory and has no beginning is compared as a text, and only of a new name: the first event has no other
        assert!(!(deleted().first + &renamed().first + &replaced().first).contains("name ~") && renamed().first.matches('~').count() == 2);
        // a name that is only read has to be known by its first letters
        assert!(READ.iter().all(|n| n.0.len() >= 4 && !n.0.contains('*')));
        assert!(letters().contains(&u32::from_ne_bytes(*b"shad")) && letters().len() < 40, "{}", letters().len());
    }
}
