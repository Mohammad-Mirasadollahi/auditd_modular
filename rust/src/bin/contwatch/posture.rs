//! What a container may do to its host: told once, when it starts.
//!
//! It is read from the first process of the container itself: its capabilities, its namespaces and its mounts, as the kernel has them. Neither the command
//! that made the container nor the configuration of an engine can say something else. Only where engines keep the files of containers is asked of the settings of
//! those on this host, which root writes: what lies there is in a container because the engine has put it there.
//! Sources: https://attack.mitre.org/techniques/T1610/, T1611; capabilities(7) https://man7.org/linux/man-pages/man7/capabilities.7.html, namespaces(7);
//! what Docker gives a container by itself: https://docs.docker.com/engine/security/#linux-kernel-capabilities,
//! https://github.com/moby/moby/blob/master/daemon/pkg/oci/caps/defaults.go; what is dangerous to share:
//! https://kubernetes.io/docs/concepts/security/pod-security-standards/ ("Baseline"); what others give to each container: crun(1) an empty directory in place of
//! a masked one https://github.com/containers/crun/blob/1.32/src/libcrun/status.c (get_shared_empty_directory_path()), and like runc(8) the devices of the host
//! where a container has users of its own, src/libcrun/linux.c (needed_devs); systemd-nspawn(1) https://github.com/systemd/systemd/blob/v263/src/nspawn/nspawn.c;
//! Incus and LXD https://github.com/lxc/incus/blob/v7.8.0/internal/server/instance/drivers/driver_lxc.go (bindMounts); NVIDIA the sockets of its services
//! https://github.com/NVIDIA/nvidia-container-toolkit/blob/v1.18.0/internal/discover/ipc.go; where the small clusters keep it: https://docs.k3s.io/storage,
//! https://github.com/k0sproject/k0s/blob/main/pkg/config/cfgvars.go, https://github.com/k0sproject/k0s/blob/main/pkg/component/worker/containerd/component.go,
//! https://github.com/canonical/microk8s/tree/master/microk8s-resources/default-args (containerd, kubelet),
//! https://github.com/canonical/microk8s-core-addons/blob/main/addons/hostpath-storage/storage.yaml;
//! where nerdctl does: https://github.com/containerd/nerdctl/blob/v2.2.0/docs/dir.md;
//! a directory of the host that is mounted as a volume: https://docs.docker.com/engine/storage/volumes/ (driver `local`, "o=bind"),
//! https://kubernetes.io/docs/concepts/storage/volumes/#local; or as a layer of one: https://docs.docker.com/reference/cli/docker/volume/create/ (`--opt type=`, which goes to
//! mount(8)), https://github.com/containers/podman/blob/v5.6.2/docs/source/markdown/options/volume.md ("Overlay Volume Mounts").

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::{Duration, Instant};
use auditd_modular::container::docker_roots;
use auditd_modular::process::lines;
use crate::files::SOCKETS;
use crate::image::{below, made_of, mounts, on_its_disk, Mount, View, MOUNTS_OF_HOST};
use crate::kernel::{Is, Spaces};

/// Capabilities that lead out of a container, or into another one: their numbers in linux/capability.h
const CAPS: &[(u32, &str)] = &[(2, "dac_read_search"), (12, "net_admin"), (16, "sys_module"), (17, "sys_rawio"), (19, "sys_ptrace"), (21, "sys_admin"), (22, "sys_boot"), (25, "sys_time"), (32, "mac_override"), (33, "mac_admin"),
                                (34, "syslog"), (38, "perfmon"), (39, "bpf")];
/// With any of these alone a process can take over the host
const STRONG: &[&str] = &["dac_read_search", "sys_module", "sys_rawio", "sys_ptrace", "sys_admin", "bpf"];

/// Directories of the host: who writes there runs programs on the host, or changes what it trusts
const WRITE: &[&str] = &["/bin", "/boot", "/etc", "/home", "/lib", "/lib64", "/root", "/sbin", "/usr", "/var/spool/cron", "/var/log", "/var/lib/docker", "/var/lib/containerd", "/var/lib/containers", "/var/lib/kubelet",
                         "/var/lib/rancher", "/var/lib/etcd", "/var/lib/k0s", "/var/snap/microk8s", "/opt/cni", "/run", "/dev", "/sys", "/proc"];
/// ... who reads there has its secrets
const READ: &[&str] = &["/etc", "/home", "/root", "/var/lib/docker", "/var/lib/containerd", "/var/lib/containers", "/var/lib/kubelet", "/var/lib/rancher", "/var/lib/etcd", "/var/lib/k0s", "/var/snap/microk8s", "/var/spool/cron", "/proc", "/dev", "/run"];
/// Directories of the engines, which have what they put into each container
const ENGINES: &[&str] = &["/var/lib/docker/containers/", "/var/lib/docker/volumes/", "/var/lib/docker/overlay2/", "/var/lib/docker/rootfs/", "/var/lib/docker/buildkit/", "/var/lib/containerd/io.containerd.",
                           // Docker starts a containerd of its own where the host has none (libcontainerd/supervisor/remote_daemon.go)
                           "/var/lib/docker/containerd/daemon/io.containerd.", "/run/docker/containerd/daemon/io.containerd.",
                           "/var/lib/containers/storage/", "/run/containerd/io.containerd.", "/run/k3s/containerd/io.containerd.", "/run/containers/storage/", "/run/crio/",
                           // K3s, RKE2, k0s and MicroK8s: a containerd of their own, and the volumes that they make themselves
                           "/var/lib/rancher/k3s/agent/containerd/io.containerd.", "/var/lib/rancher/rke2/agent/containerd/io.containerd.", "/var/lib/rancher/k3s/storage/", "/var/lib/k0s/containerd/io.containerd.",
                           "/run/k0s/containerd/io.containerd.", "/var/snap/microk8s/common/var/lib/containerd/io.containerd.", "/var/snap/microk8s/common/run/containerd/io.containerd.", "/var/snap/microk8s/common/default-storage/"];
/// Files and devices of the host that many containers have. Who writes there gets nothing by it
const HARMLESS: &[&str] = &["/etc/localtime", "/usr/share/zoneinfo/", "/etc/timezone", "/etc/hostname", "/etc/os-release", "/etc/machine-id", "/run/nvidia-persistenced/socket", "/run/nvidia-fabricmanager/socket",
                            "/dev/null", "/dev/zero", "/dev/full", "/dev/tty", "/dev/random", "/dev/urandom", "/dev/fuse", "/dev/net/tun", "/dev/shm", "/dev/pts", "/dev/mqueue", "/dev/termination-log"];
/// ... and those that only may be read: the names that the host knows, and the certificates that it trusts. Who writes there leads the host elsewhere
const TO_READ: &[&str] = &["/etc/hosts", "/etc/resolv.conf", "/run/systemd/resolve/", "/etc/ssl/certs", "/etc/ca-certificates", "/etc/pki/ca-trust", "/etc/pki/java", "/etc/pki/rpm-gpg", "/etc/pki/tls/certs", "/etc/pki/tls/cert.pem",
                           "/etc/pki/tls/openssl.cnf"];
/// Where the kubelet has the directories of its pods: by itself, in k0s and in MicroK8s. Any other place ("--root-dir") is known by the unique ID of the pod
const KUBELETS: &[&str] = &["/var/lib/kubelet", "/var/lib/k0s/kubelet", "/var/snap/microk8s/common/var/lib/kubelet"];
/// File systems of the kernel that Incus and LXD show to each container. Who has users of his own is nobody there: the files are those of the host's root
const OF_KERNEL: &[&str] = &["/sys/firmware/efi/efivars", "/sys/fs/fuse/connections", "/sys/fs/pstore", "/sys/kernel/config", "/sys/kernel/debug", "/sys/kernel/security", "/sys/kernel/tracing", "/dev/zfs"];

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Posture {
    pub(crate) signs: BTreeSet<&'static str>,
    pub(crate) caps: Vec<&'static str>,
    /// directories and files of the host in the container
    pub(crate) paths: BTreeSet<String>,
    /// there was no time to look at all of its mounts
    pub(crate) late: bool,
}

/// So long may that take. The mounts of a usual container take less than one thousandth of a second, but who makes one likes to have thousands of them, with the layers of thousands of overlays, and an
/// ordinary user makes hundreds of such containers one after the other: so long may it take for all of a minute, and for each one there is always so much.
const LOOKS: Duration = Duration::from_millis(250);
const ALL_LOOKS: Duration = Duration::from_secs(6);
const ONE_LOOK: Duration = Duration::from_millis(5);

// when this minute began, and how long it took in it
thread_local!(static LOOKED: RefCell<(Option<Instant>, Duration)> = RefCell::default());

/// So long may it take for the next one.
fn may_look() -> Duration {
    LOOKED.with_borrow_mut(|l| {
        if l.0.map_or(true, |t| t.elapsed() >= Duration::from_secs(60)) {
            *l = (Some(Instant::now()), Duration::ZERO);
        }
        LOOKS.min(ALL_LOOKS.saturating_sub(l.1)).max(ONE_LOOK)
    })
}

/// What Docker keeps in its own directory for its containers, wherever that is: for a user without root in his home directory (rootless), with "userns-remap" one
/// further down, or where "data-root" says
const KEPT: &[&str] = &["containers/", "volumes/", "overlay2/", "rootfs/", "buildkit/", "containerd/daemon/io.containerd."];
const ROOTLESS: &str = "/.local/share/docker/";
/// nerdctl without root: its own directory, and that of its containerd
const ROOTLESS_NERDCTL: &[&str] = &["/.local/share/nerdctl/", "/.local/share/containerd/io.containerd."];
/// systemd-nspawn(1) has a directory for each container in here, and beside these the settings of containers
const NSPAWN: &str = "/run/systemd/nspawn/";
/// ... and Podman, which has the files that it makes for a container in the directory of the user's session: /run/user/UID/containers/overlay-containers/ID/userdata
const ROOTLESS_PODMAN: &str = "/.local/share/containers/storage/";
const SESSIONS: &str = "/run/user/";
/// Docker gives each plugin a directory of its own in here, by its ID (plugin/v2/plugin_linux.go, InitSpec())
const PLUGINS: &str = "/run/docker/plugins/";
/// In place of the unique ID of a pod: it is one, and nobody knows which
pub(crate) const ANY: &str = "*";
/// Settings of the others that name another directory: the file, the key, and what follows in there. containers-storage.conf(5); containerd-config.toml(5)
const SETTINGS: &[(&str, &str, &str)] = &[("/etc/containers/storage.conf", "graphroot", "/"), ("/usr/share/containers/storage.conf", "graphroot", "/"), ("/etc/containerd/config.toml", "root", "/io.containerd.")];

thread_local!(static ELSEWHERE: RefCell<(Option<Instant>, Vec<String>)> = RefCell::default());

/// The first `key = "value"` of a file in TOML. (The one that is meant stands before all others of that name.)
fn setting(file: &str, key: &str) -> Option<String> {
    let value = |l: &str| Some(l.trim().strip_prefix(key)?.trim_start().strip_prefix('=')?.trim().strip_prefix(['"', '\''])?.split(['"', '\'']).next()?.trim_end_matches('/').to_string());
    lines(file).find_map(|l| value(&l)).filter(|v| v.len() > 1 && v.starts_with('/'))
}

/// Where the engines of this host have such directories by their own settings, which can change.
fn elsewhere() -> Vec<String> {
    let docker = docker_roots().into_iter().flat_map(|r| KEPT.iter().map(move |k| format!("{}/{}", r.display(), k)));
    docker.chain(SETTINGS.iter().filter_map(|(file, key, next)| Some(setting(file, key)? + next))).collect()
}

/// A place on the host, and the directory there that its file system is mounted on.
pub(crate) type Place<'a> = (&'a str, String);

/// All places where the host has the file or directory `root` of the file system `dev`: that of the mount that begins deepest in there comes first.
pub(crate) fn places<'a>(dev: u32, root: &str, host: impl IntoIterator<Item = &'a Mount>) -> Vec<Place<'a>> {
    let rest = |h: &Mount| if h.root == "/" { Some(root.trim_end_matches('/').to_string()) } else { root.strip_prefix(&h.root[..]).filter(|r| r.is_empty() || r.starts_with('/')).map(str::to_string) };
    let mut all: Vec<(&Mount, String)> = host.into_iter().filter(|h| h.dev == dev).filter_map(|h| Some((h, rest(h)?))).collect();
    all.sort_by_key(|(h, _)| (std::cmp::Reverse(h.root.len()), h.point.len()));
    all.into_iter().map(|(h, r)| (&h.point[..], if r.is_empty() { h.point.clone() } else { format!("{}{}", h.point.trim_end_matches('/'), r) })).collect()
}

/// ... that no engine has mounted there.
fn outside<'a, 'b>(all: &'b [Place<'a>]) -> Vec<&'b Place<'a>> {
    let own = |on: &str| of_engine(on, ANY) || KUBELETS.iter().any(|k| on.strip_prefix(k).map_or(false, |r| r.starts_with("/plugins/")));
    all.iter().filter(|p| !own(p.0)).collect()
}

/// Of these places the ones that say what it is. An engine can be told to mount a directory of the host among its own (a volume of the driver `local` with
/// "o=bind", a PersistentVolume of the kind `local`, a `subPath`): it is still that directory. What the host has nowhere else is a volume.
pub(crate) fn real<'a, 'b>(all: &'b [Place<'a>]) -> Vec<&'b Place<'a>> {
    let outside = outside(all);
    if outside.is_empty() { all.iter().collect() } else { outside }
}

/// The mounts of the host, by their file systems too: it and a container can have thousands of mounts each.
struct Host<'a> {
    all: &'a [Mount],
    of: HashMap<u32, Vec<&'a Mount>>,
}

impl<'a> Host<'a> {
    fn new(all: &'a [Mount]) -> Host<'a> {
        let mut of: HashMap<u32, Vec<&Mount>> = HashMap::new();
        all.iter().for_each(|m| of.entry(m.dev).or_default().push(m));
        Host { all, of }
    }

    fn places(&self, dev: u32, root: &str) -> Vec<Place<'a>> {
        places(dev, root, self.of.get(&dev).into_iter().flatten().copied())
    }

    /// All places of this path of the host: the file system that lies there, wherever else that is.
    fn places_of(&self, path: &str) -> Vec<Place<'a>> {
        on_its_disk(self.all, path).map(|(m, at)| self.places(m.dev, &at)).filter(|l| !l.is_empty()).unwrap_or_else(|| vec![("", path.to_string())])
    }

    /// What is behind a mount: all places of it, and whether files there are only read. An overlay that the host has nowhere outside of its engines was made for containers, and what
    /// it shows are directories of the host: a volume of the driver `local` with "type=overlay", `podman run -v DIR:/x:O`. `root`: the directory of the file system that is meant.
    fn behind(&self, m: &Mount, root: &str, read_only: bool) -> Vec<(Vec<Place<'a>>, bool)> {
        let all = self.places(m.dev, root);
        let layers = if m.kind == "overlay" && outside(&all).is_empty() { made_of(m, root) } else { Vec::new() };
        layers.into_iter().map(|(dir, reads)| (self.places_of(&dir), reads || read_only)).chain([(all, read_only)]).collect()
    }
}

/// Is it in the directory that the kubelet has for this pod? `pod`: its unique ID, or ANY; empty: it is none.
fn of_pod(path: &str, pod: &str) -> bool {
    match pod {
        "" => false,
        ANY => KUBELETS.iter().any(|k| path.strip_prefix(k).map_or(false, |r| r.starts_with("/pods/"))),
        _ => path.split("/pods/").skip(1).any(|r| r.strip_prefix(pod).map_or(false, |r| r.is_empty() || r.starts_with('/'))),
    }
}

fn listed(path: &str, list: &[&str]) -> bool {
    list.iter().any(|u| if u.ends_with('/') || u.ends_with('.') { path.starts_with(u) } else { below(path, u) })
}

/// Is it something that an engine or the kubelet has made for its containers? `pod`: as for of_pod().
fn of_engine(path: &str, pod: &str) -> bool {
    listed(path, ENGINES)
        || of_pod(path, pod)
        || path.strip_prefix(NSPAWN).is_some_and(|p| p.contains('/'))
        || path.strip_prefix(PLUGINS).is_some_and(|p| p.split('/').next().is_some_and(|id| id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())))
        // crun(1) hides directories of the container under an empty one, in its own directory: /run/crun, or with containerd /run/containerd/runc/k8s.io
        || path.starts_with("/run/") && path.ends_with("/.empty-directory")
        || ROOTLESS_NERDCTL.iter().any(|d| path.contains(d))
        || path.strip_prefix(SESSIONS).and_then(|p| p.split_once("/containers/")).is_some_and(|(uid, p)| !uid.contains('/') && p.split_once('/').is_some_and(|(d, _)| d.ends_with("-containers")))
        || path.contains(ROOTLESS_PODMAN) || path.split_once(ROOTLESS).is_some_and(|(_, p)| KEPT.iter().any(|k| p.starts_with(k)))
        || ELSEWHERE.with_borrow_mut(|e| {
            if e.0.map_or(true, |t| t.elapsed() > Duration::from_secs(60)) {
                *e = (Some(Instant::now()), elsewhere());
            }
            e.1.iter().any(|d| path.starts_with(d))
        })
}

/// What an engine or the kubelet put into the container by itself, and what nobody has a secret in. `only_read`: nothing is written there, or can be.
pub(crate) fn usual(path: &str, pod: &str, only_read: bool) -> bool {
    listed(path, HARMLESS) || only_read && listed(path, TO_READ) || of_engine(path, pod)
}

/// The name that has the lists above for a place.
fn plain(path: &str) -> String {
    path.strip_prefix("/var/run").map_or(path.to_string(), |r| format!("/run{}", r))
}

/// Is `path` in the container something that must not be there? A directory above a listed one has it too.
fn matters(path: &str, read_only: bool) -> bool {
    let p = plain(path);
    let list = if read_only { READ } else { WRITE };
    list.iter().any(|d| below(&p, d) || below(d, &p) && p != "/var" && p != "/opt" || p == "/var")
}

/// None: they did not come in time.
pub(crate) fn mounts_of_host() -> Option<Vec<Mount>> {
    mounts(1, MOUNTS_OF_HOST)
}

/// `all`: the capabilities that the host's first process may have; `is`, `view`: of the first process of the container. `given`: when that one was gone before
/// its mounts were read, what its engine wrote down (container.rs), as the host calls it, and whether it may only be read. `pod`: as for of_pod().
pub(crate) fn posture(is: &Is, host: &Spaces, all: u64, view: Option<&View>, given: &[(String, bool)], mounts: &[Mount], pod: &str) -> Posture {
    let mut p = Posture::default();
    // of a user namespace of its own: capabilities, and root, count only for what belongs to that
    let own_users = is.users > 0;
    p.caps = CAPS.iter().filter(|c| is.bound >> c.0 & 1 == 1).map(|c| c.1).collect();
    if !own_users {
        if is.bound & all == all && all != 0 && is.seccomp == 0 {
            p.signs.insert("privileged");
        } else if p.caps.iter().any(|c| STRONG.contains(c)) {
            p.signs.insert("capability");
        }
    }
    for s in is.spaces.shared(host) {
        match s {
            "pid" => p.signs.insert("host_pid"),
            "net" => p.signs.insert("host_net"),
            "ipc" => p.signs.insert("host_ipc"),
            _ => false,
        };
    }
    // what each container has its own of; the host's, when they share the namespace that it shows. At another place than its own it was given to it
    let signs = p.signs.clone();
    let shown = |m: &&Mount| match m.kind.as_str() {
        "proc" => !signs.contains("host_pid") || !below(&m.point, "/proc"),
        "sysfs" => !signs.contains("host_net") || !below(&m.point, "/sys"),
        "mqueue" => !signs.contains("host_ipc"),
        "cgroup" | "cgroup2" | "devpts" => false,
        // its own root directory is none of the host. But that of the host can be an overlay as well: a system that keeps its disk as it is
        "overlay" => m.point != "/",
        _ => true,
    };
    let has = view.map_or(&[][..], |v| &v.mounts);
    let (began, may, host, mut known) = (Instant::now(), may_look(), Host::new(mounts), HashSet::new());
    // the same directory at a hundred places is one
    let own = has.iter().filter(shown).filter(|m| known.insert((m.dev, &m.root, m.read_only))).flat_map(|m| host.behind(m, &m.root, m.read_only));
    // made on top of all of the host: of the layers of an image nothing else is asked, for images lie where somebody likes to have them
    let whole = |l: &(Vec<Place>, bool)| l.0.iter().any(|p| p.1 == "/");
    let on_top = has.iter().filter(|m| m.point == "/" && m.kind == "overlay").flat_map(|m| made_of(m, "/")).map(|(dir, reads)| (host.places_of(&dir), reads)).filter(whole);
    let written = given.iter().flat_map(|(path, read_only)| match on_its_disk(mounts, path).filter(|m| m.0.kind == "overlay") {
        Some((m, at)) => host.behind(m, &at, *read_only),
        None => vec![(host.places_of(path), *read_only)],
    });
    // what lies at the top first: that says the most
    for (all, read_only) in on_top.chain(written).chain(own) {
        if began.elapsed() > may {
            p.late = true;
            break;
        }
        let all = real(&all);
        let is = |f: &dyn Fn(&str) -> bool| all.iter().map(|p| &p.1).find(|p| f(p));
        let (sign, path) = if let Some(p) = is(&|p| SOCKETS.contains(&p.rsplit('/').next().unwrap_or(""))) {
            ("runtime_socket", p)
        } else if let Some(p) = is(&|p| p == "/") {
            ("host_root", p)
        } else if is(&|p| usual(&plain(p), pod, read_only) || own_users && OF_KERNEL.iter().any(|d| below(p, d))).is_some() {
            continue;
        } else if let Some(p) = is(&|p| matters(p, read_only)) {
            ("host_path", p)
        } else {
            continue;
        };
        p.signs.insert(sign);
        p.paths.insert(path.clone());
    }
    LOOKED.with_borrow_mut(|l| l.1 += began.elapsed());
    // what lies in a directory that is there too goes without saying
    let all = p.paths.clone();
    p.paths.retain(|x| !all.iter().any(|d| d != x && (d == "/" || below(x, d))) || SOCKETS.contains(&x.rsplit('/').next().unwrap_or("")));
    p
}

/// What a program that came in from outside may do that the container may not (`own`: its capabilities), as with `docker exec --privileged`: the sign and
/// the capabilities. None: nothing that matters.
pub(crate) fn beyond(is: &Is, own: u64, all: u64) -> Option<(&'static str, Vec<&'static str>)> {
    let caps: Vec<&str> = CAPS.iter().filter(|c| (is.bound & !own) >> c.0 & 1 == 1).map(|c| c.1).collect();
    let sign = if is.bound & all == all && is.seccomp == 0 { "privileged" } else { "capability" };
    (is.users == 0 && caps.iter().any(|c| STRONG.contains(c))).then_some((sign, caps))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::mount;

    /// Whoever makes a container makes thousands of mounts in it, of a disk that the host has at a thousand places: that takes no more than its time.
    #[test]
    fn very_many_mounts() {
        let all = |n: usize, line: &dyn Fn(usize) -> String| (0..n).map(|i| mount(&line(i)).unwrap()).collect::<Vec<_>>();
        let is = Is { users: 0, ..Is::default() };
        let of = |view: Vec<Mount>, host: &[Mount]| {
            let began = Instant::now();
            let p = posture(&is, &Spaces::default(), 0, Some(&View::from(view)), &[], host, "");
            (p.signs.contains("host_path"), p.late, began.elapsed())
        };
        let host = all(3000, &|i| format!("{} 1 8:2 {} rw - ext4 /dev/a rw", i + 1, if i == 0 { "/ /".into() } else { format!("/data/{0} /x/{0}", i) }));
        // each one another directory of the same disk, and the same one at many places; the last one matters
        let last = "9 1 8:2 /etc/shadow /etc/shadow rw - ext4 /dev/a rw";
        for same in [false, true] {
            let mut view = all(3000, &|i| format!("{} 1 8:2 /srv/{} /y/{} rw - ext4 /dev/a rw", i + 10, if same { 1 } else { i }, i));
            view.push(mount(last).unwrap());
            let (found, late, took) = of(view, &host);
            assert!(found && !late && took < LOOKS, "{} {} {:?}", found, late, took);
        }
        // overlays, each with many layers: all of them would take minutes
        let mut view = all(3000, &|i| format!("{0} 1 0:{0} / /y/{0} rw - overlay o rw,lowerdir={1}/{0}", i + 10, (0..60).map(|n| format!("/l/{}", n)).collect::<Vec<_>>().join(":")));
        view.push(mount(last).unwrap());
        let many = all(30_000, &|i| format!("{} 1 8:2 /data/{1} /l/{1} rw - ext4 /dev/a rw", i + 1, i));
        let (found, late, took) = of(view.clone(), &many);
        assert!(!found && late && took >= LOOKS && took < LOOKS * 8, "{} {} {:?}", found, late, took);
        assert!(LOOKED.with_borrow(|l| l.1) >= LOOKS);
        // the time for all of this minute is used up: a usual one still has enough
        LOOKED.with_borrow_mut(|l| l.1 = ALL_LOOKS);
        let (found, late, _) = of(vec![mount(last).unwrap()], &host);
        assert!(found && !late && may_look() == ONE_LOOK);
        let (_, late, took) = of(view, &many);
        assert!(late && took < LOOKS, "{:?}", took);
        LOOKED.with_borrow_mut(|l| *l = (Instant::now().checked_sub(Duration::from_secs(60)), ALL_LOOKS));
        assert_eq!(may_look(), LOOKS);
    }

    const HOST: Spaces = Spaces { mnt: 1, pid: 2, net: 3, ipc: 4, uts: 5, cgroup: 6 };
    const ALL: u64 = 0x1ff_ffff_ffff;
    /// what Docker leaves to a container
    const USUAL_CAPS: u64 = 0xa804_25fb;

    fn list(l: &[&str]) -> Vec<Mount> {
        l.iter().map(|l| mount(l).unwrap()).collect()
    }

    /// What an engine puts into each container, when it keeps that somewhere else.
    #[test]
    fn engines_with_a_directory_of_their_own() {
        let f = std::env::temp_dir().join(format!("amod-posture-{}", std::process::id()));
        std::fs::write(&f, "# graphroot = \"/no\"\n[storage]\ngraphroots = \"/no\"\n  graphroot= '/srv/podman/' # here\ngraphroot = \"/no\"\n").unwrap();
        let of = |key: &str| setting(f.to_str().unwrap(), key);
        assert_eq!((of("graphroot"), of("root"), setting("/no such", "graphroot")), (Some("/srv/podman".into()), None, None));
        for (text, is) in [("root = \"/\"\n", None), ("root = 7\n", None), ("root = \"data\"\n", None), ("root = \"/data\"\n", Some("/data"))] {
            std::fs::write(&f, text).unwrap();
            assert_eq!(of("root").as_deref(), is, "{}", text);
        }
        std::fs::remove_file(&f).unwrap();
        ELSEWHERE.with_borrow_mut(|e| *e = (Some(Instant::now()), vec!["/srv/docker/volumes/".into(), "/data/io.containerd.".into()]));
        for p in ["/srv/docker/volumes/v/_data", "/data/io.containerd.grpc.v1.cri/sandboxes/x/resolv.conf", "/home/a/.local/share/docker/containers/x/hostname", "/home/a/.local/share/containers/storage/volumes/v/_data",
                  "/home/a/.local/share/nerdctl/1935db59/containers/default/x/hostname", "/home/a/.local/share/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/7/fs",
                  "/run/systemd/nspawn/propagate/web", "/run/systemd/nspawn/web/unix-export"] {
            assert!([ANY, "", "0a1b"].iter().all(|pod| usual(p, pod, false)), "{}", p);
        }
        for (p, is) in [("/run/crun/.empty-directory", true), ("/run/containerd/runc/k8s.io/.empty-directory", true), ("/run/crun", false), ("/run/crun/x/config.json", false), ("/run/containerd/runc/k8s.io", false),
                        ("/etc/.empty-directory", false)] {
            assert_eq!(usual(p, "", true), is, "{}", p);
        }
        for p in ["/srv/docker", "/srv/docker/daemon.json", "/data", "/data/db", "/home/a/.local/share/docker", "/home/a/.local/share/docker/engine-id", "/home/a/.local/share/containers", "/home/a", "/run/systemd/nspawn", "/run/systemd/nspawn/web.nspawn"] {
            assert!(!usual(p, ANY, true), "{}", p);
        }
        // the directory of the pod itself, wherever its kubelet has that; of a pod that is not known, that of any where kubelets have them
        for (p, own, any) in [("/var/lib/kubelet/pods/0a1b/etc-hosts", true, true), ("/var/lib/k0s/kubelet/pods/0a1b/volumes/x", true, true), ("/data/kubelet/pods/0a1b/etc-hosts", true, false), ("/var/lib/kubelet/pods/0a1b2/etc-hosts", false, true),
                              ("/var/lib/kubelet/pods", false, false), ("/var/lib/kubelet/pods/", false, true), ("/var/lib/kubelet/pki/x", false, false), ("/data/kubelet/pods/9/etc-hosts", false, false)] {
            assert_eq!((usual(p, "0a1b", false), usual(p, ANY, false), usual(p, "", true)), (own, any, false), "{}", p);
        }
        // and by the settings of this host
        assert!(elsewhere().iter().any(|d| d == "/var/lib/docker/volumes/"));
    }

    #[test]
    fn who_comes_in_with_more() {
        let of = |bound, seccomp, users, own| beyond(&Is { bound, seccomp, users, ..Is::default() }, own, ALL).map(|(s, c)| (s, c.join(",")));
        assert_eq!((of(USUAL_CAPS, 2, 0, USUAL_CAPS), of(ALL, 0, 0, ALL), of(USUAL_CAPS | 1 << 12, 2, 0, USUAL_CAPS)), (None, None, None));
        let (sign, caps) = of(ALL, 0, 0, USUAL_CAPS).unwrap();
        assert!(sign == "privileged" && caps.starts_with("dac_read_search,net_admin,sys_module") && caps.ends_with(",bpf"));
        assert_eq!(of(USUAL_CAPS | 1 << 19, 2, 0, USUAL_CAPS), Some(("capability", "sys_ptrace".into())));
        // only over what belongs to its own user namespace
        assert_eq!(of(ALL, 0, 1, USUAL_CAPS), None);
    }

    fn of(is: Is, view: &[&str]) -> (String, String, String) {
        let host = list(&["1 0 8:2 / / rw - ext4 /dev/sda2 rw", "2 1 0:20 / /run rw - tmpfs tmpfs rw", "3 1 0:21 / /proc rw - proc proc rw", "4 1 8:3 / /var/lib/docker rw - ext4 /dev/sda3 rw", "5 1 0:22 / /sys rw - sysfs sysfs rw"]);
        let v = View::from(list(view));
        let p = posture(&is, &HOST, ALL, Some(&v), &[], &host, "1");
        (p.signs.into_iter().collect::<Vec<_>>().join(","), p.caps.join(","), p.paths.into_iter().collect::<Vec<_>>().join(","))
    }

    #[test]
    fn signs() {
        let own = Spaces { mnt: 11, pid: 12, net: 13, ipc: 14, uts: 15, cgroup: 16 };
        let usual = Is { bound: USUAL_CAPS, seccomp: 2, spaces: own, ..Is::default() };
        let t = |a: &str, b: &str, c: &str| (a.to_string(), b.to_string(), c.to_string());
        let root = "10 9 0:50 / / rw - overlay overlay rw,lowerdir=/a,upperdir=/b";
        // what Docker mounts into each one
        let docker = [root, "11 10 0:51 / /proc rw - proc proc rw", "12 10 8:3 /containers/x/resolv.conf /etc/resolv.conf rw - ext4 /dev/sda3 rw", "13 10 0:52 / /sys ro - sysfs sysfs ro", "14 10 8:3 /volumes/v/_data /data rw - ext4 /dev/sda3 rw"];
        assert_eq!(of(usual, &docker), t("", "", ""));
        assert_eq!(of(Is { bound: ALL, seccomp: 0, ..usual }, &docker).0, "privileged");
        assert_eq!(of(Is { bound: ALL, seccomp: 0, users: 1, ..usual }, &docker).0, "");
        assert_eq!(of(Is { bound: USUAL_CAPS | 1 << 21, ..usual }, &[root]), t("capability", "sys_admin", ""));
        assert_eq!(of(Is { bound: USUAL_CAPS | 1 << 12, ..usual }, &[root]), t("", "net_admin", ""));
        assert_eq!(of(Is { spaces: Spaces { pid: 2, net: 3, ..own }, ..usual }, &[root, "11 10 0:21 / /proc rw - proc proc rw", "12 10 0:22 / /sys ro - sysfs sysfs ro"]).0, "host_net,host_pid");
        // a DaemonSet that looks at its node: hostPID, and /proc of the node at a place of its own
        assert_eq!(of(Is { spaces: Spaces { pid: 2, ..own }, ..usual }, &[root, "11 10 0:70 / /proc rw - proc proc rw", "12 10 0:21 / /host/proc ro - proc proc rw"]), t("host_path,host_pid", "", "/proc"));
        assert_eq!(of(usual, &[root, "12 10 8:2 / /host ro - ext4 /dev/sda2 rw"]), t("host_root", "", "/"));
        assert_eq!(of(usual, &[root, "12 10 0:20 /docker.sock /var/run/docker.sock rw - tmpfs tmpfs rw"]), t("runtime_socket", "", "/run/docker.sock"));
        assert_eq!(of(usual, &[root, "12 10 0:21 / /hostproc rw - proc proc rw"]), t("host_path", "", "/proc"));
        assert_eq!(of(usual, &[root, "12 10 8:2 /etc /x rw - ext4 /dev/sda2 rw", "13 10 8:2 /srv/data /y rw - ext4 /dev/sda2 rw", "14 10 8:2 /usr /z ro - ext4 /dev/sda2 rw", "15 10 8:2 /etc/localtime /etc/localtime ro - ext4 /dev/sda2 rw"]),
                   t("host_path", "", "/etc"));
        assert_eq!(of(usual, &[root, "12 10 8:3 / /d rw - ext4 /dev/sda3 rw", "13 10 8:2 /var /v ro - ext4 /dev/sda2 rw", "14 10 0:20 / /r rw - tmpfs tmpfs rw"]), t("host_path", "", "/run,/var"));
        assert_eq!(of(usual, &[root, "12 10 8:2 / /h rw - ext4 /dev/sda2 rw", "13 12 0:20 / /h/run rw - tmpfs tmpfs rw", "14 10 0:20 /docker.sock /s rw - tmpfs tmpfs rw"]), t("host_path,host_root,runtime_socket", "", "/,/run/docker.sock"));
        assert_eq!(of(usual, &[root, "12 10 8:2 /var/lib/kubelet/pods/1/etc-hosts /etc/hosts rw - ext4 /dev/sda2 rw", "13 10 8:2 /var/lib/kubelet /k ro - ext4 /dev/sda2 rw"]), t("host_path", "", "/var/lib/kubelet"));
    }

    /// What runtimes, engines and clusters put into each container.
    #[test]
    fn nothing_that_somebody_has_chosen() {
        let host = list(&["1 0 8:2 / / rw - ext4 /dev/sda2 rw", "2 1 0:28 / /run rw - tmpfs tmpfs rw", "3 1 0:6 / /dev rw - devtmpfs udev rw", "4 1 0:22 / /sys rw - sysfs sysfs rw", "5 4 0:7 / /sys/kernel/debug rw - debugfs debugfs rw",
                          "6 4 0:23 / /sys/fs/pstore rw - pstore pstore rw"]);
        let root = "10 9 0:50 / / rw - overlay overlay rw,lowerdir=/a,upperdir=/b";
        let of = |users: u32, view: &[&str]| {
            let is = Is { bound: USUAL_CAPS, seccomp: 2, users, spaces: Spaces { mnt: 11, pid: 12, net: 13, ipc: 14, uts: 15, cgroup: 16 }, ..Is::default() };
            let p = posture(&is, &HOST, ALL, Some(&View::from(list(&[&[root], view].concat()))), &[], &host, "0a1b");
            (p.signs.into_iter().collect::<Vec<_>>().join(","), p.paths.into_iter().collect::<Vec<_>>().join(","))
        };
        let t = |a: &str, b: &str| (a.to_string(), b.to_string());
        // crun in place of a masked directory; the devices of a container with users of its own; systemd-nspawn; a card of NVIDIA
        for (users, view) in [(0, vec!["11 10 0:28 /crun/.empty-directory /proc/acpi ro - tmpfs tmpfs rw", "12 10 0:28 /crun/.empty-directory /sys/firmware ro - tmpfs tmpfs rw"]),
                              (1, ["null", "zero", "full", "tty", "random", "urandom"].map(|d| format!("11 10 0:6 /{0} /dev/{0} rw - devtmpfs udev rw", d)).iter().map(|l| &**l).collect()),
                              (1, vec!["11 10 0:28 /systemd/nspawn/propagate/web /run/host/incoming ro - tmpfs tmpfs rw"]),
                              (0, vec!["11 10 0:28 /nvidia-persistenced/socket /run/nvidia-persistenced/socket ro - tmpfs tmpfs rw"]),
                              // Incus and LXD, whose containers have users of their own
                              (1, vec!["11 10 0:6 /fuse /dev/fuse rw - devtmpfs udev rw", "12 10 0:6 /net/tun /dev/net/tun rw - devtmpfs udev rw", "13 10 0:7 / /sys/kernel/debug rw - debugfs debugfs rw", "14 10 0:23 / /sys/fs/pstore rw - pstore pstore rw"])] {
            assert_eq!(of(users, &view), t("", ""), "{:?}", view);
        }
        // the same file systems for one that has the users of the host, and what somebody did choose
        assert_eq!((of(0, &["13 10 0:7 / /sys/kernel/debug rw - debugfs debugfs rw"]), of(1, &["11 10 0:28 /crun /x ro - tmpfs tmpfs rw"])), (t("host_path", "/sys/kernel/debug"), t("host_path", "/run/crun")));
        assert_eq!(of(1, &["11 10 0:6 /sda /dev/sda rw - devtmpfs udev rw"]), t("host_path", "/dev/sda"));
        // the pods of clusters that keep all of it elsewhere
        for (engine, kubelet) in [("/var/lib/containerd", "/var/lib/kubelet"), ("/var/lib/rancher/k3s/agent/containerd", "/var/lib/kubelet"), ("/var/lib/rancher/rke2/agent/containerd", "/var/lib/kubelet"), ("/var/lib/k0s/containerd", "/var/lib/k0s/kubelet"),
                                  ("/var/snap/microk8s/common/var/lib/containerd", "/var/snap/microk8s/common/var/lib/kubelet"), ("/var/lib/containerd", "/home/kubelet")] {
            let own = [format!("{}/io.containerd.grpc.v1.cri/sandboxes/x/hostname /etc/hostname", engine), format!("{}/pods/0a1b/etc-hosts /etc/hosts", kubelet), format!("{}/pods/0a1b/volumes/kubernetes.io~empty-dir/v /v", kubelet)];
            let own: Vec<String> = own.iter().map(|x| format!("11 10 8:2 {} rw - ext4 /dev/sda2 rw", x)).collect();
            assert_eq!(of(0, &own.iter().map(|l| &**l).collect::<Vec<_>>()), t("", ""), "{} {}", engine, kubelet);
            let other = format!("{}/pods/9/volumes/kubernetes.io~empty-dir/v", kubelet);
            assert_eq!(of(0, &[&format!("11 10 8:2 {} /v ro - ext4 /dev/sda2 rw", other)]), t("host_path", &other));
            assert_eq!(of(0, &[&format!("11 10 8:2 {} /v ro - ext4 /dev/sda2 rw", kubelet)]), t("host_path", kubelet));
        }
        for storage in ["/var/lib/rancher/k3s/storage/pvc-1_default_data", "/var/snap/microk8s/common/default-storage/default-data-pvc-1"] {
            assert_eq!(of(0, &[&format!("11 10 8:2 {} /v rw - ext4 /dev/sda2 rw", storage)]), t("", ""), "{}", storage);
        }
    }

    /// An engine that is told to mount a directory of the host among its own: the container has that directory, by whatever name.
    #[test]
    fn a_volume_that_is_a_directory_of_the_host() {
        let host = list(&["1 0 8:2 / / rw - ext4 /dev/sda2 rw", "2 1 8:4 / /home rw - ext4 /dev/sda4 rw", "3 1 8:4 /docker /var/lib/docker rw - ext4 /dev/sda4 rw",
                          "20 3 8:2 /etc /var/lib/docker/volumes/evil/_data rw - ext4 /dev/sda2 rw", "21 3 8:2 / /var/lib/docker/volumes/all/_data rw - ext4 /dev/sda2 rw", "22 3 0:60 / /var/lib/docker/volumes/nfs/_data rw - nfs4 a:/x rw",
                          "23 1 8:2 /etc /var/lib/kubelet/pods/0a1b/volumes/kubernetes.io~local-volume/pv rw - ext4 /dev/sda2 rw", "24 1 8:2 /etc/ssh /var/lib/kubelet/pods/0a1b/volume-subpaths/pv/c/0 rw - ext4 /dev/sda2 rw",
                          "25 1 8:2 /srv/x /var/lib/kubelet/pods/0a1b/volume-subpaths/h/c/0 rw - ext4 /dev/sda2 rw",
                          // one disk for two pods of this machine, and the place where the kubelet mounts it first
                          "30 1 8:16 / /var/lib/kubelet/plugins/kubernetes.io/csi/pv/pvc-1/globalmount rw - ext4 /dev/sdb rw", "31 1 8:16 / /var/lib/kubelet/pods/9/volumes/kubernetes.io~csi/pvc-1/mount rw - ext4 /dev/sdb rw",
                          "32 1 8:16 / /var/lib/kubelet/pods/0a1b/volumes/kubernetes.io~csi/pvc-1/mount rw - ext4 /dev/sdb rw", "33 1 0:61 / /var/lib/kubelet/pods/9/volumes/kubernetes.io~secret/s rw - tmpfs tmpfs rw"]);
        let of = |pod: &str, m: &str| {
            let is = Is { bound: USUAL_CAPS, seccomp: 2, spaces: Spaces { mnt: 11, pid: 12, net: 13, ipc: 14, uts: 15, cgroup: 16 }, ..Is::default() };
            let p = posture(&is, &HOST, ALL, Some(&View::from(list(&["10 9 0:50 / / rw - overlay overlay rw", &format!("11 10 {} /v ro - x x rw", m)]))), &[], &host, pod);
            p.signs.into_iter().zip(p.paths).map(|(s, p)| format!("{} {}", s, p)).collect::<String>()
        };
        for (m, is) in [("8:2 /etc", "host_path /etc"), ("8:2 /etc/ssh", "host_path /etc/ssh"), ("8:2 /", "host_root /"), ("8:2 /srv/x", ""), ("0:60 /", ""), ("8:16 /", ""), ("8:16 /sub", ""),
                        // the directory of Docker lies on the disk of the users
                        ("8:4 /docker/volumes/v/_data", ""), ("8:4 /a", "host_path /home/a"), ("8:4 /docker", "host_path /var/lib/docker")] {
            assert_eq!([of("0a1b", m), of(ANY, m)], [is, is], "{}", m);
        }
        // the secret of another pod
        let secret = "host_path /var/lib/kubelet/pods/9/volumes/kubernetes.io~secret/s";
        assert_eq!([of("0a1b", "0:61 /"), of("9", "0:61 /"), of("", "0:61 /"), of("", "8:16 /")], [secret, "", secret, "host_path /var/lib/kubelet/pods/9/volumes/kubernetes.io~csi/pvc-1/mount"]);
    }

    /// A host whose root directory is an overlay itself, and what an engine puts into a container out of an image (`--mount type=image`).
    #[test]
    fn overlays() {
        let host = list(&["1 0 0:40 / / rw - overlay overlay rw,lowerdir=/l,upperdir=/u", "2 1 0:41 / /etc rw - overlay etc rw", "3 1 0:42 / /var/lib/containers/storage/overlay/x/merged rw - overlay overlay rw",
                          "4 1 0:43 / /var/lib/docker/rootfs/overlayfs/x rw - overlay overlay rw"]);
        let of = |view: &[&str]| {
            let root = ["10 9 0:50 / / rw - overlay overlay rw,lowerdir=/a,upperdir=/b"];
            let is = Is { bound: USUAL_CAPS, seccomp: 2, spaces: Spaces { mnt: 11, pid: 12, net: 13, ipc: 14, uts: 15, cgroup: 16 }, ..Is::default() };
            let p = posture(&is, &HOST, ALL, Some(&View::from(list(&[&root, view].concat()))), &[], &host, "");
            (p.signs.into_iter().collect::<Vec<_>>().join(","), p.paths.into_iter().collect::<Vec<_>>().join(","))
        };
        let t = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!((of(&["11 10 0:40 / /host rw - overlay overlay rw"]), of(&["11 10 0:41 / /x rw - overlay etc rw"])), (t("host_root", "/"), t("host_path", "/etc")));
        assert_eq!(of(&["11 10 0:42 / /i ro - overlay overlay rw", "12 10 0:43 / /j ro - overlay overlay rw", "13 10 0:44 / /k rw - overlay overlay rw"]), t("", ""));
    }

    /// An overlay that was made for this container: what lies in its layers are directories of the host.
    #[test]
    fn a_directory_of_the_host_as_a_layer() {
        let d = std::env::temp_dir().join(format!("amod-layer-of-host-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::os::unix::fs::symlink("/etc", d.join("link")).unwrap();
        let volume = "/var/lib/docker/volumes/v/_data";
        // `at`: where the host has the overlay; "": only the container has it
        let of = |at: &str, dir: &str, how: &str, options: &str| {
            let mut host = list(&["1 0 8:2 / / rw - ext4 /dev/sda2 rw", "2 1 8:4 / /home rw - ext4 /dev/sda4 rw", "3 1 8:2 /root /srv/b rw - ext4 /dev/sda2 rw", "4 1 8:16 / /mnt/disk rw - ext4 /dev/sdb rw"]);
            host.extend((!at.is_empty()).then(|| mount(&format!("5 1 0:44 / {} rw - overlay overlay rw,{}", at, options)).unwrap()));
            let is = Is { bound: USUAL_CAPS, seccomp: 2, spaces: Spaces { mnt: 11, pid: 12, net: 13, ipc: 14, uts: 15, cgroup: 16 }, ..Is::default() };
            let view = View::from(list(&["10 9 0:50 / / rw - overlay overlay rw,lowerdir=/a,upperdir=/b", &format!("11 10 0:44 {} /x {} - overlay overlay rw,{}", dir, how, options)]));
            let told = |view: Option<&View>, given: &[(String, bool)]| {
                let p = posture(&is, &HOST, ALL, view, given, &host, "");
                p.signs.into_iter().zip(p.paths).map(|(s, p)| format!("{} {}", s, p)).collect::<Vec<_>>().join(", ")
            };
            // the same by what the engine wrote down, when it was gone before its mounts were read
            if at == volume && dir == "/" {
                assert_eq!(told(Some(&view), &[]), told(None, &[(at.into(), how == "ro")]), "{}", options);
            }
            told(Some(&view), &[])
        };
        let link = format!("lowerdir={}", d.join("link").display());
        for (at, dir, how, options, is) in [
            // docker volume create --opt type=overlay --opt o=...
            (volume, "/", "rw", "lowerdir=/usr/share/empty,upperdir=/etc,workdir=/var/tmp", "host_path /etc"),
            (volume, "/", "rw", "lowerdir=/:/dev/shm", "host_root /"),
            (volume, "/ssh", "rw", "lowerdir=/usr/share/empty,upperdir=/etc,workdir=/var/tmp", "host_path /etc/ssh"),
            // who only reads has the secrets, and not the programs
            (volume, "/", "ro", "lowerdir=/usr/share/empty,upperdir=/etc,workdir=/var/tmp", "host_path /etc"),
            (volume, "/", "ro", "lowerdir=/usr/share/empty,upperdir=/usr,workdir=/var/tmp", ""),
            (volume, "/", "rw", "lowerdir=/usr/share/empty,upperdir=/usr,workdir=/var/tmp", "host_path /usr"),
            (volume, "/", "rw", "lowerdir=/usr:/srv/a", ""),
            // by a link, by another mount of it, on another disk
            (volume, "/", "rw", &link, "host_path /etc"),
            (volume, "/", "rw", "lowerdir=/srv/b/x", "host_path /root/x"),
            (volume, "/", "rw", "lowerdir=/mnt/disk/x", ""),
            (volume, "/", "rw", "lowerdir=/home/a/x:/srv", "host_path /home/a/x"),
            // podman run -v /etc:/x:O, and an image that is mounted
            ("", "/", "rw", "lowerdir=/etc,upperdir=/var/lib/containers/storage/overlay-containers/1/userdata/overlay/2/upper,workdir=/var/lib/containers/storage/overlay-containers/1/userdata/overlay/2/work", "host_path /etc"),
            ("", "/", "ro", "lowerdir=/var/lib/containers/storage/overlay/l/A:/var/lib/containers/storage/overlay/l/B", ""),
            ("", "/", "ro", "lowerdir=l/A:l/B", ""),
            (volume, "/", "ro", "lowerdir=/var/lib/docker/containerd/daemon/io.containerd.snapshotter.v1.overlayfs/snapshots/7/fs:/var/lib/docker/containerd/daemon/io.containerd.snapshotter.v1.overlayfs/snapshots/3/fs", ""),
            // names without a "/" before them, and with a way back
            (volume, "/", "rw", "lowerdir=usr/share/empty,upperdir=etc,workdir=var/tmp", "host_path /etc"),
            (volume, "/", "rw", "lowerdir=/usr/share/../../etc", "host_path /etc"),
            // the host has made this one for itself, on top of its /etc
            ("/etc", "/localtime", "ro", "lowerdir=/run/confexts/a/etc:/etc", ""),
            ("/etc", "/ssh", "ro", "lowerdir=/run/confexts/a/etc:/etc", "host_path /etc/ssh"),
        ] {
            assert_eq!(of(at, dir, how, options), is, "{} {} {} {}", at, dir, how, options);
        }
        // all of the host as a layer of the root directory; what else lies there is an image, wherever that is
        let root = |options: &str| {
            let host = list(&["1 0 8:2 / / rw - ext4 /dev/sda2 rw", "2 1 8:2 / /srv/all rw - ext4 /dev/sda2 rw", "4 1 8:16 / /mnt/disk rw - ext4 /dev/sdb rw"]);
            let is = Is { bound: USUAL_CAPS, seccomp: 2, spaces: Spaces { mnt: 11, pid: 12, net: 13, ipc: 14, uts: 15, cgroup: 16 }, ..Is::default() };
            let p = posture(&is, &HOST, ALL, Some(&View::from(list(&[&format!("10 9 0:50 / / rw - overlay overlay rw,{}", options)]))), &[], &host, "");
            p.signs.into_iter().zip(p.paths).map(|(s, p)| format!("{} {}", s, p)).collect::<String>()
        };
        assert_eq!(["lowerdir=/,upperdir=/u", "lowerdir=/a:/srv/all,upperdir=/u", "lowerdir=/home/a/images/1:/mnt/disk,upperdir=/etc/x", "lowerdir=l/A,upperdir=/u"].map(root), ["host_root /", "host_root /", "", ""]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// It ended before anybody could look at it.
    #[test]
    fn by_what_was_written_down() {
        let is = Is { bound: USUAL_CAPS, seccomp: 2, spaces: Spaces { mnt: 11, pid: 12, net: 13, ipc: 14, uts: 15, cgroup: 16 }, ..Is::default() };
        let of = |l: &[(&str, bool)]| {
            let given = l.iter().map(|x| (x.0.to_string(), x.1)).collect::<Vec<_>>();
            let signs = |mounts: &[&str]| {
                let p = posture(&is, &HOST, ALL, None, &given, &list(mounts), "");
                (p.signs.into_iter().collect::<Vec<_>>().join(","), p.paths.into_iter().collect::<Vec<_>>().join(","))
            };
            // with and without the mounts of the host
            let (with, without) = (signs(&["1 0 8:2 / / rw - ext4 /dev/sda2 rw", "2 1 0:20 / /run rw - tmpfs tmpfs rw", "3 1 8:2 /srv /var/lib/docker/volumes/plain/_data rw - ext4 /dev/sda2 rw", "4 1 8:2 /etc /var/lib/docker/volumes/evil/_data rw - ext4 /dev/sda2 rw"]), signs(&[]));
            if !l.iter().any(|x| x.0.contains("/evil/")) {
                assert_eq!(with, without, "{:?}", l);
            }
            with
        };
        // a volume by its name, which is a directory of the host
        assert_eq!((of(&[("/var/lib/docker/volumes/plain/_data", false)]), of(&[("/var/lib/docker/volumes/evil/_data", true)])), ((String::new(), String::new()), ("host_path".into(), "/etc".to_string())));
        assert_eq!(of(&[("/", true), ("/var/run/docker.sock", false), ("/etc/hosts", true)]), ("host_root,runtime_socket".into(), "/,/var/run/docker.sock".into()));
        assert_eq!((of(&[("/usr", true), ("/srv/data", false)]), of(&[("/usr", false)]).0), ((String::new(), String::new()), "host_path".to_string()));
    }

    /// Where the host has the names that it knows, and what it trusts, many containers read. Who may write there leads it elsewhere, or has programs that it runs.
    #[test]
    fn what_may_only_be_read() {
        let told = |path: &str, pod: &str, read_only: bool| {
            let is = Is { bound: USUAL_CAPS, seccomp: 2, spaces: Spaces { mnt: 11, pid: 12, net: 13, ipc: 14, uts: 15, cgroup: 16 }, ..Is::default() };
            let (host, view) = (list(&["1 0 8:2 / / rw - ext4 /dev/sda2 rw"]), ["10 9 0:50 / / rw - overlay overlay rw".to_string(), format!("11 10 8:2 {} /x {} - ext4 /dev/sda2 rw", path, if read_only { "ro" } else { "rw" })]);
            let p = posture(&is, &HOST, ALL, Some(&View::from(list(&view.iter().map(|l| &**l).collect::<Vec<_>>()))), &[], &host, pod);
            assert!(p.paths.is_empty() || p.signs == BTreeSet::from(["host_path"]) && p.paths == BTreeSet::from([path.to_string()]), "{:?}", p);
            !p.paths.is_empty()
        };
        for (path, writes, reads) in [
            ("/etc/ssl/certs", true, false), ("/etc/pki/ca-trust/source/anchors", true, false), ("/etc/pki/tls/private", true, true), ("/etc/pki", true, true), ("/usr/local/share/ca-certificates", true, false),
            ("/usr/share/polkit-1/rules.d", true, false), ("/usr/share/dbus-1/system-services", true, false), ("/usr/share", true, false), ("/etc/hosts", true, false), ("/etc/resolv.conf", true, false),
            ("/run/systemd/resolve/stub-resolv.conf", true, false), ("/usr/share/zoneinfo/Asia/Tehran", false, false), ("/etc/localtime", false, false),
            ("/var/lib/docker/swarm/certificates", true, true), ("/run/docker/containerd", true, true), ("/var/lib/docker/containerd", true, true), ("/var/lib/docker/containerd/daemon/io.containerd.snapshotter.v1.overlayfs/snapshots/7/fs", false, false), ("/run/docker/plugins", true, true), ("/run/user/0", true, true), ("/run/user/0/bus", true, true), ("/run/secrets/x", true, true), ("/run/netns/x", true, true),
            // what rootless Podman and Docker's plugins have for the container itself, and the passwords of registries beside that
            ("/run/user/1000/containers/overlay-containers/ab12/userdata/hosts", false, false), ("/run/user/1000/containers/auth.json", true, true), ("/run/user/1000/x/containers/a-containers/y", true, true),
            (&format!("/run/docker/plugins/{}", "a1".repeat(32)), false, false), ("/run/docker/plugins/a1", true, true),
        ] {
            assert_eq!((told(path, "", false), told(path, "", true)), (writes, reads), "{}", path);
        }
        // the secret of a pod: for itself; for another one, or for a container that is of no pod, it is told
        let secret = "/var/lib/kubelet/pods/0a1b/volumes/kubernetes.io~secret/s";
        assert_eq!(["0a1b", ANY, "77ff", ""].map(|pod| told(secret, pod, true)), [false, false, true, true]);
    }

    #[test]
    fn a_subvolume() {
        let host = list(&["1 0 0:30 /@ / rw - btrfs /dev/sda2 rw", "2 1 0:30 /@home /home rw - btrfs /dev/sda2 rw"]);
        let at = |root: &str| places(30, root, &host).first().map(|p| p.1.clone());
        assert_eq!((at("/@/etc"), at("/@home/a"), at("/@"), at("/@other")), (Some("/etc".into()), Some("/home/a".into()), Some("/".into()), None));
    }
}
