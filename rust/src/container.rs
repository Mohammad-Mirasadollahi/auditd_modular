//! Which container a process is in: told by the path of its control group, which the engine chose and a process in the container cannot change. And what
//! the engine wrote about it: its name, its image, its pod.
//!
//! The names of the control groups are those that the engines and runtimes give in their source:
//! runc (systemd): PREFIX-ID.scope https://github.com/opencontainers/cgroups/blob/main/systemd/common.go (getUnitName);
//! Docker: prefix "docker" https://github.com/moby/moby/blob/master/daemon/oci_linux.go (WithCgroups);
//! containerd for Kubernetes: "cri-containerd" https://github.com/containerd/containerd/blob/main/internal/cri/server/helpers.go (getCgroupsPath);
//! CRI-O: "crio" https://github.com/cri-o/cri-o/blob/main/internal/config/cgmgr/cgmgr_linux.go;
//! Podman: "libpod", "libpod-payload" https://github.com/containers/podman/blob/main/libpod/container_internal_linux.go (getOCICgroupPath); without
//! systemd a pod has a group of its own above them, /libpod_parent/ID (libpod/runtime_pod_linux.go);
//! BuildKit: .../buildkit/ID https://github.com/moby/buildkit/blob/master/executor/oci/spec.go;
//! Buildah, also in `podman build`: crun-buildah-buildahN.scope, /buildah-buildahN https://github.com/containers/buildah/blob/v1.42.1/run_linux.go (Run());
//! nerdctl and ctr: nerdctl-ID.scope, /NAMESPACE/ID https://github.com/containerd/nerdctl/blob/main/pkg/cmd/container/run_cgroup_linux.go,
//! https://github.com/containerd/containerd/blob/main/pkg/oci/spec.go; a kubelet and a runtime that do not agree who makes the groups: SLICE:PREFIX:ID
//! (inferred from the same getCgroupsPath and https://github.com/opencontainers/cgroups/blob/main/fs2/defaultpath.go);
//! LXC: lxc.payload.NAME, lxc-NAME-0.scope for a user's own https://github.com/lxc/lxc/blob/main/src/lxc/cgroups/cgfsng.c; the same for LXD and Incus;
//! libvirt: machine-lxc\x2dPID\x2dNAME.scope https://libvirt.org/cgroups.html; systemd-nspawn: machine-NAME.scope/payload, since version 259
//! NAME.scope/payload https://github.com/systemd/systemd/blob/main/src/nspawn/nspawn-register.c, nspawn-cgroup.c.
//!
//! A path is what somebody asked for, not a proof. Who starts a container chooses the group above it (`docker run --cgroup-parent`), which can be that of
//! another one; and a user of the host can call a scope of his own like a container of root. What is made of a path must hold for these too: a process of
//! the host that makes a group means the innermost container in its path (inner()), and names are believed only from files that such a user cannot write.
//!
//! What is known of one: the configuration that the runtime got, config.json in the directory of its bundle
//! (https://github.com/opencontainers/runtime-spec/blob/main/bundle.md), with annotations of containerd
//! (https://github.com/containerd/containerd/blob/main/internal/cri/annotations/annotations.go), CRI-O
//! (https://github.com/cri-o/cri-o/blob/main/internal/annotations/annotations.go) and nerdctl
//! (https://github.com/containerd/nerdctl/blob/main/pkg/labels/labels.go); Docker's config.v2.json
//! (https://github.com/moby/moby/blob/master/daemon/container/container.go) with the labels of cri-dockerd
//! (https://github.com/Mirantis/cri-dockerd/blob/master/config/constants.go); Podman's containers.json
//! (https://github.com/containers/podman/blob/main/libpod/storage.go, RuntimeContainerMetadata;
//! https://github.com/containers/storage/blob/main/containers.go).

use std::fmt;
use std::io::{BufReader, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use serde_core::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use crate::process::{lines, small};

/// No file of an engine is larger: Podman's list of all containers may be a few megabytes, and Docker's of one container has the labels of its image
const MAX: u64 = 16 << 20;
/// ... and one that an ordinary user wrote
const MAX_OTHERS: u64 = 1 << 20;
/// A longer text is not one of those that are looked for: the longest has the labels of a pod
const MAX_TEXT: usize = 64 << 10;
/// Names are cut here
const MAX_NAME: usize = 512;
/// ... and so many entries of a list
const MAX_LIST: usize = 1000;
/// Where containerd keeps the bundles of what runs, by who brought it: its own package, Docker, k3s and RKE2, k0s, MicroK8s
const STATES: &[&str] = &["/run/containerd", "/run/docker/containerd/daemon", "/run/k3s/containerd", "/run/k0s/containerd", "/var/snap/microk8s/common/run/containerd"];
const TASKS: &[&str] = &["io.containerd.runtime.v2.task", "io.containerd.runtime.v1.linux"];
/// Of CRI-O and Podman
const STORAGE: &[&str] = &["/run/containers/storage", "/var/lib/containers/storage"];
const DOCKER: &[&str] = &["/var/lib/docker", "/var/snap/docker/common/var-lib-docker"];
/// The number of Docker's daemon: of the packages, and of the snap (https://github.com/canonical/docker-snap/blob/main/bin/dockerd-wrapper)
pub const DOCKER_PID: &[&str] = &["/run/docker.pid", "/var/run/docker.pid", "/run/snap.docker/docker.pid"];
/// BuildKit's own directory: runc-overlayfs and the like are in it (https://github.com/moby/buildkit/blob/master/executor/runcexecutor/executor.go)
const BUILDKIT: &str = "/var/lib/buildkit";
/// Where Buildah makes the directory of each step, buildahN with a config.json (internal/tmpdir/tmpdir.go; TMPDIR can name another place, then the step is an ordinary container)
const BUILDAH: &str = "/var/tmp";
/// What they write for a container that runs: https://github.com/lxc/incus/blob/main/internal/server/instance/drivers/driver_lxc.go, and the same of LXD
const LXC: &[(&str, &str)] = &[("/run/incus", "incus"), ("/var/log/lxd", "lxd"), ("/var/snap/lxd/common/lxd/logs", "lxd")];

/// The place of a container in the tree of control groups.
#[derive(Clone, Debug, PartialEq)]
pub struct Place {
    /// 64 hexadecimal digits; a shorter one for a step of an image build, or the name that LXC and systemd-nspawn know it by
    pub id: String,
    /// who made it, as far as the path tells
    pub engine: &'static str,
    /// the path up to here is the container's own group; what follows was made inside it
    pub end: usize,
    /// the unique ID of its Kubernetes pod
    pub pod: Option<String>,
}

fn hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// An ID as BuildKit makes them for the steps of a build (identity.NewID(): 25 digits to the base 36)
fn step(s: &str) -> bool {
    s.len() == 25 && s.bytes().all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
}

/// The directory of a step of Buildah, from the name of its container: "buildah-buildahN" (define.Package + "-" + filepath.Base(path))
fn buildah(id: &str) -> Option<&str> {
    id.strip_prefix("buildah-").filter(|d| d.strip_prefix("buildah").map_or(false, |n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())))
}

/// systemd writes a "-" in a name as "\x2d" (systemd.unit(5), "String escaping for inclusion in unit names")
fn unescape(s: &str) -> String {
    let (mut out, mut rest) = (String::new(), s);
    while let Some((a, b)) = rest.split_once("\\x") {
        out.push_str(a);
        match b.get(..2).and_then(|h| u8::from_str_radix(h, 16).ok()).filter(|c| c.is_ascii()) {
            Some(c) => {
                out.push(c as char);
                rest = &b[2..];
            }
            None => {
                out.push_str("\\x");
                rest = b;
            }
        }
    }
    out + rest
}

/// "kubepods-burstable-pod1234_5678.slice", "pod1234-5678"; a kubelet can be given a group above ("kubelet-kubepods-...")
fn pod(part: &str) -> Option<String> {
    let p = part.split(':').next()?;
    let p = p.strip_suffix(".slice").unwrap_or(p);
    let uid = if kube(p) { p.rsplit_once("-pod")?.1 } else { p.strip_prefix("pod")? };
    (uid.len() >= 32 && uid.bytes().all(|b| b.is_ascii_hexdigit() || b == b'_' || b == b'-')).then(|| uid.replace('_', "-"))
}

fn kube(part: &str) -> bool {
    part.starts_with("kubepods") || part.contains("-kubepods")
}

/// The container that a control group belongs to: the outermost one, for a container that may make groups of its own can call them as it likes.
/// `path`: from the root of the tree, as the third field of /proc/PID/cgroup has it.
pub fn place(path: &str) -> Option<Place> {
    find(path, false)
}

/// The same for a group that a process of the host has made: the innermost one. What is above it is what somebody asked for, and may be the group of
/// another container.
pub fn inner(path: &str) -> Option<Place> {
    find(path, true)
}

fn find(path: &str, inner: bool) -> Option<Place> {
    // the group of a process that has ended may be gone (kernel/cgroup/cgroup.c, proc_cgroup_show())
    let path = path.strip_suffix(" (deleted)").unwrap_or(path);
    let (mut at, mut before, mut uid) = (0, "", None);
    let (mut cluster, mut found) = (false, None);
    while at < path.len() {
        let end = path[at..].find('/').map_or(path.len(), |n| at + n);
        let part = &path[at..end];
        if !part.is_empty() {
            uid = uid.or_else(|| pod(part));
            cluster |= kube(part);
            let after = path.get(end + 1..).unwrap_or("").split('/').next().unwrap_or("");
            // the names of the engines first: what comes after them is made in the container
            let this = of_engine(part, before).or_else(|| of_machine(part, before, after));
            // the step of a build has no container of an engine in it: there the name was chosen as that of a group above
            if let Some((id, engine)) = this.filter(|t| t.1 != "buildkit" || of_engine(after, part).is_none()) {
                let engine = if engine.is_empty() && cluster { "kubernetes" } else if engine.is_empty() { "unknown" } else { engine };
                found = Some(Place { id, engine, end, pod: uid.clone() });
                if !inner {
                    break;
                }
            }
            before = part;
        }
        at = end + 1;
    }
    found
}

/// One part of the path, with the one before it: a container by its ID.
fn of_engine(part: &str, before: &str) -> Option<(String, &'static str)> {
    let mut colons = part.rsplitn(3, ':');
    let (p, scope) = part.strip_suffix(".scope").map_or((part, false), |p| (p, true));
    let (prefix, id, scope) = match (colons.next(), colons.next(), colons.next()) {
        (Some(id), Some(prefix), Some(_)) => (prefix, id, true),
        _ => p.rsplit_once('-').map_or(("", p, scope), |(a, b)| (a, b, scope)),
    };
    let name = p.strip_prefix("runc-").or_else(|| p.strip_prefix("crun-")).filter(|_| scope);
    if let Some(n) = name.or(Some(p)).filter(|n| buildah(n).is_some()) {
        return Some((n.to_string(), "buildah"));
    }
    let engine = match prefix {
        "docker" => "docker",
        "cri-containerd" => "containerd",
        "crio" => "cri-o",
        "libpod" | "libpod-payload" => "podman",
        "nerdctl" => "nerdctl",
        "runc" | "crun" => "runc",
        "" if before == "docker" => "docker",
        // a pod: its containers are below it
        "" if before == "libpod_parent" => return None,
        "" => "",
        // the process that watches a container is not in it (conmon), nor is a unit with an ID in its name
        _ if !scope || prefix.ends_with("conmon") => return None,
        _ => "unknown",
    };
    if hex(id) {
        return Some((id.to_string(), engine));
    }
    if step(id) && (before == "buildkit" || scope && prefix == "docker") {
        return Some((id.to_string(), "buildkit"));
    }
    // started by hand: any name will do
    name.filter(|n| !n.is_empty()).map(|n| (n.to_string(), "runc"))
}

/// A container that is known by a name: of LXC, libvirt or systemd-nspawn.
fn of_machine(part: &str, before: &str, after: &str) -> Option<(String, &'static str)> {
    // none of them makes a slice; it is a group above others that somebody has named
    if part.ends_with(".slice") {
        return None;
    }
    let numbered = |s: &str| s.split_once('-').filter(|x| !x.0.is_empty() && x.0.bytes().all(|b| b.is_ascii_digit())).map(|x| x.1.to_string());
    // version 3.0 wrote lxc.payload/NAME, older ones lxc/NAME
    if let Some(n) = part.strip_prefix("lxc.payload.").or_else(|| matches!(before, "lxc" | "lxc.payload").then_some(part)) {
        return Some((n.to_string(), "lxc"));
    }
    if let Some(n) = part.strip_suffix(".libvirt-lxc").and_then(|p| numbered(p.strip_prefix("lxc-")?)) {
        return Some((n, "libvirt"));
    }
    let scope = part.strip_suffix(".scope");
    if after == "payload" {
        // of a machine that systemd-nspawn runs; the group beside it, "supervisor", is its own
        let service = part.strip_prefix("systemd-nspawn@").and_then(|n| n.strip_suffix(".service"));
        if let Some(n) = service.or_else(|| scope?.strip_prefix("machine-")).or_else(|| scope.filter(|_| before == "machine.slice")) {
            return Some((unescape(n), "nspawn"));
        }
    }
    if let Some(n) = scope?.strip_prefix("machine-lxc\\x2d").and_then(|n| numbered(&unescape(n))) {
        return Some((n, "libvirt"));
    }
    let (name, n) = scope?.strip_prefix("lxc-")?.rsplit_once('-')?;
    (!name.is_empty() && n.bytes().all(|b| b.is_ascii_digit())).then(|| (name.to_string(), "lxc"))
}

/// The ordinary user of the host in whose part of the tree a control group lies: below user@N.service (user@.service(5)) he makes the groups himself. A container there is
/// one of his own, or no container at all: with `systemd-run --user --scope` he can give a program of the host the name that a container of root has.
pub fn owner(path: &str) -> Option<u32> {
    // the first service in the path: one that comes later is made in a container that runs a systemd of its own
    owner_of(path.split('/').find_map(|p| p.strip_suffix(".service"))?)
}

/// By the name of that service.
pub fn owner_of(service: &str) -> Option<u32> {
    service.strip_prefix("user@")?.parse().ok().filter(|n| *n != 0)
}

/// The places in which a containerd of root keeps the bundles of one of its namespaces.
fn states(space: &str) -> impl Iterator<Item = PathBuf> + '_ {
    STATES.iter().flat_map(move |s| TASKS.iter().map(move |t| Path::new(s).join(t).join(space)))
}

/// A container of containerd that was given an ID by hand (`ctr run`): its group is /NAMESPACE/ID, which says nothing by itself, but its bundle is there.
pub fn by_bundle(path: &str) -> Option<Place> {
    let mut parts = path.strip_prefix('/')?.split('/');
    let (space, id) = (parts.next()?, parts.next()?);
    // a unit of systemd
    if space.is_empty() || id.is_empty() || space.contains('.') || id.starts_with('.') || space.len() + id.len() > 200 {
        return None;
    }
    let there = states(space).any(|d| d.join(id).join("config.json").exists());
    there.then(|| Place { id: id.to_string(), engine: "containerd", end: 2 + space.len() + id.len(), pod: None })
}

/// What its engine wrote about a container. Empty: not known.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct About {
    pub engine: &'static str,
    pub name: String,
    pub image: String,
    pub pod: String,
    pub namespace: String,
    /// the unique ID of the pod
    pub uid: String,
    /// it only holds the namespaces of a pod for the others ("pause")
    pub sandbox: bool,
    /// a layer of an image is made in it: BuildKit has it in its own directory, where only root writes. The name of its control group alone proves nothing
    pub build: bool,
    /// Docker: it is started again when it ends, and with "always" and "unless-stopped" also when the host starts (docs.docker.com/engine/containers/start-containers-automatically/)
    pub restart: String,
}

/// What is kept of a text of JSON. It is read as a stream, for who makes an image, or a container of his own, chooses how much is in it: a tree of all
/// values takes up to sixty times the size of the file (measured), and the watcher has 64 MB.
enum Want {
    /// a text; of a list the first one
    Text,
    /// these fields of an object
    Of(&'static [(&'static str, Want)]),
    /// of a list of such objects the one with the "id" that is asked for
    One(&'static Want),
    /// all of a list, as many as MAX_LIST
    All(&'static Want),
}

const ANNOTATIONS: Want = Want::Of(&[("annotations", Want::Of(&[
    ("nerdctl/name", Want::Text), ("nerdctl/image-digest", Want::Text),
    ("io.kubernetes.cri.container-type", Want::Text), ("io.kubernetes.cri.container-name", Want::Text), ("io.kubernetes.cri.image-name", Want::Text),
    ("io.kubernetes.cri.podsandbox.image-name", Want::Text), ("io.kubernetes.cri.sandbox-name", Want::Text), ("io.kubernetes.cri.sandbox-namespace", Want::Text),
    ("io.kubernetes.cri.sandbox-uid", Want::Text), ("io.kubernetes.pod.uid", Want::Text),
    ("io.kubernetes.cri-o.ContainerType", Want::Text), ("io.kubernetes.cri-o.ContainerName", Want::Text), ("io.kubernetes.cri-o.Image", Want::Text), ("io.kubernetes.cri-o.ImageName", Want::Text),
    ("io.kubernetes.cri-o.KubeName", Want::Text), ("io.kubernetes.cri-o.Namespace", Want::Text), ("io.kubernetes.cri-o.Labels", Want::Text),
    ("io.kubernetes.container.name", Want::Text), ("io.kubernetes.pod.name", Want::Text), ("io.kubernetes.pod.namespace", Want::Text),
]))]);
/// What is mounted (https://github.com/opencontainers/runtime-spec/blob/main/config.md, "Mounts")
const GIVEN: Want = Want::Of(&[("mounts", Want::All(&Want::Of(&[("type", Want::Text), ("source", Want::Text), ("options", Want::All(&Want::Text))])))]);
const LABELS: Want = Want::Of(&[("io.kubernetes.docker.type", Want::Text), ("io.kubernetes.container.name", Want::Text), ("io.kubernetes.pod.name", Want::Text), ("io.kubernetes.pod.namespace", Want::Text),
                                 ("io.kubernetes.pod.uid", Want::Text)]);
const DOCKERS: Want = Want::Of(&[("Name", Want::Text), ("Config", Want::Of(&[("Image", Want::Text), ("Labels", LABELS)]))]);
const DOCKERS_HOST: Want = Want::Of(&[("RestartPolicy", Want::Of(&[("Name", Want::Text)]))]);
const PODMANS: Want = Want::One(&Want::Of(&[("id", Want::Text), ("names", Want::Text), ("metadata", Want::Text)]));
const PODMANS_OWN: Want = Want::Of(&[("name", Want::Text), ("image-name", Want::Text), ("pod-name", Want::Text)]);
const DAEMON: Want = Want::Of(&[("data-root", Want::Text), ("graph", Want::Text)]);

/// A value on the way.
#[derive(Clone, Copy)]
struct Part<'a> {
    want: &'static Want,
    id: &'a str,
}

impl<'de> DeserializeSeed<'de> for Part<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Part<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_str<E>(self, s: &str) -> Result<Value, E> {
        Ok(if matches!(self.want, Want::Text) && s.len() <= MAX_TEXT { Value::from(s) } else { Value::Null })
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut found = Value::Null;
        match self.want {
            Want::Text => found = a.next_element_seed(self)?.unwrap_or_default(),
            Want::One(want) => while let Some(v) = a.next_element_seed(Part { want, ..self })? {
                if v["id"] == self.id {
                    found = v;
                }
            },
            Want::All(want) => {
                let mut all = Vec::new();
                while let Some(v) = if all.len() < MAX_LIST { a.next_element_seed(Part { want, ..self })? } else { None } {
                    all.push(v);
                }
                found = Value::Array(all);
            }
            Want::Of(_) => {}
        }
        // to its end: what is not asked for is read over
        while a.next_element::<IgnoredAny>()?.is_some() {}
        Ok(found)
    }

    /// A number comes in here too (serde_json with "arbitrary_precision").
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let fields: &'static [(&'static str, Want)] = if let Want::Of(f) = self.want { f } else { &[] };
        let mut o = Map::new();
        while let Some(at) = a.next_key_seed(Key(fields))? {
            match at.map(|i| &fields[i]) {
                Some((name, want)) => {
                    o.insert(name.to_string(), a.next_value_seed(Part { want, ..self })?);
                }
                None => drop(a.next_value::<IgnoredAny>()?),
            }
        }
        Ok(Value::Object(o))
    }
}

/// Which of these fields it is.
struct Key(&'static [(&'static str, Want)]);

impl<'de> DeserializeSeed<'de> for Key {
    type Value = Option<usize>;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Option<usize>, D::Error> {
        d.deserialize_str(self)
    }
}

impl Visitor<'_> for Key {
    type Value = Option<usize>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a name")
    }

    fn visit_str<E>(self, s: &str) -> Result<Option<usize>, E> {
        Ok(self.0.iter().position(|f| f.0 == s))
    }
}

fn read<'de, R: serde_json::de::Read<'de>>(from: R, want: &'static Want, id: &str) -> Option<Value> {
    let mut d = serde_json::Deserializer::new(from);
    let v = Part { want, id }.deserialize(&mut d).ok()?;
    d.end().ok()?;
    Some(v)
}

fn parsed(text: &str, want: &'static Want) -> Option<Value> {
    read(serde_json::de::StrRead::new(text), want, "")
}

/// A file that an engine wrote. Not a pipe or a device that somebody put in its place.
fn json(path: &Path, want: &'static Want, id: &str) -> Option<Value> {
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC).open(path).ok()?;
    let m = f.metadata().ok()?;
    let max = if m.uid() == 0 { MAX } else { MAX_OTHERS };
    (m.is_file() && m.len() <= max).then(|| read(serde_json::de::IoRead::new(BufReader::with_capacity(32 << 10, f.take(max))), want, id)).flatten()
}

fn text(v: &Value) -> String {
    let s = v.as_str().unwrap_or("");
    let end = (0..=s.len().min(MAX_NAME)).rev().find(|n| s.is_char_boundary(*n)).unwrap_or(0);
    s[..end].to_string()
}

fn some(s: String) -> Option<String> {
    Some(s).filter(|s| !s.is_empty())
}

/// From the annotations of a bundle. None: they are not of an engine that is known here. The labels of an image can come in here too (nerdctl 1), and what a user
/// writes (`--annotation`): so those of a cluster count only where its own engines of root put them, and not beside those of nerdctl. CRI-O gives each container the
/// annotations of its pod, so what is in them is no sign of nerdctl there.
fn noted(b: &Bundle) -> Option<About> {
    let a = &b.config["annotations"];
    let s = |k: &str| text(&a[k]);
    let space = b.dir.parent().and_then(|p| p.file_name()).unwrap_or_default();
    if b.of_root && space == "k8s.io" && !a["nerdctl/name"].is_string() && a["io.kubernetes.cri.container-type"].is_string() {
        let sandbox = a["io.kubernetes.cri.container-type"] == "sandbox";
        let name = if sandbox { "POD".into() } else { s("io.kubernetes.cri.container-name") };
        let image = s(if sandbox { "io.kubernetes.cri.podsandbox.image-name" } else { "io.kubernetes.cri.image-name" });
        return Some(About { engine: "containerd", name, image, pod: s("io.kubernetes.cri.sandbox-name"), namespace: s("io.kubernetes.cri.sandbox-namespace"), uid: s("io.kubernetes.cri.sandbox-uid"), sandbox, ..About::default() });
    }
    if b.of_root && b.dir.ends_with("userdata") && a["io.kubernetes.cri-o.ContainerType"].is_string() {
        let sandbox = a["io.kubernetes.cri-o.ContainerType"] == "sandbox";
        // the pod: of a container a label, as the kubelet gives it; of the sandbox its own name
        let labels = a["io.kubernetes.cri-o.Labels"].as_str().and_then(|l| parsed(l, &LABELS)).unwrap_or_default();
        let either = |k: &str, own: &str| some(s(k)).or_else(|| some(text(&labels[k]))).unwrap_or_else(|| s(own));
        let name = if sandbox { "POD".into() } else { either("io.kubernetes.container.name", "io.kubernetes.cri-o.ContainerName") };
        let image = some(s("io.kubernetes.cri-o.Image")).filter(|x| !hex(x)).unwrap_or_else(|| s("io.kubernetes.cri-o.ImageName"));
        return Some(About { engine: "cri-o", name, image, pod: either("io.kubernetes.pod.name", "io.kubernetes.cri-o.KubeName"), namespace: either("io.kubernetes.pod.namespace", "io.kubernetes.cri-o.Namespace"),
                            uid: either("io.kubernetes.pod.uid", ""), sandbox, ..About::default() });
    }
    if a["nerdctl/name"].is_string() {
        // the name of the image is in no file
        return Some(About { engine: "nerdctl", name: s("nerdctl/name"), image: s("nerdctl/image-digest"), ..About::default() });
    }
    // Docker's own have their name elsewhere
    let task = b.dir.ancestors().nth(2).and_then(|p| p.file_name()).map_or(false, |n| n.to_string_lossy().starts_with("io.containerd.runtime."));
    (task && !space.to_string_lossy().starts_with("moby")).then(|| About { engine: "containerd", ..About::default() })
}

/// "sha256:..." is no name for an image. The labels of an image are those of its container too (daemon/commit.go, merge()), and its maker writes them: the ones
/// of a cluster count only in a container that has a name as cri-dockerd gives them (https://github.com/Mirantis/cri-dockerd/blob/master/core/naming.go), which no
/// image chooses.
fn docker(dir: &Path) -> Option<About> {
    let c = json(&dir.join("config.v2.json"), &DOCKERS, "")?;
    let own = text(&c["Name"]).trim_start_matches('/').to_string();
    let l = |k: &str| if own.starts_with("k8s_") { text(&c["Config"]["Labels"][k]) } else { String::new() };
    let sandbox = own.starts_with("k8s_POD_") && l("io.kubernetes.docker.type") == "podsandbox";
    let name = if sandbox { "POD".into() } else { some(l("io.kubernetes.container.name")).unwrap_or(own.clone()) };
    let host = json(&dir.join("hostconfig.json"), &DOCKERS_HOST, "").unwrap_or_default();
    let restart = Some(text(&host["RestartPolicy"]["Name"])).filter(|r| r != "no").unwrap_or_default();
    Some(About { engine: "docker", name, image: text(&c["Config"]["Image"]), pod: l("io.kubernetes.pod.name"), namespace: l("io.kubernetes.pod.namespace"), uid: l("io.kubernetes.pod.uid"), sandbox, restart, ..About::default() })
}

/// `storage`: .../overlay-containers, of Podman; CRI-O keeps its containers in such a place too, each of them with a pod. `podman rename` changes the list of
/// names only, not what is written beside it (libpod/runtime_ctr.go, RenameContainer()).
fn podman(storage: &Path, id: &str) -> Option<About> {
    ["containers.json", "volatile-containers.json"].iter().find_map(|f| {
        let c = json(&storage.join(f), &PODMANS, id)?;
        let m = parsed(c["metadata"].as_str()?, &PODMANS_OWN)?;
        let name = some(text(&c["names"])).unwrap_or_else(|| text(&m["name"]));
        text(&m["pod-name"]).is_empty().then(|| About { engine: "podman", name, image: text(&m["image-name"]), ..About::default() })
    })
}

/// The value of an option in the arguments of a process: "--data-root DIR" or "--data-root=DIR".
fn option(args: &[String], names: &[&str]) -> Option<String> {
    args.iter().enumerate().find_map(|(i, a)| {
        let (name, value) = a.split_once('=').map_or((a.as_str(), None), |(n, v)| (n, Some(v.to_string())));
        names.contains(&name).then(|| value.or_else(|| args.get(i + 1).cloned())).flatten()
    })
}

/// The arguments of a process: no engine has a thousand, and a user can give a million.
fn args(pid: i32) -> Vec<String> {
    small(&format!("/proc/{}/cmdline", pid)).unwrap_or_default().split(|b| *b == 0).take(1000).map(|a| String::from_utf8_lossy(a).into_owned()).collect()
}

/// Where Docker keeps its containers: "data-root" of its configuration or its command line (https://docs.docker.com/reference/cli/dockerd/), or the places it has
/// by itself; with "userns-remap" in a directory there that is called by the numbers of the user and group (https://docs.docker.com/engine/security/userns-remap/).
pub fn docker_roots() -> Vec<PathBuf> {
    let daemon = DOCKER_PID.iter().find_map(|f| String::from_utf8(small(f)?).ok()?.trim().parse().ok()).map(args).unwrap_or_default();
    let file = option(&daemon, &["--config-file"]).unwrap_or("/etc/docker/daemon.json".into());
    let own = json(Path::new(&file), &DAEMON, "").and_then(|c| some(text(&c["data-root"])).or_else(|| some(text(&c["graph"]))));
    let roots = option(&daemon, &["--data-root", "--graph", "-g"]).or(own).map(PathBuf::from);
    roots.into_iter().chain(DOCKER.iter().map(PathBuf::from)).flat_map(|r| {
        let ids = |n: &str| n.split_once('.').map_or(false, |(a, b)| [a, b].iter().all(|x| !x.is_empty() && x.bytes().all(|c| c.is_ascii_digit())));
        let more: Vec<PathBuf> = std::fs::read_dir(&r).into_iter().flatten().flatten().filter(|e| e.file_name().to_str().map_or(false, ids)).map(|e| e.path()).collect();
        std::iter::once(r).chain(more)
    }).collect()
}

/// Does BuildKit run a step with this ID now? The one in Docker (daemon/internal/builder-next/executor_linux.go), one of its own, or one with containerd.
fn builds(id: &str, docker_roots: &[PathBuf], own: &Path) -> bool {
    let own = std::fs::read_dir(own).into_iter().flatten().flatten().map(|e| e.path().join("executor"));
    docker_roots.iter().map(|r| r.join("buildkit/executor")).chain(own).chain(states("buildkit")).any(|d| d.join(id).join("config.json").exists())
}

/// Does Buildah run a step with this ID now, for root or for the user whose container it is? Everybody may write to that directory, but nobody in the name of another.
fn builds_there(id: &str, owner: Option<u32>, tmp: &Path) -> bool {
    buildah(id).and_then(|d| std::fs::symlink_metadata(tmp.join(d).join("config.json")).ok()).map_or(false, |m| m.is_file() && m.uid() == owner.unwrap_or(0))
}

/// The directory of a bundle and what its config.json says.
pub struct Bundle {
    pub dir: PathBuf,
    pub config: Value,
    /// a program of root has it there, and wrote it
    pub of_root: bool,
}

/// The bundle of a container, from which its runtime made it. `maker`: the process that watches it, while it lives: a shim of containerd works in the
/// directory of a bundle of the same pod, conmon has the directory in its command line. An ordinary user can start a process that looks like one of them: his
/// comes last, and is marked. `owner`: of one in his part of the tree nothing else counts, and nothing that root wrote.
pub fn bundle(id: &str, maker: Option<i32>, owner: Option<u32>) -> Option<Bundle> {
    bundle_with(id, maker, owner, &ANNOTATIONS)
}

/// The directories and files of the host that a container was given, and whether only to read: from its bundle. None: there is none, or not any more.
pub fn given(id: &str, maker: Option<i32>, owner: Option<u32>) -> Option<Vec<(String, bool)>> {
    bundle_with(id, maker, owner, &GIVEN).map(|b| binds(&b.config))
}

fn binds(config: &Value) -> Vec<(String, bool)> {
    let has = |m: &Value, any: [&str; 2]| m["options"].as_array().map_or(false, |l| l.iter().any(|o| any.iter().any(|a| o == a)));
    config["mounts"].as_array().into_iter().flatten().filter(|m| m["type"] == "bind" || has(m, ["bind", "rbind"])).map(|m| (text(&m["source"]), has(m, ["ro", "rro"])))
        .filter(|m| m.0.starts_with('/')).collect()
}

fn bundle_with(id: &str, maker: Option<i32>, owner: Option<u32>, want: &'static Want) -> Option<Bundle> {
    if id.is_empty() || id.contains('/') || id.starts_with('.') {
        return None;
    }
    // the first number is the real user, of the program that started it (proc_pid_status(5))
    let root = maker.map_or(false, |m| lines(format!("/proc/{}/status", m)).find_map(|l| l.strip_prefix("Uid:")?.split_ascii_whitespace().next().map(|u| u == "0")).unwrap_or(false));
    let by_conmon = maker.and_then(|m| option(&args(m), &["-b", "--bundle"])).map(PathBuf::from).filter(|d| d.is_absolute() && d.to_string_lossy().contains(id));
    // any program of root may work in a directory of somebody else
    let owned = |d: &Path| std::fs::metadata(d.join("config.json")).map_or(false, |m| m.uid() == 0);
    let by_shim = maker.and_then(|m| std::fs::read_link(format!("/proc/{}/cwd", m)).ok()).and_then(|d| Some(d.parent()?.join(id))).map(|d| (root && owned(&d), d));
    let by_maker = by_conmon.map(|d| (root, d)).into_iter().chain(by_shim);
    let states = STATES.iter().flat_map(|s| TASKS.iter().map(move |t| Path::new(s).join(t))).flat_map(|t| std::fs::read_dir(t).into_iter().flatten().flatten()).map(|ns| ns.path().join(id));
    let storage = STORAGE.iter().map(|s| Path::new(s).join("overlay-containers").join(id).join("userdata"));
    let known = states.chain(storage).map(|d| (true, d));
    let of = |(of_root, dir): (bool, PathBuf)| Some(Bundle { config: json(&dir.join("config.json"), want, "")?, dir, of_root });
    if owner.is_some() {
        return by_maker.filter(|(_, d)| !owned(d)).find_map(|(_, d)| of((false, d)));
    }
    if root { by_maker.chain(known).find_map(of) } else { known.chain(by_maker).find_map(of) }
}

/// What the engines of this host know of a container.
pub fn about(id: &str, maker: Option<i32>, owner: Option<u32>) -> Option<About> {
    if builds_there(id, owner, Path::new(BUILDAH)) {
        return Some(About { engine: "buildah", build: true, ..About::default() });
    }
    if owner.is_some() {
        let b = bundle(id, maker, owner)?;
        return storage(&b).and_then(|d| podman(d, id)).or_else(|| noted(&b));
    }
    if !hex(id) && !id.contains('/') && !id.starts_with('.') && !id.is_empty() {
        // PROJECT_NAME, or the name alone (internal/server/project/project.go, Instance())
        if let Some((_, engine)) = LXC.iter().find(|l| Path::new(l.0).join(id).join("lxc.conf").exists()) {
            return Some(About { engine, name: id.rsplit('_').next().unwrap_or(id).to_string(), ..About::default() });
        }
    }
    let roots = docker_roots();
    if step(id) && builds(id, &roots, Path::new(BUILDKIT)) {
        return Some(About { engine: "buildkit", build: true, ..About::default() });
    }
    about_in(id, bundle(id, maker, None).as_ref(), &roots)
}

/// The place of all containers of Podman that this bundle is in: .../overlay-containers/ID/userdata
fn storage(b: &Bundle) -> Option<&Path> {
    b.dir.parent()?.parent().filter(|d| d.file_name().map_or(false, |n| n.to_string_lossy().ends_with("-containers")))
}

pub fn about_in(id: &str, bundle: Option<&Bundle>, docker_roots: &[PathBuf]) -> Option<About> {
    if id.is_empty() || id.contains('/') || id.starts_with('.') {
        return None;
    }
    // Docker and Podman first: annotations are what somebody who starts a container with them likes to write there ("--annotation")
    let own = docker_roots.iter().find_map(|r| docker(&r.join("containers").join(id)));
    own.or_else(|| podman(bundle.and_then(storage)?, id)).or_else(|| bundle.and_then(noted))
        .or_else(|| STORAGE.iter().find_map(|s| podman(&Path::new(s).join("overlay-containers"), id)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "2b45249a1a21d3806efd98e2eb93c7dc319c645a27e7cd85362227becc68ca44";

    #[test]
    fn groups_of_containers() {
        let p = |s: &str| place(&s.replace("ID", ID)).map(|p| (p.id.replace(ID, "ID"), p.engine, s.replace("ID", ID)[..p.end].replace(ID, "ID"), p.pod.unwrap_or_default()));
        let is = |s: &str, id: &str, engine, top: &str, pod: &str| assert_eq!(p(s), Some((id.to_string(), engine, top.to_string(), pod.to_string())), "{}", s);
        for (s, engine) in [("/system.slice/docker-ID.scope", "docker"), ("/docker/ID", "docker"), ("/x/docker-ID.scope", "docker"), ("/machine.slice/libpod-ID.scope", "podman"), ("/libpod_parent/libpod-ID", "podman"),
                            ("/system.slice/web.service/libpod-payload-ID", "podman"), ("/system.slice/nerdctl-ID.scope", "nerdctl"), ("/default/ID", "unknown"), ("/x/own-ID.scope", "unknown"), ("/system.slice/nerdctl-ID.scope", "nerdctl"),
                            ("/user.slice/user-1000.slice/user@1000.service/user.slice/docker-ID.scope", "docker"), ("/machine.slice/machine-libpod_pod_f0.slice/libpod-ID.scope", "podman")] {
            is(s, "ID", engine, s, "");
        }
        let uid = "0a1b2c3d-0001-4002-8003-0123456789ab";
        let slice = "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod0a1b2c3d_0001_4002_8003_0123456789ab.slice";
        is(&format!("{}/cri-containerd-ID.scope", slice), "ID", "containerd", &format!("{}/cri-containerd-ID.scope", slice), uid);
        is(&format!("{}/crio-ID.scope/container", slice), "ID", "cri-o", &format!("{}/crio-ID.scope", slice), uid);
        is(&format!("/kubepods/besteffort/pod{}/ID", uid), "ID", "kubernetes", &format!("/kubepods/besteffort/pod{}/ID", uid), uid);
        // of static pods a hash
        is("/kubepods/pod0123456789abcdef0123456789abcdef/ID", "ID", "kubernetes", "/kubepods/pod0123456789abcdef0123456789abcdef/ID", "0123456789abcdef0123456789abcdef");
        is("/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-ID.scope/container", "ID", "podman", "/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-ID.scope", "");
        // what a container makes below its own group
        is(&format!("/docker/ID/kubelet/{}", "f".repeat(64)), "ID", "docker", "/docker/ID", "");
        // a pod of Podman without systemd
        is(&format!("/libpod_parent/{}/libpod-ID/container", "f".repeat(64)), "ID", "podman", &format!("/libpod_parent/{}/libpod-ID", "f".repeat(64)), "");
        is("/docker/buildkit/0123456789abcdefghijklmno", "0123456789abcdefghijklmno", "buildkit", "/docker/buildkit/0123456789abcdefghijklmno", "");
        is("/system.slice/docker-0123456789abcdefghijklmno.scope", "0123456789abcdefghijklmno", "buildkit", "/system.slice/docker-0123456789abcdefghijklmno.scope", "");
        for s in ["/system.slice/crun-buildah-buildah1256417173.scope/container", "/system.slice/runc-buildah-buildah1256417173.scope", "/buildah-buildah1256417173",
                  "/user.slice/user-1000.slice/user@1000.service/user.slice/crun-buildah-buildah1256417173.scope"] {
            is(s, "buildah-buildah1256417173", "buildah", s.trim_end_matches("/container"), "");
        }
        is("/system.slice/runc-buildah-buildah.scope", "buildah-buildah", "runc", "/system.slice/runc-buildah-buildah.scope", "");
        assert_eq!([p("/buildah-buildah1x"), p("/buildah-x1"), p("/system.slice/buildah-1.service")], [None, None, None]);
        // a kubelet with systemd, a runtime without it; a kubelet that has a group above its own
        is(&format!("/system.slice/containerd.service/{}:cri-containerd:ID", &slice[41..]), "ID", "containerd", &format!("/system.slice/containerd.service/{}:cri-containerd:ID", &slice[41..]), uid);
        is(&format!("/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-pod{}.slice/cri-containerd-ID.scope", uid.replace('-', "_")), "ID", "containerd",
           &format!("/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-pod{}.slice/cri-containerd-ID.scope", uid.replace('-', "_")), uid);
        // a process that has ended, and names that a container gives to the groups below its own
        is("/system.slice/docker-ID.scope (deleted)", "ID", "docker", "/system.slice/docker-ID.scope", "");
        is("/system.slice/docker-ID.scope/payload", "ID", "docker", "/system.slice/docker-ID.scope", "");
        is("/machine.slice/libpod-ID.scope/payload/lxc/x", "ID", "podman", "/machine.slice/libpod-ID.scope", "");
        is("/user.slice/runc-my-box.scope/x", "my-box", "runc", "/user.slice/runc-my-box.scope", "");
        is("/user.slice/user-1000.slice/user@1000.service/app.slice/lxc-my-web-0.scope/init", "my-web", "lxc", "/user.slice/user-1000.slice/user@1000.service/app.slice/lxc-my-web-0.scope", "");
        is("/lxc.payload/web/init.scope", "web", "lxc", "/lxc.payload/web", "");
        is("/lxc.payload.shop_web/system.slice/nginx.service", "shop_web", "lxc", "/lxc.payload.shop_web", "");
        is("/machine.slice/machine-lxc\\x2d4711\\x2dmy\\x2dweb.scope/init.scope", "my-web", "libvirt", "/machine.slice/machine-lxc\\x2d4711\\x2dmy\\x2dweb.scope", "");
        is("/machine/a.partition/lxc-33333-web3.libvirt-lxc", "web3", "libvirt", "/machine/a.partition/lxc-33333-web3.libvirt-lxc", "");
        is("/machine.slice/web.scope/payload/init.scope", "web", "nspawn", "/machine.slice/web.scope", "");
        is("/lxc.payload.web/system.slice/cron.service", "web", "lxc", "/lxc.payload.web", "");
        is("/lxc/101/ns", "101", "lxc", "/lxc/101", "");
        is("/machine.slice/machine-deb\\x2d1.scope/payload/init.scope", "deb-1", "nspawn", "/machine.slice/machine-deb\\x2d1.scope", "");
        is("/machine.slice/systemd-nspawn@deb.service/payload", "deb", "nspawn", "/machine.slice/systemd-nspawn@deb.service", "");
    }

    /// A group that somebody has asked for: the parent of a new container.
    #[test]
    fn groups_above() {
        let other = "f".repeat(64);
        for above in [format!("/docker/{}", other), "/lxc.payload.x.slice".into(), "/buildkit/0123456789abcdefghijklmno".into(), "/lxc.payload.web".into(), format!("/{}.slice", other), format!("/kubepods/{}", other), "/lxc".into(), "/x".into()] {
            for own in [format!("docker-{}.scope", ID), ID.to_string()] {
                let path = format!("{}/{}", above, own);
                let p = inner(&path).unwrap();
                assert_eq!((&p.id[..], p.end), (ID, path.len()), "{}", path);
            }
        }
        // who made it is not known: a slice is no container, and neither is a step of a build that has one in it
        let of = |s: &str| place(&s.replace("ID", ID)).map(|p| (p.id.replace(ID, "ID"), p.engine));
        assert_eq!(of("/lxc.payload.x.slice/docker-ID.scope"), Some(("ID".into(), "docker")));
        assert_eq!(of("/buildkit/0123456789abcdefghijklmno/ID"), Some(("ID".into(), "unknown")));
        assert_eq!((of("/libpod_parent/ID"), of("/libpod_parent/ID/conmon")), (None, None));
        // the same as before, for what has only one
        for s in ["/system.slice/docker-ID.scope", "/system.slice/docker-ID.scope/init.scope", "/machine.slice/libpod-ID.scope/container", "/lxc/101/ns", "/machine.slice/web.scope/payload", "/docker/buildkit/0123456789abcdefghijklmno", "/system.slice"] {
            let s = s.replace("ID", ID);
            assert_eq!(inner(&s), place(&s), "{}", s);
        }
    }

    #[test]
    fn groups_that_a_user_has_named() {
        for (path, of) in [("/user.slice/user-1000.slice/user@1000.service/app.slice/ID.scope", Some(1000)), ("/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-ID.scope", Some(1000)),
                           ("/system.slice/docker-ID.scope", None), ("/user.slice/user-0.slice/user@0.service/user.slice/libpod-ID.scope", None), ("/user@x.service/ID", None), ("/", None),
                           // the systemd in a container has users too
                           ("/system.slice/containerd.service/kubepods:cri-containerd:ID/user.slice/user-1000.slice/user@1000.service/init.scope", None)] {
            assert_eq!(owner(&path.replace("ID", ID)), of, "{}", path);
        }
        // what his own engine wrote counts, whoever watches the container; not what one of root wrote
        let d = std::env::temp_dir().join(format!("amod-owner-{}", std::process::id()));
        let user = d.join("overlay-containers").join(ID).join("userdata");
        std::fs::create_dir_all(&user).unwrap();
        std::fs::write(user.join("config.json"), r#"{"mounts":[{"type":"bind","source":"/srv"}]}"#).unwrap();
        std::fs::write(d.join("overlay-containers/containers.json"), format!(r#"[{{"id":"{}","names":["etcd"],"metadata":"{{\"image-name\":\"a:1\"}}"}}]"#, ID)).unwrap();
        let mut conmon = std::process::Command::new("/bin/sh").args(["-c", "read x", "conmon", "-b", user.to_str().unwrap()]).stdin(std::process::Stdio::piped()).spawn().unwrap();
        let maker = Some(conmon.id() as i32);
        let of = |owner| (about(ID, maker, owner).map(|a| a.name), given(ID, maker, owner));
        let all = (Some("etcd".to_string()), Some(vec![("/srv".to_string(), false)]));
        let root = unsafe { libc::geteuid() } == 0;
        // the kernel lets the parent go on before it has put the arguments in place (exec_mmap(), fs/exec.c)
        for _ in 0..500 {
            if args(conmon.id() as i32).len() > 5 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let mut seen = vec![of(None), of(Some(1000))];
        if root && std::os::unix::fs::chown(user.join("config.json"), Some(1000), None).is_ok() {
            seen.push(of(Some(1000)));
        }
        drop(conmon.stdin.take());
        conmon.wait().unwrap();
        std::fs::remove_dir_all(&d).unwrap();
        assert_eq!(seen[0], all);
        assert_eq!(seen[1], if root { (None, None) } else { all.clone() });
        assert!(seen.get(2).map_or(true, |s| *s == all), "{:?}", seen);
    }

    #[test]
    fn groups_of_the_host() {
        for s in ["/", "", "/init.scope", "/system.slice/docker.service", "/user.slice/user-0.slice/session-3.scope", "/machine.slice/libpod-conmon-ID.scope", "/system.slice/crio-conmon-ID.scope", "/lxc.monitor.web",
                  "/machine.slice/machine-deb.scope/supervisor", "/machine.slice/machine-qemu\\x2d1\\x2dvm.scope/libvirt/emulator", "/machine.slice/machine-libpod_pod_ID.slice", "/system.slice/ID-6f3a.service",
                  "/system.slice/libpod-healthcheck-ID.service", "/kubepods.slice/kubepods-besteffort.slice", "/system.slice/run-r0123456789abcdef.scope", "/system.slice/docker-x.scope",
                  "/system.slice/x.service/payload", "/machine.slice/web.scope/supervisor", "/user.slice/user-1000.slice/session-3.scope/payload", "/system.slice/lxc-net.service", "/machine.slice/machine-qemu\\x2d1\\x2dvm.scope", "/system.slice/lxc-x.scope"] {
            assert_eq!(place(&s.replace("ID", ID)), None, "{}", s);
        }
        assert_eq!((unescape("a\\x2db\\xzz\\x"), unescape("plain")), ("a-b\\xzz\\x".into(), "plain".into()));
    }

    #[test]
    fn what_the_engines_wrote() {
        let d = std::env::temp_dir().join(format!("amod-container-{}", std::process::id()));
        let put = |p: &str, t: &str| {
            let p = d.join(p.replace("ID", ID));
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, t.replace("ID", ID)).unwrap();
        };
        let is = |engine, name: &str, image: &str, pod: &str, namespace: &str, sandbox| About { engine, name: name.into(), image: image.into(), pod: pod.into(), namespace: namespace.into(), sandbox, ..About::default() };
        let with = |uid: &str, a: About| Some(About { uid: uid.into(), ..a });
        let by = |of_root, dir: &str, config: &str| about_in(ID, Some(&Bundle { dir: d.join(dir.replace("ID", ID)), config: parsed(config, &ANNOTATIONS).unwrap(), of_root }), &[d.join("docker")]);
        let at = |dir: &str, config: &str| by(true, dir, config);
        let of = |config: &str| at("run/io.containerd.runtime.v2.task/k8s.io/ID", config);
        let cri = r#"{"annotations":{"io.kubernetes.cri.container-type":"container","io.kubernetes.cri.container-name":"web","io.kubernetes.cri.image-name":"docker.io/library/nginx:1.27","io.kubernetes.cri.sandbox-name":"web-7c9","io.kubernetes.cri.sandbox-namespace":"shop","io.kubernetes.cri.sandbox-uid":"0a1b"},"process":{"env":["SECRET=1"]}}"#;
        assert_eq!(of(cri), with("0a1b", is("containerd", "web", "docker.io/library/nginx:1.27", "web-7c9", "shop", false)));
        assert_eq!(of(&cri.replace("\"container\"", "\"sandbox\"").replace("cri.image-name", "cri.podsandbox.image-name")), with("0a1b", is("containerd", "POD", "docker.io/library/nginx:1.27", "web-7c9", "shop", true)));
        let crio = r#"{"annotations":{"io.kubernetes.cri-o.ContainerType":"container","io.kubernetes.cri-o.ContainerName":"k8s_web_web-7c9_shop_x_0","io.kubernetes.cri-o.Image":"quay.io/x/web:2","io.kubernetes.cri-o.ImageName":"quay.io/x/other:1",
            "io.kubernetes.cri-o.KubeName":"","io.kubernetes.cri-o.Labels":"{\"io.kubernetes.container.name\":\"web\",\"io.kubernetes.pod.name\":\"web-7c9\",\"io.kubernetes.pod.namespace\":\"shop\",\"io.kubernetes.pod.uid\":\"2c3d\"}"}}"#;
        assert_eq!(at("storage/other-containers/ID/userdata", crio), with("2c3d", is("cri-o", "web", "quay.io/x/web:2", "web-7c9", "shop", false)));
        let default = "run/io.containerd.runtime.v2.task/default/ID";
        assert_eq!(at(default, r#"{"annotations":{"nerdctl/name":"box"}}"#), Some(is("nerdctl", "box", "", "", "", false)));
        // what an image or a user wrote there makes no pod of it
        assert_eq!((at(default, cri), at(default, crio), of(crio)), (Some(is("containerd", "", "", "", "", false)), Some(is("containerd", "", "", "", "", false)), Some(is("containerd", "", "", "", "", false))));
        // ... nor what an ordinary user has in a directory of his own, or nerdctl in the namespace of the cluster; CRI-O gives a container all annotations of its pod
        assert_eq!(by(false, "run/io.containerd.runtime.v2.task/k8s.io/ID", cri), Some(is("containerd", "", "", "", "", false)));
        assert_eq!((by(false, "x/ID/userdata", crio), by(false, default, r#"{"annotations":{"nerdctl/name":"box"}}"#)), (None, Some(is("nerdctl", "box", "", "", "", false))));
        let both = |s: &str| s.replace(r#"{"annotations":{"#, r#"{"annotations":{"nerdctl/name":"box","#);
        assert_eq!(of(&both(cri)), Some(is("nerdctl", "box", "", "", "", false)));
        assert_eq!(at("storage/other-containers/ID/userdata", &both(crio)), with("2c3d", is("cri-o", "web", "quay.io/x/web:2", "web-7c9", "shop", false)));
        // Docker's bundle says nothing of a name, its own file does
        assert_eq!(at("run/io.containerd.runtime.v2.task/moby/ID", "{}"), None);
        put("docker/containers/ID/config.v2.json", r#"{"ID":"ID","Name":"/web","Image":"sha256:1234","Config":{"Image":"nginx:latest","Env":["SECRET=1"],"Labels":{"a":"b"}}}"#);
        assert_eq!(of("{}"), Some(is("docker", "web", "nginx:latest", "", "", false)));
        for (name, restart) in [("always", "always"), ("no", ""), ("", "")] {
            put("docker/containers/ID/hostconfig.json", &format!(r#"{{"Privileged":true,"RestartPolicy":{{"Name":"{}","MaximumRetryCount":0}}}}"#, name));
            assert_eq!(of("{}").unwrap().restart, restart);
        }
        // the labels of an image
        let labels = r#"{"Name":"/NAME","Config":{"Image":"evil/tool:1","Labels":{"io.kubernetes.docker.type":"podsandbox","io.kubernetes.container.name":"kube-apiserver","io.kubernetes.pod.name":"x","io.kubernetes.pod.namespace":"kube-system","io.kubernetes.pod.uid":"4e5f"}}}"#;
        put("docker/containers/ID/config.v2.json", &labels.replace("NAME", "quirky_wing"));
        assert_eq!(of("{}"), Some(is("docker", "quirky_wing", "evil/tool:1", "", "", false)));
        put("docker/containers/ID/config.v2.json", &labels.replace("NAME", "k8s_web_web-7c9_shop_x_0"));
        assert_eq!(of("{}"), with("4e5f", is("docker", "kube-apiserver", "evil/tool:1", "x", "kube-system", false)));
        put("docker/containers/ID/config.v2.json", r#"{"Name":"/k8s_POD_web-7c9_shop_x_0","Config":{"Image":"registry.k8s.io/pause:3.10","Labels":{"io.kubernetes.docker.type":"podsandbox","io.kubernetes.pod.name":"web-7c9","io.kubernetes.pod.namespace":"shop"}}}"#);
        assert_eq!(about_in(ID, None, &[d.join("docker")]), Some(is("docker", "POD", "registry.k8s.io/pause:3.10", "web-7c9", "shop", true)));
        put("storage/overlay-containers/volatile-containers.json", r#"[{"id":"0000","metadata":"{}"},{"id":"ID","names":["box"],"image":"abcd","metadata":"{\"image-name\":\"docker.io/library/alpine:3\",\"image-id\":\"abcd\",\"name\":\"box\",\"created-at\":1}"}]"#);
        let b = Bundle { dir: d.join("storage/overlay-containers").join(ID).join("userdata"), config: Value::Null, of_root: true };
        assert_eq!(about_in(ID, Some(&b), &[]), Some(is("podman", "box", "docker.io/library/alpine:3", "", "", false)));
        // a name that somebody chose does not make it one of a cluster; CRI-O's own list has pods
        let b = Bundle { config: parsed(cri, &ANNOTATIONS).unwrap(), ..b };
        assert_eq!(about_in(ID, Some(&b), &[]).unwrap().engine, "podman");
        // podman rename
        put("storage/overlay-containers/volatile-containers.json", r#"[{"id":"ID","names":["db","x"],"metadata":"{\"image-name\":\"a:3\",\"name\":\"web\"}"},{"id":"1","names":["last"]}]"#);
        assert_eq!(about_in(ID, Some(&b), &[]).unwrap().name, "db");
        put("storage/overlay-containers/volatile-containers.json", r#"[{"id":"ID","metadata":"{\"pod-name\":\"k8s_web-7c9_shop_x_0\",\"image-name\":\"x\",\"name\":\"k8s_web_web-7c9_shop_x_0\"}"}]"#);
        let b = Bundle { config: parsed(crio, &ANNOTATIONS).unwrap(), ..b };
        assert_eq!(about_in(ID, Some(&b), &[]), with("2c3d", is("cri-o", "web", "quay.io/x/web:2", "web-7c9", "shop", false)));
        put("docker/containers/ID/config.v2.json", r#"{"Name":"/web","Config":{"Image":"nginx"}}"#);
        assert_eq!(about_in(ID, Some(&Bundle { dir: d.clone(), config: parsed(cri, &ANNOTATIONS).unwrap(), of_root: true }), &[d.join("docker")]).unwrap().engine, "docker");
        assert_eq!((about_in("../x", Some(&b), &[]), about_in("", None, &[]), about_in("f00", None, &[d.join("docker")])), (None, None, None));
        // the step of a build: not by its name, but by BuildKit's own directory
        let at = "0123456789abcdefghijklmno";
        assert!(!builds(at, &[d.join("docker")], &d.join("kit")));
        put(&format!("docker/buildkit/executor/{}/config.json", at), "{}");
        assert!(builds(at, &[d.join("docker")], &d.join("kit")) && !builds(at, &[d.join("other")], &d.join("kit")));
        put(&format!("kit/runc-overlayfs/executor/{}/config.json", at), "{}");
        assert!(builds(at, &[], &d.join("kit")) && !builds("f123456789abcdefghijklmno", &[], &d.join("kit")));
        // ... and by that of Buildah, which belongs to him whose container it is
        put("buildah77/config.json", "{}");
        let me = std::fs::metadata(&d).unwrap().uid();
        assert!(builds_there("buildah-buildah77", Some(me), &d) && builds_there("buildah-buildah77", None, &d) == (me == 0) && !builds_there("buildah-buildah77", Some(me + 1), &d));
        assert!(!builds_there("buildah-buildah78", Some(me), &d) && !builds_there("buildah77", Some(me), &d) && !builds_there("buildah-buildah77/../buildah77", Some(me), &d));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn only_what_is_asked_for() {
        // what else there is, in any form and number; a name that comes twice counts with its last value
        let many = |n: usize| format!("[{}0]", "0,".repeat(n));
        let t = format!(r#"{{"x":{0},"annotations":{{"a":{0},"nerdctl/name":"no","io.kubernetes.cri-o.Labels":["first",2,{{"y":null}}],"nerdctl/name":"b\u00e4r","io.kubernetes.cri-o.Image":1.5,"io.kubernetes.pod.name":{{"z":[1]}}}},"b":{{"annotations":1}},"c":true}} "#, many(300_000));
        assert_eq!(parsed(&t, &ANNOTATIONS).unwrap(), serde_json::json!({"annotations": {"nerdctl/name": "b\u{e4}r", "io.kubernetes.cri-o.Labels": "first", "io.kubernetes.cri-o.Image": {}, "io.kubernetes.pod.name": {}}}));
        assert_eq!((parsed("{", &ANNOTATIONS), parsed("{} x", &ANNOTATIONS), parsed("[1]", &ANNOTATIONS), parsed("7", &ANNOTATIONS)), (None, None, Some(Value::Null), Some(Value::Null)));
        // lists in lists do not fill the stack
        assert_eq!(parsed(&format!(r#"{{"annotations":{{"nerdctl/name":{}{}}}}}"#, "[".repeat(100_000), "]".repeat(100_000)), &ANNOTATIONS), None);
        assert_eq!(parsed(&format!(r#"{{"annotations":{{"nerdctl/name":"{}"}}}}"#, "x".repeat(MAX_TEXT + 1)), &ANNOTATIONS).unwrap()["annotations"]["nerdctl/name"], Value::Null);
        assert_eq!((text(&Value::from("\u{e4}".repeat(400))).len(), text(&Value::from("web")), text(&Value::Null)), (MAX_NAME, "web".into(), String::new()));
        assert_eq!(read(serde_json::de::StrRead::new(r#"[{"id":"1","names":["a"]},{"id":"2","names":["b"]},3]"#), &PODMANS, "2").unwrap()["names"], "b");
    }

    #[test]
    fn what_a_container_was_given() {
        let config = r#"{"ociVersion":"1.2.0","mounts":[{"destination":"/proc","type":"proc","source":"proc","options":["nosuid"]},{"destination":"/host","type":"bind","source":"/","options":["rbind","rprivate","ro"]},
            {"destination":"/s","source":"/run/docker.sock","options":["rbind","rw"]},{"destination":"/x","type":"bind","source":"relative","options":["rbind"]},{"destination":"/v","type":"bind","source":"/srv/v"},7],"root":{"path":"rootfs"}}"#;
        assert_eq!(binds(&parsed(config, &GIVEN).unwrap()), [("/".to_string(), true), ("/run/docker.sock".into(), false), ("/srv/v".into(), false)]);
        assert_eq!((binds(&parsed("{}", &GIVEN).unwrap()), binds(&parsed(r#"{"mounts":{"a":1}}"#, &GIVEN).unwrap()), given("../x", None, None)), (vec![], vec![], None));
        let many = format!(r#"{{"mounts":[{}7]}}"#, r#"{"type":"bind","source":"/a"},"#.repeat(3 * MAX_LIST));
        assert_eq!(binds(&parsed(&many, &GIVEN).unwrap()).len(), MAX_LIST);
    }

    #[test]
    fn options_of_a_daemon() {
        let of = |l: &str| option(&l.split(' ').map(String::from).collect::<Vec<_>>(), &["--data-root", "-g"]);
        assert_eq!((of("dockerd -H fd:// --data-root /data/docker --x"), of("dockerd --data-root=/data/docker")), (Some("/data/docker".into()), Some("/data/docker".into())));
        assert_eq!((of("dockerd -H fd://"), of("dockerd --data-root"), of("dockerd -g /d")), (None, None, Some("/d".into())));
    }
}
