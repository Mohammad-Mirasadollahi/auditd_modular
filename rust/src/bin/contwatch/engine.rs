//! What Docker and Podman tell of themselves (EventID 176): what the kernel cannot tell of images, copies, commands and settings.
//!
//! `ENGINE act=ACT [container= engine= name= image=] [image_id= target= cmd= restart= ...] event=TYPE:ACTION [pid= uid= auid= exe= cmdline=]`
//!
//! | `act` | Docker | Podman | what was done |
//! | :--- | :--- | :--- | :--- |
//! | pull, push | image pull, push | image, artifact pull, push | `image` was fetched from a registry, or sent to one |
//! | build | image create (from 27 on) | image build | an image was made here; Docker tells it for a commit too, and Podman for a build that failed, which is left out here |
//! | import, load, save, tag, delete | image import, load, save, tag, delete | image loadfromarchive, save, tag, remove | an image from a file, to a file, its new name, its end |
//! | commit | container commit | container commit | an image (`target`, `image_id`) was made of a container |
//! | exec | container exec_create | container exec | a command (`cmd`) was asked for in a container that runs |
//! | attach | container attach | container attach | somebody holds its input and output |
//! | copy_out, copy_in | container archive-path (copy), extract-to-dir | - | files were copied out of a container, into it |
//! | export | container export | container export (4.9: mount) | its whole file system was read |
//! | mount | - | container, image mount | its file system was opened on the host |
//! | checkpoint | container checkpoint | container checkpoint | the memory of its processes and its files were written to a file |
//! | rename | container rename | container rename | `name`: what it is called now; Docker tells the name before (`old_name`) too |
//! | update | container update | container update (from 5.1) | its limits or its restart policy (`restart`: what it is now) |
//! | plugin | plugin create, pull, enable, disable, remove | - | `target`: a program that the daemon starts on the host |
//! | service, secret, config, node | create, update, remove (Swarm) | secret create, remove (from 5.5) | `target`; of a node: its `role` and `availability` |
//! | reload | daemon reload | - | the daemon has read its configuration again: registries, runtimes |
//! | prune | builder, container, image, network, volume prune | volume prune | what is not in use was deleted |
//!
//! How: Docker's Engine API, `GET /events` on /run/docker.sock, in the version that the daemon itself names. After an interruption it is asked for what came
//! since the last event that was heard; the daemon keeps the last 256. A daemon that is stopped is left alone: systemd holds its socket, and a connection
//! would start it again; that it runs is known by /run/docker.pid. Podman has no daemon: each command writes its events to the journal (the default with
//! systemd) or to a file, and its API reads them from there. The journal is read, for it says who it was. A socket of Podman is followed only when it is named
//! (`--engines /run/podman/podman.sock,journal`), for a host where Podman writes to a file: it does not say who asked, and a connection starts Podman's API
//! service and keeps it running.
//! The same command in the same container is told once a day: the check of a container's health runs every few seconds. Everything else is told each time.
//!
//! In the journal every user can write what he likes, but not the fields that begin with an underscore: `uid`, `auid`, `pid`, `exe` and `cmdline` (the
//! command line, which a process can change) are from journald. `auid=unknown` without `exe`: the process had ended before journald looked. An entry with
//! a `uid` that is not 0 proves only what this user says of himself; one with uid 0 and an `exe` that is not Podman was written by another service, such as
//! the log driver of Docker, which makes fields of labels. Of all users but root together 5 records a second are told; the others are counted (`dropped`).
//!
//! Names are cut at 400 bytes, commands at 1024; journalctl leaves out a `cmdline` of more than 4096 bytes. In Docker the labels of a container go over
//! what the daemon adds to an event: a label `imageRef` or `imageID` hides the name that a commit gave; `name`, the action and its command cannot be changed
//! that way, and `image` only for a container that was made over the API without one. An `update` that the runtime refuses is told as well: the daemon
//! writes the old values back without an event. In a swarm every manager tells the same change of a service, secret, config or node, and a worker none.
//!
//! Not seen:
//! - which path was copied, who asked (Docker), what a command in Podman was if it came over the API or was heard over the socket (JOIN has it);
//!   `podman cp` and, from 5.8 on, `podman exec --no-session`, for which Podman has no event (JOIN has the second one); `podman import`, which tells only
//!   the new name of its image; volumes and networks that are made or removed; an image that lost only one of its names; a pull that failed (Podman:
//!   pull-error) and files that were made into an artifact (Podman: artifact create); of Podman's `update` in the journal which policy is new;
//! - what a build does by itself: the images that it fetches (FROM; with BuildKit and with `podman build`), an image that it sends to a registry (`docker
//!   build --push` with the containerd image store, the default of new installations from Docker 29 on) and one that it writes into a directory or an
//!   archive (`--output type=local`, `tar`): the engine has no event for them;
//! - `docker export` whose reader goes away before the end: the event is written only after it;
//! - a Docker daemon with another `--pidfile`; events that came faster than they were read (dockerd holds 1024 and waits 100 ms, and leaves no mark);
//! - what happened while the daemon had no listener and more than 256 events came, or before it was started again: it keeps them in its memory only; and
//!   what happened before this watcher was started;
//! - an engine that runs in a container, and one that listens on TCP only;
//! - Podman with `--events-backend=none` or `file`, which everybody can choose for one command, and without its socket, and changes to the storage without
//!   an engine (buildah, skopeo, files);
//! - Docker of a user without root (/run/user/UID/docker.sock): connect(2) needs the right to write to the socket, and this watcher has no CAP_DAC_OVERRIDE;
//! - containerd, nerdctl, CRI-O: their events come over gRPC. What a kubelet pulls shows in the audit log of Kubernetes only as the image of a pod.
//!   Their files would tell a pull without a reason or a name of who did it: containerd's content store (blobs, by digest) and meta.db (bbolt), CRI-O's
//!   overlay-images/images.json.
//!
//! Sources: https://docs.docker.com/reference/api/engine/version/v1.51/#tag/System/operation/SystemEvents,
//! https://github.com/moby/moby/blob/docker-v29.10.2/api/types/events/events.go, .../daemon/events.go, .../daemon/events/events.go (256 events, `since`),
//! .../daemon/events/filter.go (`event` is a prefix as soon as exec_create is in the list), .../daemon/server/router/system/system_routes.go;
//! https://github.com/moby/moby/blob/v20.10.27/daemon/archive.go, https://github.com/moby/moby/blob/v28.5.2/daemon/logger/journald/journald.go;
//! https://github.com/moby/moby/blob/docker-v29.10.2/contrib/init/systemd/docker.service (Requires=docker.socket);
//! .../daemon/rename.go, .../daemon/checkpoint.go, .../daemon/export.go, .../daemon/internal/builder-next/worker/worker.go (exporters);
//! https://github.com/docker/buildx/blob/v0.39.1/build/build.go (DirectPush);
//! https://github.com/containerd/containerd/blob/v2.0.0/plugins/metadata/plugin.go;
//! https://github.com/containers/podman/blob/v6.2.1/libpod/events/config.go, .../journal_linux.go, .../pkg/api/handlers/compat/events.go;
//! https://docs.podman.io/en/latest/markdown/podman-events.1.html, https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html,
//! https://www.freedesktop.org/software/systemd/man/latest/journalctl.html.

use std::ffi::CString;
use std::fs::File;
use std::io::{BufReader, Error, ErrorKind, Read, Result};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::process::ExitStatusExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use memchr::memmem;
use auditd_modular::container::DOCKER_PID;
use auditd_modular::process::{id_of, read_text, small, stat_field, text};
use auditd_modular::now_s;
use crate::http;
use crate::output::{emit, report, Told, Who, DROPPED};

const DOCKER: &[&str] = &["/run/docker.sock", "/var/run/docker.sock"];
const PODMAN: &str = "/run/podman/podman.sock";
/// The word for the journal in a list of sockets
const JOURNAL: &str = "journal";
const JOURNALCTL: &str = "/usr/bin/journalctl";
/// One of them is there: Podman is installed, or root has used it
const HAS_PODMAN: &[&str] = &["/usr/bin/podman", "/usr/local/bin/podman", "/run/libpod"];
/// What is asked for: only these actions, of all types
const WANTED: &[&str] = &["pull", "push", "create", "import", "load", "save", "tag", "delete", "commit", "exec_create", "attach", "archive-path", "copy", "extract-to-dir", "export", "checkpoint",
                          "update", "rename", "enable", "disable", "remove", "reload", "prune"];
const FIELDS: &str = "--output-fields=PODMAN_EVENT,PODMAN_TYPE,PODMAN_NAME,PODMAN_ID,PODMAN_IMAGE,_UID,_PID,_AUDIT_LOGINUID,_EXE,_CMDLINE";

const LOOK: Duration = Duration::from_secs(30);
const SOON: Duration = Duration::from_secs(2);
/// A daemon that ended the stream and still runs after this time did not stop
const STOPS: Duration = Duration::from_secs(600);
/// Podman's service has to be started first
const WAIT: Duration = Duration::from_secs(20);
/// A connection that held this long was a good one: the next attempt comes soon
const LONG: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3600);
/// An event has all labels of its container, and an image may have megabytes of them. The rest of a longer line is not looked at.
const MAX_EVENT: usize = 4 << 20;
/// journalctl leaves out what is longer than 4096 bytes in one field; only somebody else than Podman writes more than this
const MAX_ENTRY: usize = 128 << 10;
const MAX_NAME: usize = 400;
const MAX_OTHERS: u32 = 5;

/// root's Podman is heard over its socket: not a second time from the journal.
static OVER_SOCKET: AtomicBool = AtomicBool::new(false);

/// The IDs of containers that got another name: the main thread asks for it.
static RENAMED: Mutex<Vec<String>> = Mutex::new(Vec::new());
const MANY: usize = 1000;

pub(crate) fn renamed() -> Vec<String> {
    RENAMED.lock().map_or_else(|_| Vec::new(), |mut r| std::mem::take(&mut *r))
}

/// The first thing that `take` makes of what follows `"key":` in a line of JSON. Nothing else looks like it: a quote in a string has a backslash
/// before it (a label `a"name` is `"a\"name":`), and a text that is the same as the key has no colon after it. The line is not taken apart into values:
/// who makes an image chooses the number and the size of its labels.
fn after<'a, T>(line: &'a [u8], key: &str, take: impl Fn(&'a [u8]) -> Option<T>) -> Option<T> {
    let key = format!("\"{}\"", key);
    memmem::find_iter(line, &key).filter(|n| *n == 0 || line[n - 1] != b'\\').find_map(|n| take(line[n + key.len()..].trim_ascii_start().strip_prefix(b":")?.trim_ascii_start()))
}

/// The first text of this name; "" when there is none.
fn string(line: &[u8], key: &str) -> String {
    let Some(raw) = after(line, key, |v| v.strip_prefix(b"\"")) else { return String::new() };
    let mut end = 0;
    while end < raw.len() && raw[end] != b'"' {
        end += if raw[end] == b'\\' { 2 } else { 1 };
    }
    let raw = &raw[..end.min(raw.len())];
    serde_json::from_slice(&[b"\"", raw, b"\""].concat()).unwrap_or_else(|_| String::from_utf8_lossy(raw).into_owned())
}

/// A text of the journal. With a control character or bytes that are no UTF-8 in it journalctl writes it as a list of numbers (journalctl(1),
/// --output=json), and who runs a command chooses its arguments.
fn journal_text(line: &[u8], key: &str) -> String {
    let s = string(line, key);
    if !s.is_empty() {
        return s;
    }
    let bytes: Option<Vec<u8>> = after(line, key, |v| v.strip_prefix(b"[")?.split(|b| *b == b']').next()?.split(|b| *b == b',').map(|n| std::str::from_utf8(n).ok()?.trim().parse().ok()).collect());
    String::from_utf8(bytes.unwrap_or_default()).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

fn number(line: &[u8], key: &str) -> Option<u64> {
    after(line, key, |v| {
        let n = v.iter().take_while(|b| b.is_ascii_digit()).count();
        std::str::from_utf8(&v[..n]).ok()?.parse().ok()
    })
}

fn act(kind: &str, action: &str) -> Option<&'static str> {
    Some(match (kind, action) {
        ("image" | "artifact", "pull") => "pull",
        ("image" | "artifact", "push") => "push",
        ("image" | "artifact", "delete" | "remove") => "delete",
        ("image", "create" | "build") => "build",
        ("image", "import") => "import",
        ("image", "load" | "loadfromarchive") => "load",
        ("image", "save") => "save",
        ("image", "tag") => "tag",
        ("container", "commit") => "commit",
        ("container", "exec_create" | "exec") => "exec",
        ("container", "attach") => "attach",
        ("container", "archive-path" | "copy") => "copy_out",
        ("container", "extract-to-dir") => "copy_in",
        ("container", "export") => "export",
        ("container" | "image", "mount") => "mount",
        ("container", "checkpoint") => "checkpoint",
        ("container", "update") => "update",
        ("container", "rename") => "rename",
        ("plugin", "create" | "pull" | "enable" | "disable" | "remove") => "plugin",
        ("service", "create" | "update" | "remove") => "service",
        ("secret", "create" | "update" | "remove") => "secret",
        ("config", "create" | "update" | "remove") => "config",
        ("node", "create" | "update" | "remove") => "node",
        ("daemon", "reload") => "reload",
        (_, "prune") => "prune",
        _ => return None,
    })
}

fn digest(s: &str) -> bool {
    let s = s.strip_prefix("sha256:").unwrap_or(s);
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// ` key=value`, or nothing without a value.
fn field(key: &str, value: &str, max: usize) -> String {
    if value.is_empty() { String::new() } else { format!(" {}={}", key, text(&value.as_bytes()[..value.len().min(max)])) }
}

/// An event, whoever told it.
#[derive(Default)]
struct Event {
    kind: String,
    action: String,
    /// behind the action: Docker writes "exec_create: sh -c id"
    cmd: String,
    id: String,
    name: String,
    image: String,
    /// more fields of the record: ` key=value`
    more: String,
    /// who it was, as journald knows him
    by: String,
    uid: u32,
}

impl Event {
    /// From the API of Docker, or from that of Podman, which has the same form.
    fn of_api(line: &[u8]) -> Event {
        let s = |k: &str| string(line, k);
        let action = s("Action");
        let (action, cmd) = action.split_once(": ").unwrap_or((&action, ""));
        let mut e = Event { kind: s("Type"), action: action.into(), cmd: cmd.trim_end().into(), id: s("ID"), name: s("name"), ..Event::default() };
        let more: &[(&str, &str)] = match (e.kind.as_str(), action) {
            ("container", "commit") => &[("target", "imageRef"), ("image_id", "imageID")],
            ("container", "rename") => &[("old_name", "oldName")],
            ("service", _) => &[("image", "image.new"), ("replicas", "replicas.new")],
            ("node", _) => &[("role", "role.new"), ("availability", "availability.new")],
            ("daemon", _) => &[("insecure_registries", "insecure-registries"), ("registry_mirrors", "registry-mirrors"), ("runtimes", "runtimes"),
                               ("default_runtime", "default-runtime")],
            _ => &[],
        };
        // Docker writes the name before with the "/" that its own files have
        e.more = more.iter().map(|(to, from)| (to, s(from))).filter(|x| x.1 != "[]").map(|(to, v)| field(to, if *to == "old_name" { v.trim_start_matches('/') } else { &v }, MAX_NAME)).collect();
        if e.kind == "container" {
            e.image = s("image");
        }
        e
    }

    /// From an entry of the journal. None: not of Podman's events.
    fn of_journal(line: &[u8]) -> Option<(Event, u32)> {
        let s = |k: &str| string(line, k);
        let id = |k: &str| s(k).parse::<u32>().ok();
        let uid = id("_UID")?;
        let e = Event { kind: s("PODMAN_TYPE"), action: s("PODMAN_EVENT"), id: s("PODMAN_ID"), name: s("PODMAN_NAME"), image: s("PODMAN_IMAGE"), ..Event::default() };
        let exe = journal_text(line, "_EXE");
        // journald leaves it out when there is none, and also when the process had ended before it looked; then it knows no program either
        let auid = id("_AUDIT_LOGINUID").filter(|n| *n != u32::MAX).map_or(if exe.is_empty() { "unknown" } else { "unset" }.into(), |n| n.to_string());
        let by = format!(" pid={} uid={} auid={}{}{}", id("_PID").unwrap_or(0), uid, auid, field("exe", &exe, MAX_NAME), field("cmdline", &journal_text(line, "_CMDLINE"), usize::MAX));
        (!e.action.is_empty()).then_some((Event { by, uid, ..e }, uid))
    }

    /// The record. None: not one that is told.
    fn record(&self, engine: &str, told: &mut Told) -> Option<String> {
        let act = act(&self.kind, &self.action)?;
        if engine == "podman" && self.kind == "image" && !self.fetched(act, told) {
            return None;
        }
        let cut = |s: &str| String::from_utf8_lossy(&s.as_bytes()[..s.len().min(MAX_NAME)]).into_owned();
        let mut out = format!("ENGINE act={} ", act);
        if self.kind == "container" && !self.id.is_empty() {
            // Podman does not say which command it was: then each one is told, for it may be another one
            if act == "exec" && !self.cmd.is_empty() && !told.first((&self.id, &self.cmd)) {
                return None;
            }
            out += &Who { id: cut(&self.id), engine: engine.into(), name: cut(&self.name), image: cut(&self.image), ..Who::default() }.fields();
        } else {
            out += &format!("engine={}", text(engine.as_bytes()));
            if matches!(self.kind.as_str(), "image" | "artifact") {
                // which of the two is the name depends on the engine and on the action
                let both = [&self.id, &self.name];
                let of = |d: bool| both.iter().find(|s| digest(s) == d && !s.is_empty()).map_or("", |s| s.as_str());
                out += &field("image", of(false), MAX_NAME);
                out += &field("image_id", of(true), MAX_NAME);
            } else {
                out += &field("target", if self.name.is_empty() { &self.id } else { &self.name }, MAX_NAME);
            }
        }
        // that a node is ready, or is not, is no act; and Podman tells a build that failed as one without an image
        if act == "node" && self.action == "update" && self.more.is_empty() || act == "build" && self.id.is_empty() && self.name.is_empty() {
            return None;
        }
        if act == "rename" {
            if let Some(mut r) = RENAMED.lock().ok().filter(|r| r.len() < MANY) {
                r.push(self.id.clone());
            }
        }
        Some(format!("{}{}{} event={}:{}{}", out, field("cmd", &self.cmd, usize::MAX), self.more, self.kind_text(), self.action, self.by))
    }

    /// Podman says "pull" each time that a container is started from an image, also when nothing is fetched because the image is there
    /// (https://github.com/containers/container-libs/blob/main/common/libimage/pull.go, Pull()). Then the same image under the same name is told once a day for each user, and
    /// again after it was deleted. An image without an ID is always told.
    fn fetched(&self, act: &str, told: &mut Told) -> bool {
        let Some(id) = [&self.id, &self.name].into_iter().find(|s| digest(s)).map(|s| s.strip_prefix("sha256:").unwrap_or(s)) else { return true };
        let (made, there) = (("image made", self.uid, id), ("image", self.uid, id));
        match act {
            "delete" => {
                told.not_yet(made);
                told.not_yet(there);
            }
            "build" | "load" | "import" => drop(told.first(made)),
            "pull" => {
                let (new, named) = (told.first(there), told.first(("image named", self.uid, id, &self.name)));
                return !told.has(made) && (new || named);
            }
            _ => {}
        }
        true
    }

    /// act() let it pass, so it is one of the engines' own words; but "prune" goes with any type.
    fn kind_text(&self) -> &str {
        if self.kind.bytes().all(|b| b.is_ascii_lowercase()) && self.kind.len() < 20 { &self.kind } else { "unknown" }
    }
}

/// Where the lines go: a record, or a word about the watcher itself.
enum Line {
    Record(String),
    Status(String),
}

fn send(l: Line) {
    match l {
        Line::Record(s) => drop(report(&s)),
        Line::Status(s) => emit(&s),
    }
}

/// An engine behind a socket.
struct Engine {
    name: &'static str,
    /// when the last event was that was heard, in nanoseconds; all before it is known
    since: u64,
    /// events, for what comes a second time after an interruption
    seen: Told,
    told: Told,
    /// "followed" was said, and "lost" not yet
    said: bool,
    /// it is root's Podman, which writes the same events to the journal: OVER_SOCKET is for this one to change
    of_root: bool,
}

fn now() -> u64 {
    (now_s() * 1e9) as u64
}

impl Engine {
    fn new() -> Engine {
        Engine { name: "unknown", since: now(), seen: Told::default(), told: Told::default(), said: false, of_root: false }
    }

    /// The interface: "/v1.41". A new daemon refuses old versions, and an old one new versions; only _ping has none
    /// (https://docs.docker.com/reference/api/engine/#versioned-api-and-sdk).
    fn api(&mut self, socket: &str) -> Result<String> {
        let a = http::get(socket, "/_ping", WAIT)?;
        self.name = if a.header("Libpod-API-Version").is_some() { "podman" } else { "docker" };
        let v = a.header("API-Version").filter(|v| !v.is_empty() && v.len() < 10 && v.bytes().all(|b| b.is_ascii_digit() || b == b'.'));
        Ok(v.map_or(String::new(), |v| format!("/v{}", v)))
    }

    /// Hears the events until the engine ends the stream. An error: there was no stream.
    fn listen(&mut self, socket: &str, tell: &mut dyn FnMut(Line)) -> Result<()> {
        let api = self.api(socket)?;
        let podman = self.name == "podman";
        // a list can have the socket of another user too: root's entries in the journal are not in that one
        self.of_root = podman && std::fs::metadata(socket).map_or(false, |m| m.uid() == 0);
        if self.of_root && !OVER_SOCKET.load(Ordering::Relaxed) {
            // up to now the journal was heard
            self.since = now();
        }
        // the clock may have been set back since the last event: an engine that is asked for what comes after a time to come tells nothing
        self.since = self.since.min(now());
        // Podman reads the number as a floating one: a little earlier, and what comes twice is left out
        let since = self.since.saturating_sub(1000);
        // Podman compares whole words and has other ones
        let filters = if podman { String::new() } else { format!("&filters={}", http::encoded(&format!("{{\"event\":{{\"{}\":true}}}}", WANTED.join("\":true,\"")))) };
        let mut a = http::get(socket, &format!("{}/events?since={}.{:09}{}", api, since / 1_000_000_000, since % 1_000_000_000, filters), WAIT)?;
        let mut line = Vec::new();
        if a.status != 200 {
            a.line(&mut line, 300)?;
            return Err(Error::new(ErrorKind::Unsupported, format!("status {}: {}", a.status, String::from_utf8_lossy(&line))));
        }
        a.endless()?;
        if self.of_root {
            OVER_SOCKET.store(true, Ordering::Relaxed);
        }
        if !self.said {
            self.said = true;
            tell(Line::Status(format!("INFO engine followed engine={} socket={}{}", self.name, text(socket.as_bytes()), field("api", api.trim_start_matches("/v"), 10))));
        }
        while a.line(&mut line, MAX_EVENT).unwrap_or(false) {
            if let Some(r) = self.event(&line, socket, &api) {
                tell(Line::Record(r));
            }
            line.shrink_to(64 << 10);
        }
        Ok(())
    }

    fn event(&mut self, line: &[u8], socket: &str, api: &str) -> Option<String> {
        let mut e = Event::of_api(line);
        act(&e.kind, &e.action)?;
        // a line that was cut has none
        let at = number(line, "timeNano").unwrap_or(0);
        if at > 0 && !self.seen.first((at, &e.kind, &e.action, &e.cmd, &e.id)) {
            return None;
        }
        // the events of a swarm have the time of another host
        if !matches!(e.kind.as_str(), "service" | "secret" | "config" | "node") {
            self.since = self.since.max(at.min(now()));
        }
        if e.kind == "container" && e.action == "update" {
            // the event does not say what is new
            e.more = field("restart", &restart(socket, api, &e.id).unwrap_or_default(), MAX_NAME);
        }
        e.record(self.name, &mut self.told)
    }
}

/// The restart policy of a container, as it is now: "no", "always", "unless-stopped", "on-failure".
fn restart(socket: &str, api: &str, id: &str) -> Option<String> {
    if !digest(id) {
        return None;
    }
    let mut a = http::get(socket, &format!("{}/containers/{}/json", api, id), Duration::from_secs(5)).ok().filter(|a| a.status == 200)?;
    let mut all = Vec::new();
    a.line(&mut all, MAX_EVENT).ok()?;
    let policy = after(&all, "RestartPolicy", |v| v.strip_prefix(b"{"))?;
    let name = string(policy, "Name");
    Some(if name.is_empty() { "no".into() } else { name })
}

fn is_socket(path: &str) -> bool {
    std::fs::metadata(path).map_or(false, |m| m.file_type().is_socket())
}

/// The one of these places that has a socket. The package podman-docker makes /run/docker.sock a link to Podman's: that one is followed by its own name.
fn there<'a>(places: &'a [String]) -> Option<&'a str> {
    places.iter().map(String::as_str).find(|p| is_socket(p) && (*p == PODMAN || places.len() == 1 || id_of(p) != id_of(PODMAN)))
}

/// Docker's daemon: its process, and when that was started.
fn daemon() -> Option<(i32, u64)> {
    DOCKER_PID.iter().find_map(|f| {
        let pid = read_text(f).ok()?.trim().parse().ok()?;
        Some((pid, stat_field(&small(&format!("/proc/{}/stat", pid))?, 22)?))
    })
}

/// Follows the engine at one of these places, as long as the watcher runs.
fn follow(places: Vec<String>) {
    let (mut engine, mut delay) = (Engine::new(), Duration::ZERO);
    let mut ended = None;
    loop {
        let Some(socket) = there(&places) else {
            if engine.of_root {
                OVER_SOCKET.store(false, Ordering::Relaxed);
            }
            std::thread::sleep(LOOK);
            continue;
        };
        // systemd holds Docker's socket, also while the daemon is stopped: a connection would start it again, even one that is made while it stops
        // (docker.socket, sd_listen_fds(3)). So only a daemon that runs is asked, and not the one that has just ended the stream.
        let of = daemon();
        if DOCKER.contains(&socket) {
            let stops = ended.map_or(false, |(d, at): (_, Instant)| d == of && at.elapsed() < STOPS);
            if of.is_none() || stops {
                if of.is_none() && engine.told.first("no daemon") {
                    emit(&format!("INFO engine not followed engine=docker socket={} error={}", text(socket.as_bytes()), text(b"its daemon does not run")));
                }
                std::thread::sleep(if ended.is_some() { SOON } else { LOOK });
                continue;
            }
        }
        let began = Instant::now();
        let error = match engine.listen(socket, &mut send) {
            Ok(()) => {
                ended = Some((of, Instant::now()));
                "the engine has ended the stream".to_string()
            }
            Err(e) => e.to_string(),
        };
        let podman = engine.name == "podman";
        if began.elapsed() >= LONG {
            delay = Duration::ZERO;
        } else if engine.of_root {
            OVER_SOCKET.store(false, Ordering::Relaxed);
        }
        if engine.told.first(("lost", &error)) {
            emit(&format!("WARN engine {} engine={} socket={} error={}", if engine.said { "lost" } else { "not followed" }, engine.name, text(socket.as_bytes()), text(error.as_bytes())));
            engine.said = false;
        }
        // each attempt starts Podman's service, and the journal is heard meanwhile
        delay = (delay * 2).clamp(Duration::from_secs(1), if podman { HOUR } else { LOOK });
        std::thread::sleep(delay);
    }
}

/// How many records there were in this second of users that are not root.
#[derive(Default)]
struct Few(u64, u32);

impl Few {
    fn pass(&mut self, second: u64) -> bool {
        *self = if self.0 == second { Few(second, self.1.saturating_add(1)) } else { Few(second, 1) };
        self.1 <= MAX_OTHERS
    }
}

/// An entry of the journal: the record.
fn entry(line: &[u8], over_socket: bool, told: &mut Told, few: &mut Few, second: u64) -> Option<String> {
    let (e, uid) = Event::of_journal(line)?;
    if uid == 0 && over_socket {
        return None;
    }
    let r = e.record("podman", told)?;
    if uid != 0 && !few.pass(second) {
        DROPPED.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    Some(r)
}

/// A pipe that no other program gets: the ends for reading and for writing.
fn pipe() -> Result<(File, OwnedFd)> {
    let mut p = [0; 2];
    if unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
        return Err(Error::last_os_error());
    }
    Ok(unsafe { (File::from_raw_fd(p[0]), OwnedFd::from_raw_fd(p[1])) })
}

/// Starts a program that ends with the thread that calls this, and with nothing of the watcher but LC_ALL=C: its process, and what it writes. Not with
/// std::process::Command: built with a newer glibc that asks for pidfd_spawnp of 2.39, and then the loader of an older one refuses the whole watcher
/// (tests/scripts/check.sh looks at that).
fn begin(program: &str, args: &[&str]) -> Result<(libc::pid_t, File)> {
    let own = |s: &str| CString::new(s).map_err(Error::from);
    let args = std::iter::once(program).chain(args.iter().copied()).map(own).collect::<Result<Vec<_>>>()?;
    let argv: Vec<_> = args.iter().map(|a| a.as_ptr()).chain([std::ptr::null()]).collect();
    let env = [c"LC_ALL=C".as_ptr(), std::ptr::null()];
    let (null, (out, to), (mut failed, why)) = (File::options().read(true).write(true).open("/dev/null")?, pipe()?, pipe()?);
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(Error::last_os_error());
    }
    if pid == 0 {
        // the copy of one thread of several: only what signal-safety(7) allows, and nothing that takes memory (fork(2))
        unsafe {
            // it ends with this thread, which ends with the watcher (PR_SET_PDEATHSIG(2const))
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong);
            // Rust's own start of a program ignores this one, and what is ignored stays so (execve(2))
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            let (null, to) = (null.as_raw_fd(), to.as_raw_fd());
            if libc::dup2(null, 0) >= 0 && libc::dup2(to, 1) >= 0 && libc::dup2(null, 2) >= 0 && libc::chdir(c"/".as_ptr()) == 0 {
                libc::execve(argv[0], argv.as_ptr(), env.as_ptr());
            }
            let e = (*libc::__errno_location()).to_ne_bytes();
            libc::write(why.as_raw_fd(), e.as_ptr().cast(), e.len());
            libc::_exit(127)
        }
    }
    drop((to, why));
    // closed by execve(2): nothing to read. Else the number of the error
    let mut e = [0; 4];
    if failed.read_exact(&mut e).is_ok() {
        let _ = end(pid);
        return Err(Error::from_raw_os_error(i32::from_ne_bytes(e)));
    }
    Ok((pid, out))
}

/// Ends a program that `begin` started, if it has not ended yet: how it did.
fn end(pid: libc::pid_t) -> Result<std::process::ExitStatus> {
    let mut status = 0;
    unsafe { libc::kill(pid, libc::SIGKILL) };
    while unsafe { libc::waitpid(pid, &mut status, 0) } < 0 {
        let e = Error::last_os_error();
        if e.kind() != ErrorKind::Interrupted {
            return Err(e);
        }
    }
    Ok(std::process::ExitStatus::from_raw(status))
}

/// Reads the journal from the place `from` on, which it moves, until journalctl ends.
fn read_journal(from: &mut String, told: &mut Told, few: &mut Few) -> Result<()> {
    let args = ["--follow", "--no-pager", "--quiet", "--output=json", FIELDS, "--no-tail", from.as_str(), "_TRANSPORT=journal", "SYSLOG_IDENTIFIER=podman"];
    let (child, out) = begin(JOURNALCTL, &args)?;
    let mut out = BufReader::new(out);
    let mut line = Vec::new();
    let read = loop {
        match http::line(&mut out, &mut line, MAX_ENTRY) {
            Ok(true) => {}
            r => break r,
        }
        let cursor = string(&line, "__CURSOR");
        if !cursor.is_empty() {
            *from = format!("--after-cursor={}", cursor);
        }
        if let Some(r) = entry(&line, OVER_SOCKET.load(Ordering::Relaxed), told, few, now_s() as u64) {
            report(&r);
        }
    };
    let status = end(child)?;
    read?;
    Err(Error::new(ErrorKind::UnexpectedEof, format!("journalctl ended: {}", status)))
}

fn has_podman() -> bool {
    HAS_PODMAN.iter().any(|p| std::fs::metadata(p).is_ok())
}

/// Follows Podman's events in the journal, as long as the watcher runs.
fn journal(always: bool) {
    let (mut told, mut few, mut delay) = (Told::default(), Few::default(), Duration::ZERO);
    let mut from = format!("--since=@{}", now_s() as u64);
    loop {
        if !always && !has_podman() {
            std::thread::sleep(LOOK);
            continue;
        }
        let began = Instant::now();
        if let Err(e) = read_journal(&mut from, &mut told, &mut few) {
            if told.first(("journal", e.to_string())) {
                emit(&format!("WARN journal not followed error={}", text(e.to_string().as_bytes())));
            }
        }
        delay = if began.elapsed() >= LONG { Duration::from_secs(1) } else { (delay * 2).clamp(Duration::from_secs(1), HOUR) };
        std::thread::sleep(delay);
    }
}

/// Follows the engines: the number of them that are there now. `which`: auto (Docker and Podman, also when they come later), off, or a list with commas:
/// sockets, and "journal" for what Podman writes there.
pub(crate) fn start(which: &str) -> usize {
    let own = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    if which == "off" {
        return 0;
    }
    if which == "auto" {
        let n = there(&own(DOCKER)).is_some() as usize + has_podman() as usize;
        std::thread::spawn(move || follow(own(DOCKER)));
        std::thread::spawn(|| journal(false));
        return n;
    }
    let (places, by_journal) = listed(which);
    let n = places.iter().filter(|p| is_socket(p)).count();
    for p in places {
        std::thread::spawn(move || follow(vec![p]));
    }
    if by_journal {
        std::thread::spawn(|| journal(true));
    }
    n + by_journal as usize
}

/// The sockets of a list, each one once, and whether the journal is in it.
fn listed(which: &str) -> (Vec<String>, bool) {
    let all: Vec<&str> = which.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    let mut places: Vec<String> = all.iter().filter(|s| s.starts_with('/')).map(|s| std::fs::canonicalize(s).map_or(s.to_string(), |p| p.to_string_lossy().into_owned())).collect();
    places.sort();
    places.dedup();
    if let Some(bad) = all.iter().find(|s| !s.starts_with('/') && **s != JOURNAL) {
        emit(&format!("WARN engines: not the path of a socket: {}", text(bad.as_bytes())));
    }
    (places, all.contains(&JOURNAL))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::tests::Server;

    const ID: &str = "ede54ee1afda366ab42f824e8a5ffd195155d853ceaec74a927f249ea270c743";
    const IMAGE: &str = "sha256:07f8e8c5e66084bef8f848877857537ffe1c47edd01a93af27e7161672ad0e95";

    /// As moby writes it (api/types/events, daemon/events.go, 29.10.2); the values are those of its documentation.
    fn docker(kind: &str, action: &str, id: &str, attributes: &str, at: u64) -> String {
        format!(r#"{{"Type":"{}","Action":"{}","Actor":{{"ID":"{}","Attributes":{{{}}}}},"scope":"local","time":1461943101,"timeNano":{}}}"#, kind, action, id.replace("ID", ID).replace("IMAGE", IMAGE), attributes.replace("IMAGE", IMAGE), at)
    }

    const OF: &str = r#""com.example.some-label":"some-label-value","image":"alpine","name":"my-container""#;

    fn told(r: Option<String>) -> String {
        r.unwrap_or_default().replace(ID, "ID").replace(IMAGE, "IMAGE")
    }

    #[test]
    fn events_of_docker() {
        let mut e = Engine { name: "docker", ..Engine::new() };
        let mut at = 0;
        let mut is = |kind: &str, action: &str, id: &str, attributes: &str, record: &str| {
            at += 1;
            assert_eq!(told(e.event(docker(kind, action, id, attributes, at).as_bytes(), "/nonexistent", "/v1.52")), record, "{} {}", kind, action);
        };
        is("image", "pull", "alpine:latest", r#""name":"alpine""#, r#"ENGINE act=pull engine="docker" image="alpine:latest" event=image:pull"#);
        is("image", "tag", "IMAGE", r#""name":"my-image:latest""#, r#"ENGINE act=tag engine="docker" image="my-image:latest" image_id="IMAGE" event=image:tag"#);
        for (a, act) in [("create", "build"), ("import", "import"), ("load", "load"), ("save", "save"), ("delete", "delete")] {
            is("image", a, "IMAGE", r#""name":"IMAGE""#, &format!(r#"ENGINE act={} engine="docker" image_id="IMAGE" event=image:{}"#, act, a));
        }
        let who = r#"container="ID" engine="docker" name="my-container" image="alpine""#;
        for (a, act) in [("archive-path", "copy_out"), ("copy", "copy_out"), ("extract-to-dir", "copy_in"), ("export", "export"), ("attach", "attach"), ("update", "update"), ("checkpoint", "checkpoint")] {
            is("container", a, "ID", OF, &format!("ENGINE act={} {} event=container:{}", act, who, a));
        }
        is("container", "commit", "ID", r#""comment":"","image":"alpine","imageID":"IMAGE","imageRef":"my-image:latest","name":"my-container""#,
           &format!(r#"ENGINE act=commit {} target="my-image:latest" image_id="IMAGE" event=container:commit"#, who));
        // the name that it has now, and the one before
        is("container", "rename", "ID", r#""image":"alpine","name":"my-container","oldName":"/old_one""#, &format!(r#"ENGINE act=rename {} old_name="old_one" event=container:rename"#, who));
        assert_eq!(renamed().iter().filter(|r| *r == ID).count(), 1);
        // Go writes < > & as \u003c \u003e \u0026
        let cmd = text(b"sh -c id > /tmp/x && cat < /tmp/x");
        is("container", r"exec_create: sh -c id \u003e /tmp/x \u0026\u0026 cat \u003c /tmp/x", "ID", OF, &format!("ENGINE act=exec {} cmd={} event=container:exec_create", who, cmd));
        // the check of its health, again and again; the same in another container is another one
        is("container", "exec_create: true ", "ID", OF, &format!(r#"ENGINE act=exec {} cmd="true" event=container:exec_create"#, who));
        is("container", "exec_create: true ", "ID", OF, "");
        is("container", "exec_create: true ", "abc123", r#""name":"b""#, r#"ENGINE act=exec container="abc123" engine="docker" name="b" cmd="true" event=container:exec_create"#);
        is("plugin", "enable", "ec7b87f2", r#""name":"tiborvass/sample-volume-plugin:latest""#, r#"ENGINE act=plugin engine="docker" target="tiborvass/sample-volume-plugin:latest" event=plugin:enable"#);
        is("secret", "create", "s8o6", r#""name":"new_secret""#, r#"ENGINE act=secret engine="docker" target="new_secret" event=secret:create"#);
        is("service", "update", "wj64", r#""image.new":"b:2","image.old":"b:1","name":"web","replicas.new":"9","replicas.old":"1""#, r#"ENGINE act=service engine="docker" target="web" image="b:2" replicas="9" event=service:update"#);
        is("node", "update", "3xyz", r#""name":"node-1","state.new":"ready","state.old":"unknown""#, "");
        is("node", "update", "3xyz", r#""name":"node-1","role.new":"manager","role.old":"worker""#, r#"ENGINE act=node engine="docker" target="node-1" role="manager" event=node:update"#);
        is("daemon", "reload", "7bbc", r#""default-runtime":"runc","insecure-registries":"[]","name":"host.example","registry-mirrors":"[]","runtimes":"io.x:/a""#,
           r#"ENGINE act=reload engine="docker" target="host.example" runtimes="io.x:/a" default_runtime="runc" event=daemon:reload"#);
        is("builder", "prune", "", r#""reclaimed":"4096""#, r#"ENGINE act=prune engine="docker" event=builder:prune"#);
        // what the kernel tells, or what is no act
        for (k, a) in [("container", "start"), ("container", "create"), ("container", "exec_start: sh"), ("container", "exec_die"), ("container", "health_status: healthy"), ("image", "untag"), ("volume", "create"), ("network", "connect")] {
            is(k, a, "ID", OF, "");
        }
    }

    /// Docker 20.10 to 28 (api/types/events there: `status`, `id`, `from` come first), Podman 4 and 6 over its API (pkg/domain/entities/events.go).
    #[test]
    fn other_versions() {
        let mut e = Engine { name: "docker", ..Engine::new() };
        let old = format!(r#"{{"status":"exec_create: echo a","id":"{ID}","from":"alpine","Type":"container","Action":"exec_create: echo a","Actor":{{"ID":"{ID}","Attributes":{{"execID":"f3b0","image":"alpine","name":"my-container"}}}},"scope":"local","time":1461943101,"timeNano":1461943101607533796}}"#);
        assert_eq!(told(e.event(old.as_bytes(), "", "")), format!(r#"ENGINE act=exec container="ID" engine="docker" name="my-container" image="alpine" cmd={} event=container:exec_create"#, text(b"echo a")));
        e.name = "podman";
        let v6 = format!(r#"{{"Type":"container","Action":"exec","Actor":{{"ID":"{ID}","Attributes":{{"app":"web","image":"docker.io/library/alpine:latest","name":"friendly_allen","podId":""}}}},"scope":"local","time":1796895222,"timeNano":1796895222312377447,"status":"exec","id":"{ID}","from":"docker.io/library/alpine:latest"}}"#);
        let record = r#"ENGINE act=exec container="ID" engine="podman" name="friendly_allen" image="docker.io/library/alpine:latest" event=container:exec"#;
        assert_eq!((told(e.event(v6.as_bytes(), "", "")), told(e.event(v6.as_bytes(), "", ""))), (record.into(), String::new()));
        // which command it was is not known: it is told each time
        assert_eq!(told(e.event(v6.replace("377447", "377448").as_bytes(), "", "")), record);
    }

    #[test]
    fn labels_of_an_image_do_not_mislead() {
        let mut e = Engine { name: "docker", ..Engine::new() };
        // names as the event has them itself, quotes, half of a character
        let labels = r#""Action":"start","ID":"x","Type":"volume","a":"\",\"name\":\"no\"","image":"alpine","name":"my-container","timeNano":"1","z":"\ud800""#;
        let r = told(e.event(docker("container", "export", "ID", labels, 5).as_bytes(), "", ""));
        assert_eq!(r, r#"ENGINE act=export container="ID" engine="docker" name="my-container" image="alpine" event=container:export"#);
        // texts that are the same as a key, as many as one likes
        let same: String = (0..50).map(|n| format!(r#""a{}":"name","b{}":"image","c{}":"timeNano","#, n, n, n)).collect();
        assert_eq!(told(e.event(docker("container", "export", "ID", &(same + labels), 8).as_bytes(), "", "")), r);
        // a name that ends like a key
        let ends = r#""a\"ID":"x","a\"image":"harmless","a\"name":"harmless","image":"alpine","name":"my-container""#;
        assert_eq!(told(e.event(docker("container", "export", "ID", ends, 9).as_bytes(), "", "")), r);
        // a line that was cut still tells what was done and where
        let long = docker("container", "export", "ID", &format!(r#""a":"{}","image":"alpine","name":"n""#, "x".repeat(1000)), 6);
        assert_eq!(told(e.event(&long.as_bytes()[..700], "", "")), r#"ENGINE act=export container="ID" engine="docker" event=container:export"#);
        // the longest record
        let big = "\\u003c".repeat(3000);
        let r = e.event(docker("container", &format!("exec_create: {}", big), &big, &format!(r#""image":"{}","name":"{}""#, big, big), 7).as_bytes(), "", "").unwrap();
        assert!(r.len() < 7000, "{}", r.len());
        for s in ["", "{", "[]", "\"Type\"", "\"Type\":", r#"{"Type":"#, r#"{"Type":"image\"#, r#"{"Type":"image","Action":"pull\"#, r#"{"Type":"image","Action":"pull","ID":"\"#] {
            let _ = e.event(s.as_bytes(), "", "");
        }
        assert_eq!((string(br#"{ "a" : "b\n\"c" , "d":[1] }"#, "a"), string(br#"{"d":[1]}"#, "d"), number(br#"{"t":"9","x":{"t":12}}"#, "t")), ("b\n\"c".into(), String::new(), Some(12)));
    }

    /// Fields as Podman gives them to journald (libpod/events/journal_linux.go, 6.2.1); the first form is of systemd 259, the second one, with spaces, of 239.
    #[test]
    fn events_of_podman_in_the_journal() {
        let (mut t, mut few) = (Told::default(), Few::default());
        let line = |uid: &str, more: &str| format!(r#"{{"__CURSOR":"s=00;i=1","__REALTIME_TIMESTAMP":"1796895222312378","_TRANSPORT":"journal","_UID":"{}","_PID":"4242","_EXE":"/usr/bin/podman","_CMDLINE":"podman exec web id",{}}}"#, uid, more);
        let exec = format!(r#""_AUDIT_LOGINUID":"1000","PODMAN_EVENT":"exec","PODMAN_TYPE":"container","PODMAN_IMAGE":"docker.io/library/alpine:latest","PODMAN_NAME":"web","PODMAN_ID":"{ID}""#);
        let by = format!(r#"exe="/usr/bin/podman" cmdline={}"#, text(b"podman exec web id"));
        let mut at = |line: String, over: bool, second: u64| told(entry(line.as_bytes(), over, &mut t, &mut few, second));
        let record = format!(r#"ENGINE act=exec container="ID" engine="podman" name="web" image="docker.io/library/alpine:latest" event=container:exec pid=4242 uid=0 auid=1000 {}"#, by);
        assert_eq!(at(line("0", &exec), false, 1), record);
        assert_eq!(at(line("0", &exec).replace(':', " : ").replace("alpine : ", "alpine:"), false, 1), record);
        assert_eq!(at(line("0", &exec), true, 1), "");
        // of a user: also when the socket of root is followed
        assert_eq!(at(line("1000", &exec), true, 1), record.replace("uid=0", "uid=1000"));
        let pull = format!(r#""_AUDIT_LOGINUID":"4294967295","PODMAN_EVENT":"pull","PODMAN_TYPE":"image","PODMAN_NAME":"docker.io/library/alpine:latest","PODMAN_ID":"{}""#, &IMAGE[7..]);
        assert_eq!(at(line("0", &pull), false, 1), format!(r#"ENGINE act=pull engine="podman" image="docker.io/library/alpine:latest" image_id="{}" event=image:pull pid=4242 uid=0 auid=unset {}"#, &IMAGE[7..], by));
        assert_eq!(at(line("0", r#""PODMAN_EVENT":"create","PODMAN_TYPE":"secret""#), false, 1), format!(r#"ENGINE act=secret engine="podman" event=secret:create pid=4242 uid=0 auid=unset {}"#, by));
        // a build that failed has no image
        assert_eq!(at(line("0", r#""PODMAN_EVENT":"build","PODMAN_TYPE":"image""#), false, 1), "");
        // each start of a container is a "pull" too: the same image is told again for another user, by another name, and when it was deleted
        let named = |s: &str, name: &str| s.replace("library/alpine:latest", name);
        assert_eq!((at(line("0", &pull), false, 1), at(line("1000", &pull), false, 1).is_empty(), at(line("0", &named(&pull, "x:1")), false, 1).is_empty()), (String::new(), false, false));
        assert!(!at(line("0", &pull.replace("pull", "remove")), false, 1).is_empty() && !at(line("0", &pull), false, 1).is_empty() && at(line("0", &pull), false, 1).is_empty());
        assert!(at(line("1000", &pull), false, 1).is_empty());
        // ... and one that was made here was not fetched
        let made = "7".repeat(64);
        let (build, built) = (format!(r#""PODMAN_EVENT":"build","PODMAN_TYPE":"image","PODMAN_NAME":"{}","PODMAN_ID":"""#, made), pull.replace(&IMAGE[7..], &made));
        assert!(at(line("0", &build), false, 1).contains("act=build") && at(line("0", &built), false, 1).is_empty() && !at(line("1000", &built), false, 1).is_empty());
        let gone = line("0", r#""PODMAN_EVENT":"pull","PODMAN_TYPE":"image""#).replace("_EXE", "X").replace("_CMDLINE", "Y");
        assert_eq!(at(gone, false, 1), r#"ENGINE act=pull engine="podman" event=image:pull pid=4242 uid=0 auid=unknown"#);
        // a command with a control character
        let odd = line("0", &exec).replace(r#""podman exec web id""#, "[112, 111,1,255]");
        assert_eq!(at(odd, false, 1), record.replace(&text(b"podman exec web id"), &text("po\u{1}\u{fffd}".as_bytes())));
        for v in ["[", "[]", "[1,", "[300]", r#"["a"]"#, "[-1]", "null"] {
            assert!(!at(line("0", &exec).replace(r#""podman exec web id""#, v), false, 1).contains("cmdline=\"\""), "{}", v);
        }
        // what is no event, what somebody else wrote: twice the same field, a type of his own; no uid of journald
        assert_eq!(at(line("0", r#""MESSAGE":"x""#), false, 1) + &at(line("0", r#""PODMAN_EVENT":["pull","push"],"PODMAN_TYPE":"image""#), false, 1) + &at(line("x", &exec), false, 1), "");
        assert!(at(line("1000", r#""PODMAN_EVENT":"prune","PODMAN_TYPE":"a b=c""#), false, 2).contains(" event=unknown:prune pid=4242 uid=1000 "));
        // a user cannot use up what the others need
        let n = (0..100).filter(|_| !at(line("1000", &exec), false, 3).is_empty()).count();
        assert_eq!((n, at(line("0", &exec), false, 3).is_empty(), at(line("1000", &exec), false, 4).is_empty()), (5, false, false));
    }

    /// A whole conversation with a daemon that is only a socket: version, stream, an interruption, what was heard before comes again.
    #[test]
    fn a_stream_and_its_interruption() {
        let ping = || vec![b"HTTP/1.1 200 OK\r\nApi-Version: 1.52\r\nServer: Docker/29.10.2 (linux)\r\nContent-Length: 2\r\n\r\nOK".to_vec()];
        let chunk = |s: &str| format!("{:x}\r\n{}\n\r\n", s.len() + 1, s).into_bytes();
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        let start = now();
        let pull = |at: u64| chunk(&docker("image", "pull", "alpine:latest", r#""name":"alpine""#, start + at));
        let update = chunk(&docker("container", "update", "ID", OF, start + 1000));
        let secret = chunk(&docker("secret", "create", "s8", r#""name":"s""#, 7));
        // as daemon/inspect.go writes it, with an argument that looks like the policy
        let inspect = |policy: &str| vec![format!("HTTP/1.1 200 OK\r\n\r\n{{\"Id\":\"{ID}\",\"Args\":[\"RestartPolicy\",\"{{\"],\"HostConfig\":{{\"NetworkMode\":\"default\",\"RestartPolicy\":{{\"Name\":\"{policy}\",\"MaximumRetryCount\":0}}}},\"Config\":{{}}}}\n").into_bytes()];
        let s = Server::new("engine", vec![ping(), vec![head.clone(), pull(500), secret.clone(), update.clone()], inspect("always"),
                                           ping(), vec![head, update, secret, pull(2000), b"0\r\n\r\n".to_vec()],
                                           ping(), vec![b"HTTP/1.1 400 Bad Request\r\nContent-Length: 20\r\n\r\n{\"message\":\"too old\"}".to_vec()]]);
        let (mut e, mut lines) = (Engine { since: start, ..Engine::new() }, Vec::new());
        let mut tell = |l| lines.push(match l { Line::Record(s) => told(Some(s)), Line::Status(s) => s.replace(&s_path(&s), "") });
        fn s_path(s: &str) -> String {
            s.split("socket=").nth(1).and_then(|s| s.split(' ').next()).unwrap_or("-").to_string()
        }
        assert!(e.listen(&s.socket, &mut tell).is_ok() && e.listen(&s.socket, &mut tell).is_ok());
        let refused = e.listen(&s.socket, &mut tell).unwrap_err().to_string();
        assert!(refused.starts_with("status 400") && refused.contains("too old"), "{}", refused);
        assert_eq!(lines, [r#"INFO engine followed engine=docker socket= api="1.52""#, r#"ENGINE act=pull engine="docker" image="alpine:latest" event=image:pull"#,
                           r#"ENGINE act=secret engine="docker" target="s" event=secret:create"#,
                           r#"ENGINE act=update container="ID" engine="docker" name="my-container" image="alpine" restart="always" event=container:update"#,
                           r#"ENGINE act=pull engine="docker" image="alpine:latest" event=image:pull"#]);
        let asked = s.asked();
        assert_eq!((asked[0].as_str(), asked[2].as_str()), ("GET /_ping HTTP/1.1", format!("GET /v1.52/containers/{}/json HTTP/1.1", ID).as_str()));
        let time = |n: u64| format!("GET /v1.52/events?since={}.{:09}&filters=%7B%22event%22%3A%7B%22pull%22%3Atrue%2C", (n - 1000) / 1_000_000_000, (n - 1000) % 1_000_000_000);
        assert!(asked[4].starts_with(&time(start + 1000)), "{:?} {}", asked, start);
        assert_eq!(e.since, start + 2000);
    }

    /// The clock was set back after the last event, and the engine is asked again.
    #[test]
    fn the_time_of_the_last_event_is_to_come() {
        let s = Server::new("clock", vec![vec![b"HTTP/1.1 200 OK\r\nApi-Version: 1.52\r\nContent-Length: 0\r\n\r\n".to_vec()], vec![b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()]]);
        let mut e = Engine { since: now() + 86_400_000_000_000, ..Engine::new() };
        assert!(e.listen(&s.socket, &mut |_| {}).is_ok() && e.since <= now() && !e.of_root);
        let asked = s.asked()[1].split("since=").nth(1).and_then(|t| t.split('.').next()?.parse::<u64>().ok()).unwrap();
        assert!(asked <= now() / 1_000_000_000, "{}", asked);
    }

    /// What a program gets, what it writes, how it ended; and one that is not there.
    #[test]
    fn a_program_that_is_started() {
        use std::os::unix::process::ExitStatusExt;
        let say = "echo \"$LC_ALL,$HOME,$0\"; pwd; read x || echo nothing; echo lost >&2; kill -PIPE $$; echo no";
        let (pid, mut out) = begin("/bin/sh", &["-c", say, "a b"]).unwrap();
        let mut s = String::new();
        out.read_to_string(&mut s).unwrap();
        assert_eq!((s.as_str(), end(pid).unwrap().signal()), ("C,,a b\n/\nnothing\n", Some(libc::SIGPIPE)));
        let (pid, _out) = begin("/bin/sleep", &["60"]).unwrap();
        assert_eq!(end(pid).unwrap().signal(), Some(libc::SIGKILL));
        assert_eq!(begin("/nonexistent/program", &[]).unwrap_err().kind(), ErrorKind::NotFound);
        assert_eq!(begin("a\0b", &[]).unwrap_err().kind(), ErrorKind::InvalidInput);
    }

    /// Only the socket of root's Podman takes the place of root's entries in the journal.
    #[test]
    fn whose_socket_it_is() {
        let s = Server::new("whose", vec![vec![b"HTTP/1.1 200 OK\r\nApi-Version: 1.41\r\nLibpod-API-Version: 5.4.0\r\nContent-Length: 0\r\n\r\n".to_vec()], vec![b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()]]);
        let root = std::fs::metadata(&s.socket).unwrap().uid() == 0;
        let mut e = Engine::new();
        assert!(e.listen(&s.socket, &mut |_| {}).is_ok());
        assert_eq!((e.name, e.of_root, OVER_SOCKET.swap(false, Ordering::Relaxed)), ("podman", root, root));
        assert!(!s.asked()[1].contains("filters"));
    }

    #[test]
    fn what_is_followed() {
        assert_eq!(start("off"), 0);
        assert_eq!(listed(" /nonexistent/b.sock,/nonexistent/a.sock ,,journal,/nonexistent/b.sock"), (vec!["/nonexistent/a.sock".into(), "/nonexistent/b.sock".into()], true));
        let s = Server::new("there", vec![]);
        let l = |s: &str| vec!["/nonexistent".to_string(), s.to_string()];
        assert_eq!((there(&l(&s.socket)), there(&l("/etc/passwd"))), (Some(s.socket.as_str()), None));
    }
}
