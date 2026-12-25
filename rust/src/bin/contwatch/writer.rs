//! Who writes into a log, and what of it is to be read.
//!
//! The length of a log does not say how far its writer is. The API server of Kubernetes does not append to a file that it has made itself, nor does Tetragon (lumberjack.go,
//! openNew: no O_APPEND). When somebody makes such a file longer, all that comes later stands in front of the new end, and nobody looks there; when it is made shorter, the
//! next line begins behind a hole. And a file with another name is still the one that is written to. The kernel knows the place: it is that of the open file.
//!
//! Others can have the file open to write too, and nothing says which one is the server. So nobody is taken for it: all that is in the file is read once, and where one of those who
//! have it open goes on in a part that was read already, that part is read again. How far one has come that has closed the file since the last look is not known, nor of one that
//! has gone back: then all that follows is read again. What stands behind the last one of them can be a write that is not done: a write makes the file longer first, and moves the
//! place when it is done. After HOLD it is read, whoever has written it.
//!
//! A process that writes with pwrite(2) or through a mapping has no such place. One that never left the begin says nothing for that reason.
//!
//! Sources: proc_pid_fd(5) https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html, proc_pid_fdinfo(5) https://man7.org/linux/man-pages/man5/proc_pid_fdinfo.5.html (`pos`, `flags`,
//! `ino` from Linux 5.14 on), open(2) https://man7.org/linux/man-pages/man2/open.2.html (O_APPEND: each write goes to the end, and the place with it),
//! https://github.com/natefinch/lumberjack/blob/v2.2.1/lumberjack.go (openNew, openExistingOrNew, rotate).

use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use auditd_modular::process::{id_of, small};
use crate::image::{patient, PATIENCE};

/// While it is not known who writes into a file, or that is not right, they are looked for so often, when something was written
const SEARCH: Duration = Duration::from_secs(10);
/// ... and whoever has closed a file of the log is looked at so often, until it is seen where that one goes on
const ASKS: Duration = Duration::from_secs(1);
/// A write makes the file longer first, and moves the place when it is done: that can take long. When the file is longer than its writer has made it, that is told after so much time
const LASTS: Duration = Duration::from_secs(5);
/// ... and what stands behind its place is read after this time, whoever has written it: sooner, it would be read once more when the write is done
const HOLD: Duration = Duration::from_secs(1);
/// Two that seem to be at different places are looked at again after this
const MOMENT: Duration = Duration::from_millis(20);
/// So many that have the same file open are followed
const MOST: usize = 1024;
/// So much in front of the place where somebody goes on is looked through for a line of the log
const BACK: u64 = 65536;

/// Where a writer goes on. `appends`: at the end, wherever that is by then; the place is that of its last write.
#[derive(Clone, Copy, Debug, PartialEq)]
struct At {
    at: u64,
    appends: bool,
}

/// An open file of a process.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Writer {
    pid: i32,
    fd: i32,
}

impl Writer {
    fn link(self) -> String {
        format!("/proc/{}/fd/{}", self.pid, self.fd)
    }

    fn info(self) -> String {
        small(&format!("/proc/{}/fdinfo/{}", self.pid, self.fd)).map_or(String::new(), |b| String::from_utf8_lossy(&b).into_owned())
    }

    /// Asks the file system, which can be one that does not answer.
    fn is(self, id: (u64, u64)) -> bool {
        patient(0, PATIENCE, { let l = self.link(); move || id_of(l) }).flatten() == Some(id)
    }

    /// None: this process has not this file (any more) under this number, or only reads it.
    fn at(self, id: (u64, u64)) -> Option<At> {
        let info = self.info();
        match field(&info, "ino:") {
            Some(ino) => At::of(&info).filter(|_| ino.parse() == Ok(id.1)),
            // before Linux 5.14: between two questions the number can be given to another file
            None => Some(()).filter(|_| self.is(id)).and_then(|_| At::of(&self.info())).filter(|_| self.is(id)),
        }
    }

    /// All that have this file open to write into it, and whether they are at more than one place.
    fn all(file: &File, id: (u64, u64)) -> (Vec<(Writer, At)>, bool) {
        // the name is the same for everybody, unless the file itself is mounted somewhere
        let own = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).unwrap_or_default();
        // neither of the two asks the file system
        let same = |w: Writer, link: &Path| link.file_name() == own.file_name() || link.is_absolute() && field(&w.info(), "ino:").map_or(false, |i| i.parse() == Ok(id.1));
        let has = |pid: i32| {
            let all = std::fs::read_dir(format!("/proc/{}/fd", pid)).into_iter().flatten().flatten();
            all.filter_map(|e| Some((Writer { pid, fd: e.file_name().to_str()?.parse().ok()? }, std::fs::read_link(e.path()).ok()?)))
                .filter(|x| same(x.0, &x.1) && x.0.at(id).is_some() && x.0.is(id)).map(|x| x.0).collect::<Vec<_>>()
        };
        let all: Vec<Writer> = std::fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).flat_map(has).collect();
        let look = || {
            let there: Vec<(Writer, At)> = all.iter().filter_map(|w| Some((*w, w.at(id)?))).collect();
            let mut places = there.iter().filter(|x| x.1.there()).map(|x| x.1.at);
            let several = places.next().map_or(false, |one| places.any(|x| x != one));
            (there, several)
        };
        let once = look();
        if !once.1 {
            return once;
        }
        // a process that was just made has the files of its maker, and is at the same place: that can have moved between the two
        std::thread::sleep(MOMENT);
        look()
    }
}

/// What a process has open to write, and has a line in it that begins with these bytes; and the names.
fn has_open(pid: i32, begins: &[u8]) -> Vec<(PathBuf, File)> {
    let all = std::fs::read_dir(format!("/proc/{}/fd", pid)).into_iter().flatten().flatten();
    let all = all.filter_map(|e| Some((Writer { pid, fd: e.file_name().to_str()?.parse().ok()? }, std::fs::read_link(e.path()).ok()?)));
    // The thread that asks has open files of its own: none can be handed over
    let same = |w: Writer, at: u64| {
        let (link, begins) = (w.link(), begins.to_vec());
        let same = move || {
            let Some(f) = open_file(Path::new(&link)) else { return false };
            let has = |from: u64, to: u64| {
                let mut b = vec![0; (to - from) as usize];
                let n = f.read_at(&mut b, from).unwrap_or(0);
                memchr::memmem::find(&b[..n], &begins)
            };
            // what somebody else has written or cut out at the begin does not hide what it has written last
            has(0, begins.len() as u64).is_some() || has(at.saturating_sub(BACK), at).is_some()
        };
        patient(0, PATIENCE, same) == Some(true)
    };
    // neither a socket nor a pipe
    all.filter(|x| x.1.is_absolute() && At::of(&x.0.info()).map_or(false, |a| same(x.0, a.at))).filter_map(|x| { let f = open_file(Path::new(&x.0.link()))?; Some((x.1, f)) }).collect()
}

/// Whoever closes a file of the log goes on in the one that has its name then. Not so when somebody has given that another name before it was seen: it is looked for where it is open.
#[derive(Default)]
pub(crate) struct Fled {
    /// who has closed one, and was not seen in another one
    pids: Vec<i32>,
    /// when they were looked for last
    asked: Option<Instant>,
}

impl Fled {
    pub(crate) fn closed(&mut self, gone: Vec<i32>) {
        for pid in gone {
            self.asked = None;
            if !self.pids.contains(&pid) {
                self.pids.push(pid);
            }
        }
    }

    /// What they have open to write, and has a line in it that begins with these bytes: once all of it, and then as long as they have none of those that are read.
    pub(crate) fn find(&mut self, has: impl Fn(i32) -> bool, begins: &[u8]) -> Vec<(PathBuf, File)> {
        if self.asked.is_some() {
            self.pids.retain(|pid| Path::new(&format!("/proc/{}", pid)).exists() && !has(*pid));
        }
        if self.pids.is_empty() || self.asked.map_or(false, |a| a.elapsed() < ASKS) {
            return Vec::new();
        }
        self.asked = Some(Instant::now());
        self.pids.iter().flat_map(|pid| has_open(*pid, begins)).collect()
    }
}

/// Neither waits for the other end of a pipe nor takes anything else for a file: then it is not there.
pub(crate) fn opened(path: &Path) -> std::io::Result<File> {
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC).open(path)?;
    if f.metadata()?.is_file() { Ok(f) } else { Err(std::io::ErrorKind::NotFound.into()) }
}

pub(crate) fn open_file(path: &Path) -> Option<File> {
    opened(path).ok()
}

impl At {
    /// None: it was opened only to read.
    fn of(info: &str) -> Option<At> {
        let flags = i32::from_str_radix(field(info, "flags:")?, 8).ok()?;
        let at = At { at: field(info, "pos:")?.parse().ok()?, appends: flags & libc::O_APPEND != 0 };
        (flags & libc::O_ACCMODE != libc::O_RDONLY).then_some(at)
    }

    /// One that has opened the file to write at its end has no place there before it does so.
    fn there(self) -> bool {
        self.at > 0 || !self.appends
    }
}

/// A field of proc_pid_fdinfo(5).
fn field<'a>(info: &'a str, name: &str) -> Option<&'a str> {
    info.lines().find_map(|l| l.strip_prefix(name)).map(str::trim)
}

/// One that has the file open to write into it, and where it was at the last look.
#[derive(Clone, Copy, Debug)]
struct Hand {
    who: Writer,
    at: At,
    /// it was at the end of the file, or has gone on since it was found, or was there when the file was made: one that only has it open is none of these
    writes: bool,
}

/// How far a file was read: to the end of what was read, and to the begin of the line that is not finished. `other`: what stands before that is another text than it was.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Far {
    pub(crate) pos: u64,
    pub(crate) line: u64,
    pub(crate) other: bool,
}

/// A part of a file. `ends`: what comes behind it was read already.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Part {
    pub(crate) from: u64,
    pub(crate) to: u64,
    pub(crate) ends: bool,
}

/// What look() has found.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Look {
    /// this is to be read now, in this order
    pub(crate) parts: Vec<Part>,
    /// what was read of the line that is not finished can be another text by now
    pub(crate) again: bool,
    /// it can be seen where somebody goes on who writes into the file
    pub(crate) known: bool,
    /// somebody has touched what is in the file, has made it shorter or, for some time now, longer, or has it open too: true when that is new
    pub(crate) cut: bool,
}

/// Those who write into one file, and what of it was not read yet.
#[derive(Default)]
pub(crate) struct Server {
    hands: Vec<Hand>,
    /// from there to there, in order; the last one has no end
    parts: Vec<(u64, u64)>,
    /// up to here everything was read while it was known who writes
    sure: u64,
    /// when they were looked for last, and when the file was written to then
    asked: Option<(Instant, (i64, i64))>,
    /// since when the file does not end where the writer is, and how long it was then; and whether that was told
    since: Option<(Instant, u64)>,
    odd: bool,
    /// it was shorter than it should be, and so long: when a hole begins there, that was told
    short: Option<u64>,
    /// it was told that they are at more than one place
    several: bool,
    /// it has not the name of the log any more: nobody comes who was not found by now
    left: bool,
    /// who wrote into it and has closed it
    gone: Vec<i32>,
    #[cfg(test)]
    hidden: bool,
}

impl Server {
    /// Whether somebody who writes into this file still has it open.
    pub(crate) fn writes(&self, id: (u64, u64)) -> bool {
        self.hands.iter().any(|h| h.writes && h.who.at(id).is_some())
    }

    /// Whether anybody still has it open to write. One that was found late may have written there too: it is not at the end when somebody else has made the file longer.
    pub(crate) fn open(&self, id: (u64, u64)) -> bool {
        self.hands.iter().any(|h| h.who.at(id).is_some())
    }

    /// Whether this process has it open to write.
    pub(crate) fn has(&self, pid: i32) -> bool {
        self.hands.iter().any(|h| h.who.pid == pid)
    }

    /// Those who wrote into it and have closed it since this was asked last.
    pub(crate) fn gone(&mut self) -> Vec<i32> {
        std::mem::take(&mut self.gone)
    }

    /// Where the first one of those goes on who do not write at the end.
    pub(crate) fn low(&self) -> Option<u64> {
        self.hands.iter().filter(|h| h.writes && !h.at.appends).map(|h| h.at.at).min()
    }

    /// Whether a hole that begins there says something new.
    pub(crate) fn hole(&mut self, from: u64) -> bool {
        self.short != Some(from) && !std::mem::replace(&mut self.odd, true)
    }

    /// ... and it goes on to there.
    pub(crate) fn goes_on(&mut self, to: u64) {
        self.short = Some(to);
    }

    /// Where the first part begins that was not read.
    pub(crate) fn next(&self) -> Option<u64> {
        self.parts.first().map(|p| p.0)
    }

    /// This was read now.
    pub(crate) fn read(&mut self, from: u64, to: u64) {
        self.parts = self.parts.iter().flat_map(|p| [(p.0, p.1.min(from)), (p.0.max(to), p.1)]).filter(|p| p.0 < p.1).collect();
    }

    /// ... and this is to be read.
    fn add(&mut self, from: u64, to: u64) {
        let (mut a, mut b) = (from, to);
        self.parts.retain(|p| {
            let apart = p.1 < a || b < p.0;
            if !apart {
                (a, b) = (a.min(p.0), b.max(p.1));
            }
            apart
        });
        self.parts.push((a, b));
        self.parts.sort();
    }

    /// Who writes into this file, how far that is, and what is to be read. `named`: it still has the name of the log. Whoever opens it later is not the server, which closes a file
    /// before it gives it another name.
    pub(crate) fn look(&mut self, file: &File, id: (u64, u64), named: bool, far: Far) -> Look {
        let Ok(m) = file.metadata() else { return Look::default() };
        let (len, time, made) = (m.len(), (m.mtime(), m.mtime_nsec()), self.parts.is_empty() && far.line == 0);
        if self.parts.is_empty() {
            (self.parts, self.sure) = (vec![(far.line, u64::MAX)], far.line);
        }
        // What was written since then, wherever something else was read. How far one came that has closed the file is not known, and not of one that went back either: that can be
        // another open file, which got the same number
        let (mut new, mut closed) = (Vec::new(), false);
        self.hands.retain_mut(|h| {
            let now = h.who.at(id);
            let on = now.filter(|n| n.at >= h.at.at && n.appends == h.at.appends);
            if !h.at.appends && on.map_or(h.writes, |n| n.at > h.at.at) {
                new.push((h.at.at, on.map_or(len, |n| n.at)));
            }
            if h.writes && now.is_none() {
                closed = true;
                self.gone.push(h.who.pid);
            }
            h.writes |= now.map_or(false, |n| n.at > h.at.at || len > 0 && n.at >= len);
            h.at = now.unwrap_or(h.at);
            now.is_some()
        });
        let shorter = len < far.pos;
        if shorter {
            new.push((len.min(far.line), u64::MAX));
        }
        let mut l = Look { cut: far.other, ..Look::default() };
        let leaves = !named && !std::mem::replace(&mut self.left, true);
        let due = |s: &Self| (s.odd || !s.hands.iter().any(|h| h.at.there())) && s.asked.map_or(true, |a| a.0.elapsed() >= SEARCH);
        if leaves || named && due(self) && self.asked.map_or(true, |a| a.1 != time) {
            self.asked = Some((Instant::now(), time));
            let (all, several) = self.all(file, id);
            for (who, at) in all {
                if self.hands.len() < MOST && !self.hands.iter().any(|h| h.who == who) {
                    // before it was known, something else can have been read where it has written
                    if !at.appends {
                        new.push((self.sure.min(at.at), at.at));
                    }
                    self.hands.push(Hand { who, at, writes: made || len > 0 && at.at >= len });
                }
            }
            l.cut |= several && !std::mem::replace(&mut self.several, true) && !self.odd;
        }
        // It was emptied, and written again. Whoever goes on at its own place all the same has written nothing there
        if far.other && (closed || self.hands.is_empty() || self.hands.iter().any(|h| h.at.appends)) {
            new.push((0, far.line));
        }
        self.several &= self.hands.len() > 1;
        for (from, to) in new.into_iter().filter(|p| p.0 < p.1) {
            l.again |= from < far.pos && to > far.line;
            self.add(from, to);
        }
        // a write makes the file longer first, and moves the place when it is done
        let len = file.metadata().map_or(len, |m| m.len());
        // One that is behind the end has written nothing there, and one that stands at the begin of what is in the file writes in another way
        let place = self.hands.iter().map(|h| h.at).filter(|a| a.there() && a.at <= len && (a.at > 0 || len == 0)).map(|a| a.at).max();
        let short = shorter || self.hands.iter().any(|h| h.at.at > len);
        let longer = place.map_or(false, |p| p < len);
        if short {
            self.short = Some(len);
        }
        let mut writes = false;
        if short || longer {
            // the write that was not done then is done: this is another one
            self.since = self.since.filter(|s| place.map_or(true, |p| p < s.1));
            let lasts = self.since.get_or_insert_with(|| (Instant::now(), len)).0.elapsed();
            l.cut |= (short || lasts >= LASTS) && !std::mem::replace(&mut self.odd, true);
            writes = lasts < HOLD;
        } else {
            (self.since, self.odd) = (None, false);
        }
        l.known = self.hands.iter().any(|h| h.at.there());
        if l.known && !self.odd {
            self.sure = self.parts[0].0;
        }
        // Not further than the writer has come: what stands behind that is read the next time. But what stays there is read, whoever has written it
        let most = place.filter(|_| !closed && !leaves && (!longer || writes)).unwrap_or(u64::MAX);
        l.parts = self.parts.iter().filter(|p| p.0 < most.min(len)).map(|p| Part { from: p.0, to: p.1.min(most), ends: p.1 <= most && p.1 < u64::MAX }).collect();
        l
    }

    #[cfg(not(test))]
    fn all(&self, file: &File, id: (u64, u64)) -> (Vec<(Writer, At)>, bool) {
        Writer::all(file, id)
    }

    #[cfg(test)]
    fn all(&self, file: &File, id: (u64, u64)) -> (Vec<(Writer, At)>, bool) {
        if self.hidden { Default::default() } else { Writer::all(file, id) }
    }

    /// Nobody can be seen any more, or can again.
    #[cfg(test)]
    pub(crate) fn hide(&mut self, hidden: bool) {
        (self.hidden, self.hands, self.asked) = (hidden, Vec::new(), None);
    }

    /// Some time goes by.
    #[cfg(test)]
    pub(crate) fn later(&mut self) {
        self.asked = self.asked.map(|a| (a.0 - SEARCH, (0, 0)));
        self.since = self.since.map(|s| (s.0 - LASTS, s.1));
    }

    /// Not so much of it.
    #[cfg(test)]
    pub(crate) fn soon(&mut self) {
        self.since = self.since.map(|s| (s.0 - HOLD, s.1));
    }
}

/// Where something was written again, behind a hole: at the end of the file, when nothing was (lseek(2), SEEK_DATA). Somebody can make one that nobody reads in a day.
pub(crate) fn behind_hole(file: &File, at: u64) -> u64 {
    let data = unsafe { libc::lseek(file.as_raw_fd(), at as i64, libc::SEEK_DATA) };
    if data < 0 { file.metadata().map_or(at, |m| m.len().max(at)) } else { data as u64 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, SeekFrom, Write};

    fn one(f: &File) -> Writer {
        Writer { pid: std::process::id() as i32, fd: f.as_raw_fd() }
    }

    fn at(at: u64, appends: bool) -> At {
        At { at, appends }
    }

    /// Everything before this was read.
    fn all(n: u64) -> Far {
        Far { pos: n, line: n, other: false }
    }

    /// Looks, and what it says is read: the parts, whether it is known who writes, and whether there is a sign.
    fn look(s: &mut Server, f: &File, id: (u64, u64), named: bool, far: u64) -> (Vec<(u64, u64)>, bool, bool) {
        let l = s.look(f, id, named, all(far));
        l.parts.iter().for_each(|p| s.read(p.from, p.to.min(f.metadata().unwrap().len())));
        (l.parts.iter().map(|p| (p.from, p.to)).collect(), l.known, l.cut)
    }

    #[test]
    fn who_writes() {
        let d = std::env::temp_dir().join(format!("amod-writer-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let path = d.join("audit.log");
        std::fs::write(&path, "").unwrap();
        let (id, reads) = (id_of(&path).unwrap(), File::open(&path).unwrap());
        let of = || {
            let mut x = Writer::all(&reads, id);
            x.0.sort_by_key(|w| w.1.appends);
            x
        };
        assert_eq!((of(), one(&reads).at(id)), ((vec![], false), None));
        let mut a = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        a.write_all(b"12345\n").unwrap();
        assert_eq!(of(), (vec![(one(&a), at(6, false))], false));
        // what others do with the length and the name of the file changes nothing; and one can have it under another name
        a.set_len(1000).unwrap();
        std::fs::rename(&path, d.join("other")).unwrap();
        std::fs::write(&path, "").unwrap();
        assert_eq!(of(), (vec![(one(&a), at(6, false))], false));
        std::fs::hard_link(d.join("other"), d.join("mounted")).unwrap();
        std::fs::remove_file(d.join("other")).unwrap();
        let named = File::open(d.join("mounted")).unwrap();
        assert_eq!(Writer::all(&named, id), (vec![(one(&a), at(6, false))], false));
        // one that was only opened to write at the end has no place yet. Two at the same place can be one and its child
        let mut b = std::fs::OpenOptions::new().append(true).open(d.join("mounted")).unwrap();
        assert_eq!(of(), (vec![(one(&a), at(6, false)), (one(&b), at(0, true))], false));
        b.write_all(b"6\n").unwrap();
        assert_eq!(of(), (vec![(one(&a), at(6, false)), (one(&b), at(1002, true))], true));
        a.seek(SeekFrom::Start(1002)).unwrap();
        assert!(!of().1);
        // it has another file by now
        assert_eq!(one(&a).at(id_of(&path).unwrap()), None);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Another process had the file open before the server, and was taken for it.
    #[test]
    fn somebody_who_came_first() {
        use std::process::{Command, Stdio};
        let path = std::env::temp_dir().join(format!("amod-first-{}", std::process::id()));
        std::fs::write(&path, "12345\n").unwrap();
        let (id, reads) = (id_of(&path).unwrap(), File::open(&path).unwrap());
        let mut other = Command::new("/bin/sh").args(["-c", "exec 3>>\"$0\"; echo >&3; echo; read x"]).arg(&path).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        std::io::Read::read_exact(other.stdout.as_mut().unwrap(), &mut [0]).unwrap();
        let mut s = Server::default();
        assert_eq!(look(&mut s, &reads, id, true, 0), (vec![(0, 7)], true, false));
        std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(b"890\n").unwrap();
        let mut server = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        server.write_all(b"\n").unwrap();
        // it has not written what is there, or not yet: soon that is read all the same, and later all are looked for
        assert_eq!(look(&mut s, &reads, id, true, 7), (vec![], true, false));
        s.soon();
        assert_eq!(look(&mut s, &reads, id, true, 7), (vec![(7, u64::MAX)], true, false));
        s.later();
        assert_eq!((look(&mut s, &reads, id, true, 12), s.hands.len()), ((vec![], true, true), 1));
        s.later();
        assert_eq!((look(&mut s, &reads, id, true, 12), s.hands.len()), ((vec![], true, false), 2));
        server.write_all(b"more\n").unwrap();
        assert_eq!(look(&mut s, &reads, id, true, 12), (vec![(12, 17)], true, false));
        drop(other.stdin.take());
        other.wait().unwrap();
        assert_eq!((look(&mut s, &reads, id, true, 17), s.hands.len(), s.writes(id)), ((vec![], true, false), 1, true));
        // it has another name by now: once all is read that is there, whoever has written it, and nobody new is looked for
        std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(b"8\n").unwrap();
        assert_eq!((look(&mut s, &reads, id, false, 17), look(&mut s, &reads, id, false, 19)), ((vec![(17, u64::MAX)], true, false), (vec![], true, false)));
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn what_the_kernel_says_of_an_open_file() {
        // Linux 4.18 and 7.0
        assert_eq!(At::of("pos:\t120\nflags:\t0100001\nmnt_id:\t29\n"), Some(At { at: 120, appends: false }));
        assert_eq!(At::of("pos:\t0\nflags:\t02102002\nmnt_id:\t29\nino:\t5\n"), Some(At { at: 0, appends: true }));
        assert_eq!((At::of("pos:\t7\nflags:\t0100000\nmnt_id:\t29\nino:\t5\n"), At::of("")), (None, None));
    }

    #[test]
    fn what_was_done_to_the_length() {
        let d = std::env::temp_dir().join(format!("amod-length-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let path = d.join("audit.log");
        for appends in [false, true] {
            let _ = std::fs::remove_file(&path);
            std::fs::write(&path, "old\n").unwrap();
            let mut one = std::fs::OpenOptions::new().write(true).append(appends).open(&path).unwrap();
            let (id, reads, mut s) = (id_of(&path).unwrap(), File::open(&path).unwrap(), Server::default());
            // it was opened: where it goes on is not known, so everything is read
            assert_eq!((look(&mut s, &reads, id, true, 4), s.writes(id)), ((vec![], !appends, false), false), "{}", appends);
            if !appends {
                one.set_len(0).unwrap();
            }
            one.write_all(b"one\n").unwrap();
            let len = reads.metadata().unwrap().len();
            // it stood at the begin, where something else was read
            assert_eq!(look(&mut s, &reads, id, true, 4), (vec![(len - 4, len)], true, false), "{}", appends);
            assert_eq!((look(&mut s, &reads, id, true, len), s.writes(id)), ((vec![], true, false), true));
            // longer and shorter: once each, until it is right again. Longer it can be for a moment while it is written to
            for other in [len + 100, len - 1] {
                std::fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(other).unwrap();
                // what stands there is read, whoever has written it, when it is still there a moment later
                assert_eq!(look(&mut s, &reads, id, true, len), (vec![], true, other < len), "{} {}", appends, other);
                s.soon();
                let more = if other > len { vec![(len, u64::MAX)] } else { vec![] };
                assert_eq!(look(&mut s, &reads, id, true, len), (more, true, false), "{} {}", appends, other);
                s.later();
                assert_eq!([look(&mut s, &reads, id, true, len), look(&mut s, &reads, id, true, len)], [(vec![], true, other > len), (vec![], true, false)], "{} {}", appends, other);
                std::fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(len).unwrap();
                look(&mut s, &reads, id, true, len);
                assert_eq!(look(&mut s, &reads, id, true, len), (vec![], true, false));
            }
            // it goes on with another file: what is left of this one is read to its end
            one.write_all(b"last\n").unwrap();
            drop(one);
            assert_eq!((s.writes(id), look(&mut s, &reads, id, false, len)), (false, (vec![(len, u64::MAX)], false, false)));
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A write makes the file longer first, and moves the place when it is done. What is seen between the two is read once.
    #[test]
    fn a_write_that_is_not_done() {
        let path = std::env::temp_dir().join(format!("amod-done-{}", std::process::id()));
        for ends in [false, true] {
            let mut one = File::create(&path).unwrap();
            let (id, reads, mut s) = (id_of(&path).unwrap(), File::open(&path).unwrap(), Server::default());
            // at the begin nothing tells it from one that has no place
            one.write_all(b"12345\n").unwrap();
            assert_eq!(look(&mut s, &reads, id, true, 0), (vec![(0, 6)], true, false));
            for i in 1..4 {
                one.write_all_at(b"12345\n", 6 * i).unwrap();
                assert_eq!([look(&mut s, &reads, id, true, 6 * i), look(&mut s, &reads, id, true, 6 * i)], [(vec![], true, false), (vec![], true, false)], "{}", i);
                // when it takes longer than a moment, another one was not done then
                s.soon();
                one.seek(SeekFrom::Start(6 * i + 6)).unwrap();
                one.write_all_at(b"123", 6 * i + 6).unwrap();
                assert_eq!(look(&mut s, &reads, id, true, 6 * i), (vec![(6 * i, 6 * i + 6)], true, false), "{}", i);
                assert_eq!(look(&mut s, &reads, id, true, 6 * i + 6), (vec![], true, false), "{}", i);
            }
            // ... or it is closed then
            if ends {
                drop(one);
                assert_eq!([look(&mut s, &reads, id, true, 24), look(&mut s, &reads, id, true, 27)], [(vec![(24, u64::MAX)], false, false), (vec![], false, false)]);
            }
        }
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn what_is_to_be_read() {
        let mut s = Server { parts: vec![(10, u64::MAX)], ..Server::default() };
        s.read(10, 100);
        assert_eq!((s.next(), &s.parts[..]), (Some(100), &[(100, u64::MAX)][..]));
        // others have made it longer, and that was read; then it is written over
        s.read(100, 1000);
        s.add(100, 200);
        s.add(300, 400);
        s.add(150, 250);
        assert_eq!(s.parts, [(100, 250), (300, 400), (1000, u64::MAX)]);
        s.read(100, 120);
        s.read(320, 350);
        assert_eq!(s.parts, [(120, 250), (300, 320), (350, 400), (1000, u64::MAX)]);
        s.add(250, 300);
        assert_eq!(s.parts, [(120, 320), (350, 400), (1000, u64::MAX)]);
        s.add(0, 5000);
        assert_eq!(s.parts, [(0, u64::MAX)]);
    }
}
