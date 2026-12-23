//! Waits for the next events in Laurel's log.
//!
//! While events keep coming the log is read five times a second. When it is quiet, inotify(7) tells when it is written to,
//! renamed or deleted: looks that found nothing were almost half of the CPU time that the enricher needs on a quiet host.
//! No event comes for a log that another host writes on a network file system, nor when a directory is mounted over it: such a
//! change is found within 30 s, at the next save. https://man7.org/linux/man-pages/man7/inotify.7.html

use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::time::Instant;
use auditd_modular::{signal_fd, sleep_s};

const POLL: f64 = 0.2;
/// After the first write of a burst: the rest of it is read in the same round, and a file that was just created has its first
/// bytes (EventID 29 looks at it; an empty one is looked at again after a second, file_drop.rs).
const BURST: f64 = 0.1;

pub(crate) struct Waiter {
    /// None: the kernel gave no inotify descriptor, so the log is read five times a second
    fd: Option<File>,
    /// a watch was set, and the log was read to its end after that
    armed: bool,
    /// rounds of POLL left before the log counts as quiet
    polls: u32,
    last: Option<Instant>,
}

impl Waiter {
    pub(crate) fn new() -> Waiter {
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            eprintln!("enrich: inotify: {}", std::io::Error::last_os_error());
        }
        Waiter { fd: (fd >= 0).then(|| unsafe { File::from_raw_fd(fd) }), armed: false, polls: 0, last: None }
    }

    /// The last round found lines. When the ones before it are no older than two looks, events keep coming.
    pub(crate) fn found(&mut self) {
        self.polls = if self.last.is_some_and(|t| t.elapsed().as_secs_f64() < 2.0 * POLL + BURST) { 2 } else { 0 };
        self.last = Some(Instant::now());
        self.armed = false;
    }

    /// The last round found nothing in the log at `path`. Comes back when it is worth another look, after `seconds` at the latest.
    pub(crate) fn idle(&mut self, path: &str, seconds: f64) {
        if self.armed {
            if self.changed(seconds) {
                sleep_s(BURST);
                self.armed = false;
            }
        } else if self.polls == 0 && self.arm(path) {
            self.armed = true; // the caller reads once more: what was written before the watch was set makes no event
        } else {
            self.polls = self.polls.saturating_sub(1);
            sleep_s(POLL);
        }
    }

    /// Sets a watch for one event. False: no inotify, or no file at `path` (Laurel has renamed it and not made the new one yet).
    fn arm(&mut self, path: &str) -> bool {
        let (Some(fd), Ok(p)) = (&mut self.fd, std::ffi::CString::new(path)) else { return false };
        // the events of the watch before go first: read afterwards, one of this watch could be among them
        let _ = fd.read(&mut [0u8; 4096]);
        // IN_ATTRIB: the number of links, so a file that is deleted. IN_ONESHOT: a burst of writes makes one event
        let what = libc::IN_MODIFY | libc::IN_MOVE_SELF | libc::IN_ATTRIB | libc::IN_ONESHOT;
        signal_fd().is_some() && unsafe { libc::inotify_add_watch(fd.as_raw_fd(), p.as_ptr(), what) } >= 0
    }

    /// Waits for the event of the watch, or a signal. False: neither came.
    fn changed(&self, seconds: f64) -> bool {
        let fds = [self.fd.as_ref().map_or(-1, |f| f.as_raw_fd()), signal_fd().unwrap_or(-1)];
        let mut p = fds.map(|fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 });
        // rounded up: with the rest of a millisecond this would come back at once, again and again
        unsafe { libc::poll(p.as_mut_ptr(), 2, (seconds.max(0.0) * 1000.0).ceil() as i32) };
        if p[1].revents != 0 {
            unsafe { libc::eventfd_read(fds[1], &mut 0) };
        }
        p[0].revents != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{remove_file, rename, write};

    /// Seconds that idle() takes with a limit of 10 s, while `change` happens 0.2 s after its start.
    fn idle(w: &mut Waiter, path: &str, change: impl FnOnce() + Send) -> f64 {
        let t = Instant::now();
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(std::time::Duration::from_millis(200));
                change()
            });
            w.idle(path, 10.0);
            t.elapsed().as_secs_f64()
        })
    }

    // one test for all: a signal ends every wait of the process
    #[test]
    fn a_quiet_log_is_waited_for() {
        let dir = std::env::temp_dir().join(format!("acc-enrich-wait-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (file, old) = (dir.join("audit.log"), dir.join("audit.log.1"));
        write(&file, "").unwrap();
        let p = file.to_str().unwrap();
        let mut w = Waiter::new();
        // the log is held open, as the reader does: a deleted file lives on then
        let quiet = |w: &mut Waiter| {
            w.armed = false;
            w.idle(p, 10.0);
            assert!(w.armed); // it comes back at once: the log is read once more before the wait
            File::open(p).unwrap()
        };
        // whatever changes the log ends the wait, also when it happens before the wait
        let changes: [&(dyn Fn() + Sync); 4] = [
            &|| write(&file, "x").unwrap(),
            &|| rename(&file, &old).and_then(|()| write(&file, "")).unwrap(),
            &|| remove_file(&file).and_then(|()| write(&file, "")).unwrap(),
            &|| File::options().write(true).open(&file).and_then(|f| f.set_len(9)).unwrap(),
        ];
        for (i, change) in changes.iter().enumerate() {
            let _log = quiet(&mut w);
            let t = idle(&mut w, p, || change());
            assert!(!w.armed && t >= 0.2 + BURST && t < 5.0, "change {}: {} s", i, t);
            let _log = quiet(&mut w);
            change();
            let t = idle(&mut w, p, || ());
            assert!(!w.armed && t >= BURST && t < 5.0, "change {} before the wait: {} s", i, t);
        }
        // a signal does as well; it says nothing about the log, so the watch stays
        quiet(&mut w);
        let t = idle(&mut w, p, || assert_eq!(unsafe { libc::eventfd_write(signal_fd().unwrap(), 1) }, 0));
        assert!(w.armed && t >= 0.2 && t < 5.0, "{} s", t);
        // nothing happens: the time that was asked for
        let t = Instant::now();
        w.idle(p, 0.25);
        assert!(w.armed && t.elapsed().as_secs_f64() >= 0.25);
        // events that keep coming: two looks, 0.2 s apart, before the log counts as quiet
        w.found();
        assert_eq!(w.polls, 0);
        w.found();
        for _ in 0..2 {
            assert!(idle(&mut w, p, || ()) >= POLL && !w.armed);
        }
        w.idle(p, 10.0);
        assert!(w.armed);
        // no file (it was renamed, and the next one is not there yet), or no inotify: five looks a second
        remove_file(&file).unwrap();
        w.armed = false;
        assert!(idle(&mut w, p, || ()) >= POLL && !w.armed);
        write(&file, "").unwrap();
        w.fd = None;
        assert!(idle(&mut w, p, || ()) >= POLL && !w.armed);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
