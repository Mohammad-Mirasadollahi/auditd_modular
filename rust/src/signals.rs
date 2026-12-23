//! Signal flags: stop (SIGTERM, SIGINT) and reload (SIGHUP).

use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

static SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_signal(sig: libc::c_int) {
    SIGNAL.store(sig, Ordering::SeqCst);
    wake();
}

/// The descriptor of `signal_fd`, or -1.
static WAKE: AtomicI32 = AtomicI32::new(-1);

/// Makes `signal_fd` readable. In a signal handler write(2) is allowed (signal-safety(7)
/// https://man7.org/linux/man-pages/man7/signal-safety.7.html), and errno must be left as it was.
fn wake() {
    let fd = WAKE.load(Ordering::SeqCst);
    if fd >= 0 {
        unsafe {
            let errno = *libc::__errno_location();
            libc::eventfd_write(fd, 1);
            *libc::__errno_location() = errno;
        }
    }
}

/// A descriptor that every signal of this module makes readable, for a poll(2) that waits long: a signal ends the poll only
/// when it comes during the call and to the thread that waits. The reader empties it. None: the kernel gave none.
/// https://man7.org/linux/man-pages/man2/eventfd.2.html
pub fn signal_fd() -> Option<i32> {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| WAKE.store(unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) }, Ordering::SeqCst));
    Some(WAKE.load(Ordering::SeqCst)).filter(|fd| *fd >= 0)
}

/// SIGTERM and SIGINT set a flag (read with `stop_signal`); SIGHUP is ignored. No SA_RESTART, so a blocking
/// read or sleep returns early.
pub fn install_signals() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_signal as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
    }
}

static RELOAD: AtomicBool = AtomicBool::new(false);

extern "C" fn on_reload(_sig: libc::c_int) {
    RELOAD.store(true, Ordering::SeqCst);
    wake();
}

/// SIGHUP sets a reload flag (read and cleared with `take_reload`) instead of being ignored. Call after
/// `install_signals`. No SA_RESTART, so a blocking read or sleep returns early.
pub fn install_reload_signal() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_reload as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        libc::sigaction(libc::SIGHUP, &sa, std::ptr::null_mut());
    }
}

/// True once after each SIGHUP.
pub fn take_reload() -> bool {
    RELOAD.swap(false, Ordering::SeqCst)
}

/// Is a SIGHUP waiting (without clearing it)?
pub fn reload_pending() -> bool {
    RELOAD.load(Ordering::SeqCst)
}

/// The signal that asked us to stop, or 0.
pub fn stop_signal() -> i32 {
    SIGNAL.load(Ordering::SeqCst)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A signal sets its flag and ends a poll on `signal_fd`, whenever it comes and whichever thread its handler runs in.
    #[test]
    fn a_signal_can_be_polled_for() {
        on_reload(libc::SIGHUP); // before the descriptor exists: only the flag
        assert!(reload_pending() && take_reload() && !take_reload());
        let fd = signal_fd().unwrap();
        assert_eq!(signal_fd(), Some(fd));
        let mut n = 0;
        assert_eq!(unsafe { libc::eventfd_read(fd, &mut n) }, -1); // empty
        std::thread::spawn(|| on_reload(libc::SIGHUP)).join().unwrap();
        on_signal(libc::SIGTERM);
        let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        assert_eq!(unsafe { libc::poll(&mut p, 1, 0) }, 1);
        assert_eq!((unsafe { libc::eventfd_read(fd, &mut n) }, n), (0, 2));
        assert_eq!((take_reload(), stop_signal()), (true, libc::SIGTERM));
        SIGNAL.store(0, Ordering::SeqCst);
        assert_eq!(unsafe { libc::poll(&mut p, 1, 0) }, 0);
    }
}
