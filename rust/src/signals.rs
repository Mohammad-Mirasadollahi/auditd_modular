//! Signal flags: stop (SIGTERM, SIGINT) and reload (SIGHUP).

use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

static SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_signal(sig: libc::c_int) {
    SIGNAL.store(sig, Ordering::SeqCst);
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
