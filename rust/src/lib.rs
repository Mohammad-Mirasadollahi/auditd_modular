//! Shared helpers of the Auditd-Modular daemons: the kernel audit netlink socket (status and USER records),
//! signal flags, local time formatting, Laurel's text encoding and the config file (module `config`).
//!
//! Sources: linux/audit.h (AUDIT_GET, AUDIT_USER, struct audit_status)
//!          https://github.com/torvalds/linux/blob/master/include/uapi/linux/audit.h
//!          netlink(7) https://man7.org/linux/man-pages/man7/netlink.7.html

mod encoding;
mod netlink;
mod sha256;
mod signals;
mod time;

pub use encoding::{audit_text, laurel_decode, laurel_encode, laurel_len, laurel_text};
pub use netlink::{ack_status, audit_status, audit_user, nlmsg, AuditStatus, Netlink, AUDIT_GET, AUDIT_USER, NETLINK_AUDIT,
                  NLM_F_ACK, NLM_F_REQUEST};
pub use signals::{install_reload_signal, install_signals, reload_pending, signal_fd, stop_signal, take_reload};
pub use sha256::{sha256_hex, sha256_reader};
pub use time::{now_s, sleep_s, strftime};

pub mod btf;
pub mod cmdline;
pub mod config;
pub mod container;
pub mod environ;
pub mod identity;
pub mod interpreter;
pub mod java;
pub mod package;
pub mod pick;
pub mod process;
pub mod procs;
pub mod program;
pub mod ring;
pub mod sockowner;
pub mod starts;
pub mod told;
pub mod tracefs;
pub mod whose;

/// The version, as a text that scripts/version.sh finds in the binary file without running it (a daemon started
/// by mistake would be a second copy of a running service).
/// The ";" ends it: string constants lie next to each other in the binary, with nothing between them.
pub const VERSION_MARK: &str = concat!("auditd-modular-version=", env!("CARGO_PKG_VERSION"), ";");

/// The version of this build ("1.4.1").
pub fn version() -> &'static str {
    VERSION_MARK.split(['=', ';']).nth(1).unwrap_or("")
}

/// For a watcher that now and then reads a file of many megabytes. Whenever such a buffer is freed, glibc raises the size from which it asks
/// the kernel for a mapping of its own (up to 32 MB), and later buffers below it stay with the process after they were freed: 45 MB in the lab,
/// against 0.1 MB with fixed sizes (mallopt(3) https://man7.org/linux/man-pages/man3/mallopt.3.html, "dynamic mmap threshold"). Call it before
/// the first thread.
pub fn small_heap() {
    #[cfg(target_env = "gnu")]
    unsafe {
        libc::mallopt(libc::M_MMAP_THRESHOLD, 256 << 10);
        libc::mallopt(libc::M_TRIM_THRESHOLD, 256 << 10);
    }
}

/// `--version` or `-V` anywhere in the arguments: print "NAME VERSION" and exit, before the program opens or
/// starts anything. Every binary calls it first.
pub fn version_flag(name: &str) {
    if std::env::args().skip(1).any(|a| a == "--version" || a == "-V") {
        // black_box keeps the whole marker text in the binary
        let mark = std::hint::black_box(VERSION_MARK);
        println!("{} {}", name, mark.split(['=', ';']).nth(1).unwrap_or(""));
        std::process::exit(0);
    }
}
