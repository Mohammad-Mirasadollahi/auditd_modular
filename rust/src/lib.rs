//! Shared helpers of the Auditd-Modular daemons: the kernel audit netlink socket (status and USER records),
//! signal flags, local time formatting, Laurel's text encoding and the config file (module `config`).
//!
//! Sources: linux/audit.h (AUDIT_GET, AUDIT_USER, struct audit_status)
//!          https://github.com/torvalds/linux/blob/master/include/uapi/linux/audit.h
//!          netlink(7) https://man7.org/linux/man-pages/man7/netlink.7.html

mod encoding;
mod netlink;
mod signals;
mod time;

pub use encoding::{audit_text, laurel_decode, laurel_encode};
pub use netlink::{ack_status, audit_status, audit_user, nlmsg, AuditStatus, Netlink, AUDIT_GET, AUDIT_USER, NETLINK_AUDIT,
                  NLM_F_ACK, NLM_F_REQUEST};
pub use signals::{install_reload_signal, install_signals, reload_pending, stop_signal, take_reload};
pub use time::{now_s, sleep_s, strftime};

pub mod config;
