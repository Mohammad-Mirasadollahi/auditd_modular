//! Password guessing and spraying (EventID 132, DET-103): failed authentications counted per source address, per account
//! and per local caller, and a success after failures.
//!
//! Only the `USER_AUTH` record of PAM is counted: sshd writes one for each password tried, with the account and the
//! address, also for an account that does not exist; its `USER_LOGIN` records repeat the same attempts (lab).
//! Sources: T1110.001 https://attack.mitre.org/techniques/T1110/001/, T1110.003
//! https://attack.mitre.org/techniques/T1110/003/, pam(8) https://man7.org/linux/man-pages/man8/pam.8.html. The limits
//! are this project's choice.

use serde_json::{Map, Value};
use super::window::{item, Window};
use super::{burst, Finding};

pub(crate) const DET: &str = "DET-103";
const WINDOW: f64 = 300.0;
/// Failures from one address, or for one account
const REMOTE_FAILURES: usize = 10;
/// Failures of su, sudo and other local programs by one user: a person mistypes a password two or three times
const LOCAL_FAILURES: usize = 5;
/// Different accounts tried by one source
const SPRAY_ACCOUNTS: usize = 5;
/// Failures before a success that make the success worth a look
const BEFORE_SUCCESS: usize = 5;

pub(crate) struct Auth {
    fails: Window,
}

fn text<'a>(m: &'a Map<String, Value>, k: &str) -> Option<&'a str> {
    m.get(k).and_then(|v| v.as_str()).filter(|s| !s.is_empty() && *s != "?")
}

impl Auth {
    pub(crate) fn new() -> Auth {
        Auth { fails: Window::new(WINDOW, 8192, 64) }
    }

    pub(crate) fn event(&mut self, ev: &Map<String, Value>, t: f64) -> Option<Finding> {
        let (rec, login) = match (ev.get("USER_AUTH"), ev.get("USER_LOGIN")) {
            (Some(r), _) => (r.as_object()?, false),
            (_, Some(r)) => (r.as_object()?, true),
            _ => return None,
        };
        let msg = rec.get("msg")?.as_object()?;
        let ok = match text(msg, "res")? {
            "success" => true,
            "failed" => false,
            _ => return None,
        };
        let acct = text(msg, "acct").unwrap_or("");
        let addr = text(msg, "addr");
        let source = match addr {
            Some(a) => format!("a:{}", a),
            None => format!("l:{}", rec.get("uid").map(|u| u.to_string()).unwrap_or_default()),
        };
        let user = format!("u:{}", acct);
        let show = |kind: &str, by: &str, n: usize, accounts: usize| {
            let mut b = burst(kind, n, WINDOW);
            b.insert("CountedBy".into(), Value::from(by));
            b.insert("Accounts".into(), Value::from(accounts));
            b.insert("Account".into(), Value::from(acct));
            if let Some(a) = addr {
                b.insert("SourceIp".into(), Value::from(a));
            }
            Finding::new(DET).with("Burst", b)
        };
        if ok {
            // root needs no password (pam_rootok): not a guess that succeeded
            if text(msg, "grantors") == Some("pam_rootok") {
                return None;
            }
            let (s, u) = (self.fails.count(&source, t), self.fails.count(&user, t));
            let r = if s.hits >= BEFORE_SUCCESS {
                Some(show("SuccessAfterFailures", "source", s.hits, s.distinct))
            } else if u.hits >= BEFORE_SUCCESS && !acct.is_empty() {
                Some(show("SuccessAfterFailures", "account", u.hits, 1))
            } else {
                None
            };
            // the login is over: the next failures are counted anew
            self.fails.forget(&source);
            if !acct.is_empty() {
                self.fails.forget(&user);
            }
            return r;
        }
        if login {
            return None; // the same attempt as its USER_AUTH record
        }
        self.fails.hit(&source, t, item(acct.as_bytes()));
        if !acct.is_empty() {
            self.fails.hit(&user, t, item(source.as_bytes()));
        }
        let s = self.fails.count(&source, t);
        let limit = if addr.is_some() { REMOTE_FAILURES } else { LOCAL_FAILURES };
        if (s.distinct >= SPRAY_ACCOUNTS || s.hits >= limit) && self.fails.fire(&source, t) {
            let kind = if s.distinct >= SPRAY_ACCOUNTS { "PasswordSpraying" } else { "PasswordGuessing" };
            return Some(show(kind, "source", s.hits, s.distinct));
        }
        // one account from many addresses, each below its own limit
        let u = self.fails.count(&user, t);
        if !acct.is_empty() && u.hits >= REMOTE_FAILURES && u.distinct > 1 && self.fails.fire(&user, t) {
            return Some(show("PasswordGuessing", "account", u.hits, 1));
        }
        None
    }
}

pub(crate) const DEFAULT_DET: &str = "DET-180";
/// Accounts that an image or a device comes with. root is one on every host.
const DEFAULT: &[&str] = &["root", "admin", "ubuntu", "debian", "ec2-user", "centos", "fedora", "rocky", "almalinux", "opc", "azureuser", "pi", "vagrant", "user", "guest", "test"];
const SYS_UID_MAX: u32 = 999;

/// DET-180: a login from the network to an account that the system or its image made: one of a service (any way of login), or root and
/// the first user of an image with a password. PAM writes USER_AUTH only when sshd asks it about a password; a key makes none (lab).
/// Source: T1078.001 https://attack.mitre.org/techniques/T1078/001/. The list of names is this project's choice.
pub(crate) fn default_account(ev: &Map<String, Value>) -> Option<Finding> {
    let passwd = auditd_modular::process::read_text("/etc/passwd").unwrap_or_default();
    default_in(ev, &passwd)
}

fn default_in(ev: &Map<String, Value>, passwd: &str) -> Option<Finding> {
    let password = ev.contains_key("USER_AUTH");
    let msg = ev.get("USER_AUTH").or_else(|| ev.get("USER_LOGIN"))?.get("msg")?.as_object()?;
    let addr = text(msg, "addr").filter(|_| text(msg, "res") == Some("success"))?;
    // USER_LOGIN has the number (id=0) where the account exists
    let id = msg.get("id").map(|v| v.as_str().map_or_else(|| v.to_string(), String::from));
    let (name, uid) = passwd.lines().find_map(|l| {
        let mut f = l.split(':');
        let (n, u) = (f.next()?, f.nth(1)?);
        (text(msg, "acct") == Some(n) || id.as_deref() == Some(u)).then(|| (n, u.parse::<u32>().unwrap_or(u32::MAX)))
    })?;
    let service = (1..=SYS_UID_MAX).contains(&uid);
    if !service && !(password && DEFAULT.contains(&name)) {
        return None;
    }
    let mut o = Map::new();
    o.insert("Account".into(), Value::from(name));
    o.insert("Type".into(), Value::from(if service { "service" } else { "default" }));
    o.insert("SourceIp".into(), Value::from(addr));
    Some(Finding::new(DEFAULT_DET).with("Login", o))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ev(rec: &str, acct: &str, addr: Option<&str>, res: &str) -> Map<String, Value> {
        json!({"ID": "1.0:1", rec: {"uid": 0, "msg": {"op": "PAM:authentication", "acct": acct, "addr": addr, "res": res}}})
            .as_object().unwrap().clone()
    }
    fn kind(f: Option<Finding>) -> Option<String> {
        f.map(|f| f.objects[0].1["Type"].as_str().unwrap().to_string())
    }

    #[test]
    fn default_accounts() {
        let p = "root:x:0:0::/root:/bin/bash\nwww-data:x:33:33::/x:/bin/sh\nubuntu:x:1000:1::/h:/bin/bash\neve:x:1001:1::/h:/bin/bash\n";
        let d = |rec: &str, acct: &str, addr: Option<&str>, res: &str| default_in(&ev(rec, acct, addr, res), p).map(|f| f.objects[0].1["Type"].as_str().unwrap().to_string());
        let ip = Some("192.0.2.1");
        assert_eq!((d("USER_AUTH", "root", ip, "success").as_deref(), d("USER_LOGIN", "www-data", ip, "success").as_deref()), (Some("default"), Some("service")));
        for x in [d("USER_AUTH", "eve", ip, "success"), d("USER_AUTH", "root", None, "success"), d("USER_AUTH", "root", ip, "failed"), d("USER_LOGIN", "ubuntu", ip, "success")] {
            assert!(x.is_none());
        }
        let e = json!({"USER_LOGIN": {"msg": {"op": "login", "id": 33, "addr": "192.0.2.1", "res": "success"}}});
        assert!(default_in(e.as_object().unwrap(), p).is_some());
    }

    #[test]
    fn guessing_spraying_and_success() {
        let mut a = Auth::new();
        // 9 failures are not reported, the 10th is, the 11th not again
        let got: Vec<_> = (0..11).map(|i| kind(a.event(&ev("USER_AUTH", "root", Some("192.0.2.1"), "failed"), i as f64))).collect();
        assert!(got[..9].iter().all(|x| x.is_none()) && got[10].is_none());
        assert_eq!(got[9].as_deref(), Some("PasswordGuessing"));
        // sshd's USER_LOGIN failures are not counted twice
        for i in 0..20 {
            assert!(a.event(&ev("USER_LOGIN", "x", Some("192.0.2.9"), "failed"), i as f64).is_none());
        }
        assert_eq!(kind(a.event(&ev("USER_AUTH", "root", Some("192.0.2.1"), "success"), 20.0)).as_deref(), Some("SuccessAfterFailures"));
        // the counts start again after the success
        assert!(a.event(&ev("USER_LOGIN", "root", Some("192.0.2.1"), "success"), 21.0).is_none());
        // five accounts from one address
        let got: Vec<_> = (0..5).map(|i| kind(a.event(&ev("USER_AUTH", &format!("u{}", i), Some("192.0.2.2"), "failed"), 30.0))).collect();
        assert_eq!(got[4].as_deref(), Some("PasswordSpraying"));
        assert!(got[..4].iter().all(|x| x.is_none()));
        // one account from ten addresses
        let got: Vec<_> = (0..10).map(|i| kind(a.event(&ev("USER_AUTH", "bob", Some(&format!("198.51.100.{}", i)), "failed"), 40.0))).collect();
        assert_eq!(got[9].as_deref(), Some("PasswordGuessing"));
        // local: five failures; slow failures are outside the window
        let got: Vec<_> = (0..5).map(|i| kind(a.event(&ev("USER_AUTH", "eve", None, "failed"), 50.0 + i as f64))).collect();
        assert_eq!(got[4].as_deref(), Some("PasswordGuessing"));
        for i in 0..20 {
            assert!(a.event(&ev("USER_AUTH", "carl", Some("192.0.2.3"), "failed"), 1000.0 + 60.0 * i as f64).is_none());
        }
        // no crash on other shapes
        for v in [json!({"USER_AUTH": 1}), json!({"USER_AUTH": {"msg": "x"}}), json!({"USER_AUTH": [{}]}), json!({})] {
            assert!(a.event(v.as_object().unwrap(), 1.0).is_none());
        }
    }
}
