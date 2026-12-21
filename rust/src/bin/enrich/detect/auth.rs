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
