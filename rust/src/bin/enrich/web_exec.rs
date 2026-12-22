//! A program started by a web service (EventID 1, DET-091): the user is a web server's user, or the process descends
//! from a web server (Laurel label `web_server`, laurel/config.toml). A web shell runs its commands this way.

use serde_json::{Map, Value};

pub(crate) const WEB_EXEC_DET: &str = "DET-091";
/// The label of Laurel's [label-process] that marks a web server and what it starts (propagate-labels).
pub(crate) const WEB_LABEL: &str = "web_server";
/// User names of web servers: nginx, Apache (Debian, Red Hat, SUSE), Caddy, lighttpd.
pub(crate) const WEB_USERS: &[&str] = &["www-data", "nginx", "apache", "httpd", "wwwrun", "caddy", "lighttpd"];
/// The servers' own files, the ones laurel/config.toml labels: a labelled server's own exec (Laurel labels a process when
/// it first sees it, so the start of nginx carries the label, lab-observed with dpkg) and its reloads are not a web service
/// starting a program. The whole path, in directories that only root writes to: "/tmp/nginx-x" is a program like any other.
const SERVERS: &[&str] = &["/usr/sbin/nginx", "/usr/sbin/apache2", "/usr/sbin/httpd", "/usr/sbin/lighttpd", "/usr/bin/caddy"];

fn server(exe: &str) -> bool {
    SERVERS.contains(&exe) || exe.strip_prefix("/usr/sbin/php-fpm").map_or(false, |v| v.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
}

/// The pattern the fast path uses to leave a line to the reference path: a candidate, decided by web_exec.
pub(crate) const HINT: &str = r#""UID":"(?:www-data|nginx|apache|httpd|wwwrun|caddy|lighttpd)"|"LABELS":\[[^\]]*"web_server""#;

pub(crate) fn web_exec(ev: &Map<String, Value>) -> bool {
    let sc = match ev.get("SYSCALL").and_then(|v| v.as_object()) {
        Some(s) => s,
        None => return false,
    };
    if sc.get("UID").and_then(|v| v.as_str()).map_or(false, |u| WEB_USERS.contains(&u)) {
        return true;
    }
    let labelled = sc.get("LABELS").and_then(|v| v.as_array())
        .map_or(false, |l| l.iter().any(|x| x.as_str() == Some(WEB_LABEL)));
    let exe = sc.get("exe").and_then(|v| v.as_str()).unwrap_or("");
    labelled && !server(exe)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ev(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn web_users_and_labels() {
        assert!(web_exec(&ev(json!({"SYSCALL": {"UID": "www-data", "AUID": "unset", "exe": "/usr/bin/id"}}))));
        assert!(web_exec(&ev(json!({"SYSCALL": {"UID": "root", "LABELS": ["web_server"], "exe": "/usr/bin/id"}}))));
        assert!(web_exec(&ev(json!({"SYSCALL": {"UID": "root", "LABELS": ["remote_ssh", "web_server"], "exe": "/bin/sh"}}))));
        // the server's own start, a reload, another label, other users, the effective user only
        assert!(!web_exec(&ev(json!({"SYSCALL": {"UID": "root", "LABELS": ["web_server"], "exe": "/usr/sbin/nginx"}}))));
        assert!(!web_exec(&ev(json!({"SYSCALL": {"UID": "root", "LABELS": ["web_server"], "exe": "/usr/sbin/php-fpm8.3"}}))));
        // names like a server's
        for exe in ["/tmp/nginx", "/tmp/nginx-x", "/usr/sbin/nginx-debug", "/usr/sbin/php-fpm8.3x", "/var/www/php-fpm"] {
            assert!(web_exec(&ev(json!({"SYSCALL": {"UID": "root", "LABELS": ["web_server"], "exe": exe}}))), "{}", exe);
        }
        assert!(!web_exec(&ev(json!({"SYSCALL": {"UID": "root", "LABELS": ["remote_ssh"], "exe": "/usr/bin/id"}}))));
        assert!(!web_exec(&ev(json!({"SYSCALL": {"UID": "root", "AUID": "www-data", "EUID": "www-data", "exe": "/usr/bin/id"}}))));
        assert!(!web_exec(&ev(json!({"SYSCALL": {"UID": 33, "LABELS": "web_server"}}))));
        assert!(!web_exec(&ev(json!({"PATH": []}))));
    }

    #[test]
    fn hint_covers_decision() {
        let re = regex::bytes::Regex::new(&format!("(?-u){}", HINT)).unwrap();
        for u in WEB_USERS {
            assert!(re.is_match(format!("{{\"UID\":\"{}\",\"AUID\":\"unset\"}}", u).as_bytes()), "{}", u);
        }
        assert!(re.is_match(br#""LABELS":["remote_ssh","web_server"]"#));
        assert!(!re.is_match(br#""AUID":"www-data","EUID":"www-data","FSUID":"www-data""#));
        assert!(!re.is_match(br#""LABELS":["remote_ssh"],"x":["web_server"]"#));
    }
}
