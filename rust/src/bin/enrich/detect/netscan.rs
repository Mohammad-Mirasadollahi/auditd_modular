//! Scans (DET-119), the services of a directory or of file shares (DET-120), and the interfaces through which containers are
//! controlled (DET-216), from the outbound connections that module 50 records for every program (EventID 3): what a tool of any
//! name must do to scan, or to ask, is connect.
//!
//! Counted per process, and per parent process and program name (a shell loop starts one `nc` or `ping` for each target):
//! - PortScan: 15 different ports below 32768 of one address within 60 s. The ports above are those of data connections (FTP,
//!   RPC), and 33434 on those of traceroute(8);
//! - HostSweep: 15 different internal addresses within 60 s. Internal only: a browser or crawler reaches as many public ones.
//! Not seen: scans with raw sockets (nmap -sS: the socket is DET-031), a slow scan (one target every 5 s and slower), one
//! spread over many parents. The limits are this project's choice.
//! Sources: T1046 https://attack.mitre.org/techniques/T1046/, T1018 https://attack.mitre.org/techniques/T1018/, T1087.002
//! https://attack.mitre.org/techniques/T1087/002/, T1135 https://attack.mitre.org/techniques/T1135/, connect(2)
//! https://man7.org/linux/man-pages/man2/connect.2.html, private addresses RFC 1918 https://www.rfc-editor.org/rfc/rfc1918, RFC
//! 6598 https://www.rfc-editor.org/rfc/rfc6598, cloud metadata T1552.005 https://attack.mitre.org/techniques/T1552/005/, RFC 4193 https://www.rfc-editor.org/rfc/rfc4193; ports:
//! https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml, of Kubernetes
//! https://kubernetes.io/docs/reference/networking/ports-and-protocols/; what a kubelet and etcd give to whom can reach them
//! https://kubernetes.io/docs/concepts/security/api-server-bypass-risks/; T1609 https://attack.mitre.org/techniques/T1609/, T1610
//! https://attack.mitre.org/techniques/T1610/, T1613 https://attack.mitre.org/techniques/T1613/, T1552.007 https://attack.mitre.org/techniques/T1552/007/.

use std::net::IpAddr;
use serde_json::{Map, Value};
use crate::json::py_int;
use super::window::{item, Recent, Window};
use super::{burst, Finding};

pub(crate) const SCAN_DET: &str = "DET-119";
pub(crate) const DIRECTORY_DET: &str = "DET-120";
const API_DET: &str = "DET-216";
const WINDOW: f64 = 60.0;
const PORTS: usize = 15;
const HOSTS: usize = 15;
const MAX_PORT: i64 = 32767;
/// The same program, user and target are reported again after this long
const QUIET: f64 = 3600.0;
/// ... and to a kubelet, etcd or an engine, whichever server it was: those whose work it is do so all day long
const DAY: f64 = 86400.0;
/// 169.254.169.254, and 169.254.170.2 for the containers of AWS
const METADATA: &[&str] = &["169.254.169.254", "169.254.170.2"];
/// Programs whose work is to talk to these services, at their packaged paths
const DIRECTORY_CLIENTS: &[&str] = &["/usr/sbin/sssd", "/usr/libexec/sssd/", "/usr/lib/x86_64-linux-gnu/sssd/", "/usr/lib/aarch64-linux-gnu/sssd/", "/usr/sbin/nslcd",
                                     "/usr/sbin/winbindd", "/usr/sbin/smbd", "/usr/sbin/nmbd", "/usr/sbin/mount.nfs", "/usr/sbin/mount.cifs",
                                     "/usr/libexec/samba/", "/usr/lib/x86_64-linux-gnu/samba/", "/usr/sbin/rpc.", "/usr/sbin/automount",
                                     "/usr/lib/systemd/systemd-networkd", "/usr/bin/cloud-init", "/usr/sbin/chronyd"];

/// An address of an internal network: private, shared, link-local or unique local.
pub(crate) fn internal(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_private() || a.is_link_local() || (a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64),
        IpAddr::V6(a) => a.to_ipv4_mapped().map_or((a.segments()[0] & 0xfe00) == 0xfc00 || (a.segments()[0] & 0xffc0) == 0xfe80,
                                                   |m| internal(&IpAddr::V4(m))),
    }
}

/// The network a sweep is reported for: /24, or /64.
fn network(ip: &IpAddr) -> String {
    match ip {
        IpAddr::V4(a) => { let o = a.octets(); format!("{}.{}.{}.0/24", o[0], o[1], o[2]) }
        IpAddr::V6(a) => { let s = a.segments(); format!("{}/64", std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0)) }
    }
}

fn service(port: i64) -> Option<(&'static str, &'static [&'static str])> {
    match port {
        389 | 636 | 3268 | 3269 => Some(("LDAP", &["T1087.002", "T1069.002"])),
        139 | 445 => Some(("SMB", &["T1135"])),
        111 | 2049 | 20048 => Some(("NFS", &["T1135"])),
        _ => None,
    }
}

/// What a container engine or a cluster is controlled through past the API server, whose own log is read by auditd-modular-contwatch.
fn interface(port: i64) -> Option<(&'static str, &'static [&'static str])> {
    match port {
        // 10255: the one that only answers questions, off by default
        10250 => Some(("Kubelet", &["T1609", "T1613"])),
        10255 => Some(("Kubelet", &["T1613"])),
        2379 => Some(("Etcd", &["T1552.007", "T1613"])),
        2375 | 2376 => Some(("Docker", &["T1610", "T1613"])),
        _ => None,
    }
}

pub(crate) struct NetScan {
    ports: Window,
    hosts: Window,
    told: Recent<String, ()>,
    asked: Recent<String, ()>,
}

fn first(told: &mut Recent<String, ()>, k: String, t: f64) -> bool {
    let new = told.get(&k, t).is_none();
    if new {
        told.put(k, t, ());
    }
    new
}

impl NetScan {
    pub(crate) fn new() -> NetScan {
        NetScan { ports: Window::new(WINDOW, 4096, 64), hosts: Window::new(WINDOW, 4096, 64), told: Recent::new(4096, QUIET), asked: Recent::new(4096, DAY) }
    }

    fn first(&mut self, k: String, t: f64) -> bool {
        first(&mut self.told, k, t)
    }

    pub(crate) fn event(&mut self, ev: &Map<String, Value>, t: f64) -> Vec<Finding> {
        self.look(ev, t).unwrap_or_default()
    }

    fn look(&mut self, ev: &Map<String, Value>, t: f64) -> Option<Vec<Finding>> {
        let n = ev.get("EVENT")?.get("Network")?;
        if n.get("Direction")?.as_str()? != "outbound" {
            return None;
        }
        let ip: IpAddr = n.get("DestinationIp")?.as_str()?.parse().ok()?;
        let ip = match ip { IpAddr::V6(a) => a.to_ipv4_mapped().map_or(ip, IpAddr::V4), _ => ip };
        if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
            return None;
        }
        let port = n.get("DestinationPort").and_then(py_int).unwrap_or(0);
        let sc = ev.get("SYSCALL")?.as_object()?;
        let (pid, ppid) = (sc.get("pid").and_then(py_int)?, sc.get("ppid").and_then(py_int)?);
        let uid = sc.get("uid").and_then(py_int).unwrap_or(-1);
        let exe = sc.get("exe").and_then(|e| e.as_str()).unwrap_or("");
        let comm = sc.get("comm").and_then(|e| e.as_str()).unwrap_or("");
        let mut out = Vec::new();
        // the children of init are unrelated services
        let mut by = vec![("process", format!("p{}", pid))];
        if ppid > 2 {
            by.push(("parent", format!("g{}:{}", ppid, comm)));
        }
        let addr = ip.to_string();
        if (1..=MAX_PORT).contains(&port) {
            for (who, k) in &by {
                let k = format!("{}>{}", k, addr);
                self.ports.hit(&k, t, port as u64);
                let c = self.ports.count(&k, t);
                if c.distinct >= PORTS && self.ports.fire(&k, t) && self.first(format!("P{}:{}:{}", exe, uid, addr), t) {
                    let mut b = burst("PortScan", c.distinct, WINDOW);
                    b.insert("CountedBy".into(), Value::from(*who));
                    b.insert("ProcessId".into(), Value::from(if *who == "process" { pid } else { ppid }));
                    b.insert("Target".into(), Value::from(addr.clone()));
                    out.push(Finding::new(SCAN_DET).mitre(&["T1046"]).with("Burst", b));
                }
            }
        }
        if internal(&ip) {
            for (who, k) in &by {
                self.hosts.hit(k, t, item(addr.as_bytes()));
                let c = self.hosts.count(k, t);
                let net = network(&ip);
                if c.distinct >= HOSTS && self.hosts.fire(k, t) && self.first(format!("H{}:{}:{}", exe, uid, net), t) {
                    let mut b = burst("HostSweep", c.distinct, WINDOW);
                    b.insert("CountedBy".into(), Value::from(*who));
                    b.insert("ProcessId".into(), Value::from(if *who == "process" { pid } else { ppid }));
                    b.insert("Target".into(), Value::from(net));
                    out.push(Finding::new(SCAN_DET).mitre(&["T1018", "T1046"]).with("Burst", b));
                }
            }
        }
        // the metadata service of a cloud machine (its link-local address is the same at AWS, Azure, Google)
        let metadata = METADATA.contains(&addr.as_str()) && port == 80;
        if let Some((name, mitre)) = if metadata { Some(("CloudMetadata", &["T1580", "T1552.005"][..])) } else { service(port) } {
            // in a container the same path is another file, which whoever runs there has chosen
            let usual = crate::container::of(sc).is_none() && DIRECTORY_CLIENTS.iter().any(|c| if c.ends_with('/') || c.ends_with('.') { exe.starts_with(c) } else { exe == *c });
            if !usual && self.first(format!("D{}:{}:{}:{}", exe, uid, addr, name), t) {
                let mut m = Map::new();
                m.insert("Service".into(), Value::from(name));
                m.insert("Target".into(), Value::from(addr));
                out.push(Finding::new(DIRECTORY_DET).mitre(mitre).with("Directory", m));
            }
        }
        if let Some((name, mitre)) = interface(port) {
            if first(&mut self.asked, format!("{}:{}:{}:{}", name, uid, crate::container::of(sc).map_or(String::new(), |c| c.id), exe), t) {
                let mut m = Map::new();
                m.insert("Service".into(), Value::from(name));
                m.insert("Target".into(), Value::from(ip.to_string()));
                m.insert("Port".into(), Value::from(port));
                out.push(Finding::new(API_DET).mitre(mitre).with("ContainerApi", m));
            }
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::{picked, CONNECT_FIELDS};
    use serde_json::json;

    fn conn(n: &mut NetScan, t: f64, pid: i64, ppid: i64, ip: &str, port: i64) -> Vec<Finding> {
        n.event(&picked(&json!({"SYSCALL": {"pid": pid, "ppid": ppid, "uid": 0, "exe": "/tmp/x", "comm": "x"},
                                "EVENT": {"EventID": 3, "Network": {"Direction": "outbound", "DestinationIp": ip, "DestinationPort": port}}}), CONNECT_FIELDS), t)
    }
    fn kinds(f: &[Finding]) -> Vec<String> {
        f.iter().map(|x| x.objects[0].1.get("Type").or(x.objects[0].1.get("Service")).unwrap().as_str().unwrap().to_string()).collect()
    }

    #[test]
    fn scans() {
        let mut n = NetScan::new();
        let f: Vec<_> = (1..100).flat_map(|p| conn(&mut n, 1.0 + p as f64 / 10.0, 50, 40, "192.0.2.7", p)).collect();
        assert_eq!(kinds(&f), ["PortScan"]);
        assert_eq!((f[0].objects[0].1["Count"].clone(), f[0].objects[0].1["Target"].clone()), (json!(15), json!("192.0.2.7")));
        // one process per target (a shell loop): counted by the parent
        let mut n = NetScan::new();
        let f: Vec<_> = (1..40).flat_map(|i| conn(&mut n, 1.0, 100 + i, 40, &format!("10.0.0.{}", i), 22)).collect();
        assert_eq!(kinds(&f), ["HostSweep"]);
        assert_eq!((f[0].objects[0].1["CountedBy"].clone(), f[0].objects[0].1["Target"].clone()), (json!("parent"), json!("10.0.0.0/24")));
        assert_eq!(f[0].techniques, Some(vec!["T1018", "T1046"]));
        // the mapped form is the same address
        let mut n = NetScan::new();
        assert_eq!((1..40).flat_map(|i| conn(&mut n, 1.0, 9, 1, &format!("::ffff:10.0.0.{}", i), 22)).count(), 1);
    }

    #[test]
    fn ordinary_connections() {
        let mut n = NetScan::new();
        assert!((1..200).all(|i| conn(&mut n, 1.0, 5, 4, &format!("192.0.2.{}", i), 443).is_empty())); // public addresses
        assert!((1..200).all(|i| conn(&mut n, i as f64 * 6.0, 6, 4, &format!("10.0.0.{}", i), 22).is_empty())); // slow
        assert!((0..60).all(|i| conn(&mut n, 1.0, 7, 4, "10.0.0.1", 33434 + i).is_empty())); // traceroute
        assert!((0..60).all(|i| conn(&mut n, 1.0, 200 + i, 1, &format!("10.0.1.{}", i), 80).is_empty())); // services
        assert!((0..60).all(|_| conn(&mut n, 1.0, 8, 4, "10.0.0.1", 80).is_empty()));
        assert!(conn(&mut n, 1.0, 8, 4, "127.0.0.1", 389).is_empty() && conn(&mut n, 1.0, 8, 4, "bad", 389).is_empty());
    }

    #[test]
    fn a_name_in_a_container_is_no_directory_client() {
        let ev = |more: Value| {
            let mut e = json!({"SYSCALL": {"pid": 5, "ppid": 4, "uid": 0, "exe": "/usr/sbin/sssd", "comm": "sssd"},
                               "EVENT": {"EventID": 3, "Network": {"Direction": "outbound", "DestinationIp": "192.0.2.1", "DestinationPort": 389}}});
            e["SYSCALL"]["PID"] = more;
            NetScan::new().event(&picked(&e, CONNECT_FIELDS), 1.0).len()
        };
        assert_eq!((ev(json!({"EVENT_ID": "1.0:1"})), ev(json!({"EVENT_ID": "1.0:1", "container": {"id": "ab"}}))), (0, 1));
    }

    #[test]
    fn interfaces_of_containers() {
        let mut n = NetScan::new();
        let mut ev = |id: &str, port: i64, t: f64| {
            let e = json!({"SYSCALL": {"pid": 5, "ppid": 4, "uid": 0, "exe": "/x", "comm": "x", "PID": {"container": {"id": id}}},
                           "EVENT": {"EventID": 3, "Network": {"Direction": "outbound", "DestinationIp": "10.0.0.7", "DestinationPort": port}}});
            n.event(&picked(&e, CONNECT_FIELDS), t)
        };
        let f = ev("ab", 10250, 1.0);
        assert_eq!((f[0].det, f[0].techniques.clone(), Value::Object(f[0].objects[0].1.clone())), ("DET-216", Some(vec!["T1609", "T1613"]), json!({"Service": "Kubelet", "Target": "10.0.0.7", "Port": 10250})));
        // the same one once a day; another container, another service
        assert_eq!([("ab", 10250, 9000.0), ("cd", 10250, 9000.0), ("ab", 2379, 9000.0), ("ab", 2376, 9000.0), ("ab", 443, 9000.0), ("ab", 10250, 90000.0)].map(|(id, p, t)| ev(id, p, t).len()), [0, 1, 1, 1, 0, 1]);
    }

    #[test]
    fn directories() {
        let mut n = NetScan::new();
        assert_eq!(kinds(&conn(&mut n, 1.0, 8, 4, "192.0.2.1", 389)), ["LDAP"]);
        assert!(conn(&mut n, 9.0, 9, 4, "192.0.2.1", 636).is_empty()); // told within the hour
        let f = conn(&mut n, 9.0, 9, 4, "192.0.2.1", 445);
        assert_eq!((kinds(&f), f[0].techniques.clone()), (vec!["SMB".to_string()], Some(vec!["T1135"])));
        assert_eq!(conn(&mut n, 5000.0, 9, 4, "192.0.2.1", 389).len(), 1);
        assert_eq!(kinds(&conn(&mut n, 5000.0, 9, 4, "169.254.169.254", 80)), ["CloudMetadata"]);
    }
}
