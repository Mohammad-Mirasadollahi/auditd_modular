//! Discovery commands (DET-118): which ATT&CK Discovery technique (TA0007) a command line belongs to.
//!
//! A label, not an alert: administrators run the same commands. DET-111 counts the labels of one session; a label marked
//! `weak` (scripts use the command all day: date, env, systemctl) is not counted there.
//! The program is recognised by its name, so a renamed or self-written tool is not: its behaviour is what DET-119 to
//! DET-129 look at.
//! Sources: the technique pages under https://attack.mitre.org/tactics/TA0007/ (v20.1) name most of these commands; the
//! rest come from Atomic Red Team https://github.com/redcanaryco/atomic-red-team, Sigma https://github.com/SigmaHQ/sigma
//! and Elastic https://github.com/elastic/detection-rules (docs/detection-registry.md). The cloud and container
//! techniques are not listed for Linux by ATT&CK: their tools run on a Linux host (inferred).

use super::exec::SECURITY_UNITS;

/// What a command line looks for.
#[derive(Debug, PartialEq)]
pub(crate) struct Label {
    pub(crate) what: String,
    pub(crate) mitre: &'static [&'static str],
    pub(crate) weak: bool,
    /// What DET-111 counts as one: ten logs read, or ten names of security software, are one kind of question, not ten
    pub(crate) group: String,
}

/// Programs that show, search or copy a file given as an argument
const READERS: &[&str] = &["cat", "head", "tail", "less", "more", "tac", "nl", "grep", "egrep", "fgrep", "rg", "awk", "gawk", "mawk", "sed",
                           "cut", "sort", "strings", "od", "xxd", "hexdump", "cp", "dd", "base64", "vi", "vim", "nano", "view", "zcat", "zgrep", "jq"];
/// A file, or a directory when it ends with "/", and the technique of reading it
const FILES: &[(&str, &[&str])] = &[
    ("/etc/passwd", &["T1087.001"]), ("/etc/shadow", &["T1087.001"]), ("/etc/sudoers", &["T1087.001"]), ("/etc/sudoers.d/", &["T1087.001"]),
    ("/etc/group", &["T1069.001"]), ("/etc/gshadow", &["T1069.001"]),
    ("/etc/os-release", &["T1082"]), ("/usr/lib/os-release", &["T1082"]), ("/etc/issue", &["T1082"]), ("/etc/lsb-release", &["T1082"]),
    ("/etc/debian_version", &["T1082"]), ("/etc/redhat-release", &["T1082"]), ("/proc/version", &["T1082"]), ("/proc/cpuinfo", &["T1082"]),
    ("/proc/meminfo", &["T1082"]), ("/etc/fstab", &["T1680"]), ("/proc/mounts", &["T1680"]), ("/proc/partitions", &["T1680"]),
    ("/etc/exports", &["T1135"]), ("/etc/samba/smb.conf", &["T1135"]),
    ("/etc/hosts", &["T1018"]), ("/etc/resolv.conf", &["T1016"]), ("/etc/network/interfaces", &["T1016"]), ("/etc/netplan/", &["T1016"]),
    ("/proc/net/tcp", &["T1049"]), ("/proc/net/udp", &["T1049"]), ("/proc/net/", &["T1016"]),
    ("/etc/NetworkManager/system-connections/", &["T1016.002"]), ("/etc/wpa_supplicant/", &["T1016.002"]),
    ("/etc/crontab", &["T1007"]), ("/etc/cron.d/", &["T1007"]), ("/etc/init.d/", &["T1007"]),
    ("/etc/pam.d/common-password", &["T1201"]), ("/etc/pam.d/system-auth", &["T1201"]), ("/etc/security/pwquality.conf", &["T1201"]),
    ("/etc/login.defs", &["T1201"]), ("/etc/default/locale", &["T1614.001"]), ("/etc/locale.conf", &["T1614.001"]),
    ("/etc/timezone", &["T1124"]), ("/proc/modules", &["T1652"]), ("/sys/class/dmi/id/", &["T1497.001"]), ("/proc/scsi/scsi", &["T1497.001"]),
    ("/var/log/", &["T1654"]), ("/proc/kallsyms", &["T1082"]),
];
/// Backup programs by name (T1518.002)
const BACKUP: &[&str] = &["rsnapshot", "duplicity", "veeam", "borg", "borgmatic", "restic", "bacula", "bareos", "amanda", "timeshift", "rclone",
                          "duplicati", "backuppc"];
/// More names of security software, besides the units of DET-109 (T1518.001); ours are inferred
const SECURITY_MORE: &[&str] = &["laurel", "falcond", "falco", "crowdstrike", "selinux", "ossec-agentd", "auditd-modular"];
/// Sites that answer with the caller's public address or its location
const IP_SITES: &[&str] = &["ipinfo.io", "ifconfig.me", "ifconfig.co", "ifconfig.io", "icanhazip.com", "ipecho.net", "ip-api.com", "ipapi.co",
                            "api.ipify.org", "checkip.amazonaws.com", "checkip.dyndns.org", "ident.me", "myip.opendns.com", "wtfismyip.com", "geoip"];
/// Directories where an installed script lies
const BIN_DIRS: &[&str] = &["/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", "/usr/local/bin/", "/usr/local/sbin/"];

/// The name of an installed script that an interpreter runs (`which`, `lsb_release`), else None.
pub(crate) fn installed_script(path: &str) -> Option<&str> {
    BIN_DIRS.iter().find_map(|d| path.strip_prefix(d)).filter(|n| !n.contains('/'))
}

/// An IPv4 address that is not of a private, loopback or link-local range, or a host name with a dot.
fn public_target(a: &str) -> bool {
    match a.parse::<std::net::IpAddr>() {
        Ok(ip) => !super::netscan::internal(&ip) && !ip.is_loopback(),
        Err(_) => a.contains('.') && !a.contains('/') && a.rsplit('.').next().map_or(false, |t| t.len() >= 2 && t.bytes().all(|b| b.is_ascii_alphabetic())),
    }
}

fn names_one_of(args: &[String], names: &[&str]) -> Option<String> {
    args.iter().filter(|a| !a.starts_with("--")).find_map(|a| {
        let l = a.to_ascii_lowercase();
        l.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_')).find(|w| names.contains(w)).map(String::from)
    })
}

fn file_label(args: &[String]) -> Option<Label> {
    args.iter().find_map(|a| {
        let p = a.strip_prefix("if=").unwrap_or(a);
        if !p.starts_with('/') {
            return None;
        }
        FILES.iter().find(|(f, _)| p == *f || (f.ends_with('/') && p.starts_with(f)))
            .map(|(f, m)| Label { what: p.to_string(), mitre: m, weak: false, group: f.to_string() })
    })
}

/// The label of one command line: `name` is the program's name, `args` its arguments.
pub(crate) fn label(name: &str, args: &[String]) -> Option<Label> {
    let words: Vec<&str> = args.iter().map(|s| s.as_str()).filter(|a| !a.starts_with('-')).collect();
    let w = |i: usize| words.get(i).copied().unwrap_or("");
    let has = |o: &[&str]| args.iter().any(|a| o.contains(&a.as_str()));
    // a short option, alone or in a group ("-qa")
    let flag = |c: char| args.iter().any(|a| a.len() > 1 && a.starts_with('-') && !a.starts_with("--") && a[1..].contains(c));
    let l = |what: &str, mitre: &'static [&'static str]| Some(Label { what: what.to_string(), mitre, weak: false, group: what.to_string() });
    let weak = |what: &str, mitre: &'static [&'static str]| Some(Label { what: what.to_string(), mitre, weak: true, group: what.to_string() });

    // names of security or backup software searched for (T1518.001, T1518.002); a stop is DET-109, not this
    let looks = matches!(name, "grep" | "egrep" | "fgrep" | "rg" | "pgrep" | "pidof" | "which" | "whereis" | "find" | "locate" | "plocate" | "ls")
        || (name == "ps" && !words.is_empty()) || (matches!(name, "systemctl" | "service") && words.contains(&"status"))
        || (matches!(name, "dpkg" | "dpkg-query") && (flag('l') || flag('s') || flag('W'))) || (name == "rpm" && flag('q'));
    if looks {
        if let Some(n) = names_one_of(args, SECURITY_UNITS).or_else(|| names_one_of(args, SECURITY_MORE)) {
            return Some(Label { what: format!("{} {}", name, n), mitre: &["T1518.001"], weak: false, group: "security software".into() });
        }
        if let Some(n) = names_one_of(args, BACKUP) {
            return Some(Label { what: format!("{} {}", name, n), mitre: &["T1518.002"], weak: false, group: "backup software".into() });
        }
    }
    if matches!(name, "grep" | "rg" | "awk" | "sed" | "cat") && args.iter().any(|a| a.contains("TracerPid")) {
        return l("TracerPid", &["T1622"]);
    }
    if READERS.contains(&name) {
        if args.iter().any(|a| a.starts_with("/proc/") && (a.ends_with("/maps") || a.ends_with("/cmdline") || a.ends_with("/environ"))) {
            return l("/proc/PID", &["T1057"]);
        }
        if args.iter().any(|a| a.contains("_history") && (a.contains("/.") || a.starts_with('.'))) {
            return l("shell history", &["T1497.002"]);
        }
        return file_label(args);
    }
    match name {
        // T1082 system, T1680 storage, T1497.001 virtual machine, T1120 devices, T1652 drivers
        "uname" | "hostnamectl" | "lsb_release" | "uptime" | "free" | "vmstat" | "getconf" | "arch" | "nproc" => l(name, &["T1082"]),
        "hostname" => l(if has(&["-I", "-i", "--ip-address", "--all-ip-addresses"]) { "hostname -I" } else { name },
                        if has(&["-I", "-i", "--ip-address", "--all-ip-addresses"]) { &["T1016"] } else { &["T1082"] }),
        "sysctl" if !has(&["-w", "-p", "--system", "--write", "--load"]) && !args.iter().any(|a| a.contains('=')) => l(name, &["T1082"]),
        // env with a command runs it: only the listing counts
        "env" if args.iter().all(|a| a == "-0" || a == "--null") => weak(name, &["T1082"]),
        "printenv" if words.iter().any(|x| x.starts_with("LANG") || x.starts_with("LC_")) => l("printenv LANG", &["T1614.001"]),
        "printenv" => weak(name, &["T1082"]),
        "lscpu" | "dmidecode" | "virt-what" => l(name, &["T1082", "T1497.001"]),
        "systemd-detect-virt" => l(name, &["T1497.001"]),
        "lspci" => l(name, &["T1082", "T1497.001"]),
        "lsusb" | "lshw" => l(name, &["T1120"]),
        "udevadm" if w(0) == "info" => l("udevadm info", &["T1120"]),
        "lsmod" => l(name, &["T1652"]),
        "modinfo" => l(name, &["T1652"]),
        "kmod" if w(0) == "list" => l("kmod list", &["T1652"]),
        "lsblk" | "blkid" | "df" | "pvs" | "vgs" | "lvs" | "pvdisplay" | "vgdisplay" | "lvdisplay" => l(name, &["T1680"]),
        "fdisk" | "sfdisk" | "parted" if flag('l') || has(&["--list"]) => l(&format!("{} -l", name), &["T1680"]),
        "mount" if words.is_empty() => l(name, &["T1680"]),
        // T1033, T1087, T1069 users and groups
        "whoami" | "w" | "users" | "finger" | "pinky" | "logname" => l(name, &["T1033"]),
        "who" => l(name, if flag('a') { &["T1033", "T1049"] } else { &["T1033"] }),
        "last" => l(name, &["T1033", "T1654"]),
        "lastb" | "lastlog" | "lastlog2" => l(name, &["T1087.001"]),
        "id" => l(name, &["T1033", "T1087.001", "T1069"]),
        "groups" => l(name, &["T1069.001"]),
        "getent" => match w(0) {
            "group" | "gshadow" => l("getent group", &["T1069.001"]),
            "hosts" | "ahosts" => weak("getent hosts", &["T1018"]),
            "passwd" | "shadow" => l("getent passwd", &["T1087.001"]),
            _ => None,
        },
        "sudo" if has(&["-l", "-ll", "--list"]) => l("sudo -l", &["T1033", "T1069.001"]),
        "wbinfo" => l(name, if flag('g') { &["T1069.002"] } else { &["T1087.002"] }),
        "ldapsearch" | "ldapdomaindump" | "adcli" | "windapsearch" => l(name, &["T1087.002", "T1069.002"]),
        "realm" if w(0) == "list" || w(0) == "discover" => l(&format!("realm {}", w(0)), &["T1087.002"]),
        // T1201 password policy
        "chage" if flag('l') || has(&["--list"]) => l("chage -l", &["T1201"]),
        "passwd" if flag('S') || has(&["--status"]) => l("passwd -S", &["T1201"]),
        // T1016 network configuration, T1049 connections, T1018 other systems
        "ip" => {
            let o = w(0);
            if o.is_empty() || words.iter().skip(1).any(|x| matches!(*x, "add" | "del" | "delete" | "set" | "change" | "replace" | "flush" | "exec")) {
                None
            } else if (o.starts_with('n') && "neighbour".starts_with(o) && o != "n" || o == "n" || o == "neighbor") || o == "tcp_metrics" {
                l("ip neighbour", &["T1018"])
            } else if o.starts_with('r') && "route".starts_with(o) {
                l("ip route", &["T1016", "T1018"])
            } else {
                l("ip", &["T1016"])
            }
        }
        "ifconfig" | "nmap-ncat" if words.len() < 2 => l(name, &["T1016"]),
        "route" if !has(&["add", "del"]) => l(name, &["T1016"]),
        "arp" if !flag('s') && !flag('d') => l(name, &["T1016", "T1018"]),
        "iptables" | "iptables-nft" | "iptables-legacy" | "ip6tables" | "xtables-nft-multi" if flag('L') || flag('S') || has(&["--list", "--list-rules"]) =>
            l("iptables -L", &["T1016"]),
        "iptables-save" | "ip6tables-save" => l("iptables -L", &["T1016"]),
        "nft" if w(0) == "list" => l("nft list", &["T1016"]),
        "ufw" if w(0) == "status" => l("ufw status", &["T1016"]),
        "firewall-cmd" if args.iter().any(|a| a.starts_with("--list") || a.starts_with("--get") || a == "--state") => l("firewall-cmd --list", &["T1016"]),
        "resolvectl" | "systemd-resolve" if w(0).is_empty() || w(0) == "status" || w(0) == "dns" => l("resolvectl status", &["T1016"]),
        "networkctl" if w(0).is_empty() || w(0) == "status" || w(0) == "list" => l("networkctl", &["T1016"]),
        "nmcli" => l(name, if words.contains(&"wifi") { &["T1016.002"] } else { &["T1016"] }),
        "iwlist" | "iwconfig" | "wpa_cli" => l(name, &["T1016.002"]),
        "iw" if words.contains(&"scan") => l("iw scan", &["T1016.002"]),
        "ss" => l(name, &["T1049"]),
        "netstat" => l(name, if flag('r') { &["T1016"] } else { &["T1049"] }),
        "sockstat" => l(name, &["T1049"]),
        "lsof" => l(name, if flag('i') { &["T1049"] } else if flag('u') { &["T1087.001"] } else { &["T1049", "T1057"] }),
        "ping" | "ping6" | "fping" | "traceroute" | "traceroute6" | "tracepath" | "mtr" =>
            if words.iter().any(|a| public_target(a)) { l(&format!("{} public", name), &["T1016.001"]) } else { l(name, &["T1018"]) },
        "nbtscan" | "arp-scan" | "netdiscover" | "arping" => l(name, &["T1018"]),
        "curl" | "wget" | "http" | "https" => {
            let url = |s: &str| args.iter().any(|a| a.contains(s));
            if url("169.254.169.254") || url("metadata.google.internal") || url("169.254.170.2") {
                l("cloud metadata", &["T1580"])
            } else if url("docker.sock") {
                l("docker.sock", &["T1613"])
            } else if IP_SITES.iter().any(|s| url(s)) {
                l("public address", &["T1016", "T1614"])
            } else {
                None
            }
        }
        // T1046 scanners
        "nmap" | "masscan" | "zmap" | "nping" | "hping" | "unicornscan" | "naabu" | "rustscan" | "pnscan" => l(name, &["T1046"]),
        "nc" | "ncat" | "netcat" if flag('z') => l("nc -z", &["T1046"]),
        "tcpdump" | "tshark" | "dumpcap" | "ettercap" | "ngrep" => l(name, &["T1040"]),
        // T1135 shares
        "showmount" | "smbmap" | "nmblookup" | "smbtree" => l(name, &["T1135"]),
        "smbclient" if flag('L') || has(&["--list"]) => l("smbclient -L", &["T1135"]),
        "rpcclient" => l(name, &["T1135", "T1087.002"]),
        "smbstatus" => l(name, &["T1135"]),
        "rpcinfo" => l(name, &["T1046"]),
        "findmnt" => l(name, if args.iter().any(|a| a.contains("nfs") || a.contains("cifs")) { &["T1135"] } else { &["T1680"] }),
        // T1057 processes, T1007 services
        "ps" | "pstree" | "top" | "htop" | "atop" | "btop" => l(name, &["T1057"]),
        "pgrep" | "pidof" => weak(name, &["T1057"]),
        "systemctl" if w(0).is_empty() || w(0).starts_with("list-") => l("systemctl list", &["T1007"]),
        "systemctl" if matches!(w(0), "status" | "show" | "cat") => weak(&format!("systemctl {}", w(0)), &["T1007"]),
        "service" if has(&["--status-all"]) => l("service --status-all", &["T1007"]),
        "chkconfig" if has(&["--list"]) => l("chkconfig --list", &["T1007"]),
        "initctl" if w(0) == "list" => l("initctl list", &["T1007"]),
        "crontab" if flag('l') => l("crontab -l", &["T1007"]),
        "atq" => l(name, &["T1007"]),
        // T1083 files
        "find" => {
            let from: Vec<&str> = args.iter().map(|s| s.as_str()).take_while(|a| !a.starts_with('-') && !a.starts_with('(') && *a != "!").collect();
            let any = |k: &[&str]| args.iter().any(|a| k.iter().any(|x| a.contains(x)));
            if has(&["-perm", "-writable", "-user", "-nouser", "-uid", "-group"]) {
                l("find -perm", &["T1083"])
            } else if any(&["places.sqlite", "Bookmarks", "Login Data", "logins.json"]) {
                l("find browser files", &["T1217"])
            } else if any(&["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", ".pem", ".kdbx", "kubeconfig", "credentials"]) {
                l("find keys", &["T1083"])
            } else if from.iter().any(|d| d.starts_with("/lib/modules") || d.starts_with("/usr/lib/modules")) {
                l("find modules", &["T1652"])
            } else if from.iter().any(|d| matches!(d.trim_end_matches('/'), "" | "/etc" | "/home" | "/root" | "/var" | "/opt" | "/srv" | "/usr" | "/mnt" | "/media")) {
                l("find", &["T1083"])
            } else {
                None
            }
        }
        "ls" | "dir" | "vdir" => {
            if words.iter().any(|a| a.starts_with("/etc/init.d") || a.starts_with("/etc/systemd/system")) {
                l("ls services", &["T1007"])
            } else if words.iter().any(|a| a.starts_with("/sys/class/dmi") || *a == "/.dockerenv") {
                l("ls virtual machine", &["T1497.001"])
            } else if words.iter().any(|a| a.trim_end_matches('/') == "/home") {
                l("ls /home", &["T1087.001"])
            } else if flag('R') || has(&["--recursive"]) {
                l("ls -R", &["T1083"])
            } else {
                None
            }
        }
        "tree" | "locate" | "plocate" | "mlocate" | "fd" | "fdfind" => l(name, &["T1083"]),
        "getcap" if flag('r') => l("getcap -r", &["T1083"]),
        // T1518 software
        "dpkg" if flag('l') || has(&["--list", "--get-selections"]) => l("dpkg -l", &["T1518"]),
        "dpkg-query" if flag('l') || flag('W') || has(&["--list", "--show"]) => weak("dpkg -l", &["T1518"]),
        "rpm" if flag('q') && flag('a') => l("rpm -qa", &["T1518"]),
        "apt" | "yum" | "dnf" | "zypper" | "snap" | "flatpak" | "pip" if w(0) == "list" => l(&format!("{} list", name), &["T1518"]),
        "apk" if w(0) == "info" => l("apk info", &["T1518"]),
        "pacman" if flag('Q') => l("pacman -Q", &["T1518"]),
        "which" | "whereis" if words.len() >= 10 => l("which (many names)", &["T1518"]),
        // T1124 time, T1614 location and language
        "date" if !flag('s') && !args.iter().any(|a| a.starts_with("--set") || a.starts_with("-d") || a.starts_with("--date") || a.starts_with("-r")) =>
            weak(name, &["T1124"]),
        "timedatectl" if !w(0).starts_with("set-") => l(name, &["T1124", "T1614"]),
        "hwclock" if !flag('w') && !flag('s') && !has(&["--systohc", "--hctosys", "--set"]) => l(name, &["T1124"]),
        "locale" => l(name, &["T1614.001"]),
        "localectl" if !w(0).starts_with("set-") => l(name, &["T1614.001"]),
        // T1654 logs, T1217 has no command of its own, T1673 virtual machines, T1010 windows, T1497.002 user activity
        "journalctl" => l(name, &["T1654"]),
        "dmesg" => l(name, &["T1654", "T1497.001"]),
        "ausearch" | "aureport" => l(name, &["T1654"]),
        "virsh" if w(0).starts_with("list") || w(0).starts_with("dom") || w(0).ends_with("-list") => l("virsh list", &["T1673"]),
        "VBoxManage" | "vboxmanage" if w(0) == "list" || w(0) == "showvminfo" => l("VBoxManage list", &["T1673"]),
        "qm" | "xl" | "esxcli" | "vim-cmd" if w(0).contains("list") || words.contains(&"list") || w(0).contains("getallvms") => l(&format!("{} list", name), &["T1673"]),
        "qemu-img" if w(0) == "info" => l("qemu-img info", &["T1673"]),
        "wmctrl" | "xwininfo" | "xprop" | "xdotool" => l(name, &["T1010"]),
        "xinput" | "xev" | "xprintidle" => l(name, &["T1497.002"]),
        // containers and cloud (inferred for a Linux host)
        "docker" | "podman" | "nerdctl" | "crictl" | "ctr" => {
            let v = w(0);
            if matches!(v, "ps" | "images" | "info" | "inspect" | "pods" | "stats" | "version") || matches!(w(1), "ls" | "list" | "inspect") {
                l(&format!("{} {}", name, v), &["T1613"])
            } else {
                None
            }
        }
        "kubectl" | "oc" | "k3s" | "k9s" | "helm" => {
            let i = if w(0) == "kubectl" { 1 } else { 0 };
            if words.contains(&"can-i") {
                l("kubectl auth can-i", &["T1613", "T1069.003"])
            } else if matches!(w(i), "get" | "describe" | "api-resources" | "cluster-info" | "top" | "list") {
                l(&format!("{} {}", name, w(i)), &["T1613"])
            } else {
                None
            }
        }
        "aws" | "gcloud" | "az" | "gsutil" => {
            let lists = words.iter().any(|x| matches!(*x, "ls" | "list" | "get-member-groups" | "show") || x.starts_with("list-") || x.starts_with("describe-") || x.starts_with("get-caller"));
            if !lists {
                return None;
            }
            let any = |k: &[&str]| words.iter().any(|x| k.contains(x));
            let m: &'static [&'static str] = if any(&["get-member-groups", "list-groups", "list-groups-for-user", "group"]) {
                &["T1069.003"]
            } else if any(&["iam", "user", "service-accounts", "sts", "ad"]) {
                &["T1087.004"]
            } else if name == "gsutil" || any(&["s3", "s3api", "storage"]) {
                &["T1619"]
            } else if any(&["ec2", "compute", "vm", "rds", "eks", "aks", "container", "instances", "network"]) {
                &["T1580"]
            } else {
                &["T1526"]
            };
            l(&format!("{} {}", name, w(0)), m)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(line: &str) -> Vec<&'static str> {
        let v: Vec<String> = line.split(' ').map(String::from).collect();
        label(&v[0], &v[1..]).map_or(vec![], |l| l.mitre.to_vec())
    }

    #[test]
    fn commands() {
        for (line, want) in [
            ("systemctl list-units --type=service", &["T1007"][..]), ("crontab -l", &["T1007"]), ("ls -la /etc/init.d", &["T1007"]),
            ("ip a", &["T1016"]), ("ip addr show", &["T1016"]), ("ip neigh", &["T1018"]), ("ip r", &["T1016", "T1018"]), ("cat /etc/resolv.conf", &["T1016"]),
            ("curl -s http://ipinfo.io/json", &["T1016", "T1614"]), ("ping -c1 8.8.8.8", &["T1016.001"]), ("ping -c1 10.0.0.7", &["T1018"]),
            ("nmcli dev wifi list", &["T1016.002"]), ("whoami", &["T1033"]), ("sudo -n -l", &["T1033", "T1069.001"]), ("ss -tlnp", &["T1049"]),
            ("ps aux", &["T1057"]), ("cat /proc/1/maps", &["T1057"]), ("getent group", &["T1069.001"]), ("cat /etc/group", &["T1069.001"]),
            ("ldapsearch -x", &["T1087.002", "T1069.002"]), ("uname -a", &["T1082"]), ("env", &["T1082"]), ("find / -perm -4000 -type f", &["T1083"]),
            ("getcap -r /", &["T1083"]), ("find /home -name id_rsa", &["T1083"]), ("grep x:0: /etc/passwd", &["T1087.001"]), ("lsusb", &["T1120"]),
            ("date", &["T1124"]), ("smbclient -L //h", &["T1135"]), ("findmnt -t nfs", &["T1135"]), ("chage -l root", &["T1201"]),
            ("cat /etc/security/pwquality.conf", &["T1201"]), ("find /home -name places.sqlite", &["T1217"]), ("systemd-detect-virt", &["T1497.001"]),
            ("cat /sys/class/dmi/id/product_name", &["T1497.001"]), ("cat /root/.bash_history", &["T1497.002"]), ("dpkg -l", &["T1518"]),
            ("rpm -qa", &["T1518"]), ("grep -i falcond", &["T1518.001"]), ("pgrep -x auditd", &["T1518.001"]), ("systemctl status osqueryd", &["T1518.001"]),
            ("systemctl status auditd.service", &["T1518.001"]), ("find / -name rsnapshot", &["T1518.002"]), ("locale", &["T1614.001"]), ("printenv LANG", &["T1614.001"]),
            ("grep TracerPid /proc/self/status", &["T1622"]), ("lsmod", &["T1652"]), ("cat /proc/modules", &["T1652"]), ("journalctl -u ssh", &["T1654"]),
            ("tail /var/log/auth.log", &["T1654"]), ("virsh list --all", &["T1673"]), ("lsblk", &["T1680"]), ("fdisk -l", &["T1680"]),
            ("nmap -sS 10.0.0.0/24", &["T1046"]), ("nc -zv h 1-100", &["T1046"]), ("tcpdump -i any", &["T1040"]), ("wmctrl -l", &["T1010"]),
            ("docker ps", &["T1613"]), ("docker container ls", &["T1613"]), ("kubectl get pods", &["T1613"]), ("aws iam list-users", &["T1087.004"]),
            ("az ad user get-member-groups", &["T1069.003"]), ("aws ec2 describe-instances", &["T1580"]), ("aws s3 ls", &["T1619"]), ("aws lambda list-functions", &["T1526"]),
        ] {
            assert_eq!(m(line), want, "{}", line);
        }
    }

    #[test]
    fn ordinary_work_has_no_label() {
        for line in ["env FOO=1 make", "ls -la", "ls /tmp", "find . -name x.rs", "find /tmp/b -delete", "ip link set lo up", "ip route add 192.0.2.0/24 dev lo",
                     "systemctl restart nginx", "systemctl stop auditd", "curl https://example.com/f", "cat README.md", "grep -r foo src", "mount /dev/sdb1 /mnt",
                     "docker run x", "aws s3 cp a b", "kubectl apply -f x", "date -d yesterday", "sysctl -w a=1", "nc h 80", "crontab f", "sudo ls",
                     "getent services", "which gcc", "timedatectl set-time x", "passwd root", "iptables -A INPUT -j DROP", ""] {
            assert!(m(line).is_empty(), "{} {:?}", line, m(line));
        }
        assert!(label("date", &[]).unwrap().weak && !label("id", &[]).unwrap().weak);
        assert_eq!(installed_script("/usr/bin/which"), Some("which"));
        assert!(installed_script("/root/id").is_none() && installed_script("/usr/bin/x/id").is_none());
    }
}
