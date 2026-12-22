//! Names that are made to be misread: of a program, an account, a service. Here the name itself is the attack, not a hint at one.
//!
//! Sources: T1036.002 https://attack.mitre.org/techniques/T1036/002/ (U+202E), T1036.006 https://attack.mitre.org/techniques/T1036/006/,
//! T1036.008 https://attack.mitre.org/techniques/T1036/008/, T1027.018 https://attack.mitre.org/techniques/T1027/018/,
//! Unicode bidirectional controls https://www.unicode.org/reports/tr9/, default ignorable characters
//! https://www.unicode.org/reports/tr44/#Default_Ignorable_Code_Point. The limits of similar() are this project's choice.

/// Characters that change the order in which the others are shown.
pub(crate) fn turns(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Characters that are not shown.
pub(crate) fn unseen(c: char) -> bool {
    matches!(c, '\u{00AD}' | '\u{034F}' | '\u{115F}' | '\u{1160}' | '\u{17B4}' | '\u{17B5}' | '\u{180B}'..='\u{180F}' | '\u{200B}'..='\u{200F}'
                | '\u{2060}'..='\u{2064}' | '\u{3164}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}' | '\u{FFA0}' | '\u{E0000}'..='\u{E0FFF}')
}

/// Endings of files that are looked at, listened to or read, never run
const DATA: &[&str] = &["jpg", "jpeg", "png", "gif", "bmp", "svg", "ico", "webp", "tif", "tiff", "mp3", "mp4", "avi", "mkv", "mov", "wav", "ogg", "flac", "pdf", "doc",
                        "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "rtf", "txt", "csv", "log", "md", "html", "htm", "xml", "json", "zip", "gz", "tgz", "bz2", "xz",
                        "zst", "rar", "7z", "tar", "ttf", "woff", "woff2", "css"];

/// What is wrong with the path of a program that runs.
pub(crate) fn odd(path: &[u8]) -> Vec<&'static str> {
    let s = String::from_utf8_lossy(path);
    let name = s.rsplit('/').next().unwrap_or("");
    let mut out = Vec::new();
    if s.chars().any(turns) {
        out.push("reversed_name");
    }
    if s.chars().any(unseen) {
        out.push("invisible_name");
    }
    if name.ends_with(char::is_whitespace) {
        out.push("trailing_space");
    }
    if name.rsplit_once('.').map_or(false, |(b, e)| !b.is_empty() && DATA.contains(&e.trim().to_ascii_lowercase().as_str())) {
        out.push("false_type");
    }
    // below a home, tools keep their programs in dot directories (~/.cargo, ~/.nvm)
    let home = s.starts_with("/home/") || s.starts_with("/root/");
    if s.split('/').any(|p| p.len() > 1 && (p.chars().all(|c| c == '.' || c == ' ') || (!home && p.starts_with('.')))) {
        out.push("hidden_path");
    }
    out
}

/// A name as the eye takes it: letters that look alike are one, separators do not count.
fn seen(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c.to_ascii_lowercase() {
            '-' | '_' | '.' | ' ' => {}
            c if unseen(c) || turns(c) => {}
            '0' | 'о' | 'ο' => o.push('o'),
            '1' | 'i' | '|' | 'і' | 'ӏ' => o.push('l'),
            '5' | 'ѕ' => o.push('s'),
            'а' => o.push('a'),
            'е' => o.push('e'),
            'р' => o.push('p'),
            'с' => o.push('c'),
            'х' => o.push('x'),
            'у' => o.push('y'),
            c => o.push(c),
        }
    }
    o.replace("rn", "m").replace("vv", "w")
}

/// Letters to add, take away, change or swap to make one of the other; more than `max` is not counted further.
fn distance(a: &str, b: &str, max: usize) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    if a.len().abs_diff(b.len()) > max {
        return max + 1;
    }
    let mut d = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for i in 0..=a.len() {
        for j in 0..=b.len() {
            d[i][j] = if i == 0 || j == 0 { i + j } else {
                let mut m = (d[i - 1][j] + 1).min(d[i][j - 1] + 1).min(d[i - 1][j - 1] + (a[i - 1] != b[j - 1]) as usize);
                if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                    m = m.min(d[i - 2][j - 2] + 1);
                }
                m
            };
        }
    }
    d[a.len()][b.len()]
}

/// Two different names that are easily taken for each other. Names that differ in their number only (node1, node2) are a series.
pub(crate) fn similar(a: &str, b: &str) -> bool {
    if a == b || a.is_empty() || b.is_empty() {
        return false;
    }
    let (x, y) = (seen(a), seen(b));
    if x == y {
        return true;
    }
    let plain = |s: &str| s.trim_end_matches(|c: char| c.is_ascii_digit() || c == '-' || c == '_').to_string();
    if plain(a) == plain(b) {
        return false;
    }
    let n = a.chars().count().min(b.chars().count());
    // "rooot" for "root"
    let once = |s: &str| { let mut c: Vec<char> = s.chars().collect(); c.dedup(); c };
    if n >= 4 && once(&x) == once(&y) {
        return true;
    }
    // "crond" for "cron", "sshd" for "ssh"
    if n >= 3 && (x == format!("{}d", y) || y == format!("{}d", x)) {
        return true;
    }
    let max = match n { 0..=4 => 0, 5..=9 => 1, _ => 2 };
    max > 0 && distance(&x, &y, max) <= max
}

/// Threads of the kernel: a program with such a name wants to be taken for one.
pub(crate) fn kernel_thread(name: &str) -> bool {
    let n = name.trim_start_matches('[').trim_end_matches(']');
    (name.starts_with('[') && name.ends_with(']') && name.len() > 2)
        || ["kworker/", "ksoftirqd/", "migration/", "rcu_", "cpuhp/", "idle_inject/", "irq/", "scsi_eh_", "jbd2/", "kthreadd", "kswapd", "kcompactd", "khugepaged",
            "khungtaskd", "kdevtmpfs", "kauditd", "oom_reaper", "kintegrityd", "kblockd", "ksmd", "watchdogd"].iter().any(|k| n.starts_with(k))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn odd_names() {
        for (p, w) in [("/tmp/ann\u{202E}gpj.sh", "reversed_name"), ("/tmp/a\u{200B}b", "invisible_name"), ("/tmp/ls ", "trailing_space"), ("/tmp/photo.JPG", "false_type"),
                       ("/tmp/r.pdf ", "false_type"), ("/tmp/.x/a", "hidden_path"), ("/home/u/.../a", "hidden_path"), ("/usr/lib/.a", "hidden_path")] {
            assert!(odd(p.as_bytes()).contains(&w), "{}", p);
        }
        for p in ["/usr/bin/ls", "/home/u/.cargo/bin/rg", "/opt/tool.v2/run.sh", "/tmp/txt", "/srv/کار/اجرا"] {
            assert!(odd(p.as_bytes()).is_empty(), "{}", p);
        }
    }

    #[test]
    fn names_taken_for_each_other() {
        for (a, b) in [("r00t", "root"), ("systemd-netw0rkd", "systemd-networkd"), ("systemd_networkd", "systemd-networkd"), ("sshd", "ssh"), ("systemd-resolvd", "systemd-resolved"),
                       ("postgers", "postgres"), ("аdmin", "admin"), ("mysq1", "mysql"), ("rooot", "root")] {
            assert!(similar(a, b), "{} {}", a, b);
        }
        for (a, b) in [("root", "root"), ("node1", "node2"), ("web-01", "web-02"), ("mail", "main"), ("backup", "nginx"), ("app", "apt"), ("sys", "sync")] {
            assert!(!similar(a, b), "{} {}", a, b);
        }
    }

    #[test]
    fn threads_of_the_kernel() {
        assert!(kernel_thread("[kworker/0:1]") && kernel_thread("kworker/u8:2") && kernel_thread("[anything]") && kernel_thread("rcu_sched"));
        assert!(!kernel_thread("bash") && !kernel_thread("(sd-pam)") && !kernel_thread("[]") && !kernel_thread("[") && !kernel_thread("worker"));
    }
}
