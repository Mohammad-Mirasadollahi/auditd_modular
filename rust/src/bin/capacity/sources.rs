//! Event sources (program and rule key) counted per window, with bounded memory.

use std::collections::HashMap;

/// Different sources counted per window; the rest go to OTHER (bounded memory under any load).
const MAX_SOURCES: usize = 4096;
const OTHER: &[u8] = b"(other)";

/// A string value starting at `s` (after its opening quote): the bytes up to the closing quote (JSON escapes kept).
fn json_str(s: &[u8]) -> &[u8] {
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'\\' => i += 2,
            b'"' => return &s[..i],
            _ => i += 1,
        }
    }
    s
}

/// The source of one event line (docs/performance.md): (SYSCALL.exe, key) of its SYSCALL record, "-" when one is
/// missing; without a SYSCALL record (the first record type other than ID and EVENT, "-"). The same for Laurel's
/// log and the enricher's, which only adds EVENT.
pub(crate) fn source(ln: &[u8]) -> (&[u8], &[u8]) {
    if let Some(p) = memchr::memmem::find(ln, b"\"SYSCALL\":{") {
        let sys = &ln[p..];
        // the SYSCALL record's own fields come first: comm, exe, subj, key, then the objects Laurel adds
        let exe = memchr::memmem::find(sys, b"\"exe\":\"").map_or(&b"-"[..], |q| json_str(&sys[q + 7..]));
        let key = match memchr::memmem::find(sys, b"\"key\":") {
            Some(q) if sys.get(q + 6) == Some(&b'"') => json_str(&sys[q + 7..]),
            _ => &b"-"[..],
        };
        return (exe, key);
    }
    // top-level keys: depth 1, outside strings
    let (mut depth, mut i) = (0i32, 0usize);
    while i < ln.len() {
        match ln[i] {
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth -= 1,
            b'"' => {
                let v = json_str(&ln[i + 1..]);
                let end = i + 1 + v.len();
                if depth == 1 && ln.get(end + 1) == Some(&b':') && v != b"ID" && v != b"EVENT" {
                    return (v, &b"-"[..]);
                }
                i = end;
            }
            _ => {}
        }
        i += 1;
    }
    (&b"-"[..], &b"-"[..])
}

/// Counts by source; the key is exe, a NUL byte, then the rule key (NUL cannot occur in a JSON string).
pub(crate) type Sources = HashMap<Vec<u8>, i64>;

pub(crate) fn source_key(buf: &mut Vec<u8>, exe: &[u8], key: &[u8]) {
    buf.clear();
    buf.extend_from_slice(exe);
    buf.push(0);
    buf.extend_from_slice(key);
}

/// `buf`: reused for every line, so a line of a source already seen allocates nothing.
pub(crate) fn add_source(m: &mut Sources, buf: &mut Vec<u8>, ln: &[u8]) {
    let (exe, key) = source(ln);
    source_key(buf, exe, key);
    if let Some(n) = m.get_mut(buf.as_slice()) {
        *n += 1;
    } else if m.len() < MAX_SOURCES {
        m.insert(buf.clone(), 1);
    } else {
        source_key(buf, OTHER, b"-");
        *m.entry(buf.clone()).or_insert(0) += 1;
    }
}

/// The n biggest sources, biggest first: (exe, key, events, share of all events counted by source, %).
pub(crate) fn top(m: &Sources, n: usize) -> Vec<(String, String, i64, i64)> {
    let total: i64 = m.values().sum();
    let mut v: Vec<_> = m.iter().map(|(k, c)| {
        let p = k.iter().position(|&b| b == 0).unwrap_or(k.len());
        (String::from_utf8_lossy(&k[..p]).into_owned(), String::from_utf8_lossy(k.get(p + 1..).unwrap_or(&[])).into_owned(), *c)
    }).collect();
    v.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    v.truncate(n);
    v.into_iter().map(|(e, k, c)| { let p = if total > 0 { (c * 100 + total / 2) / total } else { 0 }; (e, k, c, p) }).collect()
}

/// A value for the USER record: letters, digits and /._+- kept, anything else '_', at most 128 characters
/// (the program path is free text from the host).
pub(crate) fn token(s: &str) -> String {
    s.chars().take(128).map(|c| if c.is_ascii_alphanumeric() || "/._+-".contains(c) { c } else { '_' }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sources() {
        let l = br#"{"ID":"1.2:3","SYSCALL":{"arch":"x","comm":"sh","exe":"/usr/bin/dash","subj":"u","key":"fork_tracking","SYSCALL":"vfork","PPID":{"exe":"/x"}}}"#;
        assert_eq!(source(l), (&b"/usr/bin/dash"[..], &b"fork_tracking"[..]));
        let l = br#"{"ID":"1.2:3","EVENT":{"EventID":1,"Process":{"x":"\"SYSCALL\":{"}},"SYSCALL":{"exe":"/a b","key":null}}"#;
        assert_eq!(source(l).1, b"-");
        let l = br#"{"ID":"1.2:3","EVENT":{"EventID":143},"USER":{"pid":1,"msg":{"text":"x"}}}"#;
        assert_eq!(source(l), (&b"USER"[..], &b"-"[..]));
        let l = br#"{"ID":"1.2:3","CONFIG_CHANGE":[{"op":"add_rule","key":"k"}],"SYSCALL":{"exe":"/usr/sbin/auditctl","key":null}}"#;
        assert_eq!(source(l), (&b"/usr/sbin/auditctl"[..], &b"-"[..]));
        assert_eq!(token("/opt/my app/x=1\"y"), "/opt/my_app/x_1_y");
    }

    #[test]
    fn bounded() {
        let (mut m, mut b) = (Sources::new(), Vec::new());
        for i in 0..MAX_SOURCES + 10 {
            add_source(&mut m, &mut b, format!(r#"{{"ID":"1.2:3","SYSCALL":{{"exe":"/p{}","key":null}}}}"#, i).as_bytes());
        }
        assert_eq!(m.len(), MAX_SOURCES + 1);
        let mut k = Vec::new();
        source_key(&mut k, OTHER, b"-");
        assert_eq!(m[&k], 10);
        assert_eq!(top(&m, 1)[0], ("(other)".to_string(), "-".to_string(), 10, 0));
    }
}
