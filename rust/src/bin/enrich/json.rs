//! JSON as Python's json.dumps writes it, Python value semantics, and a quick JSON validity check.

use serde_json::value::RawValue;
use serde_json::{Map, Value};

/// A JSON string as Python's json.dumps(s, ensure_ascii=False) writes it.
pub(crate) fn js_str(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    let bytes = s.as_bytes();
    let mut run = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if b >= 0x20 && b != b'"' && b != b'\\' {
            continue;
        }
        out.extend_from_slice(&bytes[run..i]);
        run = i + 1;
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0c => out.extend_from_slice(b"\\f"),
            _ => out.extend_from_slice(format!("\\u{:04x}", b).as_bytes()),
        }
    }
    out.extend_from_slice(&bytes[run..]);
    out.push(b'"');
}

/// A value as json.dumps(v, ensure_ascii=False, separators=(",", ":")) writes it (numbers keep their text).
pub(crate) fn js_val(out: &mut Vec<u8>, v: &Value) {
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => out.extend_from_slice(n.to_string().as_bytes()),
        Value::String(s) => js_str(out, s),
        Value::Array(a) => {
            out.push(b'[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                js_val(out, x);
            }
            out.push(b']');
        }
        Value::Object(m) => {
            out.push(b'{');
            for (i, (k, x)) in m.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                js_str(out, k);
                out.push(b':');
                js_val(out, x);
            }
            out.push(b'}');
        }
    }
}

pub(crate) fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::Number(n)) => n.as_f64().map_or(true, |f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
        Some(Value::Bool(true)) => true,
    }
}

pub(crate) fn not_none(v: Option<&Value>) -> bool {
    !matches!(v, None | Some(Value::Null))
}

/// An object in which names come twice: the first values, and the later ones apart.
#[derive(Default)]
struct Twice(Map<String, Value>, Map<String, Value>);

impl<'de> serde_core::Deserialize<'de> for Twice {
    fn deserialize<D: serde_core::Deserializer<'de>>(d: D) -> Result<Twice, D::Error> {
        struct V;
        impl<'de> serde_core::de::Visitor<'de> for V {
            type Value = Twice;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: serde_core::de::MapAccess<'de>>(self, mut m: A) -> Result<Twice, A::Error> {
                let mut o = Twice::default();
                while let Some(k) = m.next_key::<String>()? {
                    let v = m.next_value()?;
                    if o.0.contains_key(&k) { &mut o.1 } else { &mut o.0 }.insert(k, v);
                }
                Ok(o)
            }
        }
        d.deserialize_map(V)
    }
}

/// A user record in which a field comes twice. The kernel writes who sent the record, then msg='TEXT' with the text as it is (audit_receive_msg(),
/// https://github.com/torvalds/linux/blob/master/kernel/audit.c), so whatever follows a ' in the text is read as fields of the record, and of two with the
/// same name the later one counts for most readers of JSON. `ev` gets the ones that the kernel wrote. Returned are the name of the record and the later ones.
/// Only its name tells a user record from others: every word in it can come from the text.
pub(crate) fn broken_out(ln: &[u8], ev: &mut Map<String, Value>) -> Option<(String, Map<String, Value>)> {
    let name = ev.iter().find(|(k, r)| *k != "SYSCALL" && r.get("msg").is_some())?.0.clone();
    let all: std::collections::HashMap<String, &RawValue> = serde_json::from_slice(ln).ok()?;
    let Twice(first, later) = serde_json::from_str(all.get(&name)?.get()).ok()?;
    if later.is_empty() {
        return None;
    }
    ev.insert(name.clone(), Value::Object(first));
    Some((name, later))
}

/// Python's == for two JSON values (1 == 1.0).
pub(crate) fn py_eq(a: Option<&Value>, b: Option<&Value>) -> bool {
    let n = |v: Option<&Value>| v.cloned().unwrap_or(Value::Null);
    match (n(a), n(b)) {
        (Value::Number(x), Value::Number(y)) => x.to_string() == y.to_string() || x.as_f64() == y.as_f64(),
        (Value::Bool(x), Value::Number(y)) | (Value::Number(y), Value::Bool(x)) => y.as_f64() == Some(x as i64 as f64),
        (x, y) => x == y,
    }
}

/// Python's "%s" % v.
pub(crate) fn py_str(v: &Value) -> String {
    match v {
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Python's int(v), or None.
pub(crate) fn py_int(v: &Value) -> Option<i64> {
    match v {
        Value::Bool(b) => Some(*b as i64),
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().filter(|f| f.is_finite()).map(|f| f.trunc() as i64)),
        Value::String(s) => {
            let t = s.trim();
            let t = t.strip_prefix('+').unwrap_or(t);
            if t.starts_with('_') || t.ends_with('_') || t.contains("__") {
                return None;
            }
            t.replace('_', "").parse::<i64>().ok()
        }
        _ => None,
    }
}

/// Python's int(s, 16), or None.
pub(crate) fn hex_arg(v: Option<&Value>) -> Option<i128> {
    let s = match v {
        Some(Value::String(s)) => s.trim(),
        _ => return None,
    };
    let (neg, s) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if s.is_empty() || s.starts_with('_') || s.ends_with('_') || s.contains("__") {
        return None;
    }
    let n = i128::from_str_radix(&s.replace('_', ""), 16).ok()?;
    Some(if neg { -n } else { n })
}

/// A line that is valid JSON beyond doubt (RFC 8259: structure, strings, numbers, UTF-8, at most 127 levels, as
/// serde_json allows). Anything doubtful is "not": the caller then takes the full parse, which decides. So it may say
/// no to a valid line (a lone surrogate escape, more than 127 levels), never yes to an invalid one. It is a plain scan
/// without a tree (a full serde parse of every line cost 25-35% of the run, this one a few percent).
pub(crate) fn clearly_valid_json(b: &[u8]) -> bool {
    #[derive(PartialEq, Clone, Copy)]
    enum S {
        Val,
        ValOrEnd,
        KeyOrEnd,
        Key,
        Colon,
        After,
    }
    // valid UTF-8, and no control character at all (not even a tab or a carriage return between tokens): Laurel
    // escapes them all, so a line that has one is "doubtful" and takes the full parse
    if b.iter().any(|&c| c < 0x20) || std::str::from_utf8(b).is_err() {
        return false;
    }
    let n = b.len();
    let mut i = 0;
    let mut stack = [0u8; 127];
    let mut d = 0usize;
    let mut st = S::Val;
    loop {
        while i < n && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') {
            i += 1;
        }
        if i >= n {
            return d == 0 && st == S::After;
        }
        let c = b[i];
        match st {
            S::Val | S::ValOrEnd => match c {
                b'{' | b'[' => {
                    if d >= stack.len() {
                        return false;
                    }
                    stack[d] = c;
                    d += 1;
                    i += 1;
                    st = if c == b'{' { S::KeyOrEnd } else { S::ValOrEnd };
                }
                b']' if st == S::ValOrEnd => {
                    d -= 1; // ValOrEnd is only entered right after a '[' pushed
                    i += 1;
                    st = S::After;
                }
                b'"' => match string_end(b, i) {
                    Some(e) => {
                        i = e;
                        st = S::After;
                    }
                    None => return false,
                },
                b'-' | b'0'..=b'9' => match number_end(b, i) {
                    Some(e) => {
                        i = e;
                        st = S::After;
                    }
                    None => return false,
                },
                b't' | b'f' | b'n' => {
                    let w: &[u8] = match c {
                        b't' => b"true",
                        b'f' => b"false",
                        _ => b"null",
                    };
                    if !b[i..].starts_with(w) {
                        return false;
                    }
                    i += w.len();
                    st = S::After;
                }
                _ => return false,
            },
            S::KeyOrEnd | S::Key => match c {
                b'}' if st == S::KeyOrEnd => {
                    d -= 1;
                    i += 1;
                    st = S::After;
                }
                b'"' => match string_end(b, i) {
                    Some(e) => {
                        i = e;
                        st = S::Colon;
                    }
                    None => return false,
                },
                _ => return false,
            },
            S::Colon => {
                if c != b':' {
                    return false;
                }
                i += 1;
                st = S::Val;
            }
            S::After => {
                if d == 0 {
                    return false; // something after the top-level value
                }
                let top = stack[d - 1];
                match c {
                    b',' => {
                        st = if top == b'{' { S::Key } else { S::Val };
                        i += 1;
                    }
                    b'}' if top == b'{' => {
                        d -= 1;
                        i += 1;
                    }
                    b']' if top == b'[' => {
                        d -= 1;
                        i += 1;
                    }
                    _ => return false,
                }
            }
        }
    }
}

/// The end (after the closing quote) of the string that starts at b[i] == '"'; None for anything not clearly valid.
/// Control characters were refused for the whole line before (clearly_valid_json), so only the quote and the
/// backslash are looked for here, with memchr.
fn string_end(b: &[u8], mut i: usize) -> Option<usize> {
    i += 1;
    loop {
        i += memchr::memchr2(b'"', b'\\', b.get(i..)?)?;
        if b[i] == b'"' {
            return Some(i + 1);
        }
        i += 1; // the backslash
        match *b.get(i)? {
            b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => i += 1,
            b'u' => {
                let h = b.get(i + 1..i + 5)?;
                if !h.iter().all(|x| x.is_ascii_hexdigit()) {
                    return None;
                }
                let v = u32::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()?;
                if (0xd800..=0xdfff).contains(&v) {
                    return None; // surrogates: left to the full parse
                }
                i += 5;
            }
            _ => return None,
        }
    }
}

/// The end of the number that starts at b[i] ('-' or a digit): -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?
fn number_end(b: &[u8], mut i: usize) -> Option<usize> {
    let digits = |mut j: usize| -> Option<usize> {
        let s = j;
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
        }
        if j > s { Some(j) } else { None }
    };
    if b[i] == b'-' {
        i += 1;
    }
    match *b.get(i)? {
        b'0' => i += 1,
        b'1'..=b'9' => i = digits(i)?,
        _ => return None,
    }
    if b.get(i) == Some(&b'.') {
        i = digits(i + 1)?;
    }
    if matches!(b.get(i), Some(b'e') | Some(b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'+') | Some(b'-')) {
            i += 1;
        }
        i = digits(i)?;
    }
    Some(i)
}

pub(crate) fn trim_quotes(a: &[u8]) -> &[u8] {
    let mut s = 0;
    let mut e = a.len();
    while s < e && a[s] == b'"' {
        s += 1;
    }
    while e > s && a[e - 1] == b'"' {
        e -= 1;
    }
    &a[s..e]
}

pub(crate) fn memfind(h: &[u8], n: &[u8]) -> Option<usize> {
    memchr::memmem::find(h, n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_corpus::{corpus, mutations};

    fn js(s: &str) -> String {
        let mut o = Vec::new();
        js_str(&mut o, s);
        String::from_utf8(o).unwrap()
    }

    /// json.dumps(s, ensure_ascii=False) of Python 3, written out by hand.
    #[test]
    fn js_str_like_python() {
        assert_eq!(js(""), r#""""#);
        assert_eq!(js("a b"), r#""a b""#);
        assert_eq!(js("q\"b\\"), r#""q\"b\\""#);
        assert_eq!(js("\n\r\t\u{8}\u{c}"), r#""\n\r\t\b\f""#);
        assert_eq!(js("\u{0}\u{1}\u{1f}"), r#""\u0000\u0001\u001f""#);
        assert_eq!(js("\u{7f}"), "\"\u{7f}\""); // DEL is not escaped by Python
        assert_eq!(js("خانه ✓ \u{2028}"), "\"خانه ✓ \u{2028}\"");
        // every output parses back to the same string
        let all: String = (0u32..0x300).filter_map(char::from_u32).collect();
        let back: String = serde_json::from_str(&js(&all)).unwrap();
        assert_eq!(back, all);
    }

    #[test]
    fn js_val_round_trip() {
        let src = r#"{"a":[1,-2,3.5,1.25e-7,null,true,false,"x"],"b":{"c":{}},"d":[],"e":"\u0000\"","n":18446744073709551616}"#;
        let v: Value = serde_json::from_str(src).unwrap();
        let mut o = Vec::new();
        js_val(&mut o, &v);
        // numbers keep their text, objects their order
        assert_eq!(serde_json::from_slice::<Value>(&o).unwrap(), v);
        assert_eq!(String::from_utf8(o).unwrap().replace("1.25e-7", ""), src.replace("1.25e-7", ""));
    }

    #[test]
    fn python_helpers() {
        let v = |s: &str| serde_json::from_str::<Value>(s).unwrap();
        // truthy = Python's bool()
        for (s, t) in [("null", false), ("0", false), ("0.0", false), ("\"\"", false), ("[]", false), ("{}", false),
                       ("false", false), ("1", true), ("-1", true), ("\"0\"", true), ("[0]", true), ("{\"a\":0}", true),
                       ("true", true)] {
            assert_eq!(truthy(Some(&v(s))), t, "{}", s);
        }
        assert!(!truthy(None));
        // == of Python: 1 == 1.0 == True, "1" != 1
        assert!(py_eq(Some(&v("1")), Some(&v("1.0"))));
        assert!(py_eq(Some(&v("true")), Some(&v("1"))));
        assert!(!py_eq(Some(&v("\"1\"")), Some(&v("1"))));
        assert!(py_eq(None, Some(&v("null"))));
        // int()
        for (s, n) in [("\"12\"", Some(12)), ("\" +7 \"", Some(7)), ("\"1_000\"", Some(1000)), ("\"_1\"", None),
                       ("\"1__0\"", None), ("\"0x10\"", None), ("3.9", Some(3)), ("-3.9", Some(-3)), ("true", Some(1)),
                       ("\"\"", None), ("[]", None), ("\"99999999999999999999\"", None)] {
            assert_eq!(py_int(&v(s)), n, "{}", s);
        }
        // int(s, 16)
        for (s, n) in [("\"0x41\"", Some(65)), ("\"41\"", Some(65)), ("\"-0x1\"", Some(-1)), ("\"0X_ff\"", None),
                       ("\"\"", None), ("\"0x\"", None), ("\"g\"", None), ("\"ffffffffffffffff\"", Some(u64::MAX as i128)),
                       ("1", None)] {
            assert_eq!(hex_arg(Some(&v(s))), n, "{}", s);
        }
        assert_eq!(py_str(&v("null")), "None");
        assert_eq!(py_str(&v("true")), "True");
        assert_eq!(trim_quotes(b"\"\"a\"\""), b"a");
        assert_eq!(trim_quotes(b"\"\"\""), b"");
    }

    #[test]
    fn json_check_never_says_yes_to_invalid() {
        let ok = |s: &str| clearly_valid_json(s.as_bytes());
        for good in ["{}", "[]", "  {\"a\":[1,-2.5e+3,0,true,false,null,\"x\\u00e9\\n\"],\"b\":{\"c\":{}}} ", "\"s\"", "-0.0", "1e5"] {
            assert!(ok(good), "{}", good);
        }
        for bad in ["", " ", "{", "}", "{\"a\":}", "{\"a\":1,}", "[1,]", "[,]", "[1 2]", "{\"a\" 1}", "{a:1}", "01", "1.", ".5",
                    "1e", "+1", "tru", "nulll", "\"a", "\"a\\x\"", "{} {}", "{}x", "[\"a\nb\"]", "{\"a\":1}}", "[[]",
                    "{\"a\":\"\\ud800\"}" /* doubtful: left to the full parse */] {
            assert!(!ok(bad), "{:?}", bad);
        }
        assert!(!clearly_valid_json(b"\"\xff\"")); // not UTF-8
        // as deep as serde_json reads, and no deeper
        for (n, yes) in [(127, true), (128, false), (129, false)] {
            let l = format!("{}{}", "[".repeat(n), "]".repeat(n));
            assert_eq!((ok(&l), serde_json::from_str::<serde_json::Value>(&l).is_ok()), (yes, yes), "{}", n);
            assert!(!ok(&l[..n]));
        }
        // differential: mutations of real-shaped lines; a "yes" must be a "yes" of serde_json too
        let mut seeds: Vec<Vec<u8>> = corpus().into_iter().filter(|l| l.len() > 20 && l.len() < 5000).collect();
        seeds.push(br#"{"a":[1,2,{"b":"c\"d"}],"e":-1.5E+3,"f":null}"#.to_vec());
        let mut yes = 0;
        for l in mutations(&seeds, 40000) {
            if clearly_valid_json(&l) {
                yes += 1;
                assert!(serde_json::from_slice::<serde_json::Value>(&l).is_ok(), "yes for invalid: {}", String::from_utf8_lossy(&l));
            }
        }
        assert!(yes > 0);
        // and every valid line of the corpus is a "yes" (else the fast path would be lost for it)
        for l in corpus() {
            if serde_json::from_slice::<serde_json::Value>(&l).is_ok() && !l.contains(&0xed) {
                assert!(clearly_valid_json(&l), "no for valid: {}", String::from_utf8_lossy(&l));
            }
        }
    }
}
