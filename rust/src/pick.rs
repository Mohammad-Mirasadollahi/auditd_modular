//! A few fields of a JSON line, without a tree of the rest: the detections and the config rules read 1 to 15 of the 60 to 100
//! fields of an event, and a tree of all of them costs more than everything else the enricher does with the line.
//!
//! The values are those of a full parse, for a text that was checked before (clearly_valid_json, or serde_json itself): a
//! field that comes twice counts with its last value, a name with an escape is decoded. A text with spaces between its parts,
//! which Laurel does not write, gives None: it is parsed as a whole then (`fields`).
//! JSON: RFC 8259 https://www.rfc-editor.org/rfc/rfc8259.

use memchr::memchr2;
use serde_json::{Map, Value};

/// Lists and objects inside each other: no more levels than serde_json reads. Each level is a call of its own, so a line that
/// nothing has checked could fill the stack.
const LEVELS: usize = 127;

/// What to read of a value.
#[derive(Debug, Clone, PartialEq)]
pub enum Pick {
    All,
    /// These fields of an object, or of each object in a list. Any other value is read whole.
    Of(Vec<(String, Pick)>),
}

impl Pick {
    /// From names as the config file writes them: "SYSCALL.PID.EVENT_ID". A number names an element of a list: the list is read whole.
    pub fn new<S: AsRef<str>>(names: &[S]) -> Pick {
        let mut p = Pick::Of(Vec::new());
        for n in names {
            p.add(&n.as_ref().split('.').collect::<Vec<_>>());
        }
        p
    }

    /// One more field, its name in parts: ["SYSCALL", "PID", "EVENT_ID"].
    pub fn add<S: AsRef<str>>(&mut self, path: &[S]) {
        match (path.split_first().map(|(k, rest)| (k.as_ref(), rest)), &mut *self) {
            (Some((k, rest)), Pick::Of(l)) if !k.bytes().all(|b| b.is_ascii_digit()) => {
                let at = l.iter().position(|x| x.0 == k).unwrap_or_else(|| {
                    l.push((k.to_string(), Pick::Of(Vec::new())));
                    l.len() - 1
                });
                l[at].1.add(rest);
            }
            _ => *self = Pick::All,
        }
    }

    /// Is the field with this name read?
    pub fn has(&self, path: &[String]) -> bool {
        match (self, path.split_first()) {
            (Pick::All, _) => true,
            (Pick::Of(l), Some((k, rest))) => l.iter().any(|x| x.0 == *k && x.1.has(rest)),
            _ => false,
        }
    }

    fn of(&self, key: &[u8]) -> Option<&Pick> {
        match self {
            Pick::All => Some(self),
            Pick::Of(l) => l.iter().find(|x| x.0.as_bytes() == key).map(|x| &x.1),
        }
    }
}

/// The fields of the event `line` that `p` names. `other` is asked for each of its records that `p` does not name: false, and
/// the result is None.
pub fn pick(line: &[u8], p: &Pick, other: impl Fn(&[u8]) -> bool) -> Option<Map<String, Value>> {
    let mut m = Map::new();
    object(line, 0, p, LEVELS, &other, &mut m)?;
    Some(m)
}

/// The same for all records, and the whole event when `line` is not written as Laurel does it. None: no JSON object.
pub fn fields(line: &[u8], p: &Pick) -> Option<Map<String, Value>> {
    pick(line, p, |_| true).or_else(|| serde_json::from_slice(line).ok())
}

/// The fields of the object at b[i], and the place after it.
fn object(b: &[u8], i: usize, p: &Pick, levels: usize, other: &dyn Fn(&[u8]) -> bool, m: &mut Map<String, Value>) -> Option<usize> {
    if b.get(i) != Some(&b'{') {
        return None;
    }
    let (mut i, levels) = (i + 1, levels.checked_sub(1)?);
    if b.get(i) == Some(&b'}') {
        return Some(i + 1);
    }
    loop {
        let e = Some(i).filter(|i| b.get(*i) == Some(&b'"')).and_then(|i| text_end(b, i))?;
        if b.get(e) != Some(&b':') {
            return None;
        }
        let mut key = std::borrow::Cow::Borrowed(&b[i + 1..e - 1]);
        if key.contains(&b'\\') {
            key = text(&b[i..e])?.into_bytes().into();
        }
        i = match p.of(&key) {
            Some(p) => {
                let (v, end) = value(b, e + 1, p, levels)?;
                m.insert(String::from_utf8(key.into_owned()).ok()?, v);
                end
            }
            None if other(&key) => value_end(b, e + 1)?,
            None => return None,
        };
        match b.get(i)? {
            b',' => i += 1,
            b'}' => return Some(i + 1),
            _ => return None,
        }
    }
}

/// The value at b[i], and the place after it.
fn value(b: &[u8], i: usize, p: &Pick, levels: usize) -> Option<(Value, usize)> {
    match b.get(i)? {
        b'{' => {
            let mut m = Map::new();
            let e = object(b, i, p, levels, &|_| true, &mut m)?;
            Some((Value::Object(m), e))
        }
        b'[' => {
            let (mut a, mut i, levels) = (Vec::new(), i + 1, levels.checked_sub(1)?);
            if b.get(i) == Some(&b']') {
                return Some((Value::Array(a), i + 1));
            }
            loop {
                let (v, e) = value(b, i, p, levels)?;
                a.push(v);
                match b.get(e)? {
                    b',' => i = e + 1,
                    b']' => return Some((Value::Array(a), e + 1)),
                    _ => return None,
                }
            }
        }
        b'"' => {
            let e = text_end(b, i)?;
            Some((Value::String(text(&b[i..e])?), e))
        }
        _ => {
            let e = value_end(b, i)?;
            Some((serde_json::from_slice(&b[i..e]).ok()?, e))
        }
    }
}

/// The text of a JSON string, its quotes included.
fn text(b: &[u8]) -> Option<String> {
    if b.contains(&b'\\') {
        return serde_json::from_slice(b).ok();
    }
    String::from_utf8(b.get(1..b.len() - 1)?.to_vec()).ok()
}

/// The place after the string at b[i].
pub fn text_end(b: &[u8], i: usize) -> Option<usize> {
    let mut i = i + 1;
    loop {
        i += memchr2(b'"', b'\\', b.get(i..)?)?;
        if b[i] == b'"' {
            return Some(i + 1);
        }
        i += 2; // the character after a backslash never ends the string
    }
}

/// The place after the value at b[i].
fn value_end(b: &[u8], mut i: usize) -> Option<usize> {
    let mut depth = 0;
    loop {
        match b.get(i)? {
            b'"' => i = text_end(b, i)?,
            b'{' | b'[' => {
                depth += 1;
                i += 1;
                continue;
            }
            b'}' | b']' if depth > 0 => {
                depth -= 1;
                i += 1;
            }
            b'-' | b'0'..=b'9' | b't' | b'f' | b'n' => i += b[i..].iter().position(|c| matches!(c, b',' | b'}' | b']'))?,
            b',' | b':' if depth > 0 => {
                i += 1;
                continue;
            }
            _ => return None,
        }
        if depth == 0 {
            return Some(i);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str = r#"{"ID":"1.0:1","SYSCALL":{"a":-1.50,"exe":"/x\u0041\"{","PID":{"EVENT_ID":"1.0:1","n":[1,{"n":2}]},"b":[],"c":{},"b\u0062":true,"exe":"/y"},"PATH":[{"name":"p","mode":"0o1"},"x",{"mode":null,"name":"q"}],"E":{"ARGV":["z"],"x":1},"E":{"ARGV":["a","b\\"]}}"#;

    /// The fields that `p` names of a full parse.
    fn cut(v: &Value, p: &Pick) -> Value {
        match (v, p) {
            (Value::Object(m), Pick::Of(l)) => Value::Object(m.iter().filter_map(|(k, v)| Some((k.clone(), cut(v, &l.iter().find(|x| x.0 == *k)?.1)))).collect()),
            (Value::Array(a), Pick::Of(_)) => Value::Array(a.iter().map(|v| cut(v, p)).collect()),
            _ => v.clone(),
        }
    }

    #[test]
    fn the_same_as_a_full_parse() {
        let all: Value = serde_json::from_str(LINE).unwrap();
        for names in [&[][..], &["ID"], &["SYSCALL"], &["SYSCALL.exe", "SYSCALL.PID.EVENT_ID"], &["SYSCALL.PID.n.n", "SYSCALL.bb", "SYSCALL.a"], &["PATH.name"],
                      &["PATH.name", "PATH"], &["PATH", "PATH.name"], &["E.ARGV.0", "none", "SYSCALL.b", "SYSCALL.c"], &["PATH.0.name", "E.none"], &["ID.x", "SYSCALL.exe.x"]] {
            let p = Pick::new(names);
            assert_eq!(Value::Object(pick(LINE.as_bytes(), &p, |_| true).unwrap()), cut(&all, &p), "{:?}", names);
        }
        assert_eq!(Value::Object(pick(LINE.as_bytes(), &Pick::All, |_| false).unwrap()), all);
    }

    #[test]
    fn names() {
        let all = |n: &str| (n.to_string(), Pick::All);
        assert_eq!(Pick::new(&["a.b", "a.c", "d"]), Pick::Of(vec![("a".into(), Pick::Of(vec![all("b"), all("c")])), all("d")]));
        assert_eq!(Pick::new(&["a.b.0.c", "a.b.d"]), Pick::Of(vec![("a".into(), Pick::Of(vec![all("b")]))]));
        assert_eq!(Pick::new(&["a.b", "a"]), Pick::new(&["a", "a.b"]));
        let has = |n: &str| Pick::new(&["a.b", "c"]).has(&n.split('.').map(String::from).collect::<Vec<_>>());
        assert_eq!(["a", "a.b", "a.b.0.x", "a.c", "b", "c", "c.d"].map(has), [false, true, true, false, false, true, true]);
    }

    #[test]
    fn another_record() {
        let p = Pick::new(&["ID", "SYSCALL.exe"]);
        assert!(pick(LINE.as_bytes(), &p, |k| k == b"PATH" || k == b"E").is_some());
        assert!(pick(LINE.as_bytes(), &p, |k| k == b"PATH").is_none());
    }

    /// As deep as a full parse goes, and no deeper.
    #[test]
    fn levels() {
        let p = Pick::new(&["a"]);
        for n in [1, 125, 126, 127, 300_000] {
            for (open, inner, close) in [("[", "", "]"), ("[", "1", "]"), ("{\"a\":", "1", "}"), ("[{\"b\":", "[]", "}]")] {
                let l = format!("{{\"a\":{}{}{}}}", open.repeat(n), inner, close.repeat(n));
                assert_eq!(pick(l.as_bytes(), &p, |_| true), serde_json::from_str(&l).ok(), "{} {}", open, n);
            }
        }
    }

    #[test]
    fn not_as_laurel_writes_it() {
        let p = Pick::new(&["a", "b.c"]);
        for l in ["", " {}", "[]", "\"a\"", "{", "{\"a", "{\"a\"", "{\"a\":", "{\"a\":1", "{\"a\":1,", "{\"a\":[1", "{\"a\":\"x", "{\"a\":\"x\\", "{ \"a\":1}", "{\"a\" :1}",
                  "{\"a\": 1}", "{\"x\": 1}", "{\"a\":\"1\" }", "{\"a\":1, \"b\":2}", "{\"x\":[1", "{\"x\":{\"y\":", "{\"x\":}", "{\"x\":]}", "{\"a\":[1,]}", "{\"a\":[ 1]}"] {
            assert!(pick(l.as_bytes(), &p, |_| true).is_none(), "{}", l);
            assert_eq!(fields(l.as_bytes(), &p), serde_json::from_str(l).ok(), "{}", l);
        }
        assert_eq!(fields(b"{\"x\":1,\"a\":2}", &p), serde_json::from_str("{\"a\":2}").ok());
        // cut anywhere: never a panic
        for n in 0..LINE.len() {
            assert!(pick(&LINE.as_bytes()[..n], &p, |_| true).is_none());
        }
    }
}
