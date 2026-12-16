//! Problems found in a config file: line numbers, TOML syntax errors and "did you mean" hints.

use std::collections::HashMap;
use super::MAX_PROBLEMS;

fn line_of(text: &str, at: usize) -> usize {
    text.as_bytes()[..at.min(text.len())].iter().filter(|&&b| b == b'\n').count() + 1
}

/// Problems of a file, each with the line it is on (0: the whole file). All are reported at once, sorted by line,
/// as "line N: what is wrong; how to write it" (section 11).
pub(crate) struct Problems<'a> {
    text: &'a str,
    /// Key path (keys joined by '\x1f', array items by their index) -> byte offset of the key in the file.
    at: HashMap<String, usize>,
    pub(crate) list: Vec<(usize, String)>,
}

impl<'a> Problems<'a> {
    pub(crate) fn new(text: &'a str, doc: &toml::de::DeTable) -> Self {
        let mut at = HashMap::new();
        index_table("", doc, &mut at);
        Problems { text, at, list: Vec::new() }
    }

    /// The line of the deepest key of `path` that is in the file.
    pub(crate) fn line(&self, path: &[String]) -> usize {
        (1..=path.len()).rev().find_map(|n| self.at.get(&path[..n].join("\x1f"))).map_or(0, |&o| line_of(self.text, o))
    }

    pub(crate) fn add(&mut self, path: &[String], msg: String) {
        let l = self.line(path);
        self.list.push((l, msg));
    }

    pub(crate) fn render(mut list: Vec<(usize, String)>) -> String {
        list.sort_by_key(|(l, _)| *l);
        list.dedup();
        let n = list.len();
        list.truncate(MAX_PROBLEMS);
        let mut out: Vec<String> = list.into_iter()
            .map(|(l, m)| if l > 0 { format!("line {}: {}", l, m) } else { m })
            .collect();
        if n > MAX_PROBLEMS {
            out.push(format!("... and {} more problems", n - MAX_PROBLEMS));
        }
        out.join("\n")
    }
}

fn index_table(prefix: &str, t: &toml::de::DeTable, out: &mut HashMap<String, usize>) {
    for (k, v) in t.iter() {
        let p = if prefix.is_empty() { k.get_ref().to_string() } else { format!("{}\x1f{}", prefix, k.get_ref()) };
        out.entry(p.clone()).or_insert(k.span().start);
        index_value(&p, v, out);
    }
}

fn index_value(p: &str, v: &toml::Spanned<toml::de::DeValue>, out: &mut HashMap<String, usize>) {
    match v.get_ref() {
        toml::de::DeValue::Table(t) => index_table(p, t, out),
        toml::de::DeValue::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                let q = format!("{}\x1f{}", p, i);
                out.entry(q.clone()).or_insert(x.span().start);
                index_value(&q, x, out);
            }
        }
        _ => {}
    }
}

pub(crate) fn keys(p: &[&str]) -> Vec<String> {
    p.iter().map(|s| s.to_string()).collect()
}

pub(crate) fn with(p: &[String], k: &str) -> Vec<String> {
    let mut v = p.to_vec();
    v.push(k.to_string());
    v
}

/// Edit distance, for "did you mean".
fn distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.to_lowercase().chars().collect(), b.to_lowercase().chars().collect());
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for i in 1..=a.len() {
        let mut cur = vec![i; b.len() + 1];
        for j in 1..=b.len() {
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + usize::from(a[i - 1] != b[j - 1]));
        }
        prev = cur;
    }
    prev[b.len()]
}

/// "; did you mean 'x'?" when `word` is close to one of `known` (or a usual name of an operator).
pub(crate) fn did_you_mean(word: &str, known: &[&str]) -> String {
    const ALIASES: &[(&str, &str)] = &[
        ("equals", "is"), ("eq", "is"), ("equal", "is"), ("==", "is"), ("=", "is"), ("one_of", "in"), ("any_of", "in"),
        ("starts_with", "begins_with"), ("startswith", "begins_with"), ("prefix", "begins_with"),
        ("endswith", "ends_with"), ("suffix", "ends_with"), ("has", "contains"), ("includes", "contains"),
        ("matches", "regex"), ("match", "regex"), ("re", "regex"), ("regexp", "regex"), ("net", "cidr"),
        ("subnet", "cidr"), ("network", "cidr"), ("<", "lt"), ("<=", "le"), (">", "gt"), (">=", "ge"),
        ("eventids", "eventid"), ("event_id", "eventid"), ("EventID", "eventid"), ("conditions", "match"),
        ("rule", "exclude"), ("rules", "exclude"), ("excludes", "exclude"), ("include", "exclude"),
    ];
    let lw = word.to_lowercase();
    if let Some((_, k)) = ALIASES.iter().find(|(a, k)| a.to_lowercase() == lw && known.contains(k)) {
        return format!("; did you mean '{}'?", k);
    }
    if word.len() >= 4 {
        if let Some(k) = known.iter().find(|k| k.to_lowercase().starts_with(&lw) && k.len() > word.len()) {
            return format!("; did you mean '{}'?", k);
        }
    }
    let best = known.iter().map(|k| (distance(word, k), *k)).min();
    match best {
        Some((d, k)) if d > 0 && d <= (word.chars().count() / 3).max(1) + usize::from(word.len() > 6) => {
            format!("; did you mean '{}'?", k)
        }
        _ => String::new(),
    }
}

/// A TOML syntax error, with what usually causes it on that line.
pub(crate) fn syntax_problem(text: &str, e: &toml::de::Error) -> (usize, String) {
    let line = e.span().map_or(0, |s| line_of(text, s.start));
    let src = if line > 0 { text.lines().nth(line - 1).unwrap_or("") } else { "" };
    let msg = e.message().trim().replace('\n', " ");
    let low = msg.to_lowercase();
    let hint = if low.contains("duplicate key") || low.contains("defined") && low.contains("more than once") {
        "the same key is written twice in one table: give each field once and put several operators in one \
         { } (for example { begins_with = \"/opt/\", ends_with = \".sh\" }); start each rule with its own [[exclude]]"
    } else if src.contains('\\') && src.contains('"') && (low.contains("escape") || low.contains("string")) {
        "in \"...\" a backslash starts an escape (\\n, \\t, \\\\): write regex values in single quotes, for example \
         regex = '^/opt/app\\d+/bin/'"
    } else if low.contains("string") && (src.matches('"').count() % 2 == 1 || src.matches('\'').count() % 2 == 1) {
        "a quote is not closed: every text value starts and ends with \" (or ' for regex values) on the same line"
    } else if src.trim_start().starts_with('[') && src.matches('[').count() != src.matches(']').count() {
        "a table header must end with ]: [[exclude]] starts a rule, [exclude.match] its conditions"
    } else if low.contains("must be quoted") {
        "texts go in quotes (name = \"backup-agent\"), numbers do not (eventid = [1]); items of a list are separated \
         by commas: [1, 3]"
    } else if src.contains('=') && !src.trim_start().starts_with('#') && low.contains("key") {
        "write a field as \"PATH.TO.FIELD\" = { operator = value }, the field name in quotes when it holds dots"
    } else {
        "see the TOML format: key = value, texts in quotes, lists in [ ], conditions in { }"
    };
    (line, format!("{} ({})", msg, hint))
}
