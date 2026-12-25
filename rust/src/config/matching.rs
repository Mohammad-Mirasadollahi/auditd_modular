//! Matching events against the rules and the drop decision (sections 2, 8, 9).

use std::net::IpAddr;
use serde_json::{Map, Value};
use crate::pick::Pick;
use super::{Cmp, Config, CONTAINER, Decision, Mode, Net, NET_EVENTIDS, Op, PROTECTED_EVENTIDS, PROTECTED_KEY, Rule};

pub(crate) fn text(v: &Value) -> Option<std::borrow::Cow<'_, str>> {
    match v {
        Value::String(s) => Some(s.as_str().into()),
        Value::Number(n) => Some(n.to_string().into()),
        Value::Bool(b) => Some(if *b { "true" } else { "false" }.into()),
        _ => None,
    }
}

fn in_net(ip: IpAddr, n: &Net) -> bool {
    fn bits32(a: u32, b: u32, p: u8) -> bool {
        p == 0 || (a ^ b) >> (32 - p as u32) == 0
    }
    fn bits128(a: u128, b: u128, p: u8) -> bool {
        p == 0 || (a ^ b) >> (128 - p as u32) == 0
    }
    match (n.addr, ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => bits32(a.into(), b.into(), n.prefix),
        (IpAddr::V4(a), IpAddr::V6(b)) => b.to_ipv4_mapped().is_some_and(|b| bits32(a.into(), b.into(), n.prefix)),
        (IpAddr::V6(a), IpAddr::V6(b)) => bits128(a.into(), b.into(), n.prefix),
        (IpAddr::V6(a), IpAddr::V4(b)) => bits128(a.into(), b.to_ipv6_mapped().into(), n.prefix),
    }
}

impl Op {
    fn holds(&self, v: &Value) -> bool {
        match self {
            Op::Is(l) => text(v).is_some_and(|t| l.iter().any(|x| *x == *t)),
            Op::Begins(s) => v.as_str().is_some_and(|t| t.starts_with(s.as_str())),
            Op::Ends(s) => v.as_str().is_some_and(|t| t.ends_with(s.as_str())),
            Op::Contains(s) => v.as_str().is_some_and(|t| t.contains(s.as_str())),
            Op::Regex(r) => v.as_str().is_some_and(|t| r.is_match(t)),
            Op::Cidr(nets) => v.as_str().and_then(|t| t.trim().parse::<IpAddr>().ok())
                .is_some_and(|ip| nets.iter().any(|n| in_net(ip, n))),
            Op::Num(c, x) => match v {
                Value::Number(n) => n.as_f64().is_some_and(|f| match c {
                    Cmp::Lt => f < *x,
                    Cmp::Le => f <= *x,
                    Cmp::Gt => f > *x,
                    Cmp::Ge => f >= *x,
                }),
                _ => false,
            },
        }
    }
}

/// Does `f` hold for a value at `path` under `v`? Arrays are entered at every level, or a number picks one element
/// (`SYSCALL.ARGV.0`); a path ending at an object or a missing field gives false (section 5).
fn any_leaf(v: &Value, path: &[String], f: &dyn Fn(&Value) -> bool) -> bool {
    match v {
        Value::Array(a) => match path.first().filter(|k| !k.is_empty() && k.bytes().all(|b| b.is_ascii_digit())) {
            Some(k) => k.parse::<usize>().ok().and_then(|n| a.get(n)).is_some_and(|x| any_leaf(x, &path[1..], f)),
            None => a.iter().any(|x| any_leaf(x, path, f)),
        },
        Value::Object(m) => match path.split_first() {
            Some((k, rest)) => m.get(k).is_some_and(|x| any_leaf(x, rest, f)),
            None => false,
        },
        _ => path.is_empty() && f(v),
    }
}

/// Did a process in a container do it?
fn contained(ev: &Map<String, Value>) -> bool {
    CONTAINER.iter().any(|c| {
        let mut path = c.split('.');
        path.next().and_then(|k| ev.get(k)).and_then(|v| path.try_fold(v, |v, k| v.get(k))).is_some()
    })
}

impl Rule {
    pub fn matches(&self, ev: &Map<String, Value>) -> bool {
        self.conds.iter().all(|c| {
            let (k, rest) = c.path.split_first().unwrap();
            ev.get(k).is_some_and(|x| any_leaf(x, rest, &|v| c.op.holds(v)))
        }) && !(self.host && contained(ev))
    }

    fn may_match(&self, line: &[u8]) -> bool {
        self.lits.iter().all(|alts| alts.iter().any(|f| f.find(line).is_some()))
    }
}

/// The first event Laurel recorded for its process: its ID is the process's EVENT_ID (section 4).
fn first_of_process(ev: &Map<String, Value>) -> bool {
    match (ev.get("ID").and_then(|v| v.as_str()), ev.get("SYSCALL").and_then(|s| s.get("PID")).and_then(|p| p.get("EVENT_ID"))) {
        (Some(id), Some(Value::String(p))) => id == p,
        _ => false,
    }
}

fn tamper(ev: &Map<String, Value>) -> bool {
    match ev.get("SYSCALL").and_then(|s| s.get("key")) {
        Some(Value::String(k)) => k == PROTECTED_KEY,
        Some(Value::Array(a)) => a.iter().any(|k| k.as_str() == Some(PROTECTED_KEY)),
        _ => false,
    }
}

impl Config {
    /// Does any rule name this EventID?
    pub fn covers(&self, eid: i64) -> bool {
        self.by_eid.contains_key(&eid)
    }

    /// Fast path: can a rule for this EventID match the raw line (literal pre-check)? false means it cannot.
    pub fn may_match(&self, eid: i64, line: &[u8]) -> bool {
        self.by_eid.get(&eid).is_some_and(|ix| ix.iter().any(|&i| self.rules[i].may_match(line)))
    }

    /// The fields that `decide` needs of an event with this EventID.
    pub fn fields(&self, eid: i64) -> Option<&Pick> {
        self.fields.get(&eid)
    }

    /// Programs whose network events a drop rule drops, named with is/in (docs/config.md section 15): the list
    /// auditd-modular-net-filter watches (DET-081). Sorted, without duplicates.
    pub fn trusted_programs(&self) -> Vec<String> {
        let mut out: Vec<String> = self.rules.iter()
            .filter(|r| r.mode == Mode::Drop && r.eventids.iter().any(|e| NET_EVENTIDS.contains(e)))
            .flat_map(|r| r.conds.iter())
            .filter(|c| matches!(c.path.join(".").as_str(), "SYSCALL.exe" | "EVENT.Process.Image"))
            .flat_map(|c| match &c.op {
                Op::Is(v) => v.clone(),
                _ => vec![],
            })
            .filter(|p| p.starts_with('/'))
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// The decision for one event (does not count; see `count`).
    pub fn decide(&self, eid: i64, ev: &Map<String, Value>) -> Decision {
        let ix = match self.by_eid.get(&eid) {
            Some(ix) => ix,
            None => return Decision::Keep,
        };
        let protected = PROTECTED_EVENTIDS.contains(&eid) || tamper(ev);
        let mut first_test = None;
        for &i in ix {
            let r = &self.rules[i];
            if r.matches(ev) && !(r.keep_first && first_of_process(ev)) {
                if protected {
                    return Decision::Protected(i);
                }
                match self.rules[i].mode {
                    Mode::Drop => return Decision::Drop(i),
                    Mode::Test => {
                        if first_test.is_none() {
                            first_test = Some(i)
                        }
                    }
                }
            }
        }
        first_test.map_or(Decision::Keep, Decision::Mark)
    }

    /// The rule that drops an event of which only the fields that `known` accepts are there yet: what `decide` will say. None:
    /// it is not dropped, or a rule that is asked before reads another field.
    pub fn drops(&self, eid: i64, ev: &Map<String, Value>, known: impl Fn(&[String]) -> bool) -> Option<usize> {
        if PROTECTED_EVENTIDS.contains(&eid) || tamper(ev) {
            return None;
        }
        for &i in self.by_eid.get(&eid)? {
            let r = &self.rules[i];
            if !r.conds.iter().all(|c| known(&c.path)) {
                return None;
            }
            if r.mode == Mode::Drop && r.matches(ev) && !(r.keep_first && first_of_process(ev)) {
                return Some(i);
            }
        }
        None
    }

    pub fn count(&mut self, d: &Decision) {
        if let Decision::Drop(i) | Decision::Mark(i) = d {
            self.counts[*i] += 1;
        }
    }

    /// "total=N rules=a:N,b:N" for the rules with N > 0, and resets the counters; None when nothing was counted.
    pub fn take_report(&mut self) -> Option<String> {
        let total: u64 = self.counts.iter().sum();
        if total == 0 {
            return None;
        }
        let list: Vec<String> = self.rules.iter().zip(&self.counts).filter(|(_, n)| **n > 0)
            .map(|(r, n)| format!("{}:{}", r.name, n)).collect();
        self.counts.iter_mut().for_each(|n| *n = 0);
        Some(format!("total={} rules={}", total, list.join(",")))
    }
}

/// The EventID of an event, from EVENT.EventID.
pub fn event_id(ev: &Map<String, Value>) -> Option<i64> {
    ev.get("EVENT")?.get("EventID")?.as_i64()
}

/// Test mode: EVENT.ConfigTest = the rule's name.
pub fn mark(ev: &mut Map<String, Value>, rule: &str) {
    if let Some(Value::Object(e)) = ev.get_mut("EVENT") {
        e.insert("ConfigTest".into(), Value::from(rule));
    }
}
