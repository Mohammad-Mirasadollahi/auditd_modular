//! The fast path gives the same bytes as the reference path.

use serde_json::Value;
use crate::json::{js_val, memfind};
use crate::test_corpus::corpus;
use super::{Enricher, Res};

fn slow_line(en: &mut Enricher, ln: &[u8]) -> Vec<u8> {
    match serde_json::from_slice::<Value>(ln) {
        Ok(Value::Object(mut ev)) => {
            if en.enrich(&mut ev) {
                let mut o = Vec::new();
                js_val(&mut o, &Value::Object(ev));
                o
            } else {
                ln.to_vec()
            }
        }
        _ => ln.to_vec(),
    }
}

fn fast_line(en: &mut Enricher, ln: &[u8]) -> Vec<u8> {
    match en.enrich_line(ln) {
        Res::New(v) => v,
        Res::Slow => slow_line(en, ln),
    }
}

#[test]
fn fast_path_equals_reference_path() {
    let (mut fast, mut slow) = (Enricher::new(1000, 64, 0.0), Enricher::new(1000, 64, 0.0));
    for ln in corpus() {
        let (a, b) = (fast_line(&mut fast, &ln), slow_line(&mut slow, &ln));
        if a != b {
            // equal once parsed is accepted only where the input has a key twice (as in tests/enrich/compare.sh)
            // or a \u escape (the fast path keeps the input's bytes, the reference path writes the character)
            let pa: Value = serde_json::from_slice(&a).unwrap_or(Value::Null);
            let pb: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
            assert!(pa == pb && pa != Value::Null && (memfind(&ln, b"\"PATH\":[],\"PATH\":").is_some() || memfind(&ln, b"\\u00").is_some()),
                    "fast and reference path differ on\n{}\nfast: {}\nslow: {}",
                    String::from_utf8_lossy(&ln), String::from_utf8_lossy(&a), String::from_utf8_lossy(&b));
        }
    }
}

#[test]
fn enrichment_adds_parent_command_line() {
    let mut en = Enricher::new(1000, 64, 0.0);
    let c = corpus();
    let out: Vec<Value> = c[..3].iter().map(|ln| serde_json::from_slice(&fast_line(&mut en, ln)).unwrap()).collect();
    // EVENT comes right after ID
    for o in &out {
        let keys: Vec<&String> = o.as_object().unwrap().keys().collect();
        assert_eq!(keys[..2], ["ID", "EVENT"]);
    }
    assert_eq!(out[0]["EVENT"]["EventID"], 1);
    let sc = &out[1]["SYSCALL"];
    assert_eq!(sc["PPID"]["ARGV"], serde_json::json!(["bash", "-c", "echo \"hi\" \\ خ\t"]));
    assert_eq!(sc["PPID"]["ARGV_STR"], "bash -c echo \"hi\" \\ خ\t");
    assert!(sc["PPID"].get("ARGV_SOURCE").is_none());
    // the open event: own command line (PID) and parent's; SPAWNED_BY = PPID is not repeated
    let sc = &out[2]["SYSCALL"];
    assert_eq!(sc["PID"]["ARGV_STR"], "ls -l");
    assert_eq!(sc["PPID"]["ARGV_STR"], "bash -c echo \"hi\" \\ خ\t");
    assert!(sc["SPAWNED_BY"].get("ARGV").is_none());
    // an unknown event id adds nothing and breaks nothing
    let ln = &c[8];
    let o: Value = serde_json::from_slice(&fast_line(&mut en, ln)).unwrap();
    assert!(o["SYSCALL"]["PPID"].get("ARGV").is_none());
}
