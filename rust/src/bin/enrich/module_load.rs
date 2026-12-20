//! Kernel module loads (EventID 6, DET-004): the module's name, its file and that file's hash.

use serde_json::{Map, Value};
use crate::module_sig::{file_signature, Signature};

/// A record of the event by its type: Laurel writes one record as an object, several of a type as a list (the first
/// object of the list that has `field`).
pub(crate) fn record<'a>(ev: &'a Map<String, Value>, typ: &str, field: &str) -> Option<&'a Map<String, Value>> {
    match ev.get(typ)? {
        Value::Object(o) => Some(o),
        Value::Array(a) => a.iter().filter_map(|v| v.as_object()).find(|o| o.contains_key(field)),
        _ => None,
    }
}

/// `sha256:<hex>` (the hash field of an IMA record, quoted or not) as `SHA256=<hex>`, the form of Hashes elsewhere
/// (EXE hashes); None for anything else.
fn ima_hash(v: &str) -> Option<String> {
    let (algo, hex) = v.trim_matches('"').split_once(':')?;
    let ok = !algo.is_empty() && algo.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && hex.len() >= 32 && hex.len() % 2 == 0 && hex.bytes().all(|b| b.is_ascii_hexdigit());
    ok.then(|| format!("{}={}", algo.to_ascii_uppercase(), hex.to_ascii_lowercase()))
}

/// EVENT.Module.Signature: {Signed, Issuer, KeyId, HashAlgorithm}; the last three are null for an unsigned module.
fn signature_object(s: Signature) -> Value {
    let mut o = Map::new();
    match s {
        Signature::Unsigned => {
            o.insert("Signed".into(), Value::from(false));
            for k in ["Issuer", "KeyId", "HashAlgorithm"] {
                o.insert(k.into(), Value::Null);
            }
        }
        Signature::Signed { issuer, key_id, hash } => {
            o.insert("Signed".into(), Value::from(true));
            o.insert("Issuer".into(), issuer.map_or(Value::Null, Value::from));
            o.insert("KeyId".into(), key_id.map_or(Value::Null, Value::from));
            o.insert("HashAlgorithm".into(), hash.map_or(Value::Null, Value::from));
        }
    }
    Value::Object(o)
}

/// EVENT.Module for an init_module or finit_module event: {Name, Path, Hashes, Signature}.
/// - Name: the KERN_MODULE record (the name the kernel read from the module, kernel/audit.c audit_log_kern_module);
///   null when the load failed before the kernel read it (a bad file descriptor, a file that is no module).
/// - Signature: the module signature read from Path (module_sig.rs); null when there is no Path, the file cannot be
///   read, or `read_files` is false (replay of old logs).
/// - Path, Hashes: the INTEGRITY_RULE record IMA writes for the file finit_module loads, when the IMA policy has
///   "audit func=MODULE_CHECK" (ima/ima-policy, deploy --ima): its file= and hash=. Both null without that policy,
///   for init_module (a module from memory: no file) and for a file IMA has already audited in this boot and that
///   has not changed since: IMA writes the record once a file (IMA_AUDITED, security/integrity/ima/ima_api.c), so
///   the first load of every file, a new or changed one included, has its hash.
pub(crate) fn module_event(ev: &Map<String, Value>, read_files: bool) -> Option<Map<String, Value>> {
    let sc = ev.get("SYSCALL")?.as_object()?;
    if !matches!(sc.get("SYSCALL").and_then(|s| s.as_str()), Some("init_module" | "finit_module")) {
        return None;
    }
    let text = |o: Option<&Map<String, Value>>, f: &str| -> Value {
        o.and_then(|o| o.get(f)).and_then(|v| v.as_str()).map_or(Value::Null, Value::from)
    };
    let ima = record(ev, "INTEGRITY_RULE", "hash");
    let hash = ima.and_then(|o| o.get("hash")).and_then(|v| v.as_str()).and_then(ima_hash);
    let mut o = Map::new();
    o.insert("Name".into(), text(record(ev, "KERN_MODULE", "name"), "name"));
    o.insert("Path".into(), if hash.is_some() { text(ima, "file") } else { Value::Null });
    o.insert("Hashes".into(), hash.map_or(Value::Null, Value::from));
    // the signature of the file as it is now (not while the old log is replayed: that file is today's, not then's)
    let sig = match (read_files, o["Path"].as_str()) {
        (true, Some(p)) => file_signature(p).map_or(Value::Null, signature_object),
        _ => Value::Null,
    };
    o.insert("Signature".into(), sig);
    Some(o)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ev(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn module_events() {
        let h = "9f".repeat(32);
        let e = ev(json!({"SYSCALL": {"SYSCALL": "finit_module", "key": "tactic_persistence_rootkit"},
                          "INTEGRITY_RULE": {"file": "/lib/modules/x/crc8.ko.zst", "hash": format!("sha256:{}", h)},
                          "KERN_MODULE": {"name": "crc8"}}));
        let o = module_event(&e, false).unwrap();
        assert_eq!(o["Name"], "crc8");
        assert_eq!(o["Path"], "/lib/modules/x/crc8.ko.zst");
        assert_eq!(o["Hashes"], format!("SHA256={}", h));
        // quoted, upper-case hex, another algorithm; several records of a type
        let e = ev(json!({"SYSCALL": {"SYSCALL": "finit_module"},
                          "INTEGRITY_RULE": [{"x": 1}, {"file": "memfd:m", "hash": format!("\"sha512:{}\"", "AB".repeat(64))}]}));
        let o = module_event(&e, false).unwrap();
        assert_eq!((o["Name"].is_null(), o["Path"].as_str()), (true, Some("memfd:m")));
        assert_eq!(o["Hashes"], format!("SHA512={}", "ab".repeat(64)));
        // no IMA record (no policy, init_module, a file already audited), or one that is not a hash: no Path, no hash
        for r in [json!(null), json!({"file": "/x", "hash": "sha256:zz"}), json!({"file": "/x", "hash": "sha256"}),
                  json!({"file": "/x", "hash": ":abcd"})] {
            let e = ev(json!({"SYSCALL": {"SYSCALL": "init_module"}, "INTEGRITY_RULE": r, "KERN_MODULE": {"name": "m"}}));
            let o = module_event(&e, false).unwrap();
            assert_eq!((o["Name"].as_str(), o["Path"].is_null(), o["Hashes"].is_null()), (Some("m"), true, true));
        }
        // the signature is read from Path: an unsigned file, a file that is gone, replay of old logs (no read)
        let d = std::env::temp_dir().join(format!("amod-modload-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("m.ko");
        std::fs::write(&f, b"plain module").unwrap();
        let mk = |path: &str| ev(json!({"SYSCALL": {"SYSCALL": "finit_module"},
                                        "INTEGRITY_RULE": {"file": path, "hash": format!("sha256:{}", h)}}));
        let o = module_event(&mk(f.to_str().unwrap()), true).unwrap();
        assert_eq!(o["Signature"], json!({"Signed": false, "Issuer": null, "KeyId": null, "HashAlgorithm": null}));
        assert!(module_event(&mk(f.to_str().unwrap()), false).unwrap()["Signature"].is_null());
        assert!(module_event(&mk("/nonexistent-amod/m.ko"), true).unwrap()["Signature"].is_null());
        let _ = std::fs::remove_dir_all(&d);
        // other system calls of the module rules: no EVENT.Module
        assert!(module_event(&ev(json!({"SYSCALL": {"SYSCALL": "delete_module"}})), true).is_none());
        assert!(module_event(&ev(json!({"PATH": []})), true).is_none());
    }
}
