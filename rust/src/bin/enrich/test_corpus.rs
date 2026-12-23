//! Test lines shared by the tests of several modules.


pub(crate) const PARENT: &str = r#"{"ID":"100.000:1","SYSCALL":{"arch":"0xc000003e","syscall":59,"success":"yes","exit":0,"items":2,"ppid":1,"pid":500,"auid":1000,"uid":0,"tty":"pts0","ses":3,"comm":"bash","exe":"/usr/bin/bash","key":"tactic_execution","ARGV":["0x1","0x2","0x3","0x4"],"ARCH":"x86_64","SYSCALL":"execve","PID":{"EVENT_ID":"100.000:1"},"PPID":{"START_TIME":"1.0"},"UID":"root","AUID":"u"},"EXECVE":{"argc":3,"ARGV":["bash","-c","echo \"hi\" \\ خ\t"],"ARGV_STR":"x"},"CWD":{"cwd":"/"}}"#;

/// A file created in /tmp (module 36, EventID 11), as Laurel writes it.
pub(crate) const CREATED: &str = r#"{"ID":"100.000:20","SYSCALL":{"arch":"0xc000003e","syscall":257,"success":"yes","exit":3,"items":2,"ppid":500,"pid":501,"auid":1000,"uid":0,"ses":3,"comm":"cp","exe":"/usr/bin/cp","key":"tactic_exec_file_drop","ARGV":["0xffffff9c","0x55","0x241","0x1b6"],"ARCH":"x86_64","SYSCALL":"openat","PID":{"EVENT_ID":"100.000:2"},"PPID":{"EVENT_ID":"100.000:1"},"SPAWNED_BY":{"EVENT_ID":"100.000:1","pid":500,"comm":"bash","exe":"/usr/bin/bash"}},"CWD":{"cwd":"/tmp"},"PATH":[{"item":0,"name":"/tmp/","inode":1,"dev":"00:2a","mode":"0o41777","nametype":"PARENT"},{"item":1,"name":"/tmp/amod-none","inode":77,"dev":"00:2a","mode":"0o100644","nametype":"CREATE"}],"PROCTITLE":{"ARGV":["cp","a","/tmp/amod-none"]}}"#;

/// Lines built from PARENT by text substitution: children of it, unusual values, broken lines.
pub(crate) fn corpus() -> Vec<Vec<u8>> {
    let child = PARENT.replace("100.000:1\",\"SYSCALL", "100.000:2\",\"SYSCALL")
        .replace("\"PID\":{\"EVENT_ID\":\"100.000:1\"},\"PPID\":{\"START_TIME\":\"1.0\"}",
                 "\"PID\":{\"EVENT_ID\":\"100.000:2\"},\"PPID\":{\"EVENT_ID\":\"100.000:1\"}")
        .replace("[\"bash\",\"-c\",\"echo \\\"hi\\\" \\\\ خ\\t\"]", "[\"ls\",\"-l\"]");
    let open = r#"{"ID":"100.000:3","SYSCALL":{"arch":"0xc000003e","syscall":257,"success":"yes","exit":3,"items":1,"ppid":500,"pid":501,"auid":1000,"uid":0,"comm":"ls","exe":"/usr/bin/ls","key":null,"ARGV":["0xffffff9c","0x55","0x0","0x0"],"ARCH":"x86_64","SYSCALL":"openat","PID":{"EVENT_ID":"100.000:2"},"PPID":{"EVENT_ID":"100.000:1"},"SPAWNED_BY":{"EVENT_ID":"100.000:1","pid":500,"comm":"bash"}},"PATH":[{"name":"/etc/shadow"}]}"#;
    let mut v: Vec<String> = vec![
        PARENT.into(), child.clone(), open.into(),
        open.replace("\"0x0\",\"0x0\"]", "\"0x241\",\"0x1b6\"]"), // O_WRONLY|O_CREAT|O_TRUNC
        open.replace("\"key\":null", "\"key\":\"tactic_cred_access\""),
        open.replace("\"key\":null", "\"key\":\"a\\\"b\""),
        open.replace("\"SYSCALL\":\"openat\"", "\"SYSCALL\":\"connect\""),
        open.replace("\"SYSCALL\":\"openat\"", "\"SYSCALL\":\"no_such_call\""),
        open.replace("\"PPID\":{\"EVENT_ID\":\"100.000:1\"}", "\"PPID\":{\"EVENT_ID\":\"999.000:9\"}"),
        open.replace("\"PPID\":{\"EVENT_ID\":\"100.000:1\"}", "\"PPID\":5"),
        open.replace("\"PPID\":{\"EVENT_ID\":\"100.000:1\"}", "\"PPID\":{\"EVENT_ID\":\"100.000:1\",\"x\":1}"),
        open.replace("\"SPAWNED_BY\":{\"EVENT_ID\":\"100.000:1\"", "\"SPAWNED_BY\":{\"EVENT_ID\":\"100.000:2\""),
        open.replace(",\"SPAWNED_BY\":{\"EVENT_ID\":\"100.000:1\",\"pid\":500,\"comm\":\"bash\"}", ""),
        open.replace("\"comm\":\"ls\"", "\"comm\":\"l\\\"s\\u00e9\""),
        // a key twice (Laurel does this): the last one counts
        open.replace("\"PATH\":", "\"PATH\":[],\"PATH\":"),
        // records in another order, SYSCALL not first
        r#"{"ID":"100.000:4","CWD":{"cwd":"/"},"SYSCALL":{"syscall":"x","key":null,"ARGV":[],"ARCH":"x","SYSCALL":"openat","PPID":{"EVENT_ID":"100.000:1"}}}"#.into(),
        r#"{"ID":"100.000:5","SERVICE_START":{"pid":1,"msg":{"unit":"x"}}}"#.into(),
        r#"{"ID":"100.000:6","SYSCALL":"not an object"}"#.into(),
        r#"{"ID":"100.000:7","SYSCALL":{}}"#.into(),
        r#"{"ID":"100.000:8","SYSCALL":{"key":null,"ARGV":[],"ARCH":"x","SYSCALL":"execve"},"EXECVE":{"ARGV":[1,null,"a"]}}"#.into(),
        r#"{"ID":"100.000:9","SYSCALL":{"key":null,"ARGV":[],"ARCH":"x","SYSCALL":"execve"},"EXECVE":{"ARGV":"str"}}"#.into(),
        r#"{"ID":"100.000:10","SYSCALL":{"key":null,"ARGV":[],"ARCH":"x","SYSCALL":"execve"},"PROCTITLE":{"ARGV":["p","q"]}}"#.into(),
        r#"{"ID":"100.000:11","EVENT":{"EventID":1},"SYSCALL":{"key":null}}"#.into(),
        r#"{"ID":5,"SYSCALL":{}}"#.into(),
        r#"{"ID":"","SYSCALL":{"key":null,"ARGV":[],"ARCH":"x","SYSCALL":"execve"},"EXECVE":{"ARGV":["e"]}}"#.into(),
        r#"{"ID":"100.000:12","SYSCALL":{"key":null,"ARGV":[],"ARCH":"x","SYSCALL":"openat","PPID":{"EVENT_ID":"100.000:2"}},"BPRM_FCAPS":{}}"#.into(),
        "".into(), "   ".into(), "[1,2]".into(), "\"s\"".into(), "null".into(), "{".into(), "{\"ID\":\"1\"".into(),
        "not json".into(), "{\"ID\":\"1.0:1\"} trailing".into(),
        "{\"ID\":\"100.000:13\",\"SYSCALL\":{\"key\":null,\"ARGV\":[\"0x0\",".into(),
        // found by review (2026-12-15): text after the object, a cut line followed by the next one, ID twice,
        // an EVENT already there, ID not first, a space before it
        format!("{}GARBAGE", open),
        format!("{}{}", &open[..120], open),
        open.replace("\"PATH\":[{", "\"ID\":\"999.000:7\",\"PATH\":[{"),
        open.replace("\"PATH\":[{", "\"EVENT\":{\"EventID\":5},\"PATH\":[{"),
        open.replace("{\"ID\":\"100.000:3\",", "{").replace("]}", "],\"ID\":\"100.000:3\"}"),
        open.replacen("{", "{ ", 1),
        format!(" {}", open),
        // created files (module 36): a file, a hidden name (DET-117), a directory, read only, a file relative to CWD
        CREATED.into(),
        CREATED.replace("/tmp/amod-none", "/tmp/.amod-none"),
        CREATED.replace("\"SYSCALL\":\"openat\"", "\"SYSCALL\":\"mkdir\"").replace("0o100644", "0o40700"),
        CREATED.replace("0x241", "0x0"),
        CREATED.replace("\"name\":\"/tmp/amod-none\"", "\"name\":\".x/%ff\""),
        // the same with another record, a field twice, spaces, and a key of discovery
        CREATED.replace(",\"CWD\":", ",\"KERN_MODULE\":{\"name\":\"x\"},\"CWD\":"),
        CREATED.replace("\"ARCH\":", "\"key\":\"tactic_cred_access\",\"ARCH\":"),
        CREATED.replace("\"PID\":", "\"key\":\"tactic_cred_access\",\"PID\":"),
        CREATED.replace("\"PID\":", "\"SYSCALL\":\"execve\",\"PID\":"),
        CREATED.replace("\"PID\":", "\"ARGV\":[\"0x0\",\"0x0\",\"0x0\"],\"PID\":"),
        CREATED.replace("\"CWD\":{", "\"CWD\": {"),
        CREATED.replace("tactic_exec_file_drop", "tactic_discovery_policy"),
        // DET-091: a web user, a labelled process, a labelled server's own start, and a web user's open (not EventID 1)
        child.replace("\"UID\":\"root\"", "\"UID\":\"www-data\""),
        child.replace("\"AUID\":\"u\"", "\"AUID\":\"www-data\""),
        child.replace("\"UID\":\"root\"", "\"UID\":\"root\",\"LABELS\":[\"remote_ssh\",\"web_server\"]"),
        child.replace("\"UID\":\"root\"", "\"UID\":\"root\",\"LABELS\":[\"web_server\"]").replace("/usr/bin/bash", "/usr/sbin/nginx"),
        child.replace("\"key\":\"tactic_execution\"", "\"key\":\"tactic_execution_tmp\"").replace("\"UID\":\"root\"", "\"UID\":\"nginx\""),
        open.replace("\"uid\":0", "\"uid\":33,\"UID\":\"www-data\""),
    ];
    // the same lines once more: the second time every reference is in the cache
    v.extend(v.clone());
    let mut out: Vec<Vec<u8>> = v.into_iter().map(String::into_bytes).collect();
    out.push(b"{\"ID\":\"1.0:1\",\"S\":\"\xff\xfe\"}".to_vec()); // invalid UTF-8
    out.push(b"\xff".to_vec());
    out.push(vec![b'['; 10_000]); // deep nesting: serde_json's limit, no stack overflow
    out
}
