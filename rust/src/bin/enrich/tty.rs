//! Terminal input (EventID 134): what was typed in an interactive session, from the kernel's TTY audit records
//! (`pam_tty_audit`, `deploy.sh --tty-audit`), as lines, and the lines that keep commands out of the shell history or
//! clear it: DET-095 (T1690 Prevent Command History Logging) and DET-096 (T1070.003 Clear Command History).
//! The shell builtins among them (`unset HISTFILE`, `set +o history`, `history -c`) and a command typed after a space
//! (bash `HISTCONTROL=ignorespace`, the default of Ubuntu's .bashrc) leave no other trace: a builtin makes no system
//! call, and an exec event does not say how the command was typed.
//!
//! Also: the switch of TTY auditing (`CONFIG_CHANGE op=tty_set`, EventID 16). Turning it on, which pam_tty_audit does
//! at every login, is DET-094 (no alert); turning it off for a process that had it is left as DET-078 (T1685.004).
//!
//! Sources: pam_tty_audit(8) https://man7.org/linux/man-pages/man8/pam_tty_audit.8.html, the kernel's TTY audit
//! drivers/tty/tty_audit.c and kernel/audit.c (op=tty_set) https://github.com/torvalds/linux, bash(1)
//! https://man7.org/linux/man-pages/man1/bash.1.html (HISTCONTROL, HISTFILE, history, set -o history), zsh options
//! https://zsh.sourceforge.io/Doc/Release/Options.html, fish(1) https://fishshell.com/docs/current/cmds/fish.html,
//! MITRE T1690 https://attack.mitre.org/techniques/T1690/ and T1070.003 https://attack.mitre.org/techniques/T1070/003/.

use std::sync::OnceLock;
use regex::Regex;
use serde_json::{Map, Value};

pub(crate) const TTY_DET: &str = "DET-094";
pub(crate) const PREVENT_DET: &str = "DET-095";
pub(crate) const CLEAR_DET: &str = "DET-096";
pub(crate) const TAMPER_DET: &str = "DET-078";

/// Programs whose input lines are shell command lines (the TTY record's `comm`).
const SHELLS: &[&str] = &["bash", "sh", "dash", "zsh", "ksh", "ksh93", "mksh", "fish", "ash", "busybox", "yash",
                          "tcsh", "csh", "rbash"];

/// One line of input: the text after the editing keys were applied, and whether keys were used that move the cursor
/// or recall history (then the text may differ from the command the shell ran).
#[derive(Debug, PartialEq)]
pub(crate) struct Line {
    pub(crate) text: String,
    pub(crate) edited: bool,
}

/// Laurel writes the TTY data as text with `%XX` for bytes outside printable ASCII and for `%` and `+`
/// (lab-observed: `%0d` Enter, `%7f` Backspace, `%2b` "+").
pub(crate) fn unescape(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let hex = |c: u8| (c as char).to_digit(16);
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

/// The lines typed, with the editing keys of readline and of the terminal's line mode applied: Backspace (DEL or
/// ^H) removes a character, ^U the line, ^W the word before the cursor, ^C cancels the line (it is not run), Enter
/// (CR or LF) ends it. Escape sequences (arrows, Home, history keys) and other control keys are left out and mark the
/// line as edited; Tab (completion) stays in the text.
pub(crate) fn lines(data: &[u8]) -> Vec<Line> {
    let mut out = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    let mut edited = false;
    let mut i = 0;
    let push = |cur: &mut Vec<u8>, edited: &mut bool, out: &mut Vec<Line>| {
        let text = String::from_utf8_lossy(cur).into_owned();
        if !text.trim().is_empty() {
            out.push(Line { text, edited: *edited });
        }
        cur.clear();
        *edited = false;
    };
    while i < data.len() {
        let c = data[i];
        i += 1;
        match c {
            b'\r' | b'\n' => push(&mut cur, &mut edited, &mut out),
            0x7f | 0x08 => {
                // a whole UTF-8 character
                while let Some(x) = cur.pop() {
                    if x & 0xc0 != 0x80 {
                        break;
                    }
                }
            }
            0x15 => cur.clear(),
            0x17 => {
                while cur.last().map_or(false, |x| x.is_ascii_whitespace()) {
                    cur.pop();
                }
                while cur.last().map_or(false, |x| !x.is_ascii_whitespace()) {
                    cur.pop();
                }
            }
            0x03 => {
                cur.clear();
                edited = false;
            }
            0x1b => {
                edited = true;
                // CSI (ESC [ ... final byte 0x40-0x7e), SS3 (ESC O x), or ESC and one key (Alt+key)
                match data.get(i) {
                    Some(b'[') => {
                        i += 1;
                        while i < data.len() && !(0x40..=0x7e).contains(&data[i]) {
                            i += 1;
                        }
                        i += 1;
                    }
                    Some(b'O') => i += 2,
                    Some(_) => i += 1,
                    None => {}
                }
            }
            b'\t' => cur.push(c),
            0x04 => {} // ^D: end of input on an empty line
            c if c < 0x20 => edited = true,
            c => cur.push(c),
        }
    }
    push(&mut cur, &mut edited, &mut out);
    out
}

struct Pat {
    name: &'static str,
    det: &'static str,
    re: Regex,
}

/// The start of a command or of an assignment word: the line start, a space, or a shell separator.
const W: &str = r#"(?:^|[\s;&|(`])"#;
/// A history file named in a command line.
const HFILE: &str = r#"(?:\.(?:bash|zsh|sh|ksh|mysql|psql|python|node_repl|rediscli)_history|\.lesshst|fish_history|\$\{?HISTFILE\b)"#;

fn pats() -> &'static Vec<Pat> {
    static P: OnceLock<Vec<Pat>> = OnceLock::new();
    P.get_or_init(|| {
        let p = |name, det, re: &str| Pat { name, det, re: Regex::new(re).unwrap() };
        vec![
            // T1690: "Adversaries may clear the history environment variable (unset HISTFILE)", HISTCONTROL
            p("unset_histfile", PREVENT_DET, r"\bunset\s+(?:-v\s+)?(?:[A-Za-z_][A-Za-z0-9_]*\s+)*HISTFILE\b"),
            p("histfile_set", PREVENT_DET, &format!(r"{}(?:export\s+|declare\s+-x\s+|typeset\s+(?:-x\s+)?)?HISTFILE=", W)),
            // bash(1): HISTSIZE "If the value is 0, commands are not saved in the history list"; HISTFILESIZE 0
            // truncates the file to zero size
            p("histsize_zero", PREVENT_DET, &format!(r#"{}(?:export\s+)?HIST(?:FILE)?SIZE=["']?0+["']?(?:[\s;&|)]|$)"#, W)),
            p("histcontrol_set", PREVENT_DET, &format!(r"{}(?:export\s+)?HIST(?:CONTROL|IGNORE)=", W)),
            p("history_off", PREVENT_DET, r"\bset\s+(?:[-+][A-Za-z]+\s+)*\+o\s+history\b|\bshopt\b[^;&|]*\s-[a-z]*u[^;&|]*\bhistory\b"),
            // the shell ends without saving its history list
            p("kill_shell", PREVENT_DET, r"\bkill\s+(?:-9|-KILL|-SIGKILL|-s\s+(?:9|KILL|SIGKILL)|-n\s+9)\s+(?:\$\$|\$\{\$\}|\$BASHPID\b|\$\{BASHPID\})"),
            p("shell_without_history", PREVENT_DET, r"\bbash\b[^;&|]*\s\+o\s+history\b|\bfish\b[^;&|]*\s(?:-P|--private)\b"),
            // zsh option names ignore case and underscores
            p("zsh_history_option", PREVENT_DET, r"(?i)\bsetopt\b[^;&|]*\bhist_*ignore_*space\b|\bfc\s+-p\b"),
            p("tool_history_off", PREVENT_DET, &format!(r"{}(?:export\s+)?(?:MYSQL_HISTFILE|PSQL_HISTORY|NODE_REPL_HISTORY|REDISCLI_HISTFILE|LESSHISTFILE|PYTHON_HISTORY)=", W)),
            // T1070.003: "manually clearing the history (history -c)", "rm ~/.bash_history"
            p("history_clear", CLEAR_DET, r"\bhistory\s+(?:-[A-Za-z]*\s+)*-[A-Za-z]*c"),
            p("history_delete", CLEAR_DET, r"\bhistory\s+(?:-[A-Za-z]*\s+)*-d\b"),
        ]
    })
}

fn wipe_res() -> &'static (Regex, Regex, Regex) {
    static R: OnceLock<(Regex, Regex, Regex)> = OnceLock::new();
    R.get_or_init(|| (
        Regex::new(HFILE).unwrap(),
        Regex::new(r"\b(?:rm|shred|truncate|unlink|srm|wipe|ln)\b|\b(?:cp|mv|dd)\b.*/dev/(?:null|zero)").unwrap(),
        Regex::new(&format!(r#">\s*["']?[^\s;&|]*{}"#, HFILE)).unwrap(),
    ))
}

/// The history-hiding and history-clearing patterns found in one line: (pattern, DET).
pub(crate) fn findings(text: &str, shell: bool) -> Vec<(&'static str, &'static str)> {
    let mut f = Vec::new();
    if !shell {
        return f;
    }
    // bash(1) HISTCONTROL "ignorespace": "lines which begin with a space character are not saved in the history
    // list"; zsh HIST_IGNORE_SPACE likewise
    if text.starts_with(' ') && !text.trim().is_empty() {
        f.push(("leading_space", PREVENT_DET));
    }
    for p in pats() {
        if p.re.is_match(text) {
            f.push((p.name, p.det));
        }
    }
    let (hf, cmd, redir) = wipe_res();
    if text.split(|c| c == ';' || c == '&' || c == '|').any(|seg| hf.is_match(seg) && (cmd.is_match(seg) || redir.is_match(seg))) {
        f.push(("history_file_wipe", CLEAR_DET));
    }
    f
}

/// EVENT.Terminal of an event with TTY records, and the DETs it adds (DET-095, DET-096); None without TTY data.
pub(crate) fn terminal_event(ev: &Map<String, Value>, mitre_of: impl Fn(&str) -> Vec<String>) -> Option<(Map<String, Value>, Vec<&'static str>)> {
    if ev.get("TTY").is_none() {
        return shell_line_event(ev, mitre_of);
    }
    let recs: Vec<&Map<String, Value>> = match ev.get("TTY")? {
        Value::Array(a) => a.iter().filter_map(|r| r.as_object()).collect(),
        Value::Object(o) => vec![o],
        _ => return None,
    };
    let first = recs.first()?;
    let comm = first.get("comm").and_then(|v| v.as_str()).unwrap_or("");
    let mut all = Vec::new();
    for r in &recs {
        if let Some(Value::String(s)) = r.get("data") {
            all.extend(lines(&unescape(s)));
        }
    }
    let mut o = Map::new();
    o.insert("Source".into(), Value::from("tty_audit"));
    for (k, f) in [("Program", "comm"), ("ProcessId", "pid"), ("Session", "ses"), ("User", "UID"), ("LoginUser", "AUID")] {
        if let Some(v) = first.get(f) {
            o.insert(k.into(), v.clone());
        }
    }
    let dets = analyze(&mut o, all, SHELLS.contains(&comm), mitre_of);
    Some((o, dets))
}

/// Lines, EditedLines and HistoryEvasion of EVENT.Terminal, and the DETs the findings add.
fn analyze(o: &mut Map<String, Value>, ls: Vec<Line>, shell: bool, mitre_of: impl Fn(&str) -> Vec<String>) -> Vec<&'static str> {
    let mut text_lines = Vec::new();
    let mut edited = Vec::new();
    let mut found = Vec::new();
    let mut dets: Vec<&'static str> = Vec::new();
    for l in ls {
        for (name, det) in findings(&l.text, shell) {
            let mut f = Map::new();
            f.insert("Pattern".into(), Value::from(name));
            f.insert("Line".into(), Value::from(l.text.clone()));
            f.insert("DET".into(), Value::from(det));
            f.insert("MITRE".into(), Value::from(mitre_of(det)));
            found.push(Value::Object(f));
            if !dets.contains(&det) {
                dets.push(det);
            }
        }
        if l.edited {
            edited.push(Value::from(text_lines.len()));
        }
        text_lines.push(Value::from(l.text));
    }
    o.insert("Lines".into(), Value::Array(text_lines));
    if !edited.is_empty() {
        o.insert("EditedLines".into(), Value::Array(edited));
    }
    if !found.is_empty() {
        o.insert("HistoryEvasion".into(), Value::Array(found));
    }
    dets.sort();
    dets
}

/// The text of a shell watcher's line record (`auditd-modular-shellwatch LINE pid=.. ... line=..`).
pub(crate) const SHELLWATCH_LINE: &str = "auditd-modular-shellwatch LINE ";

/// The fields of a watcher's USER text: `key=value`, the value as audit writes untrusted text (`"text"` when it is
/// printable without a space, else hex), or a plain number or word.
pub(crate) fn user_fields(msg: &str) -> Vec<(&str, Vec<u8>)> {
    let hexval = |v: &str| -> Option<Vec<u8>> {
        if v.is_empty() || v.len() % 2 != 0 || !v.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        (0..v.len()).step_by(2).map(|i| u8::from_str_radix(&v[i..i + 2], 16).ok()).collect()
    };
    msg.split(' ').filter_map(|t| t.split_once('=')).map(|(k, v)| {
        let val = if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
            v[1..v.len() - 1].as_bytes().to_vec()
        } else if k == "line" || k == "comm" || k == "exe" || k == "user" || k == "login_user" || k == "file" || k == "target" {
            hexval(v).unwrap_or_else(|| v.as_bytes().to_vec())
        } else {
            v.as_bytes().to_vec()
        };
        (k, val)
    }).collect()
}

/// EVENT.Terminal of a shell watcher's line record (`deploy.sh --tty-audit`: the line bash's readline returned, as
/// soon as Enter was pressed). The line is final (editing keys applied); pasted text may hold several lines.
fn shell_line_event(ev: &Map<String, Value>, mitre_of: impl Fn(&str) -> Vec<String>) -> Option<(Map<String, Value>, Vec<&'static str>)> {
    let msg = ev.get("USER")?.as_object()?.get("msg")?.as_str()?;
    let f = user_fields(msg.strip_prefix(SHELLWATCH_LINE)?);
    let get = |k: &str| f.iter().find(|x| x.0 == k).map(|x| String::from_utf8_lossy(&x.1).into_owned());
    let num = |k: &str| get(k).and_then(|v| v.parse::<i64>().ok()).map(Value::from).or_else(|| get(k).map(Value::from));
    let line = get("line")?;
    let comm = get("comm").unwrap_or_default();
    let mut o = Map::new();
    o.insert("Source".into(), Value::from("shellwatch"));
    o.insert("Program".into(), Value::from(comm.clone()));
    for (k, n) in [("ProcessId", "pid"), ("Session", "ses")] {
        if let Some(v) = num(n) {
            o.insert(k.into(), v);
        }
    }
    for (k, n) in [("User", "user"), ("LoginUser", "login_user"), ("Terminal", "tty"), ("Exe", "exe")] {
        if let Some(v) = get(n) {
            o.insert(k.into(), Value::from(v));
        }
    }
    let ls = line.split('\n').filter(|l| !l.trim().is_empty()).map(|l| Line { text: l.to_string(), edited: false }).collect();
    // the watcher probes bash only; comm may be another name of it (rbash, sh as a link to bash)
    let dets = analyze(&mut o, ls, true, mitre_of);
    Some((o, dets))
}

/// A `CONFIG_CHANGE op=tty_set` record: Some(true) when it turned TTY auditing on, Some(false) when it turned it off
/// (or left it off); None for other changes.
pub(crate) fn tty_set(ev: &Map<String, Value>) -> Option<bool> {
    let recs: Vec<&Map<String, Value>> = match ev.get("CONFIG_CHANGE")? {
        Value::Array(a) => a.iter().filter_map(|r| r.as_object()).collect(),
        Value::Object(o) => vec![o],
        _ => return None,
    };
    let r = recs.into_iter().find(|r| r.get("op").and_then(|v| v.as_str()) == Some("tty_set"))?;
    let n = |k: &str| match r.get(k) {
        Some(Value::Number(x)) => x.as_i64(),
        Some(Value::String(s)) => s.parse().ok(),
        _ => None,
    };
    Some(n("new-enabled")? != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn texts(d: &[u8]) -> Vec<String> {
        lines(d).into_iter().map(|l| l.text).collect()
    }

    #[test]
    fn unescape_laurel() {
        assert_eq!(unescape(" echo a%0dset %2bo history%0d"), b" echo a\rset +o history\r");
        assert_eq!(unescape("100%25"), b"100%");
        assert_eq!(unescape("%e2%82%ac%0d"), "€\r".as_bytes());
        assert_eq!(unescape("bad %zz and %4"), b"bad %zz and %4");
        assert_eq!(unescape("%"), b"%");
    }

    #[test]
    fn editing_keys() {
        assert_eq!(texts(b"ls /nonexist-ab\x7f\x7fcd\r"), vec!["ls /nonexist-cd"]);
        assert_eq!(texts(b"rm -rf /\x15id\r"), vec!["id"]);
        assert_eq!(texts(b"echo one two\x17three\r"), vec!["echo one three"]);
        assert_eq!(texts(b"echo one  \x17x\r"), vec!["echo x"]);
        assert_eq!(texts(b"secret\x03 id\r\r\r"), vec![" id"]);
        assert_eq!(texts("é\x7fa\r".as_bytes()), vec!["a"]);
        assert_eq!(texts(b"ls /et\tc\r\x04"), vec!["ls /et\tc"]);
        let l = lines(b"\x1b[Aecho x\x1b[D\x1bOH\r ok\r");
        assert_eq!(l, vec![Line { text: "echo x".into(), edited: true }, Line { text: " ok".into(), edited: false }]);
        assert_eq!(texts(b"unfinished"), vec!["unfinished"]);
        assert!(lines(b"\r\n   \r").is_empty());
    }

    fn names(t: &str) -> Vec<&'static str> {
        findings(t, true).into_iter().map(|x| x.0).collect()
    }

    #[test]
    fn patterns() {
        assert_eq!(names(" echo hidden"), vec!["leading_space"]);
        assert_eq!(names("echo shown"), Vec::<&str>::new());
        assert_eq!(names("unset HISTFILE"), vec!["unset_histfile"]);
        assert_eq!(names("unset -v PS1 HISTFILE"), vec!["unset_histfile"]);
        assert_eq!(names("export HISTFILE=/dev/null"), vec!["histfile_set"]);
        assert_eq!(names("HISTFILE= bash"), vec!["histfile_set"]);
        assert_eq!(names("HISTSIZE=0"), vec!["histsize_zero"]);
        assert_eq!(names("export HISTFILESIZE='0'; id"), vec!["histsize_zero"]);
        assert_eq!(names("HISTSIZE=1000"), Vec::<&str>::new());
        assert_eq!(names("HISTCONTROL=ignorespace"), vec!["histcontrol_set"]);
        assert_eq!(names("export HISTIGNORE='*'"), vec!["histcontrol_set"]);
        assert_eq!(names("set +o history"), vec!["history_off"]);
        assert_eq!(names("shopt -uo history"), vec!["history_off"]);
        assert_eq!(names("set -o history"), Vec::<&str>::new());
        assert_eq!(names("kill -9 $$"), vec!["kill_shell"]);
        assert_eq!(names("kill -s KILL $BASHPID"), vec!["kill_shell"]);
        assert_eq!(names("kill -9 1234"), Vec::<&str>::new());
        assert_eq!(names("bash +o history"), vec!["shell_without_history"]);
        assert_eq!(names("fish --private"), vec!["shell_without_history"]);
        assert_eq!(names("setopt HIST_IGNORE_SPACE"), vec!["zsh_history_option"]);
        assert_eq!(names("setopt histignorespace"), vec!["zsh_history_option"]);
        assert_eq!(names("fc -p /dev/null"), vec!["zsh_history_option"]);
        assert_eq!(names("export MYSQL_HISTFILE=/dev/null"), vec!["tool_history_off"]);
        assert_eq!(names("LESSHISTFILE=- less x"), vec!["tool_history_off"]);
        assert_eq!(names("history -c"), vec!["history_clear"]);
        assert_eq!(names("history -cw"), vec!["history_clear"]);
        assert_eq!(names("history -d 42"), vec!["history_delete"]);
        assert_eq!(names("history 10"), Vec::<&str>::new());
        assert_eq!(names("rm -f ~/.bash_history"), vec!["history_file_wipe"]);
        assert_eq!(names("ln -sf /dev/null ~/.bash_history"), vec!["history_file_wipe"]);
        assert_eq!(names("> ~/.bash_history"), vec!["history_file_wipe"]);
        assert_eq!(names("cat /dev/null > $HISTFILE"), vec!["history_file_wipe"]);
        assert_eq!(names("cp /dev/null .zsh_history"), vec!["history_file_wipe"]);
        assert_eq!(names("shred -u ~/.local/share/fish/fish_history"), vec!["history_file_wipe"]);
        assert_eq!(names("cat ~/.bash_history | grep ssh"), Vec::<&str>::new());
        assert_eq!(names("grep x ~/.bash_history; rm /tmp/a"), Vec::<&str>::new());
        assert_eq!(names(" unset HISTFILE"), vec!["leading_space", "unset_histfile"]);
        // not a shell (an editor, a password prompt with echo): lines only
        assert!(findings(" unset HISTFILE", false).is_empty());
    }

    #[test]
    fn terminal_object() {
        let ev = json!({"TTY": [{"pid": 7, "ses": 1, "comm": "bash", "UID": "root", "AUID": "alice",
                                 "data": " echo hidden%0did%0dunset HISTFILE%0dhistory -c%0d%1b[Aid%0dexit%0d"}]});
        let ev = ev.as_object().unwrap();
        let (o, dets) = terminal_event(ev, |d| if d == PREVENT_DET { vec!["T1690".into()] } else { vec!["T1070.003".into()] }).unwrap();
        assert_eq!(dets, vec![PREVENT_DET, CLEAR_DET]);
        assert_eq!(o["Program"], "bash");
        assert_eq!(o["Source"], "tty_audit");
        assert_eq!(o["LoginUser"], "alice");
        assert_eq!(o["Lines"], json!([" echo hidden", "id", "unset HISTFILE", "history -c", "id", "exit"]));
        assert_eq!(o["EditedLines"], json!([4]));
        let h = o["HistoryEvasion"].as_array().unwrap();
        assert_eq!(h.len(), 3);
        assert_eq!(h[0], json!({"Pattern": "leading_space", "Line": " echo hidden", "DET": "DET-095", "MITRE": ["T1690"]}));
        assert_eq!(h[2]["MITRE"], json!(["T1070.003"]));
        // an editor: lines, no findings, no DET
        let ev = json!({"TTY": {"comm": "vim", "data": "i unset HISTFILE%1b:wq%0d"}});
        let (o, dets) = terminal_event(ev.as_object().unwrap(), |_| vec![]).unwrap();
        assert!(dets.is_empty() && o.get("HistoryEvasion").is_none());
        assert!(terminal_event(json!({"SYSCALL": {}}).as_object().unwrap(), |_| vec![]).is_none());
    }

    #[test]
    fn shell_watcher_line() {
        let hex = |s: &str| s.bytes().map(|b| format!("{:02X}", b)).collect::<String>();
        let msg = format!("auditd-modular-shellwatch LINE pid=42 ppid=7 uid=0 auid=1000 ses=3 tty=pts/1 user=\"root\" login_user=\"alice\" comm=\"bash\" exe=\"/usr/bin/bash\" line={}", hex(" history -c"));
        let ev = json!({"USER": {"pid": 9, "msg": msg}});
        let (o, dets) = terminal_event(ev.as_object().unwrap(), |_| vec!["T".into()]).unwrap();
        assert_eq!(dets, vec![PREVENT_DET, CLEAR_DET]);
        assert_eq!(o["Source"], "shellwatch");
        assert_eq!(o["ProcessId"], 42);
        assert_eq!(o["LoginUser"], "alice");
        assert_eq!(o["Terminal"], "pts/1");
        assert_eq!(o["Lines"], json!([" history -c"]));
        // pasted text: two lines; a quoted value without spaces
        let msg = format!("auditd-modular-shellwatch LINE pid=1 comm=\"bash\" line={}", hex("id\nunset HISTFILE"));
        let (o, dets) = terminal_event(json!({"USER": {"msg": msg}}).as_object().unwrap(), |_| vec![]).unwrap();
        assert_eq!(o["Lines"], json!(["id", "unset HISTFILE"]));
        assert_eq!(dets, vec![PREVENT_DET]);
        let msg = "auditd-modular-shellwatch LINE pid=1 comm=\"bash\" line=\"id\"";
        let (o, dets) = terminal_event(json!({"USER": {"msg": msg}}).as_object().unwrap(), |_| vec![]).unwrap();
        assert_eq!(o["Lines"], json!(["id"]));
        assert!(dets.is_empty());
        // the watcher's own state, and other USER records: none
        assert!(terminal_event(json!({"USER": {"msg": "auditd-modular-shellwatch INFO started"}}).as_object().unwrap(), |_| vec![]).is_none());
        assert!(terminal_event(json!({"USER": {"msg": "auditd-modular-dnswatch QUERY pid=1"}}).as_object().unwrap(), |_| vec![]).is_none());
    }

    #[test]
    fn tty_set_records() {
        let on = json!({"CONFIG_CHANGE": [{"op": "tty_set", "old-enabled": 0, "new-enabled": 1, "res": 1}]});
        let off = json!({"CONFIG_CHANGE": [{"op": "tty_set", "old-enabled": 1, "new-enabled": "0", "res": 1}]});
        let other = json!({"CONFIG_CHANGE": [{"op": "add_rule", "res": 1}]});
        assert_eq!(tty_set(on.as_object().unwrap()), Some(true));
        assert_eq!(tty_set(off.as_object().unwrap()), Some(false));
        assert_eq!(tty_set(other.as_object().unwrap()), None);
        assert_eq!(tty_set(json!({"SYSCALL": {}}).as_object().unwrap()), None);
    }
}
