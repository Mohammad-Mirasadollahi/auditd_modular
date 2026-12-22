//! What a bash does with its history, from the functions it calls and not from the text of a command: a line that was
//! read and not added to the history (a leading space, HISTIGNORE, `set +o history` in any spelling), entries cleared or
//! deleted, and a shell that ends without saving its lines to the user's history file (HISTFILE unset, `kill -9 $$`) or
//! that saves them to another file (HISTFILE=/dev/null).
//!
//! The functions, all in bash's symbol table (bash 5.3, lab): readline() returns a line; maybe_add_history() decides about
//! it (it is not called while history is off); bash_add_history() adds it; clear_history(), bash_delete_histent(),
//! bash_delete_history_range() and bash_delete_last_history() remove; maybe_save_shell_history() runs when the shell ends or
//! runs `exec`, and history_truncate_file() then names the file. The builtin `read -e` uses readline() too: the place that called
//! it tells the two apart (the return address; learned from the first line of any shell that reaches maybe_add_history()), and
//! until then the order of read_builtin() and decode_prompt_string(), which a prompt calls first. Sources: bash(1), HISTORY
//! https://man7.org/linux/man-pages/man1/bash.1.html, bashhist.c https://git.savannah.gnu.org/cgit/bash.git/tree/bashhist.c.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant, SystemTime};
use crate::trace::Hit;

/// (function, probe arguments with {0} {1} for the registers of the first two arguments, a return probe)
pub(crate) const FUNCTIONS: &[(&str, &str, &str, bool)] = &[
    ("rl", "readline", "line=+0($retval):string", true),
    ("ps", "decode_prompt_string", "", false),
    ("read", "read_builtin", "", false),
    ("may", "maybe_add_history", "line=+0({0}):string", false),
    ("add", "bash_add_history", "line=+0({0}):string", false),
    ("clear", "clear_history", "", false),
    ("del", "bash_delete_histent", "", false),
    ("range", "bash_delete_history_range", "", false),
    ("last", "bash_delete_last_history", "", false),
    ("load", "read_history_range", "file=+0({0}):string", false),
    ("init", "bash_initialize_history", "", false),
    ("save", "maybe_save_shell_history", "", false),
    ("exit", "exit_shell", "", false),
    ("trunc", "history_truncate_file", "file=+0({0}):string", false),
];
/// Without these three nothing can be said about a line
pub(crate) const NEEDED: &[&str] = &["rl", "may", "add"];

/// A decision waits this long for the calls that belong to it
const SETTLE: Duration = Duration::from_secs(1);
/// `history -c` in PROMPT_COMMAND runs at each prompt: told once in this time for a shell
const QUIET: Duration = Duration::from_secs(600);

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Who {
    pub(crate) pid: u32,
    /// "pid=.. ppid=.. ... exe=.."
    pub(crate) text: String,
    /// ~/.bash_history of the account, whatever HOME says
    pub(crate) file: String,
    /// bash with a script or -c: what it reads with `read -e` is no command
    pub(crate) script: bool,
    /// a user of --users: the text of a line may be written
    pub(crate) lines: bool,
}

/// What is asked of the system (another one in the tests)
pub(crate) trait Facts {
    fn who(&mut self, pid: u32) -> Option<Who>;
    /// the program and its start time are still those of the pid
    fn alive(&self, pid: u32) -> bool;
    /// a file that is compared by files.rs: the ~/.bash_history of any login user
    fn watched(&self, file: &[u8]) -> bool;
    fn written_since(&self, pid: u32, file: &str, t: SystemTime) -> bool;
    fn last_line(&self, file: &str) -> Option<Vec<u8>>;
}

struct Pending {
    text: Vec<u8>,
    /// maybe_add_history() was asked about it
    asked: bool,
    at: Instant,
    site: i64,
}

struct Shell {
    who: Who,
    pending: Option<Pending>,
    /// in `read`, as far as known
    reading: bool,
    added: Option<Vec<u8>>,
    /// its start was seen
    known: bool,
    unsaved: usize,
    last_add: SystemTime,
    cleared: Option<Instant>,
    told_clear: Option<Instant>,
    /// entries deleted one by one, told together
    deleted: Option<(Instant, usize)>,
    /// the end: when, and the file it named
    saving: Option<(Instant, Option<Vec<u8>>)>,
    /// exit_shell() was called: with history off it saves nothing
    exiting: bool,
    /// first seen ended: its last calls may still be in the trace buffer
    gone: Option<Instant>,
}

#[derive(Default)]
pub(crate) struct History {
    shells: HashMap<u32, Shell>,
    /// where bash's parser calls readline(), relative to it
    prompts: HashSet<i64>,
}

fn blank(l: &[u8]) -> bool {
    l.iter().all(|c| c.is_ascii_whitespace())
}

fn trim(l: &[u8]) -> &[u8] {
    l.strip_suffix(b"\n").unwrap_or(l)
}

impl Shell {
    fn record(&self, action: &str, more: &str) -> String {
        format!("HISTORY action={} {}{}{}", action, more, if more.is_empty() { "" } else { " " }, self.who.text)
    }

    /// The line that was read: kept, the same as the entry before it (HISTCONTROL=ignoredups, no loss), or left out.
    fn settle(&mut self, f: &dyn Facts) -> Option<String> {
        let p = self.pending.take()?;
        if self.who.script || blank(&p.text) {
            return None;
        }
        let text = trim(&p.text);
        if p.asked {
            let before = match &self.added {
                Some(a) => Some(a.clone()),
                None if self.known => f.last_line(&self.who.file),
                // the watcher started after the shell: the entry before is not known, only a space tells
                None => if text.starts_with(b" ") { None } else { Some(text.to_vec()) },
            };
            if before.as_deref() == Some(text) {
                return None;
            }
        }
        let mut r = self.record("not_kept", if p.asked { "reason=filter" } else { "reason=off" });
        if self.who.lines {
            r.push_str(&format!(" line={}", auditd_modular::audit_text(text)));
        }
        Some(r)
    }

    /// After the end of the shell, or `exec`: were its lines saved?
    fn end(&mut self, file: Option<Vec<u8>>, killed: bool, f: &dyn Facts) -> Option<String> {
        let n = std::mem::take(&mut self.unsaved);
        if n == 0 || self.who.script {
            return None;
        }
        match file {
            Some(x) if x != self.who.file.as_bytes() && !f.watched(&x) => {
                Some(self.record("saved_elsewhere", &format!("lines={} file={}", n, auditd_modular::audit_text(&x))))
            }
            Some(_) => None,
            // HISTFILE unset names no file; HISTFILESIZE unset neither, but then the file was written
            None if f.written_since(self.who.pid, &self.who.file, self.last_add) => None,
            None => Some(self.record("not_saved", &format!("lines={} end={}", n, if killed { "killed" } else { "exit" }))),
        }
    }
}

impl History {
    /// One call of a probed function; the records it completes.
    pub(crate) fn hit(&mut self, h: &Hit, now: Instant, f: &mut dyn Facts) -> Vec<String> {
        let mut out = Vec::new();
        // every bash ends, only those with a history count
        if h.func == "exit" {
            self.shells.get_mut(&h.pid).map(|s| s.exiting = true);
            return out;
        }
        if h.func == "init" {
            // another bash in this process (`exec bash`), or a new one
            if let Some(mut old) = self.shells.remove(&h.pid) {
                let file = old.saving.take().and_then(|s| s.1);
                out.extend(old.settle(f));
                out.extend(old.end(file, true, f));
            }
        }
        let s = match self.shells.entry(h.pid) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                let Some(who) = f.who(h.pid) else { return out };
                e.insert(Shell { who, pending: None, reading: false, added: None, known: h.func == "init", unsaved: 0, last_add: SystemTime::now(),
                                 cleared: None, told_clear: None, deleted: None, saving: None, exiting: false, gone: None })
            }
        };
        match h.func.as_str() {
            "rl" => {
                out.extend(s.settle(f));
                if let Some(t) = h.text.as_ref().filter(|_| !s.reading || self.prompts.contains(&h.site)) {
                    s.pending = Some(Pending { text: t.clone(), asked: false, at: now, site: h.site });
                }
            }
            "ps" => s.reading = false,
            "read" => s.reading = true,
            "may" => {
                if let Some(p) = s.pending.as_ref().filter(|p| !p.asked && p.site != 0 && h.text.as_deref().map(trim) == Some(trim(&p.text))) {
                    self.prompts.insert(p.site);
                }
                // without readline (--noediting) this is the first that is seen of the line; `!!` is expanded here
                if s.pending.as_ref().map_or(false, |p| p.asked) {
                    out.extend(s.settle(f));
                }
                s.pending = h.text.clone().map(|text| Pending { text, asked: true, at: now, site: 0 });
            }
            "add" => {
                s.pending = None;
                s.added = h.text.as_deref().map(|t| trim(t).to_vec());
                s.unsaved += 1;
                s.last_add = h.time;
            }
            "clear" if s.added.is_some() || !s.known => s.cleared = Some(now),
            // `history -c; history -r`: the entries are back, unless some were not in the file yet
            "load" if s.cleared.is_some() && h.text.as_deref() == Some(s.who.file.as_bytes()) && f.written_since(s.who.pid, &s.who.file, s.last_add) => s.cleared = None,
            "del" | "range" | "last" => s.deleted.get_or_insert((now, 0)).1 += 1,
            "save" => {
                out.extend(s.settle(f));
                s.saving = Some((now, None));
            }
            "trunc" => if let Some(x) = &mut s.saving {
                x.1 = h.text.clone();
            },
            _ => {}
        }
        out
    }

    /// Called about once a second: lines that nothing followed, cleared lists, shells that ended.
    pub(crate) fn tick(&mut self, now: Instant, f: &dyn Facts) -> Vec<String> {
        let mut out = Vec::new();
        self.shells.retain(|pid, s| {
            let old = |t: Instant| now.duration_since(t) >= SETTLE;
            if s.pending.as_ref().map_or(false, |p| old(p.at)) {
                out.extend(s.settle(f));
            }
            if !f.alive(*pid) {
                s.gone.get_or_insert(now);
            }
            let alive = s.gone.map_or(true, |t| !old(t));
            if s.deleted.map_or(false, |d| old(d.0) || !alive) {
                let n = s.deleted.take().map_or(0, |d| d.1);
                out.push(s.record("deleted", &format!("calls={}", n)));
            }
            if s.cleared.map_or(false, |t| old(t) || !alive) {
                s.cleared = None;
                if s.told_clear.map_or(true, |t| now.duration_since(t) >= QUIET) {
                    s.told_clear = Some(now);
                    out.push(s.record("cleared", ""));
                }
            }
            if s.saving.as_ref().map_or(false, |x| old(x.0)) {
                let file = s.saving.take().and_then(|x| x.1);
                out.extend(s.end(file, false, f));
            }
            if !alive && s.saving.is_none() {
                out.extend(s.settle(f));
                out.extend(s.end(None, !s.exiting, f));
            }
            alive || s.saving.is_some()
        });
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fake {
        gone: bool,
        written: bool,
        script: bool,
    }
    impl Facts for Fake {
        fn who(&mut self, pid: u32) -> Option<Who> {
            Some(Who { pid, text: format!("pid={}", pid), file: "/h/.bash_history".into(), script: self.script, lines: true })
        }
        fn alive(&self, _: u32) -> bool {
            !self.gone
        }
        fn watched(&self, file: &[u8]) -> bool {
            file == b"/other/.bash_history"
        }
        fn written_since(&self, _: u32, _: &str, _: SystemTime) -> bool {
            self.written
        }
        fn last_line(&self, _: &str) -> Option<Vec<u8>> {
            Some(b"old".to_vec())
        }
    }

    fn run(f: &mut Fake, calls: &[(&str, &str)], end: bool) -> Vec<String> {
        let (mut h, t) = (History::default(), Instant::now());
        let mut out = Vec::new();
        for (func, text) in calls {
            let (func, site) = if *func == "rle" { ("rl", 5) } else { (*func, if *func == "rl" { 9 } else { 0 }) };
            let hit = Hit { pid: 7, func: func.to_string(), site, time: SystemTime::now(), text: (!text.is_empty()).then(|| text.as_bytes().to_vec()) };
            out.extend(h.hit(&hit, t, f));
        }
        f.gone = end;
        out.extend(h.tick(t + SETTLE, f));
        out.extend(h.tick(t + 2 * SETTLE, f));
        out
    }

    #[test]
    fn lines() {
        let kept = [("init", ""), ("rl", "id"), ("may", "id"), ("add", "id")];
        assert!(run(&mut Fake::default(), &kept, false).is_empty());
        // the same again, `!!`, and the last line of the file: nothing is lost
        assert!(run(&mut Fake::default(), &[&kept[..], &[("rl", "!!"), ("may", "id")]].concat(), false).is_empty());
        assert!(run(&mut Fake::default(), &[("init", ""), ("rl", "old"), ("may", "old")], false).is_empty());
        // a filter (a space, HISTIGNORE), told while the shell is open
        assert_eq!(run(&mut Fake::default(), &[("init", ""), ("rl", " x"), ("may", " x")], false), ["HISTORY action=not_kept reason=filter pid=7 line=2078"]);
        // history off: nothing is asked; two lines, the first told when the second comes
        assert_eq!(run(&mut Fake::default(), &[("init", ""), ("rl", "a"), ("rl", "b"), ("rl", "  ")], false).len(), 2);
        // input of a script's `read -e`
        assert!(run(&mut Fake { script: true, ..Default::default() }, &[("rl", "a")], false).is_empty());
        // `read -e` at a prompt, before and after the place of a prompt is known
        assert!(run(&mut Fake::default(), &[("init", ""), ("ps", ""), ("read", ""), ("rle", "secret")], false).is_empty());
        assert!(run(&mut Fake::default(), &[&kept[..], &[("ps", ""), ("read", ""), ("rle", "secret")]].concat(), false).is_empty());
        // `unset PS1; read x </dev/null` hides nothing: the line after it comes from the place of a prompt
        assert_eq!(run(&mut Fake::default(), &[&kept[..], &[("read", ""), ("rl", "hidden")]].concat(), false).len(), 1);
        // --noediting
        assert_eq!(run(&mut Fake::default(), &[("init", ""), ("may", " a\n"), ("may", "b\n"), ("add", "b\n")], false).len(), 1);
    }

    #[test]
    fn list() {
        let one = [("init", ""), ("rl", "id"), ("may", "id"), ("add", "id")];
        assert_eq!(run(&mut Fake::default(), &[&one[..], &[("clear", ""), ("clear", "")]].concat(), false), ["HISTORY action=cleared pid=7"]);
        // PROMPT_COMMAND='history -a; history -c; history -r'
        let prompt = [&one[..], &[("clear", ""), ("load", "/h/.bash_history")]].concat();
        assert!(run(&mut Fake { written: true, ..Default::default() }, &prompt, false).is_empty());
        assert_eq!(run(&mut Fake::default(), &prompt, false).len(), 1); // lines that were in no file yet are gone
        assert_eq!(run(&mut Fake { written: true, ..Default::default() }, &[&one[..], &[("clear", ""), ("load", "/dev/null")]].concat(), false).len(), 1);
        assert_eq!(run(&mut Fake::default(), &[&one[..], &[("del", ""), ("range", "")]].concat(), false), ["HISTORY action=deleted calls=2 pid=7"]);
    }

    #[test]
    fn end() {
        let one = [("init", ""), ("rl", "id"), ("may", "id"), ("add", "id")];
        let with = |more: &[(&'static str, &'static str)]| [&one[..], more].concat();
        assert!(run(&mut Fake::default(), &with(&[("save", ""), ("trunc", "/h/.bash_history")]), true).is_empty());
        assert!(run(&mut Fake::default(), &with(&[("save", ""), ("trunc", "/other/.bash_history")]), true).is_empty());
        assert_eq!(run(&mut Fake::default(), &with(&[("save", ""), ("trunc", "/dev/null")]), true), ["HISTORY action=saved_elsewhere lines=1 file=\"/dev/null\" pid=7"]);
        assert_eq!(run(&mut Fake::default(), &with(&[("save", "")]), true), ["HISTORY action=not_saved lines=1 end=exit pid=7"]);
        assert!(run(&mut Fake { written: true, ..Default::default() }, &with(&[("save", "")]), true).is_empty()); // no HISTFILESIZE
        assert_eq!(run(&mut Fake::default(), &with(&[]), true), ["HISTORY action=not_saved lines=1 end=killed pid=7"]);
        // the last line is read from the trace buffer after the shell was seen to have ended: one record, with every line
        let (mut h, t, mut f) = (History::default(), Instant::now(), Fake::default());
        let hit = |func: &str| Hit { pid: 7, func: func.into(), site: 0, time: SystemTime::now(), text: Some(b"x".to_vec()) };
        h.hit(&hit("init"), t, &mut f);
        h.hit(&hit("add"), t, &mut f);
        f.gone = true;
        assert!(h.tick(t, &f).is_empty());
        h.hit(&hit("add"), t, &mut f);
        assert_eq!(h.tick(t + SETTLE, &f), ["HISTORY action=not_saved lines=2 end=killed pid=7"]);
        assert!(h.tick(t + 2 * SETTLE, &f).is_empty());
        // `set +o history; exit`: bash does not save then
        assert_eq!(run(&mut Fake::default(), &with(&[("exit", "")]), true), ["HISTORY action=not_saved lines=1 end=exit pid=7"]);
        assert!(run(&mut Fake::default(), &[("init", ""), ("exit", "")], true).is_empty());
    }
}
