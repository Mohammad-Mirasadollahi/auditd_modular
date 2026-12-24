//! What a process runs: its program file, or the script, inline code or standard input that an interpreter runs. Used by the
//! enricher (argument lists of exec events) and by the process list watcher (/proc/PID/cmdline).

pub const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "fish", "csh", "tcsh", "rbash", "yash"];
/// Interpreters that run a program read from standard input when they get none as an argument
pub const INTERPRETERS: &[&str] = &["python", "perl", "ruby", "php", "node", "lua"];

/// "vim.basic" -> "vim", "python3.14" -> "python", "nc.openbsd" -> "nc", "ksh93" -> "ksh".
pub fn stem(name: &str) -> &str {
    let s = name.split('.').next().unwrap_or(name);
    let s = s.trim_end_matches(|c: char| c.is_ascii_digit());
    if s.is_empty() { name } else { s }
}

pub fn base(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// What a process runs: its program file, or the script that an interpreter reads (DET-129).
#[derive(Clone, Debug, PartialEq)]
pub struct Ran {
    pub exe: String,
    /// the program or script; the interpreter for text from the command line or standard input
    pub path: String,
    /// "file", "script", "inline" (python -c), "stdin"
    pub kind: &'static str,
    pub cmd: String,
    /// ID of its exec event ("" when not known)
    pub id: String,
}

/// `argv` decoded, `cwd` the directory a relative script name starts from (if known).
pub fn ran(exe: &str, argv: &[String], cwd: Option<&[u8]>, id: &str) -> Ran {
    let (path, kind) = runs(exe, argv.iter().map(|a| a.as_str()), cwd);
    // argv.join(" "), at most 512 bytes of it: nothing of a longer command line is copied or kept
    let mut cmd = String::new();
    for part in argv.iter().enumerate().flat_map(|(i, a)| [if i > 0 { " " } else { "" }, a.as_str()]) {
        let cut = (0..=part.len().min(512 - cmd.len())).rev().find(|n| part.is_char_boundary(*n)).unwrap_or(0);
        cmd.push_str(&part[..cut]);
        if cut < part.len() {
            break;
        }
    }
    Ran { exe: exe.to_string(), path, kind, cmd, id: id.to_string() }
}

/// What a program runs: `path` and `kind` of Ran. No more of the arguments are taken than are needed.
pub fn runs<A: AsRef<[u8]>>(exe: &str, mut argv: impl Iterator<Item = A>, cwd: Option<&[u8]>) -> (String, &'static str) {
    let first = argv.next();
    let first = first.as_ref().map_or("".into(), |a| String::from_utf8_lossy(a.as_ref()));
    let name = program(exe, &first);
    let shell = SHELLS.contains(&name);
    if shell || INTERPRETERS.contains(&name) {
        match program_in(name, argv) {
            Program::File(f) => {
                // a longer one is no path (open(2), ENAMETOOLONG), and what a process runs is remembered: with arguments of 128 kB, 4 500 starts
                // filled the memory that the enricher may have
                let f = &f.as_ref()[..f.as_ref().len().min(libc::PATH_MAX as usize)];
                let path = match cwd {
                    Some(d) if !f.starts_with(b"/") => String::from_utf8_lossy(&normalize_path(&[d, b"/", f].concat())).into_owned(),
                    _ => String::from_utf8_lossy(f).into_owned(),
                };
                return (path, "script");
            }
            // `sh -c` and an interactive shell are everywhere: the shell itself counts
            Program::Text if !shell => return (exe.into(), "inline"),
            Program::Stdin if !shell => return (exe.into(), "stdin"),
            _ => {}
        }
    }
    (exe.into(), "file")
}

/// The name of the program: that of the file the kernel ran; for a program with many names in one file (busybox), the
/// name it was called by.
pub fn program<'a>(exe: &'a str, argv0: &'a str) -> &'a str {
    let e = stem(base(exe));
    if matches!(e, "busybox" | "toybox" | "coreutils" | "lvm" | "kmod" | "xtables-nft-multi") && !argv0.is_empty() { stem(base(argv0).trim_start_matches('-')) } else { e }
}

/// What a program does depends on its arguments: a shell, an interpreter, or a program with many names that can be one.
pub fn by_arguments(exe: &str) -> bool {
    let e = stem(base(exe));
    SHELLS.contains(&e) || INTERPRETERS.contains(&e) || matches!(e, "busybox" | "toybox")
}

/// How an interpreter got its program.
#[derive(Debug, PartialEq)]
pub enum Program<A> {
    /// -c, -e, -m: in the arguments
    Text,
    File(A),
    /// from standard input: a pipe or a terminal
    Stdin,
}

pub fn program_of<'a>(name: &str, args: &'a [String]) -> Program<&'a str> {
    program_in(name, args.iter().map(|a| a.as_str()))
}

/// `args`: those behind the name it was called by. They are taken one by one, up to the program.
pub fn program_in<A: AsRef<[u8]>>(name: &str, mut args: impl Iterator<Item = A>) -> Program<A> {
    let shell = SHELLS.contains(&name);
    let text: &[u8] = match name {
        _ if shell => b"c",
        "python" => b"cm",
        "perl" | "ruby" | "lua" => b"eE",
        "php" => b"r",
        _ => b"ep",
    };
    while let Some(arg) = args.next() {
        let a = arg.as_ref();
        if a == b"-" {
            return Program::Stdin;
        } else if a == b"--" {
            return args.next().map_or(Program::Stdin, Program::File);
        } else if let Some(long) = a.strip_prefix(b"--") {
            // the options of bash with a value
            if shell && matches!(long, b"rcfile" | b"init-file") {
                args.next();
            }
        } else if a.len() > 1 && (a[0] == b'-' || shell && a[0] == b'+') {
            let f = &a[1..];
            if f.iter().any(|c| text.contains(c)) {
                return Program::Text;
            }
            if shell && f.contains(&b's') {
                return Program::Stdin;
            }
            if shell && matches!(f.last(), Some(b'o' | b'O')) {
                args.next();
            }
        } else if matches!(a, b"/dev/stdin" | b"/proc/self/fd/0" | b"/dev/fd/0") {
            return Program::Stdin;
        } else {
            return Program::File(arg);
        }
    }
    Program::Stdin
}

/// Absolute path without "." and ".." parts (no symlink resolution), as bytes: Laurel's names are decoded first.
pub fn normalize_path(p: &[u8]) -> Vec<u8> {
    let mut parts: Vec<&[u8]> = Vec::new();
    for c in p.split(|&b| b == b'/') {
        match c {
            b"" | b"." => {}
            b".." => {
                parts.pop();
            }
            x => parts.push(x),
        }
    }
    let mut out = Vec::with_capacity(p.len() + 1);
    for x in &parts {
        out.push(b'/');
        out.extend_from_slice(x);
    }
    if out.is_empty() {
        out.push(b'/');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_start_of_the_command_line() {
        let cmd = |argv: &[String]| ran("/usr/bin/x", argv, None, "").cmd;
        for n in [0, 1, 500, 508, 509, 510, 511, 512, 513, 9000] {
            for argv in [vec!["x".repeat(n)], vec!["é".repeat(n)], vec!["a".into(), "x".repeat(n), "é".into(), "é".repeat(n)], vec![String::new(); n],
                         vec!["x".repeat(n), String::new(), "y".into()]] {
                let all = argv.join(" ");
                let cut = (0..=all.len().min(512)).rev().find(|i| all.is_char_boundary(*i)).unwrap();
                assert_eq!(cmd(&argv), all[..cut]);
            }
        }
        assert_eq!(cmd(&["a".into(), "b c".into()]), "a b c");
        assert!(ran("/usr/bin/x", &["x".repeat(100_000)], None, "").cmd.capacity() < 1100);
        for cwd in [None, Some(&b"/srv"[..])] {
            for name in ["/tmp/", "tmp/", "\u{e9}"] {
                let r = ran("/usr/bin/python3", &["python3".into(), name.to_string() + &"x".repeat(100_000)], cwd, "");
                assert!(r.kind == "script" && r.path.contains(name) && (4000..4200).contains(&r.path.len()), "{}", r.path.len());
            }
        }
    }
}
