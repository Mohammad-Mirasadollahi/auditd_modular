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
    let name = program(exe, argv.first().map_or("", |s| s.as_str()));
    let args = argv.get(1..).unwrap_or(&[]);
    let (mut path, mut kind) = (exe.to_string(), "file");
    let shell = SHELLS.contains(&name);
    if shell || INTERPRETERS.contains(&name) {
        match program_of(name, args) {
            Program::File(f) => {
                kind = "script";
                path = match cwd {
                    Some(d) if !f.starts_with('/') => String::from_utf8_lossy(&normalize_path(&[d, b"/", f.as_bytes()].concat())).into_owned(),
                    _ => f.to_string(),
                };
            }
            // `sh -c` and an interactive shell are everywhere: the shell itself counts
            Program::Text if !shell => kind = "inline",
            Program::Stdin if !shell => kind = "stdin",
            _ => {}
        }
    }
    let mut cmd = argv.join(" ");
    if cmd.len() > 512 {
        let cut = (0..=512).rev().find(|i| cmd.is_char_boundary(*i)).unwrap_or(0);
        cmd.truncate(cut);
    }
    Ran { exe: exe.to_string(), path, kind, cmd, id: id.to_string() }
}

/// The name of the program: that of the file the kernel ran; for a program with many names in one file (busybox), the
/// name it was called by.
pub fn program<'a>(exe: &'a str, argv0: &'a str) -> &'a str {
    let e = stem(base(exe));
    if matches!(e, "busybox" | "toybox" | "coreutils" | "lvm" | "kmod" | "xtables-nft-multi") && !argv0.is_empty() { stem(base(argv0).trim_start_matches('-')) } else { e }
}

/// How an interpreter got its program.
#[derive(Debug, PartialEq)]
pub enum Program<'a> {
    /// -c, -e, -m: in the arguments
    Text,
    File(&'a str),
    /// from standard input: a pipe or a terminal
    Stdin,
}

pub fn program_of<'a>(name: &str, args: &'a [String]) -> Program<'a> {
    let shell = SHELLS.contains(&name);
    let text = match name {
        _ if shell => "c",
        "python" => "cm",
        "perl" | "ruby" | "lua" => "eE",
        "php" => "r",
        _ => "ep",
    };
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-" {
            return Program::Stdin;
        } else if a == "--" {
            return args.get(i + 1).map_or(Program::Stdin, |f| Program::File(f));
        } else if let Some(long) = a.strip_prefix("--") {
            // the options of bash with a value
            i += if shell && matches!(long, "rcfile" | "init-file") { 2 } else { 1 };
        } else if a.len() > 1 && (a.starts_with('-') || (shell && a.starts_with('+'))) {
            let f = &a[1..];
            if f.contains(|c| text.contains(c)) {
                return Program::Text;
            }
            if shell && f.contains('s') {
                return Program::Stdin;
            }
            i += if shell && (f.ends_with('o') || f.ends_with('O')) { 2 } else { 1 };
        } else if a == "/dev/stdin" || a == "/proc/self/fd/0" || a == "/dev/fd/0" {
            return Program::Stdin;
        } else {
            return Program::File(a);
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
