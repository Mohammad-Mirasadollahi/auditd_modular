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
    /// an option loads other code beside the script (node -r)
    pub preload: bool,
    pub cmd: String,
    /// ID of its exec event ("" when not known)
    pub id: String,
}

/// `argv` decoded, `cwd` the directory a relative script name starts from (if known).
pub fn ran(exe: &str, argv: &[String], cwd: Option<&[u8]>, id: &str) -> Ran {
    let (path, kind, preload) = runs(exe, argv.iter().map(|a| a.as_str()), cwd);
    // argv.join(" "), at most 512 bytes of it: nothing of a longer command line is copied or kept
    let mut cmd = String::new();
    for part in argv.iter().enumerate().flat_map(|(i, a)| [if i > 0 { " " } else { "" }, a.as_str()]) {
        let cut = (0..=part.len().min(512 - cmd.len())).rev().find(|n| part.is_char_boundary(*n)).unwrap_or(0);
        cmd.push_str(&part[..cut]);
        if cut < part.len() {
            break;
        }
    }
    Ran { exe: exe.to_string(), path, kind, preload, cmd, id: id.to_string() }
}

/// What a program runs: `path`, `kind` and `preload` of Ran. No more of the arguments are taken than are needed.
pub fn runs<A: Word>(exe: &str, mut argv: impl Iterator<Item = A>, cwd: Option<&[u8]>) -> (String, &'static str, bool) {
    let first = argv.next();
    let first = first.as_ref().map_or("".into(), |a| String::from_utf8_lossy(a.as_ref()));
    let name = program(exe, &first);
    let shell = SHELLS.contains(&name);
    if shell || INTERPRETERS.contains(&name) {
        let script = |f: &[u8], cwd: Option<&[u8]>, preload: bool| {
            // a longer one is no path (open(2), ENAMETOOLONG), and what a process runs is remembered: with arguments of 128 kB, 4 500 starts
            // filled the memory that the enricher may have
            let f = &f[..f.len().min(libc::PATH_MAX as usize)];
            (String::from_utf8_lossy(&absolute(f, cwd)).into_owned(), "script", preload)
        };
        match program_in(name, argv) {
            Program::File(f) => return script(f.as_ref(), cwd, false),
            Program::Preload(f) => return script(f.as_ref(), cwd, true),
            // (as in starts.rs)
            Program::Elsewhere(f) => return script(&[b".../", f.as_ref()].concat(), None, false),
            Program::NotKnown => return script(NOT_KNOWN, cwd, false),
            // `sh -c` and an interactive shell are everywhere: the shell itself counts
            Program::Text(_) if !shell => return (exe.into(), "inline", false),
            Program::Stdin if !shell => return (exe.into(), "stdin", false),
            _ => {}
        }
    }
    (exe.into(), "file", false)
}

/// The path of a file by its name in the directory `cwd` (when that is known). Behind a name ".." says nothing before someone has looked where that
/// one leads: such a path stays as it is, and no package has one like that.
pub(crate) fn absolute(name: &[u8], cwd: Option<&[u8]>) -> Vec<u8> {
    let Some(d) = cwd.filter(|_| !name.starts_with(b"/")) else { return name.to_vec() };
    let path = [d, b"/", name].concat();
    let mut parts = name.split(|b| *b == b'/').filter(|p| !p.is_empty() && *p != b".").skip_while(|p| *p == b"..");
    if parts.any(|p| p == b"..") { path } else { normalize_path(&path) }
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
    /// -c, -e, -m: the argument that is or names it
    Text(Option<A>),
    File(A),
    /// a script, and an option loads other code beside it, or says where from: `node -r x.js script`, `perl -I DIR -MNAME script`
    Preload(A),
    /// a script whose name does not start from the directory of the process: PATH is asked (perl -S), or it is another directory (ruby -C)
    Elsewhere(A),
    /// from standard input: a pipe or a terminal
    Stdin,
    /// the arguments were not read as far as that
    NotKnown,
}

/// An argument. The value of an option can be the end of one (`-fFILE`).
pub trait Word: AsRef<[u8]> {
    fn behind(self, at: usize) -> Self;
}

impl Word for &str {
    fn behind(self, at: usize) -> Self {
        self.get(at..).unwrap_or("")
    }
}

impl Word for &[u8] {
    fn behind(self, at: usize) -> Self {
        &self[at..]
    }
}

impl Word for Vec<u8> {
    fn behind(mut self, at: usize) -> Self {
        self.drain(..at);
        self
    }
}

pub fn program_of<'a>(name: &str, args: &'a [String]) -> Program<&'a str> {
    program_in(name, args.iter().map(|a| a.as_str()))
}

/// An argument that nobody knows, and none of those behind it
pub const NOT_KNOWN: &[u8] = b"...";

/// `args`: those behind the name it was called by. They are taken one by one, up to the program. When they are not known to the end, NOT_KNOWN has to
/// come as often as it is asked for: an option can have a value, and one word of bash many.
///
/// The value of an option is not the script, and no letter in it is an option: `python3 -X /usr/bin/lsb_release x.py` runs x.py. So the options are
/// read as the source of each interpreter reads them. A line that it refuses runs nothing: there any answer will do.
pub fn program_in<A: Word>(name: &str, args: impl Iterator<Item = A>) -> Program<A> {
    match name {
        "python" => by_letters(name, &PYTHON, args),
        "perl" => by_letters(name, &PERL, args),
        "ruby" => by_letters(name, &RUBY, args),
        "php" => by_letters(name, &PHP, args),
        "lua" => by_letters(name, &LUA, args),
        "fish" => by_letters(name, &FISH, args),
        "node" => node(args),
        _ => shell(name, args),
    }
}

/// Options that are letters behind one dash, more than one in a word, or names behind two.
struct Options {
    /// these have a value: the rest of the word, or the next word when there is no rest
    value: &'static [u8],
    /// the same, and it is the program
    code: &'static [u8],
    /// the rest of the word is their value, if there is one
    rest: &'static [u8],
    /// their value is code, or where code comes from, beside the script (Program::Preload)
    loads: &'static [u8],
    /// commands are read from standard input, also when there is a script
    talks: &'static [u8],
    /// names with a value, behind "=" or in the next word, and the letter that does the same
    names: &'static [(&'static str, u8)],
}

/// https://docs.python.org/3/using/cmdline.html, https://github.com/python/cpython/blob/v3.14.0/Python/getopt.c;
/// -Q: https://docs.python.org/2.7/using/cmdline.html. (-W can name a class of a module, but not where that one is)
const PYTHON: Options = Options { value: b"WXQ", code: b"cm", rest: b"", loads: b"X", talks: b"i", names: &[("check-hash-based-pycs", b'W')] };

/// https://perldoc.perl.org/perlrun, https://github.com/Perl/perl5/blob/v5.40.1/perl.c (S_parse_body, Perl_moreswitches). -M and -m have the next
/// word since 5.39.8, an older one refuses them without a rest. -d: https://perldoc.perl.org/perldebug
const PERL: Options = Options { value: b"IMm", code: b"eE", rest: b"x", loads: b"IMm", talks: b"d", names: &[] };

/// https://docs.ruby-lang.org/en/3.4/ruby/options_md.html, https://github.com/ruby/ruby/blob/v3_4_1/ruby.c (proc_options, proc_long_options)
const RUBY: Options = Options {
    value: b"rICXE",
    code: b"e",
    rest: b"iFx",
    loads: b"rI",
    talks: b"",
    names: &[("enable", b'E'), ("disable", b'E'), ("encoding", b'E'), ("internal-encoding", b'E'), ("external-encoding", b'E'),
             ("source-encoding", b'E'), ("parser", b'E'), ("dump", b'E'), ("backtrace-limit", b'E'), ("crash-report", b'E')],
};

/// https://www.php.net/manual/en/features.commandline.options.php, https://github.com/php/php-src/blob/php-8.5.0/main/getopt.c,
/// https://github.com/php/php-src/blob/php-8.5.0/sapi/cli/php_cli.c. -z up to 8.4
const PHP: Options = Options {
    value: b"cdtzSfF",
    code: b"rBRE",
    rest: b"",
    loads: b"cdz",
    talks: b"a",
    names: &[("file", b'f'), ("process-file", b'F'), ("run", b'r'), ("process-begin", b'B'), ("process-code", b'R'), ("process-end", b'E'),
             ("php-ini", b'c'), ("define", b'd'), ("docroot", b't'), ("server", b'S'), ("zend-extension", b'z'), ("rf", b't'), ("rfunction", b't'),
             ("rc", b't'), ("rclass", b't'), ("re", b't'), ("rextension", b't'), ("rz", b't'), ("rzendextension", b't'), ("ri", b't'),
             ("rextinfo", b't'), ("repeat", b't')],
};
/// Settings that name code or where it is. https://www.php.net/manual/en/ini.core.php, https://www.php.net/manual/en/opcache.configuration.php,
/// https://www.php.net/manual/en/ffi.configuration.php
const PHP_CODE: &[&str] = &["auto_prepend_file", "auto_append_file", "include_path", "extension", "extension_dir", "zend_extension", "opcache.preload",
                            "opcache.file_cache", "ffi.preload"];

/// https://www.lua.org/manual/5.4/manual.html#7, https://www.lua.org/source/5.4/lua.c.html (collectargs, handle_script)
const LUA: Options = Options { value: b"l", code: b"e", rest: b"", loads: b"l", talks: b"i", names: &[] };

/// https://fishshell.com/docs/current/cmds/fish.html, https://github.com/fish-shell/fish-shell/blob/4.2.1/src/bin/fish.rs (fish_parse_opt). The
/// beginning of a name is enough
const FISH: Options = Options {
    value: b"CpdfDo",
    code: b"c",
    rest: b"",
    loads: b"C",
    talks: b"",
    names: &[("command", b'c'), ("init-command", b'C'), ("profile", b'p'), ("profile-startup", b'p'), ("debug", b'd'), ("debug-output", b'o'),
             ("debug-stack-frames", b'D'), ("features", b'f')],
};

/// Standard input by a path
fn is_stdin(path: &[u8]) -> bool {
    matches!(path, b"/dev/stdin" | b"/proc/self/fd/0" | b"/dev/fd/0")
}

/// A word that is longer than a path is cut (cmdline.rs): nobody knows the letters behind that.
fn cut(word: &[u8]) -> bool {
    word.len() > libc::PATH_MAX as usize
}

/// Whether the value of an option brings code, of those whose value does not always.
fn brings(name: &str, letter: u8, value: &[u8]) -> bool {
    match (name, letter) {
        // where the compiled code of modules is
        ("python", _) => value.starts_with(b"pycache_prefix="),
        // the host's own configuration
        ("php", b'c') => !value.starts_with(b"/") || !normalize_path(value).starts_with(b"/etc/"),
        // (more than one line is as many settings)
        ("php", b'd') => value.split(|c| matches!(c, b'\n' | b'\r')).any(|l| {
            let key = l.split(|c| *c == b'=').next().unwrap_or(l).trim_ascii();
            PHP_CODE.iter().any(|k| key.eq_ignore_ascii_case(k.as_bytes()))
        }),
        _ => true,
    }
}

fn by_letters<A: Word>(name: &str, o: &Options, mut args: impl Iterator<Item = A>) -> Program<A> {
    let (perl, ruby, php) = (name == "perl", name == "ruby", name == "php");
    // where a relative name does not start from the directory of the process: a bare one (perl -S), each (ruby -C, -S)
    let (mut asks, mut moved) = (false, false);
    let (mut talks, mut preload) = (false, false);
    // php: of -f and of -S
    let (mut file, mut address) = (None, None);
    // the word in front of the script is "--"
    let mut dashes = false;
    let script = 'words: loop {
        let Some(arg) = args.next() else { break None };
        let a = arg.as_ref();
        if a.len() < 2 || a[0] != b'-' {
            break Some(arg);
        }
        dashes = a == b"--";
        if dashes {
            break args.next();
        }
        // the letter that has a value, and whether that is in the same word: there it begins at `at`
        let mut at = 1;
        let (letter, here) = loop {
            let Some(&c) = a.get(at) else {
                if cut(a) {
                    return Program::NotKnown;
                }
                continue 'words;
            };
            at += 1;
            let rest = &a[at..];
            match c {
                // `-w-` is `-w --`
                b'-' if perl && rest.first().is_some_and(|c| c.is_ascii_whitespace()) || rest.is_empty() && !php => break 'words args.next(),
                b'-' if at == 2 || ruby || name == "python" => {
                    let end = rest.iter().position(|c| *c == b'=');
                    let n = &rest[..end.unwrap_or(rest.len())];
                    talks |= php && n == b"interactive";
                    let whole = o.names.iter().find(|o| o.0.as_bytes() == n);
                    let Some(n) = whole.or_else(|| o.names.iter().find(|o| name == "fish" && o.0.as_bytes().starts_with(n))) else { continue 'words };
                    at = end.map_or(a.len(), |e| at + e + 1);
                    break (n.1, end.is_some());
                }
                _ if o.value.contains(&c) || o.code.contains(&c) => {
                    at += (php && rest.starts_with(b"=")) as usize;
                    break (c, !rest.is_empty());
                }
                _ if o.rest.contains(&c) => {
                    // (perl opens the script before it goes to the directory)
                    moved |= ruby && c == b'x' && !rest.is_empty();
                    continue 'words;
                }
                // a module, not the debugger
                b'd' if perl && [&b":"[..], b"=", b"t:", b"t="].iter().any(|s| rest.starts_with(s)) => {
                    preload = true;
                    continue 'words;
                }
                _ if o.talks.contains(&c) => talks = true,
                b'S' if perl => asks = true,
                b'S' if ruby => moved = true,
                // the value of these ends at a blank, and behind " -" come more letters
                b'C' | b'F' | b'i' if perl => {
                    // a pattern is put into the program as it stands
                    preload |= c == b'F';
                    at += rest.iter().position(|c| c.is_ascii_whitespace()).unwrap_or(rest.len());
                }
                b' ' if perl => {
                    let blanks = rest.iter().take_while(|c| **c == b' ').count();
                    if rest.get(blanks) != Some(&b'-') {
                        continue 'words;
                    }
                    at += blanks + 1;
                }
                b'D' if perl => at += rest.iter().take_while(|c| c.is_ascii_alphanumeric() || **c == b'_').count(),
                b'V' if perl && rest.starts_with(b":") => continue 'words,
                b'W' if ruby && rest.starts_with(b":") => continue 'words,
                b'K' if ruby => at += 1,
                _ => {}
            }
        };
        if !here && cut(a) {
            return Program::NotKnown;
        }
        let value = if here { Some(arg.behind(at)) } else { args.next() };
        if o.code.contains(&letter) {
            return Program::Text(value);
        }
        dashes = !here && value.as_ref().is_some_and(|v| v.as_ref() == b"--");
        preload |= o.loads.contains(&letter) && value.as_ref().is_some_and(|v| brings(name, letter, v.as_ref()));
        match letter {
            b'f' | b'F' if php => file = value,
            b'S' if php => address = value,
            b'C' | b'X' if ruby => moved = true,
            _ => {}
        }
    };
    let script = match script {
        _ if talks => None,
        s if !php => s,
        // a web server: its script, or what it serves, and for that stands the address
        s if address.is_some() => s.or(address),
        // code can follow a file, and it is the code that runs then: `php -f FILE -r CODE`
        Some(s) if file.is_some() && s.as_ref() == NOT_KNOWN => Some(s),
        // behind "--" are the arguments of a program from standard input
        s => file.or(s.filter(|_| !dashes)),
    };
    let Some(s) = script else { return Program::Stdin };
    match s.as_ref() {
        b"-" if !(php || name == "fish" || name == "lua" && dashes) => Program::Stdin,
        b"" if ruby => Program::Stdin,
        f if is_stdin(f) => Program::Stdin,
        NOT_KNOWN => Program::NotKnown,
        f if asks && !f.contains(&b'/') || moved && !f.starts_with(b"/") => Program::Elsewhere(s),
        _ if preload => Program::Preload(s),
        _ => Program::File(s),
    }
}

/// The options of node with a value: those of src/node_options.cc whose field is no `bool`, in 18.20.8, 20.19.0, 22.22.1, 24.12.0 and main of
/// December 2026. The options of V8 have theirs behind "=", and so has --config-file.
/// https://nodejs.org/api/cli.html, https://github.com/nodejs/node/blob/v22.22.1/src/node_options.cc, node_options-inl.h (Parse)
const NODE: &[&str] = &[
    "allow-env", "allow-fs-read", "allow-fs-write", "bench-gc", "bench-isolation", "bench-name-pattern", "bench-reporter", "bench-reporter-destination",
    "bench-samples", "bench-warmup", "build-sea", "build-snapshot-config", "conditions", "cpu-prof-dir", "cpu-prof-interval", "cpu-prof-name",
    "debug-port", "diagnostic-dir", "disable-proto", "disable-warning", "dns-result-order", "env-file", "env-file-if-exists", "experimental-config-file",
    "experimental-default-type", "experimental-loader", "experimental-package-map", "experimental-policy", "experimental-sea-config",
    "experimental-test-isolation", "experimental-test-repeat", "experimental-test-tag-filter", "heap-prof-dir", "heap-prof-interval", "heap-prof-name",
    "heapsnapshot-near-heap-limit", "heapsnapshot-signal", "icu-data-dir", "import", "input-type", "inspect-port", "inspect-publish-uid", "loader",
    "localstorage-file", "max-http-header-size", "max-old-space-size-percentage", "network-family-autoselection-attempt-timeout", "openssl-config",
    "policy-integrity", "process-timeout", "redirect-warnings", "report-dir", "report-directory", "report-filename", "report-signal", "require",
    "secure-heap", "secure-heap-min", "security-revert", "security-reverts", "snapshot-blob", "stack-trace-limit", "test-concurrency",
    "test-coverage-branches", "test-coverage-exclude", "test-coverage-functions", "test-coverage-include", "test-coverage-lines", "test-global-setup",
    "test-isolation", "test-name-pattern", "test-random-seed", "test-reporter", "test-reporter-destination", "test-rerun-failures", "test-shard",
    "test-skip-pattern", "test-timeout", "title", "tls-cipher-list", "tls-groups", "tls-keylog", "trace-event-categories", "trace-event-file-pattern",
    "trace-require-module", "unhandled-rejections", "use-largepages", "v8-pool-size", "vfs-load", "watch-kill-signal", "watch-path",
];

/// Those that load code beside the script, run others than that one, or name a file that can say so.
const NODE_LOADS: &[&str] = &[
    "bench", "bench-reporter", "build-sea", "build-snapshot-config", "config-file", "env-file", "env-file-if-exists", "experimental-config-file",
    "experimental-default-config-file", "experimental-loader", "experimental-package-map", "experimental-policy", "experimental-sea-config", "import", "loader",
    "openssl-config", "require", "snapshot-blob", "test", "test-global-setup", "test-reporter", "vfs-load",
];

fn node<A: Word>(args: impl Iterator<Item = A>) -> Program<A> {
    let mut args = args.peekable();
    let mut preload = false;
    let script = loop {
        let Some(arg) = args.next() else { break None };
        let a = arg.as_ref();
        if a.len() < 2 || a[0] != b'-' {
            break Some(arg);
        }
        if a == b"--" {
            break args.next();
        }
        let value = a.iter().position(|c| *c == b'=').filter(|_| a[1] == b'-');
        // "_" is "-" in a name
        let name: Vec<u8> = a[..value.unwrap_or(a.len())].iter().map(|c| if *c == b'_' { b'-' } else { *c }).collect();
        let of = |list: &[&str]| name.strip_prefix(b"--").is_some_and(|n| list.iter().any(|o| o.as_bytes() == n));
        preload |= name == b"-r" || of(NODE_LOADS);
        match &name[..] {
            // (--run: a script of package.json)
            b"-e" | b"--eval" | b"-pe" | b"--run" => return Program::Text(if let Some(at) = value { Some(arg.behind(at + 1)) } else { args.next() }),
            // it only prints when an option comes next
            b"-p" | b"--print" => {
                if let Some(code) = args.next_if(|n| n.as_ref().first().is_some_and(|c| *c != b'-')) {
                    return Program::Text(Some(code));
                }
            }
            n if value.is_none() && (matches!(n, b"-r" | b"-C") || of(NODE)) => {
                args.next();
            }
            _ => {}
        }
    };
    match script {
        Some(s) if s.as_ref() == NOT_KNOWN => Program::NotKnown,
        Some(s) if !matches!(s.as_ref(), b"" | b"-") && !is_stdin(s.as_ref()) => if preload { Program::Preload(s) } else { Program::File(s) },
        _ => Program::Stdin,
    }
}

/// The options of bash with a name, behind one dash or two. They stand in front of the letters.
const BASH: &[&str] = &["debug", "debugger", "dump-po-strings", "dump-strings", "help", "init-file", "login", "noediting", "noprofile", "norc", "posix",
                        "pretty-print", "protected", "rcfile", "restricted", "verbose", "version", "wordexp"];

/// `-o stdin`, `--no-stdin`: an option with a name. Of yash the beginning of a name is enough.
fn named(n: &[u8], mut on: bool, yash: bool, text: &mut bool, stdin: &mut bool) {
    let n: Vec<u8> = n.iter().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_lowercase()).collect();
    let n = n.strip_prefix(b"no").map_or(&n[..], |n| {
        on = !on;
        n
    });
    let begins = |o: &[u8]| yash && !n.is_empty() && o.starts_with(n);
    if matches!(n, b"stdin" | b"shinstdin") || begins(b"stdin") {
        *stdin = on;
    } else if begins(b"cmdline") {
        *text = on;
    }
}

/// A shell: "-" switches letters on and "+" off, and the text of -c is the first word behind all options.
/// - bash: https://man7.org/linux/man-pages/man1/bash.1.html, https://git.savannah.gnu.org/cgit/bash.git/tree/shell.c?h=bash-5.3 (parse_shell_options)
/// - dash: https://man7.org/linux/man-pages/man1/dash.1.html, https://git.kernel.org/pub/scm/utils/dash/dash.git/tree/src/options.c?h=v0.5.12
/// - sh: https://pubs.opengroup.org/onlinepubs/9799919799/utilities/sh.html. That of busybox 1.37.0 was only tried out
/// - zsh: https://zsh.sourceforge.io/Doc/Release/Invocation.html, https://github.com/zsh-users/zsh/blob/zsh-5.9/Src/init.c (parseopts)
/// - mksh: http://www.mirbsd.org/htman/i386/man1/mksh.htm, https://github.com/MirBSD/mksh/blob/master/misc.c (parse_args)
/// - ksh93: https://github.com/ksh93/ksh/blob/v1.0.10/src/cmd/ksh93/sh.1, https://github.com/ksh93/ksh/blob/v1.0.10/src/cmd/ksh93/sh/args.c
/// - tcsh: https://man.archlinux.org/man/tcsh.1.en, https://github.com/tcsh-org/tcsh/blob/TCSH6_24_13/sh.c
/// - yash: https://magicant.github.io/yash/doc/invoke.html, https://github.com/magicant/yash/blob/2.55/option.c
fn shell<A: Word>(name: &str, mut args: impl Iterator<Item = A>) -> Program<A> {
    let (dash, ksh, csh) = (matches!(name, "dash" | "sh" | "ash"), matches!(name, "ksh" | "mksh"), matches!(name, "csh" | "tcsh"));
    let (bash, zsh, yash) = (matches!(name, "bash" | "rbash"), name == "zsh", name == "yash");
    let (mut text, mut stdin) = (false, false);
    // bash reads this file before the script when it is asked to talk
    let (mut rcfile, mut asked) = (false, false);
    // (a file with the name sh can be a bash)
    let mut names = bash || name == "sh";
    let script = loop {
        let Some(arg) = args.next() else { break None };
        let a = arg.as_ref();
        let on = a.first() == Some(&b'-');
        match a {
            // csh takes them for files, and yash the "+"
            b"-" | b"--" if !csh => break args.next(),
            b"+" if zsh || ksh => break args.next(),
            b"+-" if zsh => break args.next(),
            b"+" if !csh && !yash => continue,
            [b'-', _, ..] => {}
            [b'+', _, ..] if !csh => {}
            _ => break Some(arg),
        }
        if names {
            let n = &a[if a[1] == b'-' { 2 } else { 1 }..];
            names = on && BASH.iter().any(|b| b.as_bytes() == n);
            if names {
                if matches!(n, b"rcfile" | b"init-file") {
                    args.next();
                    rcfile = bash;
                }
                continue;
            }
        }
        if a[1] == b'-' || a[1] == a[0] {
            let n = &a[2..];
            if zsh && n == b"emulate" || yash && on && !n.is_empty() && [&b"rcfile"[..], b"profile"].iter().any(|o| o.starts_with(n)) {
                args.next();
            } else {
                named(n, on, yash, &mut text, &mut stdin);
            }
            continue;
        }
        let (mut at, mut last) = (1, false);
        while let Some(&c) = a.get(at) {
            at += 1;
            match c {
                b'c' if csh => return Program::Text(args.next()),
                // these know no off
                b'c' => text = on || bash || dash || zsh,
                b's' | b'i' | b't' if csh => stdin = true,
                b's' => stdin = on || bash || matches!(name, "sh" | "ash"),
                b'i' => asked = true,
                // no option comes behind this word
                b'b' => last = zsh || csh,
                b'-' if zsh => last = true,
                // each has a word of its own, and behind it come more letters
                b'o' | b'O' if bash => drop(args.next()),
                // the same, but for these the name can stand in the word
                b'o' if !csh => {
                    let here = !dash && at < a.len();
                    let next = if here { None } else { args.next() };
                    named(next.as_ref().map_or(&a[at..], |n| n.as_ref()), on, yash, &mut text, &mut stdin);
                    if here {
                        break;
                    }
                }
                b'T' if name == "mksh" => {
                    if at == a.len() {
                        args.next();
                    }
                    break;
                }
                _ => {}
            }
        }
        if cut(a) {
            return Program::NotKnown;
        }
        if last {
            break args.next();
        }
    };
    match script {
        // dash reads it after the text
        _ if stdin && (!text || matches!(name, "dash" | "sh")) => Program::Stdin,
        s if text => Program::Text(s),
        Some(s) if s.as_ref() == NOT_KNOWN => Program::NotKnown,
        Some(s) if !is_stdin(s.as_ref()) => if rcfile && asked { Program::Preload(s) } else { Program::File(s) },
        _ => Program::Stdin,
    }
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

    /// `lines`: words, "~" is a blank in one, and behind "=>" what runs. The same for text and for bytes.
    fn runs_as(name: &str, lines: &[&str]) {
        fn say<A: Word>(p: Program<A>) -> String {
            let word = |a: A| String::from_utf8(a.as_ref().to_vec()).unwrap();
            match p {
                Program::Text(a) => format!("text {}", a.map_or("-".into(), word)),
                Program::File(a) => format!("file {}", word(a)),
                Program::Preload(a) => format!("preload {}", word(a)),
                Program::Elsewhere(a) => format!("elsewhere {}", word(a)),
                Program::Stdin => "stdin".into(),
                Program::NotKnown => "not known".into(),
            }
        }
        for line in lines {
            let (args, runs) = line.split_once("=>").unwrap();
            let args: Vec<String> = args.split(' ').filter(|a| !a.is_empty()).map(|a| a.replace('~', " ")).collect();
            assert_eq!(say(program_of(name, &args)), runs.trim(), "{} {}", name, line);
            assert_eq!(say(program_in(name, args.iter().map(|a| a.as_bytes().to_vec()))), runs.trim(), "{} {}", name, line);
        }
    }

    /// The interpreters themselves did the same with these lines, as far as they take them: python 3.14.4, perl 5.40.1, ruby 3.3.8, php 8.5.4, lua 5.4.8, node 22.22.1.
    #[test]
    fn the_script_behind_the_options_of_an_interpreter() {
        runs_as("python", &[
            "x.py => file x.py", "=> stdin", "- x.py => stdin", "-- x.py => file x.py", "-- - => stdin", "-u /dev/stdin => stdin",
            "-X /usr/bin/a x.py => file x.py", "-X/usr/bin/a x.py => file x.py", "-BX /usr/bin/a x.py => file x.py", "-W ignore /usr/bin/a => file /usr/bin/a",
            "-Wc x.py => file x.py", "-Xc x.py => file x.py", "-IW c x.py => file x.py", "-X x.py => stdin", "-W -c x.py => file x.py",
            "--check-hash-based-pycs always x.py => file x.py", "-B-check-hash-based-pycs always x.py => file x.py",
            "-X pycache_prefix=/tmp/a x.py => preload x.py", "-BXpycache_prefix=/tmp/a x.py => preload x.py", "-X importtime x.py => file x.py", "-W ignore::a.B x.py => file x.py",
            "-c CODE x.py => text CODE", "-cCODE x.py => text CODE", "-Bc CODE => text CODE", "-W ignore -c CODE => text CODE", "-m mod x.py => text mod", "-Bmm => text m",
            "-i x.py => stdin", "-Bi -X dev x.py => stdin", "-ic CODE => text CODE",
        ]);
        runs_as("python", &["-Q new x.py => file x.py", "-Qnew x.py => file x.py"]); // Python 2
        runs_as("perl", &[
            "x.pl => file x.pl", "=> stdin", "- x.pl => stdin", "-- x.pl => file x.pl", "-- - => stdin", "-w- x.pl => file x.pl", "-w~- x.pl => file x.pl",
            "-I /usr/bin/a x.pl => preload x.pl", "-I/usr/bin/a x.pl => preload x.pl", "-wI /usr/bin/a x.pl => preload x.pl", "-Ie x.pl => preload x.pl", "-w~-I /usr/bin/a x.pl => preload x.pl",
            "-M strict x.pl => preload x.pl", "-Mstrict x.pl => preload x.pl", "-M strict;#/../usr/bin/a x.pl => preload x.pl", "-Mre x.pl => preload x.pl", "-mre x.pl => preload x.pl",
            "-i.e x.pl => file x.pl", "-ie x.pl => file x.pl", "-Fe x.pl => preload x.pl", "-CS x.pl => file x.pl", "-0xe x.pl => file x.pl", "-0777 x.pl => file x.pl",
            "-De x.pl => file x.pl", "-d:Peek x.pl => preload x.pl", "-x/ x.pl => file x.pl", "-x x.pl => file x.pl",
            "-e CODE x.pl => text CODE", "-eCODE => text CODE", "-lne CODE => text CODE", "-0777e CODE => text CODE", "-l012E CODE => text CODE", "-i~-e CODE => text CODE",
            "-d x.pl => stdin", "-wd x.pl => stdin", "-dt x.pl => stdin",
            "-w -I /usr/bin/a -Mstrict -e CODE x.pl => text CODE", "-F: x.pl => preload x.pl", "-S -Mstrict ./x.pl => preload ./x.pl", "-Mstrict => stdin",
            "-S x.pl => elsewhere x.pl", "-wS -I a x.pl => elsewhere x.pl", "-S ./x.pl => file ./x.pl", "-S /usr/bin/a => file /usr/bin/a",
        ]);
        runs_as("ruby", &[
            "x.rb => file x.rb", "=> stdin", "- x.rb => stdin", "-- x.rb => file x.rb", "-w- x.rb => file x.rb",
            "-E UTF-8 x.rb => file x.rb", "-EUTF-8 x.rb => file x.rb", "-r set x.rb => preload x.rb", "-rset x.rb => preload x.rb", "-I /usr/bin/a x.rb => preload x.rb",
            "-wI /usr/bin/a x.rb => preload x.rb", "-ie x.rb => file x.rb", "-Fe x.rb => file x.rb", "-Ke x.rb => file x.rb", "-KuI /usr/bin/a x.rb => preload x.rb",
            "-W:no-deprecated x.rb => file x.rb", "--encoding utf-8 x.rb => file x.rb", "--encoding=utf-8 x.rb => file x.rb", "-w-encoding utf-8 x.rb => file x.rb",
            "--disable gems x.rb => file x.rb", "--disable=gems x.rb => file x.rb", "--disable-gems x.rb => file x.rb", "--external-encoding utf-8 x.rb => file x.rb",
            "--backtrace-limit 5 x.rb => file x.rb", "--yjit x.rb => file x.rb",
            "-e CODE x.rb => text CODE", "-eCODE => text CODE", "-ne CODE => text CODE", "-W1e CODE => text CODE", "-0777e CODE => text CODE", "-Kue CODE => text CODE",
            "-C /usr/bin x.rb => elsewhere x.rb", "-C/usr/bin x.rb => elsewhere x.rb", "-X /usr/bin x.rb => elsewhere x.rb", "-x/usr/bin x.rb => elsewhere x.rb",
            "-C /usr/bin /usr/bin/a => file /usr/bin/a", "-x x.rb => file x.rb", "-S x.rb => elsewhere x.rb", "-S a/x.rb => elsewhere a/x.rb",
        ]);
        runs_as("php", &[
            "x.php => file x.php", "=> stdin", "-n x.php => file x.php", "- x.php => file -", "-- x.php => stdin", "-n -- x.php => stdin",
            "-d a=1 x.php => file x.php", "-da=1 x.php => file x.php", "-d=a=1 x.php => file x.php", "-nd /usr/bin/a x.php => file x.php", "-d -- x.php => stdin",
            "-c /usr/bin/a x.php => preload x.php", "-c /etc/php/8.5/cli x.php => file x.php", "-c /etc/../tmp/a.ini x.php => preload x.php", "-c etc/a.ini x.php => preload x.php",
            "-d auto_prepend_file=/tmp/a x.php => preload x.php", "-dauto_prepend_file=/tmp/a x.php => preload x.php", "-d a=1\nAuto_Append_File~=/tmp/a x.php => preload x.php",
            "-d extension=a -d a=1 x.php => preload x.php", "-d a=auto_prepend_file x.php => file x.php", "-d include_path=/tmp -f x.php /usr/bin/a => preload x.php", "--rf strlen x.php => file x.php",
            "-t /usr/bin x.php => file x.php", "--define a=1 x.php => file x.php",
            "--php-ini=/usr/bin/a x.php => preload x.php", "--repeat 1 x.php => file x.php",
            "-f x.php /usr/bin/a => file x.php", "-fx.php /usr/bin/a => file x.php", "-f=x.php => file x.php", "--file x.php => file x.php", "--file=x.php => file x.php",
            "-F x.php => file x.php", "-r CODE x.php => text CODE", "-rCODE => text CODE", "-r=CODE => text CODE", "-nr CODE => text CODE", "--run CODE => text CODE",
            "--run=CODE => text CODE", "-R CODE => text CODE", "-B CODE x.php => text CODE", "-E CODE => text CODE", "-f /usr/bin/a -r CODE => text CODE",
            "-a x.php => stdin", "--interactive x.php => stdin", "-S 0:80 x.php => file x.php", "-S 0:80 -t /srv => file 0:80",
        ]);
        runs_as("php", &["-z /usr/bin/a x.php => preload x.php"]); // up to 8.4
        runs_as("lua", &[
            "x.lua => file x.lua", "=> stdin", "- x.lua => stdin", "-- x.lua => file x.lua", "-- - => file -", "-l string x.lua => preload x.lua", "-lstring x.lua => preload x.lua",
            "-E x.lua => file x.lua", "-W -v x.lua => file x.lua", "-e CODE x.lua => text CODE", "-eCODE => text CODE", "-i x.lua => stdin",
        ]);
        runs_as("node", &[
            "x.js => file x.js", "=> stdin", "- x.js => stdin", "-- x.js => file x.js", "-- - => stdin", "-i => stdin",
            "-r fs x.js => preload x.js", "--require /usr/bin/a x.js => preload x.js", "--require=fs x.js => preload x.js", "--import /usr/bin/a x.js => preload x.js",
            "-C /usr/bin/a x.js => file x.js", "--title /usr/bin/a x.js => file x.js", "--max_http_header_size 9000 x.js => file x.js", "--stack-trace-limit=5 x.js => file x.js",
            "--no-warnings x.js => file x.js", "--expose-gc x.js => file x.js", "--stack-size=900 x.js => file x.js", "-c x.js => file x.js",
            "-e CODE x.js => text CODE", "--eval CODE => text CODE", "--eval=CODE => text CODE", "-pe CODE => text CODE", "-p CODE => text CODE", "--print CODE => text CODE",
            "--print -r fs x.js => preload x.js", "--no-warnings -e CODE => text CODE",
            "--env-file /usr/bin/a x.js => preload x.js", "--env_file=/usr/bin/a x.js => preload x.js", "--experimental-loader /usr/bin/a x.js => preload x.js",
            "--experimental-default-config-file x.js => preload x.js", "--config-file x.js => preload x.js", "--config-file=/usr/bin/a x.js => preload x.js",
            "--test x.js => preload x.js", "--run CODE x.js => text CODE", "-r fs - x.js => stdin",
        ]);
    }

    /// And so did bash 5.3.9, dash 0.5.12, busybox 1.37.0, zsh 5.9, mksh 59c, ksh93u+m 1.0.10, fish 4.2.1, tcsh 6.24.13, yash 2.55.
    #[test]
    fn the_script_behind_the_options_of_a_shell() {
        for name in ["bash", "dash", "sh", "ash", "zsh", "mksh", "ksh", "yash"] {
            runs_as(name, &["x.sh => file x.sh", "=> stdin", "-e x.sh => file x.sh", "-- x.sh => file x.sh", "- x.sh => file x.sh", "-o errexit x.sh => file x.sh",
                            "-eo errexit x.sh => file x.sh", "+o errexit x.sh => file x.sh", "-c CODE x.sh => text CODE", "-ec CODE => text CODE", "-c -e CODE => text CODE",
                            "-co errexit CODE => text CODE", "-s x.sh => stdin", "-es x.sh => stdin", "/dev/stdin => stdin", "-e => stdin"]);
        }
        for name in ["bash", "dash", "sh", "ash"] {
            runs_as(name, &["-oo errexit nounset x.sh => file x.sh", "-ooe errexit nounset x.sh => file x.sh", "-oc errexit CODE => text CODE", "+c CODE => text CODE", "+ x.sh => file x.sh"]);
        }
        for name in ["zsh", "mksh", "ksh", "yash"] {
            runs_as(name, &["-oerrexit x.sh => file x.sh", "-eoerrexit x.sh => file x.sh", "+s x.sh => file x.sh"]);
        }
        for name in ["bash", "ash", "zsh", "mksh", "ksh"] {
            runs_as(name, &["-sc CODE => text CODE"]);
        }
        for name in ["bash", "sh"] {
            runs_as(name, &["--rcfile /usr/bin/a x.sh => file x.sh", "-rcfile /usr/bin/a x.sh => file x.sh", "--init-file /usr/bin/a x.sh => file x.sh", "-norc x.sh => file x.sh",
                            "--norc --noprofile -e x.sh => file x.sh", "+s x.sh => stdin"]);
        }
        runs_as("bash", &["-O extglob x.sh => file x.sh", "+O extglob x.sh => file x.sh", "-oO errexit extglob x.sh => file x.sh", "--rcfile /usr/bin/a -i x.sh => preload x.sh", "--init-file /usr/bin/a -ei x.sh => preload x.sh",
                          "-i x.sh => file x.sh", "--rcfile /usr/bin/a -ic CODE => text CODE"]);
        runs_as("dash", &["-o stdin x.sh => stdin", "+s x.sh => file x.sh", "-s +o stdin x.sh => file x.sh", "-sc CODE => stdin"]);
        runs_as("ash", &["+s x.sh => stdin", "--login x.sh => file x.sh"]);
        runs_as("zsh", &["--emulate sh x.sh => file x.sh", "-b -x.sh => file -x.sh", "-e- -x.sh => file -x.sh", "-o SHIN_STDIN x.sh => stdin", "-oshinstdin x.sh => stdin", "--no-stdin -s x.sh => stdin"]);
        runs_as("mksh", &["-ostdin x.sh => stdin", "-T - x.sh => file x.sh", "-T- x.sh => file x.sh"]);
        runs_as("ksh", &["--errexit x.sh => file x.sh"]);
        runs_as("yash", &["--rcfile /usr/bin/a x.sh => file x.sh", "--rcf /usr/bin/a x.sh => file x.sh", "--rcfile=a x.sh => file x.sh", "--std x.sh => stdin", "-ostdin x.sh => stdin", "-ocm CODE => text CODE",
                          "+ x.sh => file +"]);
        runs_as("fish", &["x.sh => file x.sh", "=> stdin", "- => file -", "-- x.sh => file x.sh", "-c CODE => text CODE", "-cCODE => text CODE", "--command=CODE => text CODE",
                          "--comm CODE => text CODE", "-C CODE x.sh => preload x.sh", "--init-command CODE x.sh => preload x.sh", "-NC CODE x.sh => preload x.sh", "-p /usr/bin/a x.sh => file x.sh",
                          "--profile=/usr/bin/a x.sh => file x.sh", "--debug-output /usr/bin/a x.sh => file x.sh"]);
        runs_as("tcsh", &["x.sh => file x.sh", "=> stdin", "-f x.sh => file x.sh", "- x.sh => file -", "-c CODE => text CODE", "-fc CODE => text CODE", "-b -x.sh => file -x.sh",
                          "-s x.sh => stdin", "-i x.sh => stdin"]);
    }

    #[test]
    fn what_is_not_known_of_a_line() {
        for name in INTERPRETERS.iter().chain(SHELLS) {
            runs_as(name, &["... => not known"]);
            // letters that nobody reads, for the word is too long (none for node and lua: one word is one option)
            if !matches!(*name, "node" | "lua") {
                let long = "e".repeat(5000).replace('e', match *name { "python" => "B", "perl" | "ruby" => "w", "php" => "n", "fish" => "N", _ => "e" });
                assert_eq!(program_of(name, &[format!("-{}", long), "/usr/bin/a".into()]), Program::NotKnown, "{}", name);
            }
        }
        runs_as("python", &["-X ... ... => not known", "-c ... => text ..."]);
        runs_as("bash", &["-oo ... ... ... => not known"]);
        runs_as("php", &["-f x.php ... => not known"]); // `-r CODE` can come
        let of = |exe: &str, line: &str| runs(exe, line.split(' '), Some(b"/usr/bin"));
        assert_eq!(of("/usr/bin/perl", "perl -S debconf"), (".../debconf".into(), "script", false));
        assert_eq!(of("/usr/bin/ruby3.3", "ruby -C /tmp/x erb"), (".../erb".into(), "script", false));
        assert_eq!(of("/usr/bin/perl", "perl debconf"), ("/usr/bin/debconf".into(), "script", false));
        assert_eq!(of("/usr/bin/python3.14", "python3 -X ... ..."), ("/usr/bin/...".into(), "script", false));
        assert_eq!(of("/usr/bin/python3.14", "python3 -i a"), ("/usr/bin/python3.14".into(), "stdin", false));
        assert_eq!(of("/usr/bin/perl", "perl -MCarp debconf"), ("/usr/bin/debconf".into(), "script", true));
    }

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
