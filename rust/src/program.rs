//! What a process runs: its program file, or the script, inline code or standard input that an interpreter runs. Used by the
//! enricher (argument lists of exec events) and by the process list watcher (/proc/PID/cmdline).

use std::fmt;
use serde_core::de::{DeserializeSeed, Deserializer, Error as _, IgnoredAny, MapAccess, Visitor};
use serde_json::value::RawValue;
use crate::environ::Found;
use crate::identity::{in_system, LOADER};
use crate::interpreter::{self, behind_loader, interpreter, looks_beside_its_name, text_is_everywhere, OTHER};
use crate::java;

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
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Ran {
    pub exe: String,
    /// the program or script; the interpreter for text from the command line or standard input. Of a class of Java the first place where it is looked for
    pub path: String,
    /// "file", "script" (or the program that ld.so runs), "inline" (python -c), "stdin"
    pub kind: &'static str,
    /// an option loads other code beside the script (node -r), or a variable of the environment does (environ.rs)
    pub preload: bool,
    /// files and directories where it finds more code: a variable names them, or the name it was called by, or the options of Java
    pub beside: Vec<String>,
    /// the interpreter (interpreter.rs), "" for any other program
    pub by: &'static str,
    /// its options in front of the script
    pub options: Seen,
    /// The name of the script begins in the directory that the process worked in, as `path` has it
    pub relative: bool,
    /// The class that Java looks for in `path`
    pub class: String,
    pub cmd: String,
    /// ID of its exec event ("" when not known)
    pub id: String,
}

/// What the arguments of a program say of that: the fields of Ran.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Runs {
    pub path: String,
    pub kind: &'static str,
    pub preload: bool,
    pub beside: Vec<String>,
    pub by: &'static str,
    pub options: Seen,
    pub relative: bool,
    pub class: String,
}

impl Runs {
    pub fn into_ran(self, exe: &str, cmd: String, id: &str) -> Ran {
        Ran { exe: exe.to_string(), path: self.path, kind: self.kind, preload: self.preload, beside: self.beside, by: self.by, options: self.options, relative: self.relative, class: self.class, cmd, id: id.to_string() }
    }
}

/// The options that an interpreter has got in front of its script, by their letters. Some switch off what the environment would load. Those that
/// have only a name have a digit here.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Seen(u128);

/// bash --posix, node --no-global-search-paths, ruby --disable=gems
pub(crate) const BY_NAME: u8 = b'1';
/// a bash called sh, ruby --disable=rubyopt
pub(crate) const BY_NAME_TOO: u8 = b'2';
/// php -S without a script
const SERVES: u8 = b'4';

impl Seen {
    pub(crate) fn set(&mut self, letter: u8, on: bool) {
        let bit = 1 << (letter & 127);
        self.0 = if on { self.0 | bit } else { self.0 & !bit };
    }

    pub fn any(self, letters: &[u8]) -> bool {
        letters.iter().any(|l| self.0 >> (l & 127) & 1 == 1)
    }
}

/// `argv` decoded, `cwd` the directory a relative script name starts from (if known).
pub fn ran(exe: &str, argv: &[String], cwd: Option<&[u8]>, id: &str) -> Ran {
    let runs = runs(exe, argv.iter().map(|a| a.as_str()), cwd);
    // argv.join(" "), at most 512 bytes of it: nothing of a longer command line is copied or kept
    let mut cmd = String::new();
    for part in argv.iter().enumerate().flat_map(|(i, a)| [if i > 0 { " " } else { "" }, a.as_str()]) {
        let cut = (0..=part.len().min(512 - cmd.len())).rev().find(|n| part.is_char_boundary(*n)).unwrap_or(0);
        cmd.push_str(&part[..cut]);
        if cut < part.len() {
            break;
        }
    }
    runs.into_ran(exe, cmd, id)
}

/// What a program runs. No more of the arguments are taken than are needed.
pub fn runs<A: Word>(exe: &str, mut argv: impl Iterator<Item = A>, cwd: Option<&[u8]>) -> Runs {
    run(exe, &mut argv, cwd, 0)
}

fn run<A: Word>(exe: &str, argv: &mut dyn Iterator<Item = A>, cwd: Option<&[u8]>, deep: usize) -> Runs {
    let mut first = argv.next();
    while many(exe) && first.as_ref().is_some_and(|a| is_many(a.as_ref())) {
        first = argv.next();
    }
    let first = first.as_ref().map_or("".into(), |a| String::from_utf8_lossy(a.as_ref()));
    let name = program(exe, &first);
    // the whole name of a file has more to say (perl6) than what is left of it here
    let Some(by) = interpreter(if many(exe) { name } else { base(exe) }) else { return Runs { path: exe.into(), kind: "file", ..Runs::default() } };
    if by == LOADER {
        let Some((program, more)) = behind_loader(argv) else { return Runs { path: exe.into(), kind: "file", by, ..Runs::default() } };
        let (path, relative) = (String::from_utf8_lossy(&absolute(program.as_ref(), cwd)).into_owned(), !program.as_ref().starts_with(b"/"));
        // (it is looked for where libraries are; or a loader starts a loader that starts ...)
        if !program.as_ref().contains(&b'/') || deep > 4 {
            return Runs { path: format!(".../{}", String::from_utf8_lossy(program.as_ref())), kind: "script", by, preload: more, ..Runs::default() };
        }
        let mut r = run(&path, &mut std::iter::once(program).chain(argv), cwd, deep + 1);
        r.preload |= more;
        match r.kind {
            "file" => (r.kind, r.relative) = ("script", relative),
            // the interpreter has to be of a package as well as its script
            _ => r.beside.push(path),
        }
        return Runs { by: if r.by.is_empty() { by } else { r.by }, ..r };
    }
    let mut options = Seen::default();
    let mut found = Found::new(cwd, &[]);
    let program = parse(by, argv, &mut options, &mut found);
    // https://git.savannah.gnu.org/cgit/bash.git/tree/shell.c?h=bash-5.3 (set_shell_name)
    options.set(BY_NAME_TOO, options.any(&[BY_NAME_TOO]) || by == "bash" && base(&first).trim_start_matches('-') == "sh");
    let mut beside = Vec::new();
    if looks_beside_its_name(by) && first.contains('/') {
        let p = String::from_utf8_lossy(&absolute(first.as_bytes(), cwd)).into_owned();
        if !in_system(&p) {
            beside.push(p);
        }
    }
    // the php.ini of the directory it is in. https://github.com/php/php-src/blob/php-8.5.0/main/php_ini.c (php_init_config; php.ini_ignore_cwd of php
    // alone: sapi/cli/php_cli.c)
    if by == "php-cgi" && !options.any(b"nc") {
        beside.extend(cwd.map(|d| String::from_utf8_lossy(d).into_owned()));
    }
    let script = |f: &[u8], cwd: Option<&[u8]>, preload: bool| {
        // a longer one is no path (open(2), ENAMETOOLONG), and what a process runs is remembered: with arguments of 128 kB, 4 500 starts
        // filled the memory that the enricher may have
        let f = &f[..f.len().min(libc::PATH_MAX as usize)];
        (String::from_utf8_lossy(&absolute(f, cwd)).into_owned(), "script", preload)
    };
    let (relative, class) = match &program {
        Program::File(f) | Program::Preload(f) => (!f.as_ref().starts_with(b"/"), String::new()),
        // (a longer one is none)
        Program::Class(f) => (false, String::from_utf8_lossy(&f.as_ref()[..f.as_ref().len().min(libc::PATH_MAX as usize)]).into_owned()),
        _ => Default::default(),
    };
    let (path, kind, preload) = match program {
        Program::File(f) => script(f.as_ref(), cwd, false),
        Program::Preload(f) => script(f.as_ref(), cwd, true),
        // (as in starts.rs)
        Program::Elsewhere(f) => script(&[b".../", f.as_ref()].concat(), None, false),
        Program::NotKnown => script(NOT_KNOWN, None, false),
        Program::Class(_) => {
            let (first, others) = java::first_place(std::mem::take(&mut found.class_path)).unwrap_or_default();
            others.into_iter().for_each(|p| found.put(p));
            script(if first.is_empty() { NOT_KNOWN } else { first.as_bytes() }, None, false)
        }
        Program::Text(_) if !text_is_everywhere(by) => (exe.into(), "inline", false),
        // an interactive shell is everywhere as well
        Program::Stdin if !SHELLS.contains(&by) => (exe.into(), "stdin", false),
        _ => (exe.into(), "file", false),
    };
    std::mem::take(&mut found.modules).into_iter().for_each(|p| found.put(p));
    beside.append(&mut found.beside);
    Runs { path, kind, preload: preload || found.code, beside, by, options, relative, class }
}

impl Ran {
    /// When there is no file at `path`, or a directory: with each of these behind it, it can be the one that runs, and the first one that is there does. Node.js takes a name without its end, it and
    /// Python a directory, and Java looks for a class there.
    /// https://docs.python.org/3/using/cmdline.html#cmdoption-arg-script, https://nodejs.org/api/modules.html#all-together (LOAD_AS_FILE, LOAD_AS_DIRECTORY),
    /// https://docs.oracle.com/en/java/javase/21/docs/specs/man/java.html
    pub fn ends(&self) -> Vec<String> {
        let class = |n: &str| format!("/{}.class", n.replace('.', "/"));
        match self.by {
            // MODULE/CLASS, or a class that is written with "/"
            _ if self.is_place() => std::iter::once(&self.class[..]).chain(self.class.split_once('/').map(|c| c.1)).map(class).collect(),
            "python" => vec!["/__main__.py".into()],
            "node" => [".js", ".json", ".node", "/index.js", "/index.json", "/index.node"].map(String::from).into(),
            _ => Vec::new(),
        }
    }

    /// Is it a web server (`php -S ADDRESS`) that runs the files that it is asked for? Then `path` is no file.
    pub fn serves(&self) -> bool {
        self.by == "php" && self.options.any(b"S") && self.options.any(&[SERVES])
    }

    /// Is `path` the first one of the places where Java looks for a class?
    pub fn is_place(&self) -> bool {
        self.options.any(&[java::CLASSES])
    }
}

/// The file that Node.js runs for a directory: what `main` says in its package.json, when that is a text and not empty. Read as a stream: whoever has written it chooses how much is in there, and a tree of
/// all values takes up to 150 times as much memory (measured). Err: it is no JSON; or it says `main` twice, or in another spelling ("ma\u0069n"), which one version of Node.js reads and the next one does not
/// (https://github.com/nodejs/node/blob/v22.12.0/src/node_modules.cc, BindingData::GetPackageJSON(); https://nodejs.org/api/modules.html#folders-as-modules).
pub fn main_of(package: &[u8]) -> Result<Option<String>, ()> {
    // (Node.js leaves out the mark that some editors put before a text)
    let mut d = serde_json::Deserializer::from_slice(package.strip_prefix(b"\xef\xbb\xbf").unwrap_or(package));
    d.deserialize_map(Package).and_then(|main| d.end().map(|_| main)).map_err(|_| ())
}

struct Package;

impl<'de> Visitor<'de> for Package {
    type Value = Option<String>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("an object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Option<String>, A::Error> {
        let mut main = None;
        while let Some(is_main) = a.next_key_seed(IsMain)? {
            if !is_main {
                a.next_value::<IgnoredAny>()?;
            } else if main.replace(a.next_value::<&RawValue>()?.get()).is_some() {
                return Err(A::Error::custom("twice"));
            }
        }
        Ok(main.filter(|v| v.starts_with('"')).and_then(|v| serde_json::from_str(v).ok()).filter(|v: &String| !v.is_empty()))
    }
}

/// Is it the name `main`?
struct IsMain;

impl<'de> DeserializeSeed<'de> for IsMain {
    type Value = bool;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
        d.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for IsMain {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a name")
    }

    fn visit_borrowed_str<E>(self, s: &'de str) -> Result<bool, E> {
        Ok(s == "main")
    }

    /// One that has a `\` in it.
    fn visit_str<E: serde_core::de::Error>(self, s: &str) -> Result<bool, E> {
        if s == "main" { Err(E::custom("another spelling")) } else { Ok(false) }
    }
}

/// A name in this directory as path.resolve() of Node.js has it (https://nodejs.org/api/path.html#pathresolvepaths): ".." takes off the name before it, wherever that one leads.
pub fn resolved(dir: &str, name: &str) -> String {
    let mut out = Vec::new();
    for p in Some(dir).filter(|_| !name.starts_with('/')).into_iter().chain([name]).flat_map(|p| p.split('/')) {
        match p {
            "" | "." => {}
            ".." => _ = out.pop(),
            p => out.push(p),
        }
    }
    format!("/{}", out.join("/"))
}

/// The path of a file by its name in the directory `cwd` (when that is known). Behind a name ".." says nothing before someone has looked where that
/// one leads: such a path stays as it is, and no package has one like that.
pub(crate) fn absolute(name: &[u8], cwd: Option<&[u8]>) -> Vec<u8> {
    let Some(d) = cwd.filter(|_| !name.starts_with(b"/")) else { return name.to_vec() };
    let path = [d, b"/", name].concat();
    let mut parts = name.split(|b| *b == b'/').filter(|p| !p.is_empty() && *p != b".").skip_while(|p| *p == b"..");
    if parts.any(|p| p == b"..") { path } else { normalize_path(&path) }
}

/// Programs with many names in one file
fn many(exe: &str) -> bool {
    matches!(stem(base(exe)), "busybox" | "toybox")
}

/// `busybox sh x.sh`: so many words stand in front of the name that counts.
pub fn applet(exe: &str, argv: &[String]) -> usize {
    if many(exe) { argv.iter().take_while(|a| is_many(a.as_bytes())).count().min(argv.len().saturating_sub(1)) } else { 0 }
}

/// The program was called by the name of that file: the next argument is the name that counts.
/// https://git.busybox.net/busybox/tree/libbb/appletlib.c?h=1_37_0 (run_applet_and_exit, busybox_main),
/// https://github.com/landley/toybox/blob/0.8.12/main.c (toy_find)
pub(crate) fn is_many(called: &[u8]) -> bool {
    let n = called.rsplit(|b| *b == b'/').next().unwrap_or(called);
    n.starts_with(b"busybox") || n.starts_with(b"toybox")
}

/// The name of the program: that of the file the kernel ran; for a program with many names in one file (busybox), the
/// name it was called by.
pub fn program<'a>(exe: &'a str, argv0: &'a str) -> &'a str {
    let e = stem(base(exe));
    if matches!(e, "busybox" | "toybox" | "coreutils" | "lvm" | "kmod" | "xtables-nft-multi") && !argv0.is_empty() { stem(base(argv0).trim_start_matches('-')) } else { e }
}

/// What a program does depends on its arguments: a shell, an interpreter, or a program with many names that can be one.
pub fn by_arguments(exe: &str) -> bool {
    interpreter(base(exe)).is_some() || many(exe)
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
    /// a class of Java. What runs is where it comes from: Found::class_path
    Class(A),
    /// nothing but itself: a tool of the JDK, or its version
    Itself,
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

/// A script by the name that an interpreter has got for it.
pub(crate) fn a_file<A: Word>(name: A, preload: bool) -> Program<A> {
    match name.as_ref() {
        b"-" => Program::Stdin,
        NOT_KNOWN => Program::NotKnown,
        f if is_stdin(f) => Program::Stdin,
        _ if preload => Program::Preload(name),
        _ => Program::File(name),
    }
}

/// An argument that nobody knows, and none of those behind it
pub const NOT_KNOWN: &[u8] = b"...";

/// `args`: those behind the name it was called by. They are taken one by one, up to the program. When they are not known to the end, NOT_KNOWN has to
/// come as often as it is asked for: an option can have a value, and one word of bash many.
///
/// The value of an option is not the script, and no letter in it is an option: `python3 -X /usr/bin/lsb_release x.py` runs x.py. So the options are
/// read as the source of each interpreter reads them. A line that it refuses runs nothing: there any answer will do.
pub fn program_in<A: Word>(name: &str, mut args: impl Iterator<Item = A>) -> Program<A> {
    interpreter(name).map_or(Program::NotKnown, |by| parse(by, &mut args, &mut Seen::default(), &mut Found::default()))
}

/// `by`: what interpreter() says. `seen` gets the options in front of the script, and `found` the code that those of Java bring.
fn parse<A: Word>(by: &str, args: &mut dyn Iterator<Item = A>, seen: &mut Seen, found: &mut Found) -> Program<A> {
    let letters = match by {
        "python" => &PYTHON,
        "perl" => &PERL,
        "ruby" => &RUBY,
        "php" => &PHP,
        "php-cgi" => &PHP_CGI,
        "lua" => &LUA,
        "luajit" => &LUAJIT,
        "fish" => &FISH,
        "expect" => &EXPECT,
        "gjs" => &GJS,
        "rc" => &RC,
        "sash" => &SASH,
        "node" => return node(args, seen),
        "tclsh" | "wish" | "jimsh" => return interpreter::tcl(by, args),
        "guile" => return interpreter::guile(args),
        "awk" => return interpreter::awk(args, seen),
        "R" => return interpreter::r(args),
        "dotnet" => return interpreter::dotnet(args),
        // a debugger: what it does next it asks for. https://www.php.net/manual/en/book.phpdbg.php
        "phpdbg" => return Program::Stdin,
        LOADER => return behind_loader(args).map_or(Program::NotKnown, |p| a_file(p.0, p.1)),
        OTHER => return interpreter::first_word(args),
        "java" => return java::java(args, seen, found),
        "jsvc" => return java::jsvc(args, seen, found),
        _ if java::is_jvm(by) => return java::tool(by, args, seen, found),
        _ => return shell(by, args, seen),
    };
    by_letters(by, letters, args, seen)
}

/// Options that are letters behind one dash, more than one in a word, or names behind two.
struct Options {
    /// these have a value: the rest of the word, or the next word when there is no rest
    value: &'static [u8],
    /// the same, and it is the program
    code: &'static [u8],
    /// the rest of the word is their value, if there is one
    rest: &'static [u8],
    /// the value is the script
    file: &'static [u8],
    /// their value is code, or where code comes from, beside the script (Program::Preload)
    loads: &'static [u8],
    /// commands are read from standard input, also when there is a script
    talks: &'static [u8],
    /// names with a value, behind "=" or in the next word, and the letter that does the same
    names: &'static [(&'static str, u8)],
}

/// https://docs.python.org/3/using/cmdline.html, https://github.com/python/cpython/blob/v3.14.0/Python/getopt.c;
/// -Q: https://docs.python.org/2.7/using/cmdline.html; --jit: https://doc.pypy.org/en/latest/man/pypy.1.html. (-W can name a class of a module, but
/// not where that one is)
const PYTHON: Options = Options { value: b"WXQ", code: b"cm", rest: b"", file: b"", loads: b"X", talks: b"i", names: &[("check-hash-based-pycs", b'W'), ("jit", b'W')] };

/// https://perldoc.perl.org/perlrun, https://github.com/Perl/perl5/blob/v5.40.1/perl.c (S_parse_body, Perl_moreswitches). -M and -m have the next
/// word since 5.39.8, an older one refuses them without a rest. -d: https://perldoc.perl.org/perldebug
const PERL: Options = Options { value: b"IMm", code: b"eE", rest: b"x", file: b"", loads: b"IMm", talks: b"d", names: &[] };

/// https://docs.ruby-lang.org/en/3.4/ruby/options_md.html, https://github.com/ruby/ruby/blob/v3_4_1/ruby.c (proc_options, proc_long_options)
const RUBY: Options = Options {
    value: b"rICXE",
    code: b"e",
    rest: b"iFx",
    file: b"",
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
    file: b"fF",
    loads: b"cdz",
    talks: b"a",
    names: &[("file", b'f'), ("process-file", b'F'), ("run", b'r'), ("process-begin", b'B'), ("process-code", b'R'), ("process-end", b'E'),
             ("php-ini", b'c'), ("define", b'd'), ("docroot", b't'), ("server", b'S'), ("zend-extension", b'z'), ("rf", b't'), ("rfunction", b't'),
             ("rc", b't'), ("rclass", b't'), ("re", b't'), ("rextension", b't'), ("rz", b't'), ("rzendextension", b't'), ("ri", b't'),
             ("rextinfo", b't'), ("repeat", b't')],
};
/// https://github.com/php/php-src/blob/php-8.5.0/sapi/cgi/cgi_main.c. With -b it waits for others who say what to run
const PHP_CGI: Options = Options {
    value: b"bcdfTz",
    code: b"",
    rest: b"",
    file: b"f",
    loads: b"cdz",
    talks: b"b",
    names: &[("bindpath", b'b'), ("php-ini", b'c'), ("define", b'd'), ("file", b'f'), ("timing", b'T'), ("zend-extension", b'z')],
};
/// Settings that name code or where it is. https://www.php.net/manual/en/ini.core.php, https://www.php.net/manual/en/opcache.configuration.php,
/// https://www.php.net/manual/en/ffi.configuration.php
const PHP_CODE: &[&str] = &["auto_prepend_file", "auto_append_file", "include_path", "extension", "extension_dir", "zend_extension", "opcache.preload",
                            "opcache.file_cache", "ffi.preload"];

/// https://www.lua.org/manual/5.4/manual.html#7, https://www.lua.org/source/5.4/lua.c.html (collectargs, handle_script)
const LUA: Options = Options { value: b"l", code: b"e", rest: b"", file: b"", loads: b"l", talks: b"i", names: &[] };

/// https://luajit.org/running.html, https://github.com/LuaJIT/LuaJIT/blob/v2.1/src/luajit.c (collectargs). -b is a program of its own, -j has a module
const LUAJIT: Options = Options { value: b"lj", code: b"eb", rest: b"O", file: b"", loads: b"lj", talks: b"i", names: &[] };

/// https://man.archlinux.org/man/expect.1.en, https://core.tcl-lang.org/expect/file?name=exp_main_sub.c (exp_parse_argv)
const EXPECT: Options = Options { value: b"bDf", code: b"c", rest: b"", file: b"bf", loads: b"", talks: b"i", names: &[] };

/// https://gitlab.gnome.org/GNOME/gjs/-/blob/1.86.0/gjs/console.cpp. -d: a debugger
const GJS: Options = Options {
    value: b"CI",
    code: b"c",
    rest: b"",
    file: b"",
    loads: b"I",
    talks: b"d",
    names: &[("command", b'c'), ("include-path", b'I'), ("coverage-prefix", b'C'), ("coverage-output", b'C')],
};

/// https://manpages.debian.org/testing/rc/rc.1.en.html, https://manpages.debian.org/testing/sash/sash.1.en.html
const RC: Options = Options { value: b"", code: b"c", rest: b"", file: b"", loads: b"", talks: b"s", names: &[] };
const SASH: Options = Options { value: b"pf", code: b"c", rest: b"", file: b"f", loads: b"", talks: b"", names: &[] };

/// https://fishshell.com/docs/current/cmds/fish.html, https://github.com/fish-shell/fish-shell/blob/4.2.1/src/bin/fish.rs (fish_parse_opt). The
/// beginning of a name is enough
const FISH: Options = Options {
    value: b"CpdfDo",
    code: b"c",
    rest: b"",
    file: b"",
    loads: b"C",
    talks: b"",
    names: &[("command", b'c'), ("init-command", b'C'), ("profile", b'p'), ("profile-startup", b'p'), ("debug", b'd'), ("debug-output", b'o'),
             ("debug-stack-frames", b'D'), ("features", b'f')],
};

/// Standard input by a path
fn is_stdin(path: &[u8]) -> bool {
    matches!(path, b"/dev/stdin" | b"/proc/self/fd/0" | b"/dev/fd/0")
}

/// No argument of a new program is longer (execve(2)). One that is was put there later, and is cut (cmdline.rs): nobody knows the letters behind that.
pub(crate) const WORD: usize = 128 << 10;

pub(crate) fn cut(word: &[u8]) -> bool {
    word.len() > WORD
}

/// Whether the value of an option brings code, of those whose value does not always.
pub(crate) fn brings(name: &str, letter: u8, value: &[u8]) -> bool {
    match (name, letter) {
        // where the compiled code of modules is
        ("python", _) => value.starts_with(b"pycache_prefix="),
        // the host's own configuration
        ("php" | "php-cgi", b'c') => !value.starts_with(b"/") || !normalize_path(value).starts_with(b"/etc/"),
        // (more than one line is as many settings)
        ("php" | "php-cgi", b'd') => value.split(|c| matches!(c, b'\n' | b'\r')).any(|l| {
            let key = l.split(|c| *c == b'=').next().unwrap_or(l).trim_ascii();
            PHP_CODE.iter().any(|k| key.eq_ignore_ascii_case(k.as_bytes()))
        }),
        // a module of LuaJIT's own, or of that name in the directory of the process
        ("luajit", b'j') => !matches!(value, b"on" | b"off" | b"flush"),
        _ => true,
    }
}

/// `--disable=gems,rubyopt`: what is behind the name of the option, and whether it is on then. The beginning of a word is enough, and one that switches
/// something on again counts for all that it can mean.
fn ruby_feature(seen: &mut Seen, words: &[u8], on: bool) {
    for w in words.split(|c| *c == b',') {
        for (feature, letter) in [(&b"gems"[..], BY_NAME), (b"gem", BY_NAME), (b"rubyopt", BY_NAME_TOO)] {
            if w == feature || w == b"all" {
                seen.set(letter, !on);
            } else if on && (feature.starts_with(w) || b"all".starts_with(w)) {
                seen.set(letter, false);
            }
        }
    }
}

fn by_letters<A: Word>(name: &str, o: &Options, args: &mut dyn Iterator<Item = A>, seen: &mut Seen) -> Program<A> {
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
        let (mut at, mut feature) = (1, None);
        let (letter, here) = loop {
            let Some(&c) = a.get(at) else {
                if cut(a) {
                    return Program::NotKnown;
                }
                continue 'words;
            };
            at += 1;
            seen.set(c, true);
            let rest = &a[at..];
            match c {
                // `-w-` is `-w --`
                b'-' if perl && rest.first().is_some_and(|c| c.is_ascii_whitespace()) || rest.is_empty() && !php => break 'words args.next(),
                b'-' if at == 2 || ruby || name == "python" => {
                    let end = rest.iter().position(|c| *c == b'=');
                    let n = &rest[..end.unwrap_or(rest.len())];
                    talks |= php && n == b"interactive";
                    match n {
                        b"no-php-ini" => seen.set(b'n', true),
                        _ if name == "fish" && n.len() > 3 && b"no-config".starts_with(n) => seen.set(b'N', true),
                        // `--disable-gems` is `--disable=gems`
                        _ if n.starts_with(b"disable-") => ruby_feature(seen, &n[8..], false),
                        _ if n.starts_with(b"enable-") => ruby_feature(seen, &n[7..], true),
                        _ => {}
                    }
                    let whole = o.names.iter().find(|o| o.0.as_bytes() == n);
                    let Some(n) = whole.or_else(|| o.names.iter().find(|o| name == "fish" && o.0.as_bytes().starts_with(n))) else { continue 'words };
                    feature = [("disable", false), ("enable", true)].iter().find(|f| f.0 == n.0).map(|f| f.1);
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
        talks |= o.talks.contains(&letter);
        if let (Some(on), Some(v)) = (feature, &value) {
            ruby_feature(seen, v.as_ref(), on);
        }
        match letter {
            _ if o.file.contains(&letter) => file = value,
            b'S' if php => address = value,
            // the debugger of expect, but for 0
            b'D' if name == "expect" => talks |= value.is_some_and(|v| v.as_ref() != b"0"),
            b'C' | b'X' if ruby => moved = true,
            _ => {}
        }
        seen.set(letter, true);
    };
    let script = match script {
        _ if talks => None,
        s if !php => file.or(s),
        // a web server: its script, or what it serves, and for that stands the address
        s if address.is_some() => {
            seen.set(SERVES, s.is_none());
            s.or(address)
        }
        // code can follow a file, and it is the code that runs then: `php -f FILE -r CODE`
        Some(s) if file.is_some() && s.as_ref() == NOT_KNOWN => Some(s),
        // behind "--" are the arguments of a program from standard input
        s => file.or(s.filter(|_| !dashes)),
    };
    let Some(s) = script else { return Program::Stdin };
    match s.as_ref() {
        b"-" if !(php || name == "fish" || matches!(name, "lua" | "luajit") && dashes) => Program::Stdin,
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
pub(crate) const NODE_LOADS: &[&str] = &[
    "bench", "bench-reporter", "build-sea", "build-snapshot-config", "config-file", "env-file", "env-file-if-exists", "experimental-config-file",
    "experimental-default-config-file", "experimental-loader", "experimental-package-map", "experimental-policy", "experimental-sea-config", "import", "loader",
    "openssl-config", "require", "snapshot-blob", "test", "test-global-setup", "test-reporter", "vfs-load",
];

fn node<A: Word>(args: &mut dyn Iterator<Item = A>, seen: &mut Seen) -> Program<A> {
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
        if of(&["no-global-search-paths", "global-search-paths"]) {
            seen.set(BY_NAME, name[2] == b'n');
        }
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
fn named(n: &[u8], mut on: bool, yash: bool, text: &mut bool, stdin: &mut bool, seen: &mut Seen) {
    let n: Vec<u8> = n.iter().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_lowercase()).collect();
    let n = n.strip_prefix(b"no").map_or(&n[..], |n| {
        on = !on;
        n
    });
    let begins = |o: &[u8]| yash && !n.is_empty() && o.starts_with(n);
    match n {
        b"posix" => seen.set(BY_NAME, on),
        b"privileged" => seen.set(b'p', on),
        // (zsh -f)
        b"rcs" => seen.set(b'f', !on),
        _ => {}
    }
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
fn shell<A: Word>(name: &str, args: &mut dyn Iterator<Item = A>, seen: &mut Seen) -> Program<A> {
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
                match n {
                    b"rcfile" | b"init-file" => {
                        args.next();
                        rcfile = bash;
                    }
                    b"posix" => seen.set(BY_NAME, true),
                    _ => {}
                }
                continue;
            }
        }
        if a[1] == b'-' || a[1] == a[0] {
            let n = &a[2..];
            if zsh && n == b"emulate" || yash && on && !n.is_empty() && [&b"rcfile"[..], b"profile"].iter().any(|o| o.starts_with(n)) {
                args.next();
            } else {
                named(n, on, yash, &mut text, &mut stdin, seen);
            }
            continue;
        }
        let (mut at, mut last) = (1, false);
        while let Some(&c) = a.get(at) {
            at += 1;
            seen.set(c, on);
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
                b'o' | b'O' if bash => if let Some(n) = args.next() {
                    match n.as_ref() {
                        b"posix" => seen.set(BY_NAME, on),
                        b"privileged" => seen.set(b'p', on),
                        _ => {}
                    }
                },
                // the same, but for these the name can stand in the word
                b'o' if !csh => {
                    let here = !dash && at < a.len();
                    let next = if here { None } else { args.next() };
                    named(next.as_ref().map_or(&a[at..], |n| n.as_ref()), on, yash, &mut text, &mut stdin, seen);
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

    /// A container chooses what is in it, and the watcher has 64 MB.
    #[test]
    fn what_a_package_names() {
        let of = |t: &str| main_of(t.as_bytes());
        let is = |t: &str| Ok(Some(t.to_string()));
        assert_eq!((of(r#"{"name": "x", "main": "./lib/a.js", "y": [{"main": "b"}]}"#), of(r#" {"main":"a\u0062/\"\n"} "#), of("\u{feff}{\"m\\u0061\": 1, \"main\": \"a\"}")), (is("./lib/a.js"), is("ab/\"\n"), is("a")));
        assert_eq!(["{}", r#"{"main": 5}"#, r#"{"main": ["a"]}"#, r#"{"main": {"main": "a"}}"#, r#"{"main": null}"#, r#"{"main": ""}"#].map(of), [const { Ok(None) }; 6]);
        assert_eq!(["", "{", "[]", "5", r#""main""#, r#"{"main": "a"} x"#, r#"{"main": "a", "main": "b"}"#, r#"{"main": 5, "main": "b"}"#, r#"{"ma\u0069n": "a"}"#, r#"{"main": "a", "x": tru}"#].map(of), [const { Err(()) }; 10]);
        // much of it is none of the memory's business: deep lists, many names, many names that are none
        let deep = format!("{}{}", "[".repeat(100), "]".repeat(100));
        for x in [vec![&deep[..]; 5000].join(","), vec!["{}"; 300_000].join(","), vec!["0"; 500_000].join(",")] {
            let began = std::time::Instant::now();
            assert_eq!(of(&format!(r#"{{"x": [{}], "main": "a"}}"#, x)), is("a"));
            assert!(began.elapsed().as_millis() < 500, "{:?}", began.elapsed());
        }
        assert_eq!(of(&format!("{{{}}}", vec![r#""":0"#; 200_000].join(","))), Ok(None));
    }

    #[test]
    fn a_name_as_node_has_it() {
        let of = |d: &str, n: &str| resolved(d, n);
        assert_eq!([of("/app", "lib/a"), of("/app/", "./lib//a/"), of("/app", "../x"), of("/app", "../../../x"), of("/app/b", "."), of("/app", "/x/../y"), of("/", "/a/b/../../c/."), of("/a", "")],
                   ["/app/lib/a", "/app/lib/a", "/x", "/x", "/app/b", "/y", "/c", "/a"].map(String::from));
    }

    /// `lines`: words, "~" is a blank in one, and behind "=>" what runs. The same for text and for bytes.
    fn runs_as(name: &str, lines: &[&str]) {
        fn say<A: Word>(p: Program<A>) -> String {
            let word = |a: A| String::from_utf8(a.as_ref().to_vec()).unwrap();
            match p {
                Program::Text(a) => format!("text {}", a.map_or("-".into(), word)),
                Program::File(a) => format!("file {}", word(a)),
                Program::Preload(a) => format!("preload {}", word(a)),
                Program::Elsewhere(a) => format!("elsewhere {}", word(a)),
                Program::Class(a) => format!("class {}", word(a)),
                Program::Itself => "itself".into(),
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

    /// These were tried out too: php-cgi 8.5.4, luajit 2.1, tclsh 8.6.17, expect 5.45.4, jimsh 0.83, guile 3.0, gawk 5.3.2, mawk 1.3.4, original-awk, pypy3, rc 1.7.4, sash 3.8.
    /// Of R, wish and gjs there was only the source.
    #[test]
    fn the_script_of_other_interpreters() {
        runs_as("pypy3", &["--jit off x.py => file x.py", "-X a x.py => file x.py", "/tmp => file /tmp"]);
        runs_as("php-cgi", &[
            "x.php => file x.php", "=> stdin", "-q x.php => file x.php", "-- x.php => file x.php", "-f x.php /usr/bin/a => file x.php", "-fx.php /usr/bin/a => file x.php",
            "-d a=1 x.php => file x.php", "-d auto_prepend_file=/tmp/a x.php => preload x.php", "-c /usr/bin/a x.php => preload x.php", "-c /etc/php x.php => file x.php",
            "-T 1 x.php => file x.php", "-a x.php => file x.php", "--no-php-ini x.php => file x.php", "-b 127.0.0.1:9000 => stdin", "--bindpath 9000 x.php => stdin",
        ]);
        runs_as("phpdbg", &["-qrr x.php => stdin"]);
        runs_as("luajit", &[
            "x.lua => file x.lua", "=> stdin", "- x.lua => stdin", "-- - => file -", "-joff x.lua => file x.lua", "-j off x.lua => file x.lua", "-jv x.lua => preload x.lua",
            "-j dump=/tmp/a x.lua => preload x.lua", "-O3 x.lua => file x.lua", "-Ohotloop=5 x.lua => file x.lua", "-l string x.lua => preload x.lua", "-lstring x.lua => preload x.lua",
            "-E x.lua => file x.lua", "-e CODE x.lua => text CODE", "-i x.lua => stdin", "-b x.lua y => text x.lua",
        ]);
        runs_as("tclsh8.6", &["x.tcl => file x.tcl", "=> stdin", "- x.tcl => stdin", "-x x.tcl => stdin", "-encoding utf-8 x.tcl => file x.tcl", "-encoding utf-8 => stdin"]);
        runs_as("wish8.6", &["x.tcl => file x.tcl", "-file x.tcl => file x.tcl", "-f x.tcl => file x.tcl", "-encoding utf-8 x.tcl => file x.tcl", "-geometry 1x1 => stdin"]);
        runs_as("expect", &[
            "x.exp => file x.exp", "=> stdin", "- x.exp => stdin", "-- x.exp => file x.exp", "-f x.exp /usr/bin/a => file x.exp", "-fx.exp => file x.exp", "-nf x.exp => file x.exp",
            "-b x.exp => file x.exp", "-f /usr/bin/a -f x.exp => file x.exp", "-f - => stdin", "-c CODE x.exp => text CODE", "-i x.exp => stdin", "-d x.exp => file x.exp",
            "-D 0 x.exp => file x.exp", "-D 1 x.exp => stdin", "-nN x.exp => file x.exp",
        ]);
        runs_as("jimsh", &["x.tcl => file x.tcl", "=> stdin", "- => stdin", "-e CODE => text CODE", "-eCODE => file -eCODE"]);
        runs_as("guile-3.0", &[
            "x.scm => file x.scm", "=> stdin", "-s x.scm => file x.scm", "\\ x.scm => file x.scm", "-- x.scm => stdin", "-c CODE x.scm => text CODE", "-l /usr/bin/a x.scm => preload x.scm",
            "-L /tmp x.scm => preload x.scm", "-C /tmp x.scm => preload x.scm", "-x .sls x.scm => file x.scm", "-e main x.scm => file x.scm", "-e main -s x.scm => file x.scm",
            "--no-auto-compile x.scm => file x.scm", "--listen x.scm => preload x.scm", "-q => stdin",
        ]);
        for name in ["gawk", "mawk", "original-awk"] {
            runs_as(name, &[
                "{print} /usr/bin/a => text {print}", "-F : {print} a => text {print}", "-F: {print} => text {print}", "-v a=1 {print} => text {print}", "-- {print} a => text {print}",
                "-f x.awk a => file x.awk", "-fx.awk a => file x.awk", "-F : -f x.awk a => file x.awk", "-v f=/usr/bin/a -f x.awk => file x.awk", "-f x.awk -f y.awk => preload x.awk",
                "-f /dev/stdin a => stdin", "-f - a => stdin", "=> text -",
            ]);
        }
        runs_as("gawk", &[
            "--file=x.awk a => file x.awk", "--file x.awk a => file x.awk", "--fil x.awk a => file x.awk", "-W file=x.awk a => file x.awk", "-E x.awk -f a => file x.awk", "-Ex.awk => file x.awk",
            "--exec=x.awk => file x.awk", "-i inplace -f x.awk a => preload x.awk", "-i inplace {print} a => text {print}", "-i /tmp/x {print} a => file /tmp/x", "-l /tmp/x.so {print} => file /tmp/x.so",
            "-f x.awk -e CODE a => preload x.awk", "-e CODE a => text CODE", "-e CODE => text CODE", "-d -f x.awk => file x.awk", "-d/tmp/v -f x.awk => file x.awk", "-D -f x.awk => stdin",
            "--traditional -f x.awk => file x.awk", "-Sf x.awk => file x.awk", "--dump-variables=/tmp/v -f x.awk => file x.awk", "-o/tmp/v -f x.awk => file x.awk", "-L invalid => text invalid",
        ]);
        runs_as("mawk", &["-W exec x.awk a => file x.awk", "-Wexec x.awk a => file x.awk", "-W i,exec x.awk a => file x.awk", "-W i -f x.awk => file x.awk"]);
        runs_as("original-awk", &["-safe -f x.awk a => file x.awk", "--csv -f x.awk a => file x.awk"]);
        runs_as("R", &["--no-echo --no-restore --file=x.R --args /usr/bin/a => file x.R", "-f x.R => file x.R", "-e CODE => text CODE", "=> stdin", "--no-save => stdin", "--args --file=/usr/bin/a => stdin"]);
        runs_as("gjs", &["x.js => file x.js", "=> stdin", "-c CODE x.js => text CODE", "--command=CODE => text CODE", "-I /tmp x.js => preload x.js", "--include-path=/tmp x.js => preload x.js",
                          "-C /usr/bin/a x.js => file x.js", "-m x.js => file x.js", "-d x.js => stdin"]);
        runs_as("rc", &["x.rc => file x.rc", "-l x.rc => file x.rc", "-i x.rc => file x.rc", "-c CODE => text CODE", "-s x.rc => stdin"]);
        runs_as("sash", &["x.sh => file x.sh", "-- x.sh => file x.sh", "-q x.sh => file x.sh", "-p P x.sh => file x.sh", "-f x.sh => file x.sh", "-c CODE => text CODE"]);
        runs_as("dotnet", &[
            "app.dll => file app.dll", "X.EXE a.dll => file X.EXE", "/app/X.EXE => file /app/X.EXE", "exec app.dll a => file app.dll", "Exec app.dll => file app.dll", "=> itself", "exec => itself",
            "--roll-forward Major app.dll => file app.dll", "--FX-version 9.0.1 --roll-forward-on-no-candidate-fx 2 app.dll => file app.dll", "--additionalprobingpath /tmp app.dll => preload app.dll",
            "--additional-deps x.json app.dll => preload app.dll", "exec --depsfile x.dll --runtimeconfig y.dll app.dll => preload app.dll", "--roll-forward x.dll build => not known",
            // commands of the SDK
            "build => not known", "run --project x => not known", "test x.dll => not known", "ef => not known", "--info => not known", "--x=/a => not known", ".dll => not known",
            "x.cs a => file x.cs", "./x a => file ./x", "exec x.cs => not known", "exec ./x => not known",
        ]);
        runs_as("gnuplot", &["x.gp => file x.gp", "-p x.gp => not known", "=> stdin", "- => stdin"]);
        for name in ["posh", "lksh", "rksh93", "bsd-csh"] {
            runs_as(name, &["x.sh => file x.sh", "-c CODE => text CODE", "=> stdin", "-e x.sh => file x.sh"]);
        }
    }

    /// `line`: the name it was called by and the arguments. What runs, of which kind and by which interpreter, and what comes beside it.
    fn all_of(exe: &str, line: &str, cwd: Option<&str>) -> String {
        let r = runs(exe, line.split(' '), cwd.map(|c| c.as_bytes()));
        format!("{} {} {}{}{}", r.kind, r.path, r.by, if r.preload { " preload" } else { "" }, r.beside.iter().map(|b| format!(" +{}", b)).collect::<String>())
    }

    #[test]
    fn a_program_in_front_of_the_interpreter() {
        const LD: &str = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2";
        for (exe, line, runs) in [
            (LD, "ld.so /usr/bin/ls -l", "script /usr/bin/ls ld.so"),
            (LD, "ld.so ./tool", "script /srv/tool ld.so"),
            (LD, "ld.so tool", "script .../tool ld.so"),
            (LD, "ld.so", "file /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 ld.so"),
            (LD, "ld.so --list /usr/bin/ls", "file /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 ld.so"),
            (LD, "ld.so --preload /tmp/x.so /usr/bin/ls", "script /usr/bin/ls ld.so preload"),
            (LD, "ld.so --library-path=/tmp /usr/bin/ls", "script /usr/bin/ls ld.so preload"),
            (LD, "ld.so --argv0 x --inhibit-cache -- /usr/bin/ls", "script /usr/bin/ls ld.so preload"),
            (LD, "ld.so --glibc-hwcaps-mask x --inhibit-cache /usr/bin/ls", "script /usr/bin/ls ld.so"),
            (LD, "ld.so /usr/bin/python3 -u /tmp/x.py", "script /tmp/x.py python +/usr/bin/python3"),
            (LD, "ld.so /usr/bin/python3 -c x", "inline /usr/bin/python3 python +/usr/bin/python3"),
            (LD, "ld.so /usr/bin/bash -c x", "script /usr/bin/bash bash"),
            (LD, "ld.so /lib/ld-musl-x86_64.so.1 /tmp/tool", "script /tmp/tool ld.so +/lib/ld-musl-x86_64.so.1"),
            ("/usr/bin/busybox", "busybox sh /tmp/x.sh", "script /tmp/x.sh sh"),
            ("/usr/bin/busybox", "/bin/busybox busybox awk -f x.awk", "script /srv/x.awk awk"),
            ("/usr/bin/busybox", "sh -e x.sh", "script /srv/x.sh sh"),
            ("/usr/bin/busybox", "busybox ls /tmp", "file /usr/bin/busybox "),
            ("/usr/bin/busybox", "busybox", "file /usr/bin/busybox "),
            ("/usr/bin/toybox", "toybox sh x.sh", "script /srv/x.sh sh"),
            ("/usr/bin/ls", "python3 x.py", "file /usr/bin/ls "),
            ("/usr/bin/gawk", "awk {print} /tmp/x", "file /usr/bin/gawk awk"),
            ("/usr/bin/gawk", "gawk -D x", "stdin /usr/bin/gawk awk"),
            ("/usr/bin/tclsh8.6", "tclsh", "stdin /usr/bin/tclsh8.6 tclsh"),
        ] {
            assert_eq!(all_of(exe, line, Some("/srv")), runs, "{}", line);
        }
        // one that starts itself for ever
        assert!(all_of(LD, &["/lib/ld-musl-x86_64.so.1"; 40].join(" "), None).starts_with("script .../"));
    }

    #[test]
    fn the_name_that_it_was_called_by() {
        let of = |exe: &str, line: &str, cwd| all_of(exe, line, cwd);
        assert_eq!(of("/usr/bin/python3.14", "/tmp/v/bin/python3 /usr/bin/a", None), "script /usr/bin/a python +/tmp/v/bin/python3");
        assert_eq!(of("/usr/bin/python3.14", "v/bin/python3 /usr/bin/a", Some("/tmp")), "script /usr/bin/a python +/tmp/v/bin/python3");
        assert_eq!(of("/usr/bin/php8.5", "/tmp/php /usr/bin/a", None), "script /usr/bin/a php +/tmp/php");
        assert_eq!(of("/usr/bin/tclsh8.6", "/tmp/bin/x /usr/bin/a", None), "script /usr/bin/a tclsh +/tmp/bin/x");
        // in the system it can be a link that no package has (/usr/bin/php), and these do not ask for it
        for (exe, line) in [("/usr/bin/php8.5", "/usr/bin/php /usr/bin/a"), ("/usr/bin/perl", "/tmp/perl /usr/bin/a"), ("/usr/bin/bash", "/tmp/bash /usr/bin/a"), ("/usr/bin/python3.14", "python3 /usr/bin/a")] {
            assert!(!of(exe, line, Some("/tmp")).contains('+'), "{}", line);
        }
        // php-cgi reads the php.ini of its directory
        assert_eq!(of("/usr/bin/php-cgi8.5", "php-cgi /usr/bin/a", Some("/srv")), "script /usr/bin/a php-cgi +/srv");
        assert_eq!(of("/usr/bin/php-cgi8.5", "php-cgi -n /usr/bin/a", Some("/srv")), "script /usr/bin/a php-cgi");
    }

    /// The name of a script, and the directory of the process. A link in front of ".." leads elsewhere.
    #[test]
    fn where_a_relative_name_is() {
        let of = |name: &str| String::from_utf8(absolute(name.as_bytes(), Some(b"/tmp/w"))).unwrap();
        for (name, path) in [("x", "/tmp/w/x"), ("./a//x", "/tmp/w/a/x"), ("../../usr/bin/x", "/usr/bin/x"), (".././x", "/tmp/x"), ("", "/tmp/w"), (".", "/tmp/w"), ("/a/../x", "/a/../x"),
                             ("link/../../usr/bin/x", "/tmp/w/link/../../usr/bin/x"), ("../a/../x", "/tmp/w/../a/../x")] {
            assert_eq!(of(name), path);
        }
        assert_eq!(absolute(b"x/../y", None), b"x/../y");
    }

    /// What stands on the command line can be no path from the root directory on, no file by itself, or no file at all.
    #[test]
    fn what_a_name_can_stand_for() {
        let of = |exe: &str, line: &str| ran(exe, &line.split(' ').map(String::from).collect::<Vec<_>>(), Some(b"/srv"), "");
        let (sh, python, node, java, php) = ("/usr/bin/dash", "/usr/bin/python3.14", "/usr/local/bin/node", "/usr/lib/jvm/x/bin/java", "/usr/bin/php8.5");
        const LD: &str = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2";
        const NODE_ENDS: &str = ".js .json .node /index.js /index.json /index.node";
        for (exe, line, path, relative, class, ends) in [
            (sh, "sh /a/x.sh", "/a/x.sh", false, "", ""), (sh, "sh x.sh", "/srv/x.sh", true, "", ""), (sh, "sh ../x.sh", "/x.sh", true, "", ""), (sh, "sh -c x.sh", "/usr/bin/dash", false, "", ""),
            (python, "python3 app", "/srv/app", true, "", "/__main__.py"), (python, "python3 /app", "/app", false, "", "/__main__.py"),
            (node, "node dist/main", "/srv/dist/main", true, "", NODE_ENDS), (node, "node -r ./a.js /app", "/app", false, "", NODE_ENDS),
            (java, "java -cp /a:/b org.x.Main", "/a", false, "org.x.Main", "/org/x/Main.class"), (java, "java -cp /a org/x/Main", "/a", false, "org/x/Main", "/org/x/Main.class /x/Main.class"),
            (java, "java Main", "/srv", false, "Main", "/Main.class"), (java, "java -jar /a.jar x", "/a.jar", false, "", ""), (java, "java -jar a.jar", "/srv/a.jar", true, "", ""),
            (LD, "ld.so bin/x", "/srv/bin/x", true, "", ""), (LD, "ld.so /bin/x", "/bin/x", false, "", ""), (LD, "ld.so /usr/bin/python3 x.py", "/srv/x.py", true, "", "/__main__.py"),
            (php, "php -S 0:80", "/srv/0:80", true, "", ""), (php, "php -S 0:80 x.php", "/srv/x.php", true, "", ""),
        ] {
            let r = of(exe, line);
            assert_eq!((&r.path[..], r.relative, &r.class[..], r.ends().join(" ")), (path, relative, class, ends.to_string()), "{}", line);
            assert_eq!((r.is_place(), r.serves()), (!class.is_empty(), line == "php -S 0:80"), "{}", line);
        }
        assert!(of(php, "php -S 0:80 -t /srv").serves() && !of(php, "php -4 x.php").serves());
        // a longer one than any path is not kept
        assert_eq!(of(java, &format!("java {}", "x.".repeat(5000))).class.len(), libc::PATH_MAX as usize);
    }

    /// What the environment would load can be switched off.
    #[test]
    fn options_that_switch_something_off() {
        let seen = |name: &str, line: &str, letters: &[u8]| {
            let mut s = Seen::default();
            parse(interpreter(name).unwrap(), &mut line.split(' '), &mut s, &mut Found::default());
            letters.iter().filter(|l| s.any(&[**l])).map(|l| *l as char).collect::<String>()
        };
        for (name, line, letters, on) in [
            ("python", "-IsS x.py", &b"EIsS"[..], "IsS"), ("python", "-W I x.py", b"I", ""), ("python", "x.py -I", b"I", ""), ("perl", "-wT x.pl", b"tT", "T"), ("php", "-n x.php", b"nc", "n"),
            ("php", "--no-php-ini x.php", b"nc", "n"), ("php", "-c /etc/php x.php", b"nc", "c"), ("php", "--php-ini=/etc/php x.php", b"nc", "c"), ("lua", "-E x.lua", b"E", "E"),
            ("fish", "-N x.fish", b"N", "N"), ("fish", "--no-conf x.fish", b"N", "N"), ("fish", "--no x.fish", b"N", ""), ("expect", "-nN x.exp", b"n", "n"),
            ("node", "--no-global-search-paths x.js", b"1", "1"), ("node", "--no-global-search-paths --global_search_paths x.js", b"1", ""),
            ("ruby", "--disable=gems x.rb", b"12", "1"), ("ruby", "--disable gems,rubyopt x.rb", b"12", "12"), ("ruby", "--disable-gems x.rb", b"12", "1"), ("ruby", "--disable-all x.rb", b"12", "12"),
            ("ruby", "--disable=all --enable=g x.rb", b"12", "2"), ("ruby", "--disable=all --enable-rubyopt x.rb", b"12", "1"), ("ruby", "--disable=did_you_mean x.rb", b"12", ""),
            ("bash", "-p x.sh", b"p1", "p"), ("bash", "-p +p x.sh", b"p1", ""), ("bash", "--posix x.sh", b"p1", "1"), ("bash", "--posix +o posix x.sh", b"p1", ""), ("bash", "-eo posix x.sh", b"p1", "1"),
            ("bash", "-o privileged x.sh", b"p1", "p"), ("bash", "-o errexit x.sh", b"p1", ""), ("zsh", "-f x.zsh", b"fp", "f"), ("zsh", "-f +f x.zsh", b"fp", ""), ("zsh", "--no-rcs x.zsh", b"fp", "f"),
            ("zsh", "-o NO_RCS x.zsh", b"fp", "f"), ("zsh", "-f -o rcs x.zsh", b"fp", ""), ("zsh", "-p x.zsh", b"fp", "p"), ("mksh", "-p x.sh", b"p", "p"),
            ("gawk", "-c -f x.awk", b"c", "c"), ("gawk", "--trad -f x.awk", b"c", "c"), ("gawk", "-f x.awk -c", b"c", "c"), ("gawk", "-v c=1 -f x.awk", b"c", ""),
        ] {
            assert_eq!(seen(name, line, letters), on, "{} {}", name, line);
        }
        // bash that is called sh
        let of = |line: &str| runs("/usr/bin/bash", line.split(' '), None).options.any(&[BY_NAME_TOO]);
        assert_eq!(["sh x.sh", "/x/sh x.sh", "-sh x.sh", "bash x.sh", "sh5 x.sh"].map(of), [true, true, true, false, false]);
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
                let long = "e".repeat(WORD + 9).replace('e', match *name { "python" => "B", "perl" | "ruby" => "w", "php" => "n", "fish" => "N", _ => "e" });
                assert_eq!(program_of(name, &[format!("-{}", long), "/usr/bin/a".into()]), Program::NotKnown, "{}", name);
            }
        }
        runs_as("python", &["-X ... ... => not known", "-c ... => text ..."]);
        runs_as("bash", &["-oo ... ... ... => not known"]);
        runs_as("php", &["-f x.php ... => not known"]); // `-r CODE` can come
        let of = |exe: &str, line: &str| {
            let r = runs(exe, line.split(' '), Some(b"/usr/bin"));
            (r.path, r.kind, r.preload)
        };
        assert_eq!(of("/usr/bin/perl", "perl -S debconf"), (".../debconf".into(), "script", false));
        assert_eq!(of("/usr/bin/ruby3.3", "ruby -C /tmp/x erb"), (".../erb".into(), "script", false));
        assert_eq!(of("/usr/bin/perl", "perl debconf"), ("/usr/bin/debconf".into(), "script", false));
        assert_eq!(of("/usr/bin/python3.14", "python3 -X ... ..."), ("...".into(), "script", false));
        assert_eq!(of("/usr/bin/python3.14", "python3 -i a"), ("/usr/bin/python3.14".into(), "stdin", false));
        assert_eq!(of("/usr/bin/perl", "perl -MCarp debconf"), ("/usr/bin/debconf".into(), "script", true));
        assert_eq!(of("/usr/bin/perl (deleted)", "perl debconf"), ("/usr/bin/debconf".into(), "script", false));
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
