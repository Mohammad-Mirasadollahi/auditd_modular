//! Code that the environment brings to an interpreter beside its script (DET-129): `PYTHONPATH=/tmp python3 /usr/bin/lsb_release` imports from /tmp
//! first, NODE_OPTIONS can name a file to run, and bash reads that of BASH_ENV before a script. The script alone does not say what runs then.
//!
//! Each of these variables was tried out with the interpreter, and the options that switch it off as well (of micropython and wish there was only the
//! documentation). Not here: what an interpreter finds in the home directory (HOME) or in the directory of the process without being told, the variables
//! of R, of dotnet and of those that interpreter.rs calls OTHER, those that a script reads itself, and those of the libraries under all of them (LD_*, GCONV_PATH,
//! OPENSSL_*). laurel/config.toml has the names for the enricher.

use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::time::Duration;
use crate::identity::{in_system, LOADER};
use crate::interpreter::{interpreter, looks_beside_its_name};
use crate::java::{self, is_jvm, JVM};
use crate::program::{absolute, base, brings, is_many, Ran, BY_NAME, BY_NAME_TOO, NODE_LOADS};

/// What the value says.
enum Holds {
    /// any text: it is code, or something else that is not a path makes other code run
    Code,
    /// a file or a directory
    Place,
    /// several, with ":" between them
    Places(Empty),
    /// the path of the interpreter itself, as in the first argument (interpreter::looks_beside_its_name)
    Name,
    Other(fn(&[u8], &mut Found)),
}

/// What an empty place in a list means.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Empty {
    Nothing,
    /// the directory of the process
    Here,
    /// ... also when the whole list is empty
    HereAlone,
}

struct Variable {
    by: &'static [&'static str],
    /// "*" stands for any text
    name: &'static str,
    /// the options that switch it off (program.rs, Seen)
    off: &'static [u8],
    holds: Holds,
}

const PYTHON: &[&str] = &["python"];
const PERL: &[&str] = &["perl"];
const RUBY: &[&str] = &["ruby"];
const PHP: &[&str] = &["php", "php-cgi"];
const LUA: &[&str] = &["lua", "luajit"];
const NODE: &[&str] = &["node"];
const BASH: &[&str] = &["bash", "rbash"];
const FISH: &[&str] = &["fish"];
const TCL: &[&str] = &["tclsh", "wish", "expect"];
const GUILE: &[&str] = &["guile"];
const AWK: &[&str] = &["awk"];

const fn v(by: &'static [&'static str], name: &'static str, off: &'static [u8], holds: Holds) -> Variable {
    Variable { by, name, off, holds }
}

use Holds::{Code, Name, Other, Place, Places};

static ALL: &[Variable] = &[
    // https://docs.python.org/3/using/cmdline.html#environment-variables, https://docs.python.org/3/library/site.html,
    // https://github.com/python/cpython/blob/v3.14.0/Modules/getpath.py (the last two are of macOS, and read everywhere)
    v(PYTHON, "PYTHONPATH", b"EI", Places(Empty::Here)),
    v(PYTHON, "PYTHONHOME", b"EI", Places(Empty::Here)),
    v(PYTHON, "PYTHONPLATLIBDIR", b"EI", Other(|v, f| f.code |= v.contains(&b'/'))),
    v(PYTHON, "PYTHONUSERBASE", b"IsS", Place),
    v(PYTHON, "PYTHONPYCACHEPREFIX", b"EI", Place),
    v(PYTHON, "PYTHONINSPECT", b"EI", Code),
    v(PYTHON, "PYTHONEXECUTABLE", b"", Name),
    v(PYTHON, "__PYVENV_LAUNCHER__", b"", Name),
    // https://docs.micropython.org/en/latest/unix/quickref.html
    v(PYTHON, "MICROPYPATH", b"", Places(Empty::Here)),
    // https://perldoc.perl.org/perlrun#ENVIRONMENT
    v(PERL, "PERL5LIB", b"tT", Places(Empty::Nothing)),
    v(PERL, "PERLLIB", b"tT", Places(Empty::Nothing)),
    v(PERL, "PERL5OPT", b"tT", Other(perl_options)),
    v(PERL, "PERL_USE_UNSAFE_INC", b"tT", Other(|v, f| if v == b"1" { f.place(b"") })),
    // https://github.com/ruby/ruby/blob/v3_4_1/man/ruby.1, https://github.com/ruby/ruby/blob/v3_4_1/lib/rubygems.rb,
    // https://guides.rubygems.org/command-reference/#gem-environment
    v(RUBY, "RUBYLIB", b"", Places(Empty::Nothing)),
    v(RUBY, "RUBYOPT", &[BY_NAME_TOO], Other(ruby_options)),
    v(RUBY, "GEM_HOME", &[BY_NAME], Place),
    v(RUBY, "GEM_PATH", &[BY_NAME], Places(Empty::Nothing)),
    v(RUBY, "BUNDLER_SETUP", &[BY_NAME], Place),
    v(RUBY, "RUBYGEMS_GEMDEPS", &[BY_NAME], Other(|v, f| if v == b"-" { f.code = true } else { f.place(v) })),
    // https://www.php.net/manual/en/configuration.file.php, https://www.php.net/manual/en/configuration.file.scan.php,
    // https://github.com/php/php-src/blob/php-8.5.0/sapi/cgi/cgi_main.c (init_request_info)
    v(PHP, "PHPRC", b"nc", Other(php_settings)),
    v(PHP, "PHP_INI_SCAN_DIR", b"n", Other(php_settings)),
    v(&["php-cgi"], "SCRIPT_FILENAME", b"", Place),
    v(&["php-cgi"], "PATH_TRANSLATED", b"", Place),
    // https://www.lua.org/manual/5.4/manual.html#7, https://luajit.org/running.html
    v(LUA, "LUA_INIT*", b"E", Code),
    v(LUA, "LUA_PATH*", b"E", Other(lua_path)),
    v(LUA, "LUA_CPATH*", b"E", Other(lua_path)),
    // https://nodejs.org/api/cli.html#environment-variables
    v(NODE, "NODE_OPTIONS", b"", Other(node_options)),
    v(NODE, "NODE_PATH", &[BY_NAME], Places(Empty::Nothing)),
    v(NODE, "NODE_COMPILE_CACHE", b"", Place),
    // https://man7.org/linux/man-pages/man1/bash.1.html: INVOCATION (one called sh does not read it), FUNCTIONS
    v(BASH, "BASH_ENV", &[b'p', BY_NAME, BY_NAME_TOO], Other(|v, f| if v.iter().any(|c| b"$`".contains(c)) { f.code = true } else { f.place(v) })),
    v(BASH, "BASH_FUNC_*", b"p", Code),
    // its text is worked out for each command when the shell tells what it does (-x, `set -x` in the script).
    // https://pubs.opengroup.org/onlinepubs/9799919799/utilities/V3_chap02.html#tag_19_05_03
    v(&["sh", "bash", "rbash", "dash", "ash", "ksh", "mksh", "zsh"], "PS4", b"p", Other(prompt)),
    // https://zsh.sourceforge.io/Doc/Release/Files.html, https://zsh.sourceforge.io/Doc/Release/Functions.html,
    // https://man.openbsd.org/ksh.1 (Functions)
    v(&["zsh"], "ZDOTDIR", b"fp", Place),
    v(&["zsh", "ksh", "mksh"], "FPATH", b"", Places(Empty::HereAlone)),
    // https://fishshell.com/docs/current/language.html#configuration-files
    v(FISH, "XDG_CONFIG_HOME", b"N", Place),
    v(FISH, "XDG_DATA_HOME", b"N", Place),
    v(FISH, "XDG_DATA_DIRS", b"N", Other(desktop)),
    v(FISH, "fish_function_path", b"", Place),
    // https://www.tcl-lang.org/man/tcl8.6/TclCmd/library.htm, https://www.tcl-lang.org/man/tcl8.6/TclCmd/tm.htm,
    // https://man.archlinux.org/man/expect.1.en, https://github.com/msteveb/jimtcl/blob/0.83/initjimsh.tcl
    v(TCL, "TCL_LIBRARY", b"", Place),
    v(TCL, "TCLLIBPATH", b"", Other(tcl_list)),
    v(TCL, "TCL*_TM_PATH", b"", Places(Empty::Nothing)),
    v(&["wish"], "TK_LIBRARY", b"", Place),
    v(&["expect"], "DOTDIR", b"n", Place),
    v(&["jimsh"], "JIMLIB", b"", Places(Empty::Nothing)),
    // https://www.gnu.org/software/guile/manual/html_node/Environment-Variables.html
    v(GUILE, "GUILE_LOAD_PATH", b"", Other(|v, f| guile_path(v, true, f))),
    v(GUILE, "GUILE_LOAD_COMPILED_PATH", b"", Other(|v, f| guile_path(v, false, f))),
    v(GUILE, "GUILE_EXTENSIONS_PATH", b"", Places(Empty::Here)),
    v(GUILE, "GUILE_SYSTEM_PATH", b"", Places(Empty::Here)),
    v(GUILE, "GUILE_SYSTEM_COMPILED_PATH", b"", Places(Empty::Here)),
    v(GUILE, "XDG_CACHE_HOME", b"", Place),
    // https://www.gnu.org/software/gawk/manual/html_node/AWKPATH-Variable.html,
    // https://www.gnu.org/software/gawk/manual/html_node/AWKLIBPATH-Variable.html
    v(AWK, "AWKPATH", b"c", Places(Empty::Here)),
    v(AWK, "AWKLIBPATH", b"c", Places(Empty::Here)),
    // https://docs.oracle.com/en/java/javase/21/docs/specs/jvmti.html#tooloptions, https://docs.oracle.com/en/java/javase/21/docs/specs/man/java.html,
    // https://docs.oracle.com/javase/8/docs/technotes/tools/unix/classpath.html. _JAVA_OPTIONS and JDK_AOT_VM_OPTIONS:
    // https://github.com/openjdk/jdk25u/blob/master/src/hotspot/share/runtime/arguments.cpp, JDK_ALTERNATE_VM:
    // https://github.com/openjdk/jdk21u/blob/master/src/java.base/share/native/libjli/java.c (CheckJvmType). The two of OpenJ9 were only read about:
    // https://eclipse.dev/openj9/docs/env_var/. JAVA_HOME: https://commons.apache.org/proper/commons-daemon/jsvc.html
    v(JVM, "JAVA_TOOL_OPTIONS", b"", Other(java::options)),
    v(JVM, "_JAVA_OPTIONS", b"", Other(java::last_options)),
    v(JVM, "JDK_AOT_VM_OPTIONS", b"", Other(java::options)),
    v(JVM, "OPENJ9_JAVA_OPTIONS", b"", Other(java::options)),
    v(JVM, "IBM_JAVA_OPTIONS", b"", Other(java::options)),
    v(&["java"], "JDK_JAVA_OPTIONS", b"", Other(java::first_options)),
    v(JVM, "JDK_ALTERNATE_VM", b"", Other(java::library)),
    v(&["java", "javac", "jrunscript", "jjs"], CLASSPATH, &[BY_NAME], Other(|v, f| f.classes(v))),
    v(&["jsvc"], "JAVA_HOME", &[java::HOME], Place),
];

const CLASSPATH: &str = "CLASSPATH";

impl Variable {
    fn is(&self, name: &[u8]) -> bool {
        match self.name.split_once('*') {
            Some((a, b)) => name.len() >= a.len() + b.len() && name.starts_with(a.as_bytes()) && name.ends_with(b.as_bytes()),
            None => self.name.as_bytes() == name,
        }
    }
}

/// So many places are looked at, and their names have so many bytes; more are taken for some with code in them. What a process runs is remembered: the
/// enricher has room for 8192 of these.
const MOST: usize = 128;
const BYTES: usize = 8 << 10;

/// What options or variables bring together.
#[derive(Default)]
pub(crate) struct Found<'a> {
    cwd: Option<&'a [u8]>,
    /// files and directories with code
    pub beside: Vec<String>,
    /// where a JVM looks for the class that it was given (java.rs), and for a module
    pub class_path: Vec<String>,
    pub modules: Vec<String>,
    /// there is code that has no place, or more than fits here
    pub code: bool,
    places: usize,
    bytes: usize,
}

impl<'a> Found<'a> {
    /// `known`: the places that there are already.
    pub fn new(cwd: Option<&'a [u8]>, known: &[String]) -> Found<'a> {
        Found { cwd, places: known.len(), bytes: known.iter().map(|k| k.len()).sum(), ..Found::default() }
    }

    /// The path of `p`, a file or directory. One that does not begin with "/" is in the directory of the process.
    fn path(&mut self, p: &[u8]) -> Option<String> {
        let p = absolute(p, self.cwd);
        let path = String::from_utf8_lossy(&p).into_owned();
        self.places += 1;
        self.bytes += path.len();
        let fits = p.len() <= libc::PATH_MAX as usize && self.places <= MOST && self.bytes <= BYTES;
        self.code |= !fits;
        fits.then_some(path)
    }

    pub fn put(&mut self, path: String) {
        if path.starts_with('/') {
            self.beside.push(path);
        } else {
            self.code = true;
        }
    }

    pub fn place(&mut self, p: &[u8]) {
        if let Some(p) = self.path(p) {
            self.put(p);
        }
    }

    fn name(&mut self, p: &[u8]) {
        if !std::str::from_utf8(p).is_ok_and(in_system) {
            self.place(p);
        }
    }

    pub fn places(&mut self, list: &[u8], empty: Empty) {
        for p in list.split(|c| *c == b':') {
            if !p.is_empty() || empty == Empty::HereAlone || empty == Empty::Here && !list.is_empty() {
                self.place(p);
            }
        }
    }

    /// The places of a class path: an empty one is the directory of the process, and `DIR/*` stands for the jars in DIR.
    fn of_classes(&mut self, list: &[u8]) -> Vec<String> {
        let list = java::shorter(list, BYTES / 2);
        list.split(|c| *c == b':').filter_map(|p| {
            let dir = p.strip_suffix(b"*").map(|d| &d[..d.iter().rposition(|c| *c == b'/').map_or(0, |s| s.max(1))]);
            self.path(dir.unwrap_or(p))
        }).collect()
    }

    pub fn classes(&mut self, list: &[u8]) {
        let places = self.of_classes(list);
        self.class_path.extend(places);
    }

    pub fn beside_classes(&mut self, list: &[u8]) {
        self.of_classes(list).into_iter().for_each(|p| self.put(p));
    }

    /// The last ":" of these says nothing, and no list at all is an error.
    pub fn modules(&mut self, list: &[u8]) {
        if !list.is_empty() {
            let places = self.of_classes(list.strip_suffix(b":").unwrap_or(list));
            self.modules.extend(places);
        }
    }
}

/// The first letter of each word counts, with a "-" or without.
fn perl_options(value: &[u8], f: &mut Found) {
    f.code |= value.split(|c| c.is_ascii_whitespace()).any(|w| w.strip_prefix(b"-").unwrap_or(w).first().is_some_and(|c| b"IMmd".contains(c)));
}

/// Letters up to one that has a value.
fn ruby_options(value: &[u8], f: &mut Found) {
    for w in value.split(|c| c.is_ascii_whitespace()).filter(|w| !w.starts_with(b"--")) {
        let letters = w.strip_prefix(b"-").unwrap_or(w);
        let end = letters.iter().enumerate().position(|(i, c)| *c == b'E' || *c == b':' && i > 0 && letters[i - 1] == b'W').unwrap_or(letters.len());
        f.code |= letters[..end].iter().any(|c| b"rI".contains(c));
    }
}

/// php.ini, or the directory with it and others. The host's own ones are in /etc.
fn php_settings(value: &[u8], f: &mut Found) {
    value.split(|c| *c == b':').filter(|p| !p.is_empty() && brings("php", b'c', p)).for_each(|p| f.place(p));
}

/// "?" stands for the name of the module, and an empty part (";;") for the usual places.
fn lua_path(value: &[u8], f: &mut Found) {
    for p in value.split(|c| *c == b';').filter(|p| !p.is_empty()) {
        let dir = p.iter().position(|c| *c == b'?').map_or(p, |q| &p[..p[..q].iter().rposition(|c| *c == b'/').map_or(0, |s| s + 1)]);
        f.place(dir);
    }
}

/// Words, with quotes around those that have blanks in them.
fn node_options(value: &[u8], f: &mut Found) {
    let text: Vec<u8> = value.iter().filter(|c| !b"\"\\".contains(c)).map(|c| if *c == b'_' { b'-' } else { *c }).collect();
    f.code |= text.split(|c| *c == b' ').any(|w| {
        let name = w.split(|c| *c == b'=').next().unwrap_or(w);
        name == b"-r" || name.strip_prefix(b"--").is_some_and(|n| NODE_LOADS.iter().any(|o| o.as_bytes() == n))
    });
}

/// `$(...)`, and the number in `${x[...]}` or `$((x[...]))`, which can have one in it as well; `${x@P}` works out the text of x once more.
fn prompt(value: &[u8], f: &mut Found) {
    let number = |s: &[u8]| s.iter().position(|c| *c == b']').is_some_and(|e| s[..e].iter().all(|c| c.is_ascii_digit()) || matches!(&s[..e], b"@" | b"*"));
    f.code |= value.contains(&b'`') || value.windows(2).any(|w| w == b"$(" || w == b"@P")
        || value.iter().enumerate().any(|(i, c)| *c == b'[' && i > 0 && value[i - 1] != b'\\' && value.contains(&b'$') && !number(&value[i + 1..]));
}

/// The directories where the desktop finds what programs bring; most of a session have the variable.
/// https://specifications.freedesktop.org/basedir-spec/latest/
fn desktop(value: &[u8], f: &mut Found) {
    const USUAL: &[&[u8]] = &[b"/usr/local/share", b"/usr/share", b"/var/lib/snapd/desktop", b"/var/lib/flatpak/exports/share"];
    value.split(|c| *c == b':').filter(|p| !p.is_empty() && !USUAL.contains(&p.strip_suffix(b"/").unwrap_or(p))).for_each(|p| f.place(p));
}

/// "..." stands for the usual places here; in any other list it is a directory with that name. `alone`: an empty list is the directory of the process.
fn guile_path(value: &[u8], alone: bool, f: &mut Found) {
    value.split(|c| *c == b':').filter(|p| *p != b"..." && (alone || !value.is_empty())).for_each(|p| f.place(p));
}

fn tcl_list(value: &[u8], f: &mut Found) {
    if value.iter().any(|c| b"{}\"\\$[".contains(c)) {
        f.code = true;
        return;
    }
    value.split(|c| c.is_ascii_whitespace()).filter(|p| !p.is_empty()).for_each(|p| f.place(p));
}

/// Functions that whole systems hand to every bash. `which` of Red Hat, https://gitlab.com/redhat/centos-stream/rpms/which/-/raw/c9s/which2.sh,
/// has the same text everywhere. The others are commands of a user's session, which no script of a package calls (inferred): Environment Modules,
/// https://github.com/envmodules/modules/blob/v5.5.0/init/bash.in, Lmod, https://github.com/TACC/Lmod/blob/8.7.59/init/bash.in, and
/// Software Collections, https://github.com/sclorg/scl-utils/blob/master/scl_source
fn usual_function(name: &[u8], value: &[u8], declare: Option<&[u8]>) -> bool {
    const WHICH: &str = "() { ( alias; eval ${which_declare} ) | /usr/bin/which --tty-only --read-alias --read-functions --show-tilde --show-dot $@ }";
    let name = name.strip_prefix(b"BASH_FUNC_").unwrap_or(name);
    match name.strip_suffix(b"%%").or_else(|| name.strip_suffix(b"()")).unwrap_or(name) {
        b"which" => declare.is_none_or(|d| d == b"declare -f") && String::from_utf8_lossy(value).split_whitespace().eq(WHICH.split(' ')),
        n => matches!(n, b"module" | b"ml" | b"_module_raw" | b"switchml" | b"scl" | b"settarg"),
    }
}

/// The name of an entry that is no variable: the path of the file that the interpreter was called by, when it was called by a name without a directory.
/// It is looked for in PATH then, by the interpreter too.
pub const CALLED: &[u8] = b"";
/// ... and of one that says that there was more
const MORE: &[u8] = b"...";

/// Adds to what a program runs what its environment brings. `env`: names and values; a name can come more than once.
pub fn add<'a>(r: &mut Ran, cwd: Option<&[u8]>, env: impl Iterator<Item = (&'a [u8], &'a [u8])> + Clone) {
    // (a tool of the JDK has no script, and can get other code all the same)
    if r.by.is_empty() || r.kind != "script" && !(r.kind == "file" && is_jvm(r.by)) {
        return;
    }
    let mut f = Found::new(cwd, &r.beside);
    for (name, value) in env.clone().filter(|e| !e.1.is_empty() || e.0.ends_with(b"PATH")) {
        match name {
            CALLED if looks_beside_its_name(r.by) => f.name(value),
            MORE => f.code = true,
            _ => {}
        }
        for v in ALL.iter().filter(|v| v.by.contains(&r.by) && v.is(name) && !r.options.any(v.off)) {
            match &v.holds {
                Code if name.starts_with(b"BASH_FUNC_") => f.code |= !usual_function(name, value, env.clone().find(|e| e.0 == b"which_declare").map(|e| e.1)),
                Code => f.code = true,
                Place => f.place(value),
                Places(empty) => f.places(value, *empty),
                Name => f.name(value),
                Other(read) => read(value, &mut f),
            }
        }
    }
    if let Some((first, others)) = java::first_place(std::mem::take(&mut f.class_path)) {
        // the class was to come from the directory of the process: now it does not
        if r.options.any(&[java::CLASSES]) && r.options.any(&[BY_NAME_TOO]) {
            r.path = first;
        } else {
            f.put(first);
        }
        others.into_iter().for_each(|p| f.put(p));
    }
    std::mem::take(&mut f.modules).into_iter().for_each(|p| f.put(p));
    r.preload |= f.code;
    r.beside.extend(f.beside);
}

/// The variables in what read() gives, or in /proc/PID/environ.
pub fn entries(raw: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> + Clone {
    raw.split(|c| *c == 0).filter_map(|e| {
        let at = e.iter().position(|c| *c == b'=')?;
        Some((&e[..at], &e[at + 1..]))
    })
}

/// The entry for a file that a program was called by.
pub fn called(path: &[u8]) -> Vec<u8> {
    [CALLED, b"=", path, b"\0"].concat()
}

/// Of an environment so much is read, and so much of it is kept: a process can have one of some megabytes.
const READ: u64 = 256 << 10;
const KEPT: usize = 4 << 10;

/// What a process has in its environment for the interpreter that it runs, each with a NUL behind it. `exe`: its program file, `first`: the name it was
/// called by. A program can write over its environment, and another user's needs CAP_SYS_PTRACE and CAP_DAC_READ_SEARCH (proc_pid_environ(5)).
pub fn read(pid: i32, exe: &[u8], first: &str, cwd: Option<&[u8]>) -> Vec<u8> {
    let Ok(exe) = std::str::from_utf8(exe) else { return Vec::new() };
    let by = interpreter(base(exe)).filter(|by| *by != LOADER);
    // of these the arguments say which interpreter it is
    let any = interpreter(base(exe)) == Some(LOADER) || is_many(exe.as_bytes());
    if !any && by.map_or(true, |by| !ALL.iter().any(|v| v.by.contains(&by))) {
        return Vec::new();
    }
    let mut raw = Vec::new();
    let Ok(f) = std::fs::File::open(format!("/proc/{}/environ", pid)) else { return Vec::new() };
    let _ = std::io::Read::read_to_end(&mut std::io::Read::take(f, READ), &mut raw);
    let mut out = Vec::new();
    let more = [MORE, b"=...\0"].concat();
    for (name, value) in entries(&raw) {
        if name == b"which_declare" || ALL.iter().any(|v| (any || v.by.iter().any(|b| Some(*b) == by)) && v.is(name)) {
            let value = if name == CLASSPATH.as_bytes() { java::shorter(value, KEPT / 2) } else { value.into() };
            if out.len() + name.len() + value.len() + 2 > KEPT {
                out.extend_from_slice(&more);
                return out;
            }
            out.extend([name, b"=", &value, b"\0"].concat());
        }
    }
    if raw.len() as u64 == READ {
        out.extend_from_slice(&more);
    }
    if by.is_some_and(looks_beside_its_name) && !first.is_empty() && !first.contains('/') {
        if let Some(path) = entries(&raw).find(|e| e.0 == b"PATH").and_then(|e| through_path(pid, first, e.1, cwd)) {
            out.extend(called(&path));
        }
    }
    out.shrink_to_fit();
    out
}

/// The file that a name finds in `path`, when that is none in a directory of the system. Such a directory can be on a file system that gives no answer:
/// another thread asks, only one at a time, and while it waits the first of them has to do. One that does not begin with "/" can have it when nobody
/// knows here where the process is.
fn through_path(pid: i32, name: &str, path: &[u8], cwd: Option<&[u8]>) -> Option<Vec<u8>> {
    static ASKS: AtomicBool = AtomicBool::new(false);
    const TIMEOUT: Duration = Duration::from_millis(200);
    let there = move |p: &[u8]| {
        if !p.starts_with(b"/") {
            return true;
        }
        let p = [format!("/proc/{}/root", pid).as_bytes(), p].concat();
        std::fs::metadata(std::ffi::OsStr::from_bytes(&p)).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    let mut before = Vec::new();
    for d in path.split(|c| *c == b':') {
        let p = absolute(&[if d.is_empty() { b"." } else { d }, b"/", name.as_bytes()].concat(), cwd);
        if !std::str::from_utf8(&p).is_ok_and(in_system) {
            before.push(p);
        } else if there(&p) {
            break;
        }
    }
    let first = before.first()?.clone();
    if ASKS.swap(true, Ordering::AcqRel) {
        return Some(first);
    }
    let (tx, rx) = channel();
    let asks = std::thread::Builder::new().name("path".into()).stack_size(1 << 16).spawn(move || {
        let found = before.into_iter().take(64).find(|p| there(p));
        ASKS.store(false, Ordering::Release);
        let _ = tx.send(found);
    });
    if asks.is_err() {
        ASKS.store(false, Ordering::Release);
        return Some(first);
    }
    rx.recv_timeout(TIMEOUT).unwrap_or(Some(first))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::{ran, runs};

    /// What the variables add to `line`, which runs a script: "code", and the places. `env`: `NAME=value`, "~" is a blank.
    fn adds(exe: &str, line: &str, env: &[&str]) -> String {
        let argv: Vec<String> = line.split(' ').map(String::from).collect();
        let cwd = Some(&b"/srv/w"[..]);
        let mut r = ran(exe, &argv, cwd, "");
        assert!(r.kind == "script" && !r.preload, "{}", line);
        r.beside.clear();
        let raw: String = env.iter().map(|e| e.replace('~', " ") + "\0").collect();
        add(&mut r, cwd, entries(raw.as_bytes()));
        [r.preload.then(|| "code".to_string()).into_iter().collect(), r.beside].concat().join(" ")
    }

    /// Each value was tried out with the interpreter itself.
    #[test]
    fn what_a_variable_brings() {
        let py = |line: &str, env: &str| adds("/usr/bin/python3.14", &format!("{} /usr/bin/a", line), &[env]);
        assert_eq!(["PYTHONPATH=/tmp", "PYTHONPATH=/tmp:/usr/share", "PYTHONPATH=", "PYTHONPATH=/usr/lib:", "PYTHONPATH=lib", "PYTHONPATH=...:/usr/lib", "PYTHONHOME=/tmp", "PYTHONPLATLIBDIR=lib64", "PYTHONPLATLIBDIR=../../tmp/x", "PYTHONUSERBASE=/tmp",
                    "PYTHONPYCACHEPREFIX=/tmp", "PYTHONINSPECT=1", "PYTHONEXECUTABLE=/tmp/v/bin/python", "PYTHONEXECUTABLE=/usr/bin/python3", "__PYVENV_LAUNCHER__=/tmp/v/bin/python", "PYTHONWARNINGS=ignore", "PERL5LIB=/tmp"].map(|e| py("python3", e)),
                   ["/tmp", "/tmp /usr/share", "", "/usr/lib /srv/w", "/srv/w/lib", "/srv/w/... /usr/lib", "/tmp", "", "code", "/tmp", "/tmp", "code", "/tmp/v/bin/python", "", "/tmp/v/bin/python", "", ""]);
        assert_eq!([("python3 -E", "PYTHONPATH=/tmp"), ("python3 -I", "PYTHONPATH=/tmp"), ("python3 -s", "PYTHONPATH=/tmp"), ("python3 -s", "PYTHONUSERBASE=/tmp"), ("python3 -E", "PYTHONUSERBASE=/tmp"), ("python3 -I", "PYTHONEXECUTABLE=/tmp/x")].map(|x| py(x.0, x.1)),
                   ["", "", "/tmp", "", "/tmp", "/tmp/x"]);
        let perl = |line: &str, env: &str| adds("/usr/bin/perl", &format!("{} /usr/bin/a", line), &[env]);
        assert_eq!(["PERL5LIB=/tmp:", "PERLLIB=/tmp", "PERL5OPT=-Mx", "PERL5OPT=Mx", "PERL5OPT=-w~-Mx", "PERL5OPT=-w~Ix", "PERL5OPT=-CS~-mx", "PERL5OPT=-d:x", "PERL5OPT=-w", "PERL5OPT=-CSMX", "PERL_USE_UNSAFE_INC=1", "PERL_USE_UNSAFE_INC=0"].map(|e| perl("perl", e)),
                   ["/tmp", "/tmp", "code", "code", "code", "code", "code", "code", "", "", "/srv/w", ""]);
        assert_eq!([perl("perl -T", "PERL5LIB=/tmp"), perl("perl -t", "PERL5OPT=-Mx"), perl("perl -w", "PERL5LIB=/tmp")], ["", "", "/tmp"]);
        let ruby = |line: &str, env: &str| adds("/usr/bin/ruby3.3", &format!("{} /usr/bin/a", line), &[env]);
        assert_eq!(["RUBYLIB=/tmp:", "RUBYOPT=-r/tmp/x", "RUBYOPT=-r~set", "RUBYOPT=-wr/tmp/x", "RUBYOPT=-W0r/tmp/x", "RUBYOPT=rset", "RUBYOPT=-I/tmp", "RUBYOPT=-W:no-deprecated", "RUBYOPT=-Eru", "RUBYOPT=--enable=yjit", "RUBYOPT=-w", "GEM_HOME=/tmp",
                    "GEM_PATH=/tmp:/usr/share", "BUNDLER_SETUP=/tmp/x", "RUBYGEMS_GEMDEPS=-", "RUBYGEMS_GEMDEPS=/tmp/Gemfile"].map(|e| ruby("ruby", e)),
                   ["/tmp", "code", "code", "code", "code", "code", "code", "", "", "", "", "/tmp", "/tmp /usr/share", "/tmp/x", "code", "/tmp/Gemfile"]);
        assert_eq!([("ruby --disable=gems", "GEM_HOME=/tmp"), ("ruby --disable=gems", "RUBYOPT=-rx"), ("ruby --disable=rubyopt", "RUBYOPT=-rx"), ("ruby --disable=all", "RUBYLIB=/tmp")].map(|x| ruby(x.0, x.1)), ["", "code", "", "/tmp"]);
        let php = |line: &str, env: &str| adds("/usr/bin/php8.5", &format!("{} /usr/bin/a", line), &[env]);
        assert_eq!(["PHPRC=/tmp", "PHPRC=/etc/php/8.5/cli", "PHPRC=/etc/../tmp", "PHPRC=.", "PHP_INI_SCAN_DIR=:/tmp", "PHP_INI_SCAN_DIR=/etc/php/8.5/cli/conf.d", "SCRIPT_FILENAME=/tmp/x"].map(|e| php("php", e)),
                   ["/tmp", "", "/etc/../tmp", "/srv/w", "/tmp", "", ""]);
        assert_eq!([("php -n", "PHPRC=/tmp"), ("php -c /etc/php", "PHPRC=/tmp"), ("php -n", "PHP_INI_SCAN_DIR=/tmp"), ("php -c /etc/php", "PHP_INI_SCAN_DIR=/tmp")].map(|x| php(x.0, x.1)), ["", "", "", "/tmp"]);
        assert_eq!(adds("/usr/bin/php-cgi8.5", "php-cgi /usr/bin/a", &["SCRIPT_FILENAME=/tmp/x", "PHPRC=/tmp"]), "/tmp/x /tmp");
        for exe in ["/usr/bin/lua5.4", "/usr/bin/luajit"] {
            let lua = |line: &str, env: &str| adds(exe, &format!("{} /usr/bin/a", line), &[env]);
            assert_eq!(["LUA_INIT=x()", "LUA_INIT_5_4=@/tmp/x", "LUA_PATH=/tmp/?.lua;;", "LUA_PATH_5_4=/usr/share/lua/5.4/?.lua;/usr/share/lua/5.4/?/init.lua", "LUA_CPATH=./?.so", "LUA_PATH=?.lua", "LUA_PATH=/tmp/x.lua", "LUA_PATH=;;"].map(|e| lua("lua", e)),
                       ["code", "code", "/tmp/", "/usr/share/lua/5.4/ /usr/share/lua/5.4/", "/srv/w", "/srv/w", "/tmp/x.lua", ""]);
            assert_eq!([lua("lua -E", "LUA_INIT=x()"), lua("lua -E", "LUA_PATH=/tmp/?.lua")], ["", ""]);
        }
        let node = |line: &str, env: &str| adds("/usr/bin/node", &format!("{} /usr/bin/a", line), &[env]);
        assert_eq!(["NODE_OPTIONS=--require=/tmp/x.js", "NODE_OPTIONS=--require~/tmp/x.js", "NODE_OPTIONS=-r~/tmp/x.js", "NODE_OPTIONS=\"--import=/tmp/a~b.mjs\"", "NODE_OPTIONS=--no-warnings~--experimental_loader=/tmp/x", "NODE_OPTIONS=--max-old-space-size=4096",
                    "NODE_PATH=/tmp:", "NODE_COMPILE_CACHE=/tmp"].map(|e| node("node", e)), ["code", "code", "code", "code", "code", "", "/tmp", "/tmp"]);
        assert_eq!([node("node --no-global-search-paths", "NODE_PATH=/tmp"), node("node --no-global-search-paths", "NODE_OPTIONS=-r~x")], ["", "code"]);
    }

    #[test]
    fn what_a_variable_brings_to_a_shell() {
        let bash = |line: &str, env: &str| adds("/usr/bin/bash", &format!("{} /usr/bin/a", line), &[env]);
        assert_eq!(["BASH_ENV=/tmp/x", "BASH_ENV=x", "BASH_ENV=$(x)", "BASH_ENV=`x`", "BASH_ENV=", "ENV=/tmp/x", "PS4=+$(x)~", "PS4=+`x`", "PS4=+${BASH_SOURCE}@${LINENO}(${FUNCNAME[0]-}):~", "PS4=${a[$(x)]}", "PS4=${a[x]}", "PS4=${x@P}", "PS4=+~", "PS4=[x]~", "PS4=\\[$x\\]"].map(|e| bash("bash", e)),
                   ["/tmp/x", "/srv/w/x", "code", "code", "", "", "code", "code", "", "code", "code", "code", "", "", ""]);
        assert_eq!([("bash -p", "BASH_ENV=/tmp/x"), ("bash --posix", "BASH_ENV=/tmp/x"), ("sh", "BASH_ENV=/tmp/x"), ("sh5", "BASH_ENV=/tmp/x"), ("bash -p +p", "BASH_ENV=/tmp/x"), ("bash -o posix", "BASH_ENV=/tmp/x"), ("bash -p", "PS4=`x`"), ("sh", "PS4=`x`")].map(|x| bash(x.0, x.1)),
                   ["", "", "", "/tmp/x", "/tmp/x", "", "", "code"]);
        // functions: any but those that a whole system has
        assert_eq!(["BASH_FUNC_ls%%=()~{~x;~}", "BASH_FUNC_ls()=()~{~x;~}", "BASH_FUNC_module%%=()~{~x;~}", "BASH_FUNC_which%%=()~{~x;~}", "BASH_FUNC_which%%=()~{~~(~alias;\n~eval~${which_declare}~)~|~/usr/bin/which~--tty-only~--read-alias~--read-functions~--show-tilde~--show-dot~$@\n}"].map(|e| bash("bash", e)),
                   ["code", "code", "", "code", ""]);
        let which = "BASH_FUNC_which%%=()~{~~(~alias;\n~eval~${which_declare}~)~|~/usr/bin/which~--tty-only~--read-alias~--read-functions~--show-tilde~--show-dot~$@\n}";
        assert_eq!(["which_declare=declare~-f", "which_declare=/tmp/x"].map(|d| adds("/usr/bin/bash", "bash /usr/bin/a", &[d, which])), ["", "code"]);
        assert_eq!(adds("/usr/bin/bash", "sh -p /usr/bin/a", &["BASH_FUNC_ls%%=()~{~x;~}"]), "");
        let of = |exe: &str, line: &str, env: &str| adds(&format!("/usr/bin/{}", exe), &format!("{} /usr/bin/a", line), &[env]);
        for (exe, line, env, brings) in [
            ("dash", "sh", "PS4=$(x)", "code"), ("dash", "sh", "BASH_ENV=/tmp/x", ""), ("dash", "sh", "ENV=/tmp/x", ""), ("busybox", "busybox sh", "PS4=$(x)", "code"), ("yash", "yash", "PS4=$(x)", ""),
            ("zsh", "zsh", "ZDOTDIR=/tmp", "/tmp"), ("zsh", "zsh -f", "ZDOTDIR=/tmp", ""), ("zsh", "zsh", "FPATH=", "/srv/w"), ("zsh", "zsh", "FPATH=/usr/share:", "/usr/share /srv/w"), ("mksh", "mksh", "FPATH=/tmp", "/tmp"),
            ("fish", "fish", "XDG_CONFIG_HOME=/tmp", "/tmp"), ("fish", "fish", "XDG_DATA_DIRS=/usr/local/share:/usr/share:/var/lib/snapd/desktop", ""), ("fish", "fish", "XDG_DATA_DIRS=/usr/share/:/tmp", "/tmp"),
            ("fish", "fish -N", "XDG_CONFIG_HOME=/tmp", ""), ("fish", "fish -N", "fish_function_path=/tmp", "/tmp"), ("tcsh", "tcsh", "PS4=$(x)", ""),
            ("tclsh8.6", "tclsh", "TCL_LIBRARY=/tmp", "/tmp"), ("tclsh8.6", "tclsh", "TCLLIBPATH=/tmp~/usr/share", "/tmp /usr/share"), ("tclsh8.6", "tclsh", "TCLLIBPATH={/tmp/a~b}", "code"),
            ("tclsh8.6", "tclsh", "TCL8_6_TM_PATH=/tmp", "/tmp"), ("tclsh8.6", "tclsh", "TCL8.6_TM_PATH=/tmp", "/tmp"), ("expect", "expect", "DOTDIR=/tmp", "/tmp"), ("expect", "expect -n", "DOTDIR=/tmp", ""),
            ("wish8.6", "wish", "TK_LIBRARY=/tmp", "/tmp"), ("jimsh", "jimsh", "JIMLIB=/tmp", "/tmp"),
            ("guile-3.0", "guile", "GUILE_LOAD_PATH=/tmp:...", "/tmp"), ("guile-3.0", "guile", "GUILE_LOAD_PATH=...:", "/srv/w"), ("guile-3.0", "guile", "GUILE_EXTENSIONS_PATH=...", "/srv/w/..."), ("guile-3.0", "guile", "GUILE_LOAD_PATH=", "/srv/w"), ("guile-3.0", "guile", "GUILE_LOAD_COMPILED_PATH=", ""), ("guile-3.0", "guile", "XDG_CACHE_HOME=/tmp", "/tmp"),
            ("gawk", "gawk -f", "AWKPATH=/tmp", "/tmp"), ("gawk", "gawk -f", "AWKPATH=:/usr/share/awk", "/srv/w /usr/share/awk"), ("gawk", "gawk -f", "AWKPATH=", ""), ("gawk", "gawk -c -f", "AWKPATH=/tmp", ""),
        ] {
            assert_eq!(of(exe, line, env), brings, "{} {}", line, env);
        }
    }

    #[test]
    fn long_ones() {
        let py = |env: &[&str]| adds("/usr/bin/python3.14", "python3 /usr/bin/a", env);
        let list = |n: usize| format!("PYTHONPATH={}", vec!["/usr/share"; n].join(":"));
        assert!(!py(&[&list(128)]).starts_with("code") && py(&[&list(129)]).starts_with("code") && py(&[&format!("PYTHONPATH=/{}", "x".repeat(5000))]) == "code");
        // ... or in bytes
        let long = |n: usize| format!("PYTHONPATH={}", vec![format!("/{}", "x".repeat(1023)); n].join(":"));
        assert!(!py(&[&long(8)]).starts_with("code") && py(&[&long(9)]).starts_with("code"));
        // a name that comes twice: any of them can be the one that counts
        assert_eq!(py(&["PYTHONPATH=/usr/share", "PYTHONPATH=/tmp"]), "/usr/share /tmp");
        assert_eq!((py(&["...=..."]), py(&["=/tmp/v/bin/python3"]), py(&["=/usr/bin/python3"]), py(&["=python3"])), ("code".into(), "/tmp/v/bin/python3".into(), String::new(), "/srv/w/python3".into()));
        // only beside a script
        for line in ["python3 -c x", "python3", "python3 -"] {
            let mut r = ran("/usr/bin/python3.14", &line.split(' ').map(String::from).collect::<Vec<_>>(), None, "");
            let before = r.clone();
            add(&mut r, None, entries(b"PYTHONPATH=/tmp\0"));
            assert_eq!(r, before);
        }
        // where the process is is not known
        let mut r = ran("/usr/bin/python3.14", &["python3".into(), "/usr/bin/a".into()], None, "");
        add(&mut r, None, entries(b"PYTHONPATH=lib\0"));
        assert!(r.preload);
        assert_eq!(runs("/usr/bin/python3.14", ["python3", "/usr/bin/a"].into_iter(), None).into_ran("/usr/bin/python3.14", String::new(), "").beside.len(), 0);
    }

    /// What is kept of the environment of a process that lives.
    #[test]
    fn of_a_process() {
        let Some(python) = ["/usr/bin/python3"].iter().find_map(|p| std::fs::canonicalize(p).ok()?.into_os_string().into_string().ok()) else { return };
        let d = std::env::temp_dir().join(format!("amod-env-{}", std::process::id()));
        std::fs::create_dir_all(d.join("bin")).unwrap();
        std::os::unix::fs::symlink(&python, d.join("bin/python3")).unwrap();
        let bin = d.join("bin").to_str().unwrap().to_string();
        let with = |cwd: Option<&[u8]>, path: &str, first: &str, more: &[(&str, &str)]| {
            use std::os::unix::process::CommandExt;
            let mut c = std::process::Command::new(&python).arg0(first).args(["-c", "input()"]).env_clear().env("PATH", path).env("OTHER", "x").envs(more.iter().copied()).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::null()).spawn().unwrap();
            let pid = c.id() as i32;
            while std::fs::read_link(format!("/proc/{}/exe", pid)).map_or(true, |e| e.as_os_str() != python.as_str()) || std::fs::read(format!("/proc/{}/cmdline", pid)).map_or(true, |c| c.is_empty()) {
                std::thread::sleep(Duration::from_millis(1));
            }
            let got = read(pid, python.as_bytes(), first, cwd);
            let _ = c.kill();
            let _ = c.wait();
            String::from_utf8(got).unwrap().replace('\0', "|")
        };
        let of = |path: &str, first: &str, more: &[(&str, &str)]| with(Some(b"/"), path, first, more);
        assert_eq!(of("/usr/bin", "python3", &[("PYTHONPATH", "/tmp"), ("PERL5LIB", "/x")]), "PYTHONPATH=/tmp|");
        assert_eq!(of(&format!("{}:/usr/bin", bin), "python3", &[]), format!("=/{}/python3|", bin.trim_start_matches('/')));
        assert_eq!(of(&format!("/no such:/usr/bin:{}", bin), "python3", &[]), "");
        assert_eq!(of(&format!("{}:/usr/bin", bin), "/usr/bin/python3", &[]), "");
        // a directory that only the process knows; one that it does not get to
        assert_eq!((of("v/bin:/usr/bin", "python3", &[]), with(None, "v/bin:/usr/bin", "python3", &[]), with(None, "/usr/bin:v/bin", "python3", &[])), (String::new(), "=v/bin/python3|".into(), String::new()));
        assert_eq!(with(None, &format!("{}::/usr/bin", bin), "python3", &[]), format!("=/{}/python3|", bin.trim_start_matches('/')));
        assert_eq!(of("/usr/bin", "python3", &[("PYTHONPATH", &"x".repeat(5000))]), "...=...|");
        std::fs::remove_dir_all(&d).unwrap();
        assert!(read(i32::MAX, python.as_bytes(), "python3", None).is_empty() && read(std::process::id() as i32, b"/usr/bin/ls", "ls", None).is_empty());
    }

    /// Laurel has to write down what this module reads of an exec event.
    #[test]
    fn as_in_the_settings_of_laurel() {
        let conf = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../laurel/config.toml")).unwrap();
        let list = conf.split_once("\nexecve-env = [").unwrap().1.split_once("\n]").unwrap().0;
        let names: Vec<&str> = list.lines().map(|l| l.split('#').next().unwrap()).flat_map(|l| l.split(',')).map(|n| n.trim().trim_matches('"')).filter(|n| !n.is_empty()).collect();
        // in most sessions, or long: left to the watchers, which read them from the process
        const NOT: &[&str] = &["XDG_DATA_DIRS", "BASH_FUNC_*", "JAVA_HOME"];
        for v in ALL.iter().filter(|v| !NOT.contains(&v.name)) {
            let some = v.name.replace('*', "8_6");
            assert!(names.iter().any(|n| n.strip_suffix('*').map_or(*n == some, |n| some.starts_with(n))), "{}", v.name);
        }
    }
}
