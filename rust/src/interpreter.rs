//! Which interpreter a program is, by the name of its file, and how those read their arguments that are no shell and have no letters for options as
//! Python has them (program.rs). A name counts only for the file of a package: any other file is a program of no package, whatever it is called
//! (Packages::ran). The interpreters were given the lines of the tests, and ran what the functions name; R, gjs and wish were not at hand, and are read
//! after their source code alone.
//!
//! The names are those that a package of Debian may start its scripts with, with a version or without, and what other distributions call the same
//! programs. https://salsa.debian.org/lintian/lintian/-/raw/master/data/scripts/interpreters,
//! https://salsa.debian.org/lintian/lintian/-/raw/master/data/scripts/versioned-interpreters

use std::iter::Peekable;
use crate::identity::{loader_name, LOADER};
use crate::java;
use crate::program::{a_file, cut, Program, Seen, Word, INTERPRETERS, SHELLS};

/// More interpreters of which each reads its arguments in a way of its own.
pub const MORE: &[&str] = &["php-cgi", "phpdbg", "luajit", "tclsh", "wish", "expect", "jimsh", "guile", "awk", "gjs", "R", "rc", "sash", "dotnet"];
/// These run the file that is their first word. How they read options is not known here: a line that begins with one runs nobody knows what.
pub const FIRST: &[&str] = &["appletviewer", "clisp", "csi", "escript", "fontforge", "gbr", "gbx", "gforth", "gnuplot", "gosh", "mono", "mono-sgen", "newlisp",
                             "ngraph", "nickle", "ocamlrun", "octave", "octave-cli", "perl6", "pforth", "pwsh", "r", "racket", "raku", "rakudo", "regina", "rexx", "Rscript",
                             "sbcl", "slsh", "stap", "swipl", "trs", "yorick"];
/// What interpreter() says of all of those
pub const OTHER: &str = "other";
/// Other names, of a program that is the same or reads the same options
const ALSO: &[(&str, &str)] = &[
    ("platform-python", "python"), ("pypy", "python"), ("micropython", "python"), ("debugperl", "perl"), ("ruby-mri", "ruby"), ("nodejs", "node"), ("gjs-console", "gjs"),
    ("gawk", "awk"), ("mawk", "awk"), ("nawk", "awk"), ("original-awk", "awk"), ("goawk", "awk"), ("rzsh", "zsh"), ("bsd-csh", "csh"), ("hush", "ash"),
    ("rksh", "ksh"), ("pdksh", "ksh"), ("oksh", "ksh"), ("loksh", "ksh"), ("posh", "ksh"), ("rmksh", "mksh"), ("lksh", "mksh"), ("rlksh", "mksh"),
];
/// Words in the name of a file that say how it was built: python3-dbg, zsh-static, perl5.40-x86_64-linux-gnu, gnuplot-nox
const BUILT: &[&str] = &["static", "dbg", "debug", "beta", "d", "t", "m", "x", "linux", "gnu", "pc", "thread", "multi", "cli", "nox", "qt"];
/// The processors whose programs QEMU runs (qemu-aarch64). qemu-system-aarch64 is a machine, and qemu-img a tool
const CPUS: &[&str] = &["aarch64", "alpha", "arm", "hppa", "i386", "loongarch", "m68k", "mips", "ppc", "riscv", "s390", "sh4", "sparc", "x86"];

/// The interpreter that a program is: "python" for python3.14, platform-python3.6 and pypy3. `name`: that of its file, or what program() made of it.
pub fn interpreter(name: &str) -> Option<&'static str> {
    // "bash (deleted)": replaced by an upgrade while it runs
    let name = name.strip_suffix(" (deleted)").unwrap_or(name);
    if loader_name(name) || matches!(name, LOADER | "ld-") || name.starts_with("ld-linux") || name.starts_with("ld-musl") {
        return Some(LOADER);
    }
    let name = name.split('.').next().unwrap_or(name);
    if let Some(cpu) = name.strip_prefix("qemu-") {
        return CPUS.iter().any(|c| cpu.starts_with(c)).then_some(OTHER);
    }
    let known = |n: &str| {
        let n = ALSO.iter().find(|a| a.0 == n).map_or(n, |a| a.1);
        SHELLS.iter().chain(INTERPRETERS).chain(MORE).find(|k| **k == n).copied().or_else(|| java::called(n)).or_else(|| FIRST.contains(&n).then_some(OTHER))
    };
    let letters = name.find(|c: char| !c.is_ascii_alphabetic()).unwrap_or(name.len());
    let built = |rest: &str| rest.split(|c: char| !c.is_ascii_alphabetic()).all(|w| w.is_empty() || BUILT.contains(&w));
    known(name).or_else(|| known(name.trim_end_matches(|c: char| c.is_ascii_digit() || matches!(c, '-' | '_'))))
        .or_else(|| known(&name[..letters]).filter(|_| built(&name[letters..])))
}

pub fn is_shell(name: &str) -> bool {
    interpreter(name).is_some_and(|i| SHELLS.contains(&i))
}

/// An interpreter that is no shell.
pub fn is_interpreter(name: &str) -> bool {
    interpreter(name).is_some_and(|i| !SHELLS.contains(&i))
}

/// `sh -c` and `awk '{print $1}'` are everywhere, in the scripts of packages too: there the program itself counts, not the text.
pub fn text_is_everywhere(by: &str) -> bool {
    SHELLS.contains(&by) || by == "awk"
}

/// Python, PHP and Tcl take what lies beside the file whose name they were called by, and they can be called by any: pyvenv.cfg, php.ini, a
/// directory lib. https://github.com/python/cpython/blob/v3.14.0/Modules/getpath.py,
/// https://github.com/php/php-src/blob/php-8.5.0/main/php_ini.c (php_init_config), https://www.tcl-lang.org/man/tcl8.6/TclCmd/library.htm
/// (auto_path), https://github.com/msteveb/jimtcl/blob/0.83/initjimsh.tcl
pub fn looks_beside_its_name(by: &str) -> bool {
    matches!(by, "python" | "php" | "php-cgi" | "phpdbg" | "tclsh" | "wish" | "expect" | "jimsh")
}

/// What `ld.so [options] PROGRAM` starts, and whether an option brings other code: the arguments are taken up to that program. None: it starts
/// none. glibc: https://man7.org/linux/man-pages/man8/ld.so.8.html, https://github.com/bminor/glibc/blob/glibc-2.42/elf/rtld.c (dl_main);
/// musl (`--preload=x.so` too): https://git.musl-libc.org/cgit/musl/tree/ldso/dynlink.c?h=v1.2.5 (__dls3)
pub fn behind_loader<A: Word>(args: &mut dyn Iterator<Item = A>) -> Option<(A, bool)> {
    let mut more = false;
    loop {
        let a = args.next()?;
        let Some(o) = a.as_ref().strip_prefix(b"--") else { return Some((a, more)) };
        let end = o.iter().position(|c| *c == b'=');
        match &o[..end.unwrap_or(o.len())] {
            b"" => return args.next().map(|p| (p, more)),
            // (the last one is the name to call it by: looks_beside_its_name)
            b"preload" | b"audit" | b"library-path" | b"argv0" => more = true,
            b"inhibit-rpath" | b"glibc-hwcaps-prepend" | b"glibc-hwcaps-mask" => {}
            b"inhibit-cache" => continue,
            _ => return None,
        }
        if end.is_none() {
            args.next();
        }
    }
}

/// tclsh, wish and jimsh. https://www.tcl-lang.org/man/tcl8.6/UserCmd/tclsh.htm,
/// https://github.com/tcltk/tcl/blob/core-8-6-16/generic/tclMain.c (Tcl_MainEx), https://github.com/tcltk/tk/blob/core-8-6-16/generic/tkMain.c
/// (Tk_MainEx: also `-file`), https://github.com/msteveb/jimtcl/blob/0.83/jimsh.c
pub(crate) fn tcl<A: Word>(name: &str, args: &mut dyn Iterator<Item = A>) -> Program<A> {
    let Some(first) = args.next() else { return Program::Stdin };
    let a = first.as_ref();
    let script = match a {
        _ if name == "jimsh" && a == b"-e" => return Program::Text(args.next()),
        // (a file with a "-" is one)
        _ if name == "jimsh" => return a_file(first, false),
        b"-encoding" => {
            args.next();
            args.next()
        }
        _ if name == "wish" && a.len() > 1 && b"-file".starts_with(a) => args.next(),
        _ => Some(first),
    };
    script.filter(|f| !f.as_ref().starts_with(b"-")).map_or(Program::Stdin, |f| a_file(f, false))
}

/// https://www.gnu.org/software/guile/manual/html_node/Command_002dline-Options.html
pub(crate) fn guile<A: Word>(args: &mut dyn Iterator<Item = A>) -> Program<A> {
    let mut preload = false;
    let script = loop {
        let Some(arg) = args.next() else { break None };
        match arg.as_ref() {
            // behind "\" comes the script, and its second line has more options
            b"-s" | b"\\" => break args.next(),
            b"-c" => return Program::Text(args.next()),
            b"--" => break None,
            b"-L" | b"-C" | b"-l" => {
                args.next();
                preload = true;
            }
            b"-x" | b"-e" => drop(args.next()),
            // code from a connection
            a if a.starts_with(b"--listen") => preload = true,
            a if a.starts_with(b"-") => {}
            _ => break Some(arg),
        }
    };
    script.map_or(Program::Stdin, |s| a_file(s, preload))
}

/// https://cran.r-project.org/doc/manuals/r-release/R-intro.html#Invoking-R-from-the-command-line,
/// https://github.com/wch/r-source/blob/tags/R-4-5-2/src/unix/system.c (Rf_initialize_R). Rscript starts R with --file
pub(crate) fn r<A: Word>(args: &mut dyn Iterator<Item = A>) -> Program<A> {
    while let Some(arg) = args.next() {
        match arg.as_ref() {
            b"--args" => break,
            b"-e" => return Program::Text(args.next()),
            b"-f" => return args.next().map_or(Program::Stdin, |f| a_file(f, false)),
            a if a.starts_with(b"--file=") => return a_file(arg.behind(7), false),
            a if a == crate::program::NOT_KNOWN => return Program::NotKnown,
            _ => {}
        }
    }
    Program::Stdin
}

/// `dotnet app.dll` and `dotnet exec app.dll`: an application ends with .dll or .exe. Since .NET 10 a source file can stand there as well, any with "#!" in it. Another word is a
/// command of the SDK (build, run, test): what runs then is what a project says.
/// https://github.com/dotnet/runtime/blob/v9.0.0/src/native/corehost/fxr/command_line.cpp (parse_args, parse_known_args),
/// https://github.com/dotnet/sdk/blob/v10.0.100/src/Cli/dotnet/Program.cs (TryRunFileBasedApp),
/// https://github.com/dotnet/sdk/blob/v10.0.100/src/Cli/dotnet/Commands/Run/VirtualProjectBuildingCommand.cs (IsValidEntryPointPath)
pub(crate) fn dotnet<A: Word>(args: &mut dyn Iterator<Item = A>) -> Program<A> {
    // the value of each is the next word, and these say where more code is
    const LOADS: &[&str] = &["--additionalprobingpath", "--additional-deps", "--depsfile", "--runtimeconfig"];
    const OTHERS: &[&str] = &["--fx-version", "--roll-forward", "--roll-forward-on-no-candidate-fx"];
    let (mut args, mut more) = (args.peekable(), false);
    let exec = args.next_if(|a| a.as_ref().eq_ignore_ascii_case(b"exec")).is_some();
    loop {
        let Some(word) = args.next() else { return Program::Itself };
        let w = word.as_ref();
        let one_of = |names: &[&str]| names.iter().any(|n| w.eq_ignore_ascii_case(n.as_bytes()));
        let ends = |e: &str| w.len() > e.len() && w[w.len() - e.len()..].eq_ignore_ascii_case(e.as_bytes());
        if one_of(LOADS) || one_of(OTHERS) {
            more |= one_of(LOADS);
            args.next();
        } else if ends(".dll") || ends(".exe") || !exec && !w.starts_with(b"-") && (ends(".cs") || w.contains(&b'/')) {
            return a_file(word, more);
        } else {
            return Program::NotKnown;
        }
    }
}

pub(crate) fn first_word<A: Word>(args: &mut dyn Iterator<Item = A>) -> Program<A> {
    match args.next() {
        None => Program::Stdin,
        Some(a) if a.as_ref().starts_with(b"-") && a.as_ref().len() > 1 => Program::NotKnown,
        Some(a) => a_file(a, false),
    }
}

/// An option of awk: the letter, and its value when it has one.
/// - https://pubs.opengroup.org/onlinepubs/9799919799/utilities/awk.html
/// - gawk: https://www.gnu.org/software/gawk/manual/html_node/Options.html, https://git.savannah.gnu.org/cgit/gawk.git/tree/main.c?h=gawk-5.3.2
///   (parse_args). The beginning of a name is enough, and `-W file=x.awk` is `--file=x.awk`
/// - mawk: https://invisible-island.net/mawk/manpage/mawk.html. Only `-W exec`; there can be a list of such words
/// - the original one: https://github.com/onetrue-awk/awk/blob/20250116/awk.1. -safe is an option there
fn awk_option<A: Word>(arg: A, args: &mut Peekable<&mut dyn Iterator<Item = A>>, seen: &mut Seen) -> (u8, Option<A>) {
    const NAMES: &[(&str, u8)] = &[("assign", b'v'), ("exec", b'E'), ("field-separator", b'F'), ("file", b'f'), ("include", b'i'), ("load", b'l'), ("source", b'e'),
                                   ("debug", b'D'), ("traditional", b'c')];
    let a = arg.as_ref();
    if a == b"-safe" {
        return (0, None);
    }
    if a[1] != b'-' && a[1] != b'W' {
        let n = a[1..].iter().take_while(|c| !b"fvFeEilZdDopL".contains(c)).count() + 1;
        a[1..n].iter().for_each(|c| seen.set(*c, true));
        return match a.get(n) {
            None => (0, None),
            // these have a value only in the same word
            Some(c) if b"dDopL".contains(c) => (*c, None),
            Some(c) => (*c, if a.len() > n + 1 { Some(arg.behind(n + 1)) } else { args.next() }),
        };
    }
    let word = if a == b"-W" { args.next() } else { Some(arg.behind(2)) };
    let Some(word) = word else { return (0, None) };
    let w = word.as_ref();
    let end = w.iter().position(|c| *c == b'=');
    let name = w[..end.unwrap_or(w.len())].rsplit(|c| *c == b',').next().unwrap_or(b"");
    match NAMES.iter().find(|n| !name.is_empty() && n.0.as_bytes().starts_with(name)) {
        Some((_, c @ (b'c' | b'D'))) => {
            seen.set(*c, true);
            (*c, None)
        }
        Some((_, c)) => (*c, if let Some(e) = end { Some(word.behind(e + 1)) } else {
            // of mawk `-W i` has no value (interactive)
            args.next_if(|n| !n.as_ref().starts_with(b"-") || n.as_ref().len() == 1)
        }),
        None => (0, None),
    }
}

/// Without -f, or -E of gawk, the first word is the program.
pub(crate) fn awk<A: Word>(args: &mut dyn Iterator<Item = A>, seen: &mut Seen) -> Program<A> {
    let mut args = args.peekable();
    // the first file, and whether there is other code beside it
    let (mut script, mut more, mut code) = (None, false, None);
    let text = loop {
        let Some(arg) = args.next() else { break None };
        match arg.as_ref() {
            b"--" => break args.next(),
            a if a.len() < 2 || a[0] != b'-' => break Some(arg),
            a if cut(a) => return Program::NotKnown,
            _ => {}
        }
        match awk_option(arg, &mut args, seen) {
            (b'E', f) => return f.map_or(Program::NotKnown, |f| a_file(f, more)),
            // the debugger asks what to do
            (b'D', _) => return Program::Stdin,
            // a bare name is looked for in AWKPATH, as in `gawk -i inplace`
            (b'i' | b'l', Some(f)) if !f.as_ref().contains(&b'/') => more = true,
            (b'f' | b'i' | b'l', Some(f)) if script.is_none() => script = Some(f),
            (b'f' | b'i' | b'l', Some(_)) => more = true,
            (b'e', text) => (code, more) = (code.or(text), true),
            _ => {}
        }
    };
    match script {
        Some(s) => a_file(s, more),
        None => Program::Text(code.or(text)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn by_the_name_of_the_file() {
        for (by, names) in [
            ("python", "python python3 python3.14 python3.14t python2.7 python3-dbg platform-python3.6 pypy3 pypy3.11 micropython"),
            ("perl", "perl perl5.40.1 perl5.40-x86_64-linux-gnu debugperl"), ("ruby", "ruby ruby3.3 ruby-mri"), ("php", "php php8.5"), ("php-cgi", "php-cgi php-cgi8.5"),
            ("phpdbg", "phpdbg phpdbg8.5"), ("node", "node nodejs node-22"), ("lua", "lua lua5.4 lua50"), ("luajit", "luajit luajit-2.1.0-beta3"), ("tclsh", "tclsh tclsh8.6"),
            ("wish", "wish wish8.6"), ("expect", "expect"), ("jimsh", "jimsh"), ("guile", "guile guile-3.0"), ("awk", "awk gawk mawk original-awk nawk gawk-5.3.2"), ("gjs", "gjs gjs-console"),
            ("R", "R"), ("rc", "rc"), ("sash", "sash"), ("dotnet", "dotnet"), (OTHER, "gnuplot gnuplot-qt octave-cli-9.4.0 mono-sgen qemu-aarch64-static qemu-i386 Rscript r perl6 raku pwsh swipl"),
            ("sh", "sh"), ("bash", "bash bash-static bash5"), ("rbash", "rbash"), ("dash", "dash"), ("ash", "ash hush"), ("zsh", "zsh zsh5 zsh-static rzsh"), ("mksh", "mksh mksh-static lksh"),
            ("java", "java java-17 java21"), ("javac", "javac javadoc serialver xjc"), ("jdk", "keytool jarsigner jar jcmd native2ascii pack200 rmiregistry"), ("jshell", "jshell"),
            ("jrunscript", "jrunscript"), ("jjs", "jjs"), ("jsvc", "jsvc"), (OTHER, "appletviewer"),
            ("ksh", "ksh ksh93 ksh2020 rksh93 posh oksh"), ("csh", "csh bsd-csh"), ("tcsh", "tcsh"), ("fish", "fish"), ("yash", "yash"),
            (LOADER, "ld-linux-x86-64.so.2 ld-linux-x86-64 ld-2.31.so ld-musl-x86_64.so.1 ld.so"),
        ] {
            for n in names.split(' ') {
                assert_eq!(interpreter(n), Some(by), "{}", n);
            }
        }
        for n in ["", "ls", "pythonx", "luac5.4", "php-fpm8.5", "qemu-img", "qemu-system-x86_64", "shfmt", "bashbug", "rcs", "Rd2pdf", "awkward", "nodemon", "perldoc", "busybox", "ld", "ldd", "expectk", "jdk", "javaws", "java-config", "jarwrapper", "apt"] {
            assert_eq!(interpreter(n), None, "{}", n);
        }
        assert_eq!(["bash (deleted)", "python3.14 (deleted)", "ls (deleted)"].map(interpreter), [Some("bash"), Some("python"), None]);
        assert!(is_shell("posh") && !is_shell("awk") && !is_shell("") && is_interpreter("gawk") && !is_interpreter("ksh93") && !is_interpreter("ls"));
    }
}
