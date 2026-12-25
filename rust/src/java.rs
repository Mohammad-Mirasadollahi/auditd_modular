//! What a Java runtime runs (DET-129, DET-181): `java` itself, the tools of a JDK, each of which is the same launcher with a class of its own, and jsvc,
//! which starts a class as a service. The jar or the class is only one part of it: an agent, the class path, the module path, another libjvm.so and some
//! files with options bring code as well, and the environment can name each of them.
//!
//! OpenJDK 8, 21 and 25 and jsvc 1.0.15 ran what the functions name, for the lines of the tests. Where 8 and the later ones read a line in two ways, both
//! count. A line that all of them refuse runs nothing: there any answer will do.
//! - https://docs.oracle.com/en/java/javase/21/docs/specs/man/java.html, https://docs.oracle.com/javase/8/docs/technotes/tools/unix/java.html,
//!   https://docs.oracle.com/javase/8/docs/technotes/tools/unix/classpath.html
//! - https://github.com/openjdk/jdk21u/blob/master/src/java.base/share/native/libjli/java.c (ParseArguments, GetOpt),
//!   https://github.com/openjdk/jdk21u/blob/master/src/java.base/share/native/libjli/args.c (files with arguments, JDK_JAVA_OPTIONS),
//!   https://github.com/openjdk/jdk8u/blob/master/jdk/src/share/bin/java.c, https://github.com/openjdk/jdk21u/blob/master/src/hotspot/share/runtime/arguments.cpp
//! - source files: https://openjdk.org/jeps/330, https://openjdk.org/jeps/458
//! - agents: https://docs.oracle.com/en/java/javase/21/docs/api/java.instrument/java/lang/instrument/package-summary.html,
//!   https://docs.oracle.com/en/java/javase/21/docs/specs/jvmti.html

use std::borrow::Cow;
use std::collections::HashSet;
use crate::environ::{Empty, Found};
use crate::program::{a_file, cut, Program, Seen, Word, BY_NAME, BY_NAME_TOO, NOT_KNOWN};

/// The programs that are read here, as interpreter() names them. "javac" also stands for the other tools that take code from their class path, and "jdk"
/// for those that take none.
pub const JVM: &[&str] = &["java", "javac", "jdk", "jshell", "jrunscript", "jjs", "jsvc"];

/// The names of their files: those of the JDK 8 to 25, and jsvc
const TOOLS: &[(&str, &[&str])] = &[
    ("java", &["java"]), ("jshell", &["jshell"]), ("jrunscript", &["jrunscript"]), ("jjs", &["jjs"]), ("jsvc", &["jsvc"]),
    ("javac", &["javac", "javadoc", "rmic", "schemagen", "serialver", "wsgen", "wsimport", "xjc"]),
    ("jdk", &["clhsdb", "extcheck", "hsdb", "idlj", "jaotc", "jar", "jarsigner", "javah", "javap", "jcmd", "jconsole", "jdb", "jdeprscan", "jdeps", "jfr", "jhat", "jhsdb", "jimage",
              "jinfo", "jlink", "jmap", "jmod", "jnativescan", "jpackage", "jps", "jsadebugd", "jstack", "jstat", "jstatd", "jwebserver", "keytool", "native2ascii", "orbd", "pack200",
              "policytool", "rmid", "rmiregistry", "servertool", "tnameserv", "unpack200"]),
];

pub fn is_jvm(by: &str) -> bool {
    JVM.contains(&by)
}

/// The kind of the program with this name.
pub(crate) fn called(name: &str) -> Option<&'static str> {
    TOOLS.iter().find(|t| t.1.contains(&name)).map(|t| t.0)
}

// What `Seen` has of a JVM. BY_NAME: CLASSPATH does not count. BY_NAME_TOO: the class comes from the directory of the process, but CLASSPATH goes first.
/// The path of what runs is a place where a class is looked for, the first one of several.
pub const CLASSES: u8 = b'3';
/// jsvc was told where its runtime is.
pub(crate) const HOME: u8 = b'4';

/// Classes of the JDK that run what their arguments name, the modules that begin with one of these, and the program that reads the same arguments.
/// "source": the first one is a source file.
const OWN: &[(&str, &str)] = &[
    ("com.sun.tools.javac.launcher.Main", "source"), ("com.sun.tools.javac.launcher.SourceLauncher", "source"),
    ("jdk.internal.jshell.tool.JShellToolProvider", "jshell"), ("jdk.jshell", "jshell"),
    // the other side of jshell: it runs what a connection sends
    ("jdk.jshell.execution.RemoteExecutionControl", "stdin"),
    ("com.sun.tools.script.shell.Main", "jrunscript"), ("java.scripting", "jrunscript"),
    ("jdk.nashorn.tools.Shell", "jjs"), ("jdk.nashorn.tools.jjs.Main", "jjs"), ("jdk.scripting.nashorn.shell", "jjs"),
    ("com.sun.tools.javac.Main", "javac"), ("com.sun.tools.javac.main.Main", "javac"), ("jdk.compiler", "javac"), ("sun.tools.serialver.SerialVer", "javac"),
    ("com.sun.tools.javadoc.Main", "javac"), ("jdk.javadoc.internal.tool.Main", "javac"), ("jdk.javadoc", "javac"),
    ("sun.security.tools.keytool.Main", "jdk"), ("sun.security.tools.jarsigner.Main", "jdk"), ("sun.tools.jar.Main", "jdk"), ("jdk.jartool", "jdk"),
    ("jdk.httpserver", "jdk"), ("jdk.jdeps", "jdk"), ("jdk.jlink", "jdk"), ("jdk.jpackage", "jdk"),
];

/// ... and of any other class of the JDK: "", for nobody knows here what it does with its arguments.
fn of_the_jdk(name: &[u8]) -> Option<&'static str> {
    let name: Vec<u8> = name.iter().map(|c| if *c == b'/' { b'.' } else { *c }).collect();
    let other = || [&b"sun."[..], b"jdk.", b"com.sun.tools.", b"com.sun.org.", b"com.sun.java."].iter().any(|p| name.starts_with(p));
    OWN.iter().find(|o| o.0.as_bytes() == name).map(|o| o.1).or_else(|| other().then_some(""))
}

/// A class path of hundreds of jars has most of them from a few directories. One that is too long to be kept, by the number of its entries or in bytes,
/// is made shorter with `DIR/*`, which stands for all jars there.
pub(crate) fn shorter(list: &[u8], most: usize) -> Cow<'_, [u8]> {
    if list.len() <= most && list.iter().filter(|c| **c == b':').count() < 100 {
        return list.into();
    }
    let jar = |e: &[u8]| e.len() > 4 && [&b".jar"[..], b".zip", b".war"].iter().any(|x| e[e.len() - 4..].eq_ignore_ascii_case(x));
    let mut known = HashSet::new();
    let mut out = Vec::new();
    for e in list.split(|c| *c == b':') {
        let dir = if jar(e) { [&e[..e.iter().rposition(|c| *c == b'/').map_or(0, |s| s + 1)], b"*"].concat() } else { e.to_vec() };
        if !known.contains(&dir) {
            if !known.is_empty() {
                out.push(b':');
            }
            out.extend_from_slice(&dir);
            known.insert(dir);
        }
    }
    out.into()
}

/// Of the places where a class is looked for the first one, which stands for what runs, and the others. The configuration of a program is often in
/// front of its jars.
pub(crate) fn first_place(mut places: Vec<String>) -> Option<(String, Vec<String>)> {
    let at = places.iter().position(|p| !p.starts_with("/etc/")).unwrap_or(0);
    (!places.is_empty()).then(|| (places.remove(at), places))
}

/// An older version passes over an option that it does not know then, and takes its value for the class. A newer one that it can have in its place does not.
const IGNORES: &[u8] = b"-XX:+IgnoreUnrecognizedVMOptions";

/// What the next word of a line is, when it is the value of an option
#[derive(Clone, Copy, PartialEq)]
enum Value {
    /// -cp: it can begin with "-" up to 8
    Classes,
    /// ... of --class-path, which 8 does not know
    NewClasses,
    Module,
    Modules,
    Patch,
    Other,
}

/// What a word says of the line.
enum Next {
    Go,
    /// a file that has words of the line
    File,
    /// what runs
    What,
    /// ... is a module, behind so many bytes
    Module(usize),
    /// nothing runs: the version, or help
    Nothing,
}

/// The options of the launcher, word by word.
#[derive(Default)]
struct Launcher {
    wants: Option<Value>,
    jar: bool,
    source: bool,
    /// the class path; None: CLASSPATH, or the directory of the process
    classes: Option<Vec<u8>>,
    /// ... as 8 reads the line
    older: Option<Vec<u8>>,
    /// "@FILE" is only a word
    no_files: bool,
    ignores: bool,
    /// --version, --help: 8 does not know them
    nothing: bool,
}

impl Launcher {
    /// The class path as it is up to here: a word can be the class, or one that is not known to be it needs others.
    fn so_far(&self, f: &mut Found) {
        f.beside_classes(self.classes.as_deref().unwrap_or(b""));
        if self.older != self.classes {
            f.beside_classes(self.older.as_deref().unwrap_or(b""));
        }
    }

    fn word(&mut self, a: &[u8], f: &mut Found) -> Next {
        f.code |= cut(a);
        if a.len() > 1 && a[0] == b'@' && a[1] != b'@' && !self.no_files {
            // a class or a jar of the directory of the process can be a word in any file; for 8 this is a class
            self.wants = None;
            f.place(&a[1..]);
            f.place(b"");
            self.so_far(f);
            return Next::File;
        }
        if let Some(value) = self.wants.take().filter(|w| *w == Value::Classes || !a.starts_with(b"-")) {
            if value != Value::Classes && self.ignores {
                if self.jar {
                    f.place(a);
                } else {
                    f.code |= of_the_jdk(a).is_some();
                    self.so_far(f);
                }
            }
            match value {
                Value::Classes => (self.classes, self.older) = (Some(a.to_vec()), Some(a.to_vec())),
                Value::NewClasses => self.classes = Some(a.to_vec()),
                Value::Module => return Next::Module(0),
                Value::Modules => f.modules(a),
                Value::Patch => patch(a, f),
                Value::Other => {}
            }
            return Next::Go;
        }
        if a.first() != Some(&b'-') {
            return Next::What;
        }
        let behind = |name: &str| a.strip_prefix(name.as_bytes());
        let space = |c: &u8| c.is_ascii_whitespace() || *c == 0x0b;
        match a {
            b"-cp" | b"-classpath" => self.wants = Some(Value::Classes),
            b"--class-path" => self.wants = Some(Value::NewClasses),
            b"-m" | b"--module" => self.wants = Some(Value::Module),
            b"-p" | b"--module-path" | b"--upgrade-module-path" => self.wants = Some(Value::Modules),
            b"--patch-module" => self.wants = Some(Value::Patch),
            b"--source" => (self.source, self.wants) = (true, Some(Value::Other)),
            b"-d" | b"--describe-module" | b"--add-modules" | b"--limit-modules" | b"--add-exports" | b"--add-opens" | b"--add-reads" | b"--enable-native-access"
            | b"--enable-final-field-mutation" | b"--illegal-native-access" | b"--illegal-final-field-mutation" | b"--sun-misc-unsafe-memory-access" | b"--finalization" => {
                self.wants = Some(Value::Other)
            }
            // a class path in front of it does not count, and one behind it did up to 21: then the "jar" is a class
            b"-jar" => (self.jar, self.classes, self.older) = (true, None, None),
            b"-version" | b"-help" | b"-h" | b"-?" | b"-X" | b"-fullversion" => return Next::Nothing,
            b"--version" | b"--help" | b"--help-extra" | b"--full-version" => self.nothing = true,
            b"--disable-@files" => self.no_files = true,
            IGNORES => self.ignores = true,
            _ => {
                if let Some(c) = behind("-Djava.class.path=") {
                    if !self.jar {
                        (self.classes, self.older) = (Some(c.to_vec()), Some(c.to_vec()));
                    }
                } else if let Some(c) = behind("--class-path=") {
                    self.classes = Some(c.to_vec());
                } else if behind("--module=").is_some() {
                    return Next::Module(9);
                } else if behind("--source=").is_some() {
                    self.source = true;
                } else if behind("--source").and_then(|r| r.first()).is_some_and(space) {
                    // `java "--source 21 -cp DIR"`: the first line of a script gives one word for many
                    for w in a.split(space).filter(|w| !w.is_empty()) {
                        f.code |= !matches!(self.word(w, f), Next::Go);
                    }
                } else {
                    option(a, f);
                }
            }
        }
        Next::Go
    }

    /// `word`: the first one that is no option, or the module; `rest`: what comes behind it.
    fn runs<A: Word>(self, word: A, module: bool, rest: &mut dyn Iterator<Item = A>, seen: &mut Seen, f: &mut Found) -> Program<A> {
        let classes = self.classes.as_deref();
        seen.set(BY_NAME, classes.is_some() || self.jar);
        if self.jar && !module {
            if let Some(c) = classes {
                f.beside_classes(c);
            }
            return a_file(word, false);
        }
        if self.ignores && self.older != self.classes {
            f.beside_classes(self.older.as_deref().unwrap_or(b""));
        }
        // the class of a source file can use others
        if !module && (self.source || word.as_ref().ends_with(b".java")) {
            self.so_far(f);
            return a_file(word, false);
        }
        // MODULE/CLASS, or only MODULE
        let at = word.as_ref().iter().position(|c| *c == b'/').filter(|_| module).map_or(0, |s| s + 1);
        let by = of_the_jdk(&word.as_ref()[at..]);
        if module {
            if let Some(c) = classes {
                f.beside_classes(c);
            }
        } else if by.is_some() {
            // (a JDK that has no such class looks for it there)
            self.so_far(f);
        }
        match by {
            Some("source") => return rest.next().map_or(Program::Itself, |s| a_file(s, false)),
            Some("stdin") => return Program::Stdin,
            Some("") => {
                f.code = true;
                return Program::Itself;
            }
            Some(by) => {
                let own = tool(by, rest, seen, f);
                seen.set(BY_NAME, module || seen.any(&[BY_NAME]));
                return own;
            }
            None => {}
        }
        if module && f.modules.is_empty() {
            // one that the runtime has itself
            seen.set(BY_NAME, true);
            return Program::Itself;
        }
        if module {
            f.class_path = std::mem::take(&mut f.modules);
        } else {
            f.classes(classes.unwrap_or(b""));
            seen.set(BY_NAME_TOO, classes.is_none());
        }
        seen.set(CLASSES, true);
        Program::Class(word)
    }
}

/// An option of the machine: the command line can have it, and each of the variables.
fn option(a: &[u8], f: &mut Found) {
    let behind = |name: &str| a.strip_prefix(name.as_bytes());
    let up_to = |v: &[u8], ends: &[u8]| v.iter().position(|c| ends.contains(c)).unwrap_or(v.len());
    if let Some(v) = behind("-javaagent:").or_else(|| behind("-agentpath:")) {
        f.place(&v[..up_to(v, b"=")]);
    } else if let Some(v) = behind("-agentlib:").or_else(|| behind("-Xrun")) {
        // a name is looked for where the runtime has its libraries; whoever talks to the debugger can run anything
        let name = &v[..up_to(v, b"=:")];
        f.code |= name == b"jdwp" || name.contains(&b'/');
    } else if let Some(v) = behind("-Xbootclasspath") {
        let v = v.strip_prefix(b"/a").or_else(|| v.strip_prefix(b"/p")).unwrap_or(v);
        f.places(v.strip_prefix(b":").unwrap_or(v), Empty::Nothing);
    } else if let Some(v) = behind("-XXaltjvm=") {
        library(v, f);
    } else if let Some(v) = behind("--module-path=").or_else(|| behind("--upgrade-module-path=")) {
        f.modules(v);
    } else if let Some(v) = behind("--patch-module=") {
        patch(v, f);
    } else if let Some(v) = behind("-XX:") {
        // NAME=VALUE and NAME:=VALUE. The first two are files with options, in the others is compiled code. (What -XX:OnError= starts is seen when it starts)
        const FILES: &[&str] = &["Flags", "VMOptionsFile", "SharedArchiveFile", "AOTLibrary", "AOTCache", "AOTConfiguration", "JVMCILibPath"];
        let end = up_to(v, b"=");
        let name = v[..end].strip_suffix(b":").unwrap_or(&v[..end]);
        if FILES.iter().any(|n| n.as_bytes() == name) {
            f.places(v.get(end + 1..).unwrap_or(b""), Empty::Nothing);
        }
    } else if let Some(v) = behind("-D") {
        let end = up_to(v, b"=");
        let value = v.get(end + 1..).unwrap_or(b"");
        match &v[..end] {
            // (up to 8)
            b"java.ext.dirs" | b"java.endorsed.dirs" | b"sun.boot.class.path" => f.places(value, Empty::Nothing),
            b"java.library.path" | b"sun.boot.library.path" => f.places(value, Empty::HereAlone),
            b"java.home" => f.place(value),
            // with sun.security.jgss.native=true, and in a JDK that was not linked with the system's library for smart cards (read about)
            b"sun.security.jgss.lib" | b"sun.security.smartcardio.library" => library(value, f),
            b"java.security.properties" => {
                let v = value.strip_prefix(b"=").unwrap_or(value);
                let plain = |u: &&[u8]| (!u.starts_with(b"//") || u.starts_with(b"///")) && !u.iter().any(|c| b"%?#".contains(c));
                if let Some(u) = v.strip_prefix(b"file:").filter(plain) {
                    settings(u.strip_prefix(b"//").unwrap_or(u), f);
                } else if v.get(up_to(v, b":/")) == Some(&b':') {
                    f.code = true;
                    return;
                }
                // a URL is read when there is no file with this name
                settings(v, f);
            }
            _ => {}
        }
    } else if let Some(v) = behind("-Xoptionsfile=") {
        // OpenJ9, only read about: https://eclipse.dev/openj9/docs/xoptionsfile/
        f.place(v);
    }
}

/// MODULE=PLACES
fn patch(v: &[u8], f: &mut Found) {
    f.places(v.iter().position(|c| *c == b'=').map_or(b"", |e| &v[e + 1..]), Empty::Nothing);
}

/// A file with settings of security providers. The one for PKCS #11 loads the library that they name, and `keytool -genkeypair` is enough to start it.
/// https://docs.oracle.com/en/java/javase/21/security/pkcs11-reference-guide1.html,
/// https://github.com/openjdk/jdk21u/blob/master/src/java.base/share/classes/java/security/Security.java (loadProps)
fn settings(v: &[u8], f: &mut Found) {
    // "--" begins the settings themselves, and "${NAME}" is a property
    if v.starts_with(b"--") || v.windows(2).any(|w| w == b"${") {
        f.code = true;
    } else if !v.is_empty() {
        f.place(v);
    }
}

/// A library, or the directory of another libjvm.so. A name without "/" is one that the system or the runtime has itself.
pub(crate) fn library(v: &[u8], f: &mut Found) {
    if v.contains(&b'/') {
        f.place(v);
    }
}

/// The words of a variable: blanks stand between them, and quotes around blanks that do not.
fn words(value: &[u8]) -> Vec<Vec<u8>> {
    let (mut out, mut word, mut quote) = (Vec::new(), None::<Vec<u8>>, None);
    for c in value {
        match quote {
            Some(q) if q == *c => quote = None,
            None if matches!(c, b'"' | b'\'') => {
                quote = Some(*c);
                word.get_or_insert_default();
            }
            None if c.is_ascii_whitespace() || *c == 0x0b => out.extend(word.take()),
            _ => word.get_or_insert_default().push(*c),
        }
    }
    out.extend(word);
    out
}

/// JAVA_TOOL_OPTIONS and others: options of the machine in front of the others. With IGNORES the command line says something else than it seems to.
pub(crate) fn options(value: &[u8], f: &mut Found) {
    for w in words(value) {
        f.code |= w == IGNORES;
        option(&w, f);
    }
}

/// _JAVA_OPTIONS: they come behind all others, and so its class path counts, also with -jar.
pub(crate) fn last_options(value: &[u8], f: &mut Found) {
    options(value, f);
    words(value).iter().filter_map(|w| w.strip_prefix(b"-Djava.class.path=")).for_each(|c| f.beside_classes(c));
}

/// JDK_JAVA_OPTIONS: words of the launcher in front of the command line. 8 does not know it.
pub(crate) fn first_options(value: &[u8], f: &mut Found) {
    let mut l = Launcher::default();
    for w in words(value) {
        l.word(&w, f);
    }
    f.code |= l.source || l.ignores || l.wants.is_some();
    if let Some(c) = l.classes {
        f.beside_classes(&c);
    }
}

pub(crate) fn java<A: Word>(args: &mut dyn Iterator<Item = A>, seen: &mut Seen, f: &mut Found) -> Program<A> {
    let (mut l, mut file) = (Launcher::default(), None);
    while let Some(arg) = args.next() {
        if arg.as_ref() == NOT_KNOWN {
            return Program::NotKnown;
        }
        match l.word(arg.as_ref(), f) {
            Next::Go => {}
            Next::File => file = Some(arg.behind(1)),
            Next::What if !l.nothing || l.ignores => return l.runs(arg, false, args, seen, f),
            Next::Module(0) => return l.runs(arg, true, args, seen, f),
            Next::Module(at) => {
                // with IGNORES anywhere in front of a class 8 takes the rest for more options
                let rest: Vec<A> = args.take(4096).collect();
                f.code |= l.ignores || rest.len() == 4096 || rest.iter().any(|a| matches!(a.as_ref(), IGNORES | NOT_KNOWN));
                return l.runs(arg.behind(at), true, &mut rest.into_iter(), seen, f);
            }
            Next::What | Next::Nothing => {
                file = None;
                break;
            }
        }
    }
    seen.set(BY_NAME, true);
    file.map_or(Program::Itself, |f| a_file(f, false))
}

/// The words of a tool. Those behind "-J" are the launcher's, wherever they stand.
struct Tool<'a, 'c, A> {
    args: &'a mut dyn Iterator<Item = A>,
    seen: &'a mut Seen,
    f: &'a mut Found<'c>,
    launcher: Launcher,
    /// what runs in place of the tool (`keytool -J-jar -JFILE`)
    instead: Option<Program<A>>,
}

pub(crate) fn tool<A: Word>(by: &str, args: &mut dyn Iterator<Item = A>, seen: &mut Seen, f: &mut Found) -> Program<A> {
    let mut t = Tool { args, seen, f, launcher: Launcher { no_files: true, ..Launcher::default() }, instead: None };
    let program = match by {
        "jshell" => t.jshell(),
        "jrunscript" => t.jrunscript(),
        "jjs" => t.jjs(),
        _ => t.itself(by == "javac"),
    };
    while t.next().is_some() {}
    if let Some(p) = t.instead {
        return p;
    }
    // of 8 the class of the tool comes behind these words: it is the value of the last one then, or a jar in the directory of the process
    if t.launcher.jar || t.launcher.wants.is_some() {
        t.f.place(b"");
    }
    if let Some(c) = &t.launcher.classes {
        t.f.beside_classes(c);
    }
    program
}

impl<A: Word> Tool<'_, '_, A> {
    fn next(&mut self) -> Option<A> {
        while self.instead.is_none() {
            let arg = self.args.next()?;
            if arg.as_ref() == NOT_KNOWN {
                self.instead = Some(Program::NotKnown);
                break;
            }
            let Some(j) = arg.as_ref().strip_prefix(b"-J") else { return Some(arg) };
            let (at, module) = match self.launcher.word(j, self.f) {
                Next::Go | Next::File => continue,
                Next::Nothing => {
                    self.instead = Some(Program::Itself);
                    break;
                }
                Next::What => (2, false),
                Next::Module(at) => (at + 2, true),
            };
            // nobody starts a tool to run something else
            self.f.code = true;
            self.instead = Some(std::mem::take(&mut self.launcher).runs(arg.behind(at), module, self.args, self.seen, self.f));
        }
        None
    }

    /// https://docs.oracle.com/en/java/javase/21/docs/specs/man/jshell.html
    fn jshell(&mut self) -> Program<A> {
        while let Some(arg) = self.next() {
            match arg.as_ref() {
                b"--version" | b"--help" | b"--help-extra" | b"-h" | b"-?" | b"-X" => return Program::Itself,
                b"--class-path" | b"--module-path" | b"--add-modules" | b"--add-exports" | b"--startup" | b"--feedback" | b"--execution" => drop(self.next()),
                a if a.len() > 1 && a[0] == b'-' => {}
                // behind the file it reads standard input
                _ => return a_file(arg, true),
            }
        }
        Program::Stdin
    }

    /// https://docs.oracle.com/en/java/javase/21/docs/specs/man/jrunscript.html
    fn jrunscript(&mut self) -> Program<A> {
        let (mut script, mut more) = (None, false);
        while let Some(arg) = self.next() {
            match arg.as_ref() {
                b"-cp" | b"-classpath" => self.value_is_classes(),
                b"-l" | b"-encoding" => drop(self.next()),
                b"-e" => {
                    let text = self.next();
                    if script.is_none() {
                        return Program::Text(text);
                    }
                    more = true;
                }
                b"-f" => {
                    let s = self.next();
                    more = script.is_some();
                    script = script.or(s);
                }
                b"-help" | b"-?" | b"-q" if script.is_none() => return Program::Itself,
                a if a.len() > 1 && a[0] == b'-' => {}
                _ => {
                    script = script.or(Some(arg));
                    break;
                }
            }
        }
        script.map_or(Program::Stdin, |s| a_file(s, more))
    }

    /// https://docs.oracle.com/javase/8/docs/technotes/tools/unix/jjs.html
    fn jjs(&mut self) -> Program<A> {
        let (mut script, mut more) = (None, false);
        while let Some(arg) = self.next() {
            match arg.as_ref() {
                b"--" => break,
                b"-cp" | b"-classpath" => self.value_is_classes(),
                a if a.starts_with(b"-cp=") || a.starts_with(b"-classpath=") => {
                    let at = a.iter().position(|c| *c == b'=').map_or(a.len(), |e| e + 1);
                    self.f.beside_classes(&a[at..]);
                }
                a if a.len() > 1 && a[0] == b'-' => {}
                // each word in front of "--" is a script
                _ if script.is_some() => more = true,
                _ => script = Some(arg),
            }
        }
        script.map_or(Program::Stdin, |s| a_file(s, more))
    }

    fn value_is_classes(&mut self) {
        self.seen.set(BY_NAME, true);
        if let Some(c) = self.next() {
            self.f.beside_classes(c.as_ref());
        }
    }

    /// A tool that runs nothing but itself, unless an option names a place of plug-ins, or a file with options. `classes`: they are looked for in its class
    /// path too. https://docs.oracle.com/en/java/javase/21/docs/specs/man/javac.html, https://docs.oracle.com/en/java/javase/21/docs/specs/man/keytool.html,
    /// https://docs.oracle.com/en/java/javase/21/docs/specs/man/jarsigner.html, https://docs.oracle.com/en/java/javase/21/docs/specs/man/javadoc.html
    fn itself(&mut self, classes: bool) -> Program<A> {
        // -processorpath, --processor-path, ...: only the letters
        const PLACES: &[&str] = &["processorpath", "processormodulepath", "providerpath", "altsignerpath", "docletpath", "tagletpath", "pluginpath", "pluginmodulepath", "conf"];
        while let Some(arg) = self.next() {
            let a = arg.as_ref();
            if a.first() != Some(&b'-') {
                if classes && a.len() > 1 && a[0] == b'@' {
                    self.f.place(&a[1..]);
                }
                continue;
            }
            // keytool knows "-PROVIDER-PATH:x" and "-pr\u{f3}vider path" as well
            let end = a.iter().position(|c| matches!(c, b'=' | b':')).unwrap_or(a.len());
            let name: Vec<u8> = a[..end].iter().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_lowercase()).collect();
            self.f.code |= !a[..end].iter().all(|c| (b' '..=b'~').contains(c));
            let is = |list: &[&str]| list.iter().any(|o| o.as_bytes() == name);
            if is(PLACES) || classes && is(&["cp", "classpath"]) {
                if a.get(end) == Some(&b'=') {
                    self.seen.set(BY_NAME, true);
                    self.f.beside_classes(&a[end + 1..]);
                } else {
                    self.value_is_classes();
                }
            } else if is(&["providerarg"]) {
                if let Some(v) = self.next() {
                    settings(v.as_ref(), self.f);
                }
            }
        }
        // (javac did so of itself up to 22)
        if classes && !self.seen.any(&[BY_NAME]) {
            self.f.place(b"");
        }
        Program::Itself
    }
}

/// jsvc: all code comes from the class path, and there is none without -cp. https://commons.apache.org/proper/commons-daemon/jsvc.html,
/// https://github.com/apache/commons-daemon/blob/master/src/native/unix/native/arguments.c
pub(crate) fn jsvc<A: Word>(args: &mut dyn Iterator<Item = A>, seen: &mut Seen, f: &mut Found) -> Program<A> {
    // it goes to another directory before it looks (-cwd, or "/")
    let elsewhere = |list: &[u8]| list.split(|c| *c == b':').any(|p| !p.starts_with(b"/"));
    let mut classes: Option<A> = None;
    while let Some(arg) = args.next() {
        let a = arg.as_ref();
        f.code |= cut(a);
        match a {
            NOT_KNOWN => return Program::NotKnown,
            b"-cp" | b"-classpath" => classes = args.next(),
            b"-home" | b"-java-home" => {
                seen.set(HOME, true);
                if let Some(d) = args.next() {
                    f.place(d.as_ref());
                }
            }
            b"-jvm" => {
                if let Some(d) = args.next() {
                    library(d.as_ref(), f);
                }
            }
            b"-user" | b"-cwd" | b"-wait" | b"-restarts" | b"-umask" | b"-pidfile" | b"-outfile" | b"-errfile" | b"-procname" => drop(args.next()),
            _ if a.starts_with(b"-Djava.class.path=") => {
                f.code |= elsewhere(&a[18..]);
                f.beside_classes(&a[18..]);
            }
            _ if a.starts_with(b"-") => option(a, f),
            _ => {
                let Some(list) = classes else { break };
                f.code |= elsewhere(list.as_ref());
                f.classes(list.as_ref());
                seen.set(CLASSES, true);
                return Program::Class(arg);
            }
        }
    }
    Program::Itself
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::environ;
    use crate::program::{program_in, program_of, ran, Ran};

    /// `line`: variables, the program and its arguments; "~" is a blank in a word, and '' an empty one. What runs, and what comes beside it.
    fn of(line: &str) -> String {
        let r = started(line);
        format!("{} {}{}{}", r.kind, r.path, if r.preload { " code" } else { "" }, r.beside.iter().map(|b| format!(" +{}", b)).collect::<String>())
    }

    fn started(line: &str) -> Ran {
        let words: Vec<String> = line.split(' ').map(|w| if w == "''" { String::new() } else { w.replace('~', " ") }).collect();
        let at = words.iter().position(|w| !w.contains('=')).unwrap();
        let env: String = words[..at].iter().map(|e| format!("{}\0", e)).collect();
        let cwd = Some(&b"/srv"[..]);
        let mut r = ran(&exe(&words[at]), &words[at..], cwd, "");
        environ::add(&mut r, cwd, environ::entries(env.as_bytes()));
        r
    }

    fn exe(name: &str) -> String {
        format!("/usr/lib/jvm/x/bin/{}", name)
    }

    fn all(cases: &[(&str, &str)]) {
        for (line, what) in cases {
            // the program itself runs: "file"
            let what = if let Some(more) = what.strip_prefix("file") {
                format!("file {}{}", exe(line.split(' ').find(|w| !w.contains('=')).unwrap()), more)
            } else {
                what.to_string()
            };
            assert_eq!(of(line), what, "{}", line);
        }
    }

    /// Java 8u514, 21.0.13 and 25.0.5 did so with these lines (those of 9 and later not 8), but where it is said.
    #[test]
    fn where_a_class_comes_from() {
        all(&[
            ("java Who a", "script /srv"), ("java -cp /a/x.jar Who", "script /a/x.jar"), ("java -classpath /a Who", "script /a"), ("java --class-path /a Who", "script /a"),
            ("java --class-path=/a Who", "script /a"), ("java -Djava.class.path=/a Who", "script /a"), ("java -cp /a -cp /b Who", "script /b"), ("java -cp /a -Djava.class.path=/b Who", "script /b"),
            ("java -Djava.class.path=/a -cp /b Who", "script /b"), ("java -Xmx64m -ea -server -showversion -cp lib/x.jar a.b.Who", "script /srv/lib/x.jar"),
            // an empty place is the directory of the process, and DIR/* stands for the jars in it
            ("java -cp '' Who", "script /srv"), ("java -cp : Who", "script /srv +/srv"), ("java -cp :/a Who", "script /srv +/a"), ("java -cp /a: Who", "script /a +/srv"),
            ("java -cp /a::/b Who", "script /a +/srv +/b"), ("java -cp /a/* Who", "script /a"), ("java -cp /a/*:/b/x.jar Who", "script /a +/b/x.jar"), ("java -cp * Who", "script /srv"),
            ("java -cp /* Who", "script /"), ("java -cp lib/* Who", "script /srv/lib"), ("java -cp ...:/a Who", "script /srv/... +/a"),
            // what stands in front is often its configuration
            ("java -cp /etc/app:/a/x.jar:/etc/b Who", "script /a/x.jar +/etc/app +/etc/b"), ("java -cp /etc/app Who", "script /etc/app"),
            ("java -jar x.jar a -b", "script /srv/x.jar"), ("java -jar /a.jar -javaagent:/b.jar", "script /a.jar"), ("java -cp /b -jar /a.jar", "script /a.jar"), ("java -jar -Xmx64m /a.jar", "script /a.jar"),
            ("java -jar -Djava.class.path=/b /a.jar", "script /a.jar"),
            // up to 21 this is a class called /a.jar, and in 25 the jar; and in 8 a class path called -jar
            ("java -jar -cp /b /a.jar", "script /a.jar +/b"), ("java -cp -jar /a.jar", "script /srv/-jar"),
            // with a variable
            ("CLASSPATH=/a java Who", "script /a"), ("CLASSPATH=/a:/b/* java Who", "script /a +/b"), ("CLASSPATH= java Who", "script /srv"), ("CLASSPATH=/a java -cp /b Who", "script /b"),
            ("CLASSPATH=/a java -jar /b.jar", "script /b.jar"), ("CLASSPATH=/a java x.java", "script /srv/x.java +/srv +/a"),
            ("_JAVA_OPTIONS=-Djava.class.path=/a java -jar /b.jar", "script /b.jar +/a"), ("_JAVA_OPTIONS=-Djava.class.path= java -cp /b Who", "script /b +/srv"),
            ("JAVA_TOOL_OPTIONS=-Djava.class.path=/a java -jar /b.jar", "script /b.jar"),
        ]);
    }

    #[test]
    fn modules_and_source_files() {
        all(&[
            ("java -p /a -m m/a.Main x", "script /a"), ("java --module-path=/a:/b --module=m", "script /a +/b"), ("java --module-path /a --module m", "script /a"), ("java --upgrade-module-path /a -m m", "script /a"),
            ("java --module-path :/a -m m", "script /srv +/a"), ("java --module-path /a: -m m", "script /a"), ("java -p /a --add-modules m Who", "script /srv +/a"), ("java -p /a -cp /b Who", "script /b +/a"),
            ("java -p /a -cp /b -m m", "script /a +/b"), ("java -m jdk.httpserver", "file"), ("java -m java.base/a.B", "file"), ("JAVA_TOOL_OPTIONS=--module-path=/a java -m m", "file +/a"),
            ("java --patch-module java.base=/a:/b -jar /c.jar", "script /c.jar +/a +/b"), ("java --patch-module=java.base=/a -m java.base/a.B", "file +/a"),
            ("java /a/X.java x", "script /a/X.java +/srv"), ("java -cp /b /a/X.java", "script /a/X.java +/b"), ("java --source 21 /a/x", "script /a/x +/srv"), ("java --source=21 /a/x", "script /a/x +/srv"),
            // the first line of a script gives one word for many
            ("java --source~21 /a/x", "script /a/x +/srv"), ("java --source~21~-cp~/b /a/x y", "script /a/x +/b"),
            // files with arguments: a class or a jar of the directory of the process can be a word in them
            ("java @/a/args", "script /a/args +/a/args +/srv +/srv"), ("java -cp @/a/args -jar /b.jar", "script /b.jar +/a/args +/srv +/srv"), ("java -cp /b @/a/args", "script /a/args +/a/args +/srv +/b"),
            ("java --disable-@files -cp /a @b", "script /a"), ("java -cp /a @@b", "script /a"), ("java -jar /b.jar @/a/args", "script /b.jar"),
        ]);
    }

    #[test]
    fn other_code_beside_it() {
        all(&[
            ("java -javaagent:/a.jar=x -jar /b.jar", "script /b.jar +/a.jar"), ("java -javaagent:a.jar -version", "file +/srv/a.jar"), ("java -agentpath:/a.so=x -jar /b.jar", "script /b.jar +/a.so"),
            // by a name it comes from the runtime, unless that leads out of there; and a debugger runs what it likes
            ("java -agentlib:hprof=cpu=samples -jar /b.jar", "script /b.jar"), ("java -agentlib:x/../../a -version", "file code"), ("java -Xrunhprof -jar /b.jar", "script /b.jar"),
            ("java -agentlib:jdwp=transport=dt_socket,server=y,address=5005 -jar /b.jar", "script /b.jar code"), ("java -Xrunjdwp:server=y -jar /b.jar", "script /b.jar code"),
            ("java -Xbootclasspath/a:/a::/b -jar /c.jar", "script /c.jar +/a +/b"), ("java -Xbootclasspath/p:/a -jar /c.jar", "script /c.jar +/a"), ("java -Xbootclasspath:/a -jar /c.jar", "script /c.jar +/a"),
            ("java -Djava.library.path=/a: -jar /c.jar", "script /c.jar +/a +/srv"), ("java -Djava.library.path= -jar /c.jar", "script /c.jar +/srv"), ("java -Dsun.boot.library.path=/a -jar /c.jar", "script /c.jar +/a"),
            ("java -Djava.home=/a -jar /c.jar", "script /c.jar +/a"), ("java -Djava.ext.dirs=/a:/b -jar /c.jar", "script /c.jar +/a +/b"), ("java -Djava.endorsed.dirs=/a -jar /c.jar", "script /c.jar +/a"),
            ("java -Dsun.boot.class.path=/a:/r.jar -jar /c.jar", "script /c.jar +/a +/r.jar"),
            // settings that name a library, and libraries
            ("java -Djava.security.properties=/a -jar /c.jar", "script /c.jar +/a"), ("java -Djava.security.properties==/a -jar /c.jar", "script /c.jar +/a"), ("java -Djava.security.properties=a -jar /c.jar", "script /c.jar +/srv/a"),
            ("java -Djava.security.properties=file:/a -jar /c.jar", "script /c.jar +/a +/srv/file:/a"), ("java -Djava.security.properties=file:///a -jar /c.jar", "script /c.jar +/a +/srv/file:/a"),
            ("java -Djava.security.properties=file://localhost/a -jar /c.jar", "script /c.jar code"), ("java -Djava.security.properties=file:/%61 -jar /c.jar", "script /c.jar code"),
            ("java -Djava.security.properties=http://h/a -jar /c.jar", "script /c.jar code"), ("java -Djava.security.properties=${x}/a -jar /c.jar", "script /c.jar code"), ("java -Djava.security.properties= -jar /c.jar", "script /c.jar"),
            ("java -Dsun.security.jgss.lib=/a.so -Dsun.security.jgss.native=true -jar /c.jar", "script /c.jar +/a.so"), ("java -Dsun.security.jgss.lib=libgssapi.so -jar /c.jar", "script /c.jar"),
            ("java -Dsun.security.smartcardio.library=/a.so -jar /c.jar", "script /c.jar +/a.so"),
            ("java -Dx=/a -Djava.io.tmpdir=/a -Djava.security.policy=/a -jar /c.jar", "script /c.jar"),
            ("java -XXaltjvm=/a -version", "file +/a"), ("java -XXaltjvm=../a -version", "file +/a"), ("java -XXaltjvm=server -jar /c.jar", "script /c.jar"),
            ("java -XX:Flags=/a -XX:VMOptionsFile=/b -jar /c.jar", "script /c.jar +/a +/b"), ("java -XX:SharedArchiveFile:=/a:/b -jar /c.jar", "script /c.jar +/a +/b"), ("java -XX:AOTCache=/a -jar /c.jar", "script /c.jar +/a"),
            ("java -XX:+UseG1GC -XX:MaxRAMPercentage=75.0 -XX:HeapDumpPath=/a -jar /c.jar", "script /c.jar"),
            // the version, or help
            ("java", "file"), ("java -version", "file"), ("java -fullversion x", "file"), ("java -cp /a", "file"), ("java --version Who", "file"), ("java --help", "file"), ("java -javaagent:/a.jar -X", "file +/a.jar"),
            ("java -X -javaagent:/a.jar", "file"),
        ]);
    }

    /// An option that 8 does not know: with this one it takes the value for the class, or the rest for more options.
    #[test]
    fn options_that_are_passed_over() {
        const PASS: &str = "-XX:+IgnoreUnrecognizedVMOptions";
        for (line, places) in [
            ("java % -m Who", &["/srv"][..]), ("java % -p Who", &["/srv"]), ("java % --add-opens Who", &["/srv"]), ("java % -cp /a --add-modules Who", &["/a"]), ("java % --version Who", &["/srv"]),
            ("java --class-path=/x % Who", &["/srv", "/x"]), ("java -cp /a --class-path /x % Who", &["/a", "/x"]), ("java % -jar --add-opens /a.jar /b.jar", &["/a.jar", "/b.jar"]),
        ] {
            let r = started(&line.replace('%', PASS));
            assert!(places.iter().all(|p| r.path == *p || r.beside.iter().any(|b| b == p)), "{}: {:?}", line, r);
        }
        for line in ["java --module=java.base -cp /a % Who", "java % --add-opens jdk.nashorn.tools.Shell /a.js", "JAVA_TOOL_OPTIONS=% java -jar /b.jar", "JDK_JAVA_OPTIONS=% java -jar /b.jar"] {
            assert!(started(&line.replace('%', PASS)).preload, "{}", line);
        }
    }

    #[test]
    fn classes_of_the_runtime_that_run_others() {
        all(&[
            ("java -cp /b com.sun.tools.javac.launcher.Main /a/X", "script /a/X +/b"), ("java -m jdk.compiler/com.sun.tools.javac.launcher.SourceLauncher /a/X", "script /a/X"),
            ("java -m jdk.jshell -q /a/x", "script /a/x code"), ("java -m jdk.jshell", "stdin /usr/lib/jvm/x/bin/java"), ("java jdk/internal/jshell/tool/JShellToolProvider /a/x", "script /a/x code +/srv"),
            ("java jdk.jshell.execution.RemoteExecutionControl 1", "stdin /usr/lib/jvm/x/bin/java +/srv"), ("java -cp /b com.sun.tools.script.shell.Main -e x()", "inline /usr/lib/jvm/x/bin/java +/b"),
            ("java -cp /b jdk.nashorn.tools.Shell -strict /a.js", "script /a.js +/b"), ("java -m jdk.httpserver -d /a", "file"), ("java -cp /b sun.applet.Main /a", "file code +/b"),
            ("java -m java.xml/com.sun.org.apache.xalan.internal.xslt.Process -XSL /a", "file code"),
        ]);
    }

    #[test]
    fn what_the_environment_brings() {
        all(&[
            ("JAVA_TOOL_OPTIONS=-javaagent:/a.jar=x java -jar /b.jar", "script /b.jar +/a.jar"), ("JAVA_TOOL_OPTIONS=-Xmx1g~\"-javaagent:/a~b.jar\" java -version", "file +/a b.jar"),
            ("_JAVA_OPTIONS=-agentpath:'/a.so' java -jar /b.jar", "script /b.jar +/a.so"), ("JAVA_TOOL_OPTIONS=-Dfile.encoding=UTF-8~-Xmx1g java -jar /b.jar", "script /b.jar"),
            ("JAVA_TOOL_OPTIONS=-XX:Flags=/a java -jar /b.jar", "script /b.jar +/a"), ("JAVA_TOOL_OPTIONS=-Xbootclasspath/a:/a java -jar /b.jar", "script /b.jar +/a"),
            ("JDK_JAVA_OPTIONS=-cp~/a java Who", "script /srv +/a"), ("JDK_JAVA_OPTIONS=-p~/a java -m m", "file +/a"), ("JDK_JAVA_OPTIONS=@/a/x java -jar /b.jar", "script /b.jar +/a/x +/srv +/srv"),
            ("JDK_JAVA_OPTIONS=--source~21 java -cp /b x", "script /b code"), ("JDK_JAVA_OPTIONS=-Xmx1g java -jar /b.jar", "script /b.jar"), ("JDK_JAVA_OPTIONS=-javaagent:/a.jar keytool -list", "file"),
            ("JDK_ALTERNATE_VM=/a java -jar /b.jar", "script /b.jar +/a"), ("JDK_ALTERNATE_VM=server java -jar /b.jar", "script /b.jar"), ("JDK_ALTERNATE_VM=a/b keytool", "file +/srv/a/b"),
            ("JAVA_TOOL_OPTIONS=-javaagent:/a.jar keytool -list", "file +/a.jar"), ("JAVA_TOOL_OPTIONS=-Djava.security.properties=/a keytool -list", "file +/a"), ("_JAVA_OPTIONS=-Djava.class.path=/a keytool -list", "file +/a"), ("CLASSPATH=/a keytool -list", "file"),
            // only read about
            ("OPENJ9_JAVA_OPTIONS=-Xoptionsfile=/a java -jar /b.jar", "script /b.jar +/a"), ("IBM_JAVA_OPTIONS=-javaagent:/a.jar java -jar /b.jar", "script /b.jar +/a.jar"),
            // of other programs
            ("JAVA_TOOL_OPTIONS=-javaagent:/a.jar python3 /b.py", "script /b.py"), ("PYTHONPATH=/a java -jar /b.jar", "script /b.jar"),
        ]);
    }

    #[test]
    fn the_tools_of_the_jdk() {
        all(&[
            ("keytool -list -keystore /a", "file"), ("keytool -J-javaagent:/a.jar -list", "file +/a.jar"), ("keytool -list -alias x -J-javaagent:/a.jar", "file +/a.jar"), ("jar -J-Xmx1g -tf /a.jar", "file"),
            ("keytool -J@/a -list", "script /srv code"), ("keytool -J-XXaltjvm=/a", "file +/a"),
            // the words behind -J stand in front of its own class: a program of their own runs in its place
            ("keytool -J-jar -J/a.jar", "script /a.jar code"), ("keytool -list -J-cp -J/a -JWho", "script /a code"), ("keytool -J-cp -J/a -list", "file +/a"), ("keytool -J-version -J-javaagent:/a.jar", "file"),
            // ... and with the last of them wanting one more, 8 takes the name of that class for it: a jar with this name in the directory of the process
            ("keytool -J-jar -list", "file +/srv"), ("keytool -J-cp x", "file +/srv"),
            // places of plug-ins, as each tool reads their names
            ("keytool -providerpath /a -providerclass X", "file +/a"), ("keytool --Provider-Path:x /a -providerclass X", "file +/a"), ("keytool -pr\u{f3}viderpath /a", "file code"), ("keytool -conf /a -list", "file +/a"),
            ("jarsigner -conf /a /b.jar", "file +/a"), ("jconsole -pluginpath /a", "file +/a"), ("jlink --module-path /a --plugin-module-path /b", "file +/b"),
            ("keytool -list -providerclass X -providerarg /a", "file +/a"), ("keytool -list -addprovider X -Provider-Arg /a", "file +/a"), ("jarsigner -providerClass X -providerArg --name=x /b.jar", "file code"),
            ("keytool -J-Djava.security.properties=/a -genkeypair", "file +/a"),
            // these take code from their class path, too
            ("javac -d /b -cp /a X.java", "file +/a"), ("javac X.java", "file +/srv"), ("javac -processorpath /a X.java", "file +/a"), ("javac --processor-path=/a X.java", "file +/a"), ("CLASSPATH=/a javac X.java", "file +/srv +/a"),
            ("CLASSPATH=/a javac -cp /b X.java", "file +/b"), ("javac -cp /a @/b", "file +/a +/b"), ("javadoc -docletpath /a -classpath /b -doclet X", "file +/a +/b"), ("serialver -classpath /a X", "file +/a"),
            ("jshell", "stdin /usr/lib/jvm/x/bin/jshell"), ("jshell -", "stdin /usr/lib/jvm/x/bin/jshell"), ("jshell -q -s /a", "script /a code"), ("jshell --class-path /b --startup /c /a", "script /a code"), ("jshell --version", "file"),
            ("jshell -J-javaagent:/b.jar /a", "script /a code +/b.jar"),
            ("jrunscript", "stdin /usr/lib/jvm/x/bin/jrunscript"), ("jrunscript -e x()", "inline /usr/lib/jvm/x/bin/jrunscript"), ("jrunscript -l js -f /a.js", "script /a.js"), ("jrunscript -cp /b /a.js -e x", "script /a.js +/b"),
            ("jrunscript -f -", "stdin /usr/lib/jvm/x/bin/jrunscript"), ("jrunscript -encoding UTF-8 /a.js", "script /a.js"), ("jrunscript -f /a.js -e x()", "script /a.js code"), ("jrunscript -q", "file"),
            ("CLASSPATH=/b jrunscript /a.js", "script /a.js +/b"),
            ("jjs /a.js", "script /a.js"), ("jjs -strict -cp /b /a.js -- x", "script /a.js +/b"), ("jjs /a.js /b.js", "script /a.js code"), ("jjs --classpath=/b /a.js", "script /a.js"), ("jjs -classpath=/b /a.js", "script /a.js +/b"),
            ("jjs -- /a.js", "stdin /usr/lib/jvm/x/bin/jjs"), ("jjs", "stdin /usr/lib/jvm/x/bin/jjs"),
        ]);
    }

    /// jsvc 1.0.15 with Java 21
    #[test]
    fn a_class_as_a_service() {
        all(&[
            ("jsvc -user u -pidfile /p -outfile /o -errfile /e -procname x -cp /a:/b/* Who", "script /a +/b"), ("jsvc -cp /a -classpath /b Who start", "script /b"), ("jsvc -home /a -cp /b Who", "script /b +/a"),
            ("jsvc -java-home /a -cp /b Who", "script /b +/a"), ("jsvc -cp /b -javaagent:/a.jar -agentpath:/a.so Who", "script /b +/a.jar +/a.so"), ("jsvc -cp /b -restarts -cp Who", "script /b"),
            ("jsvc -Djava.class.path=/a Who", "file +/a"), ("jsvc -cp /b --module-path=/a Who", "script /b +/a"), ("jsvc Who", "file"), ("jsvc -help", "file"), ("jsvc -jvm server -cp /b Who", "script /b"),
            // it goes to another directory before it looks
            ("jsvc -cwd /a -cp lib Who", "script /srv/lib code"), ("jsvc -cp /a: Who", "script /a code +/srv"),
            ("JAVA_HOME=/a jsvc -cp /b Who", "script /b +/a"), ("JAVA_HOME=/a jsvc -home /c -cp /b Who", "script /b +/c"), ("JAVA_HOME=/a java -cp /b Who", "script /b"),
            ("JAVA_TOOL_OPTIONS=-javaagent:/a.jar jsvc -cp /b Who", "script /b +/a.jar"), ("JDK_JAVA_OPTIONS=-javaagent:/a.jar jsvc -cp /b Who", "script /b"), ("CLASSPATH=/a jsvc -cp /b Who", "script /b"),
        ]);
    }

    /// The same for text and for bytes, and what is behind the end of what is known is not taken for anything.
    #[test]
    fn a_line_that_is_not_known_to_its_end() {
        for (line, runs) in [
            ("java ...", Program::NotKnown), ("java -cp /a ...", Program::NotKnown), ("java -cp ... ...", Program::NotKnown), ("java -jar ...", Program::NotKnown), ("java -jar /a.jar ...", Program::File("/a.jar")),
            ("java -cp /a Who ...", Program::Class("Who")), ("java -version ...", Program::Itself), ("keytool -list ...", Program::NotKnown), ("jsvc -cp /a ...", Program::NotKnown), ("jshell -q ...", Program::NotKnown),
            ("jrunscript -f /a.js ...", Program::NotKnown), ("java -m jdk.jshell ...", Program::NotKnown), ("java --module=m ...", Program::Itself),
        ] {
            let words: Vec<String> = line.split(' ').map(String::from).collect();
            let more = || std::iter::repeat("...").take(5000);
            assert_eq!(program_in(&words[0], words[1..].iter().map(|w| w.as_str()).chain(more())), runs, "{}", line);
            assert_eq!(format!("{:?}", program_in(&words[0], words[1..].iter().map(|w| w.as_bytes()).chain(more().map(str::as_bytes)))).split('(').next(), format!("{:?}", runs).split('(').next(), "{}", line);
        }
        assert_eq!(program_of("java", &["-cp".into(), "/a".into(), "Who".into()]), Program::Class("Who"));
        // with IGNORES further behind 8 takes the rest for more options: nobody can say here that it is not there
        assert!(!of("java --module=m x").contains("code") && of("java --module=m ...").contains("code"));
    }

    #[test]
    fn long_class_paths() {
        let list = |n: usize, entry: &dyn Fn(usize) -> String| (0..n).map(entry).collect::<Vec<_>>().join(":");
        let short = |l: &str, most| String::from_utf8(shorter(l.as_bytes(), most).into_owned()).unwrap();
        assert_eq!((short("/a/x.jar:/a/y.jar", 100), short("/a/x.jar:/a/y.JAR:/b:/b:/c/z.zip:w.war:", 10)), ("/a/x.jar:/a/y.jar".into(), "/a/*:/b:/c/*:*:".into()));
        // hundreds of jars from a few directories: all of these places are kept
        let r = started(&format!("java -cp /etc/app:{}:/opt/x Who", list(500, &|n| format!("/usr/share/app/{}/lib-{}.jar", n % 3, n))));
        assert_eq!((r.path.as_str(), r.beside.join(" ").as_str(), r.preload), ("/usr/share/app/0", "/etc/app /usr/share/app/1 /usr/share/app/2 /opt/x", false));
        // more than fits: the first ones, and that there are others
        let r = started(&format!("java -cp {} Who", list(300, &|n| format!("/a/{}", n))));
        assert!(r.path == "/a/0" && r.preload && r.beside.len() == 127, "{}", r.beside.len());
        let r = started(&format!("java -cp {} Who", list(20, &|n| format!("/a/{}/{}", "x".repeat(1000), n))));
        assert!(r.path.starts_with("/a/x") && r.preload && r.beside.len() < 9, "{}", r.beside.len());
        // the class is the last word of a line of 100 kB
        assert_eq!(of(&format!("java -Dx={} -cp /a Who", "x".repeat(100_000))), "script /a");
    }
}
