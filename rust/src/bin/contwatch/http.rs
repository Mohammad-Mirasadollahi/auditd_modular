//! As much of HTTP/1.1 as the interfaces of the engines need: one GET over a socket of the file system, and the answer line by line, also one that never ends.
//!
//! Limits of time (connecting, headers) and of size (headers, a line): what is at the other end may hang, and an image can carry labels of megabytes.
//!
//! Sources: https://www.rfc-editor.org/rfc/rfc9112 (messages; section 7.1: chunks), https://man7.org/linux/man-pages/man7/unix.7.html,
//! https://man7.org/linux/man-pages/man7/socket.7.html (SO_SNDTIMEO: also the limit of connect(2)).

use std::io::{BufRead, BufReader, Error, ErrorKind, Read, Result, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

const MAX_HEADERS: usize = 100;
const MAX_HEADER: usize = 8192;

fn bad(what: &str) -> Error {
    Error::new(ErrorKind::InvalidData, what.to_string())
}

/// One line without its end, at most `max` bytes of it: the rest is read and forgotten. false: there is no more.
pub(crate) fn line(from: &mut impl BufRead, out: &mut Vec<u8>, max: usize) -> Result<bool> {
    out.clear();
    let mut any = false;
    loop {
        let part = match from.fill_buf() {
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            r => r?,
        };
        if part.is_empty() {
            return Ok(any);
        }
        any = true;
        let end = memchr::memchr(b'\n', part);
        let (n, used) = end.map_or((part.len(), part.len()), |n| (n, n + 1));
        out.extend_from_slice(&part[..n.min(max - out.len())]);
        from.consume(used);
        if end.is_some() {
            if out.last() == Some(&b'\r') {
                out.pop();
            }
            return Ok(true);
        }
    }
}

/// A socket that has to give its next bytes before `until`.
struct Timed {
    from: UnixStream,
    until: Option<Instant>,
}

impl Read for Timed {
    fn read(&mut self, to: &mut [u8]) -> Result<usize> {
        if let Some(until) = self.until {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Error::new(ErrorKind::TimedOut, "no answer in time"));
            }
            self.from.set_read_timeout(Some(left))?;
        }
        self.from.read(to)
    }
}

enum Left {
    /// of this chunk; then comes another one
    Chunk(u64),
    Bytes(u64),
    ToTheEnd,
}

/// What follows the headers, without the sizes of the chunks.
struct Body {
    from: BufReader<Timed>,
    left: Left,
}

impl Body {
    /// The size of the next chunk: hexadecimal digits, after the end of the line of the chunk before it.
    fn chunk(&mut self) -> Result<u64> {
        let mut l = Vec::new();
        for _ in 0..2 {
            if !line(&mut self.from, &mut l, MAX_HEADER)? {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            if !l.is_empty() {
                break;
            }
        }
        let size = l.split(|b| *b == b';').next().and_then(|s| std::str::from_utf8(s).ok()).unwrap_or("").trim();
        u64::from_str_radix(size, 16).map_err(|_| bad("not a size of a chunk"))
    }
}

impl Read for Body {
    fn read(&mut self, to: &mut [u8]) -> Result<usize> {
        if to.is_empty() {
            return Ok(0);
        }
        if let Left::Chunk(0) = self.left {
            let n = self.chunk()?;
            self.left = if n == 0 { Left::Bytes(0) } else { Left::Chunk(n) };
        }
        let left = match &mut self.left {
            Left::ToTheEnd => return self.from.read(to),
            Left::Bytes(0) => return Ok(0),
            Left::Chunk(n) | Left::Bytes(n) => n,
        };
        let most = (to.len() as u64).min(*left) as usize;
        let n = self.from.read(&mut to[..most])?;
        if n == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        *left -= n as u64;
        Ok(n)
    }
}

pub(crate) struct Answer {
    pub(crate) status: u16,
    headers: Vec<(String, String)>,
    body: BufReader<Body>,
}

impl Answer {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|h| h.0.eq_ignore_ascii_case(name)).map(|h| h.1.as_str())
    }

    pub(crate) fn line(&mut self, out: &mut Vec<u8>, max: usize) -> Result<bool> {
        line(&mut self.body, out, max)
    }

    /// From now on it may take as long as it likes: a stream of events is silent most of the time.
    pub(crate) fn endless(&mut self) -> Result<()> {
        let s = self.body.get_mut().from.get_mut();
        s.until = None;
        s.from.set_read_timeout(None)
    }
}

/// The standard library has no limit of time for this.
fn connect(socket: &str, wait: Duration) -> Result<UnixStream> {
    let mut to: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    to.sun_family = libc::AF_UNIX as libc::sa_family_t;
    // with a zero after it
    if socket.len() >= to.sun_path.len() || socket.contains('\0') {
        return Err(Error::new(ErrorKind::InvalidInput, "no path of a socket"));
    }
    to.sun_path.iter_mut().zip(socket.bytes()).for_each(|(a, b)| *a = b as libc::c_char);
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    let s = unsafe { UnixStream::from_raw_fd(fd) };
    s.set_write_timeout(Some(wait))?;
    let size = std::mem::size_of_val(&to) as libc::socklen_t;
    if unsafe { libc::connect(s.as_raw_fd(), (&to as *const libc::sockaddr_un).cast(), size) } != 0 {
        return Err(Error::last_os_error());
    }
    Ok(s)
}

/// `target`: the path and what is asked, encoded already. `wait`: for the connection, and then for the answer up to the end of its headers and, without
/// endless(), of its body.
pub(crate) fn get(socket: &str, target: &str, wait: Duration) -> Result<Answer> {
    let mut s = connect(socket, wait)?;
    s.write_all(format!("GET {} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: auditd-modular\r\nAccept: application/json\r\nConnection: close\r\n\r\n", target).as_bytes())?;
    let mut from = BufReader::new(Timed { from: s, until: Some(Instant::now() + wait) });
    let mut l = Vec::new();
    let mut next = |from: &mut BufReader<Timed>| -> Result<String> {
        if !line(from, &mut l, MAX_HEADER)? {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        Ok(String::from_utf8_lossy(&l).into_owned())
    };
    let first = next(&mut from)?;
    let status = first.strip_prefix("HTTP/1.").and_then(|r| r.get(2..5)?.parse().ok()).ok_or_else(|| bad("no answer of HTTP/1"))?;
    let mut headers = Vec::new();
    loop {
        let h = next(&mut from)?;
        if h.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADERS {
            return Err(bad("too many headers"));
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let mut a = Answer { status, headers, body: BufReader::new(Body { from, left: Left::ToTheEnd }) };
    let chunks = a.header("Transfer-Encoding").map_or(false, |v| v.eq_ignore_ascii_case("chunked"));
    let length = a.header("Content-Length").map(|v| v.parse().map_err(|_| bad("no length"))).transpose()?;
    a.body.get_mut().left = if chunks { Left::Chunk(0) } else { length.map_or(Left::ToTheEnd, Left::Bytes) };
    Ok(a)
}

/// Text in the query of a URL: everything but letters and digits as %XX.
pub(crate) fn encoded(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() { (b as char).to_string() } else { format!("%{:02X}", b) }).collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    /// A server that gives these answers, one for each connection, in pieces as they are, and tells what was asked. The directory goes with it.
    pub(crate) struct Server {
        dir: std::path::PathBuf,
        pub(crate) socket: String,
        asked: std::sync::mpsc::Receiver<String>,
    }

    impl Server {
        pub(crate) fn new(name: &str, answers: Vec<Vec<Vec<u8>>>) -> Server {
            let dir = std::env::temp_dir().join(format!("amod-http-{}-{}", name, std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("s.sock");
            let l = UnixListener::bind(&path).unwrap();
            let (tx, asked) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                for pieces in answers {
                    let (mut s, _) = l.accept().unwrap();
                    let mut from = BufReader::new(s.try_clone().unwrap());
                    let (mut l, mut first) = (Vec::new(), String::new());
                    while line(&mut from, &mut l, 65536).unwrap() && !l.is_empty() {
                        if first.is_empty() {
                            first = String::from_utf8(l.clone()).unwrap();
                        }
                    }
                    let _ = tx.send(first);
                    for p in pieces {
                        if s.write_all(&p).is_err() {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(2));
                    }
                }
            });
            Server { dir, socket: path.to_str().unwrap().into(), asked }
        }

        pub(crate) fn asked(&self) -> Vec<String> {
            self.asked.try_iter().collect()
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    const WAIT: Duration = Duration::from_millis(300);

    fn all(a: &mut Answer) -> Result<Vec<String>> {
        let (mut l, mut out) = (Vec::new(), Vec::new());
        while a.line(&mut l, 20)? {
            out.push(String::from_utf8(l.clone()).unwrap());
        }
        Ok(out)
    }

    #[test]
    fn answers() {
        let p = |l: &[&str]| l.iter().map(|s| s.as_bytes().to_vec()).collect::<Vec<_>>();
        let head = "HTTP/1.1 200 OK\r\nApi-Version: 1.41\r\n";
        let s = Server::new("answers", vec![
            // chunks that do not end where the lines do, cut in the middle of a size and of a line; an extension; trailers
            p(&[head, "Transfer-Encoding: chunked\r\n\r\n1", "0\r\n0123456789abc\nxy\r", "\n4;a=b\r\nz\n\nq\r\n1c\r\nvery long, more than 20 byte\r\n2\r\ns\n\r\n", "0\r\nX: y\r\n\r\n"]),
            p(&["HTTP/1.1 400 Bad Request\r\ncontent-length: 5\r\n\r\nno\nmore"]),
            p(&["HTTP/1.0 200 OK\n\na\nb"]),
            // the daemon ends in the middle
            p(&[head, "Transfer-Encoding: chunked\r\n\r\n10\r\nabc\n"]),
            p(&[head, "Transfer-Encoding: chunked\r\n\r\nzz\r\n"]),
            p(&["SSH-2.0-x\r\n"]),
            p(&[]),
        ]);
        let ask = || get(&s.socket, "/x", WAIT);
        let mut a = ask().unwrap();
        assert_eq!((a.status, a.header("API-Version"), a.header("x")), (200, Some("1.41"), None));
        a.endless().unwrap();
        assert_eq!(all(&mut a).unwrap(), ["0123456789abc", "xyz", "", "qvery long, more tha"]);
        let mut a = ask().unwrap();
        assert_eq!((a.status, all(&mut a).unwrap()), (400, vec!["no".into(), "mo".into()]));
        assert_eq!(all(&mut ask().unwrap()).unwrap(), ["a", "b"]);
        assert_eq!(all(&mut ask().unwrap()).unwrap_err().kind(), ErrorKind::UnexpectedEof);
        assert_eq!(all(&mut ask().unwrap()).unwrap_err().kind(), ErrorKind::InvalidData);
        assert!(ask().is_err() && ask().is_err());
        assert_eq!(s.asked()[0], "GET /x HTTP/1.1");
        assert_eq!(encoded(r#"{"a":["b-c"]}"#), "%7B%22a%22%3A%5B%22b%2Dc%22%5D%7D");
    }

    #[test]
    fn nobody_answers() {
        assert!(get("/nonexistent/s.sock", "/", WAIT).is_err() && get(&"x".repeat(200), "/", WAIT).is_err());
        // it takes the connection and is silent; and one that gives a byte now and then
        let s = Server::new("silent", vec![(0..4000).map(|_| b"H".to_vec()).collect()]);
        let began = Instant::now();
        let e = get(&s.socket, "/", Duration::from_millis(60)).map(|_| ()).unwrap_err();
        assert!(matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) && began.elapsed() < Duration::from_secs(4), "{:?}", e);
    }
}
