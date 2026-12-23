//! Output files: the rotated log, files written as a whole (state.rs), and alerts.

use std::fs::File;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, PermissionsExt};
use auditd_modular::audit_user;

/// Size-based rotation like Laurel's: file, file.1 ... file.(generations-1). Only a regular file is rotated
/// and has its mode set (--output /dev/null once had the device renamed to /dev/null.1 in the lab).
pub(crate) struct RotatingWriter {
    path: String,
    size: u64,
    gens: u32,
    f: std::io::BufWriter<File>,
    pos: u64,
    regular: bool,
}

impl RotatingWriter {
    pub(crate) fn new(path: &str, size: u64, gens: u32) -> std::io::Result<RotatingWriter> {
        let f = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
        let m = f.metadata()?;
        let regular = m.file_type().is_file();
        if regular {
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o640));
        }
        let mut w = RotatingWriter { path: path.into(), size: if regular { size } else { u64::MAX }, gens,
                                     f: std::io::BufWriter::with_capacity(1 << 16, f), pos: if regular { m.len() } else { 0 }, regular };
        // A crash can cut the last line short. Its event comes again (the position was saved before it), on a line of its own
        let mut last = [b'\n'];
        if w.pos > 0 && File::open(path).and_then(|f| f.read_at(&mut last, w.pos - 1)).is_ok() && last != *b"\n" {
            w.write(b"\n")?;
        }
        Ok(w)
    }

    pub(crate) fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.f.write_all(data)?;
        self.pos += data.len() as u64;
        if self.pos >= self.size {
            self.rotate()?;
        }
        Ok(())
    }

    fn rotate(&mut self) -> std::io::Result<()> {
        self.f.flush()?;
        for i in (1..self.gens).rev() {
            let src = if i == 1 { self.path.clone() } else { format!("{}.{}", self.path, i - 1) };
            if std::path::Path::new(&src).exists() {
                std::fs::rename(&src, format!("{}.{}", self.path, i))?;
            }
        }
        for i in 2..self.gens {
            forget_pages(&format!("{}.{}", self.path, i));
        }
        // generations 0 or 1: no older file is kept; the file starts again (it was renamed away otherwise)
        let f = if self.gens <= 1 {
            std::fs::OpenOptions::new().create(true).write(true).truncate(true).open(&self.path)?
        } else {
            std::fs::OpenOptions::new().create(true).append(true).open(&self.path)?
        };
        self.f = std::io::BufWriter::with_capacity(1 << 16, f);
        self.pos = 0;
        let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o640));
        Ok(())
    }

    pub(crate) fn flush(&mut self) -> std::io::Result<()> {
        self.f.flush()
    }

    pub(crate) fn sync(&mut self) -> std::io::Result<()> {
        self.f.flush()?;
        if self.regular {
            self.f.get_ref().sync_all()?;
        }
        Ok(())
    }
}

/// Takes a file out of the page cache: ten generations of 50 MB, which nobody reads again, stayed there. The file that was
/// finished last is left in memory for a log forwarder that is a little behind. Pages that are not on the disk yet stay as well,
/// so all older files are asked for at each rotation: under load .2 is seconds old.
/// https://man7.org/linux/man-pages/man2/posix_fadvise.2.html
fn forget_pages(path: &str) {
    if let Ok(f) = File::open(path) {
        unsafe { libc::posix_fadvise(f.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
    }
}

/// Report on stderr (journal) and as an audit USER record (EventID 143). Needs CAP_AUDIT_WRITE.
pub(crate) fn alert(text: &str) {
    let line = format!("auditd-modular-enrich {}", text);
    eprintln!("{}", line);
    if let Err(e) = audit_user(&line) {
        eprintln!("enrich: audit write failed: {}", e);
    }
}

/// Writes path.new through a buffer with f, then renames it into place (mode 0600). After an error path.new is removed: on a
/// full disk it would keep the space that others need.
pub(crate) fn write_with<F: FnOnce(&mut std::io::BufWriter<File>) -> std::io::Result<()>>(path: &str, f: F) -> std::io::Result<()> {
    let tmp = format!("{}.new", path);
    let mut w = std::io::BufWriter::with_capacity(1 << 16, File::create(&tmp)?);
    let r = f(&mut w).and_then(|()| w.flush())
        // on disk before the rename: after a power loss the old file or the new one, not an empty one
        .and_then(|()| w.get_ref().sync_all())
        .and_then(|()| std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)))
        .and_then(|()| std::fs::rename(&tmp, path));
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writer_rotates_and_keeps_generations() {
        let dir = std::env::temp_dir().join(format!("acc-enrich-rot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("out.log");
        let ps = p.to_str().unwrap();
        let mut w = RotatingWriter::new(ps, 10, 3).unwrap();
        for i in 0..7 {
            w.write(format!("line{:05}\n", i).as_bytes()).unwrap(); // 10 bytes: one rotation per line
        }
        w.flush().unwrap();
        let read = |s: &str| std::fs::read_to_string(dir.join(s)).unwrap_or_default();
        assert_eq!(read("out.log"), "");
        assert_eq!(read("out.log.1"), "line00006\n");
        assert_eq!(read("out.log.2"), "line00005\n");
        assert!(!dir.join("out.log.3").exists());
        // appending to an existing file counts its size
        let mut w = RotatingWriter::new(ps, 25, 3).unwrap();
        w.write(b"0123456789\n").unwrap();
        w.flush().unwrap();
        assert_eq!(read("out.log"), "0123456789\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A crash cut the last line of the log short: the next line is one of its own.
    #[test]
    fn a_cut_line_does_not_take_the_next_one() {
        let p = std::env::temp_dir().join(format!("acc-enrich-cut-{}", std::process::id())).to_str().unwrap().to_string();
        for (old, new) in [("", "next\n"), ("whole\n", "whole\nnext\n"), ("whole\ncu", "whole\ncu\nnext\n")] {
            std::fs::write(&p, old).unwrap();
            let mut w = RotatingWriter::new(&p, 100, 3).unwrap();
            w.write(b"next\n").unwrap();
            w.flush().unwrap();
            assert_eq!((std::fs::read_to_string(&p).unwrap().as_str(), w.pos), (new, new.len() as u64));
        }
        let _ = std::fs::remove_file(&p);
        assert!(RotatingWriter::new("/dev/null", 100, 3).unwrap().f.buffer().is_empty());
    }

    #[test]
    fn a_failed_write_leaves_the_old_file_alone() {
        let p = std::env::temp_dir().join(format!("acc-enrich-with-{}", std::process::id())).to_str().unwrap().to_string();
        write_with(&p, |w| w.write_all(b"one")).unwrap();
        assert!(write_with(&p, |w| w.write_all(&[b'x'; 200_000]).and(Err(std::io::ErrorKind::StorageFull.into()))).is_err());
        assert!(!std::path::Path::new(&format!("{}.new", p)).exists());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "one");
        let _ = std::fs::remove_file(&p);
    }

    /// After a rotation the finished files are no longer in memory, except the last one; all are complete.
    #[test]
    fn finished_files_leave_the_page_cache() {
        // pages of a file that are in memory: mincore(2) https://man7.org/linux/man-pages/man2/mincore.2.html
        let cached = |p: &str| unsafe {
            let f = File::open(p).unwrap();
            let len = f.metadata().unwrap().len() as usize;
            let m = libc::mmap(std::ptr::null_mut(), len, libc::PROT_READ, libc::MAP_SHARED, f.as_raw_fd(), 0);
            assert_ne!(m, libc::MAP_FAILED);
            let mut v = vec![0u8; len.div_ceil(4096)];
            assert_eq!(libc::mincore(m, len, v.as_mut_ptr()), 0);
            libc::munmap(m, len);
            v.iter().filter(|b| **b & 1 == 1).count()
        };
        // not in /tmp: the pages of a tmpfs stay in memory whatever is asked for
        let dir = std::path::Path::new("/var/tmp").join(format!("acc-enrich-pages-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("out.log").to_str().unwrap().to_string();
        let mut w = RotatingWriter::new(&p, 1 << 20, 5).unwrap();
        let mut rotate = || {
            w.write(&[b'x'; 1 << 20]).unwrap();
            [1, 2, 3, 4].map(|i| format!("{}.{}", p, i)).map(|f| if std::path::Path::new(&f).exists() { cached(&f) } else { 0 })
        };
        // fast: the pages may not be on the disk when the file becomes .2
        (0..3).for_each(|_| assert_eq!(rotate()[0], 256));
        // on the disk (the kernel writes them within half a minute): gone at the next rotation, whichever file they are of
        (1..4).for_each(|i| File::open(format!("{}.{}", p, i)).unwrap().sync_all().unwrap());
        assert_eq!(rotate(), [256, 0, 0, 0]);
        assert_eq!(std::fs::read(format!("{}.2", p)).unwrap(), [b'x'; 1 << 20]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn writer_with_one_generation_stays_bounded() {
        let dir = std::env::temp_dir().join(format!("acc-enrich-rot1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for gens in [0, 1] {
            let p = dir.join(format!("g{}.log", gens));
            let mut w = RotatingWriter::new(p.to_str().unwrap(), 100, gens).unwrap();
            for _ in 0..50 {
                w.write(b"0123456789012345678901234\n").unwrap();
            }
            w.flush().unwrap();
            assert!(std::fs::metadata(&p).unwrap().len() < 100, "generations {}", gens);
            assert!(!dir.join(format!("g{}.log.1", gens)).exists());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
