//! Output files: the rotated log, state files written atomically, and alerts.

use std::fs::File;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use auditd_modular::audit_user;
use serde_json::Value;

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
        Ok(RotatingWriter { path: path.into(), size: if regular { size } else { u64::MAX }, gens,
                            f: std::io::BufWriter::with_capacity(1 << 16, f), pos: if regular { m.len() } else { 0 }, regular })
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

pub(crate) fn write_json(path: &str, v: &Value) -> std::io::Result<()> {
    let tmp = format!("{}.new", path);
    {
        let mut f = File::create(&tmp)?;
        f.write_all(v.to_string().as_bytes())?;
        f.sync_all()?;
    }
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    std::fs::rename(&tmp, path)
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

    #[test]
    fn a_failed_write_leaves_the_old_file_alone() {
        let p = std::env::temp_dir().join(format!("acc-enrich-with-{}", std::process::id())).to_str().unwrap().to_string();
        write_with(&p, |w| w.write_all(b"one")).unwrap();
        assert!(write_with(&p, |w| w.write_all(&[b'x'; 200_000]).and(Err(std::io::ErrorKind::StorageFull.into()))).is_err());
        assert!(!std::path::Path::new(&format!("{}.new", p)).exists());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "one");
        let _ = std::fs::remove_file(&p);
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
