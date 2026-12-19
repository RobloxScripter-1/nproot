use std::fs;
use std::io;
use std::os::unix::fs as unixfs;
use std::path::{Component, Path, PathBuf};

pub struct Overlay {
    pub lowers: Vec<PathBuf>,
    pub upper: PathBuf,
}

/// Lexically normalize a guest-absolute path. `..` never climbs above the
/// guest root (matching chroot semantics), so the result is always relative
/// and cannot escape the upper directory via `..`.
pub fn sanitize(guest: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for c in Path::new(guest).components() {
        match c {
            Component::Normal(n) => out.push(n),
            Component::ParentDir => {
                out.pop();
            }
            _ => {}
        }
    }
    out
}

/// Copy a single entry from a lower layer into the upper layer.
fn copy_up(src: &Path, up: &Path) -> io::Result<()> {
    if let Some(p) = up.parent() {
        fs::create_dir_all(p)?;
    }
    let md = fs::symlink_metadata(src)?;
    let ft = md.file_type();
    if ft.is_symlink() {
        unixfs::symlink(fs::read_link(src)?, up)
    } else if ft.is_dir() {
        fs::create_dir_all(up)
    } else {
        fs::copy(src, up).map(|_| ())
    }
}

impl Overlay {
    pub fn new(upper: PathBuf, lowers: Vec<PathBuf>) -> Self {
        Overlay { lowers, upper }
    }

    /// Resolve a guest-absolute path for a read without modifying the disk.
    pub fn resolve_read(&self, guest: &str) -> Option<PathBuf> {
        let rel = sanitize(guest);
        if self.is_whiteouted(&rel) {
            return None;
        }
        let up = self.upper.join(&rel);
        if fs::symlink_metadata(&up).is_ok() {
            return Some(up);
        }
        for l in &self.lowers {
            let p = l.join(&rel);
            if fs::symlink_metadata(&p).is_ok() {
                return Some(p);
            }
        }
        None
    }

    /// Resolve for a read, copying the entry up from a lower layer if needed.
    /// Used when the result must be a path inside the upper layer.
    pub fn materialize(&self, guest: &str) -> io::Result<Option<PathBuf>> {
        let rel = sanitize(guest);
        let up = self.upper.join(&rel);
        if fs::symlink_metadata(&up).is_ok() {
            return Ok(Some(up));
        }
        if self.is_whiteouted(&rel) {
            return Ok(None);
        }
        for l in &self.lowers {
            let src = l.join(&rel);
            if fs::symlink_metadata(&src).is_ok() {
                copy_up(&src, &up)?;
                return Ok(Some(up));
            }
        }
        Ok(None)
    }

    /// Resolve a guest-absolute path for a write (copy-up from lower if needed).
    pub fn resolve_write(&self, guest: &str) -> io::Result<PathBuf> {
        let rel = sanitize(guest);
        let up = self.upper.join(&rel);

        // Clear any whiteout masking this path in the upper layer.
        let wh = whiteout_path(&self.upper, &rel);
        if fs::symlink_metadata(&wh).is_ok() {
            let _ = fs::remove_file(&wh);
        }

        if fs::symlink_metadata(&up).is_ok() {
            return Ok(up);
        }

        for l in &self.lowers {
            let src = l.join(&rel);
            if fs::symlink_metadata(&src).is_ok() {
                copy_up(&src, &up)?;
                return Ok(up);
            }
        }

        if let Some(p) = up.parent() {
            fs::create_dir_all(p)?;
        }
        Ok(up)
    }

    /// Whether the guest path currently exists in any layer.
    pub fn exists(&self, guest: &str) -> bool {
        self.resolve_read(guest).is_some()
    }

    /// Delete a path. Records a whiteout when a lower layer still provides it.
    pub fn whiteout(&self, guest: &str) -> io::Result<()> {
        let rel = sanitize(guest);
        let up = self.upper.join(&rel);

        if let Ok(md) = fs::symlink_metadata(&up) {
            if md.is_dir() {
                fs::remove_dir_all(&up)?;
            } else {
                fs::remove_file(&up)?;
            }
        }

        if !self.lowers.is_empty() {
            let wh = whiteout_path(&self.upper, &rel);
            if let Some(p) = wh.parent() {
                fs::create_dir_all(p)?;
            }
            fs::File::create(wh)?;
        }
        Ok(())
    }

    pub fn is_whiteouted(&self, rel: &Path) -> bool {
        if self.lowers.is_empty() {
            return false;
        }
        whiteout_path(&self.upper, rel).exists()
    }
}

fn whiteout_path(upper: &Path, rel: &Path) -> PathBuf {
    let parent = rel.parent().unwrap_or(Path::new(""));
    let name = rel
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    upper.join(parent).join(format!(".wh.{}", name))
}

#[cfg(test)]
mod tests {
    use super::sanitize;
    use std::path::PathBuf;

    #[test]
    fn dotdot_cannot_escape_root() {
        assert_eq!(sanitize("/../../etc/passwd"), PathBuf::from("etc/passwd"));
        assert_eq!(sanitize("/a/../b"), PathBuf::from("b"));
        assert_eq!(sanitize("/./x//y/"), PathBuf::from("x/y"));
    }
}

impl Overlay {
    /// Upper-layer location of a guest path (may not exist yet).
    pub fn upper_path(&self, guest: &str) -> PathBuf {
        self.upper.join(sanitize(guest))
    }

    /// Whether a lower layer provides the path and it has not been deleted.
    pub fn lower_has(&self, guest: &str) -> bool {
        let rel = sanitize(guest);
        if self.is_whiteouted(&rel) {
            return false;
        }
        self.lowers
            .iter()
            .any(|l| fs::symlink_metadata(l.join(&rel)).is_ok())
    }

    /// Record that the guest path is deleted even though a lower layer has it.
    pub fn mark_whiteout(&self, guest: &str) -> io::Result<()> {
        let rel = sanitize(guest);
        let wh = whiteout_path(&self.upper, &rel);
        if let Some(p) = wh.parent() {
            fs::create_dir_all(p)?;
        }
        fs::File::create(wh).map(|_| ())
    }

    /// Delete a guest path. `host_op` performs the real removal on the upper
    /// path and returns a kernel-convention result (0 or -errno).
    pub fn remove(&self, guest: &str, host_op: impl FnOnce(&Path) -> i64) -> i64 {
        let up = self.upper_path(guest);
        if fs::symlink_metadata(&up).is_ok() {
            let r = host_op(&up);
            if r == 0 && self.lower_has(guest) {
                if self.mark_whiteout(guest).is_err() {
                    return -(libc::EIO as i64);
                }
            }
            r
        } else if self.lower_has(guest) {
            match self.mark_whiteout(guest) {
                Ok(()) => 0,
                Err(e) => -(e.raw_os_error().unwrap_or(libc::EIO) as i64),
            }
        } else {
            -(libc::ENOENT as i64)
        }
    }
}
