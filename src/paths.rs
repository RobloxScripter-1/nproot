//! Single source of truth for which syscalls take guest paths, and how each
//! one must be handled. Used by both the ELF dispatcher and the seccomp
//! supervisor so the two backends cannot drift apart.

/// How a path-taking syscall is handled.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// Result depends on the path's contents or the path must be relative to
    /// the guest cwd (stat family, readlink, chdir, exec). Seccomp mode rewrites
    /// the path in tracee memory to a shorter cwd-relative form.
    Rewrite,
    /// Read-only lookup; resolved against the lower layers without copy-up.
    Read,
    /// Mutating; resolved in the upper layer with copy-up.
    Write,
    /// Deletion; recorded as a whiteout when a lower layer still provides it.
    Remove,
}

#[derive(Clone, Copy)]
pub struct Spec {
    /// Argument indices that hold guest paths.
    pub paths: &'static [usize],
    pub kind: Kind,
}

fn sp(paths: &'static [usize], kind: Kind) -> Option<Spec> {
    Some(Spec { paths, kind })
}

pub fn spec(nr: i64) -> Option<Spec> {
    let common = match nr {
        libc::SYS_newfstatat | libc::SYS_statx | libc::SYS_readlinkat => sp(&[1], Kind::Rewrite),
        libc::SYS_faccessat | libc::SYS_faccessat2 => sp(&[1], Kind::Read),
        libc::SYS_mkdirat | libc::SYS_utimensat | libc::SYS_fchmodat => sp(&[1], Kind::Write),
        libc::SYS_renameat | libc::SYS_renameat2 | libc::SYS_linkat => sp(&[1, 3], Kind::Write),
        libc::SYS_symlinkat => sp(&[2], Kind::Write),
        libc::SYS_unlinkat => sp(&[1], Kind::Remove),
        libc::SYS_execve | libc::SYS_chdir => sp(&[0], Kind::Rewrite),
        libc::SYS_execveat => sp(&[1], Kind::Rewrite),
        _ => None,
    };

    #[cfg(target_arch = "x86_64")]
    let legacy = match nr {
        libc::SYS_stat | libc::SYS_lstat | libc::SYS_readlink => sp(&[0], Kind::Rewrite),
        libc::SYS_access => sp(&[0], Kind::Read),
        libc::SYS_mkdir | libc::SYS_chmod => sp(&[0], Kind::Write),
        libc::SYS_symlink => sp(&[1], Kind::Write),
        libc::SYS_rename | libc::SYS_link => sp(&[0, 1], Kind::Write),
        libc::SYS_unlink | libc::SYS_rmdir => sp(&[0], Kind::Remove),
        _ => None,
    };
    #[cfg(not(target_arch = "x86_64"))]
    let legacy: Option<Spec> = None;

    common.or(legacy)
}

/// Returns (path arg index, flags, mode) for the open family, except openat2
/// whose flags live behind a pointer and are read by the caller.
pub fn open_args(nr: i64, a: &[u64; 6]) -> Option<(usize, i32, u32)> {
    if nr == libc::SYS_openat {
        return Some((1, a[2] as i32, a[3] as u32));
    }
    legacy_open_args(nr, a)
}

#[cfg(target_arch = "x86_64")]
fn legacy_open_args(nr: i64, a: &[u64; 6]) -> Option<(usize, i32, u32)> {
    if nr == libc::SYS_open {
        Some((0, a[1] as i32, a[2] as u32))
    } else if nr == libc::SYS_creat {
        Some((0, libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC, a[1] as u32))
    } else {
        None
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn legacy_open_args(_nr: i64, _a: &[u64; 6]) -> Option<(usize, i32, u32)> {
    None
}

pub fn is_open(nr: i64) -> bool {
    nr == libc::SYS_openat || nr == libc::SYS_openat2 || open_args(nr, &[0; 6]).is_some()
}

/// Every syscall number this crate treats specially for paths.
pub fn all_nrs() -> Vec<i64> {
    let mut v = vec![
        libc::SYS_openat,
        libc::SYS_openat2,
        libc::SYS_newfstatat,
        libc::SYS_statx,
        libc::SYS_readlinkat,
        libc::SYS_faccessat,
        libc::SYS_faccessat2,
        libc::SYS_mkdirat,
        libc::SYS_utimensat,
        libc::SYS_fchmodat,
        libc::SYS_renameat,
        libc::SYS_renameat2,
        libc::SYS_linkat,
        libc::SYS_symlinkat,
        libc::SYS_unlinkat,
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_chdir,
    ];
    #[cfg(target_arch = "x86_64")]
    {
        v.extend([
            libc::SYS_open,
            libc::SYS_creat,
            libc::SYS_stat,
            libc::SYS_lstat,
            libc::SYS_readlink,
            libc::SYS_access,
            libc::SYS_mkdir,
            libc::SYS_chmod,
            libc::SYS_symlink,
            libc::SYS_rename,
            libc::SYS_link,
            libc::SYS_unlink,
            libc::SYS_rmdir,
        ]);
    }
    v
}
