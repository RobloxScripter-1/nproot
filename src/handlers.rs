//! Seccomp user-notification handlers (seccomp mode).
//!
//! Strategy per syscall class (see `paths::Kind`):
//!  * open family: supervisor opens the host file and injects the fd (ADDFD).
//!  * Read / Write / Remove: supervisor performs the operation itself on the
//!    translated host path and returns the result. No tracee memory is written.
//!  * Rewrite (stat, readlink, chdir, exec): the path must be rewritten in
//!    tracee memory and the syscall continued. The rewritten path is relative
//!    to the tracee's cwd (which is always inside the upper layer), so it is
//!    never longer than the original absolute path in the common case.

use std::ffi::CString;
use std::fs;
use std::os::unix::io::RawFd;
use std::path::{Component, Path, PathBuf};

use crate::addfd::{self, last_errno, SeccompNotif, SeccompNotifResp, FLAG_CONTINUE};
use crate::memory;
use crate::overlay::Overlay;
use crate::paths::{self, Kind, Spec};
use crate::syscall_dispatch::{cstr, raw};
use crate::vpid::VpidTable;

pub struct Ctx {
    pub notify_fd: RawFd,
    pub overlay: Overlay,
    pub vpid: VpidTable,
}

fn reply_val(id: u64, val: i64) -> SeccompNotifResp {
    SeccompNotifResp { id, val, error: 0, flags: 0 }
}

fn reply_err(id: u64, errno: i32) -> SeccompNotifResp {
    SeccompNotifResp { id, val: 0, error: -errno, flags: 0 }
}

fn reply_raw(id: u64, r: i64) -> SeccompNotifResp {
    if (-4095..0).contains(&r) {
        SeccompNotifResp { id, val: 0, error: r as i32, flags: 0 }
    } else {
        reply_val(id, r)
    }
}

fn cont(id: u64) -> SeccompNotifResp {
    SeccompNotifResp { id, val: 0, error: 0, flags: FLAG_CONTINUE }
}

fn io_errno(e: std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(libc::EIO)
}

pub fn handle(ctx: &mut Ctx, req: &SeccompNotif) -> SeccompNotifResp {
    let id = req.id;
    let nr = req.data.nr as i64;
    let a = req.data.args;

    match nr {
        libc::SYS_getuid
        | libc::SYS_geteuid
        | libc::SYS_getgid
        | libc::SYS_getegid
        | libc::SYS_chroot
        | libc::SYS_setuid
        | libc::SYS_setgid
        | libc::SYS_setresuid
        | libc::SYS_setresgid
        | libc::SYS_mount
        | libc::SYS_umount2
        | libc::SYS_pivot_root => reply_val(id, 0),

        libc::SYS_getpid => reply_val(id, ctx.vpid.enroll(req.pid as i32) as i64),
        libc::SYS_getppid => reply_val(id, 1),

        _ if paths::is_open(nr) => open_op(ctx, req),

        _ => match paths::spec(nr) {
            Some(spec) => path_op(ctx, req, a, spec),
            None => cont(id),
        },
    }
}

fn open_op(ctx: &mut Ctx, req: &SeccompNotif) -> SeccompNotifResp {
    let id = req.id;
    let nr = req.data.nr as i64;
    let a = req.data.args;

    let (path_idx, flags, mode) = match paths::open_args(nr, &a) {
        Some(t) => t,
        None => {
            // openat2: read the open_how struct {flags, mode, resolve} from the tracee.
            match memory::read_bytes(req.pid, a[2], 16) {
                Some(h) if h.len() == 16 => {
                    let flags = u64::from_le_bytes(h[0..8].try_into().unwrap());
                    let mode = u64::from_le_bytes(h[8..16].try_into().unwrap());
                    (1, flags as i32, mode as u32)
                }
                _ => return cont(id),
            }
        }
    };

    let guest = match memory::read_string(req.pid, a[path_idx]) {
        Some(g) if g.starts_with('/') => g,
        _ => return cont(id), // relative or unreadable: kernel decides
    };

    let write = flags & (libc::O_WRONLY | libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC) != 0;
    let host: Result<PathBuf, i32> = if write {
        ctx.overlay.resolve_write(&guest).map_err(io_errno)
    } else {
        ctx.overlay.resolve_read(&guest).ok_or(libc::ENOENT)
    };
    let host = match host {
        Ok(h) => h,
        Err(e) => return reply_err(id, e),
    };
    let cpath = match cstr(&host) {
        Some(c) => c,
        None => return reply_err(id, libc::EINVAL),
    };

    let fd = unsafe { libc::open(cpath.as_ptr(), flags, mode as libc::mode_t) };
    if fd < 0 {
        return reply_err(id, last_errno());
    }

    let r = if addfd::id_valid(ctx.notify_fd, id) {
        addfd::addfd(ctx.notify_fd, id, fd, (flags & libc::O_CLOEXEC) as u32)
    } else {
        -libc::ESRCH
    };
    unsafe { libc::close(fd) };

    if r < 0 {
        reply_err(id, -r)
    } else {
        reply_val(id, r as i64)
    }
}

/// Turn a tracee-relative path into an absolute guest path by joining it
/// with the tracee's cwd, which lives inside the upper layer.
fn guest_from_cwd(ctx: &Ctx, pid: u32, rel: &str) -> Option<String> {
    let cwd = fs::read_link(format!("/proc/{}/cwd", pid)).ok()?;
    let under = cwd.strip_prefix(&ctx.overlay.upper).ok()?;
    let mut out = PathBuf::from("/");
    out.push(under);
    out.push(rel);
    out.to_str().map(|s| s.to_string())
}

fn path_op(ctx: &mut Ctx, req: &SeccompNotif, a: [u64; 6], spec: Spec) -> SeccompNotifResp {
    let id = req.id;
    let nr = req.data.nr as i64;

    let mut found: Vec<(usize, String)> = Vec::new();
    for &idx in spec.paths {
        if a[idx] == 0 {
            continue;
        }
        match memory::read_string(req.pid, a[idx]) {
            Some(g) if g.starts_with('/') => found.push((idx, g)),
            // Relative: resolve against the tracee cwd (always inside the
            // upper layer) to an absolute guest path, then translate it the
            // same way as an absolute path.
            Some(rel) => match guest_from_cwd(ctx, req.pid, &rel) {
                Some(g) => found.push((idx, g)),
                None => return cont(id),
            },
            // Unreadable: let the kernel decide.
            None => return cont(id),
        }
    }
    if found.is_empty() {
        return cont(id);
    }

    match spec.kind {
        Kind::Rewrite => rewrite_paths(ctx, req, a, &found),
        Kind::Remove => remove_op(ctx, req, nr, a, found[0].0, &found[0].1),
        Kind::Read | Kind::Write => host_op(ctx, req, nr, a, &found, spec.kind),
    }
}

/// Run the syscall in the supervisor against translated host paths.
fn host_op(
    ctx: &mut Ctx,
    req: &SeccompNotif,
    nr: i64,
    mut a: [u64; 6],
    found: &[(usize, String)],
    kind: Kind,
) -> SeccompNotifResp {
    let id = req.id;
    let mut keep: Vec<CString> = Vec::new();
    for (idx, guest) in found {
        let host = if kind == Kind::Write {
            ctx.overlay.resolve_write(guest).map_err(io_errno)
        } else {
            ctx.overlay.resolve_read(guest).ok_or(libc::ENOENT)
        };
        let host = match host {
            Ok(h) => h,
            Err(e) => return reply_err(id, e),
        };
        let c = match cstr(&host) {
            Some(c) => c,
            None => return reply_err(id, libc::EINVAL),
        };
        a[*idx] = c.as_ptr() as u64;
        keep.push(c);
    }
    if !addfd::id_valid(ctx.notify_fd, id) {
        return reply_err(id, libc::ESRCH);
    }
    let r = unsafe { raw(nr, a) };
    reply_raw(id, r)
}

fn remove_op(
    ctx: &mut Ctx,
    req: &SeccompNotif,
    nr: i64,
    a: [u64; 6],
    idx: usize,
    guest: &str,
) -> SeccompNotifResp {
    let id = req.id;
    if !addfd::id_valid(ctx.notify_fd, id) {
        return reply_err(id, libc::ESRCH);
    }
    let r = ctx.overlay.remove(guest, |host| {
        let c = match cstr(host) {
            Some(c) => c,
            None => return -(libc::EINVAL as i64),
        };
        let mut b = a;
        b[idx] = c.as_ptr() as u64;
        unsafe { raw(nr, b) }
    });
    reply_raw(id, r)
}

/// Rewrite absolute guest paths in tracee memory to cwd-relative host paths,
/// then let the kernel continue the syscall.
fn rewrite_paths(
    ctx: &mut Ctx,
    req: &SeccompNotif,
    _a: [u64; 6],
    found: &[(usize, String)],
) -> SeccompNotifResp {
    let id = req.id;

    let cwd = match fs::read_link(format!("/proc/{}/cwd", req.pid)) {
        Ok(c) => c,
        Err(_) => return reply_err(id, libc::EIO),
    };

    // Resolve everything before touching tracee memory, so a failure leaves
    // the tracee unchanged.
    let mut writes: Vec<(u64, String, usize)> = Vec::new();
    for (idx, guest) in found {
        let host = match ctx.overlay.materialize(guest) {
            Ok(Some(h)) => h,
            Ok(None) => return reply_err(id, libc::ENOENT),
            Err(e) => return reply_err(id, io_errno(e)),
        };
        let rel = relative(&cwd, &host).to_string_lossy().into_owned();
        if rel.len() > guest.len() {
            // Original buffer cannot hold the shorter form.
            return reply_err(id, libc::ENAMETOOLONG);
        }
        writes.push((req.data.args[*idx], rel, guest.len()));
    }

    if !addfd::id_valid(ctx.notify_fd, id) {
        return reply_err(id, libc::ESRCH);
    }
    for (addr, rel, glen) in &writes {
        if !memory::write_string(req.pid, *addr, rel, glen + 1) {
            return reply_err(id, libc::EFAULT);
        }
    }
    cont(id)
}

/// Path of `to` relative to directory `from`. Both must be absolute.
fn relative(from: &Path, to: &Path) -> PathBuf {
    let f: Vec<Component> = from.components().collect();
    let t: Vec<Component> = to.components().collect();
    let common = f.iter().zip(&t).take_while(|(x, y)| x == y).count();

    let mut out = PathBuf::new();
    for _ in common..f.len() {
        out.push("..");
    }
    for c in &t[common..] {
        out.push(c.as_os_str());
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}
