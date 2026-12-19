//! Seccomp user-notification ABI definitions (linux/seccomp.h).
//!
//! Defined locally rather than taken from libc, because libc does not expose
//! every structure and ioctl on all targets. Sizes are checked by the ioctl
//! numbers below, which encode the struct size.

use std::os::unix::io::RawFd;

pub const NOTIF_RECV: u32 = 0xC050_2100; // SECCOMP_IOWR(0, struct seccomp_notif)     size 80
pub const NOTIF_SEND: u32 = 0xC018_2101; // SECCOMP_IOWR(1, struct seccomp_notif_resp) size 24
pub const NOTIF_ID_VALID: u32 = 0x4008_2102; // SECCOMP_IOW(2, __u64)                  size 8
pub const NOTIF_ADDFD: u32 = 0x4018_2103; // SECCOMP_IOW(3, struct seccomp_notif_addfd) size 24

pub const FLAG_CONTINUE: u32 = 1; // SECCOMP_USER_NOTIF_FLAG_CONTINUE

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SeccompData {
    pub nr: i32,
    pub arch: u32,
    pub instruction_pointer: u64,
    pub args: [u64; 6],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SeccompNotif {
    pub id: u64,
    pub pid: u32,
    pub flags: u32,
    pub data: SeccompData,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SeccompNotifResp {
    pub id: u64,
    pub val: i64,
    /// Negative errno, or 0.
    pub error: i32,
    pub flags: u32,
}

#[repr(C)]
struct NotifAddfd {
    id: u64,
    flags: u32,
    srcfd: u32,
    newfd: u32,
    newfd_flags: u32,
}

pub fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
}

/// True while the tracee that owns notification `id` still exists and is
/// waiting. Must be checked after reading tracee memory and before acting on
/// it, otherwise the tracee could have changed the memory in between.
pub fn id_valid(fd: RawFd, id: u64) -> bool {
    unsafe { libc::ioctl(fd, NOTIF_ID_VALID as _, &id as *const u64) == 0 }
}

/// Install `host_fd` into the tracee as the return value of notification `id`.
/// Returns the new fd in the tracee, or a negative errno.
pub fn addfd(notify_fd: RawFd, id: u64, host_fd: RawFd, newfd_flags: u32) -> i32 {
    let req = NotifAddfd {
        id,
        flags: 0, // no SETFD: kernel picks the lowest free fd
        srcfd: host_fd as u32,
        newfd: 0,
        newfd_flags,
    };
    let r = unsafe { libc::ioctl(notify_fd, NOTIF_ADDFD as _, &req as *const NotifAddfd) };
    if r >= 0 {
        r
    } else {
        -last_errno()
    }
}
