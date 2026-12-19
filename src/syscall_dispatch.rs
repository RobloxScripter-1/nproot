use std::cell::UnsafeCell;
use std::ffi::{CStr, CString};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::overlay::Overlay;
use crate::paths::{self, Kind, Spec};
use crate::vpid::VpidTable;

pub struct RtState {
    pub overlay: Overlay,
    pub vpid: VpidTable,
    pub patched: Vec<u64>,
    /// The guest's thread-pointer register value (x86 FS base). Kept here
    /// because the real register is swapped back to the host's while handling
    /// a trap, so host libc (errno, malloc) keeps working.
    pub guest_tp: u64,
    /// Guest-private heap. The guest's brk never touches the host's program
    /// break, which the host allocator also uses and may trim.
    pub brk_base: u64,
    pub brk_cur: u64,
    pub brk_end: u64,
}

/// Process-wide state. A plain static, NOT a thread_local: the guest's C
/// runtime rewrites the thread-pointer register, which would make
/// thread-local lookups inside the trap handler hit the wrong block.
/// Single-threaded use only; guest threads are not supported in ELF mode.
struct StateCell(UnsafeCell<Option<RtState>>);
unsafe impl Sync for StateCell {}
static STATE: StateCell = StateCell(UnsafeCell::new(None));

pub fn install_state(s: RtState) {
    unsafe {
        *STATE.0.get() = Some(s);
    }
}

pub fn is_patched(site: u64) -> bool {
    unsafe {
        (*STATE.0.get())
            .as_ref()
            .map(|s| s.patched.contains(&site))
            .unwrap_or(false)
    }
}

pub fn set_guest_tp(v: u64) {
    unsafe {
        if let Some(s) = (*STATE.0.get()).as_mut() {
            s.guest_tp = v;
        }
    }
}

pub fn guest_tp() -> u64 {
    unsafe { (*STATE.0.get()).as_ref().map(|s| s.guest_tp).unwrap_or(0) }
}

unsafe fn with_state<F: FnOnce(&mut RtState) -> R, R>(f: F) -> R {
    let opt = &mut *STATE.0.get();
    f(opt.as_mut().expect("rt state not initialized"))
}

/// Issue a raw syscall and convert libc's convention (-1 + errno) back to the
/// kernel's (-errno), which is what the guest reads from its return register.
pub unsafe fn raw(nr: i64, a: [u64; 6]) -> i64 {
    let r = libc::syscall(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
    if r == -1 {
        -(crate::addfd::last_errno() as i64)
    } else {
        r as i64
    }
}

pub fn cstr(p: &Path) -> Option<CString> {
    CString::new(p.as_os_str().as_bytes()).ok()
}

fn read_cstr(ptr: u64) -> String {
    if ptr == 0 {
        return String::new();
    }
    unsafe {
        let c = CStr::from_ptr(ptr as *const libc::c_char);
        String::from_utf8_lossy(c.to_bytes()).into_owned()
    }
}

/// Parent pid from /proc/self/stat. Parses after the last ')' so process names
/// containing spaces or parentheses are handled.
fn read_ppid() -> i32 {
    let text = match std::fs::read_to_string("/proc/self/stat") {
        Ok(t) => t,
        Err(_) => return 0,
    };
    match text.rfind(')') {
        Some(i) => text[i + 1..]
            .split_whitespace()
            .nth(1) // after ')': state, then ppid
            .and_then(|x| x.parse().ok())
            .unwrap_or(0),
        None => 0,
    }
}

pub fn dispatch_syscall(nr: i64, args: [u64; 6]) -> i64 {
    match nr {
        // ---- fake root ----
        libc::SYS_getuid | libc::SYS_geteuid
        | libc::SYS_getgid | libc::SYS_getegid
        | libc::SYS_chroot
        | libc::SYS_setuid | libc::SYS_setgid
        | libc::SYS_setresuid | libc::SYS_setresgid => 0,

        // ---- virtual pid ----
        libc::SYS_getpid => unsafe {
            let real = libc::getpid();
            with_state(|s| s.vpid.enroll(real)) as i64
        },
        libc::SYS_getppid => unsafe {
            let real_ppid = read_ppid();
            with_state(|s| s.vpid.enroll(real_ppid)) as i64
        },

        // ---- mount emulation ----
        libc::SYS_mount | libc::SYS_umount2 | libc::SYS_pivot_root => 0,

        libc::SYS_brk => unsafe { guest_brk(args[0]) },

        #[cfg(target_arch = "x86_64")]
        libc::SYS_arch_prctl => unsafe { guest_arch_prctl(args) },

        _ if paths::is_open(nr) => unsafe { elf_open(nr, args) },

        _ => match paths::spec(nr) {
            Some(spec) => unsafe { elf_path(nr, args, spec) },
            None => unsafe { raw(nr, args) },
        },
    }
}

unsafe fn elf_open(nr: i64, args: [u64; 6]) -> i64 {
    let (path_idx, flags) = match paths::open_args(nr, &args) {
        Some((idx, flags, _mode)) => (idx, flags),
        None => {
            // openat2: flags live in the open_how struct behind args[2].
            if args[2] == 0 {
                return -(libc::EFAULT as i64);
            }
            (1, *(args[2] as *const u64) as i32)
        }
    };

    let guest = read_cstr(args[path_idx]);
    if !guest.starts_with('/') {
        return raw(nr, args);
    }
    let write = flags & (libc::O_WRONLY | libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC) != 0;
    let host = with_state(|s| {
        if write {
            s.overlay.resolve_write(&guest).ok()
        } else {
            s.overlay.resolve_read(&guest)
        }
    });
    match host.and_then(|h| cstr(&h)) {
        Some(c) => {
            let mut a = args;
            a[path_idx] = c.as_ptr() as u64;
            raw(nr, a)
        }
        None => -(libc::ENOENT as i64),
    }
}

unsafe fn elf_path(nr: i64, args: [u64; 6], spec: Spec) -> i64 {
    if spec.kind == Kind::Remove {
        let idx = spec.paths[0];
        let guest = read_cstr(args[idx]);
        if !guest.starts_with('/') {
            return raw(nr, args);
        }
        return with_state(|s| {
            s.overlay.remove(&guest, |host| {
                let c = match cstr(host) {
                    Some(c) => c,
                    None => return -(libc::EINVAL as i64),
                };
                let mut b = args;
                b[idx] = c.as_ptr() as u64;
                raw(nr, b)
            })
        });
    }

    let mut a = args;
    let mut keep: Vec<CString> = Vec::new(); // keeps translated paths alive
    for &idx in spec.paths {
        if args[idx] == 0 {
            continue;
        }
        let guest = read_cstr(args[idx]);
        if !guest.starts_with('/') {
            continue; // relative: the kernel resolves it against the cwd
        }
        let host = with_state(|s| match spec.kind {
            Kind::Write => s.overlay.resolve_write(&guest).ok(),
            _ => s.overlay.resolve_read(&guest),
        });
        match host.and_then(|h| cstr(&h)) {
            Some(c) => {
                a[idx] = c.as_ptr() as u64;
                keep.push(c);
            }
            None => return -(libc::ENOENT as i64),
        }
    }
    raw(nr, a)
}


/// x86_64 guest TLS: the guest's arch_prctl(SET_FS/GET_FS) must update the
/// saved guest value, not the real FS register (which belongs to the host).
#[cfg(target_arch = "x86_64")]
unsafe fn guest_arch_prctl(args: [u64; 6]) -> i64 {
    const ARCH_SET_FS: u64 = 0x1002;
    const ARCH_GET_FS: u64 = 0x1003;
    match args[0] {
        ARCH_SET_FS => {
            with_state(|s| s.guest_tp = args[1]);
            0
        }
        ARCH_GET_FS => {
            if args[1] == 0 {
                return -(libc::EFAULT as i64);
            }
            let v = with_state(|s| s.guest_tp);
            *(args[1] as *mut u64) = v;
            0
        }
        _ => raw(libc::SYS_arch_prctl, args),
    }
}

/// Emulate brk inside the guest's private region. Like the kernel, a request
/// outside the region fails by returning the current break.
unsafe fn guest_brk(addr: u64) -> i64 {
    with_state(|s| {
        if addr >= s.brk_base && addr <= s.brk_end {
            s.brk_cur = addr;
        }
        s.brk_cur as i64
    })
}
