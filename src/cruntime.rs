//! FFI to the C runtime in csrc/ (compiled by build.rs).
//!
//! - `run_supervisor`: the fallback for --image where user namespaces are
//!   unavailable (Termux). The C supervisor runs top-level programs through
//!   seccomp user notifications.
//! - `run`: the in-process C runtime (experimental; see csrc/stage2.c).

use std::ffi::CString;
use std::os::raw::{c_char, c_int};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;

extern "C" {
    fn uproot_csup_run(
        lower: *const c_char,
        upper: *const c_char,
        argv: *const *const c_char,
    ) -> c_int;

    fn uproot_c_run(
        lower: *const c_char,
        upper: *const c_char,
        argv: *const *const c_char,
        envp: *const *const c_char,
    ) -> c_int;
}

fn cstr(bytes: &[u8]) -> CString {
    CString::new(bytes).unwrap_or_else(|_| {
        eprintln!("uproot-rs: NUL byte in argument");
        std::process::exit(2);
    })
}

/// Runs `argv[0]` (a guest path) through the C supervisor. Exits with the
/// guest's status.
pub fn run_supervisor(lower: &Path, upper: &Path, argv: &[String]) -> ! {
    let lower_c = cstr(lower.as_os_str().as_bytes());
    let upper_c = cstr(upper.as_os_str().as_bytes());
    let args: Vec<CString> = argv.iter().map(|a| cstr(a.as_bytes())).collect();
    let mut arg_ptrs: Vec<*const c_char> = args.iter().map(|c| c.as_ptr()).collect();
    arg_ptrs.push(std::ptr::null());
    let rc = unsafe { uproot_csup_run(lower_c.as_ptr(), upper_c.as_ptr(), arg_ptrs.as_ptr()) };
    if rc < 0 {
        eprintln!("uproot-rs: the supervisor could not start");
        std::process::exit(1);
    }
    std::process::exit(rc);
}

/// Runs `argv[0]` (a guest path) under the layered root in this process.
/// Does not return on success.
#[allow(dead_code)]
pub fn run(lower: &Path, upper: &Path, argv: &[String]) -> ! {
    let lower_c = cstr(lower.as_os_str().as_bytes());
    let upper_c = cstr(upper.as_os_str().as_bytes());

    let args: Vec<CString> = argv.iter().map(|a| cstr(a.as_bytes())).collect();
    let mut arg_ptrs: Vec<*const c_char> = args.iter().map(|c| c.as_ptr()).collect();
    arg_ptrs.push(std::ptr::null());

    let envs: Vec<CString> = std::env::vars_os()
        .map(|(k, v)| {
            let mut b = k.into_vec();
            b.push(b'=');
            b.extend(v.into_vec());
            cstr(&b)
        })
        .collect();
    let mut env_ptrs: Vec<*const c_char> = envs.iter().map(|c| c.as_ptr()).collect();
    env_ptrs.push(std::ptr::null());

    let rc = unsafe {
        uproot_c_run(lower_c.as_ptr(), upper_c.as_ptr(), arg_ptrs.as_ptr(), env_ptrs.as_ptr())
    };
    eprintln!("uproot-rs: the uproot-c runtime could not start ({rc})");
    std::process::exit(1);
}
