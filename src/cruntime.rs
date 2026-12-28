//! FFI to the C code in csrc/ (compiled by build.rs).
//!
//! - `run_svc` (aarch64): the --image fallback where user namespaces are
//!   unavailable. The svc runtime patches the guest's svc instructions and
//!   emulates the calls in this process (no seccomp).
//! - `run_supervisor` (other targets): the same fallback through the C seccomp
//!   supervisor.
//! - `run` (other targets): the in-process runtime (experimental).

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

    #[cfg(target_arch = "aarch64")]
    fn uproot_svc_run(
        lower: *const c_char,
        upper: *const c_char,
        argv: *const *const c_char,
    ) -> c_int;

    #[cfg(not(target_arch = "aarch64"))]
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

/// Runs `argv[0]` (a guest path) under the layered root in this process.
/// Does not return on success.
#[cfg(not(target_arch = "aarch64"))]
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

/// Runs `argv[0]` through the C supervisor (the fallback where user namespaces
/// are unavailable). Exits with the guest's status.
#[cfg(not(target_arch = "aarch64"))]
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

/// aarch64 fallback: the svc runtime (SVC patching, no seccomp). Runs the guest
/// in this process. Does not return on success.
#[cfg(target_arch = "aarch64")]
pub fn run_svc(lower: &Path, upper: &Path, argv: &[String]) -> ! {
    let lower_c = cstr(lower.as_os_str().as_bytes());
    let upper_c = cstr(upper.as_os_str().as_bytes());
    let args: Vec<CString> = argv.iter().map(|a| cstr(a.as_bytes())).collect();
    let mut arg_ptrs: Vec<*const c_char> = args.iter().map(|c| c.as_ptr()).collect();
    arg_ptrs.push(std::ptr::null());
    let rc = unsafe { uproot_svc_run(lower_c.as_ptr(), upper_c.as_ptr(), arg_ptrs.as_ptr()) };
    eprintln!("uproot-rs: the svc runtime could not start ({rc})");
    std::process::exit(1);
}
