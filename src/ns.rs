//! Namespace mode (`--ns`): run the command in a user and mount namespace with
//! the layered root assembled by the kernel (overlayfs) and entered with
//! chroot. The kernel then resolves everything inside the guest root, including
//! the ELF interpreter of dynamically linked programs.
//!
//! Requires unprivileged user namespaces and overlayfs (Linux 5.11+ for
//! unprivileged overlay mounts). The process must be single-threaded when
//! it unshares.

use std::ffi::CString;
use std::fs;
use std::path::{Path, PathBuf};

fn die(msg: &str) -> ! {
    eprintln!("uproot-rs --ns: {}", msg);
    std::process::exit(1);
}

fn cstr(s: &str) -> CString {
    CString::new(s).unwrap_or_else(|_| die("path contains NUL byte"))
}

/// Mount `source` at `target`, returning an error message on failure.
fn mount(source: &str, target: &Path, fstype: Option<&str>, flags: libc::c_ulong, data: Option<&str>) -> Result<(), String> {
    let src = cstr(source);
    let tgt = cstr(target.to_str().unwrap_or_default());
    let fst = fstype.map(cstr);
    let dat = data.map(cstr);
    let r = unsafe {
        libc::mount(
            src.as_ptr(),
            tgt.as_ptr(),
            fst.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
            flags,
            dat.as_ref().map_or(std::ptr::null(), |c| c.as_ptr() as *const libc::c_void),
        )
    };
    if r != 0 {
        Err(format!("mount {} on {}: {}", source, target.display(), std::io::Error::last_os_error()))
    } else {
        Ok(())
    }
}

fn ensure_dir(p: &Path) {
    if let Err(e) = fs::create_dir_all(p) {
        die(&format!("cannot create {}: {}", p.display(), e));
    }
}

/// Sibling directory next to `upper`, e.g. `up` -> `up.work`.
fn sibling(upper: &Path, suffix: &str) -> PathBuf {
    let mut s = upper.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// Set up namespaces and the merged root, then exec `argv`. Never returns on success.
pub fn run(argv: &[String], upper: &Path, lowers: &[PathBuf]) -> ! {
    if argv.is_empty() {
        die("no command");
    }
    if lowers.is_empty() {
        die("--ns needs at least one --lower layer");
    }

    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };

    if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) } != 0 {
        die(&format!("unshare(user, mount): {}", std::io::Error::last_os_error()));
    }

    // Map the invoking user to root inside the namespace so mounts are allowed.
    if fs::write("/proc/self/setgroups", "deny").is_err() {
        die("cannot write /proc/self/setgroups");
    }
    if fs::write("/proc/self/uid_map", format!("0 {} 1", uid)).is_err() {
        die("cannot write /proc/self/uid_map");
    }
    if fs::write("/proc/self/gid_map", format!("0 {} 1", gid)).is_err() {
        die("cannot write /proc/self/gid_map");
    }

    // Keep our mounts private so they do not leak to the host.
    if let Err(e) = mount("none", Path::new("/"), None, libc::MS_REC | libc::MS_PRIVATE, None) {
        die(&e);
    }

    let work = sibling(upper, ".work");
    let merged = sibling(upper, ".merged");
    ensure_dir(&work);
    ensure_dir(&merged);
    ensure_dir(upper);

    // overlayfs takes the top-most lower first, which matches our --lower order.
    let lowerdir = lowers
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(":");
    let opts = format!(
        "lowerdir={},upperdir={},workdir={}",
        lowerdir,
        upper.display(),
        work.display()
    );
    if let Err(e) = mount("overlay", &merged, Some("overlay"), 0, Some(&opts)) {
        die(&e);
    }

    // Host devices are bound in so programs can use /dev/null, /dev/urandom and
    // friends. Proc is best-effort: it can be refused in some user namespaces.
    let dev = merged.join("dev");
    ensure_dir(&dev);
    if let Err(e) = mount("/dev", &dev, None, libc::MS_BIND | libc::MS_REC, None) {
        die(&e);
    }
    let proc_dir = merged.join("proc");
    ensure_dir(&proc_dir);
    if mount("proc", &proc_dir, Some("proc"), 0, None).is_err() {
        // Some hosts refuse a fresh proc mount in a user namespace; the host's
        // proc is usable as a fallback.
        if let Err(e) = mount("/proc", &proc_dir, None, libc::MS_BIND | libc::MS_REC, None) {
            eprintln!("uproot-rs --ns: warning: no /proc: {}", e);
        }
    }

    let root = cstr(merged.to_str().unwrap_or_default());
    if unsafe { libc::chroot(root.as_ptr()) } != 0 {
        die(&format!("chroot {}: {}", merged.display(), std::io::Error::last_os_error()));
    }
    let slash = cstr("/");
    if unsafe { libc::chdir(slash.as_ptr()) } != 0 {
        die("chdir / failed");
    }

    let cargs: Vec<CString> = argv.iter().map(|s| cstr(s)).collect();
    let mut ptrs: Vec<*const libc::c_char> = cargs.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    unsafe { libc::execvp(cargs[0].as_ptr(), ptrs.as_ptr()) };
    eprintln!("exec {}: {}", argv[0], std::io::Error::last_os_error());
    std::process::exit(127);
}

/// True when this process can create user and mount namespaces. The check runs
/// in a forked child so the caller's own namespaces are untouched.
/// UPROOT_FORCE_SECCOMP=1 reports false, for testing the fallback.
pub fn available() -> bool {
    if std::env::var_os("UPROOT_FORCE_SECCOMP").is_some() {
        return false;
    }
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return false;
    }
    if pid == 0 {
        let ok = unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) } == 0;
        unsafe { libc::_exit(if ok { 0 } else { 1 }) };
    }
    let mut status: i32 = 0;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
}
