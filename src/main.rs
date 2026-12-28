//! uproot-rs: run a guest program against a layered root filesystem.
//!
//! Two modes:
//!   --elf      load a static ELF in-process and trap its syscalls (int3/brk)
//!   --seccomp  run the command under a seccomp user-notification supervisor
//!   --ns       run in user+mount namespaces with overlayfs and chroot
//!
//! Both modes are EXPERIMENTAL and are not a security boundary yet. See README.

#![allow(dead_code)]

mod addfd;
mod cruntime;
mod filter;
mod handlers;
mod image;
mod loader;
mod memory;
mod ns;
mod overlay;
mod paths;
mod syscall_dispatch;
mod translate;
mod vmount;
mod vpid;

#[cfg(target_arch = "x86_64")]
#[path = "dispatch_x86_64.rs"]
mod dispatch;

#[cfg(target_arch = "aarch64")]
#[path = "dispatch_aarch64.rs"]
mod dispatch;

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("uproot-rs supports x86_64 and aarch64 only");

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use handlers::Ctx;
use overlay::Overlay;
use syscall_dispatch::RtState;
use vpid::VpidTable;

const SECCOMP_SET_MODE_FILTER: u64 = 1;
const SECCOMP_FILTER_FLAG_NEW_LISTENER: u64 = 1 << 3;

fn usage() -> ! {
    eprintln!("usage: uproot-rs [--elf|--seccomp|--ns] [--upper DIR] [--lower DIR]... -- CMD [ARGS...]\n       uproot-rs --image FILE.tar.gz [--name LAYER] -- CMD [ARGS...]");
    std::process::exit(2);
}

struct Opts {
    elf: bool,
    ns: bool,
    image: Option<PathBuf>,
    name: String,
    upper: PathBuf,
    lowers: Vec<PathBuf>,
    cmd: String,
    cmd_args: Vec<String>,
}

fn parse_args(args: &[String]) -> Opts {
    let mut elf = false;
    let mut ns = false;
    let mut image: Option<PathBuf> = None;
    let mut name = String::from("default");
    let mut upper: Option<PathBuf> = None;
    let mut lowers: Vec<PathBuf> = Vec::new();
    let mut cmd_start: Option<usize> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--elf" => elf = true,
            "--seccomp" => {
                elf = false;
                ns = false;
            }
            "--ns" => ns = true,
            "--image" => {
                i += 1;
                if i >= args.len() {
                    usage();
                }
                image = Some(PathBuf::from(&args[i]));
                ns = true;
            }
            "--name" => {
                i += 1;
                if i >= args.len() {
                    usage();
                }
                name = args[i].clone();
            }
            "--rootfs" | "--upper" => {
                i += 1;
                if i >= args.len() {
                    usage();
                }
                upper = Some(PathBuf::from(&args[i]));
            }
            "--lower" => {
                i += 1;
                if i >= args.len() {
                    usage();
                }
                lowers.push(PathBuf::from(&args[i]));
            }
            "--" => {
                cmd_start = Some(i + 1);
                break;
            }
            s if s.starts_with("--") => usage(),
            _ => {
                cmd_start = Some(i);
                break;
            }
        }
        i += 1;
    }

    let start = match cmd_start {
        Some(s) if s < args.len() => s,
        _ => usage(),
    };

    Opts {
        elf,
        ns,
        image,
        name,
        upper: upper.unwrap_or_else(|| PathBuf::from("rootfs")),
        lowers,
        cmd: args[start].clone(),
        cmd_args: args[start..].to_vec(),
    }
}

fn exit_code(status: i32) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    }
}

fn cstring(p: &Path) -> CString {
    CString::new(p.as_os_str().as_bytes()).unwrap_or_default()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let o = parse_args(&args);

    // --image picks the lower root and the per-name upper layer from the cache.
    let (o_upper, o_lowers) = match &o.image {
        Some(img) => match image::prepare(img, &o.name) {
            Ok((root, upper)) => (upper, vec![root]),
            Err(e) => {
                eprintln!("uproot-rs: {}", e);
                std::process::exit(1);
            }
        },
        None => (o.upper.clone(), o.lowers.clone()),
    };

    if let Err(e) = std::fs::create_dir_all(&o_upper) {
        eprintln!("cannot create rootfs {}: {}", o_upper.display(), e);
        std::process::exit(1);
    }
    // Canonical absolute path: the seccomp supervisor relies on the tracee cwd
    // always being inside this directory.
    let upper = match std::fs::canonicalize(&o_upper) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("cannot resolve rootfs {}: {}", o_upper.display(), e);
            std::process::exit(1);
        }
    };

    // Lower layers are resolved after the process chdirs into the upper layer,
    // so relative --lower paths must be made absolute first.
    let mut lowers = Vec::new();
    for l in &o_lowers {
        match std::fs::canonicalize(l) {
            Ok(p) => lowers.push(p),
            Err(e) => {
                eprintln!("cannot resolve lower layer {}: {}", l.display(), e);
                std::process::exit(1);
            }
        }
    }

    // --image prefers namespace mode. Where user namespaces are unavailable
    // (for example Termux on Android), it falls back to the fallback runtime:
    // the svc runtime on aarch64, the seccomp supervisor elsewhere.
    let use_ns = o.ns && !(o.image.is_some() && !ns::available());
    if o.ns && !use_ns {
        eprintln!("uproot-rs: user namespaces unavailable; using the fallback runtime");
        if let Some(root) = lowers.first() {
            #[cfg(target_arch = "aarch64")]
            cruntime::run_svc(root, &upper, &o.cmd_args);
            #[cfg(not(target_arch = "aarch64"))]
            cruntime::run_supervisor(root, &upper, &o.cmd_args);
        }
        eprintln!("uproot-rs: --image needs a lower layer");
        std::process::exit(1);
    }

    if use_ns {
        ns::run(&o.cmd_args, &upper, &lowers);
    } else if o.elf {
        run_elf_mode(&o.cmd, &o.cmd_args, upper, lowers);
    } else {
        run_seccomp_mode(&o.cmd, &o.cmd_args, upper, lowers);
    }
}

// ================= ELF mode =================

fn run_elf_mode(cmd: &str, cmd_args: &[String], upper: PathBuf, lowers: Vec<PathBuf>) {
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        eprintln!("fork failed: {}", std::io::Error::last_os_error());
        std::process::exit(1);
    }
    if pid != 0 {
        let mut status = 0;
        unsafe { libc::waitpid(pid, &mut status, 0) };
        std::process::exit(exit_code(status));
    }

    // Child: load the ELF in this process, then jump to it.
    let envp: Vec<String> = std::env::vars().map(|(k, v)| format!("{}={}", k, v)).collect();

    unsafe {
        dispatch::install_trap_handler();

        let loaded = match loader::load_elf(cmd, cmd_args, &envp) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("elf load error: {}", e);
                libc::_exit(1);
            }
        };

        // Private region backing the guest's brk (see RtState::brk_base).
        const BRK_LEN: usize = 1 << 30;
        let brk = libc::mmap(
            std::ptr::null_mut(),
            BRK_LEN,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            -1,
            0,
        );
        if brk == libc::MAP_FAILED {
            eprintln!("cannot reserve guest heap");
            libc::_exit(1);
        }
        let brk_base = brk as u64;

        syscall_dispatch::install_state(RtState {
            overlay: Overlay::new(upper.clone(), lowers),
            vpid: VpidTable::new(),
            patched: loaded.patched_sites,
            guest_tp: 0,
            brk_base,
            brk_cur: brk_base,
            brk_end: brk_base + BRK_LEN as u64,
        });

        // Relative paths and cwd-based calls resolve inside the upper layer.
        let c = cstring(&upper);
        if libc::chdir(c.as_ptr()) != 0 {
            eprintln!("chdir {} failed", upper.display());
            libc::_exit(1);
        }

        dispatch::jump_to_guest(loaded.entry, loaded.sp);
    }
}

// ================= Seccomp mode =================

fn run_seccomp_mode(cmd: &str, cmd_args: &[String], upper: PathBuf, lowers: Vec<PathBuf>) {
    let prog = match filter::build_filter() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("seccomp filter: {}", e);
            std::process::exit(1);
        }
    };

    let mut sv = [0i32; 2];
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) } != 0 {
        eprintln!("socketpair failed: {}", std::io::Error::last_os_error());
        std::process::exit(1);
    }

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        eprintln!("fork failed: {}", std::io::Error::last_os_error());
        std::process::exit(1);
    }
    if pid == 0 {
        unsafe { child_seccomp(&prog[..], sv, &upper, &lowers, cmd, cmd_args) };
    }

    unsafe { libc::close(sv[1]) };
    let notify_fd = match unsafe { recv_fd(sv[0]) } {
        Some(fd) => fd,
        None => {
            eprintln!("failed to receive seccomp listener from child");
            unsafe {
                libc::kill(pid, libc::SIGKILL);
                libc::waitpid(pid, std::ptr::null_mut(), 0);
            }
            std::process::exit(1);
        }
    };
    unsafe { libc::close(sv[0]) };

    let mut ctx = Ctx {
        notify_fd,
        overlay: Overlay::new(upper, lowers),
        vpid: VpidTable::new(),
    };

    let status = supervise(&mut ctx, pid);
    std::process::exit(exit_code(status));
}

/// Find a guest file: upper layer first, then each lower layer.
fn find_guest(guest: &str, upper: &Path, lowers: &[PathBuf]) -> Option<PathBuf> {
    let rel = guest.trim_start_matches('/');
    std::iter::once(upper.join(rel))
        .chain(lowers.iter().map(|l| l.join(rel)))
        .find(|p| std::fs::symlink_metadata(p).is_ok())
}

/// Resolve symlinks through the guest layers (upper first, then lowers), so an
/// absolute link target like /bin/busybox refers to the guest file, not the
/// host's. Returns the final guest-absolute path.
fn guest_realpath(guest: &str, upper: &Path, lowers: &[PathBuf]) -> Option<String> {
    let mut cur = guest.to_string();
    for _ in 0..40 {
        let host = find_guest(&cur, upper, lowers)?;
        let md = std::fs::symlink_metadata(&host).ok()?;
        if !md.file_type().is_symlink() {
            return Some(cur);
        }
        let target = std::fs::read_link(&host).ok()?;
        let target = target.to_str()?.to_string();
        cur = if target.starts_with('/') {
            target
        } else {
            let parent = Path::new(&cur).parent().unwrap_or(Path::new("/"));
            parent.join(target).to_str()?.to_string()
        };
    }
    None
}

/// For a dynamically linked guest program whose ELF interpreter (for example
/// /lib/ld-musl-x86_64.so.1) is missing on the host but present in the guest
/// root, return argv that runs the interpreter with the program as its first
/// argument. Returns None when the kernel can load the program directly.
///
/// A program reached through a symlink to busybox is run as `busybox <name>`,
/// so the applet still dispatches (ld.so cannot pass a custom argv[0]).
fn guest_interp_argv(
    cmd_args: &[String],
    upper: &Path,
    lowers: &[PathBuf],
) -> Option<Vec<String>> {
    let prog = cmd_args.first()?;
    let real = guest_realpath(prog, upper, lowers)?;
    let host_prog = find_guest(&real, upper, lowers)?;
    let bytes = std::fs::read(&host_prog).ok()?;
    let elf = goblin::elf::Elf::parse(&bytes).ok()?;
    let interp = elf.interpreter?;

    if Path::new(interp).exists() {
        return None; // the kernel finds it on the host
    }
    find_guest(interp, upper, lowers)?;

    let mut argv = vec![interp.to_string(), real.clone()];
    let base = |p: &str| Path::new(p).file_name().map(|n| n.to_string_lossy().into_owned());
    if base(&real).as_deref() == Some("busybox") && base(prog) != base(&real) {
        if let Some(name) = base(prog) {
            argv.push(name);
        }
    }
    argv.extend(cmd_args.iter().skip(1).cloned());
    Some(argv)
}

/// Child side of seccomp mode. Never returns.
unsafe fn child_seccomp(
    prog: &[libc::sock_filter],
    sv: [i32; 2],
    upper: &Path,
    lowers: &[PathBuf],
    _cmd: &str,
    cmd_args: &[String],
) -> ! {
    libc::close(sv[0]);

    // Work out the exec target before the filter is installed, while host
    // file reads are still ordinary.
    let interp_argv = guest_interp_argv(cmd_args, upper, lowers);

    // chdir BEFORE the filter is installed. Afterwards this call would be
    // intercepted and the host path would be misread as a guest path.
    let c = cstring(upper);
    if libc::chdir(c.as_ptr()) != 0 {
        libc::_exit(1);
    }

    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
        eprintln!("prctl(NO_NEW_PRIVS) failed");
        libc::_exit(1);
    }

    let fprog = libc::sock_fprog {
        len: prog.len() as u16,
        filter: prog.as_ptr() as *mut libc::sock_filter,
    };
    let fd = libc::syscall(
        libc::SYS_seccomp,
        SECCOMP_SET_MODE_FILTER,
        SECCOMP_FILTER_FLAG_NEW_LISTENER,
        &fprog as *const libc::sock_fprog,
    ) as i32;
    if fd < 0 {
        eprintln!("seccomp failed: {}", std::io::Error::last_os_error());
        libc::_exit(1);
    }

    if !send_fd(sv[1], fd) {
        eprintln!("failed to send seccomp listener to parent");
        libc::_exit(1);
    }
    libc::close(sv[1]);

    // Normally exec the program itself. If its ELF interpreter exists only in
    // the guest root, exec that interpreter with the program as its argument.
    let argv: Vec<String> = interp_argv.unwrap_or_else(|| cmd_args.to_vec());
    let ccmd = CString::new(argv[0].as_str()).unwrap_or_default();
    let cargs: Vec<CString> = argv
        .iter()
        .map(|s| CString::new(s.as_str()).unwrap_or_default())
        .collect();
    let mut ptrs: Vec<*const libc::c_char> = cargs.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(std::ptr::null());

    libc::execvp(ccmd.as_ptr(), ptrs.as_ptr());
    eprintln!("exec {}: {}", cmd_args[0], std::io::Error::last_os_error());
    libc::_exit(127);
}

/// Pass a file descriptor to the peer via SCM_RIGHTS (plain send() of the
/// number would not transfer the descriptor).
unsafe fn send_fd(sock: i32, fd: i32) -> bool {
    let mut byte: u8 = 0;
    let mut iov = libc::iovec {
        iov_base: &mut byte as *mut u8 as *mut libc::c_void,
        iov_len: 1,
    };
    let mut cbuf = [0u64; 8];
    let mut msg: libc::msghdr = std::mem::zeroed();
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = libc::CMSG_SPACE(4 as _) as _;

    let cm = libc::CMSG_FIRSTHDR(&msg);
    (*cm).cmsg_level = libc::SOL_SOCKET;
    (*cm).cmsg_type = libc::SCM_RIGHTS;
    (*cm).cmsg_len = libc::CMSG_LEN(4 as _) as _;
    *(libc::CMSG_DATA(cm) as *mut i32) = fd;
    msg.msg_controllen = (*cm).cmsg_len as _;

    libc::sendmsg(sock, &msg, 0) == 1
}

unsafe fn recv_fd(sock: i32) -> Option<i32> {
    let mut byte: u8 = 0;
    let mut iov = libc::iovec {
        iov_base: &mut byte as *mut u8 as *mut libc::c_void,
        iov_len: 1,
    };
    let mut cbuf = [0u64; 8];
    let mut msg: libc::msghdr = std::mem::zeroed();
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = std::mem::size_of_val(&cbuf) as _;

    if libc::recvmsg(sock, &mut msg, 0) <= 0 {
        return None;
    }
    let cm = libc::CMSG_FIRSTHDR(&msg);
    if cm.is_null() || (*cm).cmsg_level != libc::SOL_SOCKET || (*cm).cmsg_type != libc::SCM_RIGHTS {
        return None;
    }
    Some(*(libc::CMSG_DATA(cm) as *const i32))
}

/// Serve notifications until the child exits. Returns the child's wait status.
fn supervise(ctx: &mut Ctx, pid: libc::pid_t) -> i32 {
    let mut status: i32 = 0;
    let mut pfd = libc::pollfd {
        fd: ctx.notify_fd,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        pfd.revents = 0;
        let n = unsafe { libc::poll(&mut pfd, 1, 100) };

        if n > 0 && pfd.revents & libc::POLLIN != 0 {
            let mut req: addfd::SeccompNotif = unsafe { std::mem::zeroed() };
            let r = unsafe { libc::ioctl(ctx.notify_fd, addfd::NOTIF_RECV as _, &mut req as *mut _) };
            if r == 0 {
                let resp = handlers::handle(ctx, &req);
                // Failure here means the tracee died mid-request; the child
                // exit check below will end the loop.
                unsafe { libc::ioctl(ctx.notify_fd, addfd::NOTIF_SEND as _, &resp as *const _) };
            }
        }

        // Exit condition: check the child directly rather than relying on the
        // listener fd to report that the tracee is gone.
        let w = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if w == pid {
            return status;
        }
        if n > 0 && pfd.revents & (libc::POLLHUP | libc::POLLERR) != 0 {
            unsafe { libc::waitpid(pid, &mut status, 0) };
            return status;
        }
    }
}
