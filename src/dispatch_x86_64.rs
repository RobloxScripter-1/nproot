use std::sync::atomic::{AtomicU64, Ordering};

use crate::syscall_dispatch;

/// Host FS base, captured before the guest runs.
static HOST_FS: AtomicU64 = AtomicU64::new(0);

fn get_fs() -> u64 {
    let mut v: u64 = 0;
    unsafe { libc::syscall(libc::SYS_arch_prctl, 0x1003i64, &mut v as *mut u64) };
    v
}

fn set_fs(v: u64) {
    unsafe { libc::syscall(libc::SYS_arch_prctl, 0x1002i64, v) };
}

pub unsafe fn install_trap_handler() {
    HOST_FS.store(get_fs(), Ordering::Relaxed);
    let mut sa: libc::sigaction = std::mem::zeroed();
    sa.sa_sigaction = trap_handler as usize;
    sa.sa_flags = libc::SA_SIGINFO | libc::SA_NODEFER;
    libc::sigemptyset(&mut sa.sa_mask);
    libc::sigaction(libc::SIGTRAP, &sa, std::ptr::null_mut());
}

extern "C" fn trap_handler(
    _sig: i32,
    _info: *mut libc::siginfo_t,
    ctx: *mut libc::c_void,
) {
    // Entering: remember the guest's FS base, then switch to the host's so
    // host libc calls below use the correct TLS block.
    let guest = get_fs();
    set_fs(HOST_FS.load(Ordering::Relaxed));
    syscall_dispatch::set_guest_tp(guest);

    let uc = ctx as *mut libc::ucontext_t;
    unsafe {
        let gregs = &mut (*uc).uc_mcontext.gregs;
        let rip = gregs[libc::REG_RIP as usize] as u64;

        // After int3 (0xCC), RIP = addr + 1 (at the nop).
        if !syscall_dispatch::is_patched(rip.wrapping_sub(1)) {
            libc::write(2, b"uproot: unexpected SIGTRAP\n".as_ptr() as *const _, 27);
            libc::_exit(139);
        }

        // Skip the nop → RIP = addr + 2.
        gregs[libc::REG_RIP as usize] = (rip + 1) as i64;

        let nr = gregs[libc::REG_RAX as usize];
        let args = [
            gregs[libc::REG_RDI as usize] as u64,
            gregs[libc::REG_RSI as usize] as u64,
            gregs[libc::REG_RDX as usize] as u64,
            gregs[libc::REG_R10 as usize] as u64,
            gregs[libc::REG_R8 as usize] as u64,
            gregs[libc::REG_R9 as usize] as u64,
        ];

        let res = syscall_dispatch::dispatch_syscall(nr, args);
        gregs[libc::REG_RAX as usize] = res;
    }

    // Leaving: restore the guest's FS base (possibly updated by its arch_prctl).
    set_fs(syscall_dispatch::guest_tp());
}

pub unsafe fn jump_to_guest(entry: u64, sp: u64) -> ! {
    // Match the kernel's process-entry register state: rdx is the rtld_fini
    // argument (0 for static binaries). glibc registers it with atexit when
    // non-zero, so a stale value here crashes at exit.
    core::arch::asm!(
        "mov rsp, {sp}",
        "jmp {entry}",
        sp = in(reg) sp,
        entry = in(reg) entry,
        in("rdx") 0u64,
        in("rax") 0u64,
        options(noreturn),
    );
}
