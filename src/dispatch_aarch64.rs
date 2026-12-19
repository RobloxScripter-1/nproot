use crate::syscall_dispatch;

pub unsafe fn install_trap_handler() {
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
    let uc = ctx as *mut libc::ucontext_t;
    unsafe {
        let m = &mut (*uc).uc_mcontext;
        let pc = m.pc;

        // On AArch64, PC is at the BRK instruction itself.
        if !syscall_dispatch::is_patched(pc) {
            libc::write(2, b"uproot: unexpected SIGTRAP\n".as_ptr() as *const _, 27);
            libc::_exit(139);
        }

        // Skip the 4-byte BRK.
        m.pc = pc + 4;

        // AArch64 syscall ABI: number in x8, args x0..x5, result x0.
        let nr = m.regs[8] as i64;
        let args = [
            m.regs[0],
            m.regs[1],
            m.regs[2],
            m.regs[3],
            m.regs[4],
            m.regs[5],
        ];

        let res = syscall_dispatch::dispatch_syscall(nr, args);
        m.regs[0] = res as u64;
    }
}

pub unsafe fn jump_to_guest(entry: u64, sp: u64) -> ! {
    // x0 carries the rtld_fini argument (0 for static binaries), as on exec.
    core::arch::asm!(
        "mov sp, {sp}",
        "br {entry}",
        sp = in(reg) sp,
        entry = in(reg) entry,
        in("x0") 0u64,
        options(noreturn),
    );
}
