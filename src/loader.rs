//! Static ELF loader shared by x86_64 and aarch64.
//!
//! Architecture differences are isolated behind `cfg` constants and the
//! syscall-patching helpers at the bottom of this file.

use goblin::elf::{header, program_header::PT_LOAD, program_header::PT_PHDR, Elf};
use std::ffi::CString;

pub struct Loaded {
    pub entry: u64,
    pub sp: u64,
    pub patched_sites: Vec<u64>,
}

const PIE_BASE: u64 = 0x2000_0000_0000;
const STACK_TOP: u64 = 0x7fff_f000_0000;
const STACK_SIZE: u64 = 8 * 1024 * 1024;
/// mmap flag: fail instead of silently clobbering an existing mapping.
const MAP_FIXED_NOREPLACE: i32 = 0x10_0000;

#[cfg(target_arch = "x86_64")]
const R_RELATIVE: u32 = 8; // R_X86_64_RELATIVE
#[cfg(target_arch = "aarch64")]
const R_RELATIVE: u32 = 1027; // R_AARCH64_RELATIVE

#[cfg(target_arch = "x86_64")]
const PLATFORM: &[u8] = b"x86_64\0";
#[cfg(target_arch = "aarch64")]
const PLATFORM: &[u8] = b"aarch64\0";

fn page_size() -> u64 {
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as u64 }
}

fn prot_from_ph(flags: u32) -> i32 {
    let mut p = 0;
    if flags & 4 != 0 {
        p |= libc::PROT_READ;
    }
    if flags & 2 != 0 {
        p |= libc::PROT_WRITE;
    }
    if flags & 1 != 0 {
        p |= libc::PROT_EXEC;
    }
    p
}

/// Map, copy, relocate, patch and protect a static ELF. Must run in the
/// process that will execute the guest (ELF mode runs in-process).
pub unsafe fn load_elf(path: &str, argv: &[String], envp: &[String]) -> Result<Loaded, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {}", path, e))?;
    let elf = Elf::parse(&bytes).map_err(|e| format!("parse: {}", e))?;

    if elf.interpreter.is_some() {
        return Err("dynamic ELF not supported; static binary required".into());
    }

    let base: u64 = if elf.header.e_type == header::ET_DYN { PIE_BASE } else { 0 };
    let ps = page_size();

    let phdr_vaddr: u64 = match elf
        .program_headers
        .iter()
        .find(|p| p.p_type == PT_PHDR)
    {
        Some(ph) => base + ph.p_vaddr,
        None => {
            let phoff = elf.header.e_phoff;
            elf.program_headers
                .iter()
                .find(|p| p.p_type == PT_LOAD && p.p_offset <= phoff && phoff < p.p_offset + p.p_filesz)
                .map(|p| base + p.p_vaddr + (phoff - p.p_offset))
                .unwrap_or(0)
        }
    };

    // Pass 1: map and copy every PT_LOAD segment before touching contents.
    let mut segs: Vec<(u64, u64, i32)> = Vec::new(); // (start, size, final prot)
    for ph in elf.program_headers.iter().filter(|p| p.p_type == PT_LOAD) {
        let vaddr = base + ph.p_vaddr;
        let start = vaddr & !(ps - 1);
        let end = (vaddr + ph.p_memsz + ps - 1) & !(ps - 1);
        let size = end - start;

        let r = libc::mmap(
            start as *mut libc::c_void,
            size as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
            -1,
            0,
        );
        if r == libc::MAP_FAILED {
            return Err(format!("mmap {:#x} size {:#x} failed (address in use?)", start, size));
        }

        let off = ph.p_offset as usize;
        if off > bytes.len() {
            return Err(format!("segment offset {:#x} beyond end of file", off));
        }
        let copy_len = (ph.p_filesz as usize).min(bytes.len() - off);
        std::ptr::copy_nonoverlapping(bytes.as_ptr().add(off), vaddr as *mut u8, copy_len);

        segs.push((start, size, prot_from_ph(ph.p_flags)));
    }

    // Pass 2: relocations, now that every target page is mapped and writable.
    if elf.header.e_type == header::ET_DYN {
        for rela in &elf.dynrelas {
            if rela.r_type != R_RELATIVE {
                continue;
            }
            let slot = base + rela.r_offset;
            let in_map = segs.iter().any(|&(s, sz, _)| slot >= s && slot + 8 <= s + sz);
            if !in_map {
                return Err(format!("relocation at {:#x} outside loaded segments", slot));
            }
            let addend = rela.r_addend.unwrap_or(0) as u64;
            *(slot as *mut u64) = base.wrapping_add(addend);
        }
    }

    // Pass 3: patch syscall instructions in executable segments.
    let mut patched_sites = Vec::new();
    for ph in elf.program_headers.iter().filter(|p| p.p_type == PT_LOAD && p.p_flags & 1 != 0) {
        let vaddr = base + ph.p_vaddr;
        let seg = std::slice::from_raw_parts_mut(vaddr as *mut u8, ph.p_memsz as usize);
        patched_sites.extend(patch_syscalls(seg, vaddr));
    }

    // Pass 4: apply final protections and sync the instruction cache.
    for &(start, size, prot) in &segs {
        libc::mprotect(start as *mut libc::c_void, size as usize, prot);
        if prot & libc::PROT_EXEC != 0 {
            flush_icache(start, size);
        }
    }

    // Stack
    let stack_base = STACK_TOP - STACK_SIZE;
    if libc::mmap(
        stack_base as *mut libc::c_void,
        STACK_SIZE as usize,
        libc::PROT_READ | libc::PROT_WRITE,
        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
        -1,
        0,
    ) == libc::MAP_FAILED
    {
        return Err("stack mmap failed".into());
    }

    let entry = base + elf.entry;
    let sp = build_stack(STACK_TOP, argv, envp, phdr_vaddr, entry, &elf, ps);

    Ok(Loaded { entry, sp, patched_sites })
}

/// Build the initial process stack: argc, argv, envp, auxv, strings.
/// Guarantees that the returned sp (pointing at argc) is 16-byte aligned,
/// as the SysV ABI requires at process entry.
unsafe fn build_stack(
    top: u64,
    argv: &[String],
    envp: &[String],
    phdr_vaddr: u64,
    entry: u64,
    elf: &Elf,
    ps: u64,
) -> u64 {
    let mut sp = top;

    let push_bytes = |sp: &mut u64, data: &[u8]| -> u64 {
        *sp -= data.len() as u64;
        std::ptr::copy_nonoverlapping(data.as_ptr(), *sp as *mut u8, data.len());
        *sp
    };

    let mut argv_ptrs = Vec::with_capacity(argv.len());
    for a in argv.iter().rev() {
        let c = CString::new(a.as_str()).unwrap_or_default();
        argv_ptrs.push(push_bytes(&mut sp, c.as_bytes_with_nul()));
    }
    argv_ptrs.reverse();

    let mut envp_ptrs = Vec::with_capacity(envp.len());
    for e in envp.iter().rev() {
        let c = CString::new(e.as_str()).unwrap_or_default();
        envp_ptrs.push(push_bytes(&mut sp, c.as_bytes_with_nul()));
    }
    envp_ptrs.reverse();

    let mut rnd = [0u8; 16];
    libc::getrandom(rnd.as_mut_ptr() as *mut libc::c_void, rnd.len(), 0);
    let random_ptr = push_bytes(&mut sp, &rnd);
    let platform_ptr = push_bytes(&mut sp, PLATFORM);
    let execfn_ptr = *argv_ptrs.first().unwrap_or(&0);

    sp &= !0xfu64;

    let auxv: Vec<(u64, u64)> = vec![
        (libc::AT_PHDR as u64, phdr_vaddr),
        (libc::AT_PHENT as u64, elf.header.e_phentsize as u64),
        (libc::AT_PHNUM as u64, elf.header.e_phnum as u64),
        (libc::AT_PAGESZ as u64, ps),
        (libc::AT_BASE as u64, 0),
        (libc::AT_FLAGS as u64, 0),
        (libc::AT_ENTRY as u64, entry),
        (libc::AT_UID as u64, 0),
        (libc::AT_EUID as u64, 0),
        (libc::AT_GID as u64, 0),
        (libc::AT_EGID as u64, 0),
        (libc::AT_SECURE as u64, 0),
        (libc::AT_HWCAP as u64, libc::getauxval(libc::AT_HWCAP)),
        (libc::AT_HWCAP2 as u64, libc::getauxval(libc::AT_HWCAP2)),
        (libc::AT_RANDOM as u64, random_ptr),
        (libc::AT_EXECFN as u64, execfn_ptr),
        (libc::AT_PLATFORM as u64, platform_ptr),
    ];

    // Size of everything from argc up to the top of the string area.
    // argc(8) + argv(a+1)*8 + envp(e+1)*8 + auxv(n+1)*16  (AT_NULL included)
    let a = argv_ptrs.len() as u64;
    let e = envp_ptrs.len() as u64;
    let n = auxv.len() as u64;
    let tail = 8 + (a + 1) * 8 + (e + 1) * 8 + (n + 1) * 16;

    let mut t = sp - tail;
    if t % 16 != 0 {
        t -= 8;
    }
    sp = t + tail;

    sp -= 16;
    *(sp as *mut u64) = 0;
    *((sp + 8) as *mut u64) = 0;
    for (k, v) in auxv.iter().rev() {
        sp -= 16;
        *(sp as *mut u64) = *k;
        *((sp + 8) as *mut u64) = *v;
    }

    sp -= 8;
    *(sp as *mut u64) = 0;
    for p in envp_ptrs.iter().rev() {
        sp -= 8;
        *(sp as *mut u64) = *p;
    }

    sp -= 8;
    *(sp as *mut u64) = 0;
    for p in argv_ptrs.iter().rev() {
        sp -= 8;
        *(sp as *mut u64) = *p;
    }

    sp -= 8;
    *(sp as *mut u64) = argv.len() as u64;
    debug_assert_eq!(sp, t);
    sp
}

/// x86_64: decode the segment linearly and patch only real `syscall`
/// instructions (0F 05) with `int3; nop`. Byte-scanning would also match
/// 0F 05 inside other instructions' operands and corrupt them.
#[cfg(target_arch = "x86_64")]
unsafe fn patch_syscalls(seg: &mut [u8], seg_vaddr: u64) -> Vec<u64> {
    use iced_x86::{Decoder, DecoderOptions, Mnemonic};

    let mut offsets: Vec<usize> = Vec::new();
    {
        let mut dec = Decoder::with_ip(64, &seg[..], seg_vaddr, DecoderOptions::NONE);
        while dec.can_decode() {
            let ins = dec.decode();
            if !ins.is_invalid() && ins.mnemonic() == Mnemonic::Syscall {
                offsets.push((ins.ip() - seg_vaddr) as usize);
            }
        }
    }

    let mut sites = Vec::with_capacity(offsets.len());
    for off in offsets {
        seg[off] = 0xCC; // int3
        seg[off + 1] = 0x90; // nop (the trap handler skips it)
        sites.push(seg_vaddr + off as u64);
    }
    sites
}

/// aarch64 instructions are fixed-width and 4-byte aligned, so checking each
/// aligned word is exact for code. Data words inside executable segments that
/// happen to match the SVC encoding would still be rewritten.
#[cfg(target_arch = "aarch64")]
unsafe fn patch_syscalls(seg: &mut [u8], seg_vaddr: u64) -> Vec<u64> {
    let mut sites = Vec::new();
    let n = seg.len() / 4;
    let words = seg.as_mut_ptr() as *mut u32;
    for i in 0..n {
        let w = words.add(i).read_unaligned();
        if (w & 0xFFE0_001F) == 0xD400_0001 {
            // svc #imm -> brk #0xFF
            words.add(i).write_unaligned(0xD420_1FE0);
            sites.push(seg_vaddr + (i as u64) * 4);
        }
    }
    sites
}

#[cfg(target_arch = "x86_64")]
unsafe fn flush_icache(_addr: u64, _len: u64) {}

#[cfg(target_arch = "aarch64")]
unsafe fn flush_icache(addr: u64, len: u64) {
    let mut p = addr & !63u64;
    let end = addr + len;
    while p < end {
        core::arch::asm!("dc cvau, {0}", in(reg) p);
        p += 64;
    }
    core::arch::asm!("dsb ish");
    p = addr & !63u64;
    while p < end {
        core::arch::asm!("ic ivau, {0}", in(reg) p);
        p += 64;
    }
    core::arch::asm!("dsb ish", "isb");
}
