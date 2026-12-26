/* In-process ELF loader (x86_64 and aarch64). Syscalls go through sys.h
 * wrappers, so the loader runs safely inside the SIGSYS handler. No malloc:
 * buffers are static. Segments are mapped straight from the file. */
#include "elfexec.h"
#include "sys.h"
#include <elf.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <string.h>

const char *elfexec_root = NULL;

#define AT_FDCWD_ (-100)
#if defined(__x86_64__)
#define ELF_MACHINE_ EM_X86_64
#elif defined(__aarch64__)
#define ELF_MACHINE_ EM_AARCH64
#else
#error "elfexec: unsupported architecture"
#endif
#define MAX_PH 64

static Elf64_Phdr ph_prog[MAX_PH];
static Elf64_Phdr ph_int[MAX_PH];

static int read_full(int fd, void *buf, size_t n, long off) {
    unsigned char *p = buf;
    size_t done = 0;
    while (done < n) {
        long r = s_pread(fd, p + done, n - done, off + (long)done);
        if (r <= 0) return -1;
        done += (size_t)r;
    }
    return 0;
}

static int map_elf(const char *path, uint64_t *base_out, uint64_t *entry_out,
                   uint64_t *phdr_out, Elf64_Phdr *ph, size_t *phnum_out,
                   char *interp_out, size_t interp_len) {
    long fdl = s_openat(AT_FDCWD_, path, O_RDONLY | O_CLOEXEC, 0);
    if (fdl < 0) return -1;
    int fd = (int)fdl;

    Elf64_Ehdr eh;
    if (read_full(fd, &eh, sizeof eh, 0) < 0 ||
        memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
        eh.e_ident[EI_CLASS] != ELFCLASS64 || eh.e_machine != ELF_MACHINE_ ||
        (eh.e_type != ET_DYN && eh.e_type != ET_EXEC) ||
        eh.e_phnum == 0 || eh.e_phnum > MAX_PH) {
        s_close(fd);
        return -1;
    }
    if (read_full(fd, ph, eh.e_phnum * sizeof *ph, (long)eh.e_phoff) < 0) {
        s_close(fd);
        return -1;
    }

    uint64_t lo = UINT64_MAX, hi = 0;
    for (int i = 0; i < eh.e_phnum; i++) {
        if (ph[i].p_type != PT_LOAD) continue;
        uint64_t s = ph[i].p_vaddr & ~0xfffULL;
        uint64_t e = (ph[i].p_vaddr + ph[i].p_memsz + 0xfffULL) & ~0xfffULL;
        if (s < lo) lo = s;
        if (e > hi) hi = e;
    }
    if (lo == UINT64_MAX) { s_close(fd); return -1; }

    /* Reserve the whole span first; the segments are mapped over it. */
    long mp = s_mmap(eh.e_type == ET_EXEC ? (void *)lo : NULL, hi - lo, PROT_NONE,
                     MAP_PRIVATE | MAP_ANONYMOUS | (eh.e_type == ET_EXEC ? MAP_FIXED : 0),
                     -1, 0);
    if (mp < 0 && mp > -4096) { s_close(fd); return -1; }
    uint8_t *map = (uint8_t *)mp;
    uint64_t base = (eh.e_type == ET_EXEC) ? 0 : (uint64_t)mp;

    /* Map each PT_LOAD straight from the file (no executable anonymous copy).
     * Bytes past p_filesz are zeroed; whole pages past the file are anonymous. */
    for (int i = 0; i < eh.e_phnum; i++) {
        if (ph[i].p_type != PT_LOAD || ph[i].p_memsz == 0) continue;
        int prot = 0;
        if (ph[i].p_flags & PF_R) prot |= PROT_READ;
        if (ph[i].p_flags & PF_W) prot |= PROT_WRITE;
        if (ph[i].p_flags & PF_X) prot |= PROT_EXEC;

        uint64_t vpage = ph[i].p_vaddr & ~0xfffULL;
        uint64_t delta = ph[i].p_vaddr - vpage;
        uint64_t fpage = ph[i].p_offset & ~0xfffULL;
        uint8_t *dst = map + (vpage - lo);

        if (ph[i].p_filesz > 0) {
            size_t flen = (size_t)((ph[i].p_filesz + delta + 0xfffULL) & ~0xfffULL);
            long r = s_mmap(dst, flen, prot, MAP_PRIVATE | MAP_FIXED, fd, (long)fpage);
            if (r < 0 && r > -4096) { s_close(fd); return -1; }
            /* Zero the tail of the last file page past p_filesz (bss start). */
            uint64_t tail_end = delta + ph[i].p_filesz;
            uint64_t page_end = (tail_end + 0xfffULL) & ~0xfffULL;
            if (page_end > tail_end && (prot & PROT_WRITE)) {
                memset(dst + tail_end, 0, (size_t)(page_end - tail_end));
            }
        }
        /* Bss pages wholly beyond the file contents. */
        uint64_t anon_from = (ph[i].p_filesz > 0)
            ? ((delta + ph[i].p_filesz + 0xfffULL) & ~0xfffULL)
            : delta;
        if (anon_from < delta + ph[i].p_memsz) {
            uint64_t start = (ph[i].p_filesz > 0) ? anon_from : (delta & ~0xfffULL);
            size_t alen = (size_t)(((delta + ph[i].p_memsz + 0xfffULL) & ~0xfffULL) - start);
            long r = s_mmap(dst + start, alen, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            if (r < 0 && r > -4096) { s_close(fd); return -1; }
        }
    }

    interp_out[0] = 0;
    for (int i = 0; i < eh.e_phnum; i++) {
        if (ph[i].p_type == PT_INTERP && ph[i].p_filesz < interp_len) {
            read_full(fd, interp_out, ph[i].p_filesz, (long)ph[i].p_offset);
            interp_out[ph[i].p_filesz] = 0;
        }
    }

    *phdr_out = base + eh.e_phoff;
    *base_out = base;
    *entry_out = base + eh.e_entry;
    *phnum_out = eh.e_phnum;
    s_close(fd);
    return 0;
}

int elfexec_prepare(const char *path, char *const argv[], char *const envp[],
                    elfexec_image_t *out) {
    memset(out, 0, sizeof *out);
    char interp[256];
    uint64_t base, entry, phdr;
    size_t phnum = 0;
    if (map_elf(path, &base, &entry, &phdr, ph_prog, &phnum, interp, sizeof interp) < 0)
        return -1;

    uint64_t ibase = 0, ientry = 0;
    if (interp[0]) {
        char ipath[512];
        u_copy(ipath, elfexec_root ? elfexec_root : "", sizeof ipath);
        u_cat(ipath, interp, sizeof ipath);
        uint64_t ip = 0;
        size_t ipn = 0;
        char dummy[1];
        if (map_elf(ipath, &ibase, &ientry, &ip, ph_int, &ipn, dummy, 1) < 0)
            return -1;
    }

    int argc = 0, envc = 0;
    while (argv && argv[argc]) argc++;
    while (envp && envp[envc]) envc++;

    /* Strings, 16 random bytes, then argc/argv/envp/auxv. */
    size_t str = 0;
    for (int i = 0; i < argc; i++) str += u_strlen(argv[i]) + 1;
    for (int i = 0; i < envc; i++) str += u_strlen(envp[i]) + 1;
    size_t words = 1 + argc + 1 + envc + 1 + 2 * 9;
    size_t stk_size = 1 << 20;
    if (str + 16 + words * 8 + 64 > stk_size) return -1;
    long sm = s_mmap(NULL, stk_size, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (sm < 0 && sm > -4096) return -1;
    uint8_t *top = (uint8_t *)sm + stk_size;

    uint8_t *cur = top - str;
    uint8_t *strs = cur;
    static uint8_t *arg_ptr[256], *env_ptr[256];
    if (argc > 256 || envc > 256) return -1;
    for (int i = 0; i < argc; i++) {
        size_t n = u_strlen(argv[i]) + 1;
        memcpy(strs, argv[i], n); arg_ptr[i] = strs; strs += n;
    }
    for (int i = 0; i < envc; i++) {
        size_t n = u_strlen(envp[i]) + 1;
        memcpy(strs, envp[i], n); env_ptr[i] = strs; strs += n;
    }

    cur -= 16;
    for (int i = 0; i < 16; i++) cur[i] = (uint8_t)(0xa5 ^ i);
    uint8_t *random = cur;

    uint64_t *w = (uint64_t *)(((uintptr_t)(cur - words * 8)) & ~0xfULL);
    uint64_t *p = w;
    *p++ = argc;
    for (int i = 0; i < argc; i++) *p++ = (uint64_t)(uintptr_t)arg_ptr[i];
    *p++ = 0;
    for (int i = 0; i < envc; i++) *p++ = (uint64_t)(uintptr_t)env_ptr[i];
    *p++ = 0;
    *p++ = AT_PHDR;   *p++ = phdr;
    *p++ = AT_PHENT;  *p++ = sizeof(Elf64_Phdr);
    *p++ = AT_PHNUM;  *p++ = phnum;
    *p++ = AT_PAGESZ; *p++ = 4096;
    *p++ = AT_BASE;   *p++ = ibase;
    *p++ = AT_ENTRY;  *p++ = entry;
    *p++ = AT_RANDOM; *p++ = (uint64_t)(uintptr_t)random;
    *p++ = AT_EXECFN; *p++ = (uint64_t)(uintptr_t)(argc ? arg_ptr[0] : strs);
    *p++ = AT_NULL;   *p++ = 0;

    out->base = base;
    out->interp_base = ibase;
    out->entry = interp[0] ? ientry : entry;
    out->sp = (uint64_t)(uintptr_t)w;
    return 0;
}

void elfexec_jump(const elfexec_image_t *img) {
#if defined(__x86_64__)
    register uint64_t entry asm("r11") = img->entry;
    register uint64_t sp    asm("r10") = img->sp;
    __asm__ volatile(
        "mov %1, %%rsp\n\t"
        "xor %%edx, %%edx\n\t"     /* rdx = rtld_fini = 0 */
        "jmp *%0\n\t"
        :
        : "r"(entry), "r"(sp)
        : "memory");
#elif defined(__aarch64__)
    register uint64_t entry asm("x9")  = img->entry;
    register uint64_t sp    asm("x10") = img->sp;
    __asm__ volatile(
        "mov sp, x10\n\t"
        "mov x0, xzr\n\t"          /* x0 = rtld_fini = 0 */
        "br x9\n\t"
        :
        : "r"(entry), "r"(sp)
        : "memory");
#endif
    __builtin_unreachable();
}
