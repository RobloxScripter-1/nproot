#include "sys.h"
#include <fcntl.h>
#include <sys/mman.h>
#include <string.h>

#if defined(__x86_64__)
#define NR_OPENAT    257
#define NR_CLOSE       3
#define NR_PREAD64    17
#define NR_MMAP        9
#define NR_MPROTECT   10
#define NR_MUNMAP     11
#define NR_NEWFSTATAT 262
#define NR_READLINKAT 267
#define NR_WRITE       1
#define NR_RT_SIGACTION 13
#define NR_EXIT       60
#define NR_PWRITE64   18
#define NR_MKDIRAT   258
#define NR_READ        0
#elif defined(__aarch64__)
#define NR_OPENAT     56
#define NR_CLOSE      57
#define NR_PREAD64    67
#define NR_MMAP      222
#define NR_MPROTECT  226
#define NR_MUNMAP    215
#define NR_NEWFSTATAT 79
#define NR_READLINKAT 78
#define NR_WRITE      64
#define NR_RT_SIGACTION 134
#define NR_EXIT       93
#define NR_PWRITE64    68
#define NR_MKDIRAT     34
#define NR_READ        63
#endif

/* Exempt page. Calling convention: nr in rdi, a1..a5 in rsi,rdx,rcx,r8,r9,
 * a6 on the stack. Rearranged into the x86_64 syscall ABI. The stub is alone
 * in its page; the filter allows syscalls whose instruction pointer is in this
 * page. */
#if defined(__x86_64__)
__asm__(
    ".section .uproot_sys,\"ax\",@progbits\n"
    ".p2align 12\n"
    ".globl uproot_sys_raw\n"
    ".globl uproot_sys_page\n"
    "uproot_sys_page:\n"
    "uproot_sys_raw:\n"
    "    mov %rdi, %rax\n"
    "    mov %rsi, %rdi\n"
    "    mov %rdx, %rsi\n"
    "    mov %rcx, %rdx\n"
    "    mov %r8, %r10\n"
    "    mov %r9, %r8\n"
    "    mov 8(%rsp), %r9\n"
    "    syscall\n"
    "    ret\n"
    ".p2align 12\n"
    ".previous\n");
#elif defined(__aarch64__)
/* AAPCS64: nr in x0, a1..a6 in x1..x6. The syscall number goes to x8. */
__asm__(
    ".section .uproot_sys,\"ax\",@progbits\n"
    ".p2align 12\n"
    ".globl uproot_sys_raw\n"
    ".globl uproot_sys_page\n"
    "uproot_sys_page:\n"
    "uproot_sys_raw:\n"
    "    mov x8, x0\n"
    "    mov x0, x1\n"
    "    mov x1, x2\n"
    "    mov x2, x3\n"
    "    mov x3, x4\n"
    "    mov x4, x5\n"
    "    mov x5, x6\n"
    "    svc #0\n"
    "    ret\n"
    ".p2align 12\n"
    ".previous\n");
#else
#error "uproot sys stub: unsupported architecture"
#endif

long s_openat(int dfd, const char *p, int flags, int mode) {
    return uproot_sys_raw(NR_OPENAT, dfd, (long)p, flags, mode, 0, 0);
}
long s_close(int fd) { return uproot_sys_raw(NR_CLOSE, fd, 0, 0, 0, 0, 0); }
long s_pread(int fd, void *b, size_t n, long off) {
    return uproot_sys_raw(NR_PREAD64, fd, (long)b, (long)n, off, 0, 0);
}
long s_mmap(void *a, size_t len, int prot, int flags, int fd, long off) {
    return uproot_sys_raw(NR_MMAP, (long)a, (long)len, prot, flags, fd, off);
}
long s_mprotect(void *a, size_t len, int prot) {
    return uproot_sys_raw(NR_MPROTECT, (long)a, (long)len, prot, 0, 0, 0);
}
long s_munmap(void *a, size_t len) { return uproot_sys_raw(NR_MUNMAP, (long)a, (long)len, 0, 0, 0, 0); }
long s_newfstatat(int dfd, const char *p, struct stat *st, int flags) {
    return uproot_sys_raw(NR_NEWFSTATAT, dfd, (long)p, (long)st, flags, 0, 0);
}
long s_readlinkat(int dfd, const char *p, char *buf, size_t n) {
    return uproot_sys_raw(NR_READLINKAT, dfd, (long)p, (long)buf, (long)n, 0, 0);
}
long s_write(int fd, const void *b, size_t n) {
    return uproot_sys_raw(NR_WRITE, fd, (long)b, (long)n, 0, 0, 0);
}
long s_pwrite(int fd, const void *b, size_t n, long off) {
    return uproot_sys_raw(NR_PWRITE64, fd, (long)b, (long)n, off, 0, 0);
}
long s_mkdirat(int dfd, const char *p, int mode) {
    return uproot_sys_raw(NR_MKDIRAT, dfd, (long)p, mode, 0, 0, 0);
}
long s_read(int fd, void *b, size_t n) {
    return uproot_sys_raw(NR_READ, fd, (long)b, (long)n, 0, 0, 0);
}
long s_rt_sigaction(int sig, const void *act, void *oact, size_t setsz) {
    return uproot_sys_raw(NR_RT_SIGACTION, sig, (long)act, (long)oact, (long)setsz, 0, 0);
}
void s_exit(int code) {
    uproot_sys_raw(NR_EXIT, code, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

size_t u_strlen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
void u_copy(char *dst, const char *src, size_t n) {
    if (n == 0) return;
    size_t i = 0;
    for (; i + 1 < n && src[i]; i++) dst[i] = src[i];
    dst[i] = 0;
}
void u_cat(char *dst, const char *src, size_t n) {
    size_t d = u_strlen(dst);
    if (d + 1 >= n) return;
    u_copy(dst + d, src, n - d);
}
void u_put(const char *s) { s_write(2, s, u_strlen(s)); }
