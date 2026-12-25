extern char **environ;
/* uproot-c: in-process runtime with in-place execve via SIGSYS.
 *
 * The seccomp filter traps path syscalls and execve/execveat. Their handlers
 * run on an alternate stack and emulate the call on the translated host path,
 * so the guest's own paths resolve inside ELFEXEC_ROOT. Syscalls issued from
 * the exempt page (sys.c) are not trapped, so the runtime never traps itself. */
#define _GNU_SOURCE
#include "elfexec.h"
#include "sys.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <ucontext.h>
#include <unistd.h>

#ifndef SYS_SECCOMP
#define SYS_SECCOMP 1
#endif
#define AT_FDCWD_ (-100)
#define AT_SYMLINK_NOFOLLOW_ 0x100

#if defined(__x86_64__)
#define NR_EXECVE      59
#define NR_EXECVEAT   322
#define NR_OPEN         2
#define NR_OPENAT     257
#define NR_STAT         4
#define NR_LSTAT        6
#define NR_NEWFSTATAT 262
#define NR_ACCESS      21
#define NR_FACCESSAT  269
#define NR_READLINK    89
#define NR_READLINKAT 267
static const int g_argreg[6] = { REG_RDI, REG_RSI, REG_RDX, REG_R10, REG_R8, REG_R9 };
#define ARG(uc, i) ((uc)->uc_mcontext.gregs[g_argreg[(i)]])
#define RET(uc)    ((uc)->uc_mcontext.gregs[REG_RAX])
#define TRAPS_ARCH { 59, 322, 2, 257, 4, 6, 262, 21, 269, 439, 89, 267 }
#define NTRAPS_ARCH 12
#elif defined(__aarch64__)
#define NR_EXECVE     221
#define NR_EXECVEAT   281
#define NR_OPENAT      56
#define NR_NEWFSTATAT  79
#define NR_FACCESSAT   48
#define NR_READLINKAT  78
#define ARG(uc, i) ((uc)->uc_mcontext.regs[(i)])
#define RET(uc)    ((uc)->uc_mcontext.regs[0])
#define TRAPS_ARCH { 221, 281, 56, 79, 48, 439, 78 }
#define NTRAPS_ARCH 7
#else
#error "uproot-c: unsupported architecture"
#endif

static const char *g_root = NULL;

/* Resolve symlinks of a guest absolute path inside the root. Intermediate
 * components are always followed; the final one only when `follow_final`. */
static int resolve_dirs(const char *guest, char *out, size_t n) {
    char cur[512];
    u_copy(cur, guest, sizeof cur);
    for (int depth = 0; depth < 40; depth++) {
        char host[1024];
        u_copy(host, g_root, sizeof host);
        u_cat(host, cur, sizeof host);
        struct stat st;
        if (s_newfstatat(AT_FDCWD_, host, &st, AT_SYMLINK_NOFOLLOW_) != 0 || !S_ISLNK(st.st_mode)) {
            u_copy(out, cur, n);
            return 0;
        }
        char target[512];
        long r = s_readlinkat(AT_FDCWD_, host, target, sizeof target - 1);
        if (r <= 0) return -1;
        target[r] = 0;
        char next[512];
        if (target[0] == '/') {
            u_copy(next, target, sizeof next);
        } else {
            char *slash = strrchr(cur, '/');
            size_t dl = slash ? (size_t)(slash - cur) : 0;
            memcpy(next, cur, dl);
            next[dl] = 0;
            u_cat(next, "/", sizeof next);
            u_cat(next, target, sizeof next);
        }
        u_copy(cur, next, sizeof cur);
    }
    return -1;
}

/* Guest absolute path -> guest-canonical path (symlinks resolved in root). */
static int guest_realpath(const char *guest, char *out, size_t n, int follow_final) {
    if (guest[0] != '/') return -1;
    if (follow_final) return resolve_dirs(guest, out, n);
    const char *slash = strrchr(guest, '/');
    char dir[512], base[256];
    size_t dl = (size_t)(slash - guest);
    if (dl == 0) { u_copy(dir, "/", sizeof dir); }
    else { memcpy(dir, guest, dl); dir[dl] = 0; }
    u_copy(base, slash + 1, sizeof base);
    char rdir[512];
    if (resolve_dirs(dir, rdir, sizeof rdir) != 0) return -1;
    u_copy(out, rdir, n);
    if (strcmp(rdir, "/") != 0) u_cat(out, "/", n);
    u_cat(out, base, n);
    return 0;
}

/* Path to hand to the kernel: a translated host path for absolute guest paths,
 * or the original pointer for relative ones. NULL on error. */
static const char *host_path(const char *p, int follow_final, char *buf, size_t n) {
    if (p[0] != '/') return p;
    char g[512];
    if (guest_realpath(p, g, sizeof g, follow_final) != 0) return NULL;
    u_copy(buf, g_root, n);
    u_cat(buf, g, n);
    return buf;
}

static long raw6(long nr, long a1, long a2, long a3, long a4, long a5, long a6) {
    return uproot_sys_raw(nr, a1, a2, a3, a4, a5, a6);
}

/* As execve does: caught handlers return to SIG_DFL, ignored signals stay
 * ignored. SIGSYS keeps the runtime's handler. */
static void reset_signals(void) {
    static const uint64_t dfl[4] = {0, 0, 0, 0};
    for (int sig = 1; sig <= 64; sig++) {
        if (sig == SIGKILL || sig == SIGSTOP || sig == SIGSYS) continue;
        uint64_t old[4] = {0, 0, 0, 0};
        if (s_rt_sigaction(sig, NULL, old, 8) != 0) continue;
        if (old[0] == 0 || old[0] == 1) continue;   /* SIG_DFL or SIG_IGN */
        s_rt_sigaction(sig, dfl, NULL, 8);
    }
}

static void do_exec(ucontext_t *uc, const char *gpath, char **argv, char **envp) {
#if defined(__x86_64__)
    greg_t *g = uc->uc_mcontext.gregs;
#endif
    char real[512];
    if (guest_realpath(gpath, real, sizeof real, 1) != 0) { RET(uc) = -ENOENT; return; }
    char host[1024];
    u_copy(host, g_root, sizeof host);
    u_cat(host, real, sizeof host);

    elfexec_image_t img;
    if (elfexec_prepare(host, argv, envp, &img) < 0) { RET(uc) = -ENOEXEC; return; }

    reset_signals();
#if defined(__x86_64__)
    static const int gp[] = { REG_R8, REG_R9, REG_R10, REG_R11, REG_R12, REG_R13,
                              REG_R14, REG_R15, REG_RDI, REG_RSI, REG_RBP, REG_RBX,
                              REG_RCX, REG_RAX };
    for (size_t i = 0; i < sizeof gp / sizeof gp[0]; i++) g[gp[i]] = 0;
    g[REG_EFL] = 0x202;
    g[REG_RIP] = (greg_t)img.entry;
    g[REG_RSP] = (greg_t)img.sp;
    g[REG_RDX] = 0;
#elif defined(__aarch64__)
    for (int i = 0; i < 31; i++) uc->uc_mcontext.regs[i] = 0;
    uc->uc_mcontext.pc = img.entry;
    uc->uc_mcontext.sp = img.sp;
#endif
}

static void on_sigsys(int sig, siginfo_t *si, void *ctx) {
    (void)sig;
    if (si->si_code != SYS_SECCOMP) return;
    ucontext_t *uc = (ucontext_t *)ctx;
    char buf[1024];
    const char *p;
    long nr = si->si_syscall;

#define PTR(i) ((const char *)(uintptr_t)ARG(uc, (i)))
#define FAIL_OR(call) do { RET(uc) = (call); } while (0)

    switch (nr) {
    case NR_EXECVE:
        do_exec(uc, PTR(0), (char **)(uintptr_t)ARG(uc, 1), (char **)(uintptr_t)ARG(uc, 2));
        return;
    case NR_EXECVEAT:
        if (PTR(1)[0] != '/') { RET(uc) = -ENOENT; return; }
        do_exec(uc, PTR(1), (char **)(uintptr_t)ARG(uc, 2), (char **)(uintptr_t)ARG(uc, 3));
        return;
#if defined(__x86_64__)
    case NR_OPEN:
        p = host_path(PTR(0), 1, buf, sizeof buf);
        FAIL_OR(p ? raw6(NR_OPEN, (long)p, ARG(uc, 1), ARG(uc, 2), 0, 0, 0) : -ENOENT);
        return;
    case NR_STAT:
        p = host_path(PTR(0), 1, buf, sizeof buf);
        FAIL_OR(p ? raw6(NR_NEWFSTATAT, AT_FDCWD_, (long)p, ARG(uc, 1), 0, 0, 0) : -ENOENT);
        return;
    case NR_LSTAT:
        p = host_path(PTR(0), 0, buf, sizeof buf);
        FAIL_OR(p ? raw6(NR_NEWFSTATAT, AT_FDCWD_, (long)p, ARG(uc, 1), AT_SYMLINK_NOFOLLOW_, 0, 0) : -ENOENT);
        return;
    case NR_ACCESS:
        p = host_path(PTR(0), 1, buf, sizeof buf);
        FAIL_OR(p ? raw6(NR_ACCESS, (long)p, ARG(uc, 1), 0, 0, 0, 0) : -ENOENT);
        return;
    case NR_READLINK:
        p = host_path(PTR(0), 0, buf, sizeof buf);
        FAIL_OR(p ? raw6(NR_READLINK, (long)p, ARG(uc, 1), ARG(uc, 2), 0, 0, 0) : -ENOENT);
        return;
#endif
    case NR_OPENAT:
        p = host_path(PTR(1), 1, buf, sizeof buf);
        FAIL_OR(p ? raw6(NR_OPENAT, ARG(uc, 0), (long)p, ARG(uc, 2), ARG(uc, 3), 0, 0) : -ENOENT);
        return;
    case NR_NEWFSTATAT:
        p = host_path(PTR(1), !(ARG(uc, 3) & AT_SYMLINK_NOFOLLOW_), buf, sizeof buf);
        FAIL_OR(p ? raw6(NR_NEWFSTATAT, ARG(uc, 0), (long)p, ARG(uc, 2), ARG(uc, 3), 0, 0) : -ENOENT);
        return;
    case NR_FACCESSAT:
    case 439:
        p = host_path(PTR(1), 1, buf, sizeof buf);
        FAIL_OR(p ? raw6(nr, ARG(uc, 0), (long)p, ARG(uc, 2), ARG(uc, 3), 0, 0) : -ENOENT);
        return;
    case NR_READLINKAT:
        p = host_path(PTR(1), 0, buf, sizeof buf);
        FAIL_OR(p ? raw6(NR_READLINKAT, ARG(uc, 0), (long)p, ARG(uc, 2), ARG(uc, 3), 0, 0) : -ENOENT);
        return;
    default:
        RET(uc) = -ENOSYS;
        return;
    }
#undef PTR
#undef FAIL_OR
}

static int install_filter(void) {
    static const int traps[] = TRAPS_ARCH;
    uint64_t page = (uint64_t)(uintptr_t)uproot_sys_page;
    uint32_t hi = (uint32_t)(page >> 32), lo = (uint32_t)(page & 0xfffff000u);
    size_t nt = NTRAPS_ARCH;
    struct sock_filter f[32];
    size_t i = 0;
#define STMT(c, k) (f[i++] = (struct sock_filter)BPF_STMT(c, k))
#define JUMP(c, k, t, fl) (f[i++] = (struct sock_filter)BPF_JUMP(c, k, t, fl))
    /* 0-5: exempt if the instruction pointer is in the stub page. */
    STMT(BPF_LD | BPF_W | BPF_ABS, 12);            /* ip_hi */
    JUMP(BPF_JMP | BPF_JEQ | BPF_K, hi, 0, 4);      /* not page -> 6 */
    STMT(BPF_LD | BPF_W | BPF_ABS, 8);             /* ip_lo */
    STMT(BPF_ALU | BPF_AND | BPF_K, 0xfffff000u);
    JUMP(BPF_JMP | BPF_JEQ | BPF_K, lo, 0, 1);      /* not page -> 6 */
    STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    /* 6: syscall number dispatch. */
    STMT(BPF_LD | BPF_W | BPF_ABS, 0);
    size_t allow_at = 7 + nt;
    size_t trap_at = allow_at + 1;
    for (size_t k = 0; k < nt; k++) {
        size_t pos = i;
        JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)traps[k], (uint8_t)(trap_at - (pos + 1)), 0);
    }
    STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
#undef STMT
#undef JUMP
    struct sock_fprog prog = { .len = (unsigned short)i, .filter = f };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
    return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog);
}

static int install_handler(void) {
    static char altstack_mem[256 * 1024];
    stack_t ss = { .ss_sp = altstack_mem, .ss_size = sizeof altstack_mem, .ss_flags = 0 };
    if (sigaltstack(&ss, NULL) != 0) return -1;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_sigsys;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    return sigaction(SIGSYS, &sa, NULL);
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: ELFEXEC_ROOT=DIR %s GUEST_PROGRAM ARGS...\n", argv[0]); return 2; }
    g_root = getenv("ELFEXEC_ROOT");
    if (!g_root) { fprintf(stderr, "set ELFEXEC_ROOT\n"); return 2; }
    elfexec_root = g_root;
    if (install_handler() != 0) { perror("sigaction"); return 1; }
    if (install_filter() != 0) { perror("seccomp"); return 1; }

    char real[512], host[1024];
    if (guest_realpath(argv[1], real, sizeof real, 1) != 0) { fprintf(stderr, "bad path\n"); return 1; }
    u_copy(host, g_root, sizeof host);
    u_cat(host, real, sizeof host);
    elfexec_image_t img;
    if (elfexec_prepare(host, argv + 1, environ, &img) < 0) return 1;
    elfexec_jump(&img);
}
