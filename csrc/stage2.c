/* uproot-c: in-process runtime with in-place execve via SIGSYS.
 *
 * Layers: reads check the upper layer first, then the lower layer. Writes go
 * to the upper layer; a regular file that exists only in the lower layer is
 * copied up before it is opened for writing. Whiteouts (deletes) are not
 * handled yet.
 *
 * Syscalls on the trap list are emulated in the SIGSYS handler on translated
 * host paths. Syscalls issued from the exempt page (sys.c) are not trapped. */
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
#define O_WRITE_MASK (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)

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

static const char *g_lower = NULL;
static const char *g_upper = NULL;
static int g_debug = 0;
static int g_trace = 0;

/* Debug output, enabled with UPROOT_DEBUG=1. */
static void dbg_hex(const char *label, unsigned long v) {
    char b[32];
    int n = 0;
    char t[16];
    int k = 0;
    do { t[k++] = "0123456789abcdef"[v & 15]; v >>= 4; } while (v && k < 16);
    while (k) b[n++] = t[--k];
    b[n] = 0;
    u_put(label);
    u_put("0x");
    s_write(2, b, (size_t)n);
    u_put("\n");
}

/* Build "<layer><guest>" into out. */
static void join_layer(const char *layer, const char *guest, char *out, size_t n) {
    u_copy(out, layer, n);
    u_cat(out, guest, n);
}

/* Host path of a guest path: upper layer if it exists there, else lower. */
static void layer_find(const char *guest, char *out, size_t n) {
    char up[1024];
    join_layer(g_upper, guest, up, sizeof up);
    struct stat st;
    if (s_newfstatat(AT_FDCWD_, up, &st, AT_SYMLINK_NOFOLLOW_) == 0) {
        u_copy(out, up, n);
        return;
    }
    join_layer(g_lower, guest, out, n);
}

/* Resolve symlinks of a guest absolute path inside the layers. Intermediate
 * components are always followed; the final one only when `follow_final`. */
static int resolve_dirs(const char *guest, char *out, size_t n) {
    char cur[512];
    u_copy(cur, guest, sizeof cur);
    for (int depth = 0; depth < 40; depth++) {
        char host[1024];
        layer_find(cur, host, sizeof host);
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

/* Guest absolute path -> guest-canonical path (symlinks resolved). */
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

/* Create the parent directories of `guest` in the upper layer. */
static void mkdirs_upper(const char *guest) {
    char path[512];
    u_copy(path, guest, sizeof path);
    for (char *p = path + 1; *p; p++) {
        if (*p != '/') continue;
        *p = 0;
        char host[1024];
        join_layer(g_upper, path, host, sizeof host);
        s_mkdirat(AT_FDCWD_, host, 0755);     /* EEXIST is fine */
        *p = '/';
    }
}

/* If `guest` is a regular file only in the lower layer, copy it to the upper
 * layer so it can be written. */
static void copy_up(const char *guest) {
    char up[1024], low[1024];
    join_layer(g_upper, guest, up, sizeof up);
    struct stat st;
    if (s_newfstatat(AT_FDCWD_, up, &st, AT_SYMLINK_NOFOLLOW_) == 0) return;
    join_layer(g_lower, guest, low, sizeof low);
    if (s_newfstatat(AT_FDCWD_, low, &st, AT_SYMLINK_NOFOLLOW_) != 0 || !S_ISREG(st.st_mode))
        return;
    long in = s_openat(AT_FDCWD_, low, O_RDONLY | O_CLOEXEC, 0);
    if (in < 0) return;
    mkdirs_upper(guest);
    long out = s_openat(AT_FDCWD_, up, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, st.st_mode & 0777);
    if (out < 0) { s_close((int)in); return; }
    static char buf[65536];
    long off = 0;
    for (;;) {
        long r = s_pread((int)in, buf, sizeof buf, off);
        if (r <= 0) break;
        s_pwrite((int)out, buf, (size_t)r, off);
        off += r;
    }
    s_close((int)in);
    s_close((int)out);
}

/* Host path for a guest path that the kernel will open or read. */
static const char *host_path(const char *p, int follow_final, int write, char *buf, size_t n) {
    if (p[0] != '/') return p;
    char g[512];
    if (guest_realpath(p, g, sizeof g, follow_final) != 0) return NULL;
    if (write) {
        copy_up(g);
        mkdirs_upper(g);
        join_layer(g_upper, g, buf, n);
    } else {
        layer_find(g, buf, n);
    }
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
    layer_find(real, host, sizeof host);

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
    ucontext_t *uc = (ucontext_t *)ctx;
    if (g_debug) {
        u_put("uproot-c: SIGSYS si_code=");
        dbg_hex("", (unsigned long)si->si_code);
        dbg_hex("uproot-c:   syscall=", (unsigned long)si->si_syscall);
#if defined(__x86_64__)
        dbg_hex("uproot-c:   ip=", (unsigned long)uc->uc_mcontext.gregs[REG_RIP]);
#else
        dbg_hex("uproot-c:   pc=", (unsigned long)uc->uc_mcontext.pc);
#endif
    }
    if (si->si_code != SYS_SECCOMP) return;
    if (g_trace) {
        /* Log the syscall, then run it as-is so the guest keeps going. */
        u_put("uproot-c: trace syscall=");
        dbg_hex("", (unsigned long)si->si_syscall);
        if (si->si_syscall == NR_EXECVE || si->si_syscall == NR_EXECVEAT) {
            RET(uc) = -ENOSYS;
            return;
        }
#if defined(__x86_64__)
        if (si->si_syscall == 158) {  /* arch_prctl: changes TLS, skip in trace */
            RET(uc) = 0;
            return;
        }
#endif
        RET(uc) = uproot_sys_raw((long)si->si_syscall, (long)ARG(uc, 0), (long)ARG(uc, 1),
                                 (long)ARG(uc, 2), (long)ARG(uc, 3), (long)ARG(uc, 4),
                                 (long)ARG(uc, 5));
        return;
    }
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
    case NR_OPEN: {
        int w = (ARG(uc, 1) & O_WRITE_MASK) != 0;
        p = host_path(PTR(0), 1, w, buf, sizeof buf);
        FAIL_OR(p ? raw6(NR_OPEN, (long)p, ARG(uc, 1), ARG(uc, 2), 0, 0, 0) : -ENOENT);
        return;
    }
    case NR_STAT:
        p = host_path(PTR(0), 1, 0, buf, sizeof buf);
        FAIL_OR(p ? raw6(NR_NEWFSTATAT, AT_FDCWD_, (long)p, ARG(uc, 1), 0, 0, 0) : -ENOENT);
        return;
    case NR_LSTAT:
        p = host_path(PTR(0), 0, 0, buf, sizeof buf);
        FAIL_OR(p ? raw6(NR_NEWFSTATAT, AT_FDCWD_, (long)p, ARG(uc, 1), AT_SYMLINK_NOFOLLOW_, 0, 0) : -ENOENT);
        return;
    case NR_ACCESS:
        p = host_path(PTR(0), 1, 0, buf, sizeof buf);
        FAIL_OR(p ? raw6(NR_ACCESS, (long)p, ARG(uc, 1), 0, 0, 0, 0) : -ENOENT);
        return;
    case NR_READLINK:
        p = host_path(PTR(0), 0, 0, buf, sizeof buf);
        FAIL_OR(p ? raw6(NR_READLINK, (long)p, ARG(uc, 1), ARG(uc, 2), 0, 0, 0) : -ENOENT);
        return;
#endif
    case NR_OPENAT: {
        int w = (ARG(uc, 2) & O_WRITE_MASK) != 0;
        p = host_path(PTR(1), 1, w, buf, sizeof buf);
        FAIL_OR(p ? raw6(NR_OPENAT, ARG(uc, 0), (long)p, ARG(uc, 2), ARG(uc, 3), 0, 0) : -ENOENT);
        return;
    }
    case NR_NEWFSTATAT:
        p = host_path(PTR(1), !(ARG(uc, 3) & AT_SYMLINK_NOFOLLOW_), 0, buf, sizeof buf);
        FAIL_OR(p ? raw6(NR_NEWFSTATAT, ARG(uc, 0), (long)p, ARG(uc, 2), ARG(uc, 3), 0, 0) : -ENOENT);
        return;
    case NR_FACCESSAT:
    case 439:
        p = host_path(PTR(1), 1, 0, buf, sizeof buf);
        FAIL_OR(p ? raw6(nr, ARG(uc, 0), (long)p, ARG(uc, 2), ARG(uc, 3), 0, 0) : -ENOENT);
        return;
    case NR_READLINKAT:
        p = host_path(PTR(1), 0, 0, buf, sizeof buf);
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
    size_t nt = NTRAPS_ARCH;
    uint64_t page = (uint64_t)(uintptr_t)uproot_sys_page;
    uint32_t hi = (uint32_t)(page >> 32), lo = (uint32_t)(page & 0xfffff000u);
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
    if (g_trace) {
        /* Trace mode: every guest syscall traps, so the handler can log it. */
        STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
        goto load;
    }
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
load: ;
#undef STMT
#undef JUMP
    struct sock_fprog prog = { .len = (unsigned short)i, .filter = f };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
    return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog);
}

static int install_handler(void) {
    static char altstack_mem[256 * 1024];
    int use_alt = getenv("UPROOT_NOALTSTACK") == NULL;   /* experiment switch */
    if (use_alt) {
        stack_t ss = { .ss_sp = altstack_mem, .ss_size = sizeof altstack_mem, .ss_flags = 0 };
        if (sigaltstack(&ss, NULL) != 0) return -1;
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_sigsys;
    sa.sa_flags = SA_SIGINFO | (use_alt ? SA_ONSTACK : 0);
    sigemptyset(&sa.sa_mask);
    return sigaction(SIGSYS, &sa, NULL);
}

/* Entry point for the Rust binary (and the standalone build). Runs the guest
 * program argv[0] (a guest path) with the rest of argv, under the layers
 * `lower` (read-only base) and `upper` (writable). Does not return on success.
 * Returns -1 if the runtime could not start. */
int uproot_c_run(const char *lower, const char *upper, char *const argv[], char *const envp[]) {
    if (!lower || !upper || !argv || !argv[0]) return -1;
    g_lower = lower;
    g_upper = upper;
    elfexec_root = lower;
    g_debug = getenv("UPROOT_DEBUG") != NULL;
    g_trace = getenv("UPROOT_TRACE") != NULL;
    if (install_handler() != 0) return -1;
    if (g_debug) {
        /* Confirm the handler is registered before the filter is installed. */
        struct sigaction cur;
        memset(&cur, 0, sizeof cur);
        sigaction(SIGSYS, NULL, &cur);
        dbg_hex("uproot-c: SIGSYS handler=", (unsigned long)(uintptr_t)cur.sa_sigaction);
        dbg_hex("uproot-c: exempt page=", (unsigned long)(uintptr_t)uproot_sys_page);
    }
    if (g_trace) {
        if (install_filter() != 0) return -1;
        u_put("uproot-c: trace mode: every guest syscall is logged before it runs\n");
    } else if (getenv("UPROOT_NOFILTER")) {
        if (g_debug) u_put("uproot-c: UPROOT_NOFILTER set, filter skipped\n");
    } else {
        if (install_filter() != 0) return -1;
        if (g_debug) u_put("uproot-c: seccomp filter installed\n");
    }

    char real[512], host[1024];
    if (guest_realpath(argv[0], real, sizeof real, 1) != 0) return -1;
    layer_find(real, host, sizeof host);
    elfexec_image_t img;
    if (elfexec_prepare(host, argv, envp, &img) < 0) return -1;
    if (g_debug) {
        dbg_hex("uproot-c: jump entry=", (unsigned long)img.entry);
        dbg_hex("uproot-c: jump sp=", (unsigned long)img.sp);
    }
    elfexec_jump(&img);
    return -1;   /* unreachable */
}

#ifdef UPROOT_C_STANDALONE
extern char **environ;
int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: UPROOT_LOWER=DIR [UPROOT_UPPER=DIR] %s GUEST_PROGRAM ARGS...\n", argv[0]); return 2; }
    const char *lower = getenv("UPROOT_LOWER");
    const char *upper = getenv("UPROOT_UPPER");
    if (!lower) { fprintf(stderr, "set UPROOT_LOWER\n"); return 2; }
    if (!upper) upper = "/tmp/uproot-upper";
    mkdir(upper, 0755);
    int rc = uproot_c_run(lower, upper, argv + 1, environ);
    fprintf(stderr, "uproot-c: could not start (%d)\n", rc);
    return 1;
}
#endif
