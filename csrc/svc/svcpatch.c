/* SVC patching (aarch64): every `svc #0` in a guest's executable segments is
 * replaced by a branch to a per-site trampoline. The trampoline loads the
 * return address and the bridge address, and jumps to the shared bridge. The
 * bridge saves x0-x30, calls uproot_dispatch() with a pointer to the saved
 * registers, restores them with the result in x0, and returns after the svc.
 * No seccomp filter is involved: the guest's syscalls never reach the kernel
 * unless the dispatcher forwards them. */
#include "elfexec.h"
#include "sys.h"
#include <elf.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

int svc_patch_image(const char *path, uint64_t base);
long uproot_clone_thread(long flags, long newsp, long ptid, long tls, long ctid);
static int canon_guest(const char *guest, int follow, char *out, size_t n);
static const char *xlate_f(const char *guest, int follow, int write, char *buf, size_t n);

#include <stdarg.h>

/* ---- debug logging. UPROOT_SVC_DEBUG selects the level (any non-number = 1):
 *   1  every system call (name, pid/tid, args, result), exec, clone, signals, init
 *   2  path translations, symlink steps, views, opens
 *   3  patching: each executable region and its svc sites, mmap decisions */
static int g_dbg = 0;

static void lg(int lvl, const char *fmt, ...) {
    if (g_dbg < lvl) return;
    char b[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b, sizeof b, fmt, ap);
    va_end(ap);
    if (n > 0) s_write(2, b, (size_t)(n < (int)sizeof b ? n : (int)sizeof b - 1));
}

static int dbg_level_from_env(void) {
    const char *v = getenv("UPROOT_SVC_DEBUG");
    if (!v || !*v) return 0;
    int n = 0, digits = 1;
    for (const char *p = v; *p; p++) {
        if (*p < '0' || *p > '9') { digits = 0; break; }
        n = n * 10 + (*p - '0');
    }
    if (!digits) return 1;
    return n > 3 ? 3 : n;
}

static const struct { long nr; const char *name; } g_sysnames[] = {
    {17,"getcwd"},{19,"eventfd2"},{23,"dup"},{24,"dup3"},{25,"fcntl"},{29,"ioctl"},
    {35,"unlinkat"},{38,"renameat"},{43,"statfs"},{44,"fstatfs"},{46,"ftruncate"},
    {48,"faccessat"},{49,"chdir"},{56,"openat"},{57,"close"},{59,"pipe2"},{61,"getdents64"},
    {62,"lseek"},{63,"read"},{64,"write"},{65,"readv"},{66,"writev"},{67,"pread64"},
    {68,"pwrite64"},{72,"pselect6"},{73,"ppoll"},{78,"readlinkat"},{79,"newfstatat"},
    {80,"fstat"},{82,"fsync"},{83,"fdatasync"},{93,"exit"},{94,"exit_group"},
    {96,"set_tid_address"},{98,"futex"},{99,"set_robust_list"},{101,"nanosleep"},
    {102,"getitimer"},{103,"setitimer"},{113,"clock_gettime"},{114,"clock_getres"},
    {115,"clock_nanosleep"},{122,"sched_setaffinity"},{123,"sched_getaffinity"},
    {124,"sched_yield"},{129,"kill"},{132,"sigaltstack"},{133,"rt_sigsuspend"},
    {134,"rt_sigaction"},{135,"rt_sigprocmask"},{136,"rt_sigpending"},
    {137,"rt_sigtimedwait"},{139,"rt_sigreturn"},{144,"setgid"},{146,"setuid"},
    {153,"times"},{154,"setpgid"},{155,"getpgid"},{156,"getsid"},{157,"setsid"},
    {158,"getgroups"},{159,"setgroups"},{160,"uname"},{165,"getrusage"},{166,"umask"},
    {172,"getpid"},{173,"getppid"},{174,"getuid"},{175,"geteuid"},{176,"getgid"},
    {177,"getegid"},{178,"gettid"},{179,"sysinfo"},{214,"brk"},{215,"munmap"},
    {216,"mremap"},{220,"clone"},{221,"execve"},{222,"mmap"},{226,"mprotect"},
    {228,"mlock"},{229,"munlock"},{232,"mincore"},{233,"madvise"},{260,"wait4"},
    {261,"prlimit64"},{276,"renameat2"},{278,"getrandom"},{281,"execveat"},
    {283,"membarrier"},{291,"statx"},{439,"faccessat2"},
};

static const char *sysname(long nr) {
    for (size_t i = 0; i < sizeof g_sysnames / sizeof g_sysnames[0]; i++)
        if (g_sysnames[i].nr == nr) return g_sysnames[i].name;
    return "?";
}

#define SVC0   0xd4000001u
#define TRAMP  48u                  /* bytes per trampoline */

extern void uproot_bridge(void);

/* Emit a 64-bit constant into register `rd` with movz/movk (4 instructions). */
static uint32_t *emit_imm64(uint32_t *p, unsigned rd, uint64_t v) {
    *p++ = 0xd2800000u | ((uint32_t)(v & 0xffff) << 5) | rd;                /* movz */
    for (unsigned hw = 1; hw < 4; hw++) {
        uint64_t part = (v >> (16 * hw)) & 0xffff;
        *p++ = 0xf2800000u | (hw << 21) | ((uint32_t)part << 5) | rd;       /* movk */
    }
    return p;
}

/* Patch every svc in [lo, hi). Returns the number of sites patched, or -1. */
static int patch_range(uint64_t lo, uint64_t hi, uint64_t hint_end) {
    /* Count sites first so one trampoline area holds them all. */
    size_t nsites = 0;
    for (uint64_t a = lo; a + 4 <= hi; a += 4)
        if (*(volatile uint32_t *)a == SVC0) nsites++;
    if (nsites == 0) return 0;

    size_t area = (nsites * TRAMP + 4095) & ~4095UL;
    /* Trampolines must sit within +-128 MB of every site: place them just past
     * the program's last segment (MAP_FIXED_NOREPLACE keeps it from clobbering). */
    uint64_t hint = (hint_end + 0xfffUL) & ~0xfffUL;
    long m = s_mmap((void *)hint, area, PROT_READ | PROT_WRITE | PROT_EXEC,
                    MAP_PRIVATE | MAP_ANONYMOUS | 0x100000 /* MAP_FIXED_NOREPLACE */, -1, 0);
    if (m < 0 && m > -4096)   /* hint taken: any address, range is checked per site */
        m = s_mmap(NULL, area, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m < 0 && m > -4096) return -1;
    uint8_t *tbase = (uint8_t *)m;

    size_t k = 0;
    for (uint64_t a = lo; a + 4 <= hi; a += 4) {
        if (*(volatile uint32_t *)a != SVC0) continue;
        uint64_t t = (uint64_t)(uintptr_t)tbase + k * TRAMP;
        int64_t off = (int64_t)(t - a);
        if (off > (1 << 27) - 4 || off < -(1 << 27)) return -1;   /* b range: +-128 MB */

        /* Trampoline: x17 = return address (site + 4), x16 = bridge, br x16. */
        uint32_t *p = (uint32_t *)(tbase + k * TRAMP);
        p = emit_imm64(p, 17, a + 4);
        p = emit_imm64(p, 16, (uint64_t)(uintptr_t)uproot_bridge);
        *p++ = 0xd61f0200u;                                       /* br x16 */

        /* Site: svc -> b trampoline. Make the page writable for the write. */
        uint64_t page = a & ~0xfffUL;
        if (s_mprotect((void *)page, 4096, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) return -1;
        *(volatile uint32_t *)a = 0x14000000u | ((uint32_t)(off >> 2) & 0x3ffffffu);
        if (s_mprotect((void *)page, 4096, PROT_READ | PROT_EXEC) != 0) return -1;
        k++;
    }
    lg(3, "[patch] region [%#lx,%#lx) svc sites=%d trampolines at %#lx\n", (unsigned long)lo,
       (unsigned long)hi, (int)nsites, (unsigned long)(uintptr_t)tbase);
    return (int)nsites;
}

/* Patch the executable PT_LOAD segments of the loaded ELF file at `path`. */
int svc_patch_image(const char *path, uint64_t base) {
    long fdl = s_openat(-100, path, O_RDONLY | O_CLOEXEC, 0);
    if (fdl < 0) return -1;
    int fd = (int)fdl;
    Elf64_Ehdr eh;
    if (s_pread(fd, &eh, sizeof eh, 0) != (long)sizeof eh) { s_close(fd); return -1; }
    int total = 0;
    for (int i = 0; i < eh.e_phnum; i++) {
        Elf64_Phdr ph;
        if (s_pread(fd, &ph, sizeof ph, (long)(eh.e_phoff + i * sizeof ph)) != (long)sizeof ph) break;
        if (ph.p_type != PT_LOAD || !(ph.p_flags & PF_X)) continue;
        uint64_t lo = base + ph.p_vaddr;
        uint64_t hi = lo + ph.p_memsz;
        int n = patch_range(lo & ~3ULL, hi, hi);
        if (n < 0) { s_close(fd); return -1; }
        total += n;
    }
    s_close(fd);
    return total;
}

/* Dispatcher. regs[0..5] = arguments, regs[8] = syscall number, result -> regs[0].
 * One table: each entry is either a pass-through to the kernel (shared address
 * space, so memory and fd calls are valid as-is), a path call that is translated
 * into the root first, or an emulated answer. Unknown calls return -ENOSYS. */
#define ENOSYS_   38
#define ENOMEM_   12

/* ---- thread lock: serialises handlers that use shared buffers. Calls that can
 * block (wait4, futex, read on a pipe...) are not locked, so they cannot deadlock. */
static volatile int g_lock;
static void dlock(void)   { while (__sync_lock_test_and_set(&g_lock, 1)) { } }
static void dunlock(void) { __sync_lock_release(&g_lock); }

/* Guest directory behind each open descriptor (set when a directory is opened).
 * Used to resolve openat(dirfd, "name") inside that directory. */
#define MAXFD 256
static char g_fdpath[MAXFD][512];
static unsigned char g_fdset[MAXFD];

static void fd_set_path(long fd, const char *canon) {
    if (fd < 0 || fd >= MAXFD) return;
    snprintf(g_fdpath[fd], sizeof g_fdpath[fd], "%s", canon);
    g_fdset[fd] = 1;
}
static void fd_clear(long fd) {
    if (fd >= 0 && fd < MAXFD) g_fdset[fd] = 0;
}

/* ---- guest working directory (a guest absolute path). */
static char g_cwd[1024] = "/";

/* A relative path is resolved against the guest cwd when dirfd is AT_FDCWD.
 * Other relative paths are passed through unchanged. */
static const char *abs_arg(long dfd, const char *p, char *out, size_t n) {
    if (p[0] == '/') return p;
    const char *base = NULL;
    if (dfd == -100) base = g_cwd;
    else if (dfd >= 0 && dfd < MAXFD && g_fdset[dfd]) base = g_fdpath[dfd];
    if (!base) return p;                         /* unknown dirfd: pass through */
    if (strcmp(base, "/") == 0) snprintf(out, n, "/%s", p);
    else snprintf(out, n, "%s/%s", base, p);
    return out;
}

static char g_root[1024];
static char g_upper[1024];


static uint64_t pass(uint64_t *r) {
    return (uint64_t)uproot_sys_raw((long)r[8], (long)r[0], (long)r[1], (long)r[2],
                                    (long)r[3], (long)r[4], (long)r[5]);
}


/* Merged directory listings. A directory opened for reading is replaced by a
 * view: a temporary directory in the upper layer holding one placeholder entry
 * per name in the union of both layers (whiteouts removed). The guest reads the
 * view's names; file contents still come from the real paths. */
#if defined(__aarch64__)
#define UP_O_DIRECTORY 040000
#else
#define UP_O_DIRECTORY 0200000
#endif
#define DT_DIR_  4
#define DT_LNK_  10
#define MAXNAMES 4096

static char g_names[MAXNAMES][256];
static unsigned char g_types[MAXNAMES];
static int g_nnames;
static char g_hidden[MAXNAMES][256];
static int g_nhidden;
static uint64_t g_view_seq;
/* Open view descriptors: a view is removed when its descriptor is closed (or
 * when the process that opened it exits). Threads each keep their own views. */
#define MAXVIEWFD 64
static struct { int fd; long owner; char path[1400]; } g_vfd[MAXVIEWFD];

/* Remove a view directory and its placeholder entries. */
static void remove_view(const char *view) {
    static char names[MAXNAMES][256];
    static unsigned char types[MAXNAMES];
    int n = 0;
    long fd = s_openat(-100, view, UP_O_DIRECTORY | 02000000, 0);
    if (fd < 0) return;
    static char buf[8192];
    for (;;) {
        long got = uproot_sys_raw(61, fd, (long)buf, sizeof buf, 0, 0, 0);
        if (got <= 0) break;
        long off = 0;
        while (off < got) {
            uint16_t reclen; memcpy(&reclen, buf + off + 16, sizeof reclen);
            const char *name = buf + off + 19;
            if (strcmp(name, ".") && strcmp(name, "..") && n < MAXNAMES) {
                snprintf(names[n], 256, "%s", name);
                types[n] = (unsigned char)buf[off + 18];
                n++;
            }
            off += reclen;
        }
    }
    s_close((int)fd);
    long dfd = s_openat(-100, view, UP_O_DIRECTORY | 02000000, 0);
    if (dfd < 0) return;
    for (int i = 0; i < n; i++)
        uproot_sys_raw(35, dfd, (long)names[i], types[i] == DT_DIR_ ? 0x200 : 0, 0, 0, 0);
    s_close((int)dfd);
    uproot_sys_raw(35, -100, (long)view, 0x200, 0, 0, 0);        /* rmdir the view */
}

static int name_seen(const char *name) {
    for (int i = 0; i < g_nnames; i++) if (strcmp(g_names[i], name) == 0) return 1;
    return 0;
}
static int name_hidden(const char *name) {
    for (int i = 0; i < g_nhidden; i++) if (strcmp(g_hidden[i], name) == 0) return 1;
    return 0;
}

/* Read one host directory with raw getdents64 (no libc: runs in guest context). */
static void list_host_dir(const char *host, int upper) {
    long fd = s_openat(-100, host, UP_O_DIRECTORY | 02000000, 0);   /* O_RDONLY|O_DIRECTORY|O_CLOEXEC */
    if (fd < 0) return;
    static char buf[8192];
    for (;;) {
        long n = uproot_sys_raw(61, fd, (long)buf, sizeof buf, 0, 0, 0);   /* getdents64 */
        if (n <= 0) break;
        long off = 0;
        while (off < n) {
            uint16_t reclen; unsigned char type;
            memcpy(&reclen, buf + off + 16, sizeof reclen);
            type = (unsigned char)buf[off + 18];
            const char *name = buf + off + 19;
            if (strcmp(name, ".") != 0 && strcmp(name, "..") != 0 &&
                strcmp(name, ".uproot-views") != 0) {
                if (strncmp(name, ".wh.", 4) == 0) {
                    if (upper && g_nhidden < MAXNAMES) {
                        snprintf(g_hidden[g_nhidden++], 256, "%s", name + 4);
                    }
                } else if (!name_seen(name) && g_nnames < MAXNAMES) {
                    if (!upper && name_hidden(name)) { /* deleted in the upper layer */ }
                    else {
                        snprintf(g_names[g_nnames], 256, "%s", name);
                        g_types[g_nnames] = type;
                        g_nnames++;
                    }
                }
            }
            off += reclen;
        }
    }
    s_close((int)fd);
}

/* Build the view for a guest directory. Returns 0 and the view's host path. */
static int make_view(const char *canon, char *view, size_t vn) {

    g_nnames = 0;
    g_nhidden = 0;
    char up[1400], low[1400];
    snprintf(up, sizeof up, "%s%s", g_upper, canon);
    snprintf(low, sizeof low, "%s%s", g_root, canon);
    list_host_dir(up, 1);     /* upper first: its names win, its whiteouts hide root names */
    list_host_dir(low, 0);
    lg(2, "[view] %s: %d entries (upper+root, whiteouts applied)\n", canon, g_nnames);
    snprintf(view, vn, "%s/.uproot-views", g_upper);
    s_mkdirat(-100, view, 0755);

    long pid = uproot_sys_raw(172, 0, 0, 0, 0, 0, 0);            /* getpid: unique per process */
    snprintf(view, vn, "%s/.uproot-views/p%ld-v%llu", g_upper, pid, (unsigned long long)(++g_view_seq));
    if (s_mkdirat(-100, view, 0755) != 0) return -1;

    for (int i = 0; i < g_nnames; i++) {
        char p[1600];
        snprintf(p, sizeof p, "%s/%s", view, g_names[i]);
        if (g_types[i] == DT_DIR_) s_mkdirat(-100, p, 0755);
        else if (g_types[i] == DT_LNK_) uproot_sys_raw(36, (long)"-", -100, (long)p, 0, 0, 0); /* symlinkat(target, dfd, path) */
        else { long fd = s_openat(-100, p, 0100 | 01, 0644); if (fd >= 0) s_close((int)fd); }
    }
    return 0;
}

static uint64_t do_openat(uint64_t *r) {
    char buf[1400], view[1600], ab[1200];
    int write = (r[2] & (01 | 02 | 0100 | 01000 | 02000)) != 0;   /* any write-class flag */
    const char *gp = abs_arg((long)r[0], (const char *)(uintptr_t)r[1], ab, sizeof ab);
    const char *p = xlate_f(gp, 1, write, buf, sizeof buf);
    if (!p) return (uint64_t)(-2);
    int is_view = 0;
    char dircanon[512] = "";
    if (!write && gp[0] == '/') {
        struct stat st;
        char canon[512];
        if (s_newfstatat(-100, p, &st, 0) == 0 && S_ISDIR(st.st_mode) &&
            canon_guest(gp, 1, canon, sizeof canon) == 0) {
            snprintf(dircanon, sizeof dircanon, "%s", canon);
            if (make_view(canon, view, sizeof view) == 0) {
                p = view;
                is_view = 1;
            }
        }
    }
    long fd = uproot_sys_raw(56, (long)r[0], (long)p, (long)r[2], (long)r[3], 0, 0);
    lg(2, "[open] %s flags=%#lx -> fd=%ld host=%s%s\n", gp, (unsigned long)r[2], fd, p,
       is_view ? " (view)" : "");
    if (fd >= 0 && dircanon[0]) fd_set_path(fd, dircanon);
    if (is_view && fd >= 0) {
        for (int i = 0; i < MAXVIEWFD; i++) {
            if (g_vfd[i].owner == 0) {                          /* free slot */
                g_vfd[i].fd = (int)fd;
                g_vfd[i].owner = uproot_sys_raw(172, 0, 0, 0, 0, 0, 0);
                snprintf(g_vfd[i].path, sizeof g_vfd[i].path, "%s", view);
                break;
            }
        }
    }
    return (uint64_t)fd;
}
static uint64_t do_faccessat(uint64_t *r) {
    char buf[1400], ab[1200];
    const char *p = xlate_f(abs_arg((long)r[0], (const char *)(uintptr_t)r[1], ab, sizeof ab), 1, 0, buf, sizeof buf);
    if (!p) return (uint64_t)(-2);
    return (uint64_t)uproot_sys_raw(48, (long)r[0], (long)p, (long)r[2], 0, 0, 0);
}
static uint64_t do_newfstatat(uint64_t *r) {
    char buf[1400], ab[1200];
    int follow = !((long)r[3] & 0x100);
    const char *p = xlate_f(abs_arg((long)r[0], (const char *)(uintptr_t)r[1], ab, sizeof ab), follow, 0, buf, sizeof buf);
    if (!p) return (uint64_t)(-2);
    return (uint64_t)uproot_sys_raw(79, (long)r[0], (long)p, (long)r[2], (long)r[3], 0, 0);
}
static uint64_t do_readlinkat(uint64_t *r) {
    char buf[1400], ab[1200];
    const char *p = xlate_f(abs_arg((long)r[0], (const char *)(uintptr_t)r[1], ab, sizeof ab), 0, 0, buf, sizeof buf);
    if (!p) return (uint64_t)(-2);
    return (uint64_t)uproot_sys_raw(78, (long)r[0], (long)p, (long)r[2], (long)r[3], 0, 0);
}
/* Libraries (libc.so and others) are mapped by the dynamic loader after it has
 * started. Whenever a region becomes executable (mmap or mprotect with PROT_EXEC),
 * patch its svc sites too. Already-patched sites are not svc, so this is idempotent. */
#define PROT_EXEC_ 4
static void patch_exec_region(uint64_t addr, uint64_t len) {
    if (len == 0) return;
    (void)patch_range(addr & ~3ULL, addr + len, addr + len);
}
static uint64_t do_mmap(uint64_t *r) {
    long ret = uproot_sys_raw(222, (long)r[0], (long)r[1], (long)r[2], (long)r[3], (long)r[4], (long)r[5]);
    if (ret <= 0 || !((long)r[2] & PROT_EXEC_)) return (uint64_t)ret;
    uint64_t len = r[1];
    if ((long)r[4] >= 0) {
        /* File mapping: never scan past the end of the file (that faults with SIGBUS). */
        struct stat st;
        if (uproot_sys_raw(79, (long)r[4], (long)"", (long)&st, 0x1000 /* AT_EMPTY_PATH */, 0, 0) != 0)
            return (uint64_t)ret;
        int64_t avail = (int64_t)st.st_size - (int64_t)r[5];
        if (avail <= 0) return (uint64_t)ret;
        uint64_t cap = ((uint64_t)avail + 0xfffULL) & ~0xfffULL;
        if (len > cap) len = cap;
    }
    lg(3, "[mmap] exec region at %#lx len=%#lx fd=%ld\n", (unsigned long)ret, (unsigned long)len, (long)r[4]);
    patch_exec_region((uint64_t)ret, len);
    return (uint64_t)ret;
}
static uint64_t do_brk(uint64_t *r) {
    (void)r;
    return (uint64_t)(-ENOMEM_);    /* glibc falls back to mmap */
}
/* Remove the views this process still has open (called on exit). */
static void drop_my_views(void) {
    long mypid = uproot_sys_raw(172, 0, 0, 0, 0, 0, 0);
    for (int i = 0; i < MAXVIEWFD; i++) {
        if (g_vfd[i].owner == mypid) {
            remove_view(g_vfd[i].path);
            g_vfd[i].owner = 0;
        }
    }
}

/* close: a view descriptor takes its view with it. */
static uint64_t do_close(uint64_t *r) {
    long mypid = uproot_sys_raw(172, 0, 0, 0, 0, 0, 0);
    int fd = (int)r[0];
    long ret = uproot_sys_raw(57, fd, 0, 0, 0, 0, 0);
    if (ret == 0) fd_clear(fd);
    for (int i = 0; i < MAXVIEWFD; i++) {
        if (g_vfd[i].owner == mypid && g_vfd[i].fd == fd) {
            remove_view(g_vfd[i].path);
            g_vfd[i].owner = 0;
            break;
        }
    }
    return (uint64_t)ret;
}

static uint64_t do_dup(uint64_t *r) {
    long ret = uproot_sys_raw(23, (long)r[0], 0, 0, 0, 0, 0);
    if (ret >= 0 && r[0] < MAXFD && g_fdset[r[0]]) fd_set_path(ret, g_fdpath[r[0]]);
    return (uint64_t)ret;
}
static uint64_t do_dup3(uint64_t *r) {
    long ret = uproot_sys_raw(24, (long)r[0], (long)r[1], (long)r[2], 0, 0, 0);
    if (ret >= 0) {
        fd_clear(ret);
        if (r[0] < MAXFD && g_fdset[r[0]]) fd_set_path(ret, g_fdpath[r[0]]);
    }
    return (uint64_t)ret;
}

static uint64_t do_exit(uint64_t *r) {
    drop_my_views();
    s_exit((int)r[0]);
    return 0;
}
static uint64_t do_enosys(uint64_t *r) {
    (void)r;
    return (uint64_t)(-ENOSYS_);
}

#define CLONE_VM_       0x00000100ULL
#define CLONE_VFORK_    0x00004000ULL
#define CLONE_THREAD_   0x00010000ULL

/* Layers: reads look in the upper layer first, then the root; writes always
 * go to the upper layer (copy-up of a root file first). Paths are guest-
 * absolute; the root and upper are host directories. */
/* Host path of a guest path in whichever layer holds it (upper first). */
/* Whiteout marker for a guest path: <upper dir>/.wh.<name>. */
static long s_unlinkat(int dfd, const char *p, int flags) {
    return uproot_sys_raw(35, dfd, (long)p, flags, 0, 0, 0);
}

static void wh_host(const char *guest, char *out, size_t n) {
    char dir[512], base[256];
    const char *slash = strrchr(guest, '/');
    size_t dl = (size_t)(slash - guest);
    if (dl == 0) snprintf(dir, sizeof dir, "/"); else { memcpy(dir, guest, dl); dir[dl] = 0; }
    snprintf(base, sizeof base, "%s", slash + 1);
    snprintf(out, n, "%s%s/.wh.%s", g_upper, strcmp(dir, "/") == 0 ? "" : dir, base);
}

static void layer_host(const char *guest, char *out, size_t n) {
    char up[1400], wh[1400];
    struct stat st;
    snprintf(up, sizeof up, "%s%s", g_upper, guest);
    if (s_newfstatat(-100, up, &st, 0x100) == 0) { snprintf(out, n, "%s", up); return; }
    wh_host(guest, wh, sizeof wh);
    if (s_newfstatat(-100, wh, &st, 0x100) == 0) { snprintf(out, n, "%s", up); return; }  /* deleted: absent */
    snprintf(out, n, "%s%s", g_root, guest);
}

/* Guest-canonical path with symlinks resolved through the layers. With
 * follow == 0 only the parent directory is resolved; the last component stays. */
static int canon_guest(const char *guest, int follow, char *out, size_t n) {
    char cur[512];
    if (!follow) {
        const char *slash = strrchr(guest, '/');
        if (!slash) return -1;
        char dir[512], base[256];
        size_t dl = (size_t)(slash - guest);
        if (dl == 0) snprintf(dir, sizeof dir, "/");
        else { memcpy(dir, guest, dl); dir[dl] = 0; }
        snprintf(base, sizeof base, "%s", slash + 1);
        char rdir[512];
        if (canon_guest(dir, 1, rdir, sizeof rdir) != 0) return -1;
        if (strcmp(rdir, "/") == 0) snprintf(out, n, "/%s", base);
        else snprintf(out, n, "%s/%s", rdir, base);
        return 0;
    }
    snprintf(cur, sizeof cur, "%s", guest);
    for (int depth = 0; depth < 40; depth++) {
        char host[1400];
        layer_host(cur, host, sizeof host);
        struct stat st;
        if (s_newfstatat(-100, host, &st, 0x100) != 0 || !S_ISLNK(st.st_mode)) {
            snprintf(out, n, "%s", cur);
            return 0;
        }
        char target[512];
        long r = s_readlinkat(-100, host, target, sizeof target - 1);
        if (r <= 0) return -1;
        target[r] = 0;
        lg(2, "[link] %s -> %s\n", cur, target);
        char next[512];
        if (target[0] == '/') snprintf(next, sizeof next, "%s", target);
        else {
            char *slash = strrchr(cur, '/');
            size_t dl = slash ? (size_t)(slash - cur) : 0;
            snprintf(next, sizeof next, "%.*s/%s", (int)dl, cur, target);
        }
        snprintf(cur, sizeof cur, "%s", next);
    }
    return -1;
}

/* Create the parent directories of `guest` in the upper layer. */
static void mkdirs_upper(const char *guest) {
    char path[512];
    snprintf(path, sizeof path, "%s", guest);
    for (char *p = path + 1; *p; p++) {
        if (*p != '/') continue;
        *p = 0;
        char host[1400];
        snprintf(host, sizeof host, "%s%s", g_upper, path);
        s_mkdirat(-100, host, 0755);          /* EEXIST is fine */
        *p = '/';
    }
}

/* Copy a regular file from the root to the upper layer before it is written. */
static void copy_up(const char *guest) {
    char up[1400], low[1400];
    snprintf(up, sizeof up, "%s%s", g_upper, guest);
    struct stat st;
    if (s_newfstatat(-100, up, &st, 0x100) == 0) return;          /* already there */
    snprintf(low, sizeof low, "%s%s", g_root, guest);
    if (s_newfstatat(-100, low, &st, 0x100) != 0 || !S_ISREG(st.st_mode)) return;
    long in = s_openat(-100, low, 0 /* O_RDONLY */, 0);
    if (in < 0) return;
    mkdirs_upper(guest);
    long out = s_openat(-100, up, 01 | 0100 | 01000, st.st_mode & 0777);  /* O_WRONLY|O_CREAT|O_TRUNC */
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

/* Host path a path call should use. write != 0 copies the file up and returns
 * the upper path; otherwise the layer that holds the file. Relative paths are
 * passed through (the kernel resolves them). */
static const char *xlate_f(const char *guest, int follow, int write, char *buf, size_t n) {
    if (guest[0] != '/') return guest;
    char canon[512];
    if (canon_guest(guest, follow, canon, sizeof canon) != 0) return NULL;
    if (write) {
        copy_up(canon);
        mkdirs_upper(canon);
        char wh[1400];
        wh_host(canon, wh, sizeof wh);
        s_unlinkat(-100, wh, 0);                       /* recreated: drop any whiteout */
        snprintf(buf, n, "%s%s", g_upper, canon);
    } else {
        layer_host(canon, buf, n);
    }
    lg(2, "[path] %s (follow=%d write=%d) -> %s\n", guest, follow, write, buf);
    return buf;
}

/* Host path of an executable guest path (symlinks followed through the layers). */
static const char *exec_host(const char *guest, char *buf, size_t n) {
    char canon[512];
    if (canon_guest(guest, 1, canon, sizeof canon) != 0) return NULL;
    layer_host(canon, buf, n);
    return buf;
}

/* Load a guest program into this process and patch its svc sites. Returns 0
 * on success; the caller then jumps to img. */
static int load_program(const char *guest_path, char *const argv[], char *const envp[],
                        elfexec_image_t *img) {
    char host[1200];
    if (!exec_host(guest_path, host, sizeof host)) return -1;
    if (elfexec_prepare(host, argv, envp, img) < 0) return -1;
    if (svc_patch_image(host, img->base) < 0) return -1;
    if (img->interp_base) {
        char ipath[1200];
        snprintf(ipath, sizeof ipath, "%s%s", g_root, elfexec_interp_name);
        if (svc_patch_image(ipath, img->interp_base) < 0) return -1;
    }
    return 0;
}

/* As execve does: caught handlers return to SIG_DFL, ignored signals stay
 * ignored. The old program's handlers point into memory the new image does
 * not own, so they must not survive the exec. */
static void reset_guest_signals(void) {
    static const uint64_t dfl[4] = {0, 0, 0, 0};
    for (int sig = 1; sig <= 64; sig++) {
        if (sig == 9 || sig == 19) continue;                 /* SIGKILL, SIGSTOP */
        uint64_t old[4] = {0, 0, 0, 0};
        if (uproot_sys_raw(134, sig, 0, (long)old, 8, 0, 0) != 0) continue;
        if (old[0] == 0 || old[0] == 1) continue;             /* SIG_DFL or SIG_IGN */
        uproot_sys_raw(134, sig, (long)dfl, 0, 8, 0, 0);
    }
}

/* execve: replace the program in this process. Only returns on failure. */
static uint64_t do_execve(const char *guest, char **argv, char **envp) {
    elfexec_image_t img;
    lg(1, "[exec] %s argv0=%s\n", guest, (argv && argv[0]) ? argv[0] : "(none)");
    dunlock();                                  /* the dispatcher's lock; released before the jump */
    reset_guest_signals();
    if (load_program(guest, argv, envp, &img) < 0) {
        lg(1, "[exec] failed: %s\n", guest);
        return (uint64_t)(-2);   /* -ENOENT */
    }
    elfexec_jump(&img);
    return 0;   /* unreachable */
}
static uint64_t do_execve_r(uint64_t *r) {
    char ab[1200];
    const char *p = abs_arg(-100, (const char *)(uintptr_t)r[0], ab, sizeof ab);
    return do_execve(p, (char **)(uintptr_t)r[1], (char **)(uintptr_t)r[2]);
}
static uint64_t do_execveat_r(uint64_t *r) {
    char ab[1200];
    const char *p = abs_arg((long)r[0], (const char *)(uintptr_t)r[1], ab, sizeof ab);
    if (p[0] != '/') return (uint64_t)(-2);       /* relative to a dirfd: not supported */
    return do_execve(p, (char **)(uintptr_t)r[2], (char **)(uintptr_t)r[3]);
}

/* clone: fork semantics. CLONE_VM/CLONE_VFORK are dropped so the child is a
 * copy; the parent is never blocked waiting for an exec the kernel can't see.
 * Threads (CLONE_THREAD) are not supported yet. */
static uint64_t do_clone(uint64_t *r) {
    uint64_t flags = r[0];
    if (flags & CLONE_THREAD_) {
        /* A thread shares memory. It needs its own stack, and a copy of this
         * call's saved registers on that stack; uproot_clone_thread restores them. */
        uint64_t cs = r[1];
        if (!cs) return (uint64_t)(-22);                   /* -EINVAL: needs a stack */
        uint64_t fb = (cs - 256) & ~0xfULL;
        memcpy((void *)(uintptr_t)fb, r, 256);
        return (uint64_t)uproot_clone_thread((long)flags, (long)fb, (long)r[2],
                                             (long)r[3], (long)r[4]);
    }
    /* A vfork-style request (CLONE_VM) passes the stack the parent is using.
     * As a copy the child must keep its own stack, so the given pointer is dropped. */
    uint64_t stack = r[1];
    if (flags & CLONE_VM_) stack = 0;
    lg(1, "[clone] flags=%#lx stack=%#lx ptid=%#lx tls=%#lx ctid=%#lx\n", (unsigned long)flags,
       (unsigned long)r[1], (unsigned long)r[2], (unsigned long)r[3], (unsigned long)r[4]);
    flags &= ~(CLONE_VM_ | CLONE_VFORK_);
    long ret = uproot_sys_raw(220, (long)flags, (long)stack, (long)r[2],
                              (long)r[3], (long)r[4], 0);
    lg(1, "[clone] returned %ld (%s)\n", ret, ret == 0 ? "child" : "parent");
    return (uint64_t)ret;
}

/* unlinkat: a file in the upper layer is removed there; a root copy is hidden
 * with a whiteout. */
static uint64_t do_unlinkat(uint64_t *r) {
    char ab[1200];
    const char *gp = abs_arg((long)r[0], (const char *)(uintptr_t)r[1], ab, sizeof ab);
    if (gp[0] != '/') return (uint64_t)(-2);
    char canon[512];
    if (canon_guest(gp, 0, canon, sizeof canon) != 0) return (uint64_t)(-2);
    char up[1400], low[1400], wh[1400];
    struct stat st;
    snprintf(up, sizeof up, "%s%s", g_upper, canon);
    snprintf(low, sizeof low, "%s%s", g_root, canon);
    int in_up = s_newfstatat(-100, up, &st, 0x100) == 0;
    int in_root = s_newfstatat(-100, low, &st, 0x100) == 0;
    if (!in_up && !in_root) return (uint64_t)(-2);                 /* -ENOENT */
    if (in_up) {
        long e = uproot_sys_raw(35, -100, (long)up, (long)r[2], 0, 0, 0);
        if (e < 0) return (uint64_t)e;
    }
    if (in_root) {
        mkdirs_upper(canon);
        wh_host(canon, wh, sizeof wh);
        long fd = s_openat(-100, wh, 0100 | 01, 0644);             /* O_CREAT|O_WRONLY */
        if (fd < 0) return (uint64_t)fd;
        s_close((int)fd);
    }
    return 0;
}

/* renameat / renameat2: copy the source up, move it in the upper layer, and
 * hide any root copy of the old name with a whiteout. */
static uint64_t do_renameat(uint64_t *r) {
    char ao[1200], an[1200];
    const char *op = abs_arg((long)r[0], (const char *)(uintptr_t)r[1], ao, sizeof ao);
    const char *np = abs_arg((long)r[2], (const char *)(uintptr_t)r[3], an, sizeof an);
    if (op[0] != '/' || np[0] != '/') return (uint64_t)(-2);
    char oc[512], nc[512];
    if (canon_guest(op, 0, oc, sizeof oc) != 0 || canon_guest(np, 0, nc, sizeof nc) != 0)
        return (uint64_t)(-2);
    copy_up(oc);
    char oup[1400], nup[1400], low[1400], wh[1400];
    snprintf(oup, sizeof oup, "%s%s", g_upper, oc);
    snprintf(nup, sizeof nup, "%s%s", g_upper, nc);
    snprintf(low, sizeof low, "%s%s", g_root, oc);
    struct stat st;
    int in_up = s_newfstatat(-100, oup, &st, 0x100) == 0;
    int in_root = s_newfstatat(-100, low, &st, 0x100) == 0;
    if (!in_up) return (uint64_t)(-2);                             /* nothing to move */
    mkdirs_upper(nc);
    wh_host(nc, wh, sizeof wh);
    s_unlinkat(-100, wh, 0);                                       /* the new name is live again */
    long e = uproot_sys_raw(38, -100, (long)oup, -100, (long)nup, 0, 0);
    if (e < 0) return (uint64_t)e;
    if (in_root) {
        wh_host(oc, wh, sizeof wh);
        mkdirs_upper(oc);
        long fd = s_openat(-100, wh, 0100 | 01, 0644);
        if (fd >= 0) s_close((int)fd);
    }
    return 0;
}

/* rt_sigreturn: the guest's signal frame is at the guest's sp, which is just
 * above this dispatcher's bridge frame. Restore the registers and pc from the
 * saved ucontext (mcontext starts 128 + 40 bytes into the rt_sigframe) and
 * resume there, instead of returning through the bridge. */
static uint64_t do_sigreturn(uint64_t *r) {
    const uint64_t *ctx = (const uint64_t *)((uint8_t *)r + 256 + 128 + 40 + 8);
    lg(1, "[sig] sigreturn signo=%d pc=%#lx sp=%#lx\n", *(const int *)((const uint8_t *)r + 256),
       (unsigned long)ctx[32], (unsigned long)ctx[31]);
    uproot_resume(ctx);
    return 0;
}

static uint64_t do_statx(uint64_t *r) {
    char buf[1400], ab[1200];
    int follow = !((long)r[2] & 0x100);
    const char *p = xlate_f(abs_arg((long)r[0], (const char *)(uintptr_t)r[1], ab, sizeof ab), follow, 0, buf, sizeof buf);
    if (!p) return (uint64_t)(-2);
    return (uint64_t)uproot_sys_raw(291, (long)r[0], (long)p, (long)r[2], (long)r[3], (long)r[4], 0);
}

/* Identity and credential calls: the guest keeps the runtime's credentials. */
static uint64_t do_sigaction(uint64_t *r) {
    if (r[1]) {
        const uint64_t *a = (const uint64_t *)(uintptr_t)r[1];
        lg(1, "[sig] sigaction sig=%ld handler=%#lx flags=%#lx\n", (long)r[0],
           (unsigned long)a[0], (unsigned long)a[1]);
    }
    /* SIGCHLD: the guest's handler is accepted but not installed in the kernel.
     * wait4 reports child exits without it, and delivering the signal into the
     * guest's handler and back through rt_sigreturn is not yet reliable here. */
    if (r[0] == 17) {
        if (r[2]) { uint64_t z[4] = {0, 0, 0, 0}; memcpy((void *)(uintptr_t)r[2], z, sizeof z); }
        return 0;
    }
    return pass(r);
}
static uint64_t do_chdir(uint64_t *r) {
    char ab[1200], canon[512], host[1400];
    const char *p = abs_arg(-100, (const char *)(uintptr_t)r[0], ab, sizeof ab);
    if (p[0] != '/') return (uint64_t)(-2);
    if (canon_guest(p, 1, canon, sizeof canon) != 0) return (uint64_t)(-2);
    struct stat st;
    layer_host(canon, host, sizeof host);
    if (s_newfstatat(-100, host, &st, 0) != 0) return (uint64_t)(-2);       /* -ENOENT */
    if (!S_ISDIR(st.st_mode)) return (uint64_t)(-20);                       /* -ENOTDIR */
    snprintf(g_cwd, sizeof g_cwd, "%s", canon);
    return 0;
}
static uint64_t do_getcwd(uint64_t *r) {
    size_t len = u_strlen(g_cwd) + 1;
    if ((size_t)r[1] < len) return (uint64_t)(-34);                          /* -ERANGE */
    memcpy((void *)(uintptr_t)r[0], g_cwd, len);
    return len;
}
static uint64_t do_zero(uint64_t *r) { (void)r; return 0; }
static uint64_t do_getuid(uint64_t *r) { (void)r; return (uint64_t)uproot_sys_raw(174, 0, 0, 0, 0, 0, 0); }
static uint64_t do_getgid(uint64_t *r) { (void)r; return (uint64_t)uproot_sys_raw(176, 0, 0, 0, 0, 0, 0); }
static uint64_t do_geteuid(uint64_t *r) { (void)r; return (uint64_t)uproot_sys_raw(175, 0, 0, 0, 0, 0, 0); }
static uint64_t do_getegid(uint64_t *r) { (void)r; return (uint64_t)uproot_sys_raw(177, 0, 0, 0, 0, 0, 0); }

typedef uint64_t (*handler_t)(uint64_t *);
struct entry { uint64_t nr; handler_t fn; };

static const struct entry g_table[] = {
    { 56,  do_openat },        /* openat: path translated into the root */
    { 48,  do_faccessat },     /* faccessat */
    { 79,  do_newfstatat },    /* newfstatat */
    { 78,  do_readlinkat },    /* readlinkat */
    { 214, do_brk },           /* brk: refused so glibc uses mmap */
    { 93,  do_exit },          /* exit */
    { 94,  do_exit },          /* exit_group */
    { 396, do_enosys },        /* not used by glibc startup; answer ENOSYS */
    { 222, do_mmap }, { 226, pass }, { 215, pass },   /* mmap, mprotect, munmap */
    { 80,  pass }, { 57,  pass }, { 63,  pass },   /* fstat, close, read */
    { 64,  pass }, { 96,  pass }, { 99,  pass },   /* write, set_tid_address, set_robust_list */
    { 261, pass }, { 278, pass },                  /* prlimit64, getrandom */
    { 178, pass }, { 172, pass }, { 173, pass },   /* gettid, getpid, getppid */
    { 113, pass }, { 115, pass }, { 116, pass },   /* clock_gettime, clock_getres, ... */
    { 139, do_sigreturn },    /* rt_sigreturn */
    { 35, do_unlinkat },      /* unlinkat: deletes via whiteouts */
    { 49, do_chdir },         /* chdir: the guest cwd */
    { 57, do_close },         /* close: removes a view when its descriptor closes */
    { 17, do_getcwd },        /* getcwd: the guest cwd */
    { 38, do_renameat },      /* renameat */
    { 276, do_renameat },     /* renameat2 */
    { 291, do_statx },        /* statx: path translated into the root */
    { 439, do_faccessat },    /* faccessat2 */
    { 220, do_clone },        /* clone: fork semantics */
    { 221, do_execve_r },     /* execve: in-process, patched, jumps to the new image */
    { 281, do_execveat_r },   /* execveat (absolute paths) */
    { 174, do_getuid }, { 175, do_geteuid }, { 176, do_getgid }, { 177, do_getegid },
    { 144, do_zero }, { 146, do_zero }, { 159, do_zero },   /* setgid, setuid, setgroups: accepted */
    { 135, pass }, { 134, do_sigaction }, { 132, pass }, { 129, pass },   /* rt_sigprocmask, rt_sigaction, sigaltstack, kill */
    { 260, pass }, { 24, do_dup3 }, { 25, pass }, { 59, pass }, { 23, do_dup },   /* wait4, dup3, fcntl, pipe2, dup */
    { 29, pass }, { 61, pass }, { 62, pass }, { 160, pass }, { 17, pass },   /* ioctl, getdents64, lseek, uname, getcwd */
    { 65, pass }, { 66, pass }, { 67, pass }, { 68, pass },   /* readv, writev, pread64, pwrite64 */
    { 43, pass }, { 44, pass }, { 46, pass }, { 98, pass }, { 101, pass }, { 115, pass },
    { 124, pass }, { 233, pass }, { 22, pass }, { 73, pass },   /* statfs, fstatfs, ftruncate, futex, nanosleep, ... */
    /* Non-path calls libc makes: timers, process groups, scheduling, misc. */
    { 102, pass }, { 103, pass },                   /* getitimer, setitimer (alarm) */
    { 122, pass }, { 123, pass },                   /* sched_setaffinity, sched_getaffinity */
    { 133, pass }, { 136, pass }, { 137, pass },    /* rt_sigsuspend, rt_sigpending, rt_sigtimedwait */
    { 153, pass }, { 154, pass }, { 155, pass }, { 156, pass }, { 157, pass }, { 158, pass },
    { 165, pass }, { 166, pass }, { 179, pass },    /* times, setpgid, getpgid, getsid, setsid, getgroups, getrusage, umask, sysinfo */
    { 19, pass }, { 216, pass }, { 228, pass }, { 229, pass }, { 232, pass },   /* eventfd2, mremap, mlock, munlock, mincore */
    { 72, pass }, { 82, pass }, { 83, pass }, { 283, pass },   /* pselect6, fsync, fdatasync, membarrier */
};

/* Handlers that touch shared state (path lookups, views, copy-up, cwd, exec).
 * The rest are pass-through or may block, and are not locked. */
static int needs_lock(handler_t f) {
    return f == do_mmap || f == do_close || f == do_dup || f == do_dup3 || f == do_openat || f == do_faccessat || f == do_newfstatat || f == do_readlinkat ||
           f == do_statx || f == do_unlinkat || f == do_renameat || f == do_chdir ||
           f == do_getcwd || f == do_execve_r || f == do_execveat_r || f == do_clone;
}

void uproot_dispatch(uint64_t *regs) {
    uint64_t nr = regs[8];
    if (g_dbg >= 1) {
        long pid = uproot_sys_raw(172, 0, 0, 0, 0, 0, 0);
        long tid = uproot_sys_raw(178, 0, 0, 0, 0, 0, 0);
        lg(1, "[sys] %s(%ld) pid=%ld tid=%ld a=(%#lx,%#lx,%#lx)\n", sysname((long)nr), (long)nr,
           pid, tid, (unsigned long)regs[0], (unsigned long)regs[1], (unsigned long)regs[2]);
    }
    for (size_t i = 0; i < sizeof g_table / sizeof g_table[0]; i++) {
        if (g_table[i].nr == nr) {
            int lk = needs_lock(g_table[i].fn);
            if (lk) dlock();
            regs[0] = g_table[i].fn(regs);
            if (lk) dunlock();
            lg(1, "[sys] %s -> %ld\n", sysname((long)nr), (long)regs[0]);
            return;
        }
    }
    lg(1, "[sys] unhandled %s(%ld): returning ENOSYS\n", sysname((long)nr), (long)nr);
    regs[0] = (uint64_t)(-ENOSYS_);
}

/* Set the root used for path translation (called before the program starts). */
void uproot_set_layers(const char *root, const char *upper) {
    g_dbg = dbg_level_from_env();
    snprintf(g_root, sizeof g_root, "%s", root);
    snprintf(g_upper, sizeof g_upper, "%s", upper);
    lg(1, "[init] root=%s upper=%s debug=%d\n", g_root, g_upper, g_dbg);
}

__asm__(
    ".text\n"
    ".globl uproot_bridge\n"
    ".type uproot_bridge,%function\n"
    "uproot_bridge:\n"
    "    sub sp, sp, #256\n"
    "    stp x0, x1, [sp, #0]\n"
    "    stp x2, x3, [sp, #16]\n"
    "    stp x4, x5, [sp, #32]\n"
    "    stp x6, x7, [sp, #48]\n"
    "    stp x8, x9, [sp, #64]\n"
    "    stp x10, x11, [sp, #80]\n"
    "    stp x12, x13, [sp, #96]\n"
    "    stp x14, x15, [sp, #112]\n"
    "    stp x16, x17, [sp, #128]\n"
    "    stp x18, x19, [sp, #144]\n"
    "    stp x20, x21, [sp, #160]\n"
    "    stp x22, x23, [sp, #176]\n"
    "    stp x24, x25, [sp, #192]\n"
    "    stp x26, x27, [sp, #208]\n"
    "    stp x28, x29, [sp, #224]\n"
    "    str x30, [sp, #240]\n"
    "    str x17, [sp, #248]\n"
    "    mov x0, sp\n"
    "    bl uproot_dispatch\n"
    "    ldr x1, [sp, #8]\n"
    "    ldp x2, x3, [sp, #16]\n"
    "    ldp x4, x5, [sp, #32]\n"
    "    ldp x6, x7, [sp, #48]\n"
    "    ldp x8, x9, [sp, #64]\n"
    "    ldp x10, x11, [sp, #80]\n"
    "    ldp x12, x13, [sp, #96]\n"
    "    ldp x14, x15, [sp, #112]\n"
    "    ldp x16, x17, [sp, #128]\n"
    "    ldp x18, x19, [sp, #144]\n"
    "    ldp x20, x21, [sp, #160]\n"
    "    ldp x22, x23, [sp, #176]\n"
    "    ldp x24, x25, [sp, #192]\n"
    "    ldp x26, x27, [sp, #208]\n"
    "    ldp x28, x29, [sp, #224]\n"
    "    ldr x30, [sp, #240]\n"
    "    ldr x17, [sp, #248]\n"
    "    ldr x0, [sp, #0]\n"
    "    add sp, sp, #256\n"
    "    br x17\n"
    ".globl uproot_resume\n"
    ".type uproot_resume,%function\n"
    ".globl uproot_clone_thread\n"
    ".type uproot_clone_thread,%function\n"
    "uproot_clone_thread:\n"            /* x0..x4 = clone args; child sp = x1 */
    "    mov x8, #220\n"
    "    svc #0\n"
    "    cbnz x0, 1f\n"
    "    ldr x1, [sp, #8]\n"            /* child: restore the frame copied to its stack */
    "    ldp x2, x3, [sp, #16]\n"
    "    ldp x4, x5, [sp, #32]\n"
    "    ldp x6, x7, [sp, #48]\n"
    "    ldp x8, x9, [sp, #64]\n"
    "    ldp x10, x11, [sp, #80]\n"
    "    ldp x12, x13, [sp, #96]\n"
    "    ldp x14, x15, [sp, #112]\n"
    "    ldp x18, x19, [sp, #144]\n"
    "    ldp x20, x21, [sp, #160]\n"
    "    ldp x22, x23, [sp, #176]\n"
    "    ldp x24, x25, [sp, #192]\n"
    "    ldp x26, x27, [sp, #208]\n"
    "    ldp x28, x29, [sp, #224]\n"
    "    ldr x30, [sp, #240]\n"
    "    ldr x17, [sp, #248]\n"
    "    mov x0, #0\n"
    "    add sp, sp, #256\n"
    "    br x17\n"
    "1:\n"
    "    ret\n"
    "uproot_resume:\n"                 /* x0 = saved context: x0..x30, sp, pc */
    "    ldr x17, [x0, #256]\n"
    "    ldr x9, [x0, #248]\n"
    "    mov sp, x9\n"
    "    ldr x30, [x0, #240]\n"
    "    ldp x28, x29, [x0, #224]\n"
    "    ldp x26, x27, [x0, #208]\n"
    "    ldp x24, x25, [x0, #192]\n"
    "    ldp x22, x23, [x0, #176]\n"
    "    ldp x20, x21, [x0, #160]\n"
    "    ldp x18, x19, [x0, #144]\n"
    "    ldp x14, x15, [x0, #112]\n"
    "    ldp x12, x13, [x0, #96]\n"
    "    ldp x10, x11, [x0, #80]\n"
    "    ldp x8, x9, [x0, #64]\n"
    "    ldp x6, x7, [x0, #48]\n"
    "    ldp x4, x5, [x0, #32]\n"
    "    ldp x2, x3, [x0, #16]\n"
    "    ldr x1, [x0, #8]\n"
    "    ldr x0, [x0, #0]\n"
    "    br x17\n");
void uproot_resume(const uint64_t *ctx) __attribute__((noreturn));
