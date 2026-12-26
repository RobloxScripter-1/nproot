/* uproot-c supervisor. The child installs a seccomp filter that sends file
 * syscalls to a supervisor process (SECCOMP_RET_USER_NOTIF). The supervisor
 * performs them on translated host paths under the root and answers.
 * The top-level program is launched through its ELF interpreter inside the
 * root, so the interpreter's own file opens are translated too. Nested
 * execve from the guest is not handled (same limit as the Rust seccomp mode).
 *
 * Entry point: uproot_csup_run(). Build with -DUPROOT_CSUP_STANDALONE for a
 * test binary that reads UPROOT_LOWER and UPROOT_UPPER from the environment.
 * Set UPROOT_DEBUG=1 to trace the launch, each file request, and the exit. */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include "../seccomp_compat.h"

#if defined(__x86_64__)
#define NR_OPENAT 257
#define NR_NEWFSTATAT 262
#define NR_FACCESSAT 269
#define NR_ACCESS 21
#define NR_STAT 4
#define NR_OPEN 2
#define NR_LSTAT 6
#define NR_ACCESS_X 21
#define AT_SYMLINK_NOFOLLOW 0x100
#define ARCH_ELF EM_X86_64
#elif defined(__aarch64__)
#define NR_OPENAT 56
#define NR_NEWFSTATAT 79
#define NR_FACCESSAT 48
#define NR_ACCESS -1
#define NR_STAT -1
#define NR_OPEN -1
#define NR_LSTAT -1
#define NR_ACCESS_X -1
#define ARCH_ELF EM_AARCH64
#else
#error "unsupported architecture"
#endif

#ifndef SECCOMP_FILTER_FLAG_NEW_LISTENER
#define SECCOMP_FILTER_FLAG_NEW_LISTENER (1UL << 3)
#endif
#ifndef SECCOMP_USER_NOTIF_FLAG_CONTINUE
#define SECCOMP_USER_NOTIF_FLAG_CONTINUE 1
#endif

static const char *g_root;
static char g_upper[1024];
static int g_debug;

#define DBG(...) do { if (g_debug) fprintf(stderr, "uproot-csup: " __VA_ARGS__); } while (0)

static int send_fd(int sock, int fd) {
    char c = 0; struct iovec iov = { &c, 1 };
    char cb[CMSG_SPACE(sizeof(int))];
    struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = cb, .msg_controllen = sizeof cb };
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    h->cmsg_level = SOL_SOCKET; h->cmsg_type = SCM_RIGHTS; h->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(h), &fd, sizeof fd);
    return sendmsg(sock, &m, 0) == 1 ? 0 : -1;
}
static int recv_fd(int sock) {
    char c; struct iovec iov = { &c, 1 };
    char cb[CMSG_SPACE(sizeof(int))];
    struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = cb, .msg_controllen = sizeof cb };
    if (recvmsg(sock, &m, 0) <= 0) return -1;
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    int fd; memcpy(&fd, CMSG_DATA(h), sizeof fd);
    return fd;
}

/* Host path for a guest path: the upper layer if present there, else the root. */
static void host_of(const char *guest, char *out, size_t n) {
    char up[1200];
    snprintf(up, sizeof up, "%s%s", g_upper, guest);
    if (access(up, F_OK) == 0) snprintf(out, n, "%s", up);
    else snprintf(out, n, "%s%s", g_root, guest);
}

/* Read a NUL-terminated string from the child's memory. */
static int read_child_str(pid_t pid, unsigned long addr, char *buf, size_t n) {
    char pm[64]; snprintf(pm, sizeof pm, "/proc/%d/mem", pid);
    int mfd = open(pm, O_RDONLY | O_CLOEXEC);
    if (mfd < 0) return -1;
    ssize_t r = pread(mfd, buf, n - 1, (off_t)addr);
    close(mfd);
    if (r <= 0) return -1;
    buf[r] = 0;
    return 0;
}

static int write_child(pid_t pid, unsigned long addr, const void *data, size_t n) {
    char pm[64]; snprintf(pm, sizeof pm, "/proc/%d/mem", pid);
    int mfd = open(pm, O_WRONLY | O_CLOEXEC);
    if (mfd < 0) return -1;
    ssize_t w = pwrite(mfd, data, n, (off_t)addr);
    close(mfd);
    return w == (ssize_t)n ? 0 : -1;
}

/* Child: chdir to the upper layer, install the filter, send the listener. */
static void child(int sock, char *const argv[]) {
    if (chdir(g_upper) != 0) _exit(1);
    /* Notify on file syscalls; everything else is allowed. */
    static const long nrs[] = { NR_OPENAT, NR_NEWFSTATAT, NR_FACCESSAT, NR_OPEN, NR_STAT, NR_LSTAT, NR_ACCESS_X };
    struct sock_filter f[32];
    size_t n = 0;
    f[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0);
    size_t count = sizeof nrs / sizeof nrs[0];
    for (size_t k = 0; k < count; k++) {
        if (nrs[k] < 0) continue;
        f[n] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)nrs[k], 0, 0);
        n++;
    }
    f[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    size_t notify_at = n;
    f[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);
    size_t j = 1;
    for (size_t k = 0; k < count; k++) {
        if (nrs[k] < 0) continue;
        size_t pos = j;                       /* JEQ index */
        f[pos].jt = (uint8_t)(notify_at - (pos + 1));
        f[pos].jf = 0;
        j++;
    }
    struct sock_fprog p = { .len = (unsigned short)n, .filter = f };
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    int nfd = syscall(SYS_seccomp, 1, SECCOMP_FILTER_FLAG_NEW_LISTENER, &p);
    if (nfd < 0) _exit(1);
    if (send_fd(sock, nfd) != 0) _exit(1);
    close(sock);
    /* The host's preload (for example Termux's libtermux-exec-ld-preload.so)
     * does not exist inside the root and would stop the guest's loader. */
    unsetenv("LD_PRELOAD");
    execv(argv[0], argv);
    _exit(127);
}

static void answer(int nfd, struct seccomp_notif *req, long val, int err) {
    struct seccomp_notif_resp resp;
    memset(&resp, 0, sizeof resp);
    resp.id = req->id;
    resp.val = val;
    resp.error = err;
    ioctl(nfd, SECCOMP_IOCTL_NOTIF_SEND, &resp);
}

/* Serve file syscalls until the child exits. */
static void supervise(int nfd, pid_t pid) {
    for (;;) {
        struct pollfd pf = { .fd = nfd, .events = POLLIN };
        int n = poll(&pf, 1, 100);
        if (n > 0 && (pf.revents & POLLIN)) {
            struct seccomp_notif req;
            memset(&req, 0, sizeof req);
            if (ioctl(nfd, SECCOMP_IOCTL_NOTIF_RECV, &req) == 0) {
                char guest[512] = {0}, host[1200];
                long nr = req.data.nr;
                /* Normalize legacy x86 calls to their *at forms. Argument
                 * positions: path, then flags/buf/mode for the at-form. */
                unsigned long a[6];
                memcpy(a, req.data.args, sizeof a);
                if (nr == NR_OPEN) {
                    a[3] = a[2]; a[2] = a[1]; a[1] = a[0]; a[0] = (unsigned long)AT_FDCWD;
                    nr = NR_OPENAT;
                } else if (nr == NR_STAT || nr == NR_LSTAT) {
                    a[3] = (nr == NR_LSTAT) ? AT_SYMLINK_NOFOLLOW : 0;
                    a[2] = a[1]; a[1] = a[0]; a[0] = (unsigned long)AT_FDCWD;
                    nr = NR_NEWFSTATAT;
                } else if (nr == NR_ACCESS_X) {
                    a[2] = a[1]; a[1] = a[0]; a[0] = (unsigned long)AT_FDCWD; a[3] = 0;
                    nr = NR_FACCESSAT;
                }
                if (nr == NR_OPENAT || nr == NR_NEWFSTATAT || nr == NR_FACCESSAT) {
                    if (read_child_str(req.pid, a[1], guest, sizeof guest) != 0 || guest[0] != '/') {
                        DBG("nr=%ld pid=%u: cannot read guest path\n", nr, req.pid);
                        answer(nfd, &req, 0, -ENOENT);
                    } else {
                        host_of(guest, host, sizeof host);
                        DBG("nr=%ld pid=%u guest=%s host=%s\n", nr, req.pid, guest, host);
                        if (nr == NR_OPENAT) {
                            int fd = open(host, (int)a[2] & ~O_CLOEXEC, (mode_t)a[3]);
                            if (fd < 0) {
                                DBG("  open failed: %s\n", strerror(errno));
                                answer(nfd, &req, 0, -errno);
                            } else {
                                struct seccomp_notif_addfd add;
                                memset(&add, 0, sizeof add);
                                add.id = req.id;
                                add.srcfd = fd;
                                add.newfd = 0;
                                add.newfd_flags = (a[2] & O_CLOEXEC) ? O_CLOEXEC : 0;
                                long nfd_val = ioctl(nfd, SECCOMP_IOCTL_NOTIF_ADDFD, &add);
                                close(fd);
                                answer(nfd, &req, nfd_val, nfd_val < 0 ? -errno : 0);
                            }
                        } else if (nr == NR_NEWFSTATAT) {
                            struct stat st;
                            if (fstatat(AT_FDCWD, host, &st, (int)a[3]) != 0) {
                                answer(nfd, &req, 0, -errno);
                            } else if (write_child(req.pid, a[2], &st, sizeof st) != 0) {
                                answer(nfd, &req, 0, -EFAULT);
                            } else {
                                answer(nfd, &req, 0, 0);
                            }
                        } else {  /* faccessat */
                            int r = faccessat(AT_FDCWD, host, (int)a[2], 0);
                            answer(nfd, &req, r, r < 0 ? -errno : 0);
                        }
                    }
                } else {
                    DBG("nr=%ld pid=%u: not handled, continuing\n", nr, req.pid);
                    /* Not a trapped call: let the kernel run it. */
                    struct seccomp_notif_resp resp;
                    memset(&resp, 0, sizeof resp);
                    resp.id = req.id;
                    resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
                    ioctl(nfd, SECCOMP_IOCTL_NOTIF_SEND, &resp);
                }
            }
        }
        int st;
        if (waitpid(pid, &st, WNOHANG) == pid) return;
    }
}

/* If the program's ELF interpreter exists in the root, launch the interpreter
 * with the program as its argument, so the interpreter's file opens go through
 * the supervisor. Returns the argv to use. The root's interpreter is always
 * preferred over the host's: the guest's libc must match the guest's programs. */
static char **launch_argv(char *const argv[], char *buf_argv[], size_t cap, char interp_out[512]) {
    interp_out[0] = 0;
    char host[1200];
    host_of(argv[0], host, sizeof host);
    FILE *f = fopen(host, "rb");
    if (!f) return (char **)argv;
    static unsigned char hdr[4096];
    size_t got = fread(hdr, 1, sizeof hdr, f);
    fclose(f);
    if (got < sizeof(Elf64_Ehdr)) return (char **)argv;
    Elf64_Ehdr *eh = (Elf64_Ehdr *)hdr;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 || eh->e_machine != ARCH_ELF) return (char **)argv;
    for (int i = 0; i < eh->e_phnum; i++) {
        Elf64_Phdr *ph = (Elf64_Phdr *)(hdr + eh->e_phoff + i * sizeof(Elf64_Phdr));
        if (ph->p_type == PT_INTERP && ph->p_offset + ph->p_filesz <= got && ph->p_filesz < 256) {
            memcpy(interp_out, hdr + ph->p_offset, ph->p_filesz);
            interp_out[ph->p_filesz] = 0;
        }
    }
    if (!interp_out[0]) return (char **)argv;
    if (cap < 3) return (char **)argv;
    static char interp_host[1200];
    snprintf(interp_host, sizeof interp_host, "%s%s", g_root, interp_out);
    if (access(interp_host, F_OK) != 0) return (char **)argv;
    int n = 0;
    buf_argv[n++] = interp_host;
    for (int i = 0; argv[i] && n < (int)cap - 1; i++) buf_argv[n++] = (char *)argv[i];
    buf_argv[n] = NULL;
    return buf_argv;
}

/* Entry point for uproot-rs and the standalone build. Runs guest argv[0]
 * (a guest path) under the root `lower` with writes in `upper`. Returns the
 * guest's exit status, or -1 if the supervisor could not start. */
int uproot_csup_run(const char *lower, const char *upper, char *const argv[]) {
    if (!lower || !upper || !argv || !argv[0]) return -1;
    g_root = lower;
    snprintf(g_upper, sizeof g_upper, "%s", upper);
    mkdir(g_upper, 0755);

    g_debug = getenv("UPROOT_DEBUG") != NULL;
    char *launch[64], interp[512];
    char *guest_argv[64];
    int gn = 0;
    for (int i = 0; argv[i] && gn < 63; i++) guest_argv[gn++] = argv[i];
    guest_argv[gn] = NULL;
    char **use = launch_argv(guest_argv, launch, 64, interp);
    if (use == (char **)guest_argv) use = guest_argv;   /* no interpreter needed */
    DBG("program=%s interp=%s\n", guest_argv[0], interp[0] ? interp : "(none)");
    for (int i = 0; use[i]; i++) DBG("  launch argv[%d]=%s\n", i, use[i]);

    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) { close(sv[0]); child(sv[1], use); }
    close(sv[1]);
    int nfd = recv_fd(sv[0]);
    if (nfd < 0) { waitpid(pid, NULL, 0); return -1; }
    supervise(nfd, pid);
    int st = 0;
    waitpid(pid, &st, 0);
    if (WIFSIGNALED(st)) DBG("child killed by signal %d\n", WTERMSIG(st));
    else DBG("child exited with status %d\n", WEXITSTATUS(st));
    return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
}

#ifdef UPROOT_CSUP_STANDALONE
int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: UPROOT_LOWER=DIR UPROOT_UPPER=DIR %s GUEST_PROGRAM ARGS...\n", argv[0]); return 2; }
    const char *lower = getenv("UPROOT_LOWER");
    const char *upper = getenv("UPROOT_UPPER");
    if (!lower || !upper) { fprintf(stderr, "set UPROOT_LOWER and UPROOT_UPPER\n"); return 2; }
    int rc = uproot_csup_run(lower, upper, argv + 1);
    return rc < 0 ? 1 : rc;
}
#endif
