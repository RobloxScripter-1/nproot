/* Raw syscall layer. All runtime syscalls go through uproot_sys_raw, which
 * lives alone in an exempt page (see sys.c). The seccomp filter allows any
 * syscall issued from that page, so the runtime never traps on itself. */
#ifndef UPROOT_SYS_H
#define UPROOT_SYS_H
#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>

long uproot_sys_raw(long nr, long a1, long a2, long a3, long a4, long a5, long a6);
extern const char uproot_sys_page[];   /* start of the exempt page */

long s_openat(int dfd, const char *path, int flags, int mode);
long s_close(int fd);
long s_pread(int fd, void *buf, size_t n, long off);
long s_mmap(void *addr, size_t len, int prot, int flags, int fd, long off);
long s_mprotect(void *addr, size_t len, int prot);
long s_munmap(void *addr, size_t len);
long s_newfstatat(int dfd, const char *path, struct stat *st, int flags);
long s_readlinkat(int dfd, const char *path, char *buf, size_t n);
long s_write(int fd, const void *buf, size_t n);
long s_pwrite(int fd, const void *buf, size_t n, long off);
long s_mkdirat(int dfd, const char *path, int mode);
long s_read(int fd, void *buf, size_t n);
long s_rt_sigaction(int sig, const void *act, void *oact, size_t setsz);
void s_exit(int code) __attribute__((noreturn));

/* String helpers that make no syscalls. */
size_t u_strlen(const char *s);
void   u_copy(char *dst, const char *src, size_t n);   /* always NUL-terminates */
void   u_cat(char *dst, const char *src, size_t n);
void   u_put(const char *s);                            /* to stderr */

#endif
