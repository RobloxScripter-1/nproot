/* Minimal C runtime for svcrun (aarch64): replaces glibc so the process starts
 * at main() with no libc startup code. Only what the svc runtime uses. */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include "sys.h"

char **environ;
FILE *stderr = (FILE *)2;

/* ---- entry point: the kernel starts here with argc/argv/envp on the stack. */
int main(int argc, char **argv);
void nolibc_start(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    environ = argv + argc + 1;
    int rc = main((int)argc, argv);
    uproot_sys_raw(94, rc, 0, 0, 0, 0, 0);          /* exit_group */
    for (;;) { }
}
__asm__(
    ".text\n"
    ".globl _start\n"
    "_start:\n"
    "    mov x29, xzr\n"
    "    mov x0, sp\n"
    "    bl nolibc_start\n"
    "    brk #0\n");

/* ---- atomic swap helper used by __sync_lock_test_and_set on 32-bit values. */
uint32_t __aarch64_swp4_sync(uint32_t v, volatile uint32_t *p) {
    uint32_t old, tmp;
    __asm__ volatile(
        "1: ldaxr %w0, [%2]\n"
        "   stlxr %w1, %w3, [%2]\n"
        "   cbnz %w1, 1b\n"
        : "=&r"(old), "=&r"(tmp) : "r"(p), "r"(v) : "memory");
    return old;
}

/* ---- memory and strings. Compiled with -fno-tree-loop-distribute-patterns so
 * these loops are not turned back into calls to memcpy/memset. */
void *memcpy(void *d, const void *s, size_t n) {
    unsigned char *dp = d;
    const unsigned char *sp = s;
    while (n--) *dp++ = *sp++;
    return d;
}
void *memset(void *d, int c, size_t n) {
    unsigned char *dp = d;
    while (n--) *dp++ = (unsigned char)c;
    return d;
}
int memcmp(const void *a, const void *b, size_t n) {
    const unsigned char *x = a, *y = b;
    for (; n; n--, x++, y++)
        if (*x != *y) return *x - *y;
    return 0;
}
size_t strlen(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}
int strcmp(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}
int strncmp(const char *a, const char *b, size_t n) {
    for (; n; n--, a++, b++) {
        if (*a != *b) return (unsigned char)*a - (unsigned char)*b;
        if (!*a) return 0;
    }
    return 0;
}
char *strrchr(const char *s, int c) {
    const char *last = NULL;
    do { if (*s == (char)c) last = s; } while (*s++);
    return (char *)last;
}

/* ---- environment and files. */
char *getenv(const char *name) {
    size_t n = strlen(name);
    for (char **e = environ; e && *e; e++)
        if (strncmp(*e, name, n) == 0 && (*e)[n] == '=') return *e + n + 1;
    return NULL;
}
int unsetenv(const char *name) {
    if (!environ) return 0;
    size_t n = strlen(name);
    char **w = environ;
    for (char **r = environ; *r; r++)
        if (!(strncmp(*r, name, n) == 0 && (*r)[n] == '=')) *w++ = *r;
    *w = NULL;
    return 0;
}
int mkdir(const char *path, mode_t mode) {
    long r = uproot_sys_raw(34, -100, (long)path, (long)mode, 0, 0, 0);   /* mkdirat */
    if (r < 0) return -1;
    return 0;
}

/* ---- formatted output. Supports the conversions the runtime uses: %s %c %%,
 * %d %i %u %x %X %o with l/ll/z length, '#', '0', '-', width, precision and '*'. */
static void put(char *b, size_t n, size_t *pos, char c) {
    if (*pos + 1 < n) b[*pos] = c;
    (*pos)++;
}
static void put_n(char *b, size_t n, size_t *pos, char c, size_t count) {
    while (count--) put(b, n, pos, c);
}
static void put_str(char *b, size_t n, size_t *pos, const char *s, size_t len) {
    while (len--) put(b, n, pos, *s++);
}

int vsnprintf(char *b, size_t n, const char *fmt, va_list ap) {
    size_t pos = 0;
    for (const char *f = fmt; *f; f++) {
        if (*f != '%') { put(b, n, &pos, *f); continue; }
        f++;
        int alt = 0, zero = 0, left = 0, width = 0, prec = -1, longs = 0;
        for (;;) {
            if (*f == '#') alt = 1;
            else if (*f == '0') zero = 1;
            else if (*f == '-') left = 1;
            else break;
            f++;
        }
        if (*f == '*') { width = va_arg(ap, int); f++; }
        else while (*f >= '0' && *f <= '9') { width = width * 10 + (*f - '0'); f++; }
        if (*f == '.') {
            f++;
            prec = 0;
            if (*f == '*') { prec = va_arg(ap, int); f++; }
            else while (*f >= '0' && *f <= '9') { prec = prec * 10 + (*f - '0'); f++; }
        }
        while (*f == 'l' || *f == 'z' || *f == 'h') { if (*f != 'h') longs++; f++; }
        char c = *f;
        if (c == '\0') break;
        if (c == '%') { put(b, n, &pos, '%'); continue; }
        if (c == 'c') {
            char ch = (char)va_arg(ap, int);
            if (!left) put_n(b, n, &pos, ' ', width > 1 ? width - 1 : 0);
            put(b, n, &pos, ch);
            if (left) put_n(b, n, &pos, ' ', width > 1 ? width - 1 : 0);
            continue;
        }
        if (c == 's') {
            const char *s = va_arg(ap, const char *);
            if (!s) s = "(null)";
            size_t len = 0;
            while ((prec < 0 || len < (size_t)prec) && s[len]) len++;
            size_t pad = (size_t)width > len ? (size_t)width - len : 0;
            if (!left) put_n(b, n, &pos, ' ', pad);
            put_str(b, n, &pos, s, len);
            if (left) put_n(b, n, &pos, ' ', pad);
            continue;
        }
        /* Integers. */
        int is_signed = (c == 'd' || c == 'i');
        int base = (c == 'x' || c == 'X') ? 16 : (c == 'o') ? 8 : 10;
        const char *digits = (c == 'X') ? "0123456789ABCDEF" : "0123456789abcdef";
        unsigned long long uv;
        int neg = 0;
        if (is_signed) {
            long long sv = longs ? va_arg(ap, long long) : (long long)va_arg(ap, int);
            neg = sv < 0;
            uv = neg ? (unsigned long long)(-(sv + 1)) + 1u : (unsigned long long)sv;
        } else {
            uv = longs ? va_arg(ap, unsigned long long) : (unsigned long long)va_arg(ap, unsigned int);
        }
        char tmp[32];
        int nd = 0;
        do { tmp[nd++] = digits[uv % base]; uv /= base; } while (uv && nd < 31);
        if (prec >= 0) while (nd < prec && nd < 31) tmp[nd++] = '0';
        char prefix[3];
        int np = 0;
        if (neg) prefix[np++] = '-';
        else if (alt && base == 16 && tmp[0] != '0') { prefix[np++] = '0'; prefix[np++] = (c == 'X') ? 'X' : 'x'; }
        size_t body = (size_t)np + (size_t)nd;
        size_t pad = (size_t)width > body ? (size_t)width - body : 0;
        if (!left && !zero) put_n(b, n, &pos, ' ', pad);
        if (!left) {
            for (int i = 0; i < np; i++) put(b, n, &pos, prefix[i]);
            if (zero) put_n(b, n, &pos, '0', pad);
        } else {
            for (int i = 0; i < np; i++) put(b, n, &pos, prefix[i]);
        }
        while (nd--) put(b, n, &pos, tmp[nd]);
        if (left) put_n(b, n, &pos, ' ', pad);
    }
    if (n) b[pos < n ? pos : n - 1] = '\0';
    return (int)pos;
}

int snprintf(char *b, size_t n, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vsnprintf(b, n, fmt, ap);
    va_end(ap);
    return r;
}

int fprintf(FILE *f, const char *fmt, ...) {
    (void)f;                                  /* every FILE* here is stderr */
    char b[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b, sizeof b, fmt, ap);
    va_end(ap);
    if (n > 0) s_write(2, b, (size_t)(n < (int)sizeof b ? n : (int)sizeof b - 1));
    return n;
}
