/* Seccomp definitions for C builds that lack the Linux UAPI headers (for
 * example musl-gcc). Uses <linux/...> when present, otherwise defines the
 * same layouts and values. x86_64 and aarch64 share these ABI values. */
#ifndef UPROOT_SECCOMP_COMPAT_H
#define UPROOT_SECCOMP_COMPAT_H

#include <stdint.h>
#include <sys/ioctl.h>

#if defined(__has_include)
#  if __has_include(<linux/filter.h>)
#    include <linux/filter.h>
#  endif
#  if __has_include(<linux/seccomp.h>)
#    include <linux/seccomp.h>
#  endif
#endif

#ifndef BPF_STMT
struct sock_filter {
    uint16_t code;
    uint8_t jt;
    uint8_t jf;
    uint32_t k;
};
struct sock_fprog {
    unsigned short len;
    struct sock_filter *filter;
};
#define BPF_LD   0x00
#define BPF_W    0x00
#define BPF_ABS  0x20
#define BPF_ALU  0x04
#define BPF_AND  0x50
#define BPF_JMP  0x05
#define BPF_JEQ  0x10
#define BPF_K    0x00
#define BPF_RET  0x06
#define BPF_STMT(code, k) { (uint16_t)(code), 0, 0, (uint32_t)(k) }
#define BPF_JUMP(code, k, jt, jf) { (uint16_t)(code), (uint8_t)(jt), (uint8_t)(jf), (uint32_t)(k) }
#endif

#ifndef SECCOMP_RET_ALLOW
#define SECCOMP_RET_ALLOW        0x7fff0000U
#define SECCOMP_RET_TRAP         0x00030000U
#define SECCOMP_RET_USER_NOTIF   0x7fc00000U
#define SECCOMP_SET_MODE_FILTER  1
#define SECCOMP_FILTER_FLAG_NEW_LISTENER (1UL << 3)
#define SECCOMP_USER_NOTIF_FLAG_CONTINUE 1
#define SECCOMP_ADDFD_FLAG_SETFD (1UL << 0)

struct seccomp_data {
    int nr;
    uint32_t arch;
    uint64_t instruction_pointer;
    uint64_t args[6];
};
struct seccomp_notif {
    uint64_t id;
    uint32_t pid;
    uint32_t flags;
    struct seccomp_data data;
};
struct seccomp_notif_resp {
    uint64_t id;
    int64_t val;
    int32_t error;
    uint32_t flags;
};
struct seccomp_notif_addfd {
    uint64_t id;
    uint32_t flags;
    uint32_t srcfd;
    uint32_t newfd;
    uint32_t newfd_flags;
};

/* ioctl numbers, computed from the struct sizes (asm-generic encoding). */
#define UP_IOC_WRITE 1U
#define UP_IOC_READ  2U
#define UP_IOC(dir, type, nr, size) \
    (((unsigned)(dir) << 30) | ((unsigned)(size) << 16) | ((unsigned)(type) << 8) | (unsigned)(nr))
#define SECCOMP_IOCTL_NOTIF_RECV \
    UP_IOC(UP_IOC_READ | UP_IOC_WRITE, '!', 0, sizeof(struct seccomp_notif))
#define SECCOMP_IOCTL_NOTIF_SEND \
    UP_IOC(UP_IOC_READ | UP_IOC_WRITE, '!', 1, sizeof(struct seccomp_notif_resp))
#define SECCOMP_IOCTL_NOTIF_ADDFD \
    UP_IOC(UP_IOC_WRITE, '!', 3, sizeof(struct seccomp_notif_addfd))
#endif

#ifndef SECCOMP_FILTER_FLAG_NEW_LISTENER
#define SECCOMP_FILTER_FLAG_NEW_LISTENER (1UL << 3)
#endif

#endif
