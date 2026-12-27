/* Stage 1: in-process ELF loader (aarch64 and x86_64). */
#ifndef ELFEXEC_H
#define ELFEXEC_H
#include <stdint.h>
#include <stddef.h>

typedef struct {
    uint64_t base;        /* load bias of the program */
    uint64_t interp_base; /* load bias of the interpreter (0 if none) */
    uint64_t entry;       /* address to jump to */
    uint64_t sp;          /* initial stack pointer */
} elfexec_image_t;

/* Guest root under which PT_INTERP paths are resolved. */
extern const char *elfexec_root;
/* PT_INTERP of the last program prepared (guest path, may be empty). */
extern char elfexec_interp_name[256];

/* Load `path` and its PT_INTERP into this process and build argv/envp/auxv.
 * Returns 0 on success, -1 on error (message on stderr). */
int elfexec_prepare(const char *path, char *const argv[], char *const envp[],
                    elfexec_image_t *out);

/* Transfer control. Never returns. */
void elfexec_jump(const elfexec_image_t *img) __attribute__((noreturn));

#endif
