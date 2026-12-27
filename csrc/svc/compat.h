/* Declarations svcpatch.c relies on. Included into every svc translation unit
 * by the Makefile (-include compat.h). */
#ifndef UPROOT_SVC_COMPAT_H
#define UPROOT_SVC_COMPAT_H
#include <stdint.h>
#include <stdlib.h>
void uproot_resume(const uint64_t *ctx) __attribute__((noreturn));
#endif
