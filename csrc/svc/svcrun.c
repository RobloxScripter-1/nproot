#define _GNU_SOURCE
#include "elfexec.h"
#include "sys.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
int svc_patch_image(const char *path, uint64_t base);
void uproot_set_layers(const char *root, const char *upper);
extern char **environ;
int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: svcrun PROGRAM [ARGS]\n"); return 2; }
    const char *root = getenv("UPROOT_LOWER");
    if (!root) { fprintf(stderr, "set UPROOT_LOWER\n"); return 2; }
    const char *upper = getenv("UPROOT_UPPER");
    char upper_default[1024];
    if (!upper) {
        const char *home = getenv("HOME");
        snprintf(upper_default, sizeof upper_default, "%s/.uproot-upper", home ? home : "/tmp");
        upper = upper_default;
    }
    mkdir(upper, 0755);
    uproot_set_layers(root, upper);
    elfexec_root = root;
    elfexec_image_t img;
    if (elfexec_prepare(argv[1], argv + 1, environ, &img) < 0) { fprintf(stderr, "prepare failed\n"); return 1; }
    int n = svc_patch_image(argv[1], img.base);
    if (n < 0) { fprintf(stderr, "svcrun: patch failed (program)\n"); return 1; }
    if (img.interp_base) {
        /* The dynamic loader is a guest program too: patch it as well. */
        char ipath[1200];
        snprintf(ipath, sizeof ipath, "%s%s", root, elfexec_interp_name);
        int m = svc_patch_image(ipath, img.interp_base);
        if (m < 0) { fprintf(stderr, "svcrun: patch failed (interp)\n"); return 1; }
        n += m;
    }
    fprintf(stderr, "svcrun: patched %d sites\n", n);
    elfexec_jump(&img);
    return 1;
}
