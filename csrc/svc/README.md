# svc runtime (aarch64)

Userspace syscall emulation without seccomp: every `svc #0` in a guest's
executable segments is patched to a trampoline that enters a shared bridge,
which calls the dispatcher. Works like uProot's SVC patching.

Build (aarch64 cross):

    aarch64-linux-gnu-gcc -std=gnu11 -O2 -I. -c sys.c elfexec.c svcpatch.c svcrun.c
    aarch64-linux-gnu-gcc -std=gnu11 -O2 -o svcrun sys.o elfexec.o svcpatch.o svcrun.o

Run a guest root (for example an Alpine aarch64 minirootfs):

    UPROOT_LOWER=/path/to/root UPROOT_UPPER=/path/to/upper \
        ./svcrun /path/to/root/bin/busybox sh -c 'echo hi | cat'

Tested under qemu-aarch64 (the runtime runs under QEMU here; the guest runs
through the patched instructions). Android/Termux is not tested yet.

Supported: shell, applets via PATH, nested sh, pipes, command substitution,
fork and vfork-style clone, exec inside the guest, threads (CLONE_THREAD),
reads and writes through an upper layer with copy-up, whiteout deletes and
renames, merged directory listings, chdir/getcwd.

Limits: SIGCHLD handlers are accepted but not delivered; other signals are
delivered. Relative paths with a dirfd other than AT_FDCWD are passed through.
The dispatcher uses a single lock for shared-state handlers; blocking calls
are not locked.
