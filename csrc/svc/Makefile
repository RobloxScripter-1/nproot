# Build the svc runtime (aarch64 cross, or native aarch64).
#
#   make            -> svcrun          (static glibc build)
#   make nolibc     -> svcrun-nolibc   (no glibc: starts at main, for Android)
#
# Both binaries are statically linked: a dynamic one needs /lib/ld-linux-aarch64.so.1,
# which Android (Termux) does not have.
CROSS   ?= aarch64-linux-gnu-gcc
CFLAGS  ?= -std=gnu11 -O2 -Wall -Wextra -I. -include compat.h
SRCS     = sys.c elfexec.c svcpatch.c svcrun.c
OBJS     = $(SRCS:.c=.o)

# svcrun.c provides uproot_svc_run() for uproot-rs; its main() is the standalone tool.
svcrun.o: CFLAGS += -DUPROOT_SVC_STANDALONE

svcrun: $(OBJS)
	$(CROSS) -std=gnu11 -O2 -static -o $@ $(OBJS)

%.o: %.c sys.h elfexec.h compat.h
	$(CROSS) $(CFLAGS) -c $< -o $@

# No-glibc build: freestanding objects, our own _start, memory and printf helpers.
NLCFLAGS = -std=gnu11 -O2 -ffreestanding -fno-builtin -fno-stack-protector -U_FORTIFY_SOURCE \
           -I. -include compat.h -DUPROOT_SVC_STANDALONE
NLOBJS   = nl/sys.o nl/elfexec.o nl/svcpatch.o nl/svcrun.o nl/nolibc.o

nl:
	mkdir -p nl

nl/nolibc.o: nolibc.c sys.h elfexec.h compat.h | nl
	$(CROSS) $(NLCFLAGS) -fno-tree-loop-distribute-patterns -c $< -o $@

nl/%.o: %.c sys.h elfexec.h compat.h | nl
	$(CROSS) $(NLCFLAGS) -c $< -o $@

svcrun-nolibc: $(NLOBJS)
	$(CROSS) -static -nostdlib -o $@ $(NLOBJS)

nolibc: svcrun-nolibc

clean:
	rm -rf $(OBJS) svcrun nl svcrun-nolibc

.PHONY: clean nolibc
