# Build the svc runtime (aarch64 cross, or native aarch64).
# The binary is linked statically: a dynamic one needs /lib/ld-linux-aarch64.so.1,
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

clean:
	rm -f $(OBJS) svcrun

.PHONY: clean
