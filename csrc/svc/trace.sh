#!/bin/sh
# Run svcrun with full debug output on the terminal, and report how it ended.
#
#   ./trace.sh ROOT PROGRAM [ARGS...]
#
# Debug level 3 prints every system call (name, pid, tid, arguments, result)
# and every patched region. No files are written.
#
# Limit: a process killed by the kernel cannot print anything, and code that runs
# before svcrun's main() (the static glibc startup) is not logged. If nothing is
# printed before the kill, the kill happened before the runtime started.
set -u

if [ $# -lt 2 ]; then
  echo "usage: $0 ROOT PROGRAM [ARGS...]" >&2
  exit 2
fi

root=$1
shift
svcrun=${SVCRUN:-./svcrun}
upper=${UPROOT_UPPER:-${TMPDIR:-/tmp}/svc-trace-upper}
mkdir -p "$upper"

echo "[trace] $(date '+%H:%M:%S') start: $svcrun $*"
UPROOT_SVC_DEBUG=${UPROOT_SVC_DEBUG:-3} UPROOT_LOWER=$root UPROOT_UPPER=$upper "$svcrun" "$@"
rc=$?

# A signal death shows as 128 + signal number.
if [ "$rc" -gt 128 ]; then
  sig=$((rc - 128))
  case $sig in
    4)  name=SIGILL ;;
    6)  name=SIGABRT ;;
    7)  name=SIGBUS ;;
    8)  name=SIGFPE ;;
    9)  name=SIGKILL ;;
    11) name=SIGSEGV ;;
    31) name=SIGSYS (bad system call) ;;
    *)  name=signal-$sig ;;
  esac
  echo "[trace] $(date '+%H:%M:%S') KILLED by $name (exit $rc)"
else
  echo "[trace] $(date '+%H:%M:%S') exited with status $rc"
fi
exit "$rc"
