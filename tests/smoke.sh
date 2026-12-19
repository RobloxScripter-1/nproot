#!/usr/bin/env bash
# End-to-end smoke test: builds a small static guest and runs it in both modes.
# Requires gcc. Run from the repository root after `cargo build --release`.
set -euo pipefail

BIN=${BIN:-target/release/uproot-rs}
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT

cat > "$W/fs.c" <<'C'
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <errno.h>
#include <string.h>
#define T(name, expr) do { errno = 0; long r = (long)(expr); \
  printf("%s -> %ld %s\n", name, r, r < 0 ? strerror(errno) : ""); } while (0)
int main(void) {
  struct stat st;
  T("stat lower", stat("/etc/motd_test", &st));
  T("mkdir", mkdir("/newdir", 0755));
  T("create", open("/newdir/f", O_WRONLY | O_CREAT, 0644));
  T("rename", rename("/newdir/f", "/newdir/g"));
  T("unlink", unlink("/newdir/g"));
  T("unlink missing", unlink("/newdir/g"));
  T("unlink lower", unlink("/etc/motd_test"));
  T("dotdot escape", access("/../../../../etc/hostname", F_OK));
  return 0;
}
C
gcc -static -O1 -o "$W/fs" "$W/fs.c" 2>/dev/null

mkdir -p "$W/lower/bin" "$W/lower/etc"
cp "$W/fs" "$W/lower/bin/fs"
echo "lower" > "$W/lower/etc/motd_test"

check() {  # $1 = label, $2 = file with output
  local f=$2
  grep -q "^stat lower -> 0" "$f"
  grep -q "^mkdir -> 0" "$f"
  grep -q "^rename -> 0" "$f"
  grep -q "^unlink -> 0" "$f"
  grep -q "^unlink missing -> -1" "$f"
  grep -q "^unlink lower -> 0" "$f"
  grep -q "^dotdot escape -> -1" "$f"
  echo "PASS: $1"
}

echo "== ELF mode"
"$BIN" --elf --upper "$W/up-elf" --lower "$W/lower" -- "$W/fs" > "$W/elf.out"
check "elf" "$W/elf.out"

echo "== seccomp mode"
timeout 60 "$BIN" --seccomp --upper "$W/up-sc" --lower "$W/lower" -- /bin/fs > "$W/sc.out"
check "seccomp" "$W/sc.out"

echo "all smoke tests passed"
