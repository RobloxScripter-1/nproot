# uproot-rs

Run a guest program against a layered root filesystem (an upper layer for
writes, plus optional read-only lower layers), on Linux.

**Status: experimental. Not a security boundary.** See "Known limitations".

## Build

    cargo build --release

Supported host architectures: x86_64 and aarch64 (Linux).

## Usage

    # ELF mode: loads a static ELF in-process and traps its syscalls.
    # The program path is a host path.
    uproot-rs --elf --upper ./up --lower ./base -- ./static-binary arg1

    # Seccomp mode: runs a command under a seccomp user-notification supervisor.
    # The program path is a path inside the guest root.
    uproot-rs --seccomp --upper ./up --lower ./base -- /bin/busybox sh

    # Namespace mode: user + mount namespaces, overlayfs, chroot. Runs
    # dynamically linked distro programs (Alpine, glibc) unmodified.
    uproot-rs --ns --upper ./up --lower ./alpine-root -- /bin/sh

Options:

- `--upper DIR` (alias `--rootfs`): writable layer, created if missing.
- `--lower DIR`: read-only layer. Repeatable; earlier layers take precedence.

### Quick start with a distro image

    curl -fsSL https://raw.githubusercontent.com/RobloxScripter-1/nproot/main/install.sh | sh
    uproot-rs --image alpine-minirootfs-3.25.1-aarch64.tar.gz -- /bin/sh

`--image` unpacks the tarball into `~/.cache/uproot/<name>/` on first use, fixes
BusyBox symlinks that tar stored as text files, and runs in namespace mode. The
writable layer defaults to `layers/default`. Use `--name LAYER` for a separate
writable layer; each name keeps its own changes.

Namespace mode needs unprivileged user namespaces and overlayfs. It creates
`<upper>.work` and `<upper>.merged` next to the upper directory. Inside, `/dev`
is bound from the host and `/proc` is mounted (or bound from the host if a
fresh mount is refused).

Files from the base system must come from a lower layer. With `--upper` alone,
only files you have written into the upper layer are visible. For a root with
binaries such as `curl`, pass the root as `--lower`, for example
`--upper ./up --lower ./root`.

Writes go to the upper layer. Deleting a file that a lower layer provides
records a whiteout marker in the upper layer.

## How it works

- **ELF mode** loads a static ELF into the current process, replaces each
  `syscall` instruction with `int3; nop` (found by decoding with `iced-x86`),
  and handles the resulting SIGTRAP in a signal handler. On x86_64 the handler
  switches the FS base between the host's and the guest's.
- **Seccomp mode** installs a seccomp filter that routes path syscalls to a
  supervisor process, which performs them against translated host paths and
  injects opened file descriptors (`SECCOMP_IOCTL_NOTIF_ADDFD`).
- **Namespace mode** asks the kernel to do the layering: overlayfs in a user
  and mount namespace, then `chroot`. Programs run with no translation.

All modes share `src/paths.rs` where they handle path syscalls.

## Testing

    cargo test --release
    tests/smoke.sh          # needs gcc; runs a small static guest in both modes

## Known limitations

These are documented rather than fixed. Several matter for security.

- **Not a security boundary.** Do not use it to contain untrusted code.
- **Seccomp mode: symlinks inside the root are followed on the host.** Guest
  symlinks are resolved in the launcher and for interpreter lookup, but a
  symlink reached by a later syscall can still point at the real filesystem.
- **Seccomp mode: dynamically linked programs started from inside the guest
  fail** when their interpreter exists only in the guest root. Use `--ns`.
- **ELF mode: relative `..` can leave the root.** Only absolute guest paths are
  translated. Relative paths go to the kernel relative to the upper directory.
- **Seccomp mode rewrites guest memory.** Stat-family and exec path arguments
  are rewritten in place to cwd-relative form. That mutates the guest's own
  buffers, which may be string literals reused later.
- **Single-threaded guests only.** ELF mode keeps its state in a process-wide
  static. Multi-threaded guests are not supported.
- **Syscall patching in ELF mode** uses a linear decode of executable segments.
  Data embedded in code sections can confuse it.
- **Directory listings are not merged across layers** in seccomp mode.
  `getdents` shows the host directory, not the union.
- **`getcwd` reveals the host path** of the upper directory.
- **Copy-up is whole-file.** Reading a large lower-layer file copies it up in
  seccomp mode.
- **`--ns` shows the host `/proc`** when a fresh proc mount is refused.
- **`--image` repairs only BusyBox symlinks.** A small text file whose content
  is an absolute path ending in `busybox` is turned into a symlink. Other
  flattened links are left as they are.

## License

Not yet chosen.
