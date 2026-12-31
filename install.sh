#!/bin/sh
# Install uproot-rs and svcrun from a release for this machine.
#
#   curl -fsSL https://raw.githubusercontent.com/RobloxScripter-1/nproot/main/install.sh | sh
#
# Installs to ~/.local/bin unless UPROOT_DIR is set. Tags containing "beta"
# are never installed unless you name one with UPROOT_TAG, for example:
#
#   UPROOT_TAG=v0.110-beta19 sh install.sh
#
# Any older uproot-rs or svcrun in the install directory is removed first.
set -eu

REPO="RobloxScripter-1/nproot"
DEST="${UPROOT_DIR:-$HOME/.local/bin}"

fail() { echo "install.sh: $*" >&2; exit 1; }

for tool in curl tar grep sed install sort; do
  command -v "$tool" >/dev/null 2>&1 || fail "missing required tool: $tool"
done

case "$(uname -m)" in
  x86_64|amd64)  arch=x86_64 ;;
  aarch64|arm64) arch=aarch64 ;;
  *) fail "unsupported architecture: $(uname -m)" ;;
esac

[ "$(uname -s)" = "Linux" ] || fail "uproot-rs runs on Linux only"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

if [ -n "${UPROOT_TAG:-}" ]; then
  # An explicit tag, beta or not. Use it exactly; no search.
  tag="$UPROOT_TAG"
  url="https://github.com/$REPO/releases/download/$tag/uproot-rs-$tag-$arch-unknown-linux-musl.tar.gz"
  curl -fsIL -o /dev/null "$url" || fail "no $arch build for $tag"
  echo "installing requested release: $tag"
else
  # Stable release tags, highest version first. Tags come from the tags page,
  # because the GitHub API is rate limited for unauthenticated requests.
  tags=$(curl -fsSL "https://github.com/$REPO/tags" \
    | grep -o "/$REPO/releases/tag/v[^\"<]*" \
    | sed 's|.*/tag/||' \
    | grep -v -i beta \
    | sort -u \
    | sort -V -r) || true
  [ -n "$tags" ] || fail "could not list release tags for $REPO"

  # Highest tag that has a uproot-rs build for this architecture. A tag whose
  # build failed or is still running is skipped, not installed.
  tag=""
  url=""
  for candidate in $tags; do
    u="https://github.com/$REPO/releases/download/$candidate/uproot-rs-$candidate-$arch-unknown-linux-musl.tar.gz"
    if curl -fsIL -o /dev/null "$u"; then
      tag=$candidate
      url=$u
      break
    fi
  done
  [ -n "$tag" ] || fail "no stable $arch build found in any release of $REPO"
  echo "latest stable release with a $arch build: $tag"
fi

mkdir -p "$DEST"

# Remove the old binaries before installing the new ones.
for old in uproot-rs svcrun; do
  if [ -e "$DEST/$old" ]; then
    rm -f "$DEST/$old"
    echo "removed old $DEST/$old"
  fi
done

echo "downloading $url"
curl -fsSL "$url" -o "$tmp/uproot.tar.gz" || fail "download failed"
tar xzf "$tmp/uproot.tar.gz" -C "$tmp" || fail "unpack failed"
[ -f "$tmp/uproot-rs" ] || fail "archive does not contain uproot-rs"
install -m 755 "$tmp/uproot-rs" "$DEST/uproot-rs"
echo "installed $DEST/uproot-rs"

# svcrun ships as a separate asset (aarch64 only, statically linked).
if [ "$arch" = "aarch64" ]; then
  svc_url="https://github.com/$REPO/releases/download/$tag/svcrun-$tag-aarch64.tar.gz"
  if curl -fsSL "$svc_url" -o "$tmp/svcrun.tar.gz" 2>/dev/null \
     && tar xzf "$tmp/svcrun.tar.gz" -C "$tmp" 2>/dev/null \
     && [ -f "$tmp/svcrun" ]; then
    install -m 755 "$tmp/svcrun" "$DEST/svcrun"
    echo "installed $DEST/svcrun"
  else
    echo "note: release $tag has no svcrun build"
  fi
fi

case ":$PATH:" in
  *":$DEST:"*) ;;
  *) echo "note: $DEST is not on your PATH" ;;
esac

"$DEST/uproot-rs" --help 2>&1 | head -n 1 || true
