#!/usr/bin/env bash
# install-tools.sh — download the pinned external scanners named in
# tools/tools.lock into ./.tools/bin, verifying each against its committed
# sha256. Re-running is idempotent: an already-installed, correctly-hashed
# binary is left in place. Only the host os/arch rows are installed.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
lock="$repo_root/tools/tools.lock"
bindir="$repo_root/.tools/bin"
mkdir -p "$bindir"

case "$(uname -s)" in
Darwin) os=darwin ;;
Linux) os=linux ;;
*) echo "install-tools: unsupported OS $(uname -s)" >&2; exit 1 ;;
esac
case "$(uname -m)" in
arm64 | aarch64) arch=arm64 ;;
x86_64 | amd64) arch=amd64 ;;
*) echo "install-tools: unsupported arch $(uname -m)" >&2; exit 1 ;;
esac

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

installed_any=0
while IFS=$'\t' read -r tool version t_os t_arch kind member sha url; do
  case "$tool" in ''|'#'*) continue ;; esac
  [ "$t_os" = "$os" ] && [ "$t_arch" = "$arch" ] || continue
  installed_any=1
  dest="$bindir/$tool"

  if [ -x "$dest" ] && [ "$(sha256_of "$dest" 2>/dev/null || true)" = "$sha" ]; then
    echo "ok    $tool $version (already installed)"
    continue
  fi

  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  echo "fetch $tool $version ($os/$arch)"
  curl -fsSL -o "$tmp/dl" "$url"

  case "$kind" in
  raw)
    got="$(sha256_of "$tmp/dl")"
    [ "$got" = "$sha" ] || { echo "install-tools: sha256 mismatch for $tool: got $got want $sha" >&2; exit 1; }
    mv "$tmp/dl" "$dest"
    ;;
  zip | targz)
    got="$(sha256_of "$tmp/dl")"
    [ "$got" = "$sha" ] || { echo "install-tools: sha256 mismatch for $tool archive: got $got want $sha" >&2; exit 1; }
    if [ "$kind" = zip ]; then unzip -oq "$tmp/dl" -d "$tmp/x"; else mkdir -p "$tmp/x" && tar -xzf "$tmp/dl" -C "$tmp/x"; fi
    src="$(find "$tmp/x" -type f -name "$member" | head -n1)"
    [ -n "$src" ] || { echo "install-tools: $member not found in $tool archive" >&2; exit 1; }
    mv "$src" "$dest"
    ;;
  *)
    echo "install-tools: unknown kind $kind for $tool" >&2; exit 1 ;;
  esac
  chmod +x "$dest"
  rm -rf "$tmp"; trap - EXIT
  echo "ok    $tool $version -> ${dest#"$repo_root"/}"
done <"$lock"

if [ "$installed_any" = 0 ]; then
  echo "install-tools: no tools pinned for $os/$arch in tools.lock" >&2
  exit 1
fi

echo
echo "Installed into $bindir. zerotrust doctor finds these automatically;"
echo "for internal/recon's own runs, add them to PATH or set the ZT_* vars:"
echo "  export PATH=\"$bindir:\$PATH\""
