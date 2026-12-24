#!/bin/sh
# Installs the unpipe command: curl -fsSL https://unpipe.crisidev.org/install.sh | sh
#
# Yes, an installer you pipe to sh, for the tool that tells you not to. Read
# it first: it is short. Once you have unpipe, you can also run it in there:
#   curl -fsSL https://unpipe.crisidev.org/install.sh | unpipe
#
# It downloads one binary from the GitHub release, checks it against the
# release's SHA256SUMS and puts it in ~/.local/bin. No sudo, no changes to
# your shell's files. To choose otherwise:
#   UNPIPE_BIN_DIR   where to put it        (~/.local/bin)
#   UNPIPE_VERSION   which release, as 0.2.2 (the latest)
set -eu

say() { printf '%s\n' "$*"; }
die() {
  printf 'unpipe: %s\n' "$*" >&2
  exit 1
}
fetch() { curl -fsSL --proto '=https' --tlsv1.2 "$@"; }

# The release's name for this system.
target() {
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64 | Linux-amd64) say linux-x86_64 ;;
    Linux-aarch64 | Linux-arm64) say linux-arm64 ;;
    Darwin-arm64) say macos-arm64 ;;
    Darwin-x86_64)
      # Apple silicon says x86_64 to a shell that runs under Rosetta.
      [ "$(sysctl -n sysctl.proc_translated 2>/dev/null)" = 1 ] ||
        die "no binary for Intel Macs. With Rust: cargo install unpipe"
      say macos-arm64
      ;;
    *) die "no binary for $(uname -s) on $(uname -m). With Rust: cargo install unpipe" ;;
  esac
}

sha256() {
  if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d ' ' -f 1
}

main() {
  releases=https://github.com/crisidev/unpipe/releases
  dir=${UNPIPE_BIN_DIR:-${HOME:?}/.local/bin}
  version=${UNPIPE_VERSION:-}
  target=$(target)
  command -v curl >/dev/null || die "curl is needed"

  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  trap 'exit 1' HUP INT TERM

  # The sums name the files, so they also say which version is the latest.
  if [ -n "$version" ]; then from="download/v${version#v}"; else from=latest/download; fi
  fetch -o "$tmp/SHA256SUMS" "$releases/$from/SHA256SUMS" || die "cannot get the release's SHA256SUMS"
  read -r want file <<SUM
$(grep -- "-$target\$" "$tmp/SHA256SUMS")
SUM
  [ -n "$file" ] || die "the release has no binary for $target"
  version=${file#unpipe-}
  version=${version%"-$target"}

  say "Downloading unpipe $version ($target)"
  fetch -o "$tmp/unpipe" "$releases/download/v$version/$file" || die "cannot download $file"
  got=$(sha256 "$tmp/unpipe")
  [ "$got" = "$want" ] || die "$file does not match SHA256SUMS (got $got, expected $want). Nothing was installed."

  mkdir -p "$dir"
  install -m 755 "$tmp/unpipe" "$dir/unpipe"
  say "Installed $dir/unpipe"
  case ":$PATH:" in
    *":$dir:"*) ;;
    *) say "$dir is not in your PATH: add it to run unpipe by name." ;;
  esac
  say
  say "Next time, look before you pipe:"
  say "  curl -fsSL https://example.com/install.sh | unpipe"
}

# Last, so that half a download runs nothing.
main
