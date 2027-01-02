#!/usr/bin/env bash
# Move the unkernel pins (kernel/unkernel.nix) to its newest release of the
# base bundle, or to BASE: the source at that release's commit and the bundle
# we take the initramfs from; then build (our kernel patches must still
# apply); the dev shell then uses it. Linux's own pin moves by hand, when
# kernel/build.sh's LINUX_BASE is another (checked).
# Then run the fixtures before committing.
#
#   kernel/update-unkernel.sh [BASE]     as v270102-85a488a
set -euo pipefail
cd "$(dirname "$0")/.."
repo=pithings/unkernel
base=${1:-}
if [ -z "$base" ]; then
	base=$(curl -fsS "https://api.github.com/repos/$repo/releases?per_page=50" | python3 -I -c 'import json,sys; print(next(r["tag_name"][5:] for r in json.load(sys.stdin) if r["tag_name"].startswith("base-v")))')
fi
case $base in *[!0-9a-fv-]* | "") echo "not a base release: $base" >&2; exit 1 ;; esac
url="https://github.com/$repo/releases/download/base-$base"
rev=$(curl -fsSL "$url/base.json" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["commit"])')
case $rev in *[!0-9a-f]* | "") echo "not a commit: $rev" >&2; exit 1 ;; esac
old=$(sed -n 's/^  rev = "\([0-9a-f]*\)";/\1/p' kernel/unkernel.nix)
if [ "$rev" = "$old" ]; then echo "already at $base"; exit 0; fi
linux=$(curl -fsS "https://raw.githubusercontent.com/$repo/$rev/kernel/build.sh" | sed -n 's/^LINUX_BASE=\([0-9a-f]*\)$/\1/p')
grep -q "LINUX_BASE $linux " kernel/unkernel.nix || { echo "unkernel is on another Linux now ($linux): move linuxSrc in kernel/unkernel.nix first" >&2; exit 1; }
hash=$(nix flake prefetch --json "github:$repo/$rev" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["hash"])')
bundle=$(nix store prefetch-file --json "$url/unkernel-smp.wasm" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["hash"])')
sed -i -e "s|^  rev = \"$old\";|  rev = \"$rev\";|" \
	-e "s|^  baseRelease = \"[^\"]*\";|  baseRelease = \"$base\";|" \
	-e "/^    repo = \"unkernel\";/,/^  };/s|^    hash = \"sha256-[^\"]*\";|    hash = \"$hash\";|" \
	-e "/^  released = fetchurl {/,/^  };/s|^    hash = \"sha256-[^\"]*\";|    hash = \"$bundle\";|" kernel/unkernel.nix
for want in "$rev" "$base" "$hash" "$bundle"; do
	grep -qF "\"$want\"" kernel/unkernel.nix || { echo "kernel/unkernel.nix was not rewritten: no $want" >&2; exit 1; }
done
echo "unkernel $old -> $rev ($base)"
echo "changes: https://github.com/$repo/compare/$old...$rev"
nix build .#kernel .#images --no-link
echo "now run the fixtures (testdata/fixtures/*.sh) before committing"
