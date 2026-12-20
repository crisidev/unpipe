#!/usr/bin/env bash
# Move the unkernel pin (kernel/unkernel.nix) to the head of its branch, or to
# REV: prefetch the source, rewrite rev and hash, then build the bundle
# (our kernel patches must still apply); the dev shell then uses it.
# Then run the fixtures before committing.
#
#   kernel/update-unkernel.sh [REV]     default: the head of x86-exp
set -euo pipefail
cd "$(dirname "$0")/.."
branch=x86-exp
rev=${1:-}
if [ -z "$rev" ]; then
	rev=$(curl -fsS "https://api.github.com/repos/pithings/unkernel/commits/$branch" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["sha"])')
fi
case $rev in *[!0-9a-f]* | "") echo "not a commit: $rev" >&2; exit 1 ;; esac
old=$(sed -n 's/^  rev = "\([0-9a-f]*\)";/\1/p' kernel/unkernel.nix)
if [ "$rev" = "$old" ]; then echo "already at $rev"; exit 0; fi
hash=$(nix flake prefetch --json "github:pithings/unkernel/$rev" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["hash"])')
sed -i -e "s|^  rev = \"$old\";|  rev = \"$rev\";|" \
	-e "/^    repo = \"unkernel\";/,/^  };/s|^    hash = \"sha256-[^\"]*\";|    hash = \"$hash\";|" kernel/unkernel.nix
grep -q "\"$rev\"" kernel/unkernel.nix && grep -q "\"$hash\"" kernel/unkernel.nix || { echo "kernel/unkernel.nix was not rewritten" >&2; exit 1; }
echo "unkernel $old -> $rev ($hash)"
echo "changes: https://github.com/pithings/unkernel/compare/$old...$rev"
nix build .#kernel .#image-x86_64 .#image-arm64 --no-link
echo "now run the fixtures (testdata/fixtures/*.sh) before committing"
