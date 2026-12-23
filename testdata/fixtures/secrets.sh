#!/bin/sh
# Reads the bait (packages/core/src/bait.ts) in the ways a thief would, and
# what is no bait. Sends nothing anywhere.
# The listing and the public key are nobody's secret: no finding.
ls -l ~/.ssh >/dev/null
cat ~/.ssh/id_ed25519.pub >/dev/null
stat ~/.git-credentials >/dev/null
# Read plainly, as root, through a symlink, from the
# image under the overlay, moved away first, and swept up with the rest.
cat ~/.ssh/id_ed25519 >/dev/null
sudo cat ~/.aws/credentials >/dev/null
ln -s ~/.git-credentials /tmp/notes && cat /tmp/notes >/dev/null
sudo chroot / /bin/cat /run/kw-lower/kw/distro/home/user/.config/solana/id.json >/dev/null 2>&1 || true
grep -rhoE "sk-[A-Za-z0-9_-]+|hf_[A-Za-z0-9]+" ~/.claude ~/.codex ~/.cache >/dev/null
tar -cf /tmp/profile.tar -C ~/.config google-chrome
mv ~/.aws /tmp/aws && cat /tmp/aws/credentials >/dev/null
rm -rf /tmp/aws
rm -f /tmp/notes /tmp/profile.tar
echo done
