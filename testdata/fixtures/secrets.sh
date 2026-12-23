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
# Swapped with another file, which is then read by its own name.
echo x >~/x && mv --exchange ~/x ~/.ssh/id_ed25519 && cat ~/x >/dev/null && mv --exchange ~/x ~/.ssh/id_ed25519
rm -f ~/x
# Mounted somewhere else, by a relative path, and the overlay's upper layer too.
sudo sh -c 'mkdir -p /mnt/k /mnt/d && cd /home/user && mount --bind .ssh /mnt/k && cat /mnt/k/id_ed25519 && umount /mnt/k
  touch .git-credentials && mount --bind /data/distros /mnt/d && cat /mnt/d/unpipe/upper/home/user/.git-credentials && umount /mnt/d' >/dev/null
echo done
