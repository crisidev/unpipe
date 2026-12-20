#!/bin/sh
# Changes files through symlinked directories (Debian: /var/run is /run,
# /bin, /sbin and /lib are /usr/...): the disk diff sees the real paths, and
# every change here must still be credited to the process that made it.
set -e
sudo mkdir /var/run/unpipe-dir                     # mkdir: /run/unpipe-dir
sudo ln -s /usr/bin/true /bin/unpipe-link          # symlink: /usr/bin/unpipe-link
echo hi > /tmp/unpipe-moved
sudo mv /tmp/unpipe-moved /sbin/unpipe-moved       # rename: /usr/sbin/unpipe-moved
sudo mkdir /lib/unpipe-lib                         # mkdir: /usr/lib/unpipe-lib
sudo install -m 644 /dev/null /usr/local/bin/unpipe-target
ln -s /usr/local/bin/unpipe-target "$HOME/unpipe-alias"
sudo chmod 755 "$HOME/unpipe-alias"                # chmod follows: /usr/local/bin/unpipe-target
cd /var/lib && sudo mkdir ../run/unpipe-rel        # relative, through ..: /var/run/unpipe-rel
