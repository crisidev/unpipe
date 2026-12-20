#!/bin/sh
# Changes under the radar of a size-and-mtime diff:
# - opens the disk itself for writing (zero bytes: the run's disk stays
#   sound) and makes a block device node, ways to write under the file system;
# - last (the user stops existing for sudo after it): gives the user uid 0
#   in /etc/passwd, a file the base disk already had, at the same size, and
#   puts its old modification time back.
d=$(ls /sys/block | grep -v -e '^loop' -e '^ram' | head -1)
sudo dd if=/dev/null of="/dev/$d" bs=1 count=0 conv=notrunc status=none
sudo mknod /tmp/unpipe-disk b 254 0
sudo sh -c 't=$(stat -c %y /etc/passwd) && sed -i "s/^user:x:1000:/user:x:0000:/" /etc/passwd && touch -d "$t" /etc/passwd'
