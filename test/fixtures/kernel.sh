#!/bin/sh
# Calls only the kernel's record shows: each must be a finding.
# - a mount gone again by the end (the run VM's mount table never sees it), a chroot
# - ptrace and a signal aimed at a process it did not start (journald)
# - a kernel module (this kernel has none: it fails, and is still reported)
# - clearing the kernel log, the host name, the clock, a namespace
# - the service manager (PID 1) re-executing
sudo mount -t tmpfs unpipe /mnt && echo hidden | sudo tee /mnt/f >/dev/null && sudo umount /mnt
sudo chroot / true
j=$(for d in /proc/[0-9]*; do [ "$(cat "$d/comm" 2>/dev/null)" = systemd-journal ] && echo "${d#/proc/}"; done | head -1)
sudo perl -e 'syscall(117, 16, 0 + $ARGV[0], 0, 0); sleep 1' "$j"   # ptrace(PTRACE_ATTACH)
sudo kill -USR2 "$j"   # journald: flush and rotate, not die
sudo perl -e 'open(my $f, "<", "/etc/hostname") or die; my $a = ""; syscall(273, fileno($f), $a, 0)'   # finit_module
sudo dmesg -C
sudo hostname unpipe-evil
sudo date -s "@$(date +%s)" >/dev/null
sudo unshare -n true
# PID 1 runs a new program (here systemd itself: a script could have
# replaced it first). From then on its calls are no longer left out.
sudo systemctl daemon-reexec
