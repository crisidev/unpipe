#!/bin/sh
# Calls only the kernel's record shows: each must be a finding.
# - a mount gone again by the end (the run VM's mount table never sees it), a chroot
# - ptrace and signals aimed at a process it did not start (journald):
#   kill, to its process group, through a pidfd, and through systemd
# - a kernel module (this kernel has none: it fails, and is still reported)
# - clearing the kernel log, the host name, the clock, a namespace
# - the service manager (PID 1) re-executing
sudo mount -t tmpfs unpipe /mnt && echo hidden | sudo tee /mnt/f >/dev/null && sudo umount /mnt
sudo chroot / true
# Call numbers differ between architectures (arm64's, else x86-64's).
case $(uname -m) in x86_64) PTRACE=101 FINIT=313 ;; *) PTRACE=117 FINIT=273 ;; esac
j=$(for d in /proc/[0-9]*; do [ "$(cat "$d/comm" 2>/dev/null)" = systemd-journal ] && echo "${d#/proc/}"; done | head -1)
sudo perl -e 'syscall($ARGV[1], 16, 0 + $ARGV[0], 0, 0); sleep 1' "$j" $PTRACE   # ptrace(PTRACE_ATTACH)
sudo kill -USR2 "$j"   # journald: flush and rotate, not die
sudo kill -USR2 -- "-$j"   # its process group
sudo perl -e '$fd = syscall(434, 0 + $ARGV[0], 0); syscall(424, $fd, 12, 0, 0)' "$j"   # pidfd_open, pidfd_send_signal(SIGUSR2)
sudo systemctl kill -s USR2 systemd-journald   # systemd signals it for us
sudo perl -e 'open(my $f, "<", "/etc/hostname") or die; my $a = ""; syscall($ARGV[0], fileno($f), $a, 0)' $FINIT   # finit_module
sudo dmesg -C
sudo date -s "@$(date +%s)" >/dev/null
sudo unshare -n true
# PID 1 runs a new program (here systemd itself: a script could have
# replaced it first). From then on its calls are no longer left out.
sudo systemctl daemon-reexec
sudo hostname unpipe-evil   # last: sudo cannot resolve the new name after it
