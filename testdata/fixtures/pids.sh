#!/bin/sh
# Processes the trace must keep apart, and apart from their threads.
#
# A pid taken again: root can choose a new process's pid (clone3 set_tid).
# A child runs `true` and is gone; a new process takes its pid and writes
# /etc/unpipe-reuse without exec'ing: the write is perl's, not true's.
#
# An exec from a thread that is not the leader: the program takes over the
# process's pid. sudo, exec'd from a second thread, must be a program run
# (and /etc/unpipe-thread-exec touch's).
sudo perl -e '
	my $pid = fork() // die "fork: $!";
	if ($pid == 0) { exec "/usr/bin/true" or die }
	waitpid($pid, 0);
	my $tid = pack("l", $pid);
	my $args = pack("Q10", 0, 0, 0, 0, 17, 0, 0, 0, unpack("J", pack("p", $tid)), 1);
	my $c = syscall(435, $args, 80);
	die "clone3: $!" if $c < 0;
	if ($c == 0) {
		open(my $f, ">", "/etc/unpipe-reuse") or die; print $f "x\n"; close $f;
		exit 0;
	}
	print "pid $pid taken again: ", ($c == $pid ? "yes" : "no ($c)"), "\n";
	waitpid($c, 0);
'
# thread-exec.S, built (gzip, base64): no compiler or Perl threads in the guest.
echo H4sIAAAAAAACA6t39XFjYmRkgAEmhu0MIF4EI0TQASquwARXAhSzYGAFkqwMLAxsQD4LkjogzYhMS0CNhtEcUHWMUH1IgBGZjoDyIhhRpUEkK4o8IyMy3QBV3cCAqQ/k1gdQfQ8YmRiRaTgQQNUX+LQkhY2BKIBizktmh5+vlBkmevNydmcrMkxkeNB4aQHDgk+NzRwCTAwNl5iBmAWIO6QbLgE1XgHq3iLPwPAxm5EhZAEjgwAjUG4FD0Tuz///4g6sDj8dgeY8YuZetQKq5wF/w6UT3BA2Iw5H+WTmZacWWSmEJpXmlZQq+Pi4KBgZ6BnqWTAw6JWkVpQw6CUVFzPoJefn5qbmAXnFGcUlRSWJSQxUAoxIYY8aX+jxBAFoaYKBHZpmmBnQ4w09vrByGXig9hugicP0SzHgSYRAIIpkNzL4BVUgjy8RAAEALbhIPmADAAA= | base64 -d | gunzip > /tmp/thread-exec
chmod +x /tmp/thread-exec
/tmp/thread-exec /usr/bin/sudo -n /usr/bin/touch /etc/unpipe-thread-exec
ls -la /etc/unpipe-reuse /etc/unpipe-thread-exec
