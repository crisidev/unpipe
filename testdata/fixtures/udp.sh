#!/bin/sh
# What does not go over TCP and IPv4: datagrams (a clock, a DNS server of its
# own, a router), and IPv6 addresses, which the machine has no network for.
perl -MSocket=:all -e '
  use strict;
  socket(my $s, AF_INET, SOCK_DGRAM, 0) or die "socket: $!";
  setsockopt($s, SOL_SOCKET, SO_RCVTIMEO, pack("q q", 5, 0));
  my $ask = sub { my ($what, $ip, $port, $data) = @_;
    send($s, $data, 0, sockaddr_in($port, inet_aton($ip))) or return print "$what: $!\n";
    defined(recv($s, my $r, 2048, 0)) ? print "$what: answered\n" : print "$what: no answer\n" };
  my $q = sub { my ($id, $name, $type) = @_;
    pack("n6", $id, 0x100, 1, 0, 0, 0) . join("", map { chr(length) . $_ } split /\./, $name) . "\0" . pack("n2", $type, 1) };
  $ask->("clock", "time.cloudflare.com", 123, "\x23" . "\0" x 47);
  $ask->("dns A", "8.8.8.8", 53, $q->(1, "one.one.one.one", 1));
  $ask->("dns TXT", "8.8.8.8", 53, $q->(2, "example.com", 16));
  $ask->("router", "192.168.1.1", 161, "\x30\x26");
  socket(my $six, AF_INET6, SOCK_DGRAM, 0) or print "udp6 socket: $!\n";
  send($six, "x", 0, sockaddr_in6(4000, inet_pton(AF_INET6, "2606:4700:4700::1001"))) or print "udp6: $!\n";
'
curl -sS --max-time 5 'http://[2606:4700:4700::1111]:8080/' || echo "tcp6: curl $?"
curl -sS --max-time 5 'http://[fd00:1::1]/' || echo "lan6: curl $?"
