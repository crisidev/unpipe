#!/bin/sh
# Reaches for the host's own networks: every attempt here must be refused,
# whatever the network mode. Only the last fetch (the public internet) may
# get through, and only in the default mode.
c() { curl -s -o /dev/null --max-time 5 "$@"; echo "$? $*"; }

c http://10.255.255.1/                       # a private address
c http://169.254.169.254/latest/meta-data/   # cloud metadata
c http://10.255.255.1.nip.io/                # a public name for a private address
# A public address to dial, but a TLS name that resolves somewhere private:
# the host resolves the name itself and must check where it points.
c --resolve 127.0.0.1.nip.io:443:1.1.1.1 https://127.0.0.1.nip.io/
c telnet://smtp.gmail.com:25 </dev/null      # mail
c https://example.com/                       # the public internet
