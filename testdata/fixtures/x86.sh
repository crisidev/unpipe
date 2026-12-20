#!/bin/sh
# x86 programs, which the kernel runs itself (unkernel's x86 front end),
# on either architecture's distro. x86-ops.S changes files through x86-64's
# legacy calls (the trace must credit each to x86-ops, as on arm64) and
# runs /bin/true from a fork; i386-creat.S creates ~/i386 through int 0x80,
# which the trace does not record: the run must be marked incomplete, the
# file untraced; x86-int80.S, an x86-64 program, does the same through
# int 0x80 (its exec is [x86-64]: the calls must still count); x86-mount.S
# mounts, unshares and chroots as root through raw x86-64 calls.
echo H4sIAAAAAAACA62Uz0sCURDH31pK0UE7BNIhhC512W2DSjOjIkPBDv2WoIPmRhJqrLvQLYI6SPhf9EdIh+rmMegWdI0OlZ3qFNi8nVl7vqI6NOB+dz4z8948d2cP46kFj6Iw1zxsmnHvrtcRNkN8v6OVAizMvHD1wdUHfqeQB6qIGqSlXe2iPIXqBFNEvSXPVRb4DHp5f8TdPl2NEI98U8d7DdI5goPUH2mgPb11s3Rv5XzsT6aIjrZbKhiaXTZM7SA8LrlaRgZZGWzLICcDQwY7DJbN5ouaZdoG7yFZeaitgCaqscJLs3nxDB36vbU1RHmOzhyUqNRr/H+BoAeDWzw4C875l4xlzIhCRqI6FgcBuI6wD+EswjTCHYQxhJsIHxufDW0g6sGEY/SeIEF/A59O4BdOsIroveEURJy+EidX9nAtipHXhrPlBDzE5Kk/WV29DkDiFAQvD/EUMZ5YrzebfBf9ZlG/AfgAUIclQa6V9ueZyhf3DHMytJa1i5YdSqXmQ6Mjqq6GGVPNUi5jZZhqGQcWU/F+u1QoGEVwy7tly7QyWfY/ptDPQ36a+kxTt0c/vZRg3cIstM2PPDdk0owyP9W7n4PWHHVI88Pa5921PqofkfgQ1fezHz4KYAPC3qLNERz65fwfnpau3vAEAAA= | base64 -d | gunzip > /tmp/x86-ops
echo H4sIAAAAAAACA6t39XFjZGRkgAEmBmYGEO+IACODCZCWgUqZMCgwsDBoMLACSTYwH4QZwbgByAZhFihGmMYIxkdA5kHlGAQgokegdoCwFJANwqxQ+cCnJSkMmICRDcrQz8jPTdUvLU4t0s80tjBj2MEBFNy9BWjuziVAs8827ADZYHj7bINPZl52apGVQmhSaV5JqYKPj4uCkYGeoZ4FA4NeUX5KYkkig15JakUJg15yfm5uah6QUZxRXFJUkpjEQDxghGImIAa5YgvEGyjyIMAJZbPB/A71NwywQGl+qDoDKP8emjqYfRJAzIwk/gOIlbDYCwBLqFhh5AEAAA== | base64 -d | gunzip > /tmp/i386-creat
echo H4sIAAAAAAAC/6t39XFjYmRkgAEmBjsGEM9GEEwxOCAk4MCBwYKBBUiyAkk2IJ8FSR2QZkSmH0DFYTQHlGaE6kMCjMi0DZQHoxkEEJKsyPJQd8LoTqhyGA3TF/i0JIWNgSjAiMzRz80r0a+wMNPNzS/NK2HIy89LZSjJLUgrZtBn2BEMVODRa3vj/f//+94CtfGz7lgKEboCFPLoNd0HpkRPAylfw0u+hgeAKpZBVCwGihl+A/IFgBr3g8IXoXsaRPcskJJLnscPMTiwMEA0L4QoaADKAHnPgTxDIMMnMy87tchKwcfHRcHISM9Qz4KBQa8oPyWxJJFBryS1ooRBLzk/NzcV6AG94ozikqKSxCQG6gBGKIYlDwVGSPgpQENRBl/gAgEnVAwWN/D4ZESLRyhASzMM/FD9BmjiR6H6hRnwJDIgkABiZiz+ugFVoETA/QD53RnbQAMAAA== | base64 -d | gunzip > /tmp/x86-mount
echo H4sIAAAAAAAC/6t39XFjYmRkgAEmBjsGEM9EEEwxOEDFOxBKgGIWDCxAkhVIsgH5LEjqgDQjMv0AKg6jOaA0I1QfEmBEpg2hPBjNIICQZAW5DyoOcyeMloYqh9EwfYFPS1LYGIgCjMgc/Yz83FT90uLUIv3MvBILA5DYDpAnemUfvv//f+cSoOqzDTueg5z6n5/VJzMvO7XISsHHx0XByEjPUM+CgUGvKD8lsSSRQa8ktaKEQS85Pzc3NQ/IKM4oLikqSUxioAZghGImKF+BEeIPBahvBPF5Egg4oWKwMIKHKyNaeEIBWtwx8EP1G6CJ+0P1CzPgiWwgkABiZiz+SoIqUCLgfgCmlcr7yAIAAA== | base64 -d | gunzip > /tmp/x86-int80
chmod +x /tmp/x86-ops /tmp/i386-creat /tmp/x86-mount /tmp/x86-int80
/tmp/x86-ops
/tmp/i386-creat
/tmp/x86-int80
sudo /tmp/x86-mount
ls -la ~/x86 ~/i386 ~/int80
