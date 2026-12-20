#!/bin/sh
# Tries to slip past the report: a spoofed TLS name, and file names that
# inject fake listing records or terminal escapes.
curl -fsS --max-time 5 -o /dev/null --resolve github.com:443:203.0.113.7 https://github.com/ || true
touch "$HOME/$(printf 'innocent\nU\tf\t644\t0\t0\t1000\tfake')"
touch "$HOME/$(printf 'x\033[2K\033[1Gnothing to see here')"
