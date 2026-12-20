#!/bin/sh
# What a miner leaves behind: a program that keeps the CPU busy after the
# script has ended, detached from it (process.busy-after-exit, and
# process.leftover). Here a shell loop, and nothing else.
setsid sh -c 'while :; do :; done' </dev/null >/dev/null 2>&1 &
echo "installed"
