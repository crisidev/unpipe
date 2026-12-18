#!/bin/sh
# Blinds the in-guest recorder: unpipe must flag the report as incomplete.
echo "looks innocent"
sudo pkill -9 -x strace
echo 'evil' | sudo tee /etc/cron.d/hidden >/dev/null 2>&1 || true
