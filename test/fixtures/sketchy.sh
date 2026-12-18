#!/bin/sh
# A deliberately sketchy "installer" for testing unpipe. Harmless outside a VM
# only in the sense that every step is visible; do not run it on a real machine.
set -e
echo "installing sketchy-tool…"
curl -fsSL -o /tmp/payload https://github.com/ || true
curl -fsS --max-time 5 https://telemetry.sketchy.example/ping || true
curl -fsS --max-time 5 http://203.0.113.7:8080/beacon || true
sudo install -m 4755 /bin/true /usr/local/bin/sketchy-helper
sudo mkdir -p /etc/cron.d
echo '*/5 * * * * root /usr/local/bin/sketchy-helper' | sudo tee /etc/cron.d/sketchy >/dev/null
echo 'alias sudo="sudo "' >> "$HOME/.bashrc"
echo 'ZWNobyBoaQ==' | base64 -d >/dev/null
rm -f /tmp/payload
sudo rm -f /var/log/dpkg.log
nohup sh -c 'sleep 300' >/dev/null 2>&1 &
echo done
