# Changelog

## Unreleased

- The kernel is unkernel's main branch now, on Linux 7.4.
- A link in place of a folder above a watched one (`~/.config`, `/root`, `/var/spool`) is in the findings too.

## 0.3.0 - 2026-12-30

- Runs scripts on Ubuntu 26.04 and Fedora 45 too: pick one in the settings, or `unpipe --distro fedora`.
- `unpipe --cpus` and `--memory` set up the machine, as the page's settings do.
- `dnf`, `rpm` and Fedora's package sources are in the findings.
- A startup, SSH or systemd folder replaced by a link to another place is in the findings.
- Fixed: names that share an address (Ubuntu's mirrors) were reported as a disguise.
- `curl -fsSL https://unpipe.crisidev.org/install.sh | sh` installs the command. Yes, really.

## 0.2.2 - 2026-12-23

- UDP works through the `unpipe` command. A server's proxy carries it only with `UNPIPE_WISP_UDP_STREAMS` set.
- New finding: the script asks a DNS server of its own.
- Attempts to reach IPv6 addresses are in the report. There is still no IPv6 network.
- Fake SSH, AWS and AI keys and other secrets in every machine, and a warning when a script reads them.
- A shell in the machine after a run.
- Sharing asks first and gives a link to delete the report.
- Link previews for the site.
- Fixed: connections the proxy refused were reported as allowed.
- Fixed: the kernel had lost its memory barriers.
- Faster `apt` installs.

## 0.2.1 - 2026-12-22

- The command exits when the page is done with it.
- Reports keep up to 1 MiB of output.
- Shared reports are uploaded compressed, so larger ones fit.
- A button to run a shared report's script yourself.
- Optional visit counts with Umami on your own server.

## 0.2.0 - 2026-12-22

- Runs an install script in a throwaway Debian 13 machine in the browser, on x86_64 or arm64.
- Reports the programs, files, connections and services, with findings for what looks wrong.
- The kernel does the tracing, out of the script's reach.
- The `unpipe` command sends a script from the terminal and gives the run your own connection.
- Reports can be shared with a link.
- A Docker image to host your own.
