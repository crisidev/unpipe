# Changelog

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

- First tagged release: the page, the `unpipe` command and the server image.
