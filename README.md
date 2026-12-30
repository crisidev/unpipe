<p align="center">
  <img src="packages/web/static/logo.svg" width="96" height="96" alt="unpipe">
</p>

<h1 align="center">unpipe</h1>

<p align="center"><em>Don't pipe it, unpipe it.</em></p>

<p align="center">
  <a href="https://github.com/crisidev/unpipe/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/crisidev/unpipe/ci.yml?branch=main&amp;style=for-the-badge&amp;label=ci" alt="CI"></a>
  <a href="https://github.com/crisidev/unpipe/actions/workflows/release.yml"><img src="https://img.shields.io/github/actions/workflow/status/crisidev/unpipe/release.yml?style=for-the-badge&amp;label=release" alt="Release"></a>
  <a href="https://crates.io/crates/unpipe"><img src="https://img.shields.io/crates/v/unpipe?style=for-the-badge" alt="crates.io version"></a>
  <a href="https://crates.io/crates/unpipe"><img src="https://img.shields.io/crates/d/unpipe?style=for-the-badge" alt="crates.io downloads"></a>
  <a href="https://hub.docker.com/r/crisidev/unpipe"><img src="https://img.shields.io/docker/v/crisidev/unpipe?sort=semver&amp;style=for-the-badge&amp;label=docker" alt="Docker image version"></a>
  <a href="https://hub.docker.com/r/crisidev/unpipe"><img src="https://img.shields.io/docker/pulls/crisidev/unpipe?style=for-the-badge" alt="Docker pulls"></a>
  <a href="https://github.com/crisidev/unpipe/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue?style=for-the-badge" alt="MIT license"></a>
</p>

`curl -fsSL https://example.com/install.sh | sh` runs a stranger's script on
your machine. unpipe runs it first in a throwaway Linux machine inside your
browser tab, watches everything it does, and shows you a report: the programs
it ran, the files it changed, the connections it made, and findings for what
looks wrong.

**Try it:** [unpipe.crisidev.org](https://unpipe.crisidev.org). Paste a
script, or send one from your terminal:

```sh
curl -fsSL https://get.docker.com | unpipe
```

The script goes to the page in the URL's fragment and runs in your tab. It
never reaches a server unless you share the report.

![sketchy.sh, a test installer, running in unpipe: the boot steps, the script's output, and the machine's CPU, memory, network and disk beside it](.github/screenshot.png)

## How it works

The machine is a Linux kernel compiled to WebAssembly
([unkernel](https://unkernel.dev)), booting Debian 13, Ubuntu 26.04 or Fedora 45
with systemd on x86_64 or arm64, with 1, 2 or 4 CPUs and 1, 2 or 4 GiB of
memory. The page restores a saved machine, so it is ready in about a second.

The kernel itself records every program started, file written and connection
made, where the script cannot hide or stop it. When the run ends, the disk is
compared with a clean copy of the machine. The machine also holds fake SSH,
AWS and AI keys, saved passwords and a crypto wallet, and a script that opens
one gets a warning.

After a run you can open a shell in the machine as the script left it.

The script gets the public internet through the `unpipe` command on your
computer, or through the server's proxy if it offers one. It never gets your
local network: loopback, private, link-local, CGNAT and reserved addresses
are refused, whatever a name resolves to. With neither the command nor a
proxy, connections are recorded and refused.

The report puts all this together, and each finding links to the program,
file or connection behind it. You can share a report with a link, and delete
it with another.

A script can tell it is in a sandbox and behave, so a clean report does not
prove it is safe on your machine. The
[how it works](https://unpipe.crisidev.org/how-it-works.html) page has the
other limits and the details.

## The command

`unpipe` opens the page with the script and gives the run your own
connection, through a proxy on `127.0.0.1` that only that page can use.

```sh
curl -fsSL https://get.docker.com | unpipe
unpipe install.sh
unpipe --distro fedora --arch arm64 install.sh  # Debian on x86_64 by default
curl -sSf https://sh.rustup.rs | unpipe -- -y   # arguments for the script, as sh -s -- -y
unpipe --site https://your.host install.sh      # your own server
```

Install it with, yes, `curl | sh`
([read it first](packages/web/static/install.sh)), which puts the
[release](https://github.com/crisidev/unpipe/releases) binary in
`~/.local/bin` (Linux on x86_64 and arm64, macOS on Apple silicon; on an Intel
Mac, use Cargo). Or use Cargo, or run it with Nix:

```sh
curl -fsSL https://unpipe.crisidev.org/install.sh | sh
cargo install unpipe
nix run github:crisidev/unpipe
```

It works with Chrome and Firefox. Safari does not let a page reach a local
command, so runs there have no network.

## Host it

The server is one binary in a container image, for amd64 and arm64. It
serves the page, the saved machines and shared reports, and optionally the
network proxy.

```sh
docker run -p 8080:8080 -v ./data:/data docker.io/crisidev/unpipe
```

The image runs as user 65534 and writes shared reports under `/data/reports`.
Its settings are environment variables, listed on the
[docs](https://unpipe.crisidev.org/docs.html#server) page. The proxy is off
unless `UNPIPE_WISP=on`. With it on, scripts from strangers connect out from
wherever the server runs, so send that traffic through a VPN and list your
own addresses in `UNPIPE_REFUSE`.

## Develop

Everything builds with Nix; `nix develop` (or direnv) gives the toolchain,
the kernel and the distro images.

```sh
nix flake check                 # builds, Rust tests and clippy, TS checks and tests
npm run check && npm test       # TypeScript: type checks and tests
cargo test                      # Rust: the command, the server, the proxy
nix build .#site .#files        # the page, and the saved machines
nix build .#container           # the server's image

# A run from the terminal, without the browser (the dev CLI):
node packages/dev/src/cli.ts testdata/fixtures/sketchy.sh
node packages/dev/src/cli.ts --cpus 4 --json https://get.docker.com
```

| Path | What |
|---|---|
| `packages/core` | The engine: the run, the kernel trace, the disk diff, findings, the report |
| `packages/web` | The page: the machine in a Web Worker, the terminal, the report view |
| `packages/dev` | The dev CLI, and the saved machines' build |
| `crates/cli` | `unpipe`, the command |
| `crates/server` | The server: page, machines, reports, proxy |
| `crates/wisp` | The network proxy (Wisp) and its policy |
| `testdata/fixtures` | Scripts that try to get past the report; their recorded reports are in `testdata/runs` |

The dev CLI's runs go out through your own connection (private addresses
are still refused): run only scripts you trust with it.

## License

MIT
