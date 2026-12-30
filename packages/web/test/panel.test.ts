import assert from "node:assert/strict";
import { test } from "node:test";
import { cliCommand, panelText, type Which } from "../src/panel.ts";

const X86: Which = { distro: "debian", arch: "x86_64", cpus: 2, memoryMiB: 2048 };
const ARM: Which = { ...X86, arch: "arm64" };

test("a pasted one-liner becomes the same download into unpipe", () => {
  assert.deepEqual(cliCommand("curl -fsSL https://get.docker.com | sh", X86), { command: "curl -fsSL 'https://get.docker.com' | unpipe", fromUrl: true });
  assert.deepEqual(cliCommand("  curl -sfL https://get.k3s.io | sudo -E bash -  ", ARM), { command: "curl -fsSL 'https://get.k3s.io' | unpipe --arch arm64", fromUrl: true });
  assert.equal(cliCommand("wget -qO- https://x.example/install.sh | zsh", X86).command, "curl -fsSL 'https://x.example/install.sh' | unpipe");
});

test("the command names a machine that is not the default", () => {
  assert.equal(cliCommand("curl -fsSL https://get.docker.com | sh", { distro: "fedora", arch: "arm64", cpus: 4, memoryMiB: 1024 }).command, "curl -fsSL 'https://get.docker.com' | unpipe --distro fedora --arch arm64 --cpus 4 --memory 1");
});

test("a URL that hides or reorders its characters is not offered to paste", () => {
  assert.equal(cliCommand("curl -fsSL https://x.example/\u202einstall.sh | sh", X86).fromUrl, false);
  assert.equal(cliCommand("curl -fsSL https://x.example/a\u{e0041}.sh | sh", X86).fromUrl, false);
});

test("anything else is a script to save and hand over", () => {
  assert.deepEqual(cliCommand("#!/bin/sh\ncurl https://x.example | sh\n", X86), { command: "unpipe install.sh", fromUrl: false });
  assert.equal(cliCommand("curl https://x.example -o x", ARM).command, "unpipe --arch arm64 install.sh");
  // Quotes and shell metacharacters never ride along in the URL.
  assert.equal(cliCommand("curl 'https://x.example/a'; rm -rf ~ | sh", X86).fromUrl, false);
});

test("the panel says why there is no network and what to run", () => {
  assert.deepEqual(panelText("curl -fsSL https://get.docker.com | sh", X86, { kind: "server" }), {
    why: "This server gives runs none. What you pasted downloads the script as it runs: without a network, that download fails.",
    how: "To give it one, run this in your terminal:",
    command: "curl -fsSL 'https://get.docker.com' | unpipe",
  });
  assert.deepEqual(panelText("#!/bin/sh\necho hi\n", ARM, { kind: "server" }), {
    why: "This server gives runs none.",
    how: "To give it one, save the script as install.sh and run this in your terminal:",
    command: "unpipe --arch arm64 install.sh",
  });
  assert.deepEqual(panelText("#!/bin/sh\necho hi\n", X86, { kind: "command", port: 43122 }), {
    why: "The unpipe command on 127.0.0.1:43122 did not answer: it has stopped, or the browser was not allowed to reach it.",
    how: "To give it one, run it again from your terminal:",
    command: "unpipe install.sh",
  });
});

test("the command keeps the script's arguments", () => {
  assert.equal(cliCommand("curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y", X86).command, "curl -fsSL 'https://sh.rustup.rs' | unpipe -- -y");
  assert.equal(cliCommand("curl -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain 'nightly 1'", ARM).command, "curl -fsSL 'https://sh.rustup.rs' | unpipe --arch arm64 -- -y --default-toolchain 'nightly 1'");
  assert.equal(cliCommand("#!/bin/sh\necho hi\n", X86, ["-y", "a b"]).command, "unpipe install.sh -- -y 'a b'");
  assert.equal(cliCommand("#!/bin/sh\necho hi\n", X86).command, "unpipe install.sh");
  // Nothing in a command to paste that does not read as what it is.
  assert.equal(cliCommand("#!/bin/sh\necho hi\n", X86, ["-y", "\x1b[2J"]).command, "unpipe install.sh");
  assert.equal(cliCommand("#!/bin/sh\necho hi\n", X86, ["a\u202eb"]).command, "unpipe install.sh");
});
