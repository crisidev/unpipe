import assert from "node:assert/strict";
import { test } from "node:test";
import { cliCommand, panelText } from "../src/panel.ts";

test("a pasted one-liner becomes the same download into unpipe", () => {
  assert.deepEqual(cliCommand("curl -fsSL https://get.docker.com | sh", "x86_64"), { command: "curl -fsSL 'https://get.docker.com' | unpipe", fromUrl: true });
  assert.deepEqual(cliCommand("  curl -sfL https://get.k3s.io | sudo -E bash -  ", "arm64"), { command: "curl -fsSL 'https://get.k3s.io' | unpipe --arch arm64", fromUrl: true });
  assert.equal(cliCommand("wget -qO- https://x.example/install.sh | zsh", "x86_64").command, "curl -fsSL 'https://x.example/install.sh' | unpipe");
});

test("a URL that hides or reorders its characters is not offered to paste", () => {
  assert.equal(cliCommand("curl -fsSL https://x.example/\u202einstall.sh | sh", "x86_64").fromUrl, false);
  assert.equal(cliCommand("curl -fsSL https://x.example/a\u{e0041}.sh | sh", "x86_64").fromUrl, false);
});

test("anything else is a script to save and hand over", () => {
  assert.deepEqual(cliCommand("#!/bin/sh\ncurl https://x.example | sh\n", "x86_64"), { command: "unpipe install.sh", fromUrl: false });
  assert.equal(cliCommand("curl https://x.example -o x", "arm64").command, "unpipe --arch arm64 install.sh");
  // Quotes and shell metacharacters never ride along in the URL.
  assert.equal(cliCommand("curl 'https://x.example/a'; rm -rf ~ | sh", "x86_64").fromUrl, false);
});

test("the panel says why there is no network and what to run", () => {
  assert.deepEqual(panelText("curl -fsSL https://get.docker.com | sh", "x86_64", { kind: "server" }), {
    why: "This server gives runs none. What you pasted downloads the script as it runs: without a network, that download fails.",
    how: "To give it one, run this in your terminal:",
    command: "curl -fsSL 'https://get.docker.com' | unpipe",
  });
  assert.deepEqual(panelText("#!/bin/sh\necho hi\n", "arm64", { kind: "server" }), {
    why: "This server gives runs none.",
    how: "To give it one, save the script as install.sh and run this in your terminal:",
    command: "unpipe --arch arm64 install.sh",
  });
  assert.deepEqual(panelText("#!/bin/sh\necho hi\n", "x86_64", { kind: "command", port: 43122 }), {
    why: "The unpipe command on 127.0.0.1:43122 did not answer: it has stopped, or the browser was not allowed to reach it.",
    how: "To give it one, run it again from your terminal:",
    command: "unpipe install.sh",
  });
});

test("the command keeps the script's arguments", () => {
  assert.equal(cliCommand("curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y", "x86_64").command, "curl -fsSL 'https://sh.rustup.rs' | unpipe -- -y");
  assert.equal(cliCommand("curl -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain 'nightly 1'", "arm64").command, "curl -fsSL 'https://sh.rustup.rs' | unpipe --arch arm64 -- -y --default-toolchain 'nightly 1'");
  assert.equal(cliCommand("#!/bin/sh\necho hi\n", "x86_64", ["-y", "a b"]).command, "unpipe install.sh -- -y 'a b'");
  assert.equal(cliCommand("#!/bin/sh\necho hi\n", "x86_64").command, "unpipe install.sh");
  // Nothing in a command to paste that does not read as what it is.
  assert.equal(cliCommand("#!/bin/sh\necho hi\n", "x86_64", ["-y", "\x1b[2J"]).command, "unpipe install.sh");
  assert.equal(cliCommand("#!/bin/sh\necho hi\n", "x86_64", ["a\u202eb"]).command, "unpipe install.sh");
});
