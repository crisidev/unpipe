import assert from "node:assert/strict";
import { test } from "node:test";
import { cliCommand } from "../src/panel.ts";

test("a pasted one-liner becomes the same download into unpipe", () => {
  assert.deepEqual(cliCommand("curl -fsSL https://get.docker.com | sh", "x86_64"), { command: "curl -fsSL 'https://get.docker.com' | unpipe", fromUrl: true });
  assert.deepEqual(cliCommand("  curl -sfL https://get.k3s.io | sudo -E bash -  ", "arm64"), { command: "curl -fsSL 'https://get.k3s.io' | unpipe --arch arm64", fromUrl: true });
  assert.equal(cliCommand("wget -qO- https://x.example/install.sh | zsh", "x86_64").command, "curl -fsSL 'https://x.example/install.sh' | unpipe");
});

test("anything else is a script to save and hand over", () => {
  assert.deepEqual(cliCommand("#!/bin/sh\ncurl https://x.example | sh\n", "x86_64"), { command: "unpipe install.sh", fromUrl: false });
  assert.equal(cliCommand("curl https://x.example -o x", "arm64").command, "unpipe --arch arm64 install.sh");
  // Quotes and shell metacharacters never ride along in the URL.
  assert.equal(cliCommand("curl 'https://x.example/a'; rm -rf ~ | sh", "x86_64").fromUrl, false);
});
