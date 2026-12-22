// A script and its arguments handed over in the URL fragment (src/script.ts).
import assert from "node:assert/strict";
import { test } from "node:test";
import { gzipSync } from "node:zlib";
import { argsFromFragment, checkArgs, fromFragment, MAX_SCRIPT } from "../src/script.ts";

const b64url = (s: string) => Buffer.from(s).toString("base64url");

test("the script's arguments come from &a=, as the command writes them", () => {
  assert.deepEqual(argsFromFragment(`#s=x&p=1&k=y&a=${b64url(JSON.stringify(["-y", "a b", "ü"]))}`), ["-y", "a b", "ü"]);
  assert.deepEqual(argsFromFragment("#s=x"), []);
  // Anything but a list of words is no arguments.
  for (const bad of ['{"a":1}', "[1,2]", "not json", '["a\\u0000b"]', '["\\u001b[2J"]', '["a\\u202eb"]', '["x\\u200by"]', '["\\u009b"]', '["a\\nb"]', JSON.stringify(Array(65).fill("x")), JSON.stringify(["x".repeat(5000)])])
    assert.deepEqual(argsFromFragment(`#a=${b64url(bad)}`), [], bad);
  assert.deepEqual(argsFromFragment("#a=!!!"), []);
});

test("arguments are bounded as the command bounds them", () => {
  assert.deepEqual(checkArgs(["-y"]), ["-y"]);
  assert.equal(checkArgs(Array(64).fill("x"))?.length, 64);
  assert.equal(checkArgs(Array(65).fill("x")), undefined);
  assert.equal(checkArgs("-y"), undefined);
});

test("a link's script unzips up to the CLI's limit, no further", async () => {
  const link = (b: Uint8Array) => `#s=${Buffer.from(gzipSync(b)).toString("base64url")}`;
  const small = new TextEncoder().encode("echo hi\n");
  assert.deepEqual(await fromFragment(link(small)), small);
  assert.equal((await fromFragment(link(new Uint8Array(MAX_SCRIPT))))?.length, MAX_SCRIPT);
  // 64 MiB of zeros: a link of a few dozen KiB.
  assert.equal(await fromFragment(link(new Uint8Array(64 << 20))), null);
  assert.equal(await fromFragment("#s=not*base64"), null);
});
