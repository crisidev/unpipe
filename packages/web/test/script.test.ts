// A script and its arguments handed over in the URL fragment (src/script.ts).
import assert from "node:assert/strict";
import { test } from "node:test";
import { argsFromFragment, checkArgs } from "../src/script.ts";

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
