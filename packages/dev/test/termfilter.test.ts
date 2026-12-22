// The script's output made safe for the dev command's terminal (src/termfilter.ts).
import assert from "node:assert/strict";
import { test } from "node:test";
import { TermFilter } from "../src/termfilter.ts";

const f = (...chunks: string[]) => {
  const t = new TermFilter();
  return chunks.map((c) => t.write(c)).join("");
};

test("text, colours and cursor moves pass", () => {
  assert.equal(f("hi\tthere\r\n"), "hi\tthere\r\n");
  assert.equal(f("\x1b[1;31mred\x1b[0m"), "\x1b[1;31mred\x1b[0m");
  assert.equal(f("50%\r\x1b[2K\x1b[3A"), "50%\r\x1b[2K\x1b[3A");
  assert.equal(f("naïve 日本 ✓"), "naïve 日本 ✓");
});

test("everything else is dropped, also across chunks", () => {
  // OSC 52 sets the clipboard; OSC 0 the title; both end with BEL or ST.
  assert.equal(f("a\x1b]52;c;ZWNobyBoaQ==\x07b"), "ab");
  assert.equal(f("a\x1b]0;tit", "le\x1b", "\\b"), "ab");
  // DCS, APC, private modes, device queries, reset, C1 forms.
  assert.equal(f("a\x1bP+q544e\x1b\\b"), "ab");
  assert.equal(f("a\x1b_x\x1b\\\x1b[?1049h\x1b[6n\x1b[c\x1bcb"), "ab");
  assert.equal(f("a\x9d0;x\x9cb\x9b31mc"), "ab\x1b[31mc");
  assert.equal(f("a\x1b(Bb\x07\x00\x7fc"), "abc");
  assert.equal(f("\x1b[", "3", "2m", "x"), "\x1b[32mx");
});
