// The keys a terminal sends for what the reader types (src/term.ts).
import assert from "node:assert/strict";
import { test } from "node:test";
import { keyBytes } from "../src/term.ts";

const k = (key: string, mods: { ctrlKey?: boolean; altKey?: boolean; shiftKey?: boolean } = {}, selecting = false) =>
  keyBytes({ key, ctrlKey: false, altKey: false, shiftKey: false, ...mods }, selecting);

test("keys as a terminal sends them", () => {
  assert.equal(k("Enter"), "\r");
  assert.equal(k("Backspace"), "\x7f");
  assert.equal(k("ArrowUp"), "\x1b[A");
  assert.equal(k("ArrowLeft", { altKey: true }), "\x1b\x1b[D");
  assert.equal(k("Tab", { shiftKey: true }), "\x1b[Z");
  assert.equal(k("c", { ctrlKey: true }), "\x03");
  assert.equal(k("D", { ctrlKey: true, shiftKey: true }), "\x04");
  assert.equal(k("[", { ctrlKey: true }), "\x1b");
  assert.equal(k("x", { altKey: true }), "\x1bx");
});

test("text and the browser's own keys are left alone", () => {
  // Plain text comes through the input event.
  assert.equal(k("a"), undefined);
  assert.equal(k("é"), undefined);
  assert.equal(k("Shift"), undefined);
  assert.equal(k("F5"), undefined);
  // Ctrl-C with text selected copies it.
  assert.equal(k("c", { ctrlKey: true }, true), undefined);
  assert.equal(k("1", { ctrlKey: true }), undefined);
});
