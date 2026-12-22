// The terminal a script's output is shown through (src/ansi.ts): what it
// understands, and that nothing else a script prints gets through as more
// than text.
import assert from "node:assert/strict";
import { test } from "node:test";
import { CLASSES, MAX_COLUMNS, plainText, renderTerminal, Screen } from "../src/ansi.ts";

const text = (s: string) => renderTerminal(s).map(plainText);

test("plain lines, with the terminal's own line ends", () => {
  assert.deepEqual(text("one\r\ntwo\nthree"), ["one", "two", "three"]);
  assert.deepEqual(text("one\n"), ["one"]);
  assert.deepEqual(text(""), []);
  assert.deepEqual(text("a\n\nb\n"), ["a", "", "b"]);
});

test("colours and styles become class names from the fixed set", () => {
  const [line] = renderTerminal("\x1b[1;32m==>\x1b[0m plain \x1b[38;5;196mred\x1b[39m \x1b[38;2;122;162;247mblue\x1b[m \x1b[4;2mx\x1b[22;24my");
  assert.deepEqual(line, [
    { text: "==>", cls: "f2 sb so" },
    { text: " plain ", cls: "so" },
    { text: "red", cls: "f1 so" },
    { text: " ", cls: "so" },
    { text: "blue", cls: "f4 so" },
    { text: " ", cls: "so" },
    { text: "x", cls: "sd su so" },
    { text: "y", cls: "so" },
  ]);
  const wild = renderTerminal("\x1b[7mi\x1b[0;31;41msame\x1b[0;97;104mbright\x1b[0;8;5;9mhidden\x1b[0;38;9;1mbad\x1b[0;48;5;999mbad");
  for (const l of wild) for (const s of l) for (const c of s.cls.split(" ").filter(Boolean)) assert.ok(CLASSES.has(c), c);
  assert.equal(wild[0][0].cls, "fi bi so");
  // A colour on itself would hide the text: the background is dropped.
  assert.equal(wild[0][1].cls, "f1 so");
  assert.equal(wild[0][2].cls, "f15 b12 so");
  // Hidden, blink and strike are not styles here.
  assert.equal(wild[0][3].cls, "so");
});

test("a carriage return writes over the line, erase-in-line clears its end", () => {
  assert.deepEqual(text("downloading  10%\rdownloading  55%\rdownloading 100%\n"), ["downloading 100%"]);
  assert.deepEqual(text("a long line\rshort\x1b[K\n"), ["short"]);
  assert.deepEqual(text("a long line\rshort\n"), ["shortg line"]);
  assert.deepEqual(text("abcdef\x1b[2K\rx"), ["x"]);
  assert.deepEqual(text("abcdef\b\b\b\x1b[1KX"), ["   Xef"]);
  assert.deepEqual(text("spin |\b/\b-\bdone"), ["spin done"]);
  assert.deepEqual(renderTerminal("\x1b[31mred\rgr\x1b[32me\x1b[0m")[0], [{ text: "gr", cls: "f1 so" }, { text: "e", cls: "f2 so" }]);
});

test("every other escape sequence is dropped, never passed on", () => {
  assert.deepEqual(text("a\x1b[2Jb\x1b[10;20Hc\x1b[?25ld\x1b[5Ae\x1b[?1049hf\x1b[6ng"), ["abcdefg"]);
  // Titles, hyperlinks, clipboard (OSC), device strings: the text between stays, the rest goes.
  assert.deepEqual(text("\x1b]0;a title\x07shown"), ["shown"]);
  assert.deepEqual(text("\x1b]8;;http://evil.example\x1b\\link\x1b]8;;\x1b\\ after"), ["link after"]);
  assert.deepEqual(text("\x1b]52;c;ZXZpbA==\x07\x1bP1$r0m\x1b\\\x1b_apc\x1b\\\x1b^pm\x1b\\ok"), ["ok"]);
  assert.deepEqual(text("\x1b(B\x1b)0\x1b=\x1b>\x1b7\x1b8\x1bMok"), ["ok"]);
  // An unfinished string hides one line at most.
  assert.deepEqual(text("\x1b]0;never closed\nnext line"), ["", "next line"]);
  assert.deepEqual(text("\x1b[31\nnext"), ["", "next"]);
});

test("control, zero-width and bidi characters are shown", () => {
  assert.deepEqual(text("a\x01b\x7fc\x9bd"), ["a\\x01b\\x7fc\\x9bd"]);
  assert.deepEqual(text("rtl \u202e gpj.exe \u2066x\u200b\ufeff"), ["rtl \\u202e gpj.exe \\u2066x\\u200b\\ufeff"]);
  assert.deepEqual(text("a\u00adb\u061cc\u{e0041}d"), ["a\\u00adb\\u061cc\\u{e0041}d"]);
  assert.deepEqual(text("bell\x07 nul\x00 tab\there"), ["bell nul tab\there"]);
  assert.deepEqual(text("emoji 🙂 ünï"), ["emoji 🙂 ünï"]);
});

test("a chunk may end anywhere", () => {
  const whole = "\x1b[1;32mgreen\x1b[0m \x1b]0;title\x07 50%\r100%\x1b[K\r\ndone 🙂\n";
  for (let cut = 1; cut < whole.length; cut++) {
    const s = new Screen();
    const lines = [...s.write(whole.slice(0, cut)), ...s.write(whole.slice(cut))];
    assert.deepEqual(lines.map(plainText), ["100%", "done 🙂"], `cut at ${cut}`);
  }
});

test("a line without end breaks", () => {
  const lines = text("x".repeat(MAX_COLUMNS * 2 + 5));
  assert.deepEqual(lines.map((l) => l.length), [MAX_COLUMNS, MAX_COLUMNS, 5]);
});

test("output is grey, stderr tinted where known, and the shell's echo of a command white", () => {
  const s = new Screen();
  const lines = [...s.write("+ apt-get install curl\n", "stderr"), ...s.write("Reading package lists\n", "stdout"), ...s.write("E: no such package\n", "stderr")];
  assert.deepEqual(lines, [[{ text: "+ apt-get install curl", cls: "sx" }], [{ text: "Reading package lists", cls: "so" }], [{ text: "E: no such package", cls: "se" }]]);
  // Nested echoes too; a colour the program chose stays, with its stream.
  assert.deepEqual(s.write("++ uname -m\n", "stderr"), [[{ text: "++ uname -m", cls: "sx" }]]);
  assert.deepEqual(s.write("\x1b[31mfail\x1b[0m\n", "stderr"), [[{ text: "fail", cls: "f1 se" }]]);
  // Streams share a line, as on a terminal; a "+" on stdout is not an echo.
  s.write("50% ", "stdout");
  assert.deepEqual(s.write("warn\n", "stderr"), [[{ text: "50% ", cls: "so" }, { text: "warn", cls: "se" }]]);
  // On a terminal the streams are one: an echo is known by its "+ " alone.
  assert.deepEqual(s.write("+ make\nok\n", "stdout"), [[{ text: "+ make", cls: "sx" }], [{ text: "ok", cls: "so" }]]);
  // After a progress bar, on its line: still the echo.
  s.write("\rprogress 1/3", "stdout");
  assert.deepEqual(s.write("+ sleep 1\n", "stderr"), [[{ text: "progress 1/3", cls: "so" }, { text: "+ sleep 1", cls: "sx" }]]);
  for (const c of ["so", "se", "sx"]) assert.ok(CLASSES.has(c));
});
