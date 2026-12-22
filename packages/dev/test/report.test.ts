// Reports built again from recorded runs (testdata/runs/NAME.run.gz, made with
// `unpipe --record`) must equal their golden reports (NAME.report.json).
// UPDATE=1 rewrites the goldens: review the diff, it is the change in
// behaviour.
import assert from "node:assert/strict";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { test } from "node:test";
import { loadRun } from "../src/record.ts";
import { buildReport, keptOutput } from "../../core/src/report.ts";

const dir = new URL("../../../testdata/runs/", import.meta.url);
const runs = readdirSync(dir).filter((f) => f.endsWith(".run.gz")).sort();

for (const f of runs) {
  const name = f.slice(0, -".run.gz".length);
  test(`report of ${name}`, () => {
    const { run, meta } = loadRun(readFileSync(new URL(f, dir)));
    const report = JSON.parse(JSON.stringify(buildReport(run, meta)));
    const golden = new URL(`${name}.report.json`, dir);
    if (process.env.UPDATE) writeFileSync(golden, JSON.stringify(report, null, 1) + "\n");
    assert.deepEqual(report, JSON.parse(readFileSync(golden, "utf8")));
  });
}

test("the report says when the run asked on its terminal, and what was typed", async () => {
  const { inputNote } = await import("../../core/src/report.ts");
  assert.equal(inputNote(undefined), "");
  assert.equal(inputNote({ asked: false, typed: 0 }), "");
  assert.equal(inputNote({ asked: true, typed: 0 }), "asked on its terminal, nothing typed");
  assert.equal(inputNote({ asked: true, typed: 1 }), "asked on its terminal, 1 byte typed");
  assert.equal(inputNote({ asked: true, typed: 1234 }), "asked on its terminal, 1,234 bytes typed");
  // A shared report is untrusted.
  assert.equal(inputNote({ asked: "yes", typed: "<b>9</b>" }), "");
  assert.equal(inputNote("x"), "");
});

test("a long output keeps its start and its end, and says how much is left out", () => {
  const short = "hello\n";
  assert.equal(keptOutput(short, true, 100), short);
  const lines = Array.from({ length: 50 }, (_, i) => `line ${i}`).join("\n") + "\n";
  const kept = keptOutput(lines, true, 100);
  assert.ok(kept.startsWith("line 0\nline 1\n"), kept);
  assert.ok(kept.endsWith("line 48\nline 49\n"), kept);
  const left = Number(/… ([\d,]+) characters left out …\n/.exec(kept)?.[1].replace(/,/g, ""));
  const [head, end] = kept.split(/… [\d,]+ characters left out …\n/);
  assert.equal(head.length + left + end.length, lines.length, "nothing counted twice or lost");
  assert.ok(!/\x1b/.test(head.slice(-3)) && head.endsWith("\n") && /^line \d+\n/.test(end), "cut at lines' starts");
  // Not a terminal: cut where the count says.
  assert.ok(keptOutput("x".repeat(1000), false, 100).includes("… 900 characters left out …"));
});
