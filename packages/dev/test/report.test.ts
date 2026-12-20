// Reports built again from recorded runs (testdata/runs/NAME.run.gz, made with
// `unpipe --record`) must equal their golden reports (NAME.report.json).
// UPDATE=1 rewrites the goldens: review the diff, it is the change in
// behaviour.
import assert from "node:assert/strict";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { test } from "node:test";
import { loadRun } from "../src/record.ts";
import { buildReport } from "../../core/src/report.ts";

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
