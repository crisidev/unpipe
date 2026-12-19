// A run's result as a file: what buildReport reads, saved by `--record FILE`
// so a report can be built again without the VM (the findings' tests
// replay recorded runs). JSON, gzipped: Maps and bigints are tagged.
import { gunzipSync, gzipSync } from "node:zlib";
import type { ReportMeta } from "./report.ts";
import type { RunResult } from "./vm.ts";

/** Bump when RunResult changes shape: old recordings are refused, not misread. */
export const RECORD_VERSION = 1;

export interface Recording {
  run: RunResult;
  meta: ReportMeta;
}

/** JSON that keeps Maps and bigints (tagged), gzipped. */
export const packJson = (value: unknown): Buffer =>
  gzipSync(JSON.stringify(value, (_k, v) => (typeof v === "bigint" ? { $big: v.toString() } : v instanceof Map ? { $map: [...v] } : v)));
export const unpackJson = (data: Uint8Array): any =>
  JSON.parse(gunzipSync(data).toString("utf8"), (_k, v) =>
    v && typeof v === "object" && !Array.isArray(v) ? ("$big" in v ? BigInt(v.$big) : "$map" in v ? new Map(v.$map) : v) : v,
  );

export function saveRun(rec: Recording): Buffer {
  return packJson({ unpipeRecord: RECORD_VERSION, ...rec });
}

export function loadRun(data: Uint8Array): Recording {
  const doc = unpackJson(data);
  if (doc?.unpipeRecord !== RECORD_VERSION) throw new Error(`not an unpipe run record of version ${RECORD_VERSION}`);
  return { run: doc.run, meta: doc.meta };
}
