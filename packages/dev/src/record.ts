// A run's result as a file: what buildReport reads, saved by `--record FILE`
// so a report can be built again without the VM (the findings' tests
// replay recorded runs). JSON, gzipped: Maps and bigints are tagged.
import { gunzipSync, gzipSync } from "node:zlib";
import type { ReportMeta } from "../../core/src/report.ts";
import type { RunResult } from "../../core/src/engine.ts";
import { fromTagged, toTagged } from "../../core/src/tagged.ts";

/** Bump when RunResult changes shape: old recordings are refused, not misread. */
export const RECORD_VERSION = 1;

export interface Recording {
  run: RunResult;
  meta: ReportMeta;
}

/** JSON that keeps Maps and bigints (tagged.ts), gzipped. */
export const packJson = (value: unknown): Buffer => gzipSync(toTagged(value));
export const unpackJson = (data: Uint8Array): any => fromTagged(gunzipSync(data).toString("utf8"));

export function saveRun(rec: Recording): Buffer {
  return packJson({ unpipeRecord: RECORD_VERSION, ...rec });
}

export function loadRun(data: Uint8Array): Recording {
  const doc = unpackJson(data);
  if (doc?.unpipeRecord !== RECORD_VERSION) throw new Error(`not an unpipe run record of version ${RECORD_VERSION}`);
  return { run: doc.run, meta: doc.meta };
}
