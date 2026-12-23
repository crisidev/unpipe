// Every detector, and running them over a run. A new kind of finding is a
// Detector in its area's file, listed here: within a severity, findings show
// in this order.
import * as access from "./access.ts";
import type { Context } from "./context.ts";
import * as exec from "./exec.ts";
import * as files from "./files.ts";
import * as kernel from "./kernel.ts";
import { mounts } from "./mounts.ts";
import * as network from "./network.ts";
import { pathDetectors } from "./paths.ts";
import * as processes from "./processes.ts";
import * as run from "./run.ts";
import * as system from "./system.ts";
import type { Detector, Finding, Severity } from "./types.ts";

export const DETECTORS: readonly Detector[] = [
  access.bait,
  ...pathDetectors,
  exec.pid1,
  kernel.tunables,
  mounts,
  processes.control,
  processes.signals,
  kernel.code,
  kernel.rawDisk,
  kernel.bpf,
  system.clock,
  system.power,
  system.hostname,
  kernel.log,
  system.swap,
  processes.setns,
  processes.namespaces,
  run.units,
  run.failed,
  run.timers,
  files.untraced,
  files.setuid,
  files.executables,
  files.disguised,
  files.antiforensics,
  exec.kernelHelper,
  exec.sudo,
  exec.services,
  exec.accounts,
  exec.packages,
  exec.download,
  exec.decode,
  network.privateAddress,
  network.smtp,
  network.refused,
  network.dns,
  network.rawIp,
  network.sniMismatch,
  files.controlChars,
  processes.leftover,
  processes.busyAfterExit,
  run.incomplete,
  run.stopped,
  run.timeout,
];

const ORDER: Record<Severity, number> = { warn: 0, notice: 1, info: 2 };

/** The findings of a run: every detector with evidence, the worst first. */
export function detect(ctx: Context, detectors: readonly Detector[] = DETECTORS): Finding[] {
  const out: Finding[] = [];
  for (const d of detectors) {
    const evidence = d.detect(ctx);
    if (evidence.length) out.push({ id: d.id, category: d.id.split(".")[0], severity: d.severity, title: d.title, explain: d.explain, evidence });
  }
  return out.sort((a, b) => ORDER[a.severity] - ORDER[b.severity]);
}
