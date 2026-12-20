// The run, in a Web Worker: the machine is loaded, restored and watched here,
// and the report built, so the kernel never runs on the page's thread (it
// would stall drawing, scrolling and input while the guest is busy). The
// page (main.ts) draws what this posts: the download, the phases, samples,
// the script's output as it comes, its exit, then the report. One worker
// serves every run of a page, so the compiled kernel is kept between runs.
import { runOn, type Arch, type HostCounters, type ScriptEnd } from "../../core/src/engine.ts";
import type { Sample } from "../../core/src/ktrace.ts";
import { buildReport, type Report } from "../../core/src/report.ts";
import { loadMachine, type Fetched, type MachineIndex } from "./machine.ts";
import { pageNet, type Network } from "./net.ts";
import { sha256 } from "./script.ts";

/** What the page asks for: one run. */
export interface RunRequest {
  index: MachineIndex;
  arch: Arch;
  mib: number;
  network: Network;
  script: Uint8Array;
  shell: "sh" | "bash";
  source: string;
  timeoutMs: number;
  graceMs: number;
  version: string;
}

/** What the worker tells the page, in order. */
export type RunEvent =
  | { t: "progress"; got: number; total: number }
  | { t: "fetched"; f: Fetched }
  | { t: "compiled"; ms: number }
  | { t: "loaded"; memoryMiB: number }
  | { t: "phase"; phase: string }
  | { t: "sample"; s: Sample; st: HostCounters }
  | { t: "output"; stream: "stdout" | "stderr"; chunk: string }
  | { t: "exit"; end: ScriptEnd }
  | { t: "done"; report: Report }
  | { t: "error"; message: string };

const post = (e: RunEvent) => (self as unknown as Worker).postMessage(e);

async function run(q: RunRequest) {
  const machine = await loadMachine(q.index, q.arch, q.mib, {
    progress: (got, total) => post({ t: "progress", got, total }),
    fetched: (f) => post({ t: "fetched", f }),
    compiled: (ms) => post({ t: "compiled", ms }),
  });
  post({ t: "loaded", memoryMiB: machine.memoryMiB });
  const net = pageNet(q.network, (m) => console.log(m));
  const timings: [string, number][] = [];
  let last = performance.now();
  try {
    const r = await runOn(
      machine,
      net,
      {
        script: q.script,
        shell: q.shell,
        args: [],
        timeoutMs: q.timeoutMs,
        graceMs: q.graceMs,
        arch: q.arch,
        progress: () => {},
        onSample: (s, st) => post({ t: "sample", s, st }),
        onOutput: (stream, chunk) => post({ t: "output", stream, chunk }),
        onExit: (end) => post({ t: "exit", end }),
      },
      (phase) => {
        const now = performance.now();
        timings.push([phase, Math.round(now - last)]);
        last = now;
        post({ t: "phase", phase });
      },
    );
    const report = buildReport(
      { ...r, timings },
      { source: q.source, sha256: await sha256(q.script), size: q.script.length, shell: q.shell, args: [], version: q.version, network: q.network.kind },
    );
    post({ t: "done", report });
  } finally {
    net.backend.close?.();
  }
}

let busy = false;
self.onmessage = (ev: MessageEvent<RunRequest>) => {
  if (busy) return post({ t: "error", message: "a run is already going on" });
  busy = true;
  run(ev.data)
    .catch((e: unknown) => post({ t: "error", message: e instanceof Error ? e.message : String(e) }))
    .finally(() => (busy = false));
};
