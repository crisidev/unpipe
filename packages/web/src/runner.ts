// The run, in a Web Worker: the machine is loaded, restored and watched here,
// and the report built, so the kernel never runs on the page's thread (it
// would stall drawing, scrolling and input while the guest is busy). The
// page (main.ts) draws what this posts: the download, the phases, samples,
// the script's output as it comes, its exit, then the report. One worker
// serves every run of a page, so the compiled kernel is kept between runs.
import { Keyboard, runOn, type Arch, type HostCounters, type ScriptEnd } from "../../core/src/engine.ts";
import type { Sample } from "../../core/src/ktrace.ts";
import { buildReport, DISK_UNREADABLE, type Report } from "../../core/src/report.ts";
import { loadMachine, type Fetched, type MachineIndex } from "./machine.ts";
import { pageNet, type Network } from "./net.ts";
import { sha256, utf8 } from "./script.ts";

/** What the page asks for: one run. */
export interface RunRequest {
  index: MachineIndex;
  arch: Arch;
  mib: number;
  cpus: number;
  /** The script's own arguments: sh -s -- ARGS. */
  args: string[];
  network: Network;
  script: Uint8Array;
  shell: "sh" | "bash";
  source: string;
  timeoutMs: number;
  graceMs: number;
  version: string;
  /** How wide the page's terminal is, in characters: the size of the script's own (engine.ts RunOptions.terminal). */
  cols: number;
}

/** What the worker tells the page, in order. */
export type RunEvent =
  | { t: "progress"; got: number; total: number }
  | { t: "fetched"; f: Fetched }
  | { t: "compiled"; ms: number }
  /** No saved machine has these CPUs and memory: one is booted (once in this browser). */
  | { t: "booting" }
  | { t: "booted"; ms: number }
  | { t: "loaded"; memoryMiB: number; cpus: number }
  | { t: "phase"; phase: string }
  | { t: "sample"; s: Sample; st: HostCounters }
  | { t: "output"; stream: "stdout" | "stderr"; chunk: string }
  | { t: "exit"; end: ScriptEnd }
  /** One of the run's programs opened its terminal to read: it may be waiting for the reader to type (KeysRequest). */
  | { t: "asked" }
  /** A machine file failed to come from the server during the run (once). */
  | { t: "disk"; problem: string }
  | { t: "done"; report: Report }
  | { t: "error"; message: string };

/** The script's terminal is as wide as the page's, and this tall (nothing the page shows depends on it). */
const TERMINAL_ROWS = 40;

const post = (e: RunEvent) => (self as unknown as Worker).postMessage(e);

/** What the reader types into the running script's terminal: keys as a terminal sends them. */
export interface KeysRequest {
  keys: string;
}

/** The running script's keyboard (one per run). */
let keyboard: Keyboard | undefined;

/**
 * The run's machine files that failed to come (the distro is read in pieces
 * as the guest needs it, so a server that lost it, or went away, fails the
 * guest's reads in the middle of a run): the first one, said once. Every
 * fetch of this worker goes through here, the SDK's too.
 */
let unreadable: string | undefined;
let watching = false;
const realFetch = self.fetch.bind(self);
self.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
  const url = new URL(input instanceof Request ? input.url : String(input), location.href);
  const note = (why: string) => {
    if (!watching || unreadable || !url.pathname.startsWith("/files/")) return;
    unreadable = `${DISK_UNREADABLE} (${url.pathname.replace(/^.*\//, "")}: ${why}): what the script did after that may have failed because of it`;
    post({ t: "disk", problem: unreadable });
  };
  try {
    const r = await realFetch(input, init);
    if (!r.ok) note(`HTTP ${r.status}`);
    return r;
  } catch (e) {
    note(e instanceof Error ? e.message : String(e));
    throw e;
  }
};

async function run(q: RunRequest) {
  const machine = await loadMachine(q.index, q.arch, q.cpus, q.mib, {
    progress: (got, total) => post({ t: "progress", got, total }),
    fetched: (f) => post({ t: "fetched", f }),
    compiled: (ms) => post({ t: "compiled", ms }),
    booting: () => post({ t: "booting" }),
    booted: (ms) => post({ t: "booted", ms }),
  });
  post({ t: "loaded", memoryMiB: machine.memoryMiB, cpus: machine.cpus });
  // From here a failed machine file is the run's problem, not the load's.
  unreadable = undefined;
  watching = true;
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
        args: q.args,
        timeoutMs: q.timeoutMs,
        graceMs: q.graceMs,
        arch: q.arch,
        progress: () => {},
        onSample: (s, st) => post({ t: "sample", s, st }),
        // On a terminal, as under `curl … | sh` typed at one: programs draw their colours and progress.
        terminal: { cols: q.cols, rows: TERMINAL_ROWS },
        onOutput: (stream, chunk) => post({ t: "output", stream, chunk }),
        onExit: (end) => post({ t: "exit", end }),
        keyboard: (keyboard = new Keyboard()),
        onAsk: () => post({ t: "asked" }),
      },
      (phase) => {
        const now = performance.now();
        timings.push([phase, Math.round(now - last)]);
        last = now;
        post({ t: "phase", phase });
      },
    );
    if (unreadable) r.integrity = { complete: false, problems: [unreadable, ...r.integrity.problems] };
    const report = buildReport(
      { ...r, timings },
      { source: q.source, sha256: await sha256(q.script), size: q.script.length, shell: q.shell, args: q.args, text: utf8(q.script), version: q.version, network: q.network.kind },
    );
    post({ t: "done", report });
  } catch (e) {
    // A run that failed after its disk did: the disk is why.
    if (unreadable) throw new Error(`The machine broke: ${unreadable}. Run it again.`);
    throw e;
  } finally {
    keyboard = undefined;
    watching = false;
    net.backend.close?.();
  }
}

let busy = false;
self.onmessage = (ev: MessageEvent<RunRequest | KeysRequest>) => {
  if ("keys" in ev.data) {
    if (typeof ev.data.keys === "string") keyboard?.type(ev.data.keys.slice(0, 4096));
    return;
  }
  if (busy) return post({ t: "error", message: "a run is already going on" });
  busy = true;
  run(ev.data as RunRequest)
    .catch((e: unknown) => post({ t: "error", message: e instanceof Error ? e.message : String(e) }))
    .finally(() => (busy = false));
};
