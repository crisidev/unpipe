// What the run used, from the kernel's samples (ktrace.ts): the CPU of the
// run's own processes (the machine's are not the script's), memory, network
// bytes, the busiest programs, and who kept the CPU busy after the script
// ended (findings: process.busy-after-exit).
import type { RunResult } from "./engine.ts";

export interface ProcUse {
  pid: number;
  comm: string;
  /** User + system CPU time, seconds. */
  cpu: number;
  /** Its largest resident size seen, bytes. */
  rss: number;
}

export interface Resources {
  /** CPU time of the run's processes (made while it recorded), seconds. */
  cpu: number;
  /** Memory in use (total - available): the most seen, and at the first sample. */
  memory: { peak: number; start: number };
  /** The most user processes alive at once. */
  processes: number;
  /** TCP and UDP payload bytes the guest received and sent; absent in older recordings. */
  network?: { rx: number; tx: number };
  /** The run's busiest processes by CPU, at most TOP. */
  top: ProcUse[];
  /**
   * After the script ended: how long the samples watched (seconds), and the
   * CPU each of the run's processes used meanwhile, busiest first (only
   * those that used any; the machine's own are not the script's).
   */
  afterExit?: { seconds: number; procs: ProcUse[] };
}

const TOP = 5;
const cpuOf = (p: { utime: number; stime: number }) => (p.utime + p.stime) / 1e9;

/** What the run used; undefined without samples (older recordings). */
export function resources(r: RunResult): Resources | undefined {
  const samples = r.samples ?? [];
  if (!samples.length) return undefined;
  const used = (s: (typeof samples)[number]) => s.mem.total - s.mem.available;
  const run = new Map<number, ProcUse>();
  // unpipe's launcher is not the run's (Trace.launcher).
  const launcher = new Set(r.trace.launcher ?? []);
  for (const s of samples)
    for (const p of s.procs) {
      if (!p.made || (p.key !== undefined && launcher.has(p.key))) continue;
      const u = run.get(p.pid);
      run.set(p.pid, { pid: p.pid, comm: p.comm, cpu: Math.max(u?.cpu ?? 0, cpuOf(p)), rss: Math.max(u?.rss ?? 0, p.rss) });
    }
  const all = [...run.values()].sort((a, b) => b.cpu - a.cpu);
  const out: Resources = {
    cpu: all.reduce((n, p) => n + p.cpu, 0),
    memory: { peak: Math.max(...samples.map(used)), start: used(samples[0]) },
    processes: Math.max(...samples.map((s) => s.tasks)),
    network: r.netBytes,
    top: all.slice(0, TOP).filter((p) => p.cpu > 0),
  };
  // From the last sample before the script's exit (or a process's birth) to the last one.
  const root = r.trace.root !== undefined ? r.trace.procs.get(r.trace.root) : undefined;
  const end = root?.exit ? Number(root.exit.t) : undefined;
  const last = samples[samples.length - 1];
  if (end !== undefined && last.t > end) {
    const base = [...samples].reverse().find((s) => s.t <= end);
    const before = new Map((base?.procs ?? []).map((p) => [p.pid, cpuOf(p)]));
    const procs = last.procs
      .filter((p) => p.made && !(p.key !== undefined && launcher.has(p.key)))
      .map((p) => ({ pid: p.pid, comm: p.comm, cpu: cpuOf(p) - (p.born > (base?.t ?? -Infinity) ? 0 : (before.get(p.pid) ?? cpuOf(p))), rss: p.rss }))
      .filter((p) => p.cpu > 0)
      .sort((a, b) => b.cpu - a.cpu);
    out.afterExit = { seconds: last.t - (base?.t ?? end), procs };
  }
  return out;
}
