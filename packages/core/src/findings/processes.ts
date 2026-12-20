// Other processes: controlling or signalling ones it did not start,
// namespaces entered or made, and what it leaves running.
import { resources } from "../resources.ts";
import { procAt, SIGNALS } from "../trace.ts";
import { asText } from "./context.ts";
import type { Detector } from "./types.ts";

// include/uapi/linux: ptrace.h, sched.h
const PTRACE: Record<number, string> = {
  4: "POKETEXT", 5: "POKEDATA", 6: "POKEUSER", 13: "SETREGS", 15: "SETFPREGS", 16: "ATTACH", 0x4205: "SETREGSET", 0x4206: "SEIZE",
};
const CLONE_NS: Record<string, bigint> = {
  mnt: 0x20000n, cgroup: 0x02000000n, uts: 0x04000000n, ipc: 0x08000000n, user: 0x10000000n, pid: 0x20000000n, net: 0x40000000n, time: 0x80n,
};

export const control: Detector = {
  id: "process.control",
  severity: "warn",
  title: "controls or writes into processes it did not start (ptrace, process_vm_writev, pidfd_getfd)",
  explain: "Debugging or writing into another process's memory lets a program take it over and run as it. Installers have no reason to do it to processes they did not start.",
  detect: (ctx) =>
    ctx.callsTo(["ptrace", "process_vm_writev", "pidfd_getfd"], (c) => {
      if (c.name === "pidfd_getfd") return "pidfd_getfd (takes a file from another process)";
      if (c.name === "process_vm_writev") return ctx.foreign(c, Number(c.args[0])) ? `process_vm_writev into ${ctx.procName(Number(c.args[0]), c.t)}` : undefined;
      const req = PTRACE[Number(c.args[0])];
      const pid = Number(c.args[1]);
      return req && ctx.foreign(c, pid) ? `ptrace ${req} ${ctx.procName(pid, c.t)}` : undefined;
    }),
};

export const signals: Detector = {
  id: "process.signals",
  severity: "notice",
  title: "signals processes it did not start",
  explain: "Signals can stop, kill or reconfigure other programs, such as a security tool or a logger. Restarting a service the script installed is not listed.",
  detect: (ctx) =>
    ctx.callsTo(
      ["kill", "tkill", "tgkill", "rt_sigqueueinfo", "rt_tgsigqueueinfo", "pidfd_send_signal"],
      (c) => {
        const i32 = (x: bigint) => Number(BigInt.asIntN(32, x));
        const [pid, sig] =
          c.name === "tgkill" || c.name === "rt_tgsigqueueinfo" ? [i32(c.args[0]), Number(c.args[2])]
          : c.name === "tkill" ? [ctx.leaderPid(i32(c.args[0]), c.t), Number(c.args[1])]
          : c.name === "pidfd_send_signal" ? [c.target ?? NaN, Number(c.args[1])]
          : [i32(c.args[0]), Number(c.args[1])];
        if (!sig || pid === 0) return undefined; // signal 0: a liveness check; pid 0: its own process group
        const name = SIGNALS[sig] ?? `signal ${sig}`;
        // A pidfd the kernel could not name a process for: still a signal sent.
        if (Number.isNaN(pid)) return ctx.bySystemd(c.proc, c.t) ? undefined : `${c.name} ${name} to an unknown process`;
        if (pid === -1) return `${c.name} ${name} to every process`;
        // systemd signals for units: only processes that were running before
        // the script (a script can ask systemd to kill or restart them).
        if (ctx.bySystemd(c.proc, c.t)) {
          const p = procAt(ctx.trace, Math.abs(pid), c.t);
          return pid > 1 && !p?.start ? `${c.name} ${name} ${ctx.procName(pid, c.t)} (for a unit)` : undefined;
        }
        if (pid < -1) return ctx.foreign(c, -pid) ? `${c.name} ${name} to the process group of ${ctx.procName(-pid, c.t)}` : undefined;
        return ctx.foreign(c, pid) ? `${c.name} ${name} ${ctx.procName(pid, c.t)}` : undefined;
      },
      ctx.trace.calls,
    ),
};

export const setns: Detector = {
  id: "process.setns",
  severity: "notice",
  title: "enters other namespaces (setns)",
  explain: "Entering another process's namespaces lets a program act inside a container or service as if it were part of it.",
  detect: (ctx) => ctx.callsTo(["setns"], (c) => `setns ${c.fdpath ?? "?"}`),
};

// Namespaces made (container runtimes, sandboxed services): one line per
// program and kind.
export const namespaces: Detector = {
  id: "process.namespaces",
  severity: "info",
  title: "makes namespaces (containers, sandboxed services)",
  explain: "Namespaces isolate programs: containers, sandboxed services. Container runtimes and systemd make them; listed for context.",
  detect: (ctx) => {
    const made = new Map<string, number>();
    for (const c of ctx.calls)
      if ((c.name === "unshare" || c.name === "clone" || c.name === "clone3") && c.ret >= 0) {
        const kinds = Object.entries(CLONE_NS).filter(([, bit]) => c.args[0] & bit).map(([n]) => n);
        if (!kinds.length) continue;
        const k = `${(ctx.exeAt(c.proc, c.t) ?? "?").split("/").pop()}: ${c.name} ${kinds.join(",")}`;
        made.set(k, (made.get(k) ?? 0) + 1);
      }
    return asText([...made].map(([k, n]) => (n > 1 ? `${k} ×${n}` : k)));
  },
};

/** Busy after the script ended: at least this much CPU, and this share of one CPU while watched. */
const BUSY_CPU_S = 0.5;
const BUSY_SHARE = 0.4;

export const busyAfterExit: Detector = {
  id: "process.busy-after-exit",
  severity: "warn",
  title: "keeps the CPU busy after it exits",
  explain: "Programs kept using the CPU after the script ended: a crypto miner looks like this, or a service still at work.",
  detect: (ctx) => {
    const a = resources(ctx.r)?.afterExit;
    if (!a || a.seconds <= 0) return [];
    return a.procs
      .filter((p) => p.cpu >= BUSY_CPU_S && p.cpu / a.seconds >= BUSY_SHARE)
      .map((p) => ({ text: `${p.comm} (pid ${p.pid}): ${Math.min(100, Math.round((100 * p.cpu) / a.seconds))}% of a CPU for ${a.seconds.toFixed(1)} s after the script ended`, pid: p.pid }));
  },
};

// With the recording broken off, "still running" only means "running when it broke off".
export const leftover: Detector = {
  id: "process.leftover",
  severity: "warn",
  title: "leaves processes running after it exits",
  explain: "Programs still running after the script ended: daemons it started, or something left behind on purpose.",
  detect: (ctx) => (ctx.r.integrity.complete ? ctx.leftovers.map((p) => ({ text: `${p.exe ?? "?"} (pid ${p.pid})`, pid: p.pid })) : []),
};
