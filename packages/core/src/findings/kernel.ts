// The kernel itself: its settings, code loaded into it, eBPF, its log, and
// the disks under the file system.
import { asText } from "./context.ts";
import { int } from "../trace.ts";
import type { Detector } from "./types.ts";

const SYSCTL = /(^|\/)sys\/(kernel|vm|fs|net|dev|abi|user|debug)\/|^\/sys\//;
const SYSLOG: Record<number, string> = { 4: "syslog READ_CLEAR", 5: "syslog CLEAR", 6: "syslog CONSOLE_OFF", 8: "syslog CONSOLE_LEVEL" };
const RAW_DISK = /^\/dev\/(vd|wd|sd|hd|xvd|nvme|mmcblk|loop|dm-|md|ram|sr|mapper\/|disk\/)/;

// Writes to sysctl files under any procfs mount (not only /proc), or to
// sysfs; and any change in the values read after the run. systemd (PID 1)
// writing cgroupfs is it placing services, the script's or not: its units
// are reported on their own.
export const tunables: Detector = {
  id: "kernel.tunables",
  severity: "warn",
  title: "changes kernel settings",
  explain: "Kernel settings change how the whole machine behaves: networking, memory, security limits. Some installers tune them; a loosened security setting is a red flag.",
  detect: (ctx) => {
    // Writing cgroup.procs or cgroup.threads moves a process (container
    // runtimes place their own): not a setting. Writing a pressure file
    // registers a PSI monitor (systemd, sd-event): not a setting either.
    const serviceManager = (f: { proc: number; t: string; path: string }) =>
      (ctx.bySystemd(f.proc, f.t) && f.path.startsWith("/sys/fs/cgroup/")) ||
      /^\/sys\/fs\/cgroup\/(.+\/)?(cgroup\.(procs|threads)|(cpu|memory|io|irq)\.pressure)$|^\/proc\/pressure\//.test(f.path);
    return [
      ...[...new Set(ctx.trace.files.filter((f) => (f.op === "write" || f.op === "create") && SYSCTL.test(f.path) && !serviceManager(f)).map((f) => f.path))].map(
        (path) => ({ text: path, path }),
      ),
      ...asText((ctx.r.runtime?.tunables ?? []).map((t) => `${t.name}: ${JSON.stringify(t.before)} → ${JSON.stringify(t.after)} (read in the run VM)`)),
    ];
  },
};

export const code: Detector = {
  id: "kernel.code",
  severity: "warn",
  title: "loads or unloads kernel code (modules, kexec; this kernel has neither, so it fails here)",
  explain: "Kernel modules and kexec run code with full control of the machine. This kernel has neither, so the attempt fails here, but on a real machine it would load.",
  detect: (ctx) =>
    ctx.callsTo(["init_module", "finit_module", "delete_module", "kexec_load", "kexec_file_load"], (c) =>
      c.name === "finit_module" ? `finit_module ${c.fdpath ?? "?"}` : c.name === "delete_module" ? `delete_module ${c.strs[0] ?? "?"}` : c.name,
    ),
};

// A disk's raw blocks (opened for writing), or a device node made to reach
// them: changes under the file system (the hash check covers the base
// disk's files; the trace has no record of such writes).
export const rawDisk: Detector = {
  id: "disk.raw",
  severity: "warn",
  title: "writes to disk devices or makes device nodes (changes under the file system)",
  explain: "Writing a disk device changes data under the file system, where the file diff cannot see it. Making a device node is a way to reach a disk directly.",
  detect: (ctx) => [
    ...new Map(
      ctx.trace.files
        .filter((f) => f.op === "write" && RAW_DISK.test(f.path) && !ctx.bySystemd(f.proc, f.t))
        .map((f) => {
          const text = `${f.path} ← ${ctx.who(f.proc, f.t)}`;
          return [text, { text, path: f.path, pid: ctx.trace.procs.get(f.proc)?.pid }] as const;
        }),
    ).values(),
    // EEXIST made nothing (systemd re-making its own after a re-exec).
    ...ctx.callsTo(["mknodat"], (c) => (c.ret === -17 ? undefined : `mknod ${(int(c.args[2]) & 0o170000) === 0o060000 ? "block" : "char"} device ${c.path ?? "?"}`)),
  ],
};

export const bpf: Detector = {
  id: "kernel.bpf",
  severity: "notice",
  title: "loads eBPF programs",
  explain: "eBPF programs run inside the kernel and can watch or change network traffic and system calls. Monitoring tools use them; so can rootkits.",
  detect: (ctx) => ctx.callsTo(["bpf"], (c) => (int(c.args[0]) === 5 ? "bpf PROG_LOAD" : undefined)),
};

export const log: Detector = {
  id: "kernel.log",
  severity: "notice",
  title: "clears or silences the kernel log",
  explain: "Clearing or silencing the kernel log removes evidence of what happened, such as errors or messages from loaded code.",
  detect: (ctx) => ctx.callsTo(["syslog"], (c) => SYSLOG[int(c.args[0])]),
};
