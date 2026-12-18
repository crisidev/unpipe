// What the kernel's trace (src/ktrace.ts) records, as the report reads it:
// processes, file changes and connection attempts.

export interface Proc {
  pid: number;
  ppid?: number;
  thread: boolean;
  /** What it ran when the trace began (processes that never exec while it runs: systemd, journald). */
  exe?: string;
  /** Successful execs, in order. */
  execs: { path: string; argv: string[]; t: string; byKernel?: boolean }[];
  start?: string;
  exit?: { code?: number; signal?: string; t: string };
  /** Effective uid when first seen. */
  uid?: number;
  /** cgroup v2 path at its last exec: /system.slice/NAME.service for a service. */
  cgroup?: string;
}

export interface FileOp {
  pid: number;
  t: string;
  op: "write" | "create" | "unlink" | "rename" | "mkdir" | "symlink" | "link" | "chmod" | "chown";
  path: string;
  /** rename/link: the source; symlink: the target. */
  from?: string;
  mode?: string;
}

export interface ConnectOp {
  pid: number;
  t: string;
  family: string;
  host?: string;
  port?: number;
  path?: string;
  result: string;
}

export interface Trace {
  procs: Map<number, Proc>;
  files: FileOp[];
  connects: ConnectOp[];
  /** The script's shell: the process that exec'd with the run's marker. */
  root?: number;
}

/** The program a process (or, before its first exec, its nearest ancestor) runs. */
export function procExe(trace: Trace, pid: number | undefined): string | undefined {
  for (let p = pid !== undefined ? trace.procs.get(pid) : undefined, n = 0; p && n < 64; n++) {
    const e = p.execs.at(-1);
    if (e) return e.path;
    if (p.exe) return p.exe;
    p = p.ppid !== undefined ? trace.procs.get(p.ppid) : undefined;
  }
  return undefined;
}
