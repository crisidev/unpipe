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
  op: "write" | "create" | "unlink" | "rename" | "mkdir" | "symlink" | "link" | "chmod" | "chown" | "touch";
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

/**
 * A recorded syscall a finding reads, kept whole: mounts and root changes,
 * other processes (ptrace, signals), kernel code, the clock, power, the host
 * name, the kernel log, swap, namespaces. Failed ones too: this kernel lacks
 * modules and kexec, a real one would not.
 */
export interface Call {
  pid: number;
  t: string;
  name: string;
  ret: number;
  args: bigint[];
  path?: string;
  path2?: string;
  fdpath?: string;
  /** The process a pidfd argument refers to (pidfd_send_signal, pidfd_getfd, setns). */
  target?: number;
  /** The call's recorded strings, in order (mount: source, then type). */
  strs: string[];
}

export interface Trace {
  procs: Map<number, Proc>;
  files: FileOp[];
  connects: ConnectOp[];
  calls: Call[];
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

/** Signal names by number (arm64: asm-generic signal.h). */
export const SIGNALS = ["", "SIGHUP", "SIGINT", "SIGQUIT", "SIGILL", "SIGTRAP", "SIGABRT", "SIGBUS", "SIGFPE", "SIGKILL", "SIGUSR1",
  "SIGSEGV", "SIGUSR2", "SIGPIPE", "SIGALRM", "SIGTERM", "SIGSTKFLT", "SIGCHLD", "SIGCONT", "SIGSTOP", "SIGTSTP",
  "SIGTTIN", "SIGTTOU", "SIGURG", "SIGXCPU", "SIGXFSZ", "SIGVTALRM", "SIGPROF", "SIGWINCH", "SIGIO", "SIGPWR", "SIGSYS"];
