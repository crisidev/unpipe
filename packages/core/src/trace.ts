// What the kernel's trace (src/ktrace.ts) records, as the report reads it:
// processes, file changes and connection attempts.

/** What a program is built for, when it is not arm64 (the kernel's x86 front end, unkernel's x86-exp). */
export type Isa = "x86-64" | "i386";

/**
 * A process (or thread). The kernel gives a pid again once it is free, and
 * a root script can choose one (clone3's set_tid): a pid alone does not name
 * a process. The kernel's start time does: pid and start time together are
 * one process, kept under its own key in Trace.procs.
 */
export interface Proc {
  /** Its key in Trace.procs, what events and parents refer to. */
  key: number;
  pid: number;
  /** The key of the process (or thread) that made it. */
  parent?: number;
  /** Its start time (CLOCK_MONOTONIC, seconds); unknown for one seen only before the recording. */
  born?: number;
  thread: boolean;
  /** What it ran when the trace began (processes that never exec while it runs: systemd, journald). */
  exe?: string;
  /** Successful execs, in order; uid: the uid the kernel recorded with the exec call (the caller's: a setuid program's own shows in what it runs next); absent in older recordings. */
  execs: { path: string; argv: string[]; t: string; byKernel?: boolean; isa?: Isa; uid?: number }[];
  /** When the recording saw it made (its clone): unset for one older than the recording. */
  start?: string;
  exit?: { code?: number; signal?: string; t: string };
  /** Effective uid when first seen. */
  uid?: number;
  /** cgroup v2 path at its last exec: /system.slice/NAME.service for a service. */
  cgroup?: string;
}

export interface FileOp {
  /** The key of the process that made the change. */
  proc: number;
  t: string;
  op: "write" | "create" | "unlink" | "rename" | "mkdir" | "symlink" | "link" | "chmod" | "chown" | "touch";
  path: string;
  /** rename/link: the source; symlink: the target. */
  from?: string;
  mode?: string;
}

/** The bait (bait.ts) a process opened to read, by its path in BAIT. */
export interface ReadOp {
  proc: number;
  t: string;
  path: string;
}

export interface ConnectOp {
  proc: number;
  t: string;
  family: string;
  host?: string;
  port?: number;
  path?: string;
  result: string;
  /** From the socket() that made its fd; absent when the trace cannot tell, and in older recordings. */
  transport?: "tcp" | "udp";
}

/**
 * A recorded syscall a finding reads, kept whole: mounts and root changes,
 * other processes (ptrace, signals), kernel code, the clock, power, the host
 * name, the kernel log, swap, namespaces. Failed ones too: this kernel lacks
 * modules and kexec, a real one would not.
 */
export interface Call {
  /** The caller's key. Pids in the arguments (and target) are the guest's, as given: resolve with procAt. */
  proc: number;
  t: string;
  name: string;
  ret: number;
  args: bigint[];
  path?: string;
  path2?: string;
  fdpath?: string;
  /** The pid of the process a pidfd argument refers to (pidfd_send_signal, pidfd_getfd, setns). */
  target?: number;
  /** The call's recorded strings, in order (mount: source, then type). */
  strs: string[];
}

/**
 * An argument the kernel takes as an int: the register's low 32 bits. The
 * rest is the caller's to fill with anything, and a Number of all 64 loses
 * the low ones.
 */
export const int = (x: bigint): number => Number(BigInt.asIntN(32, x));

export interface Trace {
  procs: Map<number, Proc>;
  /** pid → the keys of every process that had it, in the order they were seen. */
  pids: Map<number, number[]>;
  files: FileOp[];
  /** Bait opened to read; absent in recordings from before there was any. */
  reads?: ReadOp[];
  connects: ConnectOp[];
  calls: Call[];
  /** The key of the script's shell: the process that exec'd with the run's marker. */
  root?: number;
  /**
   * The keys of unpipe's launcher: the root's ancestors made while the
   * trace ran (the shells that give the script its terminal). The trace
   * keeps nothing of theirs; the kernel's samples still list them (by key,
   * SampleProc.key), and these say which they are.
   */
  launcher?: number[];
}

/**
 * The process that had pid at time t (seconds): of those with the pid, the
 * last one started by then (one seen only before the recording started
 * before anything in it).
 */
export function procAt(trace: Trace, pid: number, t: string | number): Proc | undefined {
  let best: Proc | undefined;
  for (const k of trace.pids.get(pid) ?? []) {
    const p = trace.procs.get(k)!;
    const born = p.born ?? -Infinity;
    if (born <= Number(t) && (!best || born >= (best.born ?? -Infinity))) best = p;
  }
  return best;
}

/** The program a process (or, before its first exec, its nearest ancestor) runs. */
export function procExe(trace: Trace, key: number | undefined): string | undefined {
  for (let p = key !== undefined ? trace.procs.get(key) : undefined, n = 0; p && n < 64; n++) {
    const e = p.execs.at(-1);
    if (e) return e.path;
    if (p.exe) return p.exe;
    p = p.parent !== undefined ? trace.procs.get(p.parent) : undefined;
  }
  return undefined;
}

/** Signal names by number (arm64: asm-generic signal.h). */
export const SIGNALS = ["", "SIGHUP", "SIGINT", "SIGQUIT", "SIGILL", "SIGTRAP", "SIGABRT", "SIGBUS", "SIGFPE", "SIGKILL", "SIGUSR1",
  "SIGSEGV", "SIGUSR2", "SIGPIPE", "SIGALRM", "SIGTERM", "SIGSTKFLT", "SIGCHLD", "SIGCONT", "SIGSTOP", "SIGTSTP",
  "SIGTTIN", "SIGTTOU", "SIGURG", "SIGXCPU", "SIGXFSZ", "SIGVTALRM", "SIGPROF", "SIGWINCH", "SIGIO", "SIGPWR", "SIGSYS"];
