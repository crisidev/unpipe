// What every detector reads: the run, its files with who changed them, and
// helpers that name processes and calls the same way in every finding.
import { hostPort } from "../address.ts";
import type { Change } from "../fsdiff.ts";
import type { Connection } from "../net.ts";
import type { ProcessReport } from "../report.ts";
import { type Call, type Proc, procAt, procExe, type Trace } from "../trace.ts";
import type { RunResult } from "../engine.ts";
import type { Evidence } from "./types.ts";

export type FileReport = Omit<Change, "src"> & { by?: string };
export type DeletedReport = { path: string; by?: string };

// Guest-controlled text (paths, argv, host names) is kept raw in the report;
// a renderer escapes it: in a terminal, control characters become \xNN, so a
// script cannot forge report lines.
export const CONTROL = /[\x00-\x1f\x7f-\x9f]/;
export const esc = (s: string) => s.replace(/[\x00-\x1f\x7f-\x9f]/g, (ch) => `\\x${ch.charCodeAt(0).toString(16).padStart(2, "0")}`);

/** Plain lines as evidence; uniqueText drops repeats. */
export const asText = (xs: string[]): Evidence[] => xs.map((text) => ({ text }));
export const uniqueText = (xs: string[]): Evidence[] => asText([...new Set(xs)]);

// Decoding recorded calls' results.
const ERRNO: Record<number, string> = {
  1: "EPERM", 2: "ENOENT", 3: "ESRCH", 9: "EBADF", 13: "EACCES", 14: "EFAULT", 16: "EBUSY", 17: "EEXIST",
  19: "ENODEV", 20: "ENOTDIR", 22: "EINVAL", 38: "ENOSYS", 95: "EOPNOTSUPP",
};

export interface Context {
  r: RunResult;
  trace: Trace;
  /** Programs run (processes that exec'd), as the report lists them. */
  processes: ProcessReport[];
  /** Processes still alive when unpipe stopped watching. */
  leftovers: ProcessReport[];
  created: FileReport[];
  modified: FileReport[];
  deleted: DeletedReport[];
  /** Every changed path: created, modified, then deleted. */
  changed: string[];
  /** PID 1 at the end of the run. */
  pid1: Proc | undefined;
  /** systemd itself at time t (PID 1, or a service it forked that has not exec'd yet), before any re-exec. */
  bySystemd(key: number, t: string): boolean;
  /** What the kernel recorded, systemd's own calls left out. */
  calls: Call[];
  /** The program a process ran at time t. */
  exeAt(key: number, t: string): string | undefined;
  /** "program (pid N)": at time t, else its last program. */
  who(key: number, t?: string): string;
  /** A call as evidence: what it did, whether it failed, and who made it. */
  line(c: Call, what: string): Evidence;
  /** Evidence for the calls named, what() deciding each (undefined: not a finding). */
  callsTo(names: string[], what: (c: Call) => string | undefined, from?: Call[]): Evidence[];
  /** Whether the process with pid at the call's time is outside the caller's own tree. */
  foreign(c: Call, pid: number): boolean;
  /** The process that had pid at time t, by name. */
  procName(pid: number, t: string): string;
  /** A thread's process's pid. */
  leaderPid(tid: number, t: string): number;
  /** Commands run (every exec, not only each process's last) whose program's name matches. */
  ran(re: RegExp): Evidence[];
  /** "name:port" of a connection. */
  target(c: Connection): string;
  /** Connections refused for any of these reasons. */
  refusedFor(...reasons: string[]): Connection[];
}

export function makeContext(
  r: RunResult,
  files: { processes: ProcessReport[]; leftovers: ProcessReport[]; created: FileReport[]; modified: FileReport[]; deleted: DeletedReport[] },
): Context {
  const { trace } = r;
  const pidOf = (key: number) => trace.procs.get(key)?.pid ?? 0;
  // PID 1 is left out of some findings (it places, mounts and signals the
  // services it runs, which the units diff reports), but only while it runs
  // the program it booted with: a script can replace systemd and have it
  // re-execute (daemon-reexec), and from then on PID 1 is the script's.
  const pid1 = procAt(trace, 1, Infinity);
  const reexec = pid1?.execs[0] ? Number(pid1.execs[0].t) : Infinity;
  const bySystemd = (key: number, t: string) => {
    if (Number(t) >= reexec || !pid1) return false;
    if (key === pid1.key) return true;
    const p = trace.procs.get(key);
    return !!p && p.parent === pid1.key && p.exe === undefined && !p.execs.some((e) => Number(e.t) <= Number(t));
  };
  const calls = trace.calls.filter((c) => !bySystemd(c.proc, c.t));
  // Its last exec by then, else what it ran when the recording began, else
  // its parent's (a fork, before exec).
  const exeAt = (key: number, t: string) => {
    for (let p = trace.procs.get(key), n = 0; p && n < 64; p = p.parent !== undefined ? trace.procs.get(p.parent) : undefined, n++) {
      const e = p.execs.filter((x) => Number(x.t) <= Number(t)).at(-1);
      if (e) return e.path;
      if (p.exe) return p.exe;
    }
    return undefined;
  };
  const who = (key: number, t?: string) => `${((t ? exeAt(key, t) : procExe(trace, key)) ?? "?").split("/").pop()} (pid ${pidOf(key)})`;
  const failed = (c: Call) => (c.ret < 0 ? ` (failed: ${ERRNO[-c.ret] ?? `error ${-c.ret}`})` : "");
  const line = (c: Call, what: string): Evidence => ({ text: `${what}${failed(c)} ← ${who(c.proc, c.t)}`, pid: pidOf(c.proc) });
  const callsTo = (names: string[], what: (c: Call) => string | undefined, from = calls) =>
    from.flatMap((c) => {
      if (!names.includes(c.name)) return [];
      const w = what(c);
      return w === undefined ? [] : [line(c, w)];
    });
  // Whether a process is under (or is) ancestor: a debugger on its own
  // child, a shell killing its own job, is no finding.
  const under = (key: number, ancestor: number) => {
    for (let p = trace.procs.get(key), n = 0; p && n < 64; p = p.parent !== undefined ? trace.procs.get(p.parent) : undefined, n++)
      if (p.key === ancestor) return true;
    return false;
  };
  const leader = (key: number) => {
    let p = trace.procs.get(key);
    for (let n = 0; p?.thread && p.parent !== undefined && n < 64; n++) p = trace.procs.get(p.parent);
    return p?.key ?? key;
  };
  // Pids a call names (a signal's, ptrace's target) are the process that had
  // the pid at the time of the call.
  const procName = (pid: number, t: string) => {
    const q = procAt(trace, pid, t);
    return q ? who(q.key, t) : `pid ${pid}`;
  };
  const foreign = (c: Call, pid: number) => {
    if (pid <= 0) return false;
    const q = procAt(trace, pid, c.t);
    return !q || !under(q.key, leader(c.proc));
  };
  const leaderPid = (tid: number, t: string) => {
    const q = procAt(trace, tid, t);
    return q ? pidOf(leader(q.key)) : tid;
  };
  const ran = (re: RegExp): Evidence[] =>
    files.processes.flatMap((p) =>
      p.execs.filter((e) => re.test(e.exe.split("/").pop()!)).map((e) => ({ text: (e.argv.join(" ") || e.exe).slice(0, 300), pid: p.pid })),
    );
  const target = (c: Connection) => hostPort(c.name ?? c.dnsName ?? c.host, c.port);
  const refusedFor = (...reasons: string[]) => r.connections.filter((c) => c.verdict === "refused" && reasons.includes(c.reason ?? ""));
  return {
    r,
    trace,
    ...files,
    changed: [...files.created, ...files.modified].map((c) => c.path).concat(files.deleted.map((d) => d.path)),
    pid1,
    bySystemd,
    calls,
    exeAt,
    who,
    line,
    callsTo,
    foreign,
    procName,
    leaderPid,
    ran,
    target,
    refusedFor,
  };
}
