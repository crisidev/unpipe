// The report: what ran, what changed, where it connected, and what stands out.
import { hostPort, ipv6Kind } from "./address.ts";
import { resources, type Resources } from "./resources.ts";
import { esc, makeContext } from "./findings/context.ts";
import { detect } from "./findings/index.ts";
import type { Finding } from "./findings/types.ts";
import { type Change, runNoise } from "./fsdiff.ts";
import type { Connection, Lookup } from "./net.ts";
import { type Isa, procExe } from "./trace.ts";
import { MEMORY_MIB, type RunResult } from "./engine.ts";

export { esc };
export type { Finding, Severity } from "./findings/types.ts";

/**
 * 2: findings carry id, category, title, explain and structured raw
 * evidence; a process lists every program it ran (execs).
 */
export const SCHEMA = 2;

/** One program a process ran (an exec), in order. */
export interface ExecReport {
  exe: string;
  argv: string[];
  /** Not arm64: what it is built for. */
  isa?: Isa;
  /** When it began, in ms after the run's start (Report.run's clock: the script's shell is made at 0). */
  at?: number;
  /** The uid the kernel recorded at its exec: its caller's (sudo itself is the user's, what sudo runs is root's). Absent in older recordings. */
  uid?: number;
}

export interface ProcessReport {
  pid: number;
  ppid?: number;
  /** What it runs at the end (its last exec, or what it ran when the recording began). */
  exe?: string;
  execs: ExecReport[];
  exit?: string;
  /**
   * The program that started it: its index in Report.processes (the nearest
   * ancestor listed there; a pid alone does not name a process). Absent
   * when none of its ancestors is a program of the run (a service systemd
   * started): ppid then says who made it.
   */
  parent?: number;
  /** When it was made and when it ended, in ms after the run's start. */
  start?: number;
  end?: number;
}

/** A change's author, when the trace has one: "program (pid N)", and when it last changed it (ms after the run's start). */
export interface Author {
  by?: string;
  at?: number;
}

/**
 * A connection as the network saw it, and who made it. The network does not
 * know the process: the trace's connect() calls to the same address and port
 * do. pid: every such call came from this one process, so it made the
 * connection. pids: they came from several, and the connection was one of
 * theirs (which is not known; nothing is guessed). at: when the call was made,
 * given only when calls and connections there pair one to one, from one
 * process. All absent when no call matched, and in older reports.
 */
export type ConnectionReport = Connection & { pid?: number; pids?: number[]; at?: number };

/**
 * The IPv6 addresses the script tried. The guest's network is IPv4 only, so
 * these never reach it: the kernel fails the call and the trace has it.
 * Loopback and multicast are left out, as they are for IPv4, and so is a
 * private address that answered: the script's own.
 */
function ipv6Attempts(r: RunResult): Connection[] {
  return r.trace.connects.flatMap((c): Connection[] => {
    if (c.family !== "AF_INET6" || !c.host || !c.port || c.host.startsWith("ff")) return [];
    const kind = ipv6Kind(c.host);
    if (kind === "local" || (kind === "private" && Number(c.result) >= 0)) return [];
    return [{
      transport: c.transport ?? "tcp",
      host: c.host,
      port: c.port,
      verdict: "refused",
      reason: kind === "public" ? "no IPv6" : `${kind} address`,
    }];
  });
}

/**
 * How an integrity problem begins when the machine's own disk failed (a
 * piece of it the server no longer had): what the script did after that may
 * be unpipe's failure, not the script's.
 */
export const DISK_UNREADABLE = "the machine's disk could not be read";

export interface Report {
  unpipe: string;
  schema: number;
  /** text: the script itself, when it is UTF-8 (a shared report can be run again from it). */
  script: { source: string; url?: string; sha256: string; size: number; shell: string; args: string[]; text?: string };
  /** distro: absent in reports from before there was a choice (Debian). */
  environment: { distro?: string; arch: string; image: string; user: string; network: NetworkKind; cpus: number; memoryMiB: number };
  run: {
    durationMs: number;
    exitCode?: number;
    signal?: string;
    timedOut: boolean;
    stopped?: string;
    /** On a terminal: whether the run opened it to read (it may have asked something), and the bytes a person typed into it. */
    input?: { asked: boolean; typed: number };
    leftovers: ProcessReport[];
    integrity: { complete: boolean; problems: string[] };
  };
  processes: ProcessReport[];
  files: {
    created: (Omit<Change, "src"> & Author)[];
    modified: (Omit<Change, "src"> & Author)[];
    deleted: ({ path: string } & Author)[];
    /** Created then removed again before the end (downloads unpacked into /tmp, …). */
    transient: string[];
  };
  /** Where the guest reached the internet (environment.network); private, reserved and the host's own addresses and SMTP are refused. */
  network: { lookups: Lookup[]; connections: ConnectionReport[] };
  /** What the run used (resources.ts): absent for recordings without samples. */
  resources?: Resources;
  findings: Finding[];
  /**
   * What the script printed: all of it up to 1 MiB, else its start and end
   * (keptOutput). With tty, it printed to a
   * terminal: stdout holds the terminal's transcript, both streams as they
   * came, escape sequences and all (a renderer shows a safe subset and never
   * passes them on), and stderr is empty.
   */
  output: { stdout: string; stderr: string; tty?: boolean };
}

/** The most of a run's output a report keeps (a terminal's progress bars redraw a lot: rustup's fill hundreds of KiB). */
export const OUTPUT_KEEP = 1 << 20;

/**
 * A run's output as a report keeps it: whole up to `max` characters; past
 * that its start (a quarter) and its end, and a line between that says how
 * much is left out. On a terminal (`lines`) both cuts fall at a line's start,
 * so no escape sequence is cut in two.
 */
export function keptOutput(s: string, lines: boolean, max = OUTPUT_KEEP): string {
  if (s.length <= max) return s;
  let head = s.slice(0, max / 4);
  let end = s.slice(-(max - max / 4));
  if (lines) {
    const a = head.lastIndexOf("\n");
    if (a >= head.length / 2) head = head.slice(0, a + 1);
    const b = end.indexOf("\n");
    if (b >= 0 && b < end.length / 2) end = end.slice(b + 1);
  }
  const left = s.length - head.length - end.length;
  return `${head}${head.endsWith("\n") ? "" : "\n"}… ${left.toLocaleString("en")} characters left out …\n${end}`;
}

/**
 * The guest's way out: "host" the dev CLI's machine, "local" the page's user's
 * own connection through the unpipe command, "server" the site's proxy,
 * "none" no network (every connection refused as "offline").
 */
export type NetworkKind = "host" | "local" | "server" | "none";

const NETWORK_TEXT: Record<NetworkKind, string> = {
  host: "this machine's connection",
  local: "your connection, through the unpipe command",
  server: "the site's proxy",
  none: "none: every connection refused",
};

/** What the report says about the script and unpipe, beside the run. */
export interface ReportMeta {
  source: string;
  url?: string;
  sha256: string;
  size: number;
  shell: string;
  args: string[];
  /** The script, when it is UTF-8. */
  text?: string;
  version: string;
  /** Where the guest reached the internet; recorded runs (the dev CLI's) have none: "host". */
  network?: NetworkKind;
}

export function buildReport(run: RunResult, meta: ReportMeta): Report {
  const r: RunResult = { ...run, connections: [...run.connections, ...ipv6Attempts(run)] };
  const { trace } = r;
  // Processes are keys into trace.procs (src/trace.ts); a report shows their pids.
  const pidOf = (key: number) => trace.procs.get(key)?.pid ?? 0;
  // The run's clock: 0 is when the script's shell was made.
  const rootProc = trace.root !== undefined ? trace.procs.get(trace.root) : undefined;
  const t0 = Number(rootProc?.start ?? rootProc?.execs[0]?.t ?? NaN);
  const at = (t: string | undefined) => (t === undefined || Number.isNaN(t0) ? undefined : Math.max(0, Math.round((Number(t) - t0) * 1000)));
  const listed = [...trace.procs.values()].filter((p) => !p.thread && p.execs.length);
  const indexOf = new Map(listed.map((p, i) => [p.key, i]));
  /** The nearest ancestor that is listed (a fork that never ran a program is not). */
  const parentIndex = (key: number): number | undefined => {
    for (let p = trace.procs.get(key), n = 0; p?.parent !== undefined && n < 64; p = trace.procs.get(p.parent), n++) {
      const i = indexOf.get(p.parent);
      if (i !== undefined) return i;
    }
    return undefined;
  };
  const proc = (key: number): ProcessReport => {
    const p = trace.procs.get(key)!;
    return {
      pid: p.pid,
      ppid: p.parent !== undefined ? pidOf(p.parent) : undefined,
      exe: p.execs.at(-1)?.path ?? procExe(trace, key),
      execs: p.execs.map((e) => ({ exe: e.path, argv: e.argv, isa: e.isa, at: at(e.t), uid: e.uid })),
      exit: p.exit ? (p.exit.signal ? `killed by ${p.exit.signal}` : `exit ${p.exit.code}`) : undefined,
      parent: parentIndex(key),
      start: at(p.start),
      end: at(p.exit?.t),
    };
  };
  const processes = listed.map((p) => proc(p.key));

  // Who changed each path, from the trace. Content changes (writes, creates,
  // renames, links, deletions, and times set: a new mtime is what the diff
  // calls new content) and metadata changes (chmod, chown) are kept apart: a
  // traced chmod must not take the credit for an untraced write.
  const contentBy = new Map<string, string>();
  const metaBy = new Map<string, string>();
  /** When each author last changed its path: `who` TAB path → ms after the run's start. */
  const when = new Map<string, number | undefined>();
  // Files the trace saw made, under the names they have at the end.
  const made = new Set<string>();
  for (const f of trace.files) {
    if (f.op === "create") made.add(f.path);
    if (f.op === "rename" && f.from) {
      if (made.delete(f.from)) made.add(f.path);
      for (const p of [...made]) if (p.startsWith(f.from + "/")) {
        made.delete(p);
        made.add(f.path + p.slice(f.from.length));
      }
    }
    const exe = procExe(trace, f.proc);
    if (!exe) continue;
    const who = `${exe.split("/").pop()} (pid ${pidOf(f.proc)})`;
    when.set(`${who}\t${f.path}`, at(f.t));
    if (f.from && f.op === "rename") when.set(`${who}\t${f.from}`, at(f.t));
    if (f.op === "chmod" || f.op === "chown") metaBy.set(f.path, who);
    else {
      contentBy.set(f.path, who);
      if (f.from && f.op === "rename") {
        contentBy.set(f.from, who);
        // A directory moved into place (k3s unpacks into …-tmp, then
        // renames): what was made under the old name now lives under the
        // new one. The trace is in order, so earlier changes are known.
        const under = f.from + "/";
        for (const by of [contentBy, metaBy])
          for (const [p, w] of [...by])
            if (p.startsWith(under)) {
              const moved = f.path + p.slice(f.from.length);
              by.set(moved, w);
              when.set(`${w}\t${moved}`, when.get(`${w}\t${p}`));
            }
      }
    }
  }
  // systemctl enable/mask/set-default ask PID 1, which makes the symlinks:
  // credit those (and only those) to systemd, for the traced systemctl.
  const SYSTEMCTL_LINKS = /^(enable|disable|reenable|mask|unmask|link|preset|preset-all|set-default|add-wants|add-requires)$/;
  const linker = [...trace.procs.values()]
    .filter((p) => p.execs.at(-1)?.path.split("/").pop() === "systemctl")
    .map((p) => ({ pid: p.pid, verb: p.execs.at(-1)!.argv.slice(1).find((a) => !a.startsWith("-")) }))
    .filter((p) => p.verb && SYSTEMCTL_LINKS.test(p.verb))
    .at(-1);
  const UNIT_LINK = /^\/(etc|run)\/systemd\/(system|user)\/([^/]+\.(wants|requires|upholds)\/[^/]+|[^/]+\.(service|socket|timer|path|target|mount)|default\.target)$/;
  const viaSystemd = (c: { path: string; type?: string }) =>
    linker && UNIT_LINK.test(c.path) && (c.type === undefined || c.type === "l") ? `systemd, for systemctl ${linker.verb} (pid ${linker.pid})` : undefined;
  const attribute = (c: { path: string; content: boolean; type: string }) =>
    contentBy.get(c.path) ?? (c.content ? undefined : metaBy.get(c.path)) ?? viaSystemd(c);
  // src is where the collector found the file: internal, not part of the report.
  const author = (path: string, by: string | undefined): Author => ({ by, at: by === undefined ? undefined : when.get(`${by}\t${path}`) });
  const created = r.fs.created.map(({ src: _src, ...c }) => ({ ...c, ...author(c.path, attribute(c)) }));
  const modified = r.fs.modified.map(({ src: _src, ...c }) => ({ ...c, ...author(c.path, attribute(c)) }));
  const deleted = r.fs.deleted.map((path) => ({ path, ...author(path, contentBy.get(path) ?? viaSystemd({ path })) }));
  const final = new Set([...created, ...modified].map((c) => c.path));
  const transient = [...made].filter((p) => !final.has(p))
    .filter((p) => !/^\/(dev|proc|sys)\//.test(p) && !runNoise(p))
    .sort();

  // Who connected: the processes whose connect() calls went to the address
  // and port. One process is certain; several are listed, never picked from.
  const callers = new Map<string, { pid: number; at?: number; transport?: string }[]>();
  for (const c of trace.connects) {
    if (c.host === undefined || c.port === undefined) continue;
    const k = `${c.host}:${c.port}`;
    callers.set(k, [...(callers.get(k) ?? []), { pid: pidOf(c.proc), at: at(c.t), transport: c.transport }]);
  }
  const there = new Map<string, number>();
  for (const c of r.connections) there.set(`${c.host}:${c.port}/${c.transport}`, (there.get(`${c.host}:${c.port}/${c.transport}`) ?? 0) + 1);
  const seen = new Map<string, number>();
  const connections = r.connections.map((c): ConnectionReport => {
    const k = `${c.host}:${c.port}/${c.transport}`;
    const calls = (callers.get(`${c.host}:${c.port}`) ?? []).filter((x) => x.transport === undefined || x.transport === c.transport);
    const pids = [...new Set(calls.map((x) => x.pid))];
    const n = seen.get(k) ?? 0;
    seen.set(k, n + 1);
    if (pids.length > 1) return { ...c, pids };
    if (pids.length === 0) return { ...c };
    return { ...c, pid: pids[0], ...(calls.length === there.get(k) ? { at: calls[n]?.at } : {}) };
  });

  const leftovers = r.leftovers.map(proc);
  const findings = detect(makeContext(r, { processes, leftovers, created, modified, deleted }));

  return {
    unpipe: meta.version,
    schema: SCHEMA,
    script: { source: meta.source, url: meta.url, sha256: meta.sha256, size: meta.size, shell: meta.shell, args: meta.args, ...(meta.text !== undefined ? { text: meta.text } : {}) },
    environment: {
      ...(r.distro ? { distro: r.distro } : {}),
      arch: r.arch === "x86_64" ? "x86_64" : "aarch64",
      image: r.image,
      user: "user",
      network: meta.network ?? "host",
      // Recordings from before presets ran on the one machine there was.
      cpus: r.cpus ?? 1,
      memoryMiB: r.memoryMiB ?? MEMORY_MIB,
    },
    run: { durationMs: r.durationMs, exitCode: r.exitCode, signal: r.signal, timedOut: r.timedOut, stopped: r.stopped, input: r.input, leftovers, integrity: r.integrity },
    processes,
    files: { created, modified, deleted, transient },
    network: { lookups: r.lookups, connections },
    resources: resources(r),
    findings,
    output: r.tty ? { stdout: keptOutput(r.stdout, true), stderr: "", tty: true } : { stdout: keptOutput(r.stdout, false), stderr: keptOutput(r.stderr, false) },
  };
}

/**
 * Whether the run asked on its terminal and what was typed: "" when it did
 * neither. A shared report is untrusted: anything but the right types is
 * nothing.
 */
export function inputNote(input: unknown): string {
  const i = input as { asked?: unknown; typed?: unknown } | null | undefined;
  const typed = typeof i?.typed === "number" && Number.isSafeInteger(i.typed) && i.typed > 0 ? i.typed : 0;
  const asked = i?.asked === true;
  if (!asked && !typed) return "";
  const keys = typed ? `${typed.toLocaleString("en")} ${typed === 1 ? "byte" : "bytes"} typed` : "nothing typed";
  return asked ? `asked on its terminal, ${keys}` : keys;
}

// ---- terminal rendering ----

// Set by renderReport for the call: colours only where the caller says the
// output is a terminal.
let color = false;
const c = (code: string) => (s: string) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
const bold = c("1");
const dim = c("2");
const red = c("31");
const yellow = c("33");
const cyan = c("36");
const green = c("32");

const sev = { warn: () => red("warn  "), notice: () => yellow("notice"), info: () => cyan("info  ") };

function list(items: string[], max = 12): string[] {
  const out = items.slice(0, max).map((s) => `    ${s}`);
  if (items.length > max) out.push(dim(`    … ${items.length - max} more`));
  return out;
}

/** Bytes for a reader: B, kB, MB (SI, as the monitor's network chart). */
const size = (n: number) => (n < 1e3 ? `${n} B` : n < 1e6 ? `${(n / 1e3).toFixed(1)} kB` : `${(n / 1e6).toFixed(1)} MB`);
const TOP_SHOWN = 5;

const short = (p: string) => esc(p.replace(/^\/home\/user/, "~"));

export function renderReport(rep: Report, opts: { color?: boolean } = {}): string {
  color = opts.color ?? false;
  const out: string[] = [];
  const s = rep.script;
  out.push(bold(`unpipe report`) + dim(`  ${esc(s.url ?? s.source)}`));
  const e = rep.environment;
  out.push(dim(`  sha256 ${s.sha256}  ${s.size} bytes  ${s.shell}  ${e.arch} ${e.cpus} CPU ${e.memoryMiB / 1024} GiB ${e.image}`));
  const r = rep.run;
  const status = r.stopped ? red(`machine ${r.stopped}`) : r.timedOut ? yellow("timed out") : r.signal ? red(`killed by ${r.signal}`) : r.exitCode === 0 ? green("exit 0") : red(`exit ${r.exitCode ?? "?"}`);
  out.push(`  ${status} after ${(r.durationMs / 1000).toFixed(1)} s, ${rep.processes.reduce((n, p) => n + p.execs.length, 0)} programs run${inputNote(r.input) ? `, ${inputNote(r.input)}` : ""}`);
  out.push("");

  out.push(bold("findings"));
  if (!rep.findings.length) out.push(dim("  nothing stood out"));
  for (const f of rep.findings) {
    out.push(`  ${sev[f.severity]()} ${f.title}`);
    out.push(...list(f.evidence.map((e) => short(e.text)), 6).map((l) => dim(l)));
  }
  out.push("");

  const f = rep.files;
  out.push(bold("files") + dim(`  ${f.created.length} created, ${f.modified.length} modified, ${f.deleted.length} deleted, ${f.transient.length} transient`));
  const fmt = (x: Omit<Change, "src"> & Author) =>
    `${short(x.path)}${x.type === "d" ? "/" : ""}${x.by ? dim(`  ← ${esc(x.by)}`) : ""}${x.trusted ? "" : dim("  (read in the run VM)")}`;
  const section = (label: string, xs: (Omit<Change, "src"> & Author)[]) => {
    if (!xs.length) return;
    const files = xs.filter((x) => x.type !== "d");
    const dirs = xs.length - files.length;
    out.push(label + (dirs ? dim(`  (+${dirs} director${dirs === 1 ? "y" : "ies"})`) : ""), ...list(files.map(fmt)));
  };
  section(green("  + created"), f.created);
  section(yellow("  ~ modified"), f.modified);
  if (f.deleted.length) out.push(red("  - deleted"), ...list(f.deleted.map((d) => short(d.path) + (d.by ? dim(`  ← ${esc(d.by)}`) : ""))));
  out.push("");

  const n = rep.network;
  out.push(bold("network") + dim(`  ${NETWORK_TEXT[rep.environment.network] ?? "network unknown"}; ${n.lookups.length} lookups, ${n.connections.length} connections`));
  const seen = new Map<string, Connection & { count: number }>();
  for (const x of n.connections) {
    const k = `${x.verdict} ${x.name ?? x.dnsName ?? x.host}:${x.port}/${x.transport}`;
    const e = seen.get(k);
    if (e) e.count++;
    else seen.set(k, { ...x, count: 1 });
  }
  out.push(
    ...list(
      [...seen.values()].map(
        (x) =>
          `${x.verdict === "allowed" ? green("✓") : red("✗")} ${esc(hostPort(x.name ?? x.dnsName ?? x.host, x.port))}${x.transport === "udp" ? dim(" udp") : ""}${x.protocol ? dim(` ${x.protocol}`) : ""}${x.reason ? dim(` ${x.reason}`) : ""}${x.mismatch ? red(" name mismatch") : ""}${x.count > 1 ? dim(` ×${x.count}`) : ""}`,
      ),
      20,
    ),
  );
  const unanswered = [...new Set(n.lookups.filter((l) => !l.addresses.length && !l.answered).map((l) => l.name))];
  if (unanswered.length) out.push(dim(`    names that did not resolve: ${unanswered.map(esc).join(", ")}`));
  out.push("");

  const u = rep.resources;
  if (u) {
    const net = u.network ? `, network ↓ ${size(u.network.rx)} ↑ ${size(u.network.tx)}` : "";
    out.push(bold("resources") + dim(`  CPU ${u.cpu.toFixed(1)} s, memory peak ${size(u.memory.peak)} (${size(u.memory.start)} at start), ${u.processes} processes at most${net}`));
    out.push(...list(u.top.map((p) => `${esc(p.comm)} ${dim(`pid ${p.pid}`)}  ${p.cpu.toFixed(1)} s CPU, ${size(p.rss)}`), TOP_SHOWN));
    out.push("");
  }

  out.push(bold("programs"));
  const seenExe = new Map<string, number>();
  // A program built for another architecture than the machine's (x86 on
  // arm64, i386 anywhere) is marked.
  const native = rep.environment.arch === "x86_64" ? "x86-64" : undefined;
  for (const p of rep.processes)
    for (const e of p.execs) {
      const cmd = (e.argv.join(" ") || e.exe) + (e.isa && e.isa !== native ? ` [${e.isa}]` : "");
      seenExe.set(cmd, (seenExe.get(cmd) ?? 0) + 1);
    }
  out.push(...list([...seenExe].map(([cmd, k]) => `${esc(cmd.slice(0, 140))}${k > 1 ? dim(` ×${k}`) : ""}`), 25));
  return out.join("\n");
}
