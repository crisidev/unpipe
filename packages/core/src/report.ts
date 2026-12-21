// The report: what ran, what changed, where it connected, and what stands out.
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
}

export interface ProcessReport {
  pid: number;
  ppid?: number;
  /** What it runs at the end (its last exec, or what it ran when the recording began). */
  exe?: string;
  execs: ExecReport[];
  exit?: string;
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
  script: { source: string; url?: string; sha256: string; size: number; shell: string; args: string[] };
  environment: { arch: string; image: string; user: string; network: NetworkKind; cpus: number; memoryMiB: number };
  run: {
    durationMs: number;
    exitCode?: number;
    signal?: string;
    timedOut: boolean;
    stopped?: string;
    leftovers: ProcessReport[];
    integrity: { complete: boolean; problems: string[] };
  };
  processes: ProcessReport[];
  files: {
    created: (Omit<Change, "src"> & { by?: string })[];
    modified: (Omit<Change, "src"> & { by?: string })[];
    deleted: { path: string; by?: string }[];
    /** Created then removed again before the end (downloads unpacked into /tmp, …). */
    transient: string[];
  };
  /** Where the guest reached the internet (environment.network); private, reserved and the host's own addresses and SMTP are refused. */
  network: { lookups: Lookup[]; connections: Connection[] };
  /** What the run used (resources.ts): absent for recordings without samples. */
  resources?: Resources;
  findings: Finding[];
  output: { stdout: string; stderr: string };
}

const tail = (s: string, n = 8000) => (s.length > n ? `…${s.slice(-n)}` : s);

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
  version: string;
  /** Where the guest reached the internet; recorded runs (the dev CLI's) have none: "host". */
  network?: NetworkKind;
}

export function buildReport(r: RunResult, meta: ReportMeta): Report {
  const { trace } = r;
  // Processes are keys into trace.procs (src/trace.ts); a report shows their pids.
  const pidOf = (key: number) => trace.procs.get(key)?.pid ?? 0;
  const proc = (key: number): ProcessReport => {
    const p = trace.procs.get(key)!;
    return {
      pid: p.pid,
      ppid: p.parent !== undefined ? pidOf(p.parent) : undefined,
      exe: p.execs.at(-1)?.path ?? procExe(trace, key),
      execs: p.execs.map((e) => ({ exe: e.path, argv: e.argv, isa: e.isa })),
      exit: p.exit ? (p.exit.signal ? `killed by ${p.exit.signal}` : `exit ${p.exit.code}`) : undefined,
    };
  };
  const processes = [...trace.procs.values()].filter((p) => !p.thread && p.execs.length).map((p) => proc(p.key));

  // Who changed each path, from the trace. Content changes (writes, creates,
  // renames, links, deletions, and times set: a new mtime is what the diff
  // calls new content) and metadata changes (chmod, chown) are kept apart: a
  // traced chmod must not take the credit for an untraced write.
  const contentBy = new Map<string, string>();
  const metaBy = new Map<string, string>();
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
          for (const [p, w] of [...by]) if (p.startsWith(under)) by.set(f.path + p.slice(f.from.length), w);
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
  const created = r.fs.created.map(({ src: _src, ...c }) => ({ ...c, by: attribute(c) }));
  const modified = r.fs.modified.map(({ src: _src, ...c }) => ({ ...c, by: attribute(c) }));
  const deleted = r.fs.deleted.map((path) => ({ path, by: contentBy.get(path) ?? viaSystemd({ path }) }));
  const final = new Set([...created, ...modified].map((c) => c.path));
  const transient = [...made].filter((p) => !final.has(p))
    .filter((p) => !/^\/(dev|proc|sys)\//.test(p) && !runNoise(p))
    .sort();

  const leftovers = r.leftovers.map(proc);
  const findings = detect(makeContext(r, { processes, leftovers, created, modified, deleted }));

  return {
    unpipe: meta.version,
    schema: SCHEMA,
    script: { source: meta.source, url: meta.url, sha256: meta.sha256, size: meta.size, shell: meta.shell, args: meta.args },
    environment: {
      arch: r.arch === "x86_64" ? "x86_64" : "aarch64",
      image: r.image,
      user: "user",
      network: meta.network ?? "host",
      // Recordings from before presets ran on the one machine there was.
      cpus: r.cpus ?? 1,
      memoryMiB: r.memoryMiB ?? MEMORY_MIB,
    },
    run: { durationMs: r.durationMs, exitCode: r.exitCode, signal: r.signal, timedOut: r.timedOut, stopped: r.stopped, leftovers, integrity: r.integrity },
    processes,
    files: { created, modified, deleted, transient },
    network: { lookups: r.lookups, connections: r.connections },
    resources: resources(r),
    findings,
    output: { stdout: tail(r.stdout), stderr: tail(r.stderr) },
  };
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
  out.push(`  ${status} after ${(r.durationMs / 1000).toFixed(1)} s, ${rep.processes.reduce((n, p) => n + p.execs.length, 0)} programs run`);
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
  const fmt = (x: Omit<Change, "src"> & { by?: string }) =>
    `${short(x.path)}${x.type === "d" ? "/" : ""}${x.by ? dim(`  ← ${esc(x.by)}`) : ""}${x.trusted ? "" : dim("  (read in the run VM)")}`;
  const section = (label: string, xs: (Omit<Change, "src"> & { by?: string })[]) => {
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
          `${x.verdict === "allowed" ? green("✓") : red("✗")} ${esc(x.name ?? x.dnsName ?? x.host)}:${x.port}${x.protocol ? dim(` ${x.protocol}`) : ""}${x.reason ? dim(` ${x.reason}`) : ""}${x.mismatch ? red(" name mismatch") : ""}${x.count > 1 ? dim(` ×${x.count}`) : ""}`,
      ),
      20,
    ),
  );
  const unanswered = [...new Set(n.lookups.filter((l) => !l.addresses.length).map((l) => l.name))];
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
