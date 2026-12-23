// The report, read for the page: who started what (the tree of programs),
// which program, file or connection a finding's evidence is about, which
// findings name a given one, and the links between them (#program=12,
// #file=/etc/x, …), which a shared report's address carries. No DOM here:
// reportview.ts draws it, test/reportmodel.test.ts reads it as it is. A
// report may be a stranger's (shared.ts) or an older one: every field this
// reads may be missing, and none is trusted to be what its type says.
import { hostPort } from "../../core/src/address.ts";
import type { Report } from "../../core/src/report.ts";
import { esc } from "./text.ts";

const list = <T>(x: T[] | undefined): T[] => (Array.isArray(x) ? x : []);
const num = (x: unknown): number | undefined => (typeof x === "number" && Number.isFinite(x) ? x : undefined);

// ---- times and users ----

/** A moment of the run: "+1.25s" after its start (the script's shell is made at 0). */
export function at(ms: unknown): string {
  const n = num(ms);
  if (n === undefined) return "";
  const s = n / 1000;
  return s >= 600 ? `+${Math.floor(s / 60)}m${String(Math.round(s % 60)).padStart(2, "0")}` : `+${s.toFixed(s < 10 ? 2 : 1)}s`;
}

/** How long something lasted: "12ms", "1.2s", "3m05". */
export function lasted(ms: unknown): string {
  const n = num(ms);
  if (n === undefined || n < 0) return "";
  if (n < 1000) return `${Math.round(n)}ms`;
  const s = n / 1000;
  return s >= 600 ? `${Math.floor(s / 60)}m${String(Math.round(s % 60)).padStart(2, "0")}` : `${s.toFixed(s < 10 ? 2 : 1)}s`;
}

/** Who a program ran as: root, the run's user by name, or the uid. */
export function userName(uid: unknown, user: string): string {
  const n = num(uid);
  return n === undefined ? "" : n === 0 ? "root" : n === 1000 ? esc(user) : `uid ${n}`;
}

// ---- the tree of programs ----

/** One program of the run (a process that ran at least one), as the page lists it. */
export interface Node {
  /** Its index in Report.processes: what a link names. */
  i: number;
  pid: number;
  /** The node that started it; undefined at the top. */
  parent?: number;
  children: number[];
  depth: number;
  /** Itself and everything under it. */
  size: number;
  /** Its command lines, in order (a process may run several programs, one after another). */
  commands: string[];
  /** ms after the run's start, and how long it lived; undefined when the report does not say. */
  start?: number;
  took?: number;
  uid?: number;
  /** "0", "3", "SIGKILL", or "" while it had not ended when the watch did. */
  exit: string;
  failed: boolean;
  /** Not started by a program of the run: the pid that made it (systemd's, usually). */
  from?: number;
}

/**
 * The run's programs as a forest, in order of start: by `parent` (the report
 * names the program that started each), else, in older reports, by ppid (the
 * last earlier program that had that pid).
 */
export function programTree(rep: Report): { nodes: Node[]; roots: number[] } {
  const procs = list(rep.processes);
  const native = rep.environment?.arch === "x86_64" ? "x86-64" : undefined;
  const lastWithPid = new Map<number, number>();
  const nodes: Node[] = procs.map((p, i) => {
    const execs = list(p?.execs);
    let parent = num(p?.parent);
    if (parent === undefined && p?.parent === undefined && p?.ppid !== undefined) parent = lastWithPid.get(p.ppid);
    // Only an earlier program can have started it: no loops, whatever the report says.
    if (parent !== undefined && !(Number.isInteger(parent) && parent >= 0 && parent < i)) parent = undefined;
    lastWithPid.set(p?.pid, i);
    const exit = typeof p?.exit === "string" ? p.exit : "";
    const code = /^exit (\d+)$/.exec(exit)?.[1];
    const start = num(p?.start) ?? num(execs[0]?.at);
    const end = num(p?.end);
    return {
      i,
      pid: Number(p?.pid) || 0,
      parent,
      children: [],
      depth: 0,
      size: 1,
      commands: execs.map((e) => (list(e?.argv).map((a) => String(a)).join(" ") || String(e?.exe ?? "?")) + (e?.isa && e.isa !== native ? ` [${e.isa}]` : "")),
      start,
      took: start !== undefined && end !== undefined ? Math.max(0, end - start) : undefined,
      uid: num(execs.at(-1)?.uid),
      exit: code ?? exit.replace(/^killed by /, ""),
      failed: exit !== "" && code !== "0",
      from: parent === undefined ? num(p?.ppid) : undefined,
    };
  });
  const roots: number[] = [];
  for (const n of nodes) {
    if (n.parent === undefined) roots.push(n.i);
    else {
      nodes[n.parent].children.push(n.i);
      n.depth = nodes[n.parent].depth + 1;
    }
  }
  for (let i = nodes.length - 1; i >= 0; i--) if (nodes[i].parent !== undefined) nodes[nodes[i].parent!].size += nodes[i].size;
  return { nodes, roots };
}

/** The tree's rows in order, top to bottom, without what is under a closed node. */
export function visibleRows(nodes: Node[], roots: number[], closed: ReadonlySet<number>): number[] {
  const out: number[] = [];
  const stack = [...roots].reverse();
  while (stack.length) {
    const i = stack.pop()!;
    out.push(i);
    if (!closed.has(i)) for (let k = nodes[i].children.length - 1; k >= 0; k--) stack.push(nodes[i].children[k]);
  }
  return out;
}

/** What is closed when the report opens: nothing in a short tree; in a long one, every program with a crowd under it, below the first two levels. */
export function closedAtFirst(nodes: Node[], few = 120): Set<number> {
  const closed = new Set<number>();
  if (nodes.length <= few) return closed;
  for (const n of nodes) if (n.children.length && n.depth >= 1 && n.size > 12) closed.add(n.i);
  return closed;
}

// ---- what a line is about ----

/** Something in the report a link can point at. */
export type Target =
  | { kind: "tab"; tab: Tab }
  | { kind: "finding"; id: string }
  | { kind: "program"; i: number }
  | { kind: "file"; path: string }
  | { kind: "conn"; key: string };

export const TABS = ["findings", "output", "files", "network", "programs"] as const;
export type Tab = (typeof TABS)[number];

/** The tab a target is shown in. */
export const tabOf = (t: Target): Tab => (t.kind === "tab" ? t.tab : t.kind === "finding" ? "findings" : t.kind === "program" ? "programs" : t.kind === "file" ? "files" : "network");

/** A target as a fragment ("#file=%2Fetc%2Fx"), and back; undefined for a fragment that is not one (the page's own: #s=…). */
export function targetHash(t: Target): string {
  if (t.kind === "tab") return `#${t.tab}`;
  if (t.kind === "finding") return `#finding=${encodeURIComponent(t.id)}`;
  if (t.kind === "program") return `#program=${t.i}`;
  if (t.kind === "file") return `#file=${encodeURIComponent(t.path)}`;
  return `#conn=${encodeURIComponent(t.key)}`;
}

export function parseHash(hash: string): Target | undefined {
  const h = hash.replace(/^#/, "");
  const tab = TABS.find((t) => t === h);
  if (tab) return { kind: "tab", tab };
  const m = /^(finding|program|file|conn)=(.*)$/s.exec(h);
  if (!m) return undefined;
  let v: string;
  try {
    v = decodeURIComponent(m[2]);
  } catch {
    return undefined;
  }
  if (m[1] === "finding") return { kind: "finding", id: v };
  if (m[1] === "file") return { kind: "file", path: v };
  if (m[1] === "conn") return { kind: "conn", key: v };
  return /^\d{1,9}$/.test(v) ? { kind: "program", i: Number(v) } : undefined;
}

/** The same thing, as a key. */
export const targetKey = (t: Target): string => targetHash(t);

/** The pid at the end of "program (pid 12)": who changed a file, as the report words it. */
export function pidOfActor(by: unknown): number | undefined {
  const m = typeof by === "string" ? /\(pid (\d+)\)$/.exec(by) : null;
  return m ? Number(m[1]) : undefined;
}

type Conn = Report["network"]["connections"][number];
/** A connection's name in the report: "host:port", by the name it asked for when there is one. */
export const connKey = (c: Conn): string => hostPort(String(c?.name ?? c?.dnsName ?? c?.host), c?.port);

/** Connections to the same place with the same outcome, as one line. */
export interface ConnGroup {
  key: string;
  first: Conn;
  count: number;
  /** The programs (indexes) that made them, and when the first was made. */
  programs: number[];
  /** Some of them were made by one of several programs (the trace cannot say which): programs lists the candidates. */
  maybe: boolean;
  at?: number;
}

export interface Model {
  nodes: Node[];
  roots: number[];
  conns: ConnGroup[];
  /** A pid's program: the last that had it (a pid alone does not name a process: the kernel gives it again). */
  programOfPid(pid: unknown): number | undefined;
  /** What a finding's line of evidence is about: its file, its program, a connection it names. */
  targetsOf(e: Report["findings"][number]["evidence"][number]): Target[];
  /** The findings whose evidence is about a target (indexes into Report.findings), by targetKey. */
  findingsOf: Map<string, number[]>;
}

export function buildModel(rep: Report): Model {
  const { nodes, roots } = programTree(rep);
  const byPid = new Map<number, number>();
  for (const n of nodes) byPid.set(n.pid, n.i);
  const programOfPid = (pid: unknown) => (typeof pid === "number" ? byPid.get(pid) : undefined);

  const files = new Set<string>();
  for (const group of [rep.files?.created, rep.files?.modified, rep.files?.deleted]) for (const f of list(group)) if (typeof f?.path === "string") files.add(f.path);

  // Refused first, then in order.
  const groups = new Map<string, ConnGroup>();
  /** Every way evidence may name a connection ("name:port", "address:port") → its group. */
  const named = new Map<string, string>();
  for (const c of list(rep.network?.connections)) {
    const key = connKey(c);
    const id = `${c?.verdict} ${key}/${c?.transport}`;
    let g = groups.get(id);
    if (!g) groups.set(id, (g = { key, first: c, count: 0, programs: [], maybe: false, at: undefined }));
    g.count++;
    const candidates = Array.isArray(c?.pids) ? c.pids : [c?.pid];
    if (Array.isArray(c?.pids)) g.maybe = true;
    for (const pid of candidates) {
      const p = programOfPid(pid);
      if (p !== undefined && !g.programs.includes(p)) g.programs.push(p);
    }
    g.at ??= num(c?.at);
    for (const host of [c?.name, c?.dnsName, c?.host]) if (host !== undefined) named.set(hostPort(String(host), c?.port), key);
  }
  const conns = [...groups.values()].sort((a, b) => Number(a.first?.verdict === "allowed") - Number(b.first?.verdict === "allowed"));

  const targetsOf: Model["targetsOf"] = (e) => {
    const out: Target[] = [];
    if (typeof e?.path === "string" && files.has(e.path)) out.push({ kind: "file", path: e.path });
    const i = programOfPid(e?.pid);
    if (i !== undefined) out.push({ kind: "program", i });
    // A connection is named in the line itself: "name:port", "address:port/tcp", "name → address:port".
    const seen = new Set<string>();
    for (const word of String(e?.text ?? "").split(/\s+/)) {
      const key = named.get(word.replace(/\/(tcp|udp)$/, ""));
      if (key !== undefined && !seen.has(key)) {
        seen.add(key);
        out.push({ kind: "conn", key });
      }
    }
    return out;
  };

  const findingsOf = new Map<string, number[]>();
  list(rep.findings).forEach((f, fi) => {
    for (const e of list(f?.evidence))
      for (const t of targetsOf(e)) {
        const k = targetKey(t);
        const xs = findingsOf.get(k) ?? [];
        // In finding order: the last one is the only one this finding could be (includes() was quadratic).
        if (xs[xs.length - 1] !== fi) xs.push(fi);
        findingsOf.set(k, xs);
      }
  });
  return { nodes, roots, conns, programOfPid, targetsOf, findingsOf };
}
