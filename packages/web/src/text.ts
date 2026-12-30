// The page's words, without the DOM: what the script window's bar says, the
// settings line, the running terminal's status lines, and how the report
// shows what the guest chose. Everything here is plain strings, so it is
// tested (test/text.test.ts) without a browser.
import { DISTROS, isDistro } from "../../core/src/distro.ts";
import type { ScriptEnd } from "../../core/src/engine.ts";
import type { NetworkKind, Report } from "../../core/src/report.ts";

// ---- guest strings ----

const CONTROL = /[\x00-\x1f\x7f-\x9f]/g;
const CONTROL_KEEP_WS = /[\x00-\x08\x0b-\x1f\x7f-\x9f]/g;
/**
 * Characters that hide or reorder text: soft hyphen, bidi marks and
 * overrides, zero-width ones, line separators, invisible operators,
 * interlinear annotation, tags. One set for what the script printed, the
 * paths it touched and the arguments it takes (crates/cli/src/main.rs
 * unsafe_char says the same).
 */
const INVISIBLE_RANGES: readonly (readonly [number, number])[] = [
  [0xad, 0xad], [0x61c, 0x61c], [0x180e, 0x180e], [0x200b, 0x200f], [0x2028, 0x202e],
  [0x2060, 0x206f], [0xfeff, 0xfeff], [0xfff9, 0xfffb], [0xe0000, 0xe007f],
];
export const invisible = (code: number): boolean => INVISIBLE_RANGES.some(([a, b]) => code >= a && code <= b);
/** INVISIBLE_RANGES as a regular expression's class body (with the u flag). */
export const INVISIBLE_CLASS = INVISIBLE_RANGES.map(([a, b]) => (a === b ? `\\u{${a.toString(16)}}` : `\\u{${a.toString(16)}}-\\u{${b.toString(16)}}`)).join("");
const INVISIBLE = new RegExp(`[${INVISIBLE_CLASS}]`, "gu");

/**
 * A string the guest chose, made safe to read: control characters as \xNN
 * (as the CLI does), invisible ones as \uNNNN. Output keeps its tabs and
 * line breaks (keepWs); a path or an argument never does. The result still
 * goes into the DOM as text, never as HTML.
 */
export function esc(s: unknown, keepWs = false): string {
  return String(s)
    .replace(keepWs ? CONTROL_KEEP_WS : CONTROL, (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, "0")}`)
    .replace(INVISIBLE, (c) => {
      const code = c.codePointAt(0)!;
      return code > 0xffff ? `\\u{${code.toString(16)}}` : `\\u${code.toString(16).padStart(4, "0")}`;
    });
}

/** A path, escaped, with the guest user's home as ~. */
export const short = (p: unknown): string => esc(p).replace(/^\/home\/user(?=\/|$)/, "~");

export const plural = (n: number, one: string, many?: string): string => `${n.toLocaleString("en")} ${n === 1 ? one : (many ?? `${one}s`)}`;

/** The lines of a stream, without the empty one a final line break leaves. */
export const splitLines = (text: string): string[] => (text ? text.replace(/\n$/, "").split("\n") : []);

/** The output window shows a stream's first and last CAP lines; the rest waits behind "show all". */
export const OUTPUT_CAP = 8;
export function outputWindow<T>(lines: T[], cap = OUTPUT_CAP): { head: T[]; hidden: T[]; tail: T[] } {
  if (lines.length <= cap * 2) return { head: lines, hidden: [], tail: [] };
  return { head: lines.slice(0, cap), hidden: lines.slice(cap, -cap), tail: lines.slice(-cap) };
}

// ---- the script window ----

/** `curl … URL | sh`, alone on its line: what it downloads and the shell it names. */
export function oneLiner(text: string): { url: string; host: string; shell: string } | null {
  const one = text.trim();
  if (one.includes("\n")) return null;
  const m = /^(?:curl|wget)\b[^|]*?(https?:\/\/[^\s'"|]+)[^|]*\|\s*(?:sudo\s+)?((?:ba|z|da)?sh)\b/.exec(one);
  if (!m) return null;
  try {
    return { url: m[1], host: new URL(m[1]).host, shell: m[2] };
  } catch {
    return null;
  }
}

const shebangShell = (text: string): string => (/^#!.*\bbash\b/.test(text.slice(0, 200).split("\n")[0]) ? "bash" : "sh");
const byteCount = (text: string): string => `${new TextEncoder().encode(text).length.toLocaleString("en")} bytes`;

/** The script window's bar: what is in the box, its size, what will run it; on the right, where it came from. */
export function scriptFacts(text: string, piped: boolean): { title: string; meta: string } {
  if (piped) return { title: `install.sh · ${byteCount(text)} · runs with ${shebangShell(text)}`, meta: "from the unpipe command · sent nowhere unless you share" };
  if (!text.trim()) return { title: "", meta: "" };
  const one = oneLiner(text);
  if (one) return { title: `one-liner · downloads ${esc(one.host)} as it runs · runs with ${one.shell}`, meta: "" };
  return { title: `pasted script · ${byteCount(text)} · runs with ${shebangShell(text)}`, meta: "" };
}

/** What a run is called and the command shown at its prompt. */
export function runNames(text: string, piped: boolean, shell: string, args: string[] = []): { source: string; command: string } {
  const one = piped ? null : oneLiner(text);
  if (one) return { source: esc(one.url), command: esc(text.trim()) };
  return { source: piped ? "script from your terminal" : "pasted script", command: esc([`${shell} install.sh`, ...args.map(shellQuote)].join(" ")) };
}

/** A word as a shell would need it typed: as it is when it is plain, else in single quotes. */
export function shellQuote(word: string): string {
  return /^[A-Za-z0-9_@%+=:,./-]+$/.test(word) ? word : `'${word.replace(/'/g, `'\\''`)}'`;
}

/**
 * The words of a line, as a shell splits it: blanks part them, and quotes
 * (single, double) and backslashes keep blanks in one. No expansion: $ and *
 * are only characters. An unclosed quote is an error.
 */
export function shellWords(line: string): string[] | { error: string } {
  const words: string[] = [];
  let word: string | undefined;
  let quote: "'" | '"' | undefined;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      if (c === quote) quote = undefined;
      else if (c === "\\" && quote === '"' && (line[i + 1] === '"' || line[i + 1] === "\\")) word += line[++i];
      else word += c;
    } else if (/\s/.test(c)) {
      if (word !== undefined) words.push(word);
      word = undefined;
    } else if (c === "'" || c === '"') {
      quote = c;
      word ??= "";
    } else if (c === "\\" && i + 1 < line.length) word = (word ?? "") + line[++i];
    else word = (word ?? "") + c;
  }
  if (quote) return { error: `no closing ${quote}` };
  if (word !== undefined) words.push(word);
  return words;
}

export const gib = (mib: number): string => `${mib / 1024} GiB`;

export interface Settings {
  /** The distribution, as people say it. */
  distro: string;
  arch: string;
  cpus: number;
  memoryMiB: number;
  timeoutS: number;
  graceS: number;
  /** The script's arguments, as typed. */
  args?: string[];
}

/** The settings as one line. */
export const settingsSummary = (s: Settings): string =>
  `${s.distro} · ${s.arch} · ${s.cpus} CPU · ${gib(s.memoryMiB)} · ${s.timeoutS} s · ${s.graceS} s after exit${s.args?.length ? ` · -- ${s.args.map(shellQuote).join(" ")}` : ""}`;

/**
 * What the first run with the chosen machine downloads, or that it is kept.
 * bytes: what is still to fetch, as it travels (compressed). boots: no
 * machine has these CPUs and memory yet, so the first run boots one here.
 */
export function downloadNote(o: { cached: boolean; bytes: number; boots: boolean }): string {
  if (o.cached) return "machine cached";
  const mb = Math.max(1, Math.round(o.bytes / 1e6));
  return o.boots ? `first run boots this machine here (once) and downloads ~${mb} MB` : `first run downloads ~${mb} MB`;
}

/** The step of a first run with CPUs and memory no saved machine has. */
export const bootingLine = (cpus: number, memoryMiB: number): string => `Booting a machine with ${cpus} CPU and ${gib(memoryMiB)} (once in this browser)`;
export const bootedLine = (cpus: number, memoryMiB: number): string => `Booted a machine with ${cpus} CPU and ${gib(memoryMiB)}, kept for next time`;

// ---- the running terminal ----

export type Tag = "ok" | "wait" | "none" | "err";
/** The mark that opens a status line, as systemd's boot lines. */
export const TAGS: Record<Tag, string> = { ok: "[  OK  ]", wait: "[ .... ]", none: "[ NONE ]", err: "[ ERR  ]" };

/** One status line: its mark, its text, and how long the step took. */
export interface StatusLine {
  tag: Tag;
  text: string;
  took?: string;
}

/** How long one of unpipe's own steps took: ms below a second, then seconds. */
export const took = (ms: number): string => (ms < 1000 ? `${Math.max(0, Math.round(ms))} ms` : `${(ms / 1000).toFixed(2)} s`);
/** How long the script, the watch or the collection took. */
export const seconds = (ms: number): string => `${(ms / 1000).toFixed(1)} s`;
const mb = (bytes: number): string => `${(bytes / 1e6).toFixed(1)} MB`;

export function machineLine(name: string, o: { cached: boolean; bytes: number }, ms: number): StatusLine {
  return { tag: "ok", text: o.cached ? `Found the ${name} machine in this browser's cache` : `Downloaded the ${name} machine, ${mb(o.bytes)}`, took: took(ms) };
}

export const downloadingLine = (name: string, got: number, total: number): StatusLine => ({
  tag: "wait",
  text: total > 0 ? `Downloading the ${name} machine, ${(Math.min(got, total) / 1e6).toFixed(1)} of ${mb(total)}` : `Downloading the ${name} machine`,
});

/**
 * What the test of the chosen network found (net.ts probeNetwork: the unpipe
 * command's /probe, or the server's /api/probe); undefined: not tested.
 */
export interface Probe {
  ok: boolean;
  ms: number;
  error?: string;
}

/** A probe's answer ({ ok, ms, error }), or undefined when it is not one. */
export function parseProbe(a: unknown): Probe | undefined {
  if (typeof a !== "object" || a === null) return undefined;
  const { ok, ms, error } = a as { ok?: unknown; ms?: unknown; error?: unknown };
  if (typeof ok !== "boolean") return undefined;
  return { ok, ms: typeof ms === "number" && Number.isFinite(ms) ? ms : 0, error: typeof error === "string" ? error : undefined };
}

const NETWORK_NAME = { local: "your own connection", server: "the site's proxy" } as const;

/** The unpipe command answered (a local network's first line). */
export const foundCommandLine = (port: number, ms?: number): StatusLine => ({ tag: "ok", text: `Found the unpipe command on 127.0.0.1:${port}`, took: ms === undefined ? undefined : took(ms) });

/**
 * The network's status line: which network the run has and whether its test
 * reached the internet. A failed test is said, and the run goes on: its
 * connections will fail, and the report records them.
 */
export function networkLine(kind: "local" | "server" | "none", probe?: Probe): StatusLine {
  if (kind === "none") return { tag: "none", text: "Network: none. Connections are recorded and refused" };
  const name = NETWORK_NAME[kind];
  if (!probe) return { tag: "ok", text: `Network: ${name}` };
  if (probe.ok) return { tag: "ok", text: `Network: ${name}, reached the internet`, took: took(probe.ms) };
  return { tag: "err", text: `Network: ${name}, could not reach the internet${probe.error ? `: ${esc(probe.error)}` : ""}` };
}

/** The same line while the test runs. */
export const testingNetworkLine = (kind: "local" | "server"): StatusLine => ({ tag: "wait", text: `Network: ${NETWORK_NAME[kind]}, testing it` });

/** Signal numbers a script's shell usually dies of, by name (Linux). */
const SIGNALS: Record<number, string> = { 1: "SIGHUP", 2: "SIGINT", 3: "SIGQUIT", 6: "SIGABRT", 9: "SIGKILL", 11: "SIGSEGV", 13: "SIGPIPE", 15: "SIGTERM" };

/** How the script ended. */
export function exitLine(end: ScriptEnd): StatusLine {
  const t = seconds(end.durationMs);
  if (end.stopped) return { tag: "err", text: `The machine ${end.stopped}`, took: t };
  if (end.timedOut) return { tag: "err", text: "Timed out: stopped at the time limit", took: t };
  if (end.signal !== null) return { tag: "err", text: `Killed by ${SIGNALS[end.signal] ?? `signal ${end.signal}`}`, took: t };
  return { tag: end.exitCode === 0 ? "ok" : "err", text: `Exited ${end.exitCode ?? "?"}`, took: t };
}

/** The watch after the script: while it lasts (graceS), then for how long it did and what was still running. */
export function watchLine(o: { graceS: number } | { watchedMs: number; left?: number }): StatusLine {
  if ("graceS" in o) return { tag: "wait", text: `Watching ${o.graceS} s for what it left running` };
  const s = Math.max(0, Math.round(o.watchedMs / 1000));
  const left = o.left === undefined ? "" : o.left === 0 ? ": nothing" : `: ${plural(o.left, "process", "processes")}`;
  return { tag: "ok", text: `Watched ${s} s for what it left running${left}` };
}

export const collectedLine = (ms: number): StatusLine => ({ tag: "ok", text: "Collected the changes", took: seconds(ms) });

// ---- the report ----

export const NETWORK: Record<NetworkKind, string> = { host: "this machine's connection", local: "your own connection", server: "the site's proxy", none: "no network" };

/** How the run ended: the class that colours it, and the words. */
export function runStatus(r: Report["run"]): { cls: "ok" | "bad" | "notice"; text: string } {
  if (r.stopped) return { cls: "bad", text: `machine ${esc(r.stopped)}` };
  if (r.timedOut) return { cls: "notice", text: "timed out" };
  if (r.signal) return { cls: "bad", text: `killed by ${esc(r.signal)}` };
  if (r.exitCode === 0) return { cls: "ok", text: "exit 0" };
  return { cls: "bad", text: `exit ${esc(r.exitCode ?? "?")}` };
}

export const programCount = (rep: Report): number => rep.processes.reduce((n, p) => n + (Array.isArray(p.execs) ? p.execs.length : 0), 0);

/** The report's name for its script, and the command that ran it. */
export function reportNames(s: Report["script"]): { source: string; command: string } {
  if (s.url) return { source: esc(s.url), command: `curl -fsSL ${esc(s.url)} | ${esc(s.shell)}` };
  const args = Array.isArray(s.args) ? s.args.map((a) => esc(shellQuote(String(a)))) : [];
  return { source: s.source === "stdin" ? "script from your terminal" : "pasted script", command: [esc(s.shell), "install.sh", ...args].join(" ") };
}

/** A report's distribution, as people say it: Debian in reports from before there was a choice. */
export const distroName = (d: unknown): string => DISTROS[isDistro(d) ? d : "debian"].name;

/** The dim line under the verdict: the script's hash and size, the shell, the machine, the version. */
export function factsLine(rep: Report): string {
  const s = rep.script, e = rep.environment;
  const arch = e.arch === "aarch64" ? "arm64" : esc(e.arch);
  const cpus = Number(e.cpus) || 1;
  const mem = Number(e.memoryMiB) || 2048;
  return [`sha256 ${esc(String(s.sha256).slice(0, 12))}…`, plural(Number(s.size) || 0, "byte"), esc(s.shell), distroName(e.distro), arch, `${cpus} CPU`, gib(mem), `unpipe ${esc(rep.unpipe)}`].join(" · ");
}
