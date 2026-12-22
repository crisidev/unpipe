// A script handed over in the URL fragment (`curl x | unpipe` opens
// /#s=<base64url of the gzipped script>&p=<port>&k=<token>, and
// &a=<base64url of a JSON array> for `unpipe -- ARGS`): it never reaches a
// server, and neither do its arguments or the CLI's proxy address.
import { INVISIBLE_CLASS } from "./text.ts";

const fragment = (hash: string) => new URLSearchParams(hash.replace(/^#/, ""));

export async function fromFragment(hash: string): Promise<Uint8Array | null> {
  const s = fragment(hash).get("s");
  if (!s || !/^[A-Za-z0-9_-]+$/.test(s)) return null;
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  const bin = Uint8Array.from(atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4)), (c) => c.charCodeAt(0));
  // Read up to the CLI's limit, no further: a small link can unzip to gigabytes.
  const reader = new Blob([bin as BlobPart]).stream().pipeThrough(new DecompressionStream("gzip")).getReader();
  const parts: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > MAX_SCRIPT) {
      void reader.cancel();
      return null;
    }
    parts.push(value);
  }
  const out = new Uint8Array(size);
  let at = 0;
  for (const p of parts) out.set(p, (at += p.length) - p.length);
  return out;
}

/** The largest script a link carries (crates/cli says the same). */
export const MAX_SCRIPT = 4 << 20;

/** Arguments for the script: as many, and as long, as a person types (crates/cli says the same). */
export const MAX_ARGS = 64;
export const MAX_ARGS_BYTES = 4096;

/**
 * What no argument may hold (crates/cli says the same): control characters
 * (C0, DEL, C1), and invisible and direction-changing ones. A link carries
 * the arguments, and the page puts them in a command to copy and paste
 * into a terminal: they must read as what they are.
 */
export const UNSAFE_ARG = new RegExp(`[\\u0000-\\u001f\\u007f-\\u009f${INVISIBLE_CLASS}]`, "u");

/** The script's arguments, as a list a run can take: undefined when they are not. */
export function checkArgs(args: unknown): string[] | undefined {
  if (!Array.isArray(args) || !args.every((a) => typeof a === "string")) return undefined;
  if (args.length > MAX_ARGS || args.reduce((n, a) => n + new TextEncoder().encode(a).length + 1, 0) > MAX_ARGS_BYTES) return undefined;
  return args.some((a) => UNSAFE_ARG.test(a)) ? undefined : args;
}

/** `unpipe -- ARGS`: the script's arguments from the fragment, [] when there are none (or they are not a list of words). */
export function argsFromFragment(hash: string): string[] {
  const a = fragment(hash).get("a");
  if (!a || !/^[A-Za-z0-9_-]+$/.test(a)) return [];
  try {
    const b64 = a.replace(/-/g, "+").replace(/_/g, "/");
    const bin = Uint8Array.from(atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4)), (c) => c.charCodeAt(0));
    return checkArgs(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bin))) ?? [];
  } catch {
    return [];
  }
}

/** The CLI's proxy on 127.0.0.1 (crates/cli), when the CLI opened this page. */
export function localProxy(hash: string): { port: number; token: string } | null {
  const f = fragment(hash);
  const p = f.get("p") ?? "", k = f.get("k") ?? "";
  const port = /^\d{1,5}$/.test(p) ? Number(p) : 0;
  return port >= 1 && port <= 65535 && /^[0-9a-f]{32}$/.test(k) ? { port, token: k } : null;
}

/** A script as text, if it is UTF-8 throughout (else a report keeps only its hash). */
export function utf8(b: Uint8Array): string | undefined {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(b);
  } catch {
    return undefined;
  }
}

export async function sha256(b: Uint8Array): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", b as BufferSource));
  return [...d].map((x) => x.toString(16).padStart(2, "0")).join("");
}

/** The shell, as the CLI picks it: bash when the #! line says so. */
export function shellOf(script: Uint8Array): "sh" | "bash" {
  const head = new TextDecoder().decode(script.slice(0, 200)).split("\n")[0];
  return /^#!.*\bbash\b/.test(head) ? "bash" : "sh";
}
