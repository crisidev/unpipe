// The guest's network in the page: Wisp to the CLI's proxy on 127.0.0.1 or
// to our server, either of which resolves names and refuses what the dev CLI
// refuses (crates/wisp/src/policy.rs). The same rules run here too, only so
// the report says what was refused and why.
import { wispBackend } from "unkernel";
import { blockedAddress, createNet, offlineBackend, type Net } from "../../core/src/net.ts";
import { parseProbe, type Probe } from "./text.ts";

/** The guest's way out: the CLI's proxy (the user's own connection), this server's, or none. */
export type Network = { kind: "local"; port: number; token: string } | { kind: "server" } | { kind: "none" };

/** Lookups through /api/dns, or the CLI's /dns. */
function lookupVia(n: Network) {
  const base = n.kind === "local" ? `http://127.0.0.1:${n.port}/dns?k=${n.token}&` : "/api/dns?";
  return async (name: string): Promise<string[]> => {
    const r = await fetch(`${base}name=${encodeURIComponent(name)}`, { cache: "no-store" });
    const a: unknown = r.ok ? await r.json() : [];
    const ok = Array.isArray(a) ? a.filter((x): x is string => typeof x === "string") : [];
    if (!ok.length) throw Object.assign(new Error(`${name}: not found`), { code: "ENOTFOUND" });
    return ok;
  };
}

/** The unpipe command answers on 127.0.0.1:port with this launch's token (its /hello). */
export async function localAnswers(port: number, token: string): Promise<boolean> {
  try {
    const r = await fetch(`http://127.0.0.1:${port}/hello?k=${token}`, { cache: "no-store", signal: AbortSignal.timeout(15_000) });
    const a: unknown = r.ok ? await r.json() : undefined;
    return typeof a === "object" && a !== null && typeof (a as { unpipe?: unknown }).unpipe === "string";
  } catch {
    return false;
  }
}

/**
 * Tells the unpipe command that opened this page that the page is done with
 * it (its run is over): the command stops (crates/cli, /done). An older
 * command has no /done, and stops when it has been idle long enough.
 */
export function releaseLocal(port: number, token: string): void {
  void fetch(`http://127.0.0.1:${port}/done?k=${token}`, { cache: "no-store", keepalive: true }).catch(() => {});
}

/** What this deployment offers the guest (/api/config): Wisp at /wisp/, or nothing. */
export async function serverHasNetwork(): Promise<boolean> {
  const r = await fetch("/api/config", { cache: "no-cache" }).catch(() => undefined);
  const c: unknown = r?.ok ? await r.json().catch(() => undefined) : undefined;
  return typeof c === "object" && c !== null && (c as { wisp?: unknown }).wisp === true;
}

/**
 * Whether the chosen network reaches the internet, asked of whoever carries
 * it: the unpipe command's /probe, or this server's /api/probe (a lookup and
 * a connection, as a guest's would go). Undefined when the answer is not one
 * (an older command or server without the probe): then nothing is claimed.
 */
export async function probeNetwork(n: Network): Promise<Probe | undefined> {
  if (n.kind === "none") return undefined;
  const url = n.kind === "local" ? `http://127.0.0.1:${n.port}/probe?k=${n.token}` : "/api/probe";
  try {
    const r = await fetch(url, { cache: "no-store", signal: AbortSignal.timeout(20_000) });
    return r.ok ? parseProbe(await r.json()) : undefined;
  } catch {
    return undefined;
  }
}

export function pageNet(n: Network, log: (m: string) => void): Net {
  if (n.kind === "none") return createNet(offlineBackend(), blockedAddress, { offline: true });
  const url = n.kind === "local" ? `ws://127.0.0.1:${n.port}/wisp?k=${n.token}` : new URL("/wisp/", location.href).href.replace(/^http/, "ws");
  return createNet(wispBackend(url, { lookup: lookupVia(n), log }), blockedAddress);
}
