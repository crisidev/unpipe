// The guest's network in the page: Wisp to our server, which resolves names
// (/api/dns) and refuses what the CLI refuses (crates/wisp/src/policy.rs). The
// same rules run here too, only so the report says what was refused and why.
import { wispBackend } from "unkernel";
import { blockedAddress, createNet, offlineBackend, type Net } from "../../core/src/net.ts";

async function lookup(name: string): Promise<string[]> {
  const r = await fetch(`/api/dns?name=${encodeURIComponent(name)}`, { cache: "no-store" });
  const a: unknown = r.ok ? await r.json() : [];
  const ok = Array.isArray(a) ? a.filter((x): x is string => typeof x === "string") : [];
  if (!ok.length) throw Object.assign(new Error(`${name}: not found`), { code: "ENOTFOUND" });
  return ok;
}

/** What this deployment offers the guest (/api/config): Wisp at /wisp/, or nothing. */
export async function serverHasNetwork(): Promise<boolean> {
  const r = await fetch("/api/config", { cache: "no-cache" }).catch(() => undefined);
  const c: unknown = r?.ok ? await r.json().catch(() => undefined) : undefined;
  return typeof c === "object" && c !== null && (c as { wisp?: unknown }).wisp === true;
}

/** The guest's network: Wisp to this server when it has one, else none. */
export function pageNet(network: boolean, log: (m: string) => void): Net {
  if (!network) return createNet(offlineBackend(), blockedAddress, { offline: true });
  const url = new URL("/wisp/", location.href).href.replace(/^http/, "ws");
  return createNet(wispBackend(url, { lookup, log }), blockedAddress);
}
