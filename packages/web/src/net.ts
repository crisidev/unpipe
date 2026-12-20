// The guest's network in the page: Wisp to our server, which resolves names
// (/api/dns) and refuses what the CLI refuses (crates/server/src/policy.rs). The
// same rules run here too, only so the report says what was refused and why.
import { wispBackend } from "unkernel";
import { blockedAddress, createNet, type Net } from "../../core/src/net.ts";

async function lookup(name: string): Promise<string[]> {
  const r = await fetch(`/api/dns?name=${encodeURIComponent(name)}`, { cache: "no-store" });
  const a: unknown = r.ok ? await r.json() : [];
  const ok = Array.isArray(a) ? a.filter((x): x is string => typeof x === "string") : [];
  if (!ok.length) throw Object.assign(new Error(`${name}: not found`), { code: "ENOTFOUND" });
  return ok;
}

export function pageNet(log: (m: string) => void): Net {
  const url = new URL("/wisp/", location.href).href.replace(/^http/, "ws");
  return createNet(wispBackend(url, { lookup, log }), blockedAddress);
}
