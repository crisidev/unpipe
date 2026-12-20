// A script handed over in the URL fragment (`curl x | unpipe` opens
// /#s=<base64url of the gzipped script>&p=<port>&k=<token>): it never
// reaches a server, and neither does the CLI's proxy address.
const fragment = (hash: string) => new URLSearchParams(hash.replace(/^#/, ""));

export async function fromFragment(hash: string): Promise<Uint8Array | null> {
  const s = fragment(hash).get("s");
  if (!s || !/^[A-Za-z0-9_-]+$/.test(s)) return null;
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  const bin = Uint8Array.from(atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4)), (c) => c.charCodeAt(0));
  const text = await new Response(new Blob([bin as BlobPart]).stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer();
  return new Uint8Array(text);
}

/** The CLI's proxy on 127.0.0.1 (crates/cli), when the CLI opened this page. */
export function localProxy(hash: string): { port: number; token: string } | null {
  const f = fragment(hash);
  const p = f.get("p") ?? "", k = f.get("k") ?? "";
  const port = /^\d{1,5}$/.test(p) ? Number(p) : 0;
  return port >= 1 && port <= 65535 && /^[0-9a-f]{32}$/.test(k) ? { port, token: k } : null;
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
