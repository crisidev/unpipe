// A script handed over in the URL fragment (`curl x | unpipe` opens
// /#s=<base64url of the gzipped script>): it never reaches a server.
export async function fromFragment(hash: string): Promise<Uint8Array | null> {
  const m = /^#s=([A-Za-z0-9_-]+)$/.exec(hash);
  if (!m) return null;
  const b64 = m[1].replace(/-/g, "+").replace(/_/g, "/");
  const bin = Uint8Array.from(atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4)), (c) => c.charCodeAt(0));
  const text = await new Response(new Blob([bin as BlobPart]).stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer();
  return new Uint8Array(text);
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
