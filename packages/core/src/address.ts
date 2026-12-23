// IPv6 addresses as text: the guest has none (its network is IPv4), but a
// script can still name one, and the report says so.

/** 16 bytes as RFC 5952 writes them: lower case, the longest run of zeros as "::". */
export function ipv6Text(b: Uint8Array): string {
  const g = Array.from({ length: 8 }, (_, i) => (b[2 * i] << 8) | b[2 * i + 1]);
  let from = -1, most = 1;
  for (let i = 0; i < 8; i++) {
    let n = 0;
    while (i + n < 8 && g[i + n] === 0) n++;
    if (n > most) [from, most] = [i, n];
  }
  const hex = (x: number[]) => x.map((v) => v.toString(16)).join(":");
  return from < 0 ? hex(g) : `${hex(g.slice(0, from))}::${hex(g.slice(from + most))}`;
}

/** The IPv4 address inside an IPv4-mapped one (::ffff:a.b.c.d), which the kernel dials as IPv4. */
export function mappedIPv4(b: Uint8Array): string | undefined {
  return b.subarray(0, 10).every((x) => x === 0) && b[10] === 255 && b[11] === 255 ? b.subarray(12, 16).join(".") : undefined;
}

/**
 * What an IPv6 address (ipv6Text) is for: "local" the machine itself,
 * "private" a network of its own (unique local, link-local), "reserved"
 * nothing on the internet (multicast, documentation, unassigned), or "public".
 */
export function ipv6Kind(ip: string): "local" | "private" | "reserved" | "public" {
  if (ip === "::" || ip === "::1") return "local";
  const [a, b] = ip.split(":").map((x) => parseInt(x || "0", 16));
  if ((a & 0xfe00) === 0xfc00 || (a & 0xffc0) === 0xfe80) return "private";
  if (a === 0x2001 && b === 0xdb8) return "reserved";
  return (a & 0xe000) === 0x2000 || (a === 0x64 && b === 0xff9b) ? "public" : "reserved";
}

/** "host:port", an IPv6 address in brackets. */
export const hostPort = (host: string | undefined, port: number | undefined): string => `${host?.includes(":") ? `[${host}]` : host}:${port}`;
