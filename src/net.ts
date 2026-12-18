// The guest's way out: every DNS lookup and connection is logged. By default
// it reaches the public internet (what an install script fetches is the
// point); never the host's own networks: loopback, private and link-local
// ranges (the LAN, cloud metadata at 169.254.169.254), CGNAT (tailnets),
// multicast and reserved ranges, nor SMTP. Every connection is dialled to
// an address checked here, so a name that resolves somewhere private
// (DNS rebinding) is refused too. Stricter modes: an allowlist (names off it
// resolve to a placeholder, so the attempt is still seen, then refused), or
// offline (every name is a placeholder).
import { isIP } from "node:net";
import { directBackend, policyBackend } from "unkernel";
import type { NetBackend, NetPolicyInfo } from "unkernel";

export type Verdict = "allowed" | "refused";

export interface Lookup {
  name: string;
  /** "real": resolved on the host; "sinkholed": a placeholder, nothing left the host. */
  answer: "real" | "sinkholed";
  addresses: string[];
}

export interface Connection {
  transport: "tcp" | "udp";
  /** The address the guest dialled. */
  host: string;
  port: number;
  /** The address the host dialled for it (a sniffed name is resolved and checked here). */
  dialled?: string;
  /** Refused for where a sniffed name resolves: that address. */
  resolved?: string;
  /** The name the guest looked up for `host`, if any. */
  dnsName?: string;
  /** TLS SNI or HTTP Host, on sniffed ports. */
  name?: string;
  protocol?: string;
  verdict: Verdict;
  /** Why it was refused. */
  reason?: Refusal;
  /** The sniffed name differs from the name the guest resolved for this address. */
  mismatch?: boolean;
}

/** Hosts install scripts commonly fetch from. Exact names, or "*.domain" for any subdomain. */
export const DEFAULT_ALLOW = [
  "deb.debian.org",
  "security.debian.org",
  "github.com",
  "api.github.com",
  "codeload.github.com",
  "raw.githubusercontent.com",
  "objects.githubusercontent.com",
  "release-assets.githubusercontent.com",
  "ghcr.io",
  "pkg-containers.githubusercontent.com",
  "registry.npmjs.org",
  "pypi.org",
  "files.pythonhosted.org",
  "static.rust-lang.org",
  "dl.google.com",
];

export type Refusal = "offline" | "not on the allowlist" | "private address" | "reserved address" | "smtp" | "no address";

/**
 * open: the public internet; allowlist: only names on `allow`; offline:
 * nothing. Private and reserved addresses and SMTP are refused in all.
 */
export type NetMode = "open" | "allowlist" | "offline";

export interface NetOptions {
  mode: NetMode;
  /** allowlist mode: the names allowed. */
  allow: string[];
}

/**
 * Why an address is never dialled, or undefined for a public IPv4 address.
 * The host's networks (loopback, RFC 1918, link-local with cloud metadata,
 * CGNAT with tailnets) are "private"; this-network, documentation,
 * benchmarking (the placeholders), multicast and the rest of the reserved
 * space are "reserved". Anything not a dotted quad is refused.
 */
export function blockedAddress(ip: string): "private address" | "reserved address" | undefined {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return "reserved address";
  const [a, b, c] = m.slice(1, 4).map(Number);
  if ([a, b, c, Number(m[4])].some((x) => x > 255)) return "reserved address";
  if (a === 10 || a === 127 || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168)) return "private address";
  if (a === 169 && b === 254) return "private address";
  if (a === 100 && b >= 64 && b < 128) return "private address";
  if (a === 0 || a >= 224) return "reserved address";
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return "reserved address";
  if (a === 192 && b === 88 && c === 99) return "reserved address";
  if (a === 198 && (b === 18 || b === 19)) return "reserved address";
  if ((a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113)) return "reserved address";
  return undefined;
}

const SMTP_PORT = 25;

export function matchAllow(name: string | undefined, allow: string[]): boolean {
  if (!name) return false;
  const n = name.toLowerCase().replace(/\.$/, "");
  return allow.some((a) => {
    const p = a.toLowerCase();
    return p.startsWith("*.") ? n === p.slice(2) || n.endsWith(p.slice(1)) : n === p;
  });
}

export interface Net {
  backend: NetBackend;
  lookups: Lookup[];
  connections: Connection[];
  /** Stop recording (setup traffic before the script runs is not the script's). */
  reset(): void;
  close(): void;
}

export function createNet(opts: NetOptions): Net {
  const lookups: Lookup[] = [];
  const connections: Connection[] = [];
  const inner = directBackend();
  // Placeholders in 198.18.0.0/15 (benchmarking range), one per name.
  const fake = new Map<string, string>();
  const fakeAddr = (name: string) => {
    let a = fake.get(name);
    if (!a) {
      const i = fake.size + 1;
      a = `198.18.${(i >> 8) & 0xff}.${i & 0xff}`;
      fake.set(name, a);
    }
    return a;
  };
  const nameAllowed = (name: string | undefined) => opts.mode === "open" || (opts.mode === "allowlist" && matchAllow(name, opts.allow));
  const isPlaceholder = (ip: string) => fake.size > 0 && [...fake.values()].includes(ip);

  const sinkhole: NetBackend = {
    connect: (addr, ev) => inner.connect(addr, ev),
    udp: inner.udp ? (addr, ev) => inner.udp!(addr, ev) : undefined,
    async lookup(name) {
      if (nameAllowed(name)) {
        const addresses = await inner.lookup(name).catch((e: unknown) => {
          lookups.push({ name, answer: "real", addresses: [] });
          throw e;
        });
        lookups.push({ name, answer: "real", addresses });
        return addresses;
      }
      const addresses = [fakeAddr(name)];
      lookups.push({ name, answer: "sinkholed", addresses });
      return addresses;
    },
    close: () => inner.close?.(),
  };

  /** The verdict and, when allowed, the address to dial. */
  const decide = async (c: NetPolicyInfo, sniffed: string | undefined): Promise<{ reason?: Refusal; dial?: string; resolved?: string }> => {
    // The name is the sniffed one when there is one: that is what the
    // connection is for, and what an allowlist is about.
    const name = sniffed ?? c.dnsName ?? undefined;
    const placeholder = isPlaceholder(c.host);
    if (c.transport === "tcp" && c.port === SMTP_PORT) return { reason: "smtp" };
    // An address the guest chose itself is judged first: the strongest reason wins.
    if (!placeholder && !sniffed && blockedAddress(c.host)) return { reason: blockedAddress(c.host) };
    if (!nameAllowed(name) || (placeholder && !sniffed)) return { reason: opts.mode === "offline" ? "offline" : "not on the allowlist" };
    let dial = c.host;
    if (sniffed) {
      // A sniffed name is dialled by name, not by the guest's address:
      // resolve it here and pin an address that passes, so the name cannot
      // point somewhere private between the check and the connect.
      const addrs = await inner.lookup(sniffed).catch(() => [] as string[]);
      const ok = addrs.filter((x) => !blockedAddress(x));
      if (!ok.length) return addrs.length ? { reason: blockedAddress(addrs[0]), resolved: addrs[0] } : { reason: "no address" };
      dial = ok.includes(c.host) ? c.host : ok[0];
    }
    const blocked = blockedAddress(dial);
    return blocked ? { reason: blocked } : { dial };
  };

  const policy = async (c: NetPolicyInfo) => {
    // An IP literal in SNI or Host names nothing: the connection is to a bare address.
    const sniffed = c.name && !isIP(c.name) ? c.name : undefined;
    const { reason, dial, resolved } = await decide(c, sniffed).catch(() => ({ reason: "no address" as Refusal, dial: undefined, resolved: undefined }));
    const mismatch = !!sniffed && !!c.dnsName && sniffed !== c.dnsName;
    connections.push({
      transport: c.transport,
      host: c.host,
      port: c.port,
      dialled: dial && dial !== c.host ? dial : undefined,
      resolved,
      dnsName: c.dnsName ?? undefined,
      name: sniffed,
      protocol: c.protocol ?? undefined,
      verdict: reason ? "refused" : "allowed",
      reason,
      mismatch: mismatch || (!!sniffed && !c.dnsName) || undefined,
    });
    // An allowed sniffed name goes to the pinned address (connectByName would re-resolve it).
    return reason ? false : { host: dial };
  };

  const backend = policyBackend(sinkhole, policy, { connectByName: true, log: () => {} });
  return {
    backend,
    lookups,
    connections,
    reset() {
      lookups.length = 0;
      connections.length = 0;
    },
    close: () => backend.close(),
  };
}
