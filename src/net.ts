// The guest's way out: every DNS lookup and connection is logged, and names
// off the allowlist never leave the host (they resolve to a placeholder
// address, so the connection attempt is still seen, then refused).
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
  host: string;
  port: number;
  /** The name the guest looked up for `host`, if any. */
  dnsName?: string;
  /** TLS SNI or HTTP Host, on sniffed ports. */
  name?: string;
  protocol?: string;
  verdict: Verdict;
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

export interface NetOptions {
  /** Allow everything (still logged). */
  allowAll: boolean;
  allow: string[];
}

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
  const allowed = (name: string | undefined) => opts.allowAll || matchAllow(name, opts.allow);

  const sinkhole: NetBackend = {
    connect: (addr, ev) => inner.connect(addr, ev),
    udp: inner.udp ? (addr, ev) => inner.udp!(addr, ev) : undefined,
    async lookup(name) {
      if (allowed(name)) {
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

  const policy = (c: NetPolicyInfo): boolean => {
    // The verdict is on the sniffed name when there is one, and with
    // connectByName that name is what gets dialled: a guest that sends an
    // allowed SNI to some other address reaches the allowed host, not its own.
    const name = c.name ?? c.dnsName ?? undefined;
    const ok = allowed(name) && !c.host.startsWith("198.18.");
    const mismatch = !!c.name && !!c.dnsName && c.name !== c.dnsName;
    connections.push({
      transport: c.transport,
      host: c.host,
      port: c.port,
      dnsName: c.dnsName ?? undefined,
      name: c.name ?? undefined,
      protocol: c.protocol ?? undefined,
      verdict: ok ? "allowed" : "refused",
      mismatch: mismatch || (!!c.name && !c.dnsName) || undefined,
    });
    return ok;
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
