// The guest's way out: every DNS lookup and connection is logged, and the
// guest reaches the public internet: the point is to see what the script
// does, not to stop it. What is refused protects whoever runs unpipe, not
// the script: loopback, private and link-local ranges (the LAN, cloud
// metadata at 169.254.169.254), CGNAT (tailnets), multicast and reserved
// ranges, the host's own addresses, and SMTP. Every connection is dialled
// to an address checked here, so a name that resolves somewhere private
// (DNS rebinding) is refused too. In the browser, the Wisp proxy enforces
// the same (crates/wisp/src/policy.rs): the page cannot be trusted with it, and
// applies them only for its report. No Node here: the page runs this too
// (hostnet.ts adds the host's side for the CLI).
import { policyBackend } from "unkernel";
import type { NetBackend, NetPolicyInfo } from "unkernel";
import { readAnswer, readQuestion } from "./dns.ts";

export type Verdict = "allowed" | "refused";

export interface Lookup {
  name: string;
  /** Empty when the name did not resolve. */
  addresses: string[];
  /**
   * A DNS server the script asked itself, over UDP, past the machine's
   * resolver: its address, what kind of record it asked for, and whether an
   * answer with any record came back (a TXT record is no address). Such an
   * answer never names a connection: the script may own the server, and have
   * it call any address github.com.
   */
  server?: string;
  type?: string;
  answered?: boolean;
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

/**
 * Why a connection was not made. "offline": the run has no network at all.
 * "no UDP": what carries the network does not carry UDP (an older unpipe
 * command, a server that has it off). "no IPv6": the guest's network is IPv4
 * only (report.ts finds these in the trace: the network never sees them).
 */
export type Refusal = "private address" | "reserved address" | "smtp" | "no address" | "offline" | "no UDP" | "no IPv6";

/**
 * Why an address is never dialled, or undefined for a public IPv4 address.
 * The host's networks (loopback, RFC 1918, link-local with cloud metadata,
 * CGNAT with tailnets) are "private"; this-network, documentation,
 * benchmarking, multicast and the rest of the reserved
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
const DNS_PORT = 53;
/** The proxy's refusal (crates/wisp R_BLOCKED), as the SDK words it: nothing else tells the page. */
const PROXY_REFUSED = /blocked by the proxy/;

/** An IP literal (node:net isIP, without Node): a valid dotted quad, or anything with a colon. */
const isIP = (s: string) => s.includes(":") || (/^\d{1,3}(\.\d{1,3}){3}$/.test(s) && s.split(".").every((x) => Number(x) <= 255));

export interface Net {
  backend: NetBackend;
  lookups: Lookup[];
  connections: Connection[];
  /** TCP and UDP payload bytes the guest received and sent (since the last reset). */
  bytes: { rx: number; tx: number };
  /** Stop recording (setup traffic before the script runs is not the script's). */
  reset(): void;
  /** The end of the network: what is open is dropped, and nothing more goes out or is looked up. */
  close(): void;
}

/** No network: every lookup fails, and nothing is ever dialled (createNet's offline refuses first). */
export function offlineBackend(): NetBackend {
  return {
    connect() {
      throw new Error("offline");
    },
    udp() {
      throw new Error("offline");
    },
    lookup: async (name) => {
      throw Object.assign(new Error(`${name}: offline`), { code: "ENOTFOUND" });
    },
  };
}

/**
 * The guest's network over `inner` (the host's own, or Wisp in the page),
 * logged, with what `refused` names refused. `offline`: a run without
 * network (offlineBackend), where every connection is refused, as "offline"
 * unless the address would be refused anyway.
 */
export function createNet(inner: NetBackend, refusedAddress: (ip: string) => Refusal | undefined = blockedAddress, opts: { offline?: boolean } = {}): Net {
  const lookups: Lookup[] = [];
  const connections: Connection[] = [];
  const bytes = { rx: 0, tx: 0 };
  // Closed: a machine kept after its run (engine.ts) has no network any more.
  let closed = false;

  /**
   * The proxy has the last word: it refuses what the page cannot know of
   * (its host's own addresses), and all UDP when it carries none.
   */
  const corrected = (transport: Connection["transport"], addr: { host: string; port: number }, e: unknown) => {
    if (!PROXY_REFUSED.test(e instanceof Error ? e.message : "")) return;
    const c = connections.findLast((c) => c.transport === transport && c.port === addr.port && (c.dialled ?? c.host) === addr.host);
    if (c?.verdict !== "allowed") return;
    c.verdict = "refused";
    c.reason = transport === "udp" ? "no UDP" : "private address";
  };

  const logged: NetBackend = {
    connect(addr, ev) {
      const conn = inner.connect(addr, {
        ...ev,
        onConnect: () => ev.onConnect(),
        onData: (d) => {
          bytes.rx += d.length;
          ev.onData(d);
        },
        onEnd: () => ev.onEnd(),
        onDrain: () => ev.onDrain(),
        onClose: (e) => {
          corrected("tcp", addr, e);
          ev.onClose(e);
        },
      });
      const write = conn.write.bind(conn);
      conn.write = (d) => {
        bytes.tx += d.length;
        write(d);
      };
      return conn;
    },
    udp: inner.udp
      ? (addr, ev) => {
          // What it asked, by id, until the answer comes.
          const asked = new Map<number, Lookup>();
          const sock = inner.udp!(addr, {
            onMessage: (d) => {
              bytes.rx += d.length;
              const a = addr.port === DNS_PORT ? readAnswer(d) : undefined;
              const l = a && asked.get(a.id);
              if (a && l?.name === a.name) {
                asked.delete(a.id);
                l.addresses = a.addresses;
                l.answered = a.answered;
              }
              ev.onMessage(d);
            },
            onClose: (e) => {
              corrected("udp", addr, e);
              ev.onClose(e);
            },
          });
          return {
            send(d) {
              bytes.tx += d.length;
              const q = addr.port === DNS_PORT ? readQuestion(d) : undefined;
              // The same id and name again is the same question, sent again.
              if (q && asked.get(q.id)?.name !== q.name) {
                const l: Lookup = { name: q.name, addresses: [], server: addr.host, type: q.type, answered: false };
                asked.set(q.id, l);
                lookups.push(l);
              }
              sock.send(d);
            },
            close: () => sock.close(),
          };
        }
      : undefined,
    async lookup(name) {
      if (closed) throw Object.assign(new Error(`${name}: offline`), { code: "ENOTFOUND" });
      const addresses = await inner.lookup(name).catch((e: unknown) => {
        lookups.push({ name, addresses: [] });
        throw e;
      });
      lookups.push({ name, addresses });
      return addresses;
    },
    close: () => inner.close?.(),
  };

  /** The verdict and, when allowed, the address to dial. */
  const decide = async (c: NetPolicyInfo, sniffed: string | undefined): Promise<{ reason?: Refusal; dial?: string; resolved?: string }> => {
    if (c.transport === "tcp" && c.port === SMTP_PORT) return { reason: "smtp" };
    if (opts.offline) return { reason: refusedAddress(c.host) ?? "offline" };
    let dial = c.host;
    if (sniffed) {
      // A sniffed name is dialled by name, not by the guest's address:
      // resolve it here and pin an address that passes, so the name cannot
      // point somewhere private between the check and the connect.
      const addrs = await inner.lookup(sniffed).catch(() => [] as string[]);
      const ok = addrs.filter((x) => !refusedAddress(x));
      if (!ok.length) return addrs.length ? { reason: refusedAddress(addrs[0]), resolved: addrs[0] } : { reason: "no address" };
      dial = ok.includes(c.host) ? c.host : ok[0];
    }
    const blocked = refusedAddress(dial);
    return blocked ? { reason: blocked } : { dial };
  };

  const policy = async (c: NetPolicyInfo) => {
    if (closed) return false;
    // An IP literal in SNI or Host names nothing: the connection is to a bare address.
    const sniffed = c.name && !isIP(c.name) ? c.name : undefined;
    const { reason, dial, resolved } = await decide(c, sniffed).catch(() => ({ reason: "no address" as Refusal, dial: undefined, resolved: undefined }));
    // Names that share an address (a mirror's): the last one looked up names
    // it, but the one sent is as true if its own look-up gave this address.
    const known = lookups.some((l) => !l.server && l.name === sniffed && l.addresses.includes(c.host));
    const mismatch = !!sniffed && !!c.dnsName && sniffed !== c.dnsName && !known;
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

  const backend = policyBackend(logged, policy, { connectByName: true, log: () => {} });
  return {
    backend,
    lookups,
    connections,
    bytes,
    reset() {
      lookups.length = 0;
      connections.length = 0;
      bytes.rx = bytes.tx = 0;
    },
    close() {
      closed = true;
      backend.close();
    },
  };
}
