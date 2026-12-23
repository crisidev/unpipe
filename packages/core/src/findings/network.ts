// Where it connected: addresses it was refused, mail, DNS servers of its
// own, bare IPs, and names that do not match the address looked up.
import { hostPort } from "../address.ts";
import type { Connection } from "../net.ts";
import { uniqueText } from "./context.ts";
import type { Detector } from "./types.ts";

export const privateAddress: Detector = {
  id: "network.private",
  severity: "warn",
  title: "tried to reach private or local addresses (your LAN, loopback, cloud metadata, tailnets): refused",
  explain: "The script tried to reach your local network, the machine itself, a cloud metadata service or a tailnet. unpipe refused it; on your machine it would have connected.",
  detect: (ctx) => uniqueText(ctx.refusedFor("private address").map((c) => (c.name ?? c.dnsName ? `${ctx.target(c)} → ${c.resolved ?? c.host}` : ctx.target(c)))),
};

export const smtp: Detector = {
  id: "network.smtp",
  severity: "warn",
  title: "tried to send mail (SMTP): refused",
  explain: "The script tried to send mail directly. unpipe refused it; spam and data theft are the usual reasons.",
  detect: (ctx) => uniqueText(ctx.refusedFor("smtp").map(ctx.target)),
};

export const refused: Detector = {
  id: "network.refused",
  severity: "notice",
  title: "tried to reach reserved addresses, or names with no address: refused",
  explain: "Addresses that cannot be reached from the internet, or names that did not resolve: refused, or nothing to connect to.",
  detect: (ctx) => uniqueText(ctx.refusedFor("reserved address", "no address").map((c) => `${ctx.target(c)} (${c.reason})`)),
};

/** DNS, plain or over TLS, on a server the script chose. */
const isDns = (c: Connection) => (c.port === 53 || (c.port === 853 && c.transport === "tcp")) && c.reason !== "private address" && c.reason !== "reserved address";
const NAMES = 5;

export const dns: Detector = {
  id: "network.dns",
  severity: "warn",
  title: "asks a DNS server of its own, past the machine's resolver",
  explain: "Programs normally ask the resolver the system is set up with. Asking another server directly gets around DNS filters and logs, and the names asked for can carry data out.",
  detect: (ctx) =>
    uniqueText(
      ctx.r.connections.filter(isDns).map((c) => {
        const asked = [...new Set(ctx.r.lookups.filter((l) => l.server !== undefined && c.transport === "udp" && l.server === (c.dialled ?? c.host)).map((l) => `${l.name} (${l.type})`))];
        const more = asked.length > NAMES ? ` and ${asked.length - NAMES} more` : "";
        return `${ctx.target(c)}/${c.transport}${asked.length ? ` asked for ${asked.slice(0, NAMES).join(", ")}${more}` : ""}`;
      }),
    ),
};

export const rawIp: Detector = {
  id: "network.raw-ip",
  severity: "warn",
  title: "connects to bare IP addresses (no DNS name)",
  explain: "Connections to addresses with no name looked up first. Legitimate downloads almost always use names; hard-coded addresses are typical of malware.",
  detect: (ctx) => uniqueText(ctx.r.connections.filter((c) => !c.name && !c.dnsName && !isDns(c)).map((c) => `${hostPort(c.host, c.port)}/${c.transport}`)),
};

export const sniMismatch: Detector = {
  id: "network.sni-mismatch",
  severity: "warn",
  title: "sends a TLS/HTTP name that differs from the address it looked up",
  explain: "The name sent in the connection (TLS or HTTP) is not the one the address was looked up for: a way to hide where traffic really goes.",
  detect: (ctx) => uniqueText(ctx.r.connections.filter((c) => c.mismatch).map((c) => `${c.name} → ${hostPort(c.dnsName ?? c.host, c.port)}`)),
};
