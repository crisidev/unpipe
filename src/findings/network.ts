// Where it connected: addresses it was refused, mail, bare IPs, and names
// that do not match the address looked up.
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

export const rawIp: Detector = {
  id: "network.raw-ip",
  severity: "warn",
  title: "connects to bare IP addresses (no DNS name)",
  explain: "Connections to addresses with no name looked up first. Legitimate downloads almost always use names; hard-coded addresses are typical of malware.",
  detect: (ctx) => uniqueText(ctx.r.connections.filter((c) => !c.name && !c.dnsName).map((c) => `${c.host}:${c.port}/${c.transport}`)),
};

export const sniMismatch: Detector = {
  id: "network.sni-mismatch",
  severity: "warn",
  title: "sends a TLS/HTTP name that differs from the address it looked up",
  explain: "The name sent in the connection (TLS or HTTP) is not the one the address was looked up for: a way to hide where traffic really goes.",
  detect: (ctx) => uniqueText(ctx.r.connections.filter((c) => c.mismatch).map((c) => `${c.name} → ${c.dnsName ?? c.host}:${c.port}`)),
};
