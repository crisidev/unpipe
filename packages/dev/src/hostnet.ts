// The CLI's network: the host's own (unkernel's directBackend), with the
// host's addresses refused too.
import { networkInterfaces } from "node:os";
import { directBackend } from "unkernel";
import { blockedAddress, createNet, type Net } from "../../core/src/net.ts";

/**
 * blockedAddress(), and the host's own addresses: on a machine with a
 * public address its services listen there too. Read at each decision, so
 * an address that changes (DHCP, a VPN coming up) is still caught. A NAT
 * router's public address (hairpin to its port forwards) is not visible
 * from here: run unpipe where that does not matter, never behind a home
 * router with forwards to the LAN.
 */
export function refusedAddress(ip: string): "private address" | "reserved address" | undefined {
  const r = blockedAddress(ip);
  if (r) return r;
  for (const list of Object.values(networkInterfaces())) for (const a of list ?? []) if (a.address === ip) return "private address";
  return undefined;
}

export const createHostNet = (): Net => createNet(directBackend(), refusedAddress);
