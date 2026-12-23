// DNS messages a script sends a server of its choice (the guest's own
// resolver is answered by the host, which sees the names as they are). They
// are the script's bytes and a stranger's: read only as far as they make sense.
import { ipv6Text } from "./address.ts";

export interface Question {
  id: number;
  name: string;
  /** "A", "TXT", … or "TYPE65280". */
  type: string;
}

const TYPES: Record<number, string> = { 1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY" };
const HEADER = 12;

const u16 = (b: Uint8Array, at: number) => (b[at] << 8) | b[at + 1];

/** The name at `at` (no compression: a question comes first) and where it ends. */
function readName(b: Uint8Array, at: number): { name: string; end: number } | undefined {
  const labels: string[] = [];
  for (let total = 0; ; ) {
    const n = b[at];
    if (n === undefined || n > 63) return undefined;
    at++;
    if (n === 0) return labels.length ? { name: labels.join("."), end: at } : { name: ".", end: at };
    total += n + 1;
    if (total > 254 || at + n > b.length) return undefined;
    // As zone files write them: a byte that is not printable, or a dot in a label, is \DDD.
    labels.push([...b.subarray(at, at + n)].map((c) => (c > 0x20 && c < 0x7f && c !== 0x2e && c !== 0x5c ? String.fromCharCode(c) : `\\${String(c).padStart(3, "0")}`)).join(""));
    at += n;
  }
}

function read(b: Uint8Array, answer: boolean): (Question & { end: number }) | undefined {
  if (b.length < HEADER || (b[2] & 0x80) !== (answer ? 0x80 : 0) || u16(b, 4) !== 1) return undefined;
  const q = readName(b, HEADER);
  if (!q || q.end + 4 > b.length) return undefined;
  const t = u16(b, q.end);
  return { id: u16(b, 0), name: q.name, type: TYPES[t] ?? `TYPE${t}`, end: q.end + 4 };
}

/** What a query asks, or undefined when it is not one. */
export function readQuestion(b: Uint8Array): Question | undefined {
  const q = read(b, false);
  return q && { id: q.id, name: q.name, type: q.type };
}

/** What a response answers: the question it repeats, whether it has any answer, and the addresses in it. */
export function readAnswer(b: Uint8Array): (Question & { answered: boolean; addresses: string[] }) | undefined {
  const q = read(b, true);
  if (!q) return undefined;
  const n = u16(b, 6);
  const addresses: string[] = [];
  let at = q.end;
  for (let i = 0; i < n; i++) {
    // The owner's name: labels, then the root or a pointer.
    while (at < b.length && b[at] !== 0 && b[at] < 64) at += b[at] + 1;
    at += b[at] >= 192 ? 2 : 1;
    if (at + 10 > b.length) break;
    const type = u16(b, at), len = u16(b, at + 8);
    const data = b.subarray(at + 10, at + 10 + len);
    at += 10 + len;
    if (data.length < len) break;
    if (type === 1 && len === 4) addresses.push(data.join("."));
    else if (type === 28 && len === 16) addresses.push(ipv6Text(data));
  }
  return { id: q.id, name: q.name, type: q.type, answered: n > 0, addresses };
}
