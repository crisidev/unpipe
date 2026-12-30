// The guest's network as the report sees it: what the proxy refuses, UDP,
// and the DNS a script asks for itself. No network: a made-up backend.
import assert from "node:assert/strict";
import { test } from "node:test";
import type { NetBackend } from "unkernel";
import { hostPort, ipv6Kind, ipv6Text, mappedIPv4 } from "../src/address.ts";
import { readAnswer, readQuestion } from "../src/dns.ts";
import { createNet, offlineBackend } from "../src/net.ts";

type UdpEvents = Parameters<NonNullable<NetBackend["udp"]>>[1];
type TcpEvents = Parameters<NetBackend["connect"]>[1];

const bytes = (...x: (string | number | number[])[]) => new Uint8Array(x.flatMap((v) => (typeof v === "string" ? [...new TextEncoder().encode(v)] : v)));
const name = (n: string) => n.split(".").flatMap((l) => [l.length, ...new TextEncoder().encode(l)]).concat(0);
const query = (id: number, n: string, type: number) => bytes([id >> 8, id & 255, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0], name(n), [0, type, 0, 1]);
const answer = (id: number, n: string, type: number, records: [type: number, data: number[]][]) =>
  bytes([id >> 8, id & 255, 0x81, 0x80, 0, 1, 0, records.length, 0, 0, 0, 0], name(n), [0, type, 0, 1], ...records.map(([t, d]) => [0xc0, 12, 0, t, 0, 1, 0, 0, 0, 60, 0, d.length, ...d]));

/** A backend that dials nothing: what was dialled, and the events of each to play the other end. */
function fake() {
  const udp: { host: string; port: number; ev: UdpEvents; sent: Uint8Array[] }[] = [];
  const tcp: { host: string; port: number; ev: TcpEvents }[] = [];
  const backend: NetBackend = {
    connect: (a, ev) => {
      tcp.push({ ...a, ev });
      return { write() {}, end() {}, destroy() {}, pause() {}, resume() {}, buffered: 0 };
    },
    udp: (a, ev) => {
      const sent: Uint8Array[] = [];
      udp.push({ ...a, ev, sent });
      return { send: (d) => void sent.push(d), close() {} };
    },
    lookup: async () => ["1.1.1.1"],
  };
  return { backend, udp, tcp };
}
const settle = () => new Promise((r) => setTimeout(r, 5));
const quiet: UdpEvents = { onMessage() {}, onClose() {} };

test("UDP is carried, counted and reported like TCP", async () => {
  const f = fake();
  const net = createNet(f.backend);
  const got: Uint8Array[] = [];
  const s = net.backend.udp!({ host: "162.159.200.1", port: 123 }, { ...quiet, onMessage: (d) => void got.push(d) });
  s.send(new Uint8Array(48));
  await settle();
  assert.deepEqual(f.udp[0].sent.map((d) => d.length), [48]);
  f.udp[0].ev.onMessage(new Uint8Array(40));
  assert.equal(got.length, 1);
  assert.deepEqual(net.bytes, { rx: 40, tx: 48 });
  assert.equal(net.connections.length, 1);
  const { transport, port, verdict } = net.connections[0];
  assert.deepEqual({ transport, port, verdict }, { transport: "udp", port: 123, verdict: "allowed" });
});

test("UDP to a private address is never dialled", async () => {
  const f = fake();
  const net = createNet(f.backend);
  net.backend.udp!({ host: "192.168.1.1", port: 53 }, quiet).send(query(1, "nas.lan", 1));
  await settle();
  assert.equal(f.udp.length, 0);
  assert.equal(net.connections[0].reason, "private address");
});

test("what the proxy refuses is not reported as allowed", async () => {
  const f = fake();
  const net = createNet(f.backend);
  net.backend.udp!({ host: "1.1.1.1", port: 443 }, quiet).send(new Uint8Array(4));
  net.backend.connect({ host: "5.6.7.8", port: 22 }, { onConnect() {}, onData() {}, onEnd() {}, onDrain() {}, onClose() {} });
  await settle();
  f.udp[0].ev.onClose(new Error("wisp: blocked by the proxy"));
  f.tcp[0].ev.onClose(new Error("wisp: blocked by the proxy"));
  assert.deepEqual(net.connections.map((c) => [c.transport, c.verdict, c.reason]), [["udp", "refused", "no UDP"], ["tcp", "refused", "private address"]]);
});

test("any other end leaves the verdict alone", async () => {
  const f = fake();
  const net = createNet(f.backend);
  net.backend.udp!({ host: "1.1.1.1", port: 443 }, quiet).send(new Uint8Array(4));
  await settle();
  f.udp[0].ev.onClose(new Error("wisp: throttled"));
  assert.equal(net.connections[0].verdict, "allowed");
});

test("without a network UDP is refused and recorded too", async () => {
  const net = createNet(offlineBackend(), undefined, { offline: true });
  net.backend.udp!({ host: "1.1.1.1", port: 123 }, quiet).send(new Uint8Array(4));
  await settle();
  assert.deepEqual(net.connections.map((c) => [c.verdict, c.reason]), [["refused", "offline"]]);
});

test("names asked of a script's own DNS server are lookups, and its answers name no connection", async () => {
  const f = fake();
  const net = createNet(f.backend);
  const s = net.backend.udp!({ host: "8.8.8.8", port: 53 }, quiet);
  s.send(query(7, "c2.example", 1));
  s.send(query(7, "c2.example", 1)); // sent again: one question
  s.send(query(8, "c2ltcGxl.example", 16));
  await settle();
  f.udp[0].ev.onMessage(answer(7, "c2.example", 1, [[1, [9, 9, 9, 9]]]));
  f.udp[0].ev.onMessage(answer(8, "c2ltcGxl.example", 16, [[16, [2, 104, 105]]]));
  assert.deepEqual(net.lookups, [
    { name: "c2.example", addresses: ["9.9.9.9"], server: "8.8.8.8", type: "A", answered: true },
    { name: "c2ltcGxl.example", addresses: [], server: "8.8.8.8", type: "TXT", answered: true },
  ]);
  net.backend.udp!({ host: "9.9.9.9", port: 5000 }, quiet).send(new Uint8Array(1));
  await settle();
  assert.equal(net.connections.at(-1)?.dnsName, undefined);
});

test("DNS messages are read only as far as they make sense", () => {
  const q = query(1, "a.example", 28);
  assert.deepEqual(readQuestion(q), { id: 1, name: "a.example", type: "AAAA" });
  for (let n = 0; n < q.length; n++) assert.equal(readQuestion(q.subarray(0, n)), undefined, `cut at ${n}`);
  assert.equal(readAnswer(q), undefined, "a query is no answer");
  assert.equal(readQuestion(bytes([0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0], [3, 97, 46, 27, 0], [0, 1, 0, 1]))?.name, "a\\046\\027");
  assert.equal(readQuestion(bytes([0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0], [0xc0, 12], [0, 1, 0, 1])), undefined, "a pointer to itself");
  const a = answer(1, "a.example", 28, [[5, [0xc0, 12]], [28, [0x26, 6, 0x47, 0, ...Array(11).fill(0), 1]], [1, [1, 2, 3, 4]]]);
  assert.deepEqual(readAnswer(a)?.addresses, ["2606:4700::1", "1.2.3.4"]);
  for (let n = 0; n < a.length; n++) readAnswer(a.subarray(0, n));
  let seed = 1;
  for (let i = 0; i < 2000; i++) {
    const noise = Uint8Array.from(a, (x) => ((seed = (seed * 1103515245 + 12345) & 0x7fffffff) % 7 === 0 ? seed & 255 : x));
    readAnswer(noise);
    readQuestion(noise);
  }
});

test("IPv6 addresses as text, and what they are for", () => {
  const b = (s: string) => {
    const [l, r = ""] = s.split("::");
    const g = (x: string) => (x ? x.split(":").map((y) => parseInt(y, 16)) : []);
    const left = g(l), right = g(r);
    return Uint8Array.from([...left, ...Array(8 - left.length - right.length).fill(0), ...right].flatMap((x) => [x >> 8, x & 255]));
  };
  for (const ip of ["::", "::1", "2606:4700:4700::1111", "fe80::1", "1:0:2:3:4:5:6:7", "2001:db8::1:0:0:1", "1::"]) assert.equal(ipv6Text(b(ip)), ip);
  assert.equal(mappedIPv4(b("::ffff:102:304")), "1.2.3.4");
  assert.equal(mappedIPv4(b("2606::1")), undefined);
  const kinds = { "::1": "local", "fe80::1": "private", "fd12::1": "private", "2606:4700::1": "public", "64:ff9b::a00:1": "public", "2001:db8::1": "reserved", "ff02::1": "reserved", "1::": "reserved" };
  for (const [ip, kind] of Object.entries(kinds)) assert.equal(ipv6Kind(ip), kind, ip);
  assert.equal(hostPort("::1", 80), "[::1]:80");
  assert.equal(hostPort("a.example", 80), "a.example:80");
});

test("a name that shares its address with another is not a disguise", async () => {
  const names: Record<string, string[]> = { "security.example": ["5.6.7.8"], "archive.example": ["5.6.7.8"], "real.example": ["9.9.9.9"] };
  const net = createNet({ ...fake().backend, lookup: async (n) => names[n] ?? [] });
  const dial = async (name: string) => {
    net.backend.connect({ host: "5.6.7.8", port: 80 }, { onConnect() {}, onData() {}, onEnd() {}, onDrain() {}, onClose() {} }).write(bytes(`GET / HTTP/1.1\r\nHost: ${name}\r\n\r\n`));
    await settle();
    return net.connections.at(-1)!;
  };
  await net.backend.lookup("security.example");
  await net.backend.lookup("archive.example");
  for (const name of ["security.example", "archive.example"]) assert.equal((await dial(name)).mismatch, undefined, name);
  // Looked up too, but elsewhere: the address is not its.
  await net.backend.lookup("real.example");
  assert.equal((await dial("real.example")).mismatch, true);
});
