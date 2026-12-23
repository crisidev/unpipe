// The host's side of the kernel's samples (KW_TRACE_SAMPLE), on a ring laid
// out by hand as asm/kwtrace.h has it.
import assert from "node:assert/strict";
import { test } from "node:test";
import { KernelTrace, type Sample } from "../src/ktrace.ts";

const KW = 64, RING = 4096, SIZE = 4096;

/** A memory with struct kw_trace at KW and an empty ring at RING. */
function kernel() {
  const memory = new WebAssembly.Memory({ initial: 1 });
  const dv = new DataView(memory.buffer);
  dv.setUint32(KW + 0, 4, true); // version
  dv.setUint32(KW + 8, SIZE, true);
  dv.setBigUint64(KW + 16, BigInt(RING), true);
  const g = new WebAssembly.Global({ value: "i32", mutable: false }, KW);
  return { k: { memory, exports: { kw_trace: g } as unknown as WebAssembly.Exports }, dv };
}

/** Write a sample record with these processes at the ring's head. */
function writeSample(dv: DataView, procs: { pid: number; start: bigint; cpu: bigint; rss: bigint; comm: string }[], trunc = false) {
  const head = Number(dv.getBigUint64(KW + 24, true));
  const at = RING + head;
  const len = 160 + 64 * procs.length;
  dv.setUint16(at, len, true);
  dv.setUint8(at + 2, 4);
  dv.setUint8(at + 3, trunc ? 1 : 0);
  dv.setBigUint64(at + 16, 5_500_000_000n, true); // ns
  [1, 0, 2, 7, 0, 0, 0, 0].forEach((v, i) => dv.setBigUint64(at + 32 + 8 * i, BigInt(v) * 1_000_000_000n, true));
  [2048, 1024, 1536, 16, 300, 8].forEach((v, i) => dv.setBigUint64(at + 96 + 8 * i, BigInt(v) << 20n, true));
  dv.setUint32(at + 144, 1, true);
  dv.setUint32(at + 148, 2, true);
  dv.setUint32(at + 152, procs.length + (trunc ? 5 : 0), true);
  dv.setUint32(at + 156, procs.length, true);
  procs.forEach((p, i) => {
    const o = at + 160 + 64 * i;
    dv.setUint32(o, p.pid, true);
    dv.setUint32(o + 4, 1, true);
    dv.setBigUint64(o + 8, p.start, true);
    dv.setBigUint64(o + 16, p.cpu, true);
    dv.setBigUint64(o + 24, 0n, true);
    dv.setBigUint64(o + 32, p.rss, true);
    dv.setUint32(o + 40, 1, true);
    dv.setUint32(o + 44, 0, true);
    new Uint8Array(dv.buffer, o + 48, 16).set(new TextEncoder().encode(p.comm));
  });
  dv.setBigUint64(KW + 24, BigInt(head + len), true);
}

test("samples: CPU and memory totals, and every process, as the kernel took them", () => {
  const { k, dv } = kernel();
  const kt = new KernelTrace(k, "unpipe-test");
  const seen: Sample[] = [];
  kt.onSample = (s) => seen.push(s);
  kt.enable(true);
  assert.equal(dv.getUint32(KW + 64, true), 1000, "the host asks for a sample a second");
  writeSample(dv, [
    { pid: 1, start: 0n, cpu: 3_000_000_000n, rss: 12n << 20n, comm: "systemd" },
    { pid: 812, start: 4_000_000_000n, cpu: 250_000_000n, rss: 5n << 20n, comm: "x\u001b[2Jmine\u0000junk" },
  ]);
  writeSample(dv, [], true);
  kt.drain();
  assert.equal(seen.length, 2);
  const [s, t] = kt.samples;
  assert.equal(s.t, 5.5);
  assert.deepEqual(s.cpu, { user: 1e9, nice: 0, system: 2e9, idle: 7e9, iowait: 0, irq: 0, softirq: 0, steal: 0 });
  assert.equal(s.mem.total, 2048 * 2 ** 20);
  assert.equal(s.mem.available, 1536 * 2 ** 20);
  assert.equal(s.cpus, 1);
  assert.equal(s.running, 2);
  assert.equal(s.procs.length, 2);
  assert.deepEqual(s.procs[1], { pid: 812, ppid: 1, key: undefined, born: 4, made: false, utime: 2.5e8, stime: 0, rss: 5 * 2 ** 20, threads: 1, uid: 0, comm: "x\u001b[2Jmine" });
  assert.equal(t.truncated, true);
  assert.equal(t.tasks, 5);
  assert.equal(kt.records, 0, "samples do not touch the process model");
  assert.equal(kt.trace.procs.size, 0);
  kt.enable(false);
  assert.equal(dv.getUint32(KW + 64, true), 0);
});

/**
 * A run as the terminal wrapper makes it (engine.ts scriptCommand): kwtty
 * (there before) → sh (the wrapper) → setsid, then sh -m (the session's
 * leader) → the root, made at 4.0. `extra` adds to it before finish().
 */
function launched(extra: (kt: KernelTrace, add: (key: number, pid: number, parent: number, start: string, argv?: string[]) => void) => void = () => {}) {
  const kt = new KernelTrace(kernel().k, "unpipe-test");
  const procs = kt.trace.procs;
  const add = (key: number, pid: number, parent: number | undefined, start: string | undefined, argv?: string[]) => {
    procs.set(key, { key, pid, parent, start, thread: false, execs: argv ? [{ path: `/bin/${argv[0]}`, argv, t: start ?? "0" }] : [] });
    kt.trace.pids.set(pid, [...(kt.trace.pids.get(pid) ?? []), key]);
  };
  add(1, 100, undefined, undefined);
  add(2, 300, 1, "3.900", ["sh"]);
  add(3, 301, 2, "3.950", ["setsid"]);
  add(4, 302, 3, "4.000", ["sh"]);
  kt.trace.root = 4;
  // Before the root: the wrapper opens the terminal. After: the leader lets the holder go, and re-raises.
  kt.trace.files.push({ proc: 2, t: "3.910", op: "write", path: "/dev/pts/0" });
  kt.trace.files.push({ proc: 3, t: "9.000", op: "create", path: "/run/unpipe-term/release-0" });
  kt.trace.calls.push({ proc: 3, t: "9.001", name: "kill", ret: 0, args: [301n, 15n, 0n, 0n, 0n, 0n], strs: [] });
  extra(kt, add);
  kt.finish();
  return kt;
}

/** Write a syscall record at the ring's head: a process's call that succeeded, with its string fields by tag. */
function writeCall(dv: DataView, nr: number, args: bigint[], fields: [tag: number, text: string][]) {
  const head = Number(dv.getBigUint64(KW + 24, true));
  const at = RING + head;
  let off = at + 104;
  for (const [tag, text] of fields) {
    const b = new TextEncoder().encode(text);
    dv.setUint8(off, tag);
    dv.setUint16(off + 2, b.length, true);
    new Uint8Array(dv.buffer, off + 4, b.length).set(b);
    off += (4 + b.length + 3) & ~3;
  }
  const len = (off - at + 7) & ~7;
  dv.setUint16(at, len, true);
  dv.setUint8(at + 2, 1);
  dv.setUint32(at + 4, 500, true);
  dv.setUint32(at + 8, 500, true);
  dv.setBigUint64(at + 16, 5_000_000_000n, true);
  dv.setUint32(at + 32, nr, true);
  dv.setUint32(at + 36, fields.length, true);
  args.forEach((a, i) => dv.setBigUint64(at + 56 + 8 * i, a, true));
  dv.setBigUint64(KW + 24, BigInt(head + len), true);
}

test("flags are the low half of their register: what a caller puts in the rest hides nothing", () => {
  const key = "/home/user/.ssh/id_ed25519", junk = 0xffffffff00000000n;
  const { k, dv } = kernel();
  const kt = new KernelTrace(k, "unpipe-test");
  // openat(…, O_WRONLY): a write, no read of the bait. Then O_RDONLY: a read.
  writeCall(dv, 56, [0n, 0n, junk | 1n], [[1, "/etc/x"], [6, "/etc/x"]]);
  writeCall(dv, 56, [0n, 0n, junk | 1n], [[1, key], [6, key]]);
  kt.drain();
  assert.deepEqual(kt.trace.files.map((f) => f.path), ["/etc/x", key]);
  assert.equal(kt.trace.reads?.length, 0);
  writeCall(dv, 56, [0n, 0n, junk], [[1, "/mnt/k/id"], [6, "/mnt/k/id"], [13, key]]);
  kt.drain();
  assert.deepEqual(kt.trace.reads!.map((r) => r.path), [key], "by its path in its own file system");
  // renameat2(…, RENAME_EXCHANGE): the second name's file moves too.
  const { k: k2, dv: dv2 } = kernel();
  const kt2 = new KernelTrace(k2, "unpipe-test");
  writeCall(dv2, 276, [0n, 0n, 0n, 0n, junk | 2n], [[1, "/home/user/x"], [2, key]]);
  kt2.drain();
  assert.deepEqual(kt2.trace.reads!.map((r) => r.path), [key]);
});

test("a launcher that reads the bait was taken over: it stays, and is said", () => {
  const kt = launched((kt) => kt.trace.reads!.push({ proc: 3, t: "5.000", path: "/home/user/.ssh/id_ed25519" }));
  assert.deepEqual(kt.launcherOdd, [301]);
  assert.equal(kt.trace.reads!.length, 1);
});

test("unpipe's launcher is out of the trace when it did only its own", () => {
  const kt = launched();
  assert.deepEqual([...kt.trace.procs.keys()].sort(), [1, 4]);
  assert.equal(kt.trace.procs.get(4)!.parent, 1, "the root hangs from what was there before");
  assert.deepEqual(kt.trace.launcher?.sort(), [2, 3]);
  assert.equal(kt.trace.files.length, 0);
  assert.equal(kt.trace.calls.length, 0);
  assert.deepEqual(kt.launcherOdd, []);
});

test("a launcher that does anything else stays, and says so", () => {
  const cases: [string, Parameters<typeof launched>[0]][] = [
    ["a file", (kt) => kt.trace.files.push({ proc: 3, t: "5.000", op: "write", path: "/etc/passwd" })],
    ["a file through the fifo's name", (kt) => kt.trace.files.push({ proc: 3, t: "5.000", op: "create", path: "/run/unpipe-term/release-0/../../../etc/x" })],
    ["a signal to another", (kt) => kt.trace.calls.push({ proc: 2, t: "5.000", name: "kill", ret: 0, args: [1n, 9n, 0n, 0n, 0n, 0n], strs: [] })],
    ["a connection", (kt) => kt.trace.connects.push({ proc: 2, t: "5.000", family: "AF_INET", addr: "1.2.3.4", port: 443, result: "0" } as never)],
    ["a program", (kt) => kt.trace.procs.get(3)!.execs.push({ path: "/usr/bin/curl", argv: ["curl"], t: "5.000" })],
    // A fork that runs no program, made after the root: the launcher never makes one.
    ["a fork made after the root", (_, add) => add(5, 303, 3, "5.000")],
    ["a fork made before, writing after", (kt, add) => (add(5, 303, 2, "3.920"), kt.trace.files.push({ proc: 5, t: "6.000", op: "create", path: "/tmp/x" }))],
  ];
  for (const [what, extra] of cases) {
    const kt = launched(extra);
    assert.ok(kt.launcherOdd.length > 0, what);
    assert.ok(kt.trace.procs.has(2) && kt.trace.procs.has(3), `${what}: the launcher stays`);
    assert.equal(kt.trace.launcher, undefined, what);
  }
});

test("a child the launcher makes after the root is odd, program or not", () => {
  const kt = launched((_, add) => add(5, 303, 3, "5.000", ["sleep"]));
  assert.deepEqual(kt.launcherOdd, [303]);
  assert.ok(kt.trace.procs.has(2) && kt.trace.procs.has(3) && kt.trace.procs.has(5));
});

test("a fork of the launcher that ran a program is not the launcher's", () => {
  const kt = launched((_, add) => add(5, 303, 2, "3.920", ["true"]));
  assert.deepEqual(kt.launcherOdd, []);
  assert.ok(kt.trace.procs.has(5));
});
