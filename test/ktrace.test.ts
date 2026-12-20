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
