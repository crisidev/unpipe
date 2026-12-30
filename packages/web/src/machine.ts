// The machines a run resumes, as engine.ts Machines. Per architecture the
// server holds (packages/web/build.ts, under /files/) one saved machine, with
// the default CPUs and memory, and the base it was booted from. Any other
// choice of CPUs and memory is a machine this page boots from that base
// (core/src/boot.ts, about as long as a boot takes) and keeps, so the next run
// with it resumes at once. The kernel, and every machine's snapshot, disk and
// baseline, are whole files kept in Cache Storage (their names say what they
// hold, so a kept copy is never stale). Only the distro, the same for every
// machine of an architecture, is read lazily over HTTP (the browser's cache
// keeps those blocks: the server marks them immutable), and the build makes it
// the same bytes every time: a deploy replaces the saved machine but not what
// a run that is going on still reads.
import { CowDisk, decodeKwsparse, encodeKwsparse, isZeroBlock, loadKernelModule, SparseBase, type OverlayStore, type StoreIndex } from "unkernel";
import { bootMachine } from "../../core/src/boot.ts";
import type { Distro } from "../../core/src/distro.ts";
import type { Arch, Machine, MachineId } from "../../core/src/engine.ts";
import { blockedAddress, createNet, offlineBackend } from "../../core/src/net.ts";
import { fromTagged, toTagged } from "../../core/src/tagged.ts";

/** The machine the server saved: the default CPUs and memory. */
export interface SavedMachine {
  key: string;
  path: string;
  cpus: number;
  memoryMiB: number;
  snapBytes: number;
  /** Its disk's kwsparse, unpacked. */
  diskBytes: number;
}

/** What other machines are booted from: its disk, and its listing and hashes. */
export interface MachineBaseFiles {
  id: string;
  path: string;
  diskBytes: number;
  stateBytes: number;
}

export interface MachineIndex {
  kernel: string;
  machines: Partial<Record<MachineId, { distro: Distro; arch: Arch; image: string; upper: string; root: string; rootSha256: string; saved: SavedMachine; base: MachineBaseFiles }>>;
}

/** The machine with these CPUs and memory is the server's saved one (else this page boots it once). */
export function isSaved(index: MachineIndex, id: MachineId, cpus: number, mib: number): boolean {
  const s = index.machines[id]?.saved;
  return !!s && s.cpus === cpus && s.memoryMiB === mib;
}

export async function machineIndex(): Promise<MachineIndex> {
  const r = await fetch("/files/machines.json", { cache: "no-cache" });
  if (!r.ok) throw new Error(`the machine list: HTTP ${r.status}`);
  return r.json();
}

/** Cache Storage for the whole files; null where there is none (it needs a secure context). */
const CACHE = "unpipe-machines-v1";
const store = (): Promise<Cache | null> => (typeof caches === "undefined" ? Promise.resolve(null) : caches.open(CACHE).catch(() => null));

/** What loading a machine fetched: nothing when the browser kept it all, else the bytes as they travelled. */
export interface Fetched {
  cached: boolean;
  bytes: number;
}

/**
 * A machine file, from Cache Storage, else fetched and kept there. `wire`
 * (when it was fetched) is its size as it travelled; onProgress gets what
 * has come so far and the whole, both as they are once unpacked.
 */
async function kept(url: string, onProgress?: (got: number, wire: number) => void): Promise<{ b: Uint8Array; wire?: number }> {
  const cache = await store();
  const hit = await cache?.match(url).catch(() => undefined);
  if (hit) return { b: new Uint8Array(await hit.arrayBuffer()) };
  const { b, wire } = await bytes(url, onProgress);
  await keep(cache, url, b);
  return { b, wire };
}

/** Keep bytes under url; a full disk (QuotaExceededError) only costs the next visit a download or a boot. */
async function keep(cache: Cache | null, url: string, b: Uint8Array): Promise<void> {
  await cache?.put(url, new Response(b as BlobPart, { headers: { "Content-Type": "application/octet-stream" } })).catch(() => {});
}

/** A saved machine's own files, fetched whole and kept. */
const MACHINE_FILES = ["machine.snap", "machine.disk", "machine.state"] as const;
/** A base's files. */
const BASE_FILES = ["base.disk", "base.state"] as const;
/** Bump when what this page keeps of a machine it booted changes. */
const BOOTED_FORMAT = "1";

const abs = (p: string) => new URL(p, location.href).href;

/**
 * Where this page keeps a machine it booted: never a URL the server answers.
 * Named by what made it (the base, which names the distro; the kernel; the
 * CPUs and memory), so a new build's machines get new names.
 */
const bootedPrefix = (index: MachineIndex, id: MachineId) =>
  `/kept/${id}/${index.machines[id]!.base.id}-${index.kernel.replace(/^.*\//, "").replace(/\.wasm$/, "")}-v${BOOTED_FORMAT}-`;
const bootedPath = (index: MachineIndex, id: MachineId, cpus: number, mib: number) => `${bootedPrefix(index, id)}${cpus}x${mib}/`;

/** Drop kept files the server no longer lists (an older kernel, machine or base), and machines booted from those. */
export async function forgetOld(index: MachineIndex): Promise<void> {
  const cache = await store();
  if (!cache) return;
  const want = new Set([abs(index.kernel)]);
  const booted: string[] = [];
  for (const [id, a] of Object.entries(index.machines)) {
    if (!a) continue;
    for (const f of MACHINE_FILES) want.add(abs(`${a.saved.path}${f}`));
    for (const f of BASE_FILES) want.add(abs(`${a.base.path}${f}`));
    booted.push(abs(bootedPrefix(index, id as MachineId)));
  }
  for (const req of await cache.keys()) if (!want.has(req.url) && !booted.some((p) => req.url.startsWith(p))) await cache.delete(req);
}

/** What this browser already keeps for a machine: the machine itself (saved, or booted here before) and the kernel all machines share. */
export async function isKept(index: MachineIndex, id: MachineId, cpus: number, mib: number): Promise<{ machine: boolean; kernel: boolean }> {
  const a = index.machines[id];
  const cache = await store();
  if (!a || !cache) return { machine: false, kernel: false };
  const has = async (u: string) => !!(await cache.match(abs(u)).catch(() => undefined));
  const path = isSaved(index, id, cpus, mib) ? a.saved.path : bootedPath(index, id, cpus, mib);
  const own = await Promise.all(MACHINE_FILES.map((f) => has(`${path}${f}`)));
  return { machine: own.every(Boolean), kernel: await has(index.kernel) };
}

/**
 * About what a machine's first run downloads, in bytes as they travel: the
 * saved machine's snapshot and disk, or the base another one is booted
 * from (both pack to about a seventh), and, unless kept, the kernel.
 */
export function downloadEstimate(index: MachineIndex, id: MachineId, cpus: number, mib: number, kernelKept: boolean): number {
  const a = index.machines[id];
  if (!a) return 0;
  const own = isSaved(index, id, cpus, mib) ? a.saved.snapBytes + a.saved.diskBytes : a.base.diskBytes + a.base.stateBytes;
  return own / 7 + (kernelKept ? 0 : 5e6);
}

/**
 * The kernel, fetched and compiled once per page: both machines of a run
 * (and later runs) share the module. `file` settles when its bytes are here.
 */
let kernelModule: { url: string; file: Promise<{ wire?: number }>; module: Promise<WebAssembly.Module>; compileMs: number } | undefined;
function kernel(url: string) {
  if (kernelModule?.url !== url) {
    const file = kept(url);
    const k = {
      url,
      file,
      compileMs: 0,
      module: file.then(async ({ b }) => {
        const t = performance.now();
        const m = await loadKernelModule(b);
        k.compileMs = performance.now() - t;
        return m;
      }),
    };
    kernelModule = k;
    kernelModule.module.catch(() => (kernelModule = undefined));
  }
  return kernelModule;
}

async function bytes(url: string, onProgress?: (got: number, wire: number) => void): Promise<{ b: Uint8Array; wire: number }> {
  const r = await fetch(url);
  if (!r.ok || !r.body) throw new Error(`${url}: HTTP ${r.status}`);
  // The server sends these gzipped: Content-Length is the size on the wire, the body comes unpacked.
  const length = Number(r.headers.get("content-length") ?? "");
  const parts: Uint8Array[] = [];
  let got = 0;
  for (const reader = r.body.getReader(); ; ) {
    const { done, value } = await reader.read();
    if (done) break;
    parts.push(value);
    got += value.length;
    onProgress?.(got, length > 0 ? length : 0);
  }
  const out = new Uint8Array(got);
  let o = 0;
  for (const p of parts) (out.set(p, o), (o += p.length));
  return { b: out, wire: length > 0 ? length : got };
}

/** The distro's range requests: 64 KiB (the SDK's default is 256), as a run reads small pieces all over it. */
const CHUNK = 65536;
const gunzipText = (b: Uint8Array) => new Response(new Blob([b as BlobPart]).stream().pipeThrough(new DecompressionStream("gzip"))).text();
const gzip = async (text: string) => new Uint8Array(await new Response(new Blob([text]).stream().pipeThrough(new CompressionStream("gzip"))).arrayBuffer());

/** What loadMachine tells as it goes. */
export interface LoadEvents {
  /** The download: bytes so far and in all, as they travel (an estimate from what has been unpacked). */
  progress?(got: number, total: number): void;
  /** Every file is here (the kernel may still be compiling). */
  fetched?(f: Fetched): void;
  /** The kernel is compiled: how long that took (0 when this page had already compiled it). */
  compiled?(ms: number): void;
  /** No machine with these CPUs and memory yet: this page boots one (once). */
  booting?(): void;
  /** It is booted and saved: how long that took. */
  booted?(ms: number): void;
}

const distroSpec = (index: MachineIndex, id: MachineId) => {
  const a = index.machines[id]!;
  return { kind: "http" as const, url: abs(a.root), sha256: a.rootSha256, chunkSize: CHUNK };
};

/** What machine.state holds (vm.ts ensureTemplate; loadMachine for a machine booted here). */
type MachineState = Pick<Machine, "diskState" | "before" | "hashes" | "kBefore" | "uBefore" | "problems">;

/** A machine from its saved files. */
function machine(index: MachineIndex, id: MachineId, module: WebAssembly.Module, cpus: number, mib: number, snap: Uint8Array, disk: Uint8Array, state: MachineState): Machine {
  const a = index.machines[id]!;
  return {
    distro: a.distro,
    arch: a.arch,
    // The distro by its sha256: the snapshot was taken with it so (vm.ts distroSpec).
    boot: { kernel: module, distro: distroSpec(index, id) },
    image: a.image,
    upper: a.upper,
    memoryMiB: mib,
    cpus,
    snap,
    // In memory: its blocks, and the run's writes over them.
    openDisk: () => new CowDisk(SparseBase.fromKwsparse(decodeKwsparse(disk))).open(),
    ...state,
  };
}

export async function loadMachine(index: MachineIndex, id: MachineId, cpus: number, mib: number, on: LoadEvents = {}): Promise<Machine> {
  const a = index.machines[id];
  if (!a) throw new Error(`no ${id} machine on this server`);
  const k = kernel(abs(index.kernel));
  const saved = isSaved(index, id, cpus, mib);
  const cache = await store();
  const path = saved ? a.saved.path : bootedPath(index, id, cpus, mib);
  // A machine this page booted before, kept: like a saved one, without the server.
  const here = saved ? [] : await Promise.all(MACHINE_FILES.map((f) => cache?.match(abs(`${path}${f}`)).catch(() => undefined)));
  const bootedBefore = here.length > 0 && here.every(Boolean);

  if (saved || bootedBefore) {
    const s = a.saved;
    const own = saved
      ? [
          kept(abs(`${path}machine.snap`), (got, wire) => on.progress?.(wire ? (wire * Math.min(got, s.snapBytes)) / s.snapBytes : got, wire)),
          kept(abs(`${path}machine.disk`)),
          kept(abs(`${path}machine.state`)),
        ]
      : here.map(async (r): Promise<{ b: Uint8Array; wire?: number }> => ({ b: new Uint8Array(await r!.arrayBuffer()) }));
    const [kernelFile, snapFile, diskFile, stateFile] = await Promise.all([k.file, ...own]);
    const fetchedFiles = [kernelFile, snapFile, diskFile, stateFile].filter((f) => f.wire !== undefined);
    on.fetched?.({ cached: fetchedFiles.length === 0, bytes: fetchedFiles.reduce((n, f) => n + (f.wire ?? 0), 0) });
    // A later run on this page finds the kernel here: not a download again.
    k.file = Promise.resolve({});
    const [module, state] = await Promise.all([k.module, gunzipText(stateFile.b).then(fromTagged)]);
    on.compiled?.(k.compileMs);
    k.compileMs = 0;
    return machine(index, id, module, cpus, mib, snapFile.b, diskFile.b, state);
  }

  // Another choice: boot it from the base, here, once.
  const b = a.base;
  const [kernelFile, diskFile, stateFile] = await Promise.all([
    k.file,
    kept(abs(`${b.path}base.disk`), (got, wire) => on.progress?.(wire ? (wire * Math.min(got, b.diskBytes)) / b.diskBytes : got, wire)),
    kept(abs(`${b.path}base.state`)),
  ]);
  const fetchedFiles = [kernelFile, diskFile, stateFile].filter((f) => f.wire !== undefined);
  on.fetched?.({ cached: fetchedFiles.length === 0, bytes: fetchedFiles.reduce((n, f) => n + (f.wire ?? 0), 0) });
  k.file = Promise.resolve({});
  const [module, base] = await Promise.all([k.module, gunzipText(stateFile.b).then(fromTagged)]);
  on.compiled?.(k.compileMs);
  k.compileMs = 0;

  on.booting?.();
  const t = performance.now();
  const img = decodeKwsparse(diskFile.b);
  const blocks = img.map();
  // A snapshot saves a disk's writes only through a store: this one keeps
  // them here, to be read back into the machine's disk once it is saved.
  const writes = new BootStore();
  const disk = await new CowDisk(new SparseBase(img.size, new Map(blocks)), { store: writes }).open();
  // No network while it boots: the snapshot keeps the device, each run brings its own.
  const net = createNet(offlineBackend(), blockedAddress, { offline: true });
  const booted = await bootMachine({ boot: { kernel: module, distro: distroSpec(index, id) }, disk, net: net.backend, memoryMiB: mib, cpus, base });
  net.backend.close?.();
  // The disk as boot left it: the base's blocks with what boot wrote over them.
  for (const [n, d] of [...writes.records, ...disk.mem]) {
    if (isZeroBlock(d)) blocks.delete(n);
    else blocks.set(n, d);
  }
  const diskBytes = encodeKwsparse({ size: img.size, blockSize: img.blockSize, blocks });
  const { snap, ...state } = booted;
  // Kept, so the next run with these CPUs and memory resumes it at once.
  await keep(cache, abs(`${path}machine.snap`), snap);
  await keep(cache, abs(`${path}machine.disk`), diskBytes);
  await keep(cache, abs(`${path}machine.state`), await gzip(toTagged(state)));
  on.booted?.(performance.now() - t);
  return machine(index, id, module, cpus, mib, snap, diskBytes, state);
}

/** Where a booting disk's writes go: memory, read back when the machine is saved. */
class BootStore implements OverlayStore {
  readonly name = "unpipe boot";
  records = new Map<number, Uint8Array>();
  uid = crypto.randomUUID();
  async open(): Promise<StoreIndex> {
    return { keys: new Set(this.records.keys()), initialized: false, uid: this.uid };
  }
  async getBlocks(blocks: number[]): Promise<Map<number, Uint8Array>> {
    const got = new Map<number, Uint8Array>();
    for (const b of blocks) {
      const d = this.records.get(b);
      if (d) got.set(b, d);
    }
    return got;
  }
  async save(puts: Array<[number, Uint8Array]>, dels: number[]): Promise<void> {
    for (const [b, d] of puts) this.records.set(b, d.slice());
    for (const b of dels) this.records.delete(b);
  }
  async clear(): Promise<void> {
    this.records.clear();
  }
}
