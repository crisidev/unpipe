// The saved machines the server holds (packages/web/build.ts writes them under
// /files/), as engine.ts Machines: the kernel, and the machine's snapshot,
// disk and baseline fetched whole and kept in Cache Storage (their URLs name
// what they hold, so a kept copy is never stale). Only the distro, the same
// for every machine of an architecture, is read lazily over HTTP (the
// browser's cache keeps those blocks: the server marks them immutable), and
// the build makes it the same bytes every time: a deploy replaces the saved
// machines but not what a run that is going on still reads.
import { CowDisk, decodeKwsparse, loadKernelModule, SparseBase } from "unkernel";
import type { Arch, Machine } from "../../core/src/engine.ts";
import { fromTagged } from "../../core/src/tagged.ts";

/** One saved machine: a memory preset (engine.ts MEMORY_PRESETS) of an architecture. */
export interface SavedMachine {
  key: string;
  path: string;
  snapBytes: number;
  /** Its disk's kwsparse, unpacked. */
  diskBytes: number;
}

export interface MachineIndex {
  kernel: string;
  machines: Partial<
    Record<
      Arch,
      { image: string; upper: string; distro: string; distroSha256: string; defaultMemory: number; memory: Record<string, SavedMachine> }
    >
  >;
}

/** The saved machine for arch with mib MiB (the architecture's default when the server has no such preset). */
export function savedMachine(index: MachineIndex, arch: Arch, mib?: number): { mib: number; m: SavedMachine } | undefined {
  const a = index.machines[arch];
  if (!a) return undefined;
  const want = mib !== undefined && a.memory[mib] ? mib : a.defaultMemory;
  const m = a.memory[want];
  return m ? { mib: want, m } : undefined;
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
  // A full disk (QuotaExceededError) only costs the next visit a download.
  await cache?.put(url, new Response(b as BlobPart, { headers: { "Content-Type": "application/octet-stream" } })).catch(() => {});
  return { b, wire };
}

/** Drop kept files the server no longer lists (an older kernel or machine). */
export async function forgetOld(index: MachineIndex): Promise<void> {
  const cache = await store();
  if (!cache) return;
  const abs = (p: string) => new URL(p, location.href).href;
  const saved = Object.values(index.machines).flatMap((a) => (a ? Object.values(a.memory) : []));
  const want = new Set([abs(index.kernel), ...saved.flatMap((m) => MACHINE_FILES.map((f) => abs(`${m.path}${f}`)))]);
  for (const req of await cache.keys()) if (!want.has(req.url)) await cache.delete(req);
}

/** A saved machine's own files, fetched whole and kept. */
const MACHINE_FILES = ["machine.snap", "machine.disk", "machine.state"] as const;

/** What this browser already keeps of a machine: its own files (snapshot, disk, baseline) and the kernel all machines share. */
export async function isKept(index: MachineIndex, arch: Arch, mib?: number): Promise<{ machine: boolean; kernel: boolean }> {
  const m = savedMachine(index, arch, mib)?.m;
  const cache = await store();
  if (!m || !cache) return { machine: false, kernel: false };
  const abs = (p: string) => new URL(p, location.href).href;
  const has = async (u: string) => !!(await cache.match(abs(u)).catch(() => undefined));
  const own = await Promise.all(MACHINE_FILES.map((f) => has(`${m.path}${f}`)));
  return { machine: own.every(Boolean), kernel: await has(index.kernel) };
}

/**
 * About what a machine's first run downloads, in bytes as they travel: its
 * snapshot and disk (which pack to about a seventh) and, unless kept, the
 * kernel.
 */
export const downloadEstimate = (m: SavedMachine, kernelKept: boolean): number => (m.snapBytes + (m.diskBytes ?? 0)) / 7 + (kernelKept ? 0 : 5e6);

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

/** What loadMachine tells as it goes. */
export interface LoadEvents {
  /** The snapshot's download: bytes so far and in all, as they travel (an estimate from what has been unpacked). */
  progress?(got: number, total: number): void;
  /** Every file is here (the kernel may still be compiling). */
  fetched?(f: Fetched): void;
  /** The kernel is compiled: how long that took (0 when this page had already compiled it). */
  compiled?(ms: number): void;
}

export async function loadMachine(index: MachineIndex, arch: Arch, mib: number | undefined, on: LoadEvents = {}): Promise<Machine> {
  const a = index.machines[arch];
  const s = savedMachine(index, arch, mib);
  if (!a || !s) throw new Error(`no ${arch} machine on this server`);
  const m = s.m;
  const abs = (p: string) => new URL(p, location.href).href;
  const k = kernel(abs(index.kernel));
  const files = Promise.all([
    k.file,
    kept(abs(`${m.path}machine.snap`), (got, wire) => on.progress?.(wire ? (wire * Math.min(got, m.snapBytes)) / m.snapBytes : got, wire)),
    kept(abs(`${m.path}machine.disk`)),
    kept(abs(`${m.path}machine.state`)),
  ]);
  const [kernelFile, snapFile, diskFile, stateFile] = await files;
  const fetchedFiles = [kernelFile, snapFile, diskFile, stateFile].filter((f) => f.wire !== undefined);
  on.fetched?.({ cached: fetchedFiles.length === 0, bytes: fetchedFiles.reduce((n, f) => n + (f.wire ?? 0), 0) });
  // A later run on this page finds the kernel here: not a download again.
  k.file = Promise.resolve({});
  const [module, state] = await Promise.all([k.module, gunzipText(stateFile.b).then(fromTagged)]);
  on.compiled?.(k.compileMs);
  k.compileMs = 0;
  const snap = snapFile.b;
  return {
    arch,
    // The distro by its sha256: the snapshot was taken with it so (vm.ts distroSpec).
    boot: { kernel: module, distro: { kind: "http", url: abs(a.distro), sha256: a.distroSha256, chunkSize: CHUNK } },
    image: a.image,
    upper: a.upper,
    memoryMiB: s.mib,
    snap,
    diskState: state.diskState,
    // In memory: its blocks, and the run's writes over them.
    openDisk: () => new CowDisk(SparseBase.fromKwsparse(decodeKwsparse(diskFile.b))).open(),
    before: state.before,
    hashes: state.hashes,
    kBefore: state.kBefore,
    uBefore: state.uBefore,
    problems: state.problems,
  };
}
