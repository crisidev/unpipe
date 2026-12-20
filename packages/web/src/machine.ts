// The saved machines the server holds (packages/web/build.ts writes them under
// /files/), as engine.ts Machines: the kernel, snapshot and baseline fetched
// whole and kept in Cache Storage (their URLs name what they hold, so a kept
// copy is never stale), the disks read lazily over HTTP (the browser's cache
// keeps those blocks: the server marks them immutable).
import { loadKernelModule, openHttpDisk } from "unkernel";
import type { Arch, Machine } from "../../core/src/engine.ts";
import { fromTagged } from "../../core/src/tagged.ts";

/** One saved machine: a memory preset (engine.ts MEMORY_PRESETS) of an architecture. */
export interface SavedMachine {
  key: string;
  path: string;
  snapBytes: number;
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

/** A machine file, from Cache Storage, else fetched and kept there. */
async function kept(url: string, onProgress?: (got: number) => void): Promise<Uint8Array> {
  const cache = await store();
  const hit = await cache?.match(url).catch(() => undefined);
  if (hit) return new Uint8Array(await hit.arrayBuffer());
  const b = await bytes(url, onProgress);
  // A full disk (QuotaExceededError) only costs the next visit a download.
  await cache?.put(url, new Response(b as BlobPart, { headers: { "Content-Type": "application/octet-stream" } })).catch(() => {});
  return b;
}

/** Drop kept files the server no longer lists (an older kernel or machine). */
export async function forgetOld(index: MachineIndex): Promise<void> {
  const cache = await store();
  if (!cache) return;
  const abs = (p: string) => new URL(p, location.href).href;
  const saved = Object.values(index.machines).flatMap((a) => (a ? Object.values(a.memory) : []));
  const want = new Set([abs(index.kernel), ...saved.flatMap((m) => [abs(`${m.path}machine.snap`), abs(`${m.path}machine.state`)])]);
  for (const req of await cache.keys()) if (!want.has(req.url)) await cache.delete(req);
}

/** Whether this browser already keeps a machine's files (no download before it starts). */
export async function isKept(index: MachineIndex, arch: Arch, mib?: number): Promise<boolean> {
  const m = savedMachine(index, arch, mib)?.m;
  const cache = await store();
  if (!m || !cache) return false;
  const abs = (p: string) => new URL(p, location.href).href;
  for (const u of [index.kernel, `${m.path}machine.snap`, `${m.path}machine.state`]) if (!(await cache.match(abs(u)))) return false;
  return true;
}

/** The kernel, compiled once per page: both machines of a run (and later runs) share the module. */
let kernelModule: { url: string; module: Promise<WebAssembly.Module> } | undefined;
function kernel(url: string): Promise<WebAssembly.Module> {
  if (kernelModule?.url !== url) kernelModule = { url, module: kept(url).then((b) => loadKernelModule(b)) };
  kernelModule.module.catch(() => (kernelModule = undefined));
  return kernelModule.module;
}

async function bytes(url: string, onProgress?: (got: number) => void): Promise<Uint8Array> {
  const r = await fetch(url);
  if (!r.ok || !r.body) throw new Error(`${url}: HTTP ${r.status}`);
  const parts: Uint8Array[] = [];
  let got = 0;
  for (const reader = r.body.getReader(); ; ) {
    const { done, value } = await reader.read();
    if (done) break;
    parts.push(value);
    got += value.length;
    onProgress?.(got);
  }
  const out = new Uint8Array(got);
  let o = 0;
  for (const p of parts) (out.set(p, o), (o += p.length));
  return out;
}

/** Range requests of 64 KiB (the SDK's default is 256): a run reads small pieces all over the image. */
const CHUNK = 65536;
const gunzipText = (b: Uint8Array) => new Response(new Blob([b as BlobPart]).stream().pipeThrough(new DecompressionStream("gzip"))).text();

export async function loadMachine(index: MachineIndex, arch: Arch, mib: number | undefined, onProgress?: (got: number, total: number) => void): Promise<Machine> {
  const a = index.machines[arch];
  const s = savedMachine(index, arch, mib);
  if (!a || !s) throw new Error(`no ${arch} machine on this server`);
  const m = s.m;
  const abs = (p: string) => new URL(p, location.href).href;
  const [module, snap, state] = await Promise.all([
    kernel(abs(index.kernel)),
    kept(abs(`${m.path}machine.snap`), (got) => onProgress?.(got, m.snapBytes)),
    kept(abs(`${m.path}machine.state`)).then(gunzipText).then(fromTagged),
  ]);
  return {
    arch,
    // The distro by its sha256: the snapshot was taken with it so (vm.ts distroSpec).
    boot: { kernel: module, distro: { kind: "http", url: abs(a.distro), sha256: a.distroSha256, chunkSize: CHUNK } },
    image: a.image,
    upper: a.upper,
    memoryMiB: s.mib,
    snap,
    diskState: state.diskState,
    openDisk: () => openHttpDisk(abs(`${m.path}machine.img`), { persist: false, chunkSize: CHUNK }),
    before: state.before,
    hashes: state.hashes,
    kBefore: state.kBefore,
    uBefore: state.uBefore,
    problems: state.problems,
  };
}
