// The saved machines the server holds (scripts/build-web.ts writes them under
// /files/), as engine.ts Machines: the snapshot and baseline fetched whole,
// the disks read lazily over HTTP.
import { openHttpDisk } from "unkernel";
import type { Arch, Machine } from "../src/engine.ts";
import { fromTagged } from "../src/tagged.ts";

export interface MachineIndex {
  kernel: string;
  machines: Partial<Record<Arch, { key: string; path: string; image: string; upper: string; distroSha256: string; snapBytes: number }>>;
}

export async function machineIndex(): Promise<MachineIndex> {
  const r = await fetch("/files/machines.json", { cache: "no-cache" });
  if (!r.ok) throw new Error(`the machine list: HTTP ${r.status}`);
  return r.json();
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

export async function loadMachine(index: MachineIndex, arch: Arch, onProgress?: (got: number, total: number) => void): Promise<Machine> {
  const m = index.machines[arch];
  if (!m) throw new Error(`no ${arch} machine on this server`);
  const abs = (p: string) => new URL(p, location.href).href;
  const [snap, state] = await Promise.all([bytes(`${m.path}machine.snap`, (got) => onProgress?.(got, m.snapBytes)), bytes(`${m.path}machine.state`).then(gunzipText).then(fromTagged)]);
  return {
    arch,
    // The distro by its sha256: the snapshot was taken with it so (vm.ts distroSpec).
    boot: { kernel: abs(index.kernel), distro: { kind: "http", url: abs(`${m.path}distro.img`), sha256: m.distroSha256, chunkSize: CHUNK } },
    image: m.image,
    upper: m.upper,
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
