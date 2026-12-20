// Builds what the server serves (crates/server: UNPIPE_SITE, UNPIPE_FILES):
//   build/web/site   the page and its prose pages (src/, static/), bundled, and the unkernel SDK under /sdk/
//   build/web/files  our kernel and, per architecture, the distro and one saved
//                    machine per memory preset (vm.ts machineFiles, made first
//                    if needed): its disk (without holes), gzipped snapshot
//                    and baseline
// Usage: node packages/web/build.ts [arch…]   (default: every architecture)
//        node packages/web/build.ts --site      the page only (no machines: nix build .#site)
// UNPIPE_WEB_OUT puts it elsewhere than build/web.
import { createHash } from "node:crypto";
import { execFile } from "node:child_process";
import { createReadStream } from "node:fs";
import { copyFile, mkdir, open, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { promisify } from "node:util";
import { gzipSync } from "node:zlib";
import { build } from "esbuild";
import { ARCHES, machineFiles, type Arch } from "../dev/src/vm.ts";
import { MEMORY_MIB, MEMORY_PRESETS } from "../core/src/engine.ts";

const HERE = new URL(".", import.meta.url).pathname;
const ROOT = new URL("../..", import.meta.url).pathname;
const OUT = process.env.UNPIPE_WEB_OUT || join(ROOT, "build/web");
const SITE = join(OUT, "site");
const FILES = join(OUT, "files");
const exec = promisify(execFile);
const log = (m: string) => process.stderr.write(`${m}\n`);

const args = process.argv.slice(2);
const siteOnly = args.includes("--site");
const named = args.filter((a) => a !== "--site");
const arches = (siteOnly ? [] : named.length ? named : ARCHES) as Arch[];
for (const a of arches) if (!ARCHES.includes(a)) throw new Error(`not an architecture: ${a}`);

await rm(OUT, { recursive: true, force: true });
await mkdir(SITE, { recursive: true });
if (!siteOnly) await mkdir(FILES, { recursive: true });

// A copy that shares blocks where the file system can, and keeps holes (a machine disk is 4 GiB, mostly holes).
const cp = (from: string, to: string) => exec("cp", ["--sparse=always", "--reflink=auto", from, to]);

/**
 * A disk without its holes (crates/server/src/sparse.rs, which serves it as
 * the disk): MAGIC, size, extent count, (offset, length) per extent, then
 * their bytes. The disk is read in BLOCK pieces; a piece of zeros is a hole.
 * Neither the Nix store nor an image layer keeps holes: 4 GiB would be 4 GiB.
 */
async function writeSparse(from: string, to: string): Promise<{ size: number; data: number }> {
  const BLOCK = 65536;
  const src = await open(from, "r");
  const size = (await src.stat()).size;
  const extents: [number, number][] = [];
  const buf = Buffer.alloc(BLOCK * 64);
  for (let at = 0; at < size; ) {
    const { bytesRead } = await src.read(buf, 0, Math.min(buf.length, size - at), at);
    for (let o = 0; o < bytesRead; o += BLOCK) {
      const piece = buf.subarray(o, Math.min(o + BLOCK, bytesRead));
      if (piece.every((b) => b === 0)) continue;
      const last = extents.at(-1);
      if (last && last[0] + last[1] === at + o) last[1] += piece.length;
      else extents.push([at + o, piece.length]);
    }
    at += bytesRead;
  }
  const head = Buffer.alloc(24 + extents.length * 16);
  head.write("UPSPARS1", 0, "latin1");
  head.writeBigUInt64LE(BigInt(size), 8);
  head.writeBigUInt64LE(BigInt(extents.length), 16);
  extents.forEach(([off, len], i) => {
    head.writeBigUInt64LE(BigInt(off), 24 + i * 16);
    head.writeBigUInt64LE(BigInt(len), 32 + i * 16);
  });
  const dst = await open(to, "w");
  await dst.write(head);
  for (const [off, len] of extents) {
    const piece = Buffer.alloc(len);
    await src.read(piece, 0, len, off);
    await dst.write(piece);
  }
  await dst.close();
  await src.close();
  return { size, data: extents.reduce((n, [, l]) => n + l, 0) };
}

/** sha256 of a file, read as a stream (a machine disk is 4 GiB of mostly holes). */
const fileSha = (path: string) =>
  new Promise<string>((ok, fail) => {
    const h = createHash("sha256");
    createReadStream(path, { highWaterMark: 1 << 22 }).on("data", (b) => h.update(b)).on("error", fail).on("end", () => ok(h.digest("hex")));
  });

const index: { kernel: string; machines: Record<string, unknown> } = { kernel: "", machines: {} };
for (const arch of arches) {
  // Per architecture: the distro image, then one saved machine per memory
  // preset (a snapshot keeps its memory). The server keeps everything under
  // /files/ cached for good, so files are named by their bytes, not by the
  // cache key that built them: a rebuild from the same inputs (another host,
  // a wiped cache) writes a new snapshot, and a returning visitor must not
  // pair a kept one with new disks.
  const memory: Record<string, unknown> = {};
  let common: { image: string; upper: string; distro: string; distroSha256: string } | undefined;
  for (const mib of MEMORY_PRESETS) {
    const m = await machineFiles(arch, log, mib);
    if (!common) {
      const distro = `distro-${m.distroSha256.slice(0, 16)}.img`;
      await mkdir(join(FILES, arch), { recursive: true });
      await cp(m.distro, join(FILES, arch, distro));
      common = { image: m.imageId, upper: m.upper, distro: `/files/${arch}/${distro}`, distroSha256: m.distroSha256 };
    }
    const sums = await Promise.all([m.img, m.snap, m.state].map(fileSha));
    const id = createHash("sha256").update([m.distroSha256, ...sums].join("\n")).digest("hex").slice(0, 16);
    const dir = join(FILES, arch, id);
    await mkdir(dir, { recursive: true });
    // Served as machine.img (crates/server/src/sparse.rs).
    const disk = await writeSparse(m.img, join(dir, "machine.img.sparse"));
    // Only gzipped: the server serves it for machine.snap (every browser takes gzip).
    const snap = await readFile(m.snap);
    await writeFile(join(dir, "machine.snap.gz"), gzipSync(snap, { level: 9 }));
    await cp(m.state, join(dir, "machine.state"));
    memory[mib] = { key: m.key, path: `/files/${arch}/${id}/`, snapBytes: snap.length };
    log(`${arch} ${mib} MiB: machine ${id} (key ${m.key}), disk ${(disk.data / 1e6).toFixed(1)} MB of data`);
    if (!index.kernel) {
      const k = await readFile(m.kernel);
      const name = `unkernel-${createHash("sha256").update(k).digest("hex").slice(0, 16)}.wasm`;
      await cp(m.kernel, join(FILES, name));
      // Served in its place to a browser that takes gzip (the server's precompressed files).
      await writeFile(join(FILES, `${name}.gz`), gzipSync(k, { level: 9 }));
      index.kernel = `/files/${name}`;
    }
  }
  index.machines[arch] = { ...common, defaultMemory: MEMORY_MIB, memory };
}
if (!siteOnly) await writeFile(join(FILES, "machines.json"), JSON.stringify(index, null, 2) + "\n");

// The page: the SDK stays a module of its own (its workers and chunks load relative to it).
await build({
  entryPoints: { main: join(HERE, "src/main.ts"), shared: join(HERE, "src/shared.ts"), docs: join(HERE, "src/docs.ts"), runner: join(HERE, "src/runner.ts") },
  outdir: SITE,
  bundle: true,
  format: "esm",
  platform: "browser",
  target: "es2023",
  minify: true,
  sourcemap: true,
  logLevel: "warning",
  plugins: [{ name: "sdk", setup: (b) => b.onResolve({ filter: /^unkernel$/ }, () => ({ path: "/sdk/web.mjs", external: true })) }],
});
for (const f of ["index.html", "shared.html", "how-it-works.html", "docs.html", "style.css", "logo.svg"]) await copyFile(join(HERE, "static", f), join(SITE, f));
const sdk = join(ROOT, "node_modules/unkernel/dist");
await mkdir(join(SITE, "sdk/_chunks"), { recursive: true });
// cli.mjs is the SDK's command line (Node), not for a browser.
for (const f of await readdir(sdk)) if (f.endsWith(".mjs") && f !== "cli.mjs") await copyFile(join(sdk, f), join(SITE, "sdk", f));
for (const f of await readdir(join(sdk, "_chunks"))) if (f.endsWith(".mjs")) await copyFile(join(sdk, "_chunks", f), join(SITE, "sdk/_chunks", f));

const size = async (d: string): Promise<number> => {
  let n = 0;
  for (const e of await readdir(d, { withFileTypes: true })) n += e.isDirectory() ? await size(join(d, e.name)) : (await stat(join(d, e.name))).blocks * 512;
  return n;
};
log(`built ${OUT} (${((await size(OUT)) / 1e6).toFixed(0)} MB on disk)`);
