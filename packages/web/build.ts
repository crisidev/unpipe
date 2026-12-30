// Builds what the server serves (crates/server: UNPIPE_SITE, UNPIPE_FILES):
//   build/web/site   the page and its prose pages (src/, static/), bundled, and the unkernel SDK under /sdk/
//   build/web/files  our kernel and, per distribution and architecture, the distro, the base the
//                    page boots other machines from, and one saved machine
//                    with the default CPUs and memory (vm.ts machineFiles, made
//                    first if needed): its disk (its blocks, no holes), snapshot
//                    and baseline, the first two gzipped
// Usage: node packages/web/build.ts [DISTRO-ARCH…]   (default: every machine)
//        node packages/web/build.ts --site      the page only (no machines: nix build .#site)
//        node packages/web/build.ts --files     the machines only (no page: nix build .#files)
// UNPIPE_WEB_OUT puts it elsewhere than build/web.
import { createHash } from "node:crypto";
import { execFile } from "node:child_process";
import { createReadStream } from "node:fs";
import { copyFile, mkdir, open, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { promisify } from "node:util";
import { gzipSync } from "node:zlib";
import { build } from "esbuild";
import { encodeKwsparse, isZeroBlock } from "unkernel";
import { packJson } from "../dev/src/record.ts";
import { ARCHES, machineFiles } from "../dev/src/vm.ts";
import { DISTRO_IDS } from "../core/src/distro.ts";
import { CPUS, MEMORY_MIB } from "../core/src/engine.ts";

const HERE = new URL(".", import.meta.url).pathname;
const ROOT = new URL("../..", import.meta.url).pathname;
const OUT = process.env.UNPIPE_WEB_OUT || join(ROOT, "build/web");
const SITE = join(OUT, "site");
const FILES = join(OUT, "files");
const exec = promisify(execFile);
const log = (m: string) => process.stderr.write(`${m}\n`);

const args = process.argv.slice(2);
const siteOnly = args.includes("--site");
const filesOnly = args.includes("--files");
const named = args.filter((a) => a !== "--site" && a !== "--files");
const all = DISTRO_IDS.flatMap((distro) => ARCHES.map((arch) => ({ distro, arch, id: `${distro}-${arch}` as const })));
for (const n of named) if (!all.some((m) => m.id === n)) throw new Error(`not a machine: ${n} (${all.map((m) => m.id).join(", ")})`);
const machines = siteOnly ? [] : all.filter((m) => !named.length || named.includes(m.id));

await rm(OUT, { recursive: true, force: true });
await mkdir(SITE, { recursive: true });
if (!siteOnly) await mkdir(FILES, { recursive: true });

// A copy that shares blocks where the file system can, and keeps holes (a machine disk is 4 GiB, mostly holes).
const cp = (from: string, to: string) => exec("cp", ["--sparse=always", "--reflink=auto", from, to]);

/**
 * A disk's blocks, without its holes, gzipped: the SDK's kwsparse, which the
 * page decodes into an in-memory disk (machine.ts). The page fetches it whole
 * with the snapshot, so a run never reads it from the server: a deploy that
 * replaces the saved machines cannot pull a disk from under a run.
 */
async function writeDisk(from: string, to: string): Promise<{ data: number; bytes: number }> {
  const BLOCK = 4096;
  const src = await open(from, "r");
  const size = (await src.stat()).size;
  const blocks: [number, Uint8Array][] = [];
  const buf = Buffer.alloc(1 << 22);
  for (let at = 0; at < size; ) {
    const { bytesRead } = await src.read(buf, 0, Math.min(buf.length, size - at), at);
    for (let o = 0; o < bytesRead; o += BLOCK) {
      const piece = buf.subarray(o, Math.min(o + BLOCK, bytesRead));
      if (!isZeroBlock(piece)) blocks.push([(at + o) / BLOCK, Uint8Array.from(piece)]);
    }
    at += bytesRead;
  }
  await src.close();
  const kws = encodeKwsparse({ size, blockSize: BLOCK, blocks });
  await writeFile(to, gzipSync(kws, { level: 9 }));
  return { data: blocks.length * BLOCK, bytes: kws.length };
}

/** sha256 of a file, read as a stream (a machine disk is 4 GiB of mostly holes). */
const fileSha = (path: string) =>
  new Promise<string>((ok, fail) => {
    const h = createHash("sha256");
    createReadStream(path, { highWaterMark: 1 << 22 }).on("data", (b) => h.update(b)).on("error", fail).on("end", () => ok(h.digest("hex")));
  });

const index: { kernel: string; machines: Record<string, unknown> } = { kernel: "", machines: {} };
for (const { distro, arch, id: machine } of machines) {
  // Per machine: the distro image, the saved machine with the default
  // CPUs and memory, and the base it was booted from (the page boots its own
  // machine from the base for any other choice: core/src/boot.ts). The
  // server keeps everything under /files/ cached for good, so files are
  // named by their bytes, not by the cache key that built them: a rebuild
  // from the same inputs (another host, a wiped cache) writes a new
  // snapshot, and a returning visitor must not pair a kept one with new disks.
  const m = await machineFiles(distro, arch, log, MEMORY_MIB, CPUS);
  const image = `distro-${m.distroSha256.slice(0, 16)}.img`;
  await mkdir(join(FILES, machine), { recursive: true });
  await cp(m.distro, join(FILES, machine, image));

  const sums = await Promise.all([m.img, m.snap, m.state].map(fileSha));
  const id = createHash("sha256").update([m.distroSha256, ...sums].join("\n")).digest("hex").slice(0, 16);
  const dir = join(FILES, machine, id);
  await mkdir(dir, { recursive: true });
  // Only gzipped, as the snapshot: the server serves it for machine.disk.
  const disk = await writeDisk(m.img, join(dir, "machine.disk.gz"));
  // Only gzipped: the server serves it for machine.snap (every browser takes gzip).
  const snap = await readFile(m.snap);
  await writeFile(join(dir, "machine.snap.gz"), gzipSync(snap, { level: 9 }));
  await cp(m.state, join(dir, "machine.state"));
  log(`${machine}: machine ${id} (${m.cpus} CPUs, ${m.memoryMiB} MiB, key ${m.key}), disk ${(disk.data / 1e6).toFixed(1)} MB of data`);

  // The base: its disk as the machine's, and its listing and hashes.
  const baseState = packJson({ upper: m.upper, listing: m.base.listing, hashes: m.base.hashes });
  const baseId = createHash("sha256").update([m.distroSha256, await fileSha(m.base.img), createHash("sha256").update(baseState).digest("hex")].join("\n")).digest("hex").slice(0, 16);
  const baseDir = join(FILES, machine, `base-${baseId}`);
  await mkdir(baseDir, { recursive: true });
  const baseDisk = await writeDisk(m.base.img, join(baseDir, "base.disk.gz"));
  await writeFile(join(baseDir, "base.state"), baseState);
  log(`${machine}: base ${baseId}, disk ${(baseDisk.data / 1e6).toFixed(1)} MB of data, state ${(baseState.length / 1e3).toFixed(0)} kB`);

  if (!index.kernel) {
    const k = await readFile(m.kernel);
    const name = `unkernel-${createHash("sha256").update(k).digest("hex").slice(0, 16)}.wasm`;
    await cp(m.kernel, join(FILES, name));
    // Served in its place to a browser that takes gzip (the server's precompressed files).
    await writeFile(join(FILES, `${name}.gz`), gzipSync(k, { level: 9 }));
    index.kernel = `/files/${name}`;
  }
  index.machines[machine] = {
    distro,
    arch,
    image: m.imageId,
    upper: m.upper,
    root: `/files/${machine}/${image}`,
    rootSha256: m.distroSha256,
    saved: { key: m.key, path: `/files/${machine}/${id}/`, cpus: m.cpus, memoryMiB: m.memoryMiB, snapBytes: snap.length, diskBytes: disk.bytes },
    base: { id: baseId, path: `/files/${machine}/base-${baseId}/`, diskBytes: baseDisk.bytes, stateBytes: baseState.length },
  };
}
if (!siteOnly) await writeFile(join(FILES, "machines.json"), JSON.stringify(index, null, 2) + "\n");
if (filesOnly) {
  log(`built ${OUT}`);
  process.exit(0);
}

// The page: the SDK stays a module of its own (its workers and chunks load relative to it).
await build({
  entryPoints: { main: join(HERE, "src/main.ts"), shared: join(HERE, "src/shared.ts"), docs: join(HERE, "src/docs.ts"), shell: join(HERE, "src/shell.ts"), runner: join(HERE, "src/runner.ts") },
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
for (const f of ["index.html", "shared.html", "how-it-works.html", "docs.html", "install.sh", "style.css", "logo.svg", "card.png"]) await copyFile(join(HERE, "static", f), join(SITE, f));
// The shell's terminal (shell.ts loads it with itself).
await copyFile(join(ROOT, "node_modules/@xterm/xterm/css/xterm.css"), join(SITE, "xterm.css"));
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
