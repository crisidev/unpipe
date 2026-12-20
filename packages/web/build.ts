// Builds what the server serves (crates/server: UNPIPE_SITE, UNPIPE_FILES):
//   build/web/site   the page (src/, static/), bundled, and the unkernel SDK under /sdk/
//   build/web/files  our kernel and, per architecture, the saved machine
//                    (vm.ts machineFiles, made first if needed): its disk,
//                    snapshot (and a gzipped copy) and baseline, and the distro
// Usage: node packages/web/build.ts [arch…]   (default: every architecture)
import { createHash } from "node:crypto";
import { execFile } from "node:child_process";
import { createReadStream } from "node:fs";
import { copyFile, mkdir, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { promisify } from "node:util";
import { gzipSync } from "node:zlib";
import { build } from "esbuild";
import { ARCHES, machineFiles, type Arch } from "../dev/src/vm.ts";

const HERE = new URL(".", import.meta.url).pathname;
const ROOT = new URL("../..", import.meta.url).pathname;
const OUT = join(ROOT, "build/web");
const SITE = join(OUT, "site");
const FILES = join(OUT, "files");
const exec = promisify(execFile);
const log = (m: string) => process.stderr.write(`${m}\n`);

const arches = (process.argv.slice(2).length ? process.argv.slice(2) : ARCHES) as Arch[];
for (const a of arches) if (!ARCHES.includes(a)) throw new Error(`not an architecture: ${a}`);

await rm(OUT, { recursive: true, force: true });
await mkdir(SITE, { recursive: true });
await mkdir(FILES, { recursive: true });

// A copy that shares blocks where the file system can, and keeps holes (a machine disk is 4 GiB, mostly holes).
const cp = (from: string, to: string) => exec("cp", ["--sparse=always", "--reflink=auto", from, to]);

/** sha256 of a file, read as a stream (a machine disk is 4 GiB of mostly holes). */
const fileSha = (path: string) =>
  new Promise<string>((ok, fail) => {
    const h = createHash("sha256");
    createReadStream(path, { highWaterMark: 1 << 22 }).on("data", (b) => h.update(b)).on("error", fail).on("end", () => ok(h.digest("hex")));
  });

const index: { kernel: string; machines: Record<string, unknown> } = { kernel: "", machines: {} };
for (const arch of arches) {
  const m = await machineFiles(arch, log);
  // The server keeps everything under /files/ cached for good, so a machine's
  // folder is named by its bytes, not by the cache key that built it: a
  // rebuild from the same inputs (another host, a wiped cache) writes a new
  // snapshot, and a returning visitor must not pair a kept one with new disks.
  const sums = await Promise.all([m.img, m.snap, m.state].map(fileSha));
  const id = createHash("sha256").update([m.distroSha256, ...sums].join("\n")).digest("hex").slice(0, 16);
  const dir = join(FILES, arch, id);
  await mkdir(dir, { recursive: true });
  await cp(m.img, join(dir, "machine.img"));
  await cp(m.snap, join(dir, "machine.snap"));
  const snap = await readFile(m.snap);
  await writeFile(join(dir, "machine.snap.gz"), gzipSync(snap, { level: 9 }));
  await cp(m.state, join(dir, "machine.state"));
  await cp(m.distro, join(dir, "distro.img"));
  index.machines[arch] = { key: m.key, path: `/files/${arch}/${id}/`, image: m.imageId, upper: m.upper, distroSha256: m.distroSha256, snapBytes: snap.length };
  if (!index.kernel) {
    const k = await readFile(m.kernel);
    const name = `unkernel-${createHash("sha256").update(k).digest("hex").slice(0, 16)}.wasm`;
    await cp(m.kernel, join(FILES, name));
    // Served in its place to a browser that takes gzip (the server's precompressed files).
    await writeFile(join(FILES, `${name}.gz`), gzipSync(k, { level: 9 }));
    index.kernel = `/files/${name}`;
  }
  log(`${arch}: machine ${id} (key ${m.key})`);
}
await writeFile(join(FILES, "machines.json"), JSON.stringify(index, null, 2) + "\n");

// The page: the SDK stays a module of its own (its workers and chunks load relative to it).
await build({
  entryPoints: { main: join(HERE, "src/main.ts"), shared: join(HERE, "src/shared.ts") },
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
for (const f of ["index.html", "shared.html", "style.css"]) await copyFile(join(HERE, "static", f), join(SITE, f));
const sdk = join(ROOT, "node_modules/unkernel/dist");
await mkdir(join(SITE, "sdk/_chunks"), { recursive: true });
for (const f of await readdir(sdk)) if (f.endsWith(".mjs")) await copyFile(join(sdk, f), join(SITE, "sdk", f));
for (const f of await readdir(join(sdk, "_chunks"))) if (f.endsWith(".mjs")) await copyFile(join(sdk, "_chunks", f), join(SITE, "sdk/_chunks", f));

const size = async (d: string): Promise<number> => {
  let n = 0;
  for (const e of await readdir(d, { withFileTypes: true })) n += e.isDirectory() ? await size(join(d, e.name)) : (await stat(join(d, e.name))).blocks * 512;
  return n;
};
log(`built ${OUT} (${((await size(OUT)) / 1e6).toFixed(0)} MB on disk)`);
