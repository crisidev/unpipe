// The throwaway machine, on Node (the CLI). A Debian guest with systemd
// (guest.ts), booted once on a cached data disk (systemd baked in) and saved
// (ensureTemplate): every run resumes that machine (engine.ts) on a
// copy-on-write layer of its own, on our kernel (kernel/patches), which
// records the syscalls of the whole machine into a ring the host reads
// (ktrace.ts): nothing in the guest can see or stop it. The disk's changes
// are then read by a second, fresh VM booted from the pristine image, so a
// script that became root cannot lie to the collection tools.
import { createHash } from "node:crypto";
import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir, readdir, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { bundledBoot, createImageFromKwsparse, createKernel, encodeSnapshot, fetchDistro, openDisk } from "unkernel";
import type { BlockDevice, DiskSnapshotState } from "unkernel";
import { MEMORY_MIB, TRACE_CMDLINE, quiet, root, runOn } from "./engine.ts";
import type { Arch, Machine, RunOptions, RunResult } from "./engine.ts";
import {
  DATA_SHM,
  DATA_TMP,
  KERNEL_STATE_SCRIPT,
  RUN_LIST_SCRIPT,
  listScript,
  manifestScript,
  parseKernelState,
  parseListing,
  parseManifest,
  parseSha256sum,
  upperDir,
} from "./fsdiff.ts";
import type { KernelState, Listing } from "./fsdiff.ts";
import { BASE_FILES, BASE_SETUP, UNITS_SCRIPT, parseUnits } from "./guest.ts";
import type { Units } from "./guest.ts";
import { createHostNet } from "./hostnet.ts";
import { packJson, unpackJson } from "./record.ts";

export { ARCHES, SETTLE_MS } from "./engine.ts";
export type { Arch, RunOptions, RunResult } from "./engine.ts";

/**
 * The base disk's cache key covers what the guest runs to make it (keyOf);
 * bump this only when what is stored beside it is read differently.
 */
const BASE_FORMAT = "1";
/** Where the package ships our kernel (nix build .#unkernel, copied there to pack). */
const SHIPPED_KERNEL = fileURLToPath(new URL("../dist/unkernel.wasm", import.meta.url));

/**
 * Our kernel bundle: UNPIPE_KERNEL, else the one the package ships. The
 * SDK's stock kernel has no trace ring, so there is no running without it.
 */
function kernel(): { kernel: string } {
  const path = process.env.UNPIPE_KERNEL || SHIPPED_KERNEL;
  if (!existsSync(path))
    throw new Error(
      `no unpipe kernel at ${path}: build it with \`npm run kernel\` (or point UNPIPE_KERNEL at one)`,
    );
  return { kernel: path };
}
/** Where the package keeps the x86-64 distro image (nix build .#debianamd64, copied there by npm run kernel). */
const SHIPPED_DEBIANAMD64 = fileURLToPath(new URL("../dist/debianamd64.erofs", import.meta.url));

async function distroOf(arch: Arch): Promise<{ name: string; image: string; upper: string }> {
  if (arch === "arm64") return { name: "debian", image: await fetchDistro("debian"), upper: upperDir("debian") };
  const image = process.env.UNPIPE_DEBIANAMD64 || SHIPPED_DEBIANAMD64;
  if (!existsSync(image))
    throw new Error(
      `no x86-64 distro image at ${image}: build it with \`npm run kernel\` (or \`nix build .#debianamd64\` and set UNPIPE_DEBIANAMD64)`,
    );
  return { name: "debianamd64", image, upper: upperDir("debianamd64") };
}

/** How long systemd may take to finish booting. */
const BOOT_TIMEOUT_MS = 120_000;

const execFileP = promisify(execFile);

function cacheDir(): string {
  return join(process.env.XDG_CACHE_HOME || join(homedir(), ".cache"), "unpipe");
}

/**
 * The cached base data disk: the guest's root changes (systemd installed) and
 * the /tmp and /dev/shm stand-ins. Built once (~30 s), then only read: each
 * run writes to an in-memory overlay over it.
 */
async function ensureBase(arch: Arch, progress: (m: string) => void) {
  const { image: distro, upper } = await distroOf(arch);
  const key = keyOf(arch, distro, (await stat(distro)).mtimeMs, BASE_FORMAT, BASE_SETUP, BASE_FILES, manifestScript(upper), listScript(upper), DATA_TMP, DATA_SHM);
  const img = join(cacheDir(), `base-${arch}-${key}.img`);
  // The sha256 of every file the base setup wrote (fsdiff.ts MANIFEST_SCRIPT).
  // And its listing: what boot changes before a script runs is hashed again then.
  const manifest = `${img}.sha256`;
  const listing = `${img}.list`;
  const load = async () => ({
    arch,
    distro,
    // The distro by its sha256, which a snapshot records in place of the
    // file's stamp: the saved machine restores from any copy (the page's, over HTTP).
    distroSpec: { kind: "file" as const, path: distro, sha256: createHash("sha256").update(await readFile(distro)).digest("hex") },
    upper,
    img,
    hashes: parseManifest(await readFile(manifest, "utf8")),
    listing: parseListing(await readFile(listing, "utf8"), upper, ["U"]),
  });
  if ((await stat(img).catch(() => null)) && (await stat(manifest).catch(() => null)) && (await stat(listing).catch(() => null))) return load();

  progress(`preparing the ${arch} base disk (once): installing systemd`);
  await mkdir(cacheDir(), { recursive: true });
  const tmp = `${img}.tmp`;
  await rm(tmp, { force: true });
  // The empty data disk template ships inside the kernel module.
  const probe = await createKernel({ ...kernel(), log: quiet });
  const template = bundledBoot(probe.module).datadisk;
  probe.stop();
  if (!template) throw new Error("this unkernel build has no bundled data disk");
  await createImageFromKwsparse(tmp, template);

  const net = createHostNet();
  const vm = await createKernel({ ...kernel(), distro, net: net.backend, memoryMiB: MEMORY_MIB, log: quiet, disks: [{ kind: "file", path: tmp }] });
  await vm.mount("/run/unpipe-base", BASE_FILES, { readOnly: true });
  const r = await root(vm, `${BASE_SETUP}\ninstall -d -m 1777 ${DATA_TMP} ${DATA_SHM}\nsync`);
  if (r.exitCode !== 0) {
    vm.stop();
    throw new Error(`base setup failed:\n${r.stdout}${r.stderr}`);
  }
  const m = await root(vm, manifestScript(upper));
  if (m.exitCode !== 0 || !parseManifest(m.stdout).size) {
    vm.stop();
    throw new Error(`hashing the base disk failed:\n${m.stderr}`);
  }
  await writeFile(`${manifest}.tmp`, m.stdout);
  await writeFile(`${listing}.tmp`, (await root(vm, listScript(upper))).stdout);
  // PID 1 is still unkernel's init here, which systemd-sysv's poweroff
  // cannot ask (and the setup took away its own): the disk is synced, so
  // stop the machine.
  vm.stop();
  await vm.exited.catch(() => {});
  net.close();
  await rename(tmp, img);
  await rename(`${manifest}.tmp`, manifest);
  await rename(`${listing}.tmp`, listing);
  // What this base replaces, and the machines made from it.
  await prune(`base-${arch}-`, `base-${arch}-${key}.`);
  await prune(`machine-${arch}-`, null);
  return load();
}

/** Cache files (whose names start with prefix) that `keep` no longer needs; and those of the old naming, without the architecture. */
async function prune(prefix: string, keep: string | null): Promise<void> {
  const old = /^(base|machine)-[0-9a-f]{16}\.img/;
  for (const f of await readdir(cacheDir()).catch(() => [] as string[]))
    if ((f.startsWith(prefix) && !(keep && f.startsWith(keep))) || old.test(f)) await rm(join(cacheDir(), f), { force: true });
}

type Base = Awaited<ReturnType<typeof ensureBase>>;

/**
 * The machine's cache key covers its base, the kernel and what the guest
 * runs to take the baseline (ensureTemplate); bump this only when what is
 * stored beside it is read differently, or what the snapshot records changes
 * (2: the distro by its sha256).
 */
const TEMPLATE_FORMAT = "2";

/** A cache key: everything that went into a cached file. */
const keyOf = (...parts: unknown[]) => createHash("sha256").update(JSON.stringify(parts)).digest("hex").slice(0, 16);

/**
 * A booted run machine, saved: systemd up, /tmp and /dev/shm on the data
 * disk, and what the baseline read (the listing, the hashes of what boot
 * changed, kernel settings and units), all before any script. Every run
 * resumes it instead of booting.
 */
interface Template {
  /** The machine's disk: the base disk as the boot left it, never written again. */
  img: string;
  /** encodeSnapshot() of the machine. */
  snap: Uint8Array;
  /** The disk's size and mtime when saved. */
  stamp: string;
  /** The disk's state in the snapshot (runDisk). */
  diskState: DiskSnapshotState;
  before: Listing;
  hashes: Map<string, string>;
  kBefore: KernelState;
  uBefore: Units;
  /** What went wrong at boot, for every run's integrity. */
  problems: string[];
}
const templates = new Map<string, Template>();

async function ensureTemplate(base: Base, progress: (m: string) => void): Promise<Template> {
  const kernelHash = createHash("sha256").update(await readFile(kernel().kernel)).digest("hex");
  const key = keyOf(base.img, kernelHash, TEMPLATE_FORMAT, TRACE_CMDLINE, MEMORY_MIB, DATA_TMP, DATA_SHM, listScript(base.upper), RUN_LIST_SCRIPT, KERNEL_STATE_SCRIPT, UNITS_SCRIPT);
  const cached = templates.get(key);
  if (cached) return cached;
  const img = join(cacheDir(), `machine-${base.arch}-${key}.img`);
  const file = `${img}.snap`;
  const stateFile = `${img}.state`;
  if (existsSync(img) && existsSync(file) && existsSync(stateFile)) {
    const t: Template = { img, snap: await readFile(file), ...unpackJson(await readFile(stateFile)) };
    // The disk must be as it was saved: its size and mtime say whether it is.
    if (t.stamp === (await diskStamp(img))) {
      templates.set(key, t);
      return t;
    }
  }

  progress(`preparing the ${base.arch} machine (once)`);
  // The boot writes this copy of the base disk in place (a CoW copy where the
  // file system can); the snapshot is taken with it, and runs then resume
  // the machine over it, each with its own overlay.
  const tmp = `${img}.tmp`;
  await mkdir(cacheDir(), { recursive: true });
  await execFileP("cp", ["--sparse=always", "--reflink=auto", base.img, tmp]);
  const net = createHostNet();
  const disk: BlockDevice = await openDisk(tmp);
  const vm = await createKernel({ ...kernel(), cmdline: TRACE_CMDLINE, distro: base.distroSpec, disks: [disk], net: net.backend, memoryMiB: MEMORY_MIB, log: quiet });
  try {
    const problems: string[] = [];
    // Let systemd finish booting, so its own start-up is not in the diff.
    const boot = await root(vm, "systemctl is-system-running --wait", undefined, AbortSignal.timeout(BOOT_TIMEOUT_MS));
    if (boot.stdout.trim() !== "running") problems.push(`systemd finished booting as "${boot.stdout.trim()}", not "running"`);
    // /tmp and /dev/shm on the data disk, so they can be read afterwards.
    const setup = await root(vm, `mount --bind ${DATA_TMP} /tmp && mount --bind ${DATA_SHM} /dev/shm`);
    if (setup.exitCode !== 0) throw new Error(`setup failed: ${setup.stderr}`);
    const before = parseListing((await root(vm, `${listScript(base.upper)}\n${RUN_LIST_SCRIPT}`)).stdout, base.upper);
    // The base disk's hashes hold for files boot left alone; those it
    // changed (ldconfig's cache, systemd's state) are hashed now.
    const hashes = new Map(base.hashes);
    const booted = [...before.values()].filter((e) => {
      if (!e.upper || e.type !== "f") return false;
      const b = base.listing.get(e.path);
      return !b || b.type !== "f" || b.size !== e.size || b.mtime !== e.mtime;
    });
    if (booted.length) {
      const now = parseSha256sum((await root(vm, "xargs -0 -r sha256sum --zero --", booted.map((e) => e.src).join("\0"))).stdout);
      for (const e of booted) {
        const h = now.get(e.src);
        if (h) hashes.set(e.path, h);
        else hashes.delete(e.path);
      }
    }
    const kBefore = parseKernelState((await root(vm, KERNEL_STATE_SCRIPT)).stdout);
    const uBefore = parseUnits((await root(vm, UNITS_SCRIPT)).stdout);
    // commit: the disk is flushed and the machine stopped at the snapshot.
    let snap: Uint8Array | undefined;
    let diskState: DiskSnapshotState | undefined;
    await vm.snapshot({
      commit: (s) => {
        snap = encodeSnapshot(s);
        diskState = s.disks.find((d) => d.name === tmp);
      },
    });
    await vm.exited.catch(() => {});
    if (!snap || !diskState) throw new Error("the machine could not be saved");
    await rename(tmp, img);
    const stamp = await diskStamp(img);
    const t: Template = { img, snap, stamp, diskState, before, hashes, kBefore, uBefore, problems };
    await writeFile(`${stateFile}.tmp`, packJson({ stamp, diskState, before, hashes, kBefore, uBefore, problems }));
    await writeFile(`${file}.tmp`, snap);
    await rename(`${stateFile}.tmp`, stateFile);
    await rename(`${file}.tmp`, file);
    await prune(`machine-${base.arch}-`, `machine-${base.arch}-${key}.`);
    templates.set(key, t);
    return t;
  } finally {
    vm.stop();
    await vm.exited.catch(() => {});
    net.close();
    // The in-place disk's write generation, beside it: not needed.
    await rm(tmp, { force: true });
    await rm(`${tmp}.kwsnap`, { force: true });
  }
}

const diskStamp = async (path: string) => {
  const s = await stat(path, { bigint: true });
  return `${s.size} ${s.mtimeNs}`;
};


/**
 * The saved machine for arch, made first if needed, as the files the page
 * boots (scripts/build-web.ts copies them): its disk, snapshot and baseline,
 * the distro image and our kernel.
 */
export async function machineFiles(arch: Arch, progress: (m: string) => void) {
  const base = await ensureBase(arch, progress);
  const tpl = await ensureTemplate(base, progress);
  return {
    arch,
    /** The template's cache key: names the files, so a new machine is a new URL. */
    key: tpl.img.replace(/^.*-([0-9a-f]{16})\.img$/, "$1"),
    img: tpl.img,
    snap: `${tpl.img}.snap`,
    /** packJson of the baseline (tagged.ts, gzipped). */
    state: `${tpl.img}.state`,
    distro: base.distro,
    distroSha256: base.distroSpec.sha256,
    upper: base.upper,
    kernel: kernel().kernel,
  };
}

export async function run(opts: RunOptions): Promise<RunResult> {
  const { progress } = opts;
  // Wall time of each phase, in order (ms).
  const timings: [string, number][] = [];
  let tMark = performance.now();
  const mark = (phase: string) => {
    const now = performance.now();
    timings.push([phase, Math.round(now - tMark)]);
    tMark = now;
  };
  const base = await ensureBase(opts.arch, progress);
  mark("base disk");
  const tpl = await ensureTemplate(base, progress);
  mark("template");
  const machine: Machine = {
    arch: base.arch,
    boot: { ...kernel(), distro: base.distroSpec },
    image: base.distro,
    upper: base.upper,
    snap: tpl.snap,
    diskState: tpl.diskState,
    openDisk: () => openDisk(tpl.img, { snapshot: true }),
    before: tpl.before,
    hashes: tpl.hashes,
    kBefore: tpl.kBefore,
    uBefore: tpl.uBefore,
    problems: tpl.problems,
  };
  const net = createHostNet();
  try {
    return { ...(await runOn(machine, net, opts, mark)), timings };
  } finally {
    net.close();
  }
}
