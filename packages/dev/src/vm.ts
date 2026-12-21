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
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { mkdir, readdir, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { zstdDecompressSync } from "node:zlib";
import { bundledBoot, createImageFromKwsparse, createKernel, encodeSnapshot, openDisk } from "unkernel";
import type { BlockDevice, DiskSnapshotState } from "unkernel";
import { MEMORY_MIB, MEMORY_PRESETS, TRACE_CMDLINE, quiet, root, runOn } from "../../core/src/engine.ts";
import type { Arch, Machine, RunOptions, RunResult } from "../../core/src/engine.ts";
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
} from "../../core/src/fsdiff.ts";
import type { KernelState, Listing } from "../../core/src/fsdiff.ts";
import { BASE_FILES, BASE_PACKAGES, BASE_SETUP, DEBS_DIR, UNITS_SCRIPT, parseUnits } from "../../core/src/guest.ts";
import type { Units } from "../../core/src/guest.ts";
import { createHostNet } from "./hostnet.ts";
import { packJson, unpackJson } from "./record.ts";

export { ARCHES, SETTLE_MS } from "../../core/src/engine.ts";
export type { Arch, RunOptions, RunResult } from "../../core/src/engine.ts";

/**
 * The base disk's cache key covers what the guest runs to make it (keyOf);
 * bump this only when what is stored beside it is read differently.
 */
const BASE_FORMAT = "1";
/**
 * A file the dev shell names (flake.nix devShells.default: the kernel and
 * the x86-64 image, from the store), or one the caller points at.
 */
function fromShell(env: string, what: string, nix: string): string {
  const path = process.env[env];
  if (!path) throw new Error(`no ${what}: run inside \`nix develop\` (or direnv), or build it with \`nix build .#${nix}\` and set ${env}`);
  if (!existsSync(path)) throw new Error(`no ${what} at ${path} (${env}): \`nix develop\` again, or rebuild it with \`nix build .#${nix}\``);
  return path;
}

/** Our kernel bundle. The SDK's stock kernel has no trace ring, so there is no running without it. */
const kernel = (): { kernel: string } => ({ kernel: fromShell("UNPIPE_KERNEL", "unpipe kernel", "kernel") });

/** The stock image an architecture's own image is made from (ensureImage). */
async function stockDistro(arch: Arch): Promise<{ name: string; image: string; upper: string }> {
  // The names are the ones the images give themselves (/usr/lib/kw-distro).
  if (arch === "arm64") return { name: "debianarm64", image: fromShell("UNPIPE_IMAGE_ARM64", "arm64 distro image", "image-arm64"), upper: upperDir("debianarm64") };
  return { name: "debianamd64", image: fromShell("UNPIPE_IMAGE_AMD64", "x86-64 distro image", "image-amd64"), upper: upperDir("debianamd64") };
}

/** How long systemd may take to finish booting. */
/** The .deb files the base setup installs (images/debs.nix, from images/debs-ARCH.json), as a directory. */
const debsDir = (arch: Arch): string =>
  arch === "arm64" ? fromShell("UNPIPE_DEBS_ARM64", "arm64 packages", "debs-arm64") : fromShell("UNPIPE_DEBS_AMD64", "x86-64 packages", "debs-amd64");

/** A directory of .deb files as a tree to mount, read when the guest opens them. */
function debsTree(dir: string): Record<string, () => Uint8Array> {
  const tree: Record<string, () => Uint8Array> = {};
  for (const f of readdirSync(dir)) if (f.endsWith(".deb")) tree[f] = () => readFileSync(join(dir, f));
  return tree;
}

const BOOT_TIMEOUT_MS = 120_000;

const execFileP = promisify(execFile);

function cacheDir(): string {
  return join(process.env.XDG_CACHE_HOME || join(homedir(), ".cache"), "unpipe");
}

/**
 * Our image, per architecture: the stock one with the base setup (systemd,
 * sudo, curl, …) baked in, one read-only erofs. The data disk then starts
 * empty: the clean machine lists only what a run wrote, and the page reads
 * from the image only the files a run uses. Made once (~1 min) by running the
 * setup on the stock image and packing the merged root; bump IMAGE_FORMAT
 * when the packing changes. The same inputs make the same bytes (REPRODUCIBLE):
 * every build of the site names the distro by its hash, and a run that began
 * on one build still finds its distro on the next.
 */
const IMAGE_FORMAT = "2";
/** Its name (/usr/lib/kw-distro): where its upper layer lives on the data disk. */
const IMAGE_NAME = "unpipe";
/** The merged root as tar on stdout, zstd'd: mounts' contents and apt's lists and caches left out. */
const PACK_SCRIPT = String.raw`cd / && tar --numeric-owner --xattrs --xattrs-include='*' --acls --one-file-system -cf - \
  --exclude='./proc/*' --exclude='./sys/*' --exclude='./dev/*' --exclude='./run/*' --exclude='./tmp/*' --exclude='./data/*' \
  --exclude='./var/lib/apt/lists/*' --exclude='./var/cache/apt/*' --exclude='./var/tmp/*' . | zstd -q -3 -T0 -c`;
/** Every file's time in the image, and the day /etc/shadow records for the users the setup adds. */
const SOURCE_DATE = 1765411006;
/**
 * What the setup leaves that differs from one build to the next, made the
 * same before packing: the machine ids (random; one from the image's key),
 * the shadow date of the users it adds (the day it ran), logs (emptied, not
 * removed: a Debian system has them, and a script that deletes them is a
 * finding) and ldconfig's cache (times). A diff of two builds' images found
 * these.
 */
const REPRODUCIBLE = (machineId: string) => String.raw`set -e
printf '%s\n' ${machineId} > /etc/machine-id
if [ -f /var/lib/dbus/machine-id ] && [ ! -L /var/lib/dbus/machine-id ]; then cp /etc/machine-id /var/lib/dbus/machine-id; fi
for f in /etc/shadow /etc/shadow-; do
  if [ -f "$f" ]; then sed -i -E 's/^([^:]*:[^:]*:)[0-9]+:/\1${Math.floor(SOURCE_DATE / 86400)}:/' "$f"; fi
done
: > /var/log/dpkg.log
: > /var/log/alternatives.log
rm -f /var/cache/ldconfig/aux-cache`;
/** The image's file system: LZ4HC clusters (what crosses the network to the page, decompressed in the kernel). */
const MKFS_EROFS = ["--quiet", "-zlz4hc,12", "-C65536", "-L", "kwroot", "-T", String(SOURCE_DATE)];

async function ensureImage(arch: Arch, progress: (m: string) => void): Promise<{ name: string; id: string; image: string; upper: string }> {
  const stock = await stockDistro(arch);
  const debs = debsDir(arch);
  const key = keyOf(arch, stock.image, (await stat(stock.image)).mtimeMs, IMAGE_FORMAT, BASE_SETUP, BASE_FILES, debs, REPRODUCIBLE(""), PACK_SCRIPT, MKFS_EROFS);
  const image = join(cacheDir(), `image-${arch}-${key}.erofs`);
  // Its id (/usr/lib/kw-image): what a report names it by.
  const id = `${IMAGE_NAME}-${arch}-${key}`;
  const out = { name: IMAGE_NAME, id, image, upper: upperDir(IMAGE_NAME) };
  if (existsSync(image)) return out;

  progress(`preparing the ${arch} image (once): installing systemd`);
  await mkdir(cacheDir(), { recursive: true });
  const disk = `${image}.disk.tmp`;
  const tar = `${image}.tar.tmp`;
  await rm(disk, { force: true });
  // The empty data disk template ships inside the kernel module.
  const probe = await createKernel({ ...kernel(), log: quiet });
  const template = bundledBoot(probe.module).datadisk;
  probe.stop();
  if (!template) throw new Error("this unkernel build has no bundled data disk");
  await createImageFromKwsparse(disk, template);

  const net = createHostNet();
  const vm = await createKernel({ ...kernel(), distro: stock.image, net: net.backend, memoryMiB: MEMORY_MIB, log: quiet, disks: [{ kind: "file", path: disk }] });
  try {
    await vm.mount("/run/unpipe-base", BASE_FILES, { readOnly: true });
    await vm.mount(DEBS_DIR, debsTree(debs), { readOnly: true });
    const marks = `printf '%s\\n' ${IMAGE_NAME} > /usr/lib/kw-distro\nprintf '%s\\n' ${id} > /usr/lib/kw-image`;
    const r = await root(vm, `${BASE_SETUP}\n${marks}\n${REPRODUCIBLE(createHash("sha256").update(id).digest("hex").slice(0, 32))}\nsync`);
    if (r.exitCode !== 0) throw new Error(`base setup failed:\n${r.stdout}${r.stderr}`);
    const packed = await vm.exec("sh", ["-c", PACK_SCRIPT], { user: "root", encoding: "buffer", maxBuffer: 1 << 30, timeout: 600_000 });
    if (packed.exitCode !== 0) throw new Error(`packing the image failed:\n${new TextDecoder().decode(packed.stderr)}`);
    await writeFile(tar, zstdDecompressSync(packed.stdout));
    // One UUID per image, from its key.
    const uuid = `${key.slice(0, 8)}-${key.slice(8, 12)}-${key.slice(12, 16)}-8000-000000000000`;
    await execFileP("mkfs.erofs", [...MKFS_EROFS, "-U", uuid, "--tar=f", `${image}.tmp`, tar]).catch((e: Error) => {
      throw new Error(`mkfs.erofs (erofs-utils, in the dev shell) failed: ${e.message}`);
    });
    await rename(`${image}.tmp`, image);
  } finally {
    // PID 1 is still unkernel's init: stop the machine.
    vm.stop();
    await vm.exited.catch(() => {});
    net.close();
    await rm(disk, { force: true });
    await rm(tar, { force: true });
  }
  await prune(`image-${arch}-`, `image-${arch}-${key}.`);
  return out;
}

/**
 * The cached base data disk, for our image (ensureImage): the /tmp and
 * /dev/shm stand-ins, and what the image's first boot writes. Built once,
 * then only read: each run writes to an in-memory overlay over it.
 */
async function ensureBase(arch: Arch, progress: (m: string) => void) {
  const { image: distro, id: imageId, upper } = await ensureImage(arch, progress);
  const key = keyOf(arch, distro, BASE_FORMAT, manifestScript(upper), listScript(upper), DATA_TMP, DATA_SHM);
  const img = join(cacheDir(), `base-${arch}-${key}.img`);
  // The sha256 of every file the base setup wrote (fsdiff.ts MANIFEST_SCRIPT).
  // And its listing: what boot changes before a script runs is hashed again then.
  const manifest = `${img}.sha256`;
  const listing = `${img}.list`;
  const load = async () => ({
    arch,
    distro,
    imageId,
    // The distro by its sha256, which a snapshot records in place of the
    // file's stamp: the saved machine restores from any copy (the page's, over HTTP).
    distroSpec: { kind: "file" as const, path: distro, sha256: createHash("sha256").update(await readFile(distro)).digest("hex") },
    upper,
    img,
    hashes: parseManifest(await readFile(manifest, "utf8")),
    listing: parseListing(await readFile(listing, "utf8"), upper, ["U"]),
  });
  if ((await stat(img).catch(() => null)) && (await stat(manifest).catch(() => null)) && (await stat(listing).catch(() => null))) return load();

  progress(`preparing the ${arch} base disk (once)`);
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
  const r = await root(vm, `install -d -m 1777 ${DATA_TMP} ${DATA_SHM}\nsync`);
  if (r.exitCode !== 0) {
    vm.stop();
    throw new Error(`base setup failed:\n${r.stdout}${r.stderr}`);
  }
  const m = await root(vm, manifestScript(upper));
  if (m.exitCode !== 0) {
    vm.stop();
    throw new Error(`hashing the base disk failed:\n${m.stderr}`);
  }
  await writeFile(`${manifest}.tmp`, m.stdout);
  await writeFile(`${listing}.tmp`, (await root(vm, listScript(upper))).stdout);
  // The disk is synced: stop the machine.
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

async function ensureTemplate(base: Base, progress: (m: string) => void, memoryMiB: number = MEMORY_MIB): Promise<Template> {
  if (!(MEMORY_PRESETS as readonly number[]).includes(memoryMiB)) throw new Error(`memory must be one of ${MEMORY_PRESETS.join(", ")} MiB`);
  const kernelHash = createHash("sha256").update(await readFile(kernel().kernel)).digest("hex");
  const key = keyOf(base.img, kernelHash, TEMPLATE_FORMAT, TRACE_CMDLINE, memoryMiB, DATA_TMP, DATA_SHM, listScript(base.upper), RUN_LIST_SCRIPT, KERNEL_STATE_SCRIPT, UNITS_SCRIPT);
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

  progress(`preparing the ${base.arch} machine with ${memoryMiB} MiB (once)`);
  // The boot writes this copy of the base disk in place (a CoW copy where the
  // file system can); the snapshot is taken with it, and runs then resume
  // the machine over it, each with its own overlay.
  const tmp = `${img}.tmp`;
  await mkdir(cacheDir(), { recursive: true });
  await execFileP("cp", ["--sparse=always", "--reflink=auto", base.img, tmp]);
  const net = createHostNet();
  const disk: BlockDevice = await openDisk(tmp);
  const vm = await createKernel({ ...kernel(), cmdline: TRACE_CMDLINE, distro: base.distroSpec, disks: [disk], net: net.backend, memoryMiB, log: quiet });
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
 * boots (packages/web/build.ts copies them): its disk, snapshot and baseline,
 * the distro image and our kernel.
 */
/**
 * The .deb files BASE_PACKAGES needs on the stock image, from Debian's
 * archive as it was at `snapshot` (snapshot.debian.org, YYYYMMDDTHHMMSSZ):
 * apt in the guest resolves them, with the network. What
 * images/debs-ARCH.json holds (packages/dev/src/lock-debs.ts).
 */
export async function lockDebs(arch: Arch, snapshot: string): Promise<{ name: string; url: string; sha256: string; size: number }[]> {
  const stock = await stockDistro(arch);
  const disk = join(cacheDir(), `lock-${arch}.disk.tmp`);
  await mkdir(cacheDir(), { recursive: true });
  await rm(disk, { force: true });
  const probe = await createKernel({ ...kernel(), log: quiet });
  const template = bundledBoot(probe.module).datadisk;
  probe.stop();
  if (!template) throw new Error("this unkernel build has no bundled data disk");
  await createImageFromKwsparse(disk, template);
  const net = createHostNet();
  const vm = await createKernel({ ...kernel(), distro: stock.image, net: net.backend, memoryMiB: MEMORY_MIB, log: quiet, disks: [{ kind: "file", path: disk }] });
  try {
    const archive = (a: string) => `http://snapshot.debian.org/archive/${a}/${snapshot}/`;
    const sources = [
      `deb [check-valid-until=no] ${archive("debian")} trixie main`,
      `deb [check-valid-until=no] ${archive("debian")} trixie-updates main`,
      `deb [check-valid-until=no] ${archive("debian-security")} trixie-security main`,
    ];
    const r = await root(
      vm,
      [
        "set -e",
        "rm -f /etc/apt/sources.list.d/*",
        `printf '%s\\n' ${sources.map((l) => `'${l}'`).join(" ")} > /etc/apt/sources.list`,
        "apt-get -qq -o Acquire::Retries=3 update",
        `apt-get -qq install -y --no-install-recommends --print-uris ${BASE_PACKAGES.join(" ")}`,
      ].join("\n"),
    );
    if (r.exitCode !== 0) throw new Error(`resolving the packages failed:\n${r.stdout}${r.stderr}`);
    // 'URL' FILE SIZE [HASH]: apt leaves the hash out, so it comes from the
    // signed index (apt-cache show), each record matched by its Filename.
    const uris = [...r.stdout.matchAll(/^'(\S+)' (\S+\.deb) (\d+)/gm)].map((m) => ({ url: m[1], name: m[2], size: Number(m[3]) }));
    const pkgs = [...new Set(uris.map((u) => u.name.split("_")[0]))];
    const show = await root(vm, `apt-cache show ${pkgs.join(" ")}`);
    if (show.exitCode !== 0) throw new Error(`apt-cache show failed:\n${show.stderr}`);
    const sha = new Map<string, string>();
    for (const rec of show.stdout.split(/\n\n+/)) {
      const file = /^Filename: (\S+)$/m.exec(rec)?.[1];
      const hash = /^SHA256: ([0-9a-f]{64})$/m.exec(rec)?.[1];
      if (file && hash) sha.set(file, hash);
    }
    const debs = uris.map((u) => {
      const file = decodeURIComponent(u.url.replace(/^https?:\/\/[^/]+\/archive\/[^/]+\/[^/]+\//, ""));
      const sha256 = sha.get(file);
      if (!sha256) throw new Error(`no sha256 in apt's index for ${file}`);
      return { name: u.name, url: u.url.replace(/^http:/, "https:"), size: u.size, sha256 };
    });
    if (!debs.length) throw new Error(`apt named no packages:\n${r.stdout}`);
    return debs.sort((a, b) => a.name.localeCompare(b.name));
  } finally {
    vm.stop();
    await vm.exited.catch(() => {});
    net.close();
    await rm(disk, { force: true });
  }
}

export async function machineFiles(arch: Arch, progress: (m: string) => void, memoryMiB: number = MEMORY_MIB) {
  const base = await ensureBase(arch, progress);
  const tpl = await ensureTemplate(base, progress, memoryMiB);
  return {
    arch,
    /** The template's cache key: names the files, so a new machine is a new URL. */
    key: tpl.img.replace(/^.*-([0-9a-f]{16})\.img$/, "$1"),
    img: tpl.img,
    snap: `${tpl.img}.snap`,
    /** packJson of the baseline (tagged.ts, gzipped). */
    state: `${tpl.img}.state`,
    distro: base.distro,
    imageId: base.imageId,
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
  const memoryMiB = opts.memoryMiB ?? MEMORY_MIB;
  const tpl = await ensureTemplate(base, progress, memoryMiB);
  mark("template");
  const machine: Machine = {
    arch: base.arch,
    boot: { ...kernel(), distro: base.distroSpec },
    image: base.imageId,
    memoryMiB,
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
