// The throwaway machine, on Node (the CLI). A guest with systemd, of one of
// the distributions in core/src/distro.ts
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
import { mkdir, readdir, readFile, realpath, rename, rm, writeFile, stat } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { zstdDecompressSync } from "node:zlib";
import { bundledBoot, createImageFromKwsparse, createKernel, openDisk } from "unkernel";
import type { BlockDevice, DiskSnapshotState } from "unkernel";
import { CPU_PRESETS, CPUS, MEMORY_MIB, MEMORY_PRESETS, TRACE_CMDLINE, quiet, root, runOn } from "../../core/src/engine.ts";
import type { Arch, Machine, RunOptions, RunResult } from "../../core/src/engine.ts";
import {
  DATA_SHM,
  DATA_TMP,
  KERNEL_STATE_SCRIPT,
  RUN_LIST_SCRIPT,
  listScript,
  manifestScript,
  parseListing,
  parseManifest,
  upperDir,
} from "../../core/src/fsdiff.ts";
import type { KernelState, Listing } from "../../core/src/fsdiff.ts";
import { BAIT_DIR, BAIT_SETUP, baitTree } from "./baitfiles.ts";
import { DISTROS, FEDORA_KEY, PACKAGES_DIR, SOURCE_DATE, type Distro } from "../../core/src/distro.ts";
import { BASE_FILES, baseSetup, UNITS_SCRIPT } from "../../core/src/guest.ts";
import type { Units } from "../../core/src/guest.ts";
import { bootMachine } from "../../core/src/boot.ts";
import { createHostNet } from "./hostnet.ts";
import { packJson, unpackJson } from "./record.ts";

export { ARCHES, Keyboard, SETTLE_MS } from "../../core/src/engine.ts";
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

/** Nix's and Debian's name for an architecture, in the names of images and packages. */
export const nixArch = (arch: Arch) => (arch === "arm64" ? "arm64" : "amd64");

/** One machine's file or directory of those a variable names, by its own store path: another machine's change leaves it. */
async function ofMachine(env: string, what: string, nix: string, name: string): Promise<string> {
  const path = join(fromShell(env, what, nix), name);
  return realpath(path).catch(() => {
    throw new Error(`no ${what} ${name} in ${env}`);
  });
}

/** The stock image a machine's own image is made from (ensureImage; images/distro.nix). */
const stockDistro = (distro: Distro, arch: Arch) => ofMachine("UNPIPE_IMAGES", "distro image", "images", `${distro}-${nixArch(arch)}.erofs`);

/** The packages the base setup installs (images/packages.nix), as a directory. */
const packagesDir = (distro: Distro, arch: Arch) => ofMachine("UNPIPE_PACKAGES", "packages", "packages", `${distro}-${nixArch(arch)}`);

/** A directory of packages as a tree to mount, read when the guest opens them. */
function packagesTree(dir: string): Record<string, () => Uint8Array> {
  const tree: Record<string, () => Uint8Array> = {};
  for (const f of readdirSync(dir)) if (/\.(deb|rpm)$/.test(f)) tree[f] = () => readFileSync(join(dir, f));
  return tree;
}


const execFileP = promisify(execFile);

function cacheDir(): string {
  return join(process.env.XDG_CACHE_HOME || join(homedir(), ".cache"), "unpipe");
}

/**
 * Our image, per distribution and architecture: the stock one with the base setup (systemd,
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
  --exclude='./var/lib/apt/lists/*' --exclude='./var/cache/apt/*' --exclude='./var/cache/libdnf5/*' --exclude='./var/tmp/*' . | zstd -q -3 -T0 -c`;
/**
 * What the setup leaves that differs from one build to the next, made the
 * same before packing: the machine ids (random; one from the image's key),
 * the shadow date (SOURCE_DATE) of the users it adds (the day it ran), logs (emptied, not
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
for f in /var/log/dpkg.log /var/log/alternatives.log; do
  if [ -f "$f" ]; then : > "$f"; fi
done
rm -f /var/cache/ldconfig/aux-cache`;
/** The image's file system: LZ4HC clusters (what crosses the network to the page, decompressed in the kernel). */
const MKFS_EROFS = ["--quiet", "-zlz4hc,12", "-C65536", "-L", "kwroot", "-T", String(SOURCE_DATE)];

async function ensureImage(distro: Distro, arch: Arch, progress: (m: string) => void): Promise<{ name: string; id: string; image: string; upper: string }> {
  const stock = await stockDistro(distro, arch);
  const packages = await packagesDir(distro, arch);
  const setup = baseSetup(distro);
  const key = keyOf(distro, arch, stock, IMAGE_FORMAT, setup, BASE_FILES, BAIT_SETUP, Object.values(baitTree()).map((b) => createHash("sha256").update(b).digest("hex")), packages, REPRODUCIBLE(""), PACK_SCRIPT, MKFS_EROFS);
  const image = join(cacheDir(), `image-${distro}-${arch}-${key}.erofs`);
  // Its id (/usr/lib/kw-image): what a report names it by.
  const id = `${IMAGE_NAME}-${distro}-${arch}-${key}`;
  const out = { name: IMAGE_NAME, id, image, upper: upperDir(IMAGE_NAME) };
  if (existsSync(image)) return out;

  progress(`preparing the ${DISTROS[distro].name} ${arch} image (once): installing systemd`);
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
  const vm = await createKernel({ ...kernel(), distro: stock, net: net.backend, memoryMiB: MEMORY_MIB, log: quiet, disks: [{ kind: "file", path: disk }] });
  try {
    await vm.mount("/run/unpipe-base", BASE_FILES, { readOnly: true });
    await vm.mount(PACKAGES_DIR, packagesTree(packages), { readOnly: true });
    await vm.mount(BAIT_DIR, baitTree(), { readOnly: true });
    const marks = `printf '%s\\n' ${IMAGE_NAME} > /usr/lib/kw-distro\nprintf '%s\\n' ${id} > /usr/lib/kw-image`;
    const r = await root(vm, `${setup}\n${BAIT_SETUP}\n${marks}\n${REPRODUCIBLE(createHash("sha256").update(id).digest("hex").slice(0, 32))}\nsync`);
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
  await prune(`image-${distro}-${arch}-`, `image-${distro}-${arch}-${key}.`);
  return out;
}

/**
 * The cached base data disk, for our image (ensureImage): the /tmp and
 * /dev/shm stand-ins, and what the image's first boot writes. Built once,
 * then only read: each run writes to an in-memory overlay over it.
 */
async function ensureBase(distro: Distro, arch: Arch, progress: (m: string) => void) {
  const { image, id: imageId, upper } = await ensureImage(distro, arch, progress);
  const key = keyOf(arch, image, BASE_FORMAT, manifestScript(upper), listScript(upper), DATA_TMP, DATA_SHM);
  const img = join(cacheDir(), `base-${distro}-${arch}-${key}.img`);
  // The sha256 of every file the base setup wrote (fsdiff.ts MANIFEST_SCRIPT).
  // And its listing: what boot changes before a script runs is hashed again then.
  const manifest = `${img}.sha256`;
  const listing = `${img}.list`;
  const load = async () => ({
    arch,
    distro,
    image,
    imageId,
    // The distro by its sha256, which a snapshot records in place of the
    // file's stamp: the saved machine restores from any copy (the page's, over HTTP).
    distroSpec: { kind: "file" as const, path: image, sha256: createHash("sha256").update(await readFile(image)).digest("hex") },
    upper,
    img,
    hashes: parseManifest(await readFile(manifest, "utf8")),
    listing: parseListing(await readFile(listing, "utf8"), upper, ["U"]),
  });
  if ((await stat(img).catch(() => null)) && (await stat(manifest).catch(() => null)) && (await stat(listing).catch(() => null))) return load();

  progress(`preparing the ${DISTROS[distro].name} ${arch} base disk (once)`);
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
  const vm = await createKernel({ ...kernel(), distro: image, net: net.backend, memoryMiB: MEMORY_MIB, log: quiet, disks: [{ kind: "file", path: tmp }] });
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
  await prune(`base-${distro}-${arch}-`, `base-${distro}-${arch}-${key}.`);
  await prune(`machine-${distro}-${arch}-`, null);
  return load();
}

/** Cache files (whose names start with prefix) that `keep` no longer needs; and those of the old namings, without the architecture or the distribution. */
async function prune(prefix: string, keep: string | null): Promise<void> {
  const old = /^(base|machine)-[0-9a-f]{16}\.img|^(image|base|machine)-(x86_64|arm64)-/;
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

async function ensureTemplate(base: Base, progress: (m: string) => void, memoryMiB: number = MEMORY_MIB, cpus: number = CPUS): Promise<Template> {
  if (!(MEMORY_PRESETS as readonly number[]).includes(memoryMiB)) throw new Error(`memory must be one of ${MEMORY_PRESETS.join(", ")} MiB`);
  if (!(CPU_PRESETS as readonly number[]).includes(cpus)) throw new Error(`CPUs must be one of ${CPU_PRESETS.join(", ")}`);
  const kernelHash = createHash("sha256").update(await readFile(kernel().kernel)).digest("hex");
  const key = keyOf(base.img, kernelHash, TEMPLATE_FORMAT, TRACE_CMDLINE, memoryMiB, cpus, DATA_TMP, DATA_SHM, listScript(base.upper), RUN_LIST_SCRIPT, KERNEL_STATE_SCRIPT, UNITS_SCRIPT);
  const cached = templates.get(key);
  if (cached) return cached;
  const img = join(cacheDir(), `machine-${base.distro}-${base.arch}-${key}.img`);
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

  progress(`preparing the ${DISTROS[base.distro].name} ${base.arch} machine with ${cpus} CPU and ${memoryMiB} MiB (once)`);
  // The boot writes this copy of the base disk in place (a CoW copy where the
  // file system can); the snapshot is taken with it, and runs then resume
  // the machine over it, each with its own overlay.
  const tmp = `${img}.tmp`;
  await mkdir(cacheDir(), { recursive: true });
  await execFileP("cp", ["--sparse=always", "--reflink=auto", base.img, tmp]);
  const net = createHostNet();
  const disk: BlockDevice = await openDisk(tmp);
  try {
    const { snap, diskState, before, hashes, kBefore, uBefore, problems } = await bootMachine({
      boot: { ...kernel(), distro: base.distroSpec },
      disk,
      net: net.backend,
      memoryMiB,
      cpus,
      base,
    });
    await rename(tmp, img);
    const stamp = await diskStamp(img);
    const t: Template = { img, snap, stamp, diskState, before, hashes, kBefore, uBefore, problems };
    await writeFile(`${stateFile}.tmp`, packJson({ stamp, diskState, before, hashes, kBefore, uBefore, problems }));
    await writeFile(`${file}.tmp`, snap);
    await rename(`${stateFile}.tmp`, stateFile);
    await rename(`${file}.tmp`, file);
    await prune(`machine-${base.distro}-${base.arch}-`, `machine-${base.distro}-${base.arch}-${key}.`);
    templates.set(key, t);
    return t;
  } finally {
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


/** One package of images/packages-DISTRO-ARCH.json. */
export interface Package {
  name: string;
  url: string;
  sha256: string;
  size: number;
}

/** apt's archives as they were at a moment, with their suites. */
const SNAPSHOTS: Partial<Record<Distro, (at: string) => [url: string, suites: string[], components: string][]>> = {
  debian: (at) => [
    [`http://snapshot.debian.org/archive/debian/${at}/`, ["trixie", "trixie-updates"], "main"],
    [`http://snapshot.debian.org/archive/debian-security/${at}/`, ["trixie-security"], "main"],
  ],
  ubuntu: (at) => [[`http://snapshot.ubuntu.com/ubuntu/${at}/`, ["resolute", "resolute-updates", "resolute-security"], "main universe"]],
};

/** Fedora's release and every update since (its own archive of them: mirrors keep only the last), and where each has a package. */
const fedoraRepos = (basearch: string): { url: string; at: (file: string) => string }[] => [
  { url: `https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Everything/${basearch}/os/`, at: (f) => `Packages/${f[0].toLowerCase()}/${encodeURIComponent(f)}` },
  { url: `https://fedoraproject-updates-archive.fedoraproject.org/fedora/45/${basearch}/`, at: encodeURIComponent },
];

/**
 * The packages a distribution's list (distro.ts) needs on the stock image,
 * and what they need: its own package manager resolves them in the guest,
 * with the network. Debian's and Ubuntu's from their archives as they were at
 * `snapshot` (YYYYMMDDTHHMMSSZ); Fedora's as they are now. What
 * images/packages-DISTRO-ARCH.json holds (packages/dev/src/lock-packages.ts).
 */
export async function lockPackages(distro: Distro, arch: Arch, snapshot: string): Promise<Package[]> {
  const stock = await stockDistro(distro, arch);
  const disk = join(cacheDir(), `lock-${distro}-${arch}.disk.tmp`);
  await mkdir(cacheDir(), { recursive: true });
  await rm(disk, { force: true });
  const probe = await createKernel({ ...kernel(), log: quiet });
  const template = bundledBoot(probe.module).datadisk;
  probe.stop();
  if (!template) throw new Error("this unkernel build has no bundled data disk");
  await createImageFromKwsparse(disk, template);
  const net = createHostNet();
  const vm = await createKernel({ ...kernel(), distro: stock, net: net.backend, memoryMiB: MEMORY_MIB, log: quiet, disks: [{ kind: "file", path: disk }] });
  try {
    const packages = distro === "fedora" ? await resolveRpms(vm, arch) : await resolveDebs(vm, distro, SNAPSHOTS[distro]!(snapshot));
    if (!packages.length) throw new Error("no packages");
    return packages.sort((a, b) => (a.name < b.name ? -1 : 1));
  } finally {
    vm.stop();
    await vm.exited.catch(() => {});
    net.close();
    await rm(disk, { force: true });
  }
}

type Guest = Parameters<typeof root>[0];

async function resolveDebs(vm: Guest, distro: Distro, archives: [string, string[], string][]): Promise<Package[]> {
  const sources = archives.flatMap(([url, suites, components]) => suites.map((s) => `deb [check-valid-until=no] ${url} ${s} ${components}`));
  const r = await root(
    vm,
    [
      "set -e",
      "rm -f /etc/apt/sources.list.d/*",
      `printf '%s\\n' ${sources.map((l) => `'${l}'`).join(" ")} > /etc/apt/sources.list`,
      // The image has no CA certificates yet, and Ubuntu's archive answers over
      // TLS only: apt checks the archive's signature on the index, as always.
      "apt-get -qq -o Acquire::Retries=3 -o Acquire::https::Verify-Peer=false update",
      `apt-get -qq install -y --no-install-recommends --print-uris ${DISTROS[distro].packages.join(" ")}`,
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
  return uris.map((u) => {
    const base = archives.find(([url]) => u.url.startsWith(url))?.[0];
    const sha256 = base && sha.get(decodeURIComponent(u.url.slice(base.length)));
    if (!sha256) throw new Error(`no sha256 in apt's index for ${u.url}`);
    return { name: u.name, url: u.url.replace(/^http:/, "https:"), size: u.size, sha256 };
  });
}

async function resolveRpms(vm: Guest, arch: Arch): Promise<Package[]> {
  const repos = fedoraRepos(arch === "arm64" ? "aarch64" : "x86_64");
  const dir = "/var/tmp/rpms";
  const r = await root(
    vm,
    [
      "set -e",
      ...repos.map(({ url }, i) => `printf '[r${i}]\\nname=r${i}\\nbaseurl=%s\\ngpgcheck=1\\ngpgkey=file://%s\\n' ${url} ${FEDORA_KEY} > /etc/yum.repos.d/r${i}.repo`),
      `dnf -y -q ${repos.map((_, i) => `--repo=r${i}`).join(" ")} --setopt=install_weak_deps=False install --downloadonly ${DISTROS.fedora.packages.join(" ")} >&2`,
      `mkdir -p ${dir} && find /var/cache/libdnf5 -name "*.rpm" -exec mv -t ${dir} {} +`,
      // Fedora signs each package: checked here, its sha256 from then on.
      `rpmkeys --import ${FEDORA_KEY}`,
      `cd ${dir} && rpmkeys --checksig *.rpm >&2 && sha256sum *.rpm && stat -c '%s %n' *.rpm`,
    ].join("\n"),
  );
  if (r.exitCode !== 0) throw new Error(`resolving the packages failed:\n${r.stdout}${r.stderr}`);
  const sizes = new Map([...r.stdout.matchAll(/^(\d+) (\S+\.rpm)$/gm)].map((m) => [m[2], Number(m[1])]));
  return Promise.all(
    [...r.stdout.matchAll(/^([0-9a-f]{64}) {2}(\S+\.rpm)$/gm)].map(async ([, sha256, name]) => {
      for (const repo of repos) {
        const url = repo.url + repo.at(name);
        if ((await fetch(url, { method: "HEAD" })).ok) return { name, url, size: sizes.get(name)!, sha256 };
      }
      throw new Error(`${name} is in neither archive`);
    }),
  );
}

/**
 * The saved machine for a distribution and arch, made first if needed, as the files the page
 * boots (packages/web/build.ts copies them): its disk, snapshot and baseline,
 * the distro image and our kernel.
 */
export async function machineFiles(distro: Distro, arch: Arch, progress: (m: string) => void, memoryMiB: number = MEMORY_MIB, cpus: number = CPUS) {
  const base = await ensureBase(distro, arch, progress);
  const tpl = await ensureTemplate(base, progress, memoryMiB, cpus);
  return {
    arch,
    /** The template's cache key: names the files, so a new machine is a new URL. */
    key: tpl.img.replace(/^.*-([0-9a-f]{16})\.img$/, "$1"),
    img: tpl.img,
    snap: `${tpl.img}.snap`,
    /** packJson of the baseline (tagged.ts, gzipped). */
    state: `${tpl.img}.state`,
    distro: base.image,
    imageId: base.imageId,
    distroSha256: base.distroSpec.sha256,
    upper: base.upper,
    kernel: kernel().kernel,
    /** What the page boots a machine from for other CPUs and memory (core/src/boot.ts): the base disk, its listing and hashes. */
    base: { img: base.img, listing: base.listing, hashes: base.hashes },
    cpus,
    memoryMiB,
  };
}

export async function run(opts: RunOptions & { distro: Distro }): Promise<RunResult> {
  const { progress } = opts;
  // Wall time of each phase, in order (ms).
  const timings: [string, number][] = [];
  let tMark = performance.now();
  const mark = (phase: string) => {
    const now = performance.now();
    timings.push([phase, Math.round(now - tMark)]);
    tMark = now;
  };
  const base = await ensureBase(opts.distro, opts.arch, progress);
  mark("base disk");
  const memoryMiB = opts.memoryMiB ?? MEMORY_MIB;
  const cpus = opts.cpus ?? CPUS;
  const tpl = await ensureTemplate(base, progress, memoryMiB, cpus);
  mark("template");
  const machine: Machine = {
    distro: base.distro,
    arch: base.arch,
    boot: { ...kernel(), distro: base.distroSpec },
    image: base.imageId,
    memoryMiB,
    cpus,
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
