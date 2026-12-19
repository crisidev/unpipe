// The throwaway machine. A Debian guest boots systemd (guest.ts) on a
// copy-on-write layer over a cached data disk (systemd baked in), on our
// kernel (kernel/patches), which records the syscalls of the whole machine
// into a ring the host reads (ktrace.ts): nothing in the guest can see or
// stop it. The disk's changes are then read by a second, fresh VM booted
// from the pristine image, so a script that became root cannot lie to the
// collection tools.
import { createHash, randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { bundledBoot, createImageFromKwsparse, createKernel, fetchDistro, openDisk } from "unkernel";
import type { BlockDevice, ExitResult, KernelInstance } from "unkernel";
import {
  DATA_SHM,
  DATA_TMP,
  KERNEL_STATE_SCRIPT,
  LOWER_SCRIPT,
  RUN_LIST_SCRIPT,
  diffListings,
  parseManifest,
  parseSha256sum,
  parseKernelState,
  parseListing,
  listScript,
  manifestScript,
  upperDir,
} from "./fsdiff.ts";
import type { FsDiff, KernelState, Listing, Lower, Mount } from "./fsdiff.ts";
import { BASE_FILES, BASE_SETUP, UNITS_SCRIPT, diffUnits, parseUnits } from "./guest.ts";
import type { Units } from "./guest.ts";
import { CALLS_PER_NAME, KernelTrace } from "./ktrace.ts";
import { createNet } from "./net.ts";
import type { Connection, Lookup } from "./net.ts";
import { procExe, type Trace } from "./trace.ts";

/** Bump when the base disk's setup changes, to rebuild the cached image. */
const BASE_RECIPE = "9";
const MEMORY_MIB = 2048;
const HASH_LIMIT = 64 * 1024 * 1024;
const GUEST_USER = "user";
const GUEST_HOME = "/home/user";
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
      `no unpipe kernel at ${path}: build it with \`nix build .#unkernel\` and set UNPIPE_KERNEL=result/unkernel.wasm (or copy it to dist/unkernel.wasm)`,
    );
  return { kernel: path };
}
/**
 * What the script runs on: arm64, or x86-64 (the kernel runs x86-64
 * programs itself, unkernel's x86-exp). Each has its own distro image: for
 * arm64 unkernel's Debian, for x86-64 our debianamd64 (nix/debianamd64.nix),
 * and so its own base disk.
 */
export type Arch = "arm64" | "x86_64";
export const ARCHES: readonly Arch[] = ["x86_64", "arm64"];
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

/** The bundle's own command line (the SDK's default, which cmdline replaces), with the trace ring. */
const BOOT_CMDLINE = "console=hvc0 rdinit=/init";
const TRACE_CMDLINE = `${BOOT_CMDLINE} kwtrace=16`;
const DRAIN_MS = 20;
/** pid TAB executable, for every process with one (kernel threads have none). */
const PROGRAMS_SCRIPT = `for d in /proc/[0-9]*; do e=$(readlink "$d/exe") && printf '%s\\t%s\\n' "\${d#/proc/}" "$e"; done 2>/dev/null`;
const READ_TIMEOUT_MS = 30_000;
/** The kernel's flush: up to 20 s to freeze user space (and as long for the OOM killer), then the sync. */
const FLUSH_TIMEOUT_MS = 90_000;
/** How long systemd may take to finish booting. */
const BOOT_TIMEOUT_MS = 120_000;

const quiet = () => {};

function cacheDir(): string {
  return join(process.env.XDG_CACHE_HOME || join(homedir(), ".cache"), "unpipe");
}

const shq = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;

async function root(vm: KernelInstance, cmd: string, input?: string, signal?: AbortSignal) {
  return vm.exec("sh", ["-c", cmd], { user: "root", input, signal, timeout: 600_000 });
}

/**
 * The cached base data disk: the guest's root changes (systemd installed) and
 * the /tmp and /dev/shm stand-ins. Built once (~30 s), then only read: each
 * run writes to an in-memory overlay over it.
 */
async function ensureBase(arch: Arch, progress: (m: string) => void) {
  const { image: distro, upper } = await distroOf(arch);
  const key = createHash("sha256").update(`${arch}\n${distro}\n${(await stat(distro)).mtimeMs}\n${BASE_RECIPE}`).digest("hex").slice(0, 16);
  const img = join(cacheDir(), `base-${key}.img`);
  // The sha256 of every file the base setup wrote (fsdiff.ts MANIFEST_SCRIPT).
  // And its listing: what boot changes before a script runs is hashed again then.
  const manifest = `${img}.sha256`;
  const listing = `${img}.list`;
  const load = async () => ({
    arch,
    distro,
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

  const net = createNet();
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
  return load();
}

const STOPPED = Symbol("stopped");

/** How the kernel exited, in words (unkernel: halt codes 0 power off, 1 halt, 2 restart). */
function stopReason(x: ExitResult): string {
  if (x.kind === "halt") return x.code === 2 ? "rebooted" : x.code === 1 ? "halted" : "powered off";
  if (x.kind === "panic") return "crashed (kernel panic)";
  // Only the kind: the reason is free text, some of it the guest's.
  return x.kind === "trap" ? "crashed (a trap in the emulator)" : x.kind === "fatal" ? "crashed (a fatal emulator error)" : "stopped";
}

export interface RunOptions {
  script: Uint8Array;
  shell: "sh" | "bash";
  args: string[];
  /** Kill the run after this long (the script and anything it left). */
  timeoutMs: number;
  /** What it runs on (uname -m says x86_64 or aarch64, and the packages are that architecture's). */
  arch: Arch;
  /** How long to keep watching after the script's shell exits (daemons it started). */
  graceMs: number;
  progress: (m: string) => void;
}

export interface RunResult {
  trace: Trace;
  fs: FsDiff;
  lookups: Lookup[];
  connections: Connection[];
  stdout: string;
  stderr: string;
  exitCode?: number;
  signal?: string;
  timedOut: boolean;
  /** The machine went away during the run: how (powered off, rebooted, crashed). */
  stopped?: string;
  durationMs: number;
  /** Processes still alive when unpipe stopped watching. */
  leftovers: number[];
  image: string;
  arch: Arch;
  /**
   * Runtime state the disk does not hold, read in the run VM before it
   * stopped (after the script ran: untrusted). Undefined if it could not be read.
   */
  runtime?: {
    mountsAdded: Mount[];
    tunables: { name: string; before: string; after: string }[];
    /** systemd units that appeared or changed state. */
    units: { unit: string; before: string; after: string }[];
  };
  /** Whether the recording ran to the end untampered, as far as the host can tell. */
  integrity: { complete: boolean; problems: string[] };
}

export async function run(opts: RunOptions): Promise<RunResult> {
  const { progress } = opts;
  const base = await ensureBase(opts.arch, progress);
  // The hashes the run's base-disk files are checked against (diffListings).
  const hashes = new Map(base.hashes);
  const net = createNet();

  // The run's writes land in this overlay; it outlives the VM for collection.
  const disk: BlockDevice = await openDisk(base.img, { snapshot: true });
  progress("booting the machine");
  const vm = await createKernel({ ...kernel(), cmdline: TRACE_CMDLINE, distro: base.distro, disks: [disk], net: net.backend, memoryMiB: MEMORY_MIB, log: quiet });
  const problems: string[] = [];
  // The script's shell execs with this marker as its $0: that process is
  // the trace's root.
  const marker = `unpipe-${randomBytes(8).toString("hex")}`;
  let kt: KernelTrace;
  try {
    kt = new KernelTrace(vm.kernel, marker);
  } catch (e) {
    vm.stop();
    throw e;
  }
  let drainer: ReturnType<typeof setInterval> | undefined;
  let r: Awaited<ReturnType<typeof root>> | undefined;
  let timedOut = false;
  let durationMs = 0;
  let before: Listing = new Map();
  let runAfter: Listing | undefined;
  let kBefore: KernelState | undefined;
  let kAfter: KernelState | undefined;
  let uBefore: Units | undefined;
  let uAfter: Units | undefined;
  // The machine going away on its own (the script powered it off, rebooted
  // it, or crashed the kernel): what was recorded until then still counts.
  let stopped: string | undefined;
  let stopping = false;
  void vm.exited.then(
    (x) => {
      if (!stopping) stopped = stopReason(x);
    },
    () => {},
  );
  try {
    // Let systemd finish booting, so its own start-up is not in the diff.
    const boot = await root(vm, "systemctl is-system-running --wait", undefined, AbortSignal.timeout(BOOT_TIMEOUT_MS));
    if (boot.stdout.trim() !== "running") problems.push(`systemd finished booting as "${boot.stdout.trim()}", not "running"`);
    // Before the script runs, the guest is ours: put /tmp and /dev/shm on the
    // data disk (so they can be read afterwards) and take the baseline.
    const setup = await root(vm, `mount --bind ${DATA_TMP} /tmp && mount --bind ${DATA_SHM} /dev/shm`);
    if (setup.exitCode !== 0) throw new Error(`setup failed: ${setup.stderr}`);
    before = parseListing((await root(vm, `${listScript(base.upper)}\n${RUN_LIST_SCRIPT}`)).stdout, base.upper);
    // The base disk's hashes hold for files boot left alone; those it
    // changed (ldconfig's cache, systemd's state) are hashed now, before
    // the script, while this machine is still the base's.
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
    await vm.mount("/run/unpipe", { "script.sh": opts.script }, { readOnly: true });
    kBefore = parseKernelState((await root(vm, KERNEL_STATE_SCRIPT)).stdout);
    uBefore = parseUnits((await root(vm, UNITS_SCRIPT)).stdout);
    net.reset();

    const env = [
      `HOME=${GUEST_HOME}`,
      `USER=${GUEST_USER}`,
      `LOGNAME=${GUEST_USER}`,
      `SHELL=/bin/bash`,
      `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`,
      `TERM=dumb`,
      `LANG=C.UTF-8`,
    ];
    // The marker is $0 of a shell that execs on, so the script never sees it.
    const cmd =
      `cd ${GUEST_HOME} && exec /bin/sh -c ${shq(
        `exec setpriv --reuid=${GUEST_USER} --regid=${GUEST_USER} --init-groups -- env -i ${env.map(shq).join(" ")} ` +
          `${opts.shell} -s -- "$@" < /run/unpipe/script.sh`,
      )} ${marker} ${opts.args.map(shq).join(" ")}`;

    progress("running the script");
    const t0 = Date.now();
    // What runs already (systemd, journald), while the guest is still ours.
    const ps = await root(vm, PROGRAMS_SCRIPT);
    kt.seed(new Map(ps.stdout.split("\n").flatMap((l) => {
      const [pid, exe] = l.split("\t");
      return pid && exe ? [[Number(pid), exe] as [number, string]] : [];
    })));
    kt.enable(true);
    drainer = setInterval(() => kt.drain(), DRAIN_MS);
    const ac = new AbortController();
    const timer = setTimeout(() => {
      timedOut = true;
      ac.abort();
    }, opts.timeoutMs);
    r = await root(vm, cmd, undefined, ac.signal).catch(async (e: unknown) => {
      if (!timedOut) {
        // Did the machine go? Its exit may settle a moment after the command fails.
        await Promise.race([vm.exited.catch(() => {}), new Promise((ok) => setTimeout(ok, 2000))]);
        if (!stopped) throw e;
      }
      return { stdout: "", stderr: "", exitCode: null, signal: null } as unknown as Awaited<ReturnType<typeof root>>;
    });
    clearTimeout(timer);
    durationMs = Date.now() - t0;
    // Daemons it started go on: keep recording for the grace period.
    if (!timedOut && !stopped) await new Promise((ok) => setTimeout(ok, opts.graceMs));
    clearInterval(drainer);
    kt.drain();
    kt.enable(false);
    kt.drain();
    kt.finish();
    if (stopped) {
      // Nothing left to read or flush: the disk holds what reached it.
      problems.push(`the machine ${stopped} during the run: what had not reached its disk is missing, and /run, the mounts and kernel settings could not be read`);
      throw STOPPED;
    }

    // What the disk will not hold: /run (a tmpfs), the mount table and kernel
    // settings. Only the run VM can read them, after the script: untrusted.
    const quick = AbortSignal.timeout(READ_TIMEOUT_MS);
    const runList = await root(vm, RUN_LIST_SCRIPT, undefined, quick).catch(() => null);
    const kState = await root(vm, KERNEL_STATE_SCRIPT, undefined, quick).catch(() => null);
    const units = await root(vm, UNITS_SCRIPT, undefined, quick).catch(() => null);
    if (units?.exitCode === 0) uAfter = parseUnits(units.stdout);
    if (runList) runAfter = parseListing(runList.stdout, base.upper, ["R"]);
    if (kState?.exitCode === 0) kAfter = parseKernelState(kState.stdout);
    else problems.push("could not read /run and kernel settings after the script");

    // Flush the guest's page cache to the disk, by the kernel: it freezes
    // every user task first, so the disk then holds all the guest wrote and
    // nothing is written after (a sync the guest runs, the script can fake).
    const flushed = await kt.flush(FLUSH_TIMEOUT_MS);
    if (flushed === "partial") problems.push("a process would not stop before the disk was flushed: changes it made after may be missing");
    else if (flushed === "timeout") problems.push("the disk could not be flushed before collection: recent changes may be missing");
  } catch (e) {
    if (e !== STOPPED) throw e;
  } finally {
    if (drainer) clearInterval(drainer);
    // Stop the machine: nothing the script started survives into collection.
    stopping = true;
    vm.stop();
    await vm.exited.catch(() => {});
  }

  if (!r) throw new Error("the script did not run");
  progress("collecting changes from a clean machine");
  // No trace ring here: this machine only reads the disk.
  const cmdline = `${BOOT_CMDLINE} kw.root=initramfs`;
  const fx = await createKernel({ ...kernel(), distro: base.distro, disks: [disk], memoryMiB: MEMORY_MIB, log: quiet, cmdline });
  let fs: FsDiff;
  try {
    // kw.root=initramfs: this VM's root is the plain image; the run's disk is
    // only mounted at /data, and listed with this VM's own (pristine) tools.
    const after = parseListing((await root(fx, listScript(base.upper))).stdout, base.upper);
    // The run VM's /run listing adds what the disk cannot hold; it never
    // replaces what this machine read.
    if (runAfter) {
      for (const [path, e] of runAfter) if (!after.get(path)?.trusted) after.set(path, e);
    } else {
      // No /run listing after the script (the machine went, or would not
      // answer): /run is unknown, not deleted.
      for (const [path, e] of before) if (!e.trusted) before.delete(path);
    }
    fs = await diffListings(before, after, async (paths) => {
      const out = (await fx.exec("bash", ["-c", LOWER_SCRIPT], { user: "root", input: paths.map((p) => p + "\0").join(""), timeout: 600_000 })).stdout.split("\n");
      return paths.map((_, i): Lower => {
        const [flag, size, mtime] = (out[i] ?? "0").split("\t");
        return flag === "1" ? { size: Number(size), mtime } : null;
      });
    }, {
      hashes,
      // This machine's own sha256sum, on the run's disk.
      hash: async (srcs) => parseSha256sum((await root(fx, "xargs -0 -r sha256sum --zero --", srcs.join("\0"))).stdout),
    });
    // Only what the clean VM can read; /run died with the run VM.
    const hashable = [...fs.created, ...fs.modified].filter((c) => c.trusted && c.type === "f" && c.size <= HASH_LIMIT);
    if (hashable.length) {
      // --zero: NUL-terminated output lines, so names with newlines stay whole.
      const bySrc = parseSha256sum((await root(fx, "xargs -0 -r sha256sum --zero --", hashable.map((c) => c.src).join("\0"))).stdout);
      for (const c of hashable) c.sha256 ??= bySrc.get(c.src);
    }
  } finally {
    fx.stop();
    net.close();
  }

  const trace = kt.trace;
  const rootProc = trace.root !== undefined ? trace.procs.get(trace.root) : undefined;
  // The kernel records everything, out of the guest's reach: what can go
  // wrong is a full ring, or a script that never started.
  const leftovers = kt.alive();
  if (!rootProc) problems.push("the trace recorded nothing");
  if (kt.lost) problems.push(`the kernel dropped ${kt.lost} trace records (its ring was full)`);
  // The kernel runs 32-bit x86 code too (i386 programs, and int 0x80 from
  // x86-64 ones), but does not decode its calls: it only counts them.
  const ia32 = new Map<string, number>(); // program → calls
  for (const [key, n] of kt.ia32) {
    const exe = procExe(trace, key) ?? "?";
    ia32.set(exe, (ia32.get(exe) ?? 0) + n);
  }
  for (const p of trace.procs.values()) for (const e of p.execs) if (e.isa === "i386" && !ia32.has(e.path)) ia32.set(e.path, 0);
  if (ia32.size)
    problems.push(
      `32-bit x86 code ran (an i386 program, or int 0x80 from an x86-64 one), whose calls the trace does not record (only the disk shows what they changed): ${[...ia32].slice(0, 5).map(([exe, n]) => (n ? `${exe} (${n} call${n === 1 ? "" : "s"})` : exe)).join(", ")}`,
    );
  if (kt.truncated) problems.push(`${kt.truncated} trace records were cut short (a path or argv too long to record whole)`);
  if (kt.unresolved) problems.push(`${kt.unresolved} file changes were recorded without a path`);
  if (kt.callsDropped) problems.push(`${kt.callsDropped} recorded calls were not kept (a flood of one call past ${CALLS_PER_NAME} of its kind)`);

  return {
    trace,
    fs,
    lookups: [...net.lookups],
    connections: [...net.connections],
    stdout: r.stdout,
    stderr: r.stderr,
    exitCode: rootProc?.exit?.code,
    signal: rootProc?.exit?.signal,
    timedOut,
    stopped,
    durationMs,
    leftovers,
    image: vm.distro?.image ?? base.distro,
    arch: base.arch,
    runtime: kBefore && kAfter ? { ...diffKernelState(kBefore, kAfter), units: uBefore && uAfter ? diffUnits(uBefore, uAfter) : [] } : undefined,
    integrity: { complete: problems.length === 0, problems },
  };
}

function diffKernelState(before: KernelState, after: KernelState): Omit<NonNullable<RunResult["runtime"]>, "units"> {
  const key = (m: Mount) => `${m.fstype} ${m.point}`;
  const had = new Set(before.mounts.map(key));
  const tunables: { name: string; before: string; after: string }[] = [];
  for (const name of new Set([...before.tunables.keys(), ...after.tunables.keys()])) {
    const b = before.tunables.get(name) ?? "";
    const a = after.tunables.get(name) ?? "";
    if (a !== b) tunables.push({ name, before: b, after: a });
  }
  return { mountsAdded: after.mounts.filter((m) => !had.has(key(m))), tunables };
}
