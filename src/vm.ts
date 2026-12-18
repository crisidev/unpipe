// The throwaway machine. A Debian guest boots systemd (guest.ts) on a
// copy-on-write layer over a cached data disk (strace and systemd baked in);
// the script runs there under strace. The
// disk's changes are then read by a second, fresh VM booted from the pristine
// image, so a script that became root cannot lie to the collection tools.
import { createHash } from "node:crypto";
import { mkdir, rename, rm, stat } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { bundledBoot, createImageFromKwsparse, createKernel, fetchDistro, openDisk } from "unkernel";
import type { BlockDevice, KernelInstance } from "unkernel";
import {
  DATA_SHM,
  DATA_TMP,
  KERNEL_STATE_SCRIPT,
  LIST_SCRIPT,
  LOWER_SCRIPT,
  RUN_LIST_SCRIPT,
  diffListings,
  parseKernelState,
  parseListing,
} from "./fsdiff.ts";
import type { FsDiff, KernelState, Listing, Lower, Mount } from "./fsdiff.ts";
import { BASE_FILES, BASE_SETUP, UNITS_SCRIPT, diffUnits, parseUnits } from "./guest.ts";
import type { Units } from "./guest.ts";
import { createNet } from "./net.ts";
import type { Connection, Lookup, NetOptions } from "./net.ts";
import { TRACED, TraceParser } from "./strace.ts";
import type { Trace } from "./strace.ts";

/** Bump when the base disk's setup changes, to rebuild the cached image. */
const BASE_RECIPE = "3";
const MEMORY_MIB = 2048;
const HASH_LIMIT = 64 * 1024 * 1024;
const GUEST_USER = "user";
const GUEST_HOME = "/home/user";
/** A kernel bundle to boot instead of the SDK's (nix build .#unkernel: result/unkernel.wasm). */
const KERNEL = process.env.UNPIPE_KERNEL ? { kernel: process.env.UNPIPE_KERNEL } : {};
const SYNC_TIMEOUT_MS = 30_000;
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
 * The cached base data disk: the guest's root changes (strace installed) and
 * the /tmp and /dev/shm stand-ins. Built once (~30 s), then only read: each
 * run writes to an in-memory overlay over it.
 */
async function ensureBase(progress: (m: string) => void) {
  const distro = await fetchDistro("debian");
  const key = createHash("sha256").update(`${distro}\n${BASE_RECIPE}`).digest("hex").slice(0, 16);
  const img = join(cacheDir(), `base-${key}.img`);
  if (await stat(img).catch(() => null)) return { distro, img };

  progress("preparing the base disk (once): installing strace and systemd");
  await mkdir(cacheDir(), { recursive: true });
  const tmp = `${img}.tmp`;
  await rm(tmp, { force: true });
  // The empty data disk template ships inside the kernel module.
  const probe = await createKernel({ ...KERNEL, log: quiet });
  const template = bundledBoot(probe.module).datadisk;
  probe.stop();
  if (!template) throw new Error("this unkernel build has no bundled data disk");
  await createImageFromKwsparse(tmp, template);

  const net = createNet({ allowAll: false, allow: ["deb.debian.org"] });
  const vm = await createKernel({ ...KERNEL, distro, net: net.backend, memoryMiB: MEMORY_MIB, log: quiet, disks: [{ kind: "file", path: tmp }] });
  await vm.mount("/run/unpipe-base", BASE_FILES, { readOnly: true });
  const r = await root(vm, `${BASE_SETUP}\ninstall -d -m 1777 ${DATA_TMP} ${DATA_SHM}\nsync`);
  if (r.exitCode !== 0) {
    vm.stop();
    throw new Error(`base setup failed:\n${r.stdout}${r.stderr}`);
  }
  await vm.exec("poweroff", [], { user: "root" }).catch(() => {});
  await vm.exited;
  net.close();
  await rename(tmp, img);
  return { distro, img };
}

export interface RunOptions {
  script: Uint8Array;
  shell: "sh" | "bash";
  args: string[];
  net: NetOptions;
  /** Kill the run after this long (the script and anything it left). */
  timeoutMs: number;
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
  durationMs: number;
  /** Processes still alive when unpipe stopped watching. */
  leftovers: number[];
  image: string;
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
  const base = await ensureBase(progress);
  const net = createNet(opts.net);
  const parser = new TraceParser(GUEST_HOME);
  let sinkDone: Promise<void> = Promise.resolve();
  const commands = {
    "unpipe-sink": (c: { stdin: ReadableStream<Uint8Array> }) => {
      sinkDone = (async () => {
        const reader = c.stdin.getReader();
        const dec = new TextDecoder();
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          parser.push(dec.decode(value, { stream: true }));
        }
        parser.push(dec.decode());
        parser.end();
      })();
      return sinkDone;
    },
  };

  // The run's writes land in this overlay; it outlives the VM for collection.
  const disk: BlockDevice = await openDisk(base.img, { snapshot: true });
  progress("booting the machine");
  const vm = await createKernel({ ...KERNEL, distro: base.distro, disks: [disk], net: net.backend, commands, memoryMiB: MEMORY_MIB, log: quiet });
  const problems: string[] = [];
  let r: Awaited<ReturnType<typeof root>> | undefined;
  let detachRequested = false;
  let timedOut = false;
  let durationMs = 0;
  let before: Listing = new Map();
  let runAfter: Listing = new Map();
  let kBefore: KernelState | undefined;
  let kAfter: KernelState | undefined;
  let uBefore: Units | undefined;
  let uAfter: Units | undefined;
  try {
    // Let systemd finish booting, so its own start-up is not in the diff.
    const boot = await root(vm, "systemctl is-system-running --wait", undefined, AbortSignal.timeout(BOOT_TIMEOUT_MS));
    if (boot.stdout.trim() !== "running") problems.push(`systemd finished booting as "${boot.stdout.trim()}", not "running"`);
    // Before the script runs, the guest is ours: put /tmp and /dev/shm on the
    // data disk (so they can be read afterwards) and take the baseline.
    const setup = await root(vm, `mount --bind ${DATA_TMP} /tmp && mount --bind ${DATA_SHM} /dev/shm`);
    if (setup.exitCode !== 0) throw new Error(`setup failed: ${setup.stderr}`);
    before = parseListing((await root(vm, `${LIST_SCRIPT}\n${RUN_LIST_SCRIPT}`)).stdout);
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
    const cmd =
      `cd ${GUEST_HOME} && exec strace -f -q -I1 -tt -y -s 1024 --seccomp-bpf -e trace=${TRACED.join(",")} ` +
      `-o '|unpipe-sink' -u ${GUEST_USER} -- env -i ${env.map(shq).join(" ")} ${opts.shell} -s -- ` +
      `${opts.args.map(shq).join(" ")} < /run/unpipe/script.sh`;

    progress("running the script");
    const t0 = Date.now();
    // SIGINT makes strace detach and exit (needs -I1: by default it blocks fatal signals).
    const detach = () => {
      detachRequested = true;
      return root(vm, "pkill -INT -x strace").catch(() => {});
    };
    parser.onRootExit = () => setTimeout(detach, opts.graceMs);
    const timer = setTimeout(() => {
      timedOut = true;
      void detach();
    }, opts.timeoutMs);
    r = await root(vm, cmd);
    clearTimeout(timer);
    await sinkDone;
    durationMs = Date.now() - t0;
    if (!detachRequested) {
      // strace ended without us asking (killed?): the script may still be
      // running, untraced. Give it the grace period to finish, so whatever it
      // does next still lands on the disk the clean machine reads.
      await new Promise((ok) => setTimeout(ok, opts.graceMs));
    }

    // What the disk will not hold: /run (a tmpfs), the mount table and kernel
    // settings. Only the run VM can read them, after the script: untrusted.
    const quick = AbortSignal.timeout(SYNC_TIMEOUT_MS);
    const runList = await root(vm, RUN_LIST_SCRIPT, undefined, quick).catch(() => null);
    const kState = await root(vm, KERNEL_STATE_SCRIPT, undefined, quick).catch(() => null);
    const units = await root(vm, UNITS_SCRIPT, undefined, quick).catch(() => null);
    if (units?.exitCode === 0) uAfter = parseUnits(units.stdout);
    if (runList) runAfter = parseListing(runList.stdout);
    if (kState?.exitCode === 0) kAfter = parseKernelState(kState.stdout);
    else problems.push("could not read /run and kernel settings after the script");

    // Flush the guest's page cache to the disk. A script that is root can
    // stop this; then the disk may lack its last changes, and we say so.
    const flushed = await root(vm, "sync", undefined, AbortSignal.timeout(SYNC_TIMEOUT_MS)).catch(() => null);
    if (!flushed || flushed.exitCode !== 0) problems.push("the disk could not be flushed before collection: recent changes may be missing");
  } finally {
    // Stop the machine: nothing the script started survives into collection.
    vm.stop();
    await vm.exited.catch(() => {});
  }

  if (!r) throw new Error("the script did not run");
  progress("collecting changes from a clean machine");
  const cmdline = `${vm.cmdline} kw.root=initramfs`;
  const fx = await createKernel({ ...KERNEL, distro: base.distro, disks: [disk], memoryMiB: MEMORY_MIB, log: quiet, cmdline });
  let fs: FsDiff;
  try {
    // kw.root=initramfs: this VM's root is the plain image; the run's disk is
    // only mounted at /data, and listed with this VM's own (pristine) tools.
    const after = parseListing((await root(fx, LIST_SCRIPT)).stdout);
    for (const [path, e] of runAfter) after.set(path, e);
    fs = await diffListings(before, after, async (paths) => {
      const out = (await fx.exec("bash", ["-c", LOWER_SCRIPT], { user: "root", input: paths.map((p) => p + "\0").join(""), timeout: 600_000 })).stdout.split("\n");
      return paths.map((_, i): Lower => {
        const [flag, size, mtime] = (out[i] ?? "0").split("\t");
        return flag === "1" ? { size: Number(size), mtime } : null;
      });
    });
    // Only what the clean VM can read; /run died with the run VM.
    const hashable = [...fs.created, ...fs.modified].filter((c) => c.trusted && c.type === "f" && c.size <= HASH_LIMIT);
    if (hashable.length) {
      // --zero: NUL-terminated output lines, so names with newlines stay whole.
      const out = (await root(fx, "xargs -0 -r sha256sum --zero --", hashable.map((c) => c.src).join("\0"))).stdout;
      const bySrc = new Map<string, string>();
      for (const rec of out.split("\0")) {
        const m = /^([0-9a-f]{64})  ([\s\S]*)$/.exec(rec);
        if (m) bySrc.set(m[2], m[1]);
      }
      for (const c of hashable) c.sha256 = bySrc.get(c.src);
    }
  } finally {
    fx.stop();
    net.close();
  }

  const rootProc = parser.trace.root !== undefined ? parser.trace.procs.get(parser.trace.root) : undefined;
  const leftovers = [...parser.trace.procs.values()].filter((p) => !p.thread && !p.exit).map((p) => p.pid);

  // The trace runs inside the guest, where a script with sudo is root: it
  // can kill or blind strace. Flag every way the recording can end early.
  if (!rootProc) problems.push("the trace recorded nothing");
  else if (!rootProc.exit && !detachRequested) problems.push("the trace stopped before the script finished");
  if (r.signal !== null && !(detachRequested && r.signal === 2)) problems.push(`strace was killed by signal ${r.signal}`);
  else if (r.exitCode !== 0 && !detachRequested && rootProc?.exit?.code === undefined) problems.push(`strace exited with status ${r.exitCode}`);
  if (!detachRequested && leftovers.length) problems.push("processes were still traced when strace exited");

  return {
    trace: parser.trace,
    fs,
    lookups: [...net.lookups],
    connections: [...net.connections],
    stdout: r.stdout,
    stderr: r.stderr,
    exitCode: rootProc?.exit?.code,
    signal: rootProc?.exit?.signal,
    timedOut,
    durationMs,
    leftovers,
    image: vm.distro?.image ?? "debian",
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
