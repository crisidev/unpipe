// Making a saved machine: boot the run machine from its base disk, let
// systemd finish, take the baseline (what a run's diff starts from), and save
// it. The build does this once per architecture for the default CPUs and
// memory (packages/dev/src/vm.ts ensureTemplate); the page does it for any
// other choice, in its worker (packages/web/src/machine.ts), and keeps it.
import type { BlockDevice, CreateKernelOptions, DiskSnapshotState, NetBackend } from "unkernel";
import { createKernel, encodeSnapshot } from "unkernel";
import { quiet, root, TRACE_CMDLINE } from "./engine.ts";
import { DATA_SHM, DATA_TMP, KERNEL_STATE_SCRIPT, listScript, markOpaque, opaqueScript, parseKernelState, parseListing, parseSha256sum, RUN_LIST_SCRIPT } from "./fsdiff.ts";
import type { KernelState, Listing } from "./fsdiff.ts";
import { parseUnits, UNITS_SCRIPT } from "./guest.ts";
import type { Units } from "./guest.ts";

/** How long systemd may take to finish booting. */
export const BOOT_TIMEOUT_MS = 120_000;

/** What a run's diff starts from, all read before any script. */
export interface Baseline {
  before: Listing;
  /** sha256 of the files: the base disk's, and again those the boot changed. */
  hashes: Map<string, string>;
  kBefore: KernelState;
  uBefore: Units;
  /** What went wrong at boot, for every run's integrity. */
  problems: string[];
}

export interface Booted extends Baseline {
  /** encodeSnapshot() of the machine. */
  snap: Uint8Array;
  /** Its disk's state in the snapshot. */
  diskState: DiskSnapshotState;
}

/** What a machine is made from: the base disk's listing and hashes (the build's, for its image). */
export interface MachineBase {
  upper: string;
  listing: Listing;
  hashes: Map<string, string>;
}

/**
 * Boot a machine on `disk` (the base disk, which the boot writes: give it
 * a copy or an overlay), take its baseline and save it. The machine is
 * stopped at the snapshot; `disk` then holds what boot wrote, which every
 * run of the snapshot must read exactly (each through its own overlay).
 */
export async function bootMachine(o: {
  boot: Pick<CreateKernelOptions, "kernel" | "distro">;
  disk: BlockDevice;
  net: NetBackend;
  memoryMiB: number;
  cpus: number;
  base: MachineBase;
}): Promise<Booted> {
  const vm = await createKernel({ ...o.boot, cmdline: TRACE_CMDLINE, disks: [o.disk], net: o.net, memoryMiB: o.memoryMiB, cpus: o.cpus, log: quiet });
  try {
    const problems: string[] = [];
    // Let systemd finish booting, so its own start-up is not in the diff.
    const boot = await root(vm, "systemctl is-system-running --wait", undefined, AbortSignal.timeout(BOOT_TIMEOUT_MS));
    if (boot.stdout.trim() !== "running") problems.push(`systemd finished booting as "${boot.stdout.trim()}", not "running"`);
    // /tmp and /dev/shm on the data disk, so they can be read afterwards.
    const setup = await root(vm, `mount --bind ${DATA_TMP} /tmp && mount --bind ${DATA_SHM} /dev/shm`);
    if (setup.exitCode !== 0) throw new Error(`setup failed: ${setup.stderr}`);
    const before = parseListing((await root(vm, `${listScript(o.base.upper)}\n${RUN_LIST_SCRIPT}`)).stdout, o.base.upper);
    // Directories already opaque here hide nothing the run deletes.
    if (!markOpaque(before, (await root(vm, opaqueScript(o.base.upper))).stdout)) problems.push("could not read which directories hide the image's (overlayfs opaque): a deleted image directory made again may go unreported");
    // The base disk's hashes hold for files boot left alone; those it
    // changed (ldconfig's cache, systemd's state) are hashed now.
    const hashes = new Map(o.base.hashes);
    const booted = [...before.values()].filter((e) => {
      if (!e.upper || e.type !== "f") return false;
      const b = o.base.listing.get(e.path);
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
        // The snapshot lists the distro too: ours is the disk with our disk's
        // identity, read now (a file disk gets its uid at its first write).
        const identity = o.disk.snapshotState?.().identity;
        diskState = s.disks.find((d) => d.identity === identity);
      },
    });
    await vm.exited.catch(() => {});
    if (!snap || !diskState) throw new Error("the machine could not be saved");
    return { snap, diskState, before, hashes, kBefore, uBefore, problems };
  } finally {
    vm.stop();
    await vm.exited.catch(() => {});
  }
}
