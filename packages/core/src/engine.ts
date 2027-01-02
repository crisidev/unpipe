// A run, on a saved machine: the script traced in a VM resumed from the
// machine (Machine), then the run's disk read by a clean VM. This part runs
// wherever the unkernel SDK does: the CLI (vm.ts) gives it a machine from its
// cache and the host's network, the page one from the server and Wisp.
import type { BlockDevice, CreateKernelOptions, DiskSnapshotState, ExitResult, KernelInstance, NetBackend, Pty } from "unkernel";
import { CowDisk, createKernel, decodeSnapshot } from "unkernel";
import {
  KERNEL_STATE_SCRIPT,
  LOWER_SCRIPT,
  RUN_LIST_SCRIPT,
  diffListings,
  HIDDEN_SCRIPT,
  hiddenDeletions,
  listScript,
  markOpaque,
  newlyOpaque,
  opaqueScript,
  lowerInput,
  parseKernelState,
  parseListing,
  parseLower,
  parseSha256sum,
} from "./fsdiff.ts";
import type { FsDiff, KernelState, Listing, Mount } from "./fsdiff.ts";
import { UNITS_SCRIPT, diffUnits, failing, parseUnits, pickLogLines, unitLogScript } from "./guest.ts";
import type { Units } from "./guest.ts";
import { CALLS_PER_NAME, KernelTrace, unshared, type Sample } from "./ktrace.ts";
import type { Connection, Lookup } from "./net.ts";
import { procExe, type Trace } from "./trace.ts";
import type { Distro } from "./distro.ts";

export const MEMORY_MIB = 2048;
/**
 * The memory a reader can choose (MiB), MEMORY_MIB the default: a snapshot
 * keeps the memory it was taken with, so each is a saved machine of its own
 * (vm.ts ensureTemplate, packages/web/build.ts).
 */
export const MEMORY_PRESETS = [1024, 2048, 4096] as const;
export const CPUS = 2;
/**
 * The CPUs a reader can choose, CPUS the default: a snapshot keeps its CPU
 * count too (the SDK refuses a restore with another), so each count and
 * memory is a saved machine. The SMP kernel runs them all.
 */
export const CPU_PRESETS = [1, 2, 4] as const;
const HASH_LIMIT = 64 * 1024 * 1024;
const GUEST_USER = "user";
const GUEST_HOME = "/home/user";

/**
 * What the script runs on: arm64, or x86-64 (the kernel runs x86-64
 * programs itself, unkernel's x86 front end). Each distribution (distro.ts) has
 * its own image for each, and so its own base disk.
 */
export type Arch = "arm64" | "x86_64";
export const ARCHES: readonly Arch[] = ["x86_64", "arm64"];
/** A machine's name: its distribution and architecture. */
export type MachineId = `${Distro}-${Arch}`;

/**
 * The bundle's own command line (the SDK's default, which cmdline replaces),
 * with the trace ring, and no IPv6 address on any interface: the guest's
 * network is IPv4, and a program that finds an address would wait for IPv6
 * answers that never come. IPv6 sockets still work, so a connect() to such
 * an address fails at once with the address in the trace.
 */
export const BOOT_CMDLINE = "console=hvc0 rdinit=/init";
export const TRACE_CMDLINE = `${BOOT_CMDLINE} kwtrace=16 ipv6.disable_ipv6=1`;
const DRAIN_MS = 20;
/** pid TAB executable, for every process with one (kernel threads have none). */
const PROGRAMS_SCRIPT = `for d in /proc/[0-9]*; do e=$(readlink "$d/exe") && printf '%s\\t%s\\n' "\${d#/proc/}" "$e"; done 2>/dev/null`;
const READ_TIMEOUT_MS = 30_000;
/** The kernel's flush: up to 20 s to freeze user space (and as long for the OOM killer), then the sync. */
const FLUSH_TIMEOUT_MS = 90_000;
/** The kernel's thaw of a kept machine: a look every 50 ms, then at once. */
const THAW_TIMEOUT_MS = 10_000;

export const quiet = () => {};

/** n random bytes, in hex. */
const hex = (n: number) => [...crypto.getRandomValues(new Uint8Array(n))].map((b) => b.toString(16).padStart(2, "0")).join("");

export const shq = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;

export async function root(vm: KernelInstance, cmd: string, input?: string, signal?: AbortSignal) {
  return vm.exec("sh", ["-c", cmd], { user: "root", input, signal, timeout: 600_000 });
}

/**
 * What a run starts from: a booted machine, saved (the snapshot and the
 * state of its disk in it), with the baseline read before any script.
 */
export interface Machine {
  distro: Distro;
  arch: Arch;
  /** What createKernel boots: our kernel bundle and the distro image (paths on Node, URLs in a page). */
  boot: Pick<CreateKernelOptions, "kernel" | "distro">;
  /** The distro image's name, for the report when the SDK does not say. */
  image: string;
  /** Its memory (MiB), as the snapshot was taken (MEMORY_PRESETS). */
  memoryMiB: number;
  /** Its CPUs, as the snapshot was taken (CPU_PRESETS). */
  cpus: number;
  /** Where the distro's upper layer is, on the data disk (fsdiff.ts upperDir). */
  upper: string;
  /** encodeSnapshot() of the machine. */
  snap: Uint8Array;
  /** Its disk's state in the snapshot (machineDisk). */
  diskState: DiskSnapshotState;
  /** A fresh in-memory overlay over the machine's disk. */
  openDisk(): Promise<BlockDevice>;
  /** The baseline: the listing, the hashes of the base disk's files, kernel settings, units. */
  before: Listing;
  hashes: Map<string, string>;
  kBefore: KernelState;
  uBefore: Units;
  /** What went wrong when the machine was made, for every run's integrity. */
  problems: string[];
}

/** The host's side of the guest's network, and what it saw. */
export interface NetLog {
  backend: NetBackend;
  /** Forget what was seen so far (the baseline's own traffic). */
  reset(): void;
  lookups: Iterable<Lookup>;
  connections: Iterable<Connection>;
  /** TCP and UDP payload bytes received and sent since the last reset. */
  bytes?: { rx: number; tx: number };
}

/** The host's own counters at a sample (cumulative bytes): disk reads and writes, and the guest's network. */
export interface HostCounters {
  read: number;
  write: number;
  rx: number;
  tx: number;
}

/**
 * The run's disk: an overlay over the machine's disk. The SDK restores a
 * machine only onto the disk object it was saved with, so the overlay shows
 * the saved disk's state: it reads the very same bytes (the machine's disk
 * is never written after the save; the CLI checks it by its stamp).
 */
async function machineDisk(machine: Machine): Promise<BlockDevice> {
  const cow = await machine.openDisk();
  return new Proxy(cow, {
    get: (t, k) => {
      if (k === "snapshotState") return () => machine.diskState;
      const v = Reflect.get(t, k, t);
      return typeof v === "function" ? v.bind(t) : v;
    },
  });
}

const STOPPED = Symbol("stopped");

/** RunOptions.settleMs's default. */
export const SETTLE_MS = 2000;

/**
 * Grace: until it ends, or until for settleMs nothing made during the run is
 * alive and nothing new was made (a process that came and went between two
 * looks counts too). It is a window to watch daemons, not a bound on what
 * runs later: a timer or job set for after it is reported as what the script
 * left behind (units, /run, the disk), whatever the window's length.
 */
async function settle(kt: KernelTrace, graceMs: number, settleMs: number): Promise<void> {
  const end = Date.now() + graceMs;
  if (settleMs <= 0) return void (await new Promise((ok) => setTimeout(ok, graceMs)));
  let quietSince: number | undefined;
  let made = kt.born().made;
  while (Date.now() < end) {
    await new Promise((ok) => setTimeout(ok, Math.min(100, end - Date.now())));
    const now = kt.born();
    if (now.alive > 0 || now.made !== made) quietSince = undefined;
    else if ((quietSince ??= Date.now()) + settleMs <= Date.now()) return;
    made = now.made;
  }
}

/** How the kernel exited, in words (unkernel: halt codes 0 power off, 1 halt, 2 restart). */
function stopReason(x: ExitResult): string {
  if (x.kind === "halt") return x.code === 2 ? "rebooted" : x.code === 1 ? "halted" : "powered off";
  if (x.kind === "panic") return "crashed (kernel panic)";
  // Only the kind: the reason is free text, some of it the guest's.
  return x.kind === "trap" ? "crashed (a trap in the emulator)" : x.kind === "fatal" ? "crashed (a fatal emulator error)" : "stopped";
}

export interface RunOptions {
  script: Uint8Array;
  /** The machine's memory (MiB), one of MEMORY_PRESETS (Node: which saved machine; default MEMORY_MIB). */
  memoryMiB?: number;
  /** Its CPUs, one of CPU_PRESETS (Node: which saved machine; default CPUS). */
  cpus?: number;
  shell: "sh" | "bash";
  args: string[];
  /** Kill the run after this long (the script and anything it left). */
  timeoutMs: number;
  /** What it runs on (uname -m says x86_64 or aarch64, and the packages are that architecture's). */
  arch: Arch;
  /** How long to keep watching after the script's shell exits (daemons it started). */
  graceMs: number;
  /**
   * End grace sooner, once nothing made during the run has been alive (and
   * nothing new made) for this long; 0 always watches the whole grace.
   * Default SETTLE_MS.
   */
  settleMs?: number;
  progress: (m: string) => void;
  /**
   * Each of the kernel's samples (CPU, memory, processes) as it is read,
   * with the host's own counters at that moment (disk and network bytes).
   */
  onSample?: (s: Sample, host: HostCounters) => void;
  /**
   * What the script prints, as it prints it (decoded as UTF-8; a chunk is
   * not a line). Only a view for whoever watches: the result holds the same
   * stdout and stderr with or without it.
   */
  onOutput?: (stream: "stdout" | "stderr", text: string) => void;
  /**
   * With onOutput: the script prints to a terminal of this size, as under
   * `curl … | sh` typed at one (openTerminal). Its stdout and stderr are
   * then one stream, in the exact order written (a terminal cannot tell them
   * apart either): onOutput gets it as "stdout", escape sequences and all,
   * and the result holds it as stdout, with tty set.
   */
  terminal?: { cols: number; rows: number };
  /**
   * With terminal: what a person types into it (Keyboard.type), as at
   * their own terminal: the line discipline echoes it and hands it to
   * whichever of the script's programs reads /dev/tty.
   */
  keyboard?: Keyboard;
  /**
   * With terminal: called once, when one of the run's programs first opens
   * the terminal to read (/dev/tty, or its /dev/pts/N): it may wait for a
   * person to type.
   */
  onAsk?: () => void;
  /**
   * Called once the run's result is ready, with its machine, when it can be
   * kept: not when the script stopped it, or it would not hold still for its
   * disk to be read. Without this, the machine stops with the run.
   */
  keep?: (m: KeptMachine) => void;
  /** How the script's shell ended, as soon as it has (before grace and collection). */
  onExit?: (end: ScriptEnd) => void;
}

/**
 * The run's own machine once its report is made (RunOptions.keep): as the
 * script left it, with what it left running, stopped still until a shell is
 * opened. Nothing in it is recorded any more, and nothing done in it changes
 * the report. It holds the run's memory: stop() it when it is not wanted.
 */
export interface KeptMachine {
  /** A login shell as the script's user, on a terminal of this size; the first one lets the machine go on. */
  shell(size: { cols: number; rows: number }): Promise<Pty>;
  /** How it ended, once it has: stop(), or by itself (powered off, crashed). */
  ended: Promise<void>;
  stop(): Promise<void>;
}

function keptMachine(vm: KernelInstance, kt: KernelTrace): KeptMachine {
  let awake: Promise<void> | undefined;
  const ended = vm.exited.then(
    () => {},
    () => {},
  );
  return {
    ended,
    async shell(size) {
      await (awake ??= kt.thaw(THAW_TIMEOUT_MS));
      return vm.spawn("/bin/bash", ["-l"], { user: GUEST_USER, cwd: GUEST_HOME, ...clampSize(size), term: TERM_NAME, timeout: 30_000 });
    },
    async stop() {
      vm.stop();
      await ended;
    },
  };
}

/**
 * What a person types into a run's terminal (RunOptions.keyboard). Typing
 * goes nowhere while no terminal is open: before the run, after it, or on
 * a run without one.
 */
export class Keyboard {
  #sink: ((data: string) => void) | undefined;
  /** Bytes typed into a run's terminal so far (UTF-8). */
  typed = 0;
  /** Type `data` into the terminal: keys as a terminal sends them ("\r" for Enter, "\x03" for Ctrl-C). */
  type(data: string): void {
    if (!this.#sink || !data) return;
    this.typed += new TextEncoder().encode(data).length;
    this.#sink(data);
  }
  /** The engine's: where typing goes, or undefined for nowhere. */
  connect(sink: ((data: string) => void) | undefined): void {
    this.#sink = sink;
  }
}

/** RunOptions.onExit: the shell's exit status or signal number, as the guest gave them. */
export interface ScriptEnd {
  exitCode: number | null;
  signal: number | null;
  timedOut: boolean;
  /** The machine went away (RunResult.stopped). */
  stopped?: string;
  durationMs: number;
}

export interface RunResult {
  trace: Trace;
  fs: FsDiff;
  lookups: Lookup[];
  connections: Connection[];
  stdout: string;
  stderr: string;
  /** The script printed to a terminal (RunOptions.terminal): stdout is its transcript, stderr empty. */
  tty?: boolean;
  /**
   * On a terminal: whether one of its programs opened it to read (it may
   * have asked a person something), and how many bytes were typed into it.
   */
  input?: { asked: boolean; typed: number };
  exitCode?: number;
  signal?: string;
  timedOut: boolean;
  /** The machine went away during the run: how (powered off, rebooted, crashed). */
  stopped?: string;
  durationMs: number;
  /** Processes still alive when unpipe stopped watching. */
  leftovers: number[];
  /** The kernel's samples while it recorded (ktrace.ts Sample): absent in older recordings. */
  samples?: Sample[];
  /** TCP and UDP payload bytes the guest received and sent while the script ran: absent in older recordings. */
  netBytes?: { rx: number; tx: number };
  image: string;
  /** Absent in recordings from before there was a choice (Debian). */
  distro?: Distro;
  arch: Arch;
  /** The machine's memory (MiB) and CPUs (absent in recordings from before presets). */
  memoryMiB?: number;
  cpus?: number;
  /** Wall time of each phase of the run, in order (ms). */
  timings?: [string, number][];
  /**
   * Runtime state the disk does not hold, read in the run VM before it
   * stopped (after the script ran: untrusted). Undefined if it could not be read.
   */
  runtime?: {
    mountsAdded: Mount[];
    tunables: { name: string; before: string; after: string }[];
    /** systemd units that appeared or changed state. */
    units: { unit: string; before: string; after: string }[];
    /** The journal's last error lines of each unit left failing or restarting (guest.ts failing). */
    logs?: { unit: string; lines: string[] }[];
  };
  /** Whether the recording ran to the end untampered, as far as the host can tell. */
  integrity: { complete: boolean; problems: string[] };
}

/** A run of opts.script on the machine, with net as its network; mark(phase) as each phase ends. */
export async function runOn(machine: Machine, net: NetLog, opts: RunOptions, mark: (phase: string) => void): Promise<RunResult> {
  const { progress } = opts;
  const tpl = machine;
  {
    // The run's writes land in this overlay; it outlives the VM for collection.
    const disk = await machineDisk(machine);
    progress("starting the machine");
    const vm = await createKernel({
      ...machine.boot,
      disks: [disk],
      net: net.backend,
      memoryMiB: machine.memoryMiB,
      cpus: machine.cpus,
      log: quiet,
      restore: decodeSnapshot(tpl.snap),
    });
    mark("restore");
    const problems: string[] = [...tpl.problems];
    const w = await watch(vm, net, machine.upper, tpl.uBefore, opts, mark, problems);
    if (!w.r) throw new Error("the script did not run");

    // Every run resumes the same saved machine; the kernel steps its clock
    // and reseeds its RNG on the restore, so no two runs share either.
    const before = new Map(tpl.before);
    if (w.runAfter === undefined) {
      // No /run listing after the script (the machine went, or would not
      // answer): /run is unknown, not deleted.
      for (const [path, e] of before) if (!e.trusted) before.delete(path);
    }
    progress("collecting changes from a clean machine");
    // The hashes the run's base-disk files are checked against (diffListings).
    const read = (from: BlockDevice) => collect(machine, from, before, w.runAfter, new Map(tpl.hashes), mark, problems);
    let { kept } = w;
    let fs: FsDiff;
    try {
      fs = await read(kept ? overlay(disk) : disk);
    } catch (e) {
      if (!kept) throw e;
      // Two machines at once may be too much for this browser: the report comes first.
      await kept.stop();
      kept = undefined;
      fs = await read(disk);
    }

    const { kt } = w;
    const trace = kt.trace;
    const rootProc = trace.root !== undefined ? trace.procs.get(trace.root) : undefined;
    problems.push(...traceProblems(kt));
    // The script's own mount is ours, not the script's.
    const kBefore = { ...tpl.kBefore, mounts: [...tpl.kBefore.mounts, { point: "/run/unpipe", fstype: "9p" }] };
    const result: RunResult = {
      trace,
      fs,
      lookups: [...net.lookups],
      connections: [...net.connections],
      stdout: w.r.stdout,
      stderr: w.r.stderr,
      tty: w.tty || undefined,
      input: w.tty ? { asked: kt.asked, typed: w.typed } : undefined,
      exitCode: rootProc?.exit?.code,
      signal: rootProc?.exit?.signal,
      timedOut: w.timedOut,
      stopped: w.stopped,
      durationMs: w.durationMs,
      leftovers: kt.alive(),
      samples: kt.samples,
      netBytes: net.bytes ? { ...net.bytes } : undefined,
      image: vm.distro?.image ?? machine.image,
      distro: machine.distro,
      arch: machine.arch,
      memoryMiB: machine.memoryMiB,
      cpus: machine.cpus,
      runtime: w.kAfter ? { ...diffKernelState(kBefore, w.kAfter), units: w.uAfter ? diffUnits(tpl.uBefore, w.uAfter) : [], logs: w.logs } : undefined,
      integrity: { complete: problems.length === 0, problems },
    };
    if (kept) opts.keep!(kept);
    return result;
  }
}

/**
 * The run's disk for the clean machine to read while the run's own still
 * holds it: mounting replays the file system's journal, and that must not
 * be written under a machine that goes on later.
 */
const overlay = (disk: BlockDevice): BlockDevice =>
  new CowDisk({
    size: disk.size,
    read: async (off, len) => {
      const b = new Uint8Array(len);
      await disk.read(off, [b]);
      return b;
    },
  });

/** What TERM says on a terminal (openTerminal): what most readers' own terminals say. */
const TERM_NAME = "xterm-256color";

/**
 * The command that runs the script, as the user, under a marker $0 (the
 * trace's root). pts: its terminal (openTerminal), where its stdout and
 * stderr go. Its stdin is the script either way, as under `curl … | sh`.
 *
 * On a terminal, the script runs as a person's shell runs `curl … | sh`: in
 * a session whose controlling terminal it is (so /dev/tty opens, and asks
 * the person), as a foreground job of a shell with job control (setsid -c,
 * sh -m) that stays the session's leader. The script's shell is no
 * session leader, so its end hangs nothing up: what it leaves running goes
 * on as it would at a terminal. That shell, its wrapper and setsid run
 * before the marker: none of them is one of the run's programs. Its exit
 * status comes back through both shells; killed by a signal, they die of
 * the same one (a status above 128 is taken for a signal, as $? does).
 */
function scriptCommand(opts: RunOptions, marker: string, pts?: number): string {
  const env = [
    `HOME=${GUEST_HOME}`,
    `USER=${GUEST_USER}`,
    `LOGNAME=${GUEST_USER}`,
    `SHELL=/bin/bash`,
    `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`,
    `TERM=${pts === undefined ? "dumb" : TERM_NAME}`,
    `LANG=C.UTF-8`,
  ];
  // The marker is $0 of a shell that execs on, so the script never sees it.
  const job =
    `/bin/sh -c ${shq(
      `exec setpriv --reuid=${GUEST_USER} --regid=${GUEST_USER} --init-groups -- env -i ${env.map(shq).join(" ")} ` +
        `${opts.shell} -s -- "$@" < /run/unpipe/script.sh`,
    )} ${marker} ${opts.args.map(shq).join(" ")}`;
  if (pts === undefined) return `cd ${GUEST_HOME} && exec ${job}`;
  const tty = `/dev/pts/${pts}`;
  // Dying of the signal the job died of; a signal that cannot be raised (one the shell ignores) leaves the status.
  const reraise = `if [ "$s" -gt 128 ]; then trap - $((s - 128)) 2>/dev/null; kill -$((s - 128)) $$; fi; exit "$s"`;
  // The leader catches Ctrl-C and Ctrl-\ for itself (dash kills itself when
  // its job dies of one, before it lets the holder go); a caught signal is
  // the default again in the job, where an ignored one would stay ignored.
  // setsid runs in the foreground, not after &: what is started after & has
  // them ignored, for good.
  const leader = `trap : INT QUIT; ${job}; s=$?; : > ${releasePath(pts)}; ${reraise}`;
  return `exec <${tty} >${tty} 2>&1 && cd ${GUEST_HOME} && setsid -c /bin/sh -mc ${shq(leader)}; s=$?; ${reraise}`;
}

const clamp = (n: number, lo: number, hi: number) => Math.max(lo, Math.min(hi, Math.round(Number(n)) || lo));
const clampSize = (size: { cols: number; rows: number }) => ({ cols: clamp(size.cols, 20, 300), rows: clamp(size.rows, 5, 200) });

/** The fifo the terminal's holder waits on (openTerminal): a write lets it go. */
const releasePath = (pts: number) => `/run/unpipe-term/release-${pts}`;

type Exec = Awaited<ReturnType<typeof root>>;

/** exec()'s own limit on stdout and stderr, each. */
const MAX_OUTPUT = 64 * 1024 * 1024;

/** How long the terminal has to hand over its last output once the script's shell is gone. */
const TERMINAL_END_MS = 5000;

/**
 * The terminal a script prints to: a pty of the guest's, held open by a
 * program of ours that never reads it (a shell waiting on a fifo, which
 * the script's session leader writes once the script is done:
 * scriptCommand), so what a person types goes to the script alone. The
 * script's session takes it as its controlling terminal (scriptCommand):
 * the script's stdin is still the script, as under `curl … | sh`, and
 * /dev/tty asks the person. Suspending (Ctrl-Z) is off: no shell of theirs
 * would bring the script back. Made before the recording begins, so the
 * holder is not one of the run's programs. Undefined when the guest cannot
 * (the run then prints to pipes).
 */
async function openTerminal(vm: KernelInstance, size: { cols: number; rows: number }): Promise<Pty | undefined> {
  let term: Pty | undefined;
  try {
    // The holder makes its fifo (named after its pty) and waits on it.
    const dir = await root(vm, "mkdir -p /run/unpipe-term").catch(() => undefined);
    if (dir?.exitCode !== 0) return undefined;
    term = await vm.spawn("sh", ["-c", `f=/run/unpipe-term/release-$(basename "$(tty)") && mkfifo -m 600 "$f" && read -r x < "$f"`], {
      user: "root",
      ...clampSize(size),
      term: TERM_NAME,
      timeout: 30_000,
    });
    // The script's user owns its terminal, as a person owns theirs: it can open /dev/stdout again.
    const tty = `/dev/pts/${term.pts}`;
    const ready = await root(
      vm,
      `for i in $(seq 100); do [ -p ${releasePath(term.pts)} ] && break; sleep 0.05; done; [ -p ${releasePath(term.pts)} ] && chown ${GUEST_USER} ${tty} && stty -F ${tty} susp undef`,
    ).catch(() => undefined);
    if (ready?.exitCode === 0) return term;
  } catch {}
  await term?.close().catch(() => {});
  return undefined;
}

/**
 * root(), with what the command prints handed to onOutput as it comes. With
 * term (openTerminal), what the terminal shows is the command's stdout. It
 * settles as exec() does: the same strings, the program killed and the call
 * rejected when the signal aborts, the output passes exec()'s limit or the
 * connection is lost (the error then carries what was printed, as `output`).
 */
async function rootStreamed(vm: KernelInstance, cmd: string, signal: AbortSignal, onOutput: NonNullable<RunOptions["onOutput"]>, term?: Pty): Promise<Exec> {
  const p = await vm.spawn("sh", ["-c", cmd], { pty: false, user: "root", signal, timeout: 600_000 });
  let failure: Error | undefined;
  const fail = (e: Error) => {
    if (failure) return;
    failure = e;
    p.kill("KILL");
    // The terminal's output ends with it: nothing is left to wait for.
    void term?.close().catch(() => {});
  };
  const onAbort = () => fail(new Error("the script was aborted"));
  signal.addEventListener("abort", onAbort);
  if (signal.aborted) onAbort();
  // What it printed so far: kept when the run is cut short too (the time limit).
  const got = { stdout: "", stderr: "" };
  const take = (name: "stdout" | "stderr", text: string) => {
    if (!text) return;
    got[name] += text;
    // A watcher that throws must not end the run.
    try {
      onOutput(name, text);
    } catch {}
  };
  const collect = async (stream: ReadableStream<Uint8Array>, name: "stdout" | "stderr") => {
    const decoder = new TextDecoder();
    const reader = stream.getReader();
    let n = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (failure) continue;
      n += value.length;
      if (n > MAX_OUTPUT) fail(new Error(`${name} went over ${MAX_OUTPUT} bytes`));
      else take(name, decoder.decode(unshared(value), { stream: true }));
    }
    if (!failure) take(name, decoder.decode());
  };
  try {
    // No input: end of file at once.
    const stdin = p.stdin.getWriter().close().catch(() => {});
    // On a terminal the pipes stay empty (the command's first words send both
    // streams to it), unless the shell could not: what it says then is shown too.
    const screen = term ? collect(term.output, "stdout") : undefined;
    // A terminal that fails ends its output with an error: the run goes on without it.
    screen?.catch(() => {});
    await Promise.all([collect(p.stdout, "stdout"), collect(p.stderr, term ? "stdout" : "stderr"), stdin]);
    const end = await p.ended;
    if (term && screen) {
      // The script's shell is gone, and its session leader has let the
      // terminal's holder go: the terminal ends once it has sent what is
      // left of its output (a daemon may hold it open for ever, or the
      // leader may have been killed: then it is hung up).
      const late = setTimeout(() => void term.close().catch(() => {}), TERMINAL_END_MS);
      await screen.catch(() => {});
      clearTimeout(late);
    }
    if (failure) throw failure;
    if (end.type === "exit") return { ...got, exitCode: end.code, signal: null };
    if (end.type === "signal") return { ...got, exitCode: null, signal: end.signal };
    throw new Error("the connection to the script was lost");
  } catch (e) {
    await p.close().catch(() => {});
    // What it had printed goes with the failure: a run stopped at its time limit still reports it.
    throw Object.assign(failure ?? (e instanceof Error ? e : new Error(String(e))), { output: { ...got } });
  } finally {
    signal.removeEventListener("abort", onAbort);
  }
}

/**
 * The run VM: the script, traced, then the grace period, what only this VM
 * can read (/run, mounts, kernel settings, units) and the kernel's flush.
 * The VM is stopped on the way out, whatever happened, unless it is to be
 * kept (RunOptions.keep) and is holding still.
 */
async function watch(vm: KernelInstance, net: NetLog, upper: string, uBefore: Units, opts: RunOptions, mark: (phase: string) => void, problems: string[]) {
  const logs: { unit: string; lines: string[] }[] = [];
  const { progress } = opts;
  let kt: KernelTrace | undefined;
  let drainer: ReturnType<typeof setInterval> | undefined;
  /** The terminal the script prints to (RunOptions.terminal). */
  let term: Pty | undefined;
  /** What had been typed on the keyboard before this run (it may outlive one). */
  const typed0 = opts.keyboard?.typed ?? 0;
  let r: Exec | undefined;
  let timedOut = false;
  let durationMs = 0;
  let runAfter: Listing | undefined;
  let kAfter: KernelState | undefined;
  let uAfter: Units | undefined;
  // The machine going away on its own (the script powered it off, rebooted
  // it, or crashed the kernel): what was recorded until then still counts.
  let stopped: string | undefined;
  let stopping = false;
  let kept: KeptMachine | undefined;
  void vm.exited.then(
    (x) => {
      if (!stopping) stopped = stopReason(x);
    },
    () => {},
  );
  try {
    // The script's shell execs with this marker as its $0: that process is
    // the trace's root.
    const marker = `unpipe-${hex(8)}`;
    kt = new KernelTrace(vm.kernel, marker);
    const trace = kt;
    if (opts.onSample) {
      const onSample = opts.onSample;
      kt.onSample = (s) => {
        const st = vm.stats();
        onSample(s, { read: st.block.bytesRead, write: st.block.bytesWritten, rx: net.bytes?.rx ?? st.net?.rx ?? 0, tx: net.bytes?.tx ?? st.net?.tx ?? 0 });
      };
    }
    await vm.mount("/run/unpipe", { "script.sh": opts.script }, { readOnly: true });
    net.reset();
    mark("baseline");

    progress("running the script");
    if (opts.onOutput && opts.terminal) term = await openTerminal(vm, opts.terminal);
    if (term) {
      const t = term;
      kt.terminals = ["/dev/tty", `/dev/pts/${t.pts}`];
      kt.onAsk = opts.onAsk;
      opts.keyboard?.connect((data) => void t.write(data).catch(() => {}));
      void t.ended.catch(() => {}).finally(() => opts.keyboard?.connect(undefined));
    }
    const t0 = Date.now();
    // What runs already (systemd, journald), while the guest is still ours.
    const ps = await root(vm, PROGRAMS_SCRIPT);
    kt.seed(new Map(ps.stdout.split("\n").flatMap((l) => {
      const [pid, exe] = l.split("\t");
      return pid && exe ? [[Number(pid), exe] as [number, string]] : [];
    })));
    kt.enable(true);
    drainer = setInterval(() => trace.drain(), DRAIN_MS);
    const ac = new AbortController();
    const timer = setTimeout(() => {
      timedOut = true;
      ac.abort();
    }, opts.timeoutMs);
    const command = scriptCommand(opts, marker, term?.pts);
    // Streamed with or without a watcher: exec() would keep nothing of a run it had to kill.
    r = await rootStreamed(vm, command, ac.signal, opts.onOutput ?? quiet, term).catch(async (e: unknown) => {
      if (!timedOut) {
        // Did the machine go? Its exit may settle a moment after the command fails.
        await Promise.race([vm.exited.catch(() => {}), new Promise((ok) => setTimeout(ok, 2000))]);
        if (!stopped) throw e;
      }
      // Stopped at the time limit, or the machine went: what it printed until then is kept.
      const output = (e as { output?: { stdout: string; stderr: string } } | null)?.output;
      return { stdout: output?.stdout ?? "", stderr: output?.stderr ?? "", exitCode: null, signal: null } as unknown as Exec;
    });
    clearTimeout(timer);
    durationMs = Date.now() - t0;
    opts.onExit?.({ exitCode: r.exitCode, signal: r.signal, timedOut, stopped, durationMs });
    mark("script");
    // Daemons it started go on: keep recording for the grace period, or
    // until nothing made during the run has been alive for a while.
    if (!timedOut && !stopped) await settle(kt, opts.graceMs, opts.settleMs ?? SETTLE_MS);
    mark("grace");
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
    // The terminal's fifo and its directory are unpipe's (openTerminal): gone
    // before /run is read, unrecorded. Whatever else is in there stays, and shows.
    if (term) await root(vm, `rm -f ${releasePath(term.pts)}; rmdir /run/unpipe-term 2>/dev/null; true`, undefined, quick).catch(() => null);
    const runList = await root(vm, RUN_LIST_SCRIPT, undefined, quick).catch(() => null);
    const kState = await root(vm, KERNEL_STATE_SCRIPT, undefined, quick).catch(() => null);
    const units = await root(vm, UNITS_SCRIPT, undefined, quick).catch(() => null);
    if (units?.exitCode === 0) uAfter = parseUnits(units.stdout);
    // Why a service it started did not stay up: its journal says (a few at most).
    if (uAfter) {
      for (const { unit } of diffUnits(uBefore, uAfter).filter((u) => failing(u.after)).slice(0, 5)) {
        const script = unitLogScript(unit);
        const out = script ? await root(vm, script, undefined, quick).catch(() => null) : null;
        logs.push({ unit, lines: out ? pickLogLines(out.stdout) : [] });
      }
    }
    if (runList) runAfter = parseListing(runList.stdout, upper, ["R"]);
    if (kState?.exitCode === 0) kAfter = parseKernelState(kState.stdout);
    else problems.push("could not read /run and kernel settings after the script");
    mark("runtime state");

    // Flush the guest's page cache to the disk, by the kernel: it freezes
    // every user task first, so the disk then holds all the guest wrote and
    // nothing is written after (a sync the guest runs, the script can fake).
    const flushed = await kt.flush(FLUSH_TIMEOUT_MS);
    if (flushed === "partial") problems.push("a process would not stop before the disk was flushed: changes it made after may be missing");
    else if (flushed === "timeout") problems.push("the disk could not be flushed before collection: recent changes may be missing");
    else if (opts.keep) kept = keptMachine(vm, kt);
    mark("flush");
  } catch (e) {
    if (e !== STOPPED) throw e;
  } finally {
    if (drainer) clearInterval(drainer);
    // Stop the machine: nothing the script started survives into collection.
    // One that is kept holds still: every program in it is frozen.
    stopping = true;
    if (!kept) {
      vm.stop();
      await vm.exited.catch(() => {});
    }
    mark("stop");
  }
  return { kt: kt!, r, tty: term !== undefined, typed: (opts.keyboard?.typed ?? 0) - typed0, timedOut, stopped, durationMs, runAfter, kAfter, uAfter, logs, kept };
}

/**
 * The file diff, read by a clean VM from the run's disk: the listing, what
 * the image held, the base files' hashes, and the hashes of what changed.
 */
async function collect(machine: Machine, disk: BlockDevice, before: Listing, runAfter: Listing | undefined, hashes: Map<string, string>, mark: (phase: string) => void, problems: string[]): Promise<FsDiff> {
  // No trace ring here: this machine only reads the disk.
  const cmdline = `${BOOT_CMDLINE} kw.root=initramfs`;
  const fx = await createKernel({ ...machine.boot, disks: [disk], memoryMiB: MEMORY_MIB, log: quiet, cmdline });
  try {
    // kw.root=initramfs: this VM's root is the plain image; the run's disk is
    // only mounted at /data, and listed with this VM's own (pristine) tools.
    mark("clean boot");
    const after = parseListing((await root(fx, listScript(machine.upper))).stdout, machine.upper);
    mark("listing");
    // The run VM's /run listing adds what the disk cannot hold; it never
    // replaces what this machine read.
    if (runAfter) for (const [path, e] of runAfter) if (!after.get(path)?.trusted) after.set(path, e);
    const sha256 = async (srcs: string[]) => parseSha256sum((await root(fx, "xargs -0 -r sha256sum --zero --", srcs.join("\0"))).stdout);
    const fs = await diffListings(before, after, async (paths) => {
      const out = await fx.exec("sh", ["-c", LOWER_SCRIPT], { user: "root", input: lowerInput(paths), timeout: 600_000 });
      return parseLower(paths, out.stdout);
    }, {
      hashes,
      // This machine's own sha256sum, on the run's disk.
      hash: sha256,
    });
    // A directory of the image deleted whole and made again: what it had is
    // hidden with one opaque mark, not a whiteout each.
    if (!markOpaque(after, (await root(fx, opaqueScript(machine.upper))).stdout)) problems.push("could not read which directories hide the image's (overlayfs opaque): a deleted image directory made again may go unreported");
    const opaque = newlyOpaque(before, after);
    if (opaque.length) {
      const under = await root(fx, HIDDEN_SCRIPT, opaque.map((p) => `${p}\0`).join(""));
      const known = new Set(fs.deleted);
      fs.deleted = [...fs.deleted, ...hiddenDeletions(before, after, under.stdout).filter((p) => !known.has(p))].sort();
    }
    mark("diff");
    // Only what the clean VM can read; /run died with the run VM.
    const hashable = [...fs.created, ...fs.modified].filter((c) => c.trusted && c.type === "f" && c.size <= HASH_LIMIT);
    if (hashable.length) {
      // --zero: NUL-terminated output lines, so names with newlines stay whole.
      const bySrc = await sha256(hashable.map((c) => c.src));
      for (const c of hashable) c.sha256 ??= bySrc.get(c.src);
    }
    mark("hashes");
    return fs;
  } finally {
    fx.stop();
  }
}

/**
 * What the trace itself says it missed. The kernel records everything, out
 * of the guest's reach: what can go wrong is a full ring, a script that
 * never started, or code whose calls it only counts.
 */
function traceProblems(kt: KernelTrace): string[] {
  const problems: string[] = [];
  const trace = kt.trace;
  if (trace.root === undefined || !trace.procs.has(trace.root)) problems.push("the trace recorded nothing");
  if (kt.lost) problems.push(`the kernel dropped ${kt.lost} trace records (its ring was full)`);
  if (kt.launcherOdd.length)
    problems.push(
      `unpipe's own shells around the script (pid ${kt.launcherOdd.join(", ")}) did what they never do once it started (the script may have taken one over): they are shown with the run's programs`,
    );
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
  return problems;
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
