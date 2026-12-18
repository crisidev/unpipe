// The throwaway machine: a Debian snapshot with strace, restored per run.
import { createHash } from "node:crypto";
import { mkdir, readFile, rename, stat, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { createKernel, decodeSnapshot, encodeSnapshot, fetchDistro } from "unkernel";
import type { KernelInstance } from "unkernel";
import { LIST_SCRIPT, LOWER_SCRIPT, diffListings, parseListing } from "./fsdiff.ts";
import type { FsDiff } from "./fsdiff.ts";
import { createNet } from "./net.ts";
import type { Connection, Lookup, NetOptions } from "./net.ts";
import { TRACED, TraceParser } from "./strace.ts";
import type { Trace } from "./strace.ts";

/** Bump when the base machine's setup changes, to rebuild cached snapshots. */
const BASE_RECIPE = "1";
const MEMORY_MIB = 2048;
const HASH_LIMIT = 64 * 1024 * 1024;
const GUEST_USER = "user";
const GUEST_HOME = "/home/user";

const quiet = () => {};

function cacheDir(): string {
  return join(process.env.XDG_CACHE_HOME || join(homedir(), ".cache"), "unpipe");
}

const shq = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;

async function root(vm: KernelInstance, cmd: string, input?: string, signal?: AbortSignal) {
  return vm.exec("sh", ["-c", cmd], { user: "root", input, signal, timeout: 600_000 });
}

/** The cached base snapshot: Debian with strace installed. Built on first use (~30 s). */
async function ensureBase(progress: (m: string) => void, rebuild = false) {
  const distro = await fetchDistro("debian");
  const key = createHash("sha256").update(`${distro}\n${BASE_RECIPE}\n${MEMORY_MIB}`).digest("hex").slice(0, 16);
  const snap = join(cacheDir(), `base-${key}.snap`);
  if (!rebuild && (await stat(snap).catch(() => null))) return { distro, snap };

  progress("preparing the base machine (once): installing strace");
  await mkdir(cacheDir(), { recursive: true });
  const net = createNet({ allowAll: false, allow: ["deb.debian.org"] });
  const vm = await createKernel({ distro, net: net.backend, memoryMiB: MEMORY_MIB, log: quiet });
  const r = await root(
    vm,
    "export DEBIAN_FRONTEND=noninteractive; apt-get -qq update && apt-get -qq install -y --no-install-recommends strace && apt-get -qq clean && strace -V | head -1",
  );
  if (r.exitCode !== 0) throw new Error(`base setup failed:\n${r.stdout}${r.stderr}`);
  await vm.snapshot({
    commit: async (s) => {
      await writeFile(`${snap}.tmp`, encodeSnapshot(s));
      await rename(`${snap}.tmp`, snap);
    },
  });
  await vm.exited;
  net.close();
  return { distro, snap };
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
  sha256: Map<string, string>;
  image: string;
  /** Whether the in-guest recording ran to the end untampered, as far as the host can tell. */
  integrity: { complete: boolean; problems: string[] };
}

export async function run(opts: RunOptions): Promise<RunResult> {
  const { progress } = opts;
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

  const boot = async (rebuild: boolean) => {
    const base = await ensureBase(progress, rebuild);
    progress("restoring the machine");
    return createKernel({
      distro: base.distro,
      restore: decodeSnapshot(await readFile(base.snap)),
      net: net.backend,
      commands,
      log: quiet,
    });
  };
  let vm: KernelInstance;
  try {
    vm = await boot(false);
  } catch (e) {
    progress(`cached machine unusable (${(e as Error).message}), rebuilding`);
    vm = await boot(true);
  }

  try {
    await vm.mount("/run/unpipe", { "script.sh": opts.script }, { readOnly: true });
    const before = parseListing((await root(vm, LIST_SCRIPT)).stdout);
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
    let timedOut = false;
    let detachRequested = false;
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
    const r = await root(vm, cmd);
    clearTimeout(timer);
    await sinkDone;
    const durationMs = Date.now() - t0;

    progress("collecting changes");
    const after = parseListing((await root(vm, LIST_SCRIPT)).stdout);
    const fs = await diffListings(before, after, async (paths) => {
      const r = await vm.exec("bash", ["-c", LOWER_SCRIPT], { user: "root", input: paths.map((p) => p + "\0").join(""), timeout: 600_000 });
      const out = r.stdout.split("\n");
      return paths.map((_, i) => out[i] === "1");
    });

    const sha256 = new Map<string, string>();
    const toHash = [...fs.created, ...fs.modified].filter((c) => c.type === "f" && c.size <= HASH_LIMIT).map((c) => c.path);
    if (toHash.length) {
      // --zero: NUL-terminated output lines, so names with newlines stay whole.
      const out = (await root(vm, "xargs -0 -r sha256sum --zero --", toHash.join("\0"))).stdout;
      for (const rec of out.split("\0")) {
        const m = /^([0-9a-f]{64})  ([\s\S]*)$/.exec(rec);
        if (m) sha256.set(m[2], m[1]);
      }
    }
    for (const c of [...fs.created, ...fs.modified]) c.sha256 = sha256.get(c.path);

    const rootProc = parser.trace.root !== undefined ? parser.trace.procs.get(parser.trace.root) : undefined;
    const leftovers = [...parser.trace.procs.values()].filter((p) => !p.thread && !p.exit).map((p) => p.pid);

    // The trace runs inside the guest, where a script with sudo is root: it
    // can kill or blind strace. Flag every way the recording can end early.
    const problems: string[] = [];
    if (!rootProc) problems.push("the trace recorded nothing");
    else if (!rootProc.exit && !detachRequested) problems.push("the trace stopped before the script finished");
    if (r.signal !== null && !(detachRequested && r.signal === 2)) problems.push(`strace was killed by signal ${r.signal}`);
    else if (r.exitCode !== 0 && !detachRequested && rootProc?.exit?.code === undefined)
      problems.push(`strace exited with status ${r.exitCode}`);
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
      sha256,
      image: vm.distro?.image ?? "debian",
      integrity: { complete: problems.length === 0, problems },
    };
  } finally {
    vm.stop();
    net.close();
  }
}
