#!/usr/bin/env node
// unpipe: run an install script in a throwaway Linux VM and report what it did.
//   curl -fsSL https://example.com/install.sh | unpipe
//   unpipe https://example.com/install.sh [-- script args]
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { parseArgs } from "node:util";
import pkg from "../../../package.json" with { type: "json" };
import { saveRun } from "./record.ts";
import { TermFilter } from "./termfilter.ts";
import { buildReport, renderReport } from "../../core/src/report.ts";
import { DISTRO_IDS, isDistro } from "../../core/src/distro.ts";
import { ARCHES, type Arch, Keyboard, run } from "./vm.ts";

const USAGE = `unpipe ${pkg.version}: see what an install script does before you pipe it to sh

usage:
  curl -fsSL URL | unpipe [options]
  unpipe [options] URL|FILE [-- script args]

The script runs as an unprivileged user (with passwordless sudo, like most
desktops) in a throwaway VM (unkernel), traced by its kernel,
out of the script's reach.
It reaches the public internet, and every lookup and connection is logged;
it never reaches loopback, private or link-local addresses (your LAN, cloud
metadata), CGNAT (tailnets), reserved ranges, or SMTP, whatever names
resolve to.

options:
  --distro NAME       debian, ubuntu or fedora (default debian)
  --arch x86_64|arm64 the machine to run it on (default x86_64): what uname -m
                      says, and so which downloads and packages it picks
  --memory MIB        the machine's memory: 1024, 2048 or 4096 (default 2048;
                      each is a saved machine of its own, made once)
  --cpus N            the machine's CPUs: 1, 2 or 4 (default 2; likewise)
  --shell sh|bash     shell to run it with (default: bash if its #! says so, else sh)
  --timeout SECONDS   stop after this long (default 600)
  --grace SECONDS     keep watching after the script exits (default 10)
  --settle SECONDS    end the grace sooner, once nothing the run started has
                      been running for this long (default 2; 0 = watch the
                      whole grace: something set to start later, such as a
                      timer, is then seen if it starts within it)
  --terminal          run it on a terminal, shown on stderr as it prints (only
                      text, colours and cursor moves: other escapes dropped), and
                      type into it from yours once it asks (opens /dev/tty);
                      with keys piped in instead, they are typed a second
                      after it asks (the script then comes from FILE or URL)
  --json              print the report as JSON on stdout
  -o, --output FILE   also write the JSON report to FILE
  --record FILE       also save the run itself (trace, file diff, network),
                      to build its report again without a VM (tests)
  -q, --quiet         no progress messages
  -h, --help          this help
  -v, --version       print the version
`;

const progressOut = (quiet: boolean) => (m: string) => {
  if (!quiet) process.stderr.write(`\x1b[2m· ${m}\x1b[0m\n`);
};

async function readStdin(): Promise<Uint8Array> {
  const chunks: Buffer[] = [];
  for await (const c of process.stdin) chunks.push(c as Buffer);
  return Buffer.concat(chunks);
}

/**
 * --terminal: the run prints to a terminal of this one's size, shown on
 * stderr; what is typed here goes to it once it asks (raw, key by key), or
 * keys piped in are typed a second after it asks.
 */
async function terminalOptions(stdinTaken: boolean) {
  const keyboard = new Keyboard();
  const out = process.stderr;
  let onAsk: (() => void) | undefined;
  if (!stdinTaken && process.stdin.isTTY) {
    onAsk = () => {
      process.stdin.setRawMode(true);
      process.stdin.on("data", (b: Buffer) => keyboard.type(b.toString("utf8")));
      process.stdin.resume();
    };
  } else if (!stdinTaken) {
    const keys = new TextDecoder().decode(await readStdin()).replace(/\n/g, "\r");
    onAsk = () => void setTimeout(() => keyboard.type(keys), 1000);
  }
  // The script's output is untrusted: only what is safe for this terminal reaches it.
  const filter = new TermFilter();
  const end = () => {
    out.write(filter.end());
    if (process.stdin.isTTY) process.stdin.setRawMode(false);
    process.stdin.pause();
  };
  return {
    terminal: { cols: out.columns ?? 100, rows: out.rows ?? 30 },
    keyboard,
    onAsk,
    onOutput: (_: string, text: string) => void out.write(filter.write(text)),
    onExit: end,
  };
}

async function main(): Promise<number> {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      distro: { type: "string", default: "debian" },
      arch: { type: "string", default: "x86_64" },
      memory: { type: "string", default: "2048" },
      cpus: { type: "string", default: "2" },
      shell: { type: "string" },
      timeout: { type: "string", default: "600" },
      grace: { type: "string", default: "10" },
      settle: { type: "string", default: "2" },
      json: { type: "boolean", default: false },
      terminal: { type: "boolean", default: false },
      output: { type: "string", short: "o" },
      record: { type: "string" },
      quiet: { type: "boolean", short: "q", default: false },
      help: { type: "boolean", short: "h", default: false },
      version: { type: "boolean", short: "v", default: false },
    },
  });
  if (values.help) return void process.stdout.write(USAGE), 0;
  if (values.version) return void process.stdout.write(`${pkg.version}\n`), 0;

  const timeoutMs = seconds("--timeout", values.timeout);
  const graceMs = seconds("--grace", values.grace);
  const settleMs = seconds("--settle", values.settle);
  const [target, ...args] = positionals;
  const progress = progressOut(values.quiet);
  let script: Uint8Array;
  let source: string;
  let url: string | undefined;
  if (!target || target === "-") {
    if (process.stdin.isTTY) {
      process.stderr.write(USAGE);
      return 2;
    }
    script = await readStdin();
    source = "stdin";
  } else if (/^https?:\/\//.test(target)) {
    url = target;
    source = "url";
    progress(`fetching ${url}`);
    const res = await fetch(url, { headers: { "user-agent": "curl/8.14.1", accept: "*/*" }, redirect: "follow" });
    if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
    script = new Uint8Array(await res.arrayBuffer());
  } else {
    script = await readFile(target);
    source = "file";
  }
  if (!script.length) throw new Error("the script is empty");

  const sha256 = createHash("sha256").update(script).digest("hex");
  const head = new TextDecoder().decode(script.slice(0, 200)).split("\n")[0];
  const shell = (values.shell ?? (/^#!.*\bbash\b/.test(head) ? "bash" : "sh")) as "sh" | "bash";
  if (shell !== "sh" && shell !== "bash") throw new Error(`--shell must be sh or bash`);

  const arch = values.arch === "amd64" ? "x86_64" : values.arch === "aarch64" ? "arm64" : values.arch;
  if (!ARCHES.includes(arch as Arch)) throw new Error(`--arch must be one of ${ARCHES.join(", ")}`);

  const distro = values.distro;
  if (!isDistro(distro)) throw new Error(`--distro must be one of ${DISTRO_IDS.join(", ")}`);

  const memoryMiB = Number(values.memory);
  const tty = values.terminal ? await terminalOptions(source === "stdin") : {};
  const result = await run({
    ...tty,
    script,
    distro,
    arch: arch as Arch,
    memoryMiB,
    cpus: Number(values.cpus),
    shell,
    args,
    timeoutMs,
    graceMs,
    settleMs,
    progress,
  });
  const meta = { source, url, sha256, size: script.length, shell, args, version: pkg.version };
  if (values.record) await writeFile(values.record, saveRun({ run: result, meta }));
  const report = buildReport(result, meta);
  if (process.env.UNPIPE_TIMING)
    process.stderr.write(`timings: ${(result.timings ?? []).map(([p, ms]) => `${p} ${(ms / 1000).toFixed(1)}s`).join(", ")}\n`);

  const json = JSON.stringify(report, null, 2) + "\n";
  if (values.output) await writeFile(values.output, json);
  // Written in full before the exit: process.exit() does not wait for a pipe.
  await new Promise<void>((ok, fail) => process.stdout.write(values.json ? json : renderReport(report, { color: process.stdout.isTTY && !process.env.NO_COLOR }) + "\n", (e) => (e ? fail(e) : ok())));
  return 0;
}

/** A non-negative number of seconds, in ms. */
function seconds(flag: string, value: string): number {
  const n = Number(value);
  if (value.trim() === "" || !Number.isFinite(n) || n < 0) throw new Error(`${flag} takes a number of seconds, not "${value}"`);
  return n * 1000;
}

main().then(
  (code) => process.exit(code),
  (e: unknown) => {
    process.stderr.write(`unpipe: ${e instanceof Error ? e.message : String(e)}\n`);
    process.exit(1);
  },
);
