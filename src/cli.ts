#!/usr/bin/env node
// unpipe: run an install script in a throwaway Linux VM and report what it did.
//   curl -fsSL https://example.com/install.sh | unpipe
//   unpipe https://example.com/install.sh [-- script args]
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { parseArgs } from "node:util";
import pkg from "../package.json" with { type: "json" };
import { DEFAULT_ALLOW } from "./net.ts";
import type { NetMode } from "./net.ts";
import { buildReport, renderReport } from "./report.ts";
import { run } from "./vm.ts";

const USAGE = `unpipe ${pkg.version}: see what an install script does before you pipe it to sh

usage:
  curl -fsSL URL | unpipe [options]
  unpipe [options] URL|FILE [-- script args]

The script runs as an unprivileged user (with passwordless sudo, like most
desktops) in a throwaway Debian arm64 VM (unkernel), traced by its kernel,
out of the script's reach.
It reaches the public internet, and every lookup and connection is logged;
it never reaches loopback, private or link-local addresses (your LAN, cloud
metadata), CGNAT (tailnets), reserved ranges, or SMTP, whatever names
resolve to.

options:
  --shell sh|bash     shell to run it with (default: bash if its #! says so, else sh)
  --strict            only common download hosts and the script's own host;
                      other names are sinkholed (the attempts are logged)
  --allow HOST        with --strict, also allow HOST (implies --strict;
                      repeatable; "*.example.com" for subdomains)
  --no-default-allow  with --strict, start from an empty allowlist
  --offline           no network at all (every name is sinkholed)
  --timeout SECONDS   stop after this long (default 600)
  --grace SECONDS     keep watching after the script exits (default 10)
  --json              print the report as JSON on stdout
  -o, --output FILE   also write the JSON report to FILE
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

async function main(): Promise<number> {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      shell: { type: "string" },
      allow: { type: "string", multiple: true, default: [] },
      strict: { type: "boolean", default: false },
      "no-default-allow": { type: "boolean", default: false },
      offline: { type: "boolean", default: false },
      timeout: { type: "string", default: "600" },
      grace: { type: "string", default: "10" },
      json: { type: "boolean", default: false },
      output: { type: "string", short: "o" },
      quiet: { type: "boolean", short: "q", default: false },
      help: { type: "boolean", short: "h", default: false },
      version: { type: "boolean", short: "v", default: false },
    },
  });
  if (values.help) return void process.stdout.write(USAGE), 0;
  if (values.version) return void process.stdout.write(`${pkg.version}\n`), 0;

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

  const strict = values.strict || values.allow.length > 0 || values["no-default-allow"];
  if (values.offline && strict) throw new Error("--offline takes no --strict, --allow or --no-default-allow");
  const mode: NetMode = values.offline ? "offline" : strict ? "allowlist" : "open";
  const allow = mode === "allowlist" ? [...(values["no-default-allow"] ? [] : DEFAULT_ALLOW), ...values.allow] : [];
  if (mode === "allowlist" && url && !values["no-default-allow"]) allow.push(new URL(url).hostname);

  const result = await run({
    script,
    shell,
    args,
    net: { mode, allow },
    timeoutMs: Number(values.timeout) * 1000,
    graceMs: Number(values.grace) * 1000,
    progress,
  });
  const report = buildReport(result, { source, url, sha256, size: script.length, shell, args, version: pkg.version });

  const json = JSON.stringify(report, null, 2) + "\n";
  if (values.output) await writeFile(values.output, json);
  if (values.json) process.stdout.write(json);
  else process.stdout.write(renderReport(report) + "\n");
  return 0;
}

main().then(
  (code) => process.exit(code),
  (e: unknown) => {
    process.stderr.write(`unpipe: ${e instanceof Error ? e.message : String(e)}\n`);
    process.exit(1);
  },
);
