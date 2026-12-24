// static/install.sh, with a release of its own: curl and uname are stand-ins.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";

const SCRIPT = readFileSync(new URL("../static/install.sh", import.meta.url), "utf8");
const BINARY = "#!/bin/sh\necho unpipe 9.8.7\n";
const RELEASES = "https://github.com/crisidev/unpipe/releases";

/** Pipes the script to sh on a made-up system; sums and binary are what the release serves. */
function install(t: TestContext, system: string, opts: { script?: string; served?: string; env?: Record<string, string> } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "unpipe-install-"));
  t.after(() => rmSync(dir, { recursive: true }));
  for (const d of ["stubs", "home", "tmp"]) mkdirSync(join(dir, d));
  const sum = createHash("sha256").update(BINARY).digest("hex");
  writeFileSync(join(dir, "SHA256SUMS"), ["linux-arm64", "linux-x86_64", "macos-arm64"].map((s) => `${sum}  unpipe-9.8.7-${s}\n`).join(""));
  writeFileSync(join(dir, "binary"), opts.served ?? BINARY);
  const [os, machine] = system.split(" ");
  const stub = (name: string, body: string) => writeFileSync(join(dir, "stubs", name), `#!/bin/sh\n${body}\n`, { mode: 0o755 });
  stub("uname", `[ "$1" = -s ] && echo ${os} || echo ${machine}`);
  stub("sysctl", "echo 0");
  // curl … -o FILE URL
  stub("curl", `while [ $# -gt 2 ]; do shift; [ "$1" = -o ] && out=$2; done\nfor url; do :; done\necho "$url" >> '${dir}/urls'\ncase "$url" in */SHA256SUMS) cat '${dir}/SHA256SUMS' ;; *) cat '${dir}/binary' ;; esac > "$out"`);
  const run = spawnSync("sh", [], {
    input: opts.script ?? SCRIPT,
    encoding: "utf8",
    env: { PATH: `${join(dir, "stubs")}:${process.env.PATH}`, HOME: join(dir, "home"), TMPDIR: join(dir, "tmp"), ...opts.env },
  });
  const urls = existsSync(join(dir, "urls")) ? readFileSync(join(dir, "urls"), "utf8").trim().split("\n") : [];
  return { ...run, urls, home: join(dir, "home"), left: readdirSync(join(dir, "tmp")) };
}

test("installs the latest release's binary for the system", (t) => {
  for (const [system, name] of [["Linux x86_64", "linux-x86_64"], ["Linux aarch64", "linux-arm64"], ["Darwin arm64", "macos-arm64"]]) {
    const r = install(t, system);
    assert.equal(r.status, 0, r.stderr);
    const bin = join(r.home, ".local/bin/unpipe");
    assert.equal(readFileSync(bin, "utf8"), BINARY);
    assert.equal(statSync(bin).mode & 0o777, 0o755);
    assert.deepEqual(r.urls, [`${RELEASES}/latest/download/SHA256SUMS`, `${RELEASES}/download/v9.8.7/unpipe-9.8.7-${name}`]);
    assert.match(r.stdout, /not in your PATH/);
    assert.deepEqual(r.left, []);
  }
});

test("a version can be named, with or without its v", (t) => {
  for (const v of ["9.8.7", "v9.8.7"]) assert.equal(install(t, "Linux x86_64", { env: { UNPIPE_VERSION: v } }).urls[0], `${RELEASES}/download/v9.8.7/SHA256SUMS`);
});

test("a binary that does not match its sum is not installed", (t) => {
  const r = install(t, "Linux x86_64", { served: "something else" });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /does not match SHA256SUMS/);
  assert.deepEqual([readdirSync(r.home), r.left], [[], []]);
});

test("a system without a binary is told so, and downloads nothing", (t) => {
  for (const system of ["Darwin x86_64", "FreeBSD amd64", "Linux riscv64"]) {
    const r = install(t, system);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /cargo install unpipe/);
    assert.deepEqual(r.urls, []);
  }
});

test("a download cut anywhere before its end does nothing", (t) => {
  const end = SCRIPT.lastIndexOf("main");
  for (let i = 1; i <= 20; i++) assert.deepEqual(install(t, "Linux x86_64", { script: SCRIPT.slice(0, Math.floor((end * i) / 20)) }).urls, []);
});
