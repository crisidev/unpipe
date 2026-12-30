import assert from "node:assert/strict";
import { test } from "node:test";
import type { Report } from "../../core/src/report.ts";
import {
  shellQuote,
  shellWords,
  collectedLine,
  downloadNote,
  downloadingLine,
  esc,
  exitLine,
  factsLine,
  foundCommandLine,
  machineLine,
  networkLine,
  oneLiner,
  outputWindow,
  parseProbe,
  reportNames,
  runNames,
  runStatus,
  scriptFacts,
  settingsSummary,
  short,
  splitLines,
  took,
  watchLine,
} from "../src/text.ts";

test("guest strings show their control and invisible characters", () => {
  assert.equal(esc("a\x1b[31mred\x07"), "a\\x1b[31mred\\x07");
  assert.equal(esc("line\nbreak\ttab"), "line\\x0abreak\\x09tab");
  // Output keeps its tabs and line breaks, and nothing else.
  assert.equal(esc("line\nbreak\ttab\r\x00", true), "line\nbreak\ttab\\x0d\\x00");
  // Right-to-left override, zero-width space, BOM, line separator: the tricks that reorder or hide text.
  assert.equal(esc("evil\u202egnp.exe"), "evil\\u202egnp.exe");
  assert.equal(esc("a\u200bb\ufeffc\u2028d\u2066e"), "a\\u200bb\\ufeffc\\u2028d\\u2066e");
  assert.equal(esc("\x9b0m"), "\\x9b0m");
  // Soft hyphen, Arabic letter mark, invisible operators, interlinear annotation, tags: the same set as arguments.
  assert.equal(esc("a\u00adb\u061cc\u2062d\ufff9e\u{e0041}f"), "a\\u00adb\\u061cc\\u2062d\\ufff9e\\u{e0041}f");
  assert.equal(esc("<img src=x onerror=1> & plain ünïcode"), "<img src=x onerror=1> & plain ünïcode");
  assert.equal(esc(42), "42");
  assert.equal(esc(undefined), "undefined");
});

test("a path shows the guest's home as ~, and only there", () => {
  assert.equal(short("/home/user/.bashrc"), "~/.bashrc");
  assert.equal(short("/home/user"), "~");
  assert.equal(short("/home/username/x"), "/home/username/x");
  assert.equal(short("/tmp/a\nb"), "/tmp/a\\x0ab");
});

test("the output window keeps the first and last 8 lines of a long stream", () => {
  const n = (k: number) => Array.from({ length: k }, (_, i) => `l${i + 1}`);
  assert.deepEqual(outputWindow(n(3)), { head: n(3), hidden: [], tail: [] });
  assert.deepEqual(outputWindow(n(16)), { head: n(16), hidden: [], tail: [] });
  const w = outputWindow(n(17));
  assert.deepEqual(w.head, n(8));
  assert.deepEqual(w.hidden, ["l9"]);
  assert.deepEqual(w.tail, n(17).slice(9));
  const big = outputWindow(n(1000));
  assert.equal(big.head.length + big.hidden.length + big.tail.length, 1000);
  assert.equal(big.tail[7], "l1000");
  assert.deepEqual(outputWindow([]), { head: [], hidden: [], tail: [] });
});

test("a stream's lines: no empty last line, and none for no output", () => {
  assert.deepEqual(splitLines(""), []);
  assert.deepEqual(splitLines("a\nb\n"), ["a", "b"]);
  assert.deepEqual(splitLines("a\n\nb"), ["a", "", "b"]);
  assert.deepEqual(splitLines("\n"), [""]);
});

test("the script window's bar says what is in the box", () => {
  assert.deepEqual(scriptFacts("  \n", false), { title: "", meta: "" });
  assert.deepEqual(scriptFacts("#!/bin/sh\necho hi\n", false), { title: "pasted script · 18 bytes · runs with sh", meta: "" });
  assert.equal(scriptFacts("#!/usr/bin/env bash\necho hé\n", false).title, "pasted script · 29 bytes · runs with bash");
  assert.equal(scriptFacts("curl -fsSL https://get.docker.com | sh", false).title, "one-liner · downloads get.docker.com as it runs · runs with sh");
  assert.equal(scriptFacts(" curl -sfL https://get.k3s.io | sudo bash -\n", false).title, "one-liner · downloads get.k3s.io as it runs · runs with bash");
  assert.deepEqual(scriptFacts("echo hi\n", true), { title: "install.sh · 8 bytes · runs with sh", meta: "from the unpipe command · sent nowhere unless you share" });
  assert.equal(scriptFacts("x".repeat(1234), false).title, "pasted script · 1,234 bytes · runs with sh");
});

test("a one-liner is one line that pipes a download into a shell", () => {
  assert.deepEqual(oneLiner("wget -qO- https://x.example/i.sh | zsh"), { url: "https://x.example/i.sh", host: "x.example", shell: "zsh" });
  assert.equal(oneLiner("curl https://x.example -o x"), null);
  assert.equal(oneLiner("#!/bin/sh\ncurl https://x.example | sh\n"), null);
  assert.equal(oneLiner("curl https://[bad | sh"), null);
});

test("a run's name and the command at its prompt", () => {
  assert.deepEqual(runNames("echo hi", false, "sh"), { source: "pasted script", command: "sh install.sh" });
  assert.deepEqual(runNames("echo hi", true, "bash"), { source: "script from your terminal", command: "bash install.sh" });
  assert.deepEqual(runNames(" curl -fsSL https://get.docker.com | sh ", false, "sh"), { source: "https://get.docker.com", command: "curl -fsSL https://get.docker.com | sh" });
  // From the command, a script that is a one-liner is still that script.
  assert.equal(runNames("curl -fsSL https://get.docker.com | sh", true, "sh").command, "sh install.sh");
});

test("the settings line and the download note", () => {
  assert.equal(settingsSummary({ distro: "Debian 13", arch: "x86_64", cpus: 1, memoryMiB: 2048, timeoutS: 600, graceS: 10 }), "Debian 13 · x86_64 · 1 CPU · 2 GiB · 600 s · 10 s after exit");
  assert.equal(settingsSummary({ distro: "Debian 13", arch: "arm64", cpus: 1, memoryMiB: 1024, timeoutS: 30, graceS: 0 }), "Debian 13 · arm64 · 1 CPU · 1 GiB · 30 s · 0 s after exit");
  assert.equal(downloadNote({ cached: true, bytes: 1, boots: false }), "machine cached");
  assert.equal(downloadNote({ cached: false, bytes: 17.6e6, boots: false }), "first run downloads ~18 MB");
  assert.equal(downloadNote({ cached: false, bytes: 2.2e6, boots: true }), "first run boots this machine here (once) and downloads ~2 MB");
});

test("unpipe's own steps say how long they took", () => {
  assert.equal(took(8.6), "9 ms");
  assert.equal(took(999.4), "999 ms");
  assert.equal(took(2310), "2.31 s");
  assert.deepEqual(machineLine("arm64", { cached: true, bytes: 0 }, 41), { tag: "ok", text: "Found the arm64 machine in this browser's cache", took: "41 ms" });
  assert.deepEqual(machineLine("arm64", { cached: false, bytes: 18.4e6 }, 2310), { tag: "ok", text: "Downloaded the arm64 machine, 18.4 MB", took: "2.31 s" });
  assert.deepEqual(downloadingLine("arm64", 7.2e6, 18.4e6), { tag: "wait", text: "Downloading the arm64 machine, 7.2 of 18.4 MB" });
  assert.equal(downloadingLine("x86_64", 5, 0).text, "Downloading the x86_64 machine");
});

test("the network line says which network, and what its test found", () => {
  assert.deepEqual(networkLine("none"), { tag: "none", text: "Network: none. Connections are recorded and refused" });
  // No network, no test: whatever a probe says is not shown.
  assert.equal(networkLine("none", { ok: true, ms: 3 }).text, "Network: none. Connections are recorded and refused");
  assert.deepEqual(networkLine("local", { ok: true, ms: 84 }), { tag: "ok", text: "Network: your own connection, reached the internet", took: "84 ms" });
  assert.deepEqual(networkLine("server", { ok: true, ms: 112.3 }), { tag: "ok", text: "Network: the site's proxy, reached the internet", took: "112 ms" });
  // A failed test is said in red, with the reason; the run goes on.
  assert.deepEqual(networkLine("local", { ok: false, ms: 5000, error: "deb.debian.org: timed out" }), { tag: "err", text: "Network: your own connection, could not reach the internet: deb.debian.org: timed out" });
  assert.deepEqual(networkLine("server", { ok: false, ms: 0 }), { tag: "err", text: "Network: the site's proxy, could not reach the internet" });
  assert.equal(networkLine("server", { ok: false, ms: 0, error: "x\x1b[2J" }).text, "Network: the site's proxy, could not reach the internet: x\\x1b[2J");
  // Not tested (an older command or server): nothing is claimed.
  assert.deepEqual(networkLine("local"), { tag: "ok", text: "Network: your own connection" });
  assert.deepEqual(foundCommandLine(43122, 6.2), { tag: "ok", text: "Found the unpipe command on 127.0.0.1:43122", took: "6 ms" });
});

test("a probe's answer is read strictly", () => {
  assert.deepEqual(parseProbe({ ok: true, ms: 84, error: null }), { ok: true, ms: 84, error: undefined });
  assert.deepEqual(parseProbe({ ok: false, ms: 12, error: "no route" }), { ok: false, ms: 12, error: "no route" });
  assert.deepEqual(parseProbe({ ok: true }), { ok: true, ms: 0, error: undefined });
  assert.equal(parseProbe({ ok: "yes" }), undefined);
  assert.equal(parseProbe(null), undefined);
  assert.equal(parseProbe("ok"), undefined);
});

test("the closing status lines", () => {
  const end = { exitCode: 0, signal: null, timedOut: false, durationMs: 1840 };
  assert.deepEqual(exitLine(end), { tag: "ok", text: "Exited 0", took: "1.8 s" });
  assert.deepEqual(exitLine({ ...end, exitCode: 1, durationMs: 400 }), { tag: "err", text: "Exited 1", took: "0.4 s" });
  assert.deepEqual(exitLine({ ...end, exitCode: null, signal: 9 }), { tag: "err", text: "Killed by SIGKILL", took: "1.8 s" });
  assert.equal(exitLine({ ...end, exitCode: null, signal: 64 }).text, "Killed by signal 64");
  assert.equal(exitLine({ ...end, exitCode: null, timedOut: true }).text, "Timed out: stopped at the time limit");
  assert.equal(exitLine({ ...end, exitCode: null, stopped: "powered off" }).text, "The machine powered off");
  assert.deepEqual(watchLine({ graceS: 10 }), { tag: "wait", text: "Watching 10 s for what it left running" });
  assert.deepEqual(watchLine({ watchedMs: 10012 }), { tag: "ok", text: "Watched 10 s for what it left running" });
  assert.equal(watchLine({ watchedMs: 10012, left: 2 }).text, "Watched 10 s for what it left running: 2 processes");
  assert.equal(watchLine({ watchedMs: 10012, left: 1 }).text, "Watched 10 s for what it left running: 1 process");
  // It ends early once nothing of the run is alive: the line says how long it really watched.
  assert.equal(watchLine({ watchedMs: 2100, left: 0 }).text, "Watched 2 s for what it left running: nothing");
  assert.deepEqual(collectedLine(3649), { tag: "ok", text: "Collected the changes", took: "3.6 s" });
});

test("the report's verdict lines", () => {
  const run = { durationMs: 1, timedOut: false, leftovers: [], integrity: { complete: true, problems: [] } };
  assert.deepEqual(runStatus({ ...run, exitCode: 0 }), { cls: "ok", text: "exit 0" });
  assert.deepEqual(runStatus({ ...run, exitCode: 3 }), { cls: "bad", text: "exit 3" });
  assert.deepEqual(runStatus({ ...run }), { cls: "bad", text: "exit ?" });
  assert.deepEqual(runStatus({ ...run, signal: "SIGKILL" }), { cls: "bad", text: "killed by SIGKILL" });
  assert.deepEqual(runStatus({ ...run, timedOut: true }), { cls: "notice", text: "timed out" });
  assert.deepEqual(runStatus({ ...run, exitCode: 0, stopped: "rebooted" }), { cls: "bad", text: "machine rebooted" });

  const script = { source: "pasted", sha256: "b758dc5c7949aaaa", size: 769, shell: "sh", args: [] as string[] };
  assert.deepEqual(reportNames(script), { source: "pasted script", command: "sh install.sh" });
  assert.deepEqual(reportNames({ ...script, source: "stdin", args: ["--yes", "a\nb"] }), { source: "script from your terminal", command: "sh install.sh --yes 'a\\x0ab'" });
  assert.deepEqual(reportNames({ ...script, url: "https://get.docker.com" }), { source: "https://get.docker.com", command: "curl -fsSL https://get.docker.com | sh" });

  const rep = { unpipe: "0.1.0", script, environment: { arch: "aarch64", image: "i", user: "user", network: "none", cpus: 1, memoryMiB: 4096 } } as unknown as Report;
  assert.equal(factsLine(rep), "sha256 b758dc5c7949… · 769 bytes · sh · Debian 13 · arm64 · 1 CPU · 4 GiB · unpipe 0.1.0");
  assert.match(factsLine({ ...rep, environment: { ...rep.environment, distro: "fedora" } }), / · sh · Fedora 45 · arm64 · /);
  // A shared report is a stranger's: what is no distribution here is not shown.
  assert.match(factsLine({ ...rep, environment: { ...rep.environment, distro: "<b>" } }), / · Debian 13 · /);
  // A report from before presets: the one machine there was.
  const old = { ...rep, environment: { arch: "x86_64" } } as unknown as Report;
  assert.equal(factsLine(old), "sha256 b758dc5c7949… · 769 bytes · sh · Debian 13 · x86_64 · 1 CPU · 2 GiB · unpipe 0.1.0");
});

test("arguments are split as a shell splits them, and quoted back", () => {
  assert.deepEqual(shellWords("-y --default-toolchain none"), ["-y", "--default-toolchain", "none"]);
  assert.deepEqual(shellWords(`  'a b' "c \\"d\\"" e\\ f '' $HOME *  `), ["a b", 'c "d"', "e f", "", "$HOME", "*"]);
  assert.deepEqual(shellWords(""), []);
  assert.deepEqual(shellWords("'open"), { error: "no closing '" });
  for (const w of ["-y", "a b", "it's", "", "$HOME", "x;rm"]) assert.deepEqual(shellWords(shellQuote(w)), [w]);
  assert.equal(shellQuote("--default-toolchain=nightly"), "--default-toolchain=nightly");
  assert.equal(shellQuote("a b"), "'a b'");
});

test("the prompt and the settings show the arguments", () => {
  assert.equal(runNames("#!/bin/sh\necho\n", true, "sh", ["-y", "a b"]).command, "sh install.sh -y 'a b'");
  assert.equal(settingsSummary({ distro: "Debian 13", arch: "x86_64", cpus: 2, memoryMiB: 2048, timeoutS: 600, graceS: 10, args: ["-y"] }), "Debian 13 · x86_64 · 2 CPU · 2 GiB · 600 s · 10 s after exit · -- -y");
});
