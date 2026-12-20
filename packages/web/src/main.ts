// The page: a script (pasted, or from the URL fragment) run in a machine in
// this tab, then its report. Plain for now; the design comes from
// web/mockups. Guest strings reach the DOM as text only.
import pkg from "../../../package.json" with { type: "json" };
import { runOn, type Arch } from "../../core/src/engine.ts";
import { buildReport, renderReport, type Report } from "../../core/src/report.ts";
import { forgetOld, isKept, loadMachine, machineIndex, savedMachine } from "./machine.ts";
import type { MachineIndex } from "./machine.ts";
import { Monitor } from "./monitor.ts";
import { localAnswers, pageNet, serverHasNetwork, type Network } from "./net.ts";
import { showPanel } from "./panel.ts";
import { fromFragment, localProxy, sha256, shellOf } from "./script.ts";

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const w = window as unknown as { __done?: string; __report?: Report };

function log(m: string) {
  console.log(m);
  const el = $("log");
  el.append(document.createTextNode(m + "\n"));
  el.scrollTop = el.scrollHeight;
}

function unsupported(): string[] {
  const missing: string[] = [];
  if (!crossOriginIsolated) missing.push("cross-origin isolation");
  if (typeof SharedArrayBuffer === "undefined") missing.push("SharedArrayBuffer");
  if (typeof WebAssembly === "undefined") missing.push("WebAssembly");
  return missing;
}

let report: Report | undefined;
let monitor: Monitor | undefined;

/**
 * The run's network: the unpipe command's when it opened this page and
 * answers, else this server's, else none (with why, for the panel).
 */
async function chooseNetwork(): Promise<{ network: Network; why?: string }> {
  const local = localProxy(location.hash);
  if (local && (await localAnswers(local.port, local.token))) return { network: { kind: "local", ...local } };
  if (await serverHasNetwork()) {
    if (local) log(`· the unpipe command on 127.0.0.1:${local.port} did not answer: using this server's network`);
    return { network: { kind: "server" } };
  }
  const why = local
    ? `The unpipe command on 127.0.0.1:${local.port} did not answer: it has stopped, or the browser was not allowed to reach it.`
    : "This server gives runs none.";
  return { network: { kind: "none" }, why };
}

/** The script waiting for the panel's answer. */
let pending: { script: Uint8Array; source: string } | undefined;

async function start(script: Uint8Array, source: string) {
  $("nonet").hidden = true;
  $<HTMLButtonElement>("run").disabled = true;
  const { network, why } = await chooseNetwork();
  $<HTMLButtonElement>("run").disabled = false;
  if (why) {
    pending = { script, source };
    showPanel($("nonet"), new TextDecoder().decode(script), $<HTMLSelectElement>("arch").value as Arch, why);
    return;
  }
  await run(script, source, network);
}

async function run(script: Uint8Array, source: string, network: Network) {
  const arch = $<HTMLSelectElement>("arch").value as Arch;
  const mib = Number($<HTMLSelectElement>("memory").value);
  const graceMs = Number($<HTMLInputElement>("grace").value) * 1000;
  const timeoutMs = Number($<HTMLInputElement>("timeout").value) * 1000;
  $<HTMLButtonElement>("run").disabled = true;
  $("report").textContent = "";
  $("actions").hidden = true;
  const t0 = performance.now();
  const at = () => `${((performance.now() - t0) / 1000).toFixed(1)}s`;
  try {
    log(`· loading the ${arch} machine with ${mib / 1024} GiB`);
    const machine = await loadMachine(await machineIndex(), arch, mib, (got, total) => {
      $("progress").textContent = `machine ${(got / 1e6).toFixed(1)} / ${(total / 1e6).toFixed(1)} MB`;
    });
    $("progress").textContent = "";
    if (network.kind === "local") log(`· network: your own connection, through the unpipe command on 127.0.0.1:${network.port}`);
    if (network.kind === "none") log("· no network: connections are recorded and refused");
    const net = pageNet(network, (m) => log(m));
    const shell = shellOf(script);
    const timings: [string, number][] = [];
    let tm = performance.now();
    monitor ??= new Monitor($("monitor"));
    monitor.reset();
    const mon = monitor;
    const r = await runOn(machine, net, { script, shell, args: [], timeoutMs, graceMs, arch, progress: (m) => log(`${at()} · ${m}`), onSample: (s, st) => mon.push(s, st) }, (phase) => {
      if (phase === "script") mon.mark(); // grace begins
      const now = performance.now();
      timings.push([phase, Math.round(now - tm)]);
      tm = now;
    });
    net.backend.close?.();
    report = buildReport({ ...r, timings }, { source, sha256: await sha256(script), size: script.length, shell, args: [], version: pkg.version, network: network.kind });
    log(`${at()} · done`);
    $("report").textContent = renderReport(report, { color: false });
    $("actions").hidden = false;
    w.__report = report;
    w.__done = "ok";
  } catch (e) {
    log(`error: ${e instanceof Error ? e.message : String(e)}`);
    w.__done = "error";
  } finally {
    $<HTMLButtonElement>("run").disabled = false;
  }
}

function download() {
  if (!report) return;
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2) + "\n"], { type: "application/json" }));
  a.download = `unpipe-${report.script.sha256.slice(0, 12)}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

async function share() {
  if (!report) return;
  const r = await fetch("/api/reports", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ report }) });
  if (!r.ok) return log(`share: ${r.status} ${await r.text()}`);
  const { id } = await r.json();
  const link = new URL(`/r/${id}`, location.href).href;
  $("shared").textContent = link;
  $<HTMLAnchorElement>("shared").href = link;
}

/** What the first run with the chosen machine downloads, or that it is kept. */
async function downloadHint(index: MachineIndex) {
  const arch = $<HTMLSelectElement>("arch").value as Arch;
  const mib = Number($<HTMLSelectElement>("memory").value);
  for (const o of [...$<HTMLSelectElement>("memory").options]) o.disabled = !index.machines[arch]?.memory[o.value];
  const s = savedMachine(index, arch, mib);
  $("progress").textContent = (await isKept(index, arch, mib)) ? "machine cached" : s ? `first run downloads ~${Math.round((s.m.snapBytes / 7 + 5e6) / 1e6)} MB` : "";
}

async function main() {
  const missing = unsupported();
  if (missing.length) {
    $("unsupported").textContent = `This browser cannot run the machine: no ${missing.join(", no ")}.`;
    $("unsupported").hidden = false;
    $<HTMLButtonElement>("run").disabled = true;
    return;
  }
  const index = await machineIndex().catch(() => null);
  for (const opt of [...$<HTMLSelectElement>("arch").options]) opt.disabled = !index?.machines[opt.value as Arch];
  const params = new URLSearchParams(location.search);
  const want = params.get("arch");
  if (want && index?.machines[want as Arch]) $<HTMLSelectElement>("arch").value = want;
  const mem = params.get("mem");
  if (mem && [...$<HTMLSelectElement>("memory").options].some((o) => o.value === mem)) $<HTMLSelectElement>("memory").value = mem;
  if (index) {
    void forgetOld(index);
    const hint = () => void downloadHint(index);
    hint();
    $("arch").addEventListener("change", hint);
    $("memory").addEventListener("change", hint);
  }
  // A script from the terminal stays "stdin" while the box still holds it as it came.
  let piped: Uint8Array | null = null;
  $("run").addEventListener("click", () => {
    const text = $<HTMLTextAreaElement>("script").value;
    if (piped && text === new TextDecoder().decode(piped)) void start(piped, "stdin");
    else if (text.trim()) void start(new TextEncoder().encode(text), "pasted");
  });
  $("nonet-run").addEventListener("click", () => {
    $("nonet").hidden = true;
    if (pending) void run(pending.script, pending.source, { kind: "none" });
    pending = undefined;
  });
  $("nonet-copy").addEventListener("click", () => void navigator.clipboard.writeText($("nonet-cmd").textContent ?? ""));
  $("download").addEventListener("click", download);
  $("share").addEventListener("click", () => void share());
  piped = await fromFragment(location.hash).catch(() => null);
  if (piped) {
    // Shown, never run on its own: a link can carry any script, so the reader starts it.
    $<HTMLTextAreaElement>("script").value = new TextDecoder().decode(piped);
    log(`a script from your terminal (${piped.length} bytes, never sent to a server): read it, then run`);
  }
}

void main();
