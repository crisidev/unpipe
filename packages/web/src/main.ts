// The page: a script (pasted, or from the URL fragment) run in a machine in
// this tab, then its report. Three views in one document: start, running,
// report. Guest strings reach the DOM as text only.
import pkg from "../../../package.json" with { type: "json" };
import { runOn, type Arch, type ScriptEnd } from "../../core/src/engine.ts";
import { buildReport, type Report } from "../../core/src/report.ts";
import { downloadEstimate, forgetOld, isKept, loadMachine, machineIndex, savedMachine, type Fetched, type MachineIndex } from "./machine.ts";
import { Monitor } from "./monitor.ts";
import { localAnswers, pageNet, probeNetwork, serverHasNetwork, type Network } from "./net.ts";
import { showPanel, type NoNetwork } from "./panel.ts";
import { renderReportView } from "./reportview.ts";
import { fromFragment, localProxy, sha256, shellOf } from "./script.ts";
import { Term, type Step } from "./term.ts";
import {
  collectedLine,
  downloadNote,
  downloadingLine,
  exitLine,
  foundCommandLine,
  gib,
  machineLine,
  networkLine,
  runNames,
  scriptFacts,
  seconds,
  settingsSummary,
  testingNetworkLine,
  took,
  watchLine,
} from "./text.ts";

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
/** For whoever drives the page (tests): how the last run ended, and its report. */
const w = window as unknown as { __done?: string; __report?: Report };

function unsupported(): string[] {
  const missing: string[] = [];
  if (!crossOriginIsolated) missing.push("cross-origin isolation");
  if (typeof SharedArrayBuffer === "undefined") missing.push("SharedArrayBuffer");
  if (typeof WebAssembly === "undefined") missing.push("WebAssembly");
  return missing;
}

// ---- the three views ----

type View = "start" | "running" | "report";
let running = false;
/** Set once the machine list is known: says again what the chosen machine's first run downloads (a run has cached it). */
let refreshNote = () => {};

function show(view: View) {
  if (view === "start") refreshNote();
  $("start").hidden = view !== "start";
  $("running").hidden = view !== "running";
  $("report-view").hidden = view !== "report";
  // The start page has the large header and the footer; the others a compact one.
  const compact = view !== "start";
  $("page").classList.toggle("compact", compact);
  $("tagline").hidden = compact;
  $("footer").hidden = compact;
  const logo = $<HTMLImageElement>("logo");
  logo.width = logo.height = compact ? 32 : 64;
  $("again").hidden = view !== "report";
  document.title = view === "running" ? "unpipe: running" : view === "report" ? "unpipe: report" : "unpipe";
  window.scrollTo(0, 0);
}

// ---- the settings ----

const picked = (name: string) => document.querySelector<HTMLInputElement>(`input[name=${name}]:checked`)?.value ?? "";
const radios = (name: string) => [...document.querySelectorAll<HTMLInputElement>(`input[name=${name}]`)];
const archNow = () => picked("arch") as Arch;
const memNow = () => Number(picked("mem"));
/** A number field's value, within its own bounds. */
const number = (id: string) => {
  const e = $<HTMLInputElement>(id);
  const n = e.value.trim() === "" ? NaN : Math.round(Number(e.value));
  return Math.max(Number(e.min), Math.min(Number(e.max), Number.isFinite(n) ? n : Number(e.defaultValue)));
};

/** The settings line and, beside the button, what the chosen machine's first run downloads. */
async function settingsChanged(index: MachineIndex | null) {
  const arch = archNow();
  if (index) {
    // A memory preset this architecture does not have is not offered; the choice falls back to its default.
    const a = index.machines[arch];
    for (const r of radios("mem")) r.disabled = !a?.memory[r.value];
    if (a && !a.memory[memNow()]) for (const r of radios("mem")) r.checked = r.value === String(a.defaultMemory);
  }
  const mib = memNow();
  $("summary").textContent = settingsSummary({ arch, cpus: Number(picked("cpus")), memoryMiB: mib, timeoutS: number("timeout"), graceS: number("grace") });
  if (!index) return;
  const s = savedMachine(index, arch, mib);
  if (!s) return void ($("progress").textContent = "");
  const kept = await isKept(index, arch, mib);
  // The reader may have chosen again while the cache was asked.
  if (arch !== archNow() || mib !== memNow()) return;
  $("progress").textContent = downloadNote({
    cached: kept.machine && kept.kernel,
    bytes: downloadEstimate(s.m, kept.kernel),
    memoryMiB: s.mib,
    isDefault: s.mib === index.machines[arch]?.defaultMemory,
  });
}

// ---- the network ----

/**
 * The run's network: the unpipe command's when it opened this page and
 * answers, else this server's, else none (with why, for the panel).
 */
async function chooseNetwork(): Promise<{ network: Network; foundMs?: number; silent?: number; why?: NoNetwork }> {
  const local = localProxy(location.hash);
  const t = performance.now();
  if (local && (await localAnswers(local.port, local.token))) return { network: { kind: "local", ...local }, foundMs: performance.now() - t };
  // The command that opened the page is gone: this server's network, when it has one, and the run says so.
  if (await serverHasNetwork()) return { network: { kind: "server" }, silent: local?.port };
  return { network: { kind: "none" }, why: local ? { kind: "command", port: local.port } : { kind: "server" } };
}

// ---- a run ----

interface Job {
  script: Uint8Array;
  /** "stdin" (from the unpipe command) or "pasted". */
  source: string;
  text: string;
}

let monitor: Monitor | undefined;
let term: Term | undefined;
/** The script waiting for the panel's answer. */
let pending: Job | undefined;

async function start(job: Job) {
  if (running) return;
  $("nonet").hidden = true;
  $<HTMLButtonElement>("run").disabled = true;
  const chosen = await chooseNetwork();
  $<HTMLButtonElement>("run").disabled = false;
  if (chosen.why) {
    pending = job;
    showPanel($("nonet"), job.text, archNow(), chosen.why);
    return;
  }
  await run(job, chosen.network, chosen);
}

async function run(job: Job, network: Network, found: { foundMs?: number; silent?: number } = {}) {
  if (running) return;
  running = true;
  const { script, source, text } = job;
  const arch = archNow();
  const graceS = number("grace"), timeoutS = number("timeout");
  const shell = shellOf(script);
  const names = runNames(text, source === "stdin", shell);
  w.__done = undefined;
  w.__report = undefined;

  $("run-title").textContent = names.source;
  $("run-meta").textContent = `${script.length.toLocaleString("en")} bytes · ${shell} · ${arch}`;
  $("next").hidden = true;
  term ??= new Term($("term"));
  monitor ??= new Monitor($("monitor"));
  const tm = term, mon = monitor;
  tm.reset();
  mon.reset();
  show("running");

  const t0 = performance.now();
  // The step going on: where a failure is said.
  let step: Step | undefined;
  try {
    // 1. unpipe's own steps, as a boot log.
    step = tm.step({ tag: "wait", text: "Checking the browser" });
    const missing = unsupported();
    if (missing.length) throw new Error(`This browser cannot run the machine: no ${missing.join(", no ")}`);
    const index = await machineIndex();
    step.set({ tag: "ok", text: "Checked the browser", took: took(step.elapsed) });

    const loading = (step = tm.step({ tag: "wait", text: `Loading the ${arch} machine` }));
    let compiling: Step | undefined;
    // Whether the network reaches the internet, asked while the machine loads.
    const probing = probeNetwork(network);
    const machine = await loadMachine(index, arch, memNow(), {
      progress: (got, total) => loading.set(downloadingLine(arch, got, total)),
      fetched: (f: Fetched) => {
        loading.set(machineLine(arch, f, loading.elapsed));
        step = compiling = tm.step({ tag: "wait", text: "Compiling the kernel" });
      },
      // Compiled once per page: a later run has no time to say.
      compiled: (ms) => compiling?.set({ tag: "ok", text: "Compiled the kernel", took: ms > 0 ? took(ms) : undefined }),
    });

    const restoring = (step = tm.step({ tag: "wait", text: "Restoring the machine" }));
    const net = pageNet(network, (m) => console.log(m));
    let exit: ScriptEnd | undefined;
    let watching: Step | undefined;
    let watchedMs = 0;
    let collecting: Step | undefined;
    const timings: [string, number][] = [];
    let last = performance.now();
    // What the terminal shows next, in order: the network's test ends before the script's output is shown.
    let shown: Promise<void> = Promise.resolve();
    const then = (f: () => void) => void (shown = shown.then(f));
    const r = await runOn(
      machine,
      net,
      {
        script,
        shell,
        args: [],
        timeoutMs: timeoutS * 1000,
        graceMs: graceS * 1000,
        arch,
        progress: () => {},
        onSample: (s, st) => mon.push(s, st),
        onOutput: (stream, chunk) => then(() => tm.write(stream, chunk)),
        onExit: (end) =>
          then(() => {
            // 4. The end, and the watch after it: unpipe's own steps again.
            exit = end;
            tm.endOutput();
            tm.blank();
            step = tm.step(exitLine(end));
            if (!end.timedOut && !end.stopped) step = watching = tm.step(watchLine({ graceS }), true);
          }),
      },
      (phase) => {
        const now = performance.now();
        timings.push([phase, Math.round(now - last)]);
        last = now;
        if (phase === "restore") {
          restoring.set({ tag: "ok", text: "Restored the machine", took: took(restoring.elapsed) });
          shown = (async () => {
            // 2. Which network, and whether it reaches the internet.
            if (found.silent !== undefined) tm.step({ tag: "none", text: `The unpipe command on 127.0.0.1:${found.silent} did not answer: using this server's network` });
            if (network.kind === "local") tm.step(foundCommandLine(network.port, found.foundMs));
            if (network.kind === "none") step = tm.step(networkLine("none"));
            else {
              const line = (step = tm.step(testingNetworkLine(network.kind)));
              line.set(networkLine(network.kind, await probing));
            }
            // 3. The machine is ready: the command, then what the script prints.
            tm.ready("/logo.svg", `Ready in ${seconds(performance.now() - t0)}`, `${arch} · Debian 13 · 1 CPU · ${gib(machine.memoryMiB)}`);
            tm.prompt(names.command);
          })();
        }
        if (phase === "script") mon.mark(); // the watch begins
        if (phase === "grace") {
          const ended = performance.now();
          then(() => {
            tm.idle();
            if (watching) {
              watchedMs = ended - watching.since;
              watching.set(watchLine({ watchedMs }));
            }
            step = collecting = tm.step({ tag: "wait", text: "Collecting the changes" });
          });
        }
      },
    );
    net.backend.close?.();
    await shown;
    const rep = buildReport({ ...r, timings }, { source, sha256: await sha256(script), size: script.length, shell, args: [], version: pkg.version, network: network.kind });
    // What it left running is known only now.
    if (watching) watching.set(watchLine({ watchedMs, left: rep.run.leftovers.length }));
    collecting?.set(collectedLine(collecting.elapsed));
    showReport(rep, names);
    // The way on is a button under the terminal, not a line in it.
    $("next").hidden = false;
    console.log(`done: ${exit ? exitLine(exit).text : "no exit"}`);
    w.__report = rep;
    w.__done = "ok";
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e);
    console.log(`error: ${message}`);
    tm.endOutput();
    tm.idle();
    const failed = { tag: "err" as const, text: message };
    // The step that was going on did not end: its line says why.
    if (step?.row.firstElementChild?.classList.contains("wait")) step.set(failed);
    else tm.step(failed);
    w.__done = "error";
  } finally {
    running = false;
  }
}

// ---- the report ----

function showReport(rep: Report, names: { source: string; command: string }) {
  const el = <K extends keyof HTMLElementTagNameMap>(tag: K, cls: string, text: string) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    e.textContent = text;
    return e;
  };
  const json = el("button", "btn", "↓ JSON"), share = el("button", "btn primary", "share");
  json.id = "download";
  share.id = "share";
  json.addEventListener("click", () => download(rep));
  let link: string | undefined;
  const line = $("shared");
  line.hidden = true;
  share.addEventListener("click", async () => {
    if (link) {
      await navigator.clipboard?.writeText(link).catch(() => {});
      share.textContent = "copied";
      setTimeout(() => (share.textContent = "copy link"), 1500);
      return;
    }
    share.disabled = true;
    const r = await upload(rep);
    share.disabled = false;
    if ("error" in r) line.replaceChildren(el("span", "bad", `Could not share it: ${r.error}`));
    else {
      link = r.link;
      const a = el("a", "", link);
      a.href = link;
      line.replaceChildren("Shared: ", a, document.createElement("br"), el("span", "dim", "Anyone with the link can read it."));
      share.textContent = "copy link";
    }
    line.hidden = false;
  });
  // A pasted one-liner is shown as it was typed: the report itself does not record its words.
  const oneLiner = names.command !== `${rep.script.shell} install.sh`;
  renderReportView($("report"), rep, { actions: [json, share], ...(oneLiner ? names : {}) });
  // The share line sits right under the verdict.
  $("report").querySelector(".verdict")?.after(line);
}

function download(rep: Report) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([JSON.stringify(rep, null, 2) + "\n"], { type: "application/json" }));
  a.download = `unpipe-${rep.script.sha256.slice(0, 12)}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

async function upload(rep: Report): Promise<{ link: string } | { error: string }> {
  try {
    const r = await fetch("/api/reports", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ report: rep }) });
    if (!r.ok) return { error: `${r.status} ${(await r.text()).slice(0, 200)}` };
    const { id } = (await r.json()) as { id: string };
    return { link: new URL(`/r/${encodeURIComponent(id)}`, location.href).href };
  } catch (e) {
    return { error: e instanceof Error ? e.message : String(e) };
  }
}

// ---- the start page ----

async function main() {
  const script = $<HTMLTextAreaElement>("script");
  // A script from the terminal: shown read-only, and "stdin" in the report.
  let piped: Uint8Array | null = null;
  const bar = () => {
    const f = scriptFacts(script.value, !!piped);
    $("title").textContent = f.title || "no script yet";
    $("title").classList.toggle("dim", !f.title);
    $("meta").textContent = f.meta;
  };
  script.addEventListener("input", bar);
  bar();

  // Back to the start, with the script and settings as they were; while a run goes on, the links reload the page.
  for (const id of ["home", "again"])
    $(id).addEventListener("click", (e) => {
      if (running) return;
      e.preventDefault();
      show("start");
    });
  $("to-report").addEventListener("click", () => show("report"));

  const missing = unsupported();
  if (missing.length) {
    $("unsupported").textContent = `This browser cannot run the machine: no ${missing.join(", no ")}.`;
    $("unsupported").hidden = false;
    $<HTMLButtonElement>("run").disabled = true;
    void settingsChanged(null);
    $("settings").addEventListener("input", () => void settingsChanged(null));
    return;
  }

  const index = await machineIndex().catch(() => null);
  const params = new URLSearchParams(location.search);
  for (const r of radios("arch")) r.disabled = !!index && !index.machines[r.value as Arch];
  const arch = params.get("arch");
  if (arch) for (const r of radios("arch")) if (r.value === arch && !r.disabled) r.checked = true;
  if (index && !index.machines[archNow()]) for (const r of radios("arch")) if (!r.disabled) r.checked = true;
  const mem = params.get("mem");
  if (mem) for (const r of radios("mem")) if (r.value === mem) r.checked = true;
  if (index) void forgetOld(index);
  refreshNote = () => void settingsChanged(index);
  refreshNote();
  $("settings").addEventListener("input", refreshNote);

  $("run").addEventListener("click", () => {
    const text = script.value;
    if (piped) void start({ script: piped, source: "stdin", text });
    else if (text.trim()) void start({ script: new TextEncoder().encode(text), source: "pasted", text });
    else script.focus();
  });
  $("nonet-run").addEventListener("click", () => {
    $("nonet").hidden = true;
    const job = pending;
    pending = undefined;
    if (job) void run(job, { kind: "none" });
  });
  $("copy").addEventListener("click", () => {
    void navigator.clipboard?.writeText($("cmd").textContent ?? "").catch(() => {});
    $("copy").textContent = "copied";
  });

  piped = await fromFragment(location.hash).catch(() => null);
  if (piped) {
    // Shown, never run on its own: a link can carry any script, so the reader starts it.
    // A block as tall as the script, not a text box.
    const text = new TextDecoder().decode(piped);
    script.value = text;
    script.hidden = true;
    $("readonly").textContent = text;
    $("readonly").hidden = false;
    $("read").hidden = false;
    bar();
  }
}

void main();
