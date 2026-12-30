// The page: a script (pasted, or from the URL fragment) run in a machine in
// this tab, then its report. Three views in one document: start, running,
// report. Guest strings reach the DOM as text only.
import pkg from "../../../package.json" with { type: "json" };
import { DISTROS, isDistro, type Distro } from "../../core/src/distro.ts";
import type { Arch, MachineId, ScriptEnd } from "../../core/src/engine.ts";
import type { Report } from "../../core/src/report.ts";
import { downloadEstimate, forgetOld, isKept, isSaved, machineIndex, type MachineIndex } from "./machine.ts";
import { Monitor } from "./monitor.ts";
import { localAnswers, probeNetwork, releaseLocal, serverHasNetwork, type Network } from "./net.ts";
import { showPanel, type NoNetwork } from "./panel.ts";
import { renderReportView } from "./reportview.ts";
import { argsFromFragment, checkArgs, fromFragment, localProxy, MAX_ARGS, MAX_ARGS_BYTES, MAX_SCRIPT, sha256, shellOf } from "./script.ts";
import type { KeysRequest, RunEvent, RunRequest } from "./runner.ts";
import { Term, type Step } from "./term.ts";
import {
  bootedLine,
  bootingLine,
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
  shellQuote,
  shellWords,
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
const distroNow = () => picked("distro") as Distro;
const machineNow = (): MachineId => `${distroNow()}-${archNow()}`;
const memNow = () => Number(picked("mem"));
const cpusNow = () => Number(picked("cpus"));
/** The script's arguments, as typed in the settings, or why they cannot be. */
const argsNow = (): string[] | { error: string } => {
  const words = shellWords($<HTMLInputElement>("args").value);
  if ("error" in words) return words;
  return checkArgs(words) ?? { error: `at most ${MAX_ARGS} arguments, ${MAX_ARGS_BYTES} bytes in all, no control or invisible characters` };
};
/** A number field's value, within its own bounds. */
const number = (id: string) => {
  const e = $<HTMLInputElement>(id);
  const n = e.value.trim() === "" ? NaN : Math.round(Number(e.value));
  return Math.max(Number(e.min), Math.min(Number(e.max), Number.isFinite(n) ? n : Number(e.defaultValue)));
};

/** The settings line and, beside the button, what the chosen machine's first run downloads. */
async function settingsChanged(index: MachineIndex | null) {
  const machine = machineNow();
  const mib = memNow();
  const cpus = cpusNow();
  const args = argsNow();
  $("summary").textContent = settingsSummary({ distro: DISTROS[distroNow()].name, arch: archNow(), cpus, memoryMiB: mib, timeoutS: number("timeout"), graceS: number("grace"), args: Array.isArray(args) ? args : [] });
  const hint = $("args-hint");
  hint.textContent = Array.isArray(args) ? "for the script, as sh -s -- ARGS" : `arguments: ${args.error}`;
  hint.classList.toggle("bad", !Array.isArray(args));
  if (!index?.machines[machine]) return void ($("progress").textContent = "");
  const kept = await isKept(index, machine, cpus, mib);
  // The reader may have chosen again while the cache was asked.
  if (machine !== machineNow() || mib !== memNow() || cpus !== cpusNow()) return;
  $("progress").textContent = downloadNote({
    cached: kept.machine && kept.kernel,
    bytes: downloadEstimate(index, machine, cpus, mib, kept.kernel),
    boots: !kept.machine && !isSaved(index, machine, cpus, mib),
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
/** The machine's worker: one per page, so a later run finds the kernel compiled. */
let worker: Worker | undefined;
const runner = () => (worker ??= new Worker("/runner.js", { type: "module", name: "unpipe machine" }));
let term: Term | undefined;
/** The last run's machine is still there, for a shell in it (shell.ts). */
let kept = false;
/** The script waiting for the panel's answer. */
let pending: Job | undefined;

async function start(job: Job) {
  if (running) return;
  const args = argsNow();
  if (!Array.isArray(args)) {
    // Not run with arguments it was not given: the settings say what is wrong.
    $<HTMLDetailsElement>("settings").open = true;
    $("args").focus();
    return;
  }
  $("nonet").hidden = true;
  $<HTMLButtonElement>("run").disabled = true;
  const chosen = await chooseNetwork();
  $<HTMLButtonElement>("run").disabled = false;
  if (chosen.why) {
    pending = job;
    showPanel($("nonet"), job.text, { distro: distroNow(), arch: archNow(), cpus: cpusNow(), memoryMiB: memNow() }, chosen.why, args);
    return;
  }
  await run(job, chosen.network, chosen);
}

async function run(job: Job, network: Network, found: { foundMs?: number; silent?: number } = {}) {
  if (running) return;
  running = true;
  kept = false;
  const { script, source, text } = job;
  const arch = archNow(), distro = distroNow();
  const name = `${DISTROS[distro].name} ${arch}`;
  const graceS = number("grace"), timeoutS = number("timeout");
  const shell = shellOf(script);
  const typed = argsNow();
  const args = Array.isArray(typed) ? typed : [];
  const names = runNames(text, source === "stdin", shell, args);
  w.__done = undefined;
  w.__report = undefined;

  $("run-title").textContent = names.source;
  $("run-meta").textContent = `${script.length.toLocaleString("en")} bytes · ${shell} · ${name}`;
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

    const loading = (step = tm.step({ tag: "wait", text: `Loading the ${name} machine` }));
    let compiling: Step | undefined;
    let restoring: Step | undefined;
    let memoryMiB = memNow();
    let cpus = cpusNow();
    let booting: Step | undefined;
    // Whether the network reaches the internet, asked while the machine loads.
    const probing = probeNetwork(network);
    let exit: ScriptEnd | undefined;
    let watching: Step | undefined;
    let watchedMs = 0;
    let collecting: Step | undefined;
    // What the terminal shows next, in order: the network's test ends before the script's output is shown.
    let shown: Promise<void> = Promise.resolve();
    const then = (f: () => void) => void (shown = shown.then(f));
    // The kernel runs in the worker (runner.ts); this thread only draws what it says.
    const rep = await new Promise<Report>((resolve, reject) => {
      const wk = runner();
      wk.onerror = (e) => {
        // A worker that failed is not used again: the next run starts another.
        wk.terminate();
        worker = undefined;
        reject(new Error(e.message || "the machine's worker failed"));
      };
      wk.onmessage = (ev: MessageEvent<RunEvent>) => {
        const m = ev.data;
        switch (m.t) {
          case "progress":
            return loading.set(downloadingLine(name, m.got, m.total));
          case "fetched":
            loading.set(machineLine(name, m.f, loading.elapsed));
            step = compiling = tm.step({ tag: "wait", text: "Compiling the kernel" });
            return;
          // Compiled once per page: a later run has no time to say.
          case "compiled":
            return compiling?.set({ tag: "ok", text: "Compiled the kernel", took: m.ms > 0 ? took(m.ms) : undefined });
          case "booting":
            step = booting = tm.step({ tag: "wait", text: bootingLine(cpus, memoryMiB) });
            return;
          case "booted":
            return booting?.set({ tag: "ok", text: bootedLine(cpus, memoryMiB), took: took(m.ms) });
          case "loaded":
            memoryMiB = m.memoryMiB;
            cpus = m.cpus;
            step = restoring = tm.step({ tag: "wait", text: "Restoring the machine" });
            return;
          case "sample":
            return mon.push(m.s, m.st);
          case "output":
            return then(() => tm.write(m.stream, m.chunk));
          case "kept":
            kept = true;
            return;
          case "gone":
            kept = false;
            return;
          case "asked":
            // The script reads its terminal: the reader may answer it, as at their own.
            return then(() => {
              tm.listen((keys) => wk.postMessage({ keys } satisfies KeysRequest));
              $("ask").hidden = false;
            });
          case "exit":
            return then(() => {
              // 4. The end, and the watch after it: unpipe's own steps again.
              const end = m.end;
              exit = end;
              tm.stopListening();
              $("ask").hidden = true;
              tm.endOutput();
              tm.blank();
              step = tm.step(exitLine(end));
              if (!end.timedOut && !end.stopped) step = watching = tm.step(watchLine({ graceS }), true);
            });
          case "disk":
            // Said at once, in the output's order: what follows may be its doing.
            return then(() => void tm.step({ tag: "err", text: m.problem.charAt(0).toUpperCase() + m.problem.slice(1) }));
          case "phase":
            return phase(m.phase);
          case "done":
            return resolve(m.report);
          case "error":
            tm.stopListening();
            $("ask").hidden = true;
            return reject(new Error(m.message));
        }
      };
      const phase = (name: string) => {
        if (name === "restore" && restoring) {
          const r = restoring;
          r.set({ tag: "ok", text: "Restored the machine", took: took(r.elapsed) });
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
            tm.ready("/logo.svg", `Ready in ${seconds(performance.now() - t0)}`, `${DISTROS[distro].name} · ${arch} · ${cpus} CPU · ${gib(memoryMiB)}`);
            tm.prompt(names.command);
          })();
        }
        if (name === "script") mon.mark(); // the watch begins
        if (name === "grace") {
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
      };
      const req: RunRequest = {
        index,
        machine: `${distro}-${arch}`,
        mib: memNow(),
        cpus: cpusNow(),
        args,
        network,
        script,
        shell,
        source,
        timeoutMs: timeoutS * 1000,
        graceMs: graceS * 1000,
        version: pkg.version,
        cols: tm.columns(),
      };
      wk.postMessage(req);
    });
    await shown;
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
    // The command that opened this page is not needed past its run: it stops.
    const local = localProxy(location.hash);
    if (local) releaseLocal(local.port, local.token);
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
  share.title = "Uploads the report, with the script in it. Asks first.";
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
    ask();
  });
  // Said before anything is uploaded: what goes, who can read it, and what to look for.
  const ask = () => {
    const panel = el("section", "panel", "");
    const go = el("button", "btn primary", "upload it"), no = el("button", "btn", "cancel");
    go.id = "share-go";
    no.id = "share-cancel";
    const row = el("div", "row panel-row", "");
    row.append(go, no);
    panel.append(
      el("h2", "", "Share this report?"),
      el("p", "", `It uploads to ${location.host}: the script, its arguments, all it printed, and every file, command and connection. Anyone with the link can read it.`),
      el("p", "", "Look for passwords and tokens in it first."),
    );
    if (rep.script.args?.length) panel.append(el("p", "", `Its arguments: ${rep.script.args.map(shellQuote).join(" ")}`));
    if (rep.run.input?.typed) panel.append(el("p", "", "You typed in its terminal: what it echoed is in the output."));
    panel.append(row);
    no.addEventListener("click", () => {
      line.hidden = true;
      share.disabled = false;
    });
    go.addEventListener("click", async () => {
      go.disabled = no.disabled = true;
      const r = await upload(rep);
      share.disabled = false;
      if ("error" in r) return line.replaceChildren(el("span", "bad", `Could not share it: ${r.error}`));
      link = r.link;
      const a = el("a", "", link);
      a.href = link;
      const shared = el("p", "", "Shared: ");
      shared.append(a, document.createElement("br"), el("span", "dim", "Anyone with the link can read it, script included."));
      const unshare = el("p", "", "");
      if (r.deleteLink) {
        const d = el("a", "", r.deleteLink);
        d.href = r.deleteLink;
        d.id = "delete-link";
        unshare.append("To delete it: ", d, document.createElement("br"), el("span", "dim", "Shown only now: keep it to yourself, and somewhere safe."));
      } else unshare.append(el("span", "dim", "This same report was already shared: only its first delete link works."));
      line.replaceChildren(shared, unshare);
      share.textContent = "copy link";
    });
    share.disabled = true;
    line.replaceChildren(panel);
    line.hidden = false;
  };
  // The machine as the script left it: a shell in it, for whoever wants to look around.
  const box = $("shell");
  box.hidden = true;
  const actions = [json, share];
  if (kept) {
    const look = el("button", "btn", "open a shell");
    look.id = "look";
    look.title = "In the machine as the script left it. It has no network, and nothing you do there changes the report.";
    actions.unshift(look);
    look.addEventListener("click", async () => {
      look.disabled = true;
      try {
        // Its terminal is a script of its own, loaded only for this.
        const at = "/shell.js";
        const { openShell } = (await import(at)) as typeof import("./shell.ts");
        await openShell(box, runner());
      } catch (e) {
        box.textContent = `The shell could not be opened: ${e instanceof Error ? e.message : String(e)}`;
        box.hidden = false;
      }
      look.disabled = !kept;
      if (!kept) look.title = "The machine is gone: run the script again for another.";
    });
  }
  // A pasted one-liner is shown as it was typed: the report itself does not record its words.
  const oneLiner = rep.script.source !== "stdin" && !names.command.startsWith(`${rep.script.shell} install.sh`);
  renderReportView($("report"), rep, { actions, ...(oneLiner ? names : {}) });
  // The share line sits right under the verdict.
  $("report").querySelector(".verdict")?.after(line, box);
}

function download(rep: Report) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([JSON.stringify(rep, null, 2) + "\n"], { type: "application/json" }));
  a.download = `unpipe-${rep.script.sha256.slice(0, 12)}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

/** The largest share the server takes, as sent (crates/server/src/reports.rs MAX_SHARE). */
const MAX_SHARE = 4 << 20;

async function upload(rep: Report): Promise<{ link: string; deleteLink?: string } | { error: string }> {
  try {
    // Gzipped: a report is mostly paths and names, and shrinks about tenfold.
    const json = new Blob([JSON.stringify({ report: rep })]);
    const body = await new Response(json.stream().pipeThrough(new CompressionStream("gzip"))).arrayBuffer();
    if (body.byteLength > MAX_SHARE) return { error: `the report is ${(body.byteLength / 2 ** 20).toFixed(1)} MiB gzipped, over the ${MAX_SHARE / 2 ** 20} MiB a share can be` };
    const r = await fetch("/api/reports", { method: "POST", headers: { "Content-Type": "application/json", "Content-Encoding": "gzip" }, body });
    if (!r.ok) return { error: `${r.status} ${(await r.text()).slice(0, 200)}` };
    const got = (await r.json()) as { id: string; delete?: string };
    const link = new URL(`/r/${encodeURIComponent(got.id)}`, location.href).href;
    return got.delete ? { link, deleteLink: `${link}#d=${got.delete}` } : { link };
  } catch (e) {
    return { error: e instanceof Error ? e.message : String(e) };
  }
}

// ---- the start page ----

/** What "run it yourself" on a shared report (/#r=ID) brings: its script, when it kept one, its arguments and its machine. */
interface SharedRun {
  text?: string;
  source: string;
  sha256: string;
  args: string[];
  distro: Distro;
  arch: Arch;
  mem: number;
  cpus: number;
}

/** A shared report's run, read with care: a stranger wrote it. */
async function sharedRun(id: string): Promise<SharedRun | { error: string }> {
  const r = await fetch(`/api/reports/${id}`).catch(() => undefined);
  if (!r?.ok) return { error: "The shared report could not be loaded: paste the script to run it." };
  const rep = ((await r.json().catch(() => undefined)) as { report?: Report } | undefined)?.report;
  const s = rep?.script;
  if (!rep || rep.schema !== 2 || typeof s?.sha256 !== "string") return { error: "That is not a report this page can read: paste the script to run it." };
  // Only the script its hash names, and no bigger than one the page takes.
  let text = typeof s.text === "string" ? s.text : undefined;
  if (text !== undefined) {
    const bytes = new TextEncoder().encode(text);
    if (bytes.length > MAX_SCRIPT || (await sha256(bytes)) !== s.sha256) text = undefined;
  }
  const args = Array.isArray(s.args) && s.args.every((a) => typeof a === "string") ? (checkArgs(s.args) ?? []) : [];
  const env = rep.environment ?? {};
  return { text, source: String(s.source), sha256: s.sha256, args, distro: isDistro(env.distro) ? env.distro : "debian", arch: env.arch === "aarch64" ? "arm64" : "x86_64", mem: Number(env.memoryMiB), cpus: Number(env.cpus) };
}

async function main() {
  const script = $<HTMLTextAreaElement>("script");
  // A script from the terminal: shown read-only, and "stdin" in the report.
  let piped: Uint8Array | null = null;
  /** Where the script came from, when not the terminal or a paste: a shared report. */
  let from: string | undefined;
  /** The hash of a shared report's script it kept no copy of: a run says if it is the same. */
  let expected: string | undefined;
  const lead = (text: string) => {
    $("read").textContent = text;
    $("read").hidden = false;
  };
  const bar = () => {
    const f = scriptFacts(script.value, !!piped);
    $("title").textContent = f.title || "no script yet";
    $("title").classList.toggle("dim", !f.title);
    $("meta").textContent = from ?? f.meta;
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
  // What this server has no machine for cannot be chosen.
  const listed = Object.values(index?.machines ?? {});
  const pick = (name: string, value: string | null | undefined) => {
    for (const r of radios(name)) if (r.value === value && !r.disabled) r.checked = true;
  };
  for (const name of ["distro", "arch"] as const) {
    for (const r of radios(name)) r.disabled = !!index && !listed.some((m) => m?.[name] === r.value);
    pick(name, params.get(name));
  }
  if (index && !index.machines[machineNow()]) {
    pick("distro", listed[0]?.distro);
    pick("arch", listed[0]?.arch);
  }
  pick("mem", params.get("mem"));
  pick("cpus", params.get("cpus"));
  if (index) void forgetOld(index);
  refreshNote = () => void settingsChanged(index);
  refreshNote();
  $("settings").addEventListener("input", refreshNote);

  $("run").addEventListener("click", () => {
    const text = script.value;
    if (expected && text.trim())
      void sha256(piped ?? new TextEncoder().encode(text)).then((h) =>
        lead(h === expected ? "This is the script the shared report ran." : "This is not the script the shared report ran: its sha256 differs."),
      );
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
    // unpipe -- ARGS: the script's arguments, shown in the settings, where they can be changed.
    const given = argsFromFragment(location.hash);
    if (given.length) {
      $<HTMLInputElement>("args").value = given.map(shellQuote).join(" ");
      void settingsChanged(null);
    }
    // Shown, never run on its own: a link can carry any script, so the reader starts it.
    // A block as tall as the script, not a text box.
    const text = new TextDecoder().decode(piped);
    script.value = text;
    script.hidden = true;
    $("readonly").textContent = text;
    $("readonly").hidden = false;
    $("read").hidden = false;
    bar();
    return;
  }

  // "run it yourself" on a shared report: its script (shown, never run on
  // its own), its arguments (shown in the settings) and its machine.
  const shared = /^#r=([0-9a-f]{64})$/.exec(location.hash)?.[1];
  if (!shared) return;
  const got = await sharedRun(shared);
  if ("error" in got) return lead(got.error);
  pick("distro", got.distro);
  pick("arch", got.arch);
  pick("mem", String(got.mem));
  pick("cpus", String(got.cpus));
  if (got.args.length) {
    $<HTMLInputElement>("args").value = got.args.map(shellQuote).join(" ");
    $<HTMLDetailsElement>("settings").open = true;
  }
  refreshNote();
  from = "from a shared report";
  if (got.text === undefined) {
    expected = got.sha256;
    lead(`The shared report kept no copy of its script (sha256 ${got.sha256.slice(0, 16)}…): paste it, and a run says if it is the same.`);
  } else if (got.source === "stdin") {
    // As it came: read-only, and "stdin" in the new report.
    piped = new TextEncoder().encode(got.text);
    script.value = got.text;
    script.hidden = true;
    $("readonly").textContent = got.text;
    $("readonly").hidden = false;
    lead("From a shared report: read it first. Nothing runs until you press run.");
  } else {
    script.value = got.text;
    lead("From a shared report: read it first. Nothing runs until you press run.");
  }
  bar();
}

void main();
