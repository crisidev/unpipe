// A shared report, /r/<sha256>: made in someone's browser, so unverified.
import { renderReport, type Report } from "../../core/src/report.ts";

const $ = (id: string) => document.getElementById(id)!;

const w = window as unknown as { __done?: string };

async function main() {
  const id = /^\/r\/([0-9a-f]{64})$/.exec(location.pathname)?.[1];
  if (!id) return void ($("report").textContent = "No such report.");
  const r = await fetch(`/api/reports/${id}`);
  if (!r.ok) return void ($("report").textContent = r.status === 404 ? "No such report." : `Could not load it (HTTP ${r.status}).`);
  const doc = (await r.json()) as { report?: Report };
  const rep = doc.report;
  if (!rep || rep.schema !== 2 || !Array.isArray(rep.findings)) return void ($("report").textContent = "This is not a report this page can read.");
  $("facts").textContent = `script ${rep.script.url ?? `(${rep.script.source})`} · sha256 ${rep.script.sha256} · unpipe ${rep.unpipe}`;
  try {
    $("report").textContent = renderReport(rep, { color: false });
  } catch {
    $("report").textContent = "This report is malformed.";
  }
}

void main().finally(() => (w.__done = "ok"));
