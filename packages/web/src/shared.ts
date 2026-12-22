// A shared report, /r/<sha256>: made in someone's browser, so unverified.
// Its JSON is a stranger's: what does not render as a report is not shown.
import type { Report } from "../../core/src/report.ts";
import { renderReportView } from "./reportview.ts";

const $ = (id: string) => document.getElementById(id)!;

const w = window as unknown as { __done?: string };

/** One line of text in place of the report. */
function say(text: string) {
  $("unverified").hidden = true;
  $("report").className = "";
  $("report").textContent = text;
}

async function main() {
  const id = /^\/r\/([0-9a-f]{64})$/.exec(location.pathname)?.[1];
  if (!id) return say("No such report.");
  const r = await fetch(`/api/reports/${id}`).catch(() => undefined);
  if (!r?.ok) return say(r?.status === 404 ? "No such report." : `Could not load the report${r ? ` (HTTP ${r.status})` : ""}.`);
  const doc = (await r.json().catch(() => undefined)) as { report?: Report } | undefined;
  const rep = doc?.report;
  if (!rep || rep.schema !== 2 || !Array.isArray(rep.findings)) return say("This is not a report this page can read.");
  // Built aside: a report that breaks half-way shows nothing of itself.
  const view = document.createElement("div");
  try {
    renderReportView(view, rep, { address: true, claimed: true });
  } catch {
    return say("This is not a report this page can read.");
  }
  view.id = "report";
  $("report").replaceWith(view);
  $("unverified").hidden = false;
  // The start page, with this report's script, arguments and machine (main.ts reads #r=).
  $("rerun").addEventListener("click", () => location.assign(`/#r=${id}`));
}

void main().finally(() => (w.__done = "ok"));
