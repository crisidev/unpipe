// The report, as DOM: the verdict, the findings by severity, the output
// window and the files, network and programs sections. Shared by the page
// (main.ts) and a shared report (shared.ts), whose JSON a stranger wrote.
// Everything the machine chose (paths, argv, host names, output) goes in as
// text, through esc() (text.ts): never as HTML.
import { DISK_UNREADABLE, type Report } from "../../core/src/report.ts";
import { esc, factsLine, NETWORK, outputWindow, plural, programCount, reportNames, runStatus, seconds, short, splitLines } from "./text.ts";

const h = <K extends keyof HTMLElementTagNameMap>(tag: K, cls?: string | null, text?: string) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
};

/** A list that shows `cap` lines, then a "show all" button. Lines are built on demand. */
function lines<T>(items: T[], make: (x: T) => HTMLElement, cap: number): HTMLElement {
  const ul = h("ul", "lines");
  const wrap = h("div");
  const add = (from: number, to: number) => {
    for (const x of items.slice(from, to)) ul.append(make(x));
  };
  add(0, cap);
  wrap.append(ul);
  if (items.length > cap) {
    const more = h("button", "more", `show all ${items.length.toLocaleString("en")}`);
    more.type = "button";
    more.addEventListener("click", () => {
      add(cap, items.length);
      more.remove();
    });
    wrap.append(more);
  }
  return wrap;
}

/** "what ← who (pid 12)": the actor goes dim. */
function withActor(text: unknown): HTMLElement {
  const li = h("li");
  const t = short(text);
  const i = t.lastIndexOf(" ← ");
  if (i < 0) li.textContent = t;
  else li.append(t.slice(0, i), h("span", "by", t.slice(i)));
  return li;
}

function section(name: string, summary: string, body: HTMLElement[]): HTMLElement {
  const d = h("details", "sec");
  const s = h("summary");
  s.append(h("b", null, name), h("span", null, summary));
  const b = h("div", "body");
  b.append(...body);
  d.append(s, b);
  return d;
}

const SEVERITIES = ["warn", "notice", "info"] as const;
const severity = (s: unknown) => SEVERITIES.find((x) => x === s) ?? "info";
const list = <T>(x: T[] | undefined): T[] => (Array.isArray(x) ? x : []);

export interface ReportViewOptions {
  /** Nodes for the right of the verdict (download, share). */
  actions?: HTMLElement[];
  /** What the page knows and the report does not record: a pasted one-liner's own words. */
  source?: string;
  command?: string;
}

/** Renders rep into root. It throws on a report that is not one (shared.ts catches). */
export function renderReportView(root: HTMLElement, rep: Report, opts: ReportViewOptions = {}): void {
  root.replaceChildren();
  const r = rep.run;

  // --- verdict ---
  const programs = programCount(rep);
  const names = reportNames(rep.script);
  const status = runStatus(r);
  const verdict = h("div", "verdict");
  const what = h("div", "what");
  const st = h("p", "status");
  st.append(h("span", status.cls, status.text), ` after ${seconds(Number(r.durationMs) || 0)} · ${plural(programs, "program")} run`);
  what.append(h("p", "source", opts.source ?? names.source), h("p", "command", opts.command ?? names.command), st, h("p", "facts", factsLine(rep)));
  verdict.append(what, ...(opts.actions ?? []));
  root.append(verdict);
  if (!r.integrity.complete) {
    const p = h("section", "panel red");
    const broken = list(r.integrity.problems).some((x) => typeof x === "string" && x.startsWith(DISK_UNREADABLE));
    if (broken) p.append(h("h2", null, "The machine broke during the run."), h("p", null, "Its disk stopped reading, so what failed after that may be unpipe's failure, not the script's. Run it again."));
    else p.append(h("h2", null, "The recording is incomplete."), h("p", null, "Treat this report as a lower bound."));
    p.append(lines(list(r.integrity.problems), (x) => h("li", null, esc(x)), 6));
    root.append(p);
  }

  // --- two columns on a wide screen: findings, then everything else ---
  const cols = h("div", "cols"), main = h("div"), side = h("div");
  cols.append(main, side);
  root.append(cols);

  // --- findings: warn, notice, info ---
  const findings = list(rep.findings);
  const head = h("h2", "label");
  head.append(h("b", null, "findings"));
  for (const sev of SEVERITIES) {
    const n = findings.filter((f) => severity(f.severity) === sev).length;
    if (!n) continue;
    if (head.childNodes.length > 1) head.append(" · ");
    head.append(h("span", sev, `${n} ${sev}`));
  }
  main.append(head);
  if (!findings.length) main.append(h("p", "none", "Nothing stood out."));
  for (const sev of SEVERITIES)
    for (const f of findings.filter((x) => severity(x.severity) === sev)) {
      const evidence = list(f.evidence);
      const d = h("details", `finding ${sev}-f`);
      d.open = sev === "warn";
      const sum = h("summary");
      sum.append(h("span", `sev ${sev}`, sev), h("span", "title", esc(f.title)), h("span", "n", String(evidence.length)));
      const body = h("div", "body");
      if (f.explain) body.append(h("p", "explain", esc(f.explain)));
      body.append(lines(evidence, (e) => withActor(e?.text), 6));
      d.append(sum, body);
      main.append(d);
    }

  // --- output: what the script printed, stdout then stderr (tinted) ---
  const stdout = splitLines(String(rep.output.stdout ?? "")), stderr = splitLines(String(rep.output.stderr ?? ""));
  const win = h("div", "win");
  const bar = h("div", "win-bar");
  bar.append(h("span", "win-title", "output"), h("span", "win-meta", `stdout ${plural(stdout.length, "line")} · stderr ${plural(stderr.length, "line")}`));
  const out = h("div", "out");
  // Long output: the first and last lines of each stream, the rest behind "show all".
  const stream = (xs: string[], name: "stdout" | "stderr") => {
    const row = (t: string) => h("div", name === "stderr" ? "err" : null, esc(t, true));
    const w = outputWindow(xs);
    out.append(...w.head.map(row));
    if (!w.hidden.length) return;
    const more = h("button", "more", `show all ${xs.length.toLocaleString("en")} lines of ${name}`);
    more.type = "button";
    more.addEventListener("click", () => more.replaceWith(...w.hidden.map(row)));
    out.append(more, ...w.tail.map(row));
  };
  if (!stdout.length && !stderr.length) out.append(h("div", "none", "The script printed nothing."));
  stream(stdout, "stdout");
  stream(stderr, "stderr");
  win.append(bar, out);
  side.append(win);

  // --- the rest: closed ---
  const rest = h("div", "rest");
  side.append(rest);

  const fl = rep.files;
  const created = list(fl.created), modified = list(fl.modified), deleted = list(fl.deleted), transient = list(fl.transient);
  type FileLine = { path: string; by?: string; type?: string; trusted?: boolean };
  const fileLine = (cls: string, mark: string) => (x: FileLine) => {
    const li = h("li");
    li.append(h("span", cls, `${mark} `), short(x.path));
    if (x.by) li.append(h("span", "by", ` ← ${esc(x.by)}`));
    if (x.trusted === false) li.append(h("span", "by", "  (read in the run VM)"));
    return li;
  };
  const group = (label: string, cls: string, mark: string, xs: FileLine[]): HTMLElement[] => {
    if (!xs.length) return [];
    const files = xs.filter((x) => x.type !== "d");
    const dirs = xs.length - files.length;
    return [h("h3", null, `${label}${dirs ? ` (and ${plural(dirs, "directory", "directories")})` : ""}`), lines(files, fileLine(cls, mark), 40)];
  };
  const fileBody = [...group("created", "add", "+", created), ...group("modified", "mod", "~", modified), ...group("deleted", "del", "-", deleted)];
  if (transient.length) fileBody.push(h("h3", null, `${plural(transient.length, "file")} made and removed again during the run`));
  if (!fileBody.length) fileBody.push(h("p", "none", "No file changed."));
  rest.append(section("files", `${created.length.toLocaleString("en")} created · ${modified.length.toLocaleString("en")} modified · ${deleted.length.toLocaleString("en")} deleted`, fileBody));

  const connections = list(rep.network.connections), lookups = list(rep.network.lookups);
  type Conn = (typeof connections)[number] & { count: number };
  const seen = new Map<string, Conn>();
  for (const c of connections) {
    const k = `${c.verdict} ${c.name ?? c.dnsName ?? c.host}:${c.port}/${c.transport}`;
    const e = seen.get(k);
    if (e) e.count++;
    else seen.set(k, { ...c, count: 1 });
  }
  // Refused first.
  const conns = [...seen.values()].sort((a, b) => Number(a.verdict === "allowed") - Number(b.verdict === "allowed"));
  const refused = connections.filter((c) => c.verdict !== "allowed").length;
  const netBody: HTMLElement[] = [];
  if (conns.length)
    netBody.push(
      h("h3", null, "connections"),
      lines(conns, (c) => {
        const ok = c.verdict === "allowed";
        const li = h("li");
        li.append(h("span", ok ? "add" : "del", ok ? "✓ " : "✗ "), `${esc(c.name ?? c.dnsName ?? c.host)}:${esc(c.port)}`);
        const tail = [c.protocol ? esc(c.protocol) : null, ok ? null : `refused: ${esc(c.reason ?? "offline")}`, c.mismatch ? "name mismatch" : null, c.count > 1 ? `×${c.count}` : null].filter((x) => x !== null);
        if (tail.length) li.append(h("span", "by", `  ${tail.join(" · ")}`));
        return li;
      }, 20),
    );
  if (lookups.length)
    netBody.push(
      h("h3", null, "lookups"),
      lines(lookups, (l) => {
        const li = h("li", null, esc(l.name));
        const addresses = list(l.addresses);
        li.append(h("span", "by", addresses.length ? `  ${addresses.map((a) => esc(a)).join(", ")}` : "  no answer"));
        return li;
      }, 20),
    );
  if (!netBody.length) netBody.push(h("p", "none", "The script made no connection."));
  const kind = NETWORK[rep.environment.network] ?? "network unknown";
  rest.append(section("network", `${kind} · ${plural(lookups.length, "lookup")} · ${connections.length - refused} allowed · ${refused} refused`, netBody));

  // Distinct command lines, in order. A program built for another architecture than the machine's is marked.
  const native = rep.environment.arch === "x86_64" ? "x86-64" : undefined;
  const cmds = new Map<string, number>();
  for (const p of list(rep.processes))
    for (const e of list(p.execs)) {
      const cmd = (list(e.argv).join(" ") || String(e.exe)) + (e.isa && e.isa !== native ? ` [${e.isa}]` : "");
      cmds.set(cmd, (cmds.get(cmd) ?? 0) + 1);
    }
  rest.append(
    section("programs", `${programs.toLocaleString("en")} run`, [
      lines([...cmds], ([cmd, n]) => {
        const li = h("li", null, esc(cmd.slice(0, 160)));
        if (n > 1) li.append(h("span", "by", ` ×${n}`));
        return li;
      }, 25),
    ]),
  );
}
