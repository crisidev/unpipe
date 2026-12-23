// The report, as DOM: the verdict, then five tabs with their counts
// (findings, output, files, network, programs; on a wide screen the findings
// stay beside the other four). A finding's evidence links to the program,
// file or connection it is about, which is then shown and lit; each of those
// links back to the findings that name it, and files and connections to the
// program that made them. Shared by the page (main.ts) and a shared report
// (shared.ts), whose JSON a stranger wrote: everything the machine chose
// (paths, argv, host names, output) goes in as text, through esc() (text.ts)
// or the terminal's renderer (ansi.ts), never as HTML, and no class name or
// style comes from the report.
import { DISK_UNREADABLE, inputNote, type Report } from "../../core/src/report.ts";
import { renderTerminal, type Span } from "./ansi.ts";
import { at, buildModel, closedAtFirst, lasted, parseHash, pidOfActor, tabOf, targetHash, targetKey, userName, visibleRows, type Tab, type Target } from "./reportmodel.ts";
import { spanNodes } from "./term.ts";
import { esc, factsLine, NETWORK, outputWindow, plural, programCount, reportNames, runStatus, seconds, short, splitLines } from "./text.ts";

const h = <K extends keyof HTMLElementTagNameMap>(tag: K, cls?: string | null, text?: string) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
};

const count = (n: number) => n.toLocaleString("en");

/**
 * A list that shows `cap` rows, then "show all". Rows are built as they are
 * shown; reveal(i) shows as far as row i and returns it.
 */
class Rows<T> {
  readonly el = h("div");
  readonly #ul = h("ul", "lines");
  readonly #more = h("button", "more");
  readonly #made: HTMLElement[] = [];
  #items: T[] = [];
  readonly #make: (x: T, i: number) => HTMLElement;
  readonly #cap: number;

  constructor(make: (x: T, i: number) => HTMLElement, cap: number, items: T[] = []) {
    this.#make = make;
    this.#cap = cap;
    this.#more.type = "button";
    this.#more.addEventListener("click", () => this.#grow(this.#items.length));
    this.el.append(this.#ul, this.#more);
    this.set(items);
  }

  set(items: T[]): void {
    this.#items = items;
    this.#made.length = 0;
    this.#ul.replaceChildren();
    this.#grow(this.#cap);
  }

  #grow(to: number): void {
    const end = Math.min(to, this.#items.length);
    for (let i = this.#made.length; i < end; i++) {
      const e = this.#make(this.#items[i], i);
      this.#made.push(e);
      this.#ul.append(e);
    }
    this.#more.hidden = this.#made.length >= this.#items.length;
    this.#more.textContent = `show all ${count(this.#items.length)}`;
  }

  reveal(i: number): HTMLElement | undefined {
    if (i < 0 || i >= this.#items.length) return undefined;
    this.#grow(i + 1 + this.#cap);
    return this.#made[i];
  }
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

const SEVERITIES = ["warn", "notice", "info"] as const;
const severity = (s: unknown) => SEVERITIES.find((x) => x === s) ?? "info";
const list = <T>(x: T[] | undefined): T[] => (Array.isArray(x) ? x : []);
const lower = (s: string) => s.toLowerCase();

export interface ReportViewOptions {
  /** Nodes for the right of the verdict (download, share). */
  actions?: HTMLElement[];
  /** What the page knows and the report does not record: a pasted one-liner's own words. */
  source?: string;
  command?: string;
  /**
   * The page's address follows what is shown (#files, #program=12, …) and
   * the report opens at the address's: a shared report, whose address is
   * its own. Not the page that ran it, whose fragment holds the script.
   */
  address?: boolean;
  /**
   * The report is someone else's word (a shared one): its outcome is shown as
   * what it claims, in no colour of its own, so a hand-made "exit 0, nothing
   * stood out" never looks like a run this page saw.
   */
  claimed?: boolean;
}

/** Rows a list shows before "show all". */
const FILE_ROWS = 60;
const PROGRAM_ROWS = 250;
const OUTPUT_ROWS = 60;
/** A command line longer than this is cut: the report holds it whole. */
const COMMAND_CHARS = 4000;

/** Renders rep into root. It throws on a report that is not one (shared.ts catches). */
export function renderReportView(root: HTMLElement, rep: Report, opts: ReportViewOptions = {}): void {
  root.replaceChildren();
  root.classList.add("rv");
  const r = rep.run;
  const model = buildModel(rep);
  const findings = list(rep.findings);

  // ---- links ----

  /** How to show each kind of target: set by the panes below. */
  const locate: { [K in Target["kind"]]?: (t: Extract<Target, { kind: K }>) => HTMLElement | undefined } = {};
  let lit: HTMLElement | undefined;
  const tabs = new Map<Tab, HTMLButtonElement>();
  const showTab = (tab: Tab) => {
    root.dataset.tab = tab;
    for (const [name, b] of tabs) b.setAttribute("aria-selected", String(name === tab));
  };
  /** Shows a target: its tab, then the thing itself, lit and in view. */
  const go = (t: Target): void => {
    showTab(tabOf(t));
    lit?.classList.remove("hit");
    lit = undefined;
    if (t.kind === "tab") return;
    const e = (locate[t.kind] as ((t: Target) => HTMLElement | undefined) | undefined)?.(t);
    if (!e) return;
    for (let d = e.closest("details"); d; d = d.parentElement?.closest("details") ?? null) d.open = true;
    e.classList.add("hit");
    lit = e;
    e.scrollIntoView({ block: "center" });
  };
  const follow = (t: Target) => {
    go(t);
    if (opts.address) history.pushState(null, "", targetHash(t));
  };
  /** A link to a target: an address of its own where the page's address is the report's. */
  const link = (t: Target, text: string, cls = "ref"): HTMLAnchorElement => {
    const a = h("a", cls, text);
    if (opts.address) a.href = targetHash(t);
    else {
      a.tabIndex = 0;
      a.setAttribute("role", "link");
      a.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter") follow(t);
      });
    }
    a.addEventListener("click", (ev) => {
      if (ev.metaKey || ev.ctrlKey || ev.shiftKey) return;
      ev.preventDefault();
      follow(t);
    });
    return a;
  };
  /** The findings that name a target, as links back to them. */
  const flags = (t: Target): HTMLElement | undefined => {
    const of = model.findingsOf.get(targetKey(t));
    if (!of?.length) return undefined;
    const box = h("span", "flags");
    for (const fi of of) {
      const f = findings[fi];
      const title = esc(f.title);
      const a = link({ kind: "finding", id: String(f.id) }, `⚑ ${title.length > 56 ? `${title.slice(0, 55)}…` : title}`, `flag ${severity(f.severity)}`);
      a.title = title;
      box.append(a);
    }
    return box;
  };
  /** The worst severity among the findings that name a target, for the row's edge. */
  const flagged = (t: Target): string => {
    const of = model.findingsOf.get(targetKey(t)) ?? [];
    const sev = SEVERITIES.find((s) => of.some((fi) => severity(findings[fi].severity) === s));
    return sev ? ` flagged ${sev}-f` : "";
  };
  /** "← dash (pid 12) +1.2s": who did it, as a link to the program when the report lists it. */
  const actor = (by: unknown, when: unknown): HTMLElement | undefined => {
    if (typeof by !== "string" || !by) return undefined;
    const box = h("span", "by", " ← ");
    const i = model.programOfPid(pidOfActor(by));
    box.append(i === undefined ? esc(by) : link({ kind: "program", i }, esc(by)));
    const t = at(when);
    if (t) box.append(` ${t}`);
    return box;
  };

  // ---- verdict ----

  const programs = programCount(rep);
  const names = reportNames(rep.script);
  const status = runStatus(r);
  const verdict = h("div", "verdict");
  const what = h("div", "what");
  const st = h("p", "status");
  const input = inputNote(r.input);
  st.append(opts.claimed ? h("span", "dim", `claims ${status.text}`) : h("span", status.cls, status.text), ` after ${seconds(Number(r.durationMs) || 0)} · ${plural(programs, "program")} run${input ? ` · ${input}` : ""}`);
  if (opts.claimed) what.append(h("p", "claim", "Unverified: what this report says it saw, not what unpipe saw."));
  what.append(h("p", "source", opts.source ?? names.source), h("p", "command", opts.command ?? names.command), st, h("p", "facts", factsLine(rep)));
  verdict.append(what, ...(opts.actions ?? []));
  root.append(verdict);
  if (!r.integrity.complete) {
    const p = h("section", "panel red");
    const broken = list(r.integrity.problems).some((x) => typeof x === "string" && x.startsWith(DISK_UNREADABLE));
    if (broken) p.append(h("h2", null, "The machine broke during the run."), h("p", null, "Its disk stopped reading, so what failed after that may be unpipe's failure, not the script's. Run it again."));
    else p.append(h("h2", null, "The recording is incomplete."), h("p", null, "Treat this report as a lower bound."));
    p.append(new Rows<unknown>((x) => h("li", null, esc(x)), 6, list(r.integrity.problems)).el);
    root.append(p);
  }

  // ---- the tabs, with what each holds ----

  const nav = h("nav", "tabs");
  nav.setAttribute("role", "tablist");
  nav.setAttribute("aria-label", "the report's parts");
  root.append(nav);
  const tab = (name: Tab, n: string, detail: (string | HTMLElement)[]) => {
    const b = h("button", "tab");
    b.type = "button";
    b.dataset.tab = name;
    b.setAttribute("role", "tab");
    const d = h("span", "d");
    d.append(...detail);
    b.append(h("b", null, name), h("span", "n", n), d);
    b.addEventListener("click", () => {
      showTab(name);
      if (opts.address) history.replaceState(null, "", targetHash({ kind: "tab", tab: name }));
    });
    tabs.set(name, b);
    nav.append(b);
  };
  const cols = h("div", "cols");
  root.append(cols);
  const pane = (name: Tab): HTMLElement => {
    const p = h("section", "pane");
    p.dataset.pane = name;
    p.setAttribute("role", "tabpanel");
    cols.append(p);
    return p;
  };

  // ---- findings: warn, notice, info ----

  {
    const p = pane("findings");
    const perSeverity = SEVERITIES.map((sev) => [sev, findings.filter((f) => severity(f.severity) === sev).length] as const).filter(([, n]) => n);
    const tally = (): (string | HTMLElement)[] => (perSeverity.length ? perSeverity.flatMap(([sev, n], i) => [...(i ? [" · "] : []), h("span", sev, `${n} ${sev}`)]) : [opts.claimed ? "nothing stood out, it says" : "nothing stood out"]);
    tab("findings", count(findings.length), tally());
    const head = h("h2", "label");
    head.append(h("b", null, "findings"), ...tally());
    p.append(head);
    if (!findings.length) p.append(h("p", "none", opts.claimed ? "Nothing stood out, it says." : "Nothing stood out."));
    const made = new Map<string, HTMLDetailsElement>();
    const WORD: Record<Exclude<Target["kind"], "tab" | "finding">, string> = { program: "program", file: "file", conn: "connection" };
    for (const sev of SEVERITIES)
      for (const f of findings.filter((x) => severity(x.severity) === sev)) {
        const evidence = list(f.evidence);
        const d = h("details", `finding ${sev}-f`);
        d.open = sev === "warn";
        const sum = h("summary");
        sum.append(h("span", `sev ${sev}`, sev), h("span", "title", esc(f.title)), h("span", "n", String(evidence.length)));
        const body = h("div", "body");
        if (f.explain) body.append(h("p", "explain", esc(f.explain)));
        body.append(
          new Rows<(typeof evidence)[number]>((e) => {
            const li = withActor(e?.text);
            // A program by its pid (which of the curls it was), the rest by kind.
            for (const t of model.targetsOf(e)) if (t.kind !== "tab" && t.kind !== "finding") li.append(" ", link(t, t.kind === "program" ? `pid ${model.nodes[t.i]?.pid ?? "?"} →` : `${WORD[t.kind]} →`));
            return li;
          }, 6, evidence).el,
        );
        d.append(sum, body);
        p.append(d);
        made.set(String(f.id), d);
      }
    locate.finding = (t) => made.get(t.id);
  }

  // ---- output: what the script printed ----

  {
    const p = pane("output");
    const o = rep.output ?? { stdout: "", stderr: "" };
    const win = h("div", "win");
    const bar = h("div", "win-bar");
    const out = h("div", "out");
    /** Long output: its first and last rows, the rest behind "show all". */
    const windowed = <T>(xs: T[], row: (x: T) => HTMLElement, what: string) => {
      const w = outputWindow(xs, OUTPUT_ROWS);
      out.append(...w.head.map(row));
      if (!w.hidden.length) return;
      const more = h("button", "more", `show all ${count(xs.length)} lines${what}`);
      more.type = "button";
      more.addEventListener("click", () => more.replaceWith(...w.hidden.map(row)));
      out.append(more, ...w.tail.map(row));
    };
    let total: number;
    if (o.tty) {
      // A terminal's transcript: both streams as they came, through the terminal's renderer.
      const rows = renderTerminal(String(o.stdout ?? ""));
      total = rows.length;
      bar.append(h("span", "win-title", "output"), h("span", "win-meta", `as its terminal showed it · ${plural(total, "line")}`));
      windowed<Span[]>(rows, (spans) => {
        const d = h("div");
        d.append(...spanNodes(spans));
        return d;
      }, "");
      tab("output", count(total), ["on a terminal"]);
    } else {
      // Two pipes (the dev CLI's runs, and older reports): stdout, then stderr, by stream as on a terminal.
      const stdout = splitLines(String(o.stdout ?? "")), stderr = splitLines(String(o.stderr ?? ""));
      total = stdout.length + stderr.length;
      bar.append(h("span", "win-title", "output"), h("span", "win-meta", `stdout ${plural(stdout.length, "line")} · stderr ${plural(stderr.length, "line")}`));
      windowed(stdout, (t) => h("div", "so", esc(t, true)), " of stdout");
      windowed(stderr, (t) => h("div", /^\++ /.test(t) ? "sx" : "se", esc(t, true)), " of stderr");
      tab("output", count(total), [`stdout ${count(stdout.length)} · stderr ${count(stderr.length)}`]);
    }
    if (!total) out.append(h("div", "none", "The script printed nothing."));
    win.append(bar, out);
    p.append(win);
  }

  // ---- files ----

  {
    const p = pane("files");
    const fl = rep.files ?? { created: [], modified: [], deleted: [], transient: [] };
    type FileLine = { path: string; by?: string; at?: number; type?: string; trusted?: boolean };
    const kinds: { name: string; cls: string; mark: string; all: FileLine[] }[] = [
      { name: "created", cls: "add", mark: "+", all: list(fl.created) },
      { name: "modified", cls: "mod", mark: "~", all: list(fl.modified) },
      { name: "deleted", cls: "del", mark: "-", all: list(fl.deleted) },
      { name: "made and removed again during the run", cls: "by", mark: "·", all: list(fl.transient).map((path) => ({ path })) },
    ];
    const [created, modified, deleted] = kinds.map((k) => k.all.length);
    tab("files", count(created + modified + deleted), [h("span", "add", `+${count(created)}`), " ", h("span", "mod", `~${count(modified)}`), " ", h("span", "del", `-${count(deleted)}`)]);

    const filter = h("input", "filter");
    filter.type = "search";
    filter.placeholder = "filter by path or program";
    filter.setAttribute("aria-label", "filter the files");
    const bar = h("div", "toolbar");
    bar.append(filter);
    p.append(bar);
    const groups = kinds.map((k) => {
      // Directories are listed too, quieter than files (and ending in /), and counted apart.
      const files = k.all;
      const dirs = k.all.filter((x) => x.type === "d").length;
      const d = h("details", "group");
      d.open = true;
      const sum = h("summary");
      const n = h("span", "n");
      sum.append(h("span", k.cls, `${k.mark} `), h("b", null, k.name), n);
      const rows = new Rows<FileLine>((x) => {
        const t: Target = { kind: "file", path: String(x.path) };
        const li = h("li", `frow${flagged(t)}`);
        li.append(h("span", k.cls, `${k.mark} `), x.type === "d" ? h("span", "dim", `${short(x.path)}/`) : short(x.path));
        const who = actor(x.by, x.at);
        if (who) li.append(who);
        if (x.trusted === false) li.append(h("span", "by", "  (read in the run VM)"));
        const fs = flags(t);
        if (fs) li.append(fs);
        return li;
      }, FILE_ROWS);
      d.append(sum, rows.el);
      let shown = files;
      const set = (q: string): boolean => {
        shown = q ? files.filter((x) => lower(String(x.path)).includes(q) || lower(String(x.by ?? "")).includes(q)) : files;
        rows.set(shown);
        n.textContent = ` ${q ? `${count(shown.length)} of ` : ""}${count(files.length)}${dirs ? ` (${plural(dirs, "directory", "directories")})` : ""}`;
        d.hidden = !k.all.length || (!!q && !shown.length);
        return !d.hidden;
      };
      p.append(d);
      return { set, find: (path: string) => rows.reveal(shown.findIndex((x) => x.path === path)), has: (path: string) => files.some((x) => x.path === path) };
    });
    const none = h("p", "none");
    p.append(none);
    const apply = () => {
      const q = lower(filter.value.trim());
      const any = groups.map((g) => g.set(q)).some(Boolean);
      none.textContent = !kinds.some((k) => k.all.length) ? "No file changed." : any ? "" : "No file matches.";
      none.hidden = !none.textContent;
    };
    filter.addEventListener("input", apply);
    apply();
    locate.file = (t) => {
      // The first three groups are the changes a finding names; a filter would hide the row.
      const g = groups.slice(0, 3).find((x) => x.has(t.path));
      if (!g) return undefined;
      if (filter.value) {
        filter.value = "";
        apply();
      }
      return g.find(t.path);
    };
  }

  // ---- network ----

  {
    const p = pane("network");
    const connections = list(rep.network?.connections), lookups = list(rep.network?.lookups);
    const refused = connections.filter((c) => c?.verdict !== "allowed").length;
    tab("network", count(connections.length), [`${count(connections.length - refused)} allowed · `, h("span", refused ? "del" : null, `${count(refused)} refused`)]);
    const kind = NETWORK[rep.environment.network] ?? "network unknown";
    p.append(h("p", "note", `${kind} · ${plural(lookups.length, "lookup")} · ${plural(connections.length, "connection")}`));
    const rows = new Rows<(typeof model.conns)[number]>((g) => {
      const c = g.first;
      const ok = c.verdict === "allowed";
      const t: Target = { kind: "conn", key: g.key };
      const li = h("li", `frow${flagged(t)}`);
      li.append(h("span", ok ? "add" : "del", ok ? "✓ " : "✗ "), esc(g.key));
      const tail = [c.transport === "udp" ? "UDP" : null, c.protocol ? esc(c.protocol) : null, ok ? null : `refused: ${esc(c.reason ?? "offline")}`, c.mismatch ? "name mismatch" : null, g.count > 1 ? `×${g.count}` : null].filter((x) => x !== null);
      if (tail.length) li.append(h("span", "by", `  ${tail.join(" · ")}`));
      if (g.programs.length) {
        const by = h("span", "by", g.maybe ? " ← one of " : " ← ");
        if (g.maybe) by.title = "Several programs connected here; the recording does not say which made each connection.";
        g.programs.slice(0, 4).forEach((i, k) => by.append(k ? ", " : "", link({ kind: "program", i }, `${esc(model.nodes[i].commands.at(-1)?.split(" ")[0].split("/").pop() ?? "?")} (pid ${model.nodes[i].pid})`)));
        if (g.programs.length > 4) by.append(` and ${g.programs.length - 4} more`);
        const when = at(g.at);
        if (when) by.append(` ${when}`);
        li.append(by);
      }
      const fs = flags(t);
      if (fs) li.append(fs);
      return li;
    }, 40, model.conns);
    if (model.conns.length) p.append(h("h3", null, "connections"), rows.el);
    if (lookups.length)
      p.append(
        h("h3", null, "lookups"),
        new Rows<(typeof lookups)[number]>((l) => {
          const li = h("li", null, esc(l?.name));
          const addresses = list(l?.addresses);
          const direct = l?.server !== undefined;
          const tail = [
            // An answer without an address: a TXT record, say.
            addresses.length ? addresses.map((a) => esc(a)).join(", ") : l?.answered ? "answered" : "no answer",
            direct ? `${esc(l.type)} record, asked of ${esc(l.server)}` : null,
          ].filter((x) => x !== null);
          li.append(h("span", "by", `  ${tail.join(" · ")}`));
          return li;
        }, 40, lookups).el,
      );
    if (!model.conns.length && !lookups.length) p.append(h("p", "none", "The script made no connection."));
    locate.conn = (t) => rows.reveal(model.conns.findIndex((g) => g.key === t.key));
  }

  // ---- programs: who started what, when, as whom, and how it ended ----

  {
    const p = pane("programs");
    const { nodes, roots } = model;
    const left = list(r.leftovers).length;
    tab("programs", count(programs), [left ? h("span", "notice", `${count(left)} left running`) : `${plural(nodes.length, "process", "processes")}`]);
    const user = String(rep.environment?.user ?? "user");
    const closed = closedAtFirst(nodes);
    let shown = PROGRAM_ROWS;
    // The script's own tree first; what the system started meanwhile (services
    // the script enabled, systemd's generators) after it, folded when it is a crowd.
    const own = roots.slice(0, 1), others = roots.slice(1);
    let othersOpen = others.length <= 8;
    const underOthers = (i: number) => {
      let a = i;
      while (nodes[a].parent !== undefined) a = nodes[a].parent!;
      return a !== roots[0];
    };
    const filter = h("input", "filter");
    filter.type = "search";
    filter.placeholder = "filter by command or pid";
    filter.setAttribute("aria-label", "filter the programs");
    const button = (text: string, act: () => void) => {
      const b = h("button", "more", text);
      b.type = "button";
      b.addEventListener("click", act);
      return b;
    };
    const bar = h("div", "toolbar");
    bar.append(
      filter,
      button("open all", () => {
        closed.clear();
        draw();
      }),
      button("close all", () => {
        for (const n of nodes) if (n.children.length) closed.add(n.i);
        draw();
      }),
    );
    const table = h("div", "ptable");
    const head = h("div", "prow phead");
    head.append(h("span", "pt", "at"), h("span", "pk", "for"), h("span", "pp", "pid"), h("span", "pu", "user"), h("span", "pc", "command"), h("span", "px", "exit"));
    const body = h("div");
    const more = button("", () => {
      shown = Infinity;
      draw();
    });
    table.append(head, body);
    p.append(bar, table, more);
    if (!nodes.length) p.append(h("p", "none", "The script ran no program."));
    const made = new Map<number, HTMLElement>();
    const row = (i: number, flat: boolean): HTMLElement => {
      const n = nodes[i];
      const t: Target = { kind: "program", i };
      const e = h("div", `prow${flagged(t)}`);
      // The depth is this page's own count (a number, capped), not the report's words.
      if (!flat) e.style.setProperty("--d", String(Math.min(n.depth, 12)));
      const who = userName(n.uid, user);
      const cmd = h("span", "pcmd");
      n.commands.forEach((c, k) => {
        const line = h("span", "cl");
        const text = esc(c.length > COMMAND_CHARS ? `${c.slice(0, COMMAND_CHARS)}…` : c);
        const sp = text.indexOf(" ");
        // A process that ran one program after another: each on its line.
        if (k) line.append(h("span", "by", "↳ "));
        line.append(h("b", null, sp < 0 ? text : text.slice(0, sp)), sp < 0 ? "" : text.slice(sp));
        cmd.append(line);
      });
      cmd.title = "click to show the whole command";
      cmd.addEventListener("click", () => cmd.classList.toggle("open"));
      const pc = h("span", "pc");
      if (n.children.length && !flat) {
        const shut = closed.has(i);
        const tw = h("button", "tw", shut ? "▸" : "▾");
        tw.type = "button";
        tw.setAttribute("aria-expanded", String(!shut));
        tw.setAttribute("aria-label", shut ? "show what it started" : "hide what it started");
        tw.addEventListener("click", () => {
          if (closed.has(i)) closed.delete(i);
          else closed.add(i);
          draw();
        });
        pc.append(tw);
      } else pc.append(h("span", "tw"));
      pc.append(cmd);
      if (!flat && closed.has(i)) pc.append(h("span", "kids", `+${count(n.size - 1)}`));
      const exit = h("span", `px ${n.exit === "" ? "notice" : n.failed ? "bad" : "by"}`, n.exit === "" ? "running" : esc(n.exit));
      e.append(h("span", "pt", at(n.start)), h("span", "pk", lasted(n.took)), h("span", "pp", String(n.pid)), h("span", who === "root" ? "pu root" : "pu", who), pc, exit);
      const notes = h("span", "pf");
      if (n.from !== undefined && n.i !== roots[0]) notes.append(h("span", "by", `started by pid ${n.from}`));
      if (flat && n.parent !== undefined) notes.append(h("span", "by", "started by "), link({ kind: "program", i: n.parent }, `pid ${nodes[n.parent].pid}`));
      const fs = flags(t);
      if (fs) notes.append(fs);
      if (notes.hasChildNodes()) e.append(notes);
      return e;
    };
    const draw = () => {
      const q = lower(filter.value.trim());
      const flat = !!q;
      const mine = flat ? [] : visibleRows(nodes, own, closed);
      const all = flat ? nodes.filter((n) => String(n.pid) === q || n.commands.some((c) => lower(c).includes(q))).map((n) => n.i) : [...mine, ...(othersOpen ? visibleRows(nodes, others, closed) : [])];
      made.clear();
      const rows: HTMLElement[] = all.slice(0, shown).map((i) => {
        const e = row(i, flat);
        made.set(i, e);
        return e;
      });
      if (!flat && others.length && mine.length <= shown) {
        const fold = button(`${othersOpen ? "▾" : "▸"} ${plural(others.reduce((k, i) => k + nodes[i].size, 0), "program")} started by the system meanwhile (services, systemd's helpers), not by the script's own`, () => {
          othersOpen = !othersOpen;
          draw();
        });
        fold.classList.add("fold");
        rows.splice(mine.length, 0, fold);
      }
      body.replaceChildren(...rows);
      more.hidden = all.length <= shown;
      more.textContent = `show all ${count(all.length)}`;
      table.hidden = !nodes.length;
      table.classList.toggle("flat", flat);
    };
    filter.addEventListener("input", draw);
    draw();
    locate.program = (t) => {
      const n = nodes[t.i];
      if (!n) return undefined;
      filter.value = "";
      for (let a = n.parent; a !== undefined; a = nodes[a].parent) closed.delete(a);
      if (underOthers(t.i)) othersOpen = true;
      const where = [...visibleRows(nodes, own, closed), ...(othersOpen ? visibleRows(nodes, others, closed) : [])].indexOf(t.i);
      if (where >= shown) shown = where + PROGRAM_ROWS;
      draw();
      return made.get(t.i);
    };
  }

  // ---- where it opens ----

  showTab("findings");
  if (opts.address) {
    const open = () => {
      const t = parseHash(location.hash);
      if (t) go(t);
    };
    // Once the report is in the page (shared.ts builds it aside).
    setTimeout(open, 0);
    window.addEventListener("popstate", open);
    window.addEventListener("hashchange", open);
  }
}
