// The machine while it runs: CPU, memory, network and disk over time, and
// the processes, as top would show them. The CPU, memory and processes come
// from the kernel's own samples (ktrace.ts Sample: nothing in the guest takes
// them, so a script cannot hide from them or fake them), the network and disk
// from the host's counters. Guest strings (command names) reach the DOM as
// text only.
import type { HostCounters } from "../../core/src/engine.ts";
import type { Sample } from "../../core/src/ktrace.ts";

const POINTS = 120; // two minutes at a sample a second
const MIN_SPAN = 30; // a short run still spreads over the chart, as if it were this many points
const ROWS = 12;
const SVG = "http://www.w3.org/2000/svg";

interface Point {
  t: number;
  /** CPU busy, % of all CPUs: user (+nice) and system (+irq, softirq). */
  user: number;
  sys: number;
  /** Memory, bytes: used (total - available) and page cache (buffers + cached). */
  used: number;
  cache: number;
  /** Bytes per second. */
  rx: number;
  tx: number;
  read: number;
}

const el = <K extends keyof HTMLElementTagNameMap>(tag: K, cls?: string, text?: string) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
};

const bytes = (n: number) =>
  n >= 1 << 30 ? `${(n / (1 << 30)).toFixed(1)} GiB` : n >= 1 << 20 ? `${(n / (1 << 20)).toFixed(n >= 100 << 20 ? 0 : 1)} MiB` : n >= 1 << 10 ? `${(n / (1 << 10)).toFixed(0)} KiB` : `${Math.round(n)} B`;
const rate = (n: number) => `${bytes(n)}/s`;

/** A small chart: up to two stacked series as areas, the newest at the right. */
class Chart {
  readonly root = el("div", "card");
  readonly #value = el("span", "value");
  readonly #svg = document.createElementNS(SVG, "svg");
  readonly #areas: SVGPathElement[];
  readonly #marks = document.createElementNS(SVG, "g");

  constructor(title: string, series: string[]) {
    const head = el("div", "card-head");
    head.append(el("span", "title", title), this.#value);
    this.#svg.setAttribute("viewBox", `0 0 ${POINTS} 40`);
    this.#svg.setAttribute("preserveAspectRatio", "none");
    this.#areas = series.map((cls) => {
      const p = document.createElementNS(SVG, "path");
      p.setAttribute("class", cls);
      this.#svg.append(p);
      return p;
    });
    this.#svg.append(this.#marks);
    this.root.append(head, this.#svg);
  }

  /** values[i]: the series' values (stacked in order), max: the top of the chart. */
  draw(values: number[][], max: number, label: string, marks: number[]): void {
    this.#value.textContent = label;
    const n = values.length;
    // Until the window fills, the run so far spans the chart (at least MIN_SPAN points wide).
    const span = Math.max(n - 1, MIN_SPAN - 1, 1);
    const x = (i: number) => (POINTS * (i + Math.max(0, span - (n - 1)))) / span;
    const y = (v: number) => 40 - (40 * Math.min(v, max)) / (max || 1);
    let base = new Array<number>(n).fill(0);
    this.#areas.forEach((path, k) => {
      const top = base.map((b, i) => b + (values[i][k] ?? 0));
      if (n < 2) return path.setAttribute("d", "");
      const up = top.map((v, i) => `${i ? "L" : "M"}${x(i)},${y(v).toFixed(2)}`).join("");
      const down = base.map((v, i) => `L${x(i)},${y(v).toFixed(2)}`).reverse().join("");
      path.setAttribute("d", `${up}${down}Z`);
      base = top;
    });
    this.#marks.replaceChildren(
      ...marks.filter((i) => i >= 0 && i < n).map((i) => {
        const l = document.createElementNS(SVG, "line");
        l.setAttribute("x1", x(i).toFixed(2));
        l.setAttribute("x2", x(i).toFixed(2));
        l.setAttribute("y1", "0");
        l.setAttribute("y2", "40");
        l.setAttribute("class", "mark");
        return l;
      }),
    );
  }
}

export class Monitor {
  readonly #root: HTMLElement;
  readonly #cpu = new Chart("cpu", ["a-user", "a-sys"]);
  readonly #mem = new Chart("memory", ["a-used", "a-cache"]);
  readonly #net = new Chart("network ↓ ↑", ["a-rx", "a-tx"]);
  readonly #disk = new Chart("disk reads", ["a-read"]);
  readonly #rows = el("tbody");
  readonly #foot = el("div", "dim");
  #points: Point[] = [];
  /** Indexes into #points where a phase began (grace, collect). */
  #marks: number[] = [];
  #last?: { s: Sample; st: HostCounters };

  constructor(root: HTMLElement) {
    this.#root = root;
    const charts = el("div", "charts");
    charts.append(this.#cpu.root, this.#mem.root, this.#net.root, this.#disk.root);
    const table = el("table", "procs");
    const head = el("tr");
    for (const h of ["pid", "user", "cpu", "mem", "thr", "command"]) head.append(el("th", h === "command" ? "cmd" : "num", h));
    const thead = el("thead");
    thead.append(head);
    table.append(thead, this.#rows);
    root.replaceChildren(charts, table, this.#foot);
  }

  reset(): void {
    this.#points = [];
    this.#marks = [];
    this.#last = undefined;
    this.#rows.replaceChildren();
    this.#foot.textContent = "";
    this.#root.hidden = false;
  }

  /** A line on the charts where a phase begins. */
  mark(): void {
    this.#marks.push(this.#points.length);
  }

  push(s: Sample, st: HostCounters): void {
    const last = this.#last;
    this.#last = { s, st };
    if (!last) return;
    const dt = s.t - last.s.t;
    if (dt <= 0) return;
    const c = s.cpu, p = last.s.cpu;
    const d = (k: keyof Sample["cpu"]) => c[k] - p[k];
    const total = Object.keys(c).reduce((a, k) => a + d(k as keyof Sample["cpu"]), 0) || 1;
    this.#points.push({
      t: s.t,
      user: (100 * (d("user") + d("nice"))) / total,
      sys: (100 * (d("system") + d("irq") + d("softirq"))) / total,
      used: s.mem.total - s.mem.available,
      cache: s.mem.buffers + s.mem.cached,
      rx: Math.max(0, (st.rx - last.st.rx) / dt),
      tx: Math.max(0, (st.tx - last.st.tx) / dt),
      read: Math.max(0, (st.read - last.st.read) / dt),
    });
    if (this.#points.length > POINTS) {
      const drop = this.#points.length - POINTS;
      this.#points.splice(0, drop);
      this.#marks = this.#marks.map((i) => i - drop).filter((i) => i >= 0);
    }
    this.#draw(s, last.s, dt);
  }

  #draw(s: Sample, prev: Sample, dt: number): void {
    const pts = this.#points;
    const now = pts[pts.length - 1];
    const marks = this.#marks;
    this.#cpu.draw(pts.map((q) => [q.user, q.sys]), 100, `${(now.user + now.sys).toFixed(0)}% of ${s.cpus} cpu${s.cpus > 1 ? "s" : ""}`, marks);
    // Scaled to what the run used (a script rarely comes near the machine's 2 GiB): the label says of how much.
    const memMax = Math.max(64 << 20, ...pts.map((q) => (q.used + q.cache) * 1.25));
    this.#mem.draw(pts.map((q) => [q.used, q.cache]), Math.min(memMax, s.mem.total), `${bytes(now.used)} + ${bytes(now.cache)} cache of ${bytes(s.mem.total)}`, marks);
    const netMax = Math.max(64 << 10, ...pts.map((q) => q.rx + q.tx));
    this.#net.draw(pts.map((q) => [q.rx, q.tx]), netMax, `↓ ${rate(now.rx)} ↑ ${rate(now.tx)}`, marks);
    this.#disk.draw(pts.map((q) => [q.read]), Math.max(1 << 20, ...pts.map((q) => q.read)), rate(now.read), marks);

    // top: CPU over the last interval, % of one CPU (as top), most first.
    const before = new Map(prev.procs.map((q) => [`${q.pid}:${q.born}`, q.utime + q.stime]));
    const rows = s.procs
      .map((q) => {
        const was = before.get(`${q.pid}:${q.born}`);
        const cpu = was === undefined ? 0 : (100 * (q.utime + q.stime - was)) / (dt * 1e9);
        return { q, cpu };
      })
      .sort((a, b) => b.cpu - a.cpu || b.q.rss - a.q.rss)
      .slice(0, ROWS);
    this.#rows.replaceChildren(
      ...rows.map(({ q, cpu }) => {
        const tr = el("tr", q.made ? "new" : undefined);
        tr.append(
          el("td", "num", String(q.pid)),
          el("td", "num", q.uid === 0 ? "root" : String(q.uid)),
          el("td", "num", `${cpu.toFixed(cpu < 10 ? 1 : 0)}%`),
          el("td", "num", bytes(q.rss)),
          el("td", "num", String(q.threads)),
          el("td", "cmd", q.comm),
        );
        return tr;
      }),
    );
    this.#foot.textContent = `${s.tasks} processes, ${s.running} runnable${s.truncated ? ` (${s.procs.length} listed)` : ""} · highlighted: started during the run · from the kernel, not from a program in the machine`;
  }
}
