// The machine while it runs: CPU, memory, network and disk over time, and
// the processes, as top would show them. The CPU, memory and processes come
// from the kernel's own samples (ktrace.ts Sample: nothing in the guest takes
// them, so a script cannot hide from them or fake them), the network and disk
// from the host's counters. Guest strings (command names) reach the DOM as
// text only.
import type { HostCounters } from "../../core/src/engine.ts";
import type { Sample } from "../../core/src/ktrace.ts";
import { esc } from "./text.ts";

const POINTS = 120; // two minutes at a sample a second
const MIN_SPAN = 30; // a short run still spreads over the chart, as if it were this many points
const ROWS = 10;
const HEIGHT = 44;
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
  write: number;
}

const el = <K extends keyof HTMLElementTagNameMap>(tag: K, cls?: string, text?: string) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
};
const svg = <K extends keyof SVGElementTagNameMap>(tag: K, attrs: Record<string, string | number>) => {
  const e = document.createElementNS(SVG, tag);
  for (const k in attrs) e.setAttribute(k, String(attrs[k]));
  return e;
};

const bytes = (n: number) =>
  n >= 1 << 30 ? `${(n / (1 << 30)).toFixed(1)} GiB` : n >= 1 << 20 ? `${(n / (1 << 20)).toFixed(n >= 100 << 20 ? 0 : 1)} MiB` : n >= 1 << 10 ? `${(n / (1 << 10)).toFixed(0)} KiB` : `${Math.round(n)} B`;
const rate = (n: number) => `${bytes(n)}/s`;

/** What a chart shows: per point, its two stacked values and when it was taken. */
interface Series {
  t: number[];
  a: number[];
  b: number[];
  max: number;
  marks: number[];
}

/**
 * A small chart: two stacked series as areas, the newest at the right. Its
 * head is two lines, always: the name, then the values, each after its
 * series' swatch (the values are the legend). Hover moves a crosshair, shows
 * that moment's values and adds how long ago it was to the name: nothing
 * changes size.
 */
class Chart {
  readonly root = el("div", "chart");
  readonly #name = el("span", "name");
  readonly #value = el("span", "value");
  readonly #svg = svg("svg", { viewBox: `0 0 ${POINTS} ${HEIGHT}`, preserveAspectRatio: "none", role: "img" });
  readonly #s1 = svg("path", { class: "s1" });
  readonly #s2 = svg("path", { class: "s2" });
  readonly #marks = svg("g", {});
  readonly #cross = svg("line", { class: "cross", y1: 0, y2: HEIGHT, visibility: "hidden" });
  readonly #title: string;
  readonly #parts: (a: number, b: number) => [string, string];
  #data: Series = { t: [], a: [], b: [], max: 1, marks: [] };
  /** Where the pointer is over the chart, 0 (left) to 1, while it is. */
  #hover?: number;

  constructor(title: string, parts: (a: number, b: number) => [string, string]) {
    this.#title = title;
    this.#parts = parts;
    this.#name.textContent = title;
    const head = el("div", "chart-head");
    head.append(this.#name, this.#value);
    this.#svg.append(this.#s1, this.#s2, this.#marks, this.#cross);
    this.#svg.addEventListener("pointermove", (e) => {
      const box = this.#svg.getBoundingClientRect();
      this.#hover = box.width ? Math.max(0, Math.min(1, (e.clientX - box.left) / box.width)) : undefined;
      this.#readout();
    });
    this.#svg.addEventListener("pointerleave", () => {
      this.#hover = undefined;
      this.#readout();
    });
    this.root.append(head, this.#svg);
    this.clear();
  }

  clear(): void {
    this.draw({ t: [], a: [], b: [], max: 1, marks: [] });
  }

  /** Until the window fills, the run so far spans the chart (at least MIN_SPAN points wide). */
  #span(): { span: number; pad: number } {
    const n = this.#data.a.length;
    const span = Math.max(n - 1, MIN_SPAN - 1, 1);
    return { span, pad: Math.max(0, span - (n - 1)) };
  }

  draw(d: Series): void {
    this.#data = d;
    const n = d.a.length;
    const { span, pad } = this.#span();
    const x = (i: number) => ((POINTS * (i + pad)) / span).toFixed(2);
    const y = (v: number) => (HEIGHT - (HEIGHT * Math.max(0, Math.min(v, d.max))) / (d.max || 1)).toFixed(2);
    const area = (top: number[], base: number[]) => (n < 2 ? "" : top.map((v, i) => `${i ? "L" : "M"}${x(i)},${y(v)}`).join("") + base.map((v, i) => `L${x(i)},${y(v)}`).reverse().join("") + "Z");
    this.#s1.setAttribute("d", area(d.a, d.a.map(() => 0)));
    // A gap in the page colour keeps the two stacked areas apart.
    const gap = d.max * 0.03;
    this.#s2.setAttribute("d", area(d.a.map((v, i) => Math.max(v + d.b[i], v + gap)), d.a.map((v) => v + gap)));
    this.#marks.replaceChildren(...d.marks.filter((i) => i >= 0 && i < n).map((i) => svg("line", { class: "mark", x1: x(i), x2: x(i), y1: 0, y2: HEIGHT })));
    this.#readout();
  }

  /** The head's two lines, for the newest point or the one under the pointer. */
  #readout(): void {
    const d = this.#data;
    const n = d.a.length;
    if (!n) {
      this.#name.textContent = this.#title;
      this.#value.replaceChildren("\u00a0");
      this.#cross.setAttribute("visibility", "hidden");
      return;
    }
    const { span, pad } = this.#span();
    const i = this.#hover === undefined ? n - 1 : Math.max(0, Math.min(n - 1, Math.round(this.#hover * span - pad)));
    const parts = this.#parts(d.a[i], d.b[i]);
    this.#value.replaceChildren(...parts.flatMap((t, k) => [el("i", `key k${k + 1}`), t]));
    const ago = Math.round(d.t[n - 1] - d.t[i]);
    this.#name.textContent = this.#hover === undefined || i === n - 1 ? this.#title : `${this.#title} · ${ago} s ago`;
    this.#svg.setAttribute("aria-label", `${this.#title}: ${parts.join(", ")}`);
    if (this.#hover === undefined) this.#cross.setAttribute("visibility", "hidden");
    else {
      const at = ((POINTS * (i + pad)) / span).toFixed(2);
      this.#cross.setAttribute("x1", at);
      this.#cross.setAttribute("x2", at);
      this.#cross.setAttribute("visibility", "visible");
    }
  }
}

export class Monitor {
  readonly #root: HTMLElement;
  readonly #cpu = new Chart("cpu", (a, b) => [`user ${a.toFixed(0)}%`, `system ${b.toFixed(0)}%`]);
  readonly #mem = new Chart("memory", (a, b) => [`used ${bytes(a)}`, `cache ${bytes(b)}`]);
  readonly #net = new Chart("network", (a, b) => [`down ${rate(a)}`, `up ${rate(b)}`]);
  readonly #disk = new Chart("disk", (a, b) => [`read ${rate(a)}`, `write ${rate(b)}`]);
  readonly #rows = el("tbody");
  readonly #foot = el("p", "foot");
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
    for (const h of ["pid", "user", "cpu", "mem", "command"]) head.append(el("th", undefined, h));
    const thead = el("thead");
    thead.append(head);
    table.append(thead, this.#rows);
    root.replaceChildren(charts, table, this.#foot);
  }

  /** Empty, and out of sight until the machine's first sample. */
  reset(): void {
    this.#points = [];
    this.#marks = [];
    this.#last = undefined;
    this.#rows.replaceChildren();
    this.#foot.textContent = "";
    for (const c of [this.#cpu, this.#mem, this.#net, this.#disk]) c.clear();
    this.#root.hidden = true;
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
    const per = (now: number, then: number) => Math.max(0, (now - then) / dt);
    this.#points.push({
      t: s.t,
      user: (100 * (d("user") + d("nice"))) / total,
      sys: (100 * (d("system") + d("irq") + d("softirq"))) / total,
      used: s.mem.total - s.mem.available,
      cache: s.mem.buffers + s.mem.cached,
      rx: per(st.rx, last.st.rx),
      tx: per(st.tx, last.st.tx),
      read: per(st.read, last.st.read),
      write: per(st.write, last.st.write),
    });
    if (this.#points.length > POINTS) {
      const drop = this.#points.length - POINTS;
      this.#points.splice(0, drop);
      this.#marks = this.#marks.map((i) => i - drop).filter((i) => i >= 0);
    }
    this.#root.hidden = false;
    this.#draw(s, last.s, dt);
  }

  #draw(s: Sample, prev: Sample, dt: number): void {
    const pts = this.#points;
    const t = pts.map((q) => q.t);
    const marks = this.#marks;
    const series = (a: (q: Point) => number, b: (q: Point) => number, max: number) => ({ t, a: pts.map(a), b: pts.map(b), max, marks });
    this.#cpu.draw(series((q) => q.user, (q) => q.sys, 100));
    // Scaled to what the run used (a script rarely comes near the machine's memory).
    const memMax = Math.max(64 << 20, ...pts.map((q) => (q.used + q.cache) * 1.25));
    this.#mem.draw(series((q) => q.used, (q) => q.cache, Math.min(memMax, s.mem.total)));
    this.#net.draw(series((q) => q.rx, (q) => q.tx, Math.max(64 << 10, ...pts.map((q) => (q.rx + q.tx) * 1.05))));
    this.#disk.draw(series((q) => q.read, (q) => q.write, Math.max(1 << 20, ...pts.map((q) => (q.read + q.write) * 1.05))));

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
          el("td", undefined, String(q.pid)),
          el("td", undefined, q.uid === 0 ? "root" : String(q.uid)),
          el("td", undefined, `${cpu.toFixed(cpu < 10 ? 1 : 0)}%`),
          el("td", undefined, bytes(q.rss)),
          el("td", undefined, esc(q.comm)),
        );
        return tr;
      }),
    );
    this.#foot.textContent = `${s.tasks} processes, ${s.running} runnable${s.truncated ? ` (${s.procs.length} listed)` : ""}. Green: started during the run. Sampled by the kernel, so the script cannot hide from it.`;
  }
}
