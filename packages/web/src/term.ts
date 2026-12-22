// The running terminal: unpipe's own steps as boot lines, the machine's
// ready block, the command at a prompt, what the script prints as it prints
// it, and the closing status lines. What the script prints goes through a
// small terminal (ansi.ts: colours, carriage return, erase-in-line; every
// other escape dropped, control and invisible characters shown) and reaches
// the DOM as text nodes with class names from its fixed set.
import { Screen, type Span, type Stream } from "./ansi.ts";
import { TAGS, type StatusLine, type Tag } from "./text.ts";

const el = <K extends keyof HTMLElementTagNameMap>(tag: K, cls?: string, text?: string) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
};

/** A line of spans as nodes: text, in a span with the style's classes when it has any. */
export function spanNodes(spans: Span[]): (Node | string)[] {
  return spans.map((s) => (s.cls ? el("span", s.cls, s.text) : s.text));
}

const TAG_CLASS: Record<Tag, string> = { ok: "okb", wait: "wait", none: "off", err: "errb" };
/** Output lines kept in the terminal; a longer run drops its oldest. */
const MAX_OUTPUT_LINES = 5000;

/** One status line in the terminal: set() rewrites it in place as its step goes on. */
export class Step {
  readonly row = el("div");
  /** When the step began (performance.now()). */
  readonly since = performance.now();

  constructor(line: StatusLine, cursor?: HTMLElement) {
    this.set(line, cursor);
  }

  set(line: StatusLine, cursor?: HTMLElement): void {
    this.row.replaceChildren(el("span", TAG_CLASS[line.tag], TAGS[line.tag]), ` ${line.text}`);
    if (line.took) this.row.append(el("span", "t", ` (${line.took})`));
    if (cursor) this.row.append(" ", cursor);
  }

  /** Milliseconds since the step began. */
  get elapsed(): number {
    return performance.now() - this.since;
  }
}

export class Term {
  readonly #root: HTMLElement;
  readonly #cursor = el("span", "cursor");
  /** The output line being written, and every output line still shown. */
  #line?: HTMLDivElement;
  #screen = new Screen();
  #lines: HTMLDivElement[] = [];
  #dropped = 0;
  #note?: HTMLDivElement;

  /** The reader is at the end: new lines, and a resize, keep them there. */
  #follow = true;

  constructor(root: HTMLElement) {
    this.#root = root;
    root.addEventListener("scroll", () => (this.#follow = root.scrollHeight - root.scrollTop - root.clientHeight < 40));
    new ResizeObserver(() => {
      if (this.#follow) root.scrollTop = root.scrollHeight;
    }).observe(root);
  }

  reset(): void {
    this.stopListening();
    this.#root.replaceChildren();
    this.#line = undefined;
    this.#screen = new Screen();
    this.#lines = [];
    this.#dropped = 0;
    this.#note = undefined;
    this.#follow = true;
  }

  #append(...nodes: Node[]): void {
    const follow = this.#follow;
    this.#root.append(...nodes);
    if (follow) this.#root.scrollTop = this.#root.scrollHeight;
  }

  /** A status line; with wait, the cursor sits at its end (unpipe is waiting on it). */
  step(line: StatusLine, wait = false): Step {
    const s = new Step(line, wait ? this.#cursor : undefined);
    this.#append(s.row);
    return s;
  }

  blank(): void {
    this.#append(el("div"));
  }

  /** The logo beside "Ready in N s" and the machine. */
  ready(logo: string, first: string, second: string): void {
    const box = el("div", "ready");
    const img = el("img");
    img.src = logo;
    img.width = 48;
    img.height = 48;
    img.alt = "";
    const text = el("div");
    text.append(first, el("br"), el("span", undefined, second));
    box.append(img, text);
    this.#append(box);
  }

  /** The command at the prompt; the cursor waits on the next line for what it prints. */
  prompt(command: string): void {
    const d = el("div");
    const p = el("span", "prompt");
    p.append(el("span", "p1", "❯"), el("span", "p2", "❯"), el("span", "p3", "❯"), " ", el("span", "cwd", "~"), " ");
    d.append(p, el("span", "typed", command));
    this.#append(d);
    this.#newLine();
  }

  #newLine(): void {
    const d = el("div");
    d.append(this.#cursor);
    this.#line = d;
    this.#lines.push(d);
    this.#append(d);
    if (this.#lines.length > MAX_OUTPUT_LINES) {
      const old = this.#lines.shift()!;
      this.#dropped++;
      if (!this.#note) {
        this.#note = el("div", "t");
        old.before(this.#note);
      }
      this.#note.textContent = `… ${this.#dropped.toLocaleString("en")} earlier lines not shown here`;
      old.remove();
    }
  }

  /**
   * What the script printed, as it came: a chunk may end mid-line (or inside
   * an escape sequence), and the two streams share lines, as on a terminal;
   * each character keeps the colour of its stream. A carriage return writes
   * over the line (a progress bar stays one line).
   */
  write(stream: Stream, text: string): void {
    if (!this.#line) this.#newLine();
    const follow = this.#follow;
    for (const spans of this.#screen.write(text, stream)) {
      this.#line!.replaceChildren(...spanNodes(spans));
      this.#newLine();
    }
    this.#line!.replaceChildren(...spanNodes(this.#screen.current()), this.#cursor);
    if (follow) this.#root.scrollTop = this.#root.scrollHeight;
  }

  /**
   * How many characters fit on one line of the terminal as it is shown now:
   * the width the script's own terminal is given, so what it draws to the
   * width (progress bars, tables) fits. 80 when it cannot be measured.
   */
  columns(): number {
    const probe = el("span", undefined, "0".repeat(20));
    this.#root.append(probe);
    const w = probe.getBoundingClientRect().width / 20;
    probe.remove();
    const style = getComputedStyle(this.#root);
    const inner = this.#root.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
    const n = Math.floor(inner / w);
    return Number.isFinite(n) && n > 0 ? Math.max(20, Math.min(200, n)) : 80;
  }

  /** The script is over: no cursor, and no empty last line. */
  endOutput(): void {
    this.#cursor.remove();
    if (this.#line && !this.#line.hasChildNodes()) {
      this.#line.remove();
      this.#lines.pop();
    }
    this.#line = undefined;
  }

  /** Takes the cursor away (the step that waited on it has ended). */
  idle(): void {
    this.#cursor.remove();
  }

  /** Where typing lands (listen): a box out of sight, as browser terminals do, so a phone's keyboard opens too. */
  #input?: HTMLTextAreaElement;
  #stopListening?: () => void;

  /**
   * The script reads its terminal: from now on, what the reader types goes
   * to it, as keys a terminal sends (onKeys), until stopListening(). What it
   * echoes comes back as output: nothing is drawn here.
   */
  listen(onKeys: (keys: string) => void): void {
    if (this.#input) return;
    const box = el("textarea", "keys");
    box.setAttribute("aria-label", "type to the script");
    box.autocapitalize = "off";
    box.autocomplete = "off";
    box.spellcheck = false;
    this.#input = box;
    this.#root.after(box);
    this.#root.classList.add("asking");
    const send = (keys: string) => keys && onKeys(keys);
    const onKey = (e: KeyboardEvent) => {
      if (e.isComposing || e.metaKey) return;
      const k = keyBytes(e, (document.getSelection()?.toString() ?? "") !== "");
      if (k === undefined) return;
      e.preventDefault();
      send(k);
    };
    const onInput = (e: Event) => {
      if ((e as InputEvent).isComposing) return;
      send(box.value.replace(/\r?\n/g, "\r"));
      box.value = "";
    };
    const onCompose = () => {
      send(box.value);
      box.value = "";
    };
    const onPaste = (e: ClipboardEvent) => {
      e.preventDefault();
      send((e.clipboardData?.getData("text/plain") ?? "").replace(/\r?\n/g, "\r"));
    };
    const focus = () => {
      // A selection being made is the reader's, not a click to type.
      if ((document.getSelection()?.toString() ?? "") === "") box.focus({ preventScroll: true });
    };
    box.addEventListener("keydown", onKey);
    box.addEventListener("input", onInput);
    box.addEventListener("compositionend", onCompose);
    box.addEventListener("paste", onPaste);
    this.#root.addEventListener("click", focus);
    this.#root.addEventListener("keydown", onKey);
    this.#stopListening = () => {
      this.#root.removeEventListener("click", focus);
      this.#root.removeEventListener("keydown", onKey);
      this.#root.classList.remove("asking");
      box.remove();
    };
    box.focus({ preventScroll: true });
  }

  /** The script is over: typing goes nowhere again. */
  stopListening(): void {
    this.#stopListening?.();
    this.#stopListening = undefined;
    this.#input = undefined;
  }
}

/**
 * The bytes a terminal sends for a key, or undefined for a key it leaves to
 * the browser (or one the input event brings: plain text). Ctrl-C with text
 * selected copies.
 */
export function keyBytes(e: Pick<KeyboardEvent, "key" | "ctrlKey" | "altKey" | "shiftKey">, selecting = false): string | undefined {
  const special: Record<string, string> = {
    Enter: "\r",
    Backspace: "\x7f",
    Tab: "\t",
    Escape: "\x1b",
    ArrowUp: "\x1b[A",
    ArrowDown: "\x1b[B",
    ArrowRight: "\x1b[C",
    ArrowLeft: "\x1b[D",
    Home: "\x1b[H",
    End: "\x1b[F",
    Delete: "\x1b[3~",
    PageUp: "\x1b[5~",
    PageDown: "\x1b[6~",
  };
  if (e.key in special && !e.ctrlKey) return (e.altKey ? "\x1b" : "") + (e.key === "Tab" && e.shiftKey ? "\x1b[Z" : special[e.key]);
  if (e.ctrlKey && !e.altKey && e.key.length === 1) {
    if (selecting && e.key.toLowerCase() === "c") return undefined;
    const c = e.key.toUpperCase().charCodeAt(0);
    // Ctrl-A … Ctrl-Z, Ctrl-@ [ \ ] ^ _ : the control characters.
    if (c >= 0x40 && c <= 0x5f) return String.fromCharCode(c & 0x1f);
    if (e.key === " ") return "\x00";
    return undefined;
  }
  if (e.altKey && !e.ctrlKey && e.key.length === 1) return "\x1b" + e.key;
  return undefined;
}
