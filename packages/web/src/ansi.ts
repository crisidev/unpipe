// What a script printed to its terminal, made safe to show: a small terminal
// that understands colours and styles (SGR), carriage return, backspace and
// erase-in-line, and nothing else. Every other escape sequence (cursor
// movement, titles and hyperlinks (OSC), modes, character sets, device
// strings) is read to its end and dropped; a control character that is not
// one of those is shown as \xNN, and zero-width and bidi characters as
// \uNNNN (text.ts esc), so nothing the script prints can reorder, hide or
// forge what the reader sees. The result is lines of spans: text, and class
// names from a fixed set (CLASSES below), never anything the script chose.
// No DOM here: the terminal (term.ts) and the report (reportview.ts) build
// text nodes from it, and test/ansi.test.ts reads it as it is.
import { esc } from "./text.ts";

/** A run of text in one style: `cls` is class names from the fixed set, or "". */
export interface Span {
  text: string;
  cls: string;
}

/** A line cannot grow without end (a flood with no line break): past this it breaks. */
export const MAX_COLUMNS = 4096;
/** An escape sequence's parameters, and a string sequence's body: past these they are dropped as they stand. */
const MAX_PARAMS = 64;
const MAX_STRING = 8192;

/** The 16 colours as RGB (style.css gives the same to .f0 … .f15), to place a 256-colour or RGB one. */
const PALETTE: readonly (readonly [number, number, number])[] = [
  [0x41, 0x48, 0x68], [0xf7, 0x76, 0x8e], [0x9e, 0xce, 0x6a], [0xe0, 0xaf, 0x68], [0x7a, 0xa2, 0xf7], [0xbb, 0x9a, 0xf7], [0x7d, 0xcf, 0xff], [0xa9, 0xb1, 0xd6],
  [0x73, 0x7a, 0xa2], [0xff, 0x89, 0x9d], [0xb9, 0xf2, 0x7c], [0xff, 0xc7, 0x77], [0x8d, 0xb0, 0xff], [0xc7, 0xa9, 0xff], [0xa4, 0xda, 0xff], [0xc0, 0xca, 0xf5],
];

/** The nearest of the 16 to an RGB colour: a hue goes to a hue, a grey to a grey. */
function nearest(r: number, g: number, b: number): number {
  const max = Math.max(r, g, b), min = Math.min(r, g, b);
  if (max - min < 24) return max < 60 ? 0 : max < 130 ? 8 : max < 200 ? 7 : 15;
  let best = 1, bestD = Infinity;
  for (const i of [1, 2, 3, 4, 5, 6, 9, 10, 11, 12, 13, 14]) {
    const [pr, pg, pb] = PALETTE[i];
    const d = (r - pr) ** 2 + (g - pg) ** 2 + (b - pb) ** 2;
    if (d < bestD) (best = i), (bestD = d);
  }
  return best;
}

/** One of the 256 colours, as one of the 16. */
function from256(n: number): number {
  if (n < 16) return n;
  if (n >= 232) {
    const v = 8 + 10 * (n - 232);
    return nearest(v, v, v);
  }
  const c = n - 16;
  const level = (x: number) => (x === 0 ? 0 : 55 + 40 * x);
  return nearest(level(Math.floor(c / 36)), level(Math.floor(c / 6) % 6), level(c % 6));
}

interface Style {
  /** 0-15, or undefined for the default. */
  fg?: number;
  bg?: number;
  bold: boolean;
  dim: boolean;
  italic: boolean;
  underline: boolean;
  inverse: boolean;
}

const PLAIN: Style = { bold: false, dim: false, italic: false, underline: false, inverse: false };

/**
 * A style's class names: f0-f15 and b0-b15 (colours), fi and bi (the
 * default colours swapped: inverse), sb, sd, si, su (bold, dim, italic,
 * underline). Text is never given its own background as its colour.
 */
function classOf(s: Style): string {
  let fg: number | "i" | undefined = s.fg, bg: number | "i" | undefined = s.bg;
  if (s.inverse) [fg, bg] = [s.bg ?? "i", s.fg ?? "i"];
  if (typeof fg === "number" && fg === bg) bg = undefined;
  let c = "";
  if (fg !== undefined) c += ` f${fg}`;
  if (bg !== undefined) c += ` b${bg}`;
  if (s.bold) c += " sb";
  if (s.dim) c += " sd";
  if (s.italic) c += " si";
  if (s.underline) c += " su";
  return c.slice(1);
}

/** Every class name a Span can carry: what style.css must know, and all the DOM ever gets. */
export const CLASSES: ReadonlySet<string> = new Set([
  ...Array.from({ length: 16 }, (_, i) => `f${i}`),
  ...Array.from({ length: 16 }, (_, i) => `b${i}`),
  "fi", "bi", "sb", "sd", "si", "su",
  // What a character is (Screen.write): output, stderr where it is known
  // (pipes: a terminal cannot tell the streams apart), and the shell's echo
  // of a command it runs (set -x: a line that starts "+ ").
  "so", "se", "sx",
]);

/** Which stream a part of the output came from. */
export type Stream = "stdout" | "stderr";

/** The shell's echo of a command it runs (set -x): PS4, "+ ", once per level of nesting. */
const XTRACE = /^\++ /;

/** SGR: the parameters of ESC [ … m, applied to a style. Blink, hidden and strike are not styles here: hidden text stays readable. */
function sgr(style: Style, params: string): Style {
  const p = params === "" ? [0] : params.split(/[;:]/).map((x) => (x === "" ? 0 : Number(x)));
  let s = { ...style };
  for (let i = 0; i < p.length; i++) {
    const n = p[i];
    if (n === 0) s = { ...PLAIN };
    else if (n === 1) s.bold = true;
    else if (n === 2) s.dim = true;
    else if (n === 3) s.italic = true;
    else if (n === 4) s.underline = true;
    else if (n === 7) s.inverse = true;
    else if (n === 22) s.bold = s.dim = false;
    else if (n === 23) s.italic = false;
    else if (n === 24) s.underline = false;
    else if (n === 27) s.inverse = false;
    else if (n >= 30 && n <= 37) s.fg = n - 30;
    else if (n >= 90 && n <= 97) s.fg = n - 90 + 8;
    else if (n === 39) s.fg = undefined;
    else if (n >= 40 && n <= 47) s.bg = n - 40;
    else if (n >= 100 && n <= 107) s.bg = n - 100 + 8;
    else if (n === 49) s.bg = undefined;
    else if (n === 38 || n === 48) {
      let colour: number | undefined;
      if (p[i + 1] === 5 && i + 2 < p.length) {
        const k = p[i + 2];
        if (k >= 0 && k <= 255) colour = from256(k);
        i += 2;
      } else if (p[i + 1] === 2 && i + 4 < p.length) {
        const [r, g, b] = [p[i + 2], p[i + 3], p[i + 4]].map((x) => Math.max(0, Math.min(255, x || 0)));
        colour = nearest(r, g, b);
        i += 4;
      } else break; // not a colour this reads: the rest of the sequence is not guessed at
      if (colour !== undefined) {
        if (n === 38) s.fg = colour;
        else s.bg = colour;
      }
    }
  }
  return s;
}

/** A character that is shown as it is: not a control, zero-width or bidi one. */
const plain = (code: number) =>
  (code >= 0x20 && code < 0x7f) || (code > 0x9f && !(code >= 0x200b && code <= 0x200f) && !(code >= 0x2028 && code <= 0x202e) && !(code >= 0x2066 && code <= 0x2069) && code !== 0xfeff);

type State = "text" | "esc" | "csi" | "string" | "string-esc" | "charset";

/**
 * The terminal: write() what the script printed as it comes (a chunk may end
 * anywhere, inside an escape sequence too), take the lines it finished, and
 * read the one being written with current().
 */
export class Screen {
  /** The line being written: one cell per character, each with its class. */
  #chars: string[] = [];
  #classes: string[] = [];
  /** The stream each character came from. */
  #streams: Stream[] = [];
  #stream: Stream = "stdout";
  #col = 0;
  #style: Style = { ...PLAIN };
  #cls = "";
  #state: State = "text";
  #params = "";
  #stringLength = 0;

  #put(ch: string): void {
    // After an erase the cursor may be past the line's end: spaces up to it.
    while (this.#chars.length < this.#col) {
      this.#chars.push(" ");
      this.#classes.push("");
      this.#streams.push(this.#stream);
    }
    this.#chars[this.#col] = ch;
    this.#classes[this.#col] = this.#cls;
    this.#streams[this.#col] = this.#stream;
    this.#col++;
  }

  #spans(): Span[] {
    const out: Span[] = [];
    // Text that starts "+ " at a line's start (or where the other stream
    // takes over the line) is the shell's echo of a command.
    let echo = false;
    for (let i = 0; i < this.#chars.length; i++) {
      if (i === 0 || this.#streams[i] !== this.#streams[i - 1]) echo = XTRACE.test(this.#chars.slice(i, i + 16).join(""));
      const by = echo ? "sx" : this.#streams[i] === "stderr" ? "se" : "so";
      const cls = this.#classes[i] ? `${this.#classes[i]} ${by}` : by;
      const last = out.at(-1);
      if (last && last.cls === cls) last.text += this.#chars[i];
      else out.push({ text: this.#chars[i], cls });
    }
    return out;
  }

  /** The line being written, as it stands. */
  current(): Span[] {
    return this.#spans();
  }

  /** Whether the line being written has anything on it. */
  get empty(): boolean {
    return this.#chars.length === 0;
  }

  /**
   * Takes text from a stream; returns the lines it finished, in order (the
   * first is the line that was being written). Both streams write on the same
   * lines, as on a terminal.
   */
  write(text: string, stream: Stream = "stdout"): Span[][] {
    this.#stream = stream;
    const done: Span[][] = [];
    const newline = () => {
      done.push(this.#spans());
      this.#chars = [];
      this.#classes = [];
      this.#streams = [];
      this.#col = 0;
    };
    for (const ch of text) {
      const code = ch.codePointAt(0)!;
      switch (this.#state) {
        case "text":
          if (plain(code) || code === 0x09) {
            if (this.#col >= MAX_COLUMNS) newline();
            this.#put(ch);
          } else if (code === 0x0a) newline();
          else if (code === 0x0d) this.#col = 0;
          else if (code === 0x08) this.#col = Math.max(0, this.#col - 1);
          else if (code === 0x1b) this.#state = "esc";
          else if (code === 0x07 || code === 0x00) {
            // The bell, and padding: nothing to show.
          } else {
            for (const c of esc(ch)) {
              if (this.#col >= MAX_COLUMNS) newline();
              this.#put(c);
            }
          }
          break;
        case "esc":
          if (ch === "[") {
            this.#state = "csi";
            this.#params = "";
          } else if (ch === "]" || ch === "P" || ch === "X" || ch === "^" || ch === "_") {
            // OSC (titles, hyperlinks, clipboard), DCS, SOS, PM, APC: strings, dropped whole.
            this.#state = "string";
            this.#stringLength = 0;
          } else if (code >= 0x20 && code <= 0x2f) this.#state = "charset"; // ESC ( B and the like: one more byte
          else this.#state = "text"; // ESC 7, ESC =, ESC M, …: two bytes, dropped
          break;
        case "charset":
          if (!(code >= 0x20 && code <= 0x2f)) this.#state = "text";
          break;
        case "csi":
          if (code >= 0x40 && code <= 0x7e) {
            // The final byte. Only colours and erase-in-line do anything.
            if (ch === "m" && /^[0-9;:]*$/.test(this.#params)) {
              this.#style = sgr(this.#style, this.#params);
              this.#cls = classOf(this.#style);
            } else if (ch === "K" && /^[012]?$/.test(this.#params)) this.#erase(Number(this.#params || 0));
            this.#state = "text";
          } else if (code >= 0x20 && code <= 0x3f && this.#params.length < MAX_PARAMS) this.#params += ch;
          else if (code === 0x1b) this.#state = "esc";
          else if (code === 0x0a) {
            // A sequence never holds a line break: it was not one.
            this.#state = "text";
            newline();
          } else this.#state = "text";
          break;
        case "string":
          if (code === 0x07 || code === 0x9c) this.#state = "text";
          else if (code === 0x1b) this.#state = "string-esc";
          else if (code === 0x0a) {
            // A title or a link never holds a line break: the string ends here, so it hides one line at most.
            this.#state = "text";
            newline();
          } else if (++this.#stringLength > MAX_STRING) this.#state = "text";
          break;
        case "string-esc":
          // ESC \ ends the string; anything else was a new escape.
          if (ch === "\\") this.#state = "text";
          else if (ch === "[") {
            this.#state = "csi";
            this.#params = "";
          } else this.#state = "text";
          break;
      }
    }
    return done;
  }

  /** ESC [ n K: 0 from the cursor to the line's end, 1 from its start to the cursor, 2 all of it. */
  #erase(mode: number): void {
    if (mode === 0 || mode === 2) {
      this.#chars.length = Math.min(this.#chars.length, mode === 2 ? 0 : this.#col);
      this.#classes.length = this.#chars.length;
      this.#streams.length = this.#chars.length;
    } else {
      for (let i = 0; i < Math.min(this.#col + 1, this.#chars.length); i++) {
        this.#chars[i] = " ";
        this.#classes[i] = "";
      }
    }
  }
}

/** A whole transcript as lines of spans (the report's output), without the empty line a final line break leaves. */
export function renderTerminal(text: string): Span[][] {
  const s = new Screen();
  const lines = s.write(text);
  if (!s.empty) lines.push(s.current());
  return lines;
}

/** The spans' text alone. */
export const plainText = (spans: Span[]): string => spans.map((s) => s.text).join("");
