// What a script prints, made safe for the dev command's own terminal
// (cli.ts --terminal): the script is untrusted, and a terminal obeys what
// it is sent (set the clipboard, the title, answer queries as if typed).
// Kept: text, tab, newline, carriage return, backspace, colours (SGR) and
// simple cursor moves and erases. Dropped: every other escape sequence,
// every string sequence (OSC, DCS, APC, PM, SOS) up to its end, and other
// control characters. Sequences may be split across chunks.

/** CSI finals kept, with numeric parameters only: SGR, cursor moves, erase in line or display. */
const CSI_KEPT = new Set([..."mABCDEFGHJKf"]);
const MAX_PARAMS = 64;

type State = "text" | "esc" | "escInter" | "csi" | "string" | "stringEsc";

export class TermFilter {
  #state: State = "text";
  #params = "";

  /** The part of `chunk` that is safe to show, given what came before. */
  write(chunk: string): string {
    let out = "";
    for (const ch of chunk) {
      const c = ch.codePointAt(0)!;
      switch (this.#state) {
        case "text":
          if (c === 0x1b) this.#state = "esc";
          else if (c === 0x9b) this.#csi();
          else if (c === 0x90 || c === 0x98 || c === 0x9d || c === 0x9e || c === 0x9f) this.#state = "string";
          else if (c === 0x09 || c === 0x0a || c === 0x0d || c === 0x08 || (c >= 0x20 && c !== 0x7f && !(c >= 0x80 && c <= 0x9f))) out += ch;
          break;
        case "esc":
          if (ch === "[") this.#csi();
          else if ("]P_^X".includes(ch)) this.#state = "string";
          else if (c >= 0x20 && c <= 0x2f) this.#state = "escInter";
          else this.#state = "text";
          break;
        case "escInter":
          if (!(c >= 0x20 && c <= 0x2f)) this.#state = "text";
          break;
        case "csi":
          if (c >= 0x20 && c <= 0x3f && this.#params.length < MAX_PARAMS) this.#params += ch;
          else {
            if (c >= 0x40 && c <= 0x7e && /^[0-9;]*$/.test(this.#params) && CSI_KEPT.has(ch)) out += `\x1b[${this.#params}${ch}`;
            this.#state = "text";
          }
          break;
        case "string":
          if (c === 0x07 || c === 0x9c) this.#state = "text";
          else if (c === 0x1b) this.#state = "stringEsc";
          break;
        case "stringEsc":
          this.#state = ch === "\\" ? "text" : ch === "\x1b" ? "stringEsc" : "string";
          break;
      }
    }
    return out;
  }

  /** What leaves the terminal as it was: colours off. */
  end(): string {
    this.#state = "text";
    return "\x1b[0m";
  }

  #csi(): void {
    this.#state = "csi";
    this.#params = "";
  }
}
