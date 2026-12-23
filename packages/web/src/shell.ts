// A shell in the machine a run left behind (engine.ts KeptMachine): a whole
// terminal, xterm.js, since what a person runs there (less, vi, top) draws
// all over it. The run's own output never comes here: the page's terminal
// (term.ts) and the report show that, and only what cannot forge a line.
// Loaded when the shell is first opened (main.ts).
import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";
import type { RunEvent, ShellRequest } from "./runner.ts";

/** The page's colours (style.css), in the terminal's names. */
const THEME = {
  background: "#16161e", foreground: "#c0caf5", cursor: "#c0caf5", cursorAccent: "#16161e", selectionBackground: "#3b4261",
  black: "#414868", red: "#f7768e", green: "#9ece6a", yellow: "#e0af68", blue: "#7aa2f7", magenta: "#bb9af7", cyan: "#7dcfff", white: "#a9b1d6",
  brightBlack: "#737aa2", brightRed: "#ff899d", brightGreen: "#b9f27c", brightYellow: "#ffc777", brightBlue: "#8db0ff", brightMagenta: "#c7a9ff", brightCyan: "#a4daff", brightWhite: "#c0caf5",
};

const el = (tag: string, cls: string, text = "") => {
  const e = document.createElement(tag);
  e.className = cls;
  e.textContent = text;
  return e;
};

function styles(): Promise<void> {
  if (document.getElementById("xterm-css")) return Promise.resolve();
  const link = document.createElement("link");
  link.id = "xterm-css";
  link.rel = "stylesheet";
  link.href = "/xterm.css";
  return new Promise((ok, fail) => {
    link.onload = () => ok();
    link.onerror = () => fail(new Error("its style sheet did not load"));
    document.head.append(link);
  });
}

/** Opens one in `box`; settles once it is closed, or the machine is gone. */
export async function openShell(box: HTMLElement, worker: Worker): Promise<void> {
  await styles();
  const say = (m: ShellRequest) => worker.postMessage(m);
  const win = el("div", "win"), bar = el("div", "win-bar"), screen = el("div", "screen");
  const end = el("button", "btn quiet", "close and discard the machine");
  end.id = "shell-end";
  bar.append(el("span", "win-title", "a shell in the machine"), el("span", "win-meta", "no network: the run is over \u00b7 not part of the report"), end);
  win.append(bar, screen);
  box.replaceChildren(win);
  box.hidden = false;

  const term = new Terminal({
    fontFamily: getComputedStyle(document.body).fontFamily,
    fontSize: 13,
    theme: THEME,
    cursorBlink: true,
    scrollback: 5000,
    // A link the machine prints opens nothing.
    linkHandler: { activate: () => {} },
  });
  const fit = new FitAddon();
  term.loadAddon(fit);
  term.open(screen);
  fit.fit();
  const resized = new ResizeObserver(() => fit.fit());
  resized.observe(screen);
  term.onData((keys) => say({ shell: "keys", keys }));
  term.onResize(({ cols, rows }) => say({ shell: "size", cols, rows }));
  end.addEventListener("click", () => say({ shell: "stop" }));

  const why = await new Promise<string>((done) => {
    const hear = (ev: MessageEvent<RunEvent>) => {
      const m = ev.data;
      if (m.t === "shell") term.write(m.data, () => say({ shell: "drawn", bytes: m.data.length }));
      else if (m.t === "gone" || m.t === "shellEnd") {
        worker.removeEventListener("message", hear);
        done(m.t === "gone" ? "The machine is gone." : m.error ? `The shell ended: ${m.error}` : "The shell is closed. The machine is still there: open another to go back to it.");
      }
    };
    worker.addEventListener("message", hear);
    say({ shell: "open", cols: term.cols, rows: term.rows });
    term.focus();
  });
  resized.disconnect();
  term.dispose();
  box.replaceChildren(el("p", "dim small", why));
}
