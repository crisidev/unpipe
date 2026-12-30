// The panel shown before a run that would have no network: run it so, or
// from the terminal through the unpipe command (crates/cli), whose proxy
// gives the run the user's own connection. Text only into the DOM.
import type { Distro } from "../../core/src/distro.ts";
import { CPUS, MEMORY_MIB, type Arch } from "../../core/src/engine.ts";
import { checkArgs, UNSAFE_ARG } from "./script.ts";
import { shellQuote, shellWords } from "./text.ts";

/** The machine a run is to have. */
export interface Which {
  distro: Distro;
  arch: Arch;
  cpus: number;
  memoryMiB: number;
}

/**
 * The command that gives this script a network: for a pasted one-liner
 * (curl|wget URL | sh), the same download into unpipe, with what the line
 * gave the script (sh -s -- ARGS); for a script, unpipe on a saved copy, with
 * args.
 */
export function cliCommand(text: string, which: Which, args: string[] = []): { command: string; fromUrl: boolean } {
  // The page's defaults go without saying.
  const flag = [
    which.distro !== "debian" && ` --distro ${which.distro}`,
    which.arch !== "x86_64" && ` --arch ${which.arch}`,
    which.cpus !== CPUS && ` --cpus ${which.cpus}`,
    which.memoryMiB !== MEMORY_MIB && ` --memory ${which.memoryMiB / 1024}`,
  ].filter(Boolean).join("");
  const one = text.trim();
  const m = one.includes("\n") ? null : /^(?:curl|wget)\b[^|;&`$]*?(https?:\/\/[^\s'"|;&`$]+)[^|;&`$]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:ba|z|da)?sh\b(.*)$/.exec(one);
  // Only arguments that read as what they are go in a command to paste (checkArgs).
  const tail = (words: string[]) => {
    const ok = checkArgs(words) ?? [];
    return ok.length ? ` -- ${ok.map(shellQuote).join(" ")}` : "";
  };
  // A URL that does not read as what it is (bidi or invisible characters) is not offered to paste.
  if (m && !UNSAFE_ARG.test(m[1])) {
    const given = /^\s+-s\s+--\s+(.+)$/.exec(m[2] ?? "");
    const words = given ? shellWords(given[1]) : [];
    return { command: `curl -fsSL '${m[1]}' | unpipe${flag}${tail(Array.isArray(words) ? words : [])}`, fromUrl: true };
  }
  return { command: `unpipe${flag} install.sh${tail(args)}`, fromUrl: false };
}

/** Why a run would have no network: this server gives none, or the unpipe command that opened the page did not answer. */
export type NoNetwork = { kind: "server" } | { kind: "command"; port: number };

/** The panel's words for `text`: why there is no network, what to do, and the command. */
export function panelText(text: string, which: Which, reason: NoNetwork, args: string[] = []): { why: string; how: string; command: string } {
  const { command, fromUrl } = cliCommand(text, which, args);
  if (reason.kind === "command")
    return {
      why: `The unpipe command on 127.0.0.1:${reason.port} did not answer: it has stopped, or the browser was not allowed to reach it.`,
      how: "To give it one, run it again from your terminal:",
      command,
    };
  return {
    why: "This server gives runs none." + (fromUrl ? " What you pasted downloads the script as it runs: without a network, that download fails." : ""),
    how: fromUrl ? "To give it one, run this in your terminal:" : "To give it one, save the script as install.sh and run this in your terminal:",
    command,
  };
}

/** Shows the panel for `text`, saying why there is no network. */
export function showPanel(el: HTMLElement, text: string, which: Which, reason: NoNetwork, args: string[] = []): void {
  const t = panelText(text, which, reason, args);
  const q = <T extends HTMLElement>(sel: string) => el.querySelector(sel) as T;
  q("#why").textContent = t.why;
  q("#how").textContent = t.how;
  q("#cmd").textContent = t.command;
  q("#copy").textContent = "copy";
  el.hidden = false;
  el.scrollIntoView({ block: "nearest" });
}
