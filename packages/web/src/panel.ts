// The panel shown before a run that would have no network: run it so, or
// from the terminal through the unpipe command (crates/cli), whose proxy
// gives the run the user's own connection. Text only into the DOM.
import type { Arch } from "../../core/src/engine.ts";

/**
 * The command that gives this script a network: for a pasted one-liner
 * (curl|wget URL | sh), the same download into unpipe; for a script, unpipe
 * on a saved copy.
 */
export function cliCommand(text: string, arch: Arch): { command: string; fromUrl: boolean } {
  const flag = arch === "arm64" ? " --arch arm64" : "";
  const one = text.trim();
  const m = one.includes("\n") ? null : /^(?:curl|wget)\b[^|;&`$]*?(https?:\/\/[^\s'"|;&`$]+)[^|;&`$]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:ba|z|da)?sh\b/.exec(one);
  return m ? { command: `curl -fsSL '${m[1]}' | unpipe${flag}`, fromUrl: true } : { command: `unpipe${flag} install.sh`, fromUrl: false };
}

/** Why a run would have no network: this server gives none, or the unpipe command that opened the page did not answer. */
export type NoNetwork = { kind: "server" } | { kind: "command"; port: number };

/** The panel's words for `text`: why there is no network, what to do, and the command. */
export function panelText(text: string, arch: Arch, reason: NoNetwork): { why: string; how: string; command: string } {
  const { command, fromUrl } = cliCommand(text, arch);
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
export function showPanel(el: HTMLElement, text: string, arch: Arch, reason: NoNetwork): void {
  const t = panelText(text, arch, reason);
  const q = <T extends HTMLElement>(sel: string) => el.querySelector(sel) as T;
  q("#why").textContent = t.why;
  q("#how").textContent = t.how;
  q("#cmd").textContent = t.command;
  q("#copy").textContent = "copy";
  el.hidden = false;
  el.scrollIntoView({ block: "nearest" });
}
