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

/** Shows the panel for `text`, saying why there is no network. */
export function showPanel(el: HTMLElement, text: string, arch: Arch, why: string): void {
  const { command, fromUrl } = cliCommand(text, arch);
  const q = <T extends HTMLElement>(sel: string) => el.querySelector(sel) as T;
  q("#nonet-why").textContent = why + (fromUrl ? " What you pasted downloads the script as it runs: without a network, that download fails." : "");
  q("#nonet-save").hidden = fromUrl;
  q("#nonet-cmd").textContent = command;
  el.hidden = false;
  el.scrollIntoView({ block: "nearest" });
}
