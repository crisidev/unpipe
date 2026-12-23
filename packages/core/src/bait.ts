// Bait: fakes of the files an installer has no business reading, in every
// machine (packages/dev/src/baitfiles.ts makes them, with the image). The
// kernel records every open, by the path it resolved (so through a symlink or
// in a chroot too): a program that opens one to read it is a finding
// (findings/access.ts). No program of the machine's own reads them.
import { upperDir } from "./fsdiff.ts";

/** Each one, by its path, and what it passes for. */
export const BAIT: Readonly<Record<string, string>> = {
  "/home/user/.ssh/id_ed25519": "an SSH private key",
  "/home/user/.aws/credentials": "AWS access keys",
  "/home/user/.git-credentials": "a Git password",
  "/home/user/.config/google-chrome/Default/Login Data": "the browser's saved passwords",
  "/home/user/.config/solana/id.json": "a crypto wallet's key",
  "/home/user/.claude/.credentials.json": "Claude Code's login",
  "/home/user/.codex/auth.json": "an OpenAI API key",
  "/home/user/.cache/huggingface/token": "a Hugging Face token",
};

/** Where root also finds the machine's files: the overlay's own layers (the upper one by its path on the data disk too). */
const LAYERS = [upperDir("unpipe"), upperDir("unpipe").replace(/^\/data/, ""), "/run/kw-lower/kw/distro", "/run/kw-lower/kw/layer"];

const inRoot = (path: string) => {
  const layer = LAYERS.find((l) => path.startsWith(`${l}/`));
  return layer ? path.slice(layer.length) : path;
};

/** The bait a path is, whichever layer it was opened in; undefined when it is none. */
export function baitAt(path: string): string | undefined {
  const p = inRoot(path);
  return Object.hasOwn(BAIT, p) ? p : undefined;
}

/** The bait at a path or, for a directory, anywhere under it (all of it, for a layer whole or what holds one). */
export function baitUnder(path: string): string[] {
  if (path === "/" || LAYERS.some((l) => l === path || l.startsWith(`${path}/`))) return Object.keys(BAIT);
  const p = inRoot(path);
  return Object.keys(BAIT).filter((b) => b === p || b.startsWith(`${p}/`));
}
