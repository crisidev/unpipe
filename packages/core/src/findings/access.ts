// Reads of what gives access: the bait every machine holds (bait.ts).
import { BAIT } from "../bait.ts";
import type { Detector } from "./types.ts";

export const bait: Detector = {
  id: "access.bait",
  severity: "warn",
  title: "reads private keys or saved passwords",
  explain:
    "unpipe puts fakes in every machine: an SSH key, AWS and AI keys, a Git password, a browser's saved passwords, a crypto wallet. Something opened these, and on your machine they would be yours. A tool may read its own (ssh its key, Claude Code its login); for anything else, look at what it connected to.",
  detect: (ctx) =>
    (ctx.trace.reads ?? []).map((r) => ({
      text: `${r.path} (${BAIT[r.path] ?? "a secret"}) ← ${ctx.who(r.proc, r.t)}`,
      pid: ctx.trace.procs.get(r.proc)?.pid,
    })),
};
