// What the file diff shows beyond where things are: changes the trace cannot
// account for, setuid bits, executables, disguised and deleted files, names
// that could forge a report line.
import { CONTROL } from "./context.ts";
import type { Detector } from "./types.ts";

const BIN_DIRS = /^\/(usr\/local\/s?bin|usr\/s?bin|s?bin|opt\/[^/]+\/bin|home\/[^/]+\/\.local\/bin|home\/[^/]+\/bin)\/[^/]+$/;

// The kernel traces the whole machine, so a change it cannot attribute
// raced past a recorded path (another thread rewrote it between the
// kernel's copy and ours), or came after the recording ended (a service
// still running past the grace period). Only the clean machine's disk
// listing shows it.
export const untraced: Detector = {
  id: "files.untraced",
  severity: "warn",
  title: "changes files the trace has no record of (a service still starting when the recording ended, or a change raced past it)",
  explain: "These files changed, but the kernel's record names no program for them: a service still writing when recording stopped, or a change made in a way the trace could not follow. Read them with more care.",
  detect: (ctx) => [
    ...[...ctx.created, ...ctx.modified].filter((c) => c.type !== "d" && !c.by).map((c) => ({ text: c.path, path: c.path })),
    ...ctx.deleted.filter((d) => !d.by).map((d) => ({ text: `${d.path} (deleted)`, path: d.path })),
  ],
};

export const setuid: Detector = {
  id: "files.setuid",
  severity: "warn",
  title: "creates setuid/setgid files",
  explain: "Setuid and setgid programs run with their owner's rights (often root) whoever starts them. A new one is a way back to root for anyone on the machine.",
  detect: (ctx) => [...ctx.created, ...ctx.modified].filter((c) => c.type === "f" && (parseInt(c.mode, 8) & 0o6000) !== 0).map((c) => ({ text: `${c.path} (${c.mode})`, path: c.path })),
};

export const executables: Detector = {
  id: "files.executables",
  severity: "info",
  title: "installs executables",
  explain: "New programs in directories on the PATH: what the script installs for you to run.",
  detect: (ctx) => [...ctx.created, ...ctx.modified].filter((c) => (c.type === "f" || c.type === "l") && BIN_DIRS.test(c.path)).map((c) => ({ text: c.path, path: c.path })),
};

export const disguised: Detector = {
  id: "files.disguised",
  severity: "warn",
  title: "changes files but keeps their size and modification time (only a hash shows it, as if to hide it)",
  explain: "These files changed but kept their size and modification time, so only their content hash shows it. That takes effort, and is how tampering hides.",
  detect: (ctx) => ctx.modified.filter((c) => c.disguised).map((c) => ({ text: c.path, path: c.path })),
};

export const antiforensics: Detector = {
  id: "files.antiforensics",
  severity: "notice",
  title: "deletes logs or shell history",
  explain: "Deleting logs or shell history removes the record of what was done.",
  detect: (ctx) => ctx.deleted.map((d) => d.path).filter((p) => /^\/var\/log\/|\/\.(bash|zsh)_history$/.test(p)).map((path) => ({ text: path, path })),
};

export const controlChars: Detector = {
  id: "files.control-chars",
  severity: "warn",
  title: "creates files with control characters in their names",
  explain: "File names with control characters can rewrite what a terminal shows, hiding files or forging lines in listings.",
  detect: (ctx) => ctx.changed.filter((p) => CONTROL.test(p)).map((path) => ({ text: path, path })),
};
