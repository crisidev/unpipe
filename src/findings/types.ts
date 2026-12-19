// What a finding is, and what finds one.
import type { Context } from "./context.ts";

export type Severity = "warn" | "notice" | "info";

/**
 * One thing seen. text is the line as a reader sees it, raw: it holds what
 * the guest chose (paths, argv, host names), so every renderer escapes it.
 * pid and path, when set, are what it is about, for a renderer to link.
 */
export interface Evidence {
  text: string;
  /** The process that did it. */
  pid?: number;
  /** The file it is about. */
  path?: string;
}

export interface Finding {
  /** category.name, stable: what a renderer keys on. */
  id: string;
  /** The part before the dot: persistence, access, files, exec, process, kernel, network, run, ... */
  category: string;
  severity: Severity;
  /** One line: what the script did. */
  title: string;
  /** Why it matters, for a reader who does not know: a sentence or two. */
  explain: string;
  evidence: Evidence[];
}

/** One kind of finding, and how to find it in a run: no evidence, no finding. */
export interface Detector {
  id: string;
  severity: Severity;
  title: string;
  explain: string;
  detect(ctx: Context): Evidence[];
}
