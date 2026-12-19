// The run itself: services it left, and how far the recording can be trusted.
import { asText } from "./context.ts";
import type { Detector } from "./types.ts";

export const units: Detector = {
  id: "services.units",
  severity: "notice",
  title: "starts or changes systemd units (they keep running after the script; the trace covers them for the grace period)",
  explain: "Services the script started or changed keep running after it ends. Each is listed with its state before and after.",
  detect: (ctx) => asText((ctx.r.runtime?.units ?? []).map((u) => `${u.unit}: ${u.before} → ${u.after} (read in the run VM)`)),
};

export const incomplete: Detector = {
  id: "run.incomplete",
  severity: "warn",
  title: "the recording is incomplete: results may be missing (or tampered with)",
  explain: "Part of what the script did may be missing from this report. Each reason is listed; treat the rest of the report as a lower bound.",
  detect: (ctx) => asText(ctx.r.integrity.problems),
};

export const stopped: Detector = {
  id: "run.stopped",
  severity: "warn",
  title: "stops the machine (power off, reboot or a kernel crash): the run ended there",
  explain: "The script powered off, rebooted or crashed the machine, so the run ended there. What it had not written to disk is gone.",
  detect: (ctx) => (ctx.r.stopped ? [{ text: `the machine ${ctx.r.stopped}` }] : []),
};

export const timeout: Detector = {
  id: "run.timeout",
  severity: "notice",
  title: "did not finish before the timeout",
  explain: "The script was still running when the time limit came, so the report covers only what it did until then.",
  detect: (ctx) => (ctx.r.timedOut ? [{ text: `${Math.round(ctx.r.durationMs / 1000)} s` }] : []),
};
