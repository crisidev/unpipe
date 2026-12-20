// The run itself: services it left, and how far the recording can be trusted.
import { failing } from "../guest.ts";
import { asText } from "./context.ts";
import type { Detector } from "./types.ts";

export const units: Detector = {
  id: "services.units",
  severity: "notice",
  title: "starts or changes systemd units (they keep running after the script; the trace covers them for the grace period)",
  explain: "Services the script started or changed keep running after it ends. Each is listed with its state before and after.",
  detect: (ctx) => asText((ctx.r.runtime?.units ?? []).map((u) => `${u.unit}: ${u.before} → ${u.after} (read in the run VM)`)),
};

/**
 * What this machine cannot give a service, as its journal words it: the
 * service may well run on a real machine, and the script's exit status may
 * come from this failure, not from the script.
 */
const SANDBOX_LIMITS: { test: RegExp; why: (m: RegExpMatchArray) => string }[] = [
  { test: /failed to find (\w+) cgroup/i, why: (m) => `this machine's kernel has no ${m[1]} cgroup controller` },
  { test: /"?overlayfs"? snapshotter cannot be enabled/i, why: () => "this machine's root is an overlay, which a container's overlay cannot stack on" },
];

export const failed: Detector = {
  id: "services.failed",
  severity: "notice",
  title: "a service it started does not stay up here",
  explain:
    "The service was failing or restarting when the run ended. Its journal's last error lines are listed. Where they show a limit of this sandbox, that is said: the service may well run on a real machine, and the script's exit status may come from this failure rather than from the script.",
  detect: (ctx) => {
    const logs = new Map((ctx.r.runtime?.logs ?? []).map((l) => [l.unit, l.lines]));
    return asText(
      (ctx.r.runtime?.units ?? [])
        .filter((u) => failing(u.after))
        .map((u) => {
          const lines = logs.get(u.unit) ?? [];
          const limit = lines.flatMap((l) => SANDBOX_LIMITS.flatMap((s) => {
            const m = l.match(s.test);
            return m ? [s.why(m)] : [];
          })).at(-1);
          const last = lines.at(-1);
          return `${u.unit}: ${u.after}${last ? `: ${last}` : ""}${limit ? ` (a limit of this sandbox: ${limit})` : ""} (read in the run VM)`;
        }),
    );
  },
};

export const timers: Detector = {
  id: "services.timers",
  severity: "warn",
  title: "schedules work for after the run (a systemd timer): what it runs was not watched",
  explain:
    "A timer the script started is waiting to fire after the run ended, so nothing it does is in this report. Installers rarely need one; it is also a way to act once the watching has stopped. The timer's service says what it would run.",
  detect: (ctx) =>
    asText(
      (ctx.r.runtime?.units ?? [])
        .filter((u) => u.unit.endsWith(".timer") && u.after.startsWith("active") && u.before !== u.after)
        .map((u) => `${u.unit}: ${u.after} (read in the run VM)`),
    ),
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
