// The machine's own state: its clock, power, name and swap.
import type { Detector } from "./types.ts";

const REBOOT: Record<number, string> = {
  0x01234567: "RESTART", 0xcdef0123: "HALT", 0x4321fedc: "POWER_OFF", 0xa1b2c3d4: "RESTART2", 0x45584543: "KEXEC", 0xd000fce2: "SW_SUSPEND",
};

export const clock: Detector = {
  id: "system.clock",
  severity: "warn",
  title: "sets the system clock",
  explain: "Setting the clock can break logs, certificates and time-limited checks.",
  detect: (ctx) => ctx.callsTo(["settimeofday", "clock_settime"], (c) => (c.name === "clock_settime" || c.args[0] !== 0n ? c.name : undefined)),
};

export const power: Detector = {
  id: "system.power",
  severity: "warn",
  title: "reboots or powers off the machine",
  explain: "The script rebooted or powered off the machine. On your own machine that would end your session, and run whatever starts at boot.",
  // systemd's too: `systemctl reboot` has PID 1 make the call.
  detect: (ctx) =>
    ctx.callsTo(
      ["reboot"],
      (c) => {
        const cmd = Number(c.args[2] & 0xffffffffn);
        return cmd === 0 || cmd === 0x89abcdef ? undefined : `reboot ${REBOOT[cmd] ?? `0x${cmd.toString(16)}`}`;
      },
      ctx.trace.calls,
    ),
};

export const hostname: Detector = {
  id: "system.hostname",
  severity: "notice",
  title: "changes the host name",
  explain: "Changing the host name affects logs, certificates and how the machine shows up on the network.",
  detect: (ctx) => ctx.callsTo(["sethostname", "setdomainname"], (c) => c.name),
};

export const swap: Detector = {
  id: "system.swap",
  severity: "info",
  title: "adds or removes swap",
  explain: "Adding or removing swap changes how the machine handles memory. Rarely an install's business.",
  detect: (ctx) => ctx.callsTo(["swapon", "swapoff"], (c) => c.name),
};
