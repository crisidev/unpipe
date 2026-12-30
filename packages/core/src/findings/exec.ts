// Programs it ran: the service manager made to run another, programs the
// kernel started for it, and the tools whose use says what it is doing.
import type { Detector, Severity } from "./types.ts";

export const pid1: Detector = {
  id: "exec.pid1",
  severity: "warn",
  title: "makes the service manager (pid 1) run a new program: what it does after is reported",
  explain: "PID 1, the service manager, ran a new program. A script can replace systemd with its own code that way; everything PID 1 does afterwards is reported as the script's.",
  detect: (ctx) => (ctx.pid1?.execs ?? []).map((e) => ({ text: e.argv.join(" ") || e.path, pid: 1 })),
};

// A program the kernel itself started (core_pattern, modprobe, other
// usermode helpers): a way to run code outside the script's process tree.
export const kernelHelper: Detector = {
  id: "exec.kernel-helper",
  severity: "warn",
  title: "makes the kernel run a program for it (core_pattern, modprobe or another usermode helper)",
  explain: "The kernel started a program on the script's behalf (a crash handler, a module loader). It runs as root, outside the script's own processes.",
  detect: (ctx) => [...ctx.trace.procs.values()].filter((p) => p.execs.some((e) => e.byKernel)).map((p) => ({ text: `${p.execs.find((e) => e.byKernel)!.path} (pid ${p.pid})`, pid: p.pid })),
};

const ran = (id: string, severity: Severity, title: string, explain: string, re: RegExp): Detector => ({ id, severity, title, explain, detect: (ctx) => ctx.ran(re) });

export const sudo = ran("exec.sudo", "notice", "runs commands as root (sudo/su)", "Commands the script ran as root. On your machine each would have full control.", /^(sudo(\.ws|-rs)?|su(-rs)?|doas|pkexec)$/);
export const services = ran("exec.services", "notice", "manages services", "The script managed services or scheduled jobs.", /^(systemctl|service|update-rc\.d|crontab)$/);
export const accounts = ran("exec.accounts", "notice", "manages users", "The script added or changed user accounts or passwords.", /^(useradd|adduser|usermod|passwd|chpasswd)$/);
export const packages = ran("exec.packages", "info", "installs packages", "Package managers the script ran: what it installs comes from their sources.", /^(apt|apt-get|dpkg|dnf[45]?(-3)?|yum|microdnf|rpm|pip3?|npm|cargo|gem)$/);
export const download = ran("exec.download", "info", "downloads files", "The script downloaded files. What it fetched is in the network section.", /^(curl|wget2?)$/);

export const decode: Detector = {
  id: "exec.decode",
  severity: "notice",
  title: "decodes data at run time",
  explain: "Decoding data at run time can hide what a script really runs from someone reading it.",
  detect: (ctx) =>
    ctx.processes.flatMap((p) =>
      p.execs
        .filter((e) => /^(base64|xxd|openssl)$/.test(e.exe.split("/").pop()!) && e.argv.some((a) => /^-(d|-decode|r)$/.test(a)))
        .map((e) => ({ text: e.argv.join(" "), pid: p.pid })),
    ),
};
