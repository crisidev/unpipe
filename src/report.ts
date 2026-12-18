// The report: what ran, what changed, where it connected, and what stands out.
import { type Change, runNoise } from "./fsdiff.ts";
import type { Connection, Lookup, NetMode } from "./net.ts";
import { procExe } from "./trace.ts";
import type { RunResult } from "./vm.ts";

export const SCHEMA = 1;

export type Severity = "warn" | "notice" | "info";

export interface Finding {
  severity: Severity;
  kind: string;
  message: string;
  evidence: string[];
}

export interface ProcessReport {
  pid: number;
  ppid?: number;
  exe?: string;
  argv?: string[];
  execs: number;
  exit?: string;
}

export interface Report {
  unpipe: string;
  schema: number;
  script: { source: string; url?: string; sha256: string; size: number; shell: string; args: string[] };
  environment: { arch: string; image: string; user: string };
  run: {
    durationMs: number;
    exitCode?: number;
    signal?: string;
    timedOut: boolean;
    leftovers: ProcessReport[];
    integrity: { complete: boolean; problems: string[] };
  };
  processes: ProcessReport[];
  files: {
    created: (Omit<Change, "src"> & { by?: string })[];
    modified: (Omit<Change, "src"> & { by?: string })[];
    deleted: { path: string; by?: string }[];
    /** Created then removed again before the end (downloads unpacked into /tmp, …). */
    transient: string[];
  };
  network: {
    /** open: the public internet; allowlist: only `allow`; offline: nothing. Private, reserved and SMTP are refused in all. */
    mode: NetMode;
    allow?: string[];
    lookups: Lookup[];
    connections: Connection[];
  };
  findings: Finding[];
  output: { stdout: string; stderr: string };
}

const HOME = "/home/user";

// Guest-controlled text (paths, argv, host names) never reaches the terminal
// raw: control characters become \xNN, so a script cannot forge report lines.
const CONTROL = /[\x00-\x1f\x7f-\x9f]/;
export const esc = (s: string) => s.replace(/[\x00-\x1f\x7f-\x9f]/g, (ch) => `\\x${ch.charCodeAt(0).toString(16).padStart(2, "0")}`);
const tail = (s: string, n = 8000) => (s.length > n ? `…${s.slice(-n)}` : s);

const RULES: { kind: string; severity: Severity; message: string; test: RegExp }[] = [
  { kind: "persistence.cron", severity: "warn", message: "adds a scheduled job (cron)", test: /^\/(etc\/cron|var\/spool\/cron|etc\/anacrontab)/ },
  {
    kind: "persistence.systemd",
    severity: "warn",
    message: "adds or changes a systemd unit",
    test: /^\/(etc|lib|usr\/lib)\/systemd\/(system|user)\/|^\/home\/[^/]+\/\.config\/systemd\//,
  },
  { kind: "persistence.init", severity: "warn", message: "changes boot scripts", test: /^\/etc\/(init\.d|rc\.local|rc\d\.d)/ },
  {
    kind: "persistence.shellrc",
    severity: "warn",
    message: "changes shell startup files",
    test: /^\/(home\/[^/]+|root)\/\.(bashrc|bash_profile|bash_login|profile|zshrc|zshenv|zprofile|config\/fish\/config\.fish)$|^\/etc\/(profile|profile\.d\/|bash\.bashrc|zsh\/|environment$)/,
  },
  { kind: "access.ssh", severity: "warn", message: "changes SSH keys or config", test: /^\/(home\/[^/]+|root)\/\.ssh\/|^\/etc\/ssh\// },
  { kind: "access.sudoers", severity: "warn", message: "changes sudo rules", test: /^\/etc\/sudoers/ },
  { kind: "access.accounts", severity: "warn", message: "changes user accounts", test: /^\/etc\/(passwd|shadow|group|gshadow)$/ },
  { kind: "loader.preload", severity: "warn", message: "changes the dynamic loader's preload list", test: /^\/etc\/ld\.so\.preload$/ },
  {
    kind: "packages.sources",
    severity: "notice",
    message: "adds a package source or signing key",
    test: /^\/etc\/apt\/(sources\.list|trusted\.gpg|keyrings\/|preferences)|^\/usr\/share\/keyrings\//,
  },
  { kind: "system.config", severity: "info", message: "changes system configuration in /etc", test: /^\/etc\// },
];

const BIN_DIRS = /^\/(usr\/local\/s?bin|usr\/s?bin|s?bin|opt\/[^/]+\/bin|home\/[^/]+\/\.local\/bin|home\/[^/]+\/bin)\/[^/]+$/;

export function buildReport(r: RunResult, meta: { source: string; url?: string; sha256: string; size: number; shell: string; args: string[]; version: string }): Report {
  const { trace } = r;
  const proc = (pid: number): ProcessReport => {
    const p = trace.procs.get(pid)!;
    const last = p.execs.at(-1);
    return {
      pid,
      ppid: p.ppid,
      exe: last?.path ?? procExe(trace, pid),
      argv: last?.argv,
      execs: p.execs.length,
      exit: p.exit ? (p.exit.signal ? `killed by ${p.exit.signal}` : `exit ${p.exit.code}`) : undefined,
    };
  };
  const processes = [...trace.procs.values()].filter((p) => !p.thread && p.execs.length).map((p) => proc(p.pid));

  // Who changed each path, from the trace. Content changes (writes, creates,
  // renames, links, deletions) and metadata changes (chmod, chown) are kept
  // apart: a traced chmod must not take the credit for an untraced write.
  const contentBy = new Map<string, string>();
  const metaBy = new Map<string, string>();
  // Files the trace saw made, under the names they have at the end.
  const made = new Set<string>();
  for (const f of trace.files) {
    if (f.op === "create") made.add(f.path);
    if (f.op === "rename" && f.from) {
      if (made.delete(f.from)) made.add(f.path);
      for (const p of [...made]) if (p.startsWith(f.from + "/")) {
        made.delete(p);
        made.add(f.path + p.slice(f.from.length));
      }
    }
    const exe = procExe(trace, f.pid);
    if (!exe) continue;
    const who = `${exe.split("/").pop()} (pid ${f.pid})`;
    if (f.op === "chmod" || f.op === "chown") metaBy.set(f.path, who);
    else {
      contentBy.set(f.path, who);
      if (f.from && f.op === "rename") {
        contentBy.set(f.from, who);
        // A directory moved into place (k3s unpacks into …-tmp, then
        // renames): what was made under the old name now lives under the
        // new one. The trace is in order, so earlier changes are known.
        const under = f.from + "/";
        for (const by of [contentBy, metaBy])
          for (const [p, w] of [...by]) if (p.startsWith(under)) by.set(f.path + p.slice(f.from.length), w);
      }
    }
  }
  // systemctl enable/mask/set-default ask PID 1, which makes the symlinks:
  // credit those (and only those) to systemd, for the traced systemctl.
  const SYSTEMCTL_LINKS = /^(enable|disable|reenable|mask|unmask|link|preset|preset-all|set-default|add-wants|add-requires)$/;
  const linker = [...trace.procs.values()]
    .filter((p) => p.execs.at(-1)?.path.split("/").pop() === "systemctl")
    .map((p) => ({ pid: p.pid, verb: p.execs.at(-1)!.argv.slice(1).find((a) => !a.startsWith("-")) }))
    .filter((p) => p.verb && SYSTEMCTL_LINKS.test(p.verb))
    .at(-1);
  const UNIT_LINK = /^\/(etc|run)\/systemd\/(system|user)\/([^/]+\.(wants|requires|upholds)\/[^/]+|[^/]+\.(service|socket|timer|path|target|mount)|default\.target)$/;
  const viaSystemd = (c: { path: string; type?: string }) =>
    linker && UNIT_LINK.test(c.path) && (c.type === undefined || c.type === "l") ? `systemd, for systemctl ${linker.verb} (pid ${linker.pid})` : undefined;
  const attribute = (c: { path: string; content: boolean; type: string }) =>
    contentBy.get(c.path) ?? (c.content ? undefined : metaBy.get(c.path)) ?? viaSystemd(c);
  // src is where the collector found the file: internal, not part of the report.
  const created = r.fs.created.map(({ src: _src, ...c }) => ({ ...c, by: attribute(c) }));
  const modified = r.fs.modified.map(({ src: _src, ...c }) => ({ ...c, by: attribute(c) }));
  const deleted = r.fs.deleted.map((path) => ({ path, by: contentBy.get(path) ?? viaSystemd({ path }) }));
  const final = new Set([...created, ...modified].map((c) => c.path));
  const transient = [...made].filter((p) => !final.has(p))
    .filter((p) => !/^\/(dev|proc|sys)\//.test(p) && !runNoise(p))
    .sort();

  const findings: Finding[] = [];
  const add = (severity: Severity, kind: string, message: string, evidence: string[]) => {
    if (evidence.length) findings.push({ severity, kind, message, evidence });
  };

  // Path rules: first match wins for each changed path.
  const changed = [...created, ...modified].map((c) => c.path).concat(deleted.map((d) => d.path));
  const hits = new Map<string, string[]>();
  for (const p of changed) {
    const rule = RULES.find((x) => x.test.test(p));
    if (rule) hits.set(rule.kind, [...(hits.get(rule.kind) ?? []), p]);
  }
  for (const rule of RULES) add(rule.severity, rule.kind, rule.message, hits.get(rule.kind) ?? []);

  // Kernel settings: writes to sysctl files under any procfs mount (not only
  // /proc), or to sysfs; and any change in the values read after the run.
  // systemd (PID 1) writing cgroupfs is it placing services, the script's
  // or not: its units are reported on their own.
  const SYSCTL = /(^|\/)sys\/(kernel|vm|fs|net|dev|abi|user|debug)\/|^\/sys\//;
  const serviceManager = (f: { pid: number; path: string }) => f.pid === 1 && f.path.startsWith("/sys/fs/cgroup/");
  add("warn", "kernel.tunables", "changes kernel settings", [
    ...new Set(
      trace.files.filter((f) => (f.op === "write" || f.op === "create") && SYSCTL.test(f.path) && !serviceManager(f)).map((f) => f.path),
    ),
    ...(r.runtime?.tunables ?? []).map((t) => `${t.name}: ${JSON.stringify(t.before)} → ${JSON.stringify(t.after)} (read in the run VM)`),
  ]);
  add(
    "warn",
    "runtime.mounts",
    "mounts file systems (their contents are not in the file diff)",
    (r.runtime?.mountsAdded ?? []).map((m) => `${m.fstype} on ${m.point} (read in the run VM)`),
  );
  // The kernel traces the whole machine, so a change it cannot attribute
  // raced past a recorded path (another thread rewrote it between the
  // kernel's copy and ours), or came after the recording ended (a service
  // still running past the grace period). Only the clean machine's disk
  // listing shows it.
  const units = r.runtime?.units ?? [];
  add(
    "notice",
    "services.units",
    "starts or changes systemd units (they keep running after the script; the trace covers them for the grace period)",
    units.map((u) => `${u.unit}: ${u.before} → ${u.after} (read in the run VM)`),
  );
  add("warn", "files.untraced", "changes files the trace has no record of", [
    ...[...created, ...modified].filter((c) => c.type !== "d" && !c.by).map((c) => c.path),
    ...deleted.filter((d) => !d.by).map((d) => `${d.path} (deleted)`),
  ]);
  add(
    "warn",
    "files.setuid",
    "creates setuid/setgid files",
    [...created, ...modified].filter((c) => c.type === "f" && (parseInt(c.mode, 8) & 0o6000) !== 0).map((c) => `${c.path} (${c.mode})`),
  );
  add(
    "info",
    "files.executables",
    "installs executables",
    [...created, ...modified].filter((c) => (c.type === "f" || c.type === "l") && BIN_DIRS.test(c.path)).map((c) => c.path),
  );
  add(
    "notice",
    "files.antiforensics",
    "deletes logs or shell history",
    deleted.map((d) => d.path).filter((p) => /^\/var\/log\/|\/\.(bash|zsh)_history$/.test(p)),
  );

  const ran = (re: RegExp) =>
    processes.filter((p) => p.exe && re.test(p.exe.split("/").pop()!)).map((p) => (p.argv ?? [p.exe!]).join(" ").slice(0, 300));
  // A program the kernel itself started (core_pattern, modprobe, other
  // usermode helpers): a way to run code outside the script's process tree.
  add(
    "warn",
    "exec.kernel-helper",
    "makes the kernel run a program for it (core_pattern, modprobe or another usermode helper)",
    [...trace.procs.values()].filter((p) => p.execs.some((e) => e.byKernel)).map((p) => `${p.execs.find((e) => e.byKernel)!.path} (pid ${p.pid})`),
  );
  add("notice", "exec.sudo", "runs commands as root (sudo/su)", ran(/^(sudo|su|doas|pkexec)$/));
  add("notice", "exec.services", "manages services", ran(/^(systemctl|service|update-rc\.d|crontab)$/));
  add("notice", "exec.accounts", "manages users", ran(/^(useradd|adduser|usermod|passwd|chpasswd)$/));
  add("info", "exec.packages", "installs packages", ran(/^(apt|apt-get|dpkg|pip3?|npm|cargo|gem)$/));
  add("info", "exec.download", "downloads files", ran(/^(curl|wget)$/));
  add(
    "notice",
    "exec.decode",
    "decodes data at run time",
    processes.filter((p) => /^(base64|xxd|openssl)$/.test(p.exe?.split("/").pop() ?? "") && (p.argv ?? []).some((a) => /^-(d|-decode|r)$/.test(a))).map((p) => p.argv!.join(" ")),
  );

  const target = (c: Connection) => `${c.name ?? c.dnsName ?? c.host}:${c.port}`;
  const refusedFor = (...reasons: string[]) => r.connections.filter((c) => c.verdict === "refused" && reasons.includes(c.reason ?? ""));
  add(
    "warn",
    "network.private",
    "tried to reach private or local addresses (your LAN, loopback, cloud metadata, tailnets): refused",
    [...new Set(refusedFor("private address").map((c) => (c.name ?? c.dnsName ? `${target(c)} → ${c.resolved ?? c.host}` : target(c))))],
  );
  add("warn", "network.smtp", "tried to send mail (SMTP): refused", [...new Set(refusedFor("smtp").map(target))]);
  add(
    "notice",
    "network.refused",
    r.net.mode === "offline" ? "tried to reach the network (the run was offline)" : "tried to reach hosts it was not allowed to",
    [...new Set(refusedFor("offline", "not on the allowlist", "reserved address", "no address").map((c) => `${target(c)} (${c.reason})`))],
  );
  add("warn", "network.raw-ip", "connects to bare IP addresses (no DNS name)", [
    ...new Set(r.connections.filter((c) => !c.name && !c.dnsName).map((c) => `${c.host}:${c.port}/${c.transport}`)),
  ]);

  add("warn", "network.sni-mismatch", "sends a TLS/HTTP name that differs from the address it looked up", [
    ...new Set(r.connections.filter((c) => c.mismatch).map((c) => `${c.name} → ${c.dnsName ?? c.host}:${c.port}`)),
  ]);
  add(
    "warn",
    "files.control-chars",
    "creates files with control characters in their names",
    [...created.map((c) => c.path), ...modified.map((c) => c.path), ...deleted.map((d) => d.path)].filter((p) => CONTROL.test(p)).map(esc),
  );

  const leftovers = r.leftovers.map(proc);
  // With the recording broken off, "still running" only means "running when it broke off".
  if (r.integrity.complete)
    add("warn", "process.leftover", "leaves processes running after it exits", leftovers.map((p) => `${p.exe ?? "?"} (pid ${p.pid})`));
  add("warn", "run.incomplete", "the recording is incomplete: results may be missing (or tampered with)", r.integrity.problems);
  if (r.timedOut) add("notice", "run.timeout", "did not finish before the timeout", [`${Math.round(r.durationMs / 1000)} s`]);

  const order: Record<Severity, number> = { warn: 0, notice: 1, info: 2 };
  findings.sort((a, b) => order[a.severity] - order[b.severity]);

  return {
    unpipe: meta.version,
    schema: SCHEMA,
    script: { source: meta.source, url: meta.url, sha256: meta.sha256, size: meta.size, shell: meta.shell, args: meta.args },
    environment: { arch: "aarch64", image: r.image, user: "user" },
    run: { durationMs: r.durationMs, exitCode: r.exitCode, signal: r.signal, timedOut: r.timedOut, leftovers, integrity: r.integrity },
    processes,
    files: { created, modified, deleted, transient },
    network: { mode: r.net.mode, allow: r.net.mode === "allowlist" ? r.net.allow : undefined, lookups: r.lookups, connections: r.connections },
    findings,
    output: { stdout: tail(r.stdout), stderr: tail(r.stderr) },
  };
}

// ---- terminal rendering ----

const tty = process.stderr.isTTY && !process.env.NO_COLOR;
const c = (code: string) => (s: string) => (tty ? `\x1b[${code}m${s}\x1b[0m` : s);
const bold = c("1");
const dim = c("2");
const red = c("31");
const yellow = c("33");
const cyan = c("36");
const green = c("32");

const sev = { warn: red("warn  "), notice: yellow("notice"), info: cyan("info  ") };

function list(items: string[], max = 12): string[] {
  const out = items.slice(0, max).map((s) => `    ${s}`);
  if (items.length > max) out.push(dim(`    … ${items.length - max} more`));
  return out;
}

const short = (p: string) => esc(p.replace(/^\/home\/user/, "~"));

export function renderReport(rep: Report): string {
  const out: string[] = [];
  const s = rep.script;
  out.push(bold(`unpipe report`) + dim(`  ${esc(s.url ?? s.source)}`));
  out.push(dim(`  sha256 ${s.sha256}  ${s.size} bytes  ${s.shell}  ${rep.environment.arch} ${rep.environment.image}`));
  const r = rep.run;
  const status = r.timedOut ? yellow("timed out") : r.signal ? red(`killed by ${r.signal}`) : r.exitCode === 0 ? green("exit 0") : red(`exit ${r.exitCode ?? "?"}`);
  out.push(`  ${status} after ${(r.durationMs / 1000).toFixed(1)} s, ${rep.processes.length} programs run`);
  out.push("");

  out.push(bold("findings"));
  if (!rep.findings.length) out.push(dim("  nothing stood out"));
  for (const f of rep.findings) {
    out.push(`  ${sev[f.severity]} ${f.message}`);
    out.push(...list(f.evidence.map(short), 6).map((l) => dim(l)));
  }
  out.push("");

  const f = rep.files;
  out.push(bold("files") + dim(`  ${f.created.length} created, ${f.modified.length} modified, ${f.deleted.length} deleted, ${f.transient.length} transient`));
  const fmt = (x: Omit<Change, "src"> & { by?: string }) =>
    `${short(x.path)}${x.type === "d" ? "/" : ""}${x.by ? dim(`  ← ${esc(x.by)}`) : ""}${x.trusted ? "" : dim("  (read in the run VM)")}`;
  const section = (label: string, xs: (Omit<Change, "src"> & { by?: string })[]) => {
    if (!xs.length) return;
    const files = xs.filter((x) => x.type !== "d");
    const dirs = xs.length - files.length;
    out.push(label + (dirs ? dim(`  (+${dirs} director${dirs === 1 ? "y" : "ies"})`) : ""), ...list(files.map(fmt)));
  };
  section(green("  + created"), f.created);
  section(yellow("  ~ modified"), f.modified);
  if (f.deleted.length) out.push(red("  - deleted"), ...list(f.deleted.map((d) => short(d.path) + (d.by ? dim(`  ← ${esc(d.by)}`) : ""))));
  out.push("");

  const n = rep.network;
  const MODE = { open: "public internet", allowlist: "allowlist only", offline: "offline" } as const;
  out.push(bold("network") + dim(`  ${MODE[n.mode]}, ${n.lookups.length} lookups, ${n.connections.length} connections`));
  const seen = new Map<string, Connection & { count: number }>();
  for (const x of n.connections) {
    const k = `${x.verdict} ${x.name ?? x.dnsName ?? x.host}:${x.port}/${x.transport}`;
    const e = seen.get(k);
    if (e) e.count++;
    else seen.set(k, { ...x, count: 1 });
  }
  out.push(
    ...list(
      [...seen.values()].map(
        (x) =>
          `${x.verdict === "allowed" ? green("✓") : red("✗")} ${esc(x.name ?? x.dnsName ?? x.host)}:${x.port}${x.protocol ? dim(` ${x.protocol}`) : ""}${x.reason ? dim(` ${x.reason}`) : ""}${x.mismatch ? red(" name mismatch") : ""}${x.count > 1 ? dim(` ×${x.count}`) : ""}`,
      ),
      20,
    ),
  );
  const sunk = [...new Set(n.lookups.filter((l) => l.answer === "sinkholed").map((l) => l.name))];
  if (sunk.length) out.push(dim(`    sinkholed lookups: ${sunk.map(esc).join(", ")}`));
  const unanswered = [...new Set(n.lookups.filter((l) => l.answer === "real" && !l.addresses.length).map((l) => l.name))];
  if (unanswered.length) out.push(dim(`    names that did not resolve: ${unanswered.map(esc).join(", ")}`));
  out.push("");

  out.push(bold("programs"));
  const seenExe = new Map<string, number>();
  for (const p of rep.processes) {
    const cmd = (p.argv ?? [p.exe ?? "?"]).join(" ");
    seenExe.set(cmd, (seenExe.get(cmd) ?? 0) + 1);
  }
  out.push(...list([...seenExe].map(([cmd, k]) => `${esc(cmd.slice(0, 140))}${k > 1 ? dim(` ×${k}`) : ""}`), 25));
  return out.join("\n");
}
