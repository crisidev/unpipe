// The report: what ran, what changed, where it connected, and what stands out.
import { type Change, runNoise } from "./fsdiff.ts";
import type { Connection, Lookup } from "./net.ts";
import { type Call, type Isa, procAt, procExe, SIGNALS as SIGNAL_NAMES } from "./trace.ts";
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
  /** Not arm64: what its last program is built for. */
  isa?: Isa;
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
    stopped?: string;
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
  /** The guest reaches the public internet; private, reserved and the host's own addresses and SMTP are refused. */
  network: { lookups: Lookup[]; connections: Connection[] };
  findings: Finding[];
  output: { stdout: string; stderr: string };
}

const HOME = "/home/user";

// Guest-controlled text (paths, argv, host names) never reaches the terminal
// raw: control characters become \xNN, so a script cannot forge report lines.
const CONTROL = /[\x00-\x1f\x7f-\x9f]/;

// Decoding recorded calls (include/uapi/linux: mount.h, ptrace.h, reboot.h, sched.h; syslog(2)).
const ERRNO: Record<number, string> = {
  1: "EPERM", 2: "ENOENT", 3: "ESRCH", 9: "EBADF", 13: "EACCES", 14: "EFAULT", 16: "EBUSY", 17: "EEXIST",
  19: "ENODEV", 20: "ENOTDIR", 22: "EINVAL", 38: "ENOSYS", 95: "EOPNOTSUPP",
};
const MS_REMOUNT = 0x20, MS_BIND = 0x1000, MS_MOVE = 0x2000;
const MS_PROPAGATION = (1 << 17) | (1 << 18) | (1 << 19) | (1 << 20);
const PTRACE: Record<number, string> = {
  4: "POKETEXT", 5: "POKEDATA", 6: "POKEUSER", 13: "SETREGS", 15: "SETFPREGS", 16: "ATTACH", 0x4205: "SETREGSET", 0x4206: "SEIZE",
};
const REBOOT: Record<number, string> = {
  0x01234567: "RESTART", 0xcdef0123: "HALT", 0x4321fedc: "POWER_OFF", 0xa1b2c3d4: "RESTART2", 0x45584543: "KEXEC", 0xd000fce2: "SW_SUSPEND",
};
const SYSLOG: Record<number, string> = { 4: "syslog READ_CLEAR", 5: "syslog CLEAR", 6: "syslog CONSOLE_OFF", 8: "syslog CONSOLE_LEVEL" };
const CLONE_NS: Record<string, bigint> = {
  mnt: 0x20000n, cgroup: 0x02000000n, uts: 0x04000000n, ipc: 0x08000000n, user: 0x10000000n, pid: 0x20000000n, net: 0x40000000n, time: 0x80n,
};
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

/** What the report says about the script and unpipe, beside the run. */
export interface ReportMeta {
  source: string;
  url?: string;
  sha256: string;
  size: number;
  shell: string;
  args: string[];
  version: string;
}

export function buildReport(r: RunResult, meta: ReportMeta): Report {
  const { trace } = r;
  // Processes are keys into trace.procs (src/trace.ts); a report shows their pids.
  const pidOf = (key: number) => trace.procs.get(key)?.pid ?? 0;
  const proc = (key: number): ProcessReport => {
    const p = trace.procs.get(key)!;
    const last = p.execs.at(-1);
    return {
      pid: p.pid,
      ppid: p.parent !== undefined ? pidOf(p.parent) : undefined,
      exe: last?.path ?? procExe(trace, key),
      argv: last?.argv,
      execs: p.execs.length,
      isa: last?.isa,
      exit: p.exit ? (p.exit.signal ? `killed by ${p.exit.signal}` : `exit ${p.exit.code}`) : undefined,
    };
  };
  const processes = [...trace.procs.values()].filter((p) => !p.thread && p.execs.length).map((p) => proc(p.key));

  // Who changed each path, from the trace. Content changes (writes, creates,
  // renames, links, deletions, and times set: a new mtime is what the diff
  // calls new content) and metadata changes (chmod, chown) are kept apart: a
  // traced chmod must not take the credit for an untraced write.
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
    const exe = procExe(trace, f.proc);
    if (!exe) continue;
    const who = `${exe.split("/").pop()} (pid ${pidOf(f.proc)})`;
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
  // PID 1 is left out of some findings (it places, mounts and signals the
  // services it runs, which the units diff reports), but only while it runs
  // the program it booted with: a script can replace systemd and have it
  // re-execute (daemon-reexec), and from then on PID 1 is the script's.
  const pid1 = procAt(trace, 1, Infinity);
  const reexec = pid1?.execs[0] ? Number(pid1.execs[0].t) : Infinity;
  add(
    "warn",
    "exec.pid1",
    "makes the service manager (pid 1) run a new program: what it does after is reported",
    (pid1?.execs ?? []).map((e) => esc(e.argv.join(" ") || e.path)),
  );
  // systemd itself, at time t: PID 1, or a process it forked for a service
  // that has not exec'd its program yet (its sandbox setup), before any re-exec.
  const bySystemd = (key: number, t: string) => {
    if (Number(t) >= reexec || !pid1) return false;
    if (key === pid1.key) return true;
    const p = trace.procs.get(key);
    return !!p && p.parent === pid1.key && p.exe === undefined && !p.execs.some((e) => Number(e.t) <= Number(t));
  };
  const SYSCTL = /(^|\/)sys\/(kernel|vm|fs|net|dev|abi|user|debug)\/|^\/sys\//;
  // Writing cgroup.procs or cgroup.threads moves a process (container
  // runtimes place their own): not a setting.
  // Writing a pressure file registers a PSI monitor (systemd, sd-event): not a setting either.
  const serviceManager = (f: { proc: number; t: string; path: string }) =>
    (bySystemd(f.proc, f.t) && f.path.startsWith("/sys/fs/cgroup/")) ||
    /^\/sys\/fs\/cgroup\/(.+\/)?(cgroup\.(procs|threads)|(cpu|memory|io|irq)\.pressure)$|^\/proc\/pressure\//.test(f.path);
  add("warn", "kernel.tunables", "changes kernel settings", [
    ...new Set(
      trace.files.filter((f) => (f.op === "write" || f.op === "create") && SYSCTL.test(f.path) && !serviceManager(f)).map((f) => f.path),
    ),
    ...(r.runtime?.tunables ?? []).map((t) => `${t.name}: ${JSON.stringify(t.before)} → ${JSON.stringify(t.after)} (read in the run VM)`),
  ]);
  // What the kernel recorded (calls the script cannot hide), systemd's own
  // left out (bySystemd).
  const calls = trace.calls.filter((c) => !bySystemd(c.proc, c.t));
  // The program a process ran at time t: its last exec by then, else what it
  // ran when the recording began, else its parent's (a fork, before exec).
  const exeAt = (key: number, t: string) => {
    for (let p = trace.procs.get(key), n = 0; p && n < 64; p = p.parent !== undefined ? trace.procs.get(p.parent) : undefined, n++) {
      const e = p.execs.filter((x) => Number(x.t) <= Number(t)).at(-1);
      if (e) return e.path;
      if (p.exe) return p.exe;
    }
    return undefined;
  };
  const who = (key: number, t?: string) => `${((t ? exeAt(key, t) : procExe(trace, key)) ?? "?").split("/").pop()} (pid ${pidOf(key)})`;
  const failed = (c: Call) => (c.ret < 0 ? ` (failed: ${ERRNO[-c.ret] ?? `error ${-c.ret}`})` : "");
  const line = (c: Call, what: string) => esc(`${what}${failed(c)} ← ${who(c.proc, c.t)}`);
  const callsTo = (names: string[], what: (c: Call) => string | undefined, from = calls) =>
    from.flatMap((c) => {
      if (!names.includes(c.name)) return [];
      const w = what(c);
      return w === undefined ? [] : [line(c, w)];
    });
  // Whether a process is under (or is) ancestor: a debugger on its own
  // child, a shell killing its own job, is no finding.
  const under = (key: number, ancestor: number) => {
    for (let p = trace.procs.get(key), n = 0; p && n < 64; p = p.parent !== undefined ? trace.procs.get(p.parent) : undefined, n++)
      if (p.key === ancestor) return true;
    return false;
  };
  // A thread's process (its leader).
  const leader = (key: number) => {
    let p = trace.procs.get(key);
    for (let n = 0; p?.thread && p.parent !== undefined && n < 64; n++) p = trace.procs.get(p.parent);
    return p?.key ?? key;
  };
  // Pids a call names (a signal's, ptrace's target) are the process that had
  // the pid at the time of the call.
  const procName = (pid: number, t: string) => {
    const q = procAt(trace, pid, t);
    return q ? who(q.key, t) : `pid ${pid}`;
  };
  const foreign = (c: Call, pid: number) => {
    if (pid <= 0) return false;
    const q = procAt(trace, pid, c.t);
    return !q || !under(q.key, leader(c.proc));
  };
  // tkill names a thread: its process's pid.
  const leaderPid = (tid: number, t: string) => {
    const q = procAt(trace, tid, t);
    return q ? pidOf(leader(q.key)) : tid;
  };

  // The new mount API: fsopen (a new file system, by type) or open_tree
  // (a copy of a tree: a bind mount) makes a detached mount, and move_mount
  // attaches it (from an fd: MOVE_MOUNT_F_EMPTY_PATH); fspick and
  // mount_setattr change a mount in place.
  const detached = new Map<number, string>();
  type MountEvent = { c: Call; what: string; target?: string; umount?: boolean; again?: boolean };
  const events: MountEvent[] = [];
  for (const c of calls) {
    const ev = (what: string, extra: Partial<MountEvent> = {}) => events.push({ c, what, ...extra });
    switch (c.name) {
      case "fsopen":
        detached.set(c.proc, c.strs[0] ?? "?");
        break;
      case "open_tree":
        if (c.args[2] & 1n) detached.set(c.proc, `bind ${c.path ?? "?"}`); // OPEN_TREE_CLONE
        break;
      case "fspick":
        ev(`reconfigure the mount at ${c.path ?? "?"}`);
        break;
      case "mount_setattr":
        ev(`change the mount at ${c.path ?? "?"}`);
        break;
      case "mount": {
        // The kernel records source and type only where the pointer is set.
        const src = c.args[0] ? c.strs[0] : undefined;
        const fstype = c.args[2] ? c.strs[c.args[0] ? 1 : 0] : undefined;
        const fl = Number(c.args[3] & 0xffffffffn);
        // Propagation alone (private, slave, shared) mounts nothing.
        if (fl & MS_PROPAGATION && !(fl & (MS_BIND | MS_MOVE | MS_REMOUNT))) break;
        const kind = fl & MS_BIND ? `bind${src ? ` ${src}` : ""}` : fl & MS_MOVE ? `move ${src ?? "?"}` : fl & MS_REMOUNT ? "remount" : `${fstype ?? "?"}${src && src !== fstype ? ` (${src})` : ""}`;
        ev(`mount ${kind} on ${c.path ?? "?"}`, { target: c.path });
        break;
      }
      case "umount2":
        // EINVAL: not a mount point (a cleanup that found nothing mounted).
        if (c.ret !== -22) ev(`umount ${c.path ?? "?"}`, { target: c.path, umount: true });
        break;
      case "move_mount":
        if (c.args[4] & 4n) ev(`mount ${detached.get(c.proc) ?? "?"} on ${c.path2 ?? "?"}`, { target: c.path2 });
        else ev(`move_mount ${c.path ?? "?"} → ${c.path2 ?? "?"}`, { target: c.path2 });
        break;
      case "pivot_root":
        ev(`pivot_root ${c.path ?? "?"} (old root at ${c.path2 ?? "?"})`);
        break;
      case "chroot":
        ev(`chroot ${c.path ?? "?"}`);
        break;
      case "fchroot":
        ev("fchroot");
        break;
    }
  }
  // A mount unmounted again (a runtime probing what the kernel supports, or
  // a script hiding what it mounted) is one line: the unmount folds into it.
  const shown: MountEvent[] = [];
  const open = new Map<string, MountEvent[]>(); // mounted and not yet unmounted, by target
  for (const e of events) {
    if (e.c.ret >= 0 && e.target !== undefined) {
      const stack = open.get(e.target) ?? [];
      if (e.umount) {
        const m = stack.pop();
        if (m) {
          m.again = true;
          continue;
        }
      } else {
        stack.push(e);
        open.set(e.target, stack);
      }
    }
    shown.push(e);
  }
  // Three or more lines alike but for their numbers (temp dirs, pids):
  // the first, and how many more.
  const alike = new Map<string, string[]>();
  for (const e of shown) {
    const l = line(e.c, e.what + (e.again ? " (unmounted again)" : ""));
    const key = l.replace(/\d+/g, "#");
    const group = alike.get(key);
    if (group) group.push(l);
    else alike.set(key, [l]);
  }
  const mounts = [...alike.values()].flatMap((ls) => (ls.length >= 3 ? [`${ls[0]} (and ${ls.length - 1} more like it)`] : ls));
  // The run VM's mount table, for mounts the trace has no call for.
  const mounted = new Set(calls.filter((c) => c.ret >= 0 && (c.name === "mount" || c.name === "move_mount")).map((c) => (c.name === "mount" ? c.path : c.path2)));
  add("warn", "runtime.mounts", "mounts file systems or changes its root (what a mount holds is not in the file diff)", [
    ...mounts,
    ...(r.runtime?.mountsAdded ?? []).filter((m) => !mounted.has(m.point)).map((m) => `${m.fstype} on ${m.point} (read in the run VM)`),
  ]);
  add(
    "warn",
    "process.control",
    "controls or writes into processes it did not start (ptrace, process_vm_writev, pidfd_getfd)",
    callsTo(["ptrace", "process_vm_writev", "pidfd_getfd"], (c) => {
      if (c.name === "pidfd_getfd") return "pidfd_getfd (takes a file from another process)";
      if (c.name === "process_vm_writev") return foreign(c, Number(c.args[0])) ? `process_vm_writev into ${procName(Number(c.args[0]), c.t)}` : undefined;
      const req = PTRACE[Number(c.args[0])];
      const pid = Number(c.args[1]);
      return req && foreign(c, pid) ? `ptrace ${req} ${procName(pid, c.t)}` : undefined;
    }),
  );
  add(
    "notice",
    "process.signals",
    "signals processes it did not start",
    callsTo(
      ["kill", "tkill", "tgkill", "rt_sigqueueinfo", "rt_tgsigqueueinfo", "pidfd_send_signal"],
      (c) => {
        const i32 = (x: bigint) => Number(BigInt.asIntN(32, x));
        const [pid, sig] =
          c.name === "tgkill" || c.name === "rt_tgsigqueueinfo" ? [i32(c.args[0]), Number(c.args[2])]
          : c.name === "tkill" ? [leaderPid(i32(c.args[0]), c.t), Number(c.args[1])]
          : c.name === "pidfd_send_signal" ? [c.target ?? NaN, Number(c.args[1])]
          : [i32(c.args[0]), Number(c.args[1])];
        if (!sig || pid === 0) return undefined; // signal 0: a liveness check; pid 0: its own process group
        const name = SIGNAL_NAMES[sig] ?? `signal ${sig}`;
        // A pidfd the kernel could not name a process for: still a signal sent.
        if (Number.isNaN(pid)) return bySystemd(c.proc, c.t) ? undefined : `${c.name} ${name} to an unknown process`;
        if (pid === -1) return `${c.name} ${name} to every process`;
        // systemd signals for units: only processes that were running before
        // the script (a script can ask systemd to kill or restart them).
        if (bySystemd(c.proc, c.t)) {
          const p = procAt(trace, Math.abs(pid), c.t);
          return pid > 1 && !p?.start ? `${c.name} ${name} ${procName(pid, c.t)} (for a unit)` : undefined;
        }
        if (pid < -1) return foreign(c, -pid) ? `${c.name} ${name} to the process group of ${procName(-pid, c.t)}` : undefined;
        return foreign(c, pid) ? `${c.name} ${name} ${procName(pid, c.t)}` : undefined;
      },
      trace.calls,
    ),
  );
  add(
    "warn",
    "kernel.code",
    "loads or unloads kernel code (modules, kexec; this kernel has neither, so it fails here)",
    callsTo(["init_module", "finit_module", "delete_module", "kexec_load", "kexec_file_load"], (c) =>
      c.name === "finit_module" ? `finit_module ${c.fdpath ?? "?"}` : c.name === "delete_module" ? `delete_module ${c.strs[0] ?? "?"}` : c.name,
    ),
  );
  // A disk's raw blocks (opened for writing), or a device node made to
  // reach them: changes under the file system (the hash check above
  // covers the base disk's files; the trace has no record of such writes).
  const RAW_DISK = /^\/dev\/(vd|wd|sd|hd|xvd|nvme|mmcblk|loop|dm-|md|ram|sr|mapper\/|disk\/)/;
  add("warn", "disk.raw", "writes to disk devices or makes device nodes (changes under the file system)", [
    ...new Set(trace.files.filter((f) => f.op === "write" && RAW_DISK.test(f.path) && !bySystemd(f.proc, f.t)).map((f) => esc(`${f.path} ← ${who(f.proc, f.t)}`))),
    // EEXIST made nothing (systemd re-making its own after a re-exec).
    ...callsTo(["mknodat"], (c) => (c.ret === -17 ? undefined : `mknod ${(Number(c.args[2]) & 0o170000) === 0o060000 ? "block" : "char"} device ${c.path ?? "?"}`)),
  ]);
  add("notice", "kernel.bpf", "loads eBPF programs", callsTo(["bpf"], (c) => (c.args[0] === 5n ? "bpf PROG_LOAD" : undefined)));
  add(
    "warn",
    "system.clock",
    "sets the system clock",
    callsTo(["settimeofday", "clock_settime"], (c) => (c.name === "clock_settime" || c.args[0] !== 0n ? c.name : undefined)),
  );
  add(
    "warn",
    "system.power",
    "reboots or powers off the machine",
    // systemd's too: `systemctl reboot` has PID 1 make the call.
    callsTo(
      ["reboot"],
      (c) => {
        const cmd = Number(c.args[2] & 0xffffffffn);
        return cmd === 0 || cmd === 0x89abcdef ? undefined : `reboot ${REBOOT[cmd] ?? `0x${cmd.toString(16)}`}`;
      },
      trace.calls,
    ),
  );
  add("notice", "system.hostname", "changes the host name", callsTo(["sethostname", "setdomainname"], (c) => c.name));
  add(
    "notice",
    "kernel.log",
    "clears or silences the kernel log",
    callsTo(["syslog"], (c) => SYSLOG[Number(c.args[0])]),
  );
  add("info", "system.swap", "adds or removes swap", callsTo(["swapon", "swapoff"], (c) => c.name));
  add("notice", "process.setns", "enters other namespaces (setns)", callsTo(["setns"], (c) => `setns ${c.fdpath ?? "?"}`));
  // Namespaces made (container runtimes, sandboxed services): one line per
  // program and kind.
  const nsMade = new Map<string, number>();
  for (const c of calls)
    if ((c.name === "unshare" || c.name === "clone" || c.name === "clone3") && c.ret >= 0) {
      const kinds = Object.entries(CLONE_NS).filter(([, bit]) => c.args[0] & bit).map(([n]) => n);
      if (!kinds.length) continue;
      const k = esc(`${(exeAt(c.proc, c.t) ?? "?").split("/").pop()}: ${c.name} ${kinds.join(",")}`);
      nsMade.set(k, (nsMade.get(k) ?? 0) + 1);
    }
  add("info", "process.namespaces", "makes namespaces (containers, sandboxed services)", [...nsMade].map(([k, n]) => (n > 1 ? `${k} ×${n}` : k)));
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
  add("warn", "files.untraced", "changes files the trace has no record of (a service still starting when the recording ended, or a change raced past it)", [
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
    "warn",
    "files.disguised",
    "changes files but keeps their size and modification time (only a hash shows it, as if to hide it)",
    modified.filter((c) => c.disguised).map((c) => esc(c.path)),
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
    "tried to reach reserved addresses, or names with no address: refused",
    [...new Set(refusedFor("reserved address", "no address").map((c) => `${target(c)} (${c.reason})`))],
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
  if (r.stopped) add("warn", "run.stopped", "stops the machine (power off, reboot or a kernel crash): the run ended there", [`the machine ${r.stopped}`]);
  if (r.timedOut) add("notice", "run.timeout", "did not finish before the timeout", [`${Math.round(r.durationMs / 1000)} s`]);

  const order: Record<Severity, number> = { warn: 0, notice: 1, info: 2 };
  findings.sort((a, b) => order[a.severity] - order[b.severity]);

  return {
    unpipe: meta.version,
    schema: SCHEMA,
    script: { source: meta.source, url: meta.url, sha256: meta.sha256, size: meta.size, shell: meta.shell, args: meta.args },
    environment: { arch: r.arch === "x86_64" ? "x86_64" : "aarch64", image: r.image, user: "user" },
    run: { durationMs: r.durationMs, exitCode: r.exitCode, signal: r.signal, timedOut: r.timedOut, stopped: r.stopped, leftovers, integrity: r.integrity },
    processes,
    files: { created, modified, deleted, transient },
    network: { lookups: r.lookups, connections: r.connections },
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
  const status = r.stopped ? red(`machine ${r.stopped}`) : r.timedOut ? yellow("timed out") : r.signal ? red(`killed by ${r.signal}`) : r.exitCode === 0 ? green("exit 0") : red(`exit ${r.exitCode ?? "?"}`);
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
  out.push(bold("network") + dim(`  ${n.lookups.length} lookups, ${n.connections.length} connections`));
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
  const unanswered = [...new Set(n.lookups.filter((l) => !l.addresses.length).map((l) => l.name))];
  if (unanswered.length) out.push(dim(`    names that did not resolve: ${unanswered.map(esc).join(", ")}`));
  out.push("");

  out.push(bold("programs"));
  const seenExe = new Map<string, number>();
  for (const p of rep.processes) {
    const cmd = (p.argv ?? [p.exe ?? "?"]).join(" ") + (p.isa ? ` [${p.isa}]` : "");
    seenExe.set(cmd, (seenExe.get(cmd) ?? 0) + 1);
  }
  out.push(...list([...seenExe].map(([cmd, k]) => `${esc(cmd.slice(0, 140))}${k > 1 ? dim(` ×${k}`) : ""}`), 25));
  return out.join("\n");
}
