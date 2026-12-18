// Parse `strace -f -tt -y` output (aarch64: only the *at file syscalls exist)
// into processes, file writes and connection attempts.

/** The syscalls unpipe traces. */
export const TRACED = [
  "execve",
  "execveat",
  "clone",
  "clone3",
  "fork",
  "vfork",
  "chdir",
  "fchdir",
  "openat",
  "unlinkat",
  "renameat",
  "renameat2",
  "mkdirat",
  "symlinkat",
  "linkat",
  "fchmodat",
  "fchmodat2",
  "fchownat",
  "connect",
];

export interface Proc {
  pid: number;
  ppid?: number;
  thread: boolean;
  /** Successful execs, in order. */
  execs: { path: string; argv: string[]; t: string }[];
  start?: string;
  exit?: { code?: number; signal?: string; t: string };
}

export interface FileOp {
  pid: number;
  t: string;
  op: "write" | "create" | "unlink" | "rename" | "mkdir" | "symlink" | "link" | "chmod" | "chown";
  path: string;
  /** rename/link: the source; symlink: the target. */
  from?: string;
  mode?: string;
}

export interface ConnectOp {
  pid: number;
  t: string;
  family: string;
  host?: string;
  port?: number;
  path?: string;
  result: string;
}

export interface Trace {
  procs: Map<number, Proc>;
  files: FileOp[];
  connects: ConnectOp[];
  /** The first traced process: the script's shell. */
  root?: number;
}

/** Split strace's argument list at top-level ", ". */
export function splitArgs(s: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let inStr = false;
  let cur = "";
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (inStr) {
      cur += c;
      if (c === "\\") cur += s[++i] ?? "";
      else if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') inStr = true;
    else if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") depth--;
    else if (c === "," && depth === 0 && s[i + 1] === " ") {
      out.push(cur);
      cur = "";
      i++;
      continue;
    }
    cur += c;
  }
  if (cur) out.push(cur);
  return out;
}

/** Decode one strace string literal ("..." with C escapes, maybe followed by "..." when truncated). */
export function unquote(s: string): string {
  const m = /^"((?:[^"\\]|\\.)*)"/.exec(s.trim());
  if (!m) return s.trim();
  return m[1].replace(/\\(x[0-9a-fA-F]{2}|[0-7]{1,3}|.)/g, (_, e: string) => {
    if (e[0] === "x") return String.fromCharCode(parseInt(e.slice(1), 16));
    if (/^[0-7]/.test(e)) return String.fromCharCode(parseInt(e, 8));
    return ({ n: "\n", t: "\t", r: "\r", v: "\v", f: "\f" } as Record<string, string>)[e] ?? e;
  });
}

/** `[ "a", "b" ]` → ["a", "b"]. */
function parseArray(s: string): string[] {
  const t = s.trim();
  if (!t.startsWith("[")) return [];
  return splitArgs(t.slice(1, t.lastIndexOf("]")))
    .filter((a) => a.trim().startsWith('"'))
    .map(unquote);
}

/** `3</some/path>` → "/some/path" (strace escapes the path as it does strings; the last ">" ends it). */
function fdPath(s: string | undefined): string | undefined {
  const m = s ? /<(.*)>\s*$/.exec(s) : null;
  return m ? unquote(`"${m[1]}"`) : undefined;
}

function join(dir: string, p: string): string {
  if (p.startsWith("/")) return normalize(p);
  return normalize(`${dir.replace(/\/$/, "")}/${p}`);
}

function normalize(p: string): string {
  const out: string[] = [];
  for (const part of p.split("/")) {
    if (!part || part === ".") continue;
    if (part === "..") out.pop();
    else out.push(part);
  }
  return "/" + out.join("/");
}

export class TraceParser {
  readonly trace: Trace = { procs: new Map(), files: [], connects: [] };
  private pending = new Map<number, string>();
  private cwd = new Map<number, string>();
  private buf = "";
  /** Called once the root process has exited. */
  onRootExit?: () => void;
  private readonly initialCwd: string;

  constructor(initialCwd: string) {
    this.initialCwd = initialCwd;
  }

  push(chunk: string): void {
    this.buf += chunk;
    let nl: number;
    while ((nl = this.buf.indexOf("\n")) >= 0) {
      this.line(this.buf.slice(0, nl));
      this.buf = this.buf.slice(nl + 1);
    }
  }

  end(): void {
    if (this.buf) this.line(this.buf);
    this.buf = "";
  }

  private proc(pid: number): Proc {
    let p = this.trace.procs.get(pid);
    if (!p) {
      p = { pid, thread: false, execs: [] };
      this.trace.procs.set(pid, p);
      this.trace.root ??= pid;
    }
    return p;
  }

  private dirOf(pid: number, dirfd: string | undefined): string {
    if (dirfd && !dirfd.startsWith("AT_FDCWD")) return fdPath(dirfd) ?? "/";
    return fdPath(dirfd) ?? this.cwd.get(pid) ?? this.initialCwd;
  }

  private line(raw: string): void {
    const m = /^(\d+)\s+(\d\d:\d\d:\d\d\.\d+)\s+(.*)$/.exec(raw);
    if (!m) return;
    const pid = Number(m[1]);
    const t = m[2];
    let rest = m[3];
    const p = this.proc(pid);
    p.start ??= t;

    const ex = /^\+\+\+ (?:exited with (\d+)|killed by (\S+)(?: \(core dumped\))?) \+\+\+$/.exec(rest);
    if (ex) {
      p.exit = ex[1] !== undefined ? { code: Number(ex[1]), t } : { signal: ex[2], t };
      if (pid === this.trace.root) this.onRootExit?.();
      return;
    }
    if (rest.startsWith("---")) return; // signals
    const resumed = /^<\.\.\. \w+ resumed>(.*)$/.exec(rest);
    if (resumed) {
      const head = this.pending.get(pid);
      if (head === undefined) return;
      this.pending.delete(pid);
      rest = head + resumed[1];
    } else if (rest.endsWith(" <unfinished ...>")) {
      this.pending.set(pid, rest.slice(0, -" <unfinished ...>".length));
      return;
    }
    this.syscall(pid, t, rest);
  }

  private syscall(pid: number, t: string, s: string): void {
    const open = s.indexOf("(");
    if (open < 0) return;
    const name = s.slice(0, open);
    // The arguments end at the ")" before the last " = ".
    const eq = s.lastIndexOf(") = ");
    if (eq < 0) return;
    const args = splitArgs(s.slice(open + 1, eq));
    const ret = s.slice(eq + 4).trim();
    const ok = !ret.startsWith("-1") && ret !== "?";
    const retNum = parseInt(ret, 10);

    switch (name) {
      case "execve":
      case "execveat": {
        if (!ok) return;
        const [pathArg, argvArg] = name === "execve" ? [args[0], args[1]] : [args[1], args[2]];
        const path = join(this.cwd.get(pid) ?? this.initialCwd, unquote(pathArg ?? ""));
        this.proc(pid).execs.push({ path, argv: parseArray(argvArg ?? ""), t });
        return;
      }
      case "clone":
      case "clone3":
      case "fork":
      case "vfork": {
        if (!ok || !(retNum > 0)) return;
        const child = this.proc(retNum);
        child.ppid = pid;
        child.thread = /CLONE_THREAD/.test(s);
        child.start ??= t;
        this.cwd.set(retNum, this.cwd.get(pid) ?? this.initialCwd);
        return;
      }
      case "chdir":
        if (ok) this.cwd.set(pid, join(this.cwd.get(pid) ?? this.initialCwd, unquote(args[0] ?? "")));
        return;
      case "fchdir": {
        const d = fdPath(args[0]);
        if (ok && d) this.cwd.set(pid, d);
        return;
      }
      case "openat": {
        const flags = args[2] ?? "";
        if (!ok || !/O_WRONLY|O_RDWR|O_CREAT|O_TRUNC/.test(flags)) return;
        const path = fdPath(ret) ?? join(this.dirOf(pid, args[0]), unquote(args[1] ?? ""));
        this.trace.files.push({ pid, t, op: /O_CREAT/.test(flags) ? "create" : "write", path });
        return;
      }
      case "unlinkat":
        if (ok) this.trace.files.push({ pid, t, op: "unlink", path: join(this.dirOf(pid, args[0]), unquote(args[1] ?? "")) });
        return;
      case "renameat":
      case "renameat2":
        if (ok)
          this.trace.files.push({
            pid,
            t,
            op: "rename",
            from: join(this.dirOf(pid, args[0]), unquote(args[1] ?? "")),
            path: join(this.dirOf(pid, args[2]), unquote(args[3] ?? "")),
          });
        return;
      case "linkat":
        if (ok)
          this.trace.files.push({
            pid,
            t,
            op: "link",
            from: join(this.dirOf(pid, args[0]), unquote(args[1] ?? "")),
            path: join(this.dirOf(pid, args[2]), unquote(args[3] ?? "")),
          });
        return;
      case "mkdirat":
        if (ok) this.trace.files.push({ pid, t, op: "mkdir", path: join(this.dirOf(pid, args[0]), unquote(args[1] ?? "")) });
        return;
      case "symlinkat":
        if (ok)
          this.trace.files.push({
            pid,
            t,
            op: "symlink",
            from: unquote(args[0] ?? ""),
            path: join(this.dirOf(pid, args[1]), unquote(args[2] ?? "")),
          });
        return;
      case "fchmodat":
      case "fchmodat2":
        if (ok)
          this.trace.files.push({ pid, t, op: "chmod", path: join(this.dirOf(pid, args[0]), unquote(args[1] ?? "")), mode: args[2] });
        return;
      case "fchownat":
        if (ok) this.trace.files.push({ pid, t, op: "chown", path: join(this.dirOf(pid, args[0]), unquote(args[1] ?? "")) });
        return;
      case "connect": {
        const sa = args[1] ?? "";
        const family = /sa_family=(\w+)/.exec(sa)?.[1] ?? "?";
        if (family === "AF_UNSPEC") return;
        const host = /inet_addr\("([^"]+)"\)/.exec(sa)?.[1] ?? /inet_pton\(AF_INET6, "([^"]+)"/.exec(sa)?.[1];
        const port = /htons\((\d+)\)/.exec(sa)?.[1];
        const path = /sun_path=("(?:[^"\\]|\\.)*")/.exec(sa)?.[1];
        this.trace.connects.push({
          pid,
          t,
          family,
          host,
          port: port ? Number(port) : undefined,
          path: path ? unquote(path) : undefined,
          result: ret,
        });
        return;
      }
    }
  }
}

/** What a process ran last: its exe, or its parent's (for a fork that never exec'd). */
export function procExe(trace: Trace, pid: number | undefined): string | undefined {
  for (let p = pid !== undefined ? trace.procs.get(pid) : undefined, n = 0; p && n < 64; n++) {
    const e = p.execs.at(-1);
    if (e) return e.path;
    p = p.ppid !== undefined ? trace.procs.get(p.ppid) : undefined;
  }
  return undefined;
}
