// Read the kernel's syscall trace (kernel/patches: kwtrace) from its memory
// and turn it into a Trace (src/trace.ts). The kernel writes a record per
// syscall outside its hot list into a ring in kernel memory; the host finds
// the ring by the exported symbol kw_trace and drains it. Guest user space
// cannot see it, stop it or write to it.
import { ipv6Text, mappedIPv4 } from "./address.ts";
import { baitAt, baitUnder } from "./bait.ts";
import { int, type Isa, type Proc, SIGNALS, type Trace } from "./trace.ts";

// struct kw_trace (asm/kwtrace.h)
const VERSION = 4;
const T_VERSION = 0, T_ENABLED = 4, T_SIZE = 8, T_DATA = 16, T_HEAD = 24, T_TAIL = 32, T_LOST = 40, T_RECORDS = 48, T_FLUSH = 56, T_FLUSHED = 60, T_SAMPLE_MS = 64;
// struct kw_trace_hdr, kw_trace_sys, kw_trace_exit
const H_LEN = 0, H_TYPE = 2, H_FLAGS = 3, H_TID = 4, H_TGID = 8, H_UID = 12, H_NS = 16, H_START = 24;
const S_NR = 32, S_NFIELDS = 36, S_RET = 48, S_ARGS = 56, S_FIELDS = 104;
const E_CODE = 32, E_GROUP_DEAD = 36;
const TYPE_PAD = 0, TYPE_SYSCALL = 1, TYPE_EXIT = 2, TYPE_EXEC = 3, TYPE_SAMPLE = 4;
// struct kw_trace_sample (after the header), kw_trace_proc
const SA_CPU = 32, SA_MEM = 96, SA_CPUS = 144, SA_RUNNING = 148, SA_TASKS = 152, SA_NPROCS = 156, SA_PROCS = 160;
const PR_SIZE = 64, PR_TGID = 0, PR_PPID = 4, PR_START = 8, PR_UTIME = 16, PR_STIME = 24, PR_RSS = 32, PR_THREADS = 40, PR_UID = 44, PR_COMM = 48;
const FLAG_TRUNC = 1;
/** On an exec record: the new program is x86-64 (or i386) code. On a call: an x86-64 task's, translated to arm64's. */
const FLAG_X86 = 2, FLAG_IA32 = 4;
// Calls through the i386 table (int 0x80, sysenter; from i386 programs or
// x86-64 ones): not decoded, numbered IA32_RAW + their i386 number.
const IA32_RAW = 0x20000;
const IA32_EXEC = new Set([IA32_RAW + 11, IA32_RAW + 358]); // execve, execveat
const F = { PATH: 1, PATH2: 2, TARGET: 3, ARGV: 4, ADDR: 5, FDPATH: 6, EXE: 7, CGROUP: 8, CHILD: 9, STR: 10, FLAGS: 11, PID: 12, FSPATH: 13 } as const;

/** arm64's (asm-generic) syscall numbers (include/uapi/asm-generic/unistd.h, Linux 7.3). */
const NAMES: Record<number, string> = {
  0: "io_setup", 1: "io_destroy", 2: "io_submit", 3: "io_cancel", 4: "io_getevents", 5: "setxattr",
  6: "lsetxattr", 7: "fsetxattr", 8: "getxattr", 9: "lgetxattr", 10: "fgetxattr", 11: "listxattr",
  12: "llistxattr", 13: "flistxattr", 14: "removexattr", 15: "lremovexattr", 16: "fremovexattr", 17: "getcwd",
  18: "lookup_dcookie", 19: "eventfd2", 20: "epoll_create1", 21: "epoll_ctl", 22: "epoll_pwait", 23: "dup",
  24: "dup3", 25: "fcntl", 26: "inotify_init1", 27: "inotify_add_watch", 28: "inotify_rm_watch", 29: "ioctl",
  30: "ioprio_set", 31: "ioprio_get", 32: "flock", 33: "mknodat", 34: "mkdirat", 35: "unlinkat",
  36: "symlinkat", 37: "linkat", 38: "renameat", 39: "umount2", 40: "mount", 41: "pivot_root",
  42: "nfsservctl", 43: "statfs", 44: "fstatfs", 45: "truncate", 46: "ftruncate", 47: "fallocate",
  48: "faccessat", 49: "chdir", 50: "fchdir", 51: "chroot", 52: "fchmod", 53: "fchmodat", 54: "fchownat",
  55: "fchown", 56: "openat", 57: "close", 58: "vhangup", 59: "pipe2", 60: "quotactl", 61: "getdents64",
  62: "lseek", 63: "read", 64: "write", 65: "readv", 66: "writev", 67: "pread64", 68: "pwrite64", 69: "preadv",
  70: "pwritev", 71: "sendfile", 72: "pselect6", 73: "ppoll", 74: "signalfd4", 75: "vmsplice", 76: "splice",
  77: "tee", 78: "readlinkat", 79: "fstatat", 80: "fstat", 81: "sync", 82: "fsync", 83: "fdatasync",
  84: "sync_file_range", 85: "timerfd_create", 86: "timerfd_settime", 87: "timerfd_gettime", 88: "utimensat",
  89: "acct", 90: "capget", 91: "capset", 92: "personality", 93: "exit", 94: "exit_group", 95: "waitid",
  96: "set_tid_address", 97: "unshare", 98: "futex", 99: "set_robust_list", 100: "get_robust_list",
  101: "nanosleep", 102: "getitimer", 103: "setitimer", 104: "kexec_load", 105: "init_module",
  106: "delete_module", 107: "timer_create", 108: "timer_gettime", 109: "timer_getoverrun",
  110: "timer_settime", 111: "timer_delete", 112: "clock_settime", 113: "clock_gettime", 114: "clock_getres",
  115: "clock_nanosleep", 116: "syslog", 117: "ptrace", 118: "sched_setparam", 119: "sched_setscheduler",
  120: "sched_getscheduler", 121: "sched_getparam", 122: "sched_setaffinity", 123: "sched_getaffinity",
  124: "sched_yield", 125: "sched_get_priority_max", 126: "sched_get_priority_min",
  127: "sched_rr_get_interval", 128: "restart_syscall", 129: "kill", 130: "tkill", 131: "tgkill",
  132: "sigaltstack", 133: "rt_sigsuspend", 134: "rt_sigaction", 135: "rt_sigprocmask", 136: "rt_sigpending",
  137: "rt_sigtimedwait", 138: "rt_sigqueueinfo", 139: "rt_sigreturn", 140: "setpriority", 141: "getpriority",
  142: "reboot", 143: "setregid", 144: "setgid", 145: "setreuid", 146: "setuid", 147: "setresuid",
  148: "getresuid", 149: "setresgid", 150: "getresgid", 151: "setfsuid", 152: "setfsgid", 153: "times",
  154: "setpgid", 155: "getpgid", 156: "getsid", 157: "setsid", 158: "getgroups", 159: "setgroups",
  160: "uname", 161: "sethostname", 162: "setdomainname", 163: "getrlimit", 164: "setrlimit", 165: "getrusage",
  166: "umask", 167: "prctl", 168: "getcpu", 169: "gettimeofday", 170: "settimeofday", 171: "adjtimex",
  172: "getpid", 173: "getppid", 174: "getuid", 175: "geteuid", 176: "getgid", 177: "getegid", 178: "gettid",
  179: "sysinfo", 180: "mq_open", 181: "mq_unlink", 182: "mq_timedsend", 183: "mq_timedreceive",
  184: "mq_notify", 185: "mq_getsetattr", 186: "msgget", 187: "msgctl", 188: "msgrcv", 189: "msgsnd",
  190: "semget", 191: "semctl", 192: "semtimedop", 193: "semop", 194: "shmget", 195: "shmctl", 196: "shmat",
  197: "shmdt", 198: "socket", 199: "socketpair", 200: "bind", 201: "listen", 202: "accept", 203: "connect",
  204: "getsockname", 205: "getpeername", 206: "sendto", 207: "recvfrom", 208: "setsockopt", 209: "getsockopt",
  210: "shutdown", 211: "sendmsg", 212: "recvmsg", 213: "readahead", 214: "brk", 215: "munmap", 216: "mremap",
  217: "add_key", 218: "request_key", 219: "keyctl", 220: "clone", 221: "execve", 222: "mmap",
  223: "fadvise64", 224: "swapon", 225: "swapoff", 226: "mprotect", 227: "msync", 228: "mlock", 229: "munlock",
  230: "mlockall", 231: "munlockall", 232: "mincore", 233: "madvise", 234: "remap_file_pages", 235: "mbind",
  236: "get_mempolicy", 237: "set_mempolicy", 238: "migrate_pages", 239: "move_pages",
  240: "rt_tgsigqueueinfo", 241: "perf_event_open", 242: "accept4", 243: "recvmmsg",
  244: "arch_specific_syscall", 260: "wait4", 261: "prlimit64", 262: "fanotify_init", 263: "fanotify_mark",
  264: "name_to_handle_at", 265: "open_by_handle_at", 266: "clock_adjtime", 267: "syncfs", 268: "setns",
  269: "sendmmsg", 270: "process_vm_readv", 271: "process_vm_writev", 272: "kcmp", 273: "finit_module",
  274: "sched_setattr", 275: "sched_getattr", 276: "renameat2", 277: "seccomp", 278: "getrandom",
  279: "memfd_create", 280: "bpf", 281: "execveat", 282: "userfaultfd", 283: "membarrier", 284: "mlock2",
  285: "copy_file_range", 286: "preadv2", 287: "pwritev2", 288: "pkey_mprotect", 289: "pkey_alloc",
  290: "pkey_free", 291: "statx", 292: "io_pgetevents", 293: "rseq", 294: "kexec_file_load",
  403: "clock_gettime64", 404: "clock_settime64", 405: "clock_adjtime64", 406: "clock_getres_time64",
  407: "clock_nanosleep_time64", 408: "timer_gettime64", 409: "timer_settime64", 410: "timerfd_gettime64",
  411: "timerfd_settime64", 412: "utimensat_time64", 413: "pselect6_time64", 414: "ppoll_time64",
  416: "io_pgetevents_time64", 417: "recvmmsg_time64", 418: "mq_timedsend_time64",
  419: "mq_timedreceive_time64", 420: "semtimedop_time64", 421: "rt_sigtimedwait_time64", 422: "futex_time64",
  423: "sched_rr_get_interval_time64", 424: "pidfd_send_signal", 425: "io_uring_setup", 426: "io_uring_enter",
  427: "io_uring_register", 428: "open_tree", 429: "move_mount", 430: "fsopen", 431: "fsconfig",
  432: "fsmount", 433: "fspick", 434: "pidfd_open", 435: "clone3", 436: "close_range", 437: "openat2",
  438: "pidfd_getfd", 439: "faccessat2", 440: "process_madvise", 441: "epoll_pwait2", 442: "mount_setattr",
  443: "quotactl_fd", 444: "landlock_create_ruleset", 445: "landlock_add_rule", 446: "landlock_restrict_self",
  447: "memfd_secret", 448: "process_mrelease", 449: "futex_waitv", 450: "set_mempolicy_home_node",
  451: "cachestat", 452: "fchmodat2", 453: "map_shadow_stack", 454: "futex_wake", 455: "futex_wait",
  456: "futex_requeue", 457: "statmount", 458: "listmount", 459: "lsm_get_self_attr", 460: "lsm_set_self_attr",
  461: "lsm_list_modules", 462: "mseal", 463: "setxattrat", 464: "getxattrat", 465: "listxattrat",
  466: "removexattrat", 467: "open_tree_attr", 468: "file_getattr", 469: "file_setattr", 470: "listns",
  471: "rseq_slice_yield", 472: "fchroot", 473: "syscalls",
};

const O_WRONLY = 1, O_RDWR = 2, O_CREAT = 0o100, O_TRUNC = 0o1000, O_PATH = 0o10000000;
const RENAME_EXCHANGE = 2;

/** What createKernel's low-level Kernel offers (vm.kernel). */
export interface TracedKernel {
  memory: WebAssembly.Memory;
  exports: WebAssembly.Exports | undefined;
}

interface Fields {
  [tag: number]: Uint8Array[];
}

const decoder = new TextDecoder();
/**
 * A view's text. With more than one CPU the kernel's memory is a
 * SharedArrayBuffer, and browsers' TextDecoder refuses views of one (Node's
 * does not): those are copied first.
 */
export const unshared = (b: Uint8Array): Uint8Array => (b.buffer instanceof ArrayBuffer ? b : b.slice());
const dec = { decode: (b: Uint8Array) => decoder.decode(unshared(b)) };
const str = (b?: Uint8Array) => (b ? dec.decode(b) : undefined);

/**
 * The calls kept in trace.calls (the kernel records every call outside its
 * hot list; the rest only feed the file, process and network models).
 */
const NOTABLE = new Set([
  "mount", "umount2", "fsopen", "open_tree", "move_mount", "fsmount", "fspick", "mount_setattr", "pivot_root", "chroot", "fchroot",
  "ptrace", "process_vm_writev", "pidfd_getfd",
  "kill", "tkill", "tgkill", "rt_sigqueueinfo", "rt_tgsigqueueinfo", "pidfd_send_signal",
  "init_module", "finit_module", "delete_module", "kexec_load", "kexec_file_load", "bpf",
  "settimeofday", "clock_settime", "reboot", "sethostname", "setdomainname", "syslog",
  "swapon", "swapoff", "unshare", "setns",
]);
const SIGNAL_CALLS = new Set(["kill", "tkill", "tgkill", "rt_sigqueueinfo", "rt_tgsigqueueinfo", "pidfd_send_signal"]);
/** The fifos the terminal's holder waits on (engine.ts releasePath): the launcher writes one. Exactly: a path through one ("release-1/../../etc/x") is not one. */
const RELEASE = /^\/run\/unpipe-term\/release-\d+$/;
/** Calls kept per name: a flood past it is dropped, counted, and makes the run incomplete. */
export const CALLS_PER_NAME = 10_000;
/** clone(2) flags that make namespaces. */
const CLONE_NEW = 0x80n | 0x20000n | 0x02000000n | 0x04000000n | 0x08000000n | 0x10000000n | 0x20000000n | 0x40000000n;

/**
 * What top would show, taken by the kernel's own thread (KW_TRACE_SAMPLE):
 * nothing in the guest runs to take it, so the script can neither hide from
 * it nor fake it. CPU times are cumulative nanoseconds (all CPUs together).
 */
export interface Sample {
  /** CLOCK_MONOTONIC, seconds (as the trace's t). */
  t: number;
  cpu: { user: number; nice: number; system: number; idle: number; iowait: number; irq: number; softirq: number; steal: number };
  /** Bytes, as /proc/meminfo. */
  mem: { total: number; free: number; available: number; buffers: number; cached: number; shmem: number };
  cpus: number;
  running: number;
  /** User processes alive; procs has fewer when they did not all fit (truncated). */
  tasks: number;
  truncated: boolean;
  procs: SampleProc[];
}

export interface SampleProc {
  pid: number;
  ppid: number;
  /** Its key in the trace, when the trace knows it (made or named while it ran). */
  key?: number;
  /** Its start time (CLOCK_MONOTONIC, seconds). */
  born: number;
  /** The trace saw it made (its clone) while it recorded: the run's, not the machine's. */
  made: boolean;
  /** User and system CPU time, ns, all its threads. */
  utime: number;
  stime: number;
  rss: number;
  threads: number;
  uid: number;
  comm: string;
}

/** Samples a second by default: enough for a chart and a top, a small share of the ring. */
export const SAMPLE_MS = 1000;

export class KernelTrace {
  /** Every sample, in order. */
  readonly samples: Sample[] = [];
  /** Called with each sample as the drain reads it. */
  onSample?: (s: Sample) => void;
  /**
   * The terminals a run program asks a person on: /dev/tty, and the
   * script's /dev/pts/N (RunOptions.terminal). onAsk is called once, the
   * first time one of the run's programs opens one of them to read.
   */
  terminals: string[] = ["/dev/tty"];
  onAsk?: () => void;
  #asked = false;
  /** Whether a run program opened one of `terminals` to read (onAsk was due). */
  get asked(): boolean {
    return this.#asked;
  }

  readonly trace: Trace = {
    procs: new Map(),
    pids: new Map(),
    files: [],
    reads: [],
    connects: [],
    calls: [],
  };
  /** Calls past CALLS_PER_NAME, not kept. */
  callsDropped = 0;
  readonly #callKeys = new Map<string, Set<string>>();
  /** "pid:start time" → key. */
  readonly #ids = new Map<string, number>();
  #nextKey = 1;
  /** "process fd" → what socket() made there, and the peers each process sent datagrams to. */
  #sockets = new Map<string, "tcp" | "udp" | undefined>();
  #peers = new Set<string>();
  /** pid → key of a process seen before the recording (seed) that no record has named yet. */
  readonly #seeds = new Map<number, number>();
  /** The earliest record: the recording started before it. */
  #firstNs: bigint | undefined;
  /** Records the kernel dropped (ring full after a yield, or no memory). */
  lost = 0;
  /** Records with a field cut short. */
  truncated = 0;
  /** Calls through the i386 table, which the trace does not decode: by process key. */
  readonly ia32 = new Map<number, number>();
  /** Successful file changes whose path the kernel could not resolve. */
  unresolved = 0;
  records = 0;
  /** Execs of the script's shell still to come that are unpipe's (setpriv, env), not the script's. */
  #launcher = 0;
  /** Called once, when the script's shell (the process that exec'd with the nonce) exits. */
  onRootExit?: () => void;
  readonly #k: TracedKernel;
  readonly #addr: number;
  readonly #marker: string;
  #rootExited = false;
  /** Execs the kernel saw (KW_TRACE_EXEC) whose exec syscall record has not come (yet). */
  readonly #pending = new Map<number, { path: string; cgroup?: string; t: string; isa?: Isa }>(); // by key

  /** `marker`: an argv entry only the run's wrapper has; the process that execs with it is the root. */
  constructor(k: TracedKernel, marker: string) {
    const addr = KernelTrace.find(k);
    if (addr === undefined) throw new Error("this kernel has no kwtrace ring (build it with nix build .#kernel, boot with kwtrace=<MiB>)");
    this.#k = k;
    this.#addr = addr;
    this.#marker = marker;
  }

  /** Address of struct kw_trace, if the kernel has one with a ring. */
  static find(k: TracedKernel): number | undefined {
    const g = k.exports?.kw_trace;
    if (!(g instanceof WebAssembly.Global)) return undefined;
    const addr = Number(g.value);
    const dv = new DataView(k.memory.buffer);
    if (dv.getUint32(addr + T_VERSION, true) !== VERSION || dv.getUint32(addr + T_SIZE, true) === 0) return undefined;
    return addr;
  }

  /** Start or stop recording; sampleMs: a sample every that many ms while it records (0: none). */
  enable(on: boolean, sampleMs = SAMPLE_MS): void {
    const dv = new DataView(this.#k.memory.buffer);
    dv.setUint32(this.#addr + T_SAMPLE_MS, on ? sampleMs : 0, true);
    dv.setUint32(this.#addr + T_ENABLED, on ? 1 : 0, true);
  }

  /**
   * Have the kernel freeze every user task and flush the disks, so the disk
   * holds everything the guest wrote and nothing can be written after. The
   * guest cannot fake or stop it: "partial" if a task would not freeze (the
   * disks were flushed anyway), "timeout" if the kernel never answered.
   */
  async flush(timeoutMs: number): Promise<"ok" | "partial" | "timeout"> {
    new DataView(this.#k.memory.buffer).setUint32(this.#addr + T_FLUSH, 1, true);
    const end = Date.now() + timeoutMs;
    while (Date.now() < end) {
      const state = new DataView(this.#k.memory.buffer).getUint32(this.#addr + T_FLUSHED, true);
      if (state === 1) return "ok";
      if (state === 2) return "partial";
      await new Promise((r) => setTimeout(r, 50));
    }
    return "timeout";
  }

  /** Let user space go on where the flush froze it. */
  async thaw(timeoutMs: number): Promise<void> {
    new DataView(this.#k.memory.buffer).setUint32(this.#addr + T_FLUSH, 0, true);
    for (const end = Date.now() + timeoutMs; Date.now() < end; await new Promise((r) => setTimeout(r, 20)))
      if (new DataView(this.#k.memory.buffer).getUint32(this.#addr + T_FLUSHED, true) === 0) return;
    throw new Error("the machine did not wake up");
  }

  /** Read every record the kernel has written since the last drain. */
  drain(): void {
    const buf = this.#k.memory.buffer;
    const dv = new DataView(buf);
    const a = this.#addr;
    const size = dv.getUint32(a + T_SIZE, true);
    const data = Number(dv.getBigUint64(a + T_DATA, true));
    // The kernel writes head after the records it covers: read so that
    // they are seen too, on a host that would reorder plain loads (arm64).
    const head = Atomics.load(new BigUint64Array(buf, a + T_HEAD, 1), 0);
    let tail = dv.getBigUint64(a + T_TAIL, true);
    const mask = BigInt(size - 1);
    while (tail < head) {
      const at = data + Number(tail & mask);
      const len = dv.getUint16(at + H_LEN, true);
      if (len === 0) throw new Error("kwtrace: a record of length 0 (corrupt ring)");
      const type = dv.getUint8(at + H_TYPE);
      if (type === TYPE_SAMPLE) this.#sample(dv, buf, at);
      else if (type !== TYPE_PAD) this.#record(dv, buf, at, type);
      tail += BigInt(len);
    }
    Atomics.store(new BigUint64Array(buf, a + T_TAIL, 1), 0, tail);
    this.lost = Number(dv.getBigUint64(a + T_LOST, true));
    this.records = Number(dv.getBigUint64(a + T_RECORDS, true));
  }

  #flushPending(key: number): void {
    const e = this.#pending.get(key);
    if (!e) return;
    this.#pending.delete(key);
    const p = this.trace.procs.get(key)!;
    p.execs.push({ path: e.path, argv: [e.path], t: e.t, byKernel: true, isa: e.isa });
    p.cgroup = e.cgroup ?? p.cgroup;
  }

  /** After the last drain: settle execs still waiting for their syscall record. */
  finish(): void {
    for (const key of [...this.#pending.keys()]) this.#flushPending(key);
    const root = this.trace.root !== undefined ? this.trace.procs.get(this.trace.root) : undefined;
    if (root) this.#dropLauncher(root);
  }

  /**
   * The root's ancestors made while the trace ran are unpipe's launcher
   * (the shells that give the script its terminal: engine.ts scriptCommand):
   * out of the trace, with what they did, and the root hangs from the
   * nearest ancestor that was already there. Done at the end: the kernel's
   * records of a fork can come after the child's.
   */
  #dropLauncher(root: Proc): void {
    const chain: Proc[] = [];
    let q = root.parent !== undefined ? this.trace.procs.get(root.parent) : undefined;
    while (q && q.start !== undefined && !chain.includes(q)) {
      chain.push(q);
      q = q.parent !== undefined ? this.trace.procs.get(q.parent) : undefined;
    }
    if (!chain.length) return;
    // Once the root is made, the launcher only waits: then it lets the
    // terminal's holder go (the fifo) and dies of the signal its job died
    // of (kill itself, after trace - SIG 2>/dev/null). A launcher that does anything else after (the script, as root,
    // could take one over) stays in the trace, with all it did, and the
    // report says so.
    const t0 = Number(root.start ?? root.execs[0]?.t ?? NaN);
    const after = (t: string) => !(Number(t) < t0);
    const own = (p: Proc) =>
      !p.execs.some((e) => after(e.t)) &&
      // The fifo, and /dev/null (the re-raise's trap - SIG 2>/dev/null).
      !this.trace.files.some((f) => f.proc === p.key && after(f.t) && !((RELEASE.test(f.path) || f.path === "/dev/null") && (f.op === "create" || f.op === "write"))) &&
      // Its own signals: kill(its pid, sig), as the shell's kill $$ makes
      // it, and tgkill(its pid, …), as raise() does (dash raises SIGINT
      // when its job dies of one).
      !this.trace.calls.some((c) => c.proc === p.key && after(c.t) && !((c.name === "kill" || c.name === "tgkill") && Number(c.args[0]) === p.pid)) &&
      !this.trace.connects.some((c) => c.proc === p.key && after(c.t)) &&
      // It reads no bait, before or after.
      !this.trace.reads?.some((r) => r.proc === p.key);
    // Threads and forks of theirs that never ran a program (a subshell) go
    // with them, held to the same: made before the root, doing nothing
    // after it. One that ran a program is not the launcher's doing: it stays.
    const keys = new Set(chain.map((p) => p.key));
    const forks: Proc[] = [];
    for (let grew = true; grew; ) {
      grew = false;
      for (const p of this.trace.procs.values())
        if (p.key !== root.key && !keys.has(p.key) && p.parent !== undefined && keys.has(p.parent) && !p.execs.length) {
          keys.add(p.key);
          forks.push(p);
          grew = true;
        }
    }
    // Nor does it make anything once the root is made: a child of it made
    // after, program or not, is not the launcher's doing.
    const late = [...this.trace.procs.values()].filter((p) => p.key !== root.key && p.parent !== undefined && keys.has(p.parent) && p.start !== undefined && after(p.start));
    const odd = [...new Set([...chain.filter((p) => !own(p)), ...forks.filter((p) => !own(p)), ...late])];
    if (odd.length) {
      this.launcherOdd = odd.map((p) => p.pid);
      return;
    }
    const w = keys;
    root.parent = q?.key;
    this.trace.launcher = [...w];
    for (const key of w) {
      const p = this.trace.procs.get(key)!;
      this.trace.procs.delete(key);
      const keys = this.trace.pids.get(p.pid)?.filter((k) => k !== key) ?? [];
      if (keys.length) this.trace.pids.set(p.pid, keys);
      else this.trace.pids.delete(p.pid);
      this.#pending.delete(key);
    }
    this.trace.files = this.trace.files.filter((f) => !w.has(f.proc));
    this.trace.calls = this.trace.calls.filter((c) => !w.has(c.proc));
    this.trace.connects = this.trace.connects.filter((c) => !w.has(c.proc));
    this.trace.reads = this.trace.reads?.filter((r) => !w.has(r.proc));
  }

  /** The pids of launcher processes that did what the launcher never does (#dropLauncher): kept in the trace. */
  launcherOdd: number[] = [];

  /** Whether p is the root or comes from it. */
  #under(p: Proc): boolean {
    const root = this.trace.root;
    if (root === undefined) return false;
    for (let q: Proc | undefined = p, n = 0; q && n < 1000; q = q.parent !== undefined ? this.trace.procs.get(q.parent) : undefined, n++)
      if (q.key === root) return true;
    return false;
  }

  /** Processes under the root that had not exited by the last drain (keys). */
  alive(): number[] {
    if (this.trace.root === undefined) return [];
    return [...this.trace.procs.values()].filter((p) => !p.thread && !p.exit && this.#under(p)).map((p) => p.key);
  }

  /** Processes made while the trace ran (by anyone): how many, and how many have not exited. */
  born(): { made: number; alive: number } {
    let made = 0;
    let alive = 0;
    for (const p of this.trace.procs.values())
      if (p.start !== undefined && !p.thread) {
        made++;
        if (!p.exit) alive++;
      }
    return { made, alive };
  }

  /**
   * The programs processes ran before the trace began (pid → executable),
   * read from the guest before the script runs, while the guest is ours.
   * Without it a process that never execs in the trace (PID 1 binding
   * /run/docker.sock for a socket unit) has no name to credit.
   */
  seed(programs: Map<number, string>): void {
    for (const [pid, exe] of programs) {
      const p = this.#add(pid);
      p.exe = exe;
      this.#seeds.set(pid, p.key);
    }
  }

  /** The process a thread belongs to. */
  #leader(p: Proc): Proc {
    let q = p;
    for (let n = 0; q.thread && q.parent !== undefined && n < 64; n++) q = this.trace.procs.get(q.parent) ?? { ...q, parent: undefined };
    return q;
  }

  /** What kind of socket fd is: made by the process, or by one it was forked from. */
  #transport(p: Proc, fd: bigint): { transport?: "tcp" | "udp" } {
    for (let q: Proc | undefined = this.#leader(p), n = 0; q && n < 64; n++) {
      const k = `${q.key} ${int(fd)}`;
      if (this.#sockets.has(k)) {
        const transport = this.#sockets.get(k);
        return transport ? { transport } : {};
      }
      const parent: Proc | undefined = q.parent !== undefined ? this.trace.procs.get(q.parent) : undefined;
      q = parent && this.#leader(parent);
    }
    return {};
  }

  #add(pid: number): Proc {
    const p: Proc = { key: this.#nextKey++, pid, thread: false, execs: [] };
    this.trace.procs.set(p.key, p);
    const keys = this.trace.pids.get(pid);
    if (keys) keys.push(p.key);
    else this.trace.pids.set(pid, [p.key]);
    return p;
  }

  /** The process pid and start time name, made the first time they do. */
  #proc(pid: number, start: bigint): Proc {
    const id = `${pid}:${start}`;
    const key = this.#ids.get(id);
    if (key !== undefined) return this.trace.procs.get(key)!;
    // A process seen before the recording, named by a record for the first
    // time: the same one only if it started before the recording did (a
    // process that took its pid since started after).
    const seed = this.#seeds.get(pid);
    let p: Proc;
    if (seed !== undefined && this.#firstNs !== undefined && start < this.#firstNs) {
      this.#seeds.delete(pid);
      p = this.trace.procs.get(seed)!;
    } else p = this.#add(pid);
    p.born = Number(start) / 1e9;
    this.#ids.set(id, p.key);
    return p;
  }

  #sample(dv: DataView, buf: ArrayBufferLike, at: number): void {
    const u64 = (o: number) => Number(dv.getBigUint64(at + o, true));
    const c = (i: number) => u64(SA_CPU + 8 * i);
    const m = (i: number) => u64(SA_MEM + 8 * i);
    const n = dv.getUint32(at + SA_NPROCS, true);
    const len = dv.getUint16(at + H_LEN, true);
    const procs: SampleProc[] = [];
    for (let i = 0; i < n && SA_PROCS + (i + 1) * PR_SIZE <= len; i++) {
      const o = at + SA_PROCS + i * PR_SIZE;
      const pid = dv.getUint32(o + PR_TGID, true);
      const start = dv.getBigUint64(o + PR_START, true);
      const key = this.#ids.get(`${pid}:${start}`);
      const comm = new Uint8Array(buf, o + PR_COMM, 16);
      const end = comm.indexOf(0);
      procs.push({
        pid,
        ppid: dv.getUint32(o + PR_PPID, true),
        key,
        born: Number(start) / 1e9,
        made: key !== undefined && this.trace.procs.get(key)?.start !== undefined,
        utime: Number(dv.getBigUint64(o + PR_UTIME, true)),
        stime: Number(dv.getBigUint64(o + PR_STIME, true)),
        rss: Number(dv.getBigUint64(o + PR_RSS, true)),
        threads: dv.getUint32(o + PR_THREADS, true),
        uid: dv.getUint32(o + PR_UID, true),
        comm: dec.decode(comm.subarray(0, end < 0 ? 16 : end)),
      });
    }
    const s: Sample = {
      t: u64(H_NS) / 1e9,
      cpu: { user: c(0), nice: c(1), system: c(2), idle: c(3), iowait: c(4), irq: c(5), softirq: c(6), steal: c(7) },
      mem: { total: m(0), free: m(1), available: m(2), buffers: m(3), cached: m(4), shmem: m(5) },
      cpus: dv.getUint32(at + SA_CPUS, true),
      running: dv.getUint32(at + SA_RUNNING, true),
      tasks: dv.getUint32(at + SA_TASKS, true),
      truncated: (dv.getUint8(at + H_FLAGS) & FLAG_TRUNC) !== 0,
      procs,
    };
    this.samples.push(s);
    this.onSample?.(s);
  }

  /** Bait opened by a process: once each, however often it is read. */
  #read(proc: number, t: string, path: string): void {
    const reads = (this.trace.reads ??= []);
    if (!reads.some((r) => r.proc === proc && r.path === path)) reads.push({ proc, t, path });
  }

  #record(dv: DataView, buf: ArrayBufferLike, at: number, type: number): void {
    const tid = dv.getUint32(at + H_TID, true);
    const tgid = dv.getUint32(at + H_TGID, true);
    const ns = dv.getBigUint64(at + H_NS, true);
    const t = (Number(ns) / 1e9).toFixed(6);
    if (this.#firstNs === undefined || ns < this.#firstNs) this.#firstNs = ns;
    const hflags = dv.getUint8(at + H_FLAGS);
    if (hflags & FLAG_TRUNC) this.truncated++;
    const p = this.#proc(tid, dv.getBigUint64(at + H_START, true));
    const uid = dv.getUint32(at + H_UID, true);
    p.uid ??= uid;
    if (tid !== tgid) p.thread = true;
    const nr = type === TYPE_SYSCALL ? dv.getUint32(at + S_NR, true) : -1;
    // An exec the kernel saw with no exec syscall after it: the kernel
    // started this program itself (a usermode helper). Keep it as an exec.
    const ia32 = type === TYPE_SYSCALL && (hflags & FLAG_IA32) !== 0;
    const execSyscall = NAMES[nr] === "execve" || NAMES[nr] === "execveat" || (ia32 && IA32_EXEC.has(nr));
    if (!execSyscall) this.#flushPending(p.key);

    if (type === TYPE_EXIT) {
      const status = dv.getInt32(at + E_CODE, true);
      const sig = status & 0x7f;
      p.exit = sig ? { signal: SIGNALS[sig] ?? `signal ${sig}`, t } : { code: (status >> 8) & 0xff, t };
      if (p.key === this.trace.root && dv.getUint32(at + E_GROUP_DEAD, true) && !this.#rootExited) {
        this.#rootExited = true;
        this.onRootExit?.();
      }
      return;
    }
    if (type !== TYPE_SYSCALL && type !== TYPE_EXEC) return;
    if (ia32) {
      this.ia32.set(p.key, (this.ia32.get(p.key) ?? 0) + 1);
      // An exec through the i386 table: the kernel's exec record, just
      // before, names the program (not a usermode helper).
      const e = execSyscall ? this.#pending.get(p.key) : undefined;
      if (e) {
        this.#pending.delete(p.key);
        p.execs.push({ path: e.path, argv: [e.path], t, isa: e.isa });
        p.cgroup = e.cgroup ?? p.cgroup;
        p.exit = undefined;
        p.thread = false;
      }
      return;
    }

    const nfields = dv.getUint32(at + S_NFIELDS, true);
    const ret = Number(dv.getBigInt64(at + S_RET, true));
    const args = Array.from({ length: 6 }, (_, i) => dv.getBigUint64(at + S_ARGS + 8 * i, true));
    const fields: Fields = {};
    let off = at + S_FIELDS;
    for (let i = 0; i < nfields; i++) {
      const tag = dv.getUint8(off);
      const flen = dv.getUint16(off + 2, true);
      // Copy: the ring is reused once the tail moves.
      (fields[tag] ??= []).push(new Uint8Array(buf, off + 4, flen).slice());
      off += (4 + flen + 3) & ~3;
    }
    const f1 = (tag: number) => fields[tag]?.[0];
    if (type === TYPE_EXEC) {
      const exe = str(f1(F.EXE));
      const isa = hflags & FLAG_IA32 ? "i386" : hflags & FLAG_X86 ? "x86-64" : undefined;
      if (exe) this.#pending.set(p.key, { path: exe, cgroup: str(f1(F.CGROUP)), t, isa });
      // An i386 program the record cannot name: its calls go unrecorded all the same.
      else if (isa === "i386") this.ia32.set(p.key, this.ia32.get(p.key) ?? 0);
      return;
    }
    const path = str(f1(F.PATH));
    const path2 = str(f1(F.PATH2));
    const fdpath = str(f1(F.FDPATH));
    const ok = ret >= 0;
    const name = NAMES[nr] ?? `syscall_${nr}`;
    const call = (callArgs = args) => {
      const pidf = f1(F.PID);
      const target = pidf && pidf.length >= 4 ? new DataView(pidf.buffer, pidf.byteOffset, 4).getInt32(0, true) : undefined;
      const strs = (fields[F.STR] ?? []).map((b) => dec.decode(b));
      // An exact repeat (same process running the same program, arguments,
      // paths, target, result) adds nothing: dropped, so a flood of one call
      // cannot push out another. Distinct calls past the cap are dropped and
      // make the run incomplete.
      const keys = this.#callKeys.get(name) ?? new Set<string>();
      this.#callKeys.set(name, keys);
      const key = JSON.stringify([p.key, p.execs.length, ret, callArgs.map(String), path, path2, fdpath, target, strs]);
      if (keys.has(key)) return;
      if (keys.size >= CALLS_PER_NAME) {
        this.callsDropped++;
        return;
      }
      keys.add(key);
      this.trace.calls.push({ proc: p.key, t, name, ret, args: callArgs, path, path2, fdpath, target, strs });
    };
    const mode = (m: bigint) => `0${(int(m) & 0o7777).toString(8)}`;
    // By where it is in its own file system too: a bind mount gives it another path.
    const read = (file: string | undefined) => {
      const inFs = str(f1(F.FSPATH));
      const bait = (file !== undefined ? baitAt(file) : undefined) ?? (inFs !== undefined ? baitAt(inFs) : undefined);
      if (bait !== undefined) this.#read(p.key, t, bait);
    };
    // Moved or linked elsewhere, it is read there under another name: taken here.
    const taken = (from: string | undefined) => {
      if (ok && from !== undefined) for (const bait of baitUnder(from)) this.#read(p.key, t, bait);
    };
    const push = (op: Trace["files"][number]["op"], file: string | undefined, extra: { from?: string; mode?: string } = {}) => {
      if (!ok) return;
      if (file) this.trace.files.push({ proc: p.key, t, op, path: file, ...extra });
      else this.unresolved++;
    };

    switch (name) {
      case "clone":
      case "clone3": {
        // A clone that makes namespaces is kept as a call too (clone3's
        // flags are in its struct: the kernel records them).
        const fl = name === "clone3" ? f1(F.FLAGS) : undefined;
        const cflags = fl && fl.length >= 8 ? new DataView(fl.buffer, fl.byteOffset, 8).getBigUint64(0, true) : name === "clone" ? args[0] : 0n;
        if (cflags & CLONE_NEW) call([cflags, ...args.slice(1)]);
        const child = f1(F.CHILD);
        if (!ok || !child || child.length < 16) return;
        const cv = new DataView(child.buffer, child.byteOffset, 16);
        const c = this.#proc(cv.getUint32(0, true), cv.getBigUint64(8, true));
        c.parent = p.key;
        c.thread = cv.getUint32(4, true) === tgid;
        c.start = t;
        return;
      }
      case "execve":
      case "execveat": {
        if (!ok) return;
        // The kernel's exec record, just before, says what the program is built for.
        const isa = this.#pending.get(p.key)?.isa;
        this.#pending.delete(p.key);
        const argv = (str(f1(F.ARGV)) ?? "").split("\0");
        p.execs.push({ path: str(f1(F.EXE)) ?? path ?? "?", argv, t, isa, uid });
        p.cgroup = str(f1(F.CGROUP)) ?? p.cgroup;
        // A thread that is not the leader takes over the leader's pid and
        // start time when it execs (the kernel records the exec under them),
        // and the leader's exit is recorded just before: the process lives on.
        p.exit = undefined;
        p.thread = false;
        // The root: what it ran up to the marker's shell, that shell, and
        // the setpriv and env it execs next are unpipe's launcher (vm.ts),
        // run before any of the script's code: its programs start at the
        // script's shell.
        if (this.trace.root === undefined && argv.includes(this.#marker)) {
          this.trace.root = p.key;
          p.execs.length = 0;
          this.#launcher = 2;
        } else if (p.key === this.trace.root && this.#launcher > 0) {
          this.#launcher--;
          p.execs.pop();
        }
        return;
      }
      case "openat":
      case "openat2": {
        const fl = f1(F.FLAGS);
        const flags = int(fl && fl.length >= 8 ? new DataView(fl.buffer, fl.byteOffset, 8).getBigUint64(0, true) : args[2]);
        if (flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)) push(flags & O_CREAT ? "create" : "write", fdpath ?? path);
        if (ok && !(flags & (O_WRONLY | O_PATH))) read(fdpath ?? path);
        // Open to read (O_RDONLY is 0): the run may ask a person something.
        if (ok && !this.#asked && (flags & O_WRONLY) === 0) {
          const file = fdpath ?? path;
          if (file && this.terminals.includes(file) && this.#under(p)) {
            this.#asked = true;
            try {
              this.onAsk?.();
            } catch {}
          }
        }
        return;
      }
      case "open_by_handle_at":
        // The first path is the mount's, the last the file opened.
        if (ok && !(int(args[2]) & (O_WRONLY | O_PATH))) read(str(fields[F.FDPATH]?.at(-1)));
        return;
      case "unlinkat":
        push("unlink", path);
        return;
      case "renameat":
      case "renameat2":
        push("rename", path2, { from: path });
        taken(path);
        // Exchanged, the second name's file moves too.
        if (name === "renameat2" && int(args[4]) & RENAME_EXCHANGE) taken(path2);
        return;
      case "linkat":
        push("link", path2, { from: path });
        taken(path);
        return;
      case "mkdirat":
        push("mkdir", path, { mode: mode(args[2]) });
        return;
      case "utimensat":
        // Setting a file's times (touch, systemd's touch(): O_PATH, then
        // futimens): the change the diff sees as new content. The kernel
        // records the fd's path when there is no pathname.
        push("touch", path);
        return;
      case "mknodat": {
        push("create", path, { mode: mode(args[2]) });
        // A device node is a way past the file system (a disk's raw blocks).
        const type = int(args[2]) & 0o170000;
        if (type === 0o060000 || type === 0o020000) call();
        return;
      }
      case "symlinkat":
        push("symlink", path, { from: str(f1(F.TARGET)) });
        return;
      case "fchmodat":
      case "fchmodat2":
        push("chmod", path, { mode: mode(args[2]) });
        return;
      case "fchmod":
        push("chmod", fdpath, { mode: mode(args[1]) });
        return;
      case "fchownat":
        push("chown", path);
        return;
      case "fchown":
        push("chown", fdpath);
        return;
      case "truncate":
        push("write", path);
        return;
      case "socket": {
        // AF_INET or AF_INET6; the type's low 4 bits are stream or datagram.
        const family = int(args[0]), type = int(args[1]) & 15;
        if (ret >= 0 && (family === 2 || family === 10)) this.#sockets.set(`${this.#leader(p).key} ${ret}`, type === 1 ? "tcp" : type === 2 ? "udp" : undefined);
        return;
      }
      case "connect": {
        const sa = f1(F.ADDR);
        const d = sa ? decodeSockaddr(sa) : undefined;
        if (!d) return;
        this.trace.connects.push({ proc: p.key, t, ...d, result: String(ret), ...this.#transport(p, args[0]) });
        return;
      }
      case "sendto":
      case "sendmsg":
      case "sendmmsg": {
        // A datagram with its own address: a socket that never connects. One
        // entry per process and peer, however many it sends.
        const sa = f1(F.ADDR);
        const d = sa ? decodeSockaddr(sa) : undefined;
        if (d?.host === undefined) return;
        const k = `${p.key} ${d.host} ${d.port}`;
        if (this.#peers.has(k)) return;
        this.#peers.add(k);
        this.trace.connects.push({ proc: p.key, t, ...d, result: String(ret), transport: "udp", ...this.#transport(p, args[0]) });
        return;
      }
      case "bind": {
        // A Unix socket bound to a path is a file it creates (/run/docker.sock).
        // The kernel records the path as the file system resolves it
        // (/var/run/docker.sock is /run/docker.sock); the address keeps it as given.
        if (path) {
          push("create", path);
          return;
        }
        const sa = f1(F.ADDR);
        const d = sa ? decodeSockaddr(sa) : undefined;
        if (d?.family === "AF_UNIX" && d.path?.startsWith("/")) push("create", d.path);
        return;
      }
      case "chdir":
      case "fchdir":
        return;
      default: {
        // Signal 0 only asks whether a process lives (a wait loop may ask
        // thousands of times): never a finding, so never kept.
        const sig = name === "tgkill" || name === "rt_tgsigqueueinfo" ? args[2] : args[1];
        if (int(sig) === 0 && SIGNAL_CALLS.has(name)) return;
        if (NOTABLE.has(name)) call();
      }
    }
  }
}

function decodeSockaddr(b: Uint8Array): { family: string; host?: string; port?: number; path?: string } | undefined {
  if (b.length < 2) return undefined;
  const dv = new DataView(b.buffer, b.byteOffset, b.length);
  const fam = dv.getUint16(0, true);
  if (fam === 0) return undefined; // AF_UNSPEC: a disconnect
  if (fam === 2 && b.length >= 8) return { family: "AF_INET", port: dv.getUint16(2, false), host: [...b.subarray(4, 8)].join(".") };
  if (fam === 10 && b.length >= 24) {
    const ip = b.subarray(8, 24), port = dv.getUint16(2, false);
    const v4 = mappedIPv4(ip);
    return v4 ? { family: "AF_INET", port, host: v4 } : { family: "AF_INET6", port, host: ipv6Text(ip) };
  }
  if (fam === 1) {
    const raw = b.subarray(2);
    const abstract = raw[0] === 0;
    const body = abstract ? raw.subarray(1) : raw;
    const nul = body.indexOf(0);
    return { family: "AF_UNIX", path: (abstract ? "@" : "") + dec.decode(nul >= 0 ? body.subarray(0, nul) : body) };
  }
  return { family: `AF_${fam}` };
}
