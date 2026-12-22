// What changed on disk. The run's root is an overlay whose upper layer lives
// on the data disk, so it holds every file the guest created or changed (and
// a whiteout for every deletion); /tmp and /dev/shm are bind mounts of
// directories on that disk. After the run the disk is read by a fresh VM
// booted from the pristine image, which the script never touched.

/** The data disk's layout: the distro's upper layer, and the stand-ins for /tmp and /dev/shm. */
/** Where the data disk keeps a distro's root changes (unkernel's initramfs: /data/distros/NAME/upper). */
export const upperDir = (distro: string) => `/data/distros/${distro}/upper`;
export const DATA_TMP = "/data/unpipe/tmp";
export const DATA_SHM = "/data/unpipe/shm";
const LOWERS = ["/run/kw-lower/kw/distro", "/run/kw-lower/kw/layer"];
/**
 * Listing kinds and where each appears in the run's root: the upper layer (U)
 * and the two scratch trees (T, S), read from the disk by the clean VM; and
 * /run (R), a tmpfs that dies with the run VM, so it can only be read there,
 * by a machine the script may control: untrusted.
 */
const KINDS: Record<string, { dir: string; at: string; upper: boolean; trusted: boolean }> = {
  U: { dir: "", at: "/", upper: true, trusted: true }, // the distro's upper layer (upperDir)
  T: { dir: DATA_TMP, at: "/tmp/", upper: false, trusted: true },
  S: { dir: DATA_SHM, at: "/dev/shm/", upper: false, trusted: true },
  R: { dir: "/run", at: "/run/", upper: false, trusted: false },
};
const FIND_FMT = (k: string) => `'${k}\\t%y\\t%m\\t%s\\t%T@\\t%U\\t%P\\0%l\\0'`;

/**
 * Guest shell that lists the three trees. Names can hold any byte but NUL and
 * "/", so each record is "KIND\tTYPE\tMODE\tSIZE\tMTIME\tUID\tPATH\0LINK\0": the
 * fixed fields never hold a tab, and PATH (relative) and LINK end at a NUL.
 */
export const listScript = (upper: string) =>
  ["U", "T", "S"].map((k) => `find ${k === "U" ? upper : KINDS[k].dir} -xdev -mindepth 1 -printf ${FIND_FMT(k)}`).join("\n");

/**
 * The run VM's /run, minus unpipe's and unkernel's own paths, the journal
 * (systemd's, kept in memory: it changes in every run), what systemd
 * rewrites on every daemon-reload (generator output, made from configuration
 * the file diff covers, and a timestamp) and its per-service state (journal
 * streams, invocation ids: the units diff reports those services). Transient
 * units (systemd-run) stay in. All of /run is read by the run VM, so it is
 * untrusted either way.
 */
const RUN_SKIP = [
  "/run/kw*",
  "/run/unpipe",
  "/run/sudo",
  "/run/log/journal",
  "/run/systemd/generator*",
  "/run/systemd/systemd-units-load",
  "/run/systemd/journal",
  "/run/systemd/units",
];
/** Whether a path is in the /run noise above (the listing prunes the same paths). */
export function runNoise(path: string): boolean {
  return RUN_SKIP.some((p) => (p.endsWith("*") ? path.startsWith(p.slice(0, -1)) : path === p || path.startsWith(p + "/")));
}
export const RUN_LIST_SCRIPT =
  `find /run -xdev -mindepth 1 \\( ${RUN_SKIP.map((p) => `-path '${p}'`).join(" -o ")} \\) -prune -o -printf ${FIND_FMT("R")}`;

/**
 * Guest bash: for each NUL-terminated path on stdin, a line "0" if the
 * read-only image lacks it, else "1\tSIZE\tMTIME" of the image's copy (so a
 * copy-up that only changed metadata can be told from a rewrite).
 */
export const LOWER_SCRIPT = `xargs -0 -r sh -c 'exec find "$@" -maxdepth 0 -printf "%p\\t%s\\t%T@\\t%m\\t%U\\t%y\\0%l\\0"' sh 2>/dev/null`;

/** LOWER_SCRIPT's input: each path under each lower layer (one find, no fork per path). */
export const lowerInput = (paths: string[]): string => paths.flatMap((p) => LOWERS.map((l) => `${l}${p}\0`)).join("");

/** What LOWER_SCRIPT printed, per path: what the first lower layer that has it holds. */
export function parseLower(paths: string[], out: string): Lower[] {
  const found = new Map<string, NonNullable<Lower>>();
  const recs = out.split("\0");
  // Pairs: path TAB size TAB mtime TAB mode TAB uid TAB type, then the link
  // target (empty but for a link). The path may hold tabs, the rest cannot.
  for (let i = 0; i + 1 < recs.length; i += 2) {
    const m = /^([^]*)\t(\d+)\t([^\t]+)\t([0-7]+)\t(\d+)\t(\w)$/.exec(recs[i]);
    if (m) found.set(m[1], { src: m[1], size: Number(m[2]), mtime: m[3], mode: m[4], uid: Number(m[5]), type: m[6], link: recs[i + 1] });
  }
  return paths.map((p) => {
    for (const l of LOWERS) {
      const f = found.get(`${l}${p}`);
      if (f) return f;
    }
    return null;
  });
}

/**
 * Guest shell: the mount table, then kernel settings that let a process run
 * code outside its own tree (core_pattern, modprobe, hotplug helpers,
 * binfmt_misc handlers) or weaken the system. NUL-separated.
 */
export const KERNEL_STATE_SCRIPT = `
cat /proc/self/mountinfo
printf '\\0'
for t in kernel/core_pattern kernel/modprobe kernel/hotplug kernel/poweroff_cmd kernel/randomize_va_space \\
         kernel/kptr_restrict kernel/dmesg_restrict fs/suid_dumpable fs/protected_symlinks fs/protected_hardlinks net/ipv4/ip_forward; do
  [ -r /proc/sys/$t ] && printf '%s\\t%s\\0' "$t" "$(head -c 1024 /proc/sys/$t)"
done
[ -r /sys/kernel/uevent_helper ] && printf 'uevent_helper\\t%s\\0' "$(head -c 1024 /sys/kernel/uevent_helper)"
printf 'binfmt_misc\\t%s\\0' "$(ls /proc/sys/fs/binfmt_misc 2>/dev/null | grep -vx -e register -e status | tr '\\n' ' ')"
`;

export interface Mount {
  point: string;
  fstype: string;
}

export interface KernelState {
  mounts: Mount[];
  tunables: Map<string, string>;
}

/** mountinfo escapes space, tab, newline and backslash as \ooo. */
const unoctal = (s: string) => s.replace(/\\([0-7]{3})/g, (_, o: string) => String.fromCharCode(parseInt(o, 8)));

export function parseKernelState(text: string): KernelState {
  const [mountinfo = "", ...rest] = text.split("\0");
  const mounts: Mount[] = [];
  for (const line of mountinfo.split("\n")) {
    const f = line.split(" ");
    const dash = f.indexOf("-");
    if (f.length < 7 || dash < 0) continue;
    mounts.push({ point: unoctal(f[4]), fstype: f[dash + 1] ?? "?" });
  }
  const tunables = new Map<string, string>();
  for (const rec of rest) {
    const tab = rec.indexOf("\t");
    if (tab > 0) tunables.set(rec.slice(0, tab), rec.slice(tab + 1).trim());
  }
  return { mounts, tunables };
}

export interface Entry {
  /** Path in the merged root. */
  path: string;
  /** find's %y: f d l c p s b */
  type: string;
  mode: string;
  size: number;
  mtime: string;
  uid: number;
  link?: string;
  /** From the upper layer (true) or a scratch tree (false). */
  upper: boolean;
  /** Where the file is on the collecting VM (under /data). */
  src: string;
  /** Read by the clean VM (true) or by the run VM after the script (false). */
  trusted: boolean;
  /** An upper-layer directory that hides all the image has there (markOpaque). */
  opaque?: boolean;
}

export type Listing = Map<string, Entry>;

/**
 * Guest shell: the upper layer's opaque directories. One the image has,
 * deleted whole and made again (rm -rf DIR; mkdir DIR), leaves no whiteout
 * per entry: overlayfs marks the new directory trusted.overlay.opaque=y and
 * hides everything the image had under it. The images have no getfattr, so
 * perl asks the kernel (lgetxattr, by its number on each architecture).
 * Records: "D\tPATH\0" (relative) per opaque directory, then "E\0" last,
 * only if find finished and every directory could be checked. find's status
 * comes down the pipe as a last name, "X<status>" (a path from find starts
 * with "./").
 */
export const opaqueScript = (upper: string) => `cd ${upper} || exit 1
case "$(uname -m)" in x86_64) nr=192 ;; aarch64) nr=9 ;; *) exit 1 ;; esac
{ find . -xdev -mindepth 1 -type d -print0; printf 'X%s\\0' "$?"; } | perl -0ne '
  BEGIN { $nr = shift @ARGV; $name = "trusted.overlay.opaque"; $bad = 1 }
  chomp;
  if (/^X(\\d+)$/) { $bad = $1 != 0 || $bad > 1; next }
  next unless /^\\.\\//;
  my $v = "\\0" x 8;
  my $n = syscall($nr, $_, $name, $v, 8);
  if ($n > 0) { print "D\t", substr($_, 2), "\\0" if substr($v, 0, 1) eq "y" }
  elsif ($! != 61) { $bad = 2 }
  END { print "E\\0" unless $bad }' "$nr"`;

/** Mark the listing's opaque directories (opaqueScript's output); false if the check did not finish. */
export function markOpaque(listing: Listing, out: string): boolean {
  const recs = out.split("\0");
  // The end record, and only as the last: what follows the final NUL is empty.
  const finished = recs.length >= 2 && recs[recs.length - 2] === "E" && recs[recs.length - 1] === "";
  for (const rec of recs) {
    if (!rec.startsWith("D\t")) continue;
    const e = listing.get(`/${rec.slice(2)}`);
    if (e?.upper && e.type === "d") e.opaque = true;
  }
  return finished;
}

/** Guest shell: what the image has under each NUL-terminated guest directory on stdin, as "LOWER\tTYPE\tPATH\0". */
export const HIDDEN_SCRIPT = `xargs -0 -r sh -c 'for p; do for l in ${LOWERS.join(" ")}; do [ -d "$l$p" ] && [ ! -L "$l$p" ] && find "$l$p" -mindepth 1 -printf "$l\\t%y\\t%p\\0"; done; done' sh 2>/dev/null`;

/** The directories the run made opaque: opaque now, not in the base. */
export function newlyOpaque(before: Listing, after: Listing): string[] {
  return [...after.values()].filter((e) => e.opaque && !before.get(e.path)?.opaque).map((e) => e.path);
}

/**
 * What the image has under the newly opaque directories that the run's root
 * no longer shows: deleted, though no whiteout says so. `under` is
 * HIDDEN_SCRIPT's output for them.
 */
export function hiddenDeletions(before: Listing, after: Listing, under: string): string[] {
  const top = LOWERS[LOWERS.length - 1]; // lowerdir=layer:distro: the layer is on top
  const image = new Map<string, string>(); // guest path → find's %y in the topmost layer that has it
  const recs = under.split("\0").flatMap((rec) => {
    const m = /^([^\t]+)\t(\w)\t([^]*)$/.exec(rec);
    return m && LOWERS.includes(m[1]) && m[3].startsWith(`${m[1]}/`) ? [{ top: m[1] === top, type: m[2], path: m[3].slice(m[1].length) }] : [];
  });
  for (const r of [...recs.filter((x) => x.top), ...recs.filter((x) => !x.top)]) if (!image.has(r.path)) image.set(r.path, r.type);
  const whiteout = (e: Entry | undefined) => !!e?.upper && e.type === "c";
  const gone: string[] = [];
  for (const [path, type] of image) {
    // A whiteout in the image's top layer, or in the base: nothing the run deleted.
    if (type === "c" || whiteout(before.get(path))) continue;
    const now = after.get(path);
    if (!now || whiteout(now)) gone.push(path);
  }
  return gone;
}

/**
 * Parse a listing. `kinds` limits the record kinds taken: the run VM's
 * listing comes from a machine the script may own, so it is read for /run
 * records only, with names that stay inside /run.
 */
export function parseListing(text: string, upperPath: string, kinds: readonly string[] = Object.keys(KINDS)): Listing {
  const out: Listing = new Map();
  const parts = text.split("\0");
  for (let i = 0; i + 1 < parts.length; i += 2) {
    const rec = parts[i];
    const link = parts[i + 1];
    // Six fixed fields, then the path (which may itself hold tabs or newlines).
    const f = rec.split("\t");
    const kind = kinds.includes(f[0]) ? KINDS[f[0]] : undefined;
    if (f.length < 7 || !kind) continue;
    const upper = kind.upper;
    const rel = f.slice(6).join("\t");
    // find prints clean relative names: anything else is not from find.
    if (rel.split("/").some((c) => c === "" || c === "." || c === "..")) continue;
    const path = kind.at + rel;
    out.set(path, {
      src: `${f[0] === "U" ? upperPath : kind.dir}/${rel}`,
      trusted: kind.trusted,
      path,
      type: f[1],
      mode: f[2],
      size: Number(f[3]),
      mtime: f[4],
      uid: Number(f[5]),
      link: link || undefined,
      upper,
    });
  }
  return out;
}

export interface Change {
  path: string;
  src: string;
  /** Its content changed (new, or a different size, mtime, type or link target), not only its metadata. */
  content: boolean;
  /** Read by the clean VM (true) or by the run VM after the script ran (false). */
  trusted: boolean;
  type: string;
  mode: string;
  size: number;
  uid: number;
  link?: string;
  sha256?: string;
  /** Content changed but size and mtime did not: only a hash showed it (as if hidden). */
  disguised?: boolean;
}

export interface FsDiff {
  created: Change[];
  modified: Change[];
  deleted: string[];
}

const change = (e: Entry, content: boolean): Change => ({
  path: e.path,
  src: e.src,
  content,
  trusted: e.trusted,
  type: e.type,
  mode: e.mode,
  size: e.size,
  uid: e.uid,
  link: e.link,
});

/** Parse `sha256sum --zero` output: file name to hash. */
export function parseSha256sum(out: string): Map<string, string> {
  const bySrc = new Map<string, string>();
  for (const rec of out.split("\0")) {
    const m = /^([0-9a-f]{64})  ([\s\S]*)$/.exec(rec);
    if (m) bySrc.set(m[2], m[1]);
  }
  return bySrc;
}

/**
 * Guest shell: the sha256 of every file in the upper layer, by guest path.
 * Run once on the base disk: what the base setup put there (systemd,
 * dpkg's state, accounts) is compared by content after each run, since a
 * root script can keep a file's size and mtime while changing it (or write
 * the disk under the file system).
 */
export const manifestScript = (upper: string) => `cd ${upper} && find . -xdev -type f -printf '%P\\0' | xargs -0 -r sha256sum --zero --`;

/** MANIFEST_SCRIPT's output: guest path to sha256. */
export const parseManifest = (out: string) => new Map([...parseSha256sum(out)].map(([rel, h]) => [`/${rel}`, h]));

/** The base disk's files: guest path to sha256, and how to hash the same files now. */
export interface Baseline {
  hashes: Map<string, string>;
  hash: (srcs: string[]) => Promise<Map<string, string>>;
}

/** What the read-only image has at a path: nothing, or where (src, in the clean machine), its size, mtime, mode, owner, type (find's %y) and link target. */
export type Lower = { src: string; size: number; mtime: string; mode: string; uid: number; type: string; link: string } | null;

/**
 * Diff two listings. `inLower(paths)` says what the read-only image has at
 * the paths that are new in the upper layer (present: a copy-up = modified).
 */
export async function diffListings(
  before: Listing,
  after: Listing,
  inLower: (paths: string[]) => Promise<Lower[]>,
  baseline?: Baseline,
): Promise<FsDiff> {
  const created: Change[] = [];
  const modified: Change[] = [];
  const deleted: string[] = [];
  const newUpper: Entry[] = [];
  const recheck: { e: Entry; meta: boolean }[] = [];

  for (const [path, e] of after) {
    const b = before.get(path);
    if (e.upper && e.type === "c") {
      // A whiteout: deleted from the image (or from what the guest had made).
      if (!b || b.type !== "c") deleted.push(path);
      continue;
    }
    if (!b || (b.upper && b.type === "c")) {
      if (e.upper) newUpper.push(e);
      else created.push(change(e, true));
      continue;
    }
    if (e.type === "d" && b.type === "d") {
      if (e.mode !== b.mode || e.uid !== b.uid) modified.push(change(e, false));
      continue;
    }
    const content = e.size !== b.size || e.mtime !== b.mtime || e.link !== b.link || e.type !== b.type;
    const meta = e.mode !== b.mode || e.uid !== b.uid;
    // A base-disk file that looks unchanged: its hash decides.
    if (!content && e.upper && b.upper && e.type === "f" && baseline?.hashes.has(path)) recheck.push({ e, meta });
    else if (content || meta) modified.push(change(e, content));
  }
  // A tmpfs file gone, or an upper-layer file gone back to the image's.
  for (const [path, b] of before) if (!after.has(path) && !(b.upper && b.type === "c")) deleted.push(path);

  // Copied-up files that look like the image's (size and mtime, which a
  // script can set back): their hash against the image's decides.
  const lookalikes: { e: Entry; l: NonNullable<Lower> }[] = [];
  if (newUpper.length) {
    const lower = await inLower(newUpper.map((e) => e.path));
    newUpper.forEach((e, i) => {
      const l = lower[i];
      if (!l) created.push(change(e, true));
      // Something else now stands where the image has it (a file made a
      // directory, a link a file): new content, whatever its size and mtime.
      else if (e.type !== l.type || (e.link ?? "") !== l.link) modified.push(change(e, true));
      // A directory is copied up whenever something under it is written: it
      // changed only if its mode or owner did (as for one already in the upper layer).
      else if (e.type === "d") {
        if (e.mode !== l.mode || e.uid !== l.uid) modified.push(change(e, false));
      } else if (e.type === "f" && e.size === l.size && e.mtime === l.mtime && baseline) lookalikes.push({ e, l });
      // A copy-up keeps the image's mtime: same size and mtime = metadata only.
      else modified.push(change(e, e.size !== l.size || e.mtime !== l.mtime));
    });
  }
  if (lookalikes.length && baseline) {
    const now = await baseline.hash(lookalikes.flatMap(({ e, l }) => [e.src, l.src]));
    for (const { e, l } of lookalikes) {
      const h = now.get(e.src);
      // Not hashed (unreadable, gone): a change, not a pass.
      if (!h || h !== now.get(l.src)) modified.push({ ...change(e, true), sha256: h, disguised: true });
      else modified.push(change(e, false));
    }
  }
  if (recheck.length && baseline) {
    const now = await baseline.hash(recheck.map((x) => x.e.src));
    for (const { e, meta } of recheck) {
      const h = now.get(e.src);
      // Not hashed (unreadable, gone): a change, not a pass.
      if (h !== baseline.hashes.get(e.path)) modified.push({ ...change(e, true), sha256: h, disguised: true });
      else if (meta) modified.push(change(e, false));
    }
  }
  const byPath = (a: { path: string }, b: { path: string }) => a.path.localeCompare(b.path);
  return { created: created.sort(byPath), modified: modified.sort(byPath), deleted: deleted.sort() };
}
