// What changed on disk: the root is an overlay, so its upper layer holds every
// file the guest created or changed (and a whiteout for every deletion).
// /tmp, /dev/shm and /run are tmpfs of their own and are listed whole.

export const UPPER = "/run/kw-lower/kw/tmp/upper";
const LOWERS = ["/run/kw-lower/kw/distro", "/run/kw-lower/kw/layer"];

/** Guest shell that lists the upper layer (U) and the tmpfs trees (T). */
export const LIST_SCRIPT = `
cd ${UPPER} && find . -xdev -mindepth 1 -printf 'U\\t%y\\t%m\\t%s\\t%T@\\t%U\\t%P\\t%l\\n'
for d in /tmp /dev/shm /run; do
  find "$d" -xdev -mindepth 1 \\( -path '/run/kw*' -o -path /run/unpipe -o -path /run/sudo \\) -prune \\
    -o -printf 'T\\t%y\\t%m\\t%s\\t%T@\\t%U\\t%p\\t%l\\n'
done
`;

/** Guest shell: for each path on stdin, 1 if the read-only image has it, else 0. */
export const LOWER_SCRIPT = `
while IFS= read -r p; do
  f=0
  for l in ${LOWERS.join(" ")}; do
    if [ -e "$l$p" ] || [ -L "$l$p" ]; then f=1; break; fi
  done
  echo $f
done
`;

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
  /** From the upper layer (true) or a tmpfs (false). */
  upper: boolean;
}

export type Listing = Map<string, Entry>;

export function parseListing(text: string): Listing {
  const out: Listing = new Map();
  for (const line of text.split("\n")) {
    const f = line.split("\t");
    if (f.length < 8 || (f[0] !== "U" && f[0] !== "T")) continue;
    const upper = f[0] === "U";
    const path = upper ? "/" + f[6] : f[6];
    out.set(path, {
      path,
      type: f[1],
      mode: f[2],
      size: Number(f[3]),
      mtime: f[4],
      uid: Number(f[5]),
      link: f[7] || undefined,
      upper,
    });
  }
  return out;
}

export interface Change {
  path: string;
  type: string;
  mode: string;
  size: number;
  uid: number;
  link?: string;
  sha256?: string;
}

export interface FsDiff {
  created: Change[];
  modified: Change[];
  deleted: string[];
}

const change = (e: Entry): Change => ({ path: e.path, type: e.type, mode: e.mode, size: e.size, uid: e.uid, link: e.link });

/**
 * Diff two listings. `inLower(paths)` says which of the paths that are new in
 * the upper layer the read-only image already had (a copy-up = modified).
 */
export async function diffListings(
  before: Listing,
  after: Listing,
  inLower: (paths: string[]) => Promise<boolean[]>,
): Promise<FsDiff> {
  const created: Change[] = [];
  const modified: Change[] = [];
  const deleted: string[] = [];
  const newUpper: Entry[] = [];

  for (const [path, e] of after) {
    const b = before.get(path);
    if (e.upper && e.type === "c") {
      // A whiteout: deleted from the image (or from what the guest had made).
      if (!b || b.type !== "c") deleted.push(path);
      continue;
    }
    if (!b || (b.upper && b.type === "c")) {
      if (e.upper) newUpper.push(e);
      else created.push(change(e));
      continue;
    }
    if (e.type === "d" && b.type === "d") {
      if (e.mode !== b.mode || e.uid !== b.uid) modified.push(change(e));
      continue;
    }
    if (e.size !== b.size || e.mtime !== b.mtime || e.mode !== b.mode || e.uid !== b.uid || e.link !== b.link || e.type !== b.type)
      modified.push(change(e));
  }
  // A tmpfs file gone, or an upper-layer file gone back to the image's.
  for (const [path, b] of before) if (!after.has(path) && !(b.upper && b.type === "c")) deleted.push(path);

  if (newUpper.length) {
    const flags = await inLower(newUpper.map((e) => e.path));
    newUpper.forEach((e, i) => (flags[i] ? modified : created).push(change(e)));
  }
  const byPath = (a: { path: string }, b: { path: string }) => a.path.localeCompare(b.path);
  return { created: created.sort(byPath), modified: modified.sort(byPath), deleted: deleted.sort() };
}
