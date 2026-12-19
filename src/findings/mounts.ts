// Mounts and root changes, from the calls (the old mount API and the new),
// and from the run VM's mount table for any the trace has no call for.
import type { Call } from "../trace.ts";
import { asText } from "./context.ts";
import type { Detector, Evidence } from "./types.ts";

// include/uapi/linux/mount.h
const MS_REMOUNT = 0x20, MS_BIND = 0x1000, MS_MOVE = 0x2000;
const MS_PROPAGATION = (1 << 17) | (1 << 18) | (1 << 19) | (1 << 20);

type MountEvent = { c: Call; what: string; target?: string; umount?: boolean; again?: boolean };

export const mounts: Detector = {
  id: "runtime.mounts",
  severity: "warn",
  title: "mounts file systems or changes its root (what a mount holds is not in the file diff)",
  explain: "Mounts change what the file system shows. Container runtimes mount as they start; a script that mounts and unmounts again can hide what it wrote, since the file diff only sees the disk.",
  detect: (ctx) => {
    // The new mount API: fsopen (a new file system, by type) or open_tree
    // (a copy of a tree: a bind mount) makes a detached mount, and
    // move_mount attaches it (from an fd: MOVE_MOUNT_F_EMPTY_PATH); fspick
    // and mount_setattr change a mount in place.
    const detached = new Map<number, string>();
    const events: MountEvent[] = [];
    for (const c of ctx.calls) {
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
          const kind =
            fl & MS_BIND ? `bind${src ? ` ${src}` : ""}`
            : fl & MS_MOVE ? `move ${src ?? "?"}`
            : fl & MS_REMOUNT ? "remount"
            : `${fstype ?? "?"}${src && src !== fstype ? ` (${src})` : ""}`;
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
    // A mount unmounted again (a runtime probing what the kernel supports,
    // or a script hiding what it mounted) is one line: the unmount folds in.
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
    const alike = new Map<string, Evidence[]>();
    for (const e of shown) {
      const l = ctx.line(e.c, e.what + (e.again ? " (unmounted again)" : ""));
      const key = l.text.replace(/\d+/g, "#");
      const group = alike.get(key);
      if (group) group.push(l);
      else alike.set(key, [l]);
    }
    const lines = [...alike.values()].flatMap((ls) => (ls.length >= 3 ? [{ ...ls[0], text: `${ls[0].text} (and ${ls.length - 1} more like it)` }] : ls));
    // The run VM's mount table, for mounts the trace has no call for.
    const mounted = new Set(
      ctx.calls.filter((c) => c.ret >= 0 && (c.name === "mount" || c.name === "move_mount")).map((c) => (c.name === "mount" ? c.path : c.path2)),
    );
    return [
      ...lines,
      ...asText((ctx.r.runtime?.mountsAdded ?? []).filter((m) => !mounted.has(m.point)).map((m) => `${m.fstype} on ${m.point} (read in the run VM)`)),
    ];
  },
};
