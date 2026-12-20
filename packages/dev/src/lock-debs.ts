// Pins the .deb files the base setup installs (guest.ts BASE_PACKAGES) to
// Debian's archive at one moment (snapshot.debian.org): images/debs-ARCH.json,
// which images/debs.nix fetches. Run it again to move to a newer Debian.
// Usage: node packages/dev/src/lock-debs.ts [YYYYMMDDTHHMMSSZ] [arch…]
// (default: today at midnight UTC, every architecture)
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { ARCHES, lockDebs, type Arch } from "./vm.ts";

const ROOT = new URL("../../..", import.meta.url).pathname;
const args = process.argv.slice(2);
const today = `${new Date().toISOString().slice(0, 10).replaceAll("-", "")}T000000Z`;
const snapshot = /^\d{8}T\d{6}Z$/.test(args[0] ?? "") ? args.shift()! : today;
const arches = (args.length ? args : ARCHES) as Arch[];
for (const arch of arches) {
  if (!ARCHES.includes(arch)) throw new Error(`not an architecture: ${arch}`);
  // Debian's names, as images/debian.nix.
  const debian = arch === "arm64" ? "arm64" : "amd64";
  process.stderr.write(`${arch}: resolving against snapshot ${snapshot}\n`);
  const debs = await lockDebs(arch, snapshot);
  await writeFile(join(ROOT, "images", `debs-${debian}.json`), JSON.stringify({ snapshot, debs }, null, 2) + "\n");
  process.stderr.write(`${arch}: ${debs.length} packages, ${(debs.reduce((n, d) => n + d.size, 0) / 1e6).toFixed(1)} MB\n`);
}
