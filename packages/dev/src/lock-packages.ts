// Pins the packages the base setup installs (core/src/distro.ts) to each
// distribution's archive: Debian's and Ubuntu's at one moment
// (snapshot.debian.org, snapshot.ubuntu.com), Fedora's as it is now. Writes
// images/packages-DISTRO-ARCH.json, which images/packages.nix fetches. Run it
// again to move to newer packages.
// Usage: node packages/dev/src/lock-packages.ts [YYYYMMDDTHHMMSSZ] [DISTRO-ARCH…]
// (default: today at midnight UTC, every machine)
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { DISTRO_IDS } from "../../core/src/distro.ts";
import { ARCHES, lockPackages, nixArch } from "./vm.ts";

const ROOT = new URL("../../..", import.meta.url).pathname;
const args = process.argv.slice(2);
const today = `${new Date().toISOString().slice(0, 10).replaceAll("-", "")}T000000Z`;
const snapshot = /^\d{8}T\d{6}Z$/.test(args[0] ?? "") ? args.shift()! : today;
const all = DISTRO_IDS.flatMap((distro) => ARCHES.map((arch) => ({ distro, arch, id: `${distro}-${arch}` })));
for (const a of args) if (!all.some((m) => m.id === a)) throw new Error(`not a machine: ${a} (${all.map((m) => m.id).join(", ")})`);
for (const { distro, arch, id } of all) {
  if (args.length && !args.includes(id)) continue;
  process.stderr.write(`${id}: resolving${distro === "fedora" ? "" : ` against snapshot ${snapshot}`}\n`);
  const packages = await lockPackages(distro, arch, snapshot);
  await writeFile(join(ROOT, "images", `packages-${distro}-${nixArch(arch)}.json`), JSON.stringify({ snapshot, packages }, null, 2) + "\n");
  process.stderr.write(`${id}: ${packages.length} packages, ${(packages.reduce((n, p) => n + p.size, 0) / 1e6).toFixed(1)} MB\n`);
}
