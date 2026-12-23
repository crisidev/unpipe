// The guest's init: systemd as PID 1, as on a server, so installers that need
// it (get.k3s.io: "Can not find systemd or openrc") run to the end.
//
// unkernel's Debian image boots its own PID 1, /usr/local/sbin/kw-init (bash,
// sysv-rc), and pins systemd-sysv away. The base disk replaces kw-init with
// one that does unkernel's early setup and then execs systemd; unkernel's own
// services (the network, and kwtty, which vm.exec talks to) become units.
// The initramfs starts kw-init by its path, so the base disk also lifts the
// pin and installs systemd-sysv, as on any Debian server: packages that
// depend on it (Docker's, through libpam-systemd) install, and /sbin/init is
// systemd for scripts that look.
// The forensic VM boots the pristine image (kw.root=initramfs), so it keeps
// unkernel's kw-init.

/** PID 1: unkernel's early setup (as its kw-init does), then systemd. */
const KW_INIT = String.raw`#!/bin/bash
# unpipe: PID 1 of the base disk. unkernel's early setup, then systemd.
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin
[ $$ = 1 ] || { echo "kw-init: not PID 1" >&2; exit 1; }
# The clean machine that reads a run's disk (kw.root=initramfs) runs no
# services: unkernel's own init, as the stock image has it.
case " $(cat /proc/cmdline) " in *" kw.root=initramfs "*) exec /usr/local/sbin/kw-init.sysv ;; esac
/usr/lib/kw/rc
# No binfmt_misc entry for x86: the kernel runs x86-64 programs itself
# (unkernel's x86-exp), on either distro.
exec /usr/lib/systemd/systemd
`;

const KW_NET = `[Unit]
Description=unkernel network (kwnet, DHCP)
DefaultDependencies=no
After=local-fs.target
Before=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/lib/kw/net background
ExecStart=/usr/lib/kw/net wait

[Install]
WantedBy=multi-user.target
`;

const KWTTY = `[Unit]
Description=unkernel host terminal server (vm.exec)
After=kw-net.service
Wants=kw-net.service

[Service]
ExecStart=/usr/bin/kwbox tty serve
StandardInput=null
Restart=always
RestartSec=1

[Install]
WantedBy=multi-user.target
`;

/** The journal stays in memory: on disk it would be untraced writes in every report. */
const JOURNALD = `[Journal]
Storage=volatile
RuntimeMaxUse=16M
`;

/** Files the base setup installs, mounted at /run/unpipe-base. */
export const BASE_FILES: Record<string, string> = {
  "kw-init": KW_INIT,
  "kw-net.service": KW_NET,
  "kwtty.service": KWTTY,
  "journald.conf": JOURNALD,
};

/**
 * Units masked: what waits for devices udev would announce (the gettys, the
 * console's dev-hvc0.device), needs D-Bus (logind), kernel modules (there are
 * none), or duplicates unkernel's setup (sysv-rc's rc/rcS, binfmt_misc).
 */
const MASK = [
  "serial-getty@hvc0.service",
  "console-getty.service",
  "getty@tty1.service",
  "getty.target",
  "systemd-logind.service",
  "systemd-modules-load.service",
  "rc.service",
  "rcS.service",
  "proc-sys-fs-binfmt_misc.automount",
];
/** Timers off, so nothing fires in the middle of a run. */
const TIMERS = ["apt-daily.timer", "apt-daily-upgrade.timer", "dpkg-db-backup.timer", "fstrim.timer", "systemd-tmpfiles-clean.timer"];

/**
 * What a slim image (images/debian.nix) lacks and scripts take for granted,
 * and systemd. Installed from the .deb files pinned in images/debs-ARCH.json
 * (packages/dev/src/lock-debs.ts writes them; Nix fetches them), mounted
 * at DEBS_DIR: the base setup needs no network.
 */
export const BASE_PACKAGES = [
  "sudo", "curl", "wget", "ca-certificates", "procps", "iproute2", "xz-utils", "zstd", "unzip", "less", "libatomic1", "dbus-daemon",
  "systemd", "systemd-sysv", "kmod",
];
export const DEBS_DIR = "/run/unpipe-debs";

/** Guest shell, as root on the base disk: install and switch to systemd. */
export const BASE_SETUP = `set -e
export DEBIAN_FRONTEND=noninteractive
# dpkg configures what it unpacked at the end of a pass, so a package that
# pre-depends on another of the set (systemd on libsystemd-shared,
# systemd-sysv on systemd) goes in on a later pass.
ok=
for pass in 1 2 3 4 5; do
  if dpkg -i --skip-same-version --force-confnew ${DEBS_DIR}/*.deb >/tmp/dpkg.log 2>&1; then ok=1; break; fi
done
[ -n "$ok" ] || { cat /tmp/dpkg.log >&2; exit 1; }
rm -f /tmp/dpkg.log
# Docker's Debian image turns apt's package cache off, to stay small: apt then
# builds it again for every command (a fifth of a Docker install's time). No
# other Debian does that.
rm -f /etc/apt/apt.conf.d/docker-clean
cp -p /usr/local/sbin/kw-init /usr/local/sbin/kw-init.sysv
install -m 755 /run/unpipe-base/kw-init /usr/local/sbin/kw-init
install -m 644 /run/unpipe-base/kw-net.service /run/unpipe-base/kwtty.service /etc/systemd/system/
install -d /etc/systemd/journald.conf.d
install -m 644 /run/unpipe-base/journald.conf /etc/systemd/journald.conf.d/unpipe.conf
systemctl -q enable kw-net.service kwtty.service
systemctl -q mask ${MASK.join(" ")}
systemctl -q disable ${TIMERS.join(" ")} 2>/dev/null || true
systemctl -q set-default multi-user.target
`;

/** Guest shell: one line per unit, "UNIT\\tACTIVE\\tSUB". */
export const UNITS_SCRIPT =
  "systemctl list-units --all --plain --no-legend --no-pager --type=service,socket,timer,path | awk '{print $1 \"\\t\" $3 \"\\t\" $4}'";

export type Units = Map<string, string>;

/** A unit left failing or restarting: its service did not stay up. */
export const failing = (state: string) => /^failed|auto-restart/.test(state);

/** The last lines systemd's journal has of one unit (the name is checked first: unitLog). */
const UNIT_LOG_SCRIPT = (unit: string) => `journalctl -u '${unit}' -o cat -n 200 --no-pager`;

/**
 * What a unit's journal says went wrong: its last lines that read as an
 * error (else its last lines), cut short. Null for a name that is not one.
 */
export function unitLogScript(unit: string): string | null {
  return /^[A-Za-z0-9@_.:\\-]{1,200}$/.test(unit) ? UNIT_LOG_SCRIPT(unit) : null;
}

export function pickLogLines(text: string, max = 3): string[] {
  const all = text.split("\n").filter((l) => l.trim());
  // systemd's own lines about the unit ("Failed to start …", "x.service:
  // Main process exited …") say only that it failed: the service's say why.
  const own = all.filter((l) => !/^(\S+\.(service|socket|timer|path): |Failed to start |Started |Starting |Stopped |Stopping )/.test(l));
  const lines = own.length ? own : all;
  const errors = lines.filter((l) => /fatal|error|fail/i.test(l));
  return (errors.length ? errors : lines).slice(-max).map((l) => (l.length > 300 ? `${l.slice(0, 300)}…` : l));
}

export function parseUnits(text: string): Units {
  const out: Units = new Map();
  for (const line of text.split("\n")) {
    const [unit, active, sub] = line.split("\t");
    if (unit && active) out.set(unit, `${active} (${sub})`);
  }
  return out;
}

/** Units that appeared or changed state: { unit, before, after }. */
export function diffUnits(before: Units, after: Units): { unit: string; before: string; after: string }[] {
  const out: { unit: string; before: string; after: string }[] = [];
  for (const [unit, state] of after) {
    const was = before.get(unit) ?? "absent";
    if (was !== state) out.push({ unit, before: was, after: state });
  }
  return out.sort((a, b) => a.unit.localeCompare(b.unit));
}
