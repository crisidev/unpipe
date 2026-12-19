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
/usr/lib/kw/rc
# x86 binaries to box64, as unkernel's kw-init registers them.
d=/proc/sys/fs/binfmt_misc
if [ -e $d/register ]; then
	reg() { [ -e $d/$1 ] || printf '%s\n' ":$1:M::$2:$3:/usr/local/libexec/kw-binfmt:" > $d/register; }
	reg x86_64 '\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x3e\x00' \
		'\xff\xff\xff\xff\xff\xfe\xfe\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff'
	reg i386 '\x7fELF\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x03\x00' \
		'\xff\xff\xff\xff\xff\xfe\xfe\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff'
fi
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

/** Guest shell, as root on the base disk: install and switch to systemd. */
export const BASE_SETUP = `set -e
export DEBIAN_FRONTEND=noninteractive
apt-get -qq update
grep -l '^Package: systemd-sysv' /etc/apt/preferences.d/* | xargs -r rm -f
apt-get -qq install -y --no-install-recommends systemd systemd-sysv kmod >/dev/null
apt-get -qq clean
cp -p /usr/local/sbin/kw-init /usr/local/sbin/kw-init.sysv
install -m 755 /run/unpipe-base/kw-init /usr/local/sbin/kw-init
# unkernel's halt, poweroff and reboot ask its own init (SIGUSR1 to PID 1)
# and shadow systemd's: a script's poweroff must do what it would on a
# real machine.
rm -f /usr/local/sbin/halt /usr/local/sbin/poweroff /usr/local/sbin/reboot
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
