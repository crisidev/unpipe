// The distributions a script can run on. Each has its own image, made from
// the distribution's own container image (images/distro.nix) and the packages
// named here, pinned in images/packages-DISTRO-ARCH.json (packages/dev/src/
// lock-packages.ts writes them; Nix fetches them): the base setup
// (guest.ts) installs them without the network.

export type Distro = "debian" | "ubuntu" | "fedora";

interface DistroInfo {
  /** As people say it. */
  name: string;
  /**
   * What the container image lacks and scripts take for granted, systemd,
   * and what our own scripts run in the guest (setpriv, perl).
   */
  packages: readonly string[];
  /** Guest shell, as root: installs the packages in PACKAGES_DIR. */
  install: string;
  /** Units masked besides guest.ts MASK. */
  mask: readonly string[];
}

/** Where the pinned packages are mounted while the image is made. */
export const PACKAGES_DIR = "/run/unpipe-packages";

/** Every file's time in the images, and the time the packages say they were installed. */
export const SOURCE_DATE = 1765411006;

const DPKG = `export DEBIAN_FRONTEND=noninteractive
# dpkg configures what it unpacked at the end of a pass, so a package that
# pre-depends on another of the set (systemd on libsystemd-shared,
# systemd-sysv on systemd) goes in on a later pass.
ok=
for pass in 1 2 3 4 5; do
  if dpkg -i --skip-same-version --force-confnew ${PACKAGES_DIR}/*.deb >/tmp/dpkg.log 2>&1; then ok=1; break; fi
done
[ -n "$ok" ] || { cat /tmp/dpkg.log >&2; exit 1; }
rm -f /tmp/dpkg.log
# The container images turn apt's package cache off, to stay small: apt then
# builds it again for every command (a fifth of a Docker install's time). No
# other Debian or Ubuntu does that.
rm -f /etc/apt/apt.conf.d/docker-clean`;

/** What signs Fedora's packages. */
export const FEDORA_KEY = "/usr/share/pki/rpm-gpg/RPM-GPG-KEY-fedora-45-primary";

const RPM = `# rpm records when it installed each package: the same time in every build.
export SOURCE_DATE_EPOCH=${SOURCE_DATE}
rpmkeys --import ${FEDORA_KEY}
rpm -U --quiet ${PACKAGES_DIR}/*.rpm >/tmp/rpm.log 2>&1 || { cat /tmp/rpm.log >&2; exit 1; }
rm -f /tmp/rpm.log
# SQLite's shared memory beside rpm's database differs in every build. Emptied
# and not deleted: without the file only root could read the database.
[ ! -s /usr/lib/sysimage/rpm/rpmdb.sqlite-wal ] || { echo "rpm's database has a journal left" >&2; exit 1; }
: >/usr/lib/sysimage/rpm/rpmdb.sqlite-shm`;

const DEBS = [
  "sudo", "curl", "wget", "ca-certificates", "procps", "iproute2", "xz-utils", "zstd", "unzip", "less", "libatomic1", "dbus-daemon",
  "systemd", "systemd-sysv", "kmod",
];

export const DISTROS: Record<Distro, DistroInfo> = {
  debian: { name: "Debian 13", packages: DEBS, install: DPKG, mask: [] },
  ubuntu: { name: "Ubuntu 26.04", packages: DEBS, install: DPKG, mask: [] },
  fedora: {
    name: "Fedora 45",
    packages: [
      "sudo", "curl", "wget", "ca-certificates", "procps-ng", "iproute", "xz", "zstd", "unzip", "less", "libatomic", "systemd", "kmod",
      "util-linux", "perl-interpreter", "findutils", "diffutils", "hostname", "which", "tar", "gzip", "dnf5-plugins",
      // As on a Fedora desktop or server. Without them Docker's packages
      // bring the old iptables, whose tables the kernel does not have, and
      // compile SELinux's policy, which takes minutes.
      "iptables-nft", "container-selinux",
    ],
    install: RPM,
    // Started by any look-up of a user: noise in every report.
    mask: ["systemd-userdbd.service", "systemd-userdbd.socket"],
  },
};
export const DISTRO_IDS = Object.keys(DISTROS) as Distro[];
export const isDistro = (s: unknown): s is Distro => typeof s === "string" && Object.hasOwn(DISTROS, s);
