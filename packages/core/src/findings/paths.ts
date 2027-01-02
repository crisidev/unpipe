// Changed paths that mean something by where they are: persistence, access,
// the loader, package sources, /etc. Each changed path counts once, for the
// first rule that matches it (so system.config is /etc less the rest); a link
// can count for more (linkRules).
import type { Detector, Severity } from "./types.ts";

/** What a rule's paths are, and where they are: HOME is every home, a folder ends in a slash (for links, below). */
interface Rule {
  id: string;
  severity: Severity;
  title: string;
  explain: string;
  test: RegExp;
  at: string[];
}

export const RULES: Rule[] = [
  { id: "persistence.cron", severity: "warn", title: "adds a scheduled job (cron)", explain: "A cron job runs on a schedule, long after the install is over. Installers rarely need one; malware uses it to come back after a reboot or a cleanup.", test: /^\/(etc\/cron|var\/spool\/cron|etc\/anacrontab)/, at: ["/etc/cron.d/", "/etc/crontab", "/etc/anacrontab", "/var/spool/cron/"] },
  {
    id: "persistence.systemd",
    severity: "warn",
    title: "adds or changes a systemd unit",
    explain: "A systemd unit starts a program at boot or on demand. Expected when the script installs a service; worth reading when it does not say it does.",
    test: /^\/(etc|lib|usr\/lib)\/systemd\/(system|user)\/|^\/(home\/[^/]+|root)\/\.config\/systemd\//,
    at: ["/etc/systemd/system/", "/etc/systemd/user/", "/lib/systemd/system/", "/usr/lib/systemd/system/", "/usr/lib/systemd/user/", "HOME/.config/systemd/"],
  },
  { id: "persistence.init", severity: "warn", title: "changes boot scripts", explain: "Boot scripts run as root on every start. Packages add them for their services; anything else here survives reboots unnoticed.", test: /^\/etc\/(init\.d|rc\.local|rc\d\.d)/, at: ["/etc/init.d/", "/etc/rc.local"] },
  {
    id: "persistence.shellrc",
    severity: "warn",
    title: "changes shell startup files",
    explain: "Shell startup files run in every new terminal. A line added here runs as you, each time you open a shell: a common way to stay on a machine.",
    test: /^\/(home\/[^/]+|root)\/\.(bashrc|bash_profile|bash_login|profile|zshrc|zshenv|zprofile|config\/fish\/config\.fish)$|^\/(home\/[^/]+|root)\/\.bashrc\.d\/|^\/etc\/(profile|profile\.d\/|bash\.bashrc|bashrc$|zsh\/|z(shrc|shenv|profile|login)$|environment$)/,
    at: ["HOME/.bashrc", "HOME/.bashrc.d/", "HOME/.config/fish/config.fish", "/etc/profile.d/", "/etc/zsh/"],
  },
  { id: "access.ssh", severity: "warn", title: "changes SSH keys or config", explain: "SSH keys and config decide who can log in and how. An added key lets someone in without a password.", test: /^\/(home\/[^/]+|root)\/\.ssh\/|^\/etc\/ssh\//, at: ["HOME/.ssh/", "/etc/ssh/"] },
  { id: "access.sudoers", severity: "warn", title: "changes sudo rules", explain: "sudo rules decide who can become root. A new rule can give root to a user or a program without a password.", test: /^\/etc\/sudoers/, at: ["/etc/sudoers.d/"] },
  { id: "access.accounts", severity: "warn", title: "changes user accounts", explain: "The account files list users, groups and password hashes. Package installs add system users; a new login user or a changed password is something else.", test: /^\/etc\/(passwd|shadow|group|gshadow)$/, at: ["/etc/passwd"] },
  { id: "loader.preload", severity: "warn", title: "changes the dynamic loader's preload list", explain: "Every program loads the libraries listed in /etc/ld.so.preload before its own. It is how rootkits hide files and processes system-wide.", test: /^\/etc\/ld\.so\.preload$/, at: ["/etc/ld.so.preload"] },
  {
    id: "packages.sources",
    severity: "notice",
    title: "adds a package source or signing key",
    explain: "A new package source or signing key lets its owner ship updates to this machine from now on, installed as root by the package manager.",
    test: /^\/etc\/apt\/(sources\.list|trusted\.gpg|keyrings\/|preferences)|^\/usr\/share\/keyrings\/|^\/(etc\/yum\.repos\.d|usr\/share\/dnf5\/repos\.d|(etc|usr\/share)\/pki\/rpm-gpg)\//,
    at: ["/etc/apt/sources.list.d/", "/etc/apt/keyrings/", "/usr/share/keyrings/", "/etc/yum.repos.d/", "/usr/share/dnf5/repos.d/", "/etc/pki/rpm-gpg/", "/usr/share/pki/rpm-gpg/"],
  },
  { id: "system.config", severity: "info", title: "changes system configuration in /etc", explain: "Configuration under /etc that matched no more specific rule. Usually the packages the script installed; listed so nothing in /etc goes unseen.", test: /^\/etc\//, at: [] },
];

/** The rule a path counts for. */
export const pathRule = (path: string) => RULES.find((x) => x.test.test(path))?.id;

// A folder made a link brings in files from elsewhere, and their own paths say
// nothing: such a link counts for every rule that watches the place it stands
// for, or one below it (~/.config is systemd's and fish's).
const HOMES = ["/home/*", "/root"];
const WATCHED = RULES.flatMap(({ id, at }) => at.flatMap((p) => (p.startsWith("HOME/") ? HOMES.map((h) => h + p.slice(4)) : [p])).map((p) => ({ id, parts: p.split("/").filter(Boolean) })));
const linkRules = (path: string): string[] => {
  const link = path.split("/").filter(Boolean);
  const over = WATCHED.filter(({ parts }) => link.length <= parts.length && link.every((x, i) => parts[i] === "*" || parts[i] === x)).map(({ id }) => id);
  const own = pathRule(path);
  return own && (own !== "system.config" || !over.length) ? [own, ...over] : over;
};

export const pathDetectors: Detector[] = RULES.map(({ id, severity, title, explain }) => ({
  id,
  severity,
  title,
  explain,
  detect: (ctx) => {
    const links = new Set([...ctx.created, ...ctx.modified].filter((c) => c.type === "l").map((c) => c.path));
    return ctx.changed.filter((p) => (links.has(p) ? linkRules(p).includes(id) : pathRule(p) === id)).map((path) => ({ text: path, path }));
  },
}));
