// Changed paths that mean something by where they are: persistence, access,
// the loader, package sources, /etc. Each changed path counts once, for the
// first rule that matches it (so system.config is /etc less the rest).
import type { Detector, Severity } from "./types.ts";

const RULES: { id: string; severity: Severity; title: string; explain: string; test: RegExp }[] = [
  { id: "persistence.cron", severity: "warn", title: "adds a scheduled job (cron)", explain: "A cron job runs on a schedule, long after the install is over. Installers rarely need one; malware uses it to come back after a reboot or a cleanup.", test: /^\/(etc\/cron|var\/spool\/cron|etc\/anacrontab)/ },
  {
    id: "persistence.systemd",
    severity: "warn",
    title: "adds or changes a systemd unit",
    explain: "A systemd unit starts a program at boot or on demand. Expected when the script installs a service; worth reading when it does not say it does.",
    test: /^\/(etc|lib|usr\/lib)\/systemd\/(system|user)\/|^\/home\/[^/]+\/\.config\/systemd\//,
  },
  { id: "persistence.init", severity: "warn", title: "changes boot scripts", explain: "Boot scripts run as root on every start. Packages add them for their services; anything else here survives reboots unnoticed.", test: /^\/etc\/(init\.d|rc\.local|rc\d\.d)/ },
  {
    id: "persistence.shellrc",
    severity: "warn",
    title: "changes shell startup files",
    explain: "Shell startup files run in every new terminal. A line added here runs as you, each time you open a shell: a common way to stay on a machine.",
    test: /^\/(home\/[^/]+|root)\/\.(bashrc|bash_profile|bash_login|profile|zshrc|zshenv|zprofile|config\/fish\/config\.fish)$|^\/(home\/[^/]+|root)\/\.bashrc\.d\/|^\/etc\/(profile|profile\.d\/|bash\.bashrc|bashrc$|zsh\/|z(shrc|shenv|profile|login)$|environment$)/,
  },
  { id: "access.ssh", severity: "warn", title: "changes SSH keys or config", explain: "SSH keys and config decide who can log in and how. An added key lets someone in without a password.", test: /^\/(home\/[^/]+|root)\/\.ssh\/|^\/etc\/ssh\// },
  { id: "access.sudoers", severity: "warn", title: "changes sudo rules", explain: "sudo rules decide who can become root. A new rule can give root to a user or a program without a password.", test: /^\/etc\/sudoers/ },
  { id: "access.accounts", severity: "warn", title: "changes user accounts", explain: "The account files list users, groups and password hashes. Package installs add system users; a new login user or a changed password is something else.", test: /^\/etc\/(passwd|shadow|group|gshadow)$/ },
  { id: "loader.preload", severity: "warn", title: "changes the dynamic loader's preload list", explain: "Every program loads the libraries listed in /etc/ld.so.preload before its own. It is how rootkits hide files and processes system-wide.", test: /^\/etc\/ld\.so\.preload$/ },
  {
    id: "packages.sources",
    severity: "notice",
    title: "adds a package source or signing key",
    explain: "A new package source or signing key lets its owner ship updates to this machine from now on, installed as root by the package manager.",
    test: /^\/etc\/apt\/(sources\.list|trusted\.gpg|keyrings\/|preferences)|^\/usr\/share\/keyrings\/|^\/(etc\/yum\.repos\.d|usr\/share\/dnf5\/repos\.d|(etc|usr\/share)\/pki\/rpm-gpg)\//,
  },
  { id: "system.config", severity: "info", title: "changes system configuration in /etc", explain: "Configuration under /etc that matched no more specific rule. Usually the packages the script installed; listed so nothing in /etc goes unseen.", test: /^\/etc\// },
];

/** The rule a path counts for. */
export const pathRule = (path: string) => RULES.find((x) => x.test.test(path))?.id;

// A folder made a link brings in files from elsewhere, and their own paths say
// nothing: such a link counts as what it stands for, itself or a folder below.
const BELOW = ["/", "/system/", "/systemd/user/", "/fish/config.fish"];
const linkRule = (path: string) => {
  const own = pathRule(path);
  return own && own !== "system.config" ? own : (BELOW.map((b) => pathRule(path + b)).find((id) => id && id !== "system.config") ?? own);
};

export const pathDetectors: Detector[] = RULES.map(({ id, severity, title, explain }) => ({
  id,
  severity,
  title,
  explain,
  detect: (ctx) => {
    const links = new Set([...ctx.created, ...ctx.modified].filter((c) => c.type === "l").map((c) => c.path));
    return ctx.changed.filter((p) => (links.has(p) ? linkRule(p) : pathRule(p)) === id).map((path) => ({ text: path, path }));
  },
}));
