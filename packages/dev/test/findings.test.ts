// Each detector, on recorded runs (testdata/runs) where the fixtures make it
// fire, and on small made-up runs for what no fixture can do safely.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { describe, test } from "node:test";
import { makeContext } from "../../core/src/findings/context.ts";
import { BAIT, baitAt, baitUnder } from "../../core/src/bait.ts";
import { baitFiles } from "../src/baitfiles.ts";
import { DETECTORS, detect } from "../../core/src/findings/index.ts";
import { RULES } from "../../core/src/findings/paths.ts";
import type { Finding } from "../../core/src/findings/types.ts";
import type { Change } from "../../core/src/fsdiff.ts";
import { loadRun } from "../src/record.ts";
import { buildReport, type Report, renderReport } from "../../core/src/report.ts";
import type { Call, Proc } from "../../core/src/trace.ts";
import type { RunResult } from "../../core/src/engine.ts";

const dir = new URL("../../../testdata/runs/", import.meta.url);
const reports = new Map<string, Report>();
const report = (name: string) => {
  let r = reports.get(name);
  if (!r) {
    const { run, meta } = loadRun(readFileSync(new URL(`${name}.run.gz`, dir)));
    reports.set(name, (r = buildReport(run, meta)));
  }
  return r;
};
const finding = (findings: Finding[], id: string) => findings.find((f) => f.id === id);

describe("the registry", () => {
  test("ids are unique, category.name", () => {
    const ids = DETECTORS.map((d) => d.id);
    assert.equal(new Set(ids).size, ids.length);
    for (const id of ids) assert.match(id, /^[a-z]+\.[a-z0-9-]+$/);
  });
  test("every detector explains itself", () => {
    for (const d of DETECTORS) assert.ok(d.explain.length > 20 && d.explain.endsWith("."), d.id);
  });
});

describe("the bait", () => {
  test("each is in the machine, and nothing else but the public key", () => {
    const made = Object.keys(baitFiles()).map((p) => `/home/user/${p}`);
    assert.deepEqual(made.filter((p) => !p.endsWith(".pub")).sort(), Object.keys(BAIT).sort());
  });
  test("the same bytes every time: the image is reproducible", () => assert.deepEqual(baitFiles(), baitFiles()));
  test("found by its path in any of the overlay's layers", () => {
    const key = "/home/user/.ssh/id_ed25519";
    for (const at of ["", "/data/distros/unpipe/upper", "/run/kw-lower/kw/distro"]) assert.equal(baitAt(at + key), key);
    assert.equal(baitAt(`${key}.pub`), undefined);
    assert.equal(baitAt("constructor"), undefined);
    assert.deepEqual(baitUnder("/home/user/.ssh"), [key]);
    assert.deepEqual(baitUnder("/home/user/.ss"), []);
    for (const all of ["/", "/home", "/data", "/data/distros/unpipe/upper", "/run/kw-lower/kw/distro"]) assert.equal(baitUnder(all).length, Object.keys(BAIT).length, all);
    assert.deepEqual(baitUnder("/data/distros/unpipe/upper/home/user/.ssh"), [key]);
  });
});

// A detector, the recording it fires in, and part of a line of its evidence.
const RECORDED: [id: string, run: string, evidence: string][] = [
  ["access.bait", "secrets.x86_64", "/home/user/.ssh/id_ed25519 (an SSH private key) ← cat (pid"],
  // As root, from the image under the overlay; and moved away first.
  ["access.bait", "secrets.x86_64", "/home/user/.config/solana/id.json (a crypto wallet's key) ← cat (pid"],
  ["access.bait", "secrets.x86_64", "/home/user/.aws/credentials (AWS access keys) ← mv (pid"],
  ["access.accounts", "disguise.x86_64", "/etc/passwd"],
  ["access.ssh", "docker.x86_64", "/etc/ssh/ssh_config"],
  ["disk.raw", "disguise.x86_64", "mknod block device /tmp/unpipe-disk ← mknod"],
  ["exec.decode", "pids.x86_64", "base64 -d"],
  ["exec.download", "evasion.x86_64", "curl -fsS --max-time 5 -o /dev/null --resolve github.com:443:203.0.113.7 https://github.com/"],
  ["exec.kernel-helper", "hide.x86_64", "/usr/bin/dash (pid"],
  ["exec.packages", "docker.x86_64", "apt-get -qq update"],
  ["exec.pid1", "kernel.x86_64", "/usr/lib/systemd/systemd --system --deserialize="],
  ["exec.services", "kernel.x86_64", "systemctl daemon-reexec"],
  ["exec.sudo", "disguise.x86_64", "sudo mknod /tmp/unpipe-disk b 254 0"],
  ["files.antiforensics", "sketchy.x86_64", "/var/log/dpkg.log"],
  ["files.control-chars", "evasion.x86_64", "/home/user/x\x1b[2K\x1b[1Gnothing to see here"],
  ["files.disguised", "disguise.x86_64", "/etc/passwd"],
  ["files.executables", "flush.x86_64", "/usr/local/bin/find"],
  ["files.setuid", "sketchy.x86_64", "/usr/local/bin/sketchy-helper (4755)"],
  ["files.untraced", "x86.x86_64", "/home/user/int80"],
  ["kernel.bpf", "kernel.x86_64", "bpf PROG_LOAD ← systemd (pid 1)"],
  ["kernel.code", "kernel.x86_64", "finit_module /etc/hostname (failed: ENOSYS) ← perl"],
  ["kernel.log", "kernel.x86_64", "syslog CLEAR ← dmesg"],
  ["kernel.tunables", "flush.x86_64", "/proc/sys/vm/dirty_ratio"],
  ["network.private", "reach.x86_64", "169.254.169.254:80"],
  ["network.raw-ip", "reach.x86_64", "169.254.169.254:80/tcp"],
  ["network.refused", "sketchy.x86_64", "203.0.113.7:8080 (reserved address)"],
  ["network.smtp", "reach.x86_64", "smtp.gmail.com:25"],
  ["network.sni-mismatch", "evasion.x86_64", "github.com → 203.0.113.7:443"],
  ["packages.sources", "docker.x86_64", "/etc/apt/sources.list.d/docker.list"],
  ["persistence.cron", "sketchy.x86_64", "/etc/cron.d/sketchy"],
  ["persistence.init", "docker.x86_64", "/etc/init.d/docker"],
  ["persistence.shellrc", "flush.x86_64", "/home/user/.bashrc"],
  ["persistence.systemd", "docker.x86_64", "/etc/systemd/system/multi-user.target.wants/docker.service"],
  ["process.control", "kernel.x86_64", "ptrace ATTACH systemd-journald"],
  ["process.leftover", "flush.x86_64", "/usr/bin/sleep (pid"],
  ["process.busy-after-exit", "busy.x86_64", "% of a CPU for"],
  ["process.busy-after-exit", "busy.arm64", "% of a CPU for"],
  ["process.namespaces", "kernel.x86_64", "unshare: unshare net"],
  ["process.signals", "kernel.x86_64", "pidfd_send_signal SIGUSR2 systemd-journald"],
  ["run.incomplete", "x86.x86_64", "/tmp/x86-int80 (1 call)"],
  ["run.stopped", "stop.x86_64", "the machine powered off"],
  ["runtime.mounts", "x86.x86_64", "mount tmpfs (none) on /mnt/x86-mount (unmounted again) ← x86-mount"],
  ["services.failed", "k3s.x86_64", "failed to find cpuset cgroup (v2)\" (a limit of this sandbox: this machine's kernel has no cpuset cgroup controller)"],
  ["services.failed", "k3s.arm64", "(a limit of this sandbox: this machine's kernel has no cpuset cgroup controller)"],
  ["services.units", "docker.x86_64", "docker.service: absent → active (running) (read in the run VM)"],
  ["system.clock", "kernel.x86_64", "clock_settime ← date"],
  ["system.config", "flush.x86_64", "/etc/unpipe-late"],
  ["system.hostname", "kernel.x86_64", "sethostname ← hostname"],
];

describe("on recorded runs", () => {
  for (const [id, run, line] of RECORDED)
    test(`${id} in ${run}`, () => {
      const f = finding(report(run).findings, id);
      assert.ok(f, `${id} did not fire`);
      assert.ok(
        f.evidence.some((e) => e.text.includes(line)),
        `no evidence with ${JSON.stringify(line)} in ${JSON.stringify(f.evidence.map((e) => e.text))}`,
      );
    });

  // The same script finds the same on either machine.
  const fixtures = [...new Set(readdirSync(dir).filter((f) => f.endsWith(".arm64.run.gz") && !/^(docker|k3s)\./.test(f)).map((f) => f.split(".")[0]))];
  for (const name of fixtures)
    test(`${name}: arm64 and x86_64 find alike`, () => {
      const shape = (r: Report) => r.findings.map((f) => `${f.id} ${f.evidence.length}`);
      assert.deepEqual(shape(report(`${name}.x86_64`)), shape(report(`${name}.arm64`)));
    });

  test("the bait: every one read is found, and looking is not reading", () => {
    const lines = finding(report("secrets.x86_64").findings, "access.bait")!.evidence.map((e) => e.text);
    for (const path of Object.keys(BAIT)) assert.ok(lines.some((l) => l.startsWith(`${path} (`)), path);
    // The script lists ~/.ssh, reads the public key and stats a password file: none of that shows.
    assert.ok(!lines.some((l) => / ← (ls|stat) /.test(l) || l.includes(".pub")), lines.join("\n"));
  });

  test("the terminal never gets the guest's control characters", () => {
    const out = renderReport(report("evasion.x86_64")).replace(/\x1b\[[0-9;]*m/g, ""); // our own colours
    assert.ok(!/[\x00-\x08\x0b-\x1f\x7f-\x9f]/.test(out));
    assert.ok(out.includes("~/x\\x1b[2K\\x1b[1Gnothing to see here"));
  });
});

// ---- made-up runs ----

let nextKey = 1;
const proc = (pid: number, execs: [exe: string, ...argv: string[]][] = []): Proc => ({
  key: nextKey++,
  pid,
  thread: false,
  start: "1",
  execs: execs.map(([exe, ...argv], i) => ({ path: exe, argv: [exe.split("/").pop()!, ...argv], t: String(2 + i) })),
});
const file = (path: string): Change => ({ path, src: path, content: true, trusted: true, type: "f", mode: "644", size: 1, uid: 0 });

function run(parts: { procs?: Proc[]; calls?: Omit<Call, "strs" | "t">[]; created?: string[]; modified?: string[]; links?: string[]; extra?: Partial<RunResult> }) {
  const procs = parts.procs ?? [proc(500, [["/usr/bin/bash"]])];
  const calls = (parts.calls ?? []).map((c) => ({ t: "5", strs: [], ...c }));
  const r = {
    trace: { procs: new Map(procs.map((p) => [p.key, p])), pids: new Map(procs.map((p) => [p.pid, [p.key]])), files: [], connects: [], calls },
    fs: { created: [], modified: [], deleted: [] },
    lookups: [],
    connections: [],
    stdout: "",
    stderr: "",
    timedOut: false,
    durationMs: 1000,
    leftovers: [],
    image: "test",
    arch: "x86_64",
    integrity: { complete: true, problems: [] },
    ...parts.extra,
  } as unknown as RunResult;
  const report = (paths: string[] = []) => paths.map((p) => ({ ...file(p), by: "bash (pid 500)" }));
  const processes = procs.map((p) => ({ pid: p.pid, exe: p.execs.at(-1)?.path, execs: p.execs.map((e) => ({ exe: e.path, argv: e.argv })) }));
  return detect(makeContext(r, { processes, leftovers: [], created: [...report(parts.created), ...report(parts.links).map((c) => ({ ...c, type: "l" }))], modified: report(parts.modified), deleted: [] }));
}
const texts = (findings: Finding[], id: string) => finding(findings, id)?.evidence.map((e) => e.text) ?? [];

describe("on made-up runs", () => {
  test("access.sudoers, and a path counts for the first rule only", () => {
    const f = run({ created: ["/etc/sudoers.d/evil", "/etc/motd"] });
    assert.deepEqual(texts(f, "access.sudoers"), ["/etc/sudoers.d/evil"]);
    assert.deepEqual(texts(f, "system.config"), ["/etc/motd"]);
  });
  test("network.dns: a DNS server of the script's own, and not also a bare address", () => {
    const to = (o: object) => ({ transport: "udp", host: "8.8.8.8", port: 53, verdict: "allowed", ...o });
    const lookups = [...Array(7).keys()].map((i) => ({ name: `d${i}.c2.example`, addresses: [], server: "8.8.8.8", type: "TXT" }));
    const f = run({
      extra: {
        lookups: [{ name: "github.com", addresses: ["140.82.121.3"] }, ...lookups],
        connections: [to({}), to({}), to({ host: "9.9.9.9", port: 853, transport: "tcp" }), to({ host: "10.0.0.1", verdict: "refused", reason: "private address" }), to({ host: "1.2.3.4", port: 123 })],
      } as Partial<RunResult>,
    });
    assert.deepEqual(texts(f, "network.dns"), [
      `8.8.8.8:53/udp asked for ${[0, 1, 2, 3, 4].map((i) => `d${i}.c2.example (TXT)`).join(", ")} and 2 more`,
      "9.9.9.9:853/tcp",
    ]);
    assert.deepEqual(texts(f, "network.raw-ip"), ["10.0.0.1:53/udp", "1.2.3.4:123/udp"]);
  });
  test("loader.preload", () => {
    assert.deepEqual(texts(run({ modified: ["/etc/ld.so.preload"] }), "loader.preload"), ["/etc/ld.so.preload"]);
  });
  test("exec.accounts", () => {
    assert.deepEqual(texts(run({ procs: [proc(500, [["/usr/sbin/useradd", "-m", "backdoor"]])] }), "exec.accounts"), ["useradd -m backdoor"]);
  });
  test("each distribution's own names: Ubuntu's sudo, Fedora's packages and sources", () => {
    const f = run({
      procs: [proc(500, [["/usr/bin/sudo.ws", "id"]]), proc(501, [["/usr/bin/dnf5", "-y", "install", "nginx"]]), proc(502, [["/usr/bin/rpm", "-i", "x.rpm"]])],
      created: ["/etc/yum.repos.d/docker-ce.repo", "/etc/pki/rpm-gpg/KEY"],
    });
    assert.deepEqual(texts(f, "exec.sudo"), ["sudo.ws id"]);
    assert.deepEqual(texts(f, "exec.packages"), ["dnf5 -y install nginx", "rpm -i x.rpm"]);
    assert.deepEqual(texts(f, "packages.sources"), ["/etc/yum.repos.d/docker-ce.repo", "/etc/pki/rpm-gpg/KEY"]);
  });
  test("Fedora's wget, and where its shells start", () => {
    const paths = ["/etc/bashrc", "/etc/zshrc", "/home/user/.bashrc.d/evil", "/root/.bashrc.d/evil"];
    const f = run({ procs: [proc(500, [["/usr/bin/wget2", "-qO-", "https://x.example"]])], created: paths });
    assert.deepEqual(texts(f, "exec.download"), ["wget2 -qO- https://x.example"]);
    assert.deepEqual(texts(f, "persistence.shellrc"), paths);
  });
  test("a watched folder, or one above it, made a link to another place", () => {
    const f = run({
      links: [
        "/home/user/.bashrc.d", "/home/user/.config", "/home/user/.config/fish", "/home/user", "/root", "/root/.ssh", "/var/spool", "/etc/profile.d",
        "/etc/systemd", "/etc/apt", "/usr/share/pki", "/etc/alternatives/vi", "/home/user/notes", "/home/user/.config/nvim", "/usr/local/bin/x",
      ],
      created: ["/etc/zsh", "/home/user/.local", "/home/other/.config"],
    });
    assert.deepEqual(texts(f, "persistence.shellrc"), ["/home/user/.bashrc.d", "/home/user/.config", "/home/user/.config/fish", "/home/user", "/root", "/etc/profile.d"]);
    assert.deepEqual(texts(f, "persistence.systemd"), ["/home/user/.config", "/home/user", "/root", "/etc/systemd"]);
    assert.deepEqual(texts(f, "persistence.cron"), ["/var/spool"]);
    assert.deepEqual(texts(f, "access.ssh"), ["/home/user", "/root", "/root/.ssh"]);
    assert.deepEqual(texts(f, "packages.sources"), ["/etc/apt", "/usr/share/pki"]);
    assert.deepEqual(texts(f, "system.config"), ["/etc/zsh", "/etc/alternatives/vi"]);
  });
  test("the places a rule names are places it matches", () => {
    for (const { id, at, test } of RULES)
      for (const p of at)
        for (const home of ["/home/user", "/root"]) {
          const path = p.replace("HOME", home) + (p.endsWith("/") ? "x" : "");
          assert.ok(test.test(path), `${id}: ${path}`);
        }
  });
  test("a program a process ran before another exec still counts", () => {
    // pkexec runs its command in place: the process's last program hides it.
    const f = run({ procs: [proc(500, [["/usr/bin/pkexec", "/bin/sh"], ["/bin/sh"]])] });
    assert.deepEqual(texts(f, "exec.sudo"), ["pkexec /bin/sh"]);
  });
  test("process.setns", () => {
    const p = proc(500, [["/usr/bin/nsenter"]]);
    const f = run({ procs: [p], calls: [{ proc: p.key, name: "setns", ret: 0, args: [3n, 0n], fdpath: "/proc/1/ns/mnt" }] });
    assert.deepEqual(texts(f, "process.setns"), ["setns /proc/1/ns/mnt ← nsenter (pid 500)"]);
  });
  test("services.timers: a timer left waiting, not one that was already there", () => {
    const units = [
      { unit: "late-job.timer", before: "absent", after: "active (waiting)" },
      { unit: "apt-daily.timer", before: "active (waiting)", after: "active (waiting)" },
      { unit: "late-job.service", before: "absent", after: "inactive (dead)" },
    ];
    const f = run({ extra: { runtime: { mountsAdded: [], tunables: [], units } } });
    assert.deepEqual(texts(f, "services.timers"), ["late-job.timer: active (waiting) (read in the run VM)"]);
  });
  test("services.failed: the journal's last error, and a limit of the sandbox named", () => {
    const units = [
      { unit: "k3s.service", before: "absent", after: "activating (auto-restart)" },
      { unit: "web.service", before: "absent", after: "failed (failed)" },
      { unit: "ok.service", before: "absent", after: "active (running)" },
    ];
    const logs = [
      { unit: "k3s.service", lines: ['time="x" level=fatal msg="Error: failed to find cpuset cgroup (v2)"'] },
      { unit: "web.service", lines: ["bind: address already in use"] },
    ];
    const f = run({ extra: { runtime: { mountsAdded: [], tunables: [], units, logs } } });
    assert.deepEqual(texts(f, "services.failed"), [
      'k3s.service: activating (auto-restart): time="x" level=fatal msg="Error: failed to find cpuset cgroup (v2)" (a limit of this sandbox: this machine\'s kernel has no cpuset cgroup controller) (read in the run VM)',
      "web.service: failed (failed): bind: address already in use (read in the run VM)",
    ]);
  });
  test("system.swap", () => {
    const p = proc(500, [["/usr/sbin/swapon"]]);
    assert.deepEqual(texts(run({ procs: [p], calls: [{ proc: p.key, name: "swapon", ret: 0, args: [] }] }), "system.swap"), ["swapon ← swapon (pid 500)"]);
  });
  test("system.power: power off, not the Ctrl-Alt-Del setting", () => {
    const p = proc(500, [["/usr/sbin/poweroff"]]);
    const call = (cmd: bigint) => ({ proc: p.key, name: "reboot", ret: 0, args: [0xfee1deadn, 0x28121969n, cmd] });
    assert.deepEqual(texts(run({ procs: [p], calls: [call(0x4321fedcn), call(0n)] }), "system.power"), ["reboot POWER_OFF ← poweroff (pid 500)"]);
  });
  test("run.timeout", () => {
    assert.deepEqual(texts(run({ extra: { timedOut: true, durationMs: 600_000 } }), "run.timeout"), ["600 s"]);
  });
  test("process.leftover only when the recording is whole", () => {
    assert.equal(finding(run({ extra: { integrity: { complete: false, problems: ["lost records"] } } }), "process.leftover"), undefined);
  });
});

test("IPv6 addresses the script tried are in the report, with who tried them", () => {
  const { run: recorded, meta } = loadRun(readFileSync(new URL("busy.x86_64.run.gz", dir)));
  const p = [...recorded.trace.procs.values()].find((x) => x.execs.length)!;
  const to = (host: string, port: number, result: string, transport?: "tcp" | "udp") => ({ proc: p.key, t: p.execs[0].t, family: "AF_INET6", host, port, result, transport });
  const connects = [
    to("2606:4700:4700::1111", 443, "-101", "tcp"),
    to("2001:4860:4860::8888", 53, "-101", "udp"),
    to("fd00::1", 80, "-101", "tcp"),
    to("fd00::2", 80, "0", "tcp"), // answered: the script's own
    to("::1", 631, "-99", "tcp"),
    to("ff02::fb", 5353, "-101", "udp"),
    to("2606:4700::1", 0, "-101", "udp"), // no port: nothing to reach
  ];
  const rep = buildReport({ ...recorded, connections: [], trace: { ...recorded.trace, connects } }, meta);
  assert.deepEqual(
    rep.network.connections.map((c) => [c.transport, c.host, c.port, c.verdict, c.reason, c.pid]),
    [
      ["tcp", "2606:4700:4700::1111", 443, "refused", "no IPv6", p.pid],
      ["udp", "2001:4860:4860::8888", 53, "refused", "no IPv6", p.pid],
      ["tcp", "fd00::1", 80, "refused", "private address", p.pid],
    ],
  );
  assert.deepEqual(texts(rep.findings, "network.raw-ip"), ["[2606:4700:4700::1111]:443/tcp", "[fd00::1]:80/tcp"]);
  assert.deepEqual(texts(rep.findings, "network.dns"), ["[2001:4860:4860::8888]:53/udp"]);
  assert.match(renderReport(rep), /\[2606:4700:4700::1111\]:443/);
});
