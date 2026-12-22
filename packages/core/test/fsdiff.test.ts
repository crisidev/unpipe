// The file diff's pieces that run on the host.
import assert from "node:assert/strict";
import { test } from "node:test";
import { type Entry, lowerInput, parseLower } from "../src/fsdiff.ts";

test("lower lookups: one find over each path under each layer, the first layer wins", () => {
  const paths = ["/etc/passwd", "/usr/bin/a\tb", "/new", "/etc/x\ny"];
  const input = lowerInput(paths).split("\0").filter(Boolean);
  assert.equal(input.length, paths.length * 2);
  assert.ok(input.every((p) => p.startsWith("/run/kw-lower/kw/")));
  const out = [
    "/run/kw-lower/kw/layer/etc/passwd\t20\t1.5\t644\t0\tf",
    "",
    "/run/kw-lower/kw/distro/etc/passwd\t10\t1.0\t644\t0\tf",
    "",
    "/run/kw-lower/kw/layer/usr/bin/a\tb\t7\t2.25\t777\t0\tl",
    "/usr/bin/real",
    "/run/kw-lower/kw/distro/etc/x\ny\t3\t4.0\t600\t1000\tf",
    "",
    "",
  ].join("\0");
  assert.deepEqual(parseLower(paths, out), [
    { src: "/run/kw-lower/kw/distro/etc/passwd", size: 10, mtime: "1.0", mode: "644", uid: 0, type: "f", link: "" },
    { src: "/run/kw-lower/kw/layer/usr/bin/a\tb", size: 7, mtime: "2.25", mode: "777", uid: 0, type: "l", link: "/usr/bin/real" },
    null,
    { src: "/run/kw-lower/kw/distro/etc/x\ny", size: 3, mtime: "4.0", mode: "600", uid: 1000, type: "f", link: "" },
  ]);
});

test("a copy-up that swapped what stands at a path is new content, whatever its size and mtime", async () => {
  const { diffListings } = await import("../src/fsdiff.ts");
  const entry = (path: string, type: string, mode: string, link?: string) =>
    [path, { path, type, mode, size: 9, mtime: "5.0", uid: 0, link, upper: true, src: `/data/u${path}`, trusted: true }] as const;
  const lower = (type: string, mode: string, link = "") => ({ src: "/l", size: 9, mtime: "5.0", mode, uid: 0, type, link });
  const want: Record<string, ReturnType<typeof lower>> = {
    "/usr/bin/sh": lower("l", "777", "dash"), // a link pointed elsewhere
    "/etc/cron.d": lower("f", "644"), // a file made a directory
    "/usr/sbin/x": lower("l", "777", "y"), // a link made a file of the same size and mtime
    "/usr/lib": lower("d", "755"), // a directory only copied up
  };
  const after = new Map([entry("/usr/bin/sh", "l", "777", "/tmp/evil"), entry("/etc/cron.d", "d", "755"), entry("/usr/sbin/x", "f", "777"), entry("/usr/lib", "d", "755")]);
  const diff = await diffListings(new Map(), after, async (paths) => paths.map((p) => want[p] ?? null));
  assert.deepEqual(diff.modified.map((c) => [c.path, c.content]).sort(), [["/etc/cron.d", true], ["/usr/bin/sh", true], ["/usr/sbin/x", true]]);
  assert.equal(diff.created.length, 0);
});

test("a unit's journal: the service's own error lines, not systemd's about it", async () => {
  const { pickLogLines } = await import("../src/guest.ts");
  const journal = [
    "Starting k3s.service - Lightweight Kubernetes...",
    'time="x" level=info msg="Starting k3s v1.37.4+k3s1"',
    'time="x" level=fatal msg="Error: failed to find cpuset cgroup (v2)"',
    "k3s.service: Main process exited, code=exited, status=1/FAILURE",
    "k3s.service: Failed with result 'exit-code'.",
    "Failed to start k3s.service - Lightweight Kubernetes.",
  ].join("\n");
  assert.deepEqual(pickLogLines(journal), ['time="x" level=fatal msg="Error: failed to find cpuset cgroup (v2)"']);
  assert.deepEqual(pickLogLines("Failed to start x.service - X.\n"), ["Failed to start x.service - X."]);
});

test("a directory of the image deleted whole and made again: what it had is deleted, though no whiteout says so", async () => {
  const { hiddenDeletions, markOpaque, newlyOpaque } = await import("../src/fsdiff.ts");
  const entry = (path: string, type: string): [string, Entry] => [path, { path, type, mode: "755", size: 0, mtime: "1.0", uid: 0, upper: true, src: `/data/u${path}`, trusted: true }];
  // The base already hid /var/old; the run made /etc/logrotate.d opaque, and wrote a new apt there.
  const before = new Map([entry("/var/old", "d"), entry("/etc/logrotate.d/gone", "c")]);
  assert.equal(markOpaque(before, "D\tvar/old\0E\0"), true);
  const after = new Map([entry("/var/old", "d"), entry("/etc", "d"), entry("/etc/logrotate.d", "d"), entry("/etc/logrotate.d/apt", "f")]);
  assert.equal(markOpaque(after, "D\tvar/old\0D\tetc/logrotate.d\0D\tetc/nope\0E\0"), true);
  assert.equal(after.get("/etc")?.opaque, undefined);
  assert.deepEqual(newlyOpaque(before, after), ["/etc/logrotate.d"]);
  const L = "/run/kw-lower/kw/layer", D = "/run/kw-lower/kw/distro";
  const under = [
    `${D}\tf\t${D}/etc/logrotate.d/dpkg`, // deleted
    `${D}\tf\t${D}/etc/logrotate.d/apt`, // there again
    `${D}\td\t${D}/etc/logrotate.d/sub`, // deleted, and what it held
    `${D}\tf\t${D}/etc/logrotate.d/sub/x\ty`,
    `${D}\tf\t${D}/etc/logrotate.d/hidden`, // the image's own layer deleted it
    `${L}\tc\t${L}/etc/logrotate.d/hidden`,
    `${D}\tf\t${D}/etc/logrotate.d/gone`, // the base had deleted it
    `${L}\tf\t/elsewhere/x`, // not under its layer: ignored
    "",
  ].join("\0");
  assert.deepEqual(hiddenDeletions(before, after, under).sort(), ["/etc/logrotate.d/dpkg", "/etc/logrotate.d/sub", "/etc/logrotate.d/sub/x\ty"]);
  // A check that did not finish says so.
  assert.equal(markOpaque(new Map(), "D\tetc\0"), false);
  // A directory named like the end record is a directory, and the end is only the end when last.
  assert.equal(markOpaque(new Map(), "D\tE\0"), false);
  assert.equal(markOpaque(new Map(), "E\0D\tetc\0"), false);
});
