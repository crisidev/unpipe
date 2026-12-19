// The file diff's pieces that run on the host.
import assert from "node:assert/strict";
import { test } from "node:test";
import { lowerInput, parseLower } from "../src/fsdiff.ts";

test("lower lookups: one find over each path under each layer, the first layer wins", () => {
  const paths = ["/etc/passwd", "/usr/bin/a\tb", "/new", "/etc/x\ny"];
  const input = lowerInput(paths).split("\0").filter(Boolean);
  assert.equal(input.length, paths.length * 2);
  assert.ok(input.every((p) => p.startsWith("/run/kw-lower/kw/")));
  const out = [
    "/run/kw-lower/kw/layer/etc/passwd\t20\t1.5",
    "/run/kw-lower/kw/distro/etc/passwd\t10\t1.0",
    "/run/kw-lower/kw/layer/usr/bin/a\tb\t7\t2.25",
    "/run/kw-lower/kw/distro/etc/x\ny\t3\t4.0",
    "",
  ].join("\0");
  assert.deepEqual(parseLower(paths, out), [
    { size: 10, mtime: "1.0" },
    { size: 7, mtime: "2.25" },
    null,
    { size: 3, mtime: "4.0" },
  ]);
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
