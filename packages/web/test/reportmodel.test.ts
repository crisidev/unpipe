// The report as the page reads it (src/reportmodel.ts): the tree of
// programs, what a finding's evidence is about, and the links' addresses.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import type { Report } from "../../core/src/report.ts";
import { at, buildModel, closedAtFirst, lasted, parseHash, pidOfActor, programTree, targetHash, targetKey, userName, visibleRows, type Target } from "../src/reportmodel.ts";

const golden = (name: string) => JSON.parse(readFileSync(new URL(`../../../testdata/runs/${name}.report.json`, import.meta.url), "utf8")) as Report;

test("times and users", () => {
  assert.equal(at(0), "+0.00s");
  assert.equal(at(1254), "+1.25s");
  assert.equal(at(61_200), "+61.2s");
  assert.equal(at(725_000), "+12m05");
  assert.equal(at(undefined), "");
  assert.equal(at("12"), "");
  assert.equal(lasted(12), "12ms");
  assert.equal(lasted(1500), "1.50s");
  assert.equal(lasted(undefined), "");
  assert.equal(userName(0, "user"), "root");
  assert.equal(userName(1000, "user"), "user");
  assert.equal(userName(33, "user"), "uid 33");
  assert.equal(userName(undefined, "user"), "");
});

test("links have addresses, and only those", () => {
  const targets: Target[] = [
    { kind: "tab", tab: "files" },
    { kind: "finding", id: "persistence.cron" },
    { kind: "program", i: 12 },
    { kind: "file", path: "/etc/cron.d/x y#z%" },
    { kind: "conn", key: "example.com:443" },
  ];
  for (const t of targets) assert.deepEqual(parseHash(targetHash(t)), t);
  assert.equal(targetHash(targets[3]), "#file=%2Fetc%2Fcron.d%2Fx%20y%23z%25");
  // The page's own fragments, and nonsense, are not links.
  for (const h of ["", "#", "#s=H4sIAAAA", "#p=1234&t=abc", "#program=-1", "#program=1e3", "#file=%E0%A4%A", "#tabs"]) assert.equal(parseHash(h), undefined, h);
  assert.equal(pidOfActor("dash (pid 312)"), 312);
  assert.equal(pidOfActor("systemd, for systemctl enable (pid 9)"), 9);
  assert.equal(pidOfActor("dash"), undefined);
  assert.equal(pidOfActor(undefined), undefined);
});

test("the tree of programs: who started what", () => {
  const rep = golden("sketchy.x86_64");
  const { nodes, roots } = programTree(rep);
  assert.equal(nodes.length, rep.processes.length);
  // The script's shell is first, at the top, at 0.
  assert.equal(roots[0], 0);
  assert.equal(nodes[0].start, 0);
  assert.match(nodes[0].commands[0], /^(sh|bash) -s/);
  // Every program is in the tree once, under an earlier one or at the top.
  const all = visibleRows(nodes, roots, new Set());
  assert.equal(all.length, nodes.length);
  assert.equal(new Set(all).size, nodes.length);
  for (const n of nodes) {
    if (n.parent !== undefined) assert.ok(n.parent < n.i && nodes[n.parent].children.includes(n.i));
    assert.equal(n.depth, n.parent === undefined ? 0 : nodes[n.parent].depth + 1);
  }
  assert.equal(nodes[0].size, 1 + all.filter((i) => { for (let a = nodes[i].parent; a !== undefined; a = nodes[a].parent) if (a === 0) return true; return false; }).length);
  // Closing the top hides what is under it.
  assert.deepEqual(visibleRows(nodes, roots, new Set([0])), roots);
  assert.equal(closedAtFirst(nodes).size, 0);
});

test("an older report (no parent, no times) still makes a tree, by ppid", () => {
  const rep = golden("sketchy.x86_64");
  const old = structuredClone(rep);
  for (const p of old.processes) {
    delete p.parent; delete p.start; delete p.end;
    for (const e of p.execs) { delete e.at; delete e.uid; }
  }
  const { nodes, roots } = programTree(old);
  assert.equal(roots[0], 0);
  assert.ok(nodes.some((n) => n.parent === 0));
  assert.equal(nodes[0].start, undefined);
  assert.equal(nodes[0].uid, undefined);
  assert.equal(visibleRows(nodes, roots, new Set()).length, nodes.length);
});

test("a report that lies about parents makes no loop", () => {
  const rep = golden("sketchy.x86_64");
  const bad = structuredClone(rep);
  bad.processes[0].parent = 3;
  bad.processes[1].parent = 1;
  bad.processes[2].parent = 1e9;
  (bad.processes[3] as { parent: unknown }).parent = "0";
  const { nodes, roots } = programTree(bad);
  assert.equal(visibleRows(nodes, roots, new Set()).length, nodes.length);
});

test("a finding's evidence points at its program, file or connection, and back", () => {
  const rep = golden("sketchy.x86_64");
  const m = buildModel(rep);
  let programs = 0, files = 0;
  rep.findings.forEach((f, fi) => {
    for (const e of f.evidence)
      for (const t of m.targetsOf(e)) {
        if (t.kind === "program") { programs++; assert.equal(m.nodes[t.i].pid, e.pid); }
        if (t.kind === "file") { files++; assert.equal(t.path, e.path); }
        assert.ok(m.findingsOf.get(targetKey(t))!.includes(fi));
      }
  });
  assert.ok(programs > 0 && files > 0);
  // Connections are named in the evidence's words.
  const net = golden("reach.x86_64");
  const nm = buildModel(net);
  const conns = net.findings.flatMap((f) => f.evidence.flatMap((e) => nm.targetsOf(e))).filter((t) => t.kind === "conn");
  assert.ok(conns.length > 0);
  for (const t of conns) assert.ok(nm.conns.some((g) => g.key === (t as { key: string }).key));
});

test("a connection names its program only when one made it", () => {
  const conn = (o: object) => ({ host: "1.2.3.4", port: 443, transport: "tcp", verdict: "allowed", ...o });
  const rep = {
    processes: [
      { pid: 10, ppid: 1, execs: [{ exe: "/usr/bin/curl", argv: ["curl"] }] },
      { pid: 11, ppid: 1, execs: [{ exe: "/usr/bin/wget", argv: ["wget"] }] },
    ],
    network: {
      connections: [conn({ pid: 10 }), conn({ host: "5.6.7.8", pids: [10, 11] }), conn({ host: "5.6.7.8", pids: [10, 11] })],
    },
  } as unknown as Report;
  const [one, several] = [...buildModel(rep).conns].sort((a, b) => a.key.localeCompare(b.key));
  assert.equal(one.maybe, false);
  assert.deepEqual(one.programs.map((i) => buildModel(rep).nodes[i].pid), [10]);
  assert.equal(several.maybe, true);
  assert.equal(several.count, 2);
  assert.deepEqual(several.programs.map((i) => buildModel(rep).nodes[i].pid), [10, 11]);
});
