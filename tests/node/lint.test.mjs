// Offline tests for remmap-check lint and SARIF v2.1.0 output (Node).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { run } from "../../npm/bin/remmap-check.mjs";
import * as lint from "../../npm/src/lint.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..", "..");
const FIX = path.join(ROOT, "tests", "fixtures", "lint");

async function runCli(...args) {
  const out = [], err = [];
  const ol = console.log, oe = console.error;
  const ow = process.stdout.write, ew = process.stderr.write;
  console.log = (...a) => out.push(a.join(" "));
  process.stdout.write = (c) => { out.push(String(c)); return true; };
  console.error = (...a) => err.push(a.join(" "));
  process.stderr.write = (c) => { err.push(String(c)); return true; };
  try { const code = await run(args); return { code, out: out.join(""), err: err.join("") }; }
  finally { console.log = ol; console.error = oe; process.stdout.write = ow; process.stderr.write = ew; }
}

test("lint: clean fixture has no findings", async () => {
  const r = lint.lintPath(path.join(FIX, "clean"));
  assert.equal(r.files_scanned, 4);
  assert.deepEqual(r.findings, []);
  const { code, out } = await runCli("lint", path.join(FIX, "clean"));
  assert.equal(code, 0);
  assert.match(out, /0 finding\(s\)/);
});

test("lint: vulnerable fixture triggers A2A, MCP and SKILL rules", async () => {
  const r = lint.lintPath(path.join(FIX, "vulnerable"));
  const ids = new Set(r.findings.map((f) => f.rule_id));
  for (const rid of ["RMM-A2A-001", "RMM-A2A-002", "RMM-A2A-003", "RMM-A2A-005", "RMM-A2A-006", "RMM-MCP-001", "RMM-MCP-002", "RMM-MCP-003", "RMM-MCP-004", "RMM-SKILL-001", "RMM-SKILL-002", "RMM-SKILL-003", "RMM-SKILL-004"]) assert.ok(ids.has(rid), rid);
  assert.equal(r.files_scanned, 4);
  for (const f of r.findings) { assert.ok(lint.RULES[f.rule_id]); assert.ok(!path.isAbsolute(f.path)); }
  assert.ok(!JSON.stringify(r).includes("abcdef123456789"));
});

test("lint: exit codes follow --fail-on", async () => {
  const v = path.join(FIX, "vulnerable");
  assert.equal((await runCli("lint", v)).code, 1);
  assert.equal((await runCli("lint", v, "--fail-on", "critical")).code, 1);
  assert.equal((await runCli("lint", v, "--fail-on", "none")).code, 0);
  assert.equal((await runCli("lint", path.join(FIX, "clean"), "--fail-on", "low")).code, 0);
  assert.equal((await runCli("lint", path.join(FIX, "missing"))).code, 2);
  assert.equal((await runCli("lint", v, "--fail-on", "bogus")).code, 2);
  assert.equal((await runCli("lint", v, "--format", "xml")).code, 2);
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "rmm-"));
  fs.writeFileSync(path.join(d, "mcp.json"), JSON.stringify({ mcpServers: { a: { command: "npx", args: ["-y", "unpinned-pkg"] } } }));
  assert.equal((await runCli("lint", d)).code, 0);
  assert.equal((await runCli("lint", d, "--fail-on", "medium")).code, 1);
  fs.rmSync(d, { recursive: true, force: true });
});

test("lint: SARIF v2.1.0 output is valid and can be written with --output", async () => {
  const v = path.join(FIX, "vulnerable");
  const { code, out } = await runCli("lint", v, "--format", "sarif", "--fail-on", "none");
  assert.equal(code, 0);
  const doc = JSON.parse(out);
  assert.deepEqual(lint.validateSarif(doc), []);
  assert.equal(doc.runs[0].results.length, lint.lintPath(v).findings.length);
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "rmm-"));
  const dest = path.join(d, "remmap.sarif");
  const r2 = await runCli("lint", v, "--format", "sarif", "--output", dest);
  assert.equal(r2.code, 1);
  assert.equal(r2.out, "");
  assert.match(r2.err, /finding\(s\)/);
  assert.deepEqual(lint.validateSarif(JSON.parse(fs.readFileSync(dest, "utf8"))), []);
  fs.rmSync(d, { recursive: true, force: true });
});

test("lint: single file, json output and rule list", async () => {
  const a = await runCli("lint", path.join(FIX, "vulnerable", "SKILL.md"), "--format", "json");
  assert.equal(a.code, 1);
  assert.equal(JSON.parse(a.out).files_scanned, 1);
  const b = await runCli("lint", path.join(FIX, "vulnerable"), "--json");
  assert.equal(JSON.parse(b.out).tool, "remmap-check lint");
  const c = await runCli("lint", "--list-rules");
  assert.equal(c.code, 0);
  assert.equal(Object.keys(lint.RULES).length, 20);
});

test("lint: symlinks and dependency directories are ignored", () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "rmm-"));
  fs.mkdirSync(path.join(d, "node_modules"));
  fs.writeFileSync(path.join(d, "node_modules", "mcp.json"), '{"mcpServers": {"a": {"command": "bash"}}}');
  fs.symlinkSync(path.join(FIX, "vulnerable", "SKILL.md"), path.join(d, "SKILL.md"));
  assert.deepEqual(lint.lintPath(d).findings, []);
  fs.rmSync(d, { recursive: true, force: true });
});

test("node and python lint produce identical JSON and SARIF", async () => {
  const { spawnSync } = await import("node:child_process");
  for (const fx of ["clean", "vulnerable"]) {
    const target = path.join(FIX, fx);
    const py = spawnSync("python3", ["-m", "remmap_check", "lint", target, "--format", "sarif", "--fail-on", "none"], { cwd: ROOT, env: { ...process.env, PYTHONPATH: path.join(ROOT, "python", "src") }, encoding: "utf8" });
    const nd = await runCli("lint", target, "--format", "sarif", "--fail-on", "none");
    assert.equal(py.status, 0, py.stderr);
    assert.deepEqual(JSON.parse(nd.out), JSON.parse(py.stdout));
    const pyj = spawnSync("python3", ["-m", "remmap_check", "lint", target, "--json", "--fail-on", "none"], { cwd: ROOT, env: { ...process.env, PYTHONPATH: path.join(ROOT, "python", "src") }, encoding: "utf8" });
    const ndj = await runCli("lint", target, "--json", "--fail-on", "none");
    assert.deepEqual(JSON.parse(ndj.out), JSON.parse(pyj.stdout));
  }
});
