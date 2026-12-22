// Offline unit tests for the Node @remmap/check client (mock HTTP server).
import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { audit, fix, initSurface, safeWriteFiles, RemmapError } from "../../npm/src/index.mjs";
import { run } from "../../npm/bin/remmap-check.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..", "..");
const BIN = path.join(ROOT, "npm", "bin", "remmap-check.mjs");

const AUDIT = { schema: "remmap-check-audit/1", domain: "example.com", url: "https://example.com/", score: 72, max_score: 100, grade: "C",
  checks: [{ id: "robots_txt", name: "robots.txt", status: "pass", finding: "HTTP 200" }, { id: "llms_txt", name: "/llms.txt", status: "fail", finding: "missing" }] };
const PLAN_FILES = [
  { path: "AGENTS.md", surface: "repo", purpose: "Agent instructions", content: "# AGENTS.md\n" },
  { path: "SKILL.md", surface: "repo", purpose: "Skill", content: "# SKILL\n" },
  { path: ".well-known/mcp.json", surface: "mcp", purpose: "MCP card", content: "{}\n" },
];
let mode = "normal";
let requests = [];
let server, ep;

before(async () => {
  server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const b = body ? JSON.parse(body) : {};
      requests.push([req.url, b]);
      const send = (code, obj) => { res.writeHead(code, { "Content-Type": "application/json" }); res.end(JSON.stringify(obj)); };
      if (mode === "http500") return send(500, { error: "boom" });
      if (req.url === "/api/audit") {
        if (String(b.url).includes("localhost")) return send(400, { error: "blocked target" });
        return send(200, AUDIT);
      }
      if (req.url === "/v1/fix") {
        const files = mode === "evil" ? [{ path: "ok.md", content: "fine" }, { path: "../escape.md", content: "bad" }] : PLAN_FILES;
        const plan = { schema: "remmap-check-fix/1", mode: b.target ? "live" : "starter", surface: b.surface || "auto", target: b.target || null, files,
          actions: [{ priority: 1, surface: "repo", step: "Add AGENTS.md" }], verify: { recheck_url: "https://check.remmap.com/v1/fix" } };
        if (b.target) { plan.score = 72; plan.grade = "C"; }
        return send(200, plan);
      }
      return send(404, { error: "not found" });
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  ep = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

let tmp;
beforeEach(() => { mode = "normal"; requests = []; tmp = fs.mkdtempSync(path.join(os.tmpdir(), "remmap-cli-")); });

async function runCli(...args) {
  let out = "", err = "";
  const ol = console.log, oe = console.error;
  console.log = (...a) => { out += a.join(" ") + "\n"; };
  console.error = (...a) => { err += a.join(" ") + "\n"; };
  try { const code = await run(args); return { code, out, err }; }
  finally { console.log = ol; console.error = oe; }
}

test("sdk audit/fix/init", async () => {
  assert.equal((await audit("example.com", { endpoint: ep })).score, 72);
  assert.equal((await fix("example.com", { surface: "repo", endpoint: ep })).files.length, 3);
  const s = await initSurface("mcp", { name: "demo", endpoint: ep });
  assert.equal(s.mode, "starter");
  assert.deepEqual(requests.at(-1)[1], { surface: "mcp", name: "demo" });
});

test("audit human + json deterministic", async () => {
  const h = await runCli("audit", "example.com", "--endpoint", ep);
  assert.equal(h.code, 0);
  assert.match(h.out, /Score: 72\/100/);
  const a = await runCli("audit", "example.com", "--json", "--endpoint", ep);
  const b = await runCli("audit", "example.com", "--json", "--endpoint", ep);
  assert.equal(a.out, b.out);
  const d = JSON.parse(a.out);
  assert.deepEqual(Object.keys(d), [...Object.keys(d)].sort());
});

test("min-score exit codes", async () => {
  assert.equal((await runCli("audit", "example.com", "--min-score", "70", "--endpoint", ep)).code, 0);
  const f = await runCli("audit", "example.com", "--json", "--min-score=80", "--endpoint", ep);
  assert.equal(f.code, 1);
  assert.equal(JSON.parse(f.out).passed, false);
  for (const bad of ["abc", "150", "-1"]) assert.equal((await runCli("audit", "example.com", "--min-score", bad, "--endpoint", ep)).code, 2);
});

test("errors exit 2", async () => {
  const e = await runCli("audit", "localhost", "--endpoint", ep);
  assert.equal(e.code, 2);
  assert.match(e.err, /HTTP 400/);
  const n = await runCli("audit", "example.com", "--endpoint", "http://127.0.0.1:9", "--timeout", "2");
  assert.equal(n.code, 2);
  assert.match(n.err, /network error/);
  assert.equal((await runCli("audit", "--endpoint", ep)).code, 2);
  assert.equal((await runCli()).code, 2);
  assert.equal((await runCli("bogus")).code, 2);
  assert.equal((await runCli("fix", "x", "--surface", "nope", "--endpoint", ep)).code, 2);
  assert.equal((await runCli("fix", "--surface", "website", "--endpoint", ep)).code, 2);
  assert.equal((await runCli("audit", "x", "--wat", "--endpoint", ep)).code, 2);
  mode = "http500";
  assert.equal((await runCli("audit", "example.com", "--endpoint", ep)).code, 2);
});

test("binary process exit codes", async () => {
  const p = await new Promise((resolve) => {
    const c = spawn(process.execPath, [BIN, "audit", "example.com", "--json", "--min-score", "90", "--endpoint", ep]);
    let stdout = "";
    c.stdout.on("data", (d) => (stdout += d));
    c.on("close", (status) => resolve({ status, stdout }));
  });
  assert.equal(p.status, 1);
  assert.equal(JSON.parse(p.stdout).score, 72);
});

test("fix write / dry-run / no-overwrite", async () => {
  const dest = path.join(tmp, "out");
  const w = await runCli("fix", "example.com", "--surface", "repo", "--write", dest, "--json", "--endpoint", ep);
  assert.equal(w.code, 0);
  assert.deepEqual(JSON.parse(w.out).written.map((x) => x.status), ["written", "written", "written"]);
  assert.equal(fs.readFileSync(path.join(dest, "AGENTS.md"), "utf8"), "# AGENTS.md\n");
  assert.ok(fs.existsSync(path.join(dest, ".well-known", "mcp.json")));
  const dry = path.join(tmp, "dry");
  const d = await runCli("fix", "example.com", "--write", dry, "--dry-run", "--json", "--endpoint", ep);
  assert.equal(d.code, 0);
  assert.ok(JSON.parse(d.out).written.every((x) => x.status === "would-write"));
  assert.ok(!fs.existsSync(dry));
  fs.writeFileSync(path.join(dest, "AGENTS.md"), "mine");
  const k = await runCli("fix", "example.com", "--write", dest, "--no-overwrite", "--json", "--endpoint", ep);
  assert.equal(JSON.parse(k.out).written[0].status, "skipped-exists");
  assert.equal(fs.readFileSync(path.join(dest, "AGENTS.md"), "utf8"), "mine");
  const nw = await runCli("fix", "example.com", "--endpoint", ep);
  assert.match(nw.out, /No files written/);
});

test("init dry-run writes nothing; init default writes cwd", async () => {
  const cwd = process.cwd();
  process.chdir(tmp);
  try {
    const d = await runCli("init", "--surface", "repo", "--dry-run", "--json", "--endpoint", ep);
    assert.equal(d.code, 0);
    assert.equal(JSON.parse(d.out).plan.surface, "repo");
    assert.deepEqual(fs.readdirSync(tmp), []);
    assert.equal((await runCli("init", "--surface", "a2a", "--endpoint", ep)).code, 0);
    assert.ok(fs.existsSync(path.join(tmp, "AGENTS.md")));
  } finally { process.chdir(cwd); }
});

test("path traversal rejected atomically", async () => {
  mode = "evil";
  const dest = path.join(tmp, "safe");
  const r = await runCli("fix", "example.com", "--write", dest, "--json", "--endpoint", ep);
  assert.equal(r.code, 2);
  assert.match(r.err, /unsafe/);
  assert.ok(!fs.existsSync(path.join(tmp, "escape.md")));
  assert.ok(!fs.existsSync(path.join(dest, "ok.md")));
});

test("unsafe paths and symlink escapes", () => {
  const dest = path.join(tmp, "d");
  for (const bad of ["../x", "a/../../x", "/etc/passwd", "..", "a/..", "C:\\x", ".git/config", "sub/.git/hooks/x", "", "a\0b", 5]) {
    assert.throws(() => safeWriteFiles([{ path: bad, content: "x" }], dest), RemmapError, String(bad));
  }
  fs.mkdirSync(dest, { recursive: true });
  const outside = path.join(tmp, "outside");
  fs.mkdirSync(outside);
  fs.symlinkSync(outside, path.join(dest, "link"), "dir");
  assert.throws(() => safeWriteFiles([{ path: "link/pwn.md", content: "x" }], dest), RemmapError);
  assert.ok(!fs.existsSync(path.join(outside, "pwn.md")));
  const victim = path.join(outside, "victim.md");
  fs.writeFileSync(victim, "orig");
  fs.symlinkSync(victim, path.join(dest, "f.md"));
  assert.throws(() => safeWriteFiles([{ path: "f.md", content: "x" }], dest), RemmapError);
  assert.equal(fs.readFileSync(victim, "utf8"), "orig");
  assert.deepEqual(safeWriteFiles([{ path: "./a/b/c.txt", content: "hi" }], dest), [{ path: "./a/b/c.txt", status: "written" }]);
});

test("thin client: no deps, no scoring logic", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "npm", "package.json"), "utf8"));
  assert.equal(pkg.dependencies, undefined);
  for (const f of ["npm/src/client.mjs", "npm/src/index.mjs", "npm/bin/remmap-check.mjs"]) {
    const src = fs.readFileSync(path.join(ROOT, f), "utf8");
    for (const b of ["points_lost", "weight", "WEIGHTS", "threshold", "function score", "gradeFor", "GRADE_BANDS"]) assert.ok(!src.includes(b), `${f} contains ${b}`);
    for (const m of src.matchAll(/from\s+["']([^"']+)["']/g)) assert.ok(m[1].startsWith("node:") || m[1].startsWith("."), `${f} imports ${m[1]}`);
  }
});
