#!/usr/bin/env node
// remmap-check CLI. Exit codes: 0 = success / score meets --min-score,
// 1 = score below --min-score, 2 = input, network or service error.
import fs from "node:fs";
import { lintPath, lintToSarif, baselineToSarif, auditToSarif, atOrAbove as atOrAbove, RULES, SEVERITIES } from "../src/lint.mjs";
import { audit, baselineCheck, fix, initSurface, safeWriteFiles, RemmapError, SURFACES, VERSION } from "../src/client.mjs";

export const EXIT_OK = 0;
export const EXIT_BELOW = 1;
export const EXIT_ERROR = 2;

const HELP = `remmap-check ${VERSION} - thin client for RemMap Check (https://check.remmap.com)

Usage:
  remmap-check audit <target> [--json] [--min-score N] [--endpoint URL] [--timeout S]
  remmap-check baseline <url-or-file> [--json] [--query KEYWORD] [--endpoint URL] [--timeout S]
  remmap-check fix [target] [--surface auto|website|api|mcp|a2a|repo] [--write DIR] [--dry-run] [--no-overwrite] [--json]
  remmap-check init [--surface repo|api|mcp|a2a|auto] [--name NAME] [--description DESC] [--write DIR] [--dry-run] [--json]
  remmap-check lint [path] [--format text|json|sarif] [--output PATH] [--fail-on critical|high|medium|low|none] [--list-rules]

audit, check (alias of audit) and baseline also accept --format sarif [--output PATH] to emit SARIF v2.1.0.
lint is offline: it reads local files only and never uses the network.

Exit codes: 0 success, 1 score below --min-score, 2 input/network/service error.
`;

const VALUE_OPTS = new Set(["surface", "write", "min-score", "endpoint", "timeout", "name", "description", "query", "format", "output", "fail-on"]);
const BOOL_OPTS = new Set(["json", "dry-run", "no-overwrite", "help", "version", "list-rules"]);

class UsageError extends Error {}

export function parseArgs(argv) {
  const opts = {};
  const positional = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "-h") { opts.help = true; continue; }
    if (a.startsWith("--")) {
      let key = a.slice(2);
      let val;
      const eq = key.indexOf("=");
      if (eq >= 0) { val = key.slice(eq + 1); key = key.slice(0, eq); }
      if (BOOL_OPTS.has(key)) {
        if (val !== undefined) throw new UsageError(`--${key} does not take a value`);
        opts[key] = true;
      } else if (VALUE_OPTS.has(key)) {
        if (val === undefined) { val = argv[++i]; if (val === undefined) throw new UsageError(`--${key} requires a value`); }
        opts[key] = val;
      } else throw new UsageError(`unknown option --${key}`);
    } else positional.push(a);
  }
  return { opts, positional };
}

function dump(o) {
  const sortKeys = (v) => Array.isArray(v) ? v.map(sortKeys) : v && typeof v === "object"
    ? Object.keys(v).sort().reduce((acc, k) => { acc[k] = sortKeys(v[k]); return acc; }, {}) : v;
  return JSON.stringify(sortKeys(o), null, 2);
}

function num(v, label) {
  const n = Number(v);
  if (v === undefined || v === "" || !Number.isFinite(n)) throw new UsageError(`${label} must be a number`);
  return n;
}

function printAudit(r, minScore) {
  const target = r.domain || r.final_url || r.url || "";
  console.log(`RemMap Check: ${target}`);
  let line = `Score: ${r.score}/${r.max_score ?? 100}  Grade: ${r.grade}`;
  if (minScore !== null) line += `  (minimum ${minScore})`;
  console.log(line);
  const checks = Array.isArray(r.checks) ? r.checks : [];
  for (const c of checks) if (c && typeof c === "object") console.log(`  [${String(c.status ?? "").toUpperCase().padEnd(4)}] ${c.name ?? c.id ?? ""}: ${c.finding ?? ""}`);
  const failing = checks.filter((c) => c && typeof c === "object" && c.status !== "pass");
  if (failing.length) console.log(`${failing.length} check(s) need attention. Get fix files: remmap-check fix ${target}`);
}

function printPlan(plan, written, dest) {
  let head = `RemMap Check fix plan: surface=${plan.surface} mode=${plan.mode}`;
  if (plan.target) head += ` target=${plan.target}`;
  console.log(head);
  if (plan.score !== undefined && plan.score !== null) console.log(`Score: ${plan.score}  Grade: ${plan.grade}`);
  const files = Array.isArray(plan.files) ? plan.files : [];
  const status = new Map((written || []).map((w) => [w.path, w.status]));
  console.log(`Files (${files.length}):`);
  for (const f of files) {
    const p = f && typeof f === "object" ? f.path : String(f);
    const extra = status.has(p) ? `  [${status.get(p)}]` : "";
    const purpose = f && typeof f === "object" && f.purpose ? `  ${f.purpose}` : "";
    console.log(`  - ${p}${extra}${purpose}`);
  }
  if (Array.isArray(plan.actions) && plan.actions.length) {
    console.log("Actions:");
    for (const a of plan.actions) if (a && typeof a === "object") console.log(`  ${a.priority ?? "-"}. ${a.step ?? ""}`);
  }
  if (plan.verify && typeof plan.verify === "object" && plan.verify.recheck_url) console.log(`Verify: ${plan.verify.recheck_url}`);
  if (written !== null && dest) console.log(`Destination: ${dest}`);
}

function outFormat(opts) {
  if (opts.format !== undefined) {
    const f = String(opts.format).toLowerCase();
    if (!["text", "json", "sarif"].includes(f)) throw new UsageError("--format must be text, json or sarif");
    return f;
  }
  return opts.json ? "json" : "text";
}

function emit(text, output) {
  const t = text.endsWith("\n") ? text : text + "\n";
  if (output) fs.writeFileSync(output, t, "utf8");
  else process.stdout.write(t);
}

function lintText(report, failOn) {
  const lines = ["RemMap lint: " + report.target + " (" + report.files_scanned + " file(s) scanned)"];
  for (const f of report.findings) lines.push("  [" + f.severity.toUpperCase().padEnd(8) + "] " + f.rule_id + " " + f.path + ":" + f.line + ": " + f.message);
  const c = report.counts;
  lines.push(report.findings.length + " finding(s): critical=" + c.critical + " high=" + c.high + " medium=" + c.medium + " low=" + c.low + " (fail-on " + failOn + ")");
  return lines.join("\n");
}

export async function run(argv) {
  let parsed;
  try { parsed = parseArgs(argv); } catch (e) { console.error(`remmap-check: error: ${e.message}`); return EXIT_ERROR; }
  const { opts, positional } = parsed;
  if (opts.version) { console.log(`remmap-check ${VERSION}`); return EXIT_OK; }
  const command = positional[0];
  if (opts.help || !command) { console.log(HELP); return opts.help ? EXIT_OK : EXIT_ERROR; }
  if (!["audit", "check", "baseline", "fix", "init", "lint"].includes(command)) { console.error(`remmap-check: error: unknown command ${command}`); return EXIT_ERROR; }
  try {
    const timeout = opts.timeout !== undefined ? num(opts.timeout, "--timeout") : 60;
    const endpoint = opts.endpoint;
    if (opts.surface !== undefined && !SURFACES.includes(String(opts.surface).toLowerCase())) {
      throw new UsageError(`argument --surface: invalid choice: ${opts.surface} (choose from ${SURFACES.join(", ")})`);
    }

    if (command === "lint") {
      const fmt = outFormat(opts);
      if (opts["list-rules"]) {
        if (positional.length > 1) throw new UsageError("unexpected extra arguments");
        const rows = Object.keys(RULES).sort().map((k) => ({ rule_id: k, ...RULES[k] }));
        if (fmt === "json" || fmt === "sarif") emit(dump(rows), opts.output);
        else emit(rows.map((r) => r.rule_id + "  " + r.severity.padEnd(8) + "  " + r.name + ": " + r.help).join("\n"), opts.output);
        return EXIT_OK;
      }
      if (positional.length > 2) throw new UsageError("unexpected extra arguments");
      const failOn = String(opts["fail-on"] ?? "high").toLowerCase();
      if (![...SEVERITIES, "none"].includes(failOn)) throw new UsageError("--fail-on must be critical, high, medium, low or none");
      const target = positional[1] ?? ".";
      let report;
      try { report = lintPath(target); } catch (e) { throw new RemmapError(e && e.code === "ENOENT" ? "path not found: " + target : String(e && e.message ? e.message : e)); }
      if (fmt === "sarif") emit(dump(lintToSarif(report)), opts.output);
      else if (fmt === "json") emit(dump(report), opts.output);
      else emit(lintText(report, failOn), opts.output);
      if (opts.output && fmt !== "text") console.error(lintText(report, failOn));
      return atOrAbove(report.findings, failOn) ? EXIT_BELOW : EXIT_OK;
    }

    if (command === "baseline") {
      const target = positional[1];
      if (!target) throw new UsageError("baseline requires <url-or-file>");
      if (positional.length > 2) throw new UsageError("unexpected extra arguments");
      const report = await baselineCheck(target, { query: opts.query, endpoint, timeout });
      const verdict = String(report.verdict || "fail").toLowerCase();
      const bfmt = outFormat(opts);
      if (bfmt === "sarif") {
        emit(dump(baselineToSarif(report, target)), opts.output);
      } else if (bfmt === "json") {
        emit(dump(report), opts.output);
      } else {
        console.log("RemMap Baseline: " + (report.target_host || target));
        console.log("Verdict: " + verdict.toUpperCase());
        for (const c of (report.checks || [])) {
          console.log("  [" + String(c.status || "").toUpperCase() + "] " + c.label + ": " + c.summary);
        }
        if (report.attestation && report.attestation.signature) {
          console.log("Attestation (" + report.attestation.alg + "): " + report.attestation.signature.slice(0, 16) + "...");
          console.log("Badge: " + report.attestation.badge_url);
        }
      }
      return verdict === "fail" ? EXIT_BELOW : EXIT_OK;
    }

    if (command === "audit" || command === "check") {
      const target = positional[1];
      if (!target) throw new UsageError("audit requires a target");
      if (positional.length > 2) throw new UsageError("unexpected extra arguments");
      const minScore = opts["min-score"] !== undefined ? num(opts["min-score"], "--min-score") : null;
      if (minScore !== null && !(minScore >= 0 && minScore <= 100)) throw new RemmapError("--min-score must be between 0 and 100");
      const report = await audit(target, { endpoint, timeout });
      const score = typeof report.score === "number" ? report.score : null;
      const below = minScore !== null && (score === null || score < minScore);
      if (outFormat(opts) === "sarif") {
        emit(dump(auditToSarif(report)), opts.output);
      } else if (opts.json) {
        const out = { ...report };
        if (minScore !== null) { out.min_score = minScore; out.passed = !below; }
        console.log(dump(out));
      } else {
        printAudit(report, minScore);
        if (below) console.log(`FAIL: score ${score} is below minimum ${minScore}`);
      }
      return below ? EXIT_BELOW : EXIT_OK;
    }

    const surface = opts.surface !== undefined ? String(opts.surface).toLowerCase() : (command === "init" ? "repo" : "auto");
    let plan;
    if (command === "fix") {
      const target = positional[1] ?? null;
      if (positional.length > 2) throw new UsageError("unexpected extra arguments");
      if (!target && surface === "website") throw new RemmapError("fix needs a target for surface website (or use init --surface ...)");
      plan = await fix(target, { surface, name: opts.name, description: opts.description, endpoint, timeout });
    } else {
      if (positional.length > 1) throw new UsageError("init takes no positional arguments");
      plan = await initSurface(surface, { name: opts.name, description: opts.description, endpoint, timeout });
    }
    let dest = opts.write ?? null;
    const dryRun = Boolean(opts["dry-run"]);
    if (command === "init" && dest === null && !dryRun) dest = ".";
    let written = null;
    if (dest !== null || dryRun) {
      const files = (Array.isArray(plan.files) ? plan.files : []).filter((f) => f && typeof f === "object");
      written = safeWriteFiles(files, dest ?? ".", { dryRun: dryRun || dest === null, overwrite: !opts["no-overwrite"] });
    }
    if (opts.json) console.log(dump({ plan, dry_run: dryRun, destination: dest, written: written || [] }));
    else {
      printPlan(plan, written, dest);
      if (written === null) console.log("No files written (pass --write DIR to write them, or --dry-run to preview).");
    }
    return EXIT_OK;
  } catch (err) {
    if (err instanceof UsageError || err instanceof RemmapError) {
      if (opts.json) console.log(dump({ error: err.message, ok: false }));
      console.error(`remmap-check: error: ${err.message}`);
      return EXIT_ERROR;
    }
    console.error(`remmap-check: error: ${err && err.message ? err.message : err}`);
    return EXIT_ERROR;
  }
}

const invokedDirectly = process.argv[1] && (await import("node:fs")).realpathSync(process.argv[1]) === (await import("node:url")).fileURLToPath(import.meta.url);
if (invokedDirectly) process.exitCode = await run(process.argv.slice(2));
