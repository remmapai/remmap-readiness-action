// Zero-dependency thin client for RemMap Check (https://check.remmap.com).
// No scoring logic lives here: scores, grades and fix files come from the service.
import fs from "node:fs";
import path from "node:path";

export const VERSION = "0.3.0";
export const DEFAULT_ENDPOINT = "https://check.remmap.com";
export const DEFAULT_BASELINE_ENDPOINT = "https://remmap.com";
export const SURFACES = ["auto", "website", "api", "mcp", "a2a", "repo"];
const USER_AGENT = "@remmap/check/0.2.0 (+https://remmap.com)";
const MAX_RESPONSE_BYTES = 20 * 1024 * 1024;

export class RemmapError extends Error {
  constructor(message, status = undefined) {
    super(message);
    this.name = "RemmapError";
    this.status = status;
  }
}

function base(endpoint) {
  const b = String(endpoint || process.env.REMMAP_CHECK_ENDPOINT || DEFAULT_ENDPOINT).trim();
  let u;
  try { u = new URL(b); } catch { throw new RemmapError("endpoint must be an http(s) URL"); }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new RemmapError("endpoint must be an http(s) URL");
  return b.replace(/\/+$/, "");
}

async function request(url, body, timeoutMs) {
  const headers = { Accept: "application/json", "User-Agent": USER_AGENT };
  const init = { method: body === undefined ? "GET" : "POST", headers, signal: AbortSignal.timeout(timeoutMs) };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  let resp;
  try {
    resp = await fetch(url, init);
  } catch (err) {
    const reason = err && err.name === "TimeoutError" ? "timeout" : (err && err.cause && err.cause.code) || (err && err.message) || "unknown";
    throw new RemmapError(`network error: ${reason}`);
  }
  const text = await resp.text();
  if (!resp.ok) {
    let detail = "";
    try {
      const p = JSON.parse(text);
      if (p && typeof p === "object") detail = String(p.error || p.message || "");
    } catch {}
    throw new RemmapError(`service returned HTTP ${resp.status}` + (detail ? `: ${detail}` : ""), resp.status);
  }
  if (text.length > MAX_RESPONSE_BYTES) throw new RemmapError("response too large");
  let payload;
  try { payload = JSON.parse(text); } catch { throw new RemmapError("service returned a non-JSON response"); }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) throw new RemmapError("service returned an unexpected JSON shape");
  return payload;
}

function checkSurface(surface) {
  const s = String(surface || "auto").trim().toLowerCase();
  if (!SURFACES.includes(s)) throw new RemmapError(`unknown surface ${JSON.stringify(surface)}; choose one of ${SURFACES.join(", ")}`);
  return s;
}

export async function audit(target, { endpoint, timeout = 60 } = {}) {
  if (!target || !String(target).trim()) throw new RemmapError("target is required");
  return request(base(endpoint) + "/api/audit", { url: String(target).trim() }, timeout * 1000);
}

export async function fix(target = null, { surface = "auto", name, description, endpoint, timeout = 60 } = {}) {
  const body = { surface: checkSurface(surface) };
  if (target && String(target).trim()) body.target = String(target).trim();
  if (name) body.name = name;
  if (description) body.description = description;
  return request(base(endpoint) + "/v1/fix", body, timeout * 1000);
}

export async function initSurface(surface = "repo", { name, description, endpoint, timeout = 60 } = {}) {
  return fix(null, { surface, name, description, endpoint, timeout });
}

function unsafeReason(rel) {
  if (typeof rel !== "string" || !rel.trim()) return "empty path";
  if (rel.includes("\0")) return "NUL byte in path";
  const norm = rel.replace(/\\/g, "/");
  if (norm.startsWith("/") || /^[a-zA-Z]:/.test(rel) || path.win32.isAbsolute(rel)) return "absolute path";
  const parts = norm.split("/").filter((p) => p !== "" && p !== ".");
  if (parts.length === 0) return "empty path";
  if (parts.includes("..")) return "parent directory segment";
  if (parts.some((p) => p.toLowerCase() === ".git")) return "writes into .git are not allowed";
  return null;
}

function realMissing(p) {
  // realpath of p, tolerating components that do not exist yet (e.g. a dry-run destination).
  let probe = path.resolve(p);
  const missing = [];
  while (!fs.existsSync(probe) && !isSymlink(probe) && path.dirname(probe) !== probe) { missing.unshift(path.basename(probe)); probe = path.dirname(probe); }
  const real = realOrNull(probe) || probe;
  return missing.length ? path.join(real, ...missing) : real;
}

function realOrNull(p) {
  try { return fs.realpathSync(p); } catch { return null; }
}

export function safeWriteFiles(files, dest, { dryRun = false, overwrite = true } = {}) {
  const baseDir = path.resolve(dest);
  const entries = Array.from(files || []);
  for (const entry of entries) {
    if (!entry || typeof entry !== "object") throw new RemmapError("invalid file entry in response");
    const reason = unsafeReason(entry.path);
    if (reason) throw new RemmapError(`refusing unsafe file path ${JSON.stringify(entry.path)}: ${reason}`);
  }
  if (fs.existsSync(baseDir) && !fs.statSync(baseDir).isDirectory()) throw new RemmapError(`destination ${JSON.stringify(dest)} is not a directory`);
  if (!dryRun) fs.mkdirSync(baseDir, { recursive: true });
  const baseReal = realMissing(baseDir);
  const planned = [];
  for (const entry of entries) {
    const rel = entry.path;
    let content = entry.content ?? "";
    if (typeof content !== "string") content = JSON.stringify(content, null, 2) + "\n";
    const parts = rel.replace(/\\/g, "/").split("/").filter((p) => p !== "" && p !== ".");
    const target = path.join(baseDir, ...parts);
    const probeReal = realMissing(target);
    const relToBase = path.relative(baseReal, probeReal);
    if (relToBase.startsWith("..") || path.isAbsolute(relToBase)) {
      throw new RemmapError(`refusing unsafe file path ${JSON.stringify(rel)}: resolves outside destination`);
    }
    if (isSymlink(target)) throw new RemmapError(`refusing to write through symlink ${JSON.stringify(rel)}`);
    planned.push({ rel, target, content });
  }
  const results = [];
  for (const { rel, target, content } of planned) {
    const exists = fs.existsSync(target);
    let status;
    if (dryRun) status = exists ? "would-overwrite" : "would-write";
    else if (exists && !overwrite) status = "skipped-exists";
    else {
      if (exists && fs.statSync(target).isDirectory()) throw new RemmapError(`refusing to overwrite directory ${JSON.stringify(rel)}`);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, content, "utf8");
      status = "written";
    }
    results.push({ path: rel, status });
  }
  return results;
}

function isSymlink(p) {
  try { return fs.lstatSync(p).isSymbolicLink(); } catch { return false; }
}


export async function baselineCheck(targetOrFile, { query = undefined, endpoint = undefined, timeout = 30 } = {}) {
  const raw = String(targetOrFile || "").trim();
  if (!raw) throw new RemmapError("baseline requires a public URL/domain or a local file path");
  const payload = {};
  if (query) payload.query = String(query).trim();
  if (fs.existsSync(raw) && fs.statSync(raw).isFile()) {
    const content = fs.readFileSync(raw, "utf8");
    try {
      const parsed = JSON.parse(content);
      if (Array.isArray(parsed) || (parsed && typeof parsed === "object" && ("tools" in parsed || "result" in parsed))) {
        payload.tools = parsed;
      } else if (parsed && typeof parsed === "object" && ("skills" in parsed || "protocolVersion" in parsed)) {
        payload.agent_card = parsed;
      } else if (parsed && typeof parsed === "object") {
        payload.manifest = parsed;
      } else {
        payload.text = content;
      }
    } catch {
      payload.text = content;
    }
  } else {
    payload.url = raw;
  }
  const ep = base(endpoint || process.env.REMMAP_BASELINE_ENDPOINT || DEFAULT_BASELINE_ENDPOINT);
  return await request(ep + "/api/baseline-check", payload, Math.max(1000, Number(timeout || 30) * 1000));
}
