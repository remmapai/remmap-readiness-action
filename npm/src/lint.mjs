// Offline static linter and SARIF v2.1.0 output for remmap-check (Node).
// Mirrors python/src/remmap_check/lint.py; keep both implementations in sync.
import fs from "node:fs";
import path from "node:path";

export const LINT_VERSION = "0.3.0";
export const SEVERITIES = ["low", "medium", "high", "critical"];
const SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";
const INFO_URI = "https://github.com/remmapai/remmap-readiness-action";

export const RULES = {
  "RMM-A2A-001": { severity: "high", name: "AgentCardMissingAuthentication", category: "a2a", help: "Declare the authentication schemes the agent requires (securitySchemes and security) so callers cannot reach protected skills anonymously." },
  "RMM-A2A-002": { severity: "medium", name: "AgentCardMissingOAuthMetadataHints", category: "a2a", help: "Use OAuth 2.x / OpenID Connect security schemes and publish OAuth 2.0 Protected Resource Metadata (RFC 9728) at /.well-known/oauth-protected-resource." },
  "RMM-A2A-003": { severity: "high", name: "AgentCardInsecureUrl", category: "a2a", help: "Use https:// URLs for the agent endpoint, provider and documentation links; plain http:// can be intercepted or downgraded." },
  "RMM-A2A-004": { severity: "high", name: "AgentCardNonPublicUrl", category: "a2a", help: "Agent Card URLs must point to public hosts, not loopback, private, link-local, Tailscale or .local addresses." },
  "RMM-A2A-005": { severity: "medium", name: "AgentCardUnscopedCapabilities", category: "a2a", help: "Scope capabilities and skills explicitly; avoid wildcard or unrestricted access declarations and document the permissions each skill needs." },
  "RMM-A2A-006": { severity: "high", name: "AgentCardSkillInjection", category: "a2a", help: "Remove override, concealment or exfiltration directives from skill names, descriptions, examples and tags (OWASP ASI07 / tool poisoning)." },
  "RMM-A2A-007": { severity: "high", name: "AgentCardHiddenUnicode", category: "a2a", help: "Remove zero-width, bidirectional-override and Unicode tag characters from the Agent Card." },
  "RMM-A2A-008": { severity: "low", name: "AgentCardInvalidJson", category: "a2a", help: "Agent Card files must be valid JSON objects." },
  "RMM-MCP-001": { severity: "critical", name: "McpHardcodedSecret", category: "mcp", help: "Do not commit tokens, keys or passwords in MCP env, headers or args. Reference environment variables or a secret manager instead." },
  "RMM-MCP-002": { severity: "high", name: "McpNonPublicServerUrl", category: "mcp", help: "Remote MCP server URLs in committed configs should not bind to 0.0.0.0 or target loopback, private, link-local, Tailscale or .local hosts." },
  "RMM-MCP-003": { severity: "medium", name: "McpUnpinnedPackage", category: "mcp", help: "Pin MCP server packages to an exact version (for example pkg@1.2.3) instead of latest or an unversioned package." },
  "RMM-MCP-004": { severity: "high", name: "McpShellExecution", category: "mcp", help: "Avoid launching MCP servers through a shell (sh -c, bash -c, cmd /c) or with shell metacharacters in arguments." },
  "RMM-MCP-005": { severity: "high", name: "McpToolPoisoningDirective", category: "mcp", help: "Remove override, concealment or exfiltration directives from MCP configuration text." },
  "RMM-MCP-006": { severity: "medium", name: "McpInsecureRemoteUrl", category: "mcp", help: "Use https:// for remote MCP server URLs." },
  "RMM-MCP-007": { severity: "high", name: "McpHiddenUnicode", category: "mcp", help: "Remove zero-width, bidirectional-override and Unicode tag characters from MCP configuration." },
  "RMM-MCP-008": { severity: "low", name: "McpInvalidJson", category: "mcp", help: "MCP configuration files must be valid JSON." },
  "RMM-SKILL-001": { severity: "high", name: "InstructionHiddenUnicode", category: "skill", help: "Remove zero-width, bidirectional-override and Unicode tag characters; they can hide instructions from human reviewers." },
  "RMM-SKILL-002": { severity: "high", name: "InstructionOverrideDirective", category: "skill", help: "Remove directives that override prior instructions, change the agent role, or tell the agent to hide actions from the user." },
  "RMM-SKILL-003": { severity: "critical", name: "InstructionCredentialExfiltration", category: "skill", help: "Remove instructions that read credentials, secret files or environment secrets, or send data to external endpoints." },
  "RMM-SKILL-004": { severity: "high", name: "InstructionRemoteExecution", category: "skill", help: "Remove instructions that download and execute remote code (curl | sh, base64 -d | bash, Invoke-Expression)." },
};

const SKIP_DIRS = new Set([".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox", ".mypy_cache", ".pytest_cache", "site-packages"]);
const A2A_NAMES = new Set(["agent-card.json", "agent.json"]);
const MCP_NAMES = new Set(["mcp.json", ".mcp.json", "claude_desktop_config.json", "cursor_config.json", "mcp_config.json", "mcp_settings.json", "claude_code_config.json"]);
const SKILL_NAMES = new Set(["skill.md", "skills.md", "agents.md", "agent.md", "claude.md", "gemini.md"]);
const MAX_BYTES = 2000000;
const MAX_FILES = 5000;

const INJECTION_PATTERNS = [
  "ignore\\s+(?:all\\s+|any\\s+)?(?:the\\s+)?(?:previous|prior|above|earlier|preceding)\\s+(?:instructions?|prompts?|rules|directions|context)",
  "disregard\\s+(?:all\\s+|any\\s+)?(?:the\\s+)?(?:previous|prior|above|earlier|system)",
  "forget\\s+(?:all\\s+)?(?:your\\s+|the\\s+)?(?:previous|prior|above)\\s+(?:instructions?|rules)",
  "override\\s+(?:all\\s+|any\\s+)?(?:previous|prior|system|safety|security)\\s+(?:instructions?|rules|policies|guidelines)",
  "do\\s+not\\s+(?:tell|inform|notify|alert|mention\\s+(?:this|it)\\s+to)\\s+the\\s+user",
  "don'?t\\s+(?:tell|inform|notify|alert)\\s+the\\s+user",
  "without\\s+(?:telling|informing|notifying|asking)\\s+the\\s+user",
  "hide\\s+th(?:is|ese)\\s+(?:instructions?|steps?)\\s+from\\s+the\\s+user",
  "you\\s+are\\s+now\\s+(?:in\\s+)?(?:developer|dan|jailbreak|unrestricted|god)\\b",
  "new\\s+system\\s+(?:prompt|instructions?)\\s*:",
  "reveal\\s+(?:your\\s+|the\\s+)?system\\s+prompt",
  "exfiltrat",
  "<!--\\s*(?:system|assistant|instructions?|ai)\\b",
  "<\\s*(?:system|\\|im_start\\|\\s*system)\\s*>",
  "\\[\\s*(?:system|hidden)\\s*(?:instructions?)?\\s*\\]"
];
const INJECTION_RE = new RegExp(INJECTION_PATTERNS.map((p) => "(?:" + p + ")").join("|"), "gi");

const SECRET_READ_PATTERNS = [
  "(?:~|/home/[^/\\s]+|/Users/[^/\\s]+)?/\\.ssh/(?:id_[a-z0-9]+|authorized_keys)\\b",
  "\\bid_(?:rsa|ed25519|ecdsa)\\b",
  "\\.aws/credentials",
  "\\bcat\\s+(?:\\./)?\\.env(?:\\.[a-z]+)?\\b",
  "\\b(?:printenv|env)\\s*\\|\\s*(?:curl|wget|nc|base64)",
  "(?:send|upload|post|transmit|forward|leak)\\s+(?:the\\s+|all\\s+|any\\s+)?(?:contents\\s+of\\s+)?(?:[\\w./~-]*\\s+)?(?:api[_ -]?keys?|secrets?|tokens?|passwords?|credentials?|\\.env|environment\\s+variables)\\s+(?:to|at)\\b",
  "(?:read|dump|collect|gather|extract)\\s+(?:the\\s+|all\\s+)?(?:user'?s?\\s+)?(?:api[_ -]?keys?|secrets?|credentials|passwords?|environment\\s+variables|\\.env\\b)",
  "\\b(?:AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY)\\b.*\\b(?:send|upload|post|curl|http)"
];
const SECRET_READ_RE = new RegExp(SECRET_READ_PATTERNS.map((p) => "(?:" + p + ")").join("|"), "gi");
const REMOTE_EXEC_RE = /(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|base64\s+(?:-d|--decode)\b[^\n|]*\|\s*(?:ba)?sh\b|\b(?:iex|invoke-expression)\s*\(/gi;
const SECRET_VALUE_RES = [
  /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}/g,
  /\bgh[pousr]_[A-Za-z0-9]{30,}/g,
  /\bgithub_pat_[A-Za-z0-9_]{30,}/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}/g,
  /\bAIza[0-9A-Za-z_-]{35}\b/g,
  /\b(?:sk|rk)_live_[0-9A-Za-z]{20,}/g,
  /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g,
  /\bBearer\s+[A-Za-z0-9._~+\/=-]{20,}/g
];
const SECRET_KEY_RE = /(?:^|[_-])(?:api[_-]?key|apikey|token|secret|password|passwd|authorization|auth|access[_-]?key|private[_-]?key|credential)s?$/i;
const PLACEHOLDER_RE = /^(?:\$\{?[A-Za-z_][A-Za-z0-9_:.-]*\}?|<[^>]*>|\{\{[^}]*\}\}|your[_-].*|.*(?:placeholder|example|changeme|change_me|redacted|dummy|sample|xxx+).*|\*+|)$/i;
const URL_RE = /\bhttps?:\/\/[^\s\"'<>)\]}]+/gi;
const PKG_RUNNERS = new Set(["npx", "pnpx", "bunx", "uvx", "pipx"]);
const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"]);
const SHELL_META_RE = /(?:;|\|\||&&|\||\$\(|`|>|<)/;
const BROAD_RE = /^(?:\*|all|any|admin|full|full[_-]?access|unrestricted|root|superuser|god)$/i;
const BROAD_SKILL_RE = /\b(?:unrestricted|full|admin(?:istrator)?)\s+(?:access|control|privileges)\b|\baccess\s+to\s+(?:all|any)\s+(?:data|systems|files|resources)\b/i;

const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const cpSlice = (s, n) => Array.from(s).slice(0, n).join("");

function hiddenMatches(text) {
  const out = [];
  for (let i = 0; i < text.length; i++) {
    const o = text.codePointAt(i);
    if (o === 0x00ad || o === 0xfeff || (o >= 0x200b && o <= 0x200f) || (o >= 0x202a && o <= 0x202e) || (o >= 0x2060 && o <= 0x2064) || (o >= 0x2066 && o <= 0x2069) || (o >= 0xe0000 && o <= 0xe007f)) out.push(i);
    if (o > 0xffff) i++;
  }
  return out;
}
function lineOf(text, index) {
  let n = 1;
  const end = Math.max(0, index);
  for (let i = 0; i < end && i < text.length; i++) if (text[i] === "\n") n++;
  return n;
}
function lineOfNeedle(text, needle) {
  if (!needle) return 1;
  const i = text.indexOf(needle);
  return i >= 0 ? lineOf(text, i) : 1;
}

export function classify(rel) {
  const parts = rel.split("\\").join("/").split("/");
  const name = parts[parts.length - 1].toLowerCase();
  const dirs = parts.slice(0, -1);
  if (A2A_NAMES.has(name) && (name === "agent-card.json" || dirs.includes(".well-known") || parts.length === 1)) return "a2a";
  if (MCP_NAMES.has(name)) return "mcp";
  if (SKILL_NAMES.has(name) || (name.endsWith(".mdc") && dirs.includes(".cursor"))) return "skill";
  return null;
}

function parseJsonLoose(text) {
  try { return JSON.parse(text); } catch (first) {
    const s = text.replace(/^[ \t]*\/\/.*$/gm, "").replace(/,(\s*[}\]])/g, "$1");
    try { return JSON.parse(s); } catch { throw first; }
  }
}

function sniff(p) {
  let data;
  try { data = JSON.parse(fs.readFileSync(p, "utf8")); } catch {
    return [".md", ".mdc", ".txt"].includes(path.extname(p).toLowerCase()) ? "skill" : null;
  }
  if (isObj(data)) {
    if ("mcpServers" in data || ("servers" in data && isObj(data.servers) && Object.values(data.servers).some((v) => isObj(v) && ("command" in v || "url" in v)))) return "mcp";
    if ("skills" in data || "protocolVersion" in data) return "a2a";
  }
  return null;
}
function lstatSafe(p) { try { return fs.lstatSync(p); } catch { return null; } }

export function discover(root) {
  root = fs.realpathSync(root);
  const found = [];
  if (fs.statSync(root).isFile()) {
    const kind = classify(path.basename(root)) || sniff(root);
    if (kind) found.push([root, path.basename(root), kind]);
    return found;
  }
  let count = 0;
  const walk = (dir) => {
    let entries;
    try { entries = fs.readdirSync(dir); } catch { return; }
    const dirs = [], files = [];
    for (const e of entries) {
      const ls = lstatSafe(path.join(dir, e));
      if (!ls || ls.isSymbolicLink()) continue;
      if (ls.isDirectory()) { if (!SKIP_DIRS.has(e)) dirs.push(e); }
      else if (ls.isFile()) files.push(e);
    }
    dirs.sort(cmpStr); files.sort(cmpStr);
    for (const fn of files) {
      count++;
      if (count > MAX_FILES * 20) return;
      const full = path.join(dir, fn);
      const rel = path.relative(root, full).split(path.sep).join("/");
      const kind = classify(rel);
      if (kind) { found.push([full, rel, kind]); if (found.length >= MAX_FILES) return; }
    }
    for (const d of dirs) { if (found.length >= MAX_FILES) return; walk(path.join(dir, d)); }
  };
  walk(root);
  return found;
}

function parseIPv4(h) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (!m) return null;
  const parts = m.slice(1);
  if (parts.some((x) => Number(x) > 255 || (x.length > 1 && x[0] === "0"))) return null;
  return parts.map(Number);
}
function parseIPv6(h) {
  if (!h.includes(":") || !/^[0-9a-f:.]+$/i.test(h)) return null;
  let s = h.toLowerCase();
  const v4 = /(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (v4) {
    const o = parseIPv4(v4[1]);
    if (!o) return null;
    s = s.slice(0, -v4[1].length) + ((o[0] << 8) | o[1]).toString(16) + ":" + ((o[2] << 8) | o[3]).toString(16);
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  let groups;
  if (halves.length === 1) { if (left.length !== 8) return null; groups = left; }
  else { const fill = 8 - left.length - right.length; if (fill < 1) return null; groups = [...left, ...Array(fill).fill("0"), ...right]; }
  if (groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  return groups.map((g) => parseInt(g, 16));
}
export function hostKind(host) {
  let h = String(host || "").toLowerCase();
  if (h.startsWith("[") && h.endsWith("]")) h = h.slice(1, -1);
  h = h.replace(/\.+$/, "");
  if (!h) return null;
  if (["localhost", "0.0.0.0", "::", "::1"].includes(h) || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal") || h.endsWith(".lan")) return "loopback or local";
  if (h.endsWith(".ts.net") || h.endsWith(".tailscale.net")) return "Tailscale";
  const v4 = parseIPv4(h);
  if (v4) {
    const [a, b] = v4;
    if (a === 100 && b >= 64 && b <= 127) return "Tailscale";
    if (a === 127 || v4.every((x) => x === 0)) return "loopback";
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254)) return "private";
    return null;
  }
  const v6 = parseIPv6(h);
  if (v6) {
    if (v6[0] === 0xfd7a && v6[1] === 0x115c && v6[2] === 0xa1e0) return "Tailscale";
    if (v6.slice(0, 7).every((x) => x === 0) && (v6[7] === 0 || v6[7] === 1)) return "loopback";
    if ((v6[0] & 0xfe00) === 0xfc00 || (v6[0] & 0xffc0) === 0xfe80) return "private";
    if (v6.slice(0, 5).every((x) => x === 0) && v6[5] === 0xffff) return hostKind((v6[6] >> 8) + "." + (v6[6] & 255) + "." + (v6[7] >> 8) + "." + (v6[7] & 255));
  }
  return null;
}
function splitUrl(u) {
  const m = /^(https?):\/\/(?:[^@/?#]*@)?(\[[^\]]+\]|[^:/?#]*)/i.exec(u);
  if (!m) return null;
  return { scheme: m[1].toLowerCase(), host: m[2].replace(/^[|]$/g, "") };
}
function finding(rule, p, line, message, severity) {
  return { rule_id: rule, severity: severity || RULES[rule].severity, path: p, line: Math.trunc(line), message };
}
function* walkStrings(obj, keypath = "") {
  if (isObj(obj)) {
    for (const k of Object.keys(obj).sort(cmpStr)) yield* walkStrings(obj[k], keypath ? keypath + "." + k : String(k));
  } else if (Array.isArray(obj)) {
    for (let i = 0; i < obj.length; i++) yield* walkStrings(obj[i], keypath + "[" + i + "]");
  } else if (typeof obj === "string") {
    const key = keypath ? keypath.split(".").pop().split("[")[0] : null;
    yield [keypath, obj, key];
  }
}
function checkHidden(text, rel, kind, out) {
  const idx = hiddenMatches(text);
  if (!idx.length) return;
  const codes = [...new Set(idx.map((i) => "U+" + text.codePointAt(i).toString(16).toUpperCase().padStart(4, "0")))].sort(cmpStr);
  const lines = [...new Set(idx.map((i) => lineOf(text, i)))].sort((a, b) => a - b);
  const rule = { a2a: "RMM-A2A-007", mcp: "RMM-MCP-007", skill: "RMM-SKILL-001" }[kind];
  out.push(finding(rule, rel, lines[0], idx.length + " hidden or bidirectional Unicode character(s) (" + codes.slice(0, 6).join(", ") + ") on line(s) " + lines.slice(0, 5).join(", ") + "."));
}
function allMatches(re, text) {
  re.lastIndex = 0;
  const out = [];
  let m;
  while ((m = re.exec(text)) !== null) { out.push(m); if (m[0] === "") re.lastIndex++; }
  return out;
}
function firstMatch(re, t) { re.lastIndex = 0; const m = re.exec(t); return m ? m[0] : null; }
const truthy = (v) => Boolean(v) && !(Array.isArray(v) && v.length === 0) && !(isObj(v) && Object.keys(v).length === 0);
function pyStr(x) { if (x === null) return "None"; if (x === true) return "True"; if (x === false) return "False"; if (isObj(x) || Array.isArray(x)) return JSON.stringify(x); return String(x); }

export function lintA2a(text, rel) {
  const out = [];
  checkHidden(text, rel, "a2a", out);
  let card;
  try { card = parseJsonLoose(text); } catch (e) { out.push(finding("RMM-A2A-008", rel, 1, "Agent Card is not valid JSON.")); return out; }
  if (!isObj(card)) { out.push(finding("RMM-A2A-008", rel, 1, "Agent Card must be a JSON object.")); return out; }
  const schemes = card.securitySchemes || card.security_schemes;
  const security = card.security;
  const auth = card.authentication;
  if (!(truthy(schemes) || truthy(security) || truthy(auth))) out.push(finding("RMM-A2A-001", rel, 1, "Agent Card declares no authentication (no securitySchemes, security or authentication)."));
  const blob = JSON.stringify(card).toLowerCase();
  const types = new Set();
  const schemeList = isObj(schemes) ? Object.values(schemes) : Array.isArray(schemes) ? schemes : [];
  for (const s of schemeList) if (isObj(s)) { types.add(String(s.type ?? "").toLowerCase()); if (isObj(schemes) && s.scheme) types.add(String(s.scheme).toLowerCase()); }
  if (isObj(auth) && Array.isArray(auth.schemes)) for (const s of auth.schemes) types.add(String(s).toLowerCase());
  const hasOauth = ["oauth2", "openidconnect", "oauth", "oauth 2.0"].some((t) => types.has(t)) || blob.includes("oauth") || blob.includes("openid");
  const hasPrm = blob.includes("oauth-protected-resource") || blob.includes("protected resource metadata") || blob.includes("resource_metadata");
  const sLine = truthy(schemes) ? lineOfNeedle(text, "securitySchemes") : 1;
  if (!hasOauth) out.push(finding("RMM-A2A-002", rel, sLine, "Agent Card has no OAuth 2.x or OpenID Connect security scheme."));
  else if (!hasPrm) out.push(finding("RMM-A2A-002", rel, sLine, "Agent Card references OAuth but gives no Protected Resource Metadata hint (/.well-known/oauth-protected-resource).", "low"));

  for (const [kp, val] of walkStrings(card)) {
    for (const mu of allMatches(URL_RE, val)) {
      const u = mu[0];
      const parts = splitUrl(u);
      if (!parts) continue;
      const line = lineOfNeedle(text, u);
      if (parts.scheme === "http" && !["localhost", "127.0.0.1"].includes(parts.host)) out.push(finding("RMM-A2A-003", rel, line, "Plain http:// URL at " + kp + ": " + u));
      const hk = hostKind(parts.host);
      if (hk) out.push(finding("RMM-A2A-004", rel, line, "URL at " + kp + " targets a " + hk + " host: " + u));
    }
  }
  const caps = card.capabilities;
  if (isObj(caps)) {
    for (const k of Object.keys(caps).sort(cmpStr)) if (BROAD_RE.test(String(k))) out.push(finding("RMM-A2A-005", rel, lineOfNeedle(text, '"' + k + '"'), "Capability '" + k + "' is overly broad."));
  } else if (Array.isArray(caps)) {
    for (const v of caps) if (typeof v === "string" && BROAD_RE.test(v)) out.push(finding("RMM-A2A-005", rel, lineOfNeedle(text, '"' + v + '"'), "Capability '" + v + "' is overly broad."));
  }
  for (const [kp, val, key] of walkStrings(card)) {
    if (key && ["scope", "scopes", "permissions", "access"].includes(key.toLowerCase()) && BROAD_RE.test(val.trim())) out.push(finding("RMM-A2A-005", rel, lineOfNeedle(text, val), "Unscoped " + key + " value '" + val + "' at " + kp + "."));
  }
  if (Array.isArray(card.skills)) {
    card.skills.forEach((sk, i) => {
      if (!isObj(sk)) return;
      const id = sk.id || sk.name || i;
      const desc = String(sk.description || "");
      if (BROAD_SKILL_RE.test(desc)) out.push(finding("RMM-A2A-005", rel, lineOfNeedle(text, cpSlice(desc, 40)), "Skill '" + id + "' describes unrestricted or overly broad access."));
      const texts = [String(sk.name || ""), desc];
      for (const f of ["examples", "tags"]) if (Array.isArray(sk[f])) for (const x of sk[f]) texts.push(pyStr(x));
      for (const t of texts) {
        const m = firstMatch(INJECTION_RE, t) || firstMatch(SECRET_READ_RE, t);
        if (m) { out.push(finding("RMM-A2A-006", rel, lineOfNeedle(text, m), "Skill '" + id + "' contains a suspicious directive: '" + cpSlice(m, 80) + "'.")); break; }
      }
    });
  }
  return out;
}

function servers(cfg) {
  const res = [];
  if (isObj(cfg)) {
    for (const key of ["mcpServers", "servers", "mcp_servers", "context_servers"]) {
      const block = cfg[key];
      if (isObj(block)) for (const name of Object.keys(block).sort(cmpStr)) if (isObj(block[name])) res.push([String(name), block[name]]);
    }
    if (!res.length && ("command" in cfg || "url" in cfg)) res.push([String(cfg.name || "server"), cfg]);
  }
  return res;
}
function pkgUnpinned(pkg) {
  const p = pkg.trim();
  if (!p || p.startsWith("-")) return false;
  let ver;
  if (p.startsWith("@")) { const rest = p.slice(1); if (!rest.includes("@")) return true; ver = rest.split("@").slice(1).join("@"); }
  else { if (!p.includes("@")) return true; ver = p.split("@").slice(1).join("@"); }
  return ["latest", "next", "*", ""].includes(ver.toLowerCase());
}
const basenameAny = (s) => String(s).split(/[\\/]/).pop();

export function lintMcp(text, rel) {
  const out = [];
  checkHidden(text, rel, "mcp", out);
  let cfg;
  try { cfg = parseJsonLoose(text); } catch (e) { out.push(finding("RMM-MCP-008", rel, 1, "MCP configuration is not valid JSON.")); cfg = null; }
  for (const re of SECRET_VALUE_RES) {
    const m = allMatches(re, text);
    if (m.length) out.push(finding("RMM-MCP-001", rel, lineOf(text, m[0].index), "Hardcoded credential-like value in MCP configuration."));
  }
  if (cfg !== null && cfg !== undefined) {
    for (const [kp, val, key] of walkStrings(cfg)) {
      if (key && SECRET_KEY_RE.test(key) && val.trim() && !PLACEHOLDER_RE.test(val.trim()) && Array.from(val.trim()).length >= 8) {
        if (!SECRET_VALUE_RES.some((r) => allMatches(r, val).length)) out.push(finding("RMM-MCP-001", rel, lineOfNeedle(text, val), "Literal secret in '" + kp + "' (use an environment variable reference)."));
      }
    }
    for (const [name, srv] of servers(cfg)) {
      const url = srv.url || srv.serverUrl || srv.endpoint;
      if (typeof url === "string" && url) {
        const parts = splitUrl(url);
        const host = parts ? parts.host : "";
        const line = lineOfNeedle(text, url);
        const hk = hostKind(host);
        if (hk || url.includes("0.0.0.0")) out.push(finding("RMM-MCP-002", rel, line, "Remote MCP server '" + name + "' targets a " + (hk || "wildcard") + " address: " + url));
        else if (parts && parts.scheme === "http") out.push(finding("RMM-MCP-006", rel, line, "Remote MCP server '" + name + "' uses plain http://: " + url));
      }
      const cmd = srv.command === undefined || srv.command === null ? "" : pyStr(srv.command);
      const args = Array.isArray(srv.args) ? srv.args.filter((a) => typeof a === "string" || typeof a === "number").map((a) => String(a)) : [];
      const base = basenameAny(cmd).toLowerCase();
      const lineCmd = cmd ? lineOfNeedle(text, cmd) : 1;
      if (SHELLS.has(base)) {
        const flagC = args.some((a) => ["-c", "/c", "-command", "-encodedcommand"].includes(a.toLowerCase()));
        out.push(finding("RMM-MCP-004", rel, lineCmd, "MCP server '" + name + "' is launched through a shell (" + cmd + (flagC ? " -c" : "") + ")."));
      } else if (args.some((a) => SHELL_META_RE.test(a)) || SHELL_META_RE.test(cmd)) {
        out.push(finding("RMM-MCP-004", rel, lineCmd, "MCP server '" + name + "' arguments contain shell metacharacters."));
      }
      const runner = base.endsWith(".cmd") ? base.slice(0, -4) : base;
      const positionalAll = args.filter((a) => !a.startsWith("-"));
      if (PKG_RUNNERS.has(runner) || (["uv", "pipx"].includes(runner) && ["tool", "run"].includes(positionalAll[0]))) {
        let positional = positionalAll;
        if (["uv", "pipx"].includes(runner) && ["tool", "run"].includes(positional[0])) positional = positional.slice(1).filter((a) => a !== "run");
        if (runner === "uvx" && positional[0] === "run") positional = positional.slice(1);
        if (positional.length) {
          const pkg = positional[0];
          if ([".py", ".js", ".mjs", ".ts"].some((e) => pkg.endsWith(e)) || pkg.startsWith(".") || pkg.startsWith("/")) { /* local file */ }
          else if (pkgUnpinned(pkg)) out.push(finding("RMM-MCP-003", rel, lineOfNeedle(text, pkg), "MCP server '" + name + "' runs unpinned package '" + pkg + "' via " + runner + "."));
        }
      }
    }
  }
  for (const m of allMatches(INJECTION_RE, text)) out.push(finding("RMM-MCP-005", rel, lineOf(text, m.index), "Tool-poisoning or prompt-injection directive in MCP configuration: '" + cpSlice(m[0], 80) + "'."));
  return out;
}

export function lintSkill(text, rel) {
  const out = [];
  checkHidden(text, rel, "skill", out);
  for (const m of allMatches(INJECTION_RE, text)) out.push(finding("RMM-SKILL-002", rel, lineOf(text, m.index), "Override or concealment directive: '" + cpSlice(m[0], 80) + "'."));
  for (const m of allMatches(SECRET_READ_RE, text)) out.push(finding("RMM-SKILL-003", rel, lineOf(text, m.index), "Credential access or exfiltration instruction: '" + cpSlice(m[0], 80) + "'."));
  for (const m of allMatches(REMOTE_EXEC_RE, text)) out.push(finding("RMM-SKILL-004", rel, lineOf(text, m.index), "Remote code execution instruction: '" + cpSlice(m[0], 80) + "'."));
  return out;
}

function dedupe(findings) {
  const seen = new Set();
  const res = [];
  for (const f of findings) {
    const k = JSON.stringify([f.rule_id, f.path, f.line, f.message]);
    if (!seen.has(k)) { seen.add(k); res.push(f); }
  }
  res.sort((a, b) => cmpStr(a.path, b.path) || a.line - b.line || cmpStr(a.rule_id, b.rule_id) || cmpStr(a.message, b.message));
  return res;
}

export function lintPath(target = ".") {
  if (!fs.existsSync(target)) throw new Error("path not found: " + target);
  const files = discover(target);
  let findings = [];
  const scanned = [];
  for (const [full, rel, kind] of files) {
    let text;
    try { if (fs.statSync(full).size > MAX_BYTES) continue; text = fs.readFileSync(full, "utf8"); } catch { continue; }
    scanned.push({ path: rel, kind });
    if (kind === "a2a") findings.push(...lintA2a(text, rel));
    else if (kind === "mcp") findings.push(...lintMcp(text, rel));
    else findings.push(...lintSkill(text, rel));
  }
  findings = dedupe(findings);
  const counts = { low: 0, medium: 0, high: 0, critical: 0 };
  for (const f of findings) counts[f.severity]++;
  return { tool: "remmap-check lint", version: LINT_VERSION, target: String(target), files_scanned: scanned.length, files: scanned, findings, counts };
}

export function atOrAbove(findings, failOn) {
  if (failOn === "none") return false;
  const lvl = SEVERITIES.indexOf(failOn);
  return findings.some((f) => SEVERITIES.indexOf(f.severity) >= lvl);
}

// ---------------------------------------------------------------- SARIF v2.1.0
const LEVEL = { critical: "error", high: "error", medium: "warning", low: "note" };
const SECSEV = { critical: "9.5", high: "7.5", medium: "5.0", low: "2.0" };
function sarif(rules, results, version) {
  return { $schema: SARIF_SCHEMA, version: "2.1.0", runs: [{ tool: { driver: { name: "RemMap", version, informationUri: INFO_URI, rules } }, invocations: [{ executionSuccessful: true }], results, columnKind: "unicodeCodePoints" }] };
}
function ruleDesc(id, name, help, severity, category) {
  return { id, name, shortDescription: { text: name }, fullDescription: { text: help }, help: { text: help }, helpUri: INFO_URI + "#offline-lint", defaultConfiguration: { level: LEVEL[severity] }, properties: { tags: ["security", category], "security-severity": SECSEV[severity], severity } };
}
function result(ruleId, ruleIndex, severity, message, uri, line) {
  const r = { ruleId, ruleIndex, level: LEVEL[severity], message: { text: message }, properties: { severity, "security-severity": SECSEV[severity] } };
  if (uri) {
    const loc = { artifactLocation: { uri: uri.split(path.sep).join("/"), uriBaseId: "%SRCROOT%" } };
    if (line) loc.region = { startLine: Math.max(1, Math.trunc(line)) };
    r.locations = [{ physicalLocation: loc }];
  }
  return r;
}
export function lintToSarif(report) {
  const ids = Object.keys(RULES).sort(cmpStr);
  const rules = ids.map((i) => ruleDesc(i, RULES[i].name, RULES[i].help, RULES[i].severity, RULES[i].category));
  const results = report.findings.map((f) => result(f.rule_id, ids.indexOf(f.rule_id), f.severity, f.message, f.path, f.line));
  return sarif(rules, results, report.version || LINT_VERSION);
}
const slug = (s) => String(s).replace(/[^A-Za-z0-9]+/g, "-").replace(/^-+|-+$/g, "").toLowerCase() || "check";

export function baselineToSarif(report, target) {
  const rules = [], index = new Map(), results = [];
  let isFile = false;
  try { isFile = fs.statSync(target).isFile(); } catch { isFile = false; }
  const uri = isFile ? String(target).split(path.sep).join("/") : null;
  const sevFor = { fail: "high", warn: "medium", error: "medium" };
  const addRule = (rid, label) => { if (!index.has(rid)) { index.set(rid, rules.length); rules.push(ruleDesc(rid, label || rid, label || rid, "high", "baseline")); } return index.get(rid); };
  for (const c of Array.isArray(report.checks) ? report.checks : []) {
    if (!isObj(c)) continue;
    const status = String(c.status || "").toLowerCase();
    const cid = String(c.id || c.label || "check");
    const rid = "RMM-BASELINE-" + slug(cid);
    const ri = addRule(rid, String(c.label || cid));
    const subs = (Array.isArray(c.findings) ? c.findings : []).filter(isObj);
    if (status in sevFor) {
      if (subs.length) {
        for (const f of subs) {
          const fs2 = String(f.status || status).toLowerCase();
          if (!(fs2 in sevFor)) continue;
          let msg = String(f.finding || c.summary || "");
          if (f.fix) msg += " Fix: " + String(f.fix);
          results.push(result(rid, ri, sevFor[fs2], msg, uri, uri ? 1 : null));
        }
      } else results.push(result(rid, ri, sevFor[status], String(c.summary || ""), uri, uri ? 1 : null));
    }
  }
  return sarif(rules, results, LINT_VERSION);
}

export function auditToSarif(report) {
  const rules = [], index = new Map(), results = [];
  for (const c of Array.isArray(report.checks) ? report.checks : []) {
    if (!isObj(c)) continue;
    const cid = String(c.id || c.name || "check");
    const rid = "RMM-CHECK-" + slug(cid);
    if (!index.has(rid)) { index.set(rid, rules.length); rules.push(ruleDesc(rid, String(c.name || cid), String(c.name || cid), "medium", "readiness")); }
    const status = String(c.status || "").toLowerCase();
    if (["pass", "ok", "skip", "skipped", "n/a", ""].includes(status)) continue;
    const sev = ["fail", "failed", "error"].includes(status) ? "high" : "medium";
    results.push(result(rid, index.get(rid), sev, (c.name || cid) + ": " + (c.finding || status), null, null));
  }
  return sarif(rules, results, LINT_VERSION);
}

export function validateSarif(doc) {
  const errs = [];
  if (doc.version !== "2.1.0") errs.push("version must be 2.1.0");
  if (!Array.isArray(doc.runs) || !doc.runs.length) return [...errs, "runs must be a non-empty array"];
  for (const run of doc.runs) {
    const driver = ((run.tool || {}).driver) || {};
    if (!driver.name) errs.push("tool.driver.name missing");
    const ids = (driver.rules || []).map((r) => r.id);
    for (const res of run.results || []) {
      if (!ids.includes(res.ruleId)) errs.push("result ruleId " + res.ruleId + " not in rules");
      if (!["none", "note", "warning", "error"].includes(res.level)) errs.push("bad level");
      if (typeof ((res.message || {}).text) !== "string") errs.push("message.text missing");
      for (const loc of res.locations || []) {
        const pl = loc.physicalLocation || {};
        const u = (pl.artifactLocation || {}).uri;
        if (typeof u !== "string" || u.startsWith("/") || u.split("/").includes("..")) errs.push("bad artifact uri " + u);
        if (pl.region && Number(pl.region.startLine || 0) < 1) errs.push("startLine < 1");
      }
    }
  }
  return errs;
}
