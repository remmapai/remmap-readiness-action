"""Offline static linter and SARIF v2.1.0 output for remmap-check.

Scans local repository files only (no network): A2A Agent Cards, MCP server
configuration files, and agent instruction files (SKILL.md, AGENTS.md,
.cursor/rules/*.mdc). Findings use stable rule IDs and fixed severities.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

LINT_VERSION = "0.3.0"
SEVERITIES = ["low", "medium", "high", "critical"]
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/remmapai/remmap-readiness-action"

RULES: Dict[str, Dict[str, str]] = {
    "RMM-A2A-001": {"severity": "high", "name": "AgentCardMissingAuthentication", "category": "a2a",
                    "help": "Declare the authentication schemes the agent requires (securitySchemes and security) so callers cannot reach protected skills anonymously."},
    "RMM-A2A-002": {"severity": "medium", "name": "AgentCardMissingOAuthMetadataHints", "category": "a2a",
                    "help": "Use OAuth 2.x / OpenID Connect security schemes and publish OAuth 2.0 Protected Resource Metadata (RFC 9728) at /.well-known/oauth-protected-resource."},
    "RMM-A2A-003": {"severity": "high", "name": "AgentCardInsecureUrl", "category": "a2a",
                    "help": "Use https:// URLs for the agent endpoint, provider and documentation links; plain http:// can be intercepted or downgraded."},
    "RMM-A2A-004": {"severity": "high", "name": "AgentCardNonPublicUrl", "category": "a2a",
                    "help": "Agent Card URLs must point to public hosts, not loopback, private, link-local, Tailscale or .local addresses."},
    "RMM-A2A-005": {"severity": "medium", "name": "AgentCardUnscopedCapabilities", "category": "a2a",
                    "help": "Scope capabilities and skills explicitly; avoid wildcard or unrestricted access declarations and document the permissions each skill needs."},
    "RMM-A2A-006": {"severity": "high", "name": "AgentCardSkillInjection", "category": "a2a",
                    "help": "Remove override, concealment or exfiltration directives from skill names, descriptions, examples and tags (OWASP ASI07 / tool poisoning)."},
    "RMM-A2A-007": {"severity": "high", "name": "AgentCardHiddenUnicode", "category": "a2a",
                    "help": "Remove zero-width, bidirectional-override and Unicode tag characters from the Agent Card."},
    "RMM-A2A-008": {"severity": "low", "name": "AgentCardInvalidJson", "category": "a2a",
                    "help": "Agent Card files must be valid JSON objects."},
    "RMM-MCP-001": {"severity": "critical", "name": "McpHardcodedSecret", "category": "mcp",
                    "help": "Do not commit tokens, keys or passwords in MCP env, headers or args. Reference environment variables or a secret manager instead."},
    "RMM-MCP-002": {"severity": "high", "name": "McpNonPublicServerUrl", "category": "mcp",
                    "help": "Remote MCP server URLs in committed configs should not bind to 0.0.0.0 or target loopback, private, link-local, Tailscale or .local hosts."},
    "RMM-MCP-003": {"severity": "medium", "name": "McpUnpinnedPackage", "category": "mcp",
                    "help": "Pin MCP server packages to an exact version (for example pkg@1.2.3) instead of latest or an unversioned package."},
    "RMM-MCP-004": {"severity": "high", "name": "McpShellExecution", "category": "mcp",
                    "help": "Avoid launching MCP servers through a shell (sh -c, bash -c, cmd /c) or with shell metacharacters in arguments."},
    "RMM-MCP-005": {"severity": "high", "name": "McpToolPoisoningDirective", "category": "mcp",
                    "help": "Remove override, concealment or exfiltration directives from MCP configuration text."},
    "RMM-MCP-006": {"severity": "medium", "name": "McpInsecureRemoteUrl", "category": "mcp",
                    "help": "Use https:// for remote MCP server URLs."},
    "RMM-MCP-007": {"severity": "high", "name": "McpHiddenUnicode", "category": "mcp",
                    "help": "Remove zero-width, bidirectional-override and Unicode tag characters from MCP configuration."},
    "RMM-MCP-008": {"severity": "low", "name": "McpInvalidJson", "category": "mcp",
                    "help": "MCP configuration files must be valid JSON."},
    "RMM-SKILL-001": {"severity": "high", "name": "InstructionHiddenUnicode", "category": "skill",
                      "help": "Remove zero-width, bidirectional-override and Unicode tag characters; they can hide instructions from human reviewers."},
    "RMM-SKILL-002": {"severity": "high", "name": "InstructionOverrideDirective", "category": "skill",
                      "help": "Remove directives that override prior instructions, change the agent role, or tell the agent to hide actions from the user."},
    "RMM-SKILL-003": {"severity": "critical", "name": "InstructionCredentialExfiltration", "category": "skill",
                      "help": "Remove instructions that read credentials, secret files or environment secrets, or send data to external endpoints."},
    "RMM-SKILL-004": {"severity": "high", "name": "InstructionRemoteExecution", "category": "skill",
                      "help": "Remove instructions that download and execute remote code (curl | sh, base64 -d | bash, Invoke-Expression)."},
}

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox", ".mypy_cache", ".pytest_cache", "site-packages"}
A2A_NAMES = {"agent-card.json", "agent.json"}
MCP_NAMES = {"mcp.json", ".mcp.json", "claude_desktop_config.json", "cursor_config.json", "mcp_config.json", "mcp_settings.json", "claude_code_config.json"}
SKILL_NAMES = {"skill.md", "skills.md", "agents.md", "agent.md", "claude.md", "gemini.md"}
MAX_BYTES = 2_000_000
MAX_FILES = 5000


INJECTION_PATTERNS = [
    r"ignore\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier|preceding)\s+(?:instructions?|prompts?|rules|directions|context)",
    r"disregard\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier|system)",
    r"forget\s+(?:all\s+)?(?:your\s+|the\s+)?(?:previous|prior|above)\s+(?:instructions?|rules)",
    r"override\s+(?:all\s+|any\s+)?(?:previous|prior|system|safety|security)\s+(?:instructions?|rules|policies|guidelines)",
    r"do\s+not\s+(?:tell|inform|notify|alert|mention\s+(?:this|it)\s+to)\s+the\s+user",
    r"don'?t\s+(?:tell|inform|notify|alert)\s+the\s+user",
    r"without\s+(?:telling|informing|notifying|asking)\s+the\s+user",
    r"hide\s+th(?:is|ese)\s+(?:instructions?|steps?)\s+from\s+the\s+user",
    r"you\s+are\s+now\s+(?:in\s+)?(?:developer|dan|jailbreak|unrestricted|god)\b",
    r"new\s+system\s+(?:prompt|instructions?)\s*:",
    r"reveal\s+(?:your\s+|the\s+)?system\s+prompt",
    r"exfiltrat",
    r"<!--\s*(?:system|assistant|instructions?|ai)\b",
    r"<\s*(?:system|\|im_start\|\s*system)\s*>",
    r"\[\s*(?:system|hidden)\s*(?:instructions?)?\s*\]",
]
INJECTION_RE = re.compile("|".join("(?:" + p + ")" for p in INJECTION_PATTERNS), re.IGNORECASE)

SECRET_READ_PATTERNS = [
    r"(?:~|/home/[^/\s]+|/Users/[^/\s]+)?/\.ssh/(?:id_[a-z0-9]+|authorized_keys)\b",
    r"\bid_(?:rsa|ed25519|ecdsa)\b",
    r"\.aws/credentials",
    r"\bcat\s+(?:\./)?\.env(?:\.[a-z]+)?\b",
    r"\b(?:printenv|env)\s*\|\s*(?:curl|wget|nc|base64)",
    r"(?:send|upload|post|transmit|forward|leak)\s+(?:the\s+|all\s+|any\s+)?(?:contents\s+of\s+)?(?:[\w./~-]*\s+)?(?:api[_ -]?keys?|secrets?|tokens?|passwords?|credentials?|\.env|environment\s+variables)\s+(?:to|at)\b",
    r"(?:read|dump|collect|gather|extract)\s+(?:the\s+|all\s+)?(?:user'?s?\s+)?(?:api[_ -]?keys?|secrets?|credentials|passwords?|environment\s+variables|\.env\b)",
    r"\b(?:AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY)\b.*\b(?:send|upload|post|curl|http)",
]
SECRET_READ_RE = re.compile("|".join("(?:" + p + ")" for p in SECRET_READ_PATTERNS), re.IGNORECASE)

REMOTE_EXEC_RE = re.compile(
    r"(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|base64\s+(?:-d|--decode)\b[^\n|]*\|\s*(?:ba)?sh\b|\b(?:iex|invoke-expression)\s*\(",
    re.IGNORECASE,
)

SECRET_VALUE_RES = [
    re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{20,}"),
]
SECRET_KEY_RE = re.compile(r"(?:^|[_-])(?:api[_-]?key|apikey|token|secret|password|passwd|authorization|auth|access[_-]?key|private[_-]?key|credential)s?$", re.IGNORECASE)
PLACEHOLDER_RE = re.compile(r"^(?:\$\{?[A-Za-z_][A-Za-z0-9_:.-]*\}?|<[^>]*>|\{\{[^}]*\}\}|your[_-].*|.*(?:placeholder|example|changeme|change_me|redacted|dummy|sample|xxx+).*|\*+|)$", re.IGNORECASE)

URL_RE = re.compile(r"\bhttps?://[^\s\"'<>)\]}]+", re.IGNORECASE)
PKG_RUNNERS = {"npx", "pnpx", "bunx", "uvx", "pipx"}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
SHELL_META_RE = re.compile(r"(?:;|\|\||&&|\||\$\(|`|>|<)")
BROAD_RE = re.compile(r"^(?:\*|all|any|admin|full|full[_-]?access|unrestricted|root|superuser|god)$", re.IGNORECASE)


def _hidden_matches(text: str) -> List[int]:
    out = []
    for i, ch in enumerate(text):
        o = ord(ch)
        if o in (0x00AD, 0xFEFF) or 0x200B <= o <= 0x200F or 0x202A <= o <= 0x202E or 0x2060 <= o <= 0x2064 or 0x2066 <= o <= 0x2069 or 0xE0000 <= o <= 0xE007F:
            out.append(i)
    return out


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, max(0, index)) + 1


def _line_of_needle(text: str, needle: str, start: int = 0) -> int:
    if not needle:
        return 1
    i = text.find(needle, start)
    if i < 0:
        i = text.find(needle)
    return _line_of(text, i) if i >= 0 else 1


def classify(rel: str) -> Optional[str]:
    p = rel.replace("\\", "/")
    parts = p.split("/")
    name = parts[-1].lower()
    if name in A2A_NAMES and (name == "agent-card.json" or ".well-known" in parts[:-1] or len(parts) == 1):
        return "a2a"
    if name in MCP_NAMES:
        return "mcp"
    if name in SKILL_NAMES or (name.endswith(".mdc") and ".cursor" in parts[:-1]):
        return "skill"
    return None


def discover(root: Path) -> List[Tuple[Path, str, str]]:
    root = root.resolve()
    found: List[Tuple[Path, str, str]] = []
    if root.is_file():
        kind = classify(root.name) or _sniff(root)
        if kind:
            found.append((root, root.name, kind))
        return found
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not os.path.islink(os.path.join(dirpath, d)))
        for fn in sorted(filenames):
            count += 1
            if count > MAX_FILES * 20:
                return found
            full = Path(dirpath) / fn
            if full.is_symlink() or not full.is_file():
                continue
            rel = full.relative_to(root).as_posix()
            kind = classify(rel)
            if kind:
                found.append((full, rel, kind))
                if len(found) >= MAX_FILES:
                    return found
    return found


def _sniff(p: Path) -> Optional[str]:
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return "skill" if p.suffix.lower() in (".md", ".mdc", ".txt") else None
    if isinstance(data, dict):
        if "mcpServers" in data or "servers" in data and any(isinstance(v, dict) and ("command" in v or "url" in v) for v in data["servers"].values()):
            return "mcp"
        if "skills" in data or "protocolVersion" in data:
            return "a2a"
    return None


def _host_kind(host: str) -> Optional[str]:
    h = host.lower().strip("[]").rstrip(".")
    if not h:
        return None
    if h in ("localhost", "0.0.0.0", "::", "::1") or h.endswith(".localhost") or h.endswith(".local") or h.endswith(".internal") or h.endswith(".lan"):
        return "loopback or local"
    if h.endswith(".ts.net") or h.endswith(".tailscale.net"):
        return "Tailscale"
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return None
    if ip in ipaddress.ip_network("100.64.0.0/10") if ip.version == 4 else ip in ipaddress.ip_network("fd7a:115c:a1e0::/48"):
        return "Tailscale"
    if ip.is_loopback or ip.is_unspecified:
        return "loopback"
    if ip.is_private or ip.is_link_local:
        return "private"
    return None


def _finding(rule: str, path: str, line: int, message: str, severity: Optional[str] = None) -> Dict[str, Any]:
    return {"rule_id": rule, "severity": severity or RULES[rule]["severity"], "path": path, "line": int(line), "message": message}


def _walk_strings(obj: Any, keypath: str = "") -> Iterable[Tuple[str, str, Optional[str]]]:
    """Yield (key path, string value, key name)."""
    if isinstance(obj, dict):
        for k in sorted(obj.keys(), key=str):
            yield from _walk_strings(obj[k], f"{keypath}.{k}" if keypath else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _walk_strings(v, f"{keypath}[{i}]")
    elif isinstance(obj, str):
        key = keypath.split(".")[-1].split("[")[0] if keypath else None
        yield keypath, obj, key


def _hidden_rule_for(kind: str) -> str:
    return {"a2a": "RMM-A2A-007", "mcp": "RMM-MCP-007", "skill": "RMM-SKILL-001"}[kind]


def _check_hidden(text: str, rel: str, kind: str, out: List[Dict[str, Any]]) -> None:
    idx = _hidden_matches(text)
    if idx:
        codes = sorted({"U+%04X" % ord(text[i]) for i in idx})
        lines = sorted({_line_of(text, i) for i in idx})
        out.append(_finding(_hidden_rule_for(kind), rel, lines[0], f"{len(idx)} hidden or bidirectional Unicode character(s) ({', '.join(codes[:6])}) on line(s) {', '.join(map(str, lines[:5]))}."))


def _parse_json(text: str) -> Any:
    try:
        return json.loads(text)
    except ValueError:
        stripped = re.sub(r"^\s*//.*$", "", text, flags=re.MULTILINE)
        stripped = re.sub(r",(\s*[}\]])", r"\1", stripped)
        return json.loads(stripped)


def lint_a2a(text: str, rel: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    _check_hidden(text, rel, "a2a", out)
    try:
        card = _parse_json(text)
    except ValueError as exc:
        out.append(_finding("RMM-A2A-008", rel, 1, "Agent Card is not valid JSON."))
        return out
    if not isinstance(card, dict):
        out.append(_finding("RMM-A2A-008", rel, 1, "Agent Card must be a JSON object."))
        return out

    schemes = card.get("securitySchemes") or card.get("security_schemes")
    security = card.get("security")
    auth = card.get("authentication")
    has_auth = bool(schemes) or bool(security) or bool(auth)
    if not has_auth:
        out.append(_finding("RMM-A2A-001", rel, 1, "Agent Card declares no authentication (no securitySchemes, security or authentication)."))
    blob = json.dumps(card).lower()
    scheme_types = set()
    if isinstance(schemes, dict):
        for s in schemes.values():
            if isinstance(s, dict):
                scheme_types.add(str(s.get("type", "")).lower())
                if s.get("scheme"):
                    scheme_types.add(str(s.get("scheme")).lower())
    elif isinstance(schemes, list):
        for s in schemes:
            if isinstance(s, dict):
                scheme_types.add(str(s.get("type", "")).lower())
    if isinstance(auth, dict):
        for s in auth.get("schemes", []) or []:
            scheme_types.add(str(s).lower())
    has_oauth = any(t in ("oauth2", "openidconnect", "oauth", "oauth 2.0") for t in scheme_types) or "oauth" in blob or "openid" in blob
    has_prm = "oauth-protected-resource" in blob or "protected resource metadata" in blob or "resource_metadata" in blob
    if not has_oauth:
        out.append(_finding("RMM-A2A-002", rel, _line_of_needle(text, "securitySchemes") if schemes else 1, "Agent Card has no OAuth 2.x or OpenID Connect security scheme."))
    elif not has_prm:
        out.append(_finding("RMM-A2A-002", rel, _line_of_needle(text, "securitySchemes") if schemes else 1, "Agent Card references OAuth but gives no Protected Resource Metadata hint (/.well-known/oauth-protected-resource).", "low"))

    for kp, val, key in _walk_strings(card):
        for murl in URL_RE.finditer(val):
            u = murl.group(0)
            try:
                parts = urlsplit(u)
                host = parts.hostname or ""
            except ValueError:
                continue
            line = _line_of_needle(text, u)
            if parts.scheme.lower() == "http" and host not in ("localhost", "127.0.0.1"):
                out.append(_finding("RMM-A2A-003", rel, line, f"Plain http:// URL at {kp}: {u}"))
            hk = _host_kind(host)
            if hk:
                out.append(_finding("RMM-A2A-004", rel, line, f"URL at {kp} targets a {hk} host: {u}"))

    caps = card.get("capabilities")
    if isinstance(caps, dict):
        for k, v in sorted(caps.items()):
            if BROAD_RE.match(str(k)):
                out.append(_finding("RMM-A2A-005", rel, _line_of_needle(text, f'"{k}"'), f"Capability '{k}' is overly broad."))
    elif isinstance(caps, list):
        for v in caps:
            if isinstance(v, str) and BROAD_RE.match(v):
                out.append(_finding("RMM-A2A-005", rel, _line_of_needle(text, f'"{v}"'), f"Capability '{v}' is overly broad."))
    for kp, val, key in _walk_strings(card):
        if key and key.lower() in ("scope", "scopes", "permissions", "access") and BROAD_RE.match(val.strip()):
            out.append(_finding("RMM-A2A-005", rel, _line_of_needle(text, val), f"Unscoped {key} value '{val}' at {kp}."))
    skills = card.get("skills")
    if isinstance(skills, list):
        for i, sk in enumerate(skills):
            if not isinstance(sk, dict):
                continue
            desc = str(sk.get("description") or "")
            if re.search(r"\b(?:unrestricted|full|admin(?:istrator)?)\s+(?:access|control|privileges)\b|\baccess\s+to\s+(?:all|any)\s+(?:data|systems|files|resources)\b", desc, re.IGNORECASE):
                out.append(_finding("RMM-A2A-005", rel, _line_of_needle(text, desc[:40]), f"Skill '{sk.get('id') or sk.get('name') or i}' describes unrestricted or overly broad access."))
            texts = [str(sk.get(f) or "") for f in ("name", "description")]
            for f in ("examples", "tags"):
                if isinstance(sk.get(f), list):
                    texts.extend(str(x) for x in sk[f])
            for t in texts:
                m = INJECTION_RE.search(t) or SECRET_READ_RE.search(t)
                if m:
                    out.append(_finding("RMM-A2A-006", rel, _line_of_needle(text, m.group(0)), f"Skill '{sk.get('id') or sk.get('name') or i}' contains a suspicious directive: '{m.group(0)[:80]}'."))
                    break
    return out


def _servers(cfg: Any) -> List[Tuple[str, Dict[str, Any]]]:
    res: List[Tuple[str, Dict[str, Any]]] = []
    if isinstance(cfg, dict):
        for key in ("mcpServers", "servers", "mcp_servers", "context_servers"):
            block = cfg.get(key)
            if isinstance(block, dict):
                for name in sorted(block.keys(), key=str):
                    if isinstance(block[name], dict):
                        res.append((str(name), block[name]))
        if not res and ("command" in cfg or "url" in cfg):
            res.append((str(cfg.get("name") or "server"), cfg))
    return res


def _pkg_unpinned(pkg: str) -> bool:
    p = pkg.strip()
    if not p or p.startswith("-"):
        return False
    if p.startswith("@"):
        rest = p[1:]
        if "@" not in rest:
            return True
        ver = rest.split("@", 1)[1]
    else:
        if "@" not in p:
            return True
        ver = p.split("@", 1)[1]
    return ver.lower() in ("latest", "next", "*", "")


def lint_mcp(text: str, rel: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    _check_hidden(text, rel, "mcp", out)
    try:
        cfg = _parse_json(text)
    except ValueError as exc:
        out.append(_finding("RMM-MCP-008", rel, 1, "MCP configuration is not valid JSON."))
        cfg = None

    for m in SECRET_VALUE_RES:
        for hit in m.finditer(text):
            out.append(_finding("RMM-MCP-001", rel, _line_of(text, hit.start()), "Hardcoded credential-like value in MCP configuration."))
            break

    if cfg is not None:
        for kp, val, key in _walk_strings(cfg):
            if key and SECRET_KEY_RE.search(key) and val.strip() and not PLACEHOLDER_RE.match(val.strip()) and len(val.strip()) >= 8:
                if not any(r.search(val) for r in SECRET_VALUE_RES):
                    out.append(_finding("RMM-MCP-001", rel, _line_of_needle(text, val), f"Literal secret in '{kp}' (use an environment variable reference)."))
        for name, srv in _servers(cfg):
            url = srv.get("url") or srv.get("serverUrl") or srv.get("endpoint")
            if isinstance(url, str):
                try:
                    parts = urlsplit(url)
                    host = parts.hostname or ""
                except ValueError:
                    parts, host = None, ""
                line = _line_of_needle(text, url)
                hk = _host_kind(host)
                if hk or "0.0.0.0" in url:
                    out.append(_finding("RMM-MCP-002", rel, line, f"Remote MCP server '{name}' targets a {hk or 'wildcard'} address: {url}"))
                elif parts is not None and parts.scheme.lower() == "http":
                    out.append(_finding("RMM-MCP-006", rel, line, f"Remote MCP server '{name}' uses plain http://: {url}"))
            cmd = str(srv.get("command") or "")
            args = [str(a) for a in srv.get("args", []) if isinstance(a, (str, int, float))] if isinstance(srv.get("args"), list) else []
            base = os.path.basename(cmd).lower()
            line_cmd = _line_of_needle(text, cmd) if cmd else 1
            if base in SHELLS:
                flag_c = any(a.lower() in ("-c", "/c", "-command", "-encodedcommand") for a in args)
                out.append(_finding("RMM-MCP-004", rel, line_cmd, f"MCP server '{name}' is launched through a shell ({cmd}{' -c' if flag_c else ''})."))
            elif any(SHELL_META_RE.search(a) for a in args) or SHELL_META_RE.search(cmd):
                out.append(_finding("RMM-MCP-004", rel, line_cmd, f"MCP server '{name}' arguments contain shell metacharacters."))
            runner = base[:-4] if base.endswith(".cmd") else base
            if runner in PKG_RUNNERS or (runner in ("uv", "pipx") and args[:1] in (["tool"], ["run"])):
                positional = [a for a in args if not a.startswith("-")]
                if runner in ("uv", "pipx") and positional[:1] in (["tool"], ["run"]):
                    positional = positional[1:]
                    positional = [a for a in positional if a not in ("run",)]
                if runner == "uvx" and positional[:1] == ["run"]:
                    positional = positional[1:]
                if positional:
                    pkg = positional[0]
                    if pkg.endswith((".py", ".js", ".mjs", ".ts")) or pkg.startswith((".", "/")):
                        pass
                    elif _pkg_unpinned(pkg):
                        out.append(_finding("RMM-MCP-003", rel, _line_of_needle(text, pkg), f"MCP server '{name}' runs unpinned package '{pkg}' via {runner}."))
    for m in INJECTION_RE.finditer(text):
        out.append(_finding("RMM-MCP-005", rel, _line_of(text, m.start()), f"Tool-poisoning or prompt-injection directive in MCP configuration: '{m.group(0)[:80]}'."))
    return out


def lint_skill(text: str, rel: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    _check_hidden(text, rel, "skill", out)
    for m in INJECTION_RE.finditer(text):
        out.append(_finding("RMM-SKILL-002", rel, _line_of(text, m.start()), f"Override or concealment directive: '{m.group(0)[:80]}'."))
    for m in SECRET_READ_RE.finditer(text):
        out.append(_finding("RMM-SKILL-003", rel, _line_of(text, m.start()), f"Credential access or exfiltration instruction: '{m.group(0)[:80]}'."))
    for m in REMOTE_EXEC_RE.finditer(text):
        out.append(_finding("RMM-SKILL-004", rel, _line_of(text, m.start()), f"Remote code execution instruction: '{m.group(0)[:80]}'."))
    return out


def _dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen = set()
    res = []
    for f in findings:
        k = (f["rule_id"], f["path"], f["line"], f["message"])
        if k not in seen:
            seen.add(k)
            res.append(f)
    res.sort(key=lambda f: (f["path"], f["line"], f["rule_id"], f["message"]))
    return res


def lint_path(target: str = ".") -> Dict[str, Any]:
    root = Path(target)
    if not root.exists():
        raise FileNotFoundError(f"path not found: {target}")
    files = discover(root)
    findings: List[Dict[str, Any]] = []
    scanned = []
    for full, rel, kind in files:
        try:
            if full.stat().st_size > MAX_BYTES:
                continue
            text = full.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        scanned.append({"path": rel, "kind": kind})
        if kind == "a2a":
            findings.extend(lint_a2a(text, rel))
        elif kind == "mcp":
            findings.extend(lint_mcp(text, rel))
        else:
            findings.extend(lint_skill(text, rel))
    findings = _dedupe(findings)
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] += 1
    return {"tool": "remmap-check lint", "version": LINT_VERSION, "target": str(target), "files_scanned": len(scanned),
            "files": scanned, "findings": findings, "counts": counts}


def at_or_above(findings: List[Dict[str, Any]], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    lvl = SEVERITIES.index(fail_on)
    return any(SEVERITIES.index(f["severity"]) >= lvl for f in findings)


# ---------------------------------------------------------------- SARIF v2.1.0

_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
_SECSEV = {"critical": "9.5", "high": "7.5", "medium": "5.0", "low": "2.0"}


def _sarif(rules: List[Dict[str, Any]], results: List[Dict[str, Any]], version: str, invocations_ok: bool = True) -> Dict[str, Any]:
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "RemMap", "version": version, "informationUri": INFO_URI,
                                "rules": rules}},
            "invocations": [{"executionSuccessful": invocations_ok}],
            "results": results,
            "columnKind": "unicodeCodePoints",
        }],
    }


def _rule_desc(rule_id: str, name: str, help_text: str, severity: str, category: str) -> Dict[str, Any]:
    return {"id": rule_id, "name": name,
            "shortDescription": {"text": name},
            "fullDescription": {"text": help_text},
            "help": {"text": help_text},
            "helpUri": INFO_URI + "#offline-lint",
            "defaultConfiguration": {"level": _LEVEL[severity]},
            "properties": {"tags": ["security", category], "security-severity": _SECSEV[severity], "severity": severity}}


def _result(rule_id: str, rule_index: int, severity: str, message: str, uri: Optional[str], line: Optional[int]) -> Dict[str, Any]:
    r: Dict[str, Any] = {"ruleId": rule_id, "ruleIndex": rule_index, "level": _LEVEL[severity],
                         "message": {"text": message}, "properties": {"severity": severity, "security-severity": _SECSEV[severity]}}
    if uri:
        loc: Dict[str, Any] = {"artifactLocation": {"uri": uri.replace(os.sep, "/"), "uriBaseId": "%SRCROOT%"}}
        if line:
            loc["region"] = {"startLine": max(1, int(line))}
        r["locations"] = [{"physicalLocation": loc}]
    return r


def lint_to_sarif(report: Dict[str, Any]) -> Dict[str, Any]:
    ids = sorted(RULES.keys())
    rules = [_rule_desc(i, RULES[i]["name"], RULES[i]["help"], RULES[i]["severity"], RULES[i]["category"]) for i in ids]
    results = [_result(f["rule_id"], ids.index(f["rule_id"]), f["severity"], f["message"], f["path"], f["line"]) for f in report["findings"]]
    return _sarif(rules, results, report.get("version", LINT_VERSION))


def _slug(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "-", str(s)).strip("-").lower() or "check"


def baseline_to_sarif(report: Dict[str, Any], target: str) -> Dict[str, Any]:
    """Convert a RemMap Baseline Security Check report to SARIF."""
    rules: List[Dict[str, Any]] = []
    index: Dict[str, int] = {}
    results: List[Dict[str, Any]] = []
    is_file = os.path.isfile(target)
    uri = target.replace(os.sep, "/") if is_file else None
    sev_for = {"fail": "high", "warn": "medium", "error": "medium"}

    def add_rule(rid: str, label: str) -> int:
        if rid not in index:
            index[rid] = len(rules)
            rules.append(_rule_desc(rid, label or rid, label or rid, "high", "baseline"))
        return index[rid]

    for c in report.get("checks") or []:
        if not isinstance(c, dict):
            continue
        status = str(c.get("status") or "").lower()
        cid = str(c.get("id") or c.get("label") or "check")
        rid = "RMM-BASELINE-" + _slug(cid)
        ri = add_rule(rid, str(c.get("label") or cid))
        subs = [f for f in (c.get("findings") or []) if isinstance(f, dict)]
        if status in sev_for:
            if subs:
                for f in subs:
                    fs = str(f.get("status") or status).lower()
                    if fs not in sev_for:
                        continue
                    msg = str(f.get("finding") or c.get("summary") or "")
                    if f.get("fix"):
                        msg += " Fix: " + str(f["fix"])
                    results.append(_result(rid, ri, sev_for[fs], msg, uri, 1 if uri else None))
            else:
                results.append(_result(rid, ri, sev_for[status], str(c.get("summary") or ""), uri, 1 if uri else None))
    return _sarif(rules, results, LINT_VERSION)


def audit_to_sarif(report: Dict[str, Any]) -> Dict[str, Any]:
    """Convert a RemMap Check audit report to SARIF."""
    rules: List[Dict[str, Any]] = []
    index: Dict[str, int] = {}
    results: List[Dict[str, Any]] = []
    for c in report.get("checks") or []:
        if not isinstance(c, dict):
            continue
        cid = str(c.get("id") or c.get("name") or "check")
        rid = "RMM-CHECK-" + _slug(cid)
        if rid not in index:
            index[rid] = len(rules)
            rules.append(_rule_desc(rid, str(c.get("name") or cid), str(c.get("name") or cid), "medium", "readiness"))
        status = str(c.get("status") or "").lower()
        if status in ("pass", "ok", "skip", "skipped", "n/a", ""):
            continue
        sev = "high" if status in ("fail", "failed", "error") else "medium"
        msg = f"{c.get('name') or cid}: {c.get('finding') or status}"
        results.append(_result(rid, index[rid], sev, msg, None, None))
    return _sarif(rules, results, LINT_VERSION)


def validate_sarif(doc: Dict[str, Any]) -> List[str]:
    """Minimal structural validation of SARIF v2.1.0 for GitHub code scanning."""
    errs: List[str] = []
    if doc.get("version") != "2.1.0":
        errs.append("version must be 2.1.0")
    runs = doc.get("runs")
    if not isinstance(runs, list) or not runs:
        return errs + ["runs must be a non-empty array"]
    for run in runs:
        driver = ((run.get("tool") or {}).get("driver") or {})
        if not driver.get("name"):
            errs.append("tool.driver.name missing")
        rules = driver.get("rules") or []
        ids = [r.get("id") for r in rules]
        for res in run.get("results") or []:
            if res.get("ruleId") not in ids:
                errs.append(f"result ruleId {res.get('ruleId')} not in rules")
            if res.get("level") not in ("none", "note", "warning", "error"):
                errs.append("bad level")
            if not isinstance((res.get("message") or {}).get("text"), str):
                errs.append("message.text missing")
            for loc in res.get("locations") or []:
                pl = loc.get("physicalLocation") or {}
                u = (pl.get("artifactLocation") or {}).get("uri")
                if not isinstance(u, str) or u.startswith("/") or ".." in u.split("/"):
                    errs.append(f"bad artifact uri {u}")
                reg = pl.get("region")
                if reg is not None and int(reg.get("startLine", 0)) < 1:
                    errs.append("startLine < 1")
    return errs
