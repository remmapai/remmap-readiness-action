"""HTTP thin client + safe file writer for RemMap Check. Standard library only."""
from __future__ import annotations

import json
import ssl
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Dict, Iterable, List, Optional


DEFAULT_ENDPOINT = "https://check.remmap.com"
DEFAULT_BASELINE_ENDPOINT = "https://remmap.com"
SURFACES = ("auto", "website", "api", "mcp", "a2a", "repo")
USER_AGENT = "remmap-check/0.1.0 (+https://remmap.com)"
MAX_RESPONSE_BYTES = 20 * 1024 * 1024


class RemmapError(Exception):
    """Input, network or service error (CLI exit code 2)."""

    def __init__(self, message: str, status: Optional[int] = None):
        super().__init__(message)
        self.status = status


def _ssl_context() -> ssl.SSLContext:
    """Default TLS verification; if this Python has no CA certificates loaded (e.g. python.org
    macOS builds before Install Certificates), fall back to the OS CA bundle. Never disables verification."""
    ctx = ssl.create_default_context()
    if ctx.cert_store_stats().get("x509_ca", 0) == 0 and not os.environ.get("SSL_CERT_FILE"):
        for candidate in ("/etc/ssl/cert.pem", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/certs/ca-certificates.crt"):
            if os.path.exists(candidate):
                try:
                    ctx.load_verify_locations(cafile=candidate)
                except ssl.SSLError:
                    continue
                break
    return ctx


def _base(endpoint: Optional[str]) -> str:
    base = (endpoint or os.environ.get("REMMAP_CHECK_ENDPOINT") or DEFAULT_ENDPOINT).strip()
    parsed = urllib.parse.urlsplit(base)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise RemmapError("endpoint must be an http(s) URL")
    return base.rstrip("/")


def _request(url: str, body: Optional[Dict[str, Any]], timeout: float) -> Dict[str, Any]:
    data = None
    headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if body is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context()) as resp:
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            payload = json.loads(exc.read(65536).decode("utf-8", "replace"))
            if isinstance(payload, dict):
                detail = str(payload.get("error") or payload.get("message") or "")
        except Exception:
            detail = ""
        msg = f"service returned HTTP {exc.code}" + (f": {detail}" if detail else "")
        raise RemmapError(msg, status=exc.code) from None
    except urllib.error.URLError as exc:
        raise RemmapError(f"network error: {exc.reason}") from None
    except (TimeoutError, OSError) as exc:
        raise RemmapError(f"network error: {exc}") from None
    if len(raw) > MAX_RESPONSE_BYTES:
        raise RemmapError("response too large")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except ValueError:
        raise RemmapError("service returned a non-JSON response") from None
    if not isinstance(payload, dict):
        raise RemmapError("service returned an unexpected JSON shape")
    return payload


def _check_surface(surface: Optional[str]) -> str:
    s = (surface or "auto").strip().lower()
    if s not in SURFACES:
        raise RemmapError(f"unknown surface {surface!r}; choose one of {', '.join(SURFACES)}")
    return s


def audit(target: str, endpoint: Optional[str] = None, timeout: float = 60.0) -> Dict[str, Any]:
    """Run an agent-readiness audit of a public domain or URL. Returns the service JSON."""
    if not target or not str(target).strip():
        raise RemmapError("target is required")
    return _request(_base(endpoint) + "/api/audit", {"url": str(target).strip()}, timeout)


def fix(
    target: Optional[str] = None,
    surface: str = "auto",
    name: Optional[str] = None,
    description: Optional[str] = None,
    endpoint: Optional[str] = None,
    timeout: float = 60.0,
) -> Dict[str, Any]:
    """Get a Check -> Fix -> Verify plan (files[], actions[], verify{}) from /v1/fix."""
    body: Dict[str, Any] = {"surface": _check_surface(surface)}
    if target and str(target).strip():
        body["target"] = str(target).strip()
    if name:
        body["name"] = name
    if description:
        body["description"] = description
    return _request(_base(endpoint) + "/v1/fix", body, timeout)


def init_surface(
    surface: str = "repo",
    name: Optional[str] = None,
    description: Optional[str] = None,
    endpoint: Optional[str] = None,
    timeout: float = 60.0,
) -> Dict[str, Any]:
    """Get starter files (AGENTS.md, SKILL.md, OpenAPI/MCP/A2A cards, ...) for a surface."""
    return fix(None, surface=surface, name=name, description=description, endpoint=endpoint, timeout=timeout)


def _real_missing(p: Path) -> Path:
    """realpath of p, tolerating components that do not exist yet (e.g. a dry-run destination)."""
    p = Path(os.path.abspath(p))
    missing = []
    probe = p
    while not probe.exists() and not probe.is_symlink() and probe != probe.parent:
        missing.append(probe.name)
        probe = probe.parent
    real = Path(os.path.realpath(probe))
    for name in reversed(missing):
        real = real / name
    return real


def _unsafe_reason(rel: Any) -> Optional[str]:
    if not isinstance(rel, str) or not rel.strip():
        return "empty path"
    if "\x00" in rel:
        return "NUL byte in path"
    norm = rel.replace("\\", "/")
    if norm.startswith("/") or PureWindowsPath(rel).drive or PureWindowsPath(rel).is_absolute():
        return "absolute path"
    parts = [p for p in PurePosixPath(norm).parts if p not in ("", ".")]
    if not parts:
        return "empty path"
    if any(p == ".." for p in parts):
        return "parent directory segment"
    if any(p.lower() == ".git" for p in parts):
        return "writes into .git are not allowed"
    return None


def safe_write_files(files: Iterable[Dict[str, Any]], dest: str, dry_run: bool = False, overwrite: bool = True) -> List[Dict[str, str]]:
    """Write files[] entries ({path, content}) under dest only.

    Every path is validated before anything is written: absolute paths, '..'
    segments, NUL bytes, .git paths and symlinked parents/targets that would
    escape dest are rejected. Returns a list of {path, status} records.
    """
    base = Path(os.path.abspath(Path(dest).expanduser()))
    base_real = _real_missing(base)
    if base.exists() and not base.is_dir():
        raise RemmapError(f"destination {dest!r} is not a directory")
    entries = list(files or [])
    for entry in entries:
        if not isinstance(entry, dict):
            raise RemmapError("invalid file entry in response")
        reason = _unsafe_reason(entry.get("path"))
        if reason:
            raise RemmapError(f"refusing unsafe file path {entry.get('path')!r}: {reason}")
    if not dry_run:
        base.mkdir(parents=True, exist_ok=True)
        base_real = _real_missing(base)
    planned = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise RemmapError("invalid file entry in response")
        rel = entry.get("path")
        reason = _unsafe_reason(rel)
        if reason:
            raise RemmapError(f"refusing unsafe file path {rel!r}: {reason}")
        content = entry.get("content", "")
        if not isinstance(content, str):
            content = json.dumps(content, indent=2, ensure_ascii=False) + "\n"
        parts = [p for p in PurePosixPath(rel.replace("\\", "/")).parts if p not in ("", ".")]
        target = base.joinpath(*parts)
        # Resolve the deepest existing ancestor and make sure it stays inside dest.
        probe_real = _real_missing(target)
        if probe_real != base_real and base_real not in probe_real.parents:
            raise RemmapError(f"refusing unsafe file path {rel!r}: resolves outside destination")
        if target.is_symlink():
            raise RemmapError(f"refusing to write through symlink {rel!r}")
        planned.append((rel, target, content))
    results = []
    for rel, target, content in planned:
        if dry_run:
            status = "would-overwrite" if target.exists() else "would-write"
        elif target.exists() and not overwrite:
            status = "skipped-exists"
        else:
            if target.exists() and target.is_dir():
                raise RemmapError(f"refusing to overwrite directory {rel!r}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
            status = "written"
        results.append({"path": rel, "status": status})
    return results


def baseline_check(
    target_or_file: str,
    *,
    query: Optional[str] = None,
    endpoint: Optional[str] = None,
    timeout: float = 30.0,
) -> Dict[str, Any]:
    raw = str(target_or_file or "").strip()
    if not raw:
        raise RemmapError("baseline requires a public URL/domain or a local file path")
    payload: Dict[str, Any] = {}
    if query:
        payload["query"] = str(query).strip()
    p = Path(raw)
    if p.exists() and p.is_file():
        content = p.read_text(encoding="utf-8")
        try:
            parsed = json.loads(content)
            if isinstance(parsed, list) or (isinstance(parsed, dict) and ("tools" in parsed or "result" in parsed)):
                payload["tools"] = parsed
            elif isinstance(parsed, dict) and ("skills" in parsed or "protocolVersion" in parsed):
                payload["agent_card"] = parsed
            elif isinstance(parsed, dict):
                payload["manifest"] = parsed
            else:
                payload["text"] = content
        except Exception:
            payload["text"] = content
    else:
        payload["url"] = raw
    ep = _base(endpoint or os.environ.get("REMMAP_BASELINE_ENDPOINT") or DEFAULT_BASELINE_ENDPOINT)
    return _request(f"{ep}/api/baseline-check", payload, timeout)
